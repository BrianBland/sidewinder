use crate::codec::PAGE_SIZE;
use crate::io::{CORRUPT_CODE, CORRUPT_PAGE, Error, Fault, Stats, copy_bytes, io};
use crate::approach::touch;
use crate::map::Shared;
use crate::page;
use std::sync::{Arc, Mutex, RwLock};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use sysraw::{HugeArena, Mapping, PageBacking};
use uring::layout::IORING_FSYNC_DATASYNC;
use uring::{Config, IoVec, Ring, Sqe, iovec};

const NO_PAGE: u64 = 0xffff_ffff_ffff_ffff;
const NO_FRAME: u32 = 0xffff_ffff;
const VALID: u8 = 1;
const REFERENCED: u8 = 4;
const LOADING: u8 = 8;
const STICKY: u8 = 16;
const FAILED: u8 = 32;
const SPARE: u8 = 128;
const THAWED: u32 = u32::MAX;
const TAG_SHIFT: u32 = 56;
const TAG_READ: u64 = 0;
const TAG_WRITE: u64 = 1;
const TAG_SYNC: u64 = 2;
const TAG_CODE: u64 = 3;
const CODE_LANES: usize = 64;
pub const CODE_SPAN: usize = 32 << 10;
const INDEX_MASK: u64 = (1 << TAG_SHIFT) - 1;
const FIXED_CHUNK: usize = 1 << 30;
const EIO: i32 = 5;
const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const READ_RETRIES: u8 = 8;

const TRACKED_PAGES: u64 = 1 << 30;
const LANDINGS: usize = 1024;
const TILLED_STEP: usize = 512;
const WAITING: u8 = 0;
const CLAIMED: u8 = 1;
const DONE: u8 = 2;
const COPYING: u8 = 3;
const COPIED: u8 = 4;
const SLAB_PAGES: usize = 64;
const SPINS: u32 = 64;
const PAGE_TOKEN: u64 = 1 << 63;
const LANE_TOKEN: u64 = 1 << 62;

pub fn page_token(page: u64) -> u64 {
    PAGE_TOKEN | page
}

pub fn lane_token(lane: usize) -> u64 {
    LANE_TOKEN | lane as u64
}

pub struct Index {
    arena: Arc<HugeArena>,
    frames: usize,
    pub(crate) fault: Fault,
    page_of: Vec<AtomicU64>,
    state: Vec<AtomicU8>,
    table: Vec<AtomicU32>,
    mask: usize,
    shift: u32,
    touched: Vec<AtomicU64>,
    saving: AtomicU32,
    frozen: RwLock<Option<Arc<Frozen>>>,
}

fn noted(epoch: u32, at: usize) -> u64 {
    (epoch as u64) << 32 | at as u64
}

impl Index {
    fn new(arena: Arc<HugeArena>, frames: usize, fault: Fault) -> Index {
        let mut slots = 16usize;
        let mut log = 4u32;
        while slots < frames * 2 {
            slots *= 2;
            log += 1;
        }
        let mut page_of = Vec::with_capacity(frames);
        let mut state = Vec::with_capacity(frames);
        let mut table = Vec::with_capacity(slots);
        let mut touched = Vec::with_capacity(frames);
        while page_of.len() < frames {
            page_of.push(AtomicU64::new(NO_PAGE));
            state.push(AtomicU8::new(0));
            touched.push(AtomicU64::new(0));
        }
        while table.len() < slots {
            table.push(AtomicU32::new(NO_FRAME));
        }
        Index { arena, frames, fault, page_of, state, table, mask: slots - 1, shift: 64 - log, touched, saving: AtomicU32::new(0), frozen: RwLock::new(None) }
    }

    #[inline(always)]
    pub fn is_faulted(&self) -> bool {
        self.fault.is_tripped()
    }

    #[inline(always)]
    pub(crate) fn check_fault(&self) -> Result<(), Error> {
        self.fault.check(CORRUPT_PAGE)
    }

    #[cfg(test)]
    pub fn corrupt_table_slot(&self, page: u64, bad_frame: u32) {
        let at = self.home(page);
        if let Some(slot) = self.table.get(at) {
            slot.store(bad_frame, Ordering::Release);
        }
    }

    fn home(&self, page: u64) -> usize {
        (page.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> self.shift) as usize & self.mask
    }

    fn bytes(&self, frame: usize) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.arena.as_ptr().add(frame * PAGE_SIZE) as *const u8, PAGE_SIZE) }
    }

    pub fn page(&self, page: u64) -> Option<&[u8]> {
        if self.is_faulted() {
            return None;
        }
        let mut at = self.home(page);
        loop {
            let Some(table_slot) = self.table.get(at) else {
                self.fault.trip();
                return None;
            };
            let frame = table_slot.load(Ordering::Acquire);
            if frame == NO_FRAME {
                return None;
            }
            let frame = frame as usize;
            let Some(page_slot) = self.page_of.get(frame) else {
                self.fault.trip();
                return None;
            };
            if page_slot.load(Ordering::Acquire) == page {
                let Some(state_slot) = self.state.get(frame) else {
                    self.fault.trip();
                    return None;
                };
                let state = state_slot.load(Ordering::Acquire);
                if state & VALID == 0 || page_slot.load(Ordering::Relaxed) != page {
                    return None;
                }
                if state & REFERENCED == 0 {
                    state_slot.fetch_or(REFERENCED, Ordering::Relaxed);
                }
                return Some(self.bytes(frame));
            }
            at = (at + 1) & self.mask;
        }
    }

    pub(crate) fn settled(&self, page: u64) -> Option<usize> {
        if self.is_faulted() {
            return None;
        }
        let mut at = self.home(page);
        loop {
            let Some(table_slot) = self.table.get(at) else {
                self.fault.trip();
                return None;
            };
            let frame = table_slot.load(Ordering::Relaxed);
            if frame == NO_FRAME {
                return None;
            }
            let frame = frame as usize;
            let Some(page_slot) = self.page_of.get(frame) else {
                self.fault.trip();
                return None;
            };
            if page_slot.load(Ordering::Relaxed) == page {
                let Some(state_slot) = self.state.get(frame) else {
                    self.fault.trip();
                    return None;
                };
                let state = state_slot.load(Ordering::Relaxed);
                if state & VALID == 0 {
                    return None;
                }
                self.thaw(frame);
                return Some(frame);
            }
            at = (at + 1) & self.mask;
        }
    }

    pub(crate) fn thaw(&self, frame: usize) {
        let saving = self.saving.load(Ordering::Relaxed);
        if saving == 0 {
            return;
        }
        let Some(slot) = self.touched.get(frame) else {
            self.fault.trip();
            return;
        };
        let touched = slot.load(Ordering::Relaxed);
        if (touched >> 32) as u32 != saving || touched as u32 == THAWED {
            return;
        }
        let frozen = match self.frozen.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        if let Some(frozen) = frozen {
            frozen.release(touched as u32 as usize);
        }
        slot.store(noted(saving, THAWED as usize), Ordering::Release);
    }

    fn set_frozen(&self, frozen: Option<Arc<Frozen>>, epoch: u32) {
        match self.frozen.write() {
            Ok(mut guard) => *guard = frozen,
            Err(poisoned) => *poisoned.into_inner() = frozen,
        }
        self.saving.store(epoch, Ordering::Release);
    }

    pub(crate) unsafe fn own(&self, frame: usize) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.arena.as_ptr().add(frame * PAGE_SIZE), PAGE_SIZE) }
    }
}

struct Slabs {
    held: Vec<Mapping>,
    used: usize,
}

pub struct Frozen {
    arena: Arc<HugeArena>,
    frames: usize,
    fault: Fault,
    pages: Vec<(u64, u32)>,
    count: usize,
    state: Vec<AtomicU8>,
    copy: Vec<AtomicUsize>,
    slabs: Mutex<Slabs>,
    pub copies: AtomicU64,
    pub waits: AtomicU64,
    pub wait_nanos: AtomicU64,
}

impl Frozen {
    fn frame(&self, at: usize) -> Option<*mut u8> {
        let &(_, frame) = self.pages.get(at)?;
        let frame = frame as usize;
        if frame >= self.frames {
            return None;
        }
        Some(unsafe { self.arena.as_ptr().add(frame * PAGE_SIZE) })
    }

    fn new(arena: Arc<HugeArena>, frames: usize, fault: Fault, pages: Vec<(u64, u32)>, count: usize) -> Frozen {
        let state = pages.iter().map(|_| AtomicU8::new(WAITING)).collect();
        let copy = pages.iter().map(|_| AtomicUsize::new(0)).collect();
        Frozen { arena, frames, fault, pages, count, state, copy, slabs: Mutex::new(Slabs { held: Vec::new(), used: SLAB_PAGES }), copies: AtomicU64::new(0), waits: AtomicU64::new(0), wait_nanos: AtomicU64::new(0) }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn by_page(&self) -> Result<Vec<(u64, u32)>, Error> {
        self.fault.check(CORRUPT_PAGE)?;
        let mut held: Vec<(u64, u32)> = Vec::with_capacity(self.count);
        for (at, (page, frame)) in self.pages.iter().enumerate() {
            if *frame != NO_FRAME {
                held.push((*page, at as u32));
            }
        }
        match by_page(held) {
            Ok(sorted) => Ok(sorted),
            Err(error) => {
                self.fault.trip();
                Err(error)
            }
        }
    }

    fn room(&self) -> Option<*mut u8> {
        let mut slabs = match self.slabs.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if slabs.used == SLAB_PAGES {
            match Mapping::anonymous(SLAB_PAGES * PAGE_SIZE, 0) {
                Ok(slab) => slabs.held.push(slab),
                Err(_) => return None,
            }
            slabs.used = 0;
        }
        let at = slabs.used;
        slabs.used += 1;
        slabs.held.last().map(|slab| unsafe { slab.as_ptr().add(at * PAGE_SIZE) })
    }

    fn pause(&self, at: usize, state: u8) {
        let Some(cell) = self.state.get(at) else {
            self.fault.trip();
            return;
        };
        let began = sys::time::monotonic_nanos();
        let mut spins = 0u32;
        while cell.load(Ordering::Acquire) == state {
            if spins < SPINS {
                std::hint::spin_loop();
                spins += 1;
            } else {
                std::thread::yield_now();
            }
        }
        self.waits.fetch_add(1, Ordering::Relaxed);
        self.wait_nanos.fetch_add(sys::time::monotonic_nanos() - began, Ordering::Relaxed);
    }

    pub fn release(&self, at: usize) {
        let (Some(cell), Some(copy_slot), Some(src_ptr)) = (self.state.get(at), self.copy.get(at), self.frame(at)) else {
            self.fault.trip();
            return;
        };
        loop {
            match cell.compare_exchange(WAITING, COPYING, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    match self.room() {
                        Some(room) => {
                            let from = unsafe { std::slice::from_raw_parts(src_ptr as *const u8, PAGE_SIZE) };
                            unsafe { std::ptr::copy_nonoverlapping(from.as_ptr(), room, PAGE_SIZE) };
                            copy_slot.store(room as usize, Ordering::Release);
                            self.copies.fetch_add(1, Ordering::Relaxed);
                            cell.store(COPIED, Ordering::Release);
                            return;
                        }
                        None => {
                            cell.store(WAITING, Ordering::Release);
                            self.pause(at, WAITING);
                        }
                    }
                }
                Err(CLAIMED) => self.pause(at, CLAIMED),
                Err(COPYING) => self.pause(at, COPYING),
                Err(_) => return,
            }
        }
    }

    pub fn claim(&self, at: usize) -> Result<*mut u8, Error> {
        self.fault.check(CORRUPT_PAGE)?;
        let (Some(cell), Some(copy_slot), Some(ptr)) = (self.state.get(at), self.copy.get(at), self.frame(at)) else {
            self.fault.trip();
            return Err(Error::Corrupt(CORRUPT_PAGE));
        };
        loop {
            match cell.compare_exchange(WAITING, CLAIMED, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(ptr),
                Err(COPYING) => self.pause(at, COPYING),
                Err(COPIED) => return Ok(copy_slot.load(Ordering::Acquire) as *mut u8),
                Err(_) => {
                    self.fault.trip();
                    return Err(Error::Corrupt(CORRUPT_PAGE));
                }
            }
        }
    }

    pub fn done(&self, at: usize) {
        let Some(cell) = self.state.get(at) else {
            self.fault.trip();
            return;
        };
        if let Err(state) = cell.compare_exchange(CLAIMED, DONE, Ordering::AcqRel, Ordering::Acquire) {
            if state != COPIED && state != DONE {
                self.fault.trip();
            }
        }
    }

    pub fn close(&self) {
        for (at, cell) in self.state.iter().enumerate() {
            loop {
                match cell.compare_exchange(WAITING, DONE, Ordering::AcqRel, Ordering::Acquire) {
                    Err(COPYING) => self.pause(at, COPYING),
                    Err(CLAIMED) => self.done(at),
                    _ => break,
                }
            }
        }
        let mut slabs = match self.slabs.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        slabs.held.clear();
        slabs.used = SLAB_PAGES;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    Free,
    Reading,
    Landed(i32),
}

pub struct Tilled {
    pub ready: AtomicUsize,
    stop: AtomicBool,
}

struct Tiller {
    shared: Arc<Tilled>,
    thread: Option<JoinHandle<()>>,
}

impl Tiller {
    fn start(arena: usize, frames: usize) -> Option<Tiller> {
        let shared = Arc::new(Tilled { ready: AtomicUsize::new(0), stop: AtomicBool::new(false) });
        let theirs = Arc::clone(&shared);
        let thread = std::thread::Builder::new().name("tiller".to_string()).spawn(move || {
            let mut at = 0usize;
            while at < frames && !theirs.stop.load(Ordering::Acquire) {
                let end = (at + TILLED_STEP).min(frames);
                while at < end {
                    let word = (arena + at * PAGE_SIZE) as *const AtomicU64;
                    unsafe { (&*word).store(0, Ordering::Relaxed) };
                    at += 1;
                }
                theirs.ready.store(at, Ordering::Release);
            }
        });
        match thread {
            Ok(thread) => Some(Tiller { shared, thread: Some(thread) }),
            Err(_) => None,
        }
    }
}

impl Drop for Tiller {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.index.set_frozen(None, 0);
        self.tiller = None;
    }
}

const RUN_PAGES: usize = 257;

pub struct Pool {
    index: Arc<Index>,
    tiller: Option<Tiller>,
    fresh: usize,
    frames: usize,
    lent: bool,
    spare: Vec<u32>,
    hand: usize,
    dirty: usize,
    written: Vec<(u64, u32)>,
    dropped: usize,
    epoch: u32,
    since: u32,
    ring: Ring,
    fd: i32,
    shared: Arc<Shared>,
    fixed: bool,
    reads_inflight: u32,
    writes_inflight: u32,
    write_failed: bool,
    retries: Vec<u8>,
    issued: Vec<u64>,
    checked: u64,
    resubmit: Vec<usize>,
    fault_reads: u32,
    loaded: Vec<u64>,
    lanes: [Lane; CODE_LANES],
    landings: Vec<u64>,
    landed: u64,
    spans: Mapping,
    frozen: Option<Arc<Frozen>>,
    pub stats: Stats,
}

fn by_page(mut pairs: Vec<(u64, u32)>) -> Result<Vec<(u64, u32)>, Error> {
    let mut highest = 0u64;
    for pair in pairs.iter() {
        highest |= pair.0;
    }
    let mut other: Vec<(u64, u32)> = Vec::new();
    other.resize(pairs.len(), (0, 0));
    let mut shift = 0u32;
    while shift < 64 && highest >> shift != 0 {
        let mut starts = [0usize; 2048];
        for pair in pairs.iter() {
            let count = starts.get_mut((pair.0 >> shift) as usize & 2047).ok_or(Error::Corrupt(CORRUPT_PAGE))?;
            *count += 1;
        }
        let mut total = 0usize;
        for start in starts.iter_mut() {
            let count = *start;
            *start = total;
            total += count;
        }
        for pair in pairs.iter() {
            let digit = (pair.0 >> shift) as usize & 2047;
            let start = starts.get_mut(digit).ok_or(Error::Corrupt(CORRUPT_PAGE))?;
            let slot = other.get_mut(*start).ok_or(Error::Corrupt(CORRUPT_PAGE))?;
            *slot = *pair;
            *start += 1;
        }
        std::mem::swap(&mut pairs, &mut other);
        shift += 11;
    }
    Ok(pairs)
}

impl Pool {
    pub fn new(shared: Arc<Shared>, frames: usize, ring_entries: u32, backing: PageBacking, till: bool) -> Result<Pool, Error> {
        if frames < 8 {
            return Err(Error::PoolFull);
        }
        let arena = io(HugeArena::starting_at(frames * PAGE_SIZE, backing))?;
        let ring = io(Ring::new(Config::new(ring_entries)))?;
        let mut iovecs: Vec<IoVec> = Vec::new();
        let mut at = 0usize;
        let total = frames * PAGE_SIZE;
        while at < total {
            let len = if total - at < FIXED_CHUNK { total - at } else { FIXED_CHUNK };
            iovecs.push(iovec(unsafe { arena.as_ptr().add(at) }, len));
            at += len;
        }
        let fixed = match unsafe { ring.register_buffers(iovecs.as_slice()) } {
            Ok(()) => true,
            Err(_) => false,
        };
        let tiller = if till && !fixed { Tiller::start(arena.as_ptr() as usize, frames) } else { None };
        let mut pool = Pool {
            index: Arc::new(Index::new(Arc::new(arena), frames, shared.fault.clone())),
            tiller,
            fresh: 0,
            frames,
            lent: false,
            spare: Vec::new(),
            hand: 0,
            dirty: 0,
            written: Vec::new(),
            dropped: 0,
            epoch: 1,
            since: 1,
            ring,
            fd: shared.pages,
            shared,
            fixed,
            reads_inflight: 0,
            writes_inflight: 0,
            write_failed: false,
            retries: Vec::new(),
            issued: Vec::new(),
            checked: 0,
            resubmit: Vec::new(),
            fault_reads: 0,
            loaded: Vec::new(),
            lanes: [Lane::Free; CODE_LANES],
            landings: vec![0; LANDINGS],
            landed: 0,
            spans: io(Mapping::anonymous(CODE_LANES * CODE_SPAN, 0))?,
            frozen: None,
            stats: Stats::new(),
        };
        pool.retries.resize(frames, 0);
        pool.issued.resize(frames, 0);
        Ok(pool)
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    pub(crate) fn source(&self, page: u64) -> Option<(i32, u64)> {
        self.shared.place(page)
    }

    pub fn frames(&self) -> usize {
        self.frames
    }

    pub fn dirty_pages(&self) -> usize {
        self.dirty
    }

    pub fn fixed_buffers(&self) -> bool {
        self.fixed
    }

    pub fn reads_inflight(&self) -> u32 {
        self.reads_inflight
    }

    #[inline(always)]
    pub fn is_faulted(&self) -> bool {
        self.index.is_faulted()
    }

    #[inline(always)]
    pub fn check_fault(&self) -> Result<(), Error> {
        self.index.check_fault()
    }

    #[cold]
    #[inline(never)]
    pub fn trip_fault(&self) {
        self.index.fault.trip();
    }

    fn held(&self, frame: usize) -> u64 {
        match self.index.page_of.get(frame) {
            Some(slot) => slot.load(Ordering::Relaxed),
            None => {
                self.index.fault.trip();
                NO_PAGE
            }
        }
    }

    fn assign(&self, frame: usize, page: u64) {
        match self.index.page_of.get(frame) {
            Some(slot) => slot.store(page, Ordering::Release),
            None => self.index.fault.trip(),
        }
    }

    fn flags(&self, frame: usize) -> u8 {
        match self.index.state.get(frame) {
            Some(slot) => slot.load(Ordering::Relaxed),
            None => {
                self.index.fault.trip();
                0
            }
        }
    }

    fn mark(&self, frame: usize, flags: u8) {
        match self.index.state.get(frame) {
            Some(slot) => slot.store(flags, Ordering::Release),
            None => self.index.fault.trip(),
        }
    }

    fn raise(&self, frame: usize, flags: u8) {
        let Some(slot) = self.index.state.get(frame) else {
            self.index.fault.trip();
            return;
        };
        let current = slot.load(Ordering::Relaxed);
        if current & flags == flags {
            return;
        }
        if self.lent {
            slot.fetch_or(flags, Ordering::Relaxed);
        } else {
            slot.store(current | flags, Ordering::Release);
        }
    }

    fn lower(&self, frame: usize, flags: u8) {
        let Some(slot) = self.index.state.get(frame) else {
            self.index.fault.trip();
            return;
        };
        if self.lent {
            slot.fetch_and(!flags, Ordering::Relaxed);
        } else {
            slot.store(slot.load(Ordering::Relaxed) & !flags, Ordering::Release);
        }
    }

    fn slot_at(&self, at: usize) -> u32 {
        match self.index.table.get(at) {
            Some(slot) => slot.load(Ordering::Relaxed),
            None => {
                self.index.fault.trip();
                NO_FRAME
            }
        }
    }

    fn place(&self, at: usize, frame: u32) {
        match self.index.table.get(at) {
            Some(slot) => slot.store(frame, Ordering::Release),
            None => self.index.fault.trip(),
        }
    }

    pub(crate) fn lend(&mut self, spares: usize, least: usize) -> Option<Arc<Index>> {
        if self.lent || self.stock(spares) < least {
            return None;
        }
        self.lent = true;
        Some(Arc::clone(&self.index))
    }

    pub(crate) fn recall(&mut self) -> bool {
        if Arc::get_mut(&mut self.index).is_some() {
            self.lent = false;
        }
        !self.lent
    }

    pub fn spares(&self) -> usize {
        self.spare.len()
    }

    pub fn stock(&mut self, spares: usize) -> usize {
        while !self.lent && self.spare.len() < spares {
            match self.evict() {
                Some(frame) => {
                    self.mark(frame, SPARE);
                    self.spare.push(frame as u32);
                }
                None => break,
            }
        }
        self.spare.len()
    }

    fn frame_ptr(&self, frame: usize) -> *mut u8 {
        unsafe { self.index.arena.as_ptr().add(frame * PAGE_SIZE) }
    }

    pub fn page(&self, frame: usize) -> &[u8] {
        self.index.bytes(frame)
    }

    pub fn raw_mut(&mut self, frame: usize) -> &mut [u8] {
        assert!(!self.lent || self.flags(frame) & VALID == 0, "a lent page does not change");
        self.keep(frame);
        unsafe { std::slice::from_raw_parts_mut(self.frame_ptr(frame), PAGE_SIZE) }
    }

    pub fn page_mut(&mut self, frame: usize) -> &mut [u8] {
        self.mark_dirty(frame);
        unsafe { std::slice::from_raw_parts_mut(self.frame_ptr(frame), PAGE_SIZE) }
    }

    fn keep(&mut self, frame: usize) {
        self.index.thaw(frame);
    }

    fn touched(&self, frame: usize) -> (u32, usize) {
        let touched = match self.index.touched.get(frame) {
            Some(slot) => slot.load(Ordering::Relaxed),
            None => {
                self.index.fault.trip();
                0
            }
        };
        ((touched >> 32) as u32, touched as u32 as usize)
    }

    fn is_dirty(&self, frame: usize) -> bool {
        self.touched(frame).0 >= self.since
    }

    fn recent(&self) -> usize {
        self.written.len() - self.dropped
    }

    pub fn freeze_dirty(&mut self) -> (u32, Arc<Frozen>) {
        if self.dirty != self.recent() {
            for frame in 0..self.frames {
                if self.is_dirty(frame) {
                    self.note(frame);
                }
            }
        }
        let room = Vec::with_capacity(self.written.len());
        let frozen = Arc::new(Frozen::new(Arc::clone(&self.index.arena), self.frames, self.index.fault.clone(), std::mem::replace(&mut self.written, room), self.dirty));
        self.index.set_frozen(Some(Arc::clone(&frozen)), self.epoch);
        self.frozen = Some(Arc::clone(&frozen));
        self.epoch += 1;
        self.dropped = 0;
        (self.epoch, frozen)
    }

    pub fn thawed(&mut self) {
        let frozen = match self.frozen.take() {
            Some(frozen) => frozen,
            None => return,
        };
        self.index.set_frozen(None, 0);
        self.stats.frozen_copies += frozen.copies.load(Ordering::Relaxed);
        self.stats.frozen_waits += frozen.waits.load(Ordering::Relaxed);
        self.stats.frozen_wait_nanos += frozen.wait_nanos.load(Ordering::Relaxed);
    }

    pub fn mark_dirty(&mut self, frame: usize) {
        assert!(!self.lent, "a lent page does not change");
        self.keep(frame);
        self.count_dirty(frame);
    }

    fn count_dirty(&mut self, frame: usize) {
        self.dirty += !self.is_dirty(frame) as usize;
        self.note(frame);
    }

    fn note(&mut self, frame: usize) {
        if self.touched(frame).0 != self.epoch {
            match self.index.touched.get(frame) {
                Some(slot) => slot.store(noted(self.epoch, self.written.len()), Ordering::Release),
                None => {
                    self.index.fault.trip();
                    return;
                }
            }
            self.written.push((self.held(frame), frame as u32));
        }
    }

    pub fn clean_before(&mut self, epoch: u32) {
        self.since = epoch;
        self.dirty = self.recent();
    }

    pub fn resident(&self, out: &mut Vec<u64>) {
        for referenced in [REFERENCED, 0] {
            let mut frame = 0usize;
            while frame < self.frames {
                let state = self.flags(frame);
                if state & VALID != 0 && state & REFERENCED == referenced {
                    out.push(self.held(frame));
                }
                frame += 1;
            }
        }
    }

    pub fn view(&self) -> &Index {
        &self.index
    }

    pub(crate) fn sole(&self) -> &Index {
        assert!(!self.lent, "a lent page does not change");
        &self.index
    }

    pub fn page_id(&self, frame: usize) -> u64 {
        self.held(frame)
    }

    fn lookup(&self, page: u64) -> Option<usize> {
        let mut at = self.index.home(page);
        loop {
            let frame = self.slot_at(at);
            if frame == NO_FRAME {
                return None;
            }
            if self.held(frame as usize) == page {
                return Some(frame as usize);
            }
            at = (at + 1) & self.index.mask;
        }
    }

    fn table_insert(&mut self, page: u64, frame: usize) {
        let mut at = self.index.home(page);
        while self.slot_at(at) != NO_FRAME {
            at = (at + 1) & self.index.mask;
        }
        self.place(at, frame as u32);
    }

    fn table_remove(&mut self, page: u64) {
        let mut hole = self.index.home(page);
        loop {
            let frame = self.slot_at(hole);
            if frame == NO_FRAME {
                return;
            }
            if self.held(frame as usize) == page {
                break;
            }
            hole = (hole + 1) & self.index.mask;
        }
        let mut probe = hole;
        loop {
            probe = (probe + 1) & self.index.mask;
            let frame = self.slot_at(probe);
            if frame == NO_FRAME {
                break;
            }
            let home = self.index.home(self.held(frame as usize));
            let stays = if hole <= probe { hole < home && home <= probe } else { hole < home || home <= probe };
            if !stays {
                self.place(hole, frame);
                hole = probe;
            }
        }
        self.place(hole, NO_FRAME);
    }

    fn drop_frame(&mut self, frame: usize) {
        assert!(!self.lent || self.flags(frame) & VALID == 0, "a lent page stays where it is");
        self.keep(frame);
        if self.is_dirty(frame) {
            self.dirty -= 1;
            let (epoch, at) = self.touched(frame);
            if epoch == self.epoch {
                match self.written.get_mut(at) {
                    Some(entry) => entry.1 = NO_FRAME,
                    None => self.index.fault.trip(),
                }
                self.dropped += 1;
            }
            match self.index.touched.get(frame) {
                Some(slot) => slot.store(0, Ordering::Release),
                None => self.index.fault.trip(),
            }
        }
        let page = self.held(frame);
        self.table_remove(page);
        self.assign(frame, NO_PAGE);
        self.mark(frame, 0);
    }

    fn land(&mut self, token: u64) {
        match self.landings.get_mut(self.landed as usize % LANDINGS) {
            Some(slot) => *slot = token,
            None => self.index.fault.trip(),
        }
        self.landed += 1;
    }

    pub fn landings(&self) -> u64 {
        self.landed
    }

    pub fn landed_since(&self, seen: &mut u64, out: &mut Vec<u64>) -> bool {
        let whole = self.landed - *seen <= LANDINGS as u64;
        while whole && *seen < self.landed {
            match self.landings.get(*seen as usize % LANDINGS) {
                Some(&token) => out.push(token),
                None => {
                    self.index.fault.trip();
                    return false;
                }
            }
            *seen += 1;
        }
        *seen = self.landed;
        whole
    }

    fn complete(&mut self, user_data: u64, result: i32, checked: u64) {
        let tag = user_data >> TAG_SHIFT;
        if tag == TAG_READ {
            let frame = (user_data & INDEX_MASK) as usize;
            self.reads_inflight -= 1;
            let result = if self.fault_reads == 0 {
                result
            } else {
                self.fault_reads -= 1;
                if self.fault_reads % 2 == 0 { -EAGAIN } else if result > 1 { result / 2 } else { result }
            };
            let transient = result == -EAGAIN || result == -EINTR || (result > 0 && (result as usize) < PAGE_SIZE);
            if transient {
                let Some(tries) = self.retries.get_mut(frame) else {
                    self.index.fault.trip();
                    return;
                };
                if *tries < READ_RETRIES {
                    *tries += 1;
                    self.stats.read_retries += 1;
                    self.resubmit.push(frame);
                    return;
                }
            }
            self.stats.page_reads += 1;
            let issued = match self.issued.get(frame) {
                Some(&at) => at,
                None => {
                    self.index.fault.trip();
                    return;
                }
            };
            let lag = ticks().wrapping_sub(issued);
            let waited = checked.saturating_sub(issued);
            self.stats.read_ticks += waited;
            if waited > self.stats.read_max_ticks {
                self.stats.read_max_ticks = waited;
            }
            if lag > self.stats.read_lag_max_ticks {
                self.stats.read_lag_max_ticks = lag;
            }
            let id = self.held(frame);
            self.land(page_token(id));
            let mut good = result >= 0;
            if good {
                let got = result as usize;
                let bytes = self.raw_mut(frame);
                match bytes.get_mut(got..PAGE_SIZE) {
                    Some(tail) => {
                        tail.fill(0);
                        good = page::verify(bytes, id) && page::check_entries(bytes).is_some();
                    }
                    None => good = false,
                }
            }
            self.mark(frame, if good { VALID | REFERENCED } else { FAILED });
        } else if tag == TAG_CODE {
            self.reads_inflight -= 1;
            self.stats.code_fills += 1;
            let lane = (user_data & INDEX_MASK) as usize;
            self.land(lane_token(lane));
            match self.lanes.get_mut(lane) {
                Some(slot) => *slot = Lane::Landed(result),
                None => self.index.fault.trip(),
            }
        } else {
            self.writes_inflight -= 1;
            let expected = if tag == TAG_WRITE { PAGE_SIZE as i32 } else { 0 };
            if result != expected {
                self.write_failed = true;
            }
        }
    }

    pub fn start_code(&mut self, fd: i32, offset: u64) -> Result<Option<usize>, Error> {
        self.check_fault()?;
        let Some(lane) = self.lanes.iter().position(|state| *state == Lane::Free) else {
            return Ok(None);
        };
        let span = unsafe { self.spans.as_ptr().add(lane * CODE_SPAN) };
        let Some(slot) = self.lanes.get_mut(lane) else {
            self.trip_fault();
            return Err(Error::Corrupt(CORRUPT_CODE));
        };
        *slot = Lane::Reading;
        self.reads_inflight += 1;
        match self.push(&Sqe::read(fd, span, CODE_SPAN as u32, offset, TAG_CODE << TAG_SHIFT | lane as u64)) {
            Ok(()) => Ok(Some(lane)),
            Err(error) => {
                self.reads_inflight -= 1;
                match self.lanes.get_mut(lane) {
                    Some(slot) => *slot = Lane::Free,
                    None => self.trip_fault(),
                }
                Err(error)
            }
        }
    }

    pub fn landed_code(&self, lane: usize) -> Option<&[u8]> {
        match self.lanes.get(lane).copied()? {
            Lane::Landed(result) => {
                let got = if result > 0 { (result as usize).min(CODE_SPAN) } else { 0 };
                Some(unsafe { std::slice::from_raw_parts(self.spans.as_ptr().add(lane * CODE_SPAN) as *const u8, got) })
            }
            _ => None,
        }
    }

    pub fn free_code(&mut self, lane: usize) {
        match self.lanes.get_mut(lane) {
            Some(slot) => *slot = Lane::Free,
            None => self.trip_fault(),
        }
    }

    pub fn drain(&mut self, wait_for: u32) -> Result<(), Error> {
        self.check_fault()?;
        self.stats.ring_enters += 1;
        let checked = self.checked;
        io(self.ring.submit_and_wait(wait_for))?;
        loop {
            match self.ring.pop() {
                Some(cqe) => self.complete(cqe.user_data, cqe.result, checked),
                None => break,
            }
        }
        self.check_fault()?;
        self.checked = ticks();
        if self.resubmit.len() > 0 {
            let frames = std::mem::take(&mut self.resubmit);
            for frame in frames.iter() {
                match self.submit_read(*frame) {
                    Ok(true) => {}
                    Ok(false) => self.mark(*frame, FAILED),
                    Err(error) => {
                        self.mark(*frame, FAILED);
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }

    fn push(&mut self, sqe: &Sqe) -> Result<(), Error> {
        while self.reads_inflight + self.writes_inflight >= self.ring.cq_entries() {
            self.drain(1)?;
        }
        loop {
            if unsafe { self.ring.push(sqe) } {
                return Ok(());
            }
            self.drain(0)?;
        }
    }

    #[cfg(test)]
    pub fn till_by_hand(&mut self, ready: usize) -> Arc<Tilled> {
        let shared = Arc::new(Tilled { ready: AtomicUsize::new(ready), stop: AtomicBool::new(false) });
        self.tiller = Some(Tiller { shared: Arc::clone(&shared), thread: None });
        shared
    }

    fn tilled(&self) -> usize {
        match &self.tiller {
            Some(tiller) => tiller.shared.ready.load(Ordering::Acquire),
            None => self.frames,
        }
    }

    pub fn fallow(&self) -> usize {
        let tilled = self.tilled();
        if tilled == self.frames { usize::MAX } else { tilled - self.fresh }
    }

    fn evict(&mut self) -> Option<usize> {
        if self.fresh < self.tilled() {
            self.fresh += 1;
            return Some(self.fresh - 1);
        }
        let mut steps = 0usize;
        while steps < self.fresh * 2 {
            let frame = self.hand;
            self.hand = if frame + 1 == self.fresh { 0 } else { frame + 1 };
            steps += 1;
            let state = self.flags(frame);
            if state & (LOADING | STICKY | SPARE) != 0 || self.is_dirty(frame) {
                continue;
            }
            if state & REFERENCED != 0 {
                self.mark(frame, state & !REFERENCED);
                continue;
            }
            if self.held(frame) == NO_PAGE {
                return Some(frame);
            }
            self.stats.page_evictions += 1;
            self.drop_frame(frame);
            return Some(frame);
        }
        None
    }

    fn acquire(&mut self) -> Result<usize, Error> {
        loop {
            if let Some(frame) = self.spare.pop() {
                return Ok(frame as usize);
            }
            if self.lent {
                return Err(Error::PoolFull);
            }
            if let Some(frame) = self.evict() {
                return Ok(frame);
            }
            if self.reads_inflight > 0 {
                self.drain(1)?;
            } else if self.fresh < self.frames {
                std::thread::yield_now();
            } else {
                return Err(Error::PoolFull);
            }
        }
    }

    fn start(&mut self, page: u64) -> Result<usize, Error> {
        self.check_fault()?;
        let frame = self.acquire()?;
        self.assign(frame, page);
        self.mark(frame, LOADING);
        self.table_insert(page, frame);
        let Some(retries_slot) = self.retries.get_mut(frame) else {
            self.trip_fault();
            return Err(Error::Corrupt(CORRUPT_PAGE));
        };
        *retries_slot = 0;
        let Some(issued_slot) = self.issued.get_mut(frame) else {
            self.trip_fault();
            return Err(Error::Corrupt(CORRUPT_PAGE));
        };
        *issued_slot = ticks();
        match self.submit_read(frame) {
            Ok(true) => Ok(frame),
            Ok(false) => {
                self.land(page_token(page));
                self.mark(frame, FAILED);
                Ok(frame)
            }
            Err(error) => {
                self.drop_frame(frame);
                Err(error)
            }
        }
    }

    pub fn fault_reads(&mut self, count: u32) {
        self.fault_reads = count;
    }

    fn submit_read(&mut self, frame: usize) -> Result<bool, Error> {
        let page = self.held(frame);
        if page < TRACKED_PAGES {
            let word = (page >> 6) as usize;
            if word >= self.loaded.len() {
                let grown = word + 1 + (word >> 3);
                self.loaded.resize(if grown > (TRACKED_PAGES >> 6) as usize { (TRACKED_PAGES >> 6) as usize } else { grown }, 0);
            }
            if let Some(slot) = self.loaded.get_mut(word) {
                if *slot & (1u64 << (page & 63)) != 0 {
                    self.stats.page_rereads += 1;
                }
                *slot |= 1u64 << (page & 63);
            }
        }
        self.stats.table_loads += 1;
        let (fd, offset) = match self.shared.place(page) {
            Some(place) => place,
            None => return Ok(false),
        };
        let sqe = if self.fixed {
            let buffer = (frame * PAGE_SIZE / FIXED_CHUNK) as u16;
            Sqe::read_fixed(fd, self.frame_ptr(frame), PAGE_SIZE as u32, offset, buffer, frame as u64)
        } else {
            Sqe::read(fd, self.frame_ptr(frame), PAGE_SIZE as u32, offset, frame as u64)
        };
        self.reads_inflight += 1;
        match self.push(&sqe) {
            Ok(()) => Ok(true),
            Err(error) => {
                self.reads_inflight -= 1;
                Err(error)
            }
        }
    }

    fn settle(&mut self, frame: usize) -> Result<(), Error> {
        if self.flags(frame) & LOADING == 0 {
            return Ok(());
        }
        let began = sys::time::monotonic_nanos();
        while self.flags(frame) & LOADING != 0 {
            self.drain(1)?;
        }
        self.stats.settle_nanos += sys::time::monotonic_nanos() - began;
        Ok(())
    }

    fn valid_frame(&self, page: u64) -> Option<usize> {
        match self.lookup(page) {
            Some(frame) if self.flags(frame) & VALID != 0 => Some(frame),
            _ => None,
        }
    }

    pub fn call(&self, page: u64) {
        if let Some(slot) = self.index.table.get(self.index.home(page)) {
            touch(slot);
        }
    }

    pub fn usher(&self, page: u64) {
        let frame = self.slot_at(self.index.home(page));
        if frame == NO_FRAME {
            return;
        }
        let frame = frame as usize;
        if frame >= self.frames {
            self.trip_fault();
            return;
        }
        if let Some(slot) = self.index.page_of.get(frame) {
            touch(slot);
        }
        if let Some(slot) = self.index.state.get(frame) {
            touch(slot);
        }
        let bytes = self.page(frame);
        for at in [0usize, 64, 128] {
            if let Some(byte) = bytes.get(at) {
                touch(byte);
            }
        }
    }

    pub fn standing(&self, page: u64) -> Option<usize> {
        self.valid_frame(page)
    }

    pub fn unsaved(&self, page: u64) -> Option<usize> {
        self.valid_frame(page).filter(|frame| self.is_dirty(*frame))
    }

    pub fn read_run(&mut self, first: u64, count: usize, out: &mut [u8]) -> Result<bool, Error> {
        self.check_fault()?;
        let mut held = [None; RUN_PAGES];
        if count > RUN_PAGES || out.len() < count * PAGE_SIZE {
            return Err(Error::TooLarge);
        }
        for (index, slot) in held.iter_mut().take(count).enumerate() {
            *slot = self.valid_frame(first + index as u64);
        }
        let mut index = 0usize;
        while index < count {
            if let Some(Some(frame)) = held.get(index).copied() {
                let dst = out.get_mut(index * PAGE_SIZE..(index + 1) * PAGE_SIZE).ok_or(Error::TooLarge)?;
                copy_bytes(dst, self.page(frame)).ok_or(Error::TooLarge)?;
                index += 1;
                continue;
            }
            let (fd, offset) = match self.shared.place(first + index as u64) {
                Some(place) => place,
                None => return Ok(false),
            };
            let mut end = index + 1;
            while end < count && held.get(end).copied().flatten().is_none() && self.shared.place(first + end as u64) == Some((fd, offset + ((end - index) * PAGE_SIZE) as u64)) {
                end += 1;
            }
            let span = out.get_mut(index * PAGE_SIZE..end * PAGE_SIZE).ok_or(Error::TooLarge)?;
            let mut filled = 0usize;
            while let Some(rest) = span.get_mut(filled..) {
                if rest.is_empty() {
                    break;
                }
                let got = io(sys::file::pread(fd, rest, offset + filled as u64))?;
                if got == 0 {
                    rest.fill(0);
                    break;
                }
                filled += got;
            }
            while index < end {
                let bytes = out.get_mut(index * PAGE_SIZE..(index + 1) * PAGE_SIZE).ok_or(Error::TooLarge)?;
                match held.get(index).copied().flatten() {
                    Some(frame) => {
                        copy_bytes(bytes, self.page(frame)).ok_or(Error::TooLarge)?;
                    }
                    None => {
                        if !page::verify(bytes, first + index as u64) {
                            return Ok(false);
                        }
                        page::check_entries(bytes).ok_or(Error::Corrupt(CORRUPT_PAGE))?;
                    }
                }
                index += 1;
            }
        }
        Ok(true)
    }

    pub fn read_each(&mut self, ids: &[u64], out: &mut [u8]) -> Result<bool, Error> {
        self.check_fault()?;
        if out.len() < ids.len().saturating_mul(PAGE_SIZE) {
            return Err(Error::TooLarge);
        }
        let mut brought = Vec::with_capacity(ids.len());
        for id in ids {
            if self.lookup(*id).is_none() {
                if self.prefetch(*id).is_err() {
                    break;
                }
                brought.push(*id);
            }
        }
        let mut whole = true;
        for (id, room) in ids.iter().zip(out.chunks_exact_mut(PAGE_SIZE)) {
            if let Some(frame) = self.lookup(*id) {
                self.settle(frame)?;
            }
            whole = whole && self.read_run(*id, 1, room)?;
        }
        for id in brought {
            if let Some(frame) = self.lookup(id) {
                self.drop_frame(frame);
                self.mark(frame, SPARE);
                self.spare.push(frame as u32);
            }
        }
        Ok(whole)
    }

    pub fn peek(&mut self, page: u64) -> Option<usize> {
        match self.lookup(page) {
            Some(frame) => {
                if self.flags(frame) & VALID == 0 {
                    return None;
                }
                self.raise(frame, REFERENCED);
                Some(frame)
            }
            None => None,
        }
    }

    pub fn fetch(&mut self, page: u64) -> Result<usize, Error> {
        self.check_fault()?;
        if let Some(frame) = self.lookup(page) {
            self.check_fault()?;
            if self.flags(frame) & LOADING != 0 {
                self.stats.page_waits += 1;
                self.settle(frame)?;
            } else if self.flags(frame) & VALID != 0 {
                self.stats.page_hits += 1;
            }
            if self.flags(frame) & VALID != 0 {
                self.raise(frame, REFERENCED);
                return Ok(frame);
            }
            self.drop_frame(frame);
        }
        self.stats.page_misses += 1;
        let frame = self.start(page)?;
        self.settle(frame)?;
        if self.flags(frame) & VALID == 0 {
            self.drop_frame(frame);
            return Err(Error::Corrupt(CORRUPT_PAGE));
        }
        Ok(frame)
    }

    pub fn loading(&self, page: u64) -> bool {
        match self.lookup(page) {
            Some(frame) => self.flags(frame) & LOADING != 0,
            None => false,
        }
    }

    pub fn prefetch(&mut self, page: u64) -> Result<(), Error> {
        self.check_fault()?;
        if let Some(frame) = self.lookup(page) {
            if self.flags(frame) & FAILED == 0 {
                return Ok(());
            }
            self.drop_frame(frame);
        }
        self.stats.page_prefetches += 1;
        self.start(page)?;
        Ok(())
    }

    pub fn create(&mut self, page: u64) -> Result<usize, Error> {
        self.check_fault()?;
        assert!(!self.lent, "a lent page does not change");
        let frame = match self.lookup(page) {
            Some(frame) => {
                self.settle(frame)?;
                frame
            }
            None => {
                let frame = self.acquire()?;
                self.assign(frame, page);
                self.mark(frame, 0);
                self.table_insert(page, frame);
                frame
            }
        };
        self.keep(frame);
        let sticky = self.flags(frame) & STICKY;
        self.count_dirty(frame);
        self.mark(frame, VALID | REFERENCED | sticky);
        self.raw_mut(frame).fill(0);
        Ok(frame)
    }

    pub fn discard(&mut self, page: u64) -> Result<(), Error> {
        self.check_fault()?;
        if let Some(frame) = self.lookup(page) {
            self.settle(frame)?;
            self.drop_frame(frame);
        }
        Ok(())
    }

    pub fn discard_range(&mut self, base: u64, count: u64) -> Result<(), Error> {
        self.check_fault()?;
        if count <= self.frames as u64 {
            let mut page = base;
            while page < base + count {
                self.discard(page)?;
                page += 1;
            }
        } else {
            let mut frame = 0usize;
            while frame < self.frames {
                let page = self.held(frame);
                if page != NO_PAGE && page >= base && page < base + count {
                    self.settle(frame)?;
                    self.drop_frame(frame);
                }
                frame += 1;
            }
        }
        Ok(())
    }

    pub fn set_sticky(&mut self, page: u64, sticky: bool) -> Result<(), Error> {
        let frame = self.fetch(page)?;
        if sticky {
            self.raise(frame, STICKY);
        } else {
            self.lower(frame, STICKY);
        }
        Ok(())
    }

    fn finish_writes(&mut self) -> Result<(), Error> {
        while self.writes_inflight > 0 {
            self.drain(1)?;
        }
        if self.write_failed {
            self.write_failed = false;
            return Err(Error::Io(EIO));
        }
        Ok(())
    }

    pub fn sync_file(&mut self, fd: i32) -> Result<(), Error> {
        self.check_fault()?;
        let sqe = Sqe::fsync(fd, IORING_FSYNC_DATASYNC, TAG_SYNC << TAG_SHIFT);
        self.writes_inflight += 1;
        if let Err(error) = self.push(&sqe) {
            self.writes_inflight -= 1;
            return Err(error);
        }
        self.finish_writes()
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx512f"))]
pub fn ticks() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512f")))]
pub fn ticks() -> u64 {
    sys::time::monotonic_nanos()
}
