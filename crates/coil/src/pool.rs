use crate::codec::PAGE_SIZE;
use crate::io::{CORRUPT_PAGE, Error, Fault, Stats, copy_bytes, io, locked, read_full};
use crate::approach::touch;
use crate::map::Shared;
use crate::page;
use crate::rest::Helper;
use std::ops::Range;
use std::sync::{Arc, Mutex, RwLock};
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use sysraw::{HugeArena, Mapping, PageBacking};
use uring::{Ring, Sqe};

const NO_PAGE: u64 = 0xffff_ffff_ffff_ffff;
const NO_FRAME: u32 = 0xffff_ffff;
const VALID: u8 = 1;
const FILTER: u8 = 2;
const REFERENCED: u8 = 4;
const LOADING: u8 = 8;
const FAILED: u8 = 32;
const SPARE: u8 = 128;
const THAWED: u32 = u32::MAX;
const TAG_SHIFT: u32 = 56;
const TAG_CODE: u64 = 1;
const CODE_LANES: usize = 64;
pub const CODE_SPAN: usize = 32 << 10;
const INDEX_MASK: u64 = (1 << TAG_SHIFT) - 1;
const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const READ_RETRIES: u8 = 8;
const RING_IDLE_MS: u32 = 2;

const LANDINGS: usize = 1024;
const TILLED_AT_OPEN: usize = 4096;
const TILLED_STEP: usize = 512;
const LEAST_FILTERS: usize = 64;
const TILLER_WAIT: Duration = Duration::from_micros(20);
const PAGE_TOKEN: u64 = 1 << 63;
const LANE_TOKEN: u64 = 1 << 62;

pub fn page_token(page: u64) -> u64 {
    PAGE_TOKEN | page
}

pub fn lane_token(lane: usize) -> u64 {
    LANE_TOKEN | lane as u64
}

pub(crate) struct Cells<T> {
    cells: Vec<T>,
    beyond: T,
    fault: Fault,
}

impl<T> Cells<T> {
    fn new(count: usize, fresh: fn() -> T, fault: &Fault) -> Cells<T> {
        Cells { cells: (0..count).map(|_| fresh()).collect(), beyond: fresh(), fault: fault.clone() }
    }

    #[inline(always)]
    fn at(&self, at: usize) -> &T {
        self.cells.get(at).unwrap_or_else(|| {
            self.fault.trip();
            &self.beyond
        })
    }
}

pub struct Index {
    arena: Arc<HugeArena>,
    shared: Arc<Shared>,
    pub(crate) fault: Fault,
    page_of: Cells<AtomicU64>,
    state: Cells<AtomicU8>,
    table: Cells<AtomicU32>,
    mask: usize,
    shift: u32,
    touched: Cells<AtomicU64>,
    saving: AtomicU32,
    frozen: RwLock<Option<Arc<Frozen>>>,
}

fn noted(epoch: u32, at: usize) -> u64 {
    (epoch as u64) << 32 | at as u64
}

impl Index {
    fn new(arena: Arc<HugeArena>, frames: usize, shared: Arc<Shared>) -> Index {
        let fault = shared.fault.clone();
        let slots = (frames * 2).next_power_of_two().max(16);
        Index {
            arena,
            page_of: Cells::new(frames, || AtomicU64::new(NO_PAGE), &fault),
            state: Cells::new(frames, || AtomicU8::new(0), &fault),
            table: Cells::new(slots, || AtomicU32::new(NO_FRAME), &fault),
            mask: slots - 1,
            shift: 64 - slots.trailing_zeros(),
            touched: Cells::new(frames, || AtomicU64::new(0), &fault),
            saving: AtomicU32::new(0),
            frozen: RwLock::new(None),
            shared,
            fault,
        }
    }

    #[inline(always)]
    pub(crate) fn place(&self, page: u64) -> Option<(i32, u64)> {
        self.shared.place(page)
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
        self.table.at(self.home(page)).store(bad_frame, Ordering::Release);
    }

    fn home(&self, page: u64) -> usize {
        (page.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> self.shift) as usize & self.mask
    }

    pub(crate) fn bytes(&self, frame: usize) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.arena.as_ptr().add(frame * PAGE_SIZE) as *const u8, PAGE_SIZE) }
    }

    fn find(&self, page: u64) -> Option<usize> {
        let mut at = self.home(page);
        loop {
            let frame = self.table.at(at).load(Ordering::Acquire);
            if frame == NO_FRAME {
                return None;
            }
            if self.page_of.at(frame as usize).load(Ordering::Acquire) == page {
                return Some(frame as usize);
            }
            at = (at + 1) & self.mask;
        }
    }

    pub fn page(&self, page: u64) -> Option<&[u8]> {
        if self.is_faulted() {
            return None;
        }
        let frame = self.find(page)?;
        let cell = self.state.at(frame);
        let state = cell.load(Ordering::Acquire);
        if state & VALID == 0 || self.page_of.at(frame).load(Ordering::Relaxed) != page {
            return None;
        }
        if state & REFERENCED == 0 {
            cell.fetch_or(REFERENCED, Ordering::Relaxed);
        }
        Some(self.bytes(frame))
    }

    pub(crate) fn settled(&self, page: u64) -> Option<usize> {
        if self.is_faulted() {
            return None;
        }
        let frame = self.find(page)?;
        if self.state.at(frame).load(Ordering::Relaxed) & VALID == 0 {
            return None;
        }
        self.thaw(frame);
        Some(frame)
    }

    pub(crate) fn thaw(&self, frame: usize) {
        let saving = self.saving.load(Ordering::Relaxed);
        if saving == 0 {
            return;
        }
        let slot = self.touched.at(frame);
        let touched = slot.load(Ordering::Relaxed);
        if (touched >> 32) as u32 != saving || touched as u32 == THAWED {
            return;
        }
        let frozen = locked(self.frozen.read()).clone();
        if let Some(frozen) = frozen {
            frozen.release(touched as u32 as usize);
        }
        slot.store(noted(saving, THAWED as usize), Ordering::Release);
    }

    fn set_frozen(&self, frozen: Option<Arc<Frozen>>, epoch: u32) {
        *locked(self.frozen.write()) = frozen;
        self.saving.store(epoch, Ordering::Release);
    }

    pub(crate) unsafe fn own(&self, frame: usize) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.arena.as_ptr().add(frame * PAGE_SIZE), PAGE_SIZE) }
    }
}

enum Kept {
    Waiting,
    Copied(Box<[u8; PAGE_SIZE]>),
    Done,
}

pub struct Frozen {
    arena: Arc<HugeArena>,
    frames: usize,
    fault: Fault,
    pages: Vec<(u64, u32)>,
    count: usize,
    kept: Cells<Mutex<Kept>>,
    pub copies: AtomicU64,
}

impl Frozen {
    fn new(arena: Arc<HugeArena>, frames: usize, fault: Fault, pages: Vec<(u64, u32)>, count: usize) -> Frozen {
        let kept = Cells::new(pages.len(), || Mutex::new(Kept::Waiting), &fault);
        Frozen { arena, frames, fault, pages, count, kept, copies: AtomicU64::new(0) }
    }

    fn frame(&self, at: usize) -> Option<&[u8; PAGE_SIZE]> {
        let &(_, frame) = self.pages.get(at)?;
        let frame = Some(frame as usize).filter(|frame| *frame < self.frames)?;
        Some(unsafe { &*(self.arena.as_ptr().add(frame * PAGE_SIZE) as *const [u8; PAGE_SIZE]) })
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn by_page(&self) -> Result<Vec<(u64, u32)>, Error> {
        self.fault.check(CORRUPT_PAGE)?;
        let mut held: Vec<(u64, u32)> = (0u32..).zip(self.pages.iter()).filter(|(_, (_, frame))| *frame != NO_FRAME).map(|(at, (page, _))| (*page, at)).collect();
        held.sort_unstable();
        Ok(held)
    }

    pub fn release(&self, at: usize) {
        let mut kept = locked(self.kept.at(at).lock());
        if let Kept::Waiting = *kept {
            match self.frame(at) {
                Some(bytes) => *kept = Kept::Copied(Box::new(*bytes)),
                None => self.fault.trip(),
            }
            self.copies.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn copy(&self, at: usize, into: &mut [u8]) -> Result<(), Error> {
        self.fault.check(CORRUPT_PAGE)?;
        let mut kept = locked(self.kept.at(at).lock());
        let copied = match &*kept {
            Kept::Waiting => self.frame(at).and_then(|bytes| copy_bytes(into, bytes)),
            Kept::Copied(bytes) => copy_bytes(into, bytes.as_slice()),
            Kept::Done => None,
        };
        *kept = Kept::Done;
        copied.ok_or_else(|| {
            self.fault.trip();
            Error::Corrupt(CORRUPT_PAGE)
        })
    }

    pub fn close(&self) {
        for kept in self.kept.cells.iter() {
            *locked(kept.lock()) = Kept::Done;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    Free,
    Reading,
    Landed(i32),
}

fn reside(arena: usize, frames: Range<usize>) {
    for frame in frames {
        let word = (arena + frame * PAGE_SIZE) as *const AtomicU64;
        unsafe { (&*word).store(0, Ordering::Relaxed) };
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Data,
    Filter,
}

impl Kind {
    fn flag(self) -> u8 {
        match self {
            Kind::Data => 0,
            Kind::Filter => FILTER,
        }
    }

    fn other(self) -> Kind {
        match self {
            Kind::Data => Kind::Filter,
            Kind::Filter => Kind::Data,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Frames {
    pub data: usize,
    pub filters: usize,
    pub beyond: Kind,
}

impl Frames {
    pub fn split(pages: usize, filters: usize) -> Frames {
        let (wanted, most) = (filters + filters / 10 + pages / LEAST_FILTERS, pages / 4 * 3);
        let (filters, beyond) = if wanted <= most { (wanted, Kind::Data) } else { (most, Kind::Filter) };
        Frames { data: pages - filters, filters, beyond }
    }
}

struct Clock {
    frames: Range<usize>,
    tilled: Arc<AtomicUsize>,
    used: usize,
    hand: usize,
    spare: Vec<u32>,
}

impl Clock {
    fn over(arena: usize, frames: Range<usize>) -> Clock {
        let first = frames.end.min(frames.start + TILLED_AT_OPEN);
        reside(arena, frames.start..first);
        Clock { tilled: Arc::new(AtomicUsize::new(first)), used: frames.start, hand: frames.start, spare: Vec::new(), frames }
    }

    fn has_fresh(&self) -> bool {
        self.used < self.frames.end
    }

    fn is_short(&self) -> bool {
        let tilled = self.tilled.load(Ordering::Acquire);
        self.used == tilled && tilled < self.frames.end
    }

    fn fresh(&mut self) -> Option<usize> {
        let frame = self.used;
        (frame < self.tilled.load(Ordering::Acquire)).then(|| {
            self.used += 1;
            frame
        })
    }

    fn turn(&mut self) -> usize {
        let frame = self.hand;
        self.hand = if frame + 1 == self.used { self.frames.start } else { frame + 1 };
        frame
    }
}

fn till(arena: usize, clocks: [&Clock; 2]) -> Option<Helper> {
    let mut rows = clocks.map(|clock| (clock.frames.end, Arc::clone(&clock.tilled))).to_vec();
    let helper = Helper::start("tiller", move |bell| {
        while !rows.is_empty() && !bell.rest(Duration::ZERO) {
            rows.retain(|(end, tilled)| {
                let at = tilled.load(Ordering::Relaxed);
                let next = (at + TILLED_STEP).min(*end);
                reside(arena, at..next);
                tilled.store(next, Ordering::Release);
                next < *end
            });
        }
    });
    if helper.is_none() {
        clocks.map(|clock| clock.tilled.store(clock.frames.end, Ordering::Release));
    }
    helper
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.index.set_frozen(None, 0);
        self.tiller = None;
    }
}

pub struct Pool {
    index: Arc<Index>,
    tiller: Option<Helper>,
    frames: usize,
    data: Clock,
    filters: Clock,
    filters_held: usize,
    beyond: Kind,
    lent: bool,
    dirty: usize,
    written: Vec<(u64, u32)>,
    dropped: usize,
    epoch: u32,
    since: u32,
    ring: Ring,
    fd: i32,
    reads_inflight: u32,
    retries: Cells<AtomicU8>,
    resubmit: Vec<usize>,
    fault_reads: u32,
    lanes: [Lane; CODE_LANES],
    landings: Cells<AtomicU64>,
    landed: u64,
    spans: Mapping,
    frozen: Option<Arc<Frozen>>,
    pub stats: Stats,
}

impl Pool {
    pub fn new(shared: Arc<Shared>, Frames { data, filters, beyond }: Frames, ring_entries: u32, backing: PageBacking) -> Result<Pool, Error> {
        if data < 8 {
            return Err(Error::PoolFull);
        }
        let frames = data + filters;
        let arena = io(HugeArena::starting_at(frames * PAGE_SIZE, backing))?;
        let ring = io(Ring::polled(ring_entries, RING_IDLE_MS).or_else(|_| Ring::new(ring_entries)))?;
        let at = arena.as_ptr() as usize;
        let (data, filters) = (Clock::over(at, 0..data), Clock::over(at, data..frames));
        let tiller = till(at, [&data, &filters]);
        let fault = shared.fault.clone();
        Ok(Pool {
            fd: shared.pages,
            index: Arc::new(Index::new(Arc::new(arena), frames, shared)),
            tiller,
            frames,
            data,
            filters,
            filters_held: 0,
            beyond,
            lent: false,
            dirty: 0,
            written: Vec::new(),
            dropped: 0,
            epoch: 1,
            since: 1,
            ring,
            reads_inflight: 0,
            retries: Cells::new(frames, || AtomicU8::new(0), &fault),
            resubmit: Vec::new(),
            fault_reads: 0,
            lanes: [Lane::Free; CODE_LANES],
            landings: Cells::new(LANDINGS, || AtomicU64::new(0), &fault),
            landed: 0,
            spans: io(Mapping::anonymous(CODE_LANES * CODE_SPAN, 0))?,
            frozen: None,
            stats: Stats::default(),
        })
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn shared(&self) -> &Arc<Shared> {
        &self.index.shared
    }

    pub fn data_frames(&self) -> usize {
        self.data.frames.len()
    }

    pub fn filters_held(&self) -> usize {
        self.filters_held
    }

    pub fn dirty_pages(&self) -> usize {
        self.dirty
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
        self.index.page_of.at(frame).load(Ordering::Relaxed)
    }

    fn assign(&self, frame: usize, page: u64) {
        self.index.page_of.at(frame).store(page, Ordering::Release);
    }

    fn flags(&self, frame: usize) -> u8 {
        self.index.state.at(frame).load(Ordering::Relaxed)
    }

    fn mark(&self, frame: usize, flags: u8) {
        self.index.state.at(frame).store(flags, Ordering::Release);
    }

    fn raise(&self, frame: usize, flags: u8) {
        if self.flags(frame) & flags != flags {
            self.index.state.at(frame).fetch_or(flags, Ordering::Relaxed);
        }
    }

    fn slot_at(&self, at: usize) -> u32 {
        self.index.table.at(at).load(Ordering::Relaxed)
    }

    fn place(&self, at: usize, frame: u32) {
        self.index.table.at(at).store(frame, Ordering::Release);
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
        self.data.spare.len()
    }

    pub fn stock(&mut self, spares: usize) -> usize {
        while self.filters.spare.len() < spares.min(self.filters.frames.len() / 8) && self.home(Kind::Filter) == Kind::Filter && self.set_aside(Kind::Filter) {}
        while self.data.spare.len() < spares && self.set_aside(Kind::Data) {}
        self.spares()
    }

    fn set_aside(&mut self, of: Kind) -> bool {
        let frame = if self.lent { None } else { self.evict(of) };
        if let Some(frame) = frame {
            self.mark(frame, SPARE);
            self.clock(of).spare.push(frame as u32);
        }
        frame.is_some()
    }

    fn home(&self, of: Kind) -> Kind {
        if of == Kind::Data || self.filters.has_fresh() { of } else { self.beyond }
    }

    fn clock(&mut self, of: Kind) -> &mut Clock {
        match of {
            Kind::Data => &mut self.data,
            Kind::Filter => &mut self.filters,
        }
    }

    fn frame_ptr(&self, frame: usize) -> *mut u8 {
        unsafe { self.index.arena.as_ptr().add(frame * PAGE_SIZE) }
    }

    pub fn page(&self, frame: usize) -> &[u8] {
        self.index.bytes(frame)
    }

    pub fn raw_mut(&mut self, frame: usize) -> &mut [u8] {
        assert!(!self.lent || self.flags(frame) & VALID == 0, "a lent page does not change");
        self.index.thaw(frame);
        unsafe { std::slice::from_raw_parts_mut(self.frame_ptr(frame), PAGE_SIZE) }
    }

    pub fn page_mut(&mut self, frame: usize) -> &mut [u8] {
        self.mark_dirty(frame);
        unsafe { std::slice::from_raw_parts_mut(self.frame_ptr(frame), PAGE_SIZE) }
    }

    fn touched(&self, frame: usize) -> (u32, usize) {
        let touched = self.index.touched.at(frame).load(Ordering::Relaxed);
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
        let Some(frozen) = self.frozen.take() else { return };
        self.index.set_frozen(None, 0);
        self.stats.frozen_copies += frozen.copies.load(Ordering::Relaxed);
    }

    pub fn mark_dirty(&mut self, frame: usize) {
        assert!(!self.lent, "a lent page does not change");
        self.index.thaw(frame);
        self.count_dirty(frame);
    }

    fn count_dirty(&mut self, frame: usize) {
        self.dirty += !self.is_dirty(frame) as usize;
        self.note(frame);
    }

    fn note(&mut self, frame: usize) {
        if self.touched(frame).0 != self.epoch {
            self.index.touched.at(frame).store(noted(self.epoch, self.written.len()), Ordering::Release);
            self.written.push((self.held(frame), frame as u32));
        }
    }

    pub fn clean_before(&mut self, epoch: u32) {
        self.since = epoch;
        self.dirty = self.recent();
    }

    pub fn view(&self) -> &Index {
        &self.index
    }

    pub(crate) fn sole(&self) -> &Index {
        assert!(!self.lent, "a lent page does not change");
        &self.index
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
        self.index.thaw(frame);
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
            self.index.touched.at(frame).store(0, Ordering::Release);
        }
        let page = self.held(frame);
        self.table_remove(page);
        self.assign(frame, NO_PAGE);
        self.turn_into(frame, 0);
    }

    fn turn_into(&mut self, frame: usize, flags: u8) {
        self.filters_held += (flags & FILTER != 0) as usize;
        self.filters_held -= (self.flags(frame) & FILTER != 0) as usize;
        self.mark(frame, flags);
    }

    fn land(&mut self, token: u64) {
        self.landings.at(self.landed as usize % LANDINGS).store(token, Ordering::Relaxed);
        self.landed += 1;
    }

    pub fn landings(&self) -> u64 {
        self.landed
    }

    pub fn landed_since(&self, seen: &mut u64, out: &mut Vec<u64>) -> bool {
        let whole = self.landed - *seen <= LANDINGS as u64;
        while whole && *seen < self.landed {
            out.push(self.landings.at(*seen as usize % LANDINGS).load(Ordering::Relaxed));
            *seen += 1;
        }
        *seen = self.landed;
        whole
    }

    fn complete(&mut self, user_data: u64, result: i32) {
        self.reads_inflight -= 1;
        let at = (user_data & INDEX_MASK) as usize;
        if user_data >> TAG_SHIFT == TAG_CODE {
            self.stats.code_fills += 1;
            self.land(lane_token(at));
            self.set_lane(at, Lane::Landed(result));
            return;
        }
        let result = if self.fault_reads == 0 {
            result
        } else {
            self.fault_reads -= 1;
            if self.fault_reads % 2 == 0 { -EAGAIN } else if result > 1 { result / 2 } else { result }
        };
        let transient = result == -EAGAIN || result == -EINTR || (result > 0 && (result as usize) < PAGE_SIZE);
        if transient && self.retries.at(at).fetch_add(1, Ordering::Relaxed) < READ_RETRIES {
            self.stats.read_retries += 1;
            self.resubmit.push(at);
            return;
        }
        self.stats.page_reads += 1;
        let id = self.held(at);
        self.land(page_token(id));
        let bytes = self.raw_mut(at);
        let good = match usize::try_from(result).ok().and_then(|got| bytes.get_mut(got..PAGE_SIZE)) {
            Some(tail) => {
                tail.fill(0);
                page::verify(bytes, id) && page::check_entries(bytes).is_some()
            }
            None => false,
        };
        let of = if page::kind(bytes) == page::KIND_FILTER { Kind::Filter } else { Kind::Data };
        self.stats.filter_reads += (of == Kind::Filter) as u64;
        self.turn_into(at, if good { VALID | of.flag() | self.flags(at) & REFERENCED } else { FAILED });
    }

    fn set_lane(&mut self, lane: usize, to: Lane) {
        match self.lanes.get_mut(lane) {
            Some(slot) => *slot = to,
            None => self.trip_fault(),
        }
    }

    pub fn start_code(&mut self, fd: i32, offset: u64) -> Result<Option<usize>, Error> {
        self.check_fault()?;
        let Some(lane) = self.lanes.iter().position(|state| *state == Lane::Free) else { return Ok(None) };
        let span = unsafe { self.spans.as_ptr().add(lane * CODE_SPAN) };
        self.read(&Sqe::read(fd, span, CODE_SPAN as u32, offset, TAG_CODE << TAG_SHIFT | lane as u64))?;
        self.set_lane(lane, Lane::Reading);
        Ok(Some(lane))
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
        self.set_lane(lane, Lane::Free);
    }

    pub fn drain(&mut self, wait_for: u32) -> Result<(), Error> {
        self.check_fault()?;
        io(self.ring.submit_and_wait(wait_for))?;
        while let Some(cqe) = self.ring.pop() {
            self.complete(cqe.user_data, cqe.result);
        }
        self.check_fault()?;
        for frame in std::mem::take(&mut self.resubmit) {
            let submitted = self.submit_read(frame);
            if submitted != Ok(true) {
                self.mark(frame, FAILED);
            }
            submitted?;
        }
        Ok(())
    }

    pub fn wake(&self) -> Result<(), Error> {
        io(self.ring.wake())
    }

    pub fn submit(&mut self) -> Result<(), Error> {
        io(self.ring.submit_and_wait(0)).map(|_| ())
    }

    fn read(&mut self, sqe: &Sqe) -> Result<(), Error> {
        while self.reads_inflight >= self.ring.cq_entries() {
            self.drain(1)?;
        }
        while !unsafe { self.ring.push(sqe) } {
            self.drain(0)?;
        }
        self.reads_inflight += 1;
        Ok(())
    }

    fn evict(&mut self, of: Kind) -> Option<usize> {
        let clock = self.clock(of);
        if let Some(frame) = clock.fresh() {
            return Some(frame);
        }
        for _ in 0..(clock.used - clock.frames.start) * 2 {
            let frame = self.clock(of).turn();
            let state = self.flags(frame);
            if state & (LOADING | SPARE) != 0 || self.is_dirty(frame) {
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

    fn acquire(&mut self, of: Kind) -> Result<usize, Error> {
        let of = self.home(of);
        loop {
            if let Some(frame) = self.clock(of).spare.pop() {
                return Ok(frame as usize);
            }
            if self.lent {
                return self.data.spare.pop().map(|frame| frame as usize).ok_or(Error::PoolFull);
            }
            if let Some(frame) = self.evict(of) {
                return Ok(frame);
            }
            if self.reads_inflight == 0 && !self.clock(of).is_short() {
                return self.evict(of.other()).ok_or(Error::PoolFull);
            }
            if self.reads_inflight > 0 {
                self.drain(1)?;
            } else {
                std::thread::sleep(TILLER_WAIT);
            }
        }
    }

    fn start(&mut self, page: u64, wanted: u8) -> Result<usize, Error> {
        self.check_fault()?;
        let frame = self.acquire(if self.shared().live.is_filter(page) { Kind::Filter } else { Kind::Data })?;
        self.assign(frame, page);
        self.mark(frame, LOADING | wanted);
        self.table_insert(page, frame);
        self.retries.at(frame).store(0, Ordering::Relaxed);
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
        let Some((fd, offset)) = self.index.place(page) else { return Ok(false) };
        self.read(&Sqe::read(fd, self.frame_ptr(frame), PAGE_SIZE as u32, offset, frame as u64))?;
        Ok(true)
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

    pub fn call(&self, page: u64) {
        touch(self.index.table.at(self.index.home(page)));
    }

    pub fn standing(&self, page: u64) -> Option<usize> {
        self.index.find(page).filter(|frame| self.flags(*frame) & VALID != 0)
    }

    pub fn unsaved(&self, page: u64) -> Option<usize> {
        self.standing(page).filter(|frame| self.is_dirty(*frame))
    }

    pub fn read_run(&mut self, first: u64, count: usize, out: &mut [u8]) -> Result<bool, Error> {
        self.check_fault()?;
        let mut at = 0usize;
        while at < count {
            let mut end = at + 1;
            if let Some(frame) = self.standing(first + at as u64) {
                let room = out.get_mut(at * PAGE_SIZE..end * PAGE_SIZE).ok_or(Error::TooLarge)?;
                copy_bytes(room, self.page(frame)).ok_or(Error::TooLarge)?;
                at = end;
                continue;
            }
            let Some((fd, offset)) = self.index.place(first + at as u64) else { return Ok(false) };
            while end < count && self.standing(first + end as u64).is_none() && self.index.place(first + end as u64) == Some((fd, offset + ((end - at) * PAGE_SIZE) as u64)) {
                end += 1;
            }
            let span = out.get_mut(at * PAGE_SIZE..end * PAGE_SIZE).ok_or(Error::TooLarge)?;
            let got = read_full(fd, span, offset)?;
            span.get_mut(got..).ok_or(Error::TooLarge)?.fill(0);
            for (page, bytes) in (first + at as u64..).zip(span.chunks_exact(PAGE_SIZE)) {
                if !page::verify(bytes, page) {
                    return Ok(false);
                }
                page::check_entries(bytes).ok_or(Error::Corrupt(CORRUPT_PAGE))?;
            }
            at = end;
        }
        Ok(true)
    }

    pub fn fetch(&mut self, page: u64) -> Result<usize, Error> {
        self.check_fault()?;
        if let Some(frame) = self.index.find(page) {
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
        let frame = self.start(page, REFERENCED)?;
        self.settle(frame)?;
        if self.flags(frame) & VALID == 0 {
            self.drop_frame(frame);
            return Err(Error::Corrupt(CORRUPT_PAGE));
        }
        Ok(frame)
    }

    pub fn prefetch(&mut self, page: u64) -> Result<(), Error> {
        self.check_fault()?;
        if let Some(frame) = self.index.find(page) {
            if self.flags(frame) & FAILED == 0 {
                return Ok(());
            }
            self.drop_frame(frame);
        }
        self.stats.page_prefetches += 1;
        self.start(page, REFERENCED)?;
        Ok(())
    }

    pub fn preload_filter(&mut self, page: u64) -> Result<(), Error> {
        while self.filters.is_short() {
            std::thread::yield_now();
        }
        if self.filters.has_fresh() && self.index.find(page).is_none() {
            self.start(page, 0)?;
        }
        Ok(())
    }

    pub fn create(&mut self, page: u64, of: Kind) -> Result<usize, Error> {
        self.check_fault()?;
        assert!(!self.lent, "a lent page does not change");
        let frame = match self.index.find(page) {
            Some(frame) => {
                self.settle(frame)?;
                frame
            }
            None => {
                let frame = self.acquire(of)?;
                self.assign(frame, page);
                self.mark(frame, 0);
                self.table_insert(page, frame);
                frame
            }
        };
        self.index.thaw(frame);
        self.count_dirty(frame);
        self.turn_into(frame, VALID | REFERENCED | of.flag());
        self.raw_mut(frame).fill(0);
        Ok(frame)
    }

    pub fn discard(&mut self, page: u64) -> Result<(), Error> {
        self.check_fault()?;
        if let Some(frame) = self.index.find(page) {
            self.settle(frame)?;
            self.drop_frame(frame);
        }
        Ok(())
    }

    pub fn discard_range(&mut self, base: u64, count: u64) -> Result<(), Error> {
        self.check_fault()?;
        if count <= self.frames as u64 {
            return (base..base + count).try_for_each(|page| self.discard(page));
        }
        for frame in 0..self.frames {
            if self.held(frame) != NO_PAGE && (base..base + count).contains(&self.held(frame)) {
                self.settle(frame)?;
                self.drop_frame(frame);
            }
        }
        Ok(())
    }
}
