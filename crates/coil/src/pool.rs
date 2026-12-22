use crate::codec::{PAGE_SIZE, get_u64};
use crate::io::{CORRUPT_PAGE, Error, Stats, io};
use crate::page;
use sysraw::{HugeArena, Mapping, PageBacking};
use uring::layout::IORING_FSYNC_DATASYNC;
use uring::{Config, IoVec, Ring, Sqe, iovec};

const NO_PAGE: u64 = 0xffff_ffff_ffff_ffff;
const NO_FRAME: u32 = 0xffff_ffff;
const VALID: u8 = 1;
const DIRTY: u8 = 2;
const REFERENCED: u8 = 4;
const LOADING: u8 = 8;
const STICKY: u8 = 16;
const FAILED: u8 = 32;
const FROZEN: u8 = 64;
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

#[derive(Clone, Copy)]
pub struct PoolView<'a> {
    arena: &'a [u8],
    page_of: &'a [u64],
    state: &'a [u8],
    table: &'a [u32],
    mask: usize,
    shift: u32,
}

impl<'a> PoolView<'a> {
    pub fn page(&self, page: u64) -> Option<&'a [u8]> {
        let mut at = (page.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> self.shift) as usize & self.mask;
        loop {
            let frame = self.table[at];
            if frame == NO_FRAME {
                return None;
            }
            let frame = frame as usize;
            if self.page_of[frame] == page {
                if self.state[frame] & VALID == 0 {
                    return None;
                }
                return Some(&self.arena[frame * PAGE_SIZE..(frame + 1) * PAGE_SIZE]);
            }
            at = (at + 1) & self.mask;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    Free,
    Reading,
    Landed(i32),
}

pub struct Pool {
    arena: HugeArena,
    frames: usize,
    page_of: Vec<u64>,
    state: Vec<u8>,
    table: Vec<u32>,
    mask: usize,
    shift: u32,
    hand: usize,
    dirty: usize,
    touched: Vec<u32>,
    epoch: u32,
    ring: Ring,
    fd: i32,
    base: i32,
    base_pages: u64,
    covered: Vec<u64>,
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
    spans: Mapping,
    freeze: Freeze,
    pub stats: Stats,
}

struct Freeze {
    staging: Vec<u8>,
    base: usize,
    frames: Vec<u32>,
    ids: Vec<u64>,
    next: usize,
    left: usize,
}

fn by_page(mut pairs: Vec<(u64, u32)>) -> Vec<(u64, u32)> {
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
            starts[(pair.0 >> shift) as usize & 2047] += 1;
        }
        let mut total = 0usize;
        for start in starts.iter_mut() {
            let count = *start;
            *start = total;
            total += count;
        }
        for pair in pairs.iter() {
            let digit = (pair.0 >> shift) as usize & 2047;
            other[starts[digit]] = *pair;
            starts[digit] += 1;
        }
        std::mem::swap(&mut pairs, &mut other);
        shift += 11;
    }
    pairs
}

impl Pool {
    pub fn new(fd: i32, frames: usize, ring_entries: u32, backing: PageBacking) -> Result<Pool, Error> {
        if frames < 8 {
            return Err(Error::PoolFull);
        }
        let arena = io(HugeArena::starting_at(frames * PAGE_SIZE, backing))?;
        let ring = io(Ring::new(Config::new(ring_entries)))?;
        let mut slots = 16usize;
        let mut log = 4u32;
        while slots < frames * 2 {
            slots *= 2;
            log += 1;
        }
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
        let mut pool = Pool {
            arena,
            frames,
            page_of: Vec::new(),
            state: Vec::new(),
            table: Vec::new(),
            mask: slots - 1,
            shift: 64 - log,
            hand: 0,
            dirty: 0,
            touched: Vec::new(),
            epoch: 0,
            ring,
            fd,
            base: -1,
            base_pages: 0,
            covered: Vec::new(),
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
            spans: io(Mapping::anonymous(CODE_LANES * CODE_SPAN, 0))?,
            freeze: Freeze { staging: Vec::new(), base: 0, frames: Vec::new(), ids: Vec::new(), next: 0, left: 0 },
            stats: Stats::new(),
        };
        pool.page_of.resize(frames, NO_PAGE);
        pool.state.resize(frames, 0);
        pool.touched.resize(frames, 0);
        pool.retries.resize(frames, 0);
        pool.issued.resize(frames, 0);
        pool.table.resize(slots, NO_FRAME);
        Ok(pool)
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn layer(&mut self, base: i32, base_pages: u64, covered: Vec<u64>) {
        self.base = base;
        self.base_pages = base_pages;
        self.covered = covered;
    }

    pub fn cover(&mut self, first: u64, count: u64) {
        if self.base < 0 {
            return;
        }
        let mut page = first;
        let end = if first + count < self.base_pages { first + count } else { self.base_pages };
        while page < end {
            self.covered[(page >> 6) as usize] |= 1u64 << (page & 63);
            page += 1;
        }
    }

    pub fn coverage(&self) -> (u64, &[u64]) {
        (self.base_pages, self.covered.as_slice())
    }

    pub fn covered_pages(&self) -> u64 {
        let mut total = 0u64;
        let mut index = 0usize;
        while index < self.covered.len() {
            total += self.covered[index].count_ones() as u64;
            index += 1;
        }
        total
    }

    fn source(&self, page: u64) -> i32 {
        if self.base < 0 || page >= self.base_pages || self.covered[(page >> 6) as usize] & (1u64 << (page & 63)) != 0 {
            self.fd
        } else {
            self.base
        }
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

    fn frame_ptr(&self, frame: usize) -> *mut u8 {
        unsafe { self.arena.as_ptr().add(frame * PAGE_SIZE) }
    }

    pub fn page(&self, frame: usize) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.frame_ptr(frame) as *const u8, PAGE_SIZE) }
    }

    pub fn raw_mut(&mut self, frame: usize) -> &mut [u8] {
        self.keep(frame);
        unsafe { std::slice::from_raw_parts_mut(self.frame_ptr(frame), PAGE_SIZE) }
    }

    pub fn page_mut(&mut self, frame: usize) -> &mut [u8] {
        self.mark_dirty(frame);
        unsafe { std::slice::from_raw_parts_mut(self.frame_ptr(frame), PAGE_SIZE) }
    }

    fn keep(&mut self, frame: usize) {
        if self.state[frame] & FROZEN == 0 {
            return;
        }
        let page = self.page_of[frame];
        let (mut low, mut high) = (0usize, self.freeze.ids.len());
        while low < high {
            let middle = (low + high) / 2;
            if self.freeze.ids[middle] < page {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        self.copy_out(frame, low);
    }

    fn copy_out(&mut self, frame: usize, slot: usize) {
        let from = self.freeze.base + slot * PAGE_SIZE;
        let source = unsafe { std::slice::from_raw_parts(self.frame_ptr(frame) as *const u8, PAGE_SIZE) };
        self.freeze.staging[from..from + PAGE_SIZE].copy_from_slice(source);
        self.state[frame] &= !FROZEN;
        self.freeze.left -= 1;
    }

    pub fn freeze_dirty(&mut self, mut staging: Vec<u8>) -> (u32, Vec<u32>, Vec<u64>) {
        let mut frames: Vec<u32> = Vec::new();
        self.collect_dirty(&mut frames);
        let mut ids: Vec<u64> = Vec::with_capacity(frames.len());
        for frame in frames.iter() {
            ids.push(self.page_of[*frame as usize]);
            self.state[*frame as usize] |= FROZEN;
        }
        let need = (frames.len() + 1) * PAGE_SIZE;
        if staging.len() < need {
            staging = vec![0u8; need];
        }
        let base = (PAGE_SIZE - (staging.as_ptr() as usize % PAGE_SIZE)) % PAGE_SIZE;
        self.freeze = Freeze { staging, base, frames: frames.clone(), ids: ids.clone(), next: 0, left: frames.len() };
        self.epoch = self.epoch.wrapping_add(1);
        (self.epoch, frames, ids)
    }

    pub fn copy_frozen(&mut self, pages: usize) -> usize {
        let mut copied = 0usize;
        while copied < pages && self.freeze.left > 0 && self.freeze.next < self.freeze.frames.len() {
            let slot = self.freeze.next;
            let frame = self.freeze.frames[slot] as usize;
            if self.state[frame] & FROZEN != 0 && self.page_of[frame] == self.freeze.ids[slot] {
                self.copy_out(frame, slot);
                copied += 1;
            }
            self.freeze.next += 1;
        }
        self.freeze.left
    }

    pub fn take_frozen(&mut self) -> (Vec<u8>, usize) {
        (std::mem::take(&mut self.freeze.staging), self.freeze.base)
    }

    pub fn mark_dirty(&mut self, frame: usize) {
        self.keep(frame);
        self.touched[frame] = self.epoch;
        if self.state[frame] & DIRTY == 0 {
            self.state[frame] |= DIRTY;
            self.dirty += 1;
        }
    }

    pub fn clean_before(&mut self, frames: &[u32], epoch: u32) {
        let mut index = 0usize;
        while index < frames.len() {
            let frame = frames[index] as usize;
            if self.state[frame] & DIRTY != 0 && self.touched[frame] != epoch {
                self.state[frame] &= !DIRTY;
                self.dirty -= 1;
            }
            index += 1;
        }
    }

    pub fn resident(&self, out: &mut Vec<u64>) {
        for referenced in [REFERENCED, 0] {
            let mut frame = 0usize;
            while frame < self.frames {
                let state = self.state[frame];
                if state & VALID != 0 && state & REFERENCED == referenced {
                    out.push(self.page_of[frame]);
                }
                frame += 1;
            }
        }
    }

    pub fn view(&self) -> PoolView<'_> {
        PoolView {
            arena: unsafe { std::slice::from_raw_parts(self.arena.as_ptr() as *const u8, self.frames * PAGE_SIZE) },
            page_of: self.page_of.as_slice(),
            state: self.state.as_slice(),
            table: self.table.as_slice(),
            mask: self.mask,
            shift: self.shift,
        }
    }

    pub fn page_id(&self, frame: usize) -> u64 {
        self.page_of[frame]
    }

    fn home(&self, page: u64) -> usize {
        (page.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> self.shift) as usize & self.mask
    }

    fn lookup(&self, page: u64) -> Option<usize> {
        let mut at = self.home(page);
        loop {
            let frame = self.table[at];
            if frame == NO_FRAME {
                return None;
            }
            if self.page_of[frame as usize] == page {
                return Some(frame as usize);
            }
            at = (at + 1) & self.mask;
        }
    }

    fn table_insert(&mut self, page: u64, frame: usize) {
        let mut at = self.home(page);
        while self.table[at] != NO_FRAME {
            at = (at + 1) & self.mask;
        }
        self.table[at] = frame as u32;
    }

    fn table_remove(&mut self, page: u64) {
        let mut hole = self.home(page);
        loop {
            let frame = self.table[hole];
            if frame == NO_FRAME {
                return;
            }
            if self.page_of[frame as usize] == page {
                break;
            }
            hole = (hole + 1) & self.mask;
        }
        let mut probe = hole;
        loop {
            probe = (probe + 1) & self.mask;
            let frame = self.table[probe];
            if frame == NO_FRAME {
                break;
            }
            let home = self.home(self.page_of[frame as usize]);
            let stays = if hole <= probe { hole < home && home <= probe } else { hole < home || home <= probe };
            if !stays {
                self.table[hole] = frame;
                hole = probe;
            }
        }
        self.table[hole] = NO_FRAME;
    }

    fn drop_frame(&mut self, frame: usize) {
        self.keep(frame);
        if self.state[frame] & DIRTY != 0 {
            self.dirty -= 1;
        }
        let page = self.page_of[frame];
        self.table_remove(page);
        self.page_of[frame] = NO_PAGE;
        self.state[frame] = 0;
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
            if transient && self.retries[frame] < READ_RETRIES {
                self.retries[frame] += 1;
                self.stats.read_retries += 1;
                self.resubmit.push(frame);
                return;
            }
            self.stats.page_reads += 1;
            let issued = self.issued[frame];
            let lag = ticks().wrapping_sub(issued);
            let waited = checked.saturating_sub(issued);
            self.stats.read_ticks += waited;
            if waited > self.stats.read_max_ticks {
                self.stats.read_max_ticks = waited;
            }
            if lag > self.stats.read_lag_max_ticks {
                self.stats.read_lag_max_ticks = lag;
            }
            let id = self.page_of[frame];
            let mut good = result >= 0;
            if good {
                let got = result as usize;
                let bytes = self.raw_mut(frame);
                if got < PAGE_SIZE {
                    bytes[got..PAGE_SIZE].fill(0);
                }
                good = page::verify(bytes, id);
            }
            self.state[frame] = if good { VALID | REFERENCED } else { FAILED };
        } else if tag == TAG_CODE {
            self.reads_inflight -= 1;
            self.stats.code_fills += 1;
            self.lanes[(user_data & INDEX_MASK) as usize] = Lane::Landed(result);
        } else {
            self.writes_inflight -= 1;
            let expected = if tag == TAG_WRITE { PAGE_SIZE as i32 } else { 0 };
            if result != expected {
                self.write_failed = true;
            }
        }
    }

    pub fn start_code(&mut self, fd: i32, offset: u64) -> Result<Option<usize>, Error> {
        let mut lane = 0usize;
        while lane < CODE_LANES && self.lanes[lane] != Lane::Free {
            lane += 1;
        }
        if lane == CODE_LANES {
            return Ok(None);
        }
        let span = unsafe { self.spans.as_ptr().add(lane * CODE_SPAN) };
        self.lanes[lane] = Lane::Reading;
        self.reads_inflight += 1;
        match self.push(&Sqe::read(fd, span, CODE_SPAN as u32, offset, TAG_CODE << TAG_SHIFT | lane as u64)) {
            Ok(()) => Ok(Some(lane)),
            Err(error) => {
                self.reads_inflight -= 1;
                self.lanes[lane] = Lane::Free;
                Err(error)
            }
        }
    }

    pub fn landed_code(&self, lane: usize) -> Option<&[u8]> {
        match self.lanes[lane] {
            Lane::Landed(result) => {
                let got = if result > 0 { result as usize } else { 0 };
                Some(unsafe { std::slice::from_raw_parts(self.spans.as_ptr().add(lane * CODE_SPAN) as *const u8, got) })
            }
            _ => None,
        }
    }

    pub fn free_code(&mut self, lane: usize) {
        self.lanes[lane] = Lane::Free;
    }

    pub fn drain(&mut self, wait_for: u32) -> Result<(), Error> {
        self.stats.ring_enters += 1;
        let checked = self.checked;
        io(self.ring.submit_and_wait(wait_for))?;
        loop {
            match self.ring.pop() {
                Some(cqe) => self.complete(cqe.user_data, cqe.result, checked),
                None => break,
            }
        }
        self.checked = ticks();
        if self.resubmit.len() > 0 {
            let frames = std::mem::take(&mut self.resubmit);
            for frame in frames.iter() {
                if let Err(error) = self.submit_read(*frame) {
                    self.state[*frame] = FAILED;
                    return Err(error);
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

    fn acquire(&mut self) -> Result<usize, Error> {
        loop {
            let mut steps = 0usize;
            while steps < self.frames * 2 {
                let frame = self.hand;
                self.hand = if frame + 1 == self.frames { 0 } else { frame + 1 };
                steps += 1;
                if self.page_of[frame] == NO_PAGE {
                    return Ok(frame);
                }
                let state = self.state[frame];
                if state & (DIRTY | LOADING | STICKY) != 0 {
                    continue;
                }
                if state & REFERENCED != 0 {
                    self.state[frame] = state & !REFERENCED;
                    continue;
                }
                self.stats.page_evictions += 1;
                self.drop_frame(frame);
                return Ok(frame);
            }
            if self.reads_inflight == 0 {
                return Err(Error::PoolFull);
            }
            self.drain(1)?;
        }
    }

    fn start(&mut self, page: u64) -> Result<usize, Error> {
        let frame = self.acquire()?;
        self.page_of[frame] = page;
        self.state[frame] = LOADING;
        self.table_insert(page, frame);
        self.retries[frame] = 0;
        self.issued[frame] = ticks();
        match self.submit_read(frame) {
            Ok(()) => Ok(frame),
            Err(error) => {
                self.drop_frame(frame);
                Err(error)
            }
        }
    }

    pub fn fault_reads(&mut self, count: u32) {
        self.fault_reads = count;
    }

    fn submit_read(&mut self, frame: usize) -> Result<(), Error> {
        let page = self.page_of[frame];
        if page < TRACKED_PAGES {
            let word = (page >> 6) as usize;
            if word >= self.loaded.len() {
                let grown = word + 1 + (word >> 3);
                self.loaded.resize(if grown > (TRACKED_PAGES >> 6) as usize { (TRACKED_PAGES >> 6) as usize } else { grown }, 0);
            }
            if self.loaded[word] & (1u64 << (page & 63)) != 0 {
                self.stats.page_rereads += 1;
            }
            self.loaded[word] |= 1u64 << (page & 63);
        }
        let offset = page * PAGE_SIZE as u64;
        let fd = self.source(page);
        let sqe = if self.fixed {
            let buffer = (frame * PAGE_SIZE / FIXED_CHUNK) as u16;
            Sqe::read_fixed(fd, self.frame_ptr(frame), PAGE_SIZE as u32, offset, buffer, frame as u64)
        } else {
            Sqe::read(fd, self.frame_ptr(frame), PAGE_SIZE as u32, offset, frame as u64)
        };
        self.reads_inflight += 1;
        match self.push(&sqe) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.reads_inflight -= 1;
                Err(error)
            }
        }
    }

    fn settle(&mut self, frame: usize) -> Result<(), Error> {
        if self.state[frame] & LOADING == 0 {
            return Ok(());
        }
        let began = sys::time::monotonic_nanos();
        while self.state[frame] & LOADING != 0 {
            self.drain(1)?;
        }
        self.stats.settle_nanos += sys::time::monotonic_nanos() - began;
        Ok(())
    }

    fn valid_frame(&self, page: u64) -> Option<usize> {
        match self.lookup(page) {
            Some(frame) if self.state[frame] & VALID != 0 => Some(frame),
            _ => None,
        }
    }

    pub fn read_run(&mut self, first: u64, count: usize, out: &mut [u8]) -> Result<bool, Error> {
        let mut index = 0usize;
        while index < count {
            let page = first + index as u64;
            if let Some(frame) = self.valid_frame(page) {
                out[index * PAGE_SIZE..(index + 1) * PAGE_SIZE].copy_from_slice(self.page(frame));
                index += 1;
                continue;
            }
            let fd = self.source(page);
            let mut end = index + 1;
            while end < count && self.valid_frame(first + end as u64).is_none() && self.source(first + end as u64) == fd {
                end += 1;
            }
            let span = &mut out[index * PAGE_SIZE..end * PAGE_SIZE];
            let mut filled = 0usize;
            while filled < span.len() {
                let got = io(sys::file::pread(fd, &mut span[filled..], page * PAGE_SIZE as u64 + filled as u64))?;
                if got == 0 {
                    span[filled..].fill(0);
                    break;
                }
                filled += got;
            }
            let mut at = index;
            while at < end {
                if !page::verify(&out[at * PAGE_SIZE..(at + 1) * PAGE_SIZE], first + at as u64) {
                    return Ok(false);
                }
                at += 1;
            }
            index = end;
        }
        Ok(true)
    }

    pub fn peek(&mut self, page: u64) -> Option<usize> {
        match self.lookup(page) {
            Some(frame) => {
                if self.state[frame] & VALID == 0 {
                    return None;
                }
                self.state[frame] |= REFERENCED;
                Some(frame)
            }
            None => None,
        }
    }

    pub fn fetch(&mut self, page: u64) -> Result<usize, Error> {
        if let Some(frame) = self.lookup(page) {
            if self.state[frame] & LOADING != 0 {
                self.stats.page_waits += 1;
                self.settle(frame)?;
            } else if self.state[frame] & VALID != 0 {
                self.stats.page_hits += 1;
            }
            if self.state[frame] & VALID != 0 {
                self.state[frame] |= REFERENCED;
                return Ok(frame);
            }
            self.drop_frame(frame);
        }
        self.stats.page_misses += 1;
        let frame = self.start(page)?;
        self.settle(frame)?;
        if self.state[frame] & VALID == 0 {
            self.drop_frame(frame);
            return Err(Error::Corrupt(CORRUPT_PAGE));
        }
        Ok(frame)
    }

    pub fn loading(&self, page: u64) -> bool {
        match self.lookup(page) {
            Some(frame) => self.state[frame] & LOADING != 0,
            None => false,
        }
    }

    pub fn prefetch(&mut self, page: u64) -> Result<(), Error> {
        if let Some(frame) = self.lookup(page) {
            if self.state[frame] & FAILED == 0 {
                return Ok(());
            }
            self.drop_frame(frame);
        }
        self.stats.page_prefetches += 1;
        self.start(page)?;
        Ok(())
    }

    pub fn create(&mut self, page: u64) -> Result<usize, Error> {
        let frame = match self.lookup(page) {
            Some(frame) => {
                self.settle(frame)?;
                frame
            }
            None => {
                let frame = self.acquire()?;
                self.page_of[frame] = page;
                self.state[frame] = 0;
                self.table_insert(page, frame);
                frame
            }
        };
        self.keep(frame);
        let sticky = self.state[frame] & STICKY;
        if self.state[frame] & DIRTY == 0 {
            self.dirty += 1;
        }
        self.touched[frame] = self.epoch;
        self.state[frame] = VALID | DIRTY | REFERENCED | sticky;
        self.raw_mut(frame).fill(0);
        Ok(frame)
    }

    pub fn discard(&mut self, page: u64) -> Result<(), Error> {
        if let Some(frame) = self.lookup(page) {
            self.settle(frame)?;
            self.drop_frame(frame);
        }
        Ok(())
    }

    pub fn discard_range(&mut self, base: u64, count: u64) -> Result<(), Error> {
        if count <= self.frames as u64 {
            let mut page = base;
            while page < base + count {
                self.discard(page)?;
                page += 1;
            }
        } else {
            let mut frame = 0usize;
            while frame < self.frames {
                let page = self.page_of[frame];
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
            self.state[frame] |= STICKY;
        } else {
            self.state[frame] &= !STICKY;
        }
        Ok(())
    }

    pub fn collect_dirty(&self, out: &mut Vec<u32>) {
        const EVERY: u64 = 0x0101_0101_0101_0101 * DIRTY as u64;
        let mut pairs: Vec<(u64, u32)> = Vec::with_capacity(self.dirty);
        let mut frame = 0usize;
        while frame < self.frames {
            if frame + 8 <= self.frames && get_u64(self.state.as_slice(), frame) & EVERY == 0 {
                frame += 8;
                continue;
            }
            let end = if frame + 8 < self.frames { frame + 8 } else { self.frames };
            while frame < end {
                if self.state[frame] & DIRTY != 0 {
                    pairs.push((self.page_of[frame], frame as u32));
                }
                frame += 1;
            }
        }
        for pair in by_page(pairs).iter() {
            out.push(pair.1);
        }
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

    pub fn write_frames(&mut self, fd: i32, frames: &[u32], sequential_at: Option<u64>) -> Result<(), Error> {
        let mut index = 0usize;
        while index < frames.len() {
            let frame = frames[index] as usize;
            let offset = match sequential_at {
                Some(base) => base + (index * PAGE_SIZE) as u64,
                None => self.page_of[frame] * PAGE_SIZE as u64,
            };
            if fd == self.fd && sequential_at.is_none() {
                let page = self.page_of[frame];
                self.cover(page, 1);
            }
            let user_data = TAG_WRITE << TAG_SHIFT | frame as u64;
            let sqe = if self.fixed {
                let buffer = (frame * PAGE_SIZE / FIXED_CHUNK) as u16;
                Sqe::write_fixed(fd, self.frame_ptr(frame) as *const u8, PAGE_SIZE as u32, offset, buffer, user_data)
            } else {
                Sqe::write(fd, self.frame_ptr(frame) as *const u8, PAGE_SIZE as u32, offset, user_data)
            };
            self.writes_inflight += 1;
            if let Err(error) = self.push(&sqe) {
                self.writes_inflight -= 1;
                return Err(error);
            }
            self.stats.page_writes += 1;
            index += 1;
        }
        self.finish_writes()
    }

    pub fn sync_file(&mut self, fd: i32) -> Result<(), Error> {
        let sqe = Sqe::fsync(fd, IORING_FSYNC_DATASYNC, TAG_SYNC << TAG_SHIFT);
        self.writes_inflight += 1;
        if let Err(error) = self.push(&sqe) {
            self.writes_inflight -= 1;
            return Err(error);
        }
        self.finish_writes()
    }

    pub fn clean(&mut self, frames: &[u32]) {
        let mut index = 0usize;
        while index < frames.len() {
            let frame = frames[index] as usize;
            if self.state[frame] & DIRTY != 0 {
                self.state[frame] &= !DIRTY;
                self.dirty -= 1;
            }
            index += 1;
        }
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
