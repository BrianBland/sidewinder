use crate::code::IndexUpdate;
use crate::codec::PAGE_SIZE;
use crate::io::{CORRUPT_META, Error, io, write_all};
use crate::lull::Lull;
use crate::map::{Closing, FOLD_NO_FIXES, FOLD_NO_HEAD, FOLD_WHOLE, Pairs, Run, Shared, encode_record, fixes_for, fold_due, generation_file, lock, open_plain, table_file, write_table, PAGE_NUMBERS};
use crate::page;
use crate::pool::Frozen;
use crate::snapshot::{CheckpointEvent, CheckpointHook, CheckpointState};
use crate::wal;
use pagemap::number::own_slot;
use pagemap::record::Head;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use sys::numbers::EIO;
use uring::layout::IORING_FSYNC_DATASYNC;
use uring::{Config as RingConfig, IoVec, Ring, Sqe, iovec};

pub const FAULT_NONE: u8 = 0;
pub const FAULT_PAGES: u8 = 1;
pub const FAULT_UNSYNCED: u8 = 2;
pub const FAULT_RECORD: u8 = 3;
pub const FAULT_STALE: u8 = 4;
pub const FAULT_COMMITTED: u8 = 5;
pub const FAULT_TABLE: u8 = 6;
pub const FAULT_FIXES: u8 = 7;
pub const FAULT_FOLDED: u8 = 8;
pub const FAULTS: u8 = 8;

const WRITER_RING: u32 = 256;
const MOST_TOGETHER: usize = 256;
const STEPS: usize = 32;
const APART: usize = 4;
const SHALLOW: usize = 4;
const NAP_NANOS: u64 = 500_000;

#[derive(Clone, Copy)]
pub struct Pace {
    pub bytes_per_second: u64,
    pub depth: usize,
}

pub const UNPACED: Pace = Pace { bytes_per_second: 0, depth: 0 };

pub struct Job {
    pub shared: Arc<Shared>,
    pub prefix: Vec<u8>,
    pub store: u64,
    pub epoch: u64,
    pub seq: u64,
    pub lsn: u64,
    pub durable_lsn: u64,
    pub end: u64,
    pub records: u64,
    pub table_bytes: u64,
    pub fold_bytes: u64,
    pub spare_bytes: u64,
    pub frozen: Arc<Frozen>,
    pub runs: Vec<Run>,
    pub drops: Vec<(u64, u8)>,
    pub meta: Vec<u8>,
    pub fault: u8,
    pub settled: bool,
    pub wal_prefix: Vec<u8>,
    pub wal_seq: u64,
    pub wal_first: u64,
    pub wal_tail: Option<wal::Tail>,
    pub code: i32,
    pub index: Option<IndexUpdate>,
    pub pace: Pace,
    pub spread_nanos: u64,
    pub lull: Arc<Lull>,
    pub hurry: Arc<AtomicBool>,
    pub unpaced: Arc<AtomicBool>,
    pub hook: Option<CheckpointHook>,
    pub state: Option<CheckpointState>,
}

#[derive(Clone, Copy)]
pub struct Tally {
    pub syncs: u64,
    pub writes: u64,
    pub bytes: u64,
    pub reused: u64,
    pub appended: u64,
    pub folds: u64,
}

pub struct Written {
    pub index: Option<IndexUpdate>,
    pub indexed: Result<(), Error>,
    pub result: Result<(), Error>,
    pub nanos: u64,
    pub epoch: u64,
    pub end: u64,
    pub records: u64,
    pub table_bytes: u64,
    pub tally: Tally,
}

pub fn ring_sync(ring: &mut Ring, fd: i32) -> Result<(), Error> {
    let sqe = Sqe::fsync(fd, IORING_FSYNC_DATASYNC, 0);
    if !unsafe { ring.push(&sqe) } {
        return Err(Error::Io(EIO));
    }
    io(ring.submit_and_wait(1))?;
    let mut failed = false;
    while let Some(cqe) = ring.pop() {
        if cqe.result != 0 {
            failed = true;
        }
    }
    if failed { Err(Error::Io(EIO)) } else { Ok(()) }
}

impl Job {
    fn hurried(&self) -> bool {
        self.hurry.load(Ordering::Acquire)
    }

    fn settle(&self, fd: i32, tally: &mut Tally) -> Result<(), Error> {
        self.lull.wait(&self.hurry);
        tally.syncs += 1;
        io(sys::file::fsync(fd))
    }

    fn depth(&self, ring: &Ring) -> usize {
        let most = ring.sq_entries() as usize;
        if self.pace.depth > 0 && !self.unpaced.load(Ordering::Acquire) {
            self.pace.depth.min(most)
        } else if self.hurried() {
            most
        } else {
            SHALLOW.min(most)
        }
    }

    fn due(&self, pages: usize, total: usize) -> u64 {
        let mut due = 0u64;
        if self.pace.bytes_per_second > 0 && !self.unpaced.load(Ordering::Acquire) {
            due = (pages as u128 * PAGE_SIZE as u128 * 1_000_000_000 / self.pace.bytes_per_second as u128) as u64;
        }
        if self.spread_nanos > 0 && total > 0 && !self.hurried() {
            due = due.max((self.spread_nanos as u128 * pages as u128 / total as u128) as u64);
        }
        due
    }

    fn rest(&self, done: usize, total: usize, began: u64) {
        loop {
            let due = self.due(done, total);
            let spent = sys::time::monotonic_nanos() - began;
            if spent >= due {
                return;
            }
            std::thread::sleep(std::time::Duration::from_nanos((due - spent).min(NAP_NANOS)));
        }
    }

    fn write_pages(&self, ring: &mut Ring, set: &[(u64, u32)], slots: &[u32], count: usize, sums: &mut [u64], fresh: u64, tally: &mut Tally) -> Result<(), Error> {
        self.shared.check_fault()?;
        if set.len() < count || slots.len() < count || sums.len() < count {
            return Err(Error::Corrupt(CORRUPT_META));
        }
        let mut order: Vec<(u32, u32)> = Vec::with_capacity(count);
        for (index, &slot) in slots.iter().take(count).enumerate() {
            order.push((slot, index as u32));
        }
        order.sort_unstable();
        let mut pieces: Vec<IoVec> = Vec::with_capacity(count);
        while pieces.len() < count {
            pieces.push(iovec(std::ptr::null_mut(), 0));
        }
        let mut rooms: Vec<sysraw::Mapping> = Vec::new();
        let mut spare: Vec<usize> = Vec::new();
        let mut issued = 0usize;
        let mut done = 0usize;
        let mut inflight = 0usize;
        let mut failed = false;
        let began = sys::time::monotonic_nanos();
        while done < count {
            if inflight == 0 {
                self.rest(done, count, began);
                self.lull.wait(&self.hurry);
            }
            let depth = self.depth(ring);
            while issued < count && inflight < depth && ring.sq_space() > 0 && self.lull.open(&self.hurry) {
                if inflight > 0 && self.due(issued, count) > sys::time::monotonic_nanos() - began {
                    break;
                }
                let together = if self.spread_nanos > 0 && !self.hurried() { (count / STEPS).clamp(1, MOST_TOGETHER) } else { MOST_TOGETHER };
                let &(first_slot, _) = order.get(issued).ok_or(Error::Corrupt(CORRUPT_META))?;
                let apart = first_slot as u64 >= fresh;
                if apart && spare.is_empty() {
                    if rooms.len() == APART {
                        break;
                    }
                    rooms.push(io(sysraw::Mapping::anonymous(MOST_TOGETHER * PAGE_SIZE, 0))?);
                    spare.push(rooms.len() - 1);
                }
                let mut end = issued + 1;
                let mut prev = first_slot;
                while end < count && end - issued < together {
                    let &(next_slot, _) = order.get(end).ok_or(Error::Corrupt(CORRUPT_META))?;
                    if next_slot != prev + 1 || next_slot as u64 == fresh {
                        break;
                    }
                    prev = next_slot;
                    end += 1;
                }
                let pages = end - issued;
                let mut held = 0usize;
                let mut vectors = pages;
                if apart {
                    held = spare.pop().ok_or(Error::Io(EIO))? + 1;
                    vectors = 1;
                }
                let mut at = issued;
                while at < end {
                    let index = order.get(at).ok_or(Error::Corrupt(CORRUPT_META))?.1 as usize;
                    let frozen_at = set.get(index).ok_or(Error::Corrupt(CORRUPT_META))?.1 as usize;
                    let mut room = self.frozen.claim(frozen_at)?;
                    if apart {
                        let base = rooms.get(held - 1).ok_or(Error::Io(EIO))?.as_ptr();
                        let copy = unsafe { base.add((at - issued) * PAGE_SIZE) };
                        unsafe { std::ptr::copy_nonoverlapping(room as *const u8, copy, PAGE_SIZE) };
                        self.frozen.done(frozen_at);
                        room = copy;
                    }
                    let bytes = unsafe { std::slice::from_raw_parts_mut(room, PAGE_SIZE) };
                    page::seal(bytes);
                    *sums.get_mut(index).ok_or(Error::Corrupt(CORRUPT_META))? = page::stored_checksum(bytes);
                    *pieces.get_mut(at).ok_or(Error::Corrupt(CORRUPT_META))? = iovec(room, PAGE_SIZE);
                    at += 1;
                }
                if apart {
                    let base = rooms.get(held - 1).ok_or(Error::Io(EIO))?.as_ptr();
                    *pieces.get_mut(issued).ok_or(Error::Corrupt(CORRUPT_META))? = iovec(base, pages * PAGE_SIZE);
                }
                let offset = first_slot as u64 * PAGE_SIZE as u64;
                let token = (issued as u64) << 16 | (held as u64) << 10 | pages as u64;
                let sqe = Sqe::writev(self.shared.pages, unsafe { pieces.as_ptr().add(issued) }, vectors as u32, offset, token);
                if !unsafe { ring.push(&sqe) } {
                    return Err(Error::Io(EIO));
                }
                tally.writes += 1;
                tally.bytes += (pages * PAGE_SIZE) as u64;
                issued = end;
                inflight += 1;
            }
            if inflight == 0 {
                continue;
            }
            io(ring.submit_and_wait(1))?;
            while let Some(cqe) = ring.pop() {
                let first = (cqe.user_data >> 16) as usize;
                let pages = (cqe.user_data & 0x3ff) as usize;
                let held = (cqe.user_data >> 10 & 0x3f) as usize;
                if cqe.result != (pages * PAGE_SIZE) as i32 {
                    failed = true;
                }
                if held > 0 {
                    spare.push(held - 1);
                }
                if held == 0 {
                    let done_slice = order.get(first..first + pages).ok_or(Error::Corrupt(CORRUPT_META))?;
                    for &(_, index) in done_slice {
                        let &(_, frozen_at) = set.get(index as usize).ok_or(Error::Corrupt(CORRUPT_META))?;
                        self.frozen.done(frozen_at as usize);
                    }
                }
                done += pages;
                inflight -= 1;
            }
        }
        self.rest(done, count, began);
        if failed { Err(Error::Io(EIO)) } else { Ok(()) }
    }

    fn fold(&mut self, stop: u8, tally: &mut Tally) -> Result<(), Error> {
        let next = self.epoch + 1;
        match open_plain(self.prefix.as_slice(), generation_file(next), true)? {
            Some(fd) => {
                let fd = Closing(fd);
                io(sys::file::ftruncate(fd.0, 0))?;
                io(sys::file::fsync(fd.0))?;
            }
            None => return Err(Error::Io(EIO)),
        }
        let fd = match open_plain(self.prefix.as_slice(), table_file(next), true)? {
            Some(fd) => Closing(fd),
            None => return Err(Error::Io(EIO)),
        };
        let shared = &self.shared;
        let runs = self.runs.as_slice();
        let fixes = || {
            let mut out = Vec::new();
            fixes_for(runs, &mut out);
            let space = lock(&shared.space);
            fixes_for(space.runs.as_slice(), &mut out);
            out
        };
        let bytes = write_table(fd.0, &shared.live, self.store, next, self.seq - 1, self.durable_lsn, &fixes, 0, stop)?;
        tally.syncs += 4;
        tally.folds += 1;
        self.epoch = next;
        self.end = 0;
        self.records = 0;
        self.table_bytes = bytes;
        Ok(())
    }

    fn run(&mut self, tally: &mut Tally) -> Result<(), Error> {
        self.shared.check_fault()?;
        if !self.settled {
            self.settle(self.code, tally)?;
            if let Some(tail) = &self.wal_tail {
                tail.wait()?;
            }
            if let Some(fd) = wal::open_segment(self.wal_prefix.as_slice(), self.wal_seq)? {
                let synced = self.settle(fd, tally);
                let _ = sys::file::close(fd);
                synced?;
            }
        }
        let fault = self.fault;
        let forced = fault == FAULT_TABLE || fault == FAULT_FIXES || fault == FAULT_FOLDED;
        if forced && self.records < 2 {
            return Err(Error::Injected);
        }
        if forced || fold_due(self.end, self.table_bytes, self.fold_bytes, self.records) {
            let stop = if fault == FAULT_TABLE { FOLD_NO_HEAD } else if fault == FAULT_FIXES { FOLD_NO_FIXES } else { FOLD_WHOLE };
            self.fold(stop, tally)?;
            if fault == FAULT_FOLDED {
                return Err(Error::Injected);
            }
        }
        let set = self.frozen.by_page()?;
        let count = set.len();
        let mut pages: Vec<u32> = Vec::with_capacity(count);
        let mut old: Vec<u32> = Vec::with_capacity(count);
        let mut beside: Vec<u32> = Vec::with_capacity(count);
        for (id, _) in set.iter() {
            if *id >= PAGE_NUMBERS {
                return Err(Error::TooLarge);
            }
            pages.push(*id as u32);
            old.push(self.shared.live.load(*id));
            beside.push(if *id > 0 { self.shared.live.load(*id - 1) } else { 0 });
        }
        let mut slots: Vec<u32> = Vec::with_capacity(count);
        let total;
        let mut fresh = u64::MAX;
        {
            let mut space = lock(&self.shared.space);
            let floor = space.floor;
            let placed = match pagemap::place::assign(&mut space.free, pages.as_slice(), old.as_slice(), beside.as_slice(), floor, &mut slots) {
                Some(placed) => placed,
                None => return Err(Error::TooLarge),
            };
            space.floor = (floor - floor / 8).max(2 * count as u64);
            tally.reused += placed.reused;
            tally.appended += placed.appended;
            if placed.appended > 0 && !self.settled {
                fresh = placed.first_appended;
            }
            total = space.free.slots();
        }
        let mut drops: Vec<(u32, u32)> = Vec::with_capacity(self.drops.len());
        for (base, order) in self.drops.iter() {
            if *base + (1u64 << *order) > PAGE_NUMBERS {
                return Err(Error::Corrupt(CORRUPT_META));
            }
            drops.push((*base as u32, *order as u32));
        }
        let room = io(sysraw::file::free_bytes(self.shared.pages))?;
        let most = (pagemap::record::HEAD + count * pagemap::record::PAIR + self.runs.len() * pagemap::record::RUN + drops.len() * pagemap::record::DROP + self.meta.len()) as u64;
        if room < (tally.appended * PAGE_SIZE as u64 + most).saturating_add(self.spare_bytes) {
            return Err(Error::Full);
        }
        let mut ring = io(Ring::new(RingConfig::new(WRITER_RING)))?;
        if !self.settled {
            let _ = ring.most_workers(1, 0);
        }
        let written = if fault == FAULT_PAGES { count / 2 } else { count };
        let mut sums = vec![0u64; count];
        self.write_pages(&mut ring, set.as_slice(), slots.as_slice(), written, sums.as_mut_slice(), fresh, tally)?;
        if fault == FAULT_PAGES || fault == FAULT_UNSYNCED {
            return Err(Error::Injected);
        }
        if pages.len() != count || slots.len() != count || sums.len() != count || set.len() != count {
            return Err(Error::Corrupt(CORRUPT_META));
        }
        self.shared.check_fault()?;
        let mut pairs: Vec<(u32, u32, u64)> = Vec::with_capacity(count);
        for ((&page, &slot), &sum) in pages.iter().zip(slots.iter()).zip(sums.iter()) {
            pairs.push((page, slot, sum));
        }
        let mut head = Head { store: self.store, epoch: self.epoch, seq: self.seq, lsn: self.lsn, pairs: 0, runs: 0, drops: 0, flags: 0, meta_len: 0, slots: total, body_len: 0, body_sum: 0 };
        let record = encode_record(&mut head, pairs.as_slice(), self.runs.as_slice(), drops.as_slice(), self.meta.as_slice());
        if count > 0 || !self.runs.is_empty() {
            self.lull.wait(&self.hurry);
            ring_sync(&mut ring, self.shared.pages)?;
            tally.syncs += 1;
        }
        let generation = match open_plain(self.prefix.as_slice(), generation_file(self.epoch), true)? {
            Some(fd) => Closing(fd),
            None => return Err(Error::Io(EIO)),
        };
        let length = if fault == FAULT_RECORD { (pagemap::record::HEAD + head.body_len as usize) / 2 } else { record.len() };
        write_all(generation.0, record.get(0..length).ok_or(Error::Corrupt(CORRUPT_META))?, self.end)?;
        self.settle(generation.0, tally)?;
        tally.bytes += length as u64;
        if fault == FAULT_RECORD {
            return Err(Error::Injected);
        }
        if fault == FAULT_STALE {
            if let Some(&first_slot) = slots.first() {
                let junk = io(sysraw::Mapping::anonymous(PAGE_SIZE, 0))?;
                let bytes = unsafe { std::slice::from_raw_parts_mut(junk.as_ptr(), PAGE_SIZE) };
                bytes.fill(0xa5);
                write_all(self.shared.pages, bytes, first_slot as u64 * PAGE_SIZE as u64)?;
                ring_sync(&mut ring, self.shared.pages)?;
            }
            return Err(Error::Injected);
        }
        if fault == FAULT_COMMITTED {
            return Err(Error::Injected);
        }
        self.end += record.len() as u64;
        self.records += 1;
        let mut gone: Vec<u32> = Vec::new();
        let mut entries: Vec<(u32, u32, u32)> = Vec::with_capacity(count);
        for ((&(id, _), &page), &slot) in set.iter().zip(pages.iter()).zip(slots.iter()) {
            let before = self.shared.live.load(id);
            if own_slot(before) != 0 {
                gone.push(before);
            }
            entries.push((page, before, slot));
        }
        let mut sound = true;
        {
            let mut space = lock(&self.shared.space);
            let leaving = std::mem::take(&mut space.quarantine);
            for word in leaving.iter() {
                sound &= space.free.release(own_slot(*word));
            }
            for (base, order) in self.drops.iter() {
                self.shared.live.each_word(*base, 1u64 << *order, |_, word| {
                    let slot = own_slot(word);
                    if slot != 0 {
                        sound &= space.free.release(slot);
                    }
                });
                self.shared.live.clear(*base, 1u64 << *order);
            }
            space.quarantine = gone;
        }
        self.shared.check_fault()?;
        self.shared.publish(Arc::new(Pairs { seq: self.seq, lsn: self.lsn, entries }));
        for (&(id, _), &slot) in set.iter().zip(slots.iter()) {
            self.shared.live.store(id, slot);
        }
        self.shared.check_fault()?;
        if !sound {
            return Err(Error::Corrupt(CORRUPT_META));
        }
        if let (Some(hook), Some(state)) = (&self.hook, self.state.take()) {
            let lsn = state.lsn;
            hook(CheckpointEvent::Starting(Arc::new(state)));
            hook(CheckpointEvent::Finished { lsn });
        }
        Ok(())
    }
}

pub fn write(mut job: Job) -> Written {
    let began = sys::time::monotonic_nanos();
    let mut tally = Tally { syncs: 0, writes: 0, bytes: 0, reused: 0, appended: 0, folds: 0 };
    let result = job.run(&mut tally);
    job.frozen.close();
    let mut stale = job.wal_first;
    while result.is_ok() && stale > 1 && wal::remove_segment(job.wal_prefix.as_slice(), stale - 1) {
        stale -= 1;
    }
    let indexed = match (&result, &mut job.index) {
        (Ok(()), Some(update)) => update.write(),
        _ => Ok(()),
    };
    Written {
        index: job.index,
        indexed,
        result,
        nanos: sys::time::monotonic_nanos() - began,
        epoch: job.epoch,
        end: job.end,
        records: job.records,
        table_bytes: job.table_bytes,
        tally,
    }
}
