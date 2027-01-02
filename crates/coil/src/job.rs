use crate::code::IndexUpdate;
use crate::codec::PAGE_SIZE;
use crate::io::{CORRUPT_META, Error, File, READ, io, locked, write_all};
use crate::lull::Lull;
use crate::map::{FILL_UNIT, Layout, Mark, PAGE_NUMBERS, Pairs, Shared, encode_record, fold_due, generation_file, table_file, write_table};
use crate::page;
use crate::pool::Frozen;
use crate::roster::Roster;
use crate::snapshot::{CheckpointEvent, CheckpointHook, CheckpointState};
use crate::wal;
use ::record::manifest::{self, Shape};
use pagemap::number::own_slot;
use pagemap::record::Head;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use sys::numbers::{EIO, ENOSPC};
use uring::{Ring, Sqe};

pub const FAULT_NONE: u8 = 0;
pub const FAULT_PAGES: u8 = 1;
pub const FAULT_UNSYNCED: u8 = 2;
pub const FAULT_RECORD: u8 = 3;
pub const FAULT_STALE: u8 = 4;
pub const FAULT_COMMITTED: u8 = 5;
pub const FAULT_TABLE: u8 = 6;
pub const FAULT_FOLDED: u8 = 7;
pub const FAULTS: u8 = 7;

const WRITER_RING: u32 = 256;
const MOST_TOGETHER: usize = 256;
const STEPS: usize = 32;
const BATCH: usize = 1024;
const SHALLOW: usize = 4;
const NAP_NANOS: u64 = 500_000;

pub struct Job {
    pub shared: Arc<Shared>,
    pub prefix: Vec<u8>,
    pub store: u64,
    pub mark: Mark,
    pub lsn: u64,
    pub fold_bytes: u64,
    pub spare_bytes: u64,
    pub frozen: Arc<Frozen>,
    pub drops: Vec<u32>,
    pub before: Roster,
    pub roster: Roster,
    pub meta: Vec<u8>,
    pub fault: u8,
    pub wal_seq: u64,
    pub wal_first: u64,
    pub wal_tail: wal::Tail,
    pub code: i32,
    pub index: Option<IndexUpdate>,
    pub spread_nanos: u64,
    pub lull: Arc<Lull>,
    pub hurry: Arc<AtomicBool>,
    pub hook: Option<CheckpointHook>,
    pub state: Option<CheckpointState>,
}

#[derive(Clone, Copy)]
pub struct Tally {
    pub syncs: u64,
    pub reused: u64,
    pub appended: u64,
    pub folds: u64,
}

#[derive(Clone, Copy, Default)]
struct Seal {
    sum: u64,
    fill: u8,
}

pub struct Written {
    pub index: Option<IndexUpdate>,
    pub indexed: Result<(), Error>,
    pub result: Result<(), Error>,
    pub nanos: u64,
    pub mark: Mark,
    pub tally: Tally,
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
        if self.hurried() { most } else { SHALLOW.min(most) }
    }

    fn due(&self, pages: usize, total: usize) -> u64 {
        if self.hurried() { 0 } else { (self.spread_nanos as u128 * pages as u128 / total as u128) as u64 }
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

    fn write_pages(&self, ring: &mut Ring, set: &[(u64, u32)], slots: &[u32], count: usize, seals: &mut [Seal]) -> Result<(), Error> {
        self.shared.check_fault()?;
        let mut order: Vec<(u32, usize)> = slots.iter().copied().zip(0..count).collect();
        order.sort_unstable();
        let room = io(sysraw::Mapping::anonymous(BATCH * PAGE_SIZE, 0))?;
        let began = sys::time::monotonic_nanos();
        let mut done = 0usize;
        while done < count {
            let most = if self.hurried() { BATCH } else { (count / STEPS).clamp(1, BATCH) };
            let batch = order.get(done..count.min(done + most)).ok_or(Error::Corrupt(CORRUPT_META))?;
            for (at, &(_, index)) in batch.iter().enumerate() {
                let frozen_at = set.get(index).ok_or(Error::Corrupt(CORRUPT_META))?.1 as usize;
                let bytes = unsafe { std::slice::from_raw_parts_mut(room.as_ptr().add(at * PAGE_SIZE), PAGE_SIZE) };
                self.frozen.copy(frozen_at, bytes)?;
                page::seal(bytes);
                let fill = page::used_bytes(bytes).div_ceil(FILL_UNIT) as u8;
                *seals.get_mut(index).ok_or(Error::Corrupt(CORRUPT_META))? = Seal { sum: page::stored_checksum(bytes), fill };
            }
            self.write_batch(ring, &room, batch)?;
            done += batch.len();
            self.rest(done, count, began);
        }
        Ok(())
    }

    fn write_batch(&self, ring: &mut Ring, room: &sysraw::Mapping, batch: &[(u32, usize)]) -> Result<(), Error> {
        let (mut issued, mut inflight, mut whole) = (0usize, 0usize, true);
        while issued < batch.len() || inflight > 0 {
            if inflight == 0 {
                self.lull.wait(&self.hurry);
            }
            while inflight < self.depth(ring) && (inflight == 0 || self.lull.open(&self.hurry)) {
                let rest = batch.get(issued..).unwrap_or_default();
                let Some(&(first, _)) = rest.first() else { break };
                let pages = rest.iter().zip(first..).take(MOST_TOGETHER).take_while(|((slot, _), next)| slot == next).count();
                let from = unsafe { room.as_ptr().add(issued * PAGE_SIZE) };
                let length = (pages * PAGE_SIZE) as u32;
                if !unsafe { ring.push(&Sqe::write(self.shared.pages, from, length, first as u64 * PAGE_SIZE as u64, length as u64)) } {
                    return Err(Error::Io(EIO));
                }
                issued += pages;
                inflight += 1;
            }
            io(ring.submit_and_wait(1))?;
            while let Some(cqe) = ring.pop() {
                whole &= cqe.result as i64 == cqe.user_data as i64;
                inflight -= 1;
            }
        }
        if whole { Ok(()) } else { Err(Error::Io(EIO)) }
    }

    fn fold(&mut self, tally: &mut Tally) -> Result<(), Error> {
        let next = self.mark.epoch + 1;
        File::made(self.prefix.as_slice(), generation_file(next))?.cut(0)?;
        let table = File::made(self.prefix.as_slice(), table_file(next))?;
        let mark = Mark { epoch: next, end: 0, records: 0, ..self.mark };
        let bytes = write_table(&table, &Layout { live: &self.shared.live, roster: &self.before }, self.store, &mark, 0)?;
        if self.fault == FAULT_TABLE {
            write_all(table.0, &[0u8; 64], 0)?;
            return Err(Error::Injected);
        }
        tally.syncs += 4;
        tally.folds += 1;
        self.mark = Mark { table_bytes: bytes, ..mark };
        Ok(())
    }

    fn run(&mut self, tally: &mut Tally) -> Result<(), Error> {
        self.shared.check_fault()?;
        self.settle(self.code, tally)?;
        self.wal_tail.wait()?;
        if let Some(fd) = wal::open_segment(self.prefix.as_slice(), self.wal_seq, READ)? {
            self.settle(fd.0, tally)?;
        }
        let fault = self.fault;
        let forced = fault == FAULT_TABLE || fault == FAULT_FOLDED;
        if forced && self.mark.records < 2 {
            return Err(Error::Injected);
        }
        if forced || fold_due(self.mark.end, self.mark.table_bytes, self.fold_bytes, self.mark.records) {
            self.fold(tally)?;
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
        {
            let mut space = locked(self.shared.space.lock());
            let floor = space.floor;
            let placed = match pagemap::place::assign(&mut space.free, pages.as_slice(), old.as_slice(), beside.as_slice(), floor, &mut slots) {
                Some(placed) => placed,
                None => return Err(Error::TooLarge),
            };
            space.floor = (floor - floor / 8).max(2 * count as u64);
            tally.reused += placed.reused;
            tally.appended += placed.appended;
            total = space.free.slots();
        }
        let drops: Vec<(u32, u32)> = self.drops.iter().map(|page| (*page, 0)).collect();
        let groups = self.roster.changed_since(&self.before).ok_or(Error::Corrupt(CORRUPT_META))?;
        let room = io(sysraw::file::free_bytes(self.shared.pages))?;
        let most = (pagemap::record::HEAD + count * pagemap::record::PAIR + drops.len() * pagemap::record::DROP + self.meta.len() + groups.len() + count) as u64;
        if room < (tally.appended * PAGE_SIZE as u64 + most).saturating_add(self.spare_bytes) {
            return Err(Error::Io(ENOSPC));
        }
        let mut ring = io(Ring::new(WRITER_RING))?;
        let _ = ring.most_workers(1, 0);
        let written = if fault == FAULT_PAGES { count / 2 } else { count };
        let mut seals = vec![Seal::default(); count];
        self.write_pages(&mut ring, set.as_slice(), slots.as_slice(), written, seals.as_mut_slice())?;
        if fault == FAULT_PAGES || fault == FAULT_UNSYNCED {
            return Err(Error::Injected);
        }
        if pages.len() != count || slots.len() != count || seals.len() != count || set.len() != count {
            return Err(Error::Corrupt(CORRUPT_META));
        }
        self.shared.check_fault()?;
        let mut pairs: Vec<(u32, u32, u64)> = Vec::with_capacity(count);
        for ((&page, &slot), seal) in pages.iter().zip(slots.iter()).zip(seals.iter()) {
            pairs.push((page, slot, seal.sum));
        }
        let fills: Vec<u8> = seals.iter().map(|seal| seal.fill).collect();
        manifest::attach(&mut self.meta, &Shape { groups: groups.as_slice(), fills: fills.as_slice() }).ok_or(Error::Corrupt(CORRUPT_META))?;
        let seq = self.mark.seq + 1;
        let mut head = Head { store: self.store, epoch: self.mark.epoch, seq, lsn: self.lsn, pairs: 0, runs: 0, drops: 0, flags: 0, meta_len: 0, slots: total, body_len: 0, body_sum: 0 };
        let record = encode_record(&mut head, pairs.as_slice(), drops.as_slice(), self.meta.as_slice());
        if count > 0 {
            self.settle(self.shared.pages, tally)?;
        }
        let generation = File::made(self.prefix.as_slice(), generation_file(self.mark.epoch))?;
        let length = if fault == FAULT_RECORD { (pagemap::record::HEAD + head.body_len as usize) / 2 } else { record.len() };
        write_all(generation.0, record.get(0..length).ok_or(Error::Corrupt(CORRUPT_META))?, self.mark.end)?;
        self.settle(generation.0, tally)?;
        if fault == FAULT_RECORD {
            return Err(Error::Injected);
        }
        if fault == FAULT_STALE {
            if let Some(&first_slot) = slots.first() {
                let junk = io(sysraw::Mapping::anonymous(PAGE_SIZE, 0))?;
                let bytes = unsafe { std::slice::from_raw_parts_mut(junk.as_ptr(), PAGE_SIZE) };
                bytes.fill(0xa5);
                write_all(self.shared.pages, bytes, first_slot as u64 * PAGE_SIZE as u64)?;
                io(sys::file::fsync(self.shared.pages))?;
            }
            return Err(Error::Injected);
        }
        if fault == FAULT_COMMITTED {
            return Err(Error::Injected);
        }
        self.mark = Mark { seq, lsn: self.lsn, end: self.mark.end + record.len() as u64, records: self.mark.records + 1, sum: head.body_sum, ..self.mark };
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
            let mut space = locked(self.shared.space.lock());
            let leaving = std::mem::take(&mut space.quarantine);
            for word in leaving.iter() {
                sound &= space.free.release(own_slot(*word));
            }
            for page in self.drops.iter() {
                let slot = own_slot(self.shared.live.load(*page as u64));
                sound &= slot == 0 || space.free.release(slot);
                self.shared.live.store(*page as u64, 0);
            }
            space.quarantine = gone;
        }
        self.shared.check_fault()?;
        self.shared.publish(Arc::new(Pairs { seq, lsn: self.lsn, entries }));
        for ((&(id, _), &slot), &fill) in set.iter().zip(slots.iter()).zip(fills.iter()) {
            self.shared.live.store(id, slot);
            self.shared.live.set_fill(id, fill);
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
    let mut tally = Tally { syncs: 0, reused: 0, appended: 0, folds: 0 };
    let result = job.run(&mut tally);
    job.frozen.close();
    let mut stale = job.wal_first;
    while result.is_ok() && stale > 1 && wal::remove_segment(job.prefix.as_slice(), stale - 1) {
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
        mark: job.mark,
        tally,
    }
}
