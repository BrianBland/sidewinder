use crate::alloc::Allocator;
use crate::codec::PAGE_SIZE;
use crate::io::{CORRUPT_SEGMENT, Error, copy_bytes};
use crate::page;
use crate::pool::{Index, Pool};
use crate::view::beyond;

use ::bucket::size as sizes;

pub use ::record::segment::{
    LARGEST, Layout, Segment, bucket_of, depth, first_head, fitting, fraction, full_key, grow, head, head_key, order, pages, skip,
};

pub enum Placed {
    Done { frame: usize, grown: i64 },
    Absent,
    Away(u64),
    Crowded,
}

pub(crate) fn edit(index: &Index, segment: &Segment, key: &[u8; 32], value: Option<&[u8]>, lsn: u64) -> Result<Placed, Error> {
    index.check_fault()?;
    let (mut id, size) = segment.home(key).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    let skipped = skip(size);
    let suffix = key.get(skipped..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    let mut first = true;
    loop {
        let Some(frame) = index.settled(id) else {
            index.check_fault()?;
            return Ok(Placed::Away(id));
        };
        let bytes = unsafe { index.own(frame) };
        if page::kind(bytes) != segment.kind || page::skip(bytes) != skipped {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        if beyond(bytes, suffix) {
            id = page::next(bytes);
            first = false;
            continue;
        }
        let (found, at) = page::search_near(bytes, suffix, fraction(size, head(key)));
        let removed = if found { page::entry_bytes(bytes, at) as i64 } else { 0 };
        let grown = match value {
            None if !found => return Ok(Placed::Absent),
            None if page::count(bytes) == 1 && (!first || page::next(bytes) != 0) => return Ok(Placed::Crowded),
            None => {
                page::remove(bytes, at);
                -removed
            }
            Some(value) => {
                let done = if found { page::replace(bytes, at, value) } else { page::insert(bytes, at, suffix, value) };
                if !done {
                    return Ok(Placed::Crowded);
                }
                (suffix.len() + 4 + value.len()) as i64 - removed
            }
        };
        page::set_lsn(bytes, lsn);
        return Ok(Placed::Done { frame, grown });
    }
}

fn prepare(pool: &Pool, kind: u8, skip: usize, frame: usize) -> Result<(), Error> {
    let bytes = pool.page(frame);
    if page::kind(bytes) != kind || page::skip(bytes) != skip {
        return Err(Error::Corrupt(CORRUPT_SEGMENT));
    }
    Ok(())
}

fn locate(pool: &mut Pool, segment: &Segment, key: &[u8; 32]) -> Result<(usize, u64, u64, usize), Error> {
    let (mut id, size) = segment.home(key).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    let skip = sizes::skip(size);
    let suffix = key.get(skip..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    let mut previous = 0u64;
    loop {
        let frame = pool.fetch(id)?;
        prepare(pool, segment.kind, skip, frame)?;
        let bytes = pool.page(frame);
        if beyond(bytes, suffix) {
            previous = id;
            id = page::next(bytes);
            continue;
        }
        return Ok((frame, id, previous, skip));
    }
}

fn stash(staged: &mut Vec<u8>, offsets: &mut Vec<u32>, suffix: &[u8], value: &[u8]) {
    offsets.push(staged.len() as u32);
    staged.extend_from_slice(suffix);
    let len = (value.len() as u16).to_le_bytes();
    staged.extend_from_slice(len.as_slice());
    staged.extend_from_slice(value);
}

pub struct Spill {
    staged: Vec<u8>,
    offsets: Vec<u32>,
}

impl Spill {
    pub fn new() -> Spill {
        Spill { staged: Vec::new(), offsets: Vec::new() }
    }
}

fn spill(
    pool: &mut Pool,
    allocator: &mut Allocator,
    spill: &mut Spill,
    kind: u8,
    skip: usize,
    frame: usize,
    id: u64,
    suffix: &[u8],
    value: &[u8],
    replaced: Option<usize>,
    at: usize,
    lsn: u64,
) -> Result<(), Error> {
    spill.staged.clear();
    spill.offsets.clear();
    let key_len = suffix.len();
    let tail;
    {
        let bytes = pool.page(frame);
        tail = page::next(bytes);
        let count = page::count(bytes);
        let mut index = 0usize;
        while index < count {
            if index == at {
                stash(&mut spill.staged, &mut spill.offsets, suffix, value);
            }
            if replaced != Some(index) {
                stash(&mut spill.staged, &mut spill.offsets, page::key_at(bytes, index), page::value_at(bytes, index));
            }
            index += 1;
        }
        if at == count {
            stash(&mut spill.staged, &mut spill.offsets, suffix, value);
        }
    }
    let entries = spill.offsets.len();
    let total = spill.staged.len() + 2 * entries;
    let parts = if total <= page::CAPACITY * 3 / 2 { 2 } else { 3 };
    let target = (total + parts - 1) / parts;
    let mut current = frame;
    page::init(pool.page_mut(current), kind, skip, id);
    page::set_lsn(pool.raw_mut(current), lsn);
    let mut filled = 0usize;
    for (index, start) in spill.offsets.iter().enumerate() {
        let start = *start as usize;
        let end = spill.offsets.get(index + 1).map_or(spill.staged.len(), |next| *next as usize);
        let size = end.checked_sub(start).ok_or(Error::Corrupt(CORRUPT_SEGMENT))? + 2;
        if filled > 0 && filled + size > target {
            let fresh = allocator.alloc(0).ok_or(Error::Full)?;
            pool.stats.overflow_pages += 1;
            page::set_next(pool.raw_mut(current), fresh);
            current = pool.create(fresh)?;
            page::init(pool.raw_mut(current), kind, skip, fresh);
            page::set_lsn(pool.raw_mut(current), lsn);
            filled = 0;
        }
        let entry = spill.staged.get(start..end).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let key_part = entry.get(0..key_len).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let value_part = entry.get(key_len + 2..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let bytes = pool.raw_mut(current);
        let position = page::count(bytes);
        if !page::insert(bytes, position, key_part, value_part) {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        filled += size;
    }
    page::set_next(pool.raw_mut(current), tail);
    pool.stats.spills += 1;
    Ok(())
}

pub fn split(
    pool: &mut Pool,
    allocator: &mut Allocator,
    scratch: &mut Spill,
    segment: &Segment,
    key: &[u8; 32],
    value: &[u8],
    lsn: u64,
) -> Result<i64, Error> {
    if 32 - segment.skip().min(sizes::skip(segment.from_size)) + value.len() + 4 > page::CAPACITY {
        return Err(Error::TooLarge);
    }
    let (frame, id, _, skip) = locate(pool, segment, key)?;
    let suffix = key.get(skip..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    let (found, at) = page::search(pool.page(frame), suffix);
    let removed = if found { page::entry_bytes(pool.page(frame), at) } else { 0 };
    spill(pool, allocator, scratch, segment.kind, skip, frame, id, suffix, value, found.then_some(at), at, lsn)?;
    Ok((suffix.len() + 4 + value.len()) as i64 - removed as i64)
}

pub fn unlink(
    pool: &mut Pool,
    allocator: &mut Allocator,
    segment: &Segment,
    key: &[u8; 32],
    lsn: u64,
) -> Result<i64, Error> {
    let (frame, id, previous, skip) = locate(pool, segment, key)?;
    let suffix = key.get(skip..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    let (found, index) = page::search(pool.page(frame), suffix);
    if !found {
        return Ok(0);
    }
    let removed = page::entry_bytes(pool.page(frame), index);
    let bytes = pool.page_mut(frame);
    page::remove(bytes, index);
    page::set_lsn(bytes, lsn);
    let next = page::next(bytes);
    if page::count(bytes) == 0 && previous != 0 {
        let before = pool.fetch(previous)?;
        let bytes = pool.page_mut(before);
        page::set_next(bytes, next);
        page::set_lsn(bytes, lsn);
        pool.discard(id)?;
        allocator.free(id, 0).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    } else if page::count(bytes) == 0 && next != 0 {
        let after = pool.fetch(next)?;
        let mut copy = [0u8; PAGE_SIZE];
        copy_bytes(copy.as_mut_slice(), pool.page(after)).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let bytes = pool.page_mut(frame);
        copy_bytes(bytes, copy.as_slice()).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        page::set_id(bytes, id);
        page::set_lsn(bytes, lsn);
        pool.discard(next)?;
        allocator.free(next, 0).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    }
    Ok(-(removed as i64))
}

pub struct Sweep {
    staged: Vec<u8>,
    offsets: Vec<u32>,
    chain: Vec<u64>,
}

impl Sweep {
    pub fn new() -> Sweep {
        Sweep { staged: Vec::new(), offsets: Vec::new(), chain: Vec::new() }
    }
}

pub fn advance(pool: &mut Pool, allocator: &mut Allocator, sweep: &mut Sweep, segment: &mut Segment, lsn: u64) -> Result<i64, Error> {
    if segment.front == 0 {
        return Ok(0);
    }
    let target = segment.front - 1;
    let old = segment.older();
    let (old_skip, new_skip) = (old.skip(), segment.skip());
    let (low, high) = (sizes::first(segment.size, target), sizes::last(segment.size, target));
    let (first, last) = (sizes::bucket(old.size, low), sizes::bucket(old.size, high));
    sweep.staged.clear();
    sweep.offsets.clear();
    let moving = segment.from_base != segment.base;
    let mut entries = 0i64;
    let mut bucket = first;
    while bucket <= last {
        sweep.chain.clear();
        let mut id = old.base + bucket;
        loop {
            let frame = pool.fetch(id)?;
            prepare(pool, old.kind, old_skip, frame)?;
            let bytes = pool.page(frame);
            let count = page::count(bytes);
            let mut index = 0usize;
            while index < count {
                let key = full_key(old.size, bucket, page::key_at(bytes, index)).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
                let at = head(&key);
                if at >= low && at <= high {
                    let suffix = key.get(new_skip..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
                    stash(&mut sweep.staged, &mut sweep.offsets, suffix, page::value_at(bytes, index));
                    entries += 1;
                }
                index += 1;
            }
            id = page::next(bytes);
            if id == 0 {
                break;
            }
            sweep.chain.push(id);
        }
        if sizes::first(old.size, bucket) >= low {
            for id in sweep.chain.iter() {
                pool.discard(*id)?;
                allocator.free(*id, 0).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
            }
            pool.discard(old.base + bucket)?;
        }
        bucket += 1;
    }
    let key_len = 32 - new_skip;
    let mut current = pool.create(segment.base + target)?;
    page::init(pool.raw_mut(current), segment.kind, new_skip, segment.base + target);
    page::set_lsn(pool.raw_mut(current), lsn);
    for (index, start) in sweep.offsets.iter().enumerate() {
        let start = *start as usize;
        let end = sweep.offsets.get(index + 1).map_or(sweep.staged.len(), |next| *next as usize);
        let entry = sweep.staged.get(start..end).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let key_part = entry.get(0..key_len).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let value_part = entry.get(key_len + 2..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let bytes = pool.raw_mut(current);
        let position = page::count(bytes);
        if !page::insert(bytes, position, key_part, value_part) {
            let fresh = allocator.alloc(0).ok_or(Error::Full)?;
            page::set_next(bytes, fresh);
            pool.stats.overflow_pages += 1;
            current = pool.create(fresh)?;
            let bytes = pool.raw_mut(current);
            page::init(bytes, segment.kind, new_skip, fresh);
            page::set_lsn(bytes, lsn);
            if !page::insert(bytes, 0, key_part, value_part) {
                return Err(Error::Corrupt(CORRUPT_SEGMENT));
            }
        }
    }
    segment.front = target;
    pool.stats.front_steps += 1;
    if target > 0 {
        return Ok(entries * (new_skip as i64 - old_skip as i64));
    }
    if moving {
        pool.discard_range(old.base, old.buckets())?;
        allocator.free(segment.from_base, segment.from_room).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    }
    segment.from_base = 0;
    segment.from_size = 0;
    segment.from_room = 0;
    Ok(entries * (new_skip as i64 - old_skip as i64))
}

pub struct ExtentBuilder {
    segment: Segment,
    lsn: u64,
    opened: u64,
    frame: usize,
    pub entry_bytes: u64,
}

impl ExtentBuilder {
    pub fn begin(allocator: &mut Allocator, kind: u8, size: u8, room: u8, lsn: u64) -> Result<ExtentBuilder, Error> {
        Ok(ExtentBuilder { segment: Segment::within(allocator.alloc(room).ok_or(Error::Full)?, size, room, kind), lsn, opened: 0, frame: 0, entry_bytes: 0 })
    }

    fn open(&mut self, pool: &mut Pool, id: u64) -> Result<(), Error> {
        self.frame = pool.create(id)?;
        let bytes = pool.raw_mut(self.frame);
        page::init(bytes, self.segment.kind, self.segment.skip(), id);
        page::set_lsn(bytes, self.lsn);
        Ok(())
    }

    pub fn push(&mut self, pool: &mut Pool, allocator: &mut Allocator, key: &[u8; 32], value: &[u8]) -> Result<(), Error> {
        let bucket = self.segment.bucket(key);
        if bucket + 1 < self.opened {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        while self.opened <= bucket {
            self.open(pool, self.segment.base + self.opened)?;
            self.opened += 1;
        }
        let suffix = key.get(self.segment.skip()..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        self.entry_bytes += (suffix.len() + 4 + value.len()) as u64;
        let bytes = pool.raw_mut(self.frame);
        let position = page::count(bytes);
        if page::insert(bytes, position, suffix, value) {
            return Ok(());
        }
        let fresh = allocator.alloc(0).ok_or(Error::Full)?;
        page::set_next(bytes, fresh);
        pool.stats.overflow_pages += 1;
        self.open(pool, fresh)?;
        if !page::insert(pool.raw_mut(self.frame), 0, suffix, value) {
            return Err(Error::TooLarge);
        }
        Ok(())
    }

    pub fn finish(mut self, pool: &mut Pool) -> Result<Segment, Error> {
        while self.opened < self.segment.buckets() {
            self.open(pool, self.segment.base + self.opened)?;
            self.opened += 1;
        }
        Ok(self.segment)
    }
}
