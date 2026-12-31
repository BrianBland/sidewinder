use crate::alloc::Allocator;
use crate::approach::near;
use crate::codec::{PAGE_SIZE, compare};
use crate::io::{CORRUPT_SEGMENT, Error, copy_bytes, write_all};
use crate::map::Shared;
use crate::page;
use crate::pool::Pool;

use ::bucket::size as sizes;

pub const READAHEAD: u64 = 32;
pub use ::record::segment::{
    Halves, LARGEST, Layout, Segment, bucket_of, depth, first_head, fitting, fraction, full_key, grow, head, head_key, order, pages, skip,
};

pub enum Probe {
    Found(usize, usize),
    Absent,
    Need(u64),
}

pub struct PutResult {
    pub existed: bool,
    pub added: usize,
    pub removed: usize,
}

fn prepare(pool: &Pool, kind: u8, skip: usize, frame: usize) -> Result<(), Error> {
    let bytes = pool.page(frame);
    if page::kind(bytes) != kind || page::skip(bytes) != skip {
        return Err(Error::Corrupt(CORRUPT_SEGMENT));
    }
    Ok(())
}

fn beyond(bytes: &[u8], suffix: &[u8]) -> bool {
    let count = page::count(bytes);
    page::next(bytes) != 0 && (count == 0 || compare(suffix, page::key_at(bytes, count - 1)) > 0)
}

pub fn probe(pool: &mut Pool, segment: &Segment, key: &[u8; 32]) -> Result<Probe, Error> {
    let (mut id, size) = segment.home(key).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    let skip = sizes::skip(size);
    let suffix = key.get(skip..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    loop {
        let frame = match pool.peek(id) {
            Some(frame) => frame,
            None => return Ok(Probe::Need(id)),
        };
        near(pool.page(frame));
        prepare(pool, segment.kind, skip, frame)?;
        let bytes = pool.page(frame);
        if beyond(bytes, suffix) {
            id = page::next(bytes);
            continue;
        }
        let (found, index) = page::search_near(bytes, suffix, fraction(size, head(key)));
        return Ok(if found { Probe::Found(frame, index) } else { Probe::Absent });
    }
}

pub fn find(pool: &mut Pool, segment: &Segment, key: &[u8; 32]) -> Result<Option<(usize, usize)>, Error> {
    let mut direct = true;
    loop {
        match probe(pool, segment, key)? {
            Probe::Found(frame, index) => {
                if direct {
                    pool.stats.page_hits += 1;
                }
                return Ok(Some((frame, index)));
            }
            Probe::Absent => {
                if direct {
                    pool.stats.page_hits += 1;
                }
                return Ok(None);
            }
            Probe::Need(id) => {
                direct = false;
                pool.fetch(id)?;
            }
        }
    }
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

pub fn put(
    pool: &mut Pool,
    allocator: &mut Allocator,
    scratch: &mut Spill,
    segment: &Segment,
    key: &[u8; 32],
    value: &[u8],
    lsn: u64,
) -> Result<PutResult, Error> {
    if 32 - segment.skip().min(sizes::skip(segment.from_size)) + value.len() + 4 > page::CAPACITY {
        return Err(Error::TooLarge);
    }
    let (frame, id, _, skip) = locate(pool, segment, key)?;
    let suffix = key.get(skip..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    let (found, index) = page::search(pool.page(frame), suffix);
    let added = suffix.len() + 4 + value.len();
    let mut removed = 0usize;
    let done;
    if found {
        removed = page::entry_bytes(pool.page(frame), index);
        done = page::replace(pool.page_mut(frame), index, value);
    } else {
        done = page::insert(pool.page_mut(frame), index, suffix, value);
    }
    if done {
        page::set_lsn(pool.raw_mut(frame), lsn);
    } else {
        let replaced = if found { Some(index) } else { None };
        spill(pool, allocator, scratch, segment.kind, skip, frame, id, suffix, value, replaced, index, lsn)?;
    }
    Ok(PutResult { existed: found, added, removed })
}

pub fn delete(
    pool: &mut Pool,
    allocator: &mut Allocator,
    segment: &Segment,
    key: &[u8; 32],
    lsn: u64,
) -> Result<Option<usize>, Error> {
    let (frame, id, previous, skip) = locate(pool, segment, key)?;
    let suffix = key.get(skip..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    let (found, index) = page::search(pool.page(frame), suffix);
    if !found {
        return Ok(None);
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
    Ok(Some(removed))
}

fn scan_layout<F: FnMut(&[u8; 32], &[u8]) -> bool>(
    pool: &mut Pool,
    layout: &Layout,
    start: &[u8; 32],
    end: Option<&[u8; 32]>,
    whole: bool,
    overflow: &mut Vec<u64>,
    visit: &mut F,
) -> Result<bool, Error> {
    let skip = layout.skip();
    let first = layout.bucket(start);
    let last = layout.last_bucket(end);
    let mut bucket = first;
    while bucket <= last {
        if bucket == first || bucket % READAHEAD == 0 {
            let mut ahead = bucket + 1;
            while ahead <= last && ahead < bucket + READAHEAD && ahead / READAHEAD == bucket / READAHEAD {
                if pool.prefetch(layout.base + ahead).is_err() {
                    break;
                }
                ahead += 1;
            }
        }
        let mut id = layout.base + bucket;
        let mut past = false;
        loop {
            let frame = pool.fetch(id)?;
            prepare(pool, layout.kind, skip, frame)?;
            let bytes = pool.page(frame);
            let count = page::count(bytes);
            let mut index = 0usize;
            if bucket == first {
                index = page::search(bytes, start.get(skip..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?).1;
            }
            while index < count && !past {
                let key = full_key(layout.size, bucket, page::key_at(bytes, index)).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
                if let Some(end) = end {
                    if compare(key.as_slice(), end.as_slice()) >= 0 {
                        if !whole {
                            return Ok(true);
                        }
                        past = true;
                        break;
                    }
                }
                if !visit(&key, page::value_at(bytes, index)) {
                    return Ok(false);
                }
                index += 1;
            }
            id = page::next(bytes);
            if id == 0 {
                break;
            }
            overflow.push(id);
        }
        bucket += 1;
    }
    Ok(true)
}

pub fn scan<F: FnMut(&[u8; 32], &[u8]) -> bool>(
    pool: &mut Pool,
    segment: &Segment,
    start: &[u8; 32],
    end: Option<&[u8; 32]>,
    overflow: &mut Vec<u64>,
    mut visit: F,
) -> Result<bool, Error> {
    let halves = segment.halves(start, end);
    if let Some((layout, from, to)) = halves.old {
        if !scan_layout(pool, &layout, &from, to.as_ref(), halves.whole, overflow, &mut visit)? {
            return Ok(false);
        }
    }
    if let Some((layout, from, to)) = halves.new {
        return scan_layout(pool, &layout, &from, to.as_ref(), false, overflow, &mut visit);
    }
    Ok(true)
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

    pub fn each<F: FnMut(&[u8; 32])>(&self, segment: &Segment, mut take: F) -> Result<(), Error> {
        let key_len = 32 - segment.skip();
        for start in self.offsets.iter() {
            let start = *start as usize;
            let suffix = self.staged.get(start..start + key_len).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
            take(&full_key(segment.size, segment.front, suffix).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?);
        }
        Ok(())
    }
}

pub struct Step {
    pub shorter: i64,
    pub done: bool,
}

pub fn advance(pool: &mut Pool, allocator: &mut Allocator, sweep: &mut Sweep, segment: &mut Segment, lsn: u64) -> Result<Step, Error> {
    if segment.front == 0 {
        return Ok(Step { shorter: 0, done: true });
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
        return Ok(Step { shorter: entries * (new_skip as i64 - old_skip as i64), done: false });
    }
    if moving {
        pool.discard_range(old.base, old.buckets())?;
        allocator.free(segment.from_base, segment.from_room).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
    }
    segment.from_base = 0;
    segment.from_size = 0;
    segment.from_room = 0;
    Ok(Step { shorter: entries * (new_skip as i64 - old_skip as i64), done: true })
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

pub struct ExtentWriter {
    segment: Segment,
    shared: std::sync::Arc<Shared>,
    pub lsn: u64,
    opened: u64,
    window_first: u64,
    window_pages: u64,
    overflow_id: u64,
    pub written_pages: u64,
    pub overflow_pages: u64,
    pub entry_bytes: u64,
    pub spans: Vec<(u64, u64, u64)>,
}

impl ExtentWriter {
    pub fn begin(allocator: &mut Allocator, shared: &std::sync::Arc<Shared>, kind: u8, size: u8, room: u8, lsn: u64, scratch_len: usize) -> Result<ExtentWriter, Error> {
        if scratch_len < 2 * PAGE_SIZE { return Err(Error::TooLarge); }
        let base = allocator.alloc(room).ok_or(Error::Full)?;
        Ok(ExtentWriter {
            segment: Segment::within(base, size, room, kind),
            shared: std::sync::Arc::clone(shared),
            lsn,
            opened: 0,
            window_first: 0,
            window_pages: (scratch_len / PAGE_SIZE) as u64 - 1,
            overflow_id: 0,
            written_pages: 0,
            overflow_pages: 0,
            entry_bytes: 0,
            spans: Vec::new(),
        })
    }

    fn close_overflow(&mut self, scratch: &mut [u8]) -> Result<(), Error> {
        if self.overflow_id != 0 {
            let bytes = scratch.get_mut(0..PAGE_SIZE).ok_or(Error::TooLarge)?;
            page::seal(bytes);
            let slot = self.shared.grant(1)?;
            write_all(self.shared.pages, bytes, slot * PAGE_SIZE as u64)?;
            self.spans.push((self.overflow_id, slot, 1));
            self.written_pages += 1;
            self.overflow_id = 0;
        }
        Ok(())
    }

    fn flush_window(&mut self, scratch: &mut [u8]) -> Result<(), Error> {
        let count = (self.opened - self.window_first) as usize;
        if count == 0 {
            return Ok(());
        }
        let window = scratch.get_mut(PAGE_SIZE..(count + 1) * PAGE_SIZE).ok_or(Error::TooLarge)?;
        for bytes in window.chunks_exact_mut(PAGE_SIZE) {
            page::seal(bytes);
        }
        let slot = self.shared.grant(count as u64)?;
        write_all(self.shared.pages, window, slot * PAGE_SIZE as u64)?;
        self.spans.push((self.segment.base + self.window_first, slot, count as u64));
        self.written_pages += count as u64;
        self.window_first = self.opened;
        Ok(())
    }

    fn open_bucket(&mut self, scratch: &mut [u8]) -> Result<(), Error> {
        self.close_overflow(scratch)?;
        if self.opened - self.window_first == self.window_pages {
            self.flush_window(scratch)?;
        }
        let slot = (self.opened - self.window_first) as usize + 1;
        let bytes = scratch.get_mut(slot * PAGE_SIZE..(slot + 1) * PAGE_SIZE).ok_or(Error::TooLarge)?;
        page::init(bytes, self.segment.kind, self.segment.skip(), self.segment.base + self.opened);
        page::set_lsn(bytes, self.lsn);
        self.opened += 1;
        Ok(())
    }

    pub fn push(&mut self, allocator: &mut Allocator, scratch: &mut [u8], key: &[u8; 32], value: &[u8]) -> Result<(), Error> {
        let bucket = self.segment.bucket(key);
        if bucket + 1 < self.opened {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        while self.opened <= bucket {
            self.open_bucket(scratch)?;
        }
        let suffix = key.get(self.segment.skip()..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        self.entry_bytes += (suffix.len() + 4 + value.len()) as u64;
        let slot = if self.overflow_id != 0 { 0 } else { (self.opened - self.window_first) as usize };
        {
            let bytes = scratch.get_mut(slot * PAGE_SIZE..(slot + 1) * PAGE_SIZE).ok_or(Error::TooLarge)?;
            let position = page::count(bytes);
            if page::insert(bytes, position, suffix, value) {
                return Ok(());
            }
            let fresh = allocator.alloc(0).ok_or(Error::Full)?;
            page::set_next(bytes, fresh);
            self.close_overflow(scratch)?;
            self.overflow_id = fresh;
            self.overflow_pages += 1;
        }
        let bytes = scratch.get_mut(0..PAGE_SIZE).ok_or(Error::TooLarge)?;
        page::init(bytes, self.segment.kind, self.segment.skip(), self.overflow_id);
        page::set_lsn(bytes, self.lsn);
        if !page::insert(bytes, 0, suffix, value) {
            return Err(Error::TooLarge);
        }
        Ok(())
    }

    pub fn finish(&mut self, scratch: &mut [u8]) -> Result<Segment, Error> {
        while self.opened < self.segment.buckets() {
            self.open_bucket(scratch)?;
        }
        self.close_overflow(scratch)?;
        self.flush_window(scratch)?;
        Ok(self.segment)
    }
}
