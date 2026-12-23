use crate::alloc::Allocator;
use crate::approach::near;
use crate::codec::{PAGE_SIZE, compare};
use crate::io::{CORRUPT_SEGMENT, Error, write_all};
use crate::page;
use crate::pool::Pool;

pub const READAHEAD: u64 = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Segment {
    pub base: u64,
    pub bits: u8,
    pub kind: u8,
}

impl Segment {
    pub fn skip(&self) -> usize {
        (self.bits / 8) as usize
    }

    pub fn buckets(&self) -> u64 {
        1u64 << self.bits
    }

    pub fn bucket(&self, key: &[u8; 32]) -> u64 {
        if self.bits == 0 {
            return 0;
        }
        let head = u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]]);
        head >> (64 - self.bits as u32)
    }

    pub fn last_bucket(&self, end: Option<&[u8; 32]>) -> u64 {
        let end = match end {
            Some(end) => end,
            None => return self.buckets() - 1,
        };
        let bucket = self.bucket(end);
        let head = u64::from_be_bytes([end[0], end[1], end[2], end[3], end[4], end[5], end[6], end[7]]);
        let aligned = head << self.bits as u32 == 0 && end[8..32].iter().all(|byte| *byte == 0);
        if bucket > 0 && aligned { bucket - 1 } else { bucket }
    }

    pub fn fraction(&self, key: &[u8; 32]) -> u64 {
        let head = u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]]);
        head << self.bits as u32
    }

    pub fn page_of(&self, key: &[u8; 32]) -> u64 {
        self.base + self.bucket(key)
    }
}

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

fn prepare(pool: &Pool, segment: &Segment, frame: usize) -> Result<(), Error> {
    let bytes = pool.page(frame);
    if page::kind(bytes) != segment.kind || page::skip(bytes) != segment.skip() {
        return Err(Error::Corrupt(CORRUPT_SEGMENT));
    }
    Ok(())
}

fn beyond(bytes: &[u8], suffix: &[u8]) -> bool {
    let count = page::count(bytes);
    page::next(bytes) != 0 && (count == 0 || compare(suffix, page::key_at(bytes, count - 1)) > 0)
}

pub fn probe(pool: &mut Pool, segment: &Segment, key: &[u8; 32]) -> Result<Probe, Error> {
    let suffix = &key[segment.skip()..32];
    let mut id = segment.page_of(key);
    loop {
        let frame = match pool.peek(id) {
            Some(frame) => frame,
            None => return Ok(Probe::Need(id)),
        };
        near(pool.page(frame));
        prepare(pool, segment, frame)?;
        let bytes = pool.page(frame);
        if beyond(bytes, suffix) {
            id = page::next(bytes);
            continue;
        }
        let (found, index) = page::search_near(bytes, suffix, segment.fraction(key));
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

fn locate(pool: &mut Pool, segment: &Segment, key: &[u8; 32]) -> Result<(usize, u64, u64), Error> {
    let suffix = &key[segment.skip()..32];
    let mut id = segment.page_of(key);
    let mut previous = 0u64;
    loop {
        let frame = pool.fetch(id)?;
        prepare(pool, segment, frame)?;
        let bytes = pool.page(frame);
        if beyond(bytes, suffix) {
            previous = id;
            id = page::next(bytes);
            continue;
        }
        return Ok((frame, id, previous));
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
    segment: &Segment,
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
    page::init(pool.page_mut(current), segment.kind, segment.skip(), id);
    page::set_lsn(pool.raw_mut(current), lsn);
    let mut filled = 0usize;
    let mut index = 0usize;
    while index < entries {
        let start = spill.offsets[index] as usize;
        let end = if index + 1 < entries { spill.offsets[index + 1] as usize } else { spill.staged.len() };
        let size = end - start + 2;
        if filled > 0 && filled + size > target {
            let fresh = allocator.alloc(0);
            pool.stats.overflow_pages += 1;
            page::set_next(pool.raw_mut(current), fresh);
            current = pool.create(fresh)?;
            page::init(pool.raw_mut(current), segment.kind, segment.skip(), fresh);
            page::set_lsn(pool.raw_mut(current), lsn);
            filled = 0;
        }
        let entry = &spill.staged[start..end];
        let bytes = pool.raw_mut(current);
        let position = page::count(bytes);
        if !page::insert(bytes, position, &entry[0..key_len], &entry[key_len + 2..end - start]) {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        filled += size;
        index += 1;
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
    let suffix = &key[segment.skip()..32];
    if suffix.len() + value.len() + 4 > page::CAPACITY {
        return Err(Error::TooLarge);
    }
    let (frame, id, _) = locate(pool, segment, key)?;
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
        spill(pool, allocator, scratch, segment, frame, id, suffix, value, replaced, index, lsn)?;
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
    let suffix = &key[segment.skip()..32];
    let (frame, id, previous) = locate(pool, segment, key)?;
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
        allocator.free(id, 0);
    } else if page::count(bytes) == 0 && next != 0 {
        let after = pool.fetch(next)?;
        let mut copy = [0u8; PAGE_SIZE];
        copy.copy_from_slice(pool.page(after));
        let bytes = pool.page_mut(frame);
        bytes.copy_from_slice(copy.as_slice());
        page::set_id(bytes, id);
        page::set_lsn(bytes, lsn);
        pool.discard(next)?;
        allocator.free(next, 0);
    }
    Ok(Some(removed))
}

pub fn full_key(segment: &Segment, bucket: u64, suffix: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    let skip = segment.skip();
    if skip > 0 {
        let head = (bucket << (64 - segment.bits as u32)).to_be_bytes();
        key[0..skip].copy_from_slice(&head[0..skip]);
    }
    key[skip..32].copy_from_slice(suffix);
    key
}

pub fn scan<F: FnMut(&[u8; 32], &[u8]) -> bool>(
    pool: &mut Pool,
    segment: &Segment,
    start: &[u8; 32],
    end: Option<&[u8; 32]>,
    overflow: &mut Vec<u64>,
    mut visit: F,
) -> Result<bool, Error> {
    let first = segment.bucket(start);
    let last = segment.last_bucket(end);
    let mut bucket = first;
    while bucket <= last {
        if bucket == first || bucket % READAHEAD == 0 {
            let mut ahead = bucket + 1;
            while ahead <= last && ahead < bucket + READAHEAD && ahead / READAHEAD == bucket / READAHEAD {
                if pool.prefetch(segment.base + ahead).is_err() {
                    break;
                }
                ahead += 1;
            }
        }
        let mut id = segment.base + bucket;
        loop {
            let frame = pool.fetch(id)?;
            prepare(pool, segment, frame)?;
            let bytes = pool.page(frame);
            let count = page::count(bytes);
            let mut index = 0usize;
            if bucket == first {
                index = page::search(bytes, &start[segment.skip()..32]).1;
            }
            while index < count {
                let key = full_key(segment, bucket, page::key_at(bytes, index));
                if let Some(end) = end {
                    if compare(key.as_slice(), end.as_slice()) >= 0 {
                        return Ok(true);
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

pub struct ExtentBuilder {
    segment: Segment,
    lsn: u64,
    opened: u64,
    frame: usize,
}

impl ExtentBuilder {
    pub fn begin(allocator: &mut Allocator, kind: u8, bits: u8, lsn: u64) -> ExtentBuilder {
        ExtentBuilder { segment: Segment { base: allocator.alloc(bits), bits, kind }, lsn, opened: 0, frame: 0 }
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
        let suffix = &key[self.segment.skip()..32];
        let bytes = pool.raw_mut(self.frame);
        let position = page::count(bytes);
        if page::insert(bytes, position, suffix, value) {
            return Ok(());
        }
        let fresh = allocator.alloc(0);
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
    fd: i32,
    lsn: u64,
    opened: u64,
    window_first: u64,
    window_pages: u64,
    overflow_id: u64,
    pub written_pages: u64,
    pub overflow_pages: u64,
    pub entry_bytes: u64,
    pub spans: Vec<(u64, u64)>,
}

impl ExtentWriter {
    pub fn begin(allocator: &mut Allocator, fd: i32, kind: u8, bits: u8, lsn: u64, scratch_len: usize) -> ExtentWriter {
        let base = allocator.alloc(bits);
        ExtentWriter {
            segment: Segment { base, bits, kind },
            fd,
            lsn,
            opened: 0,
            window_first: 0,
            window_pages: (scratch_len / PAGE_SIZE) as u64 - 1,
            overflow_id: 0,
            written_pages: 0,
            overflow_pages: 0,
            entry_bytes: 0,
            spans: Vec::new(),
        }
    }

    fn close_overflow(&mut self, scratch: &mut [u8]) -> Result<(), Error> {
        if self.overflow_id != 0 {
            let bytes = &mut scratch[0..PAGE_SIZE];
            page::seal(bytes);
            self.spans.push((self.overflow_id, 1));
            write_all(self.fd, bytes, self.overflow_id * PAGE_SIZE as u64)?;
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
        let mut index = 0usize;
        while index < count {
            page::seal(&mut scratch[(index + 1) * PAGE_SIZE..(index + 2) * PAGE_SIZE]);
            index += 1;
        }
        self.spans.push((self.segment.base + self.window_first, count as u64));
        let offset = (self.segment.base + self.window_first) * PAGE_SIZE as u64;
        write_all(self.fd, &scratch[PAGE_SIZE..(count + 1) * PAGE_SIZE], offset)?;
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
        let bytes = &mut scratch[slot * PAGE_SIZE..(slot + 1) * PAGE_SIZE];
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
        let suffix = &key[self.segment.skip()..32];
        self.entry_bytes += (suffix.len() + 4 + value.len()) as u64;
        let slot = if self.overflow_id != 0 { 0 } else { (self.opened - self.window_first) as usize };
        {
            let bytes = &mut scratch[slot * PAGE_SIZE..(slot + 1) * PAGE_SIZE];
            let position = page::count(bytes);
            if page::insert(bytes, position, suffix, value) {
                return Ok(());
            }
            let fresh = allocator.alloc(0);
            page::set_next(bytes, fresh);
            self.close_overflow(scratch)?;
            self.overflow_id = fresh;
            self.overflow_pages += 1;
        }
        let bytes = &mut scratch[0..PAGE_SIZE];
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
