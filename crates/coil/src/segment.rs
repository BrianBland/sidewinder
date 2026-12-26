use crate::alloc::Allocator;
use crate::approach::near;
use crate::codec::{PAGE_SIZE, compare};
use crate::io::{CORRUPT_SEGMENT, Error, write_all};
use crate::map::Shared;
use crate::page;
use crate::pool::Pool;

use ::bucket::size as sizes;

pub const READAHEAD: u64 = 32;
pub const LARGEST: u8 = sizes::LARGEST;

const fn starts() -> [[u8; 17]; 16] {
    let mut table = [[0u8; 17]; 16];
    let mut many = 1usize;
    while many < 16 {
        let mut slot = 0usize;
        while slot <= many {
            table[many][slot] = ((slot * 128 + many - 1) / many) as u8;
            slot += 1;
        }
        many += 1;
    }
    table
}

const STARTS: [[u8; 17]; 16] = starts();

const fn inverses() -> [[u64; 16]; 16] {
    let mut table = [[u64::MAX; 16]; 16];
    let mut many = 1usize;
    while many < 16 {
        let mut slot = 0usize;
        while slot < many {
            table[many][slot] = u64::MAX / (STARTS[many][slot + 1] - STARTS[many][slot]) as u64;
            slot += 1;
        }
        many += 1;
    }
    table
}

const INVERSES: [[u64; 16]; 16] = inverses();

#[inline(always)]
pub fn head(key: &[u8; 32]) -> u64 {
    u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]])
}

#[inline(always)]
pub fn fraction(size: u8, head: u64) -> u64 {
    let many = sizes::many(size);
    let within = head << sizes::depth(size);
    let slot = (((within >> 57) * many) >> 7) as usize;
    let offset = within - ((STARTS[many as usize & 15][slot & 15] as u64) << 57);
    ((offset as u128 * INVERSES[many as usize & 15][slot & 15] as u128) >> 57) as u64
}

pub fn fitting(pages: u64) -> u8 {
    sizes::fitting(pages)
}

pub fn pages(size: u8) -> u64 {
    sizes::pages(size)
}

pub fn order(size: u8) -> u8 {
    sizes::order(size)
}

pub fn skip(size: u8) -> usize {
    sizes::skip(size)
}

pub fn depth(size: u8) -> u32 {
    sizes::depth(size)
}

pub fn bucket_of(size: u8, key: &[u8; 32]) -> u64 {
    sizes::bucket(size, head(key))
}

pub fn first_head(size: u8, bucket: u64) -> u64 {
    sizes::first(size, bucket)
}

pub fn head_key(head: u64) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[0..8].copy_from_slice(head.to_be_bytes().as_slice());
    key
}

fn last_of(size: u8, end: Option<&[u8; 32]>) -> u64 {
    let end = match end {
        Some(end) => end,
        None => return sizes::pages(size) - 1,
    };
    let bucket = sizes::bucket(size, head(end));
    let aligned = head(end) == sizes::first(size, bucket) && end[8..32].iter().all(|byte| *byte == 0);
    if bucket > 0 && aligned { bucket - 1 } else { bucket }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Segment {
    pub base: u64,
    pub front: u64,
    pub from_base: u64,
    pub size: u8,
    pub kind: u8,
    pub room: u8,
    pub from_size: u8,
    pub from_room: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Layout {
    pub base: u64,
    pub size: u8,
    pub kind: u8,
}

impl Layout {
    pub fn skip(&self) -> usize {
        sizes::skip(self.size)
    }

    pub fn buckets(&self) -> u64 {
        sizes::pages(self.size)
    }

    pub fn bucket(&self, key: &[u8; 32]) -> u64 {
        sizes::bucket(self.size, head(key))
    }

    pub fn last_bucket(&self, end: Option<&[u8; 32]>) -> u64 {
        last_of(self.size, end)
    }
}

pub struct Halves {
    pub old: Option<(Layout, [u8; 32], Option<[u8; 32]>)>,
    pub new: Option<(Layout, [u8; 32], Option<[u8; 32]>)>,
    pub whole: bool,
}

impl Segment {
    pub fn new(base: u64, size: u8, kind: u8) -> Segment {
        Segment { base, front: 0, from_base: 0, size, kind, room: sizes::order(size), from_size: 0, from_room: 0 }
    }

    pub fn within(base: u64, size: u8, room: u8, kind: u8) -> Segment {
        Segment { base, front: 0, from_base: 0, size, kind, room, from_size: 0, from_room: 0 }
    }

    pub fn settled(&self) -> bool {
        self.front == 0
    }

    pub fn skip(&self) -> usize {
        sizes::skip(self.size)
    }

    pub fn buckets(&self) -> u64 {
        sizes::pages(self.size)
    }

    pub fn bucket(&self, key: &[u8; 32]) -> u64 {
        sizes::bucket(self.size, head(key))
    }

    pub fn layout(&self) -> Layout {
        Layout { base: self.base, size: self.size, kind: self.kind }
    }

    pub fn coming(&self, steps: u64) -> (u64, u64) {
        if self.front == 0 || steps == 0 {
            return (0, 0);
        }
        let old = self.older();
        let lowest = self.front.saturating_sub(steps);
        let first = sizes::bucket(old.size, sizes::first(self.size, lowest));
        let last = sizes::bucket(old.size, sizes::last(self.size, self.front - 1));
        (old.base + first, last - first + 1)
    }

    pub fn older(&self) -> Layout {
        Layout { base: self.from_base, size: self.from_size, kind: self.kind }
    }

    #[inline(always)]
    pub fn home(&self, key: &[u8; 32]) -> (u64, u8) {
        let head = head(key);
        let bucket = sizes::bucket(self.size, head);
        if bucket >= self.front { (self.base + bucket, self.size) } else { (self.from_base + sizes::bucket(self.from_size, head), self.from_size) }
    }

    #[inline(always)]
    pub fn page_of(&self, key: &[u8; 32]) -> u64 {
        self.home(key).0
    }

    pub fn edge(&self) -> Option<u64> {
        if self.front == 0 {
            Some(0)
        } else if self.front >= self.buckets() {
            None
        } else {
            Some(sizes::first(self.size, self.front))
        }
    }

    pub fn spans(&self) -> Vec<(Layout, u64, u64)> {
        match self.edge() {
            Some(0) => vec![(self.layout(), 0, self.buckets())],
            Some(edge) => vec![(self.older(), 0, sizes::bucket(self.from_size, edge - 1) + 1), (self.layout(), self.front, self.buckets())],
            None => vec![(self.older(), 0, self.older().buckets())],
        }
    }

    pub fn lying(&self, size: u8, bucket: u64) -> Option<u64> {
        self.spans().iter().find(|(layout, first, end)| layout.size == size && bucket >= *first && bucket < *end).map(|(layout, _, _)| layout.base + bucket)
    }

    pub fn halves(&self, start: &[u8; 32], end: Option<&[u8; 32]>) -> Halves {
        let edge = match self.edge() {
            Some(0) => return Halves { old: None, new: Some((self.layout(), *start, end.copied())), whole: false },
            Some(edge) => head_key(edge),
            None => return Halves { old: Some((self.older(), *start, end.copied())), new: None, whole: false },
        };
        let reaches = end.map_or(true, |end| compare(end.as_slice(), edge.as_slice()) > 0);
        let old = if compare(start.as_slice(), edge.as_slice()) < 0 {
            Some((self.older(), *start, if reaches { Some(edge) } else { end.copied() }))
        } else {
            None
        };
        let new = if reaches {
            Some((self.layout(), if compare(start.as_slice(), edge.as_slice()) < 0 { edge } else { *start }, end.copied()))
        } else {
            None
        };
        Halves { old, new, whole: reaches }
    }

    pub fn grow(&mut self, allocator: &mut Allocator, size: u8, room: u8) {
        self.from_base = self.base;
        self.from_size = self.size;
        self.from_room = self.room;
        if sizes::pages(size) > 1u64 << self.room || sizes::pages(size) < sizes::pages(self.size) {
            self.base = allocator.alloc(room);
            self.room = room;
        }
        self.size = size;
        self.front = sizes::pages(size);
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
    let (mut id, size) = segment.home(key);
    let skip = sizes::skip(size);
    let suffix = &key[skip..32];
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
    let (mut id, size) = segment.home(key);
    let skip = sizes::skip(size);
    let suffix = &key[skip..32];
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
            page::init(pool.raw_mut(current), kind, skip, fresh);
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
    if 32 - segment.skip().min(sizes::skip(segment.from_size)) + value.len() + 4 > page::CAPACITY {
        return Err(Error::TooLarge);
    }
    let (frame, id, _, skip) = locate(pool, segment, key)?;
    let suffix = &key[skip..32];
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
    let suffix = &key[skip..32];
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

pub fn full_key(size: u8, bucket: u64, suffix: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    let skip = sizes::skip(size);
    if skip > 0 {
        let head = sizes::first(size, bucket).to_be_bytes();
        key[0..skip].copy_from_slice(&head[0..skip]);
    }
    key[skip..32].copy_from_slice(suffix);
    key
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
                index = page::search(bytes, &start[skip..32]).1;
            }
            while index < count && !past {
                let key = full_key(layout.size, bucket, page::key_at(bytes, index));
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

    pub fn each<F: FnMut(&[u8; 32])>(&self, segment: &Segment, mut take: F) {
        let key_len = 32 - segment.skip();
        for start in self.offsets.iter() {
            let start = *start as usize;
            take(&full_key(segment.size, segment.front, &self.staged[start..start + key_len]));
        }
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
                let key = full_key(old.size, bucket, page::key_at(bytes, index));
                let at = head(&key);
                if at >= low && at <= high {
                    stash(&mut sweep.staged, &mut sweep.offsets, &key[new_skip..32], page::value_at(bytes, index));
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
                allocator.free(*id, 0);
            }
            pool.discard(old.base + bucket)?;
        }
        bucket += 1;
    }
    let key_len = 32 - new_skip;
    let mut current = pool.create(segment.base + target)?;
    page::init(pool.raw_mut(current), segment.kind, new_skip, segment.base + target);
    page::set_lsn(pool.raw_mut(current), lsn);
    let count = sweep.offsets.len();
    let mut index = 0usize;
    while index < count {
        let start = sweep.offsets[index] as usize;
        let end = if index + 1 < count { sweep.offsets[index + 1] as usize } else { sweep.staged.len() };
        let entry = &sweep.staged[start..end];
        let bytes = pool.raw_mut(current);
        let position = page::count(bytes);
        if !page::insert(bytes, position, &entry[0..key_len], &entry[key_len + 2..end - start]) {
            let fresh = allocator.alloc(0);
            page::set_next(bytes, fresh);
            pool.stats.overflow_pages += 1;
            current = pool.create(fresh)?;
            let bytes = pool.raw_mut(current);
            page::init(bytes, segment.kind, new_skip, fresh);
            page::set_lsn(bytes, lsn);
            if !page::insert(bytes, 0, &entry[0..key_len], &entry[key_len + 2..end - start]) {
                return Err(Error::Corrupt(CORRUPT_SEGMENT));
            }
        }
        index += 1;
    }
    segment.front = target;
    pool.stats.front_steps += 1;
    if target > 0 {
        return Ok(Step { shorter: entries * (new_skip as i64 - old_skip as i64), done: false });
    }
    if moving {
        pool.discard_range(old.base, old.buckets())?;
        allocator.free(segment.from_base, segment.from_room);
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
    pub fn begin(allocator: &mut Allocator, kind: u8, size: u8, room: u8, lsn: u64) -> ExtentBuilder {
        ExtentBuilder { segment: Segment::within(allocator.alloc(room), size, room, kind), lsn, opened: 0, frame: 0, entry_bytes: 0 }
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
        self.entry_bytes += (suffix.len() + 4 + value.len()) as u64;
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
    pub fn begin(allocator: &mut Allocator, shared: &std::sync::Arc<Shared>, kind: u8, size: u8, room: u8, lsn: u64, scratch_len: usize) -> ExtentWriter {
        let base = allocator.alloc(room);
        ExtentWriter {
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
        }
    }

    fn close_overflow(&mut self, scratch: &mut [u8]) -> Result<(), Error> {
        if self.overflow_id != 0 {
            let bytes = &mut scratch[0..PAGE_SIZE];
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
        let mut index = 0usize;
        while index < count {
            page::seal(&mut scratch[(index + 1) * PAGE_SIZE..(index + 2) * PAGE_SIZE]);
            index += 1;
        }
        let slot = self.shared.grant(count as u64)?;
        write_all(self.shared.pages, &scratch[PAGE_SIZE..(count + 1) * PAGE_SIZE], slot * PAGE_SIZE as u64)?;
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
