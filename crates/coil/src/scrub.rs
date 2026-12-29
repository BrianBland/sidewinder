use crate::codec::{compare, decode_account, decode_word, inline_blob, EMPTY_STORAGE_ROOT, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL, PAGE_SIZE};
use crate::io::Error;
use crate::page;
use crate::pool::Pool;
use crate::segment::{self, Layout, Segment};
use crate::store::ZERO_KEY;
use crate::store::{blob_entry, unpack};
use u256::U256;

pub const CORRUPT_SCRUB: u32 = 0x5c;
pub const PART_WHOLE: u8 = 0;
pub const PART_MORE: u8 = 1;
pub const PART_LAST: u8 = 2;
pub const PART_ABORT: u8 = 3;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct ScrubStep {
    pub pages: u64,
    pub accounts: u64,
    pub storage_accounts: u64,
    pub slots: u64,
    pub big_started: u64,
    pub big_done: u64,
    pub unstable: u64,
    pub orphans: u64,
    pub wrapped: bool,
}

pub struct BigScan {
    pub key: [u8; 32],
    pub root: [u8; 32],
    pub dirty: bool,
    extent: Segment,
    next_bucket: u64,
    bytes: u64,
}

pub struct ScrubCursor {
    pub next: [u8; 32],
    pub passes: u64,
    pub big: Option<BigScan>,
}

impl ScrubCursor {
    pub fn new() -> ScrubCursor {
        ScrubCursor { next: [0u8; 32], passes: 0, big: None }
    }

    pub fn touched(&mut self, key: &[u8; 32]) {
        if let Some(big) = self.big.as_mut() {
            if big.key == *key {
                big.dirty = true;
            }
        }
    }

    fn past(&mut self, key: &[u8; 32]) -> bool {
        match successor(key) {
            Some(next) => {
                self.next = next;
                false
            }
            None => {
                self.next = [0u8; 32];
                self.passes += 1;
                true
            }
        }
    }
}

fn head(key: &[u8; 32]) -> u64 {
    u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]])
}

fn successor(key: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = *key;
    let mut index = 32usize;
    while index > 0 {
        index -= 1;
        if out[index] == 0xff {
            out[index] = 0;
        } else {
            out[index] += 1;
            return Some(out);
        }
    }
    None
}

struct Reader<'a> {
    pool: &'a mut Pool,
    scratch: &'a mut [u8],
    pages: u64,
}

impl<'a> Reader<'a> {
    fn run(&mut self, first: u64, count: usize) -> Result<(), Error> {
        self.pages += count as u64;
        if !self.pool.read_run(first, count, &mut self.scratch[0..count * PAGE_SIZE])? {
            return Err(Error::Corrupt(CORRUPT_SCRUB));
        }
        Ok(())
    }

    fn chained(&mut self, id: u64) -> Result<usize, Error> {
        self.pages += 1;
        let last = self.scratch.len() - PAGE_SIZE;
        if !self.pool.read_run(id, 1, &mut self.scratch[last..])? {
            return Err(Error::Corrupt(CORRUPT_SCRUB));
        }
        Ok(last)
    }

    fn room(&self) -> usize {
        self.scratch.len() / PAGE_SIZE - 1
    }

    fn entries<F: FnMut(&[u8; 32], &[u8]) -> Result<(), Error>>(
        &mut self,
        segment: &Layout,
        first_bucket: u64,
        last_bucket: u64,
        take: &mut F,
    ) -> Result<(), Error> {
        let mut bucket = first_bucket;
        while bucket <= last_bucket {
            let left = last_bucket - bucket + 1;
            let count = if left < self.room() as u64 { left as usize } else { self.room() };
            self.run(segment.base + bucket, count)?;
            let mut index = 0usize;
            while index < count {
                let mut next = {
                    let bytes = &self.scratch[index * PAGE_SIZE..(index + 1) * PAGE_SIZE];
                    visit_page(segment, bucket + index as u64, bytes, take)?
                };
                while next != 0 {
                    let at = self.chained(next)?;
                    next = visit_page(segment, bucket + index as u64, &self.scratch[at..at + PAGE_SIZE], take)?;
                }
                index += 1;
            }
            bucket += count as u64;
        }
        Ok(())
    }

    fn gather<F: FnMut(&[u8; 32], &[u8]) -> Result<(), Error>>(&mut self, segment: &Segment, start: &[u8; 32], end: Option<&[u8; 32]>, mut take: F) -> Result<(), Error> {
        let halves = segment.halves(start, end);
        for half in [halves.old, halves.new] {
            if let Some((layout, from, to)) = half {
                let (first, last) = (layout.bucket(&from), layout.last_bucket(to.as_ref()));
                if last < first {
                    continue;
                }
                self.entries(&layout, first, last, &mut |key: &[u8; 32], bytes: &[u8]| {
                    if compare(key.as_slice(), from.as_slice()) >= 0 && to.as_ref().map_or(true, |to| compare(key.as_slice(), to.as_slice()) < 0) {
                        take(key, bytes)?;
                    }
                    Ok(())
                })?;
            }
        }
        Ok(())
    }
}

fn visit_page<F: FnMut(&[u8; 32], &[u8]) -> Result<(), Error>>(segment: &Layout, bucket: u64, bytes: &[u8], take: &mut F) -> Result<u64, Error> {
    if page::kind(bytes) != segment.kind || page::skip(bytes) != segment.skip() {
        return Err(Error::Corrupt(CORRUPT_SCRUB));
    }
    let count = page::count(bytes);
    let mut entry = 0usize;
    while entry < count {
        let key = segment::full_key(segment.size, bucket, page::key_at(bytes, entry)).ok_or(Error::Corrupt(CORRUPT_SCRUB))?;
        take(&key, page::value_at(bytes, entry))?;
        entry += 1;
    }
    Ok(page::next(bytes))
}

fn extent_slots(reader: &mut Reader, extent: &Segment, first: u64, stop: u64, out: &mut Vec<([u8; 32], U256)>) -> Result<(), Error> {
    out.clear();
    let start = if first == 0 { ZERO_KEY } else { segment::head_key(segment::first_head(extent.size, first).ok_or(Error::Corrupt(CORRUPT_SCRUB))?) };
    let end = if stop >= extent.buckets() { None } else { Some(segment::head_key(segment::first_head(extent.size, stop).ok_or(Error::Corrupt(CORRUPT_SCRUB))?)) };
    reader.gather(extent, &start, end.as_ref(), |key, bytes| match decode_word(bytes) {
        Some(value) => {
            out.push((*key, value));
            Ok(())
        }
        None => Err(Error::Corrupt(CORRUPT_SCRUB)),
    })
}

fn big_step<V: FnMut(&[u8; 32], &[u8; 32], &[([u8; 32], U256)], u8, u64, bool)>(
    reader: &mut Reader,
    cursor: &mut ScrubCursor,
    max_pages: u64,
    result: &mut ScrubStep,
    visit: &mut V,
) -> Result<(), Error> {
    let mut big = match cursor.big.take() {
        Some(big) => big,
        None => return Ok(()),
    };
    if big.dirty {
        visit(&big.key, &big.root, &[], PART_ABORT, big.bytes, false);
        result.unstable += 1;
        result.wrapped = cursor.past(&big.key);
        return Ok(());
    }
    let first = big.next_bucket == 0;
    let buckets = big.extent.buckets();
    let room = if max_pages == 0 { 1 } else { max_pages };
    let stop = if buckets - big.next_bucket < room { buckets } else { big.next_bucket + room };
    let mut slots = Vec::new();
    extent_slots(reader, &big.extent, big.next_bucket, stop, &mut slots)?;
    big.next_bucket = stop;
    result.slots += slots.len() as u64;
    if stop == buckets {
        visit(&big.key, &big.root, slots.as_slice(), PART_LAST, big.bytes, first);
        result.big_done += 1;
        result.wrapped = cursor.past(&big.key);
    } else {
        visit(&big.key, &big.root, slots.as_slice(), PART_MORE, big.bytes, first);
        cursor.big = Some(big);
    }
    Ok(())
}

fn blob_slots(coded: &[u8], out: &mut Vec<([u8; 32], U256)>) -> Result<(), Error> {
    out.clear();
    let mut plain = Vec::new();
    if unpack(coded, &mut plain).is_none() {
        return Err(Error::Corrupt(CORRUPT_SCRUB));
    }
    let blob = plain.as_slice();
    let mut at = 0usize;
    while at < blob.len() {
        let (key, value, next) = match blob_entry(blob, at) {
            Some(entry) => entry,
            None => return Err(Error::Corrupt(CORRUPT_SCRUB)),
        };
        let word = match decode_word(value) {
            Some(word) => word,
            None => return Err(Error::Corrupt(CORRUPT_SCRUB)),
        };
        let mut slot = [0u8; 32];
        slot.copy_from_slice(key);
        if out.last().is_some_and(|last| last.0 >= slot) {
            return Err(Error::Corrupt(CORRUPT_SCRUB));
        }
        out.push((slot, word));
        at = next;
    }
    Ok(())
}

pub(crate) fn step<A: FnMut(&[u8; 32]), V: FnMut(&[u8; 32], &[u8; 32], &[([u8; 32], U256)], u8, u64, bool)>(
    pool: &mut Pool,
    scratch: &mut [u8],
    accounts: Segment,
    small: Segment,
    cursor: &mut ScrubCursor,
    max_pages: u64,
    extent_cap: u64,
    mut account: A,
    mut visit: V,
) -> Result<ScrubStep, Error> {
    let mut result = ScrubStep::default();
    if cursor.big.is_some() {
        let mut reader = Reader { pool, scratch, pages: 0 };
        big_step(&mut reader, cursor, max_pages, &mut result, &mut visit)?;
        result.pages = reader.pages;
        return Ok(result);
    }
    let finer = if accounts.buckets() > small.buckets() { accounts.buckets() } else { small.buckets() };
    let span: u128 = (1u128 << 64) / finer as u128;
    let units = if max_pages > 4 { (max_pages / 4) as u128 } else { 1 };
    let low = cursor.next;
    let start: u128 = (head(&low) as u128 / span) * span;
    let stop: u128 = if start + units * span > 1u128 << 64 { 1u128 << 64 } else { start + units * span };
    let end = if stop == 1u128 << 64 { None } else { Some(segment::head_key(stop as u64)) };
    let mut found: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    let mut blobs: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    let mut reader = Reader { pool, scratch, pages: 0 };
    reader.gather(&accounts, &low, end.as_ref(), |key, bytes| {
        account(key);
        found.push((*key, bytes.to_vec()));
        Ok(())
    })?;
    reader.gather(&small, &low, end.as_ref(), |key, bytes| {
        blobs.push((*key, bytes.to_vec()));
        Ok(())
    })?;
    let mut slots: Vec<([u8; 32], U256)> = Vec::new();
    let mut blob_at = 0usize;
    let mut resume: Option<[u8; 32]> = None;
    let mut index = 0usize;
    while index < found.len() {
        let (key, bytes) = &found[index];
        index += 1;
        result.accounts += 1;
        let (value, locator) = match decode_account(bytes.as_slice()) {
            Some(pair) => pair,
            None => return Err(Error::Corrupt(CORRUPT_SCRUB)),
        };
        while blob_at < blobs.len() && compare(blobs[blob_at].0.as_slice(), key.as_slice()) < 0 {
            result.orphans += 1;
            blob_at += 1;
        }
        let blob = if blob_at < blobs.len() && blobs[blob_at].0 == *key {
            blob_at += 1;
            Some(blobs[blob_at - 1].1.as_slice())
        } else {
            None
        };
        if locator.kind != LOCATOR_SMALL && blob.is_some() {
            result.orphans += 1;
        }
        if value.storage_root == EMPTY_STORAGE_ROOT && locator.kind == LOCATOR_NONE {
            continue;
        }
        result.storage_accounts += 1;
        if locator.kind == LOCATOR_SMALL {
            match blob {
                Some(blob) => blob_slots(blob, &mut slots)?,
                None => slots.clear(),
            }
        } else if locator.kind == LOCATOR_INLINE {
            match inline_blob(bytes.as_slice()) {
                Some(blob) => blob_slots(blob, &mut slots)?,
                None => return Err(Error::Corrupt(CORRUPT_SCRUB)),
            }
        } else if locator.kind == LOCATOR_EXTENT {
            let extent = locator.segment();
            if extent.buckets() > extent_cap {
                cursor.big = Some(BigScan { key: *key, root: value.storage_root, dirty: false, extent, next_bucket: 0, bytes: locator.bytes });
                result.big_started += 1;
                resume = Some(*key);
                break;
            }
            extent_slots(&mut reader, &extent, 0, extent.buckets(), &mut slots)?;
        } else {
            slots.clear();
        }
        result.slots += slots.len() as u64;
        visit(key, &value.storage_root, slots.as_slice(), PART_WHOLE, locator.bytes, true);
        if reader.pages >= max_pages && index < found.len() {
            resume = successor(key);
            break;
        }
    }
    if resume.is_none() {
        result.orphans += (blobs.len() - blob_at) as u64;
    }
    result.pages = reader.pages;
    match resume {
        Some(next) => cursor.next = next,
        None => {
            if stop == 1u128 << 64 {
                cursor.next = [0u8; 32];
                cursor.passes += 1;
                result.wrapped = true;
            } else {
                cursor.next = [0u8; 32];
                cursor.next[0..8].copy_from_slice(&(stop as u64).to_be_bytes());
            }
        }
    }
    Ok(result)
}
