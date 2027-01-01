use crate::codec::{AccountValue, EMPTY_STORAGE_ROOT, LOCATOR_EXTENT, LOCATOR_NONE, LOCATOR_SMALL, Locator, PAGE_SIZE, decode_account};
use crate::io::Error;
use crate::page;
use crate::pool::Pool;
use crate::segment::{self, Segment};
use crate::store::ZERO_KEY;
use crate::view::{Cursor, Held, Miss, StoreRead};
use u256::U256;

pub const CORRUPT_SCRUB: u32 = 0x5c;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    Whole,
    More,
    Last,
    Abort,
}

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

fn successor(key: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = *key;
    for byte in out.iter_mut().rev() {
        if *byte == 0xff {
            *byte = 0;
        } else {
            *byte += 1;
            return Some(out);
        }
    }
    None
}

struct Reader<'a> {
    pool: &'a mut Pool,
    scratch: &'a mut [u8],
    held: Held,
    accounts: Segment,
    small: Segment,
    pages: u64,
}

fn sound<T>(found: Result<T, Miss>) -> Result<T, Error> {
    found.map_err(|_| Error::Corrupt(CORRUPT_SCRUB))
}

impl Reader<'_> {
    fn read(&self) -> StoreRead<'_, Held> {
        StoreRead::new(&self.held, self.accounts, self.small)
    }

    fn bring(&mut self, segment: &Segment, start: &[u8; 32], end: Option<&[u8; 32]>) -> Result<(), Error> {
        loop {
            let mut gaps = Vec::new();
            sound(self.read().segment_gaps(segment, start, end, u64::MAX, &mut gaps))?;
            if gaps.is_empty() {
                return Ok(());
            }
            let most = self.scratch.len() / PAGE_SIZE;
            for run in gaps.chunk_by(|page, next| page + 1 == *next).flat_map(|run| run.chunks(most)) {
                let room = self.scratch.get_mut(0..run.len() * PAGE_SIZE).ok_or(Error::TooLarge)?;
                let first = run.first().ok_or(Error::Corrupt(CORRUPT_SCRUB))?;
                if !self.pool.read_run(*first, run.len(), room)? {
                    return Err(Error::Corrupt(CORRUPT_SCRUB));
                }
                self.pages += run.len() as u64;
                for (id, bytes) in run.iter().zip(room.as_chunks::<PAGE_SIZE>().0) {
                    self.held.0.insert(*id, Box::new(*bytes));
                }
            }
        }
    }
}

fn big_step<V: FnMut(&[u8; 32], &[u8; 32], &[([u8; 32], U256)], Part)>(reader: &mut Reader<'_>, cursor: &mut ScrubCursor, mut big: BigScan, max_pages: u64, result: &mut ScrubStep, visit: &mut V) -> Result<(), Error> {
    if big.dirty {
        visit(&big.key, &big.root, &[], Part::Abort);
        result.unstable += 1;
        result.wrapped = cursor.past(&big.key);
        return Ok(());
    }
    let key_of = |bucket: u64| segment::first_head(big.extent.size, bucket).map(segment::head_key).ok_or(Error::Corrupt(CORRUPT_SCRUB));
    let stop = big.next_bucket.saturating_add(max_pages.max(1));
    let start = if big.next_bucket == 0 { ZERO_KEY } else { key_of(big.next_bucket)? };
    let end = if stop >= big.extent.buckets() { None } else { Some(key_of(stop)?) };
    let mut slots = Vec::new();
    reader.bring(&big.extent, &start, end.as_ref())?;
    sound(reader.read().scan_slots(&big.extent, &mut Cursor::new(&start), end.as_ref(), |key, value| {
        slots.push((*key, value));
        true
    }))?;
    result.slots += slots.len() as u64;
    visit(&big.key, &big.root, slots.as_slice(), if end.is_some() { Part::More } else { Part::Last });
    if end.is_some() {
        big.next_bucket = stop;
        cursor.big = Some(big);
    } else {
        result.big_done += 1;
        result.wrapped = cursor.past(&big.key);
    }
    Ok(())
}

pub(crate) fn step<V: FnMut(&[u8; 32], &[u8; 32], &[([u8; 32], U256)], Part)>(
    pool: &mut Pool,
    scratch: &mut [u8],
    accounts: Segment,
    small: Segment,
    cursor: &mut ScrubCursor,
    max_pages: u64,
    extent_cap: u64,
    mut visit: V,
) -> Result<ScrubStep, Error> {
    let mut result = ScrubStep::default();
    let mut reader = Reader { pool, scratch, held: Held::default(), accounts, small, pages: 0 };
    if let Some(big) = cursor.big.take() {
        big_step(&mut reader, cursor, big, max_pages, &mut result, &mut visit)?;
        result.pages = reader.pages;
        return Ok(result);
    }
    let span = (1u128 << 64) / accounts.buckets().max(small.buckets()) as u128;
    let low = cursor.next;
    let start = segment::head(&low) as u128 / span * span;
    let stop = u64::try_from(start + (max_pages / 4).max(1) as u128 * span).ok().map(segment::head_key);
    let (mut found, mut blobs): (Vec<([u8; 32], AccountValue, Locator)>, Vec<[u8; 32]>) = (Vec::new(), Vec::new());
    reader.bring(&accounts, &low, stop.as_ref())?;
    reader.bring(&small, &low, stop.as_ref())?;
    sound(reader.read().scan_segment(&accounts, &mut Cursor::new(&low), stop.as_ref(), |key, bytes, index| {
        let (value, locator) = decode_account(page::value_at(bytes, index)).ok_or(Miss::Corrupt)?;
        found.push((*key, value, locator));
        Ok(true)
    }))?;
    sound(reader.read().scan_segment(&small, &mut Cursor::new(&low), stop.as_ref(), |key, _, _| {
        blobs.push(*key);
        Ok(true)
    }))?;
    let mut resume: Option<[u8; 32]> = None;
    for (index, (key, value, locator)) in found.iter().enumerate() {
        result.accounts += 1;
        if value.storage_root == EMPTY_STORAGE_ROOT && locator.kind == LOCATOR_NONE {
            continue;
        }
        result.storage_accounts += 1;
        if locator.kind == LOCATOR_EXTENT {
            let extent = locator.segment();
            if extent.buckets() > extent_cap {
                cursor.big = Some(BigScan { key: *key, root: value.storage_root, dirty: false, extent, next_bucket: 0 });
                result.big_started += 1;
                resume = Some(*key);
                break;
            }
            reader.bring(&extent, &ZERO_KEY, None)?;
        }
        let mut slots = Vec::new();
        sound(reader.read().scan_storage(key, &mut Cursor::new(&ZERO_KEY), None, |key, value| {
            slots.push((*key, value));
            true
        }))?;
        result.slots += slots.len() as u64;
        visit(key, &value.storage_root, slots.as_slice(), Part::Whole);
        if reader.pages >= max_pages && index + 1 < found.len() {
            resume = successor(key);
            break;
        }
    }
    let housed = |key: &[u8; 32]| found.binary_search_by_key(key, |(key, _, _)| *key).ok().and_then(|at| found.get(at)).is_some_and(|(_, _, locator)| locator.kind == LOCATOR_SMALL);
    result.orphans = blobs.iter().filter(|key| resume.is_none_or(|next| **key < next) && !housed(key)).count() as u64;
    result.pages = reader.pages;
    match resume.or(stop) {
        Some(next) => cursor.next = next,
        None => {
            cursor.next = [0u8; 32];
            cursor.passes += 1;
            result.wrapped = true;
        }
    }
    Ok(result)
}
