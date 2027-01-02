use crate::codec::{AccountValue, EMPTY_STORAGE_ROOT, Home, PAGE_SIZE, decode_account};
use crate::filter::{self, Mark};
use crate::io::Error;
use crate::pool::Pool;
use crate::roster::{ACCOUNTS, Roster};
use crate::store::ZERO_KEY;
use crate::view::{Cursor, Held, Miss, StoreRead, head, head_key};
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
    pub wrapped: bool,
}

pub struct BigScan {
    pub key: [u8; 32],
    pub root: [u8; 32],
    pub dirty: bool,
    storage: u32,
    next: [u8; 32],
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
    roster: &'a Roster,
    pages: u64,
}

fn sound<T>(found: Result<T, Miss>) -> Result<T, Error> {
    found.map_err(|_| Error::Corrupt(CORRUPT_SCRUB))
}

impl Reader<'_> {
    fn read(&self) -> StoreRead<'_, Held> {
        StoreRead::new(&self.held, self.roster)
    }

    fn stop(&self, storage: u32, start: &[u8; 32], pages: u64) -> Option<[u8; 32]> {
        self.roster.between(storage, head(start), u64::MAX).nth(pages.saturating_sub(1) as usize)?.upper().map(head_key)
    }

    fn bring(&mut self, storage: u32, start: &[u8; 32], end: Option<&[u8; 32]>) -> Result<(), Error> {
        loop {
            let mut gaps = Vec::new();
            sound(self.read().storage_gaps(storage, start, end, u64::MAX, &mut gaps))?;
            if gaps.is_empty() {
                return Ok(());
            }
            self.load(gaps.as_slice())?;
        }
    }

    fn load(&mut self, pages: &[u64]) -> Result<(), Error> {
        let most = self.scratch.len() / PAGE_SIZE;
        for run in pages.chunk_by(|page, next| page + 1 == *next).flat_map(|run| run.chunks(most)) {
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
        Ok(())
    }

    fn sieve(&mut self, page: u64) -> Result<&[u8], Error> {
        if !self.held.0.contains_key(&page) {
            self.load(&[page])?;
        }
        self.held.0.get(&page).and_then(|bytes| filter::whole(bytes.as_slice())).ok_or(Error::Corrupt(CORRUPT_SCRUB))
    }

    fn sift<'k>(&mut self, storage: u32, keys: impl Iterator<Item = &'k [u8; 32]>) -> Result<(), Error> {
        for key in keys {
            let place = self.roster.place(storage, head(key)).ok_or(Error::Corrupt(CORRUPT_SCRUB))?;
            if let Some(page) = place.filter() {
                let held = Mark::of(place.depth(), key).is_in(self.sieve(page)?);
                held.then_some(()).ok_or(Error::Corrupt(CORRUPT_SCRUB))?;
            }
        }
        Ok(())
    }
}

fn big_step<V: FnMut(&[u8; 32], &[u8; 32], &[([u8; 32], U256)], Part)>(reader: &mut Reader<'_>, cursor: &mut ScrubCursor, big: BigScan, max_pages: u64, result: &mut ScrubStep, visit: &mut V) -> Result<(), Error> {
    if big.dirty {
        visit(&big.key, &big.root, &[], Part::Abort);
        result.unstable += 1;
        result.wrapped = cursor.past(&big.key);
        return Ok(());
    }
    let end = reader.stop(big.storage, &big.next, max_pages);
    let mut slots = Vec::new();
    reader.bring(big.storage, &big.next, end.as_ref())?;
    sound(reader.read().scan(big.storage, &mut Cursor::new(&big.next), end.as_ref(), |key, entry| {
        slots.push((*key, entry.word().ok_or(Miss::Corrupt)?));
        Ok(true)
    }))?;
    reader.sift(big.storage, slots.iter().map(|(key, _)| key))?;
    result.slots += slots.len() as u64;
    match end {
        Some(next) => {
            visit(&big.key, &big.root, slots.as_slice(), Part::More);
            cursor.big = Some(BigScan { next, ..big });
        }
        None => {
            visit(&big.key, &big.root, slots.as_slice(), Part::Last);
            result.big_done += 1;
            result.wrapped = cursor.past(&big.key);
        }
    }
    Ok(())
}

pub(crate) fn step<V: FnMut(&[u8; 32], &[u8; 32], &[([u8; 32], U256)], Part)>(
    pool: &mut Pool,
    scratch: &mut [u8],
    roster: &Roster,
    cursor: &mut ScrubCursor,
    max_pages: u64,
    extent_cap: u64,
    mut visit: V,
) -> Result<ScrubStep, Error> {
    let mut result = ScrubStep::default();
    let mut reader = Reader { pool, scratch, held: Held::default(), roster, pages: 0 };
    if let Some(big) = cursor.big.take() {
        big_step(&mut reader, cursor, big, max_pages, &mut result, &mut visit)?;
        result.pages = reader.pages;
        return Ok(result);
    }
    let low = cursor.next;
    let stop = reader.stop(ACCOUNTS, &low, max_pages / 4);
    let mut found: Vec<([u8; 32], AccountValue, Home)> = Vec::new();
    reader.bring(ACCOUNTS, &low, stop.as_ref())?;
    sound(reader.read().scan(ACCOUNTS, &mut Cursor::new(&low), stop.as_ref(), |key, entry| {
        let (value, home) = entry.stored().and_then(decode_account).ok_or(Miss::Corrupt)?;
        found.push((*key, value, home));
        Ok(true)
    }))?;
    reader.sift(ACCOUNTS, found.iter().map(|(key, _, _)| key))?;
    let mut resume: Option<[u8; 32]> = None;
    for (index, (key, value, home)) in found.iter().enumerate() {
        result.accounts += 1;
        if value.storage_root == EMPTY_STORAGE_ROOT && *home == Home::Empty {
            continue;
        }
        result.storage_accounts += 1;
        if let Home::Stored(storage) = *home {
            if roster.between(storage, 0, u64::MAX).nth(extent_cap as usize).is_some() {
                cursor.big = Some(BigScan { key: *key, root: value.storage_root, dirty: false, storage, next: ZERO_KEY });
                result.big_started += 1;
                resume = Some(*key);
                break;
            }
            reader.bring(storage, &ZERO_KEY, None)?;
        }
        let mut slots = Vec::new();
        sound(reader.read().scan_storage(key, &mut Cursor::new(&ZERO_KEY), None, |key, value| {
            slots.push((*key, value));
            true
        }))?;
        if let Home::Stored(storage) = *home {
            reader.sift(storage, slots.iter().map(|(key, _)| key))?;
        }
        result.slots += slots.len() as u64;
        visit(key, &value.storage_root, slots.as_slice(), Part::Whole);
        if reader.pages >= max_pages && index + 1 < found.len() {
            resume = successor(key);
            break;
        }
    }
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
