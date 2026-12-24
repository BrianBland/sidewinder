use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::code::CodeStore;
use crate::codec::{AccountValue, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_SMALL, Locator, PAGE_SIZE, compare, decode_account, decode_word, inline_blob, key32};
use crate::io::{CORRUPT_BASE, CORRUPT_CODE, CORRUPT_SEGMENT, Error, io, path, read_full};
use crate::page;
use crate::segment::{Layout, Segment, fraction, full_key, head, skip};
use crate::store::{blob_find, coded_entry};
use sys::numbers::{AT_FDCWD, ENOENT, O_CLOEXEC, O_RDONLY};
use u256::U256;

const LONGEST_CHAIN: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Glance<T> {
    Ready(T),
    Superseded,
}

pub struct StagedPages {
    index: Vec<(u64, u32)>,
}

impl StagedPages {
    pub fn new(ids: &[u64]) -> StagedPages {
        let mut index: Vec<(u64, u32)> = Vec::with_capacity(ids.len());
        let mut slot: usize = 0;
        while slot < ids.len() {
            index.push((ids[slot], slot as u32));
            slot += 1;
        }
        index.sort_unstable_by_key(|entry| entry.0);
        StagedPages { index }
    }

    fn slot_of(&self, id: u64) -> Option<u32> {
        let mut low: usize = 0;
        let mut high = self.index.len();
        while low < high {
            let middle = low + (high - low) / 2;
            let current = self.index[middle].0;
            if current < id {
                low = middle + 1;
            } else if current > id {
                high = middle;
            } else {
                return Some(self.index[middle].1);
            }
        }
        None
    }
}

#[derive(Clone)]
pub struct CheckpointState {
    pub lsn: u64,
    pub code_len: u64,
    pub(crate) accounts: Segment,
    pub(crate) small: Segment,
    pub(crate) base_pages: u64,
    pub(crate) covered: Arc<Vec<AtomicU64>>,
    pub(crate) staged: Option<Arc<StagedPages>>,
    pub(crate) settled: bool,
}

impl CheckpointState {
    pub fn settle(&self) -> CheckpointState {
        let mut state = self.clone();
        state.settled = true;
        state
    }

    fn is_covered(&self, page: u64) -> bool {
        page >= self.base_pages || (self.covered[(page >> 6) as usize].load(Ordering::Acquire) >> (page & 63)) & 1 != 0
    }
}

pub enum CheckpointEvent {
    Starting(Arc<CheckpointState>),
    Finished { lsn: u64 },
}

pub type CheckpointHook = Arc<dyn Fn(CheckpointEvent) + Send + Sync>;

fn open_present(prefix: &[u8], suffix: &[u8], missing: Error) -> Result<i32, Error> {
    let name = path(prefix, suffix);
    match sys::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => Ok(fd),
        Err(errno) => Err(if errno.0 == ENOENT { missing } else { Error::Io(errno.0) }),
    }
}

pub struct Snapshot {
    pages_fd: i32,
    images_fd: i32,
    base_pages_fd: i32,
    code_fd: i32,
    base_code_fd: i32,
    code: std::sync::RwLock<CodeStore>,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if self.pages_fd >= 0 {
            let _ = sys::file::close(self.pages_fd);
        }
        if self.images_fd >= 0 {
            let _ = sys::file::close(self.images_fd);
        }
        if self.base_pages_fd >= 0 {
            let _ = sys::file::close(self.base_pages_fd);
        }
        if self.code_fd >= 0 {
            let _ = sys::file::close(self.code_fd);
        }
        if self.base_code_fd >= 0 {
            let _ = sys::file::close(self.base_code_fd);
        }
    }
}

fn beyond(bytes: &[u8], suffix: &[u8]) -> bool {
    let count = page::count(bytes);
    page::next(bytes) != 0 && (count == 0 || compare(suffix, page::key_at(bytes, count - 1)) > 0)
}

impl Snapshot {
    pub fn open(prefix: &[u8], base_prefix: Option<&[u8]>, code_len: u64, base_code_len: u64) -> Result<Snapshot, Error> {
        let mut snapshot = Snapshot {
            pages_fd: -1,
            images_fd: -1,
            base_pages_fd: -1,
            code_fd: -1,
            base_code_fd: -1,
            code: std::sync::RwLock::new(CodeStore::empty()),
        };
        snapshot.pages_fd = open_present(prefix, b".pages".as_slice(), Error::Missing)?;
        snapshot.images_fd = open_present(prefix, b".dwb".as_slice(), Error::Missing)?;
        snapshot.code_fd = open_present(prefix, b".code".as_slice(), Error::Missing)?;
        let mut base_index: Option<Vec<u8>> = None;
        if let Some(base) = base_prefix {
            snapshot.base_pages_fd = open_present(base, b".pages".as_slice(), Error::Corrupt(CORRUPT_BASE))?;
            snapshot.base_code_fd = open_present(base, b".code".as_slice(), Error::Corrupt(CORRUPT_BASE))?;
            base_index = Some(path(base, b".cidx".as_slice()));
        }
        let own_index = path(prefix, b".cidx".as_slice());
        let base_index = match &base_index {
            Some(name) => Some(name.as_slice()),
            None => None,
        };
        let code = CodeStore::open_readonly(snapshot.code_fd, code_len, snapshot.base_code_fd, base_code_len, Some(own_index.as_slice()), base_index)?;
        snapshot.code = std::sync::RwLock::new(code);
        Ok(snapshot)
    }

    pub fn advance_code(&self, new_len: u64) -> Result<(), Error> {
        let mut guard = match self.code.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.advance_readonly(new_len)
    }

    pub fn code(&self, hash: &[u8; 32], out: &mut Vec<u8>) -> Result<bool, Error> {
        let guard = match self.code.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(hash, out)
    }

    fn load_page(&self, state: &CheckpointState, kind: u8, skipped: usize, id: u64, buf: &mut [u8; PAGE_SIZE]) -> Result<bool, Error> {
        let slot = match &state.staged {
            Some(staged) => staged.slot_of(id),
            None => None,
        };
        let (fd, offset) = match slot {
            Some(slot) if !state.settled => (self.images_fd, slot as u64 * PAGE_SIZE as u64),
            Some(_) => (self.pages_fd, id * PAGE_SIZE as u64),
            None if self.base_pages_fd >= 0 && !state.is_covered(id) => (self.base_pages_fd, id * PAGE_SIZE as u64),
            None => (self.pages_fd, id * PAGE_SIZE as u64),
        };
        let got = read_full(fd, buf.as_mut_slice(), offset)?;
        if got != PAGE_SIZE {
            return Ok(false);
        }
        if !page::verify(buf.as_slice(), id) {
            return Ok(false);
        }
        if page::lsn(buf.as_slice()) > state.lsn {
            return Ok(false);
        }
        if page::kind(buf.as_slice()) != kind || page::skip(buf.as_slice()) != skipped {
            return Ok(false);
        }
        Ok(true)
    }

    fn find(&self, state: &CheckpointState, segment: &Segment, key: &[u8; 32], out: &mut Vec<u8>) -> Result<Glance<bool>, Error> {
        let (mut id, size) = segment.home(key);
        let skipped = skip(size);
        let suffix = &key[skipped..32];
        let mut buf = [0u8; PAGE_SIZE];
        let mut hops: usize = 0;
        loop {
            if hops > LONGEST_CHAIN {
                return Ok(Glance::Superseded);
            }
            hops += 1;
            if !self.load_page(state, segment.kind, skipped, id, &mut buf)? {
                return Ok(Glance::Superseded);
            }
            let bytes = buf.as_slice();
            if beyond(bytes, suffix) {
                id = page::next(bytes);
                continue;
            }
            let (found, index) = page::search_near(bytes, suffix, fraction(size, head(key)));
            if found {
                out.clear();
                out.extend_from_slice(page::value_at(bytes, index));
                return Ok(Glance::Ready(true));
            }
            return Ok(Glance::Ready(false));
        }
    }

    fn scan<F: FnMut(&[u8; 32], &[u8]) -> Result<bool, Error>>(&self, state: &CheckpointState, segment: &Segment, start: &[u8; 32], end: Option<&[u8; 32]>, mut visit: F) -> Result<Glance<()>, Error> {
        let halves = segment.halves(start, end);
        for half in [halves.old, halves.new] {
            if let Some((layout, from, to)) = half {
                match self.scan_layout(state, &layout, &from, to.as_ref(), &mut visit)? {
                    Glance::Ready(true) => {}
                    Glance::Ready(false) => return Ok(Glance::Ready(())),
                    Glance::Superseded => return Ok(Glance::Superseded),
                }
            }
        }
        Ok(Glance::Ready(()))
    }

    fn scan_layout<F: FnMut(&[u8; 32], &[u8]) -> Result<bool, Error>>(&self, state: &CheckpointState, layout: &Layout, start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut F) -> Result<Glance<bool>, Error> {
        let first = layout.bucket(start);
        let last = layout.last_bucket(end);
        let skipped = layout.skip();
        let mut buf = [0u8; PAGE_SIZE];
        let mut bucket = first;
        while bucket <= last {
            let mut id = layout.base + bucket;
            let mut hops: usize = 0;
            'chain: while id != 0 {
                if hops > LONGEST_CHAIN || !self.load_page(state, layout.kind, skipped, id, &mut buf)? {
                    return Ok(Glance::Superseded);
                }
                hops += 1;
                let bytes = buf.as_slice();
                let mut index = if bucket == first { page::search(bytes, &start[skipped..32]).1 } else { 0 };
                while index < page::count(bytes) {
                    let key = full_key(layout.size, bucket, page::key_at(bytes, index));
                    if end.is_some_and(|end| compare(key.as_slice(), end.as_slice()) >= 0) {
                        break 'chain;
                    }
                    if !visit(&key, page::value_at(bytes, index))? {
                        return Ok(Glance::Ready(false));
                    }
                    index += 1;
                }
                id = page::next(bytes);
            }
            bucket += 1;
        }
        Ok(Glance::Ready(true))
    }

    pub fn accounts_between(&self, state: &CheckpointState, start: &[u8; 32], end: Option<&[u8; 32]>, most: usize) -> Result<Glance<Vec<([u8; 32], AccountValue)>>, Error> {
        let mut out: Vec<([u8; 32], AccountValue)> = Vec::new();
        let done = self.scan(state, &state.accounts, start, end, |key, bytes| match decode_account(bytes) {
            Some((value, _)) => {
                out.push((*key, value));
                Ok(out.len() <= most)
            }
            None => Err(Error::Corrupt(CORRUPT_SEGMENT)),
        })?;
        if out.len() > most {
            return Err(Error::TooLarge);
        }
        Ok(match done {
            Glance::Ready(()) => Glance::Ready(out),
            Glance::Superseded => Glance::Superseded,
        })
    }

    pub fn slots_between(&self, state: &CheckpointState, account_key: &[u8; 32], ranges: &[([u8; 32], Option<[u8; 32]>)], most: usize) -> Result<Glance<Vec<Vec<([u8; 32], U256)>>>, Error> {
        let mut out: Vec<Vec<([u8; 32], U256)>> = Vec::with_capacity(ranges.len());
        let locator = match self.account_located(state, account_key)? {
            Glance::Superseded => return Ok(Glance::Superseded),
            Glance::Ready(Some((_, locator))) => locator,
            Glance::Ready(None) => Locator::none(),
        };
        let word = |bytes: &[u8]| match decode_word(bytes) {
            Some(word) => Ok(word),
            None => Err(Error::Corrupt(CORRUPT_SEGMENT)),
        };
        let mut blob: Vec<u8> = Vec::new();
        if locator.kind == LOCATOR_SMALL || locator.kind == LOCATOR_INLINE {
            match self.packed(state, locator.kind, account_key, &mut blob)? {
                Glance::Superseded => return Ok(Glance::Superseded),
                Glance::Ready(true) => {}
                Glance::Ready(false) => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
            }
        }
        for (start, end) in ranges.iter() {
            let mut slots: Vec<([u8; 32], U256)> = Vec::new();
            let mut at = 0usize;
            while at < blob.len() {
                let (_, key, value, next) = match coded_entry(blob.as_slice(), at) {
                    Some(entry) => entry,
                    None => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
                };
                at = next;
                if compare(key, start.as_slice()) >= 0 && !end.as_ref().is_some_and(|end| compare(key, end.as_slice()) >= 0) {
                    slots.push((key32(key), word(value)?));
                }
            }
            if locator.kind == LOCATOR_EXTENT {
                let segment = locator.segment();
                let done = self.scan(state, &segment, start, end.as_ref(), |key, bytes| {
                    slots.push((*key, word(bytes)?));
                    Ok(slots.len() <= most)
                })?;
                if done == Glance::Superseded {
                    return Ok(Glance::Superseded);
                }
            }
            if slots.len() > most {
                return Err(Error::TooLarge);
            }
            out.push(slots);
        }
        Ok(Glance::Ready(out))
    }

    fn packed(&self, state: &CheckpointState, kind: u8, account_key: &[u8; 32], blob: &mut Vec<u8>) -> Result<Glance<bool>, Error> {
        let home = if kind == LOCATOR_INLINE { &state.accounts } else { &state.small };
        let found = self.find(state, home, account_key, blob)?;
        if kind == LOCATOR_INLINE && found == Glance::Ready(true) {
            let from = match inline_blob(blob.as_slice()) {
                Some(inner) => blob.len() - inner.len(),
                None => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
            };
            blob.drain(0..from);
        }
        Ok(found)
    }

    pub fn account_located(&self, state: &CheckpointState, key: &[u8; 32]) -> Result<Glance<Option<(AccountValue, Locator)>>, Error> {
        let mut raw = Vec::new();
        match self.find(state, &state.accounts, key, &mut raw)? {
            Glance::Superseded => Ok(Glance::Superseded),
            Glance::Ready(false) => Ok(Glance::Ready(None)),
            Glance::Ready(true) => match decode_account(raw.as_slice()) {
                Some(found) => Ok(Glance::Ready(Some(found))),
                None => Err(Error::Corrupt(CORRUPT_SEGMENT)),
            },
        }
    }

    pub fn account(&self, state: &CheckpointState, address: &[u8; 20]) -> Result<Glance<Option<AccountValue>>, Error> {
        let key = keccak::keccak256_20(address);
        match self.account_located(state, &key)? {
            Glance::Superseded => Ok(Glance::Superseded),
            Glance::Ready(Some((value, _))) => Ok(Glance::Ready(Some(value))),
            Glance::Ready(None) => Ok(Glance::Ready(None)),
        }
    }

    pub fn slot(&self, state: &CheckpointState, address: &[u8; 20], slot: &[u8; 32]) -> Result<Glance<U256>, Error> {
        let account_key = keccak::keccak256_20(address);
        let slot_key = keccak::keccak256_32(slot);
        self.slot_hashed(state, &account_key, &slot_key)
    }

    pub fn slot_hashed(&self, state: &CheckpointState, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<Glance<U256>, Error> {
        let locator = match self.account_located(state, account_key)? {
            Glance::Superseded => return Ok(Glance::Superseded),
            Glance::Ready(Some((_, locator))) => locator,
            Glance::Ready(None) => return Ok(Glance::Ready(U256::ZERO)),
        };
        let mut raw = Vec::new();
        if locator.kind == LOCATOR_SMALL || locator.kind == LOCATOR_INLINE {
            match self.packed(state, locator.kind, account_key, &mut raw)? {
                Glance::Superseded => return Ok(Glance::Superseded),
                Glance::Ready(false) => return Ok(Glance::Ready(U256::ZERO)),
                Glance::Ready(true) => match blob_find(raw.as_slice(), slot_key) {
                    Ok(Some(value)) => match decode_word(value) {
                        Some(word) => return Ok(Glance::Ready(word)),
                        None => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
                    },
                    Ok(None) => return Ok(Glance::Ready(U256::ZERO)),
                    Err(_) => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
                },
            }
        }
        if locator.kind != LOCATOR_EXTENT {
            return Ok(Glance::Ready(U256::ZERO));
        }
        let segment = locator.segment();
        match self.find(state, &segment, slot_key, &mut raw)? {
            Glance::Superseded => Ok(Glance::Superseded),
            Glance::Ready(false) => Ok(Glance::Ready(U256::ZERO)),
            Glance::Ready(true) => match decode_word(raw.as_slice()) {
                Some(word) => Ok(Glance::Ready(word)),
                None => Err(Error::Corrupt(CORRUPT_SEGMENT)),
            },
        }
    }
}
