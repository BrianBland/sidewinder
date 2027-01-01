use std::sync::Arc;

use crate::cidx::IndexFile;
use crate::code::{CodeBase, CodeStore};
use crate::codec::{AccountValue, PAGE_SIZE};
use crate::io::{CORRUPT_BASE, CORRUPT_PAGE, CORRUPT_SEGMENT, Error, File, READ, locked, read_full};
use crate::map::Shared;
use crate::page;
use crate::segment::Segment;
use crate::view::{Cursor, Held, LONGEST_CHAIN, Miss, StoreRead};
use pagemap::number::{in_base, slot_of};
use u256::U256;

const MOST_HELD: usize = 2 * LONGEST_CHAIN + 2;

#[derive(Clone)]
pub struct CheckpointState {
    pub lsn: u64,
    pub code_len: u64,
    pub(crate) seq: u64,
    pub(crate) accounts: Segment,
    pub(crate) small: Segment,
}

pub enum CheckpointEvent {
    Starting(Arc<CheckpointState>),
    Finished { lsn: u64 },
}

pub type CheckpointHook = Arc<dyn Fn(CheckpointEvent) + Send + Sync>;

pub struct Layer {
    pub prefix: Vec<u8>,
    pub pages: File,
    pub code: File,
    pub code_len: u64,
}

impl Layer {
    pub fn open(prefix: &[u8], code_len: u64, flags: i64) -> Result<Layer, Error> {
        let pages = File::open(prefix, b".pages", flags)?.ok_or(Error::Corrupt(CORRUPT_BASE))?;
        let code = File::open(prefix, b".code", READ)?.ok_or(Error::Corrupt(CORRUPT_BASE))?;
        Ok(Layer { prefix: prefix.to_vec(), pages, code, code_len })
    }

    pub fn code_base(&self) -> Result<CodeBase, Error> {
        Ok(CodeBase { fd: self.code.0, len: self.code_len, index: IndexFile::open(self.prefix.as_slice(), READ)? })
    }
}

pub struct Snapshot {
    pages: File,
    shared: Arc<Shared>,
    code: std::sync::RwLock<CodeStore>,
    _code_file: File,
    base: Option<Layer>,
}

struct Visit<'a> {
    snapshot: &'a Snapshot,
    state: &'a CheckpointState,
    held: Held,
}

impl Visit<'_> {
    fn load(&self, id: u64) -> Result<Box<[u8; PAGE_SIZE]>, Error> {
        let Snapshot { shared, pages, base, .. } = self.snapshot;
        let word = shared.word_at(self.state.seq, id);
        let file = if in_base(word) { base.as_ref().map(|base| &base.pages) } else { Some(pages) };
        let Some(file) = file.filter(|_| word != 0) else { return Err(Error::Superseded) };
        let mut bytes = Box::new([0u8; PAGE_SIZE]);
        let got = read_full(file.0, bytes.as_mut_slice(), slot_of(word) * PAGE_SIZE as u64)?;
        if got != PAGE_SIZE || !page::verify(bytes.as_slice(), id) || page::lsn(bytes.as_slice()) > self.state.lsn {
            return Err(Error::Superseded);
        }
        page::check_entries(bytes.as_slice()).ok_or(Error::Corrupt(CORRUPT_PAGE))?;
        Ok(bytes)
    }

    fn settle<T>(&mut self, mut look: impl FnMut(&StoreRead<'_, Held>) -> Result<T, Miss>) -> Result<T, Error> {
        loop {
            self.snapshot.shared.check_fault()?;
            match look(&StoreRead::new(&self.held, self.state.accounts, self.state.small)) {
                Ok(value) => return Ok(value),
                Err(Miss::Need(id)) => {
                    let bytes = self.load(id)?;
                    if self.held.0.len() >= MOST_HELD {
                        self.held.0.clear();
                    }
                    self.held.0.insert(id, bytes);
                }
                Err(Miss::Corrupt) => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
            }
        }
    }
}

impl Snapshot {
    pub fn open(prefix: &[u8], base: Option<Layer>, code_len: u64, shared: Arc<Shared>) -> Result<Snapshot, Error> {
        let pages = File::open(prefix, b".pages", READ)?.ok_or(Error::Missing)?;
        let code_file = File::open(prefix, b".code", READ)?.ok_or(Error::Missing)?;
        let code_base = base.as_ref().map(Layer::code_base).transpose()?;
        let mut code = CodeStore::open_over(code_file.0, code_len, IndexFile::open(prefix, READ)?, code_base)?;
        code.close_indexes();
        Ok(Snapshot { pages, shared, code: std::sync::RwLock::new(code), _code_file: code_file, base })
    }

    pub fn advance_code(&self, new_len: u64) -> Result<(), Error> {
        self.shared.check_fault()?;
        let mut guard = locked(self.code.write());
        guard.advance_readonly(new_len)
    }

    pub fn code(&self, hash: &[u8; 32], out: &mut Vec<u8>) -> Result<bool, Error> {
        self.shared.check_fault()?;
        let guard = locked(self.code.read());
        guard.get(hash, out)
    }

    fn visit<'a>(&'a self, state: &'a CheckpointState) -> Visit<'a> {
        Visit { snapshot: self, state, held: Held::default() }
    }

    pub fn accounts_between(&self, state: &CheckpointState, start: &[u8; 32], end: Option<&[u8; 32]>, most: usize) -> Result<Vec<([u8; 32], AccountValue)>, Error> {
        let (mut out, mut cursor) = (Vec::new(), Cursor::new(start));
        self.visit(state).settle(|reader| {
            reader.scan_accounts(&mut cursor, end, |key, value| {
                out.push((*key, *value));
                out.len() <= most
            })
        })?;
        if out.len() > most { Err(Error::TooLarge) } else { Ok(out) }
    }

    pub fn slots_between(&self, state: &CheckpointState, account_key: &[u8; 32], ranges: &[([u8; 32], Option<[u8; 32]>)], most: usize) -> Result<Vec<Vec<([u8; 32], U256)>>, Error> {
        let mut visit = self.visit(state);
        let mut out = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            let (mut slots, mut cursor) = (Vec::new(), Cursor::new(start));
            visit.settle(|reader| {
                reader.scan_storage(account_key, &mut cursor, end.as_ref(), |key, value| {
                    slots.push((*key, value));
                    slots.len() <= most
                })
            })?;
            if slots.len() > most {
                return Err(Error::TooLarge);
            }
            out.push(slots);
        }
        Ok(out)
    }

    pub fn account_hashed(&self, state: &CheckpointState, key: &[u8; 32]) -> Result<Option<AccountValue>, Error> {
        self.visit(state).settle(|reader| Ok(reader.account(key)?.map(|(value, _)| value)))
    }

    pub fn slot_hashed(&self, state: &CheckpointState, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Error> {
        self.visit(state).settle(|reader| reader.slot_hashed(account_key, slot_key))
    }
}
