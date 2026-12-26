use std::collections::VecDeque;

use coil::{Error, Reach, Store, EMPTY_STORAGE_ROOT};
use trie::HashBuilder;
use u256::U256;

pub struct StorageMismatch {
    pub account_key: [u8; 32],
    pub stored: [u8; 32],
    pub computed: [u8; 32],
    pub slots: u64,
}

pub fn slot_leaf(leaf: &mut Vec<u8>, value: &U256) {
    let bytes = value.to_be_bytes();
    let mut start = 0usize;
    while bytes[start] == 0 {
        start += 1;
    }
    leaf.clear();
    rlp::encode_bytes(leaf, &bytes[start..]);
}

pub fn storage_root_of(store: &mut Store, builder: &mut HashBuilder, account_key: &[u8; 32]) -> Result<([u8; 32], u64), Error> {
    builder.reset();
    let mut leaf = Vec::with_capacity(34);
    let mut slots = 0u64;
    let mut failed = false;
    store.scan_storage(account_key, &[0u8; 32], None, |slot, value| {
        if value.is_zero() {
            return true;
        }
        slot_leaf(&mut leaf, &value);
        if builder.add_leaf(slot.as_slice(), leaf.as_slice()).is_err() {
            failed = true;
            return false;
        }
        slots += 1;
        true
    })?;
    if failed {
        return Err(Error::Corrupt(0x5c));
    }
    Ok((if slots == 0 { EMPTY_STORAGE_ROOT } else { builder.root() }, slots))
}

const AHEAD: usize = 128;
const AHEAD_PAGES: u64 = 256;
const MOST_SLOTS: u64 = 1 << 16;

struct Due {
    key: [u8; 32],
    asked: bool,
}

pub struct RelaidCheck {
    due: VecDeque<Due>,
    queued: keyed::HashSet<[u8; 32]>,
    turn: u64,
    builder: HashBuilder,
    leaf: Vec<u8>,
    begun: Option<(u64, [u8; 32], u64)>,
    pub accounts: u64,
    pub slots: u64,
    pub passed: u64,
    pub most: u64,
}

impl RelaidCheck {
    pub fn new() -> RelaidCheck {
        RelaidCheck { due: VecDeque::new(), queued: keyed::HashSet::default(), turn: 0, builder: HashBuilder::new(), leaf: Vec::with_capacity(34), begun: None, accounts: 0, slots: 0, passed: 0, most: MOST_SLOTS }
    }

    pub fn add(&mut self, keys: &[[u8; 32]], one_in: u64) {
        for key in keys {
            self.turn += 1;
            if self.turn % one_in != 0 {
                self.passed += 1;
            } else if self.queued.insert(*key) {
                self.due.push_back(Due { key: *key, asked: false });
            }
        }
    }

    fn done(&mut self) {
        if let Some(due) = self.due.pop_front() {
            self.queued.remove(&due.key);
        }
    }

    pub fn waiting(&self) -> usize {
        self.due.len()
    }

    fn look_ahead(&mut self, store: &mut Store) -> Result<(), Error> {
        for due in self.due.iter_mut().take(AHEAD) {
            if !due.asked {
                due.asked = !matches!(store.reach_range(Some(&due.key), &[0u8; 32], None, AHEAD_PAGES)?, Reach::Shut(_));
            }
        }
        Ok(())
    }

    pub fn step(&mut self, store: &mut Store, limit: u64) -> Result<Option<StorageMismatch>, Error> {
        let mut left = limit;
        while left > 0 {
            self.look_ahead(store)?;
            let key = match self.due.front() {
                Some(due) => due.key,
                None => return Ok(None),
            };
            let lsn = store.lsn();
            let (from, before) = match self.begun {
                Some((seen, from, before)) if seen == lsn => (from, before),
                _ => {
                    match store.most_slots(&key) {
                        Ok(slots) if slots <= self.most => {}
                        Ok(_) => {
                            self.done();
                            self.passed += 1;
                            continue;
                        }
                        Err(Error::PoolFull) => return Ok(None),
                        Err(error) => return Err(error),
                    }
                    self.builder.reset();
                    ([0u8; 32], 0)
                }
            };
            let (builder, leaf) = (&mut self.builder, &mut self.leaf);
            let mut slots = before;
            let mut resume: Option<[u8; 32]> = None;
            let mut failed = false;
            let scanned = store.scan_storage(&key, &from, None, |slot, value| {
                if left == 0 {
                    resume = Some(*slot);
                    return false;
                }
                left -= 1;
                if value.is_zero() {
                    return true;
                }
                slot_leaf(leaf, &value);
                failed = builder.add_leaf(slot.as_slice(), leaf.as_slice()).is_err();
                slots += 1;
                !failed
            });
            self.begun = None;
            match scanned {
                Ok(()) if failed => return Err(Error::Corrupt(0x5c)),
                Ok(()) => {}
                Err(Error::PoolFull) => return Ok(None),
                Err(error) => return Err(error),
            }
            if let Some(next) = resume {
                self.begun = Some((lsn, next, slots));
                return Ok(None);
            }
            left = left.saturating_sub(1);
            let computed = if slots == 0 { EMPTY_STORAGE_ROOT } else { self.builder.root() };
            let stored = match store.account_hashed(&key) {
                Ok(Some(value)) => value.storage_root,
                Ok(None) => EMPTY_STORAGE_ROOT,
                Err(Error::PoolFull) => return Ok(None),
                Err(error) => return Err(error),
            };
            self.done();
            self.accounts += 1;
            self.slots += slots;
            if computed != stored {
                return Ok(Some(StorageMismatch { account_key: key, stored, computed, slots }));
            }
        }
        Ok(None)
    }
}

pub fn verify_storage_roots(store: &mut Store, keys: &[[u8; 32]]) -> Result<Result<u64, StorageMismatch>, Error> {
    let mut builder = HashBuilder::new();
    let mut slots_total = 0u64;
    let mut index = 0usize;
    while index < keys.len() {
        let key = &keys[index];
        index += 1;
        let stored = match store.account_hashed(key)? {
            Some(value) => value.storage_root,
            None => EMPTY_STORAGE_ROOT,
        };
        let (computed, slots) = storage_root_of(store, &mut builder, key)?;
        slots_total += slots;
        if computed != stored {
            return Ok(Err(StorageMismatch { account_key: *key, stored, computed, slots }));
        }
    }
    Ok(Ok(slots_total))
}
