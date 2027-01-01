use std::collections::VecDeque;

use coil::{Error, Leaves, Reach, Store, EMPTY_STORAGE_ROOT};
use rootd::subtrie::encode_slot_leaf;
use trie::HashBuilder;
use u256::U256;

pub struct StorageMismatch {
    pub account_key: [u8; 32],
    pub stored: [u8; 32],
    pub computed: [u8; 32],
    pub slots: u64,
}

pub(crate) struct StorageRoot {
    builder: HashBuilder,
    leaf: Vec<u8>,
    leaves: u64,
}

impl StorageRoot {
    pub(crate) fn new() -> StorageRoot {
        StorageRoot { builder: HashBuilder::new(), leaf: Vec::with_capacity(34), leaves: 0 }
    }

    pub(crate) fn reset(&mut self) {
        self.builder.reset();
        self.leaves = 0;
    }

    pub(crate) fn add(&mut self, slot: &[u8; 32], value: &U256) -> Result<(), Error> {
        if value.is_zero() {
            return Ok(());
        }
        self.leaf.clear();
        encode_slot_leaf(&mut self.leaf, *value);
        self.builder.add_leaf(slot.as_slice(), self.leaf.as_slice()).map_err(|_| Error::Corrupt(0x5c))?;
        self.leaves += 1;
        Ok(())
    }

    pub(crate) fn finish(&mut self) -> ([u8; 32], u64) {
        (if self.leaves == 0 { EMPTY_STORAGE_ROOT } else { self.builder.root() }, self.leaves)
    }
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
    root: StorageRoot,
    begun: Option<(u64, [u8; 32])>,
    pub accounts: u64,
    pub slots: u64,
    pub passed: u64,
    pub most: u64,
}

impl RelaidCheck {
    pub fn new() -> RelaidCheck {
        RelaidCheck { due: VecDeque::new(), queued: keyed::HashSet::default(), turn: 0, root: StorageRoot::new(), begun: None, accounts: 0, slots: 0, passed: 0, most: MOST_SLOTS }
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
            let from = match self.begun {
                Some((seen, from)) if seen == lsn => from,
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
                    self.root.reset();
                    [0u8; 32]
                }
            };
            let root = &mut self.root;
            let mut resume: Option<[u8; 32]> = None;
            let mut added: Result<(), Error> = Ok(());
            let scanned = store.scan_storage(&key, &from, None, &mut |slot, value| {
                if left == 0 {
                    resume = Some(*slot);
                    return false;
                }
                left -= 1;
                added = root.add(slot, &value);
                added.is_ok()
            });
            self.begun = None;
            match scanned.and(added) {
                Ok(()) => {}
                Err(Error::PoolFull) => return Ok(None),
                Err(error) => return Err(error),
            }
            if let Some(next) = resume {
                self.begun = Some((lsn, next));
                return Ok(None);
            }
            left = left.saturating_sub(1);
            let (computed, slots) = self.root.finish();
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
    let mut root = StorageRoot::new();
    let mut slots_total = 0u64;
    for key in keys.iter() {
        let stored = match store.account_hashed(key)? {
            Some(value) => value.storage_root,
            None => EMPTY_STORAGE_ROOT,
        };
        root.reset();
        let mut added: Result<(), Error> = Ok(());
        store.scan_storage(key, &[0u8; 32], None, &mut |slot, value| {
            added = root.add(slot, &value);
            added.is_ok()
        })?;
        added?;
        let (computed, slots) = root.finish();
        slots_total += slots;
        if computed != stored {
            return Ok(Err(StorageMismatch { account_key: *key, stored, computed, slots }));
        }
    }
    Ok(Ok(slots_total))
}
