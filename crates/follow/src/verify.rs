use coil::{Error, Leaves, Store, EMPTY_STORAGE_ROOT};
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
