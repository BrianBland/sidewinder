use coil::{Error, Store, EMPTY_STORAGE_ROOT};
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
