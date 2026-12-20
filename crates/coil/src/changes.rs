use crate::codec::{AccountValue, compare};
use std::cmp::Ordering;
use u256::U256;

#[derive(Clone, Copy)]
pub struct AccountChange {
    pub key: [u8; 32],
    pub address: [u8; 20],
    pub plain: bool,
    pub value: Option<AccountValue>,
}

#[derive(Clone, Copy)]
pub struct SlotChange {
    pub account_key: [u8; 32],
    pub slot_key: [u8; 32],
    pub address: [u8; 20],
    pub slot: [u8; 32],
    pub plain: bool,
    pub value: U256,
}

#[derive(Clone, Copy)]
pub struct CodeChange {
    pub hash: [u8; 32],
    pub start: usize,
    pub len: usize,
}

pub struct ChangeSet {
    pub accounts: Vec<AccountChange>,
    pub slots: Vec<SlotChange>,
    pub codes: Vec<CodeChange>,
    pub code_bytes: Vec<u8>,
    sealed: bool,
    unhashed_accounts: Vec<usize>,
    unhashed_slots: Vec<usize>,
}

fn ordering(order: i32) -> Ordering {
    if order < 0 {
        Ordering::Less
    } else if order > 0 {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

fn slot_order(left: &SlotChange, right: &SlotChange) -> i32 {
    let order = compare(left.account_key.as_slice(), right.account_key.as_slice());
    if order != 0 {
        return order;
    }
    compare(left.slot_key.as_slice(), right.slot_key.as_slice())
}

impl ChangeSet {
    pub fn new() -> ChangeSet {
        ChangeSet {
            accounts: Vec::new(),
            slots: Vec::new(),
            codes: Vec::new(),
            code_bytes: Vec::new(),
            sealed: true,
            unhashed_accounts: Vec::new(),
            unhashed_slots: Vec::new(),
        }
    }

    pub fn clear(&mut self) {
        self.accounts.clear();
        self.slots.clear();
        self.codes.clear();
        self.code_bytes.clear();
        self.unhashed_accounts.clear();
        self.unhashed_slots.clear();
        self.sealed = true;
    }

    pub fn is_empty(&self) -> bool {
        self.accounts.len() == 0 && self.slots.len() == 0 && self.codes.len() == 0
    }

    pub fn set_account(&mut self, address: &[u8; 20], value: &AccountValue) {
        self.unhashed_accounts.push(self.accounts.len());
        self.accounts.push(AccountChange { key: [0u8; 32], address: *address, plain: true, value: Some(*value) });
        self.sealed = false;
    }

    pub fn delete_account(&mut self, address: &[u8; 20]) {
        self.unhashed_accounts.push(self.accounts.len());
        self.accounts.push(AccountChange { key: [0u8; 32], address: *address, plain: true, value: None });
        self.sealed = false;
    }

    pub fn set_account_hashed(&mut self, key: &[u8; 32], value: &AccountValue) {
        self.accounts.push(AccountChange { key: *key, address: [0u8; 20], plain: false, value: Some(*value) });
        self.sealed = false;
    }

    pub fn delete_account_hashed(&mut self, key: &[u8; 32]) {
        self.accounts.push(AccountChange { key: *key, address: [0u8; 20], plain: false, value: None });
        self.sealed = false;
    }

    pub fn set_slot(&mut self, address: &[u8; 20], slot: &[u8; 32], value: U256) {
        self.unhashed_slots.push(self.slots.len());
        self.slots.push(SlotChange { account_key: [0u8; 32], slot_key: [0u8; 32], address: *address, slot: *slot, plain: true, value });
        self.sealed = false;
    }

    fn hash_keys(&mut self) {
        let accounts = self.unhashed_accounts.len();
        let slots = self.unhashed_slots.len();
        if accounts + slots == 0 {
            return;
        }
        let mut digests: Vec<[u8; 32]> = vec![[0u8; 32]; accounts + 2 * slots];
        {
            let mut inputs: Vec<&[u8]> = Vec::with_capacity(accounts + 2 * slots);
            let mut index = 0usize;
            while index < accounts {
                inputs.push(self.accounts[self.unhashed_accounts[index]].address.as_slice());
                index += 1;
            }
            index = 0;
            while index < slots {
                let change = &self.slots[self.unhashed_slots[index]];
                inputs.push(change.address.as_slice());
                inputs.push(change.slot.as_slice());
                index += 1;
            }
            keccak::keccak256_many(inputs.as_slice(), digests.as_mut_slice());
        }
        let mut index = 0usize;
        while index < accounts {
            self.accounts[self.unhashed_accounts[index]].key = digests[index];
            index += 1;
        }
        index = 0;
        while index < slots {
            let change = &mut self.slots[self.unhashed_slots[index]];
            change.account_key = digests[accounts + 2 * index];
            change.slot_key = digests[accounts + 2 * index + 1];
            index += 1;
        }
        self.unhashed_accounts.clear();
        self.unhashed_slots.clear();
    }

    pub fn set_slot_prehashed(
        &mut self,
        address: &[u8; 20],
        account_key: &[u8; 32],
        slot: &[u8; 32],
        slot_key: &[u8; 32],
        value: U256,
    ) {
        self.slots.push(SlotChange {
            account_key: *account_key,
            slot_key: *slot_key,
            address: *address,
            slot: *slot,
            plain: true,
            value,
        });
        self.sealed = false;
    }

    pub fn set_slot_hashed(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32], value: U256) {
        self.slots.push(SlotChange {
            account_key: *account_key,
            slot_key: *slot_key,
            address: [0u8; 20],
            slot: [0u8; 32],
            plain: false,
            value,
        });
        self.sealed = false;
    }

    pub fn add_code(&mut self, hash: &[u8; 32], code: &[u8]) {
        self.codes.push(CodeChange { hash: *hash, start: self.code_bytes.len(), len: code.len() });
        self.code_bytes.extend_from_slice(code);
    }

    pub fn encode(&mut self, out: &mut Vec<u8>) {
        self.seal();
        put(out, self.accounts.len() as u64);
        put(out, self.slots.len() as u64);
        put(out, self.codes.len() as u64);
        for change in self.accounts.iter() {
            out.extend_from_slice(&change.key);
            out.extend_from_slice(&change.address);
            out.push(change.plain as u8);
            match change.value {
                Some(value) => {
                    out.push(1);
                    put(out, value.nonce);
                    out.extend_from_slice(&value.balance.to_be_bytes());
                    out.extend_from_slice(&value.code_hash);
                    out.extend_from_slice(&value.storage_root);
                }
                None => out.push(0),
            }
        }
        for change in self.slots.iter() {
            out.extend_from_slice(&change.account_key);
            out.extend_from_slice(&change.slot_key);
            out.extend_from_slice(&change.address);
            out.extend_from_slice(&change.slot);
            out.push(change.plain as u8);
            out.extend_from_slice(&change.value.to_be_bytes());
        }
        for code in self.codes.iter() {
            out.extend_from_slice(&code.hash);
            put(out, code.len as u64);
            out.extend_from_slice(&self.code_bytes[code.start..code.start + code.len]);
        }
    }

    pub fn decode(&mut self, bytes: &[u8]) -> Option<usize> {
        self.clear();
        let mut reader = Cursor { bytes, at: 0 };
        let accounts = reader.word()? as usize;
        let slots = reader.word()? as usize;
        let codes = reader.word()? as usize;
        let mut index = 0usize;
        while index < accounts {
            let key = reader.array32()?;
            let address = reader.array20()?;
            let plain = reader.byte()? != 0;
            let value = if reader.byte()? != 0 {
                let nonce = reader.word()?;
                let balance = U256::from_be_slice(reader.take(32)?);
                let code_hash = reader.array32()?;
                let storage_root = reader.array32()?;
                Some(AccountValue { nonce, balance, code_hash, storage_root })
            } else {
                None
            };
            self.accounts.push(AccountChange { key, address, plain, value });
            index += 1;
        }
        index = 0;
        while index < slots {
            let account_key = reader.array32()?;
            let slot_key = reader.array32()?;
            let address = reader.array20()?;
            let slot = reader.array32()?;
            let plain = reader.byte()? != 0;
            let value = U256::from_be_slice(reader.take(32)?);
            self.slots.push(SlotChange { account_key, slot_key, address, slot, plain, value });
            index += 1;
        }
        index = 0;
        while index < codes {
            let hash = reader.array32()?;
            let len = reader.word()? as usize;
            let start = self.code_bytes.len();
            self.code_bytes.extend_from_slice(reader.take(len)?);
            self.codes.push(CodeChange { hash, start, len });
            index += 1;
        }
        self.sealed = true;
        Some(reader.at)
    }

    pub fn seal(&mut self) {
        if self.sealed {
            return;
        }
        self.hash_keys();
        self.accounts.sort_by(|left, right| ordering(compare(left.key.as_slice(), right.key.as_slice())));
        let mut kept = 0usize;
        let mut index = 0usize;
        while index < self.accounts.len() {
            if kept > 0 && self.accounts[kept - 1].key == self.accounts[index].key {
                self.accounts[kept - 1] = self.accounts[index];
            } else {
                self.accounts[kept] = self.accounts[index];
                kept += 1;
            }
            index += 1;
        }
        self.accounts.truncate(kept);
        self.slots.sort_by(|left, right| ordering(slot_order(left, right)));
        kept = 0;
        index = 0;
        while index < self.slots.len() {
            if kept > 0 && slot_order(&self.slots[kept - 1], &self.slots[index]) == 0 {
                self.slots[kept - 1] = self.slots[index];
            } else {
                self.slots[kept] = self.slots[index];
                kept += 1;
            }
            index += 1;
        }
        self.slots.truncate(kept);
        self.sealed = true;
    }
}

fn put(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.bytes.len() - self.at < len {
            return None;
        }
        let out = &self.bytes[self.at..self.at + len];
        self.at += len;
        Some(out)
    }

    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn word(&mut self) -> Option<u64> {
        let mut out = [0u8; 8];
        out.copy_from_slice(self.take(8)?);
        Some(u64::from_le_bytes(out))
    }

    fn array20(&mut self) -> Option<[u8; 20]> {
        let mut out = [0u8; 20];
        out.copy_from_slice(self.take(20)?);
        Some(out)
    }

    fn array32(&mut self) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.take(32)?);
        Some(out)
    }
}
