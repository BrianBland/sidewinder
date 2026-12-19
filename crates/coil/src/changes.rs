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
