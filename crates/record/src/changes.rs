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
    spare_accounts: Vec<AccountChange>,
    spare_slots: Vec<SlotChange>,
    pub renewed: Vec<[u8; 20]>,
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

fn head(key: &[u8; 32]) -> u64 {
    u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]])
}

fn gather<T: Copy>(from: &[T], to: &mut Vec<T>, order: impl Iterator<Item = u32>, compared: impl Fn(&T, &T) -> i32) -> Option<bool> {
    to.clear();
    for index in order {
        let change = from.get(index as usize)?;
        match to.last_mut() {
            Some(last) => match compared(last, change) {
                0 => *last = *change,
                order if order > 0 => return Some(false),
                _ => to.push(*change),
            },
            None => to.push(*change),
        }
    }
    Some(true)
}

fn account_order(left: &AccountChange, right: &AccountChange) -> i32 {
    compare(left.key.as_slice(), right.key.as_slice())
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
            spare_accounts: Vec::new(),
            spare_slots: Vec::new(),
            renewed: Vec::new(),
        }
    }

    pub fn clear(&mut self) {
        self.accounts.clear();
        self.slots.clear();
        self.codes.clear();
        self.code_bytes.clear();
        self.unhashed_accounts.clear();
        self.unhashed_slots.clear();
        self.renewed.clear();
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

    pub fn renew_account(&mut self, address: &[u8; 20], value: &AccountValue) {
        self.renewed.push(*address);
        self.set_account(address, value);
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

    fn hash_keys(&mut self) -> Option<()> {
        let accounts = self.unhashed_accounts.len();
        let slots = self.unhashed_slots.len();
        if accounts == 0 && slots == 0 {
            return Some(());
        }
        let capacity = accounts.checked_add(slots.checked_mul(2)?)?;
        if capacity > isize::MAX as usize / 32 {
            return None;
        }
        let mut digests: Vec<[u8; 32]> = vec![[0u8; 32]; capacity];
        {
            let mut inputs: Vec<&[u8]> = Vec::with_capacity(capacity);
            for &index in self.unhashed_accounts.iter() {
                inputs.push(self.accounts.get(index)?.address.as_slice());
            }
            let mut previous = None;
            for &index in self.unhashed_slots.iter() {
                let change = self.slots.get(index)?;
                if previous != Some(change.address) {
                    inputs.push(change.address.as_slice());
                    previous = Some(change.address);
                }
                inputs.push(change.slot.as_slice());
            }
            keccak::keccak256_many(inputs.as_slice(), digests.get_mut(..inputs.len())?);
        }
        let mut hashes = digests.iter();
        for &index in self.unhashed_accounts.iter() {
            self.accounts.get_mut(index)?.key = *hashes.next()?;
        }
        let mut previous = None;
        let mut owner = [0u8; 32];
        for &index in self.unhashed_slots.iter() {
            let change = self.slots.get_mut(index)?;
            if previous != Some(change.address) {
                owner = *hashes.next()?;
                previous = Some(change.address);
            }
            change.account_key = owner;
            change.slot_key = *hashes.next()?;
        }
        self.unhashed_accounts.clear();
        self.unhashed_slots.clear();
        Some(())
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

    pub fn seal(&mut self) -> Option<()> {
        if self.sealed {
            return Some(());
        }
        if self.accounts.len() > u32::MAX as usize || self.slots.len() > u32::MAX as usize {
            return None;
        }
        self.hash_keys()?;
        let accounts = &self.accounts;
        let mut order: Vec<(u64, u32)> = accounts.iter().enumerate().map(|(index, change)| (head(&change.key), index as u32)).collect();
        order.sort_unstable();
        while !gather(accounts, &mut self.spare_accounts, order.iter().map(|entry| entry.1), account_order)? {
            order.sort_unstable_by(|left, right| {
                match (accounts.get(left.1 as usize), accounts.get(right.1 as usize)) {
                    (Some(a), Some(b)) => ordering(account_order(a, b)).then(left.1.cmp(&right.1)),
                    _ => left.1.cmp(&right.1),
                }
            });
        }
        std::mem::swap(&mut self.accounts, &mut self.spare_accounts);
        let slots = &self.slots;
        let mut order: Vec<(u64, u64, u32)> = slots.iter().enumerate().map(|(index, change)| (head(&change.account_key), head(&change.slot_key), index as u32)).collect();
        order.sort_unstable();
        while !gather(slots, &mut self.spare_slots, order.iter().map(|entry| entry.2), slot_order)? {
            order.sort_unstable_by(|left, right| {
                match (slots.get(left.2 as usize), slots.get(right.2 as usize)) {
                    (Some(a), Some(b)) => ordering(slot_order(a, b)).then(left.2.cmp(&right.2)),
                    _ => left.2.cmp(&right.2),
                }
            });
        }
        std::mem::swap(&mut self.slots, &mut self.spare_slots);
        self.sealed = true;
        Some(())
    }
}
