use std::hash::{BuildHasher, Hasher};

use keyed::Keyed;
use u256::U256;

use crate::codec::AccountValue;

const WAYS: usize = 4;

#[derive(Clone, Copy)]
struct AccountEntry {
    generation: u32,
    referenced: bool,
    exists: bool,
    address: [u8; 20],
    key: [u8; 32],
    value: AccountValue,
}

#[derive(Clone, Copy)]
struct SlotEntry {
    generation: u32,
    referenced: bool,
    address: [u8; 20],
    slot: [u8; 32],
    account_key: [u8; 32],
    slot_key: [u8; 32],
    value: U256,
}

pub struct HotCache {
    generation: u32,
    accounts: Vec<AccountEntry>,
    slots: Vec<SlotEntry>,
    account_mask: usize,
    slot_mask: usize,
    keyed: Keyed,
}

fn address_hash(keyed: &Keyed, address: &[u8; 20]) -> u64 {
    let mut hasher = keyed.build_hasher();
    hasher.write(address.as_slice());
    hasher.finish()
}

fn slot_hash(keyed: &Keyed, address: &[u8; 20], slot: &[u8; 32]) -> u64 {
    let mut hasher = keyed.build_hasher();
    hasher.write(address.as_slice());
    hasher.write(slot.as_slice());
    hasher.finish()
}

fn power_of_two(sets: usize) -> usize {
    let mut size = 1usize;
    while size < sets {
        size *= 2;
    }
    size
}

impl HotCache {
    pub fn new(account_sets: usize, slot_sets: usize) -> HotCache {
        let account_sets = power_of_two(account_sets);
        let slot_sets = power_of_two(slot_sets);
        let mut cache = HotCache {
            generation: 1,
            accounts: Vec::new(),
            slots: Vec::new(),
            account_mask: account_sets - 1,
            slot_mask: slot_sets - 1,
            keyed: Keyed::default(),
        };
        cache.accounts.resize(
            account_sets * WAYS,
            AccountEntry {
                generation: 0,
                referenced: false,
                exists: false,
                address: [0u8; 20],
                key: [0u8; 32],
                value: AccountValue::empty(),
            },
        );
        cache.slots.resize(
            slot_sets * WAYS,
            SlotEntry {
                generation: 0,
                referenced: false,
                address: [0u8; 20],
                slot: [0u8; 32],
                account_key: [0u8; 32],
                slot_key: [0u8; 32],
                value: U256::ZERO,
            },
        );
        cache
    }

    pub fn clear(&mut self) {
        self.generation += 1;
    }

    fn account_at(&self, address: &[u8; 20]) -> (usize, Option<usize>) {
        let base = (address_hash(&self.keyed, address) as usize & self.account_mask) * WAYS;
        let mut way = 0usize;
        while way < WAYS {
            let entry = &self.accounts[base + way];
            if entry.generation == self.generation && entry.address == *address {
                return (base, Some(base + way));
            }
            way += 1;
        }
        (base, None)
    }

    pub fn account(&mut self, address: &[u8; 20]) -> Option<([u8; 32], Option<AccountValue>)> {
        match self.account_at(address).1 {
            Some(at) => {
                self.accounts[at].referenced = true;
                let entry = &self.accounts[at];
                Some((entry.key, if entry.exists { Some(entry.value) } else { None }))
            }
            None => None,
        }
    }

    pub fn put_account(&mut self, address: &[u8; 20], key: &[u8; 32], value: Option<AccountValue>) {
        let (base, found) = self.account_at(address);
        let at = match found {
            Some(at) => at,
            None => {
                let mut victim = base + WAYS;
                let mut way = 0usize;
                while way < WAYS {
                    if self.accounts[base + way].generation != self.generation {
                        victim = base + way;
                        break;
                    }
                    way += 1;
                }
                way = 0;
                while victim == base + WAYS {
                    let entry = &mut self.accounts[base + way % WAYS];
                    if !entry.referenced || way >= WAYS {
                        victim = base + way % WAYS;
                    } else {
                        entry.referenced = false;
                        way += 1;
                    }
                }
                victim
            }
        };
        let entry = &mut self.accounts[at];
        entry.generation = self.generation;
        entry.referenced = found.is_some();
        entry.address = *address;
        entry.key = *key;
        entry.exists = value.is_some();
        if let Some(value) = value {
            entry.value = value;
        }
    }

    fn slot_at(&self, address: &[u8; 20], slot: &[u8; 32]) -> (usize, Option<usize>) {
        let base = (slot_hash(&self.keyed, address, slot) as usize & self.slot_mask) * WAYS;
        let mut way = 0usize;
        while way < WAYS {
            let entry = &self.slots[base + way];
            if entry.generation == self.generation && entry.address == *address && entry.slot == *slot {
                return (base, Some(base + way));
            }
            way += 1;
        }
        (base, None)
    }

    pub fn slot(&mut self, address: &[u8; 20], slot: &[u8; 32]) -> Option<U256> {
        match self.slot_at(address, slot).1 {
            Some(at) => {
                self.slots[at].referenced = true;
                Some(self.slots[at].value)
            }
            None => None,
        }
    }

    pub fn put_slot(&mut self, address: &[u8; 20], slot: &[u8; 32], account_key: &[u8; 32], slot_key: &[u8; 32], value: U256) {
        let (base, found) = self.slot_at(address, slot);
        let at = match found {
            Some(at) => at,
            None => {
                let mut victim = base + WAYS;
                let mut way = 0usize;
                while way < WAYS {
                    if self.slots[base + way].generation != self.generation {
                        victim = base + way;
                        break;
                    }
                    way += 1;
                }
                way = 0;
                while victim == base + WAYS {
                    let entry = &mut self.slots[base + way % WAYS];
                    if !entry.referenced || way >= WAYS {
                        victim = base + way % WAYS;
                    } else {
                        entry.referenced = false;
                        way += 1;
                    }
                }
                victim
            }
        };
        let entry = &mut self.slots[at];
        entry.generation = self.generation;
        entry.referenced = found.is_some();
        entry.address = *address;
        entry.slot = *slot;
        entry.account_key = *account_key;
        entry.slot_key = *slot_key;
        entry.value = value;
    }
}
