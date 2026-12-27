use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use evm::Address;
use executor::AccountWrite;
use u256::U256;

use crate::list::code_at;
use crate::list::exactly;
use crate::list::Bal;

struct Marks {
    words: Vec<AtomicU64>,
    len: usize,
}

impl Marks {
    fn new(len: usize) -> Marks {
        let count = len / 64 + 1;
        let mut words: Vec<AtomicU64> = Vec::with_capacity(count);
        while words.len() < count {
            words.push(AtomicU64::new(0));
        }
        Marks { words, len }
    }

    fn set(&self, at: usize) {
        let bit = 1u64 << (at % 64);
        if let Some(word) = self.words.get(at / 64) {
            if word.load(Ordering::Relaxed) & bit == 0 {
                word.fetch_or(bit, Ordering::Relaxed);
            }
        }
    }

    fn full(&self) -> bool {
        let mut count: usize = 0;
        for word in self.words.iter() {
            count = count.wrapping_add(word.load(Ordering::Relaxed).count_ones() as usize);
        }
        count == self.len
    }
}

pub struct Audit<'s, 'a> {
    list: &'s Bal<'a>,
    accounts: Marks,
    slots: Marks,
    reads: Marks,
}

impl<'s, 'a> Audit<'s, 'a> {
    pub fn new(list: &'s Bal<'a>) -> Audit<'s, 'a> {
        Audit {
            list,
            accounts: Marks::new(list.accounts.len()),
            slots: Marks::new(list.slots.len()),
            reads: Marks::new(list.reads.len()),
        }
    }

    pub fn writes(&self, index: u32, writes: &[AccountWrite]) -> bool {
        if index > self.list.last {
            return false;
        }
        let mut left = match self.list.weights.get(index as usize) {
            Some(weight) => *weight,
            None => return false,
        };
        for write in writes.iter() {
            if write.balance.is_none() && write.nonce.is_none() && write.code.is_none() && write.storage.len() == 0 {
                continue;
            }
            let place = match self.list.place(&write.address) {
                Some(place) => place,
                None => return false,
            };
            let entry = &self.list.accounts[place];
            if let Some(balance) = write.balance {
                if left == 0 || exactly(self.list.balances_of(entry), index) != Some(balance) {
                    return false;
                }
                left -= 1;
            }
            if let Some(nonce) = write.nonce {
                if left == 0 || exactly(self.list.nonces_of(entry), index) != Some(nonce) {
                    return false;
                }
                left -= 1;
            }
            if let Some(code) = write.code {
                if left == 0 || code_at(self.list.codes_of(entry), index) != Some(code) {
                    return false;
                }
                left -= 1;
            }
            for slot in write.storage.iter() {
                let changed = match self.list.slot_spot(place, &slot.key) {
                    Some(at) => self.list.slots.get(at),
                    None => None,
                };
                let values = match changed {
                    Some(changed) => self.list.values_of(changed),
                    None => return false,
                };
                if left == 0 || exactly(values, index) != Some(slot.value) {
                    return false;
                }
                left -= 1;
            }
        }
        left == 0
    }

    pub fn touched_account(&self, address: &Address) -> bool {
        match self.list.place(address) {
            Some(place) => {
                self.accounts.set(place);
                true
            }
            None => false,
        }
    }

    pub fn touched_slot(&self, address: &Address, key: &U256) -> bool {
        let place = match self.list.place(address) {
            Some(place) => place,
            None => return false,
        };
        if let Some(at) = self.list.slot_spot(place, key) {
            self.slots.set(at);
            return true;
        }
        match self.list.read_spot(place, key) {
            Some(at) => {
                self.reads.set(at);
                true
            }
            None => false,
        }
    }

    pub fn complete(&self) -> bool {
        self.accounts.full() && self.slots.full() && self.reads.full()
    }
}
