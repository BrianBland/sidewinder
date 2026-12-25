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
        let mut words: Vec<AtomicU64> = Vec::with_capacity(len / 64 + 1);
        while words.len() * 64 < len {
            words.push(AtomicU64::new(0));
        }
        Marks { words, len }
    }

    fn set(&self, at: usize) {
        let bit = 1u64 << (at % 64);
        if self.words[at / 64].load(Ordering::Relaxed) & bit == 0 {
            self.words[at / 64].fetch_or(bit, Ordering::Relaxed);
        }
    }

    fn full(&self) -> bool {
        let mut count: usize = 0;
        for word in self.words.iter() {
            count += word.load(Ordering::Relaxed).count_ones() as usize;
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
        let mut found: u32 = 0;
        for write in writes.iter() {
            if write.balance.is_none() && write.nonce.is_none() && write.code.is_none() && write.storage.len() == 0 {
                continue;
            }
            let entry = match self.list.place(&write.address) {
                Some(place) => &self.list.accounts[place],
                None => return false,
            };
            if let Some(balance) = write.balance {
                if exactly(entry.balances.within(self.list.balances.as_slice()), index) != Some(balance) {
                    return false;
                }
                found += 1;
            }
            if let Some(nonce) = write.nonce {
                if exactly(entry.nonces.within(self.list.nonces.as_slice()), index) != Some(nonce) {
                    return false;
                }
                found += 1;
            }
            if let Some(code) = write.code {
                if code_at(entry.codes.within(self.list.codes.as_slice()), index) != Some(code) {
                    return false;
                }
                found += 1;
            }
            for slot in write.storage.iter() {
                let at = match self.list.slot_place(entry, &slot.key) {
                    Some(at) => at,
                    None => return false,
                };
                if exactly(self.list.slots[at].values.within(self.list.values.as_slice()), index) != Some(slot.value) {
                    return false;
                }
                found += 1;
            }
        }
        found == self.list.weights[index as usize]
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
        let entry = match self.list.place(address) {
            Some(place) => &self.list.accounts[place],
            None => return false,
        };
        if let Some(at) = self.list.slot_place(entry, key) {
            self.slots.set(at);
            return true;
        }
        match self.list.read_place(entry, key) {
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
