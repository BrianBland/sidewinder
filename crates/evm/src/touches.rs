use u256::{slot::whole, U256};

use crate::journal::Journal;
use crate::types::{Address, Database};

#[derive(Default)]
pub struct Touches {
    on: bool,
    listed: bool,
    seen: Vec<bool>,
    accounts: Vec<u32>,
    slots: Vec<(u32, U256)>,
    doomed: Vec<usize>,
}

impl<D: Database> Journal<D> {
    pub fn record_touches(&mut self, on: bool) {
        self.touches = Touches { on, ..Touches::default() };
    }

    pub fn bequeath(&mut self, account: usize, heir: usize) {
        let balance = self.balance(account);
        let _ = self.transfer(account, heir, balance);
        if self.is_created_in_tx(account) {
            self.doom(account);
            self.touches.doomed.push(account);
        }
    }

    pub fn bury(&mut self) {
        for account in std::mem::take(&mut self.touches.doomed) {
            if !self.account(account).destroyed || self.balance(account).is_zero() {
                continue;
            }
            self.set_nonce(account, 0);
            self.clear_code(account);
            for slot in 0..self.account(account).slots.len() {
                if !self.account(account).slots[slot].present.is_zero() {
                    let _ = self.sstore_at(account, slot, U256::ZERO);
                }
            }
            self.spare(account);
        }
    }

    pub fn list_slot(&mut self, address: &Address, key: U256) {
        self.touches.listed = true;
        self.warm_slot(address, key);
    }

    #[inline]
    pub fn note_account(&mut self, account: usize) {
        if !self.touches.on {
            return;
        }
        if self.touches.seen.len() <= account {
            self.touches.seen.resize(account + 1, false);
        }
        if !self.touches.seen[account] {
            self.touches.seen[account] = true;
            self.touches.accounts.push(account as u32);
        }
    }

    pub fn note_address(&mut self, address: &Address) {
        let account = self.load_account(address);
        self.note_account(account);
    }

    #[inline]
    pub fn note_slot(&mut self, account: usize, key: U256, cold: bool) {
        if self.touches.on && (cold || self.touches.listed) {
            self.touches.slots.push((account as u32, whole(key)));
        }
    }

    pub fn take_touches(&mut self) -> (Vec<Address>, Vec<(Address, U256)>) {
        let on = self.touches.on;
        let touches = std::mem::replace(&mut self.touches, Touches { on, ..Touches::default() });
        let mut accounts: Vec<Address> = touches.accounts.iter().map(|account| self.address_of(*account as usize)).collect();
        accounts.sort_unstable();
        let mut slots: Vec<(Address, U256)> =
            touches.slots.iter().map(|(account, key)| (self.address_of(*account as usize), *key)).collect();
        slots.sort_unstable_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.0.iter().rev().cmp(right.1.0.iter().rev())));
        slots.dedup();
        (accounts, slots)
    }
}
