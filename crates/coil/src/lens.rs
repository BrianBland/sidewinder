use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::codec::{AccountValue, Locator};
use crate::hot::{HotAccount, HotCache};
use crate::pool::Index;
use crate::segment::Segment;
use crate::sieve::{ACCOUNTS, Filters, rules_out};
use crate::view::StoreRead;
use u256::U256;

pub const STRIPES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Glance<T> {
    Held(T),
    Away,
}

#[derive(Clone, Copy)]
pub(crate) enum Find {
    Account { address: [u8; 20], account: HotAccount },
    Slot { address: [u8; 20], slot: [u8; 32], value: U256, account_key: [u8; 32], slot_key: [u8; 32], sieved: bool },
}

#[repr(align(64))]
pub(crate) struct Stripe {
    finds: Mutex<Vec<Find>>,
    accounts: AtomicU64,
    slots: AtomicU64,
}

pub(crate) struct Tally {
    pub accounts: u64,
    pub slots: u64,
}

pub struct Lens {
    pub(crate) index: Arc<Index>,
    pub(crate) hot: HotCache,
    pub(crate) filters: Filters,
    pub(crate) answering: bool,
    pub(crate) accounts: Segment,
    pub(crate) small: Segment,
    pub(crate) stripes: Vec<Stripe>,
    pub(crate) stirred: AtomicU64,
}

fn locked(finds: &Mutex<Vec<Find>>) -> MutexGuard<'_, Vec<Find>> {
    match finds.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub(crate) fn stripes() -> Vec<Stripe> {
    let mut stripes = Vec::with_capacity(STRIPES);
    while stripes.len() < STRIPES {
        stripes.push(Stripe { finds: Mutex::new(Vec::new()), accounts: AtomicU64::new(0), slots: AtomicU64::new(0) });
    }
    stripes
}

impl Lens {
    pub fn reader(&self) -> StoreRead<'_> {
        StoreRead::new(&self.index, self.accounts, self.small)
    }

    pub(crate) fn rules_out(&self, account_key: &[u8; 32], slot_key: &[u8; 32], home: Option<Segment>) -> bool {
        if self.index.is_faulted() {
            return false;
        }
        self.answering && rules_out(&self.filters, account_key, slot_key, || home.is_none_or(|segment| segment.page_of(slot_key).is_some_and(|id| !self.reader().holds(id))))
    }

    fn note(&self, stripe: usize, find: Find) {
        let stripe = stripe % STRIPES;
        match self.stripes.get(stripe) {
            Some(bucket) => {
                locked(&bucket.finds).push(find);
                self.stirred.fetch_or(1 << stripe, Ordering::Release);
            }
            None => self.index.fault.trip(),
        }
    }

    pub fn account(&self, stripe: usize, address: &[u8; 20]) -> Glance<Option<AccountValue>> {
        if self.index.is_faulted() {
            return Glance::Away;
        }
        if let Some(account) = self.hot.account(address) {
            if let Some(bucket) = self.stripes.get(stripe % STRIPES) {
                bucket.accounts.fetch_add(1, Ordering::Relaxed);
            }
            return Glance::Held(account.value);
        }
        let key = keccak::keccak256_20(address);
        let (value, locator) = if self.rules_out(&ACCOUNTS, &key, Some(self.accounts)) {
            (None, Locator::none())
        } else {
            match self.reader().account(&key) {
                Ok(Some((value, locator))) => (Some(value), locator),
                Ok(None) => (None, Locator::none()),
                Err(_) => return Glance::Away,
            }
        };
        self.note(stripe, Find::Account { address: *address, account: HotAccount { key, value, locator: Some(locator) } });
        Glance::Held(value)
    }

    pub fn slot(&self, stripe: usize, address: &[u8; 20], slot: &[u8; 32]) -> Glance<U256> {
        if self.index.is_faulted() {
            return Glance::Away;
        }
        if let Some(value) = self.hot.slot(address, slot) {
            if let Some(bucket) = self.stripes.get(stripe % STRIPES) {
                bucket.slots.fetch_add(1, Ordering::Relaxed);
            }
            return Glance::Held(value);
        }
        let (account_key, locator) = match self.hot.account(address) {
            Some(account) => (account.key, account.locator),
            None => (keccak::keccak256_20(address), None),
        };
        let slot_key = keccak::keccak256_32(slot);
        let sieved = self.rules_out(&account_key, &slot_key, locator.and_then(|locator| locator.extent_segment()));
        let value = if sieved {
            U256::ZERO
        } else {
            let reader = self.reader();
            let locator = match locator {
                Some(locator) => locator,
                None => match reader.account(&account_key) {
                    Ok(Some((_, locator))) => locator,
                    Ok(None) => Locator::none(),
                    Err(_) => return Glance::Away,
                },
            };
            match reader.slot(&locator, &account_key, &slot_key) {
                Ok(value) => value,
                Err(_) => return Glance::Away,
            }
        };
        self.note(stripe, Find::Slot { address: *address, slot: *slot, value, account_key, slot_key, sieved });
        Glance::Held(value)
    }

    pub(crate) fn gather(&self, out: &mut Vec<Find>) -> bool {
        if self.stirred.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let mut stirred = self.stirred.swap(0, Ordering::Acquire);
        while stirred != 0 {
            let stripe = stirred.trailing_zeros() as usize;
            stirred &= stirred - 1;
            match self.stripes.get(stripe) {
                Some(bucket) => out.append(&mut *locked(&bucket.finds)),
                None => self.index.fault.trip(),
            }
        }
        true
    }

    pub(crate) fn tally(&self) -> Tally {
        let mut tally = Tally { accounts: 0, slots: 0 };
        for stripe in self.stripes.iter() {
            tally.accounts += stripe.accounts.swap(0, Ordering::Relaxed);
            tally.slots += stripe.slots.swap(0, Ordering::Relaxed);
        }
        tally
    }
}
