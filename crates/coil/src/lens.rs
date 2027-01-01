use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::io::locked;
use crate::codec::{AccountValue, Locator};
use crate::hot::{HotAccount, HotCache};
use crate::pool::Index;
use crate::segment::Segment;
use crate::view::{Miss, StoreRead};
use u256::U256;

pub const STRIPES: usize = 64;

#[derive(Clone, Copy)]
pub(crate) enum Find {
    Account { address: [u8; 20], account: HotAccount },
    Slot { address: [u8; 20], slot: [u8; 32], value: U256 },
}

#[derive(Clone, Copy)]
pub(crate) struct Sight<'a> {
    pub hot: &'a HotCache,
    pub reader: StoreRead<'a>,
}

impl Sight<'_> {
    pub fn account(&self, address: &[u8; 20]) -> Result<(Option<AccountValue>, Option<Find>), Miss> {
        self.reader.sound()?;
        if let Some(account) = self.hot.account(address) {
            return Ok((account.value, None));
        }
        let key = keccak::keccak256_20(address);
        let (value, locator) = self.reader.account(&key)?.map_or((None, Locator::none()), |(value, locator)| (Some(value), locator));
        Ok((value, Some(Find::Account { address: *address, account: HotAccount { key, value, locator: Some(locator) } })))
    }

    pub fn slot(&self, address: &[u8; 20], slot: &[u8; 32]) -> Result<(U256, Option<Find>), Miss> {
        self.reader.sound()?;
        if let Some(value) = self.hot.slot(address, slot) {
            return Ok((value, None));
        }
        let (account_key, locator) = self.hot.account(address).map_or_else(|| (keccak::keccak256_20(address), None), |account| (account.key, account.locator));
        let slot_key = keccak::keccak256_32(slot);
        let value = match locator {
            Some(locator) => self.reader.slot(&locator, &account_key, &slot_key)?,
            None => self.reader.slot_hashed(&account_key, &slot_key)?,
        };
        Ok((value, Some(Find::Slot { address: *address, slot: *slot, value })))
    }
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
    pub(crate) accounts: Segment,
    pub(crate) small: Segment,
    pub(crate) stripes: Vec<Stripe>,
    pub(crate) stirred: AtomicU64,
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

    pub(crate) fn sight(&self) -> Sight<'_> {
        Sight { hot: &self.hot, reader: self.reader() }
    }

    fn note(&self, stripe: usize, find: Option<Find>, hits: impl Fn(&Stripe) -> &AtomicU64) {
        let stripe = stripe % STRIPES;
        match (self.stripes.get(stripe), find) {
            (Some(bucket), Some(find)) => {
                locked(bucket.finds.lock()).push(find);
                self.stirred.fetch_or(1 << stripe, Ordering::Release);
            }
            (Some(bucket), None) => {
                hits(bucket).fetch_add(1, Ordering::Relaxed);
            }
            (None, _) => self.index.fault.trip(),
        }
    }

    pub fn account(&self, stripe: usize, address: &[u8; 20]) -> Option<Option<AccountValue>> {
        let (value, find) = self.sight().account(address).ok()?;
        self.note(stripe, find, |bucket| &bucket.accounts);
        Some(value)
    }

    pub fn slot(&self, stripe: usize, address: &[u8; 20], slot: &[u8; 32]) -> Option<U256> {
        let (value, find) = self.sight().slot(address, slot).ok()?;
        self.note(stripe, find, |bucket| &bucket.slots);
        Some(value)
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
                Some(bucket) => out.append(&mut *locked(bucket.finds.lock())),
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
