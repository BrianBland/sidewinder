use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::changes::ChangeSet;
use crate::codec::{AccountValue, Locator, compare};
use crate::io::{CORRUPT_PAGE, CORRUPT_SEGMENT, Error};
use crate::lens::Lens;
use crate::store::Store;
use crate::view::{Miss, Reach, StoreRead};
use u256::U256;

const ZERO_KEY: [u8; 32] = [0u8; 32];
const PAUSES: u32 = 1 << 12;
const ASK_AGAIN_NANOS: u64 = 1_000_000;
const GIVE_UP_NANOS: u64 = 10_000_000_000;

pub trait Leaves {
    fn account_hashed(&mut self, key: &[u8; 32]) -> Result<Option<AccountValue>, Error>;
    fn storage_hashed(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Error>;
    fn scan_accounts(&mut self, start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], &AccountValue) -> bool) -> Result<(), Error>;
    fn scan_storage(&mut self, account_key: &[u8; 32], start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], U256) -> bool) -> Result<(), Error>;
    fn read(&self, work: &mut dyn FnMut(&StoreRead<'_>)) -> Result<(), Error>;
    fn range_resident(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<bool, Error>;
    fn reach_range(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<Reach, Error>;
    fn prefetch_poll(&mut self, wait: bool) -> Result<usize, Error>;
    fn reads_inflight(&self) -> u32;
    fn landings(&self) -> u64;

    fn spell_out_renewed(&mut self, changes: &mut ChangeSet) -> Result<(), Error> {
        if changes.renewed.is_empty() {
            return Ok(());
        }
        changes.seal().ok_or(Error::InvalidChange)?;
        let mut gone: Vec<([u8; 32], [u8; 32])> = Vec::new();
        for address in changes.renewed.iter() {
            let key = keccak::keccak256_20(address);
            let from = changes.slots.partition_point(|change| compare(change.account_key.as_slice(), key.as_slice()) < 0);
            let to = changes.slots.partition_point(|change| compare(change.account_key.as_slice(), key.as_slice()) <= 0);
            let written = changes.slots.get(from..to).ok_or(Error::InvalidChange)?;
            self.scan_storage(&key, &ZERO_KEY, None, &mut |slot_key, _| {
                let at = written.partition_point(|change| compare(change.slot_key.as_slice(), slot_key.as_slice()) < 0);
                if written.get(at).is_none_or(|change| change.slot_key != *slot_key) {
                    gone.push((key, *slot_key));
                }
                true
            })?;
        }
        for (account_key, slot_key) in gone.iter() {
            changes.set_slot_hashed(account_key, slot_key, U256::ZERO);
        }
        changes.renewed.clear();
        changes.seal().ok_or(Error::InvalidChange)?;
        Ok(())
    }
}

impl Leaves for Store {
    fn account_hashed(&mut self, key: &[u8; 32]) -> Result<Option<AccountValue>, Error> {
        Store::account_hashed(self, key)
    }

    fn storage_hashed(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Error> {
        Store::storage_hashed(self, account_key, slot_key)
    }

    fn scan_accounts(&mut self, start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], &AccountValue) -> bool) -> Result<(), Error> {
        Store::scan_accounts(self, start, end, visit)
    }

    fn scan_storage(&mut self, account_key: &[u8; 32], start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], U256) -> bool) -> Result<(), Error> {
        Store::scan_storage(self, account_key, start, end, visit)
    }

    fn read(&self, work: &mut dyn FnMut(&StoreRead<'_>)) -> Result<(), Error> {
        self.check_fault()?;
        work(&self.reader());
        self.check_fault()
    }

    fn range_resident(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<bool, Error> {
        Store::range_resident(self, account_key, start, end, limit)
    }

    fn reach_range(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<Reach, Error> {
        Store::reach_range(self, account_key, start, end, limit)
    }

    fn prefetch_poll(&mut self, wait: bool) -> Result<usize, Error> {
        Store::prefetch_poll(self, wait)
    }

    fn reads_inflight(&self) -> u32 {
        Store::reads_inflight(self)
    }

    fn landings(&self) -> u64 {
        Store::landings(self)
    }
}

pub struct Loan {
    lens: Mutex<Option<Arc<Lens>>>,
    asked: Mutex<Vec<u64>>,
    waiting: AtomicBool,
    landed: AtomicU64,
    closed: AtomicBool,
}

fn locked<T>(cell: &Mutex<T>) -> MutexGuard<'_, T> {
    match cell.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl Loan {
    pub fn new() -> Loan {
        Loan { lens: Mutex::new(None), asked: Mutex::new(Vec::new()), waiting: AtomicBool::new(false), landed: AtomicU64::new(0), closed: AtomicBool::new(false) }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.withdraw();
    }

    pub fn put(&self, lens: Arc<Lens>) {
        *locked(&self.lens) = Some(lens);
    }

    pub fn withdraw(&self) {
        *locked(&self.lens) = None;
    }

    pub fn requests(&self, out: &mut Vec<u64>, most: usize) -> bool {
        if most == 0 || !self.waiting.load(Ordering::Acquire) {
            return false;
        }
        let mut asked = locked(&self.asked);
        let left = asked.len().saturating_sub(most);
        out.extend(asked.iter().skip(left).copied());
        asked.truncate(left);
        self.waiting.store(left > 0, Ordering::Release);
        true
    }

    pub fn stir(&self) {
        self.landed.fetch_add(1, Ordering::Release);
    }
}

pub struct LentLeaves<'a> {
    loan: &'a Loan,
    ring: &'a dyn Fn(),
    asked: keyed::HashSet<u64>,
}

impl<'a> LentLeaves<'a> {
    pub fn new(loan: &'a Loan, ring: &'a dyn Fn()) -> LentLeaves<'a> {
        LentLeaves { loan, ring, asked: keyed::HashSet::default() }
    }

    pub fn accounts(&mut self, keys: &[[u8; 32]]) -> Result<Vec<Option<AccountValue>>, Error> {
        let mut found: Vec<Option<AccountValue>> = vec![None; keys.len()];
        let mut left: Vec<usize> = (0..keys.len()).collect();
        while !left.is_empty() {
            let mut pages: Vec<u64> = Vec::new();
            let read = self.with(|lens| {
                let reader = lens.reader();
                pages.clear();
                let mut corrupt = false;
                let mut after = left.clone();
                after.retain(|index| {
                    let Some(key) = keys.get(*index) else {
                        corrupt = true;
                        return false;
                    };
                    match reader.account(key) {
                        Ok(value) => {
                            match found.get_mut(*index) {
                                Some(slot) => *slot = value.map(|(value, _)| value),
                                None => corrupt = true,
                            }
                            false
                        }
                        Err(Miss::Need(page)) => {
                            pages.push(page);
                            true
                        }
                        Err(Miss::Corrupt) => {
                            corrupt = true;
                            false
                        }
                    }
                });
                if corrupt { Err(Error::Corrupt(CORRUPT_SEGMENT)) } else { Ok(after) }
            })?;
            left = read?;
            if !left.is_empty() {
                self.ask(pages.as_slice());
                self.await_landing(&|asked| pages.iter().all(|page| !asked.contains(page)))?;
            }
        }
        Ok(found)
    }

    pub fn summon(&mut self, changes: &mut ChangeSet) -> Result<(), Error> {
        changes.seal().ok_or(Error::InvalidChange)?;
        let accounts = changes.accounts.len();
        let mut left: Vec<usize> = (0..accounts + changes.slots.len()).collect();
        while !left.is_empty() {
            let mut pages: Vec<u64> = Vec::new();
            let read = self.with(|lens| {
                let reader = lens.reader();
                let mut holder: Option<([u8; 32], Locator)> = None;
                pages.clear();
                let mut corrupt = false;
                let mut after = left.clone();
                after.retain(|index| {
                    let found = if *index < accounts {
                        match changes.accounts.get(*index) {
                            Some(change) => reader.account(&change.key).map(|_| ()),
                            None => Err(Miss::Corrupt),
                        }
                    } else {
                        match changes.slots.get(*index - accounts) {
                            Some(change) => {
                                let locator = match holder {
                                    Some((key, locator)) if key == change.account_key => Ok(locator),
                                    _ => reader.account(&change.account_key).map(|found| found.map_or(Locator::none(), |(_, locator)| locator)),
                                };
                                locator.and_then(|locator| {
                                    holder = Some((change.account_key, locator));
                                    reader.slot(&locator, &change.account_key, &change.slot_key).map(|_| ())
                                })
                            }
                            None => Err(Miss::Corrupt),
                        }
                    };
                    match found {
                        Ok(()) => false,
                        Err(Miss::Need(page)) => {
                            pages.push(page);
                            true
                        }
                        Err(Miss::Corrupt) => {
                            corrupt = true;
                            false
                        }
                    }
                });
                if corrupt { Err(Error::Corrupt(CORRUPT_SEGMENT)) } else { Ok(after) }
            })?;
            left = read?;
            if !left.is_empty() {
                self.ask(pages.as_slice());
                self.await_landing(&|asked| pages.iter().all(|page| !asked.contains(page)))?;
            }
        }
        Ok(())
    }

    fn with<T>(&self, mut work: impl FnMut(&Lens) -> T) -> Result<T, Error> {
        let mut spins = 0u32;
        loop {
            if let Some(lens) = &*locked(&self.loan.lens) {
                return Ok(work(lens));
            }
            if self.loan.closed.load(Ordering::Acquire) {
                return Err(Error::Lent);
            }
            spins += 1;
            if spins % PAUSES == 0 {
                std::thread::yield_now();
            }
            std::hint::spin_loop();
        }
    }

    fn range_gaps(&self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<(Vec<u64>, bool), Error> {
        self.with(|lens| {
            let mut gaps: Vec<u64> = Vec::new();
            match lens.reader().range_gaps(account_key, start, end, limit, &mut gaps) {
                Ok(()) => Ok((gaps, true)),
                Err(Miss::Need(page)) => Ok((vec![page], false)),
                Err(Miss::Corrupt) => Err(Error::Corrupt(CORRUPT_SEGMENT)),
            }
        })?
    }

    fn send(&self, pages: &[u64]) {
        let mut asked = locked(&self.loan.asked);
        asked.extend_from_slice(pages);
        self.loan.waiting.store(true, Ordering::Release);
        drop(asked);
        (self.ring)();
    }

    fn ask(&mut self, pages: &[u64]) {
        let mut fresh: Vec<u64> = Vec::new();
        for page in pages {
            if self.asked.insert(*page) {
                fresh.push(*page);
            }
        }
        if !fresh.is_empty() {
            self.send(fresh.as_slice());
        }
    }

    fn sift(&mut self) -> Result<(), Error> {
        let mut asked = std::mem::take(&mut self.asked);
        let sifted = self.with(|lens| {
            let reader = lens.reader();
            asked.retain(|page| !reader.holds(*page));
        });
        self.asked = asked;
        sifted
    }

    fn await_landing(&mut self, enough: &dyn Fn(&keyed::HashSet<u64>) -> bool) -> Result<(), Error> {
        let began = sys::time::monotonic_nanos();
        let mut again = began + ASK_AGAIN_NANOS;
        loop {
            let seen = self.loan.landed.load(Ordering::Acquire);
            self.sift()?;
            if enough(&self.asked) {
                return Ok(());
            }
            let mut spins = 0u32;
            while self.loan.landed.load(Ordering::Acquire) == seen && spins < PAUSES {
                if self.loan.closed.load(Ordering::Acquire) {
                    return Err(Error::Lent);
                }
                std::hint::spin_loop();
                spins += 1;
            }
            if spins == PAUSES {
                std::thread::yield_now();
            }
            let now = sys::time::monotonic_nanos();
            if now > again {
                again = now + ASK_AGAIN_NANOS;
                if !self.loan.waiting.load(Ordering::Acquire) {
                    let missing: Vec<u64> = self.asked.iter().copied().collect();
                    self.send(missing.as_slice());
                }
            }
            if now - began > GIVE_UP_NANOS {
                return Err(Error::Corrupt(CORRUPT_PAGE));
            }
        }
    }

    fn settle<T>(&mut self, mut read: impl FnMut(&StoreRead<'_>) -> Result<T, Miss>) -> Result<T, Error> {
        loop {
            match self.with(|lens| read(&lens.reader()))? {
                Ok(value) => return Ok(value),
                Err(Miss::Need(page)) => {
                    self.ask(&[page]);
                    self.await_landing(&|asked| !asked.contains(&page))?;
                }
                Err(Miss::Corrupt) => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
            }
        }
    }
}

impl Leaves for LentLeaves<'_> {
    fn account_hashed(&mut self, key: &[u8; 32]) -> Result<Option<AccountValue>, Error> {
        self.settle(|reader| Ok(reader.account(key)?.map(|(value, _)| value)))
    }

    fn storage_hashed(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Error> {
        self.settle(|reader| {
            let locator = reader.account(account_key)?.map_or(Locator::none(), |(_, locator)| locator);
            reader.slot(&locator, account_key, slot_key)
        })
    }

    fn scan_accounts(&mut self, start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], &AccountValue) -> bool) -> Result<(), Error> {
        let mut passed: Option<[u8; 32]> = None;
        self.settle(|reader| {
            let from = passed.unwrap_or(*start);
            reader.scan_accounts(&from, end, |key, value| {
                if passed == Some(*key) {
                    return true;
                }
                passed = Some(*key);
                visit(key, value)
            })
        })
    }

    fn scan_storage(&mut self, account_key: &[u8; 32], start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], U256) -> bool) -> Result<(), Error> {
        let mut passed: Option<[u8; 32]> = None;
        self.settle(|reader| {
            let from = passed.unwrap_or(*start);
            reader.scan_storage(account_key, &from, end, |key, value| {
                if passed == Some(*key) {
                    return true;
                }
                passed = Some(*key);
                visit(key, value)
            })
        })
    }

    fn read(&self, work: &mut dyn FnMut(&StoreRead<'_>)) -> Result<(), Error> {
        self.with(|lens| work(&lens.reader()))
    }

    fn range_resident(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<bool, Error> {
        Ok(self.range_gaps(account_key, start, end, limit)?.0.is_empty())
    }

    fn reach_range(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<Reach, Error> {
        let (gaps, open) = self.range_gaps(account_key, start, end, limit)?;
        self.ask(gaps.as_slice());
        Ok(match gaps.first() {
            None => Reach::Whole,
            Some(page) if open => Reach::Waits(*page),
            Some(page) => Reach::Shut(*page),
        })
    }

    fn prefetch_poll(&mut self, wait: bool) -> Result<usize, Error> {
        if wait && !self.asked.is_empty() {
            let before = self.asked.len();
            self.await_landing(&|asked| asked.is_empty() || asked.len() < before)?;
        } else {
            self.sift()?;
        }
        Ok(self.asked.len())
    }

    fn reads_inflight(&self) -> u32 {
        self.asked.len() as u32
    }

    fn landings(&self) -> u64 {
        self.loan.landed.load(Ordering::Acquire)
    }
}
