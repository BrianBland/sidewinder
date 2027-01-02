use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::changes::ChangeSet;
use crate::codec::{AccountValue, Home, compare};
use crate::io::{CORRUPT_PAGE, CORRUPT_SEGMENT, Error, locked};
use crate::lens::Lens;
use crate::view::{Answer, Cursor, Miss, READAHEAD, Reach, StoreRead};
use u256::U256;

const ZERO_KEY: [u8; 32] = [0u8; 32];
const ROUNDS: u32 = 4;
const PAUSES: u32 = 1 << 12;
const ASK_AGAIN_NANOS: u64 = 1_000_000;
const GIVE_UP_NANOS: u64 = 10_000_000_000;

pub trait Leaves {
    fn read(&self, work: &mut dyn FnMut(&StoreRead<'_>)) -> Result<(), Error>;
    fn ask(&mut self, pages: &[u64]) -> Result<(), Error>;
    fn bring(&mut self, pages: &[u64]) -> Result<(), Error>;
    fn prefetch_poll(&mut self, wait: bool) -> Result<usize, Error>;
    fn reads_inflight(&self) -> u32;
    fn landings(&self) -> u64;

    fn account_hashed(&mut self, key: &[u8; 32]) -> Result<Option<AccountValue>, Error> {
        settle(self, |reader| Ok(reader.account(key)?.map(|(value, _)| value)))
    }

    fn storage_hashed(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Error> {
        settle(self, |reader| reader.slot_hashed(account_key, slot_key)).map(Answer::value)
    }

    fn scan_accounts(&mut self, start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], &AccountValue) -> bool) -> Result<(), Error> {
        scan(self, None, start, end, |reader, cursor| reader.scan_accounts(cursor, end, &mut *visit))
    }

    fn scan_storage(&mut self, account_key: &[u8; 32], start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], U256) -> bool) -> Result<(), Error> {
        scan(self, Some(account_key), start, end, |reader, cursor| reader.scan_storage(account_key, cursor, end, &mut *visit))
    }

    fn range_gaps(&self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<(Vec<u64>, bool), Error> {
        let (mut gaps, mut found) = (Vec::new(), Ok(()));
        self.read(&mut |reader| {
            gaps.clear();
            found = reader.range_gaps(account_key, start, end, limit, &mut gaps);
        })?;
        match found {
            Ok(()) => Ok((gaps, true)),
            Err(miss) => Ok((vec![miss.pages().ok_or(Error::Corrupt(CORRUPT_SEGMENT))?.page], false)),
        }
    }

    fn range_resident(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<bool, Error> {
        Ok(self.range_gaps(account_key, start, end, limit)?.0.is_empty())
    }

    fn reach_range(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<Reach, Error> {
        let (gaps, open) = self.range_gaps(account_key, start, end, limit)?;
        self.ask(gaps.as_slice())?;
        Ok(match gaps.first() {
            None => Reach::Whole,
            Some(page) if open => Reach::Waits(*page),
            Some(page) => Reach::Shut(*page),
        })
    }

    fn bring_each(&mut self, count: usize, look: &mut dyn FnMut(&StoreRead<'_>, usize) -> Result<(), Miss>) -> Result<(), Error> {
        let mut left: Vec<usize> = (0..count).collect();
        for _ in 0..ROUNDS {
            if left.is_empty() {
                break;
            }
            let (mut pages, mut corrupt) = (Vec::new(), false);
            self.read(&mut |reader| {
                left.retain(|index| match look(reader, *index).map_err(Miss::pages) {
                    Ok(()) => false,
                    Err(Some(away)) => {
                        pages.extend(away.both());
                        true
                    }
                    Err(None) => {
                        corrupt = true;
                        true
                    }
                });
            })?;
            if corrupt {
                return Err(Error::Corrupt(CORRUPT_SEGMENT));
            }
            self.bring(pages.as_slice())?;
        }
        Ok(())
    }

    fn bring_changes(&mut self, changes: &mut ChangeSet) -> Result<(), Error> {
        changes.seal().ok_or(Error::InvalidChange)?;
        let mut holder: Option<([u8; 32], Home)> = None;
        self.bring_each(changes.accounts.len() + changes.slots.len(), &mut |reader, index| {
            let Some(slot) = index.checked_sub(changes.accounts.len()) else {
                let change = changes.accounts.get(index).ok_or(Miss::Corrupt)?;
                return reader.account(&change.key).map(|_| ());
            };
            let change = changes.slots.get(slot).ok_or(Miss::Corrupt)?;
            let home = match holder {
                Some((key, home)) if key == change.account_key => home,
                Some(_) | None => reader.home(&change.account_key)?,
            };
            holder = Some((change.account_key, home));
            reader.slot_to_change(home, &change.account_key, &change.slot_key).map(|_| ())
        })
    }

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

pub(crate) fn settle<L: Leaves + ?Sized, T>(leaves: &mut L, mut look: impl FnMut(&StoreRead<'_>) -> Result<T, Miss>) -> Result<T, Error> {
    loop {
        let mut found = Err(Miss::Corrupt);
        leaves.read(&mut |reader| found = look(reader))?;
        match found {
            Ok(value) => return Ok(value),
            Err(miss) => {
                let away = miss.pages().ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
                leaves.ask(away.filter.as_slice())?;
                leaves.bring(&[away.page])?;
            }
        }
    }
}

fn scan<L: Leaves + ?Sized>(leaves: &mut L, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, mut look: impl FnMut(&StoreRead<'_>, &mut Cursor) -> Result<(), Miss>) -> Result<(), Error> {
    let mut cursor = Cursor::new(start);
    loop {
        let mut found = Err(Miss::Corrupt);
        leaves.read(&mut |reader| found = look(reader, &mut cursor))?;
        match found {
            Ok(()) => return Ok(()),
            Err(miss) => {
                let page = miss.pages().ok_or(Error::Corrupt(CORRUPT_SEGMENT))?.page;
                let (mut ahead, _) = leaves.range_gaps(account_key, &cursor.from, end, READAHEAD)?;
                ahead.retain(|gap| *gap != page);
                leaves.ask(&ahead)?;
                leaves.bring(&[page])?;
            }
        }
    }
}

pub struct Loan {
    lens: Mutex<Option<Arc<Lens>>>,
    asked: Mutex<Vec<u64>>,
    waiting: AtomicBool,
    landed: AtomicU64,
    closed: AtomicBool,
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
        *locked(self.lens.lock()) = Some(lens);
    }

    pub fn withdraw(&self) {
        *locked(self.lens.lock()) = None;
    }

    pub fn requests(&self, out: &mut Vec<u64>, most: usize) -> bool {
        if most == 0 || !self.waiting.load(Ordering::Acquire) {
            return false;
        }
        let mut asked = locked(self.asked.lock());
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
        self.bring_each(keys.len(), &mut |reader, index| reader.account(keys.get(index).ok_or(Miss::Corrupt)?).map(|_| ()))?;
        keys.iter().map(|key| self.account_hashed(key)).collect()
    }

    fn with<T>(&self, mut work: impl FnMut(&Lens) -> T) -> Result<T, Error> {
        let mut spins = 0u32;
        loop {
            if let Some(lens) = &*locked(self.loan.lens.lock()) {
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

    fn send(&self, pages: &[u64]) {
        let mut asked = locked(self.loan.asked.lock());
        asked.extend_from_slice(pages);
        self.loan.waiting.store(true, Ordering::Release);
        drop(asked);
        (self.ring)();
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
}

impl Leaves for LentLeaves<'_> {
    fn read(&self, work: &mut dyn FnMut(&StoreRead<'_>)) -> Result<(), Error> {
        self.with(|lens| work(&lens.reader()))
    }

    fn ask(&mut self, pages: &[u64]) -> Result<(), Error> {
        let fresh: Vec<u64> = pages.iter().copied().filter(|page| self.asked.insert(*page)).collect();
        if !fresh.is_empty() {
            self.send(fresh.as_slice());
        }
        Ok(())
    }

    fn bring(&mut self, pages: &[u64]) -> Result<(), Error> {
        self.ask(pages)?;
        self.await_landing(&|asked| pages.iter().all(|page| !asked.contains(page)))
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
