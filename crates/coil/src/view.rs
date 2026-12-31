use crate::approach::near;
use crate::codec::{AccountValue, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL, Locator, compare, decode_account, decode_word, inline_blob, key32};
use crate::store::blob_find;
use crate::page;
use crate::pool::Index;
use crate::segment::{Layout, Segment, fraction, first_head, head, skip};
use crate::store::coded_entry;
use u256::U256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Miss {
    Need(u64),
    Corrupt,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reach {
    Whole,
    Waits(u64),
    Shut(u64),
}

impl Reach {
    pub fn waits_for(self) -> Option<u64> {
        match self {
            Reach::Whole => None,
            Reach::Waits(page) | Reach::Shut(page) => Some(page),
        }
    }
}

#[derive(Clone, Copy)]
pub struct StoreRead<'a> {
    pool: &'a Index,
    accounts: Segment,
    small: Segment,
}

pub(crate) fn beyond(bytes: &[u8], suffix: &[u8]) -> bool {
    let count = page::count(bytes);
    page::next(bytes) != 0 && (count == 0 || compare(suffix, page::key_at(bytes, count - 1)) > 0)
}

impl<'a> StoreRead<'a> {
    pub fn new(pool: &'a Index, accounts: Segment, small: Segment) -> StoreRead<'a> {
        StoreRead { pool, accounts, small }
    }

    fn page(&self, kind: u8, skipped: usize, id: u64) -> Result<&'a [u8], Miss> {
        if self.pool.is_faulted() {
            return Err(Miss::Corrupt);
        }
        let bytes = match self.pool.page(id) {
            Some(bytes) => bytes,
            None => return Err(if self.pool.is_faulted() { Miss::Corrupt } else { Miss::Need(id) }),
        };
        near(bytes);
        if page::kind(bytes) != kind || page::skip(bytes) != skipped {
            return Err(Miss::Corrupt);
        }
        Ok(bytes)
    }

    fn find(&self, segment: &Segment, key: &[u8; 32]) -> Result<Option<&'a [u8]>, Miss> {
        let (mut id, size) = segment.home(key).ok_or(Miss::Corrupt)?;
        let skipped = skip(size);
        let suffix = key.get(skipped..).ok_or(Miss::Corrupt)?;
        loop {
            let bytes = self.page(segment.kind, skipped, id)?;
            if beyond(bytes, suffix) {
                id = page::next(bytes);
                continue;
            }
            let (found, index) = page::search_near(bytes, suffix, fraction(size, head(key)));
            return Ok(if found { Some(page::value_at(bytes, index)) } else { None });
        }
    }

    pub fn holds(&self, page: u64) -> bool {
        if self.pool.is_faulted() {
            return false;
        }
        self.pool.page(page).is_some()
    }

    pub fn range_gaps(&self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64, gaps: &mut Vec<u64>) -> Result<(), Miss> {
        if self.pool.is_faulted() {
            return Err(Miss::Corrupt);
        }
        let segment = match account_key {
            None => self.accounts,
            Some(account_key) => match self.account(account_key)? {
                Some((_, locator)) if locator.kind == LOCATOR_EXTENT => locator.segment(),
                Some((_, locator)) if locator.kind == LOCATOR_SMALL => {
                    return match self.find(&self.small, account_key) {
                        Err(Miss::Need(page)) => Ok(gaps.push(page)),
                        found => found.map(|_| ()),
                    };
                }
                Some((_, locator)) if locator.kind == LOCATOR_NONE || locator.kind == LOCATOR_INLINE => return Ok(()),
                Some(_) => return Err(Miss::Corrupt),
                None => return Ok(()),
            },
        };
        let halves = segment.halves(start, end);
        let mut left = limit;
        for (layout, from, to) in [halves.old, halves.new].into_iter().flatten() {
            left -= self.layout_gaps(&layout, &from, to.as_ref(), left, gaps)?;
        }
        Ok(())
    }

    fn layout_gaps(&self, layout: &Layout, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64, gaps: &mut Vec<u64>) -> Result<u64, Miss> {
        let (first, last, skipped) = (layout.bucket(start), layout.last_bucket(end), layout.skip());
        let past = (last + 1).max(first).min(first.saturating_add(limit));
        for bucket in first..past {
            let bound = end.filter(|end| layout.bucket(end) == bucket);
            let mut id = layout.base + bucket;
            while id != 0 {
                match self.page(layout.kind, skipped, id) {
                    Ok(bytes) => {
                        if let Some(end) = bound {
                            let suffix = end.get(skipped..).ok_or(Miss::Corrupt)?;
                            if !beyond(bytes, suffix) {
                                break;
                            }
                        }
                        id = page::next(bytes);
                    }
                    Err(Miss::Need(page)) => {
                        gaps.push(page);
                        break;
                    }
                    Err(miss) => return Err(miss),
                }
            }
        }
        Ok(past - first)
    }

    pub fn account(&self, key: &[u8; 32]) -> Result<Option<(AccountValue, Locator)>, Miss> {
        if self.pool.is_faulted() {
            return Err(Miss::Corrupt);
        }
        let accounts = self.accounts;
        match self.find(&accounts, key)? {
            Some(bytes) => match decode_account(bytes) {
                Some(found) => Ok(Some(found)),
                None => Err(Miss::Corrupt),
            },
            None => Ok(None),
        }
    }

    pub(crate) fn packed(&self, kind: u8, account_key: &[u8; 32]) -> Result<&'a [u8], Miss> {
        let home = if kind == LOCATOR_INLINE { self.accounts } else { self.small };
        let found = match self.find(&home, account_key)? {
            Some(bytes) if kind == LOCATOR_INLINE => inline_blob(bytes),
            found => found,
        };
        found.ok_or(Miss::Corrupt)
    }

    pub fn slot(&self, locator: &Locator, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Miss> {
        if self.pool.is_faulted() {
            return Err(Miss::Corrupt);
        }
        if locator.kind == LOCATOR_SMALL || locator.kind == LOCATOR_INLINE {
            let blob = self.packed(locator.kind, account_key)?;
            return match blob_find(blob, slot_key) {
                Ok(Some(value)) => match decode_word(value) {
                    Some(word) => Ok(word),
                    None => Err(Miss::Corrupt),
                },
                Ok(None) => Ok(U256::ZERO),
                Err(_) => Err(Miss::Corrupt),
            };
        }
        if locator.kind != LOCATOR_EXTENT {
            return if locator.kind == LOCATOR_NONE { Ok(U256::ZERO) } else { Err(Miss::Corrupt) };
        }
        let segment = locator.segment();
        match self.find(&segment, slot_key)? {
            Some(bytes) => match decode_word(bytes) {
                Some(word) => Ok(word),
                None => Err(Miss::Corrupt),
            },
            None => Ok(U256::ZERO),
        }
    }

    pub fn scan_storage<F: FnMut(&[u8; 32], U256) -> bool>(
        &self,
        account_key: &[u8; 32],
        start: &[u8; 32],
        end: Option<&[u8; 32]>,
        mut visit: F,
    ) -> Result<(), Miss> {
        if self.pool.is_faulted() {
            return Err(Miss::Corrupt);
        }
        let locator = match self.account(account_key)? {
            Some((_, locator)) => locator,
            None => return Ok(()),
        };
        if locator.kind == LOCATOR_SMALL || locator.kind == LOCATOR_INLINE {
            let blob = self.packed(locator.kind, account_key)?;
            let mut at = 0usize;
            while at < blob.len() {
                let (_, key, value, next) = match coded_entry(blob, at) {
                    Some(entry) => entry,
                    None => return Err(Miss::Corrupt),
                };
                at = next;
                if compare(key, start.as_slice()) < 0 {
                    continue;
                }
                if let Some(end) = end {
                    if compare(key, end.as_slice()) >= 0 {
                        break;
                    }
                }
                let word = match decode_word(value) {
                    Some(word) => word,
                    None => return Err(Miss::Corrupt),
                };
                if !visit(&key32(key), word) {
                    break;
                }
            }
            return Ok(());
        }
        if locator.kind != LOCATOR_EXTENT {
            return if locator.kind == LOCATOR_NONE { Ok(()) } else { Err(Miss::Corrupt) };
        }
        let segment = locator.segment();
        self.scan_segment(&segment, start, end, |key, bytes, index| match page::word_at(bytes, index) {
            Some(word) => Ok(visit(key, word)),
            None => Err(Miss::Corrupt),
        })
    }

    pub fn scan_accounts<F: FnMut(&[u8; 32], &AccountValue) -> bool>(&self, start: &[u8; 32], end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        if self.pool.is_faulted() {
            return Err(Miss::Corrupt);
        }
        let accounts = self.accounts;
        self.scan_segment(&accounts, start, end, |key, bytes, index| match decode_account(page::value_at(bytes, index)) {
            Some((value, _)) => Ok(visit(key, &value)),
            None => Err(Miss::Corrupt),
        })
    }

    fn scan_segment<F: FnMut(&[u8; 32], &[u8], usize) -> Result<bool, Miss>>(&self, segment: &Segment, start: &[u8; 32], end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        let halves = segment.halves(start, end);
        if let Some((layout, from, to)) = halves.old {
            if !self.scan_layout(&layout, &from, to.as_ref(), &mut visit)? {
                return Ok(());
            }
        }
        if let Some((layout, from, to)) = halves.new {
            self.scan_layout(&layout, &from, to.as_ref(), &mut visit)?;
        }
        Ok(())
    }

    fn scan_layout<F: FnMut(&[u8; 32], &[u8], usize) -> Result<bool, Miss>>(&self, layout: &Layout, start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut F) -> Result<bool, Miss> {
        let first = layout.bucket(start);
        let last = layout.last_bucket(end);
        let skipped = layout.skip();
        let mut bucket = first;
        while bucket <= last {
            let head = if skipped > 0 { first_head(layout.size, bucket).ok_or(Miss::Corrupt)? } else { 0 };
            let bound = end.filter(|end| layout.bucket(end) == bucket);
            let mut id = layout.base + bucket;
            loop {
                let bytes = self.page(layout.kind, skipped, id)?;
                let count = page::count(bytes);
                let from = if bucket == first {
                    page::search(bytes, start.get(skipped..).ok_or(Miss::Corrupt)?).1
                } else {
                    0
                };
                let to = match bound {
                    Some(end) => page::search(bytes, end.get(skipped..).ok_or(Miss::Corrupt)?).1,
                    None => count,
                };
                for index in from..to {
                    if !visit(&page::whole_key(bytes, index, head).ok_or(Miss::Corrupt)?, bytes, index)? {
                        return Ok(false);
                    }
                }
                if to < count {
                    break;
                }
                id = page::next(bytes);
                if id == 0 {
                    break;
                }
            }
            bucket += 1;
        }
        Ok(true)
    }
}
