use crate::approach::near;
use crate::codec::{AccountValue, LOCATOR_EXTENT, LOCATOR_SMALL, Locator, compare, decode_account, decode_word, key32};
use crate::store::blob_find;
use crate::page;
use crate::pool::Index;
use crate::segment::Segment;
use crate::store::blob_entry;
use u256::U256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Miss {
    Need(u64),
    Corrupt,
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

    fn page(&self, segment: &Segment, id: u64) -> Result<&'a [u8], Miss> {
        let bytes = match self.pool.page(id) {
            Some(bytes) => bytes,
            None => return Err(Miss::Need(id)),
        };
        near(bytes);
        if page::kind(bytes) != segment.kind || page::skip(bytes) != segment.skip() {
            return Err(Miss::Corrupt);
        }
        Ok(bytes)
    }

    fn find(&self, segment: &Segment, key: &[u8; 32]) -> Result<Option<&'a [u8]>, Miss> {
        let suffix = &key[segment.skip()..32];
        let mut id = segment.page_of(key);
        loop {
            let bytes = self.page(segment, id)?;
            if beyond(bytes, suffix) {
                id = page::next(bytes);
                continue;
            }
            let (found, index) = page::search_near(bytes, suffix, segment.fraction(key));
            return Ok(if found { Some(page::value_at(bytes, index)) } else { None });
        }
    }

    pub fn holds(&self, page: u64) -> bool {
        self.pool.page(page).is_some()
    }

    pub fn range(&self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<(u64, u64), Miss> {
        let target = match account_key {
            None => self.accounts,
            Some(account_key) => match self.account(account_key)? {
                Some((_, Locator { kind: LOCATOR_SMALL, .. })) => {
                    let page = self.small.page_of(account_key);
                    return Ok((page, page + 1));
                }
                Some((_, Locator { kind: LOCATOR_EXTENT, base, bits, .. })) => Segment { base, bits, kind: page::KIND_SLOT },
                _ => return Ok((0, 0)),
            },
        };
        let (first, last) = (target.bucket(start), target.last_bucket(end));
        if last < first {
            return Ok((0, 0));
        }
        Ok((target.base + first, target.base + first + (last - first + 1).min(limit)))
    }

    pub fn account(&self, key: &[u8; 32]) -> Result<Option<(AccountValue, Locator)>, Miss> {
        let accounts = self.accounts;
        match self.find(&accounts, key)? {
            Some(bytes) => match decode_account(bytes) {
                Some(found) => Ok(Some(found)),
                None => Err(Miss::Corrupt),
            },
            None => Ok(None),
        }
    }

    pub(crate) fn small(&self, account_key: &[u8; 32]) -> Result<Option<&'a [u8]>, Miss> {
        let small = self.small;
        self.find(&small, account_key)
    }

    pub fn slot(&self, locator: &Locator, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Miss> {
        if locator.kind == LOCATOR_SMALL {
            let small = self.small;
            let blob = match self.find(&small, account_key)? {
                Some(blob) => blob,
                None => return Err(Miss::Corrupt),
            };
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
            return Ok(U256::ZERO);
        }
        let segment = Segment { base: locator.base, bits: locator.bits, kind: page::KIND_SLOT };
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
        let locator = match self.account(account_key)? {
            Some((_, locator)) => locator,
            None => return Ok(()),
        };
        if locator.kind == LOCATOR_SMALL {
            let small = self.small;
            let blob = match self.find(&small, account_key)? {
                Some(blob) => blob,
                None => return Err(Miss::Corrupt),
            };
            let mut at = 0usize;
            while at < blob.len() {
                let (key, value, next) = match blob_entry(blob, at) {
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
            return Ok(());
        }
        let segment = Segment { base: locator.base, bits: locator.bits, kind: page::KIND_SLOT };
        self.scan_segment(&segment, start, end, |key, bytes, index| match page::word_at(bytes, index) {
            Some(word) => Ok(visit(key, word)),
            None => Err(Miss::Corrupt),
        })
    }

    pub fn scan_accounts<F: FnMut(&[u8; 32], &AccountValue) -> bool>(&self, start: &[u8; 32], end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        let accounts = self.accounts;
        self.scan_segment(&accounts, start, end, |key, bytes, index| match decode_account(page::value_at(bytes, index)) {
            Some((value, _)) => Ok(visit(key, &value)),
            None => Err(Miss::Corrupt),
        })
    }

    fn scan_segment<F: FnMut(&[u8; 32], &[u8], usize) -> Result<bool, Miss>>(&self, segment: &Segment, start: &[u8; 32], end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        let first = segment.bucket(start);
        let last = segment.last_bucket(end);
        let skip = segment.skip();
        let mut bucket = first;
        while bucket <= last {
            let head = if skip > 0 { bucket << (64 - segment.bits as u32) } else { 0 };
            let bound = end.filter(|end| segment.bucket(end) == bucket);
            let mut id = segment.base + bucket;
            loop {
                let bytes = self.page(segment, id)?;
                let count = page::count(bytes);
                let from = if bucket == first { page::search(bytes, &start[skip..32]).1 } else { 0 };
                let to = bound.map_or(count, |end| page::search(bytes, &end[skip..32]).1);
                for index in from..to {
                    if !visit(&page::whole_key(bytes, index, head), bytes, index)? {
                        return Ok(());
                    }
                }
                if to < count {
                    return Ok(());
                }
                id = page::next(bytes);
                if id == 0 {
                    break;
                }
            }
            bucket += 1;
        }
        Ok(())
    }
}
