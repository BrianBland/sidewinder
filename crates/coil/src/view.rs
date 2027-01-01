use crate::approach::near;
use crate::codec::{AccountValue, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL, Locator, PAGE_SIZE, compare, decode_account, decode_word, inline_blob, key32};
use crate::page;
use crate::pool::Index;
use crate::segment::{Layout, Segment, fraction, first_head, head, head_key, skip};
use crate::store::{coded_entry, coded_search};
use keyed::HashMap;
use u256::U256;

pub(crate) const LONGEST_CHAIN: usize = 1024;
pub(crate) const READAHEAD: u64 = 32;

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

pub trait Pages {
    fn page(&self, id: u64) -> Result<&[u8], Miss>;
    fn sound(&self) -> Result<(), Miss>;
}

impl Pages for Index {
    fn page(&self, id: u64) -> Result<&[u8], Miss> {
        match Index::page(self, id) {
            Some(bytes) => Ok(bytes),
            None => self.sound().and(Err(Miss::Need(id))),
        }
    }

    fn sound(&self) -> Result<(), Miss> {
        if self.is_faulted() { Err(Miss::Corrupt) } else { Ok(()) }
    }
}

#[derive(Default)]
pub(crate) struct Held(pub HashMap<u64, Box<[u8; PAGE_SIZE]>>);

impl Pages for Held {
    fn page(&self, id: u64) -> Result<&[u8], Miss> {
        self.0.get(&id).map(|bytes| bytes.as_slice()).ok_or(Miss::Need(id))
    }

    fn sound(&self) -> Result<(), Miss> {
        Ok(())
    }
}

pub struct StoreRead<'a, P = Index> {
    pages: &'a P,
    accounts: Segment,
    small: Segment,
}

impl<P> Clone for StoreRead<'_, P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P> Copy for StoreRead<'_, P> {}

struct Chain<'a, P> {
    pages: &'a P,
    kind: u8,
    skipped: usize,
    next: u64,
    left: usize,
}

impl<'a, P: Pages> Chain<'a, P> {
    fn read(&mut self) -> Result<&'a [u8], Miss> {
        let bytes = self.pages.page(self.next)?;
        near(bytes);
        self.left = self.left.checked_sub(1).ok_or(Miss::Corrupt)?;
        if page::kind(bytes) != self.kind || page::skip(bytes) != self.skipped {
            return Err(Miss::Corrupt);
        }
        self.next = page::next(bytes);
        Ok(bytes)
    }
}

impl<'a, P: Pages> Iterator for Chain<'a, P> {
    type Item = Result<&'a [u8], Miss>;

    fn next(&mut self) -> Option<Result<&'a [u8], Miss>> {
        if self.next == 0 { None } else { Some(self.read()) }
    }
}

pub(crate) fn beyond(bytes: &[u8], suffix: &[u8]) -> bool {
    let count = page::count(bytes);
    page::next(bytes) != 0 && (count == 0 || compare(suffix, page::key_at(bytes, count - 1)) > 0)
}

impl<'a, P: Pages> StoreRead<'a, P> {
    pub fn new(pages: &'a P, accounts: Segment, small: Segment) -> StoreRead<'a, P> {
        StoreRead { pages, accounts, small }
    }

    fn chain(&self, kind: u8, skipped: usize, first: u64) -> Chain<'a, P> {
        Chain { pages: self.pages, kind, skipped, next: first, left: LONGEST_CHAIN }
    }

    fn find(&self, segment: &Segment, key: &[u8; 32]) -> Result<Option<&'a [u8]>, Miss> {
        let (id, size) = segment.home(key).ok_or(Miss::Corrupt)?;
        let skipped = skip(size);
        let suffix = key.get(skipped..).ok_or(Miss::Corrupt)?;
        for bytes in self.chain(segment.kind, skipped, id) {
            let bytes = bytes?;
            if !beyond(bytes, suffix) {
                let (found, index) = page::search_near(bytes, suffix, fraction(size, head(key)));
                return Ok(found.then(|| page::value_at(bytes, index)));
            }
        }
        Err(Miss::Corrupt)
    }

    pub(crate) fn sound(&self) -> Result<(), Miss> {
        self.pages.sound()
    }

    pub fn holds(&self, page: u64) -> bool {
        self.pages.page(page).is_ok()
    }

    pub fn range_gaps(&self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64, gaps: &mut Vec<u64>) -> Result<(), Miss> {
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
        self.segment_gaps(&segment, start, end, limit, gaps)
    }

    pub(crate) fn segment_gaps(&self, segment: &Segment, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64, gaps: &mut Vec<u64>) -> Result<(), Miss> {
        let mut left = limit;
        for (layout, from, to) in segment.halves(start, end).into_iter().flatten() {
            left -= self.layout_gaps(&layout, &from, to.as_ref(), left, gaps)?;
        }
        Ok(())
    }

    fn layout_gaps(&self, layout: &Layout, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64, gaps: &mut Vec<u64>) -> Result<u64, Miss> {
        let (first, last, skipped) = (layout.bucket(start), layout.last_bucket(end), layout.skip());
        let past = (last + 1).max(first).min(first.saturating_add(limit));
        for bucket in first..past {
            let bound = end.filter(|end| layout.bucket(end) == bucket);
            for bytes in self.chain(layout.kind, skipped, layout.base + bucket) {
                match bytes {
                    Ok(bytes) => {
                        if let Some(end) = bound {
                            if !beyond(bytes, end.get(skipped..).ok_or(Miss::Corrupt)?) {
                                break;
                            }
                        }
                    }
                    Err(Miss::Need(page)) => {
                        gaps.push(page);
                        break;
                    }
                    Err(Miss::Corrupt) => return Err(Miss::Corrupt),
                }
            }
        }
        Ok(past - first)
    }

    pub fn account(&self, key: &[u8; 32]) -> Result<Option<(AccountValue, Locator)>, Miss> {
        self.find(&self.accounts, key)?.map(|bytes| decode_account(bytes).ok_or(Miss::Corrupt)).transpose()
    }

    pub fn located(&self, key: &[u8; 32]) -> Result<Locator, Miss> {
        Ok(self.account(key)?.map_or(Locator::none(), |(_, locator)| locator))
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
        self.pages.sound()?;
        let found = match locator.kind {
            LOCATOR_NONE => None,
            LOCATOR_SMALL | LOCATOR_INLINE => coded_search(self.packed(locator.kind, account_key)?, slot_key).ok_or(Miss::Corrupt)?,
            LOCATOR_EXTENT => self.find(&locator.segment(), slot_key)?,
            _ => return Err(Miss::Corrupt),
        };
        found.map_or(Ok(U256::ZERO), |bytes| decode_word(bytes).ok_or(Miss::Corrupt))
    }

    pub fn slot_hashed(&self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Miss> {
        self.slot(&self.located(account_key)?, account_key, slot_key)
    }

    pub fn scan_storage<F: FnMut(&[u8; 32], U256) -> bool>(&self, account_key: &[u8; 32], cursor: &mut Cursor, end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        let locator = self.located(account_key)?;
        match locator.kind {
            LOCATOR_NONE => Ok(()),
            LOCATOR_SMALL | LOCATOR_INLINE => {
                let blob = self.packed(locator.kind, account_key)?;
                let mut at = 0usize;
                while at < blob.len() {
                    let (_, key, value, next) = coded_entry(blob, at).ok_or(Miss::Corrupt)?;
                    at = next;
                    if compare(key, cursor.from.as_slice()) < 0 {
                        continue;
                    }
                    if end.is_some_and(|end| compare(key, end.as_slice()) >= 0) {
                        break;
                    }
                    if cursor.passes(&key32(key)) && !visit(&key32(key), decode_word(value).ok_or(Miss::Corrupt)?) {
                        break;
                    }
                }
                Ok(())
            }
            LOCATOR_EXTENT => self.scan_slots(&locator.segment(), cursor, end, visit),
            _ => Err(Miss::Corrupt),
        }
    }

    pub(crate) fn scan_slots<F: FnMut(&[u8; 32], U256) -> bool>(&self, extent: &Segment, cursor: &mut Cursor, end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        self.scan_segment(extent, cursor, end, |key, bytes, index| Ok(visit(key, page::word_at(bytes, index).ok_or(Miss::Corrupt)?)))
    }

    pub fn scan_accounts<F: FnMut(&[u8; 32], &AccountValue) -> bool>(&self, cursor: &mut Cursor, end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        self.scan_segment(&self.accounts, cursor, end, |key, bytes, index| Ok(visit(key, &decode_account(page::value_at(bytes, index)).ok_or(Miss::Corrupt)?.0)))
    }

    pub(crate) fn scan_segment<F: FnMut(&[u8; 32], &[u8], usize) -> Result<bool, Miss>>(&self, segment: &Segment, cursor: &mut Cursor, end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        for (layout, from, to) in segment.halves(&cursor.from, end).into_iter().flatten() {
            if !self.scan_layout(&layout, &from, cursor, to.as_ref(), &mut visit)? {
                break;
            }
        }
        Ok(())
    }

    fn scan_layout<F: FnMut(&[u8; 32], &[u8], usize) -> Result<bool, Miss>>(&self, layout: &Layout, start: &[u8; 32], cursor: &mut Cursor, end: Option<&[u8; 32]>, visit: &mut F) -> Result<bool, Miss> {
        let (first, last, skipped) = (layout.bucket(start), layout.last_bucket(end), layout.skip());
        for bucket in first..=last {
            let lowest = first_head(layout.size, bucket).ok_or(Miss::Corrupt)?;
            let head = if skipped > 0 { lowest } else { 0 };
            cursor.reach(&if bucket == first { *start } else { head_key(lowest) });
            let bound = end.filter(|end| layout.bucket(end) == bucket);
            for bytes in self.chain(layout.kind, skipped, layout.base + bucket) {
                let bytes = bytes?;
                let count = page::count(bytes);
                let from = if bucket == first { page::search(bytes, start.get(skipped..).ok_or(Miss::Corrupt)?).1 } else { 0 };
                let to = match bound {
                    Some(end) => page::search(bytes, end.get(skipped..).ok_or(Miss::Corrupt)?).1,
                    None => count,
                };
                for index in from..to {
                    let key = page::whole_key(bytes, index, head).ok_or(Miss::Corrupt)?;
                    if cursor.passes(&key) && !visit(&key, bytes, index)? {
                        return Ok(false);
                    }
                }
                if to < count {
                    break;
                }
            }
        }
        Ok(true)
    }
}

pub struct Cursor {
    pub(crate) from: [u8; 32],
    begun: bool,
}

impl Cursor {
    pub fn new(from: &[u8; 32]) -> Cursor {
        Cursor { from: *from, begun: false }
    }

    fn reach(&mut self, from: &[u8; 32]) {
        if compare(from.as_slice(), self.from.as_slice()) > 0 {
            *self = Cursor::new(from);
        }
    }

    fn passes(&mut self, key: &[u8; 32]) -> bool {
        let seen = self.begun && self.from == *key;
        (self.from, self.begun) = (*key, true);
        !seen
    }
}
