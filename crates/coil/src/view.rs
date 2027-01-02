use crate::approach::{ahead, near, touch};
use crate::codec::{AccountValue, Home, PAGE_SIZE, compare, decode_account, decode_word, inline_blob, key32};
use crate::filter::{self, Mark};
use crate::page::{self, Entries, Entry, KIND_ACCOUNT, KIND_SLOT};
use crate::pool::Index;
use crate::roster::{ACCOUNTS, Place, Roster, wrapped_end};
use crate::store::{coded_entry, coded_search};
use keyed::HashMap;
use u256::U256;

pub(crate) const READAHEAD: u64 = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Miss {
    Need(u64),
    Either { page: u64, filter: u64 },
    Passed { page: u64, storage: u32, head: u64 },
    Corrupt,
}

#[derive(Clone, Copy)]
pub struct Away {
    pub page: u64,
    pub filter: Option<u64>,
}

impl Away {
    pub fn both(self) -> impl Iterator<Item = u64> {
        [Some(self.page), self.filter].into_iter().flatten()
    }
}

impl Miss {
    pub fn pages(self) -> Option<Away> {
        match self {
            Miss::Need(page) | Miss::Passed { page, .. } => Some(Away { page, filter: None }),
            Miss::Either { page, filter } => Some(Away { page, filter: Some(filter) }),
            Miss::Corrupt => None,
        }
    }
}

pub type Sieve<'a> = Option<&'a [u8]>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    Entry(U256),
    Page(U256),
    Denied,
}

impl Answer {
    pub fn value(self) -> U256 {
        match self {
            Answer::Entry(value) | Answer::Page(value) => value,
            Answer::Denied => U256::ZERO,
        }
    }
}

pub trait Pages {
    fn page(&self, id: u64) -> Result<&[u8], Miss>;
    fn filter(&self, id: u64) -> Result<Sieve<'_>, Miss>;
    fn sound(&self) -> Result<(), Miss>;
}

impl Pages for Index {
    fn page(&self, id: u64) -> Result<&[u8], Miss> {
        match Index::page(self, id) {
            Some(bytes) => Ok(bytes),
            None => self.sound().and(Err(Miss::Need(id))),
        }
    }

    fn filter(&self, id: u64) -> Result<Sieve<'_>, Miss> {
        Pages::page(self, id).map(Some)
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

    fn filter(&self, _id: u64) -> Result<Sieve<'_>, Miss> {
        Ok(None)
    }

    fn sound(&self) -> Result<(), Miss> {
        Ok(())
    }
}

#[inline(always)]
pub fn head(key: &[u8; 32]) -> u64 {
    let [a, b, c, d, e, f, g, h, ..] = *key;
    u64::from_be_bytes([a, b, c, d, e, f, g, h])
}

pub(crate) fn head_key(head: u64) -> [u8; 32] {
    let mut key = [0u8; 32];
    key.iter_mut().zip(head.to_be_bytes()).for_each(|(room, byte)| *room = byte);
    key
}

fn last_head(end: Option<&[u8; 32]>) -> u64 {
    match end {
        None => u64::MAX,
        Some(end) => head(end).saturating_sub(end.iter().skip(8).all(|byte| *byte == 0) as u64),
    }
}

pub(crate) fn kind_of(storage: u32) -> u8 {
    if storage == ACCOUNTS { KIND_ACCOUNT } else { KIND_SLOT }
}

#[inline(always)]
pub(crate) fn fraction(place: &Place<'_>, head: u64) -> u64 {
    let lower = place.lower();
    let (past, width) = (head.saturating_sub(lower), wrapped_end(place.upper()).wrapping_sub(lower));
    if width == 0 {
        return past;
    }
    let shift = width.leading_zeros();
    ((past << shift) / ((width << shift >> 32) + 1)) << 32
}

pub(crate) fn seek(place: &Place<'_>, bytes: &[u8], key: &[u8; 32]) -> Option<(bool, usize)> {
    let fraction = fraction(place, head(key));
    ahead(bytes, fraction);
    Some(page::search_near(bytes, key.get(page::skip(bytes)..)?, fraction))
}

type Found<'a> = Option<(&'a [u8], usize)>;

fn word_or_zero(found: Option<Result<U256, Miss>>) -> Result<U256, Miss> {
    found.unwrap_or(Ok(U256::ZERO))
}

fn word_of(found: Found<'_>) -> Result<U256, Miss> {
    word_or_zero(found.map(|(bytes, index)| page::word_at(bytes, index).ok_or(Miss::Corrupt)))
}

fn beside(page: u64, miss: Miss) -> Miss {
    if let Miss::Need(filter) = miss { Miss::Either { page, filter } } else { miss }
}

pub struct StoreRead<'a, P = Index> {
    pages: &'a P,
    roster: &'a Roster,
}

impl<P> Clone for StoreRead<'_, P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P> Copy for StoreRead<'_, P> {}

impl<'a> StoreRead<'a> {
    pub(crate) fn page(&self, page: u64) -> Option<&'a [u8]> {
        self.pages.page(page)
    }

    pub(crate) fn place(&self, page: u64) -> Option<(i32, u64)> {
        self.pages.place(page)
    }
}

impl<'a, P: Pages> StoreRead<'a, P> {
    pub fn places(&self, storage: u32, start: &[u8; 32], end: Option<&[u8; 32]>) -> impl Iterator<Item = Place<'a>> + use<'a, P> {
        self.roster.between(storage, head(start), last_head(end))
    }

    pub fn new(pages: &'a P, roster: &'a Roster) -> StoreRead<'a, P> {
        StoreRead { pages, roster }
    }

    pub(crate) fn leaf(&self, storage: u32, place: &Place<'_>) -> Result<&'a [u8], Miss> {
        let bytes = self.pages.page(place.page())?;
        near(bytes);
        if page::kind(bytes) == kind_of(storage) { Ok(bytes) } else { Err(Miss::Corrupt) }
    }

    fn find_at(&self, storage: u32, place: &Place<'_>, key: &[u8; 32]) -> Result<Found<'a>, Miss> {
        let bytes = self.leaf(storage, place)?;
        let (found, index) = seek(place, bytes, key).ok_or(Miss::Corrupt)?;
        Ok(found.then_some((bytes, index)))
    }

    pub(crate) fn lets_in(&self, place: &Place<'_>, key: &[u8; 32]) -> Result<bool, Miss> {
        let held = place.filter().map(|page| self.pages.filter(page)).transpose()?.flatten();
        let filter = held.map(|bytes| filter::whole(bytes).ok_or(Miss::Corrupt)).transpose()?;
        Ok(filter.is_none_or(|bytes| Mark::of(place.depth(), key).is_in(bytes)))
    }

    fn look(&self, storage: u32, key: &[u8; 32]) -> Result<Option<Found<'a>>, Miss> {
        let place = self.roster.place(storage, head(key)).ok_or(Miss::Corrupt)?;
        match self.find_at(storage, &place, key) {
            Err(Miss::Need(page)) if place.filter().is_some() => match self.lets_in(&place, key) {
                Ok(true) => Err(Miss::Passed { page, storage, head: head(key) }),
                Ok(false) => Ok(None),
                Err(miss) => Err(beside(page, miss)),
            },
            found => found.map(Some),
        }
    }

    fn stored(&self, storage: u32, key: &[u8; 32]) -> Result<Answer, Miss> {
        self.look(storage, key)?.map_or(Ok(Answer::Denied), |found| word_of(found).map(Answer::Page))
    }

    fn changing(&self, storage: u32, key: &[u8; 32]) -> Result<U256, Miss> {
        let place = self.roster.place(storage, head(key)).ok_or(Miss::Corrupt)?;
        match (self.find_at(storage, &place, key), self.lets_in(&place, key)) {
            (Err(Miss::Need(page)), Err(miss)) => Err(beside(page, miss)),
            (Ok(None), Err(miss)) => Err(miss),
            (found, _) => word_of(found?),
        }
    }

    fn entry(&self, account_key: &[u8; 32]) -> Result<Option<&'a [u8]>, Miss> {
        Ok(self.look(ACCOUNTS, account_key)?.flatten().map(|(bytes, index)| page::value_at(bytes, index)))
    }

    pub(crate) fn sound(&self) -> Result<(), Miss> {
        self.pages.sound()
    }

    pub fn holds(&self, page: u64) -> bool {
        self.pages.page(page).is_ok()
    }

    pub fn range_gaps(&self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64, gaps: &mut Vec<u64>) -> Result<(), Miss> {
        let storage = match account_key {
            None => ACCOUNTS,
            Some(account_key) => match self.home(account_key)? {
                Home::Empty | Home::Inline => return Ok(()),
                Home::Stored(storage) => storage,
            },
        };
        self.storage_gaps(storage, start, end, limit, gaps)
    }

    pub fn storage_gaps(&self, storage: u32, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64, gaps: &mut Vec<u64>) -> Result<(), Miss> {
        for place in self.roster.between(storage, head(start), last_head(end)).take(limit as usize) {
            if let Err(miss) = self.leaf(storage, &place) {
                gaps.push(miss.pages().ok_or(Miss::Corrupt)?.page);
            }
        }
        Ok(())
    }

    pub fn account(&self, key: &[u8; 32]) -> Result<Option<(AccountValue, Home)>, Miss> {
        self.entry(key)?.map(|bytes| decode_account(bytes).ok_or(Miss::Corrupt)).transpose()
    }

    pub fn home(&self, key: &[u8; 32]) -> Result<Home, Miss> {
        Ok(self.account(key)?.map_or(Home::Empty, |(_, home)| home))
    }

    pub(crate) fn packed(&self, account_key: &[u8; 32]) -> Result<&'a [u8], Miss> {
        self.entry(account_key)?.and_then(inline_blob).ok_or(Miss::Corrupt)
    }

    pub fn homes(&self, owners: &[[u8; 32]]) -> Vec<Option<Home>> {
        self.approach(owners.iter().map(|owner| (ACCOUNTS, head(owner))));
        owners.iter().map(|owner| self.home(owner).ok()).collect()
    }

    pub fn approach(&self, spots: impl Iterator<Item = (u32, u64)>) {
        let places: Vec<(Place, u64)> = spots.filter_map(|(storage, head)| Some((self.roster.place(storage, head)?, head))).collect();
        let pages: Vec<(&[u8], u64)> = places.iter().filter_map(|(place, head)| Some((self.pages.page(place.page()).ok()?, fraction(place, *head)))).collect();
        pages.iter().for_each(|(bytes, _)| {
            touch(bytes.as_ptr());
            near(bytes);
        });
        pages.iter().for_each(|(bytes, fraction)| ahead(bytes, *fraction));
    }

    fn inline_slot(&self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Miss> {
        word_or_zero(coded_search(self.packed(account_key)?, slot_key).ok_or(Miss::Corrupt)?.map(|word| decode_word(word).ok_or(Miss::Corrupt)))
    }

    pub fn slot(&self, home: Home, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<Answer, Miss> {
        self.pages.sound()?;
        match home {
            Home::Empty => Ok(Answer::Entry(U256::ZERO)),
            Home::Inline => self.inline_slot(account_key, slot_key).map(Answer::Entry),
            Home::Stored(storage) => self.stored(storage, slot_key),
        }
    }

    pub fn slot_to_change(&self, home: Home, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, Miss> {
        self.pages.sound()?;
        match home {
            Home::Empty => Ok(U256::ZERO),
            Home::Inline => self.inline_slot(account_key, slot_key),
            Home::Stored(storage) => self.changing(storage, slot_key),
        }
    }

    pub fn slot_hashed(&self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<Answer, Miss> {
        self.slot(self.home(account_key)?, account_key, slot_key)
    }

    pub fn scan_storage<F: FnMut(&[u8; 32], U256) -> bool>(&self, account_key: &[u8; 32], cursor: &mut Cursor, end: Option<&[u8; 32]>, visit: F) -> Result<(), Miss> {
        self.scan_home(self.home(account_key)?, account_key, cursor, end, visit)
    }

    pub fn scan_home<F: FnMut(&[u8; 32], U256) -> bool>(&self, home: Home, account_key: &[u8; 32], cursor: &mut Cursor, end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        let storage = match home {
            Home::Empty => return Ok(()),
            Home::Stored(storage) => storage,
            Home::Inline => return scan_packed(self.packed(account_key)?, cursor, end, visit),
        };
        self.scan(storage, cursor, end, |key, entry| Ok(visit(key, entry.word().ok_or(Miss::Corrupt)?)))
    }

    pub fn scan_accounts<F: FnMut(&[u8; 32], &AccountValue) -> bool>(&self, cursor: &mut Cursor, end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        self.scan(ACCOUNTS, cursor, end, |key, entry| Ok(visit(key, &entry.stored().and_then(decode_account).ok_or(Miss::Corrupt)?.0)))
    }

    pub(crate) fn scan<F: FnMut(&[u8; 32], &Entry<'_>) -> Result<bool, Miss>>(&self, storage: u32, cursor: &mut Cursor, end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Miss> {
        let start = cursor.from;
        for place in self.roster.between(storage, head(&start), last_head(end)) {
            cursor.reach(&head_key(place.lower()));
            let bytes = self.leaf(storage, &place)?;
            let from = if place.lower() <= head(&start) { seek(&place, bytes, &start).ok_or(Miss::Corrupt)?.1 } else { 0 };
            let mut entries = Entries::of(bytes, place.lower());
            entries.skip_by(from).ok_or(Miss::Corrupt)?;
            for entry in entries {
                let (key, entry) = entry.ok_or(Miss::Corrupt)?;
                if end.is_some_and(|end| key >= *end) {
                    return Ok(());
                }
                if cursor.passes(&key) && !visit(&key, &entry)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

pub fn packed_words(blob: &[u8]) -> impl Iterator<Item = Option<([u8; 32], U256)>> + '_ {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        (at < blob.len()).then(|| {
            let (_, key, value, next) = coded_entry(blob, at).or_else(|| {
                at = blob.len();
                None
            })?;
            at = next;
            Some((key32(key), decode_word(value)?))
        })
    })
}

fn scan_packed(blob: &[u8], cursor: &mut Cursor, end: Option<&[u8; 32]>, mut visit: impl FnMut(&[u8; 32], U256) -> bool) -> Result<(), Miss> {
    for entry in packed_words(blob) {
        let (key, word) = entry.ok_or(Miss::Corrupt)?;
        if key < cursor.from {
            continue;
        }
        if end.is_some_and(|end| key >= *end) || (cursor.passes(&key) && !visit(&key, word)) {
            break;
        }
    }
    Ok(())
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
