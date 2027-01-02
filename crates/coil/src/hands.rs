use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::changes::{AccountChange, ChangeSet, SlotChange};
use crate::codec::{AccountValue, Home, packs};
use crate::filter::{self, Mark};
use crate::io::{CORRUPT_SEGMENT, Error};
use crate::page;
use crate::pool::Index;
use crate::roster::Roster;
use crate::store::{SlotIter, merge_blob, pack, unpack};
use crate::view::{Away, Miss, StoreRead, head, kind_of, seek};

pub(crate) fn share<I: Send, T: Send>(hands: usize, items: Vec<I>, work: impl Fn(I) -> T + Sync) -> Result<Vec<T>, Error> {
    if hands < 2 || items.len() < 2 {
        return Ok(items.into_iter().map(work).collect());
    }
    let count = items.len();
    let items: Vec<Mutex<Option<I>>> = items.into_iter().map(|item| Mutex::new(Some(item))).collect();
    let next = AtomicUsize::new(0);
    let take = || -> Result<Vec<(usize, T)>, Error> {
        let mut done: Vec<(usize, T)> = Vec::new();
        loop {
            let at = next.fetch_add(1, Ordering::Relaxed);
            if at >= count {
                return Ok(done);
            }
            let Some(slot) = items.get(at) else {
                return Err(Error::Poisoned);
            };
            let mut guard = slot.lock().map_err(|_| Error::Poisoned)?;
            if let Some(item) = guard.take() {
                drop(guard);
                done.push((at, work(item)));
            }
        }
    };
    let mut done = std::thread::scope(|scope| {
        let helpers: Vec<_> = (1..hands.min(count)).filter_map(|_| std::thread::Builder::new().name("hand".to_string()).spawn_scoped(scope, &take).ok()).collect();
        let mut combined = Vec::with_capacity(count);
        let mut failed = false;
        match take() {
            Ok(part) => combined.extend(part),
            Err(_) => failed = true,
        }
        for helper in helpers {
            match helper.join() {
                Ok(Ok(part)) => combined.extend(part),
                Ok(Err(_)) | Err(_) => failed = true,
            }
        }
        if failed || combined.len() != count {
            Err(Error::Poisoned)
        } else {
            Ok(combined)
        }
    })?;
    done.sort_unstable_by_key(|(at, _)| *at);
    Ok(done.into_iter().map(|(_, result)| result).collect())
}

pub(crate) type Stored = Option<(AccountValue, Home)>;

pub(crate) struct Part<'a> {
    pub key: [u8; 32],
    pub address: [u8; 20],
    pub change: Option<&'a AccountChange>,
    pub slots: &'a [SlotChange],
}

impl Part<'_> {
    pub fn deletes(&self) -> bool {
        self.change.is_some_and(|change| change.value.is_none())
    }
}

pub(crate) fn parts_of(changes: &ChangeSet) -> Vec<Part<'_>> {
    let mut parts = Vec::with_capacity(changes.accounts.len());
    let (mut accounts, mut slots) = (changes.accounts.iter().peekable(), changes.slots.as_slice());
    loop {
        let (key, address) = match (accounts.peek(), slots.first()) {
            (Some(account), Some(slot)) if slot.account_key < account.key => (slot.account_key, slot.address),
            (Some(account), _) => (account.key, account.address),
            (None, Some(slot)) => (slot.account_key, slot.address),
            (None, None) => return parts,
        };
        let (own, rest) = slots.split_at(slots.iter().take_while(|slot| slot.account_key == key).count());
        parts.push(Part { key, address, change: accounts.next_if(|account| account.key == key), slots: own });
        slots = rest;
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Order {
    pub start: usize,
    pub address: [u8; 20],
    pub held: Stored,
}

impl Order {
    pub fn home(&self) -> Home {
        self.held.map_or(Home::Empty, |(_, home)| home)
    }
}

pub(crate) enum Fold {
    Empty,
    Packed(Vec<u8>),
    Spread(Vec<u8>),
}

impl Fold {
    pub fn of(merged: Vec<u8>, count: usize) -> Option<Fold> {
        let mut coded = Vec::new();
        pack(merged.as_slice(), &mut coded)?;
        Some(match count {
            0 => Fold::Empty,
            _ if packs(count, coded.len()) => Fold::Packed(coded),
            _ => Fold::Spread(merged),
        })
    }

    pub fn read(read: &StoreRead<'_>, account: &[u8; 32], home: Home, slots: &SlotIter<'_>) -> Result<Fold, Miss> {
        let held = if home == Home::Inline { read.packed(account)? } else { &[] };
        if slots.left == 0 {
            return Ok(Fold::Packed(held.to_vec()));
        }
        let (mut blob, mut merged) = (Vec::new(), Vec::new());
        unpack(held, &mut blob).ok_or(Miss::Corrupt)?;
        let mut slots = SlotIter { reader: slots.reader, left: slots.left, failed: slots.failed };
        let count = merge_blob(blob.as_slice(), &mut slots, &mut merged).filter(|_| !slots.failed).ok_or(Miss::Corrupt)?;
        Fold::of(merged, count).ok_or(Miss::Corrupt)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Edit<'a> {
    pub storage: u32,
    pub key: &'a [u8; 32],
    pub value: Option<&'a [u8]>,
}

pub(crate) enum Placed {
    Done(usize, Option<usize>),
    Thin(usize),
    Absent,
    Away(Away),
    Crowded,
}

fn mark(index: &Index, frame: usize, mark: &Mark, lsn: u64) -> Option<bool> {
    let bytes = unsafe { index.own(frame) };
    let fresh = !mark.is_in(filter::whole(bytes)?);
    if fresh {
        mark.put(bytes);
        page::set_lsn(bytes, lsn);
    }
    Some(fresh)
}

pub(crate) fn edit(index: &Index, roster: &Roster, edit: &Edit<'_>, lsn: u64) -> Result<Placed, Error> {
    index.check_fault()?;
    let damaged = Error::Corrupt(CORRUPT_SEGMENT);
    let place = roster.place(edit.storage, head(edit.key)).ok_or(damaged)?;
    let away = || place.filter().filter(|filter| edit.value.is_some() && index.settled(*filter).is_none());
    let Some(frame) = index.settled(place.page()) else {
        index.check_fault()?;
        return Ok(Placed::Away(Away { page: place.page(), filter: away() }));
    };
    let bytes = unsafe { index.own(frame) };
    if page::kind(bytes) != kind_of(edit.storage) {
        return Err(damaged);
    }
    let suffix = edit.key.get(page::skip(bytes)..).ok_or(damaged)?;
    let (found, at) = seek(&place, bytes, edit.key).ok_or(damaged)?;
    let mut filter = None;
    let thin = match edit.value {
        None if !found => return Ok(Placed::Absent),
        None => {
            page::remove(bytes, at);
            is_thin(page::used_bytes(bytes))
        }
        Some(value) if found => {
            if !page::replace(bytes, at, value) {
                return Ok(Placed::Crowded);
            }
            false
        }
        Some(value) => {
            if let Some(page) = away() {
                return Ok(Placed::Away(Away { page, filter: None }));
            }
            if !page::insert(bytes, at, suffix, value) {
                return Ok(Placed::Crowded);
            }
            if let Some(page) = place.filter() {
                let held = index.settled(page).ok_or(damaged)?;
                filter = mark(index, held, &Mark::of(place.depth(), edit.key), lsn).ok_or(damaged)?.then_some(held);
            }
            false
        }
    };
    page::set_lsn(bytes, lsn);
    Ok(if thin { Placed::Thin(frame) } else { Placed::Done(frame, filter) })
}

pub(crate) fn is_thin(used: usize) -> bool {
    used < page::CAPACITY / 4
}

#[derive(Default)]
pub(crate) struct Edited<'a> {
    pub frames: Vec<usize>,
    pub away: Vec<Edit<'a>>,
    pub missing: Vec<u64>,
    pub crowded: Vec<Edit<'a>>,
    pub thin: Vec<Edit<'a>>,
}

pub(crate) fn runs_of<'e, 'a>(roster: &Roster, edits: &'e [Edit<'a>], least: usize) -> Vec<&'e [Edit<'a>]> {
    let page = |edit: &Edit<'_>| (edit.storage, roster.place(edit.storage, head(edit.key)).and_then(|place| place.filter().or(Some(place.page()))));
    let (mut runs, mut rest) = (Vec::new(), edits);
    while !rest.is_empty() {
        let end = rest.windows(2).skip(least - 1).position(|pair| matches!(pair, [one, next] if page(one) != page(next))).map_or(rest.len(), |at| at + least);
        let (run, tail) = rest.split_at(end);
        runs.push(run);
        rest = tail;
    }
    runs
}

pub(crate) fn edit_run<'a>(index: &Index, roster: &Roster, run: &[Edit<'a>], lsn: u64) -> Result<Edited<'a>, Error> {
    let mut done = Edited::default();
    for each in run {
        let frame = match edit(index, roster, each, lsn)? {
            Placed::Absent => continue,
            Placed::Away(away) => {
                done.away.push(*each);
                done.missing.extend(away.both());
                continue;
            }
            Placed::Crowded => {
                done.crowded.push(*each);
                continue;
            }
            Placed::Done(frame, filter) => {
                done.frames.extend(filter);
                frame
            }
            Placed::Thin(frame) => {
                done.thin.push(*each);
                frame
            }
        };
        if done.frames.last() != Some(&frame) {
            done.frames.push(frame);
        }
    }
    Ok(done)
}
