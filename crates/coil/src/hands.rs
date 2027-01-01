use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::changes::{AccountChange, ChangeSet, SlotChange};
use crate::codec::{AccountValue, LOCATOR_INLINE, LOCATOR_NONE, Locator};
use crate::io::{CORRUPT_SEGMENT, Error};
use crate::pool::Index;
use crate::segment::{Placed, Segment, edit};
use crate::store::{SlotIter, blob_home, merge_blob, pack, unpack};
use crate::view::{Miss, StoreRead};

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

pub(crate) type Stored = Option<(AccountValue, Locator)>;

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
    pub fn locator(&self) -> Locator {
        self.held.map_or(Locator::none(), |(_, locator)| locator)
    }
}

pub(crate) struct Fold {
    pub home: u8,
    pub count: usize,
    pub merged: Vec<u8>,
    pub coded: Vec<u8>,
}

impl Fold {
    pub fn of(merged: Vec<u8>, count: usize) -> Option<Fold> {
        let mut coded = Vec::new();
        pack(merged.as_slice(), &mut coded)?;
        Some(Fold { home: blob_home(count, coded.len()), count, merged, coded })
    }

    pub fn read(read: &StoreRead<'_>, account: &[u8; 32], home: u8, slots: &SlotIter<'_>) -> Result<Fold, Miss> {
        let held = if home == LOCATOR_NONE { &[] } else { read.packed(home, account)? };
        if slots.left == 0 {
            return Ok(Fold { home: LOCATOR_INLINE, count: 0, merged: Vec::new(), coded: held.to_vec() });
        }
        let (mut blob, mut merged) = (Vec::new(), Vec::new());
        unpack(held, &mut blob).ok_or(Miss::Corrupt)?;
        let mut slots = SlotIter { reader: slots.reader, left: slots.left, failed: slots.failed };
        let count = merge_blob(blob.as_slice(), &mut slots, &mut merged).filter(|_| !slots.failed).ok_or(Miss::Corrupt)?;
        Fold::of(merged, count).ok_or(Miss::Corrupt)
    }
}

pub(crate) struct Target {
    pub segment: Segment,
    pub bytes: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct Edit<'a> {
    pub target: usize,
    pub key: &'a [u8; 32],
    pub value: Option<&'a [u8]>,
}

#[derive(Default)]
pub(crate) struct Edited<'a> {
    pub frames: Vec<usize>,
    pub grown: Vec<(usize, i64)>,
    pub away: Vec<(Edit<'a>, u64)>,
    pub crowded: Vec<Edit<'a>>,
}

pub(crate) fn runs_of<'e, 'a>(targets: &[Target], edits: &'e [Edit<'a>], least: usize) -> Vec<&'e [Edit<'a>]> {
    let page = |edit: &Edit<'_>| (edit.target, targets.get(edit.target).and_then(|target| target.segment.page_of(edit.key)));
    let (mut runs, mut rest) = (Vec::new(), edits);
    while !rest.is_empty() {
        let end = rest.windows(2).skip(least - 1).position(|pair| matches!(pair, [one, next] if page(one) != page(next))).map_or(rest.len(), |at| at + least);
        let (run, tail) = rest.split_at(end);
        runs.push(run);
        rest = tail;
    }
    runs
}

pub(crate) fn edit_run<'a>(index: &Index, targets: &[Target], run: &[Edit<'a>], lsn: u64) -> Result<Edited<'a>, Error> {
    let mut done = Edited::default();
    for each in run {
        let target = targets.get(each.target).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        match edit(index, &target.segment, each.key, each.value, lsn)? {
            Placed::Absent => {}
            Placed::Away(page) => done.away.push((*each, page)),
            Placed::Crowded => done.crowded.push(*each),
            Placed::Done { frame, grown } => {
                if done.frames.last() != Some(&frame) {
                    done.frames.push(frame);
                }
                match done.grown.last_mut() {
                    Some((at, sum)) if *at == each.target => *sum += grown,
                    _ => done.grown.push((each.target, grown)),
                }
            }
        }
    }
    Ok(done)
}
