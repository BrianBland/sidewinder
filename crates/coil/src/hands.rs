use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::changes::{AccountChange, SlotChange};
use crate::codec::{
    ACCOUNT_MAX, AccountValue, ENTRY_MAX, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL, Locator, decode_account, encode_account,
    encode_entry, encode_word, key32, push_u32, put_u32,
};
use crate::hot::HotCache;
use crate::io::{CORRUPT_RECORD, CORRUPT_SEGMENT, Error};
use crate::page;
use crate::pool::Index;
use crate::record::{self, FLAG_ACCOUNT, FLAG_NEW, FLAG_OLD, Reader};
use crate::segment::Segment;
use crate::sieve::{ACCOUNTS, Sieve};
use crate::store::{SlotIter, ZERO_KEY, blob_home, merge_blob, misshapen, pack, unpack};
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Cut {
    pub account: usize,
    pub slot: usize,
}

pub(crate) fn goes_on(slots: &[SlotChange], at: usize) -> bool {
    at > 0 && slots.get(at - 1).zip(slots.get(at)).is_some_and(|(prev, curr)| prev.account_key == curr.account_key)
}

pub(crate) fn cut_at(accounts: &[AccountChange], slots: &[SlotChange], weight: usize) -> Result<Cut, Error> {
    let (mut low, mut high) = (0usize, slots.len());
    while low < high {
        let middle = (low + high) / 2;
        let target = slots.get(middle).ok_or(Error::Corrupt(CORRUPT_RECORD))?;
        let before = accounts.partition_point(|change| change.key < target.account_key);
        if middle + before < weight {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    let least = match low.checked_sub(1).and_then(|prev| slots.get(prev)) {
        Some(prev) => accounts.partition_point(|change| change.key <= prev.account_key),
        None => 0,
    };
    let most = match slots.get(low) {
        None => accounts.len(),
        Some(_) if goes_on(slots, low) => least,
        Some(curr) => accounts.partition_point(|change| change.key < curr.account_key),
    };
    Ok(Cut { account: weight.saturating_sub(low).clamp(least, most), slot: low })
}

pub(crate) enum Halt {
    Need(u64),
    Span([u8; 32]),
    Failed(Error),
}

impl From<Miss> for Halt {
    fn from(miss: Miss) -> Halt {
        match miss {
            Miss::Need(page) => Halt::Need(page),
            Miss::Corrupt => Halt::Failed(Error::Corrupt(CORRUPT_SEGMENT)),
        }
    }
}

struct Open {
    key: [u8; 32],
    locator: Locator,
    exists_after: bool,
    deleting: bool,
    scanned: bool,
    asked: bool,
    lead: bool,
    flags: u8,
    start: usize,
    count_at: usize,
    count: u32,
}

pub(crate) struct Piece {
    bytes: Vec<u8>,
    at: Cut,
    end: Cut,
    open: Option<Open>,
    lead: Option<(usize, u32)>,
    passes: bool,
    starts: Vec<usize>,
    expanded: bool,
    finished: bool,
}

impl Piece {
    pub fn new(bytes: Vec<u8>, at: Cut, end: Cut) -> Piece {
        Piece { bytes, at, end, open: None, lead: None, passes: false, starts: Vec::new(), expanded: false, finished: false }
    }

    pub fn finished(&self) -> bool {
        self.finished
    }
}

fn close(open: Open, out: &mut Vec<u8>, starts: &mut Vec<usize>) {
    if open.flags == 0 && open.count == 0 {
        out.truncate(open.start);
    } else {
        put_u32(out.as_mut_slice(), open.count_at, open.count);
        starts.push(open.start);
    }
}

pub(crate) fn join(pieces: Vec<Piece>, out: &mut Vec<u8>) -> Result<(Vec<usize>, bool), Error> {
    let mut starts: Vec<usize> = Vec::new();
    let mut open: Option<Open> = None;
    let mut expanded = false;
    for (index, piece) in pieces.into_iter().enumerate() {
        expanded |= piece.expanded;
        if index == 0 {
            *out = piece.bytes;
            starts = piece.starts;
            open = piece.open;
            continue;
        }
        let mut from = 0usize;
        if let Some((bytes, count)) = piece.lead {
            let head = piece.bytes.get(..bytes).ok_or(Error::Corrupt(CORRUPT_RECORD))?;
            out.extend_from_slice(head);
            from = bytes;
            if let Some(open) = open.as_mut() {
                open.count += count;
            }
            if piece.passes {
                continue;
            }
        }
        if let Some(open) = open.take() {
            close(open, out, &mut starts);
        }
        let to = out.len();
        let tail = piece.bytes.get(from..).ok_or(Error::Corrupt(CORRUPT_RECORD))?;
        out.extend_from_slice(tail);
        starts.extend(piece.starts.iter().map(|start| start - from + to));
        open = piece.open.map(|open| Open { start: open.start - from + to, count_at: open.count_at - from + to, ..open });
    }
    if let Some(open) = open {
        close(open, out, &mut starts);
    }
    Ok((starts, expanded))
}

#[derive(Clone, Copy)]
pub(crate) struct Scribe<'a> {
    pub read: StoreRead<'a>,
    pub hot: &'a HotCache,
    pub accounts: &'a [AccountChange],
    pub slots: &'a [SlotChange],
}

impl<'a> Scribe<'a> {
    fn begin(&self, piece: &mut Piece) -> Result<Open, Halt> {
        let Cut { account, slot } = piece.at;
        let (accounts, slots) = (self.accounts, self.slots);
        let lead = piece.bytes.is_empty() && piece.lead.is_none() && goes_on(slots, slot);
        let next_account = accounts.get(account);
        let next_slot = slots.get(slot);
        let from_account = !lead && next_account.is_some_and(|acc| next_slot.is_none_or(|sl| acc.key <= sl.account_key));
        let key = if from_account {
            next_account.ok_or(Halt::Failed(Error::Corrupt(CORRUPT_RECORD)))?.key
        } else {
            next_slot.ok_or(Halt::Failed(Error::Corrupt(CORRUPT_RECORD)))?.account_key
        };
        let change = if from_account {
            next_account
        } else if lead {
            account.checked_sub(1).and_then(|prev| accounts.get(prev)).filter(|prev| prev.key == key)
        } else {
            None
        };
        let current = self.read.account(&key)?;
        let wanted = change.map(|change| change.value);
        let locator = current.map_or(Locator::none(), |(_, locator)| locator);
        let exists_after = wanted.map_or(current.is_some(), |wanted| wanted.is_some());
        let mut open = Open {
            key,
            locator,
            exists_after,
            deleting: wanted.is_some_and(|wanted| wanted.is_none()),
            scanned: lead,
            asked: false,
            lead,
            flags: 0,
            start: piece.bytes.len(),
            count_at: 0,
            count: 0,
        };
        piece.at.account += from_account as usize;
        if lead {
            return Ok(open);
        }
        if let Some(wanted) = wanted {
            if current.map(|(value, _)| value) != wanted {
                open.flags = FLAG_ACCOUNT | if current.is_some() { FLAG_OLD } else { 0 } | if wanted.is_some() { FLAG_NEW } else { 0 };
            }
        }
        let out = &mut piece.bytes;
        out.extend_from_slice(key.as_slice());
        out.push(open.flags);
        if open.flags != 0 {
            let mut encoded = [0u8; ACCOUNT_MAX];
            for value in [current.map(|(value, _)| value), wanted.flatten()].into_iter().flatten() {
                let len = encode_account(&value, &Locator::none(), &mut encoded);
                record::push_short(out, encoded.get(0..len).ok_or(Halt::Failed(Error::Corrupt(CORRUPT_RECORD)))?);
            }
        }
        open.count_at = out.len();
        push_u32(out, 0);
        Ok(open)
    }

    fn wipe(&self, piece: &mut Piece, open: &mut Open) -> Result<(), Halt> {
        let start = piece.bytes.len();
        let (out, count) = (&mut piece.bytes, &mut open.count);
        let mut word = [0u8; 32];
        let mut bad = false;
        let scanned = self.read.scan_storage(&open.key, &ZERO_KEY, None, |slot_key, value| {
            out.extend_from_slice(slot_key.as_slice());
            let len = encode_word(value, &mut word);
            let Some(bytes) = word.get(0..len) else {
                bad = true;
                return false;
            };
            record::push_short(out, bytes);
            out.push(0);
            *count += 1;
            true
        });
        if bad {
            return Err(Halt::Failed(Error::Corrupt(CORRUPT_RECORD)));
        }
        match scanned {
            Ok(()) => {
                open.scanned = true;
                piece.expanded = true;
                Ok(())
            }
            Err(miss) => {
                out.truncate(start);
                *count = 0;
                let asked = std::mem::replace(&mut open.asked, true);
                if asked { Err(miss.into()) } else { Err(Halt::Span(open.key)) }
            }
        }
    }

    fn slot(&self, piece: &mut Piece, open: &mut Open, change: &SlotChange) -> Result<(), Halt> {
        if open.deleting {
            return if change.value.is_zero() { Ok(()) } else { Err(Halt::Failed(Error::InvalidChange)) };
        }
        let cached = if change.plain { self.hot.slot(&change.address, &change.slot) } else { None };
        let old = match cached {
            Some(value) => value,
            None => self.read.slot(&open.locator, &open.key, &change.slot_key)?,
        };
        if old == change.value {
            return Ok(());
        }
        if !open.exists_after {
            return Err(Halt::Failed(Error::OrphanStorage));
        }
        let mut word = [0u8; 32];
        piece.bytes.extend_from_slice(change.slot_key.as_slice());
        for value in [old, change.value] {
            let len = encode_word(value, &mut word);
            record::push_short(&mut piece.bytes, word.get(0..len).ok_or(Halt::Failed(Error::Corrupt(CORRUPT_RECORD)))?);
        }
        open.count += 1;
        Ok(())
    }

    fn section(&self, piece: &mut Piece, open: &mut Open) -> Result<(), Halt> {
        if open.deleting && !open.scanned && open.locator.kind != LOCATOR_NONE {
            self.wipe(piece, open)?;
        }
        while piece.at.slot < piece.end.slot {
            let Some(change) = self.slots.get(piece.at.slot) else {
                return Err(Halt::Failed(Error::Corrupt(CORRUPT_RECORD)));
            };
            if change.account_key != open.key {
                break;
            }
            self.slot(piece, open, change)?;
            piece.at.slot += 1;
        }
        Ok(())
    }

    pub fn write(&self, piece: &mut Piece) -> Result<(), Halt> {
        loop {
            let mut open = match piece.open.take() {
                Some(open) => open,
                None if piece.at == piece.end => {
                    piece.finished = true;
                    return Ok(());
                }
                None => self.begin(piece)?,
            };
            if let Err(halt) = self.section(piece, &mut open) {
                piece.open = Some(open);
                return Err(halt);
            }
            let unended = piece.at.slot == piece.end.slot && self.slots.get(piece.end.slot).is_some_and(|slot| slot.account_key == open.key);
            if open.lead {
                piece.lead = Some((piece.bytes.len(), open.count));
                piece.passes = unended;
            } else if unended {
                piece.open = Some(open);
            } else {
                close(open, &mut piece.bytes, &mut piece.starts);
            }
            if unended {
                piece.finished = true;
                return Ok(());
            }
        }
    }
}

pub(crate) use ::record::journal::{Section, starts_of};

pub(crate) enum Progress {
    Whole,
    Packed,
    Slots { extent: Segment, bytes: u64, rest: Vec<usize> },
    Located(Locator),
}

pub(crate) struct Order {
    pub start: usize,
    pub progress: Progress,
}

#[derive(Clone, Copy)]
pub(crate) struct Sown {
    pub account: [u8; 32],
    pub key: [u8; 32],
    pub fresh: bool,
}

pub(crate) struct Tally {
    pub frames: Vec<u32>,
    pub left: Vec<Order>,
    pub away: Vec<u64>,
    pub sown: Vec<Sown>,
    pub relaid: Vec<[u8; 32]>,
    pub account_bytes: i64,
    pub small_bytes: i64,
    blob: Vec<u8>,
    merged: Vec<u8>,
    coded: Vec<u8>,
}

impl Tally {
    pub fn new() -> Tally {
        Tally { frames: Vec::new(), left: Vec::new(), away: Vec::new(), sown: Vec::new(), relaid: Vec::new(), account_bytes: 0, small_bytes: 0, blob: Vec::new(), merged: Vec::new(), coded: Vec::new() }
    }
}

pub(crate) enum Edited {
    Put { fresh: bool, grown: i64 },
    Removed(usize),
    Absent,
    Left,
}

#[derive(Clone, Copy)]
pub(crate) struct Editor<'a> {
    pub index: &'a Index,
    pub read: StoreRead<'a>,
    pub sieve: &'a Sieve,
    pub accounts: Segment,
    pub small: Segment,
    pub record: &'a [u8],
    pub lsn: u64,
}

impl<'a> Editor<'a> {
    fn edit(&self, tally: &mut Tally, segment: &Segment, key: &[u8; 32], value: Option<&[u8]>) -> Result<Edited, Error> {
        self.index.check_fault()?;
        let (mut id, size) = segment.home(key).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let skipped = crate::segment::skip(size);
        let suffix = key.get(skipped..).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
        let mut first = true;
        loop {
            let frame = match self.index.settled(id) {
                Some(frame) => frame,
                None => {
                    self.index.check_fault()?;
                    if !self.read.holds(id) {
                        tally.away.push(id);
                    }
                    return Ok(Edited::Left);
                }
            };
            let bytes = unsafe { self.index.own(frame) };
            if page::kind(bytes) != segment.kind || page::skip(bytes) != skipped {
                return Err(Error::Corrupt(CORRUPT_SEGMENT));
            }
            if crate::view::beyond(bytes, suffix) {
                id = page::next(bytes);
                first = false;
                continue;
            }
            let (found, at) = page::search_near(bytes, suffix, crate::segment::fraction(size, crate::segment::head(key)));
            let edited = match value {
                None if !found => return Ok(Edited::Absent),
                None if page::count(bytes) == 1 && (!first || page::next(bytes) != 0) => return Ok(Edited::Left),
                None => {
                    let removed = page::entry_bytes(bytes, at);
                    page::remove(bytes, at);
                    Edited::Removed(removed)
                }
                Some(value) => {
                    let removed = if found { page::entry_bytes(bytes, at) } else { 0 };
                    let done = if found { page::replace(bytes, at, value) } else { page::insert(bytes, at, suffix, value) };
                    if !done {
                        return Ok(Edited::Left);
                    }
                    Edited::Put { fresh: !found, grown: (suffix.len() + 4 + value.len()) as i64 - removed as i64 }
                }
            };
            page::set_lsn(bytes, self.lsn);
            if tally.frames.last() != Some(&(frame as u32)) {
                tally.frames.push(frame as u32);
            }
            return Ok(edited);
        }
    }

    pub fn extent(&self, tally: &mut Tally, account: &[u8; 32], extent: &Segment, bytes: &mut u64, rest: &mut Vec<usize>, slots: &mut SlotIter<'a>) -> Result<(), Error> {
        let sown = self.sieve.follows(account);
        loop {
            let at = slots.reader.at();
            let (key, new) = match slots.next() {
                Some(change) => change,
                None => break,
            };
            let key = key32(key);
            match self.edit(tally, extent, &key, if new.is_empty() { None } else { Some(new) })? {
                Edited::Put { fresh, grown } => {
                    *bytes = bytes.wrapping_add_signed(grown);
                    if sown {
                        tally.sown.push(Sown { account: *account, key, fresh });
                    }
                }
                Edited::Removed(removed) => *bytes = bytes.wrapping_sub(removed as u64),
                Edited::Absent => {}
                Edited::Left => rest.push(at),
            }
        }
        if slots.failed { Err(Error::Corrupt(CORRUPT_RECORD)) } else { Ok(()) }
    }

    fn slots(&self, tally: &mut Tally, account: &[u8; 32], old: Locator, slots: &mut SlotIter<'a>) -> Result<(Progress, bool), Error> {
        if old.kind == LOCATOR_EXTENT {
            let extent = old.segment();
            let (mut bytes, mut rest) = (old.bytes, Vec::new());
            self.extent(tally, account, &extent, &mut bytes, &mut rest, slots)?;
            return Ok((if rest.is_empty() && !misshapen(&extent, bytes) { Progress::Located(Locator { bytes, ..old }) } else { Progress::Slots { extent, bytes, rest } }, false));
        }
        tally.blob.clear();
        if old.kind != LOCATOR_NONE {
            let coded = match self.read.packed(old.kind, account) {
                Ok(coded) => coded,
                Err(Miss::Corrupt) => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
                Err(Miss::Need(page)) => {
                    tally.away.push(page);
                    return Ok((Progress::Whole, false));
                }
            };
            if unpack(coded, &mut tally.blob).is_none() {
                return Err(Error::Corrupt(CORRUPT_SEGMENT));
            }
        }
        let count = merge_blob(tally.blob.as_slice(), slots, &mut tally.merged);
        if slots.failed {
            return Err(Error::Corrupt(CORRUPT_RECORD));
        }
        let count = match count {
            Some(count) => count,
            None => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
        };
        if count == 0 {
            return Ok((if old.kind == LOCATOR_NONE { Progress::Located(old) } else { Progress::Whole }, false));
        }
        tally.coded.clear();
        if pack(tally.merged.as_slice(), &mut tally.coded).is_none() {
            return Err(Error::Corrupt(CORRUPT_SEGMENT));
        }
        let home = blob_home(count, tally.coded.len());
        if home == LOCATOR_INLINE && old.kind != LOCATOR_SMALL {
            return Ok((Progress::Located(Locator::inline()), true));
        }
        if home != LOCATOR_SMALL || old.kind == LOCATOR_INLINE {
            return Ok((Progress::Whole, false));
        }
        let coded = std::mem::take(&mut tally.coded);
        let edited = self.edit(tally, &self.small, account, Some(coded.as_slice()));
        tally.coded = coded;
        Ok(match edited? {
            Edited::Put { grown, .. } => {
                tally.small_bytes += grown;
                (Progress::Located(Locator::small()), false)
            }
            _ => (Progress::Whole, false),
        })
    }

    pub fn section(&self, tally: &mut Tally, order: Order) -> Result<(), Error> {
        let mut section = match Section::read(&mut Reader::new(self.record, order.start)) {
            Some(section) => section,
            None => return Err(Error::Corrupt(CORRUPT_RECORD)),
        };
        let current = match self.read.account(&section.key) {
            Ok(current) => current,
            Err(Miss::Need(page)) => {
                tally.away.push(page);
                tally.left.push(order);
                return Ok(());
            }
            Err(Miss::Corrupt) => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
        };
        if section.deletes() || (current.is_none() && section.new.is_none()) {
            tally.left.push(order);
            return Ok(());
        }
        let (mut value, old) = current.unwrap_or((AccountValue::empty(), Locator::none()));
        if let Some(new) = section.new {
            value = match decode_account(new) {
                Some((value, _)) => value,
                None => return Err(Error::Corrupt(CORRUPT_RECORD)),
            };
        }
        let (progress, fresh) = match order.progress {
            Progress::Whole if section.slots.left == 0 => (Progress::Located(old), false),
            Progress::Whole => self.slots(tally, &section.key, old, &mut section.slots)?,
            progress => (progress, false),
        };
        let locator = match progress {
            Progress::Located(locator) => locator,
            progress => {
                tally.left.push(Order { start: order.start, progress });
                return Ok(());
            }
        };
        if fresh || current != Some((value, locator)) {
            let coded = std::mem::take(&mut tally.coded);
            let blob = if fresh || locator.kind != LOCATOR_INLINE {
                coded.as_slice()
            } else {
                match self.read.packed(LOCATOR_INLINE, &section.key) {
                    Ok(blob) => blob,
                    Err(_) => return Err(Error::Corrupt(CORRUPT_SEGMENT)),
                }
            };
            let mut encoded = [0u8; ENTRY_MAX];
            let len = encode_entry(&value, &locator, blob, &mut encoded).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?;
            let edited = self.edit(tally, &self.accounts, &section.key, Some(encoded.get(0..len).ok_or(Error::Corrupt(CORRUPT_SEGMENT))?));
            tally.coded = coded;
            match edited? {
                Edited::Put { fresh, grown } => {
                    tally.account_bytes += grown;
                    if self.sieve.follows(&ACCOUNTS) {
                        tally.sown.push(Sown { account: ACCOUNTS, key: section.key, fresh });
                    }
                }
                _ => {
                    tally.left.push(Order { start: order.start, progress: if fresh { Progress::Whole } else { Progress::Located(locator) } });
                    return Ok(());
                }
            }
        }
        if locator.moved(&old) {
            tally.relaid.push(section.key);
        }
        Ok(())
    }
}
