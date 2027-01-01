use std::sync::Arc;

use crate::bytes::fold;
use crate::dense::{Dense, Pieces, HEAD};
use crate::error::Error;
use crate::file::File;
use crate::keys::{Key, Keys, Tag};
use crate::lock::{Held, Lock};
use crate::press::Loose;
use crate::scan::{append_frame, Frame, FRAME};
use crate::writer::Gate;

const SEGMENTS: u64 = 16;
const LEAST_SEGMENT: u64 = 8_388_608;
const MOST_SEGMENT: u64 = 1_073_741_824;
const LEAST_KEYS: u64 = 262_144;
const MOST_KEYS: u64 = 2_097_152;
const BYTES_PER_KEY: u64 = 8_192;
const MEMORY_PER_KEY: u64 = 128;
const SOME_KEYS: usize = 32;

pub trait Row: Clone {
    const LOOSE: &'static [u8];
    const DENSE: &'static [u8];
    type Index;
    fn index(chain: u64, offset: u64, payload: &[u8]) -> Option<(Self, Vec<(Tag, u32)>)>;
    fn press<G: Gate>(loose: &Loose<Self>, pieces: &mut Pieces<'_, G>) -> Result<Vec<u8>, Error>;
    fn load(index: &[u8]) -> Option<Self::Index>;
}

#[derive(Clone)]
pub struct Slot<R> {
    pub offset: u64,
    pub len: u32,
    pub row: Option<R>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub budget: u64,
    pub segment: u64,
    pub rows: u64,
    pub keys: u64,
    pub gap: u64,
    pub loose: u64,
}

impl Limits {
    pub fn of(budget: u64) -> Limits {
        let (segment, keys) = ((budget / SEGMENTS).clamp(LEAST_SEGMENT, MOST_SEGMENT), (budget / BYTES_PER_KEY).clamp(LEAST_KEYS, MOST_KEYS));
        Limits { budget, segment, rows: 65_536, keys, gap: 4_096, loose: 512 }
    }

    pub fn memory(&self) -> u64 {
        self.keys.saturating_mul(MEMORY_PER_KEY)
    }
}

pub struct Open<R> {
    pub flushed: u64,
    pub pending: Vec<u8>,
    pub check: u64,
    pub lowest: u64,
    pub slots: Vec<Slot<R>>,
    pub keys: Keys,
    pub stays: bool,
}

impl<R: Row> Open<R> {
    pub fn new(seq: u64) -> Open<R> {
        Open { flushed: HEAD as u64, pending: Vec::new(), check: seq, lowest: u64::MAX, slots: Vec::new(), keys: Keys::new(), stays: false }
    }

    pub fn tail(&self) -> u64 {
        self.flushed.saturating_add(self.pending.len() as u64)
    }
}

pub enum Body<R: Row> {
    Dense(Arc<Dense<R>>),
    Open(Open<R>),
}

pub struct Part<R: Row> {
    pub seq: u64,
    pub first: u64,
    pub end: u64,
    pub body: Body<R>,
}

impl<R: Row> Part<R> {
    pub fn open(seq: u64) -> Part<R> {
        Part { seq, first: 0, end: 0, body: Body::Open(Open::new(seq)) }
    }

    fn size(&self) -> u64 {
        match &self.body {
            Body::Dense(dense) => dense.size,
            Body::Open(open) => open.tail(),
        }
    }

    fn dense(&self) -> Option<Arc<Dense<R>>> {
        match &self.body {
            Body::Dense(dense) => Some(Arc::clone(dense)),
            Body::Open(_) => None,
        }
    }

    pub fn is_to_press(&self) -> bool {
        match &self.body {
            Body::Dense(_) => false,
            Body::Open(open) => !open.stays,
        }
    }

    pub fn is_flushed(&self) -> bool {
        match &self.body {
            Body::Dense(_) => true,
            Body::Open(open) => open.pending.is_empty(),
        }
    }

    pub fn lowest(&self) -> u64 {
        match &self.body {
            Body::Dense(dense) => dense.lowest,
            Body::Open(open) => open.lowest,
        }
    }

    pub fn cut(&mut self, from: u64) {
        self.end = self.end.min(from);
        if self.end <= self.first {
            (self.first, self.end) = (0, 0);
        }
        if let Body::Open(open) = &mut self.body {
            open.lowest = open.lowest.min(from);
            let keep = self.end.saturating_sub(self.first);
            if keep < open.slots.len() as u64 {
                open.slots.truncate(keep as usize);
                open.keys.cut(keep);
            }
        }
    }

    pub fn add(&mut self, number: u64, offset: u64, len: u32, row: R, tags: &[(Tag, u32)]) {
        self.cut(number);
        let Body::Open(open) = &mut self.body else { return };
        if open.slots.is_empty() {
            self.first = number;
        }
        while self.first.saturating_add(open.slots.len() as u64) < number {
            open.slots.push(Slot { offset: 0, len: 0, row: None });
        }
        let at = number.saturating_sub(self.first);
        open.slots.push(Slot { offset, len, row: Some(row) });
        let keys = tags.iter().map(|&(tag, place)| Key { tag, row: at as u32, place }).collect();
        open.keys.insert(keys);
        self.end = number.saturating_add(1);
    }
}

pub struct State<R: Row> {
    pub parts: Vec<Part<R>>,
    pub cuts: u64,
    pub presses: u64,
    pub doomed: Vec<u64>,
    pub pressing: bool,
}

impl<R: Row> State<R> {
    pub fn due(&self, loose: u64) -> impl Iterator<Item = &Part<R>> {
        let newest = self.parts.last();
        let is_old = move |part: &Part<R>| newest.is_some_and(|newest| part.seq != newest.seq && part.end.saturating_add(loose) <= newest.end);
        self.parts.iter().filter(move |part| is_old(part) && part.is_to_press() && part.is_flushed())
    }

    pub fn cut_to(&mut self, from: u64) {
        for part in self.parts.iter_mut() {
            part.cut(from);
        }
    }

    pub fn settle(&mut self) {
        let last = self.parts.last().map_or(0, |part| part.seq);
        let mut lowest = u64::MAX;
        let doomed = &mut self.doomed;
        self.parts.retain(|part| {
            let kept = part.first < part.end || part.seq == last;
            if !kept {
                lowest = lowest.min(part.lowest());
                doomed.push(part.seq);
            }
            kept
        });
        if lowest != u64::MAX {
            self.mark(lowest);
        }
    }

    fn mark(&mut self, from: u64) {
        self.cut_to(from);
        if let Some(Part { body: Body::Open(open), .. }) = self.parts.last_mut() {
            open.check = append_frame(&mut open.pending, open.check, Frame::Cut { from }, &[]);
        }
    }

    fn cut(&mut self, from: u64) {
        if self.parts.iter().all(|part| part.end <= from) {
            return;
        }
        self.cuts = self.cuts.saturating_add(1);
        self.mark(from);
        self.settle();
    }

    pub fn size(&self) -> u64 {
        self.parts.iter().fold(0u64, |size, part| size.saturating_add(part.size()))
    }

    fn follow(&mut self) {
        let next = self.parts.last().map_or(1, |part| part.seq.saturating_add(1));
        self.parts.push(Part::open(next));
        self.settle();
    }
}

pub struct Segment<R: Row> {
    pub seq: u64,
    pub first: u64,
    pub end: u64,
    pub dense: Option<Arc<Dense<R>>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Spot {
    pub seq: u64,
    pub offset: u64,
}

pub struct Log<R: Row> {
    pub(crate) prefix: Vec<u8>,
    pub(crate) chain: u64,
    pub(crate) limits: Limits,
    pub(crate) state: Lock<State<R>>,
    pub(crate) pressing: Lock<()>,
}

pub fn seed_of(chain: u64, seq: u64) -> u64 {
    fold(seq ^ 0x8c5f_1d6b_3a97_42e1, 0xe703_7ed1_a0b4_28db) ^ chain
}

impl<R: Row> Log<R> {
    pub(crate) fn hold(&self) -> Held<'_, State<R>> {
        self.state.hold()
    }

    pub fn chain(&self) -> u64 {
        self.chain
    }

    pub fn reserve(&self, number: u64, size: usize, keys: u64) -> Spot {
        let mut held = self.hold();
        let state: &mut State<R> = &mut held;
        if state.parts.last().is_none_or(|part| self.is_full(part, number, size, keys)) {
            state.follow();
        }
        state.cut(number);
        match state.parts.last() {
            Some(Part { seq, body: Body::Open(open), .. }) => Spot { seq: *seq, offset: open.tail().saturating_add(FRAME as u64) },
            _ => Spot { seq: 0, offset: 0 },
        }
    }

    fn is_full(&self, part: &Part<R>, number: u64, size: usize, keys: u64) -> bool {
        let Body::Open(open) = &part.body else { return true };
        if open.tail() <= HEAD as u64 {
            return false;
        }
        let filled = part.first < part.end;
        let rows = number.saturating_sub(part.first).saturating_add(1);
        let skips = filled && number > part.end.saturating_add(self.limits.gap);
        open.tail().saturating_add(size as u64) > self.limits.segment || (open.keys.len() as u64).saturating_add(keys) > self.limits.keys || (filled && rows > self.limits.rows) || skips
    }

    pub fn put(&self, number: u64, payload: &[u8], row: R, tags: &[(Tag, u32)]) {
        let mut held = self.hold();
        let state: &mut State<R> = &mut held;
        state.cut(number);
        let Some(part) = state.parts.last_mut() else { return };
        let Body::Open(open) = &mut part.body else { return };
        let offset = open.tail().saturating_add(FRAME as u64);
        open.check = append_frame(&mut open.pending, open.check, Frame::Row { number, len: payload.len() as u32 }, payload);
        part.add(number, offset, payload.len() as u32, row, tags);
    }

    pub fn cut(&self, from: u64) {
        self.hold().cut(from);
    }

    pub fn drop_upto(&self, seq: u64) {
        let mut held = self.hold();
        let state: &mut State<R> = &mut held;
        if state.parts.last().is_some_and(|part| part.seq <= seq) {
            state.follow();
        }
        while state.parts.first().is_some_and(|part| part.seq <= seq) {
            let gone = state.parts.remove(0).seq;
            state.doomed.push(gone);
        }
    }

    pub fn segments(&self, from: u64, to: u64) -> Vec<Segment<R>> {
        let state = self.hold();
        let some = state.parts.iter().filter(|part| part.first < part.end && part.end > from && part.first <= to);
        some.map(|part| Segment { seq: part.seq, first: part.first, end: part.end, dense: part.dense() }).collect()
    }

    pub fn dense_file(&self, seq: u64) -> Result<File, Error> {
        File::to_read(self.prefix.as_slice(), seq, R::DENSE)
    }

    pub fn steady<T, F: Fn() -> Result<T, Error>>(&self, look: F) -> Result<T, Error> {
        loop {
            let presses = self.hold().presses;
            match look() {
                Err(Error::Gone) if self.hold().presses != presses => {}
                found => return found,
            }
        }
    }

    fn look<T, F: FnOnce(&Open<R>) -> T>(&self, seq: u64, look: F) -> Result<T, Error> {
        let state = self.hold();
        match state.parts.iter().find(|part| part.seq == seq).map(|part| &part.body) {
            Some(Body::Open(open)) => Ok(look(open)),
            Some(Body::Dense(_)) | None => Err(Error::Gone),
        }
    }

    pub fn again(&self, segment: &Segment<R>) -> Result<Segment<R>, Error> {
        self.segments(segment.first, segment.end).into_iter().find(|now| now.seq == segment.seq).ok_or(Error::Gone)
    }

    pub fn count(&self, segment: &Segment<R>, from: u64, to: u64) -> Result<u64, Error> {
        let (low, high) = (from.saturating_sub(segment.first) as usize, to.saturating_sub(segment.first) as usize);
        self.look(segment.seq, |open| open.slots.get(low..high.min(open.slots.len())).unwrap_or(&[]).iter().filter(|slot| slot.row.is_some()).count() as u64)
    }

    pub fn slot(&self, segment: &Segment<R>, number: u64) -> Result<Option<Slot<R>>, Error> {
        if number < segment.first || number >= segment.end {
            return Ok(None);
        }
        self.look(segment.seq, |open| open.slots.get(number.saturating_sub(segment.first) as usize).filter(|slot| slot.row.is_some()).cloned())
    }

    pub fn keys_from(&self, segment: &Segment<R>, from: &Key) -> Result<Vec<Key>, Error> {
        self.look(segment.seq, |open| open.keys.from(from, SOME_KEYS))
    }

    pub fn keys_between(&self, segment: &Segment<R>, from: Key, to: &Key) -> Result<Vec<Key>, Error> {
        let mut found: Vec<Key> = Vec::new();
        let mut next = from;
        loop {
            let some = self.keys_from(segment, &next)?;
            let Some(last) = some.last().copied() else { return Ok(found) };
            let whole = last.is_before(to);
            found.extend(some.into_iter().take_while(|key| !to.is_before(key)));
            if !whole {
                return Ok(found);
            }
            next = last.after();
        }
    }

    pub fn is_stored(&self, number: u64) -> bool {
        let state = self.hold();
        let part = state.parts.iter().find(|part| part.first <= number && number < part.end);
        match part.map(|part| (part, &part.body)) {
            Some((part, Body::Open(open))) => open.slots.get(number.saturating_sub(part.first) as usize).is_some_and(|slot| slot.row.is_some() && slot.offset.saturating_add(slot.len as u64) <= open.flushed),
            Some((_, Body::Dense(_))) => true,
            None => false,
        }
    }

    pub fn sync(&self) -> Result<(), Error> {
        let open: Vec<u64> = self.hold().parts.iter().filter(|part| matches!(&part.body, Body::Open(open) if open.flushed > HEAD as u64)).map(|part| part.seq).collect();
        open.into_iter().try_for_each(|seq| match File::to_read(self.prefix.as_slice(), seq, R::LOOSE) {
            Ok(file) => file.sync(),
            Err(Error::Gone) if self.look(seq, |_| ()).is_err() => Ok(()),
            Err(error) => Err(error),
        })
    }

    pub fn read(&self, file: &mut Option<File>, seq: u64, offset: u64, out: &mut [u8]) -> Result<(), Error> {
        let on_disk = self.look(seq, |open| {
            let stored = open.flushed.saturating_sub(offset).min(out.len() as u64) as usize;
            let waiting = out.get_mut(stored..).ok_or(Error::Damaged)?;
            let from = offset.saturating_add(stored as u64).checked_sub(open.flushed);
            match from {
                Some(from) if !waiting.is_empty() => {
                    let bytes = open.pending.get(from as usize..).and_then(|rest| rest.get(..waiting.len())).ok_or(Error::Damaged)?;
                    waiting.copy_from_slice(bytes);
                }
                _ => {}
            }
            Ok(stored)
        })??;
        if on_disk == 0 {
            return Ok(());
        }
        let opened = match file.take() {
            Some(file) => file,
            None => File::to_read(self.prefix.as_slice(), seq, R::LOOSE)?,
        };
        let read = opened.read_exact(out.get_mut(..on_disk).ok_or(Error::Damaged)?, offset);
        *file = Some(opened);
        read
    }

    pub fn oldest(&self) -> Option<u64> {
        self.segments(0, u64::MAX).first().map(|segment| segment.first)
    }

    pub fn reach(&self) -> u64 {
        self.segments(0, u64::MAX).last().map_or(0, |segment| segment.end)
    }

    pub fn cuts(&self) -> u64 {
        self.hold().cuts
    }

    pub fn size(&self) -> u64 {
        self.hold().size()
    }

    pub fn unpressed(&self) -> usize {
        self.hold().due(self.limits.loose).count()
    }

    pub fn waiting(&self) -> usize {
        let state = self.hold();
        state.parts.iter().fold(0usize, |bytes, part| bytes.saturating_add(if let Body::Open(open) = &part.body { open.pending.len() } else { 0 }))
    }
}
