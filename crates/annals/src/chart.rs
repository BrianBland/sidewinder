use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use seglog::file::File;
use seglog::{Error, Key, Lock, Log, Segment};

use crate::dense::{self, Name};
use crate::step::{entry_in, placed, tag_of, trie_in, Step, StepRow, Word, HEAD, MOST_ENTRY};

pub type Presser = seglog::Presser<StepRow>;
type Part = Segment<StepRow>;

pub(crate) struct Join {
    pub base: u64,
    pub parent: Word,
}

#[derive(Clone, Copy)]
struct Head {
    number: u64,
    hash: Word,
}

pub struct Annals {
    pub(crate) log: Arc<Log<StepRow>>,
    head: Lock<Head>,
    broken: AtomicU64,
}

pub struct Chart {
    annals: Arc<Annals>,
    head: Head,
    cuts: u64,
}

struct Found {
    path: Word,
    value: Vec<u8>,
}

fn row_of(segment: &Part, number: u64) -> u32 {
    number.saturating_sub(segment.first).min(u32::MAX as u64) as u32
}

impl Annals {
    pub(crate) fn new(log: Arc<Log<StepRow>>, number: u64, hash: &Word) -> Annals {
        Annals { log, head: Lock::new(Head { number, hash: *hash }), broken: AtomicU64::new(0) }
    }

    pub fn chart(self: &Arc<Annals>) -> Arc<Chart> {
        let head = self.head.hold();
        Arc::new(Chart { annals: Arc::clone(self), head: *head, cuts: self.log.cuts() })
    }

    pub(crate) fn join(&self, segment: &Part) -> Result<Option<Join>, Error> {
        Ok(match &segment.dense {
            Some(dense) => Some(Join { base: dense.index.base, parent: dense.index.parent }),
            None => self.log.slot(segment, segment.first)?.and_then(|slot| slot.row).map(|row| Join { base: row.base, parent: row.parent }),
        })
    }

    fn first(&self) -> Result<Option<Join>, Error> {
        let Some(segment) = self.log.segments(0, u64::MAX).into_iter().next() else { return Ok(None) };
        self.note(segment.seq, self.join(&segment))
    }

    pub(crate) fn hash_in(&self, segment: &Part, number: u64) -> Result<Option<Word>, Error> {
        match &segment.dense {
            Some(dense) => dense::hash_at(dense, &self.log.dense_file(segment.seq)?, number.saturating_sub(segment.first)),
            None => Ok(self.log.slot(segment, number)?.and_then(|slot| slot.row).map(|row| row.hash)),
        }
    }

    fn note<T>(&self, seq: u64, read: Result<T, Error>) -> Result<T, Error> {
        if matches!(read, Err(Error::Damaged)) {
            self.broken.fetch_max(seq, Ordering::AcqRel);
        }
        read
    }

    pub(crate) fn hash_at(&self, number: u64) -> Result<Option<Word>, Error> {
        self.log.steady(|| {
            for segment in self.log.segments(number, number) {
                if let Some(hash) = self.note(segment.seq, self.hash_in(&segment, number))? {
                    return Ok(Some(hash));
                }
            }
            Ok(self.first()?.filter(|first| first.base == number).map(|first| first.parent))
        })
    }

    pub fn follows(&self, step: &Step) -> bool {
        let head = self.head.hold();
        head.number == step.base() && head.hash == step.parent
    }

    pub fn is_empty(&self) -> bool {
        self.log.oldest().is_none()
    }

    pub fn presser(&self) -> Presser {
        Presser::new(Arc::clone(&self.log))
    }

    pub fn unpressed(&self) -> usize {
        self.log.unpressed()
    }

    pub fn waiting(&self) -> usize {
        self.log.waiting()
    }

    pub fn disk_bytes(&self) -> u64 {
        self.log.size()
    }

    pub fn restart(&self, number: u64, hash: &Word) {
        let mut head = self.head.hold();
        self.log.cut(0);
        *head = Head { number, hash: *hash };
    }

    pub fn push(&self, step: Step) {
        let mut head = self.head.hold();
        if head.number != step.base() || head.hash != step.parent {
            self.log.cut(0);
        }
        let at = self.log.reserve(step.number, step.bytes.len(), step.tags.len() as u64);
        let tags = placed(step.tags.as_slice(), at.offset);
        self.log.put(step.number, step.bytes.as_slice(), step.row(), tags.as_slice());
        *head = Head { number: step.number, hash: step.hash };
    }

    pub fn rewind(&self, number: u64, hash: &Word) {
        let mut head = self.head.hold();
        let known = matches!(self.hash_at(number), Ok(Some(found)) if found == *hash);
        self.log.cut(if known { number.saturating_add(1) } else { 0 });
        *head = Head { number, hash: *hash };
    }

    pub fn broken(&self) -> Option<u64> {
        match self.broken.load(Ordering::Acquire) {
            0 => None,
            seq => self.log.segments(0, u64::MAX).iter().any(|segment| segment.seq == seq).then_some(seq),
        }
    }

    pub fn give_up(&self, seq: u64) {
        self.log.drop_upto(seq);
        self.broken.store(0, Ordering::Release);
    }
}

impl Chart {
    pub fn number(&self) -> u64 {
        self.head.number
    }

    pub fn hash(&self) -> Word {
        self.head.hash
    }

    fn settled<T>(&self, read: Result<T, Error>) -> Result<T, Error> {
        if self.annals.log.cuts() == self.cuts { read } else { Err(Error::Gone) }
    }

    pub fn oldest(&self) -> Result<u64, Error> {
        self.settled(self.annals.log.steady(|| Ok(self.annals.first()?.map_or(self.head.number, |first| first.base))))
    }

    pub fn hash_of(&self, number: u64) -> Result<Option<Word>, Error> {
        if number == self.head.number {
            return Ok(Some(self.head.hash));
        }
        if number > self.head.number { Ok(None) } else { self.settled(self.annals.hash_at(number)) }
    }

    pub fn has(&self, number: u64) -> bool {
        matches!(self.hash_of(number), Ok(Some(_)))
    }

    fn segments(&self, number: u64) -> Result<Vec<Part>, Error> {
        if number >= self.head.number {
            return Ok(Vec::new());
        }
        let some = self.annals.log.segments(number, self.head.number);
        let covered = match some.first() {
            Some(first) if first.first <= number => true,
            Some(_) => self.annals.first()?.is_some_and(|first| first.base <= number),
            None => false,
        };
        if covered { Ok(some) } else { Err(Error::Gone) }
    }

    fn entry(&self, file: &mut Option<File>, segment: &Part, place: u32, trie: &Word) -> Result<Option<Found>, Error> {
        let log = &self.annals.log;
        let (mut head, mut trie_bytes, mut whole) = ([0u8; HEAD], [0u8; 36], [0u8; MOST_ENTRY]);
        log.read(file, segment.seq, place as u64, head.as_mut_slice())?;
        let len = HEAD.saturating_add(head[4] as usize).saturating_add(head[5] as usize).saturating_add(4);
        let bytes = whole.get_mut(..len).ok_or(Error::Damaged)?;
        log.read(file, segment.seq, place as u64, bytes)?;
        let entry = entry_in(bytes).ok_or(Error::Damaged)?;
        let trie_at = (place as u64).checked_sub(entry.back as u64).ok_or(Error::Damaged)?;
        log.read(file, segment.seq, trie_at, trie_bytes.as_mut_slice())?;
        let held = trie_in(trie_bytes.as_slice()).filter(|held| entry.is_of(held)).ok_or(Error::Damaged)?;
        Ok(if held == *trie { Some(Found { path: entry.path, value: entry.value.to_vec() }) } else { None })
    }

    fn find_in(&self, segment: &Part, trie: &Word, path: &Word, number: u64) -> Result<Option<Vec<u8>>, Error> {
        let (first, last) = (row_of(segment, number.saturating_add(1)), row_of(segment, self.head.number.min(segment.end.saturating_sub(1))));
        let Some(dense) = &segment.dense else { return self.find_loose(segment, trie, path, first, last) };
        let name = Name::of(trie, path);
        if !dense::may_hold(dense, &name) {
            return Ok(None);
        }
        let found = dense::find(dense, &self.annals.log.dense_file(segment.seq)?, &name, first)?;
        Ok(found.filter(|(row, _)| *row <= last).map(|(_, value)| value))
    }

    fn find_loose(&self, segment: &Part, trie: &Word, path: &Word, first: u32, last: u32) -> Result<Option<Vec<u8>>, Error> {
        let tag = tag_of(trie, path);
        let mut next = Key { tag, row: first, place: 0 };
        let mut file = None;
        loop {
            let keys = self.annals.log.keys_from(segment, &next)?;
            let Some(end) = keys.last() else { return Ok(None) };
            next = end.after();
            for key in keys.iter() {
                if key.tag != tag || key.row > last {
                    return Ok(None);
                }
                if let Some(found) = self.entry(&mut file, segment, key.place, trie)?.filter(|found| found.path == *path) {
                    return Ok(Some(found.value));
                }
            }
        }
    }

    pub fn find(&self, trie: &Word, path: &Word, number: u64) -> Result<Option<Vec<u8>>, Error> {
        let look = || {
            for segment in self.segments(number)? {
                if let Some(value) = self.annals.note(segment.seq, self.find_in(&segment, trie, path, number))? {
                    return Ok(Some(value));
                }
            }
            Ok(None)
        };
        self.settled(self.annals.log.steady(look))
    }

    fn range_in(&self, segment: &Part, trie: &Word, span: (&Word, &Word), number: u64, enough: usize, found: &mut Vec<Found>) -> Result<(), Error> {
        if segment.dense.is_some() {
            return Err(Error::Gone);
        }
        let (first, last) = (row_of(segment, number.saturating_add(1)), row_of(segment, self.head.number));
        let end = tag_of(trie, span.1);
        let known = found.len();
        let mut file = None;
        let mut done = None;
        let mut next = Key { tag: tag_of(trie, span.0), row: first, place: 0 };
        loop {
            let keys = self.annals.log.keys_from(segment, &next)?;
            let Some(newest) = keys.last() else { return Ok(()) };
            for key in keys.iter() {
                if end.is_before(&key.tag) || found.len().saturating_sub(known) >= enough {
                    return Ok(());
                }
                if key.row < first || key.row > last || done == Some(key.tag) {
                    continue;
                }
                let old = found.get(..known).unwrap_or(&[]);
                let at = old.partition_point(|old| tag_of(trie, &old.path).is_before(&key.tag));
                if old.get(at).is_some_and(|old| tag_of(trie, &old.path) == key.tag) {
                    done = Some(key.tag);
                    continue;
                }
                if let Some(entry) = self.entry(&mut file, segment, key.place, trie)?.filter(|entry| *span.0 <= entry.path && entry.path <= *span.1) {
                    done = Some(key.tag);
                    found.push(entry);
                }
            }
            next = if done == Some(newest.tag) || newest.row > last {
                Key { tag: newest.tag.after(), row: first, place: 0 }
            } else if newest.row < first {
                Key { tag: newest.tag, row: first, place: 0 }
            } else {
                newest.after()
            };
        }
    }

    pub fn range(&self, trie: &Word, from: &Word, to: &Word, number: u64, enough: usize) -> Result<Vec<(Word, Vec<u8>)>, Error> {
        let look = || {
            let mut found: Vec<Found> = Vec::new();
            for segment in self.segments(number)? {
                self.annals.note(segment.seq, self.range_in(&segment, trie, (from, to), number, enough, &mut found))?;
                found.sort_by(|left, right| left.path.cmp(&right.path));
                if found.len() >= enough {
                    found.truncate(enough);
                    break;
                }
            }
            Ok(found.into_iter().map(|entry| (entry.path, entry.value)).collect())
        };
        self.settled(self.annals.log.steady(look))
    }
}
