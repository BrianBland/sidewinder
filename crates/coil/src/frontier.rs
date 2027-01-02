use crate::approach::every_line;
use crate::codec::get_u64;
use crate::io::{CORRUPT_FRONTIER, Error, Fault, copy_bytes, io};
use crate::merger::Merger;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use sysraw::memory::PAGE_2M;
use sysraw::{HugeArena, PageBacking};

pub use ::record::layout::{FANOUT, FANOUT_BYTES, MAX_DEPTH, REF_SIZE};
pub use ::record::snapshot::Place;
use ::record::layout::{self, Layout};

pub const TAG_HASH: u8 = 32;

const EMPTY_REF: [u8; REF_SIZE] = [0u8; REF_SIZE];
const EMPTY_TAGS: [u8; FANOUT] = [0u8; FANOUT];
const EMPTY_REFS: [u8; FANOUT_BYTES] = [0u8; FANOUT_BYTES];
const NO_ENTRY: Entry = Entry { shape: Layout { depth: 0, base: 0, refs: [0; MAX_DEPTH + 1], tags: [0; MAX_DEPTH + 1], marks: [0; MAX_DEPTH + 1], end: 0 }, known: 0, missing: 0 };
const KNOWN_WORD: usize = 1;

#[derive(Clone, Copy)]
struct Entry {
    shape: Layout,
    known: usize,
    missing: usize,
}

fn chunk_of(known: usize, depth: usize, level: usize, index: usize) -> Option<usize> {
    if known < depth && known <= level { Some(index >> (4 * (level - known))) } else { None }
}

#[derive(Clone, Copy)]
pub struct Cells<'a> {
    arena: &'a HugeArena,
    shape: &'a Layout,
    known: usize,
    fault: &'a Fault,
}

impl<'a> Cells<'a> {
    pub fn depth(&self) -> usize {
        self.shape.depth
    }

    pub fn known(&self) -> usize {
        self.known
    }

    pub fn trip_fault(&self) {
        self.fault.trip();
    }

    pub fn chunk_missing(&self, level: usize, index: usize) -> Option<usize> {
        let chunk = chunk_of(self.known, self.shape.depth, level, index)?;
        let marks = self.part(self.shape.mark_offset(self.known, chunk / 64), 8);
        if marks.is_none() {
            self.fault.trip();
        }
        marks.filter(|word| get_u64(word, 0) >> (chunk % 64) & 1 == 0).map(|_| chunk)
    }

    fn part(&self, at: Option<usize>, len: usize) -> Option<&'a [u8]> {
        unsafe { self.arena.as_slice() }.get(at?..)?.get(..len)
    }

    pub fn get(&self, depth: usize, index: usize) -> (u8, &'a [u8]) {
        match (self.part(self.shape.tag_offset(depth, index), 1), self.part(self.shape.ref_offset(depth, index), REF_SIZE)) {
            (Some(&[tag]), Some(reference)) => (tag, reference),
            (Some(_) | None, Some(_) | None) => {
                self.fault.trip();
                (0, EMPTY_REF.as_slice())
            }
        }
    }

    pub fn put(&self, depth: usize, index: usize, tag: u8, reference: &[u8]) {
        if self.write(depth, index, tag, reference).is_none() {
            self.fault.trip();
        }
    }

    fn write(&self, depth: usize, index: usize, tag: u8, reference: &[u8]) -> Option<()> {
        let (at, tag_at, words) = (self.shape.ref_offset(depth, index)?, self.shape.tag_offset(depth, index)?, unsafe { self.arena.words() });
        let len = (tag as usize).min(REF_SIZE);
        let mut padded = EMPTY_REF;
        copy_bytes(padded.get_mut(..len)?, reference.get(..len)?)?;
        store_words(words, at, &padded)?;
        let (tags, shift) = (words.get(tag_at / 8)?, (tag_at % 8 * 8) as u32);
        tags.store(tags.load(Ordering::Relaxed) & !(0xffu64 << shift) | (tag as u64) << shift, Ordering::Relaxed);
        Some(())
    }

    pub fn approach(&self, depth: usize, index: usize) {
        let (tags, refs) = self.shape.children_offsets(depth, index).unzip();
        for lines in [self.part(tags, FANOUT), self.part(refs, FANOUT_BYTES)].into_iter().flatten() {
            every_line(lines);
        }
    }

    pub fn children(&self, depth: usize, index: usize) -> (&'a [u8], &'a [u8]) {
        let (tags, refs) = self.shape.children_offsets(depth, index).unzip();
        match (self.part(tags, FANOUT), self.part(refs, FANOUT_BYTES)) {
            (Some(tags), Some(refs)) => (tags, refs),
            (Some(_) | None, Some(_) | None) => {
                self.fault.trip();
                (EMPTY_TAGS.as_slice(), EMPTY_REFS.as_slice())
            }
        }
    }

    fn levels(&self, levels: usize) -> impl Iterator<Item = Option<Range<usize>>> + 'a {
        let shape = self.shape;
        (0..levels).flat_map(move |level| {
            let (refs, tags) = level_bytes(level);
            [shape.ref_offset(level, 0).map(|at| at..at + refs), shape.tag_offset(level, 0).map(|at| at..at + tags)]
        })
    }

    pub fn saved(&self, levels: usize) -> impl Iterator<Item = Option<&'a [u8]>> {
        let arena = unsafe { self.arena.as_slice() };
        self.levels(levels).map(|span| arena.get(span?))
    }

    pub fn load(&self, levels: usize, mut saved: &[u8]) -> Result<(), Error> {
        for span in self.levels(levels) {
            let span = span.ok_or(Error::Corrupt(CORRUPT_FRONTIER))?;
            let (bytes, rest) = saved.split_at_checked(span.len()).ok_or(Error::Corrupt(CORRUPT_FRONTIER))?;
            store_words(unsafe { self.arena.words() }, span.start, bytes).ok_or(Error::Corrupt(CORRUPT_FRONTIER))?;
            saved = rest;
        }
        if saved.is_empty() { Ok(()) } else { Err(Error::Corrupt(CORRUPT_FRONTIER)) }
    }
}

fn level_bytes(level: usize) -> (usize, usize) {
    let nodes = 1usize << (4 * level);
    (nodes * REF_SIZE, nodes.next_multiple_of(8))
}

pub fn saved_bytes(levels: usize) -> usize {
    (0..levels).map(level_bytes).map(|(refs, tags)| refs + tags).sum()
}

fn store_words(words: &[AtomicU64], at: usize, bytes: &[u8]) -> Option<()> {
    for (word, bytes) in words.get(at / 8..)?.get(..bytes.len() / 8)?.iter().zip(bytes.chunks_exact(8)) {
        word.store(get_u64(bytes, 0), Ordering::Relaxed);
    }
    Some(())
}

pub struct Window {
    arena: Arc<HugeArena>,
    fault: Fault,
}

impl Window {
    pub fn is_faulted(&self) -> bool {
        self.fault.is_tripped()
    }

    fn copy(&self, at: usize, out: &mut [u8]) -> Option<()> {
        if at % 8 != 0 || out.len() % 8 != 0 {
            return None;
        }
        let words = unsafe { self.arena.words() }.get(at / 8..)?;
        for (index, dst) in out.chunks_exact_mut(8).enumerate() {
            *dst.first_chunk_mut::<8>()? = words.get(index)?.load(Ordering::Relaxed).to_le_bytes();
        }
        Some(())
    }

    fn word(&self, place: &Place, level: usize, word: usize) -> u64 {
        let at = layout::build(place.depth, place.base()).and_then(|shape| shape.mark_offset(level, word));
        let found = at.and_then(|at| unsafe { self.arena.words() }.get(at / 8));
        if found.is_none() {
            self.fault.trip();
        }
        found.map_or(0, |word| word.load(Ordering::Acquire))
    }

    pub fn known(&self, place: &Place) -> usize {
        self.word(place, 0, KNOWN_WORD) as usize
    }

    pub fn is_missing(&self, place: &Place, level: usize, index: usize) -> bool {
        let known = self.known(place);
        chunk_of(known, place.depth, level, index).is_some_and(|chunk| self.word(place, known, chunk / 64) >> (chunk % 64) & 1 == 0)
    }

    pub fn children(&self, place: &Place, depth: usize, index: usize, tags: &mut [u8; FANOUT], refs: &mut [u8; FANOUT_BYTES]) {
        let found = layout::build(place.depth, place.base()).and_then(|shape| shape.children_offsets(depth, index));
        if found.and_then(|(tags_at, refs_at)| self.copy(tags_at, tags).and(self.copy(refs_at, refs))).is_none() {
            self.fault.trip();
        }
    }

    pub fn top(&self, place: &Place) -> (u8, [u8; REF_SIZE]) {
        let (mut tag, mut reference) = ([0u8; 8], [0u8; REF_SIZE]);
        let shape = layout::build(place.depth, place.base());
        let found = shape.and_then(|shape| Some((shape.tag_offset(0, 0)?, shape.ref_offset(0, 0)?)));
        if found.and_then(|(tag_at, ref_at)| self.copy(tag_at, &mut tag).and(self.copy(ref_at, &mut reference))).is_none() {
            self.fault.trip();
        }
        (tag[0], reference)
    }
}

pub struct Fresh {
    arena: Arc<HugeArena>,
    shape: Layout,
    fault: Fault,
}

impl Fresh {
    pub fn cells(&self) -> Cells<'_> {
        Cells { arena: &self.arena, shape: &self.shape, known: self.shape.depth, fault: &self.fault }
    }
}

pub struct Frontier {
    arena: Arc<HugeArena>,
    fault: Fault,
    limit: usize,
    used: usize,
    tries: Vec<Entry>,
    merger: Option<Merger>,
}

impl Frontier {
    pub fn new(capacity: usize, backing: PageBacking) -> Result<Frontier, Error> {
        let arena = Arc::new(io(HugeArena::starting_at(capacity, backing))?);
        let limit = capacity.min(arena.len());
        Ok(Frontier { arena, fault: Fault::new(), limit, used: 0, tries: Vec::new(), merger: None })
    }

    #[inline(always)]
    pub fn is_faulted(&self) -> bool {
        self.fault.is_tripped()
    }

    #[inline(always)]
    pub fn check_fault(&self) -> Result<(), Error> {
        self.fault.check(CORRUPT_FRONTIER)
    }

    pub fn trip_fault(&self) {
        self.fault.trip();
    }

    fn trip_unless(&self, done: Option<()>) {
        if done.is_none() {
            self.fault.trip();
        }
    }

    pub fn merge_pages(&mut self, breath: Duration) {
        let arena = Arc::clone(&self.arena);
        self.merger = Merger::start(self.used.min(arena.len()) / PAGE_2M, breath, move |block| arena.collapse(block * PAGE_2M).is_ok());
    }

    pub fn merged_pages(&self) -> (usize, usize) {
        self.merger.as_ref().map_or((0, 0), Merger::counts)
    }

    pub fn capacity(&self) -> usize {
        self.limit
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn bytes_for(depth: usize) -> usize {
        layout::bytes_for(depth).unwrap_or(usize::MAX)
    }

    pub fn room(&self, depth: usize) -> bool {
        layout::build(depth, self.used).is_some_and(|shape| self.used <= self.limit && shape.end - self.used <= (self.limit - self.used) / 2)
    }

    pub fn create(&mut self, depth: usize) -> Result<u32, Error> {
        self.check_fault()?;
        let shape = layout::build(depth, self.used).ok_or(Error::TooLarge)?;
        if shape.end > self.arena.len() {
            return Err(Error::ArenaFull);
        }
        self.used = shape.end;
        self.tries.push(Entry { shape, known: depth, missing: 0 });
        Ok((self.tries.len() - 1) as u32)
    }

    pub fn known(&self, trie: u32) -> usize {
        self.entry(trie).known
    }

    pub fn missing(&self, trie: u32) -> usize {
        self.entry(trie).missing
    }

    pub fn lacking(&self, trie: u32) -> impl Iterator<Item = usize> + '_ {
        let Entry { shape, known, missing } = *self.entry(trie);
        let chunks = if missing > 0 { layout::level_nodes(known).unwrap_or(0) } else { 0 };
        let absent = move |at: usize| shape.mark_offset(known, at).and_then(|word| unsafe { self.arena.words() }.get(word / 8)).map_or(0, |word| !word.load(Ordering::Relaxed));
        let words = (0..chunks.div_ceil(64)).map(move |at| (at, absent(at))).filter(|(_, absent)| *absent != 0);
        words.flat_map(|(at, absent)| (0..64).filter(move |bit| absent >> bit & 1 == 1).map(move |bit| at * 64 + bit)).take_while(move |chunk| *chunk < chunks)
    }

    pub fn know(&mut self, trie: u32, level: usize) {
        let done = self.know_up_to(trie, level);
        self.trip_unless(done);
    }

    fn know_up_to(&mut self, trie: u32, level: usize) -> Option<()> {
        let Entry { shape, .. } = *self.tries.get(trie as usize)?;
        let missing = if level < shape.depth { layout::level_nodes(level)? } else { 0 };
        for word in 0..missing.div_ceil(64) {
            self.write_mark(shape.mark_offset(level, word)?, |_| 0)?;
        }
        self.write_mark(shape.mark_offset(0, KNOWN_WORD)?, |_| level as u64)?;
        *self.tries.get_mut(trie as usize)? = Entry { shape, known: level, missing };
        Some(())
    }

    pub fn arrived(&mut self, trie: u32, chunk: usize) {
        let done = self.mark_chunk(trie, chunk);
        self.trip_unless(done);
    }

    fn mark_chunk(&mut self, trie: u32, chunk: usize) -> Option<()> {
        let Entry { shape, known, missing } = *self.tries.get(trie as usize)?;
        let bit = 1u64 << (chunk % 64);
        let old = self.write_mark(shape.mark_offset(known, chunk / 64)?, |old| old | bit)?;
        let missing = missing.checked_sub((old & bit == 0) as usize)?;
        self.tries.get_mut(trie as usize)?.missing = missing;
        if missing == 0 { self.know_up_to(trie, shape.depth) } else { Some(()) }
    }

    fn write_mark(&self, at: usize, change: impl FnOnce(u64) -> u64) -> Option<u64> {
        let word = unsafe { self.arena.words() }.get(at / 8)?;
        let old = word.load(Ordering::Relaxed);
        word.store(change(old), Ordering::Release);
        Some(old)
    }

    fn entry(&self, trie: u32) -> &Entry {
        match self.tries.get(trie as usize) {
            Some(entry) => entry,
            None => {
                self.fault.trip();
                &NO_ENTRY
            }
        }
    }

    pub fn depth(&self, trie: u32) -> usize {
        self.entry(trie).shape.depth
    }

    pub fn window(&self) -> Window {
        Window { arena: Arc::clone(&self.arena), fault: self.fault.clone() }
    }

    pub fn place(&self, trie: u32) -> Place {
        let Entry { shape, .. } = self.entry(trie);
        Place::new(shape.depth, shape.base)
    }

    pub fn cells(&self, trie: u32) -> Cells<'_> {
        let Entry { shape, known, .. } = self.entry(trie);
        Cells { arena: &self.arena, shape, known: *known, fault: &self.fault }
    }

    pub fn fresh(&self, trie: u32) -> Fresh {
        Fresh { arena: Arc::clone(&self.arena), shape: self.entry(trie).shape, fault: self.fault.clone() }
    }
}
