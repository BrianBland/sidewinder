use crate::approach::every_line;
use crate::codec::{get_u64, wide_sum};
use crate::hands::share;
use crate::io::{CORRUPT_FRONTIER, Error, Fault, bits, copy_bytes, io, locked, read_full};
use crate::merger::Merger;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;
use sysraw::memory::PAGE_2M;
use sysraw::{HugeArena, PageBacking};

pub use ::record::frontier as patch;
pub use ::record::layout::{FANOUT, FANOUT_BYTES, MAX_DEPTH, PAGE, REF_SIZE};
pub use ::record::snapshot::{META_ENTRY, Place};
use ::record::layout::{self, Layout};
use ::record::snapshot;

pub const TAG_HASH: u8 = 32;
const CHUNK: usize = 1 << 20;
const CHUNK_PAGES: usize = CHUNK / PAGE;
const LANES: usize = 8;
const CORRUPT: Error = Error::Corrupt(CORRUPT_FRONTIER);

const EMPTY_REF: [u8; REF_SIZE] = [0u8; REF_SIZE];
const EMPTY_TAGS: [u8; FANOUT] = [0u8; FANOUT];
const EMPTY_REFS: [u8; FANOUT_BYTES] = [0u8; FANOUT_BYTES];
const NO_LAYOUT: Layout = Layout { depth: 0, base: 0, refs: [0; MAX_DEPTH + 1], tags: [0; MAX_DEPTH + 1], end: 0 };

#[derive(Clone, Copy)]
struct Entry {
    shape: Layout,
    noted: bool,
}

#[derive(Clone, Copy)]
pub struct TrieRead<'a> {
    bytes: &'a [u8],
    shape: &'a Layout,
    fault: &'a Fault,
}

impl<'a> TrieRead<'a> {
    pub fn depth(&self) -> usize {
        self.shape.depth
    }

    pub fn is_faulted(&self) -> bool {
        self.fault.is_tripped()
    }

    pub fn trip_fault(&self) {
        self.fault.trip();
    }

    fn part(&self, at: Option<usize>, len: usize) -> Option<&'a [u8]> {
        self.bytes.get(at?..)?.get(..len)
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

#[derive(Default)]
pub struct Kept {
    pub pages: Vec<u32>,
    pub bytes: Vec<u8>,
    pub masks: Vec<u128>,
}

struct Shelf {
    full: VecDeque<Kept>,
    spare: Vec<Kept>,
    closed: bool,
    dropped: bool,
    most: usize,
}

pub struct Basket {
    shelf: Mutex<Shelf>,
    bell: Condvar,
    limit: usize,
    chunk: usize,
    pressed: AtomicBool,
    waited: AtomicU64,
    early: AtomicU64,
}

impl Basket {
    pub fn new(limit: usize, chunk: usize) -> Arc<Basket> {
        let shelf = Shelf { full: VecDeque::new(), spare: Vec::new(), closed: false, dropped: false, most: 0 };
        Arc::new(Basket { shelf: Mutex::new(shelf), bell: Condvar::new(), limit: if limit < 2 { 2 } else { limit }, chunk: if chunk < 1 { 1 } else { chunk }, pressed: AtomicBool::new(false), waited: AtomicU64::new(0), early: AtomicU64::new(0) })
    }

    fn shelf(&self) -> MutexGuard<'_, Shelf> {
        locked(self.shelf.lock())
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn most(&self) -> usize {
        self.shelf().most
    }

    pub fn pressed(&self) -> &AtomicBool {
        &self.pressed
    }

    pub fn waited_nanos(&self) -> u64 {
        self.waited.load(Ordering::Relaxed)
    }

    pub fn kept_early(&self) -> u64 {
        self.early.load(Ordering::Relaxed)
    }

    fn has_room(&self, reserve: usize) -> bool {
        let shelf = self.shelf();
        shelf.dropped || shelf.full.len() + reserve < self.limit
    }

    fn give(&self, kept: Kept) -> Kept {
        let mut shelf = self.shelf();
        if shelf.full.len() >= self.limit && !shelf.dropped {
            let began = sys::time::monotonic_nanos();
            while shelf.full.len() >= self.limit && !shelf.dropped {
                self.pressed.store(true, Ordering::Release);
                shelf = locked(self.bell.wait(shelf));
            }
            self.waited.fetch_add(sys::time::monotonic_nanos() - began, Ordering::Relaxed);
        }
        let mut spare = if shelf.dropped {
            kept
        } else {
            shelf.full.push_back(kept);
            if shelf.full.len() > shelf.most {
                shelf.most = shelf.full.len();
            }
            self.pressed.store(shelf.full.len() * 4 >= self.limit, Ordering::Release);
            shelf.spare.pop().unwrap_or_default()
        };
        drop(shelf);
        self.bell.notify_all();
        spare.pages.clear();
        spare.bytes.clear();
        spare.masks.clear();
        spare
    }

    fn close(&self) {
        self.shelf().closed = true;
        self.bell.notify_all();
    }

    pub fn take(&self) -> Option<Kept> {
        let mut shelf = self.shelf();
        loop {
            if shelf.dropped {
                return None;
            }
            if let Some(kept) = shelf.full.pop_front() {
                self.pressed.store(shelf.full.len() * 4 >= self.limit, Ordering::Release);
                drop(shelf);
                self.bell.notify_all();
                return Some(kept);
            }
            if shelf.closed {
                return None;
            }
            shelf = locked(self.bell.wait(shelf));
        }
    }

    pub fn give_back(&self, kept: Kept) {
        let mut shelf = self.shelf();
        if shelf.spare.len() < self.limit {
            shelf.spare.push(kept);
        }
    }

    pub fn drop_all(&self) {
        let mut shelf = self.shelf();
        shelf.dropped = true;
        shelf.full.clear();
        shelf.spare.clear();
        drop(shelf);
        self.bell.notify_all();
    }
}

struct Keeper {
    pending: Vec<u64>,
    journal: bool,
    left: usize,
    cursor: usize,
    chunk: Kept,
    basket: Arc<Basket>,
}

impl Keeper {
    fn hand_over(&mut self) {
        self.chunk = self.basket.give(std::mem::take(&mut self.chunk));
    }

    fn next(&mut self) -> Option<usize> {
        self.cursor += self.pending.get(self.cursor..)?.iter().position(|word| *word != 0)?;
        Some(self.cursor * 64 + self.pending.get(self.cursor)?.trailing_zeros() as usize)
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        if self.left + self.chunk.pages.len() > 0 {
            self.basket.drop_all();
        }
    }
}

pub struct Frontier {
    arena: Arc<HugeArena>,
    fault: Fault,
    limit: usize,
    used: usize,
    tries: Vec<Entry>,
    touched: Vec<u64>,
    masks: Option<Vec<u128>>,
    journaled: Vec<u64>,
    sums: Vec<u64>,
    sum: u64,
    sealed: bool,
    notes: Vec<(u32, u8, usize)>,
    slots: Vec<u64>,
    floor: usize,
    keeper: Option<Keeper>,
    merger: Option<Merger>,
}

fn mark(words: &mut [u64], page: usize) -> Option<()> {
    *words.get_mut(page / 64)? |= 1u64 << (page % 64);
    Some(())
}

fn marked(words: &[u64]) -> impl Iterator<Item = usize> + '_ {
    words.iter().enumerate().flat_map(|(at, word)| bits(*word).map(move |bit| at * 64 + bit as usize))
}

fn page_mix(index: usize) -> u64 {
    (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(17)
}

pub fn page_hash(index: usize, bytes: &[u8]) -> u64 {
    wide_sum(bytes) ^ page_mix(index)
}

fn read_chunk(fds: [i32; 2], second: impl Fn(usize) -> bool, first: usize, chunk: &mut [u8]) -> Result<(), Error> {
    let at = (first * PAGE) as u64;
    let pages = chunk.len() / PAGE;
    let moved = (first..first + pages).filter(|page| second(*page)).count();
    if moved == pages {
        read_full(fds[1], chunk, at)?;
        return Ok(());
    }
    read_full(fds[0], chunk, at)?;
    if moved > 0 {
        let mut spare = vec![0u8; chunk.len()];
        read_full(fds[1], spare.as_mut_slice(), at)?;
        for (page, (to, from)) in chunk.chunks_exact_mut(PAGE).zip(spare.chunks_exact(PAGE)).enumerate() {
            if second(first + page) {
                copy_bytes(to, from).ok_or(CORRUPT)?;
            }
        }
    }
    Ok(())
}

impl Frontier {
    pub fn new(capacity: usize, backing: PageBacking) -> Result<Frontier, Error> {
        let arena = Arc::new(io(HugeArena::starting_at(capacity, backing))?);
        let touched = vec![0u64; arena.len() / PAGE / 64 + 1];
        let limit = capacity.min(arena.len());
        Ok(Frontier {
            arena,
            fault: Fault::new(),
            limit,
            used: 0,
            tries: Vec::new(),
            touched,
            masks: None,
            journaled: Vec::new(),
            sums: Vec::new(),
            sum: 0,
            sealed: false,
            notes: Vec::new(),
            slots: Vec::new(),
            floor: 0,
            keeper: None,
            merger: None,
        })
    }

    #[inline(always)]
    pub fn fault(&self) -> Fault {
        self.fault.clone()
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

    pub fn tries(&self) -> usize {
        self.tries.len()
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
        let sealed = self.pages_in_use();
        self.used = shape.end;
        self.tries.push(Entry { shape, noted: false });
        let pages = self.pages_in_use();
        if let Some(masks) = self.masks.as_mut() {
            masks.resize(pages, 0);
        }
        if self.sealed && self.sums.len() == sealed && sealed >= self.floor {
            let blank = page_hash(0, [0u8; PAGE].as_slice());
            for page in sealed..pages {
                let fresh = blank ^ page_mix(page);
                self.sums.push(fresh);
                self.sum ^= fresh;
            }
        } else {
            for page in shape.base / PAGE..pages {
                mark(&mut self.touched, page).ok_or(CORRUPT)?;
            }
        }
        Ok((self.tries.len() - 1) as u32)
    }

    pub fn watch(&mut self, trie: u32, on: bool) {
        match self.tries.get_mut(trie as usize) {
            Some(entry) => entry.noted = on,
            None => self.fault.trip(),
        }
    }

    pub fn slot(&self, page: usize) -> usize {
        if page >= self.pages_in_use() {
            self.fault.trip();
        }
        self.slots.get(page / 64).map_or(0, |word| (word >> (page % 64) & 1) as usize)
    }

    pub fn flip_slots(&mut self, pages: &[u32]) {
        let in_use = self.pages_in_use();
        self.slots = self.slots_now();
        for &page in pages {
            match self.slots.get_mut(page as usize / 64) {
                Some(slot) if (page as usize) < in_use => *slot ^= 1u64 << (page % 64),
                Some(_) | None => self.fault.trip(),
            }
        }
    }

    pub fn adopt_slots(&mut self, slots: &[u8]) {
        self.slots = slots.chunks_exact(8).map(|word| get_u64(word, 0)).collect();
    }

    pub fn written_up_to(&mut self, pages: usize) {
        self.sealed = true;
        self.floor = self.floor.max(pages);
    }

    pub fn slots_now(&self) -> Vec<u64> {
        let mut out = self.slots.clone();
        out.resize(self.pages_in_use().div_ceil(64), 0u64);
        out
    }

    pub fn take_notes(&mut self, out: &mut Vec<(u32, u8, usize)>) {
        out.clear();
        std::mem::swap(out, &mut self.notes);
    }

    fn shape(&self, trie: u32) -> &Layout {
        match self.tries.get(trie as usize) {
            Some(entry) => &entry.shape,
            None => {
                self.fault.trip();
                &NO_LAYOUT
            }
        }
    }

    pub fn depth(&self, trie: u32) -> usize {
        self.shape(trie).depth
    }

    pub fn window(&self) -> Window {
        Window { arena: Arc::clone(&self.arena), fault: self.fault.clone() }
    }

    pub fn place(&self, trie: u32) -> Place {
        let shape = self.shape(trie);
        Place::new(shape.depth, shape.base)
    }

    pub fn shape_line(&self, trie: usize) -> [u8; META_ENTRY] {
        let shape = self.shape(trie as u32);
        snapshot::shape_line(shape.depth, shape.base)
    }

    pub fn track_patches(&mut self) {
        let pages = self.pages_in_use();
        if self.masks.is_none() {
            let mut masks = Vec::with_capacity(self.arena.len() / PAGE);
            masks.resize(pages, 0);
            self.masks = Some(masks);
        }
    }

    pub fn patch_bytes(&self, pages: &[u32]) -> usize {
        let Some(masks) = self.masks.as_ref() else {
            return 0;
        };
        let size = |page: &u32| masks.get(*page as usize).map(|mask| patch::PATCH_HEADER + mask.count_ones() as usize * patch::PATCH_BYTES);
        pages.iter().map(size).sum::<Option<usize>>().unwrap_or_else(|| {
            self.fault.trip();
            0
        })
    }

    fn note_journaled(&mut self, page: usize) -> Option<()> {
        self.journaled.resize(self.journaled.len().max(page / 64 + 1), 0);
        mark(&mut self.journaled, page)
    }

    pub fn compact_patches(&mut self, pages: Vec<u32>) -> Vec<u32> {
        for page in pages {
            let noted = self.note_journaled(page as usize);
            self.trip_unless(noted);
        }
        marked(&std::mem::take(&mut self.journaled)).map(|page| page as u32).collect()
    }

    pub fn keep_image(&mut self, pages: &[u32], basket: Arc<Basket>, journal: bool) {
        let in_use = self.pages_in_use();
        let mut pending = vec![0u64; in_use.div_ceil(64)];
        for &page in pages {
            let bit = 1u64 << (page % 64);
            match pending.get_mut(page as usize / 64) {
                Some(slot) if (page as usize) < in_use && *slot & bit == 0 => *slot |= bit,
                Some(_) | None => self.fault.trip(),
            }
        }
        self.keeper = Some(Keeper { pending, journal, left: pages.len(), cursor: 0, chunk: Kept::default(), basket });
        self.keep_some(0, 0, false);
    }

    pub fn keeping(&self) -> bool {
        self.keeper.is_some()
    }

    fn keep_page(&mut self, keeper: &mut Keeper, page: usize) -> Option<()> {
        let bit = 1u64 << (page % 64);
        let slot = keeper.pending.get_mut(page / 64).filter(|slot| **slot & bit != 0)?;
        *slot &= !bit;
        keeper.left = keeper.left.checked_sub(1)?;
        let (start, end) = layout::page_range(page, self.pages_in_use(), self.arena.len())?;
        keeper.chunk.bytes.extend_from_slice(unsafe { self.arena.as_slice() }.get(start..end)?);
        keeper.chunk.pages.push(page as u32);
        if let Some(masks) = self.masks.as_mut() {
            let mask = std::mem::take(masks.get_mut(page)?);
            if keeper.journal {
                keeper.chunk.masks.push(mask);
                self.note_journaled(page)?;
            }
        }
        if keeper.chunk.pages.len() >= keeper.basket.chunk {
            keeper.hand_over();
        }
        Some(())
    }

    fn keep_with(&mut self, step: impl FnOnce(&mut Frontier, &mut Keeper) -> Option<()>) -> usize {
        let Some(mut keeper) = self.keeper.take() else { return 0 };
        if self.is_faulted() || step(self, &mut keeper).is_none() {
            self.fault.trip();
            keeper.basket.drop_all();
            return 0;
        }
        let left = keeper.left + keeper.chunk.pages.len();
        if left == 0 {
            keeper.basket.close();
        } else {
            self.keeper = Some(keeper);
        }
        left
    }

    pub fn keep_some(&mut self, most: usize, reserve: usize, wait: bool) -> usize {
        self.keep_with(|frontier, keeper| {
            let mut copied = 0usize;
            while keeper.left > 0 && (wait || (copied < most && keeper.basket.has_room(reserve))) {
                let page = keeper.next()?;
                frontier.keep_page(keeper, page)?;
                copied += 1;
            }
            if keeper.chunk.pages.len() > 0 && (wait || keeper.basket.has_room(0)) {
                keeper.hand_over();
            }
            Some(())
        })
    }

    #[cold]
    fn keep_before_write(&mut self, page: usize) {
        self.keep_with(|frontier, keeper| {
            keeper.basket.early.fetch_add(1, Ordering::Relaxed);
            frontier.keep_page(keeper, page)
        });
    }

    pub fn sum_without(&mut self, pages: &[u32]) -> u64 {
        self.sums.resize(self.sums.len().max(self.pages_in_use()), 0u64);
        let old = pages.iter().map(|page| self.sums.get(*page as usize).copied());
        match old.collect::<Option<Vec<u64>>>() {
            Some(old) => old.into_iter().fold(self.sum, |sum, old| sum ^ old),
            None => {
                self.fault.trip();
                self.sum
            }
        }
    }

    pub fn resealed(&mut self, pages: &[u32], fresh: &[u64]) {
        self.sums.resize(self.sums.len().max(self.pages_in_use()), 0u64);
        if pages.len() != fresh.len() {
            self.fault.trip();
            return;
        }
        for (&page, &sum) in pages.iter().zip(fresh) {
            match self.sums.get_mut(page as usize) {
                Some(slot) => self.sum ^= std::mem::replace(slot, sum) ^ sum,
                None => self.fault.trip(),
            }
        }
    }

    fn write_word(&mut self, at: usize, value: u64) -> Option<()> {
        if let Some(keeper) = self.keeper.as_ref() {
            let page = layout::page_of(at, self.used)?;
            if keeper.pending.get(page / 64).is_some_and(|word| word >> (page % 64) & 1 == 1) {
                self.keep_before_write(page);
            }
        }
        unsafe { self.arena.words() }.get(at / 8)?.store(value, Ordering::Relaxed);
        Some(())
    }

    fn note_write(&mut self, at: usize) -> Option<()> {
        let page = layout::page_of(at, self.used)?;
        if let Some(masks) = self.masks.as_mut() {
            *masks.get_mut(page)? |= 1u128 << (at % PAGE / patch::PATCH_BYTES);
        }
        mark(&mut self.touched, page)
    }

    pub fn reader(&self, trie: u32) -> TrieRead<'_> {
        TrieRead { bytes: unsafe { self.arena.as_slice() }, shape: self.shape(trie), fault: &self.fault }
    }

    pub fn get(&self, trie: u32, depth: usize, index: usize) -> (u8, &[u8]) {
        self.reader(trie).get(depth, index)
    }

    pub fn put(&mut self, trie: u32, depth: usize, index: usize, tag: u8, reference: &[u8]) {
        let written = self.write_ref(trie, depth, index, tag, reference);
        self.trip_unless(written);
    }

    fn write_ref(&mut self, trie: u32, depth: usize, index: usize, tag: u8, reference: &[u8]) -> Option<()> {
        let entry = self.tries.get(trie as usize)?;
        let (at, tag_at, noted) = (entry.shape.ref_offset(depth, index)?, entry.shape.tag_offset(depth, index)?, entry.noted);
        let len = (tag as usize).min(REF_SIZE);
        let mut padded = [0u8; REF_SIZE];
        copy_bytes(padded.get_mut(..len)?, reference.get(..len)?)?;
        for word in 0..REF_SIZE / 8 {
            self.write_word(at + word * 8, get_u64(padded.as_slice(), word * 8))?;
        }
        let shift = (tag_at % 8 * 8) as u32;
        let old = unsafe { self.arena.words() }.get(tag_at / 8)?.load(Ordering::Relaxed);
        let fresh = (old & !(0xffu64 << shift)) | (tag as u64) << shift;
        if fresh != old {
            self.write_word(tag_at, fresh)?;
            self.note_write(tag_at)?;
        }
        self.note_write(at)?;
        if noted {
            self.notes.push((trie, depth as u8, index));
        }
        Some(())
    }

    pub fn pages_in_use(&self) -> usize {
        self.used.div_ceil(PAGE)
    }

    pub fn take_touched(&mut self) -> Vec<u32> {
        let pages = self.pages_in_use();
        let out = marked(&self.touched).take_while(|page| *page < pages).map(|page| page as u32).collect();
        self.touched.fill(0);
        out
    }

    pub fn touched_pages(&self) -> usize {
        self.touched.iter().map(|word| word.count_ones() as usize).sum()
    }

    pub fn from_base(meta: &[u8], fds: [i32; 2], slots: &[u8], capacity: usize, backing: PageBacking, base_pages: usize) -> Result<Frontier, Error> {
        let (used, count) = snapshot::metadata(meta, capacity).ok_or(CORRUPT)?;
        let mut frontier = Frontier::new(capacity.max(64), backing)?;
        for index in 0..count {
            let depth = snapshot::depth_at(meta, 16, index, frontier.used).ok_or(CORRUPT)?;
            let shape = layout::build(depth, frontier.used).filter(|shape| shape.end <= used).ok_or(CORRUPT)?;
            frontier.used = shape.end;
            frontier.tries.push(Entry { shape, noted: false });
        }
        let pages = frontier.pages_in_use();
        if frontier.used != used || base_pages > pages {
            return Err(CORRUPT);
        }
        let mut sums = vec![0u64; pages];
        let arena = Arc::get_mut(&mut frontier.arena).ok_or(Error::Lent)?;
        let bytes = unsafe { arena.as_mut_slice() }.get_mut(..pages * PAGE).ok_or(CORRUPT)?;
        let second = |page: usize| slots.get(page / 8).is_some_and(|byte| byte >> (page % 8) & 1 == 1);
        let chunks = bytes.chunks_mut(CHUNK).zip(sums.chunks_mut(CHUNK_PAGES)).enumerate().collect();
        let folded = share(LANES, chunks, |(at, (chunk, sums)): (usize, (&mut [u8], &mut [u64]))| -> Result<u64, Error> {
            let first = at * CHUNK_PAGES;
            let held = base_pages.saturating_sub(first).min(sums.len());
            read_chunk(fds, second, first, chunk.get_mut(..held * PAGE).ok_or(CORRUPT)?)?;
            let mut folded = 0u64;
            for (page, (bytes, sum)) in chunk.chunks_exact(PAGE).zip(sums).enumerate() {
                *sum = page_hash(first + page, bytes);
                folded ^= *sum;
            }
            Ok(folded)
        })?;
        for part in folded {
            frontier.sum ^= part?;
        }
        frontier.sums = sums;
        frontier.adopt_slots(slots);
        for fd in fds {
            let len = io(sysraw::file::size(fd))? as usize;
            frontier.written_up_to(len.div_ceil(PAGE));
        }
        Ok(frontier)
    }

    pub fn patch_pages(&mut self, mut data: &[u8]) -> Result<(), Error> {
        self.check_fault()?;
        let end = self.pages_in_use() * PAGE;
        while !data.is_empty() {
            let (id, mask, payload, rest) = patch::patch(data).ok_or(CORRUPT)?;
            let arena = Arc::get_mut(&mut self.arena).ok_or(Error::Lent)?;
            let bytes = unsafe { arena.as_mut_slice() }.get_mut(..end).ok_or(CORRUPT)?;
            let page = bytes.get_mut(id as usize * PAGE..).and_then(|part| part.first_chunk_mut::<PAGE>()).ok_or(CORRUPT)?;
            patch::apply(page, mask, payload).ok_or(CORRUPT)?;
            self.note_journaled(id as usize).ok_or(CORRUPT)?;
            data = rest;
        }
        Ok(())
    }

    pub fn verify_patches(&mut self, expected: u64) -> Result<(), Error> {
        self.check_fault()?;
        let bytes = unsafe { self.arena.as_slice() };
        let chunks = self.sums.chunks_mut(CHUNK_PAGES).zip(self.journaled.chunks(CHUNK_PAGES / 64)).enumerate().collect();
        let changes = share(LANES, chunks, |(at, (sums, words)): (usize, (&mut [u64], &[u64]))| -> Option<u64> {
            let mut change = 0u64;
            for index in marked(words) {
                let page = at * CHUNK_PAGES + index;
                let fresh = page_hash(page, bytes.get(page * PAGE..page * PAGE + PAGE)?);
                change ^= std::mem::replace(sums.get_mut(index)?, fresh) ^ fresh;
            }
            Some(change)
        })?;
        for change in changes {
            self.sum ^= change.ok_or(CORRUPT)?;
        }
        if self.sum != expected { Err(CORRUPT) } else { Ok(()) }
    }
}
