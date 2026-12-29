use crate::codec::{ get_u64, put_u64, wide_sum};
use crate::io::{CORRUPT_FRONTIER, Error, io, read_full, write_all};
use crate::merger::Merger;
use sys::numbers::{AT_FDCWD, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;
use sysraw::memory::PAGE_2M;
use sysraw::{HugeArena, PageBacking};

pub use ::record::snapshot::{MAX_DEPTH, META_ENTRY};
pub use ::record::frontier as patch;
use ::record::snapshot::{self, SNAPSHOT_HEADER};
pub const REF_SIZE: usize = 32;
pub const TAG_EMPTY: u8 = 0;
pub const TAG_HASH: u8 = 32;
pub const FANOUT: usize = 16;
pub const FANOUT_BYTES: usize = FANOUT * REF_SIZE;
const PLACE_ALIGN: usize = 64;
const CHUNK: usize = 1 << 20;
const LANES: usize = 8;

fn lane_span(used: usize) -> usize {
    let chunks = (used + CHUNK - 1) / CHUNK;
    let lanes = if chunks < LANES { if chunks == 0 { 1 } else { chunks } } else { LANES };
    ((chunks + lanes - 1) / lanes).max(1) * CHUNK
}

fn fold_sums(lanes: Vec<Result<Vec<u64>, Error>>) -> Result<u64, Error> {
    let mut sum = 0u64;
    for lane in lanes {
        for chunk in lane? {
            sum = sum.rotate_left(7) ^ chunk;
        }
    }
    Ok(sum)
}
pub const PAGE: usize = 4096;

#[derive(Clone, Copy)]
struct Layout {
    depth: usize,
    base: usize,
    refs: [usize; MAX_DEPTH + 1],
    tags: [usize; MAX_DEPTH + 1],
    dirty: [usize; MAX_DEPTH + 1],
    end: usize,
    noted: bool,
}

#[derive(Clone, Copy)]
pub struct TrieRead<'a> {
    bytes: &'a [u8],
    shape: Layout,
}

impl<'a> TrieRead<'a> {
    pub fn depth(&self) -> usize {
        self.shape.depth
    }

    pub fn get(&self, depth: usize, index: usize) -> (u8, &'a [u8]) {
        let at = self.shape.refs[depth] + index * REF_SIZE;
        (self.bytes[self.shape.tags[depth] + index], &self.bytes[at..at + REF_SIZE])
    }

    pub fn children(&self, depth: usize, index: usize) -> (&'a [u8], &'a [u8]) {
        let refs = self.shape.refs[depth + 1] + index * 16 * REF_SIZE;
        let tags = self.shape.tags[depth + 1] + index * 16;
        (&self.bytes[tags..tags + 16], &self.bytes[refs..refs + 16 * REF_SIZE])
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place {
    pub depth: usize,
    base: usize,
}

impl Place {
    pub fn pack(&self) -> u64 {
        (self.base | self.depth) as u64
    }

    pub fn unpack(packed: u64) -> Option<Place> {
        let depth = packed as usize % PLACE_ALIGN;
        if depth == 0 || depth > MAX_DEPTH {
            return None;
        }
        Some(Place { depth, base: packed as usize - depth })
    }
}

pub struct Window {
    arena: Arc<HugeArena>,
}

impl Window {
    fn copy(&self, at: usize, out: &mut [u8]) {
        let words = unsafe { self.arena.words() };
        let mut index = 0usize;
        while index * 8 < out.len() {
            let word = words[at / 8 + index].load(Ordering::Relaxed).to_le_bytes();
            out[index * 8..index * 8 + 8].copy_from_slice(word.as_slice());
            index += 1;
        }
    }

    pub fn children(&self, place: &Place, depth: usize, index: usize, tags: &mut [u8; FANOUT], refs: &mut [u8; FANOUT_BYTES]) {
        let shape = layout(place.depth, place.base);
        self.copy(shape.tags[depth + 1] + index * FANOUT, tags.as_mut_slice());
        self.copy(shape.refs[depth + 1] + index * FANOUT_BYTES, refs.as_mut_slice());
    }

    pub fn top(&self, place: &Place) -> (u8, [u8; REF_SIZE]) {
        let shape = layout(place.depth, place.base);
        let mut tag = [0u8; 8];
        let mut reference = [0u8; REF_SIZE];
        self.copy(shape.tags[0], tag.as_mut_slice());
        self.copy(shape.refs[0], reference.as_mut_slice());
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
        match self.shelf.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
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
                shelf = match self.bell.wait(shelf) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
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
            shelf = match self.bell.wait(shelf) {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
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

impl Drop for Keeper {
    fn drop(&mut self) {
        if self.left + self.chunk.pages.len() > 0 {
            self.basket.drop_all();
        }
    }
}

pub struct Frontier {
    arena: Arc<HugeArena>,
    limit: usize,
    used: usize,
    tries: Vec<Layout>,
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

fn mark(words: &mut Vec<u64>, page: usize) {
    let word = page / 64;
    if words.len() <= word {
        words.resize(word + 1, 0);
    }
    words[word] |= 1u64 << (page % 64);
}

fn page_mix(index: usize) -> u64 {
    (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(17)
}

pub fn page_hash(index: usize, bytes: &[u8]) -> u64 {
    wide_sum(bytes) ^ page_mix(index)
}

fn align(value: usize, to: usize) -> usize {
    (value + to - 1) & !(to - 1)
}

fn layout(depth: usize, base: usize) -> Layout {
    let mut out = Layout { depth, base, refs: [0; MAX_DEPTH + 1], tags: [0; MAX_DEPTH + 1], dirty: [0; MAX_DEPTH + 1], end: 0, noted: false };
    let mut at = base;
    let mut level = 0usize;
    while level <= depth {
        out.refs[level] = at;
        at = align(at + (REF_SIZE << (4 * level)), 64);
        level += 1;
    }
    level = 0;
    while level <= depth {
        out.tags[level] = at;
        at = align(at + (1usize << (4 * level)), 64);
        level += 1;
    }
    level = 0;
    while level <= depth {
        out.dirty[level] = at;
        at = align(at + (((1usize << (4 * level)) + 63) / 64) * 8, 64);
        level += 1;
    }
    out.end = at;
    out
}

impl Frontier {
    pub fn new(capacity: usize, backing: PageBacking) -> Result<Frontier, Error> {
        let arena = Arc::new(io(HugeArena::starting_at(capacity, backing))?);
        let mut touched = Vec::new();
        touched.resize(arena.len() / PAGE / 64 + 1, 0u64);
        let limit = capacity.min(arena.len());
        Ok(Frontier { arena, limit, used: 0, tries: Vec::new(), touched, masks: None, journaled: Vec::new(), sums: Vec::new(), sum: 0, sealed: false, notes: Vec::new(), slots: Vec::new(), floor: 0, keeper: None, merger: None })
    }

    pub fn merge_pages(&mut self, breath: Duration) {
        let arena = Arc::clone(&self.arena);
        self.merger = Merger::start(self.used.min(arena.len()) / PAGE_2M, breath, move |block| arena.collapse(block * PAGE_2M).is_ok());
    }

    pub fn merged_pages(&self) -> (usize, usize) {
        self.merger.as_ref().map_or((0, 0), Merger::counts)
    }

    pub fn await_merged(&mut self) {
        if let Some(merger) = self.merger.as_ref() {
            merger.settle();
        }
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
        layout(depth, 0).end
    }

    pub fn room(&self, depth: usize) -> bool {
        depth <= MAX_DEPTH && self.used <= self.limit && layout(depth, self.used).end - self.used <= (self.limit - self.used) / 2
    }

    pub fn create(&mut self, depth: usize) -> Result<u32, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        let shape = layout(depth, self.used);
        if shape.end > self.arena.len() {
            return Err(Error::ArenaFull);
        }
        let sealed = self.pages_in_use();
        self.used = shape.end;
        self.tries.push(shape);
        let pages = self.pages_in_use();
        if let Some(masks) = self.masks.as_mut() {
            masks.resize(pages, 0);
        }
        if self.sealed && self.sums.len() == sealed && sealed >= self.floor {
            let blank = page_hash(0, [0u8; PAGE].as_slice());
            let pages = self.pages_in_use();
            self.sums.reserve(pages - sealed);
            let mut page = sealed;
            while page < pages {
                let fresh = blank ^ page_mix(page);
                self.sums.push(fresh);
                self.sum ^= fresh;
                page += 1;
            }
        } else {
            self.touch(shape.base, shape.end - shape.base);
        }
        Ok((self.tries.len() - 1) as u32)
    }

    pub fn watch(&mut self, trie: u32, on: bool) {
        self.tries[trie as usize].noted = on;
    }

    pub fn slot(&self, page: usize) -> usize {
        match self.slots.get(page / 64) {
            Some(word) => ((word >> (page % 64) as u32) & 1) as usize,
            None => 0,
        }
    }

    pub fn flip_slots(&mut self, pages: &[u32]) {
        let words = self.slot_words();
        if self.slots.len() < words {
            self.slots.resize(words, 0u64);
        }
        for page in pages.iter() {
            self.slots[*page as usize / 64] ^= 1u64 << (*page % 64);
        }
    }

    pub fn adopt_slots(&mut self, slots: &[u8]) {
        self.slots = slots.chunks_exact(8).map(|word| get_u64(word, 0)).collect();
    }

    pub fn written_up_to(&mut self, pages: usize) {
        self.sealed = true;
        if pages > self.floor {
            self.floor = pages;
        }
    }

    pub fn slot_words(&self) -> usize {
        (self.pages_in_use() + 63) / 64
    }

    pub fn slots_now(&self) -> Vec<u64> {
        let mut out = self.slots.clone();
        out.resize(self.slot_words(), 0u64);
        out
    }

    pub fn take_notes(&mut self, out: &mut Vec<(u32, u8, usize)>) {
        out.clear();
        std::mem::swap(out, &mut self.notes);
    }

    pub fn depth(&self, trie: u32) -> usize {
        self.tries[trie as usize].depth
    }

    fn bytes(&self) -> &[u8] {
        unsafe { self.arena.as_slice() }
    }

    fn unshared(&mut self) -> Result<&mut [u8], Error> {
        match Arc::get_mut(&mut self.arena) {
            Some(arena) => Ok(unsafe { arena.as_mut_slice() }),
            None => Err(Error::Lent),
        }
    }

    pub fn window(&self) -> Window {
        Window { arena: Arc::clone(&self.arena) }
    }

    pub fn place(&self, trie: u32) -> Place {
        let shape = &self.tries[trie as usize];
        Place { depth: shape.depth, base: shape.base }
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
        self.masks.as_ref().map_or(0, |masks| pages.iter().map(|id| patch::PATCH_HEADER + masks[*id as usize].count_ones() as usize * patch::PATCH_BYTES).sum())
    }

    pub fn compact_patches(&mut self, mut pages: Vec<u32>) -> Vec<u32> {
        for page in pages.iter() {
            mark(&mut self.journaled, *page as usize);
        }
        pages.clear();
        for (word, mut bits) in std::mem::take(&mut self.journaled).into_iter().enumerate() {
            while bits != 0 {
                pages.push((word * 64 + bits.trailing_zeros() as usize) as u32);
                bits &= bits - 1;
            }
        }
        pages
    }

    pub fn keep(&mut self, pages: &[u32], basket: Arc<Basket>) {
        self.keep_image(pages, basket, false);
    }

    pub fn keep_image(&mut self, pages: &[u32], basket: Arc<Basket>, journal: bool) {
        let mut pending: Vec<u64> = Vec::new();
        pending.resize((self.pages_in_use() + 63) / 64, 0u64);
        for page in pages.iter() {
            pending[*page as usize / 64] |= 1u64 << (*page % 64);
        }
        self.keeper = Some(Keeper { pending, journal, left: pages.len(), cursor: 0, chunk: Kept::default(), basket });
        self.keep_some(0, 0, false);
    }

    pub fn keeping(&self) -> bool {
        self.keeper.is_some()
    }

    fn keep_page(&mut self, keeper: &mut Keeper, page: usize) {
        keeper.pending[page / 64] &= !(1u64 << (page % 64) as u32);
        keeper.left -= 1;
        keeper.chunk.pages.push(page as u32);
        if let Some(masks) = self.masks.as_mut() {
            let mask = std::mem::take(&mut masks[page]);
            if keeper.journal {
                keeper.chunk.masks.push(mask);
                mark(&mut self.journaled, page);
            }
        }
        keeper.chunk.bytes.extend_from_slice(&self.bytes()[page * PAGE..page * PAGE + PAGE]);
    }

    pub fn keep_some(&mut self, most: usize, reserve: usize, wait: bool) -> usize {
        let Some(mut keeper) = self.keeper.take() else { return 0 };
        let mut copied = 0usize;
        while keeper.left > 0 && (wait || (copied < most && keeper.basket.has_room(reserve))) {
            while keeper.pending[keeper.cursor] == 0 {
                keeper.cursor = if keeper.cursor + 1 < keeper.pending.len() { keeper.cursor + 1 } else { 0 };
            }
            let page = keeper.cursor * 64 + keeper.pending[keeper.cursor].trailing_zeros() as usize;
            self.keep_page(&mut keeper, page);
            copied += 1;
            if keeper.chunk.pages.len() >= keeper.basket.chunk {
                keeper.chunk = keeper.basket.give(std::mem::take(&mut keeper.chunk));
            }
        }
        if keeper.chunk.pages.len() > 0 && (wait || keeper.basket.has_room(0)) {
            keeper.chunk = keeper.basket.give(std::mem::take(&mut keeper.chunk));
        }
        let left = keeper.left + keeper.chunk.pages.len();
        if left == 0 {
            keeper.basket.close();
        } else {
            self.keeper = Some(keeper);
        }
        left
    }

    fn keep_before_write(&mut self, page: usize) {
        if let Some(mut keeper) = self.keeper.take() {
            self.keep_page(&mut keeper, page);
            keeper.basket.early.fetch_add(1, Ordering::Relaxed);
            if keeper.chunk.pages.len() >= keeper.basket.chunk {
                keeper.chunk = keeper.basket.give(std::mem::take(&mut keeper.chunk));
            }
            self.keeper = Some(keeper);
        }
    }

    pub fn sum_without(&mut self, pages: &[u32]) -> u64 {
        let wanted = self.pages_in_use();
        if self.sums.len() < wanted {
            self.sums.resize(wanted, 0u64);
        }
        let mut sum = self.sum;
        for page in pages.iter() {
            sum ^= self.sums[*page as usize];
        }
        sum
    }

    fn write_word(&mut self, at: usize, value: u64) {
        if let Some(keeper) = self.keeper.as_ref() {
            let page = at / PAGE;
            if keeper.pending.get(page / 64).is_some_and(|word| (word >> (page % 64) as u32) & 1 == 1) {
                self.keep_before_write(page);
            }
        }
        let words = unsafe { self.arena.words() };
        words[at / 8].store(value, Ordering::Relaxed);
    }

    fn note_patch(&mut self, at: usize) {
        if let Some(masks) = self.masks.as_mut() {
            masks[at / PAGE] |= 1u128 << (at % PAGE / patch::PATCH_BYTES);
        }
    }

    pub fn tag(&self, trie: u32, depth: usize, index: usize) -> u8 {
        let shape = &self.tries[trie as usize];
        self.bytes()[shape.tags[depth] + index]
    }

    pub fn get(&self, trie: u32, depth: usize, index: usize) -> (u8, &[u8]) {
        let shape = &self.tries[trie as usize];
        let at = shape.refs[depth] + index * REF_SIZE;
        let bytes = self.bytes();
        (bytes[shape.tags[depth] + index], &bytes[at..at + REF_SIZE])
    }

    pub fn children(&self, trie: u32, depth: usize, index: usize) -> (&[u8], &[u8]) {
        let shape = &self.tries[trie as usize];
        let refs = shape.refs[depth + 1] + index * 16 * REF_SIZE;
        let tags = shape.tags[depth + 1] + index * 16;
        let bytes = self.bytes();
        (&bytes[tags..tags + 16], &bytes[refs..refs + 16 * REF_SIZE])
    }

    pub fn set(&mut self, trie: u32, depth: usize, index: usize, tag: u8, reference: &[u8]) {
        self.put(trie, depth, index, tag, reference);
        if depth > 0 {
            self.mark_dirty(trie, depth - 1, index >> 4);
        }
    }

    pub fn reader(&self, trie: u32) -> TrieRead<'_> {
        TrieRead { bytes: self.bytes(), shape: self.tries[trie as usize] }
    }

    pub fn put(&mut self, trie: u32, depth: usize, index: usize, tag: u8, reference: &[u8]) {
        let shape = self.tries[trie as usize];
        let len = if tag as usize > REF_SIZE { REF_SIZE } else { tag as usize };
        let at = shape.refs[depth] + index * REF_SIZE;
        let mut padded = [0u8; REF_SIZE];
        padded[0..len].copy_from_slice(&reference[0..len]);
        let mut word = 0usize;
        while word < REF_SIZE / 8 {
            self.write_word(at + word * 8, get_u64(padded.as_slice(), word * 8));
            word += 1;
        }
        let tag_at = shape.tags[depth] + index;
        let shift = (tag_at % 8 * 8) as u32;
        let old = get_u64(self.bytes(), tag_at / 8 * 8);
        let fresh = (old & !(0xffu64 << shift)) | (tag as u64) << shift;
        if fresh != old {
            self.write_word(tag_at, fresh);
            self.note_patch(tag_at);
        }
        self.note_patch(at);
        self.touch(at, REF_SIZE);
        self.touch(shape.tags[depth] + index, 1);
        if shape.noted {
            self.notes.push((trie, depth as u8, index));
        }
    }

    pub fn mark_dirty(&mut self, trie: u32, depth: usize, index: usize) {
        let shape = self.tries[trie as usize];
        let mut level = depth;
        let mut node = index;
        loop {
            let at = shape.dirty[level] + (node / 64) * 8;
            let word = get_u64(self.bytes(), at);
            let bit = 1u64 << (node % 64) as u32;
            if word & bit != 0 {
                return;
            }
            self.write_word(at, word | bit);
            self.note_patch(at);
            self.touched[at / PAGE / 64] |= 1u64 << ((at / PAGE) % 64) as u32;
            if level == 0 {
                return;
            }
            level -= 1;
            node >>= 4;
        }
    }

    pub fn is_dirty(&self, trie: u32, depth: usize, index: usize) -> bool {
        let shape = &self.tries[trie as usize];
        let word = get_u64(self.bytes(), shape.dirty[depth] + (index / 64) * 8);
        word & (1u64 << (index % 64) as u32) != 0
    }

    pub fn next_dirty(&self, trie: u32, depth: usize, from: usize) -> Option<usize> {
        let shape = &self.tries[trie as usize];
        let nodes = 1usize << (4 * depth);
        if from >= nodes {
            return None;
        }
        let bytes = self.bytes();
        let words = (nodes + 63) / 64;
        let mut word_index = from / 64;
        let mut word = get_u64(bytes, shape.dirty[depth] + word_index * 8) & (0xffff_ffff_ffff_ffffu64 << (from % 64) as u32);
        loop {
            if word != 0 {
                let node = word_index * 64 + word.trailing_zeros() as usize;
                return if node < nodes { Some(node) } else { None };
            }
            word_index += 1;
            if word_index >= words {
                return None;
            }
            word = get_u64(bytes, shape.dirty[depth] + word_index * 8);
        }
    }

    pub fn dirty_nodes(&self, trie: u32, depth: usize, out: &mut Vec<usize>, scratch: &mut Vec<usize>) {
        out.clear();
        let shape = &self.tries[trie as usize];
        let bytes = self.bytes();
        if get_u64(bytes, shape.dirty[0]) & 1 == 0 {
            return;
        }
        out.push(0);
        let mut level = 1usize;
        while level <= depth {
            scratch.clear();
            let mut index = 0usize;
            while index < out.len() {
                let first = out[index] * 16;
                let word = get_u64(bytes, shape.dirty[level] + (first / 64) * 8);
                let mut bits = (word >> (first % 64) as u32) & 0xffff;
                while bits != 0 {
                    scratch.push(first + bits.trailing_zeros() as usize);
                    bits &= bits - 1;
                }
                index += 1;
            }
            std::mem::swap(out, scratch);
            level += 1;
        }
    }

    pub fn clear_nodes(&mut self, trie: u32, depth: usize, nodes: &[usize]) {
        let base = self.tries[trie as usize].dirty[depth];
        let mut index = 0usize;
        while index < nodes.len() {
            let at = base + (nodes[index] / 64) * 8;
            let word = get_u64(self.bytes(), at) & !(1u64 << (nodes[index] % 64) as u32);
            self.write_word(at, word);
            self.note_patch(at);
            self.touched[at / PAGE / 64] |= 1u64 << ((at / PAGE) % 64) as u32;
            index += 1;
        }
    }

    pub fn clear_dirty(&mut self, trie: u32, depth: usize) {
        let shape = self.tries[trie as usize];
        let words = ((1usize << (4 * depth)) + 63) / 64;
        let at = shape.dirty[depth];
        let mut word = 0usize;
        while word < words {
            let place = at + word * 8;
            if get_u64(self.bytes(), place) != 0 {
                self.write_word(place, 0);
                self.note_patch(place);
            }
            word += 1;
        }
        self.touch(at, words * 8);
    }

    fn touch(&mut self, at: usize, len: usize) {
        if len == 0 {
            return;
        }
        let mut page = at / PAGE;
        let last = (at + len - 1) / PAGE;
        while page <= last {
            self.touched[page / 64] |= 1u64 << (page % 64) as u32;
            page += 1;
        }
    }

    pub fn pages_in_use(&self) -> usize {
        (self.used + PAGE - 1) / PAGE
    }

    pub fn take_touched(&mut self) -> Vec<u32> {
        let pages = self.pages_in_use();
        let mut out: Vec<u32> = Vec::new();
        let mut word = 0usize;
        while word < self.touched.len() {
            let mut bits = self.touched[word];
            self.touched[word] = 0;
            while bits != 0 {
                let page = word * 64 + bits.trailing_zeros() as usize;
                if page < pages {
                    out.push(page as u32);
                }
                bits &= bits - 1;
            }
            word += 1;
        }
        out
    }

    pub fn touched_pages(&self) -> usize {
        self.touched.iter().map(|word| word.count_ones() as usize).sum()
    }

    pub fn arena_bytes(&self) -> &[u8] {
        self.bytes()
    }

    pub fn resealed(&mut self, pages: &[u32], fresh: &[u64]) -> u64 {
        let wanted = self.pages_in_use();
        if self.sums.len() < wanted {
            self.sums.resize(wanted, 0u64);
        }
        let mut index = 0usize;
        while index < pages.len() {
            let page = pages[index] as usize;
            self.sum ^= self.sums[page] ^ fresh[index];
            self.sums[page] = fresh[index];
            index += 1;
        }
        self.sum
    }

    pub fn page_sum(&self, index: usize) -> u64 {
        self.sums[index]
    }

    pub fn page(&self, index: usize) -> &[u8] {
        &self.bytes()[index * PAGE..index * PAGE + PAGE]
    }

    pub fn reseal(&mut self, pages: &[u32]) -> u64 {
        let wanted = self.pages_in_use();
        if self.sums.len() < wanted {
            self.sums.resize(wanted, 0u64);
        }
        let mut index = 0usize;
        while index < pages.len() {
            let page = pages[index] as usize;
            let fresh = page_hash(page, self.page(page));
            self.sum ^= self.sums[page] ^ fresh;
            self.sums[page] = fresh;
            index += 1;
        }
        self.sum
    }

    pub fn seal_all(&mut self) -> u64 {
        let wanted = self.pages_in_use();
        self.sums.clear();
        self.sums.resize(wanted, 0u64);
        self.sum = 0;
        let mut page = 0usize;
        while page < wanted {
            let fresh = page_hash(page, self.page(page));
            self.sums[page] = fresh;
            self.sum ^= fresh;
            page += 1;
        }
        let mut word = 0usize;
        while word < self.touched.len() {
            self.touched[word] = 0;
            word += 1;
        }
        self.sealed = true;
        self.sum
    }

    pub fn meta_len(&self) -> usize {
        16 + self.tries.len() * META_ENTRY
    }

    pub fn meta(&self, out: &mut [u8]) {
        put_u64(out, 0, self.used as u64);
        put_u64(out, 8, self.tries.len() as u64);
        let mut index = 0usize;
        while index < self.tries.len() {
            out[16 + index * META_ENTRY..16 + (index + 1) * META_ENTRY].copy_from_slice(&self.shape_line(index));
            index += 1;
        }
    }

    pub fn shape_line(&self, trie: usize) -> [u8; META_ENTRY] {
        snapshot::shape_line(self.tries[trie].depth, self.tries[trie].base)
    }

    pub fn write_pages(&self, fd: i32, pages: &[u32]) -> Result<(), Error> {
        let mut index = 0usize;
        while index < pages.len() {
            let first = pages[index] as usize;
            let mut end = first + 1;
            index += 1;
            while index < pages.len() && pages[index] as usize == end && end - first < CHUNK / PAGE {
                end += 1;
                index += 1;
            }
            write_all(fd, &self.bytes()[first * PAGE..end * PAGE], (first * PAGE) as u64)?;
        }
        Ok(())
    }

    pub fn write_all_pages(&self, fd: i32) -> Result<(), Error> {
        let end = self.pages_in_use() * PAGE;
        let mut at = 0usize;
        while at < end {
            let len = if end - at < CHUNK { end - at } else { CHUNK };
            write_all(fd, &self.bytes()[at..at + len], at as u64)?;
            at += len;
        }
        Ok(())
    }

    pub fn from_pages(meta: &[u8], fd: i32, capacity: usize, backing: PageBacking, expected: u64) -> Result<Frontier, Error> {
        Frontier::from_slots(meta, [fd, fd], &[], capacity, backing, expected)
    }

    pub fn from_slots(meta: &[u8], fds: [i32; 2], slots: &[u8], capacity: usize, backing: PageBacking, expected: u64) -> Result<Frontier, Error> {
        let mut frontier = Frontier::from_base(meta, fds, slots, capacity, backing, None)?;
        frontier.verify_patches(expected)?;
        Ok(frontier)
    }

    pub fn from_base(meta: &[u8], fds: [i32; 2], slots: &[u8], capacity: usize, backing: PageBacking, base_pages: Option<usize>) -> Result<Frontier, Error> {
        let corrupt = Error::Corrupt(CORRUPT_FRONTIER);
        let (used, count) = snapshot::metadata(meta, capacity).ok_or(corrupt)?;
        let mut frontier = Frontier::new(if capacity == 0 { 64 } else { capacity }, backing)?;
        let mut index = 0usize;
        while index < count {
            let depth = snapshot::depth_at(meta, 16, index, frontier.used).ok_or(corrupt)?;
            let shape = layout(depth, frontier.used);
            if shape.end > used {
                return Err(corrupt);
            }
            frontier.used = shape.end;
            frontier.tries.push(shape);
            index += 1;
        }
        if frontier.used != used || frontier.pages_in_use() * PAGE > frontier.arena.len() {
            return Err(corrupt);
        }
        let end = frontier.pages_in_use() * PAGE;
        let base_pages = base_pages.unwrap_or(end / PAGE);
        if base_pages > end / PAGE {
            return Err(corrupt);
        }
        let per = lane_span(end);
        let mut sums: Vec<u64> = Vec::new();
        sums.resize(end / PAGE, 0u64);
        let bytes = &mut frontier.unshared()?[0..end];
        let lanes: Vec<Result<u64, Error>> = std::thread::scope(|scope| {
            let handles: Vec<_> = bytes
                .chunks_mut(per)
                .zip(sums.chunks_mut(per / PAGE))
                .enumerate()
                .map(|(lane, (part, sums))| {
                    scope.spawn(move || -> Result<u64, Error> {
                        let start = lane * per;
                        let second = |page: usize| page / 8 < slots.len() && slots[page / 8] >> (page % 8) as u32 & 1 == 1;
                        let mut spare: Vec<u8> = Vec::new();
                        let mut at = 0usize;
                        let read = part.len().min((base_pages * PAGE).saturating_sub(start));
                        while at < read {
                            let len = (read - at).min(CHUNK);
                            let first = (start + at) / PAGE;
                            let pages = len / PAGE;
                            let moved = (first..first + pages).filter(|page| second(*page)).count();
                            if moved < pages {
                                read_full(fds[0], &mut part[at..at + len], (start + at) as u64)?;
                            }
                            if moved == pages {
                                read_full(fds[1], &mut part[at..at + len], (start + at) as u64)?;
                            } else if moved > 0 {
                                spare.clear();
                                spare.resize(len, 0u8);
                                read_full(fds[1], spare.as_mut_slice(), (start + at) as u64)?;
                                for page in (0..pages).filter(|page| second(first + *page)) {
                                    part[at + page * PAGE..at + page * PAGE + PAGE].copy_from_slice(&spare[page * PAGE..page * PAGE + PAGE]);
                                }
                            }
                            at += len;
                        }
                        let mut folded = 0u64;
                        let mut page = 0usize;
                        while page < sums.len() {
                            let fresh = page_hash(start / PAGE + page, &part[page * PAGE..page * PAGE + PAGE]);
                            sums[page] = fresh;
                            folded ^= fresh;
                            page += 1;
                        }
                        Ok(folded)
                    })
                })
                .collect();
            handles.into_iter().map(|handle| handle.join().unwrap_or(Err(Error::Poisoned))).collect()
        });
        let mut sum = 0u64;
        for lane in lanes {
            sum ^= lane?;
        }
        frontier.sums = sums;
        frontier.sum = sum;
        frontier.adopt_slots(slots);
        for fd in fds {
            let len = io(sysraw::file::size(fd))? as usize;
            frontier.written_up_to((len + PAGE - 1) / PAGE);
        }
        let mut word = 0usize;
        while word < frontier.touched.len() {
            frontier.touched[word] = 0;
            word += 1;
        }
        Ok(frontier)
    }

    pub fn patch_pages(&mut self, mut data: &[u8]) -> Result<(), Error> {
        let corrupt = Error::Corrupt(CORRUPT_FRONTIER);
        let end = self.pages_in_use() * PAGE;
        let bytes = Arc::get_mut(&mut self.arena).ok_or(Error::Lent)?;
        let bytes = &mut unsafe { bytes.as_mut_slice() }[..end];
        while !data.is_empty() {
            let (id, mask, payload, rest) = patch::patch(data).ok_or(corrupt)?;
            let at = id as usize * PAGE;
            let page = bytes.get_mut(at..).and_then(|part| part.first_chunk_mut::<PAGE>()).ok_or(corrupt)?;
            patch::apply(page, mask, payload).ok_or(corrupt)?;
            mark(&mut self.journaled, id as usize);
            data = rest;
        }
        Ok(())
    }

    pub fn verify_patches(&mut self, expected: u64) -> Result<(), Error> {
        if !self.journaled.is_empty() {
            let per = lane_span(self.pages_in_use() * PAGE) / PAGE;
            let bytes = unsafe { self.arena.as_slice() };
            let journaled = self.journaled.as_slice();
            let lanes = std::thread::scope(|scope| {
                let handles: Vec<_> = self.sums.chunks_mut(per).enumerate().map(|(lane, sums)| {
                    scope.spawn(move || {
                        let first = lane * per / 64;
                        let words = (sums.len() + 63) / 64;
                        let mut delta = 0;
                        for (word, mut bits) in journaled.get(first..).unwrap_or(&[]).iter().copied().take(words).enumerate() {
                            while bits != 0 {
                                let index = word * 64 + bits.trailing_zeros() as usize;
                                let page = lane * per + index;
                                let fresh = page_hash(page, &bytes[page * PAGE..page * PAGE + PAGE]);
                                delta ^= sums[index] ^ fresh;
                                sums[index] = fresh;
                                bits &= bits - 1;
                            }
                        }
                        delta
                    })
                }).collect();
                handles.into_iter().map(|handle| handle.join().map_err(|_| Error::Poisoned)).collect::<Vec<_>>()
            });
            for delta in lanes {
                self.sum ^= delta?;
            }
        }
        if self.sum != expected {
            return Err(Error::Corrupt(CORRUPT_FRONTIER));
        }
        Ok(())
    }

    pub fn save(&self, path_with_nul: &[u8], stamp: u64) -> Result<(), Error> {
        let fd = io(sys::file::openat(AT_FDCWD, path_with_nul, O_RDWR | O_CREAT | O_CLOEXEC, 0o644))?;
        let result = self.save_to(fd, stamp);
        let _ = sys::file::close(fd);
        result
    }

    fn save_to(&self, fd: i32, stamp: u64) -> Result<(), Error> {
        let mut head = vec![0u8; SNAPSHOT_HEADER];
        for shape in self.tries.iter() {
            head.extend_from_slice(&snapshot::shape_line(shape.depth, shape.base));
        }
        io(sys::file::ftruncate(fd, 0))?;
        let payload_at = head.len() as u64;
        let used = self.used;
        let bytes = &self.bytes()[0..used];
        let per = lane_span(used);
        let lanes: Vec<Result<Vec<u64>, Error>> = std::thread::scope(|scope| {
            let handles: Vec<_> = bytes
                .chunks(per)
                .enumerate()
                .map(|(lane, part)| {
                    scope.spawn(move || -> Result<Vec<u64>, Error> {
                        let start = lane * per;
                        let mut sums = Vec::new();
                        let mut at = 0usize;
                        while at < part.len() {
                            let len = if part.len() - at < CHUNK { part.len() - at } else { CHUNK };
                            sums.push(wide_sum(&part[at..at + len]));
                            write_all(fd, &part[at..at + len], payload_at + (start + at) as u64)?;
                            at += len;
                        }
                        Ok(sums)
                    })
                })
                .collect();
            handles.into_iter().map(|handle| handle.join().unwrap_or(Err(Error::Poisoned))).collect()
        });
        let sum = fold_sums(lanes)?;
        io(sys::file::fsync(fd))?;
        snapshot::seal(head.as_mut_slice(), stamp, self.used, self.tries.len(), sum).ok_or(Error::Corrupt(CORRUPT_FRONTIER))?;
        write_all(fd, head.as_slice(), 0)?;
        io(sys::file::fsync(fd))
    }

    pub fn load(path_with_nul: &[u8], capacity: usize, backing: PageBacking) -> Result<(Frontier, u64), Error> {
        let fd = io(sys::file::openat(AT_FDCWD, path_with_nul, O_RDONLY | O_CLOEXEC, 0))?;
        let result = Frontier::load_from(fd, capacity, backing);
        let _ = sys::file::close(fd);
        result
    }

    fn load_from(fd: i32, capacity: usize, backing: PageBacking) -> Result<(Frontier, u64), Error> {
        let corrupt = Error::Corrupt(CORRUPT_FRONTIER);
        let mut fixed = [0u8; SNAPSHOT_HEADER];
        if read_full(fd, fixed.as_mut_slice(), 0)? != SNAPSHOT_HEADER {
            return Err(corrupt);
        }
        let len = snapshot::header_len(&fixed, capacity).ok_or(corrupt)?;
        if len as u64 > io(sysraw::file::size(fd))? {
            return Err(corrupt);
        }
        let mut head = vec![0u8; len];
        if read_full(fd, head.as_mut_slice(), 0)? != head.len() {
            return Err(corrupt);
        }
        let (stamp, used, count, expected) = snapshot::decode(head.as_slice(), capacity).ok_or(corrupt)?;
        let mut frontier = Frontier::new(if capacity == 0 { 64 } else { capacity }, backing)?;
        let mut index = 0usize;
        while index < count {
            let depth = snapshot::depth_at(head.as_slice(), SNAPSHOT_HEADER, index, frontier.used).ok_or(corrupt)?;
            let shape = layout(depth, frontier.used);
            if shape.end > used {
                return Err(corrupt);
            }
            frontier.used = shape.end;
            frontier.tries.push(shape);
            index += 1;
        }
        if frontier.used != used {
            return Err(corrupt);
        }
        let payload_at = head.len() as u64;
        let per = lane_span(used);
        let bytes = &mut frontier.unshared()?[0..used];
        let lanes: Vec<Result<Vec<u64>, Error>> = std::thread::scope(|scope| {
            let handles: Vec<_> = bytes
                .chunks_mut(per)
                .enumerate()
                .map(|(lane, part)| {
                    scope.spawn(move || -> Result<Vec<u64>, Error> {
                        let start = lane * per;
                        let mut sums = Vec::new();
                        let mut at = 0usize;
                        while at < part.len() {
                            let len = if part.len() - at < CHUNK { part.len() - at } else { CHUNK };
                            if read_full(fd, &mut part[at..at + len], payload_at + (start + at) as u64)? != len {
                                return Err(Error::Corrupt(CORRUPT_FRONTIER));
                            }
                            sums.push(wide_sum(&part[at..at + len]));
                            at += len;
                        }
                        Ok(sums)
                    })
                })
                .collect();
            handles.into_iter().map(|handle| handle.join().unwrap_or(Err(Error::Poisoned))).collect()
        });
        let sum = fold_sums(lanes)?;
        if sum != expected {
            return Err(corrupt);
        }
        Ok((frontier, stamp))
    }
}
