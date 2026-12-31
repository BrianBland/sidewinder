use crate::codec::{get_u64, put_u64, wide_sum};
use crate::io::{CORRUPT_FRONTIER, Error, Fault, copy_bytes, io, read_full, write_all};
use crate::merger::Merger;
use sys::numbers::{AT_FDCWD, EIO, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR};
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
use ::record::snapshot::{self, SNAPSHOT_HEADER};

pub const TAG_EMPTY: u8 = 0;
pub const TAG_HASH: u8 = 32;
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

#[derive(Clone, Copy)]
struct Entry {
    shape: Layout,
    noted: bool,
}

#[derive(Clone, Copy)]
pub struct TrieRead<'a> {
    bytes: &'a [u8],
    shape: Layout,
    fault: &'a Fault,
}

const EMPTY_REF: [u8; REF_SIZE] = [0u8; REF_SIZE];
const EMPTY_TAGS: [u8; FANOUT] = [0u8; FANOUT];
const EMPTY_REFS: [u8; FANOUT_BYTES] = [0u8; FANOUT_BYTES];
const EMPTY_PAGE: [u8; PAGE] = [0u8; PAGE];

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

    pub fn get(&self, depth: usize, index: usize) -> (u8, &'a [u8]) {
        let (Some(at), Some(tag_at)) = (self.shape.ref_offset(depth, index), self.shape.tag_offset(depth, index)) else {
            self.fault.trip();
            return (0, EMPTY_REF.as_slice());
        };
        let (Some(&tag), Some(reference)) = (self.bytes.get(tag_at), self.bytes.get(at..at + REF_SIZE)) else {
            self.fault.trip();
            return (0, EMPTY_REF.as_slice());
        };
        (tag, reference)
    }

    pub fn children(&self, depth: usize, index: usize) -> (&'a [u8], &'a [u8]) {
        let Some((tags, refs)) = self.shape.children_offsets(depth, index) else {
            self.fault.trip();
            return (EMPTY_TAGS.as_slice(), EMPTY_REFS.as_slice());
        };
        let (Some(tag_slice), Some(ref_slice)) = (self.bytes.get(tags..tags + FANOUT), self.bytes.get(refs..refs + FANOUT_BYTES)) else {
            self.fault.trip();
            return (EMPTY_TAGS.as_slice(), EMPTY_REFS.as_slice());
        };
        (tag_slice, ref_slice)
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

    fn copy(&self, at: usize, out: &mut [u8]) {
        if at % 8 != 0 || out.len() % 8 != 0 {
            self.fault.trip();
            return;
        }
        let words = unsafe { self.arena.words() };
        for (index, dst) in out.chunks_exact_mut(8).enumerate() {
            let Some(slot) = words.get(at / 8 + index) else {
                self.fault.trip();
                return;
            };
            let Some(chunk) = dst.first_chunk_mut::<8>() else {
                self.fault.trip();
                return;
            };
            *chunk = slot.load(Ordering::Relaxed).to_le_bytes();
        }
    }

    pub fn children(&self, place: &Place, depth: usize, index: usize, tags: &mut [u8; FANOUT], refs: &mut [u8; FANOUT_BYTES]) {
        let Some(shape) = layout::build(place.depth, place.base()) else {
            self.fault.trip();
            return;
        };
        let Some((tags_at, refs_at)) = shape.children_offsets(depth, index) else {
            self.fault.trip();
            return;
        };
        self.copy(tags_at, tags.as_mut_slice());
        self.copy(refs_at, refs.as_mut_slice());
    }

    pub fn top(&self, place: &Place) -> (u8, [u8; REF_SIZE]) {
        let Some(shape) = layout::build(place.depth, place.base()) else {
            self.fault.trip();
            return (0, EMPTY_REF);
        };
        let (Some(tag_at), Some(ref_at)) = (shape.tag_offset(0, 0), shape.ref_offset(0, 0)) else {
            self.fault.trip();
            return (0, EMPTY_REF);
        };
        let mut tag = [0u8; 8];
        let mut reference = [0u8; REF_SIZE];
        self.copy(tag_at, tag.as_mut_slice());
        self.copy(ref_at, reference.as_mut_slice());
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

fn mark(words: &mut Vec<u64>, page: usize, fault: &Fault) {
    let word = page / 64;
    if words.len() <= word {
        words.resize(word + 1, 0);
    }
    match words.get_mut(word) {
        Some(slot) => *slot |= 1u64 << (page % 64),
        None => fault.trip(),
    }
}

fn page_mix(index: usize) -> u64 {
    (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(17)
}

pub fn page_hash(index: usize, bytes: &[u8]) -> u64 {
    wide_sum(bytes) ^ page_mix(index)
}

impl Frontier {
    pub fn new(capacity: usize, backing: PageBacking) -> Result<Frontier, Error> {
        let arena = Arc::new(io(HugeArena::starting_at(capacity, backing))?);
        let mut touched = Vec::new();
        touched.resize(arena.len() / PAGE / 64 + 1, 0u64);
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

    #[cold]
    #[inline(never)]
    pub fn trip_fault(&self) {
        self.fault.trip();
    }

    pub fn merge_pages(&mut self, breath: Duration) {
        let arena = Arc::clone(&self.arena);
        self.merger = Merger::start(self.used.min(arena.len()) / PAGE_2M, breath, move |block| arena.collapse(block * PAGE_2M).is_ok());
    }

    pub fn merged_pages(&self) -> (usize, usize) {
        match self.merger.as_ref() {
            Some(merger) => merger.counts(),
            None => (0, 0),
        }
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
        match layout::bytes_for(depth) {
            Some(bytes) => bytes,
            None => usize::MAX,
        }
    }

    pub fn room(&self, depth: usize) -> bool {
        match layout::build(depth, self.used) {
            Some(shape) => self.used <= self.limit && shape.end - self.used <= (self.limit - self.used) / 2,
            None => false,
        }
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
        match self.tries.get_mut(trie as usize) {
            Some(entry) => entry.noted = on,
            None => self.fault.trip(),
        }
    }

    pub fn slot(&self, page: usize) -> usize {
        if page >= self.pages_in_use() {
            self.fault.trip();
            return 0;
        }
        match self.slots.get(page / 64) {
            Some(word) => ((word >> (page % 64) as u32) & 1) as usize,
            None => 0,
        }
    }

    pub fn flip_slots(&mut self, pages: &[u32]) {
        let in_use = self.pages_in_use();
        let words = self.slot_words();
        if self.slots.len() < words {
            self.slots.resize(words, 0u64);
        }
        for &page in pages.iter() {
            if page as usize >= in_use {
                self.fault.trip();
                return;
            }
            match self.slots.get_mut(page as usize / 64) {
                Some(slot) => *slot ^= 1u64 << (page % 64),
                None => {
                    self.fault.trip();
                    return;
                }
            }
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
        match self.tries.get(trie as usize) {
            Some(entry) => entry.shape.depth,
            None => {
                self.fault.trip();
                0
            }
        }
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
        Window { arena: Arc::clone(&self.arena), fault: self.fault.clone() }
    }

    pub fn place(&self, trie: u32) -> Place {
        match self.tries.get(trie as usize) {
            Some(entry) => Place::new(entry.shape.depth, entry.shape.base),
            None => {
                self.fault.trip();
                Place::new(0, 0)
            }
        }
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
        let mut total = 0usize;
        for &id in pages.iter() {
            match masks.get(id as usize) {
                Some(&mask) => total += patch::PATCH_HEADER + mask.count_ones() as usize * patch::PATCH_BYTES,
                None => {
                    self.fault.trip();
                    return total;
                }
            }
        }
        total
    }

    pub fn compact_patches(&mut self, mut pages: Vec<u32>) -> Vec<u32> {
        for page in pages.iter() {
            mark(&mut self.journaled, *page as usize, &self.fault);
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
        if self.is_faulted() {
            basket.drop_all();
            return;
        }
        let in_use = self.pages_in_use();
        let mut pending: Vec<u64> = Vec::new();
        pending.resize((in_use + 63) / 64, 0u64);
        for &page in pages.iter() {
            if page as usize >= in_use {
                self.fault.trip();
                basket.drop_all();
                return;
            }
            let Some(slot) = pending.get_mut(page as usize / 64) else {
                self.fault.trip();
                basket.drop_all();
                return;
            };
            let bit = 1u64 << (page % 64);
            if *slot & bit != 0 {
                self.fault.trip();
                basket.drop_all();
                return;
            }
            *slot |= bit;
        }
        self.keeper = Some(Keeper { pending, journal, left: pages.len(), cursor: 0, chunk: Kept::default(), basket });
        self.keep_some(0, 0, false);
    }

    #[cfg(test)]
    pub fn keep_with_extra_left(&mut self, pages: &[u32], basket: Arc<Basket>, extra: usize) {
        self.keep_image(pages, basket, false);
        if let Some(keeper) = self.keeper.as_mut() {
            keeper.left += extra;
        }
    }

    pub fn keeping(&self) -> bool {
        self.keeper.is_some()
    }

    fn keep_page(&mut self, keeper: &mut Keeper, page: usize) -> bool {
        let Some(slot) = keeper.pending.get_mut(page / 64) else {
            self.fault.trip();
            keeper.basket.drop_all();
            return false;
        };
        let bit = 1u64 << (page % 64) as u32;
        if *slot & bit == 0 || keeper.left == 0 {
            self.fault.trip();
            keeper.basket.drop_all();
            return false;
        }
        *slot &= !bit;
        keeper.left -= 1;
        let Some((start, end)) = layout::page_range(page, self.pages_in_use(), self.bytes().len()) else {
            self.fault.trip();
            keeper.basket.drop_all();
            return false;
        };
        let mask_out = match self.masks.as_mut() {
            Some(masks) => {
                let Some(mask_slot) = masks.get_mut(page) else {
                    self.fault.trip();
                    keeper.basket.drop_all();
                    return false;
                };
                Some(std::mem::take(mask_slot))
            }
            None => None,
        };
        let Some(slice) = self.bytes().get(start..end) else {
            self.fault.trip();
            keeper.basket.drop_all();
            return false;
        };
        keeper.chunk.pages.push(page as u32);
        keeper.chunk.bytes.extend_from_slice(slice);
        if let Some(mask) = mask_out {
            if keeper.journal {
                keeper.chunk.masks.push(mask);
                mark(&mut self.journaled, page, &self.fault);
            }
        }
        true
    }

    pub fn keep_some(&mut self, most: usize, reserve: usize, wait: bool) -> usize {
        let Some(mut keeper) = self.keeper.take() else { return 0 };
        if self.is_faulted() {
            keeper.basket.drop_all();
            return 0;
        }
        let mut copied = 0usize;
        while keeper.left > 0 && (wait || (copied < most && keeper.basket.has_room(reserve))) {
            if keeper.pending.is_empty() {
                self.fault.trip();
                keeper.basket.drop_all();
                return 0;
            }
            let mut spins = 0usize;
            while spins < keeper.pending.len() {
                let Some(&word) = keeper.pending.get(keeper.cursor) else {
                    self.fault.trip();
                    keeper.basket.drop_all();
                    return 0;
                };
                if word != 0 {
                    break;
                }
                keeper.cursor = if keeper.cursor + 1 < keeper.pending.len() { keeper.cursor + 1 } else { 0 };
                spins += 1;
            }
            let Some(&bits) = keeper.pending.get(keeper.cursor) else {
                self.fault.trip();
                keeper.basket.drop_all();
                return 0;
            };
            if bits == 0 {
                self.fault.trip();
                keeper.basket.drop_all();
                return 0;
            }
            let page = keeper.cursor * 64 + bits.trailing_zeros() as usize;
            if !self.keep_page(&mut keeper, page) {
                return 0;
            }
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
            if !self.keep_page(&mut keeper, page) {
                return;
            }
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
        for &page in pages.iter() {
            match self.sums.get(page as usize) {
                Some(&old) => sum ^= old,
                None => {
                    self.fault.trip();
                    return sum;
                }
            }
        }
        sum
    }

    fn write_word(&mut self, at: usize, value: u64) {
        if let Some(keeper) = self.keeper.as_ref() {
            let Some(page) = layout::page_of(at, self.used) else {
                self.fault.trip();
                return;
            };
            if keeper.pending.get(page / 64).is_some_and(|word| (word >> (page % 64) as u32) & 1 == 1) {
                self.keep_before_write(page);
            }
        }
        let words = unsafe { self.arena.words() };
        match words.get(at / 8) {
            Some(slot) => slot.store(value, Ordering::Relaxed),
            None => self.fault.trip(),
        }
    }

    fn note_patch(&mut self, at: usize) {
        if let Some(masks) = self.masks.as_mut() {
            let Some(page) = layout::page_of(at, self.used) else {
                self.fault.trip();
                return;
            };
            match masks.get_mut(page) {
                Some(slot) => *slot |= 1u128 << (at % PAGE / patch::PATCH_BYTES),
                None => self.fault.trip(),
            }
        }
    }

    pub fn tag(&self, trie: u32, depth: usize, index: usize) -> u8 {
        let Some(entry) = self.tries.get(trie as usize) else {
            self.fault.trip();
            return 0;
        };
        let Some(tag_at) = entry.shape.tag_offset(depth, index) else {
            self.fault.trip();
            return 0;
        };
        match self.bytes().get(tag_at) {
            Some(&tag) => tag,
            None => {
                self.fault.trip();
                0
            }
        }
    }

    pub fn get(&self, trie: u32, depth: usize, index: usize) -> (u8, &[u8]) {
        let Some(entry) = self.tries.get(trie as usize) else {
            self.fault.trip();
            return (0, EMPTY_REF.as_slice());
        };
        let (Some(at), Some(tag_at)) = (entry.shape.ref_offset(depth, index), entry.shape.tag_offset(depth, index)) else {
            self.fault.trip();
            return (0, EMPTY_REF.as_slice());
        };
        let bytes = self.bytes();
        let (Some(&tag), Some(reference)) = (bytes.get(tag_at), bytes.get(at..at + REF_SIZE)) else {
            self.fault.trip();
            return (0, EMPTY_REF.as_slice());
        };
        (tag, reference)
    }

    pub fn children(&self, trie: u32, depth: usize, index: usize) -> (&[u8], &[u8]) {
        let Some(entry) = self.tries.get(trie as usize) else {
            self.fault.trip();
            return (EMPTY_TAGS.as_slice(), EMPTY_REFS.as_slice());
        };
        let Some((tags, refs)) = entry.shape.children_offsets(depth, index) else {
            self.fault.trip();
            return (EMPTY_TAGS.as_slice(), EMPTY_REFS.as_slice());
        };
        let bytes = self.bytes();
        let (Some(tag_slice), Some(ref_slice)) = (bytes.get(tags..tags + FANOUT), bytes.get(refs..refs + FANOUT_BYTES)) else {
            self.fault.trip();
            return (EMPTY_TAGS.as_slice(), EMPTY_REFS.as_slice());
        };
        (tag_slice, ref_slice)
    }

    pub fn set(&mut self, trie: u32, depth: usize, index: usize, tag: u8, reference: &[u8]) {
        self.put(trie, depth, index, tag, reference);
        if depth > 0 {
            self.mark_dirty(trie, depth - 1, index >> 4);
        }
    }

    pub fn reader(&self, trie: u32) -> TrieRead<'_> {
        let shape = match self.tries.get(trie as usize) {
            Some(entry) => entry.shape,
            None => {
                self.fault.trip();
                Layout { depth: 0, base: 0, refs: [0; MAX_DEPTH + 1], tags: [0; MAX_DEPTH + 1], dirty: [0; MAX_DEPTH + 1], end: 0 }
            }
        };
        TrieRead { bytes: self.bytes(), shape, fault: &self.fault }
    }

    pub fn put(&mut self, trie: u32, depth: usize, index: usize, tag: u8, reference: &[u8]) {
        let Some(&entry) = self.tries.get(trie as usize) else {
            self.fault.trip();
            return;
        };
        let (Some(at), Some(tag_at)) = (entry.shape.ref_offset(depth, index), entry.shape.tag_offset(depth, index)) else {
            self.fault.trip();
            return;
        };
        let len = (tag as usize).min(REF_SIZE);
        if reference.len() < len {
            self.fault.trip();
            return;
        }
        let mut padded = [0u8; REF_SIZE];
        if len > 0 {
            let (Some(dst), Some(src)) = (padded.get_mut(0..len), reference.get(0..len)) else {
                self.fault.trip();
                return;
            };
            if copy_bytes(dst, src).is_none() {
                self.fault.trip();
                return;
            }
        }
        let mut word = 0usize;
        while word < REF_SIZE / 8 {
            self.write_word(at + word * 8, get_u64(padded.as_slice(), word * 8));
            word += 1;
        }
        let tag_word = tag_at / 8 * 8;
        if tag_word + 8 > self.bytes().len() {
            self.fault.trip();
            return;
        }
        let shift = (tag_at % 8 * 8) as u32;
        let old = get_u64(self.bytes(), tag_word);
        let fresh = (old & !(0xffu64 << shift)) | (tag as u64) << shift;
        if fresh != old {
            self.write_word(tag_at, fresh);
            self.note_patch(tag_at);
        }
        self.note_patch(at);
        self.touch(at, REF_SIZE);
        self.touch(tag_at, 1);
        if entry.noted {
            self.notes.push((trie, depth as u8, index));
        }
    }

    pub fn mark_dirty(&mut self, trie: u32, depth: usize, index: usize) {
        let Some(&entry) = self.tries.get(trie as usize) else {
            self.fault.trip();
            return;
        };
        let mut level = depth;
        let mut node = index;
        loop {
            let Some((at, bit)) = entry.shape.dirty_word(level, node) else {
                self.fault.trip();
                return;
            };
            if at + 8 > self.bytes().len() {
                self.fault.trip();
                return;
            }
            let word = get_u64(self.bytes(), at);
            if word & bit != 0 {
                return;
            }
            self.write_word(at, word | bit);
            self.note_patch(at);
            match self.touched.get_mut(at / PAGE / 64) {
                Some(slot) => *slot |= 1u64 << ((at / PAGE) % 64) as u32,
                None => {
                    self.fault.trip();
                    return;
                }
            }
            if level == 0 {
                return;
            }
            level -= 1;
            node >>= 4;
        }
    }

    pub fn is_dirty(&self, trie: u32, depth: usize, index: usize) -> bool {
        let Some(entry) = self.tries.get(trie as usize) else {
            self.fault.trip();
            return false;
        };
        let Some((at, bit)) = entry.shape.dirty_word(depth, index) else {
            self.fault.trip();
            return false;
        };
        if at + 8 > self.bytes().len() {
            self.fault.trip();
            return false;
        }
        get_u64(self.bytes(), at) & bit != 0
    }

    pub fn next_dirty(&self, trie: u32, depth: usize, from: usize) -> Option<usize> {
        let Some(entry) = self.tries.get(trie as usize) else {
            self.fault.trip();
            return None;
        };
        let (Some((dirty_base, words)), Some(nodes)) = (entry.shape.dirty_words(depth), layout::level_nodes(depth)) else {
            self.fault.trip();
            return None;
        };
        if from >= nodes {
            return None;
        }
        let bytes = self.bytes();
        if dirty_base + words * 8 > bytes.len() {
            self.fault.trip();
            return None;
        }
        let mut word_index = from / 64;
        let mut word = get_u64(bytes, dirty_base + word_index * 8) & (0xffff_ffff_ffff_ffffu64 << (from % 64) as u32);
        loop {
            if word != 0 {
                let node = word_index * 64 + word.trailing_zeros() as usize;
                return if node < nodes { Some(node) } else { None };
            }
            word_index += 1;
            if word_index >= words {
                return None;
            }
            word = get_u64(bytes, dirty_base + word_index * 8);
        }
    }

    pub fn dirty_nodes(&self, trie: u32, depth: usize, out: &mut Vec<usize>, scratch: &mut Vec<usize>) {
        out.clear();
        let Some(entry) = self.tries.get(trie as usize) else {
            self.fault.trip();
            return;
        };
        if depth > entry.shape.depth {
            self.fault.trip();
            return;
        }
        let Some((dirty0, _)) = entry.shape.dirty_word(0, 0) else {
            self.fault.trip();
            return;
        };
        let bytes = self.bytes();
        if dirty0 + 8 > bytes.len() {
            self.fault.trip();
            return;
        }
        if get_u64(bytes, dirty0) & 1 == 0 {
            return;
        }
        out.push(0);
        let mut level = 1usize;
        while level <= depth {
            let Some((dirty_base, words)) = entry.shape.dirty_words(level) else {
                self.fault.trip();
                out.clear();
                return;
            };
            if dirty_base + words * 8 > bytes.len() {
                self.fault.trip();
                out.clear();
                return;
            }
            scratch.clear();
            for &parent in out.iter() {
                let first = parent * 16;
                let Some((at, _)) = entry.shape.dirty_word(level, first) else {
                    self.fault.trip();
                    out.clear();
                    return;
                };
                let word = get_u64(bytes, at);
                let mut bits = (word >> (first % 64) as u32) & 0xffff;
                while bits != 0 {
                    scratch.push(first + bits.trailing_zeros() as usize);
                    bits &= bits - 1;
                }
            }
            std::mem::swap(out, scratch);
            level += 1;
        }
    }

    pub fn clear_nodes(&mut self, trie: u32, depth: usize, nodes: &[usize]) {
        let Some(&entry) = self.tries.get(trie as usize) else {
            self.fault.trip();
            return;
        };
        for &node in nodes.iter() {
            let Some((at, bit)) = entry.shape.dirty_word(depth, node) else {
                self.fault.trip();
                return;
            };
            if at + 8 > self.bytes().len() {
                self.fault.trip();
                return;
            }
            let word = get_u64(self.bytes(), at) & !bit;
            self.write_word(at, word);
            self.note_patch(at);
            match self.touched.get_mut(at / PAGE / 64) {
                Some(slot) => *slot |= 1u64 << ((at / PAGE) % 64) as u32,
                None => {
                    self.fault.trip();
                    return;
                }
            }
        }
    }

    pub fn clear_dirty(&mut self, trie: u32, depth: usize) {
        let Some(&entry) = self.tries.get(trie as usize) else {
            self.fault.trip();
            return;
        };
        let Some((at, words)) = entry.shape.dirty_words(depth) else {
            self.fault.trip();
            return;
        };
        if at + words * 8 > self.bytes().len() {
            self.fault.trip();
            return;
        }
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
        let (Some(mut page), Some(last)) = (layout::page_of(at, self.used), layout::page_of(at + len - 1, self.used)) else {
            self.fault.trip();
            return;
        };
        while page <= last {
            match self.touched.get_mut(page / 64) {
                Some(slot) => *slot |= 1u64 << (page % 64) as u32,
                None => {
                    self.fault.trip();
                    return;
                }
            }
            page += 1;
        }
    }

    pub fn pages_in_use(&self) -> usize {
        (self.used + PAGE - 1) / PAGE
    }

    pub fn take_touched(&mut self) -> Vec<u32> {
        let pages = self.pages_in_use();
        let mut out: Vec<u32> = Vec::new();
        for (word, slot) in self.touched.iter_mut().enumerate() {
            let mut bits = *slot;
            *slot = 0;
            while bits != 0 {
                let page = word * 64 + bits.trailing_zeros() as usize;
                if page < pages {
                    out.push(page as u32);
                }
                bits &= bits - 1;
            }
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
        if pages.len() != fresh.len() {
            self.fault.trip();
            return self.sum;
        }
        let wanted = self.pages_in_use();
        if self.sums.len() < wanted {
            self.sums.resize(wanted, 0u64);
        }
        for (&page, &sum) in pages.iter().zip(fresh.iter()) {
            match self.sums.get_mut(page as usize) {
                Some(slot) => {
                    self.sum ^= *slot ^ sum;
                    *slot = sum;
                }
                None => {
                    self.fault.trip();
                    return self.sum;
                }
            }
        }
        self.sum
    }

    pub fn page_sum(&self, index: usize) -> u64 {
        match self.sums.get(index) {
            Some(&sum) => sum,
            None => {
                self.fault.trip();
                0
            }
        }
    }

    pub fn page(&self, index: usize) -> &[u8] {
        let Some((start, end)) = layout::page_range(index, self.pages_in_use(), self.bytes().len()) else {
            self.fault.trip();
            return EMPTY_PAGE.as_slice();
        };
        match self.bytes().get(start..end) {
            Some(slice) => slice,
            None => {
                self.fault.trip();
                EMPTY_PAGE.as_slice()
            }
        }
    }

    pub fn reseal(&mut self, pages: &[u32]) -> u64 {
        let wanted = self.pages_in_use();
        if self.sums.len() < wanted {
            self.sums.resize(wanted, 0u64);
        }
        for &page in pages.iter() {
            let page = page as usize;
            let fresh = page_hash(page, self.page(page));
            match self.sums.get_mut(page) {
                Some(slot) => {
                    self.sum ^= *slot ^ fresh;
                    *slot = fresh;
                }
                None => {
                    self.fault.trip();
                    return self.sum;
                }
            }
        }
        self.sum
    }

    pub fn seal_all(&mut self) -> u64 {
        let wanted = self.pages_in_use();
        self.sums.clear();
        self.sums.resize(wanted, 0u64);
        self.sum = 0;
        let bytes = unsafe { self.arena.as_slice() };
        for (page, slot) in self.sums.iter_mut().enumerate() {
            let Some((start, end)) = layout::page_range(page, wanted, bytes.len()) else {
                self.fault.trip();
                return self.sum;
            };
            let Some(slice) = bytes.get(start..end) else {
                self.fault.trip();
                return self.sum;
            };
            let fresh = page_hash(page, slice);
            *slot = fresh;
            self.sum ^= fresh;
        }
        self.touched.fill(0);
        self.sealed = true;
        self.sum
    }

    pub fn meta_len(&self) -> usize {
        16 + self.tries.len() * META_ENTRY
    }

    pub fn meta(&self, out: &mut [u8]) {
        if out.len() < self.meta_len() {
            self.fault.trip();
            return;
        }
        put_u64(out, 0, self.used as u64);
        put_u64(out, 8, self.tries.len() as u64);
        let Some(rest) = out.get_mut(16..) else {
            self.fault.trip();
            return;
        };
        for (index, slot) in rest.chunks_exact_mut(META_ENTRY).take(self.tries.len()).enumerate() {
            let line = self.shape_line(index);
            if copy_bytes(slot, line.as_slice()).is_none() {
                self.fault.trip();
                return;
            }
        }
    }

    pub fn shape_line(&self, trie: usize) -> [u8; META_ENTRY] {
        match self.tries.get(trie) {
            Some(entry) => snapshot::shape_line(entry.shape.depth, entry.shape.base),
            None => {
                self.fault.trip();
                [0u8; META_ENTRY]
            }
        }
    }

    pub fn write_pages(&self, fd: i32, pages: &[u32]) -> Result<(), Error> {
        self.check_fault()?;
        let mut index = 0usize;
        while let Some(&first_id) = pages.get(index) {
            let first = first_id as usize;
            let mut end = first + 1;
            index += 1;
            while pages.get(index).is_some_and(|&page| page as usize == end) && end - first < CHUNK / PAGE {
                end += 1;
                index += 1;
            }
            let slice = self.bytes().get(first * PAGE..end * PAGE).ok_or(Error::TooLarge)?;
            write_all(fd, slice, (first * PAGE) as u64)?;
        }
        Ok(())
    }

    pub fn write_all_pages(&self, fd: i32) -> Result<(), Error> {
        self.check_fault()?;
        let end = self.pages_in_use() * PAGE;
        let all = self.bytes().get(0..end).ok_or(Error::TooLarge)?;
        for (index, chunk) in all.chunks(CHUNK).enumerate() {
            write_all(fd, chunk, (index * CHUNK) as u64)?;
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
            let shape = layout::build(depth, frontier.used).ok_or(corrupt)?;
            if shape.end > used {
                return Err(corrupt);
            }
            frontier.used = shape.end;
            frontier.tries.push(Entry { shape, noted: false });
            index += 1;
        }
        if frontier.used != used || frontier.pages_in_use() * PAGE > frontier.arena.len() {
            return Err(corrupt);
        }
        let end = frontier.pages_in_use() * PAGE;
        let base_pages = match base_pages {
            Some(pages) => pages,
            None => end / PAGE,
        };
        if base_pages > end / PAGE {
            return Err(corrupt);
        }
        let per = lane_span(end);
        let mut sums: Vec<u64> = Vec::new();
        sums.resize(end / PAGE, 0u64);
        let bytes = frontier.unshared()?.get_mut(0..end).ok_or(corrupt)?;
        if per == 0 || per % PAGE != 0 || bytes.len() != sums.len() * PAGE {
            return Err(corrupt);
        }
        let lanes: Vec<Result<u64, Error>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            let mut results = Vec::new();
            for (lane, (part, sums)) in bytes.chunks_mut(per).zip(sums.chunks_mut(per / PAGE)).enumerate() {
                let work = move || -> Result<u64, Error> {
                    let start = lane * per;
                    let second = |page: usize| slots.get(page / 8).is_some_and(|byte| byte >> (page % 8) as u32 & 1 == 1);
                    let mut spare: Vec<u8> = Vec::new();
                    let mut at = 0usize;
                    let read = part.len().min((base_pages * PAGE).saturating_sub(start));
                    while at < read {
                        let len = (read - at).min(CHUNK);
                        let first = (start + at) / PAGE;
                        let pages = len / PAGE;
                        let moved = (first..first + pages).filter(|page| second(*page)).count();
                        let dst = part.get_mut(at..at + len).ok_or(corrupt)?;
                        if moved < pages {
                            read_full(fds[0], dst, (start + at) as u64)?;
                        }
                        if moved == pages {
                            read_full(fds[1], dst, (start + at) as u64)?;
                        } else if moved > 0 {
                            spare.clear();
                            spare.resize(len, 0u8);
                            read_full(fds[1], spare.as_mut_slice(), (start + at) as u64)?;
                            if dst.len() != spare.len() || dst.len() % PAGE != 0 {
                                return Err(corrupt);
                            }
                            for (page, (to, from)) in dst.chunks_exact_mut(PAGE).zip(spare.chunks_exact(PAGE)).enumerate() {
                                if second(first + page) {
                                    copy_bytes(to, from).ok_or(corrupt)?;
                                }
                            }
                        }
                        at += len;
                    }
                    if part.len() != sums.len() * PAGE {
                        return Err(corrupt);
                    }
                    let mut folded = 0u64;
                    for (page, (chunk, slot)) in part.chunks_exact(PAGE).zip(sums.iter_mut()).enumerate() {
                        let fresh = page_hash(start / PAGE + page, chunk);
                        *slot = fresh;
                        folded ^= fresh;
                    }
                    Ok(folded)
                };
                match std::thread::Builder::new().name("frontier-load".to_string()).spawn_scoped(scope, work) {
                    Ok(handle) => handles.push(handle),
                    Err(_) => results.push(Err(Error::Io(EIO))),
                }
            }
            for handle in handles {
                results.push(match handle.join() {
                    Ok(done) => done,
                    Err(_) => Err(Error::Poisoned),
                });
            }
            results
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
        frontier.touched.fill(0);
        Ok(frontier)
    }

    pub fn patch_pages(&mut self, mut data: &[u8]) -> Result<(), Error> {
        self.check_fault()?;
        let corrupt = Error::Corrupt(CORRUPT_FRONTIER);
        let end = self.pages_in_use() * PAGE;
        let bytes = Arc::get_mut(&mut self.arena).ok_or(Error::Lent)?;
        let bytes = unsafe { bytes.as_mut_slice() }.get_mut(..end).ok_or(corrupt)?;
        while !data.is_empty() {
            let (id, mask, payload, rest) = patch::patch(data).ok_or(corrupt)?;
            let at = id as usize * PAGE;
            let page = bytes.get_mut(at..).and_then(|part| part.first_chunk_mut::<PAGE>()).ok_or(corrupt)?;
            patch::apply(page, mask, payload).ok_or(corrupt)?;
            mark(&mut self.journaled, id as usize, &self.fault);
            data = rest;
        }
        self.check_fault()
    }

    pub fn verify_patches(&mut self, expected: u64) -> Result<(), Error> {
        self.check_fault()?;
        let corrupt = Error::Corrupt(CORRUPT_FRONTIER);
        if !self.journaled.is_empty() {
            let per = lane_span(self.pages_in_use() * PAGE) / PAGE;
            if per == 0 || per % 64 != 0 {
                return Err(corrupt);
            }
            let bytes = unsafe { self.arena.as_slice() };
            let journaled = self.journaled.as_slice();
            let lanes = std::thread::scope(|scope| {
                let mut handles = Vec::new();
                let mut results = Vec::new();
                for (lane, sums) in self.sums.chunks_mut(per).enumerate() {
                    let work = move || -> Result<u64, Error> {
                        let first = lane * per / 64;
                        let words = (sums.len() + 63) / 64;
                        let mut delta = 0u64;
                        let tail = match journaled.get(first..) {
                            Some(slice) => slice,
                            None => &[],
                        };
                        for (word, mut bits) in tail.iter().copied().take(words).enumerate() {
                            while bits != 0 {
                                let index = word * 64 + bits.trailing_zeros() as usize;
                                let page = lane * per + index;
                                let slice = bytes.get(page * PAGE..page * PAGE + PAGE).ok_or(corrupt)?;
                                let slot = sums.get_mut(index).ok_or(corrupt)?;
                                let fresh = page_hash(page, slice);
                                delta ^= *slot ^ fresh;
                                *slot = fresh;
                                bits &= bits - 1;
                            }
                        }
                        Ok(delta)
                    };
                    match std::thread::Builder::new().name("frontier-sum".to_string()).spawn_scoped(scope, work) {
                        Ok(handle) => handles.push(handle),
                        Err(_) => results.push(Err(Error::Io(EIO))),
                    }
                }
                for handle in handles {
                    results.push(match handle.join() {
                        Ok(done) => done,
                        Err(_) => Err(Error::Poisoned),
                    });
                }
                results
            });
            for delta in lanes {
                self.sum ^= delta?;
            }
        }
        if self.sum != expected {
            return Err(corrupt);
        }
        Ok(())
    }

    pub fn save(&self, path_with_nul: &[u8], stamp: u64) -> Result<(), Error> {
        self.check_fault()?;
        let fd = io(sys::file::openat(AT_FDCWD, path_with_nul, O_RDWR | O_CREAT | O_CLOEXEC, 0o644))?;
        let result = self.save_to(fd, stamp);
        let _ = sys::file::close(fd);
        result
    }

    fn save_to(&self, fd: i32, stamp: u64) -> Result<(), Error> {
        self.check_fault()?;
        let mut head = vec![0u8; SNAPSHOT_HEADER];
        for entry in self.tries.iter() {
            head.extend_from_slice(&snapshot::shape_line(entry.shape.depth, entry.shape.base));
        }
        io(sys::file::ftruncate(fd, 0))?;
        let payload_at = head.len() as u64;
        let used = self.used;
        let bytes = self.bytes().get(0..used).ok_or(Error::Corrupt(CORRUPT_FRONTIER))?;
        let per = lane_span(used);
        let lanes: Vec<Result<Vec<u64>, Error>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            let mut results = Vec::new();
            for (lane, part) in bytes.chunks(per).enumerate() {
                let work = move || -> Result<Vec<u64>, Error> {
                    let start = lane * per;
                    let mut sums = Vec::new();
                    for (index, chunk) in part.chunks(CHUNK).enumerate() {
                        sums.push(wide_sum(chunk));
                        write_all(fd, chunk, payload_at + (start + index * CHUNK) as u64)?;
                    }
                    Ok(sums)
                };
                match std::thread::Builder::new().name("frontier-save".to_string()).spawn_scoped(scope, work) {
                    Ok(handle) => handles.push(handle),
                    Err(_) => results.push(work()),
                }
            }
            for handle in handles {
                results.push(match handle.join() {
                    Ok(done) => done,
                    Err(_) => Err(Error::Poisoned),
                });
            }
            results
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
            let shape = layout::build(depth, frontier.used).ok_or(corrupt)?;
            if shape.end > used {
                return Err(corrupt);
            }
            frontier.used = shape.end;
            frontier.tries.push(Entry { shape, noted: false });
            index += 1;
        }
        if frontier.used != used {
            return Err(corrupt);
        }
        let payload_at = head.len() as u64;
        let per = lane_span(used);
        let bytes = frontier.unshared()?.get_mut(0..used).ok_or(corrupt)?;
        let lanes: Vec<Result<Vec<u64>, Error>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            let mut results = Vec::new();
            for (lane, part) in bytes.chunks_mut(per).enumerate() {
                let work = move || -> Result<Vec<u64>, Error> {
                    let start = lane * per;
                    let mut sums = Vec::new();
                    for (index, chunk) in part.chunks_mut(CHUNK).enumerate() {
                        if read_full(fd, chunk, payload_at + (start + index * CHUNK) as u64)? != chunk.len() {
                            return Err(Error::Corrupt(CORRUPT_FRONTIER));
                        }
                        sums.push(wide_sum(chunk));
                    }
                    Ok(sums)
                };
                match std::thread::Builder::new().name("frontier-read".to_string()).spawn_scoped(scope, work) {
                    Ok(handle) => handles.push(handle),
                    Err(_) => results.push(Err(Error::Io(EIO))),
                }
            }
            for handle in handles {
                results.push(match handle.join() {
                    Ok(done) => done,
                    Err(_) => Err(Error::Poisoned),
                });
            }
            results
        });
        let sum = fold_sums(lanes)?;
        if sum != expected {
            return Err(corrupt);
        }
        Ok((frontier, stamp))
    }
}
