use crate::subtrie::{
    combine, depth_for, encode_account_leaf, encode_slot_leaf, next_depth, prefix_end, prefix_of, prefix_start, root_of,
    root_of_ref, small_id, slot_floor, Fold, Sub, MAX_DEPTH, NODE_BRANCH, NODE_CHAIN, NODE_EMPTY, TAG_BRANCH, TAG_EMPTY, TAG_HASH,
};
use crate::lanes::{Beside, join_tops, merge_accounts, merge_storage, ref_entry, resolve, run_storage, split_close, split_leaf, Split, AccountMerge, AccountOverlay, AccountWork, Batch, Done, Held, Lane, Lent, SlotMerge, SlotWork, TrieDone, TrieWork, Write, MODE_DELETE, MODE_INHERIT, MODE_SET};
use crate::lookout::Lookout;
use crate::memo::{Leaf, MemoKey, Seen, Shelf, SmallMemo};
use crate::pool::Pool;
use crate::sheets::Sheets;
use crate::spill::{open_direct, Spill};
use crate::stream::Stream;
use coil::frontier::{Basket, Place, PAGE, patch};
use coil::view::Miss;
use crate::table::{Signs, Table, TrieState, LINE};
use coil::changes::{AccountChange, SlotChange};
use coil::codec::{checksum, compare, get_u64, put_u64};
use coil::io::{path, read_full, write_all};
use coil::{AccountValue, ChangeSet, Frontier, Leaves, Lull, Reach, Store, EMPTY_STORAGE_ROOT};
use keccak::keccak256_batch;
use std::cmp::Ordering;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8};
use sys::numbers::{AT_FDCWD, ENOENT, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_RDONLY, O_RDWR};
use sysraw::PageBacking;
use trie::{encode_extension, NodeRef, EMPTY_ROOT};
use u256::U256;

const SIDECAR_MAGIC: u64 = 0x3144_544f_4f52_5753;
const SIDECAR_FIXED: usize = 120;
const SIDECAR2_MAGIC: u64 = 0x3244_544f_4f52_5753;
const SIDECAR3_MAGIC: u64 = 0x3344_544f_4f52_5753;
const SIDECAR4_MAGIC: u64 = 0x3444_544f_4f52_5753;
const PATCH_TAIL: usize = 16;
const PATCH_FILE: &[u8] = b".fpatch";
const PATCH_FRAME: usize = 1 << 20;
pub const SAVE_JOURNAL_BYTES: usize = 1 << 30;
const SIDECAR_TAIL: usize = 32;
const SIDECAR_PLAIN: u8 = 0;
const SIDECAR_JOURNALED: u8 = 2;
const SIDECAR_SLOTTED: u8 = 3;
const SIDECAR_PATCHED: u8 = 4;
const STATE_FILES: [&[u8]; 2] = [b".fstate", b".fstate1"];
const PAGE_FILES: [&[u8]; 2] = [b".fpages", b".fpages1"];
const JOURNAL_MAGIC: u64 = 0x4c4e_524a_4454_4f52;
const JOURNAL_HEADER: usize = 40;
const TABLE_ENTRY: usize = LINE;
const FREE_ENTRY: usize = 8;
const HASH_LANES: usize = 64;
const SCAN_WEIGHT: usize = 48;
const CELL_WEIGHT: usize = 8;
const ACCOUNT_TOP: usize = 1;
const PARTS_PER_LANE: usize = 2;
const ACCOUNT_LANE_MIN: usize = 64;
const STORAGE_TOP: usize = 1;
const STORAGE_SPLIT_MIN: usize = 32;
const ACCOUNT_BATCH: usize = 1 << 16;
const NO_CHANGE: usize = 0xffff_ffff_ffff_ffff;
const UNLIMITED: u64 = 0xffff_ffff_ffff_ffff;
const ZERO_KEY: [u8; 32] = [0u8; 32];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Store(coil::Error),
    Trie(trie::Error),
    InvalidChange,
    OrphanStorage,
    RootMismatch,
    Corrupt,
    Poisoned,
}

fn key_order(left: &[u8; 32], right: &[u8; 32]) -> Ordering {
    let order = compare(left.as_slice(), right.as_slice());
    if order < 0 {
        Ordering::Less
    } else if order > 0 {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

fn os<T>(result: Result<T, sys::Errno>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(errno) => Err(Error::Store(coil::Error::Io(errno.0))),
    }
}

fn open_file(prefix: &[u8], suffix: &[u8], flags: i64) -> Result<i32, Error> {
    let name = path(prefix, suffix);
    os(sys::file::openat(AT_FDCWD, name.as_slice(), flags | O_CLOEXEC, 0o644))
}

fn open_existing(prefix: &[u8], suffix: &[u8]) -> Result<Option<i32>, Error> {
    match open_file(prefix, suffix, O_RDONLY) {
        Ok(fd) => Ok(Some(fd)),
        Err(Error::Store(coil::Error::Io(ENOENT))) => Ok(None),
        Err(error) => Err(error),
    }
}

fn exists(prefix: &[u8], suffix: &[u8]) -> Result<bool, Error> {
    match open_existing(prefix, suffix)? {
        Some(fd) => {
            let _ = sys::file::close(fd);
            Ok(true)
        }
        None => Ok(false),
    }
}

fn replace_file(prefix: &[u8], suffix: &[u8], data: &[u8]) -> Result<(), Error> {
    let fd = open_file(prefix, suffix, O_RDWR | O_CREAT)?;
    let mut result = os(sys::file::ftruncate(fd, 0));
    if result.is_ok() {
        result = stored(write_all(fd, data, 0));
    }
    if result.is_ok() {
        result = os(sys::file::fsync(fd));
    }
    let _ = sys::file::close(fd);
    result
}

fn read_file(prefix: &[u8], suffix: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let fd = match open_existing(prefix, suffix)? {
        Some(fd) => fd,
        None => return Ok(None),
    };
    let len = match sysraw::file::size(fd) {
        Ok(len) => len as usize,
        Err(errno) => {
            let _ = sys::file::close(fd);
            return Err(Error::Store(coil::Error::Io(errno.0)));
        }
    };
    let mut bytes = Vec::new();
    bytes.resize(len, 0u8);
    let read = read_full(fd, bytes.as_mut_slice(), 0);
    let _ = sys::file::close(fd);
    if stored(read)? != len {
        return Err(Error::Corrupt);
    }
    Ok(Some(bytes))
}

fn journal_sum(header: &[u8], indices: &[u8], side: &[u8], pages: u64) -> Result<u64, Error> {
    let head = header.get(0..32).ok_or(Error::Corrupt)?;
    Ok(checksum(head) ^ checksum(indices).rotate_left(3) ^ checksum(side).rotate_left(1) ^ pages.rotate_left(2))
}

struct Side {
    kind: u8,
    fixed: [u8; SIDECAR_FIXED],
    table: Sheets,
    free: Vec<u8>,
    shapes: Sheets,
    slots: Vec<u64>,
    epoch: u64,
    patch_end: u64,
    base_pages: usize,
}

impl Side {
    fn sealed(&self, frontier_sum: u64) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(SIDECAR_FIXED + self.table.len() + self.free.len() + 16 + self.shapes.len() + self.slots.len() * 8 + SIDECAR_TAIL);
        out.extend_from_slice(self.fixed.as_slice());
        self.table.append_to(&mut out);
        out.extend_from_slice(self.free.as_slice());
        if self.kind != SIDECAR_PLAIN {
            out.extend_from_slice(&self.fixed[104..120]);
            self.shapes.append_to(&mut out);
        }
        if self.kind >= SIDECAR_SLOTTED {
            for word in self.slots.iter() {
                out.extend_from_slice(&word.to_le_bytes());
            }
            if self.kind == SIDECAR_PATCHED {
                out.extend_from_slice(&self.patch_end.to_le_bytes());
                out.extend_from_slice(&(self.base_pages as u64).to_le_bytes());
            }
            out.extend_from_slice(&self.epoch.to_le_bytes());
            out.extend_from_slice(&(self.slots.len() as u64).to_le_bytes());
        }
        if self.kind != SIDECAR_PLAIN {
            out.extend_from_slice(&frontier_sum.to_le_bytes());
        }
        let sum = checksum(out.as_slice());
        out.extend_from_slice(&sum.to_le_bytes());
        out
    }
}

fn stored<T>(result: Result<T, coil::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Store(error)),
    }
}

#[derive(Clone, Copy)]
pub struct Config {
    pub account_leaves: u64,
    pub storage_leaves: u64,
    pub arena_bytes: usize,
    pub backing: PageBacking,
    pub account_hint: u64,
    pub eager_storage: bool,
    pub memo_bytes: usize,
    pub root_lanes: usize,
    pub stream_fold: bool,
    pub grow_beside: bool,
    pub grow_leaves: u64,
    pub save_buffer_pages: usize,
    pub save_chunk_pages: usize,
    pub save_journal_bytes: usize,
}

impl Config {
    pub fn new() -> Config {
        Config {
            account_leaves: 1,
            storage_leaves: 8,
            arena_bytes: 1 << 30,
            backing: PageBacking::Transparent,
            account_hint: 0,
            eager_storage: true,
            memo_bytes: 768 << 20,
            root_lanes: 4,
            stream_fold: false,
            grow_beside: false,
            grow_leaves: 256,
            save_buffer_pages: 16_384,
            save_chunk_pages: 256,
            save_journal_bytes: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stats {
    pub slots_refreshed: u64,
    pub leaves_scanned: u64,
    pub leaves_hashed: u64,
    pub nodes_hashed: u64,
    pub chain_recomputes: u64,
    pub whole_recomputes: u64,
    pub fills: u64,
    pub collapses: u64,
    pub storage_tries: u64,
    pub memo_hits: u64,
    pub memo_misses: u64,
    pub prefetch_nanos: u64,
    pub storage_nanos: u64,
    pub account_nanos: u64,
    pub hinted_ranges: u64,
    pub hint_nanos: u64,
    pub settle_nanos: u64,
    pub account_lanes: u64,
    pub storage_lanes: u64,
    pub cell_nodes_hashed: u64,
    pub small_tries: u64,
    pub refused: u64,
    pub grow_nanos: u64,
    pub grow_longest_nanos: u64,
    pub grows: u64,
    pub growing: u64,
}

impl Stats {
    pub fn new() -> Stats {
        Stats {
            slots_refreshed: 0,
            leaves_scanned: 0,
            leaves_hashed: 0,
            nodes_hashed: 0,
            chain_recomputes: 0,
            whole_recomputes: 0,
            fills: 0,
            collapses: 0,
            storage_tries: 0,
            memo_hits: 0,
            memo_misses: 0,
            prefetch_nanos: 0,
            storage_nanos: 0,
            account_nanos: 0,
            hinted_ranges: 0,
            hint_nanos: 0,
            settle_nanos: 0,
            account_lanes: 0,
            storage_lanes: 0,
            cell_nodes_hashed: 0,
            small_tries: 0,
            refused: 0,
            grow_nanos: 0,
            grow_longest_nanos: 0,
            grows: 0,
            growing: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StorageBuild {
    pub tries: u64,
    pub tracked: u64,
    pub slots: u64,
}

const PREFETCH_PAGES: u64 = 16;
const SETTLE_WIDTH: usize = 512;
const FRUITLESS: u32 = 3;
const LAST_TRY: usize = 3;
const SPLIT_PAGES: u64 = 4096;
const SPLIT_LEAVES_PATIENT: u64 = 4096;
const SPLIT_CELLS: u64 = 1024;
const SPLIT_AHEAD: usize = 128;
const COPY_SLICE: usize = 8192;
const PACKS_PER_LANE: usize = 4;
const PACK_TRIES: usize = 64;

enum Source<'a> {
    Accounts(&'a mut [AccountOverlay]),
    Storage(&'a [u8; 32], &'a [SlotChange]),
}

impl<'a> Source<'a> {
    fn len(&self) -> usize {
        match self {
            Source::Accounts(overlay) => overlay.len(),
            Source::Storage(_, slots) => slots.len(),
        }
    }

    fn owner(&self) -> Option<&'a [u8; 32]> {
        match self {
            Source::Accounts(_) => None,
            Source::Storage(account_key, _) => Some(*account_key),
        }
    }

    fn key(&self, index: usize) -> [u8; 32] {
        match self {
            Source::Accounts(overlay) => overlay[index].key,
            Source::Storage(_, slots) => slots[index].slot_key,
        }
    }

    fn lower_bound(&self, key: &[u8; 32]) -> usize {
        let mut low = 0usize;
        let mut high = self.len();
        while low < high {
            let middle = low + (high - low) / 2;
            let probe = self.key(middle);
            if compare(probe.as_slice(), key.as_slice()) < 0 {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }
}

fn merged_scan<F: FnMut(&[u8; 32], &[u8]) -> bool>(
    store: &mut dyn Leaves,
    source: &mut Source,
    start: &[u8; 32],
    end: Option<&[u8; 32]>,
    leaf: &mut Vec<u8>,
    mut sink: F,
) -> Result<u64, Error> {
    let mut at = source.lower_bound(start);
    let stop = match end {
        Some(end) => source.lower_bound(end),
        None => source.len(),
    };
    let mut before = 0u64;
    let mut live = true;
    match source {
        Source::Accounts(overlay) => {
            stored(store.scan_accounts(start, end, &mut |key, value| {
                before += 1;
                while at < stop && compare(overlay[at].key.as_slice(), key.as_slice()) < 0 {
                    if let Some(fresh) = resolve(&mut overlay[at], None) {
                        leaf.clear();
                        encode_account_leaf(leaf, &fresh);
                        if !sink(&overlay[at].key, leaf.as_slice()) {
                            live = false;
                            return false;
                        }
                    }
                    at += 1;
                }
                leaf.clear();
                if at < stop && overlay[at].key == *key {
                    let merged = resolve(&mut overlay[at], Some(value));
                    at += 1;
                    match merged {
                        Some(fresh) => encode_account_leaf(leaf, &fresh),
                        None => return true,
                    }
                } else {
                    encode_account_leaf(leaf, value);
                }
                live = sink(key, leaf.as_slice());
                live
            }))?;
            while live && at < stop {
                if let Some(fresh) = resolve(&mut overlay[at], None) {
                    leaf.clear();
                    encode_account_leaf(leaf, &fresh);
                    live = sink(&overlay[at].key, leaf.as_slice());
                }
                at += 1;
            }
        }
        Source::Storage(account_key, slots) => {
            stored(store.scan_storage(account_key, start, end, &mut |key, value| {
                before += 1;
                while at < stop && compare(slots[at].slot_key.as_slice(), key.as_slice()) < 0 {
                    if !slots[at].value.is_zero() {
                        leaf.clear();
                        encode_slot_leaf(leaf, slots[at].value);
                        if !sink(&slots[at].slot_key, leaf.as_slice()) {
                            live = false;
                            return false;
                        }
                    }
                    at += 1;
                }
                leaf.clear();
                if at < stop && slots[at].slot_key == *key {
                    let fresh = slots[at].value;
                    at += 1;
                    if fresh.is_zero() {
                        return true;
                    }
                    encode_slot_leaf(leaf, fresh);
                } else {
                    encode_slot_leaf(leaf, value);
                }
                live = sink(key, leaf.as_slice());
                live
            }))?;
            while live && at < stop {
                if !slots[at].value.is_zero() {
                    leaf.clear();
                    encode_slot_leaf(leaf, slots[at].value);
                    live = sink(&slots[at].slot_key, leaf.as_slice());
                }
                at += 1;
            }
        }
    }
    Ok(before)
}

#[derive(Clone, Copy)]
struct Job {
    index: usize,
    tag: u8,
    start: usize,
    len: usize,
}

fn store_ref(frontier: &mut Frontier, id: u32, depth: usize, index: usize, node: &NodeRef, branch: bool) {
    let (tag, bytes) = ref_entry(node, branch);
    frontier.set(id, depth, index, tag, bytes.as_slice());
}

fn store_sub(frontier: &mut Frontier, id: u32, depth: usize, next: &mut usize, sub: &Sub) {
    let nothing: &[u8] = &[];
    while *next < sub.prefix {
        frontier.set(id, depth, *next, TAG_EMPTY, nothing);
        *next += 1;
    }
    store_ref(frontier, id, depth, sub.prefix, &sub.node, sub.branch);
    *next = sub.prefix + 1;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Old {
    pub trie: [u8; 32],
    pub level: u8,
    pub prefix: u32,
    pub tag: u8,
    pub bytes: [u8; 32],
}

pub struct Olds {
    pub version: u64,
    pub list: Vec<Old>,
}

pub fn is_kept(level: usize, depth: usize) -> bool {
    level % 2 == 1 && level < depth
}

struct Growth {
    owner: Option<[u8; 32]>,
    from: u32,
    to: u32,
    depth: usize,
    done: Vec<u64>,
    left: usize,
    cursor: usize,
    level: usize,
    index: usize,
}

impl Growth {
    fn cells(&self) -> usize {
        1usize << (4 * self.depth) as u32
    }

    fn peek(&self, from: usize, per: usize) -> Option<(usize, usize)> {
        let cells = self.cells();
        let mut at = from;
        while at < cells {
            let open = !self.done[at / 64] >> (at % 64) as u32;
            if open == 0 {
                at = (at / 64 + 1) * 64;
                continue;
            }
            at += open.trailing_zeros() as usize;
            if at >= cells {
                return None;
            }
            let mut end = at + 1;
            while end < cells && end - at < per && self.done[end / 64] & (1u64 << (end % 64) as u32) == 0 {
                end += 1;
            }
            return Some((at, end));
        }
        None
    }

    fn next(&mut self, per: usize, wrap: bool) -> Option<(usize, usize)> {
        let found = match self.peek(self.cursor, per) {
            Some(found) => Some(found),
            None if wrap => self.peek(0, per),
            None => None,
        };
        if let Some((_, high)) = found {
            self.cursor = high;
        }
        found
    }

    fn copied(&self) -> bool {
        self.level > self.depth
    }
}

struct Core {
    frontier: Frontier,
    fold: Fold,
    leaf: Vec<u8>,
    nodes: Vec<u8>,
    jobs: Vec<Job>,
    ready: Vec<(usize, NodeRef)>,
    dirty: Vec<usize>,
    scratch: Vec<usize>,
    free: Vec<Vec<u32>>,
    stats: Stats,
    account_shelf: Shelf<AccountValue>,
    storage_shelf: Shelf<U256>,
    small_memo: SmallMemo<U256>,
    spent: (Vec<Lent<AccountValue>>, Vec<Lent<U256>>),
    seen: Seen,
    keeps: bool,
    generations: Vec<u32>,
    lane: Lane,
    pool: Option<Pool>,
    growths: Vec<Growth>,
    notes: Vec<(u32, u8, usize)>,
    beside: bool,
    olds: Option<Vec<Old>>,
}

impl Core {
    fn keep_old(&mut self, source: Option<&[u8; 32]>, id: u32, level: usize, index: usize) {
        let Some(olds) = self.olds.as_mut() else { return };
        let (tag, reference) = self.frontier.get(id, level, index);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(reference);
        olds.push(Old { trie: source.copied().unwrap_or(ZERO_KEY), level: level as u8, prefix: index as u32, tag, bytes });
    }

    fn put_all(&mut self, source: Option<&[u8; 32]>, id: u32, depth: usize, writes: &[Write]) {
        for write in writes.iter() {
            if self.olds.is_some() && is_kept(write.level, depth) {
                self.keep_old(source, id, write.level, write.index);
            }
            self.frontier.put(id, write.level, write.index, write.tag, write.bytes.as_slice());
        }
    }

    fn growing(&self, id: u32) -> Option<usize> {
        self.growths.iter().position(|growth| growth.from == id)
    }

    fn begin_growth(&mut self, owner: Option<[u8; 32]>, state: TrieState) -> Result<(), Error> {
        let to = self.alloc(state.depth + 1)?;
        let cells = 1usize << (4 * state.depth) as u32;
        self.frontier.watch(state.id, true);
        self.growths.push(Growth { owner, from: state.id, to, depth: state.depth, done: vec![0u64; (cells + 63) / 64], left: cells, cursor: 0, level: 0, index: 0 });
        Ok(())
    }

    fn drop_growth(&mut self, id: u32) {
        if let Some(at) = self.growing(id) {
            let growth = self.growths.swap_remove(at);
            self.frontier.watch(growth.from, false);
            self.renew(growth.to);
            self.free[growth.depth + 1].push(growth.to);
        }
    }

    fn mirror(&mut self, from: u32, to: u32, level: usize, index: usize) {
        let mut reference = [0u8; 32];
        let tag = {
            let (tag, bytes) = self.frontier.get(from, level, index);
            reference.copy_from_slice(bytes);
            tag
        };
        self.frontier.put(to, level, index, tag, reference.as_slice());
    }

    fn settle_notes(&mut self) {
        let mut notes = std::mem::take(&mut self.notes);
        self.frontier.take_notes(&mut notes);
        for (trie, level, index) in notes.iter().copied() {
            let Some(at) = self.growing(trie) else { continue };
            let Some(growth) = self.growths.get_mut(at) else {
                self.frontier.trip_fault();
                continue;
            };
            let level = level as usize;
            if level > growth.depth {
                continue;
            }
            let bit = 1u64 << (index % 64) as u32;
            if level == growth.depth {
                match growth.done.get_mut(index / 64) {
                    Some(word) => {
                        if *word & bit != 0 {
                            *word &= !bit;
                            growth.left += 1;
                        }
                    }
                    None => self.frontier.trip_fault(),
                }
            }
            let (from, to) = (growth.from, growth.to);
            self.mirror(from, to, level, index);
        }
        notes.clear();
        self.notes = notes;
    }

    fn copy_slice(&mut self, at: usize, mut entries: usize) {
        let Some(growth) = self.growths.get(at) else {
            self.frontier.trip_fault();
            return;
        };
        let (from, to, depth) = (growth.from, growth.to, growth.depth);
        let (mut level, mut index) = (growth.level, growth.index);
        while entries > 0 && level <= depth {
            let nodes = 1usize << (4 * level) as u32;
            while index < nodes && entries > 0 {
                self.mirror(from, to, level, index);
                index += 1;
                entries -= 1;
            }
            if index == nodes {
                level += 1;
                index = 0;
            }
        }
        match self.growths.get_mut(at) {
            Some(growth) => {
                growth.level = level;
                growth.index = index;
            }
            None => self.frontier.trip_fault(),
        }
    }

    fn free_tops(&self) -> usize {
        self.free.iter().map(|list| list.len()).sum::<usize>() + self.growths.len()
    }

    fn alloc(&mut self, depth: usize) -> Result<u32, Error> {
        let id = match self.free[depth].pop() {
            Some(id) => id,
            None => stored(self.frontier.create(depth))?,
        };
        self.renew(id);
        Ok(id)
    }

    fn fits(&self, depth: usize) -> bool {
        depth == 0 || self.free[depth].len() > 0 || self.frontier.room(depth)
    }

    fn reach(&self, wanted: usize, least: usize) -> usize {
        let mut depth = wanted;
        while depth > least && !self.fits(depth) {
            depth -= 1;
        }
        depth
    }

    fn release(&mut self, state: TrieState) {
        if state.depth > 0 {
            self.drop_growth(state.id);
            self.renew(state.id);
            self.free[state.depth].push(state.id);
        }
    }

    fn renew(&mut self, id: u32) {
        let at = id as usize;
        while self.generations.len() <= at {
            self.generations.push(0);
        }
        self.generations[at] = self.generations[at].wrapping_add(1);
    }

    fn memo_key(&self, id: u32, depth: usize, prefix: usize) -> MemoKey {
        let generation = match self.generations.get(id as usize) {
            Some(generation) => *generation,
            None => 0,
        };
        (id, generation, depth as u8, prefix as u64)
    }

    fn fold_error(&self) -> Result<(), Error> {
        match self.fold.error() {
            Some(error) => Err(Error::Trie(error)),
            None => Ok(()),
        }
    }

    fn root_at(&self, id: u32) -> [u8; 32] {
        let (tag, reference) = self.frontier.get(id, 0, 0);
        match reference.first_chunk::<32>() {
            Some(reference) => root_of_ref(tag, reference),
            None => {
                self.frontier.trip_fault();
                EMPTY_ROOT
            }
        }
    }

    fn worth_keeping(&self, id: u64) -> bool {
        self.keeps && self.seen.again(id)
    }

    fn refresh_slot(&mut self, store: &mut dyn Leaves, source: &mut Source, id: u32, depth: usize, prefix: usize) -> Result<(u64, u64), Error> {
        let start = prefix_start(prefix, depth);
        let end = prefix_end(prefix, depth);
        let low = source.lower_bound(&start);
        let high = match end.as_ref() {
            Some(end) => source.lower_bound(end),
            None => source.len(),
        };
        let key = self.memo_key(id, depth, prefix);
        let nodes_before = self.lane.nodes_hashed();
        let leaves_before = self.lane.leaves_hashed();
        let (before, after, scan, cell) = match source {
            Source::Accounts(overlay) => match self.account_shelf.take(&key) {
                Some(old) => {
                    let merged = merge_accounts(old.as_slice(), overlay, low, high);
                    let (fresh, cell, _) = self.lane.fold_cell(merged, depth);
                    let after = fresh.len() as u64;
                    self.account_shelf.put(key, fresh);
                    (old.len() as u64, after, false, cell)
                }
                None => {
                    self.lane.accounts.clear();
                    let mut merge = AccountMerge::new(&mut self.lane.accounts, &mut overlay[low..high]);
                    stored(store.scan_accounts(&start, end.as_ref(), &mut |key, value| {
                        merge.leaf(key, value);
                        true
                    }))?;
                    let (before, after) = merge.finish(depth);
                    self.lane.accounts.hash();
                    if self.account_shelf.worth_keeping(&key) {
                        self.account_shelf.put(key, self.lane.accounts.leaves(0));
                    }
                    (before, after, true, self.lane.accounts.root(0))
                }
            },
            Source::Storage(account_key, slots) => match self.storage_shelf.take(&key) {
                Some(old) => {
                    let merged = merge_storage(old.as_slice(), slots, low, high);
                    let (fresh, cell, _) = self.lane.fold_cell(merged, depth);
                    let after = fresh.len() as u64;
                    self.storage_shelf.put(key, fresh);
                    (old.len() as u64, after, false, cell)
                }
                None => {
                    self.lane.slots.clear();
                    let mut merge = SlotMerge::new(&mut self.lane.slots, &slots[low..high]);
                    stored(store.scan_storage(account_key, &start, end.as_ref(), &mut |key, value| {
                        merge.leaf(key, value);
                        true
                    }))?;
                    let (before, after) = merge.finish(depth);
                    self.lane.slots.hash();
                    if self.storage_shelf.worth_keeping(&key) {
                        self.storage_shelf.put(key, self.lane.slots.leaves(0));
                    }
                    (before, after, true, self.lane.slots.root(0))
                }
            },
        };
        store_ref(&mut self.frontier, id, depth, prefix, &cell.node, cell.branch);
        self.stats.cell_nodes_hashed += self.lane.nodes_hashed() - nodes_before;
        self.stats.slots_refreshed += 1;
        self.stats.leaves_scanned += if scan { before } else { 0 };
        self.stats.leaves_hashed += self.lane.leaves_hashed() - leaves_before;
        if !scan && before > 0 {
            self.stats.memo_hits += 1;
        } else {
            self.stats.memo_misses += 1;
        }
        Ok((before, after))
    }

    fn recompute(&mut self, store: &mut dyn Leaves, source: &mut Source, depth: usize, slot: usize, base: usize) -> Result<NodeRef, Error> {
        let start = prefix_start(slot, depth);
        let end = prefix_end(slot, depth);
        let fold = &mut self.fold;
        fold.begin(base);
        let before = merged_scan(store, source, &start, end.as_ref(), &mut self.leaf, |key, value| {
            fold.leaf(key, value);
            true
        })?;
        let sub = self.fold.close();
        self.fold_error()?;
        self.stats.chain_recomputes += 1;
        self.stats.leaves_scanned += before;
        self.stats.leaves_hashed += self.fold.total();
        match sub {
            Some(sub) => Ok(sub.node),
            None => Err(Error::Corrupt),
        }
    }

    fn whole(&mut self, store: &mut dyn Leaves, source: &mut Source, limit: u64) -> Result<([u8; 32], u64, bool), Error> {
        let fold = &mut self.fold;
        fold.begin(0);
        let mut aborted = false;
        let before = merged_scan(store, source, &ZERO_KEY, None, &mut self.leaf, |key, value| {
            if fold.total() >= limit {
                aborted = true;
                return false;
            }
            fold.leaf(key, value);
            true
        })?;
        let sub = self.fold.close();
        self.fold_error()?;
        self.stats.whole_recomputes += 1;
        self.stats.leaves_scanned += before;
        self.stats.leaves_hashed += self.fold.total();
        let root = match sub {
            Some(sub) => root_of(&sub.node),
            None => EMPTY_ROOT,
        };
        Ok((root, self.fold.total(), aborted))
    }

    fn count_only(&mut self, store: &mut dyn Leaves, source: &mut Source) -> Result<u64, Error> {
        let mut count = 0u64;
        merged_scan(store, source, &ZERO_KEY, None, &mut self.leaf, |_, _| {
            count += 1;
            true
        })?;
        Ok(count)
    }

    fn fill(&mut self, store: &mut dyn Leaves, source: &mut Source, id: u32, depth: usize) -> Result<u64, Error> {
        let fold = &mut self.fold;
        let frontier = &mut self.frontier;
        fold.begin(depth);
        let mut next = 0usize;
        let before = merged_scan(store, source, &ZERO_KEY, None, &mut self.leaf, |key, value| {
            if let Some(sub) = fold.leaf(key, value) {
                store_sub(frontier, id, depth, &mut next, &sub);
            }
            true
        })?;
        if let Some(sub) = self.fold.close() {
            store_sub(&mut self.frontier, id, depth, &mut next, &sub);
        }
        self.fold_error()?;
        let nothing: &[u8] = &[];
        let slots = 1usize << (4 * depth) as u32;
        while next < slots {
            self.frontier.set(id, depth, next, TAG_EMPTY, nothing);
            next += 1;
        }
        self.stats.fills += 1;
        self.stats.leaves_scanned += before;
        self.stats.leaves_hashed += self.fold.total();
        Ok(self.fold.total())
    }

    fn extension(&mut self, path: &[u8], child: &NodeRef) -> NodeRef {
        self.leaf.clear();
        encode_extension(&mut self.leaf, path, child);
        self.stats.nodes_hashed += 1;
        NodeRef::of_node(self.leaf.as_slice())
    }

    fn chain(
        &mut self,
        store: &mut dyn Leaves,
        source: &mut Source,
        id: u32,
        depth: usize,
        level: usize,
        index: usize,
        nibble: usize,
    ) -> Result<NodeRef, Error> {
        let mut path = [0u8; MAX_DEPTH];
        path[0] = nibble as u8;
        let mut path_len = 1usize;
        let mut at_depth = level + 1;
        let mut at = index * 16 + nibble;
        loop {
            let mut reference = [0u8; 32];
            let tag = {
                let (tag, bytes) = self.frontier.get(id, at_depth, at);
                reference.copy_from_slice(bytes);
                tag
            };
            if tag == TAG_BRANCH {
                return Ok(self.extension(&path[0..path_len], &NodeRef::hash(&reference)));
            }
            if at_depth == depth {
                return self.recompute(store, source, depth, at, level);
            }
            let mut present = 0usize;
            let mut last = 0usize;
            {
                let (tags, _) = self.frontier.children(id, at_depth, at);
                let mut child = 0usize;
                while child < 16 {
                    if tags[child] != TAG_EMPTY {
                        present += 1;
                        last = child;
                    }
                    child += 1;
                }
            }
            if present == 0 {
                return Err(Error::Corrupt);
            }
            if present >= 2 {
                if tag >= TAG_HASH {
                    return Err(Error::Corrupt);
                }
                let inline = NodeRef::of_node(&reference[0..tag as usize]);
                return Ok(self.extension(&path[0..path_len], &inline));
            }
            path[path_len] = last as u8;
            path_len += 1;
            at = at * 16 + last;
            at_depth += 1;
        }
    }

    fn hash_jobs(&mut self, id: u32, level: usize) {
        let nodes = &self.nodes;
        let jobs = &self.jobs;
        let frontier = &mut self.frontier;
        let nothing: &[u8] = &[];
        let mut at = 0usize;
        while at < jobs.len() {
            let count = if jobs.len() - at < HASH_LANES { jobs.len() - at } else { HASH_LANES };
            let mut inputs: [&[u8]; HASH_LANES] = [nothing; HASH_LANES];
            let mut hashes = [[0u8; 32]; HASH_LANES];
            let mut lane = 0usize;
            while lane < count {
                let job = jobs[at + lane];
                inputs[lane] = &nodes[job.start..job.start + job.len];
                lane += 1;
            }
            keccak256_batch(&inputs[0..count], &mut hashes[0..count]);
            lane = 0;
            while lane < count {
                let job = jobs[at + lane];
                if job.len < 32 {
                    frontier.set(id, level, job.index, job.len as u8, inputs[lane]);
                } else {
                    frontier.set(id, level, job.index, job.tag, hashes[lane].as_slice());
                }
                lane += 1;
            }
            at += count;
        }
        self.stats.nodes_hashed += jobs.len() as u64;
    }

    fn propagate(&mut self, store: &mut dyn Leaves, source: &mut Source, id: u32, depth: usize, fresh: bool) -> Result<(), Error> {
        let mut level = depth;
        while level > 0 {
            level -= 1;
            self.nodes.clear();
            self.jobs.clear();
            self.ready.clear();
            self.frontier.dirty_nodes(id, level, &mut self.dirty, &mut self.scratch);
            let mut visit = 0usize;
            while visit < self.dirty.len() {
                let index = self.dirty[visit];
                visit += 1;
                let start = self.nodes.len();
                let (kind, nibble) = {
                    let (tags, refs) = self.frontier.children(id, level, index);
                    let (Some(tags), Some(refs)) = (tags.first_chunk::<16>(), refs.first_chunk::<512>()) else {
                        return Err(Error::Corrupt);
                    };
                    combine(tags, refs, &mut self.nodes)
                };
                let len = self.nodes.len() - start;
                if kind == NODE_EMPTY {
                    self.ready.push((index, NodeRef::empty()));
                } else if kind == NODE_CHAIN {
                    let node = self.chain(store, source, id, depth, level, index, nibble)?;
                    self.ready.push((index, node));
                } else {
                    self.jobs.push(Job { index, tag: if kind == NODE_BRANCH { TAG_BRANCH } else { TAG_HASH }, start, len });
                }
            }
            if !fresh && self.olds.is_some() && is_kept(level, depth) {
                let owner = source.owner();
                for at in 0..self.dirty.len() {
                    self.keep_old(owner, id, level, self.dirty[at]);
                }
            }
            self.hash_jobs(id, level);
            let mut at = 0usize;
            while at < self.ready.len() {
                let (index, node) = self.ready[at];
                store_ref(&mut self.frontier, id, level, index, &node, false);
                at += 1;
            }
            self.frontier.clear_nodes(id, level, self.dirty.as_slice());
        }
        Ok(())
    }

    fn copy_levels(&mut self, from: u32, to: u32, depth: usize) {
        let mut level = 0usize;
        while level <= depth {
            let nodes = 1usize << (4 * level) as u32;
            let mut index = 0usize;
            while index < nodes {
                let mut reference = [0u8; 32];
                let tag = {
                    let (tag, bytes) = self.frontier.get(from, level, index);
                    reference.copy_from_slice(bytes);
                    tag
                };
                self.frontier.set(to, level, index, tag, reference.as_slice());
                index += 1;
            }
            level += 1;
        }
        level = 0;
        while level < depth {
            self.frontier.clear_dirty(to, level);
            level += 1;
        }
    }

    fn resize(&mut self, store: &mut dyn Leaves, source: &mut Source, state: TrieState, wanted: usize) -> Result<TrieState, Error> {
        if wanted > state.depth && self.growing(state.id).is_some() {
            return Ok(state);
        }
        let target = if wanted > state.depth { self.reach(wanted, state.depth) } else { wanted };
        if target == state.depth || !self.fits(target) {
            self.stats.refused += 1;
            return Ok(state);
        }
        if target > state.depth && self.beside {
            if !self.fits(state.depth + 1) {
                self.stats.refused += 1;
                return Ok(state);
            }
            self.begin_growth(source.owner().copied(), state)?;
            return Ok(state);
        }
        if target > state.depth {
            let began = sys::time::monotonic_nanos();
            let id = self.alloc(target)?;
            let count = self.fill(store, source, id, target)?;
            self.propagate(store, source, id, target, true)?;
            self.release(state);
            let took = sys::time::monotonic_nanos() - began;
            self.stats.grow_nanos += took;
            if took > self.stats.grow_longest_nanos {
                self.stats.grow_longest_nanos = took;
            }
            return Ok(TrieState { depth: target, id, count });
        }
        self.stats.collapses += 1;
        if target == 0 {
            self.release(state);
            return Ok(TrieState { depth: 0, id: 0, count: state.count });
        }
        let id = self.alloc(target)?;
        self.copy_levels(state.id, id, target);
        self.release(state);
        Ok(TrieState { depth: target, id, count: state.count })
    }

    fn build_trie(&mut self, store: &mut dyn Leaves, source: &mut Source, leaves: u64, hint: u64) -> Result<([u8; 32], TrieState), Error> {
        let floor = slot_floor(1, leaves);
        let limit = if floor > UNLIMITED as u128 || !self.fits(1) { UNLIMITED } else { floor as u64 };
        let mut count = hint;
        if hint == 0 {
            let (root, seen, aborted) = self.whole(store, source, limit)?;
            if !aborted && self.reach(depth_for(seen, leaves), 0) == 0 {
                return Ok((root, TrieState { depth: 0, id: 0, count: seen }));
            }
            count = self.count_only(store, source)?;
        }
        let mut depth = self.reach(depth_for(count, leaves), 0);
        if depth == 0 {
            let (root, seen, _) = self.whole(store, source, UNLIMITED)?;
            depth = self.reach(depth_for(seen, leaves), 0);
            if depth == 0 {
                if depth_for(seen, leaves) > 0 {
                    self.stats.refused += 1;
                }
                return Ok((root, TrieState { depth: 0, id: 0, count: seen }));
            }
        }
        let id = self.alloc(depth)?;
        let actual = self.fill(store, source, id, depth)?;
        self.propagate(store, source, id, depth, true)?;
        let mut state = TrieState { depth, id, count: actual };
        let root = self.root_at(id);
        let target = next_depth(depth, actual, leaves);
        if target != depth {
            state = self.resize(store, source, state, target)?;
        }
        Ok((root, state))
    }

    fn gather(&mut self, account_key: &[u8; 32], slots: &[SlotChange], base: usize, entry: usize, state: TrieState, filter: Option<&[[u8; 32]]>) -> Result<TrieWork, Error> {
        let depth = state.depth;
        let mut items: Vec<SlotWork<U256>> = Vec::new();
        let mut weight = 0usize;
        let mut at = 0usize;
        let mut probe = 0usize;
        while at < slots.len() {
            let prefix = prefix_of(&slots[at].slot_key, depth);
            let low = at;
            at += 1;
            while at < slots.len() && prefix_of(&slots[at].slot_key, depth) == prefix {
                at += 1;
            }
            if let Some(keys) = filter {
                while probe < keys.len() && prefix_of(&keys[probe], depth) < prefix {
                    probe += 1;
                }
                if probe >= keys.len() || prefix_of(&keys[probe], depth) != prefix {
                    continue;
                }
            }
            let key = self.memo_key(state.id, depth, prefix);
            let item = SlotWork::ask(prefix, key, CELL_WEIGHT, base + low, base + at);
            weight += item.weight;
            items.push(item);
        }
        Ok(TrieWork { entry, account: *account_key, id: state.id, depth, top: 0, count: state.count, weight, items })
    }

    fn account_needs(&self, task: &AccountWork, depth: usize) -> Vec<Need> {
        let cells = task.items.iter().chain(task.early.iter());
        cells.filter(|item| item.source != Held::Hand && self.account_shelf.held(&item.key).is_none()).map(|item| Need { account: None, prefix: item.prefix, depth }).collect()
    }

    fn gather_small(&mut self, account_key: &[u8; 32], slots: &[SlotChange], base: usize, entry: usize) -> TrieWork {
        let (old, scan) = match self.small_memo.take(account_key) {
            Some(old) => {
                self.stats.memo_hits += 1;
                (old, false)
            }
            None => {
                self.stats.memo_misses += 1;
                (Vec::new(), true)
            }
        };
        let weight = if scan { SCAN_WEIGHT } else { old.len() } + slots.len();
        let keep = !scan || self.worth_keeping(small_id(account_key));
        let source = if scan { Held::Store } else { Held::Hand };
        let item = SlotWork { prefix: 0, key: (0, 0, 0, 0), old, source, weight, keep, low: base, high: base + slots.len() };
        TrieWork { entry, account: *account_key, id: 0, depth: 0, top: 0, count: 0, weight, items: vec![item] }
    }

    fn ensure_pool(&mut self, lanes: usize) {
        if lanes < 2 {
            return;
        }
        let stale = match &self.pool {
            Some(pool) => pool.helpers() + 1 != lanes,
            None => true,
        };
        if stale {
            self.pool = Some(Pool::new(lanes - 1));
        }
    }


    fn update_trie(&mut self, store: &mut dyn Leaves, source: &mut Source, state: TrieState, leaves: u64) -> Result<([u8; 32], TrieState), Error> {
        if state.depth == 0 {
            return self.build_trie(store, source, leaves, 0);
        }
        let mut count = state.count;
        let total = source.len();
        let mut at = 0usize;
        while at < total {
            let prefix = prefix_of(&source.key(at), state.depth);
            at += 1;
            while at < total && prefix_of(&source.key(at), state.depth) == prefix {
                at += 1;
            }
            let (before, after) = self.refresh_slot(store, source, state.id, state.depth, prefix)?;
            if count + after < before {
                return Err(Error::Corrupt);
            }
            count = count + after - before;
        }
        self.propagate(store, source, state.id, state.depth, false)?;
        let root = self.root_at(state.id);
        let mut fresh = TrieState { depth: state.depth, id: state.id, count };
        let target = next_depth(state.depth, count, leaves);
        if target != state.depth {
            fresh = self.resize(store, source, fresh, target)?;
        }
        Ok((root, fresh))
    }
}

fn split_storage(work: &mut [TrieWork], lanes: usize) -> (Vec<TrieWork>, Vec<usize>, Vec<bool>) {
    let mut parts: Vec<TrieWork> = Vec::new();
    let mut origin: Vec<usize> = Vec::new();
    let mut split: Vec<bool> = Vec::new();
    let mut index = 0usize;
    while index < work.len() {
        let task = &mut work[index];
        let items = std::mem::take(&mut task.items);
        if lanes < 2 || task.depth <= STORAGE_TOP || items.len() < STORAGE_SPLIT_MIN {
            parts.push(TrieWork { entry: task.entry, account: task.account, id: task.id, depth: task.depth, top: 0, count: task.count, weight: task.weight, items });
            origin.push(index);
            split.push(false);
            index += 1;
            continue;
        }
        let shift = 4 * (task.depth - STORAGE_TOP) as u32;
        let target = items.len().div_ceil(lanes * PARTS_PER_LANE);
        let groups: Vec<usize> = items.iter().map(|item| item.prefix >> shift).collect();
        let mut current: Vec<SlotWork<U256>> = Vec::new();
        let mut weight = 0usize;
        let mut at = 0usize;
        for item in items.into_iter() {
            weight += item.weight;
            current.push(item);
            at += 1;
            let boundary = at == groups.len() || groups[at] != groups[at - 1];
            if boundary && (current.len() >= target || at == groups.len()) {
                parts.push(TrieWork { entry: task.entry, account: task.account, id: task.id, depth: task.depth, top: STORAGE_TOP, count: task.count, weight, items: std::mem::take(&mut current) });
                origin.push(index);
                weight = 0;
            }
        }
        split.push(true);
        index += 1;
    }
    (parts, origin, split)
}

fn pack_storage(parts: &[TrieWork], lanes: usize) -> Vec<(usize, usize)> {
    let mut total = 0usize;
    for part in parts.iter() {
        total += part.weight;
    }
    let spread = if lanes < 1 { 1 } else { lanes * PACKS_PER_LANE };
    let target = if total / spread < 1 { 1 } else { total / spread };
    let mut packs: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    let mut weight = 0usize;
    let mut index = 0usize;
    while index < parts.len() {
        weight += parts[index].weight;
        index += 1;
        if weight >= target || index - start >= PACK_TRIES || index == parts.len() {
            packs.push((start, index));
            start = index;
            weight = 0;
        }
    }
    packs
}

fn run_batch(pool: &mut Option<Pool>, lane: &mut Lane, store: &dyn Leaves, batch: &Batch, tasks: usize, count: usize) -> Result<Vec<(usize, Done)>, Error> {
    let mut outcome = None;
    stored(store.read(&mut |reader| {
        outcome = match pool {
            Some(pool) if tasks > 1 => pool.run(lane, reader, batch),
            _ => {
                let next = std::sync::atomic::AtomicUsize::new(0);
                Some(crate::lanes::drain(lane, reader, batch, &next))
            }
        };
    }))?;
    let mut results = match outcome {
        Some(results) => results,
        None => return Err(Error::Corrupt),
    };
    if results.len() != count {
        return Err(Error::Corrupt);
    }
    results.sort_by_key(|result| result.0);
    Ok(results)
}

pub struct PersistJob {
    prefix: Vec<u8>,
    basket: Arc<Basket>,
    side: Side,
    base: u64,
    file: usize,
    pages: usize,
    patching: bool,
    bytes: u64,
    sums: Vec<(u32, u64)>,
    done: Arc<AtomicU8>,
    fault: coil::io::Fault,
}

struct Release(Arc<Basket>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.drop_all();
    }
}

impl Drop for PersistJob {
    fn drop(&mut self) {
        self.basket.drop_all();
    }
}

impl PersistJob {
    pub fn pages(&self) -> usize {
        self.pages
    }

    pub fn page_bytes(&self) -> u64 {
        self.bytes
    }

    pub fn most_held(&self) -> usize {
        self.basket.most()
    }

    pub fn waited_nanos(&self) -> u64 {
        self.basket.waited_nanos()
    }

    pub fn kept_early(&self) -> u64 {
        self.basket.kept_early()
    }

    pub fn run(&mut self) -> Result<usize, Error> {
        self.run_with(0, 0, &AtomicBool::new(false), &Lull::new(), || {})
    }

    pub fn run_paced(&mut self, bytes_per_second: u64, hurry: &AtomicBool, lull: &Lull) -> Result<usize, Error> {
        self.run_with(0, bytes_per_second, hurry, lull, || {})
    }

    pub fn run_then<F: FnOnce()>(&mut self, bytes_per_second: u64, hurry: &AtomicBool, lull: &Lull, before_it_counts: F) -> Result<usize, Error> {
        self.run_with(0, bytes_per_second, hurry, lull, before_it_counts)
    }

    #[cfg(test)]
    pub(crate) fn basket(&self) -> Arc<Basket> {
        Arc::clone(&self.basket)
    }

    pub(crate) fn run_with<F: FnOnce()>(&mut self, fault: u8, bytes_per_second: u64, hurry: &AtomicBool, lull: &Lull, before_it_counts: F) -> Result<usize, Error> {
        let release = Release(Arc::clone(&self.basket));
        let result = self.write(fault, bytes_per_second, hurry, lull, before_it_counts);
        drop(release);
        result
    }

    fn write<F: FnOnce()>(&mut self, fault: u8, bytes_per_second: u64, hurry: &AtomicBool, lull: &Lull, before_it_counts: F) -> Result<usize, Error> {
        if self.fault.is_tripped() {
            return Err(Error::Corrupt);
        }
        let page = coil::frontier::PAGE;
        let basket = Arc::clone(&self.basket);
        let mut spill = Spill::new(bytes_per_second, hurry, lull)?.pressed_by(basket.pressed());
        let limit = if fault == 2 { self.pages / 2 } else { self.pages };
        let sum = if self.patching {
            self.write_patches(&mut spill, limit, fault)?
        } else {
            self.write_pages(&mut spill, limit)?
        };
        if self.fault.is_tripped() {
            return Err(Error::Corrupt);
        }
        if fault == 1 || fault == 2 || fault == 4 {
            return Ok(self.pages);
        }
        before_it_counts();
        let side = self.side.sealed(sum);
        let side = side.as_slice();
        let head = side.len().min(page);
        spilled(self.prefix.as_slice(), STATE_FILES[self.file], &mut spill, |spill, fd| {
            os(sys::file::ftruncate(fd, 0))?;
            spill.stream(fd, side, head)?;
            os(sys::file::ftruncate(fd, side.len() as u64))?;
            spill.settle(fd)?;
            if fault == 3 {
                return Ok(());
            }
            spill.stream(fd, &side[..head], 0)?;
            os(sys::file::ftruncate(fd, side.len() as u64))
        })?;
        if fault == 0 {
            sync_parent(self.prefix.as_slice())?;
            self.done.store(1, std::sync::atomic::Ordering::Release);
        }
        Ok(self.pages)
    }

    fn write_patches(&mut self, spill: &mut Spill, limit: usize, fault: u8) -> Result<u64, Error> {
        let fd = open_direct(path(self.prefix.as_slice(), PATCH_FILE).as_slice())?;
        let result = self.append_patches(fd, spill, limit, fault);
        let _ = sys::file::close(fd);
        result
    }

    fn append_patches(&mut self, fd: i32, spill: &mut Spill, limit: usize, fault: u8) -> Result<u64, Error> {
        let mut end = self.side.patch_end;
        let mut sum = self.base;
        let mut frame = Vec::with_capacity(PATCH_FRAME);
        frame.resize(patch::FRAME_HEADER, 0);
        while self.sums.len() < limit {
            let kept = match self.basket.take() {
                Some(kept) => kept,
                None => return Err(if self.fault.is_tripped() { Error::Corrupt } else { Error::Poisoned }),
            };
            let take = kept.pages.len().min(limit - self.sums.len());
            for (index, id) in kept.pages[..take].iter().enumerate() {
                let page = kept.bytes[index * PAGE..].first_chunk::<PAGE>().ok_or(Error::Corrupt)?;
                let mask = kept.masks[index];
                let len = patch::PATCH_HEADER + mask.count_ones() as usize * patch::PATCH_BYTES;
                if frame.len() + len > PATCH_FRAME {
                    end += write_patch_frame(spill, fd, frame.as_mut_slice(), end, fault == 4)?;
                    if fault == 4 {
                        return Ok(sum);
                    }
                    frame.truncate(patch::FRAME_HEADER);
                }
                patch::encode(&mut frame, *id, mask, page);
                let fresh = coil::frontier::page_hash(*id as usize, page);
                sum ^= fresh;
                self.sums.push((*id, fresh));
            }
            self.basket.give_back(kept);
        }
        if frame.len() > patch::FRAME_HEADER {
            end += write_patch_frame(spill, fd, frame.as_mut_slice(), end, fault == 4)?;
        }
        spill.settle(fd)?;
        self.bytes = end - self.side.patch_end;
        self.side.patch_end = end;
        Ok(sum)
    }

    fn write_pages(&mut self, spill: &mut Spill, limit: usize) -> Result<u64, Error> {
        let page = PAGE;
        let fds = open_slots(self.prefix.as_slice())?;
        let mut sum = self.base;
        let mut targets: Vec<u8> = Vec::new();
        let mut result = Ok(());
        while result.is_ok() && self.sums.len() < limit {
            let Some(kept) = self.basket.take() else { break };
            let take = kept.pages.len().min(limit - self.sums.len());
            targets.clear();
            for (index, id) in kept.pages[0..take].iter().enumerate() {
                let fresh = coil::frontier::page_hash(*id as usize, &kept.bytes[index * page..index * page + page]);
                sum ^= fresh;
                self.sums.push((*id, fresh));
                targets.push(match self.side.slots.get(*id as usize / 64) {
                    Some(word) => ((word >> (*id % 64)) & 1) as u8,
                    None => 0,
                });
            }
            result = spill.runs(fds, &kept.bytes[0..take * page], &kept.pages[0..take], targets.as_slice());
            self.basket.give_back(kept);
        }
        if result.is_ok() && self.sums.len() != limit {
            result = Err(if self.fault.is_tripped() { Error::Corrupt } else { Error::Poisoned });
        }
        for fd in fds {
            if result.is_ok() {
                result = spill.settle(fd);
            }
            let _ = sys::file::close(fd);
        }
        result?;
        self.bytes = (limit * page) as u64;
        Ok(sum)
    }
}

fn write_patch_frame(spill: &mut Spill, fd: i32, frame: &mut [u8], at: u64, torn: bool) -> Result<u64, Error> {
    let (head, data) = frame.split_at_mut(patch::FRAME_HEADER);
    patch::seal(head.first_chunk_mut::<{patch::FRAME_HEADER}>().ok_or(Error::Corrupt)?, data);
    let data = if torn { &frame[..patch::FRAME_HEADER] } else { frame };
    Ok(spill.block(fd, data, at)? as u64)
}

fn replay_patches(prefix: &[u8], frontier: &mut Frontier, end: u64) -> Result<(), Error> {
    if end == 0 {
        return Ok(());
    }
    let fd = open_file(prefix, PATCH_FILE, O_RDONLY)?;
    let result = read_patches(fd, frontier, end);
    let _ = sys::file::close(fd);
    result
}

fn read_patches(fd: i32, frontier: &mut Frontier, end: u64) -> Result<(), Error> {
    let mut at = 0u64;
    let mut head = [0u8; patch::FRAME_HEADER];
    let mut data = Vec::new();
    while at < end {
        if stored(read_full(fd, &mut head, at))? != head.len() {
            return Err(Error::Corrupt);
        }
        let len = patch::frame_len(&head);
        if len == 0 || len > (PATCH_FRAME - patch::FRAME_HEADER) as u64 {
            return Err(Error::Corrupt);
        }
        let span = (len + patch::FRAME_HEADER as u64).div_ceil(PAGE as u64) * PAGE as u64;
        if span > end - at {
            return Err(Error::Corrupt);
        }
        data.resize(len as usize, 0u8);
        if stored(read_full(fd, data.as_mut_slice(), at + patch::FRAME_HEADER as u64))? != data.len() || !patch::sealed(&head, &data) {
            return Err(Error::Corrupt);
        }
        stored(frontier.patch_pages(&data))?;
        at += span;
    }
    Ok(())
}

pub(crate) fn open_slots(prefix: &[u8]) -> Result<[i32; 2], Error> {
    let first = open_direct(path(prefix, PAGE_FILES[0]).as_slice())?;
    match open_direct(path(prefix, PAGE_FILES[1]).as_slice()) {
        Ok(second) => Ok([first, second]),
        Err(error) => {
            let _ = sys::file::close(first);
            Err(error)
        }
    }
}

fn sync_parent(prefix: &[u8]) -> Result<(), Error> {
    let mut name: Vec<u8> = match prefix.iter().rposition(|byte| *byte == b'/') {
        Some(0) => b"/".to_vec(),
        Some(at) => prefix[0..at].to_vec(),
        None => b".".to_vec(),
    };
    name.push(0);
    let fd = os(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0))?;
    let result = os(sys::file::fsync(fd));
    let _ = sys::file::close(fd);
    result
}

fn slots_extent(prefix: &[u8]) -> Result<u64, Error> {
    let mut extent = 0u64;
    for suffix in PAGE_FILES {
        if let Some(fd) = open_existing(prefix, suffix)? {
            let len = sysraw::file::size(fd);
            let _ = sys::file::close(fd);
            match len {
                Ok(len) => extent = extent.max(len),
                Err(errno) => return Err(Error::Store(coil::Error::Io(errno.0))),
            }
        }
    }
    Ok(extent)
}

fn spilled(prefix: &[u8], suffix: &[u8], spill: &mut Spill, write: impl FnOnce(&mut Spill, i32) -> Result<(), Error>) -> Result<(), Error> {
    let fd = open_direct(path(prefix, suffix).as_slice())?;
    let result = write(spill, fd).and_then(|()| spill.settle(fd));
    let _ = sys::file::close(fd);
    result
}

#[cfg(test)]
fn write_journal(prefix: &[u8], image: &[u8], headless: bool, spill: &mut Spill) -> Result<(), Error> {
    let head = image.len().min(coil::frontier::PAGE);
    spilled(prefix, b".fjournal".as_slice(), spill, |spill, fd| {
        os(sys::file::ftruncate(fd, 0))?;
        spill.stream(fd, image, head)?;
        os(sys::file::ftruncate(fd, image.len() as u64))?;
        spill.settle(fd)?;
        if headless {
            return Ok(());
        }
        spill.stream(fd, &image[..head], 0)?;
        os(sys::file::ftruncate(fd, image.len() as u64))
    })
}

fn apply_journal(prefix: &[u8], bytes: &[u8], spill: &mut Spill) -> Result<bool, Error> {
    if bytes.len() < JOURNAL_HEADER || get_u64(bytes, 0) != JOURNAL_MAGIC {
        return Ok(false);
    }
    let count = get_u64(bytes, 16) as usize;
    let side_len = get_u64(bytes, 24) as usize;
    let page = coil::frontier::PAGE;
    if count > bytes.len() / page || side_len > bytes.len() {
        return Ok(false);
    }
    let data_at = JOURNAL_HEADER + count * 8;
    let side_at = data_at + count * page;
    if side_at + side_len != bytes.len() {
        return Ok(false);
    }
    let mut page_sums = 0u64;
    let mut index = 0usize;
    while index < count {
        let at = get_u64(bytes, JOURNAL_HEADER + index * 8) as usize;
        page_sums ^= coil::frontier::page_hash(at, &bytes[data_at + index * page..data_at + index * page + page]);
        index += 1;
    }
    let sum = journal_sum(&bytes[0..JOURNAL_HEADER], &bytes[JOURNAL_HEADER..data_at], &bytes[side_at..side_at + side_len], page_sums)?;
    if sum != get_u64(bytes, 32) {
        return Ok(false);
    }
    spilled(prefix, PAGE_FILES[0], spill, |spill, fd| {
        spill.scatter(fd, &bytes[data_at..side_at], |index| get_u64(bytes, JOURNAL_HEADER + index * 8) as usize)
    })?;
    spilled(prefix, STATE_FILES[0], spill, |spill, fd| {
        spill.stream(fd, &bytes[side_at..side_at + side_len], 0)?;
        os(sys::file::ftruncate(fd, side_len as u64))
    })?;
    replace_file(prefix, b".fjournal".as_slice(), &[])?;
    Ok(true)
}

fn valid_state(bytes: &[u8], file: usize) -> Option<u64> {
    if bytes.len() < SIDECAR_FIXED + 16 || checksum(&bytes[0..bytes.len() - 8]) != get_u64(bytes, bytes.len() - 8) {
        return None;
    }
    let magic = get_u64(bytes, 0);
    if magic == SIDECAR2_MAGIC && file == 0 {
        return Some(0);
    }
    if (magic == SIDECAR3_MAGIC || magic == SIDECAR4_MAGIC) && bytes.len() >= SIDECAR_FIXED + tail_bytes(bytes) {
        return Some(get_u64(bytes, bytes.len() - SIDECAR_TAIL)).filter(|epoch| *epoch > 0);
    }
    None
}

fn tail_bytes(bytes: &[u8]) -> usize {
    match get_u64(bytes, 0) {
        SIDECAR4_MAGIC => SIDECAR_TAIL + PATCH_TAIL,
        SIDECAR3_MAGIC => SIDECAR_TAIL,
        _ => 16,
    }
}

fn newest_state(prefix: &[u8]) -> Result<Option<(Vec<u8>, usize, u64)>, Error> {
    let mut best: Option<(Vec<u8>, usize, u64)> = None;
    for (file, suffix) in STATE_FILES.iter().enumerate() {
        let Some(bytes) = read_file(prefix, suffix)? else { continue };
        let Some(epoch) = valid_state(bytes.as_slice(), file) else { continue };
        if best.as_ref().is_none_or(|held| epoch > held.2) {
            best = Some((bytes, file, epoch));
        }
    }
    Ok(best)
}

#[derive(Clone, Copy)]
struct Need {
    account: Option<[u8; 32]>,
    prefix: usize,
    depth: usize,
}

impl Need {
    fn reach(&self, store: &mut dyn Leaves) -> Result<Reach, coil::Error> {
        store.reach_range(self.account.as_ref(), &prefix_start(self.prefix, self.depth), prefix_end(self.prefix, self.depth).as_ref(), PREFETCH_PAGES)
    }
}

struct Awaited {
    need: Need,
    page: u64,
    landed: bool,
}

fn note_landed(store: &dyn Leaves, awaited: &mut [Awaited]) -> Result<(), Error> {
    stored(store.read(&mut |reader| {
        for one in awaited.iter_mut() {
            one.landed = reader.holds(one.page);
        }
    }))
}

struct AccountPlan {
    state: TrieState,
    work: Vec<AccountWork>,
    parts: Vec<Option<TrieDone<AccountValue>>>,
    met: bool,
}

pub struct Planting {
    id: u32,
    depth: usize,
    next: usize,
    leaves: u64,
}

pub struct RootState {
    pub(crate) config: Config,
    core: Core,
    pub(crate) accounts: TrieState,
    accounts_sign: Arc<AtomicU64>,
    version: Arc<AtomicU64>,
    pub(crate) storage: Table,
    shapes: Sheets,
    overlay: Vec<AccountOverlay>,
    pub(crate) root: [u8; 32],
    block: u64,
    pub(crate) poisoned: bool,
    pub(crate) hinted_slots: keyed::HashSet<([u8; 32], usize)>,
    pub(crate) hinted_accounts: keyed::HashSet<usize>,
    unreached: Vec<Awaited>,
    unreached_at: u64,
    pub(crate) stream: Stream,
    home: Vec<u8>,
    epoch: u64,
    state_file: usize,
    patch_end: u64,
    base_pages: usize,
    saving: Option<Arc<AtomicU8>>,
}

fn successor(key: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = *key;
    let mut index = 32usize;
    while index > 0 {
        index -= 1;
        if out[index] != 0xff {
            out[index] += 1;
            return Some(out);
        }
        out[index] = 0;
    }
    None
}

impl RootState {
    pub fn empty(config: Config) -> Result<RootState, Error> {
        let frontier = stored(Frontier::new(config.arena_bytes, config.backing))?;
        Ok(RootState::around(config, frontier))
    }

    fn around(config: Config, frontier: Frontier) -> RootState {
        let mut free = Vec::new();
        let mut depth = 0usize;
        while depth <= MAX_DEPTH {
            free.push(Vec::new());
            depth += 1;
        }
        RootState {
            config,
            core: Core {
                frontier,
                fold: Fold::new(),
                leaf: Vec::new(),
                nodes: Vec::new(),
                jobs: Vec::new(),
                ready: Vec::new(),
                dirty: Vec::new(),
                scratch: Vec::new(),
                free,
                stats: Stats::new(),
                account_shelf: Shelf::new(config.memo_bytes / 3),
                storage_shelf: Shelf::new(config.memo_bytes / 3),
                small_memo: SmallMemo::new(config.memo_bytes / 3),
                spent: (Vec::new(), Vec::new()),
                seen: Seen::new(),
                keeps: config.memo_bytes > 0,
                generations: Vec::new(),
                lane: Lane::new(),
                pool: None,
                growths: Vec::new(),
                notes: Vec::new(),
                beside: config.grow_beside,
                olds: None,
            },
            accounts: TrieState::untracked(),
            accounts_sign: Arc::new(AtomicU64::new(0)),
            version: Arc::new(AtomicU64::new(0)),
            storage: Table::new(),
            shapes: Sheets::new(coil::frontier::META_ENTRY),
            overlay: Vec::new(),
            root: EMPTY_ROOT,
            block: 0,
            poisoned: false,
            hinted_slots: keyed::HashSet::default(),
            hinted_accounts: keyed::HashSet::default(),
            unreached: Vec::new(),
            unreached_at: 0,
            stream: Stream::new(),
            home: Vec::new(),
            epoch: 0,
            state_file: 1,
            patch_end: 0,
            base_pages: 0,
            saving: None,
        }
    }

    pub fn build(store: &mut dyn Leaves, config: Config, block: u64) -> Result<RootState, Error> {
        let mut state = RootState::empty(config)?;
        if config.eager_storage {
            state.build_storage_range(store, &ZERO_KEY, None)?;
        }
        state.build_accounts(store, block)?;
        Ok(state)
    }

    fn check_fault(&self) -> Result<(), Error> {
        if self.core.frontier.is_faulted() {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn frontier(&self) -> &Frontier {
        &self.core.frontier
    }

    #[cfg(test)]
    pub(crate) fn frontier_mut(&mut self) -> &mut Frontier {
        &mut self.core.frontier
    }

    pub fn build_accounts(&mut self, store: &mut dyn Leaves, block: u64) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        self.poisoned = true;
        self.core.release(self.accounts);
        self.track_accounts(TrieState::untracked());
        let mut nothing: Vec<AccountOverlay> = Vec::new();
        let mut source = Source::Accounts(nothing.as_mut_slice());
        let (root, state) = self.core.build_trie(store, &mut source, self.config.account_leaves, self.config.account_hint)?;
        self.check_fault()?;
        self.track_accounts(state);
        self.root = root;
        self.block = block;
        self.poisoned = false;
        Ok(root)
    }

    pub fn build_storage_range(&mut self, store: &mut dyn Leaves, start: &[u8; 32], end: Option<&[u8; 32]>) -> Result<StorageBuild, Error> {
        self.check_fault()?;
        self.poisoned = true;
        let mut out = StorageBuild { tries: 0, tracked: 0, slots: 0 };
        let mut batch: Vec<([u8; 32], [u8; 32])> = Vec::new();
        let mut cursor = *start;
        let nothing: Vec<SlotChange> = Vec::new();
        loop {
            batch.clear();
            let mut seen = 0usize;
            let mut last = cursor;
            stored(store.scan_accounts(&cursor, end, &mut |key, value| {
                if value.storage_root != EMPTY_STORAGE_ROOT {
                    batch.push((*key, value.storage_root));
                }
                last = *key;
                seen += 1;
                seen < ACCOUNT_BATCH
            }))?;
            let mut index = 0usize;
            while index < batch.len() {
                let (key, expected) = batch[index];
                let mut source = Source::Storage(&key, nothing.as_slice());
                let (root, state) = self.core.build_trie(store, &mut source, self.config.storage_leaves, 0)?;
                if root != expected {
                    return Err(Error::RootMismatch);
                }
                out.tries += 1;
                out.slots += state.count;
                if state.depth > 0 {
                    out.tracked += 1;
                    self.core.small_memo.remove(&key);
                    self.storage.put(&key, state, self.core.frontier.place(state.id));
                }
                index += 1;
            }
            if seen < ACCOUNT_BATCH {
                break;
            }
            cursor = match successor(&last) {
                Some(next) => next,
                None => break,
            };
        }
        self.check_fault()?;
        self.poisoned = false;
        Ok(out)
    }

    pub fn absorb_storage(&mut self, other: &RootState) -> Result<(), Error> {
        self.check_fault()?;
        other.check_fault()?;
        let mut slot = 0usize;
        while slot < other.storage.capacity() {
            if let Some((key, state)) = other.storage.at(slot) {
                if !self.core.fits(state.depth) {
                    if let Some(old) = self.storage.remove(&key) {
                        self.core.release(old);
                    }
                    self.core.stats.refused += 1;
                    slot += 1;
                    continue;
                }
                let id = self.core.alloc(state.depth)?;
                let mut level = 0usize;
                while level <= state.depth {
                    let nodes = 1usize << (4 * level) as u32;
                    let mut index = 0usize;
                    while index < nodes {
                        let (tag, reference) = other.core.frontier.get(state.id, level, index);
                        self.core.frontier.set(id, level, index, tag, reference);
                        index += 1;
                    }
                    level += 1;
                }
                level = 0;
                while level < state.depth {
                    self.core.frontier.clear_dirty(id, level);
                    level += 1;
                }
                if let Some(old) = self.storage.remove(&key) {
                    self.core.release(old);
                }
                self.core.small_memo.remove(&key);
                self.storage.put(&key, TrieState { depth: state.depth, id, count: state.count }, self.core.frontier.place(id));
            }
            slot += 1;
        }
        Ok(())
    }

    pub fn plant(&mut self, depth: usize) -> Result<Option<Planting>, Error> {
        self.check_fault()?;
        if depth == 0 || depth > MAX_DEPTH || !self.core.fits(depth) {
            return Ok(None);
        }
        let id = self.core.alloc(depth)?;
        Ok(Some(Planting { id, depth, next: 0, leaves: 0 }))
    }

    pub fn plant_cell(&mut self, planting: &mut Planting, prefix: usize, node: &NodeRef, branch: bool, leaves: u64) -> bool {
        if prefix < planting.next || prefix >> (4 * planting.depth) as u32 != 0 || node.is_empty() {
            return false;
        }
        let nothing: &[u8] = &[];
        while planting.next < prefix {
            self.core.frontier.set(planting.id, planting.depth, planting.next, TAG_EMPTY, nothing);
            planting.next += 1;
        }
        store_ref(&mut self.core.frontier, planting.id, planting.depth, prefix, node, branch);
        planting.next = prefix + 1;
        planting.leaves += leaves;
        true
    }

    fn plant_close(&mut self, store: &mut dyn Leaves, source: &mut Source, planting: &mut Planting) -> Result<[u8; 32], Error> {
        let nothing: &[u8] = &[];
        let slots = 1usize << (4 * planting.depth) as u32;
        while planting.next < slots {
            self.core.frontier.set(planting.id, planting.depth, planting.next, TAG_EMPTY, nothing);
            planting.next += 1;
        }
        self.core.propagate(store, source, planting.id, planting.depth, true)?;
        let root = self.core.root_at(planting.id);
        self.check_fault()?;
        Ok(root)
    }

    pub fn plant_accounts(&mut self, store: &mut dyn Leaves, mut planting: Planting, block: u64) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        self.poisoned = true;
        let mut nothing: Vec<AccountOverlay> = Vec::new();
        let mut source = Source::Accounts(nothing.as_mut_slice());
        let root = self.plant_close(store, &mut source, &mut planting)?;
        self.core.release(self.accounts);
        self.track_accounts(TrieState { depth: planting.depth, id: planting.id, count: planting.leaves });
        self.root = root;
        self.block = block;
        self.poisoned = false;
        Ok(root)
    }

    pub fn plant_storage(&mut self, store: &mut dyn Leaves, account_key: &[u8; 32], mut planting: Planting) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        let nothing: Vec<SlotChange> = Vec::new();
        let mut source = Source::Storage(account_key, nothing.as_slice());
        let root = self.plant_close(store, &mut source, &mut planting)?;
        if let Some(old) = self.storage.remove(account_key) {
            self.core.release(old);
        }
        self.core.small_memo.remove(account_key);
        let state = TrieState { depth: planting.depth, id: planting.id, count: planting.leaves };
        self.storage.put(account_key, state, self.core.frontier.place(state.id));
        Ok(root)
    }

    pub fn plant_drop(&mut self, planting: Planting) {
        self.core.release(TrieState { depth: planting.depth, id: planting.id, count: 0 });
    }

    pub(crate) fn place(&self, id: u32) -> Place {
        self.core.frontier.place(id)
    }

    fn track_accounts(&mut self, state: TrieState) {
        self.accounts = state;
        let packed = if state.depth > 0 { self.core.frontier.place(state.id).pack() } else { 0 };
        self.accounts_sign.store(packed, std::sync::atomic::Ordering::Release);
    }

    pub fn lookout(&self) -> Lookout {
        Lookout::new(self.core.frontier.window(), Signs::of(self.storage.rows()), Arc::clone(&self.accounts_sign), Arc::clone(&self.version))
    }

    pub fn keep_olds(&mut self) {
        self.core.olds.get_or_insert_default();
    }

    pub fn take_olds(&mut self) -> Olds {
        let list = self.core.olds.as_mut().map_or(Vec::new(), std::mem::take);
        Olds { version: self.version.load(std::sync::atomic::Ordering::Relaxed), list }
    }

    fn turn_version(&self) {
        if self.core.olds.is_some() {
            self.version.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn block(&self) -> u64 {
        self.block
    }

    pub fn account_trie(&self) -> TrieState {
        self.accounts
    }

    pub fn storage_trie(&self, account_key: &[u8; 32]) -> Option<TrieState> {
        self.storage.get(account_key)
    }

    pub fn tracked_storage_tries(&self) -> usize {
        self.storage.len()
    }

    pub fn arena_used(&self) -> usize {
        self.core.frontier.used()
    }

    pub fn arena_limit(&self) -> usize {
        self.core.frontier.capacity()
    }

    pub fn merge_pages(&mut self, breath: std::time::Duration) {
        self.core.frontier.merge_pages(breath);
    }

    pub fn merged_pages(&self) -> (usize, usize) {
        self.core.frontier.merged_pages()
    }

    pub fn stats(&self) -> Stats {
        let mut stats = self.core.stats;
        stats.growing = self.core.growths.len() as u64;
        stats
    }

    pub fn growing(&self) -> usize {
        self.core.growths.len()
    }

    #[cfg(test)]
    pub(crate) fn slot_of(&self, page: usize) -> usize {
        self.core.frontier.slot(page)
    }

    #[cfg(test)]
    pub(crate) fn entries(&self, state: TrieState) -> Vec<(u8, [u8; 32])> {
        let mut out = Vec::new();
        let mut level = 0usize;
        while level <= state.depth && state.depth > 0 {
            let mut index = 0usize;
            while index < 1usize << (4 * level) as u32 {
                let (tag, bytes) = self.core.frontier.get(state.id, level, index);
                let mut reference = [0u8; 32];
                reference.copy_from_slice(bytes);
                out.push((tag, reference));
                index += 1;
            }
            level += 1;
        }
        out
    }

    fn split_chunk(&mut self, store: &mut dyn Leaves, at: usize, low: usize, high: usize) -> Result<Split, Error> {
        let core = &mut self.core;
        let growth = &core.growths[at];
        let depth = growth.depth;
        let reader = core.frontier.reader(growth.from);
        let start = prefix_start(low, depth);
        let end = prefix_end(high - 1, depth);
        let mut open = low * 16;
        let mut scanned = 0u64;
        match growth.owner.as_ref() {
            Some(account) => {
                let strip = &mut core.lane.slots;
                strip.clear();
                stored(store.scan_storage(account, &start, end.as_ref(), &mut |key, value| {
                    scanned += 1;
                    split_leaf(strip, depth, &mut open, key, value);
                    true
                }))?;
                Ok(split_close(strip, &reader, depth, low, high, open, scanned))
            }
            None => {
                let strip = &mut core.lane.accounts;
                strip.clear();
                stored(store.scan_accounts(&start, end.as_ref(), &mut |key, value| {
                    scanned += 1;
                    split_leaf(strip, depth, &mut open, key, *value);
                    true
                }))?;
                Ok(split_close(strip, &reader, depth, low, high, open, scanned))
            }
        }
    }

    fn chunk_resident(&mut self, store: &mut dyn Leaves, at: usize, chunk: (usize, usize), ask: bool) -> Result<bool, Error> {
        let growth = &self.core.growths[at];
        let start = prefix_start(chunk.0, growth.depth);
        let end = prefix_end(chunk.1 - 1, growth.depth);
        let owner = growth.owner.as_ref();
        if !ask {
            return stored(store.range_resident(owner, &start, end.as_ref(), SPLIT_PAGES));
        }
        Ok(stored(store.reach_range(owner, &start, end.as_ref(), SPLIT_PAGES))? == Reach::Whole)
    }

    fn read_ahead(&mut self, store: &mut dyn Leaves, at: usize, per: usize, chunks: usize) -> Result<(), Error> {
        let mut from = self.core.growths[at].cursor;
        let mut asked = 0usize;
        while asked < chunks {
            let Some(chunk) = self.core.growths[at].peek(from, per) else { break };
            self.chunk_resident(store, at, chunk, true)?;
            from = chunk.1;
            asked += 1;
        }
        Ok(())
    }

    fn settle_chunks(&mut self, store: &mut dyn Leaves, at: usize, chunks: &[(usize, usize)]) -> Result<(), Error> {
        let began = sys::time::monotonic_nanos();
        let mut idle = 0usize;
        loop {
            let mut waiting = false;
            for chunk in chunks.iter() {
                if !self.chunk_resident(store, at, *chunk, true)? {
                    waiting = true;
                }
            }
            if !waiting {
                break;
            }
            if stored(store.prefetch_poll(true))? == 0 {
                idle += 1;
                if idle > 1 {
                    break;
                }
            }
        }
        self.core.stats.settle_nanos += sys::time::monotonic_nanos() - began;
        Ok(())
    }

    fn grow_one(&mut self, store: &mut dyn Leaves, at: usize, began: u64, budget: u64) -> Result<bool, Error> {
        let patient = budget == UNLIMITED;
        let lanes = if self.config.root_lanes > 1 { self.config.root_lanes } else { 1 };
        let width = if patient { lanes * 4 } else { lanes };
        let depth = self.core.growths[at].depth;
        let cells = self.core.growths[at].cells() as u64;
        let count = match self.core.growths[at].owner.as_ref() {
            Some(key) => self.storage.get(key).map_or(0, |state| state.count),
            None => self.accounts.count,
        };
        let each = if count / cells > 0 { count / cells } else { 1 };
        let aim = if patient { SPLIT_LEAVES_PATIENT } else { self.config.grow_leaves };
        let per = (aim / each).clamp(1, SPLIT_CELLS) as usize;
        let mut chunks: Vec<(usize, usize)> = Vec::new();
        loop {
            self.core.copy_slice(at, COPY_SLICE);
            chunks.clear();
            while chunks.len() < width {
                match self.core.growths[at].next(per, chunks.len() == 0) {
                    Some(chunk) => chunks.push(chunk),
                    None => break,
                }
            }
            let mut stalled = false;
            if patient {
                self.read_ahead(store, at, per, width)?;
                self.settle_chunks(store, at, chunks.as_slice())?;
            } else {
                let mut warm = 0usize;
                while warm < chunks.len() && self.chunk_resident(store, at, chunks[warm], false)? {
                    warm += 1;
                }
                if warm < chunks.len() {
                    self.core.growths[at].cursor = chunks[warm].0;
                    chunks.truncate(warm);
                    stalled = true;
                }
            }
            if chunks.len() > 1 {
                self.core.ensure_pool(lanes);
            }
            if chunks.len() > 0 {
                let outcome = {
                    let growth = &self.core.growths[at];
                    let batch = Batch::Split { reader: self.core.frontier.reader(growth.from), owner: growth.owner.as_ref(), depth, chunks: chunks.as_slice() };
                    run_batch(&mut self.core.pool, &mut self.core.lane, store, &batch, chunks.len(), chunks.len())
                };
                for (_, done) in outcome?.into_iter() {
                    let mut split = match done {
                        Done::Split(split) => split,
                        _ => return Err(Error::Corrupt),
                    };
                    if let Some(miss) = split.miss {
                        if miss == Miss::Corrupt {
                            return Err(Error::Corrupt);
                        }
                        split = self.split_chunk(store, at, split.low, split.high)?;
                    }
                    if split.wrong {
                        return Err(Error::RootMismatch);
                    }
                    let to = self.core.growths[at].to;
                    for write in split.writes.iter() {
                        self.core.frontier.put(to, write.level, write.index, write.tag, write.bytes.as_slice());
                    }
                    let growth = &mut self.core.growths[at];
                    let mut cell = split.low;
                    while cell < split.high {
                        let bit = 1u64 << (cell % 64) as u32;
                        if growth.done[cell / 64] & bit == 0 {
                            growth.done[cell / 64] |= bit;
                            growth.left -= 1;
                        }
                        cell += 1;
                    }
                    self.core.stats.leaves_scanned += split.scanned;
                    self.core.stats.leaves_hashed += split.hashed;
                    self.core.stats.nodes_hashed += split.nodes;
                }
            }
            let growth = &self.core.growths[at];
            if growth.left == 0 && growth.copied() {
                return Ok(true);
            }
            if stalled || (!patient && sys::time::monotonic_nanos() - began >= budget) {
                break;
            }
        }
        if !patient {
            self.read_ahead(store, at, per, SPLIT_AHEAD)?;
        }
        Ok(false)
    }

    fn finish_growth(&mut self, at: usize) {
        let growth = self.core.growths.swap_remove(at);
        self.core.frontier.watch(growth.from, false);
        let held = match growth.owner.as_ref() {
            Some(key) => self.storage.get(key),
            None => Some(self.accounts),
        };
        match held {
            Some(state) if state.depth == growth.depth && state.id == growth.from => {
                let fresh = TrieState { depth: growth.depth + 1, id: growth.to, count: state.count };
                match growth.owner.as_ref() {
                    Some(key) => self.storage.put(key, fresh, self.core.frontier.place(growth.to)),
                    None => self.track_accounts(fresh),
                }
                self.core.release(state);
                self.core.stats.grows += 1;
            }
            _ => {
                self.core.renew(growth.to);
                self.core.free[growth.depth + 1].push(growth.to);
            }
        }
    }

    fn advance_all(&mut self, store: &mut dyn Leaves, began: u64, budget: u64) -> Result<(), Error> {
        if budget != UNLIMITED {
            stored(store.prefetch_poll(false))?;
        }
        let mut at = 0usize;
        while at < self.core.growths.len() {
            if self.grow_one(store, at, began, budget)? {
                self.finish_growth(at);
            } else {
                at += 1;
            }
            if budget != UNLIMITED && sys::time::monotonic_nanos() - began >= budget {
                break;
            }
        }
        if self.core.growths.len() > 1 {
            self.core.growths.rotate_left(1);
        }
        Ok(())
    }

    pub fn advance(&mut self, store: &mut Store, budget_nanos: u64) -> Result<usize, Error> {
        self.check_fault()?;
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        self.core.settle_notes();
        self.check_fault()?;
        if self.core.growths.len() == 0 || store.head().number != self.block {
            return Ok(self.core.growths.len());
        }
        let began = sys::time::monotonic_nanos();
        self.turn_version();
        self.poisoned = true;
        let result = self.advance_all(store, began, budget_nanos);
        let took = sys::time::monotonic_nanos() - began;
        self.core.stats.grow_nanos += took;
        if took > self.core.stats.grow_longest_nanos {
            self.core.stats.grow_longest_nanos = took;
        }
        result?;
        self.check_fault()?;
        self.poisoned = false;
        Ok(self.core.growths.len())
    }

    pub fn reset_stats(&mut self) {
        self.core.stats = Stats::new();
    }

    pub fn warm_storage(&mut self, store: &mut dyn Leaves, account_key: &[u8; 32]) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        let nothing: Vec<SlotChange> = Vec::new();
        let mut source = Source::Storage(account_key, nothing.as_slice());
        let state = match self.storage.get(account_key) {
            Some(state) => state,
            None => TrieState::untracked(),
        };
        if state.depth > 0 {
            let root = self.core.root_at(state.id);
            self.check_fault()?;
            return Ok(root);
        }
        let (root, fresh) = self.core.build_trie(store, &mut source, self.config.storage_leaves, 0)?;
        self.check_fault()?;
        if fresh.depth > 0 {
            self.core.small_memo.remove(account_key);
            self.storage.put(account_key, fresh, self.core.frontier.place(fresh.id));
        }
        self.check_fault()?;
        Ok(root)
    }

    pub fn apply(&mut self, store: &mut dyn Leaves, changes: &mut ChangeSet, block: u64) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        self.core.settle_notes();
        self.check_fault()?;
        self.turn_version();
        self.poisoned = true;
        if self.stream.is_open() {
            changes.seal().ok_or(Error::InvalidChange)?;
            let root = self.finish_stream(store, changes)?;
            self.check_fault()?;
            self.arrive(root, block);
            return Ok(root);
        }
        self.forget_hints();
        store.spell_out_renewed(changes).map_err(Error::Store)?;
        changes.seal().ok_or(Error::InvalidChange)?;
        let mut overlay = std::mem::take(&mut self.overlay);
        let result = self.apply_inner(store, changes, &mut overlay);
        self.overlay = overlay;
        let root = result?;
        self.check_fault()?;
        self.arrive(root, block);
        Ok(root)
    }

    fn arrive(&mut self, root: [u8; 32], block: u64) {
        if block < self.block {
            if let Some(olds) = self.core.olds.as_mut() {
                olds.clear();
            }
        }
        self.root = root;
        self.block = block;
        self.poisoned = false;
    }

    fn apply_inner(&mut self, store: &mut dyn Leaves, changes: &mut ChangeSet, overlay: &mut Vec<AccountOverlay>) -> Result<[u8; 32], Error> {
        overlay.clear();
        let account_count = changes.accounts.len();
        let slot_count = changes.slots.len();
        let mut a = 0usize;
        let mut s = 0usize;
        while a < account_count || s < slot_count {
            let from_account = a < account_count
                && (s >= slot_count || compare(changes.accounts[a].key.as_slice(), changes.slots[s].account_key.as_slice()) <= 0);
            let key = if from_account { changes.accounts[a].key } else { changes.slots[s].account_key };
            let mut entry = AccountOverlay {
                key,
                mode: MODE_INHERIT,
                value: AccountValue::empty(),
                root: EMPTY_STORAGE_ROOT,
                has_root: false,
                result: None,
                changed: false,
                orphan: false,
                change: NO_CHANGE,
                slot_start: s,
                slot_end: s,
            };
            if a < account_count && changes.accounts[a].key == key {
                entry.change = a;
                match changes.accounts[a].value {
                    Some(value) => {
                        entry.mode = MODE_SET;
                        entry.value = value;
                    }
                    None => entry.mode = MODE_DELETE,
                }
                a += 1;
            }
            while s < slot_count && changes.slots[s].account_key == key {
                s += 1;
            }
            entry.slot_end = s;
            overlay.push(entry);
        }
        let root = self.fold_core(store, changes.slots.as_slice(), overlay.as_mut_slice(), None, true)?;
        let mut added = false;
        let mut index = 0usize;
        while index < overlay.len() {
            let entry = overlay[index];
            index += 1;
            if entry.mode == MODE_SET {
                changes.accounts[entry.change].value = entry.result;
            } else if entry.mode == MODE_INHERIT && entry.changed {
                if let Some(value) = entry.result {
                    let first = changes.slots[entry.slot_start];
                    changes.accounts.push(AccountChange { key: entry.key, address: first.address, plain: first.plain, value: Some(value) });
                    added = true;
                }
            }
        }
        if added {
            changes.accounts.sort_by(|left, right| key_order(&left.key, &right.key));
        }
        Ok(root)
    }

    pub fn ready(&self) {
        if let Some(pool) = &self.core.pool {
            pool.prime();
        }
    }

    pub(crate) fn fold_core(&mut self, store: &mut dyn Leaves, slots: &[SlotChange], overlay: &mut [AccountOverlay], dirty: Option<(&[(usize, usize)], &[[u8; 32]])>, prefetch: bool) -> Result<[u8; 32], Error> {
        let began = sys::time::monotonic_nanos();
        self.rest();
        self.ready();
        let planned = prefetch && self.lanes_fit(overlay);
        if prefetch && !planned {
            self.prefetch_refreshes(store, slots, overlay);
        }
        let prefetched = sys::time::monotonic_nanos();
        self.core.stats.prefetch_nanos += prefetched - began;
        let mut work: Vec<TrieWork> = Vec::new();
        let mut index = 0usize;
        while index < overlay.len() {
            let entry = overlay[index];
            index += 1;
            if entry.mode == MODE_DELETE {
                let mut at = entry.slot_start;
                while at < entry.slot_end {
                    if !slots[at].value.is_zero() {
                        return Err(Error::InvalidChange);
                    }
                    at += 1;
                }
                if let Some(state) = self.storage.remove(&entry.key) {
                    self.core.release(state);
                }
                self.core.small_memo.remove(&entry.key);
                continue;
            }
            if entry.slot_end == entry.slot_start {
                continue;
            }
            let state = match self.storage.get(&entry.key) {
                Some(state) => state,
                None => TrieState::untracked(),
            };
            if state.depth == 0 {
                let task = self.core.gather_small(&entry.key, &slots[entry.slot_start..entry.slot_end], entry.slot_start, index - 1);
                work.push(task);
                continue;
            }
            let filter = match dirty {
                Some((ranges, keys)) => Some(&keys[ranges[index - 1].0..ranges[index - 1].1]),
                None => None,
            };
            if self.config.root_lanes > 0 {
                let task = self.core.gather(&entry.key, &slots[entry.slot_start..entry.slot_end], entry.slot_start, index - 1, state, filter)?;
                if task.items.len() > 0 {
                    work.push(task);
                }
                continue;
            }
            let mut source = Source::Storage(&entry.key, &slots[entry.slot_start..entry.slot_end]);
            let (root, fresh) = self.core.update_trie(store, &mut source, state, self.config.storage_leaves)?;
            self.settle_storage(overlay, index - 1, state, root, fresh);
        }
        let mut plan = if planned { Some(self.plan_accounts(overlay)) } else { None };
        if work.len() > 0 {
            self.run_lanes(store, slots, overlay, work, plan.as_mut())?;
        }
        let stored_at = sys::time::monotonic_nanos();
        self.core.stats.storage_nanos += stored_at - prefetched;
        let (root, fresh) = self.update_accounts(store, overlay, plan)?;
        self.core.stats.account_nanos += sys::time::monotonic_nanos() - stored_at;
        self.track_accounts(fresh);
        index = 0;
        while index < overlay.len() {
            if overlay[index].orphan {
                return Err(Error::OrphanStorage);
            }
            index += 1;
        }
        Ok(root)
    }

    fn settle_storage(&mut self, overlay: &mut [AccountOverlay], at: usize, state: TrieState, root: [u8; 32], fresh: TrieState) {
        let key = overlay[at].key;
        if fresh.depth > 0 {
            self.core.small_memo.remove(&key);
            self.storage.put(&key, fresh, self.core.frontier.place(fresh.id));
        } else if state.depth > 0 {
            self.storage.remove(&key);
        }
        self.core.stats.storage_tries += 1;
        overlay[at].root = root;
        overlay[at].has_root = true;
    }

    fn lanes_fit(&self, overlay: &[AccountOverlay]) -> bool {
        self.config.root_lanes > 1 && self.accounts.depth > ACCOUNT_TOP && overlay.len() >= ACCOUNT_LANE_MIN
    }

    fn update_accounts(&mut self, store: &mut dyn Leaves, overlay: &mut [AccountOverlay], plan: Option<AccountPlan>) -> Result<([u8; 32], TrieState), Error> {
        let state = self.accounts;
        let plan = match plan {
            None if self.lanes_fit(overlay) => Some(self.plan_accounts(overlay)),
            plan => plan,
        };
        if let Some(plan) = plan {
            if let Some(done) = self.account_lanes(store, overlay, plan)? {
                return Ok(done);
            }
        }
        let mut source = Source::Accounts(overlay);
        self.core.update_trie(store, &mut source, state, self.config.account_leaves)
    }

    fn plan_accounts(&mut self, overlay: &[AccountOverlay]) -> AccountPlan {
        let state = self.accounts;
        let depth = state.depth;
        let shift = 4 * (depth - ACCOUNT_TOP) as u32;
        let lanes = self.config.root_lanes;
        let mut slots: Vec<(usize, usize, usize, bool)> = Vec::new();
        let mut at = 0usize;
        while at < overlay.len() {
            let prefix = prefix_of(&overlay[at].key, depth);
            let low = at;
            let mut waits = false;
            while at < overlay.len() && prefix_of(&overlay[at].key, depth) == prefix {
                waits |= overlay[at].slot_end > overlay[at].slot_start && overlay[at].mode != MODE_DELETE;
                at += 1;
            }
            slots.push((prefix, low, at, waits));
        }
        let target = slots.len().div_ceil(lanes * 2);
        let mut work: Vec<AccountWork> = Vec::new();
        let mut index = 0usize;
        while index < slots.len() {
            let start = index;
            let first = slots[index].1;
            let mut task = AccountWork { first, last: first, items: Vec::new(), early: Vec::new(), ready: Vec::new() };
            loop {
                let (prefix, low, high, waits) = slots[index];
                let key = self.core.memo_key(state.id, depth, prefix);
                let item = SlotWork::ask(prefix, key, CELL_WEIGHT, low - first, high - first);
                if waits {
                    task.items.push(item);
                } else {
                    task.early.push(item);
                }
                index += 1;
                if index >= slots.len() || (index - start >= target && slots[index].0 >> shift != prefix >> shift) {
                    break;
                }
            }
            task.last = slots[index - 1].2;
            work.push(task);
        }
        AccountPlan { state, parts: work.iter().map(|_| None).collect(), work, met: false }
    }

    fn take_early(&mut self, overlay: &mut [AccountOverlay], plan: &mut AccountPlan, at: usize, mut done: TrieDone<AccountValue>) -> Result<bool, Error> {
        let task = &mut plan.work[at];
        if let Some(miss) = done.miss {
            if miss == Miss::Corrupt {
                return Err(Error::Corrupt);
            }
            self.core.account_shelf.restore(std::iter::empty(), std::mem::take(&mut done.lent).into_iter());
            return Ok(false);
        }
        let entries = &mut overlay[task.first..task.last];
        for item in task.early.iter() {
            entries[item.low..item.high].copy_from_slice(&done.overlay[item.low..item.high]);
        }
        done.overlay = Vec::new();
        if !task.items.is_empty() {
            task.ready = std::mem::take(&mut done.writes);
        }
        plan.parts[at] = Some(done);
        Ok(true)
    }

    fn account_lanes(&mut self, store: &mut dyn Leaves, overlay: &mut [AccountOverlay], plan: AccountPlan) -> Result<Option<([u8; 32], TrieState)>, Error> {
        let AccountPlan { state, mut work, parts, met } = plan;
        let depth = state.depth;
        for (task, done) in work.iter_mut().zip(parts.iter()) {
            if done.is_none() {
                task.put_off(|_| true);
            }
        }
        let mut parts: Vec<TrieDone<AccountValue>> = parts.into_iter().map(|done| done.unwrap_or_else(TrieDone::new)).collect();
        let mut turn: Vec<usize> = (0..work.len()).filter(|at| !work[*at].items.is_empty()).collect();
        if turn.len() > 1 {
            self.core.ensure_pool(self.config.root_lanes);
        }
        let mut tries = met as usize;
        while !turn.is_empty() {
            let outcome = {
                let batch = Batch::Accounts { reader: self.core.frontier.reader(state.id), shelf: &self.core.account_shelf, depth, top: ACCOUNT_TOP, overlay: &*overlay, work: work.as_slice(), late: turn.as_slice() };
                run_batch(&mut self.core.pool, &mut self.core.lane, store, &batch, turn.len(), turn.len())
            };
            let mut missed: Vec<usize> = Vec::new();
            for (at, done) in outcome?.into_iter() {
                let mut done = match done {
                    Done::Accounts(done) => done,
                    _ => return Err(Error::Corrupt),
                };
                if let Some(miss) = done.miss {
                    if miss == Miss::Corrupt || tries > LAST_TRY {
                        return Err(Error::Corrupt);
                    }
                    self.core.account_shelf.restore(std::iter::empty(), std::mem::take(&mut done.lent).into_iter());
                    missed.push(at);
                    continue;
                }
                let early = std::mem::replace(&mut parts[at], done);
                parts[at].absorb(early);
            }
            if tries < LAST_TRY {
                let needs = missed.iter().flat_map(|at| self.core.account_needs(&work[*at], depth)).collect();
                self.settle_ranges(store, needs)?;
            } else {
                for at in missed.iter() {
                    for item in work[*at].items.iter_mut() {
                        if self.core.account_shelf.held(&item.key).is_some() {
                            continue;
                        }
                        let end = prefix_end(item.prefix, depth);
                        let mut old: Vec<Leaf<AccountValue>> = Vec::new();
                        stored(store.scan_accounts(&prefix_start(item.prefix, depth), end.as_ref(), &mut |key, value| {
                            old.push(Leaf::fresh(*key, *value));
                            true
                        }))?;
                        self.core.stats.leaves_scanned += old.len() as u64;
                        item.old = old;
                        item.source = Held::Hand;
                    }
                }
            }
            turn = missed;
            tries += 1;
        }
        if let Some(error) = parts.iter_mut().find_map(|part| part.error.take()) {
            return Err(Error::Trie(error));
        }
        let joined = if parts.iter().any(|part| part.chained) {
            None
        } else {
            let joined = join_tops(&mut self.core.lane, self.core.frontier.reader(state.id), parts.as_slice(), depth, ACCOUNT_TOP);
            if let Some(error) = joined.error {
                return Err(Error::Trie(error));
            }
            if joined.chained { None } else { Some(joined) }
        };
        let joined = match joined {
            Some(joined) => joined,
            None => {
                self.core.account_shelf.restore(work.iter().flat_map(|task| task.items.iter().chain(task.early.iter())).map(|item| item.key), parts.into_iter().flat_map(|part| part.lent));
                return Ok(None);
            }
        };
        self.core.put_all(None, state.id, depth, joined.writes.as_slice());
        self.core.stats.nodes_hashed += joined.nodes;
        let mut before = 0u64;
        let mut after = 0u64;
        for (task, done) in work.iter().zip(parts.iter_mut()) {
            self.core.spent.0.push(std::mem::take(&mut done.lent));
            if !done.overlay.is_empty() {
                overlay[task.first..task.last].copy_from_slice(done.overlay.as_slice());
            }
            self.core.stats.leaves_scanned += done.scanned;
            self.core.stats.leaves_hashed += done.hashed;
            self.core.stats.nodes_hashed += done.nodes;
            self.core.stats.cell_nodes_hashed += done.cell_nodes;
            let cells = (task.items.len() + task.early.len()) as u64;
            self.core.stats.slots_refreshed += cells;
            self.core.stats.memo_hits += done.found;
            self.core.stats.memo_misses += cells - done.found.min(cells);
            before += done.before;
            after += done.after;
        }
        if state.count + after < before {
            return Err(Error::Corrupt);
        }
        let count = state.count + after - before;
        let root = self.core.root_at(state.id);
        let mut fresh = TrieState { depth, id: state.id, count };
        let target = next_depth(depth, count, self.config.account_leaves);
        if target != depth {
            let mut source = Source::Accounts(overlay);
            fresh = self.core.resize(store, &mut source, fresh, target)?;
        }
        self.core.stats.account_lanes += 1;
        Ok(Some((root, fresh)))
    }

    fn join_storage(&mut self, task: &TrieWork, mut parts: Vec<TrieDone<U256>>) -> TrieDone<U256> {
        let lent: Lent<U256> = parts.iter_mut().flat_map(|part| std::mem::take(&mut part.lent)).collect();
        let mut joined = self.join_parts(task, parts);
        joined.lent = lent;
        joined
    }

    fn join_parts(&mut self, task: &TrieWork, parts: Vec<TrieDone<U256>>) -> TrieDone<U256> {
        let mut combined: TrieDone<U256> = TrieDone::new();
        for part in parts.iter() {
            if part.miss.is_some() {
                combined.miss = part.miss;
                return combined;
            }
        }
        for part in parts.iter() {
            if part.error.is_some() {
                combined.error = part.error;
                return combined;
            }
        }
        if parts.iter().any(|part| part.chained) {
            combined.chained = true;
            return combined;
        }
        let mut joined = join_tops(&mut self.core.lane, self.core.frontier.reader(task.id), parts.as_slice(), task.depth, STORAGE_TOP);
        if joined.error.is_some() || joined.chained {
            combined.error = joined.error;
            combined.chained = joined.chained;
            return combined;
        }
        for part in parts.into_iter() {
            joined.fresh.extend(part.fresh);
            joined.before += part.before;
            joined.after += part.after;
            joined.hashed += part.hashed;
            joined.nodes += part.nodes;
            joined.cell_nodes += part.cell_nodes;
            joined.scanned += part.scanned;
            joined.found += part.found;
        }
        self.core.stats.storage_lanes += 1;
        joined
    }

    fn settle_ranges(&mut self, store: &mut dyn Leaves, needs: Vec<Need>) -> Result<(), Error> {
        let began = sys::time::monotonic_nanos();
        let mut rest = needs.into_iter();
        let mut open: Vec<Awaited> = Vec::with_capacity(SETTLE_WIDTH);
        let mut fruitless = 0u32;
        while fruitless < FRUITLESS {
            while open.len() < SETTLE_WIDTH {
                let Some(need) = rest.next() else { break };
                if let Some(page) = stored(need.reach(store))?.waits_for() {
                    open.push(Awaited { need, page, landed: false });
                }
            }
            if open.is_empty() {
                break;
            }
            let left = stored(store.prefetch_poll(true))?;
            note_landed(store, open.as_mut_slice())?;
            let mut moved = false;
            let mut index = 0usize;
            while index < open.len() {
                if open[index].landed || fruitless > 0 {
                    moved |= open[index].landed;
                    match stored(open[index].need.reach(store))?.waits_for() {
                        Some(page) => open[index].page = page,
                        None => {
                            open.swap_remove(index);
                            continue;
                        }
                    }
                }
                index += 1;
            }
            fruitless = if moved || left > 0 { 0 } else { fruitless + 1 };
        }
        self.core.stats.settle_nanos += sys::time::monotonic_nanos() - began;
        Ok(())
    }

    fn run_lanes(&mut self, store: &mut dyn Leaves, slots: &[SlotChange], overlay: &mut [AccountOverlay], mut work: Vec<TrieWork>, mut plan: Option<&mut AccountPlan>) -> Result<(), Error> {
        work.sort_by(|left, right| right.weight.cmp(&left.weight));
        let lanes = self.config.root_lanes;
        let (parts, origin, split) = split_storage(&mut work, lanes);
        if parts.len() > 1 || plan.is_some() {
            self.core.ensure_pool(lanes);
        }
        let mut packs = pack_storage(parts.as_slice(), lanes);
        let mut turn: Vec<usize> = plan.as_deref().map_or_else(Vec::new, |plan| (0..plan.work.len()).filter(|at| !plan.work[*at].early.is_empty()).collect());
        let mut results: Vec<Option<TrieDone<U256>>> = parts.iter().map(|_| None).collect();
        for tries in 0..=LAST_TRY {
            let count = packs.iter().map(|pack| pack.1 - pack.0).sum::<usize>() + turn.len();
            let outcome = {
                let frontier = &self.core.frontier;
                let readers: Vec<Option<coil::frontier::TrieRead>> = parts.iter().map(|task| if task.depth > 0 { Some(frontier.reader(task.id)) } else { None }).collect();
                let beside = plan.as_deref().map(|plan| Beside { reader: frontier.reader(plan.state.id), shelf: &self.core.account_shelf, depth: plan.state.depth, top: ACCOUNT_TOP, overlay: &*overlay, work: plan.work.as_slice(), turn: turn.as_slice() });
                let batch = Batch::Storage { readers: readers.as_slice(), shelf: &self.core.storage_shelf, slots, work: parts.as_slice(), packs: packs.as_slice(), beside };
                run_batch(&mut self.core.pool, &mut self.core.lane, store, &batch, packs.len() + turn.len(), count)
            };
            packs.clear();
            turn.clear();
            for (at, done) in outcome?.into_iter() {
                match done {
                    Done::Storage(mut done) => {
                        if tries < LAST_TRY && matches!(done.miss, Some(Miss::Need(_))) {
                            self.core.storage_shelf.restore(std::iter::empty(), std::mem::take(&mut done.lent).into_iter());
                            packs.push((at, at + 1));
                        }
                        results[at] = Some(done);
                    }
                    Done::Accounts(done) => match plan.as_deref_mut() {
                        Some(plan) => {
                            if !self.take_early(overlay, plan, at - parts.len(), done)? {
                                turn.push(at - parts.len());
                            }
                        }
                        None => return Err(Error::Corrupt),
                    },
                    _ => return Err(Error::Corrupt),
                }
            }
            if packs.is_empty() && turn.is_empty() || tries == LAST_TRY {
                break;
            }
            let mut needs: Vec<Need> = Vec::new();
            for task in packs.iter().map(|pack| &parts[pack.0]) {
                for item in task.items.iter().filter(|item| item.source != Held::Hand && (item.source == Held::Store || self.core.storage_shelf.held(&item.key).is_none())) {
                    needs.push(Need { account: Some(task.account), prefix: item.prefix, depth: task.depth });
                }
            }
            if let Some(plan) = plan.as_deref_mut() {
                plan.met = true;
                needs.extend(plan.work.iter().flat_map(|task| self.core.account_needs(task, plan.state.depth)));
            }
            self.settle_ranges(store, needs)?;
        }
        let mut gathered: Vec<Vec<TrieDone<U256>>> = Vec::with_capacity(work.len());
        while gathered.len() < work.len() {
            gathered.push(Vec::new());
        }
        for (at, done) in results.into_iter().enumerate() {
            gathered[origin[at]].push(done.ok_or(Error::Corrupt)?);
        }
        for (part, index) in parts.into_iter().zip(origin.iter()) {
            work[*index].items.extend(part.items);
        }
        let mut results: Vec<(usize, TrieDone<U256>)> = Vec::with_capacity(work.len());
        for (index, mut pieces) in gathered.into_iter().enumerate() {
            if !split[index] {
                match pieces.pop() {
                    Some(done) => results.push((index, done)),
                    None => return Err(Error::Corrupt),
                }
                continue;
            }
            let joined = self.join_storage(&work[index], pieces);
            results.push((index, joined));
        }
        let mut position = 0usize;
        while position < results.len() {
            let (at, done) = &mut results[position];
            position += 1;
            let task = &mut work[*at];
            if let Some(miss) = done.miss {
                if miss == Miss::Corrupt {
                    return Err(Error::Corrupt);
                }
                self.core.storage_shelf.restore(task.items.iter().filter(|item| item.source == Held::Ask).map(|item| item.key), std::mem::take(&mut done.lent).into_iter());
                let mut item = 0usize;
                while item < task.items.len() {
                    if task.items[item].source == Held::Store || task.items[item].source == Held::Ask && self.core.storage_shelf.held(&task.items[item].key).is_none() {
                        let prefix = task.items[item].prefix;
                        let end = prefix_end(prefix, task.depth);
                        let mut old: Vec<Leaf<U256>> = Vec::new();
                        stored(store.scan_storage(&task.account, &prefix_start(prefix, task.depth), end.as_ref(), &mut |key, value| {
                            old.push(Leaf::fresh(*key, value));
                            true
                        }))?;
                        task.items[item].old = old;
                        task.items[item].source = Held::Hand;
                        self.core.stats.leaves_scanned += task.items[item].old.len() as u64;
                    }
                    item += 1;
                }
                let view = if task.depth > 0 { Some(self.core.frontier.reader(task.id)) } else { None };
                let (lane, shelf) = (&mut self.core.lane, &self.core.storage_shelf);
                let mut single = Vec::new();
                stored(store.read(&mut |reader| single = run_storage(lane, &[view], reader, shelf, slots, std::slice::from_ref(&*task), 0, 1)))?;
                *done = match single.pop() {
                    Some((_, Done::Storage(fresh))) if fresh.miss.is_none() => fresh,
                    _ => return Err(Error::Corrupt),
                };
            }
            if let Some(error) = done.error {
                return Err(Error::Trie(error));
            }
            self.core.stats.leaves_scanned += done.scanned;
            let entry = overlay[task.entry];
            let state = TrieState { depth: task.depth, id: task.id, count: task.count };
            let entry_slots = &slots[entry.slot_start..entry.slot_end];
            if task.depth == 0 {
                self.core.stats.leaves_hashed += done.hashed;
                self.core.stats.nodes_hashed += done.nodes;
                self.core.stats.cell_nodes_hashed += done.cell_nodes;
                self.core.stats.slots_refreshed += 1;
                self.core.stats.small_tries += 1;
                let keep = task.items.iter().any(|item| item.keep);
                task.items.clear();
                let count = done.after;
                let fresh_leaves = match done.fresh.pop() {
                    Some(fresh) => fresh.unwrap_or_default(),
                    None => return Err(Error::Corrupt),
                };
                let wanted = depth_for(count, self.config.storage_leaves);
                if self.core.reach(wanted, 0) == 0 {
                    if wanted > 0 {
                        self.core.stats.refused += 1;
                    }
                    let (tag, bytes) = done.root_ref();
                    let root = root_of_ref(tag, &bytes);
                    if keep {
                        self.core.small_memo.put(entry.key, fresh_leaves);
                    }
                    self.settle_storage(overlay, task.entry, state, root, TrieState { depth: 0, id: 0, count });
                } else {
                    let mut source = Source::Storage(&entry.key, entry_slots);
                    let (root, fresh) = self.core.update_trie(store, &mut source, state, self.config.storage_leaves)?;
                    self.settle_storage(overlay, task.entry, state, root, fresh);
                }
                continue;
            }
            if done.chained {
                self.core.storage_shelf.restore(std::mem::take(&mut task.items).into_iter().map(|item| item.key), std::mem::take(&mut done.lent).into_iter());
                let mut source = Source::Storage(&entry.key, entry_slots);
                let (root, fresh) = self.core.update_trie(store, &mut source, state, self.config.storage_leaves)?;
                self.settle_storage(overlay, task.entry, state, root, fresh);
                continue;
            }
            self.core.put_all(Some(&task.account), task.id, task.depth, done.writes.as_slice());
            let cells = task.items.len() as u64;
            self.core.stats.slots_refreshed += cells;
            self.core.stats.memo_hits += done.found;
            self.core.stats.memo_misses += cells - done.found.min(cells);
            self.core.spent.1.push(std::mem::take(&mut done.lent));
            self.core.stats.leaves_hashed += done.hashed;
            self.core.stats.nodes_hashed += done.nodes;
            self.core.stats.cell_nodes_hashed += done.cell_nodes;
            if task.count + done.after < done.before {
                return Err(Error::Corrupt);
            }
            let count = task.count + done.after - done.before;
            let root = self.core.root_at(task.id);
            let mut fresh = TrieState { depth: task.depth, id: task.id, count };
            let target = next_depth(task.depth, count, self.config.storage_leaves);
            if target != task.depth {
                let mut source = Source::Storage(&entry.key, entry_slots);
                fresh = self.core.resize(store, &mut source, fresh, target)?;
            }
            self.settle_storage(overlay, task.entry, state, root, fresh);
        }
        Ok(())
    }

    pub fn rest(&mut self) {
        self.core.spent.0.clear();
        self.core.spent.1.clear();
        self.core.account_shelf.trim();
        self.core.storage_shelf.trim();
        self.core.small_memo.trim();
    }

    pub(crate) fn forget_hints(&mut self) {
        self.hinted_slots.clear();
        self.hinted_accounts.clear();
        self.unreached.clear();
    }

    pub fn unreached(&self) -> usize {
        self.unreached.len()
    }

    fn slots_held(&self, account_key: &[u8; 32], id: u32, depth: usize, prefix: usize) -> bool {
        if depth == 0 {
            return self.core.small_memo.held(account_key).is_some();
        }
        self.core.storage_shelf.held(&self.core.memo_key(id, depth, prefix)).is_some()
    }

    fn chase(&mut self, store: &mut dyn Leaves, need: Need) {
        if let Ok(Some(page)) = need.reach(store).map(Reach::waits_for) {
            self.unreached.push(Awaited { need, page, landed: false });
        }
    }

    fn hint_slot(&mut self, store: &mut dyn Leaves, account_key: &[u8; 32], slot_key: &[u8; 32]) {
        let (depth, id) = self.storage.get(account_key).map_or((0, 0), |state| (state.depth, state.id));
        let prefix = prefix_of(slot_key, depth);
        if self.slots_held(account_key, id, depth, prefix) || !self.hinted_slots.insert((*account_key, prefix)) {
            return;
        }
        self.core.stats.hinted_ranges += 1;
        self.chase(store, Need { account: Some(*account_key), prefix, depth });
    }

    fn chase_landed(&mut self, store: &mut dyn Leaves) {
        if note_landed(store, self.unreached.as_mut_slice()).is_err() {
            return;
        }
        let mut index = 0usize;
        while index < self.unreached.len() {
            if self.unreached[index].landed {
                match self.unreached[index].need.reach(store).map(Reach::waits_for) {
                    Ok(Some(page)) => (self.unreached[index].page, self.unreached[index].landed) = (page, false),
                    _ => {
                        self.unreached.swap_remove(index);
                        continue;
                    }
                }
            }
            index += 1;
        }
    }

    pub fn hint(&mut self, store: &mut dyn Leaves, touches: &[([u8; 32], Option<[u8; 32]>)]) {
        let began = sys::time::monotonic_nanos();
        let landings = store.landings();
        if self.unreached.len() > 0 && self.unreached_at != landings {
            self.chase_landed(store);
        }
        self.unreached_at = landings;
        let account_depth = self.accounts.depth;
        for (account_key, slot) in touches.iter() {
            if let Some(slot_key) = slot {
                self.hint_slot(store, account_key, slot_key);
            }
            if account_depth > 0 {
                let prefix = prefix_of(account_key, account_depth);
                if self.core.account_shelf.held(&self.core.memo_key(self.accounts.id, account_depth, prefix)).is_none() && self.hinted_accounts.insert(prefix) {
                    self.core.stats.hinted_ranges += 1;
                    self.chase(store, Need { account: None, prefix, depth: account_depth });
                }
            }
        }
        self.core.stats.hint_nanos += sys::time::monotonic_nanos() - began;
    }

    fn prefetch_entry(&mut self, store: &mut dyn Leaves, slots: &[SlotChange], entry: &AccountOverlay) -> bool {
        let (depth, id) = match self.storage.get(&entry.key) {
            Some(state) => (state.depth, state.id),
            None => (0, 0),
        };
        let mut at = entry.slot_start;
        while at < entry.slot_end {
            let prefix = prefix_of(&slots[at].slot_key, depth);
            at += 1;
            while at < entry.slot_end && prefix_of(&slots[at].slot_key, depth) == prefix {
                at += 1;
            }
            if self.slots_held(&entry.key, id, depth, prefix) {
                continue;
            }
            if let Ok(Reach::Shut(_)) = (Need { account: Some(entry.key), prefix, depth }).reach(store) {
                return false;
            }
        }
        true
    }

    fn prefetch_refreshes(&mut self, store: &mut dyn Leaves, slots: &[SlotChange], overlay: &[AccountOverlay]) {
        let mut behind: Vec<usize> = Vec::new();
        let mut index = 0usize;
        while index < overlay.len() {
            let entry = overlay[index];
            if entry.mode != MODE_DELETE && entry.slot_end > entry.slot_start && !self.prefetch_entry(store, slots, &entry) {
                behind.push(index);
            }
            index += 1;
        }
        let depth = self.accounts.depth;
        if depth == 0 {
            self.prefetch_behind(store, slots, overlay, behind);
            return;
        }
        index = 0;
        while index < overlay.len() {
            let prefix = prefix_of(&overlay[index].key, depth);
            index += 1;
            while index < overlay.len() && prefix_of(&overlay[index].key, depth) == prefix {
                index += 1;
            }
            if self.core.account_shelf.held(&self.core.memo_key(self.accounts.id, depth, prefix)).is_some() {
                continue;
            }
            let _ = Need { account: None, prefix, depth }.reach(store);
        }
        self.prefetch_behind(store, slots, overlay, behind);
    }

    fn prefetch_behind(&mut self, store: &mut dyn Leaves, slots: &[SlotChange], overlay: &[AccountOverlay], mut behind: Vec<usize>) {
        while behind.len() > 0 {
            match store.prefetch_poll(true) {
                Ok(left) => {
                    behind.retain(|index| !self.prefetch_entry(store, slots, &overlay[*index]));
                    if left == 0 && store.reads_inflight() == 0 {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }

    pub fn save(&mut self, prefix: &[u8]) -> Result<(), Error> {
        self.check_fault()?;
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let out = self.sidecar(SIDECAR_PLAIN, 0);
        self.check_fault()?;
        let name = path(prefix, b".frontier".as_slice());
        stored(self.core.frontier.save(name.as_slice(), self.block))?;
        replace_file(prefix, b".rootd".as_slice(), out.as_slice())
    }

    fn sidecar(&mut self, kind: u8, frontier_sum: u64) -> Vec<u8> {
        self.side(kind).sealed(frontier_sum)
    }

    fn note_shapes(&mut self) {
        while self.shapes.rows() < self.core.frontier.tries() {
            let trie = self.shapes.rows();
            self.shapes.write(trie, &self.core.frontier.shape_line(trie));
        }
    }

    fn side(&mut self, kind: u8) -> Side {
        self.note_shapes();
        let table = self.storage.lines();
        let mut free: Vec<u8> = Vec::with_capacity(self.core.free_tops() * FREE_ENTRY);
        let mut depth = 0usize;
        while depth <= MAX_DEPTH {
            for id in self.core.free[depth].iter() {
                free.extend_from_slice(&((depth as u64) << 32 | *id as u64).to_le_bytes());
            }
            depth += 1;
        }
        for growth in self.core.growths.iter() {
            free.extend_from_slice(&((growth.depth as u64 + 1) << 32 | growth.to as u64).to_le_bytes());
        }
        let mut fixed = [0u8; SIDECAR_FIXED];
        let bytes = fixed.as_mut_slice();
        put_u64(bytes, 0, match kind {
            SIDECAR_PLAIN => SIDECAR_MAGIC,
            SIDECAR_JOURNALED => SIDECAR2_MAGIC,
            SIDECAR_PATCHED => SIDECAR4_MAGIC,
            _ => SIDECAR3_MAGIC,
        });
        put_u64(bytes, 8, self.block);
        bytes[16..48].copy_from_slice(self.root.as_slice());
        put_u64(bytes, 48, self.config.account_leaves);
        put_u64(bytes, 56, self.config.storage_leaves);
        put_u64(bytes, 64, self.accounts.depth as u64);
        put_u64(bytes, 72, self.accounts.id as u64);
        put_u64(bytes, 80, self.accounts.count);
        put_u64(bytes, 88, table.rows() as u64);
        put_u64(bytes, 96, (free.len() / FREE_ENTRY) as u64);
        put_u64(bytes, 104, self.core.frontier.used() as u64);
        put_u64(bytes, 112, self.core.frontier.tries() as u64);
        let slots = if kind >= SIDECAR_SLOTTED { self.core.frontier.slots_now() } else { Vec::new() };
        Side { kind, fixed, table, free, shapes: self.shapes.clone(), slots, epoch: self.epoch, patch_end: self.patch_end, base_pages: self.base_pages }
    }

    pub fn persist(&mut self, prefix: &[u8]) -> Result<usize, Error> {
        self.persist_with(prefix, 0)
    }

    pub fn persist_interrupted(&mut self, prefix: &[u8], fault: u8) -> Result<usize, Error> {
        let result = self.persist_with(prefix, fault);
        self.poisoned = true;
        result
    }

    pub fn persisting(&self) -> bool {
        self.saving.is_some()
    }

    fn persist_with(&mut self, prefix: &[u8], fault: u8) -> Result<usize, Error> {
        let mut job = self.persist_begin(prefix)?;
        let hurry = AtomicBool::new(false);
        let lull = Lull::new();
        let result = std::thread::scope(|scope| {
            let writer = scope.spawn(|| job.run_with(fault, 0, &hurry, &lull, || {}));
            self.core.frontier.keep_some(0, 0, true);
            writer.join().unwrap_or(Err(Error::Poisoned))
        });
        match result {
            Ok(pages) if fault == 0 => {
                self.persist_settle(job)?;
                Ok(pages)
            }
            Ok(pages) => Ok(pages),
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }

    pub fn persist_begin(&mut self, prefix: &[u8]) -> Result<PersistJob, Error> {
        self.check_fault()?;
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let result = self.persist_image(prefix);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub fn persist_step(&mut self, most: usize) -> usize {
        let reserve = self.config.save_buffer_pages / self.config.save_chunk_pages.max(1) / 2;
        self.core.frontier.keep_some(most, reserve, false)
    }

    pub fn persist_hand_over(&mut self) {
        self.core.frontier.keep_some(0, 0, true);
    }

    pub fn persist_settle(&mut self, job: PersistJob) -> Result<(), Error> {
        self.check_fault()?;
        let whole = self.saving.take().is_some_and(|done| Arc::ptr_eq(&done, &job.done)) && job.done.load(std::sync::atomic::Ordering::Acquire) == 1;
        if !whole {
            self.poisoned = true;
            return Err(Error::Poisoned);
        }
        self.core.frontier.keep_some(0, 0, true);
        self.check_fault()?;
        let pages: Vec<u32> = job.sums.iter().map(|held| held.0).collect();
        let fresh: Vec<u64> = job.sums.iter().map(|held| held.1).collect();
        self.core.frontier.resealed(pages.as_slice(), fresh.as_slice());
        self.check_fault()?;
        self.patch_end = job.side.patch_end;
        self.base_pages = job.side.base_pages;
        Ok(())
    }

    fn persist_image(&mut self, prefix: &[u8]) -> Result<PersistJob, Error> {
        if self.saving.is_some() || self.core.frontier.keeping() {
            return Err(Error::Poisoned);
        }
        let page = coil::frontier::PAGE;
        let mut pages: Vec<u32> = self.core.frontier.take_touched();
        let mut moved = true;
        let new_home = self.epoch == 0 || self.home.as_slice() != prefix;
        if new_home {
            RootState::redo_journal(prefix)?;
            match newest_state(prefix)? {
                Some((bytes, file, epoch)) => {
                    let end = bytes.len() - tail_bytes(&bytes);
                    let words = if epoch > 0 { get_u64(bytes.as_slice(), bytes.len() - 24) as usize } else { 0 };
                    if words > end / 8 {
                        return Err(Error::Corrupt);
                    }
                    self.core.frontier.adopt_slots(&bytes[end - words * 8..end]);
                    self.epoch = epoch;
                    self.state_file = file;
                }
                None => {
                    self.core.frontier.adopt_slots(&[]);
                    self.epoch = 0;
                    self.state_file = 1;
                    moved = false;
                }
            }
            self.core.frontier.written_up_to((slots_extent(prefix)? as usize + page - 1) / page);
            self.home = prefix.to_vec();
            pages = (0..self.core.frontier.pages_in_use() as u32).collect();
        }
        let budget = self.config.save_journal_bytes.min(SAVE_JOURNAL_BYTES);
        let frontier = &mut self.core.frontier;
        let estimate = frontier.patch_bytes(pages.as_slice());
        let frame_overhead = (estimate / (PATCH_FRAME - 2 * PAGE) + 1) * 2 * PAGE;
        let patching = !new_home && budget > 0 && self.patch_end + (estimate + frame_overhead) as u64 <= budget as u64;
        let kind = if patching {
            SIDECAR_PATCHED
        } else {
            pages = frontier.compact_patches(pages);
            if moved {
                frontier.flip_slots(pages.as_slice());
            }
            self.patch_end = 0;
            self.base_pages = frontier.pages_in_use();
            SIDECAR_SLOTTED
        };
        if budget > 0 {
            frontier.track_patches();
        }
        self.epoch += 1;
        self.state_file = 1 - self.state_file;
        let side = self.side(kind);
        let base = self.core.frontier.sum_without(pages.as_slice());
        let chunk = self.config.save_chunk_pages.max(1);
        let basket = Basket::new(self.config.save_buffer_pages / chunk, chunk);
        self.core.frontier.keep_image(pages.as_slice(), Arc::clone(&basket), patching);
        self.check_fault()?;
        let done = Arc::new(AtomicU8::new(0));
        self.saving = Some(Arc::clone(&done));
        Ok(PersistJob { prefix: prefix.to_vec(), basket, side, base, file: self.state_file, pages: pages.len(), patching, bytes: 0, sums: Vec::with_capacity(pages.len()), done, fault: self.core.frontier.fault() })
    }

    #[cfg(test)]
    pub(crate) fn persist_journaled(&mut self, prefix: &[u8], fault: u8) -> Result<usize, Error> {
        let hurry = AtomicBool::new(true);
        let lull = Lull::new();
        let mut spill = Spill::new(0, &hurry, &lull)?;
        let page = coil::frontier::PAGE;
        let first = !exists(prefix, STATE_FILES[0])?;
        let pages = if first { Vec::new() } else { self.core.frontier.take_touched() };
        let frontier_sum = if first {
            let sum = self.core.frontier.seal_all();
            let fd = open_file(prefix, PAGE_FILES[0], O_RDWR | O_CREAT)?;
            let written = stored(self.core.frontier.write_all_pages(fd));
            let _ = sys::file::close(fd);
            written?;
            sum
        } else {
            self.core.frontier.reseal(pages.as_slice())
        };
        let side = self.sidecar(SIDECAR_JOURNALED, frontier_sum);
        let mut image: Vec<u8> = Vec::new();
        image.resize(JOURNAL_HEADER + pages.len() * 8, 0u8);
        let mut page_sums = 0u64;
        for (index, at) in pages.iter().enumerate() {
            put_u64(image.as_mut_slice(), JOURNAL_HEADER + index * 8, *at as u64);
            image.extend_from_slice(self.core.frontier.page(*at as usize));
            page_sums ^= self.core.frontier.page_sum(*at as usize);
        }
        let data_at = JOURNAL_HEADER + pages.len() * 8;
        image.extend_from_slice(side.as_slice());
        put_u64(image.as_mut_slice(), 0, JOURNAL_MAGIC);
        put_u64(image.as_mut_slice(), 8, self.block);
        put_u64(image.as_mut_slice(), 16, pages.len() as u64);
        put_u64(image.as_mut_slice(), 24, side.len() as u64);
        let sum = journal_sum(&image[0..JOURNAL_HEADER], &image[JOURNAL_HEADER..data_at], side.as_slice(), page_sums)?;
        put_u64(image.as_mut_slice(), 32, sum);
        debug_assert!(image.len() == data_at + pages.len() * page + side.len());
        write_journal(prefix, image.as_slice(), fault == 3, &mut spill)?;
        if fault == 0 && !apply_journal(prefix, image.as_slice(), &mut spill)? {
            return Err(Error::Corrupt);
        }
        Ok(pages.len())
    }

    fn redo_journal(prefix: &[u8]) -> Result<bool, Error> {
        let bytes = match read_file(prefix, b".fjournal".as_slice())? {
            Some(bytes) => bytes,
            None => return Ok(false),
        };
        if bytes.is_empty() || newest_state(prefix)?.is_some_and(|held| held.2 > 0) {
            return Ok(false);
        }
        let hurry = AtomicBool::new(true);
        let lull = Lull::new();
        let mut spill = Spill::new(0, &hurry, &lull)?;
        apply_journal(prefix, bytes.as_slice(), &mut spill)
    }

    pub fn frontier_pages(&self) -> usize {
        self.core.frontier.pages_in_use()
    }

    pub fn unsaved_pages(&self) -> usize {
        self.core.frontier.touched_pages()
    }

    pub fn has_persisted(prefix: &[u8]) -> Result<bool, Error> {
        RootState::redo_journal(prefix)?;
        Ok(newest_state(prefix)?.is_some())
    }

    pub fn persisted_block(prefix: &[u8]) -> Result<Option<u64>, Error> {
        RootState::redo_journal(prefix)?;
        Ok(newest_state(prefix)?.map(|held| get_u64(held.0.as_slice(), 8)))
    }

    pub fn resume(prefix: &[u8], config: Config) -> Result<RootState, Error> {
        RootState::redo_journal(prefix)?;
        let (bytes, file, epoch) = match newest_state(prefix)? {
            Some(held) => held,
            None => return Err(Error::Corrupt),
        };
        let table_count = get_u64(bytes.as_slice(), 88) as usize;
        let free_count = get_u64(bytes.as_slice(), 96) as usize;
        let tries = get_u64(bytes.as_slice(), 112) as usize;
        if table_count > bytes.len() / TABLE_ENTRY || free_count > bytes.len() / FREE_ENTRY || tries > bytes.len() / 16 {
            return Err(Error::Corrupt);
        }
        let meta_at = SIDECAR_FIXED + table_count * TABLE_ENTRY + free_count * FREE_ENTRY;
        let meta_len = 16 + tries * 16;
        let tail = tail_bytes(&bytes);
        let words = if tail >= SIDECAR_TAIL { get_u64(bytes.as_slice(), bytes.len() - 24) as usize } else { 0 };
        if words > bytes.len() / 8 || meta_at + meta_len + words * 8 + tail != bytes.len() {
            return Err(Error::Corrupt);
        }
        let frontier_sum = get_u64(bytes.as_slice(), bytes.len() - 16);
        let (base_pages, patch_end) = if tail > SIDECAR_TAIL {
            (get_u64(&bytes, bytes.len() - tail + 8) as usize, get_u64(&bytes, bytes.len() - tail))
        } else {
            ((get_u64(&bytes, 104) as usize).div_ceil(PAGE), 0)
        };
        if patch_end > SAVE_JOURNAL_BYTES as u64 || patch_end % PAGE as u64 != 0 {
            return Err(Error::Corrupt);
        }
        let first = open_file(prefix, PAGE_FILES[0], O_RDONLY)?;
        let second = match open_existing(prefix, PAGE_FILES[1]) {
            Ok(Some(fd)) => fd,
            Ok(None) => first,
            Err(error) => {
                let _ = sys::file::close(first);
                return Err(error);
            }
        };
        let slots = &bytes[meta_at + meta_len..meta_at + meta_len + words * 8];
        let frontier = Frontier::from_base(&bytes[meta_at..meta_at + meta_len], [first, second], slots, config.arena_bytes, config.backing, Some(base_pages));
        let _ = sys::file::close(first);
        if second != first {
            let _ = sys::file::close(second);
        }
        let mut frontier = stored(frontier)?;
        replay_patches(prefix, &mut frontier, patch_end)?;
        stored(frontier.verify_patches(frontier_sum))?;
        if config.save_journal_bytes > 0 {
            frontier.track_patches();
        }
        let mut state = RootState::from_sidecar(bytes.as_slice(), frontier, config)?;
        state.patch_end = patch_end;
        state.base_pages = base_pages;
        state.home = prefix.to_vec();
        state.epoch = epoch;
        state.state_file = file;
        Ok(state)
    }

    pub fn load(prefix: &[u8], config: Config) -> Result<RootState, Error> {
        let name = path(prefix, b".rootd".as_slice());
        let fd = match sys::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_CLOEXEC, 0) {
            Ok(fd) => fd,
            Err(errno) => return Err(Error::Store(coil::Error::Io(errno.0))),
        };
        let sidecar = RootState::read_sidecar(fd);
        let _ = sys::file::close(fd);
        let bytes = sidecar?;
        let name = path(prefix, b".frontier".as_slice());
        let (frontier, stamp) = stored(Frontier::load(name.as_slice(), config.arena_bytes, config.backing))?;
        if stamp != get_u64(bytes.as_slice(), 8) {
            return Err(Error::Corrupt);
        }
        RootState::from_sidecar(bytes.as_slice(), frontier, config)
    }

    fn from_sidecar(bytes: &[u8], frontier: Frontier, config: Config) -> Result<RootState, Error> {
        let block = get_u64(bytes, 8);
        if frontier.used() as u64 != get_u64(bytes, 104) || frontier.tries() as u64 != get_u64(bytes, 112) {
            return Err(Error::Corrupt);
        }
        let mut state = RootState::around(config, frontier);
        state.block = block;
        state.root.copy_from_slice(&bytes[16..48]);
        let tries = state.core.frontier.tries() as u64;
        state.accounts = TrieState {
            depth: get_u64(bytes, 64) as usize,
            id: get_u64(bytes, 72) as u32,
            count: get_u64(bytes, 80),
        };
        if state.accounts.depth > 0 && !state.owns(state.accounts.depth, state.accounts.id as u64, tries) {
            return Err(Error::Corrupt);
        }
        state.track_accounts(state.accounts);
        let table_count = get_u64(bytes, 88) as usize;
        let free_count = get_u64(bytes, 96) as usize;
        let mut at = SIDECAR_FIXED;
        let mut index = 0usize;
        while index < table_count {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes[at..at + 32]);
            let packed = get_u64(bytes, at + 32);
            let depth = (packed >> 32) as usize;
            let id = packed & 0xffff_ffff;
            if packed == 0 {
                at += TABLE_ENTRY;
                index += 1;
                continue;
            }
            if depth == 0 || !state.owns(depth, id, tries) {
                return Err(Error::Corrupt);
            }
            state.storage.put(&key, TrieState { depth, id: id as u32, count: get_u64(bytes, at + 40) }, state.core.frontier.place(id as u32));
            at += TABLE_ENTRY;
            index += 1;
        }
        index = 0;
        while index < free_count {
            let packed = get_u64(bytes, at);
            let depth = (packed >> 32) as usize;
            let id = packed & 0xffff_ffff;
            if depth == 0 || !state.owns(depth, id, tries) {
                return Err(Error::Corrupt);
            }
            state.core.free[depth].push(id as u32);
            at += FREE_ENTRY;
            index += 1;
        }
        state.note_shapes();
        Ok(state)
    }

    fn owns(&self, depth: usize, id: u64, tries: u64) -> bool {
        depth <= MAX_DEPTH && id < tries && self.core.frontier.depth(id as u32) == depth
    }

    fn read_sidecar(fd: i32) -> Result<Vec<u8>, Error> {
        let mut fixed = [0u8; SIDECAR_FIXED];
        if stored(read_full(fd, fixed.as_mut_slice(), 0))? != SIDECAR_FIXED || get_u64(fixed.as_slice(), 0) != SIDECAR_MAGIC {
            return Err(Error::Corrupt);
        }
        let table_count = get_u64(fixed.as_slice(), 88);
        let free_count = get_u64(fixed.as_slice(), 96);
        if table_count > 1 << 32 || free_count > 1 << 32 {
            return Err(Error::Corrupt);
        }
        let len = SIDECAR_FIXED + table_count as usize * TABLE_ENTRY + free_count as usize * FREE_ENTRY + 8;
        let mut bytes = Vec::new();
        bytes.resize(len, 0u8);
        if stored(read_full(fd, bytes.as_mut_slice(), 0))? != len {
            return Err(Error::Corrupt);
        }
        if checksum(&bytes[0..len - 8]) != get_u64(bytes.as_slice(), len - 8) {
            return Err(Error::Corrupt);
        }
        Ok(bytes)
    }
}
