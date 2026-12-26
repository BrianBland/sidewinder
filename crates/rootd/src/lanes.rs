use crate::cell::{CellHasher, CellRef};
use crate::memo::{Leaf, LeafValue, MemoKey, Shelf};
use crate::strip::Strip;
use crate::subtrie::{combine, prefix_end, prefix_of, prefix_start, MAX_DEPTH, NODE_BRANCH, NODE_CHAIN, NODE_EMPTY, TAG_BRANCH, TAG_EMPTY, TAG_HASH};
use coil::changes::SlotChange;
use coil::frontier::TrieRead;
use coil::view::{Miss, StoreRead};
use coil::{AccountValue, EMPTY_STORAGE_ROOT};
use keccak::keccak256_batch;
use std::cmp::Ordering;
use std::sync::atomic::{AtomicUsize, Ordering as Memory};
use trie::{encode_extension, NodeRef};
use u256::U256;

const HASH_LANES: usize = 64;
const WINDOW: usize = 1 << 14;

fn order(left: &[u8; 32], right: &[u8; 32]) -> Ordering {
    let head = |key: &[u8; 32]| key.first_chunk::<8>().map(|head| u64::from_be_bytes(*head));
    head(left).cmp(&head(right)).then_with(|| left.cmp(right))
}

pub struct SlotMerge<'a> {
    strip: &'a mut Strip<U256>,
    slots: &'a [SlotChange],
    before: u64,
}

impl<'a> SlotMerge<'a> {
    pub fn new(strip: &'a mut Strip<U256>, slots: &'a [SlotChange]) -> SlotMerge<'a> {
        SlotMerge { strip, slots, before: 0 }
    }

    fn set(&mut self, slot: &SlotChange) {
        if !slot.value.is_zero() {
            self.strip.push(&slot.slot_key, slot.value);
        }
    }

    pub fn leaf(&mut self, key: &[u8; 32], value: U256) {
        self.before += 1;
        while let Some((slot, rest)) = self.slots.split_first() {
            let order = order(&slot.slot_key, key);
            if order == Ordering::Greater {
                break;
            }
            self.set(slot);
            self.slots = rest;
            if order == Ordering::Equal {
                return;
            }
        }
        self.strip.push(key, value);
    }

    pub fn finish(mut self, depth: usize) -> (u64, u64) {
        for slot in self.slots.iter() {
            self.set(slot);
        }
        (self.before, self.strip.close(depth) as u64)
    }
}

pub struct AccountMerge<'a> {
    strip: &'a mut Strip<AccountValue>,
    overlay: &'a mut [AccountOverlay],
    next: usize,
    before: u64,
}

impl<'a> AccountMerge<'a> {
    pub fn new(strip: &'a mut Strip<AccountValue>, overlay: &'a mut [AccountOverlay]) -> AccountMerge<'a> {
        AccountMerge { strip, overlay, next: 0, before: 0 }
    }

    fn set(&mut self, old: Option<&AccountValue>) {
        let entry = &mut self.overlay[self.next];
        self.next += 1;
        if let Some(value) = resolve(entry, old) {
            self.strip.push(&entry.key, value);
        }
    }

    pub fn leaf(&mut self, key: &[u8; 32], value: &AccountValue) {
        self.before += 1;
        while self.next < self.overlay.len() {
            match order(&self.overlay[self.next].key, key) {
                Ordering::Greater => break,
                Ordering::Less => self.set(None),
                Ordering::Equal => {
                    self.set(Some(value));
                    return;
                }
            }
        }
        self.strip.push(key, *value);
    }

    pub fn finish(mut self, depth: usize) -> (u64, u64) {
        while self.next < self.overlay.len() {
            self.set(None);
        }
        (self.before, self.strip.close(depth) as u64)
    }
}

fn lay_storage(strip: &mut Strip<U256>, reads: &StoreRead, account: &[u8; 32], prefix: usize, depth: usize, slots: &[SlotChange]) -> Result<(u64, u64), Miss> {
    let mut merge = SlotMerge::new(strip, slots);
    let scanned = reads.scan_storage(account, &prefix_start(prefix, depth), prefix_end(prefix, depth).as_ref(), |key, value| {
        merge.leaf(key, value);
        true
    });
    if let Err(miss) = scanned {
        strip.drop_open();
        return Err(miss);
    }
    Ok(merge.finish(depth))
}

fn lay_accounts(strip: &mut Strip<AccountValue>, reads: &StoreRead, prefix: usize, depth: usize, overlay: &mut [AccountOverlay]) -> Result<(u64, u64), Miss> {
    let mut merge = AccountMerge::new(strip, overlay);
    let scanned = reads.scan_accounts(&prefix_start(prefix, depth), prefix_end(prefix, depth).as_ref(), |key, value| {
        merge.leaf(key, value);
        true
    });
    if let Err(miss) = scanned {
        strip.drop_open();
        return Err(miss);
    }
    Ok(merge.finish(depth))
}

pub struct Lane {
    pub cells: CellHasher,
    pub slots: Strip<U256>,
    pub accounts: Strip<AccountValue>,
    scratch: Vec<u8>,
    nodes: Vec<u8>,
    jobs: Vec<(usize, usize, u8, usize, usize)>,
    refs: Vec<CellRef>,
}

impl Lane {
    pub fn new() -> Lane {
        Lane { cells: CellHasher::new(), slots: Strip::new(), accounts: Strip::new(), scratch: Vec::new(), nodes: Vec::new(), jobs: Vec::new(), refs: Vec::new() }
    }

    pub fn leaves_hashed(&self) -> u64 {
        self.cells.leaves_hashed + self.slots.leaves_hashed + self.accounts.leaves_hashed
    }

    pub fn nodes_hashed(&self) -> u64 {
        self.cells.nodes_hashed + self.slots.nodes_hashed + self.accounts.nodes_hashed
    }

    pub fn fold_cell<V: LeafValue>(&mut self, leaves: Vec<Leaf<V>>, depth: usize) -> (Vec<Leaf<V>>, CellRef, u64) {
        fold_cell(&mut self.cells, &mut self.refs, leaves, depth)
    }
}

pub fn fold_cell<V: LeafValue>(cells: &mut CellHasher, refs: &mut Vec<CellRef>, leaves: Vec<Leaf<V>>, depth: usize) -> (Vec<Leaf<V>>, CellRef, u64) {
    let before = cells.leaves_hashed;
    let mut list = vec![leaves];
    let depths = [depth];
    cells.hash_cells(list.as_mut_slice(), &depths, refs);
    let out = refs[0];
    let leaves = match list.pop() {
        Some(leaves) => leaves,
        None => Vec::new(),
    };
    (leaves, out, cells.leaves_hashed - before)
}

pub fn ref_entry(node: &NodeRef, branch: bool) -> (u8, [u8; 32]) {
    let mut bytes = [0u8; 32];
    if node.is_empty() {
        return (TAG_EMPTY, bytes);
    }
    match node.as_hash() {
        Some(hash) => {
            bytes.copy_from_slice(hash.as_slice());
            (if branch { TAG_BRANCH } else { TAG_HASH }, bytes)
        }
        None => {
            let inline = node.inline_node();
            bytes[0..inline.len()].copy_from_slice(inline);
            (inline.len() as u8, bytes)
        }
    }
}

fn taint<V: LeafValue>(out: &mut Vec<Leaf<V>>) {
    let last = out.len();
    if last > 0 {
        out[last - 1].clean = false;
    }
}

pub fn merge_storage(old: &[Leaf<U256>], slots: &[SlotChange], low: usize, high: usize) -> Vec<Leaf<U256>> {
    let mut out = Vec::with_capacity(old.len() + high - low);
    let mut i = 0usize;
    let mut j = low;
    let mut removed = false;
    while i < old.len() || j < high {
        let order = if j >= high {
            Ordering::Greater
        } else if i >= old.len() {
            Ordering::Less
        } else {
            slots[j].slot_key.cmp(&old[i].key)
        };
        match order {
            Ordering::Less => {
                if !slots[j].value.is_zero() {
                    out.push(Leaf::fresh(slots[j].slot_key, slots[j].value));
                    removed = false;
                }
                j += 1;
            }
            Ordering::Equal => {
                if slots[j].value.is_zero() {
                    taint(&mut out);
                    removed = true;
                } else {
                    let mut kept = if slots[j].value == old[i].value { old[i] } else { Leaf::fresh(old[i].key, slots[j].value) };
                    if removed {
                        kept.clean = false;
                    }
                    out.push(kept);
                    removed = false;
                }
                i += 1;
                j += 1;
            }
            Ordering::Greater => {
                let mut kept = old[i];
                if removed {
                    kept.clean = false;
                }
                out.push(kept);
                removed = false;
                i += 1;
            }
        }
    }
    out
}

pub const MODE_DELETE: u8 = 0;
pub const MODE_SET: u8 = 1;
pub const MODE_INHERIT: u8 = 2;

#[derive(Clone, Copy)]
pub struct AccountOverlay {
    pub key: [u8; 32],
    pub mode: u8,
    pub value: AccountValue,
    pub root: [u8; 32],
    pub has_root: bool,
    pub result: Option<AccountValue>,
    pub changed: bool,
    pub orphan: bool,
    pub change: usize,
    pub slot_start: usize,
    pub slot_end: usize,
}

pub fn resolve(entry: &mut AccountOverlay, old: Option<&AccountValue>) -> Option<AccountValue> {
    let out = if entry.mode == MODE_DELETE {
        None
    } else if entry.mode == MODE_SET {
        let mut value = entry.value;
        value.storage_root = if entry.has_root {
            entry.root
        } else {
            match old {
                Some(current) => current.storage_root,
                None => EMPTY_STORAGE_ROOT,
            }
        };
        Some(value)
    } else {
        match old {
            Some(current) => {
                let mut value = *current;
                if entry.has_root {
                    value.storage_root = entry.root;
                }
                Some(value)
            }
            None => {
                if entry.has_root && entry.root != EMPTY_STORAGE_ROOT {
                    entry.orphan = true;
                }
                None
            }
        }
    };
    entry.result = out;
    entry.changed = match (old, &out) {
        (Some(current), Some(fresh)) => *current != *fresh,
        (None, None) => false,
        _ => true,
    };
    out
}

pub fn merge_accounts(old: &[Leaf<AccountValue>], overlay: &mut [AccountOverlay], low: usize, high: usize) -> Vec<Leaf<AccountValue>> {
    let mut out = Vec::with_capacity(old.len() + high - low);
    let mut i = 0usize;
    let mut j = low;
    let mut removed = false;
    while i < old.len() || j < high {
        let order = if j >= high {
            Ordering::Greater
        } else if i >= old.len() {
            Ordering::Less
        } else {
            overlay[j].key.cmp(&old[i].key)
        };
        match order {
            Ordering::Less => {
                if let Some(fresh) = resolve(&mut overlay[j], None) {
                    out.push(Leaf::fresh(overlay[j].key, fresh));
                    removed = false;
                }
                j += 1;
            }
            Ordering::Equal => {
                match resolve(&mut overlay[j], Some(&old[i].value)) {
                    Some(fresh) => {
                        let mut kept = if fresh == old[i].value { old[i] } else { Leaf::fresh(old[i].key, fresh) };
                        if removed {
                            kept.clean = false;
                        }
                        out.push(kept);
                        removed = false;
                    }
                    None => {
                        taint(&mut out);
                        removed = true;
                    }
                }
                i += 1;
                j += 1;
            }
            Ordering::Greater => {
                let mut kept = old[i];
                if removed {
                    kept.clean = false;
                }
                out.push(kept);
                removed = false;
                i += 1;
            }
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Held {
    Ask,
    Store,
    Hand,
}

pub struct SlotWork<V: LeafValue> {
    pub prefix: usize,
    pub key: MemoKey,
    pub old: Vec<Leaf<V>>,
    pub source: Held,
    pub weight: usize,
    pub keep: bool,
    pub low: usize,
    pub high: usize,
}

impl<V: LeafValue> SlotWork<V> {
    pub fn ask(prefix: usize, key: MemoKey, weight: usize, low: usize, high: usize) -> SlotWork<V> {
        SlotWork { prefix, key, old: Vec::new(), source: Held::Ask, weight: weight + high - low, keep: true, low, high }
    }
}

pub struct TrieWork {
    pub entry: usize,
    pub account: [u8; 32],
    pub id: u32,
    pub depth: usize,
    pub top: usize,
    pub count: u64,
    pub weight: usize,
    pub items: Vec<SlotWork<U256>>,
}

pub struct AccountWork {
    pub first: usize,
    pub last: usize,
    pub items: Vec<SlotWork<AccountValue>>,
    pub early: Vec<SlotWork<AccountValue>>,
    pub ready: Vec<Write>,
}

impl AccountWork {
    pub fn put_off(&mut self, mut late: impl FnMut(&SlotWork<AccountValue>) -> bool) {
        let (put, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.early).into_iter().partition(|item| late(item));
        self.early = kept;
        if !put.is_empty() {
            self.items.extend(put);
            self.items.sort_unstable_by_key(|item| item.low);
        }
    }
}

#[derive(Clone, Copy)]
pub struct Write {
    pub level: usize,
    pub index: usize,
    pub tag: u8,
    pub bytes: [u8; 32],
}

pub struct TrieDone<V: LeafValue> {
    pub writes: Vec<Write>,
    pub ranges: [(usize, usize); MAX_DEPTH + 1],
    pub fresh: Vec<Option<Vec<Leaf<V>>>>,
    pub lent: Lent<V>,
    pub before: u64,
    pub after: u64,
    pub hashed: u64,
    pub nodes: u64,
    pub cell_nodes: u64,
    pub error: Option<trie::Error>,
    pub chained: bool,
    pub scanned: u64,
    pub found: u64,
    pub miss: Option<Miss>,
    pub overlay: Vec<AccountOverlay>,
}

impl<V: LeafValue> TrieDone<V> {
    pub fn new() -> TrieDone<V> {
        TrieDone {
            writes: Vec::new(),
            ranges: [(0usize, 0usize); MAX_DEPTH + 1],
            fresh: Vec::new(),
            lent: Vec::new(),
            before: 0,
            after: 0,
            hashed: 0,
            nodes: 0,
            cell_nodes: 0,
            error: None,
            chained: false,
            scanned: 0,
            found: 0,
            miss: None,
            overlay: Vec::new(),
        }
    }

    pub fn absorb(&mut self, other: TrieDone<V>) {
        self.lent.extend(other.lent);
        self.before += other.before;
        self.after += other.after;
        self.hashed += other.hashed;
        self.nodes += other.nodes;
        self.cell_nodes += other.cell_nodes;
        self.scanned += other.scanned;
        self.found += other.found;
    }

    pub fn root_ref(&self) -> (u8, [u8; 32]) {
        let (low, high) = self.ranges[0];
        if high > low {
            return (self.writes[low].tag, self.writes[low].bytes);
        }
        (TAG_EMPTY, [0u8; 32])
    }
}

struct View<'a> {
    reader: Option<TrieRead<'a>>,
    ranges: [(usize, usize); MAX_DEPTH + 1],
}

impl<'a> View<'a> {
    fn lower(&self, writes: &[Write], level: usize, index: usize) -> usize {
        let (mut low, mut high) = self.ranges[level];
        while low < high {
            let middle = low + (high - low) / 2;
            if writes[middle].index < index {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    fn get(&self, writes: &[Write], level: usize, index: usize) -> (u8, [u8; 32]) {
        let at = self.lower(writes, level, index);
        if at < self.ranges[level].1 && writes[at].index == index {
            return (writes[at].tag, writes[at].bytes);
        }
        let mut out = [0u8; 32];
        match &self.reader {
            Some(reader) => {
                let (tag, bytes) = reader.get(level, index);
                out.copy_from_slice(bytes);
                (tag, out)
            }
            None => (TAG_EMPTY, out),
        }
    }

    fn children(&self, writes: &[Write], level: usize, index: usize, tags: &mut [u8; 16], refs: &mut [u8; 512]) {
        match &self.reader {
            Some(reader) => {
                let (base_tags, base_refs) = reader.children(level, index);
                tags.copy_from_slice(base_tags);
                refs.copy_from_slice(base_refs);
            }
            None => {
                tags.fill(TAG_EMPTY);
                refs.fill(0);
            }
        }
        let first = index * 16;
        let end = self.ranges[level + 1].1;
        let mut at = self.lower(writes, level + 1, first);
        while at < end && writes[at].index < first + 16 {
            let child = writes[at].index - first;
            tags[child] = writes[at].tag;
            refs[child * 32..child * 32 + 32].copy_from_slice(&writes[at].bytes);
            at += 1;
        }
    }
}

fn extension(scratch: &mut Vec<u8>, path: &[u8], child: &NodeRef) -> NodeRef {
    scratch.clear();
    encode_extension(scratch, path, child);
    NodeRef::of_node(scratch.as_slice())
}

fn chain(scratch: &mut Vec<u8>, view: &View, writes: &[Write], depth: usize, level: usize, index: usize, nibble: usize, nodes: &mut u64, error: &mut Option<trie::Error>) -> Option<NodeRef> {
    let mut path = [0u8; MAX_DEPTH];
    path[0] = nibble as u8;
    let mut path_len = 1usize;
    let mut at_depth = level + 1;
    let mut at = index * 16 + nibble;
    let mut tags = [0u8; 16];
    let mut refs = [0u8; 512];
    loop {
        let (tag, reference) = view.get(writes, at_depth, at);
        if tag == TAG_BRANCH {
            *nodes += 1;
            return Some(extension(scratch, &path[0..path_len], &NodeRef::hash(&reference)));
        }
        if at_depth == depth {
            return None;
        }
        view.children(writes, at_depth, at, &mut tags, &mut refs);
        let mut present = 0usize;
        let mut last = 0usize;
        let mut child = 0usize;
        while child < 16 {
            if tags[child] != TAG_EMPTY {
                present += 1;
                last = child;
            }
            child += 1;
        }
        if present == 0 || (present >= 2 && tag >= TAG_HASH) {
            *error = Some(trie::Error::InvalidNode);
            return None;
        }
        if present >= 2 {
            *nodes += 1;
            let inline = NodeRef::of_node(&reference[0..tag as usize]);
            return Some(extension(scratch, &path[0..path_len], &inline));
        }
        path[path_len] = last as u8;
        path_len += 1;
        at = at * 16 + last;
        at_depth += 1;
    }
}

struct Climb<'a> {
    view: View<'a>,
    depth: usize,
    start: usize,
    stop: usize,
    climbing: bool,
    writes: Vec<Write>,
    dirty: Vec<usize>,
    first: usize,
    live: bool,
    nodes: u64,
    error: Option<trie::Error>,
    chained: bool,
}

impl<'a> Climb<'a> {
    fn cells(reader: Option<TrieRead<'a>>, depth: usize, top: usize, writes: Vec<Write>) -> Climb<'a> {
        let mut climb = Climb {
            view: View { reader, ranges: [(0usize, 0usize); MAX_DEPTH + 1] },
            depth,
            start: if depth > 0 { depth - 1 } else { 0 },
            stop: top,
            climbing: depth > top,
            writes,
            dirty: Vec::new(),
            first: 0,
            live: true,
            nodes: 0,
            error: None,
            chained: false,
        };
        climb.view.ranges[depth] = (0, climb.writes.len());
        if climb.climbing {
            parents(&mut climb.dirty, &climb.writes, climb.view.ranges[depth]);
        }
        climb
    }

    fn active(&self, level: usize) -> bool {
        self.live && self.climbing && level <= self.start && level >= self.stop
    }
}

fn parents(dirty: &mut Vec<usize>, writes: &[Write], range: (usize, usize)) {
    dirty.clear();
    let mut at = range.0;
    while at < range.1 {
        let parent = writes[at].index >> 4;
        if dirty.len() == 0 || dirty[dirty.len() - 1] != parent {
            dirty.push(parent);
        }
        at += 1;
    }
}

fn climb_all(lane: &mut Lane, climbs: &mut [Climb]) {
    let mut high = 0usize;
    let mut low = usize::MAX;
    for climb in climbs.iter() {
        if climb.live && climb.climbing {
            if climb.start > high {
                high = climb.start;
            }
            if climb.stop < low {
                low = climb.stop;
            }
        }
    }
    if low == usize::MAX {
        return;
    }
    let mut tags = [0u8; 16];
    let mut refs = [0u8; 512];
    let mut level = high;
    loop {
        lane.nodes.clear();
        lane.jobs.clear();
        let mut at = 0usize;
        while at < climbs.len() {
            let climb = &mut climbs[at];
            if climb.active(level) {
                climb.first = climb.writes.len();
                let mut visit = 0usize;
                while visit < climb.dirty.len() {
                    let index = climb.dirty[visit];
                    visit += 1;
                    climb.view.children(&climb.writes, level, index, &mut tags, &mut refs);
                    let start = lane.nodes.len();
                    let (kind, nibble) = combine(&tags, &refs, &mut lane.nodes);
                    let len = lane.nodes.len() - start;
                    if kind == NODE_EMPTY {
                        climb.writes.push(Write { level, index, tag: TAG_EMPTY, bytes: [0u8; 32] });
                    } else if kind == NODE_CHAIN {
                        lane.nodes.truncate(start);
                        let mut nodes = 0u64;
                        let mut error = None;
                        let found = chain(&mut lane.scratch, &climb.view, &climb.writes, climb.depth, level, index, nibble, &mut nodes, &mut error);
                        climb.nodes += nodes;
                        match found {
                            Some(node) => {
                                let (tag, bytes) = ref_entry(&node, false);
                                climb.writes.push(Write { level, index, tag, bytes });
                            }
                            None => {
                                climb.error = error;
                                climb.chained = error.is_none();
                                climb.live = false;
                                break;
                            }
                        }
                    } else {
                        lane.jobs.push((at, climb.writes.len(), if kind == NODE_BRANCH { TAG_BRANCH } else { TAG_HASH }, start, len));
                        climb.writes.push(Write { level, index, tag: TAG_EMPTY, bytes: [0u8; 32] });
                    }
                }
            }
            at += 1;
        }
        hash_jobs(lane, climbs);
        for climb in climbs.iter_mut() {
            if climb.active(level) {
                climb.view.ranges[level] = (climb.first, climb.writes.len());
                if level > climb.stop {
                    parents(&mut climb.dirty, &climb.writes, climb.view.ranges[level]);
                }
            }
        }
        if level <= low {
            return;
        }
        level -= 1;
    }
}

fn hash_jobs(lane: &mut Lane, climbs: &mut [Climb]) {
    let nothing: &[u8] = &[];
    let mut at = 0usize;
    while at < lane.jobs.len() {
        let count = if lane.jobs.len() - at < HASH_LANES { lane.jobs.len() - at } else { HASH_LANES };
        let mut inputs: [&[u8]; HASH_LANES] = [nothing; HASH_LANES];
        let mut hashes = [[0u8; 32]; HASH_LANES];
        let mut slot = 0usize;
        while slot < count {
            let (_, _, _, start, len) = lane.jobs[at + slot];
            inputs[slot] = &lane.nodes[start..start + len];
            slot += 1;
        }
        keccak256_batch(&inputs[0..count], &mut hashes[0..count]);
        slot = 0;
        while slot < count {
            let (owner, position, tag, _, len) = lane.jobs[at + slot];
            let climb = &mut climbs[owner];
            climb.nodes += 1;
            let write = &mut climb.writes[position];
            if len < 32 {
                write.tag = len as u8;
                write.bytes = [0u8; 32];
                write.bytes[0..len].copy_from_slice(inputs[slot]);
            } else {
                write.tag = tag;
                write.bytes = hashes[slot];
            }
            slot += 1;
        }
        at += count;
    }
}

fn finish_climbs<V: LeafValue>(climbs: Vec<Climb>, dones: &mut [TrieDone<V>], live: &[usize]) {
    for (climb, at) in climbs.into_iter().zip(live.iter()) {
        let done = &mut dones[*at];
        done.nodes += climb.nodes;
        if climb.error.is_some() {
            done.error = climb.error;
            continue;
        }
        if climb.chained {
            done.chained = true;
            continue;
        }
        done.ranges = climb.view.ranges;
        done.writes = climb.writes;
    }
}

#[derive(Clone, Copy)]
enum Laid {
    Cell(usize),
    Range(usize),
}

pub type Lent<V> = Vec<(MemoKey, Vec<Leaf<V>>)>;

fn borrow<'a, V: LeafValue>(shelf: &Shelf<V>, item: &'a SlotWork<V>, lent: &'a mut Lent<V>) -> Option<&'a [Leaf<V>]> {
    match item.source {
        Held::Hand => return Some(item.old.as_slice()),
        Held::Store => return None,
        Held::Ask => {}
    }
    lent.push((item.key, shelf.take(&item.key)?));
    lent.last().map(|last| last.1.as_slice())
}

fn settle<V: LeafValue>(shelf: &Shelf<V>, items: &[SlotWork<V>], done: &mut TrieDone<V>) {
    if done.miss.is_some() || done.chained || done.error.is_some() {
        return;
    }
    for (item, fresh) in items.iter().zip(std::mem::take(&mut done.fresh)) {
        if let Some(fresh) = fresh {
            shelf.put(item.key, fresh);
        }
    }
    if done.lent.iter().map(|lent| lent.1.len()).sum::<usize>() >= WINDOW {
        done.lent = Vec::new();
    }
}

fn lay_write(writes: &mut Vec<Write>, level: usize, index: usize, cell: CellRef) {
    let (tag, bytes) = ref_entry(&cell.node, cell.branch);
    writes.push(Write { level, index, tag, bytes });
}

struct Laying<'a, V: LeafValue> {
    cells: Vec<Vec<Leaf<V>>>,
    depths: Vec<usize>,
    laid: Vec<(usize, &'a SlotWork<V>, Laid)>,
    leaves: usize,
}

impl<'a, V: LeafValue> Laying<'a, V> {
    fn new(items: usize) -> Laying<'a, V> {
        Laying { cells: Vec::new(), depths: Vec::new(), laid: Vec::with_capacity(items.min(WINDOW)), leaves: 0 }
    }

    fn hash(&mut self, cells: &mut CellHasher, refs: &mut Vec<CellRef>, strip: &mut Strip<V>, shelf: &Shelf<V>, mut place: impl FnMut(usize, &SlotWork<V>, CellRef, Option<Vec<Leaf<V>>>)) {
        cells.hash_cells(self.cells.as_mut_slice(), self.depths.as_slice(), refs);
        strip.hash();
        for (owner, item, at) in self.laid.drain(..) {
            let (cell, fresh) = match at {
                Laid::Cell(at) => (refs[at], Some(std::mem::take(&mut self.cells[at]))),
                Laid::Range(at) => {
                    let keep = if item.source == Held::Ask { shelf.worth_keeping(&item.key) } else { item.keep };
                    (strip.root(at), if keep { Some(strip.leaves(at)) } else { None })
                }
            };
            place(owner, item, cell, fresh);
        }
        self.cells.clear();
        self.depths.clear();
        self.leaves = 0;
        strip.clear();
    }
}

pub fn run_storage(lane: &mut Lane, readers: &[Option<TrieRead>], reads: &StoreRead, shelf: &Shelf<U256>, slots: &[SlotChange], work: &[TrieWork], low: usize, high: usize) -> Vec<(usize, Done)> {
    let count = high - low;
    let work = &work[low..high];
    let mut dones: Vec<TrieDone<U256>> = Vec::with_capacity(count);
    let mut writes: Vec<Vec<Write>> = Vec::with_capacity(count);
    let mut laying: Laying<U256> = Laying::new(work.iter().map(|job| job.items.len()).sum());
    let leaves_before = lane.leaves_hashed();
    let nodes_before = lane.nodes_hashed();
    lane.slots.clear();
    for (task, job) in work.iter().enumerate() {
        dones.push(TrieDone::new());
        writes.push(Vec::new());
        for item in job.items.iter() {
            let done = &mut dones[task];
            let changes = &slots[item.low..item.high];
            let (before, after) = match borrow(shelf, item, &mut done.lent) {
                Some(old) => {
                    let fresh = merge_storage(old, changes, 0, changes.len());
                    let sizes = (old.len() as u64, fresh.len() as u64);
                    laying.laid.push((task, item, Laid::Cell(laying.cells.len())));
                    laying.cells.push(fresh);
                    laying.depths.push(job.depth);
                    done.found += !old.is_empty() as u64;
                    sizes
                }
                None => {
                    laying.laid.push((task, item, Laid::Range(lane.slots.ranges())));
                    match lay_storage(&mut lane.slots, reads, &job.account, item.prefix, job.depth, changes) {
                        Ok((before, after)) => {
                            done.scanned += before;
                            (before, after)
                        }
                        Err(miss) => {
                            while laying.laid.pop_if(|last| last.0 == task).is_some() {}
                            done.miss = Some(miss);
                            break;
                        }
                    }
                }
            };
            done.before += before;
            done.after += after;
            laying.leaves += after as usize;
            if laying.leaves >= WINDOW {
                laying.hash(&mut lane.cells, &mut lane.refs, &mut lane.slots, shelf, |owner, item, cell, fresh| {
                    lay_write(&mut writes[owner], work[owner].depth, item.prefix, cell);
                    dones[owner].fresh.push(fresh);
                });
            }
        }
    }
    laying.hash(&mut lane.cells, &mut lane.refs, &mut lane.slots, shelf, |owner, item, cell, fresh| {
        lay_write(&mut writes[owner], work[owner].depth, item.prefix, cell);
        dones[owner].fresh.push(fresh);
    });
    let mut credit = 0usize;
    while credit < count && dones[credit].miss.is_some() {
        credit += 1;
    }
    if credit < count {
        dones[credit].hashed += lane.leaves_hashed() - leaves_before;
        dones[credit].cell_nodes += lane.nodes_hashed() - nodes_before;
    }
    let mut climbs: Vec<Climb> = Vec::new();
    let mut live: Vec<usize> = Vec::new();
    for (task, list) in writes.into_iter().enumerate() {
        if dones[task].miss.is_some() {
            continue;
        }
        let job = &work[task];
        let reader = if job.depth > 0 { readers[low + task] } else { None };
        climbs.push(Climb::cells(reader, job.depth, job.top, list));
        live.push(task);
    }
    climb_all(lane, climbs.as_mut_slice());
    finish_climbs(climbs, dones.as_mut_slice(), live.as_slice());
    for (done, job) in dones.iter_mut().zip(work.iter()).filter(|(_, job)| job.depth > 0) {
        settle(shelf, job.items.as_slice(), done);
    }
    let mut out = Vec::with_capacity(count);
    for (task, done) in dones.into_iter().enumerate() {
        out.push((low + task, Done::Storage(done)));
    }
    out
}

fn hash_accounts(lane: &mut Lane, reads: &StoreRead, shelf: &Shelf<AccountValue>, depth: usize, overlay: &mut [AccountOverlay], items: &[SlotWork<AccountValue>], done: &mut TrieDone<AccountValue>) {
    let mut laying: Laying<AccountValue> = Laying::new(items.len());
    let leaves_before = lane.leaves_hashed();
    let nodes_before = lane.nodes_hashed();
    lane.accounts.clear();
    for (at, item) in items.iter().enumerate() {
        let (before, after) = match borrow(shelf, item, &mut done.lent) {
            Some(old) => {
                let fresh = merge_accounts(old, overlay, item.low, item.high);
                let sizes = (old.len() as u64, fresh.len() as u64);
                laying.laid.push((0, item, Laid::Cell(laying.cells.len())));
                laying.cells.push(fresh);
                laying.depths.push(depth);
                done.found += !old.is_empty() as u64;
                sizes
            }
            None => {
                laying.laid.push((0, item, Laid::Range(lane.accounts.ranges())));
                match lay_accounts(&mut lane.accounts, reads, item.prefix, depth, &mut overlay[item.low..item.high]) {
                    Ok((before, after)) => {
                        done.scanned += before;
                        (before, after)
                    }
                    Err(miss) => {
                        done.miss = Some(miss);
                        return;
                    }
                }
            }
        };
        done.before += before;
        done.after += after;
        laying.leaves += after as usize;
        if laying.leaves >= WINDOW || at + 1 == items.len() {
            laying.hash(&mut lane.cells, &mut lane.refs, &mut lane.accounts, shelf, |_, item, cell, fresh| {
                lay_write(&mut done.writes, depth, item.prefix, cell);
                done.fresh.push(fresh);
            });
        }
    }
    done.hashed += lane.leaves_hashed() - leaves_before;
    done.cell_nodes += lane.nodes_hashed() - nodes_before;
}

fn climb_accounts(lane: &mut Lane, reader: TrieRead, depth: usize, top: usize, mut done: TrieDone<AccountValue>) -> TrieDone<AccountValue> {
    let mut climbs = vec![Climb::cells(Some(reader), depth, top, std::mem::take(&mut done.writes))];
    climb_all(lane, climbs.as_mut_slice());
    let mut dones = vec![done];
    finish_climbs(climbs, dones.as_mut_slice(), &[0usize]);
    dones.pop().unwrap_or_else(TrieDone::new)
}

pub fn run_early(lane: &mut Lane, reader: TrieRead, reads: &StoreRead, shelf: &Shelf<AccountValue>, depth: usize, top: usize, overlay: &[AccountOverlay], work: &AccountWork) -> TrieDone<AccountValue> {
    let mut done = TrieDone::new();
    let mut overlay = overlay[work.first..work.last].to_vec();
    hash_accounts(lane, reads, shelf, depth, overlay.as_mut_slice(), work.early.as_slice(), &mut done);
    done.overlay = overlay;
    if work.items.is_empty() && done.miss.is_none() {
        done = climb_accounts(lane, reader, depth, top, done);
    }
    settle(shelf, work.early.as_slice(), &mut done);
    done
}

pub fn run_accounts(lane: &mut Lane, reader: TrieRead, reads: &StoreRead, shelf: &Shelf<AccountValue>, depth: usize, top: usize, overlay: &[AccountOverlay], work: &AccountWork) -> TrieDone<AccountValue> {
    let mut done = TrieDone::new();
    let mut overlay = overlay[work.first..work.last].to_vec();
    hash_accounts(lane, reads, shelf, depth, overlay.as_mut_slice(), work.items.as_slice(), &mut done);
    done.overlay = overlay;
    if done.miss.is_some() {
        return done;
    }
    if !work.ready.is_empty() {
        done.writes.extend_from_slice(work.ready.as_slice());
        done.writes.sort_unstable_by_key(|write| write.index);
    }
    let mut done = climb_accounts(lane, reader, depth, top, done);
    settle(shelf, work.items.as_slice(), &mut done);
    done
}

pub fn join_tops<V: LeafValue>(lane: &mut Lane, reader: TrieRead, parts: &[TrieDone<V>], depth: usize, top: usize) -> TrieDone<V> {
    let mut done = TrieDone::new();
    let mut writes: Vec<Write> = Vec::new();
    let mut ranges = [(0usize, 0usize); MAX_DEPTH + 1];
    let mut level = depth;
    loop {
        let first = writes.len();
        for part in parts.iter() {
            let (low, high) = part.ranges[level];
            writes.extend_from_slice(&part.writes[low..high]);
        }
        ranges[level] = (first, writes.len());
        if level == top {
            break;
        }
        level -= 1;
    }
    if top == 0 {
        done.ranges = ranges;
        done.writes = writes;
        return done;
    }
    let mut climb = Climb {
        view: View { reader: Some(reader), ranges },
        depth,
        start: top - 1,
        stop: 0,
        climbing: true,
        writes,
        dirty: Vec::new(),
        first: 0,
        live: true,
        nodes: 0,
        error: None,
        chained: false,
    };
    parents(&mut climb.dirty, &climb.writes, ranges[top]);
    let mut climbs = vec![climb];
    climb_all(lane, climbs.as_mut_slice());
    let mut dones = vec![done];
    finish_climbs(climbs, dones.as_mut_slice(), &[0usize]);
    match dones.pop() {
        Some(done) => done,
        None => TrieDone::new(),
    }
}

pub struct Split {
    pub low: usize,
    pub high: usize,
    pub writes: Vec<Write>,
    pub miss: Option<Miss>,
    pub wrong: bool,
    pub scanned: u64,
    pub hashed: u64,
    pub nodes: u64,
}

pub fn split_leaf<V: LeafValue>(strip: &mut Strip<V>, depth: usize, open: &mut usize, key: &[u8; 32], value: V) {
    let child = prefix_of(key, depth + 1);
    while *open < child {
        strip.close(depth + 1);
        *open += 1;
    }
    strip.push(key, value);
}

pub fn split_close<V: LeafValue>(strip: &mut Strip<V>, reader: &TrieRead, depth: usize, low: usize, high: usize, mut open: usize, scanned: u64) -> Split {
    while open < high * 16 {
        strip.close(depth + 1);
        open += 1;
    }
    let (leaves, nodes) = (strip.leaves_hashed, strip.nodes_hashed);
    strip.hash();
    let mut out = Split { low, high, writes: Vec::with_capacity((high - low) * 16), miss: None, wrong: false, scanned, hashed: strip.leaves_hashed - leaves, nodes: strip.nodes_hashed - nodes };
    let mut index = 0usize;
    while index < (high - low) * 16 {
        let cell = strip.root(index);
        let (tag, bytes) = ref_entry(&cell.node, cell.branch);
        out.writes.push(Write { level: depth + 1, index: low * 16 + index, tag, bytes });
        index += 1;
    }
    let mut encoded: Vec<u8> = Vec::new();
    let mut jobs: Vec<(usize, usize, usize, u8)> = Vec::new();
    let mut tags = [0u8; 16];
    let mut refs = [0u8; 512];
    let mut parent = low;
    while parent < high {
        let kids = &out.writes[(parent - low) * 16..(parent - low) * 16 + 16];
        for (child, kid) in kids.iter().enumerate() {
            tags[child] = kid.tag;
            refs[child * 32..child * 32 + 32].copy_from_slice(&kid.bytes);
        }
        let start = encoded.len();
        let (kind, _) = combine(&tags, &refs, &mut encoded);
        let len = encoded.len() - start;
        let (tag, held) = reader.get(depth, parent);
        if kind == NODE_EMPTY {
            out.wrong |= tag != TAG_EMPTY;
        } else if kind == NODE_CHAIN {
            out.wrong |= tag == TAG_EMPTY || tag == TAG_BRANCH;
        } else if len < 32 {
            out.wrong |= tag as usize != len || held[0..len] != encoded[start..];
        } else {
            jobs.push((parent, start, len, if kind == NODE_BRANCH { TAG_BRANCH } else { TAG_HASH }));
        }
        parent += 1;
    }
    let nothing: &[u8] = &[];
    for group in jobs.chunks(HASH_LANES) {
        let mut inputs: [&[u8]; HASH_LANES] = [nothing; HASH_LANES];
        let mut hashes = [[0u8; 32]; HASH_LANES];
        for (input, (_, start, len, _)) in inputs.iter_mut().zip(group.iter()) {
            *input = &encoded[*start..start + len];
        }
        keccak256_batch(&inputs[0..group.len()], &mut hashes[0..group.len()]);
        for (hash, (parent, _, _, wanted)) in hashes.iter().zip(group.iter()) {
            let (tag, held) = reader.get(depth, *parent);
            out.wrong |= tag != *wanted || held != hash.as_slice();
        }
    }
    out.nodes += jobs.len() as u64;
    out
}

pub fn run_split(lane: &mut Lane, reader: &TrieRead, reads: &StoreRead, owner: Option<&[u8; 32]>, depth: usize, low: usize, high: usize) -> Split {
    let start = prefix_start(low, depth);
    let end = prefix_end(high - 1, depth);
    let mut open = low * 16;
    let mut scanned = 0u64;
    let found = match owner {
        Some(account) => {
            let strip = &mut lane.slots;
            strip.clear();
            reads.scan_storage(account, &start, end.as_ref(), |key, value| {
                scanned += 1;
                split_leaf(strip, depth, &mut open, key, value);
                true
            })
        }
        None => {
            let strip = &mut lane.accounts;
            strip.clear();
            reads.scan_accounts(&start, end.as_ref(), |key, value| {
                scanned += 1;
                split_leaf(strip, depth, &mut open, key, *value);
                true
            })
        }
    };
    if let Err(miss) = found {
        return Split { low, high, writes: Vec::new(), miss: Some(miss), wrong: false, scanned: 0, hashed: 0, nodes: 0 };
    }
    match owner {
        Some(_) => split_close(&mut lane.slots, reader, depth, low, high, open, scanned),
        None => split_close(&mut lane.accounts, reader, depth, low, high, open, scanned),
    }
}

#[derive(Clone, Copy)]
pub struct Beside<'a> {
    pub reader: TrieRead<'a>,
    pub shelf: &'a Shelf<AccountValue>,
    pub depth: usize,
    pub top: usize,
    pub overlay: &'a [AccountOverlay],
    pub work: &'a [AccountWork],
    pub turn: &'a [usize],
}

pub enum Batch<'a> {
    Storage { readers: &'a [Option<TrieRead<'a>>], shelf: &'a Shelf<U256>, slots: &'a [SlotChange], work: &'a [TrieWork], packs: &'a [(usize, usize)], beside: Option<Beside<'a>> },
    Accounts { reader: TrieRead<'a>, shelf: &'a Shelf<AccountValue>, depth: usize, top: usize, overlay: &'a [AccountOverlay], work: &'a [AccountWork], late: &'a [usize] },
    Split { reader: TrieRead<'a>, owner: Option<&'a [u8; 32]>, depth: usize, chunks: &'a [(usize, usize)] },
}

pub enum Done {
    Storage(TrieDone<U256>),
    Accounts(TrieDone<AccountValue>),
    Split(Split),
}

fn run_one(lane: &mut Lane, reads: &StoreRead, batch: &Batch, at: usize, out: &mut Vec<(usize, Done)>) {
    match batch {
        Batch::Storage { readers, shelf, slots, work, packs, beside } => match (packs.get(at), beside) {
            (Some((low, high)), _) => out.extend(run_storage(lane, readers, reads, shelf, slots, work, *low, *high)),
            (None, Some(side)) => {
                let task = side.turn[at - packs.len()];
                out.push((work.len() + task, Done::Accounts(run_early(lane, side.reader, reads, side.shelf, side.depth, side.top, side.overlay, &side.work[task]))));
            }
            (None, None) => {}
        },
        Batch::Accounts { reader, shelf, depth, top, overlay, work, late } => out.push((late[at], Done::Accounts(run_accounts(lane, *reader, reads, shelf, *depth, *top, overlay, &work[late[at]])))),
        Batch::Split { reader, owner, depth, chunks } => out.push((at, Done::Split(run_split(lane, reader, reads, *owner, *depth, chunks[at].0, chunks[at].1)))),
    }
}

fn batch_len(batch: &Batch) -> usize {
    match batch {
        Batch::Storage { packs, beside, .. } => packs.len() + beside.map_or(0, |side| side.turn.len()),
        Batch::Accounts { late, .. } => late.len(),
        Batch::Split { chunks, .. } => chunks.len(),
    }
}

pub fn drain(lane: &mut Lane, reads: &StoreRead, batch: &Batch, next: &AtomicUsize) -> Vec<(usize, Done)> {
    let mut out: Vec<(usize, Done)> = Vec::new();
    let total = batch_len(batch);
    loop {
        let at = next.fetch_add(1, Memory::Relaxed);
        if at >= total {
            return out;
        }
        run_one(lane, reads, batch, at, &mut out);
    }
}
