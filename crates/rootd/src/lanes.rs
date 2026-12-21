use crate::memo::{settle, Leaf, LeafValue, MemoKey};
use crate::subtrie::{combine, prefix_end, prefix_start, Fold, Sub, MAX_DEPTH, NODE_BRANCH, NODE_CHAIN, NODE_EMPTY, TAG_BRANCH, TAG_EMPTY, TAG_HASH};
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

pub struct Lane {
    fold: Fold,
    scratch: Vec<u8>,
    encoded: Vec<u8>,
    nodes: Vec<u8>,
    jobs: Vec<(usize, u8, usize, usize)>,
    dirty: Vec<usize>,
    scanned: Vec<Leaf<U256>>,
    scanned_accounts: Vec<Leaf<AccountValue>>,
}

impl Lane {
    pub fn new() -> Lane {
        Lane {
            fold: Fold::new(),
            scratch: Vec::new(),
            encoded: Vec::new(),
            nodes: Vec::new(),
            jobs: Vec::new(),
            dirty: Vec::new(),
            scanned: Vec::new(),
            scanned_accounts: Vec::new(),
        }
    }

    pub fn fold_settled<V: LeafValue>(&mut self, leaves: &mut [Leaf<V>], depth: usize) -> (u64, Option<Sub>, Option<trie::Error>) {
        fold_settled(&mut self.fold, &mut self.scratch, &mut self.encoded, leaves, depth)
    }
}

pub fn fold_settled<V: LeafValue>(fold: &mut Fold, scratch: &mut Vec<u8>, encoded: &mut Vec<u8>, leaves: &mut [Leaf<V>], depth: usize) -> (u64, Option<Sub>, Option<trie::Error>) {
    let hashed = settle(leaves, depth, scratch);
    fold.begin(depth);
    let mut index = 0usize;
    while index < leaves.len() {
        let leaf = &leaves[index];
        encoded.clear();
        leaf.value.encode(encoded);
        fold.leaf_hinted(&leaf.key, encoded.as_slice(), &leaf.node);
        index += 1;
    }
    let sub = fold.close();
    (hashed, sub, fold.error())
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

pub fn merge_storage(old: &[Leaf<U256>], slots: &[SlotChange], low: usize, high: usize) -> Vec<Leaf<U256>> {
    let mut out = Vec::with_capacity(old.len() + high - low);
    let mut i = 0usize;
    let mut j = low;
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
                }
                j += 1;
            }
            Ordering::Equal => {
                if !slots[j].value.is_zero() {
                    out.push(if slots[j].value == old[i].value { old[i] } else { Leaf::fresh(old[i].key, slots[j].value) });
                }
                i += 1;
                j += 1;
            }
            Ordering::Greater => {
                out.push(old[i]);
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
                }
                j += 1;
            }
            Ordering::Equal => {
                if let Some(fresh) = resolve(&mut overlay[j], Some(&old[i].value)) {
                    out.push(if fresh == old[i].value { old[i] } else { Leaf::fresh(old[i].key, fresh) });
                }
                i += 1;
                j += 1;
            }
            Ordering::Greater => {
                out.push(old[i]);
                i += 1;
            }
        }
    }
    out
}

pub struct SlotWork<V: LeafValue> {
    pub prefix: usize,
    pub key: MemoKey,
    pub old: Vec<Leaf<V>>,
    pub scan: bool,
    pub low: usize,
    pub high: usize,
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
    pub weight: usize,
    pub overlay: Vec<AccountOverlay>,
    pub items: Vec<SlotWork<AccountValue>>,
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
    pub fresh: Vec<Vec<Leaf<V>>>,
    pub before: u64,
    pub after: u64,
    pub hashed: u64,
    pub nodes: u64,
    pub error: Option<trie::Error>,
    pub chained: bool,
    pub scanned: u64,
    pub miss: Option<Miss>,
    pub overlay: Vec<AccountOverlay>,
}

impl<V: LeafValue> TrieDone<V> {
    pub fn new() -> TrieDone<V> {
        TrieDone { writes: Vec::new(), ranges: [(0usize, 0usize); MAX_DEPTH + 1], fresh: Vec::new(), before: 0, after: 0, hashed: 0, nodes: 0, error: None, chained: false, scanned: 0, miss: None, overlay: Vec::new() }
    }
}

struct View<'a> {
    reader: TrieRead<'a>,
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
        let (tag, bytes) = self.reader.get(level, index);
        out.copy_from_slice(bytes);
        (tag, out)
    }

    fn children(&self, writes: &[Write], level: usize, index: usize, tags: &mut [u8; 16], refs: &mut [u8; 512]) {
        let (base_tags, base_refs) = self.reader.children(level, index);
        tags.copy_from_slice(base_tags);
        refs.copy_from_slice(base_refs);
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

fn extension(lane: &mut Lane, path: &[u8], child: &NodeRef) -> NodeRef {
    lane.scratch.clear();
    encode_extension(&mut lane.scratch, path, child);
    NodeRef::of_node(lane.scratch.as_slice())
}

fn chain<V: LeafValue>(lane: &mut Lane, view: &View, writes: &[Write], depth: usize, level: usize, index: usize, nibble: usize, done: &mut TrieDone<V>) -> Option<NodeRef> {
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
            done.nodes += 1;
            return Some(extension(lane, &path[0..path_len], &NodeRef::hash(&reference)));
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
            done.error = Some(trie::Error::InvalidNode);
            return None;
        }
        if present >= 2 {
            done.nodes += 1;
            let inline = NodeRef::of_node(&reference[0..tag as usize]);
            return Some(extension(lane, &path[0..path_len], &inline));
        }
        path[path_len] = last as u8;
        path_len += 1;
        at = at * 16 + last;
        at_depth += 1;
    }
}

fn hash_jobs(lane: &mut Lane, writes: &mut [Write]) {
    let nothing: &[u8] = &[];
    let mut at = 0usize;
    while at < lane.jobs.len() {
        let count = if lane.jobs.len() - at < HASH_LANES { lane.jobs.len() - at } else { HASH_LANES };
        let mut inputs: [&[u8]; HASH_LANES] = [nothing; HASH_LANES];
        let mut hashes = [[0u8; 32]; HASH_LANES];
        let mut slot = 0usize;
        while slot < count {
            let (_, _, start, len) = lane.jobs[at + slot];
            inputs[slot] = &lane.nodes[start..start + len];
            slot += 1;
        }
        keccak256_batch(&inputs[0..count], &mut hashes[0..count]);
        slot = 0;
        while slot < count {
            let (position, tag, _, len) = lane.jobs[at + slot];
            let write = &mut writes[position];
            if len < 32 {
                write.tag = len as u8;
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

fn refresh<V: LeafValue, S: FnMut(usize, &mut Vec<Leaf<V>>) -> Result<(), Miss>, M: FnMut(&[Leaf<V>], &SlotWork<V>) -> Vec<Leaf<V>>>(
    lane: &mut Lane,
    buffer: &mut Vec<Leaf<V>>,
    depth: usize,
    items: &[SlotWork<V>],
    mut scan: S,
    mut merge: M,
    writes: &mut Vec<Write>,
    done: &mut TrieDone<V>,
) -> bool {
    let mut item = 0usize;
    while item < items.len() {
        let slot = &items[item];
        item += 1;
        buffer.clear();
        if slot.scan {
            if let Err(miss) = scan(slot.prefix, buffer) {
                done.miss = Some(miss);
                return false;
            }
            done.scanned += buffer.len() as u64;
        }
        let old = if slot.scan { buffer.as_slice() } else { slot.old.as_slice() };
        let mut fresh = merge(old, slot);
        done.before += old.len() as u64;
        let (hashed, sub, error) = lane.fold_settled(fresh.as_mut_slice(), depth);
        if error.is_some() {
            done.error = error;
            return false;
        }
        let (tag, bytes) = match sub {
            Some(sub) => ref_entry(&sub.node, sub.branch),
            None => (TAG_EMPTY, [0u8; 32]),
        };
        writes.push(Write { level: depth, index: slot.prefix, tag, bytes });
        done.after += fresh.len() as u64;
        done.hashed += hashed;
        done.fresh.push(fresh);
    }
    true
}

fn parents(lane: &mut Lane, writes: &[Write], range: (usize, usize)) {
    lane.dirty.clear();
    let mut at = range.0;
    while at < range.1 {
        let parent = writes[at].index >> 4;
        if lane.dirty.len() == 0 || lane.dirty[lane.dirty.len() - 1] != parent {
            lane.dirty.push(parent);
        }
        at += 1;
    }
}

fn climb<V: LeafValue>(lane: &mut Lane, view: &mut View, writes: &mut Vec<Write>, depth: usize, from: usize, to: usize, done: &mut TrieDone<V>) -> bool {
    let mut tags = [0u8; 16];
    let mut refs = [0u8; 512];
    let mut level = from;
    loop {
        lane.nodes.clear();
        lane.jobs.clear();
        let first = writes.len();
        let mut visit = 0usize;
        while visit < lane.dirty.len() {
            let index = lane.dirty[visit];
            visit += 1;
            view.children(writes, level, index, &mut tags, &mut refs);
            let start = lane.nodes.len();
            let (kind, nibble) = combine(&tags, &refs, &mut lane.nodes);
            let len = lane.nodes.len() - start;
            if kind == NODE_EMPTY {
                writes.push(Write { level, index, tag: TAG_EMPTY, bytes: [0u8; 32] });
            } else if kind == NODE_CHAIN {
                match chain(lane, view, writes, depth, level, index, nibble, done) {
                    Some(node) => {
                        let (tag, bytes) = ref_entry(&node, false);
                        writes.push(Write { level, index, tag, bytes });
                    }
                    None => {
                        done.chained = done.error.is_none();
                        return false;
                    }
                }
            } else {
                lane.jobs.push((writes.len(), if kind == NODE_BRANCH { TAG_BRANCH } else { TAG_HASH }, start, len));
                writes.push(Write { level, index, tag: TAG_EMPTY, bytes: [0u8; 32] });
            }
        }
        hash_jobs(lane, writes.as_mut_slice());
        done.nodes += lane.jobs.len() as u64;
        view.ranges[level] = (first, writes.len());
        if level == to {
            return true;
        }
        parents(lane, writes, view.ranges[level]);
        level -= 1;
    }
}

pub fn run_trie(lane: &mut Lane, reader: TrieRead, store: &StoreRead, slots: &[SlotChange], work: &TrieWork) -> TrieDone<U256> {
    let depth = work.depth;
    let mut done = TrieDone::new();
    let mut writes: Vec<Write> = Vec::new();
    let mut buffer = std::mem::take(&mut lane.scanned);
    let refreshed = refresh(
        lane,
        &mut buffer,
        depth,
        work.items.as_slice(),
        |prefix, out| {
            let end = prefix_end(prefix, depth);
            store.scan_storage(&work.account, &prefix_start(prefix, depth), end.as_ref(), |key, value| {
                out.push(Leaf::fresh(*key, value));
                true
            })
        },
        |old, slot| merge_storage(old, slots, slot.low, slot.high),
        &mut writes,
        &mut done,
    );
    lane.scanned = buffer;
    if !refreshed {
        return done;
    }
    let mut view = View { reader, ranges: [(0usize, 0usize); MAX_DEPTH + 1] };
    view.ranges[depth] = (0, writes.len());
    parents(lane, &writes, view.ranges[depth]);
    if !climb(lane, &mut view, &mut writes, depth, depth - 1, work.top, &mut done) {
        return done;
    }
    done.ranges = view.ranges;
    done.writes = writes;
    done
}

pub fn run_accounts(lane: &mut Lane, reader: TrieRead, store: &StoreRead, depth: usize, top: usize, work: &AccountWork) -> TrieDone<AccountValue> {
    let mut done = TrieDone::new();
    let mut writes: Vec<Write> = Vec::new();
    let mut overlay = work.overlay.clone();
    let mut buffer = std::mem::take(&mut lane.scanned_accounts);
    let refreshed = refresh(
        lane,
        &mut buffer,
        depth,
        work.items.as_slice(),
        |prefix, out| {
            let end = prefix_end(prefix, depth);
            store.scan_accounts(&prefix_start(prefix, depth), end.as_ref(), |key, value| {
                out.push(Leaf::fresh(*key, *value));
                true
            })
        },
        |old, slot| merge_accounts(old, overlay.as_mut_slice(), slot.low, slot.high),
        &mut writes,
        &mut done,
    );
    lane.scanned_accounts = buffer;
    done.overlay = overlay;
    if !refreshed {
        return done;
    }
    let mut view = View { reader, ranges: [(0usize, 0usize); MAX_DEPTH + 1] };
    view.ranges[depth] = (0, writes.len());
    parents(lane, &writes, view.ranges[depth]);
    if !climb(lane, &mut view, &mut writes, depth, depth - 1, top, &mut done) {
        return done;
    }
    done.ranges = view.ranges;
    done.writes = writes;
    done
}

pub fn join_tops<V: LeafValue>(lane: &mut Lane, reader: TrieRead, parts: &[TrieDone<V>], depth: usize, top: usize) -> TrieDone<V> {
    let mut done = TrieDone::new();
    let mut writes: Vec<Write> = Vec::new();
    let mut view = View { reader, ranges: [(0usize, 0usize); MAX_DEPTH + 1] };
    let mut level = depth;
    loop {
        let first = writes.len();
        for part in parts.iter() {
            let (low, high) = part.ranges[level];
            writes.extend_from_slice(&part.writes[low..high]);
        }
        view.ranges[level] = (first, writes.len());
        if level == top {
            break;
        }
        level -= 1;
    }
    if top > 0 {
        parents(lane, &writes, view.ranges[top]);
        if !climb(lane, &mut view, &mut writes, depth, top - 1, 0, &mut done) {
            return done;
        }
    }
    done.ranges = view.ranges;
    done.writes = writes;
    done
}

pub enum Batch<'a> {
    Storage { readers: &'a [TrieRead<'a>], slots: &'a [SlotChange], work: &'a [TrieWork] },
    Accounts { reader: TrieRead<'a>, depth: usize, top: usize, work: &'a [AccountWork] },
}

pub enum Done {
    Storage(TrieDone<U256>),
    Accounts(TrieDone<AccountValue>),
}

fn run_one(lane: &mut Lane, store: &StoreRead, batch: &Batch, at: usize) -> Done {
    match batch {
        Batch::Storage { readers, slots, work } => Done::Storage(run_trie(lane, readers[at], store, slots, &work[at])),
        Batch::Accounts { reader, depth, top, work } => Done::Accounts(run_accounts(lane, *reader, store, *depth, *top, &work[at])),
    }
}

fn batch_len(batch: &Batch) -> usize {
    match batch {
        Batch::Storage { work, .. } => work.len(),
        Batch::Accounts { work, .. } => work.len(),
    }
}

pub fn drain(lane: &mut Lane, store: &StoreRead, batch: &Batch, next: &AtomicUsize) -> Vec<(usize, Done)> {
    let mut out: Vec<(usize, Done)> = Vec::new();
    let total = batch_len(batch);
    loop {
        let at = next.fetch_add(1, Memory::Relaxed);
        if at >= total {
            return out;
        }
        out.push((at, run_one(lane, store, batch, at)));
    }
}
