use crate::memo::{settle, Leaf, LeafValue, MemoKey};
use crate::subtrie::{combine, prefix_end, prefix_start, Fold, Sub, MAX_DEPTH, NODE_BRANCH, NODE_CHAIN, NODE_EMPTY, TAG_BRANCH, TAG_EMPTY, TAG_HASH};
use coil::changes::SlotChange;
use coil::frontier::TrieRead;
use coil::view::{Miss, StoreRead};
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
    above: Vec<usize>,
    scanned: Vec<Leaf<U256>>,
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
            above: Vec::new(),
            scanned: Vec::new(),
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

pub struct SlotWork {
    pub prefix: usize,
    pub key: MemoKey,
    pub old: Vec<Leaf<U256>>,
    pub scan: bool,
    pub low: usize,
    pub high: usize,
}

pub struct TrieWork {
    pub entry: usize,
    pub account: [u8; 32],
    pub id: u32,
    pub depth: usize,
    pub count: u64,
    pub weight: usize,
    pub items: Vec<SlotWork>,
}

pub struct Write {
    pub level: usize,
    pub index: usize,
    pub tag: u8,
    pub bytes: [u8; 32],
}

pub struct TrieDone {
    pub writes: Vec<Write>,
    pub fresh: Vec<Vec<Leaf<U256>>>,
    pub before: u64,
    pub after: u64,
    pub hashed: u64,
    pub nodes: u64,
    pub error: Option<trie::Error>,
    pub chained: bool,
    pub scanned: u64,
    pub miss: Option<Miss>,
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

fn chain(lane: &mut Lane, view: &View, writes: &[Write], depth: usize, level: usize, index: usize, nibble: usize, done: &mut TrieDone) -> Option<NodeRef> {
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

pub fn run_trie(lane: &mut Lane, reader: TrieRead, store: &StoreRead, slots: &[SlotChange], work: &TrieWork) -> TrieDone {
    let depth = work.depth;
    let mut done = TrieDone { writes: Vec::new(), fresh: Vec::new(), before: 0, after: 0, hashed: 0, nodes: 0, error: None, chained: false, scanned: 0, miss: None };
    let mut writes: Vec<Write> = Vec::new();
    let mut view = View { reader, ranges: [(0usize, 0usize); MAX_DEPTH + 1] };
    let mut item = 0usize;
    while item < work.items.len() {
        let slot = &work.items[item];
        item += 1;
        let mut scanned = std::mem::take(&mut lane.scanned);
        scanned.clear();
        if slot.scan {
            let end = prefix_end(slot.prefix, depth);
            let outcome = store.scan_storage(&work.account, &prefix_start(slot.prefix, depth), end.as_ref(), |key, value| {
                scanned.push(Leaf::fresh(*key, value));
                true
            });
            if let Err(miss) = outcome {
                lane.scanned = scanned;
                done.miss = Some(miss);
                return done;
            }
            done.scanned += scanned.len() as u64;
        }
        let old = if slot.scan { scanned.as_slice() } else { slot.old.as_slice() };
        let mut fresh = merge_storage(old, slots, slot.low, slot.high);
        done.before += old.len() as u64;
        lane.scanned = scanned;
        let (hashed, sub, error) = lane.fold_settled(fresh.as_mut_slice(), depth);
        if error.is_some() {
            done.error = error;
            return done;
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
    view.ranges[depth] = (0, writes.len());
    let mut level = depth;
    lane.dirty.clear();
    item = 0;
    while item < work.items.len() {
        let parent = work.items[item].prefix >> 4;
        if lane.dirty.len() == 0 || lane.dirty[lane.dirty.len() - 1] != parent {
            lane.dirty.push(parent);
        }
        item += 1;
    }
    let mut tags = [0u8; 16];
    let mut refs = [0u8; 512];
    while level > 0 {
        level -= 1;
        lane.nodes.clear();
        lane.jobs.clear();
        let first = writes.len();
        let mut visit = 0usize;
        while visit < lane.dirty.len() {
            let index = lane.dirty[visit];
            visit += 1;
            view.children(&writes, level, index, &mut tags, &mut refs);
            let start = lane.nodes.len();
            let (kind, nibble) = combine(&tags, &refs, &mut lane.nodes);
            let len = lane.nodes.len() - start;
            if kind == NODE_EMPTY {
                writes.push(Write { level, index, tag: TAG_EMPTY, bytes: [0u8; 32] });
            } else if kind == NODE_CHAIN {
                match chain(lane, &view, &writes, depth, level, index, nibble, &mut done) {
                    Some(node) => {
                        let (tag, bytes) = ref_entry(&node, false);
                        writes.push(Write { level, index, tag, bytes });
                    }
                    None => {
                        done.chained = done.error.is_none();
                        return done;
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
        lane.above.clear();
        visit = 0;
        while visit < lane.dirty.len() {
            let parent = lane.dirty[visit] >> 4;
            if lane.above.len() == 0 || lane.above[lane.above.len() - 1] != parent {
                lane.above.push(parent);
            }
            visit += 1;
        }
        std::mem::swap(&mut lane.dirty, &mut lane.above);
    }
    done.writes = writes;
    done
}

pub fn drain(lane: &mut Lane, readers: &[TrieRead], store: &StoreRead, slots: &[SlotChange], work: &[TrieWork], next: &AtomicUsize) -> Vec<(usize, TrieDone)> {
    let mut out: Vec<(usize, TrieDone)> = Vec::new();
    loop {
        let at = next.fetch_add(1, Memory::Relaxed);
        if at >= work.len() {
            return out;
        }
        out.push((at, run_trie(lane, readers[at], store, slots, &work[at])));
    }
}
