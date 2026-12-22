use crate::cell::{CellHasher, CellRef};
use crate::memo::{Leaf, LeafValue, MemoKey};
use crate::subtrie::{combine, prefix_end, prefix_start, MAX_DEPTH, NODE_BRANCH, NODE_CHAIN, NODE_EMPTY, TAG_BRANCH, TAG_EMPTY, TAG_HASH};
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

#[derive(Clone, Copy)]
pub enum Reads<'a> {
    Store(&'a StoreRead<'a>),
    Nothing,
}

impl<'a> Reads<'a> {
    pub fn storage(&self, account: &[u8; 32], prefix: usize, depth: usize, out: &mut Vec<Leaf<U256>>) -> Result<(), Miss> {
        match self {
            Reads::Store(store) => {
                let end = prefix_end(prefix, depth);
                store.scan_storage(account, &prefix_start(prefix, depth), end.as_ref(), |key, value| {
                    out.push(Leaf::fresh(*key, value));
                    true
                })
            }
            Reads::Nothing => Err(Miss::Need(0)),
        }
    }

    pub fn accounts(&self, prefix: usize, depth: usize, out: &mut Vec<Leaf<AccountValue>>) -> Result<(), Miss> {
        match self {
            Reads::Store(store) => {
                let end = prefix_end(prefix, depth);
                store.scan_accounts(&prefix_start(prefix, depth), end.as_ref(), |key, value| {
                    out.push(Leaf::fresh(*key, *value));
                    true
                })
            }
            Reads::Nothing => Err(Miss::Need(0)),
        }
    }
}

pub struct Lane {
    pub cells: CellHasher,
    scratch: Vec<u8>,
    nodes: Vec<u8>,
    jobs: Vec<(usize, usize, u8, usize, usize)>,
    refs: Vec<CellRef>,
}

impl Lane {
    pub fn new() -> Lane {
        Lane { cells: CellHasher::new(), scratch: Vec::new(), nodes: Vec::new(), jobs: Vec::new(), refs: Vec::new() }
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
    pub cell_nodes: u64,
    pub error: Option<trie::Error>,
    pub chained: bool,
    pub scanned: u64,
    pub miss: Option<Miss>,
    pub overlay: Vec<AccountOverlay>,
}

impl<V: LeafValue> TrieDone<V> {
    pub fn new() -> TrieDone<V> {
        TrieDone {
            writes: Vec::new(),
            ranges: [(0usize, 0usize); MAX_DEPTH + 1],
            fresh: Vec::new(),
            before: 0,
            after: 0,
            hashed: 0,
            nodes: 0,
            cell_nodes: 0,
            error: None,
            chained: false,
            scanned: 0,
            miss: None,
            overlay: Vec::new(),
        }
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

pub fn run_storage(lane: &mut Lane, readers: &[Option<TrieRead>], reads: &Reads, slots: &[SlotChange], work: &[TrieWork], low: usize, high: usize) -> Vec<(usize, Done)> {
    let count = high - low;
    let mut dones: Vec<TrieDone<U256>> = Vec::with_capacity(count);
    let mut cells: Vec<Vec<Leaf<U256>>> = Vec::new();
    let mut depths: Vec<usize> = Vec::new();
    let mut owners: Vec<(usize, usize)> = Vec::new();
    let mut buffer: Vec<Leaf<U256>> = Vec::new();
    let mut task = 0usize;
    while task < count {
        let job = &work[low + task];
        let mut done = TrieDone::new();
        let first = cells.len();
        let mut item = 0usize;
        while item < job.items.len() {
            let slot = &job.items[item];
            item += 1;
            buffer.clear();
            if slot.scan {
                if let Err(miss) = reads.storage(&job.account, slot.prefix, job.depth, &mut buffer) {
                    done.miss = Some(miss);
                    break;
                }
                done.scanned += buffer.len() as u64;
            }
            let old = if slot.scan { buffer.as_slice() } else { slot.old.as_slice() };
            done.before += old.len() as u64;
            let fresh = merge_storage(old, slots, slot.low, slot.high);
            done.after += fresh.len() as u64;
            cells.push(fresh);
            depths.push(job.depth);
            owners.push((task, slot.prefix));
        }
        if done.miss.is_some() {
            cells.truncate(first);
            depths.truncate(first);
            owners.truncate(first);
        }
        dones.push(done);
        task += 1;
    }
    let leaves_before = lane.cells.leaves_hashed;
    let nodes_before = lane.cells.nodes_hashed;
    lane.cells.hash_cells(cells.as_mut_slice(), depths.as_slice(), &mut lane.refs);
    let mut writes: Vec<Vec<Write>> = Vec::with_capacity(count);
    let mut index = 0usize;
    while index < count {
        writes.push(Vec::new());
        index += 1;
    }
    index = 0;
    for fresh in cells.into_iter() {
        let (owner, prefix) = owners[index];
        let cell = lane.refs[index];
        let (tag, bytes) = ref_entry(&cell.node, cell.branch);
        writes[owner].push(Write { level: work[low + owner].depth, index: prefix, tag, bytes });
        dones[owner].fresh.push(fresh);
        index += 1;
    }
    let mut credit = 0usize;
    while credit < count && dones[credit].miss.is_some() {
        credit += 1;
    }
    if credit < count {
        dones[credit].hashed += lane.cells.leaves_hashed - leaves_before;
        dones[credit].cell_nodes += lane.cells.nodes_hashed - nodes_before;
    }
    let mut climbs: Vec<Climb> = Vec::new();
    let mut live: Vec<usize> = Vec::new();
    for (task, list) in writes.into_iter().enumerate() {
        if dones[task].miss.is_some() {
            continue;
        }
        let job = &work[low + task];
        let reader = if job.depth > 0 { readers[low + task] } else { None };
        climbs.push(Climb::cells(reader, job.depth, job.top, list));
        live.push(task);
    }
    climb_all(lane, climbs.as_mut_slice());
    finish_climbs(climbs, dones.as_mut_slice(), live.as_slice());
    let mut out = Vec::with_capacity(count);
    for (task, done) in dones.into_iter().enumerate() {
        out.push((low + task, Done::Storage(done)));
    }
    out
}

pub fn run_accounts(lane: &mut Lane, reader: TrieRead, reads: &Reads, depth: usize, top: usize, work: &AccountWork) -> TrieDone<AccountValue> {
    let mut done = TrieDone::new();
    let mut overlay = work.overlay.clone();
    let mut cells: Vec<Vec<Leaf<AccountValue>>> = Vec::with_capacity(work.items.len());
    let mut depths: Vec<usize> = Vec::with_capacity(work.items.len());
    let mut buffer: Vec<Leaf<AccountValue>> = Vec::new();
    for slot in work.items.iter() {
        buffer.clear();
        if slot.scan {
            if let Err(miss) = reads.accounts(slot.prefix, depth, &mut buffer) {
                done.miss = Some(miss);
                done.overlay = overlay;
                return done;
            }
            done.scanned += buffer.len() as u64;
        }
        let old = if slot.scan { buffer.as_slice() } else { slot.old.as_slice() };
        done.before += old.len() as u64;
        let fresh = merge_accounts(old, overlay.as_mut_slice(), slot.low, slot.high);
        done.after += fresh.len() as u64;
        cells.push(fresh);
        depths.push(depth);
    }
    done.overlay = overlay;
    let leaves_before = lane.cells.leaves_hashed;
    let nodes_before = lane.cells.nodes_hashed;
    lane.cells.hash_cells(cells.as_mut_slice(), depths.as_slice(), &mut lane.refs);
    done.hashed += lane.cells.leaves_hashed - leaves_before;
    done.cell_nodes += lane.cells.nodes_hashed - nodes_before;
    let mut writes: Vec<Write> = Vec::with_capacity(cells.len());
    for (index, fresh) in cells.into_iter().enumerate() {
        let cell = lane.refs[index];
        let (tag, bytes) = ref_entry(&cell.node, cell.branch);
        writes.push(Write { level: depth, index: work.items[index].prefix, tag, bytes });
        done.fresh.push(fresh);
    }
    let mut climbs = vec![Climb::cells(Some(reader), depth, top, writes)];
    climb_all(lane, climbs.as_mut_slice());
    let mut dones = vec![done];
    finish_climbs(climbs, dones.as_mut_slice(), &[0usize]);
    match dones.pop() {
        Some(done) => done,
        None => TrieDone::new(),
    }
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

pub enum Batch<'a> {
    Storage { readers: &'a [Option<TrieRead<'a>>], slots: &'a [SlotChange], work: &'a [TrieWork], packs: &'a [(usize, usize)] },
    Accounts { reader: TrieRead<'a>, depth: usize, top: usize, work: &'a [AccountWork] },
}

pub enum Done {
    Storage(TrieDone<U256>),
    Accounts(TrieDone<AccountValue>),
}

fn run_one(lane: &mut Lane, reads: &Reads, batch: &Batch, at: usize, out: &mut Vec<(usize, Done)>) {
    match batch {
        Batch::Storage { readers, slots, work, packs } => {
            let (low, high) = packs[at];
            out.extend(run_storage(lane, readers, reads, slots, work, low, high));
        }
        Batch::Accounts { reader, depth, top, work } => out.push((at, Done::Accounts(run_accounts(lane, *reader, reads, *depth, *top, &work[at])))),
    }
}

fn batch_len(batch: &Batch) -> usize {
    match batch {
        Batch::Storage { packs, .. } => packs.len(),
        Batch::Accounts { work, .. } => work.len(),
    }
}

pub fn drain(lane: &mut Lane, reads: &Reads, batch: &Batch, next: &AtomicUsize) -> Vec<(usize, Done)> {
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
