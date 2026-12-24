use crate::memo::{shared_nibbles, Leaf, LeafValue};
use crate::strip::{encode_node, ROW};
use keccak::keccak256_batch;
use trie::{encode_branch, encode_extension, NodeRef};

const KIND_LEAF: u8 = 0;
const KIND_BRANCH: u8 = 1;
const KIND_EXTENSION: u8 = 2;
const HASH_LANES: usize = 64;
const LEVELS: usize = 130;
const WINDOW_LEAVES: usize = 1 << 14;

#[derive(Clone, Copy)]
pub enum Child {
    Ready(NodeRef),
    Job(u32),
}

#[derive(Clone, Copy)]
struct Job {
    kind: u8,
    cell: u32,
    owner: u32,
    hang: u8,
    top: bool,
    start: u32,
    count: u32,
    inner: u32,
    result: NodeRef,
}

#[derive(Clone, Copy)]
pub struct CellRef {
    pub node: NodeRef,
    pub branch: bool,
}

pub struct CellHasher {
    nodes: Vec<u8>,
    jobs: Vec<Job>,
    children: Vec<(u8, Child)>,
    paths: Vec<u8>,
    levels: Vec<Vec<u32>>,
    leaf_jobs: Vec<u32>,
    roots: Vec<(Child, bool)>,
    dirty: Vec<u32>,
    pending: Vec<u32>,
    pub window: usize,
    pub leaves_hashed: u64,
    pub nodes_hashed: u64,
}

fn nibble_of(key: &[u8; 32], position: usize) -> u8 {
    let byte = key[position / 2];
    if position % 2 == 0 { byte >> 4 } else { byte & 0x0f }
}

impl CellHasher {
    pub fn new() -> CellHasher {
        let mut levels = Vec::with_capacity(LEVELS);
        let mut index = 0usize;
        while index < LEVELS {
            levels.push(Vec::new());
            index += 1;
        }
        CellHasher {
            nodes: Vec::new(),
            jobs: Vec::new(),
            children: Vec::new(),
            paths: Vec::new(),
            levels,
            leaf_jobs: Vec::new(),
            roots: Vec::new(),
            dirty: Vec::new(),
            pending: Vec::new(),
            window: WINDOW_LEAVES,
            leaves_hashed: 0,
            nodes_hashed: 0,
        }
    }

    fn reset(&mut self) {
        self.nodes.clear();
        self.jobs.clear();
        self.children.clear();
        self.paths.clear();
        let mut index = 0usize;
        while index < LEVELS {
            self.levels[index].clear();
            index += 1;
        }
        self.leaf_jobs.clear();
        self.roots.clear();
    }

    fn resolve(&self, child: &Child) -> NodeRef {
        match child {
            Child::Ready(node) => *node,
            Child::Job(at) => self.jobs[*at as usize].result,
        }
    }

    fn leaf<V: LeafValue>(&mut self, leaves: &mut [Leaf<V>], cell: usize, at: usize, hang: usize) -> Child {
        if leaves[at].hang as usize == hang {
            return Child::Ready(leaves[at].node);
        }
        let mut row = [0u8; ROW];
        let (low, high) = encode_node(&mut row, &leaves[at].key, hang, &leaves[at].value);
        let start = self.nodes.len();
        self.nodes.extend_from_slice(&row[low..high]);
        let len = high - low;
        if len < 32 {
            let node = NodeRef::of_node(&self.nodes[start..]);
            self.nodes.truncate(start);
            leaves[at].node = node;
            leaves[at].hang = hang as u8;
            return Child::Ready(node);
        }
        let index = self.jobs.len() as u32;
        self.jobs.push(Job { kind: KIND_LEAF, cell: cell as u32, owner: at as u32, hang: hang as u8, top: false, start: start as u32, count: len as u32, inner: 0, result: NodeRef::empty() });
        self.leaf_jobs.push(index);
        Child::Job(index)
    }

    fn subtree<V: LeafValue>(&mut self, leaves: &mut [Leaf<V>], cell: usize, low: usize, high: usize, hang: usize) -> Child {
        if low == high {
            return self.leaf(leaves, cell, low, hang);
        }
        let depth = shared_nibbles(&leaves[low].key, &leaves[high].key);
        let first = nibble_of(&leaves[low].key, depth);
        let mut owner = low;
        while owner + 1 <= high && nibble_of(&leaves[owner + 1].key, depth) == first {
            owner += 1;
        }
        let dirty = self.dirty[high + 1] - self.dirty[low];
        if dirty == 0 && leaves[owner].split_hang as usize == hang {
            return Child::Ready(leaves[owner].split);
        }
        let mut resolved: [(u8, Child); 16] = [(0u8, Child::Ready(NodeRef::empty())); 16];
        let mut count = 0usize;
        let mut start = low;
        while start <= high {
            let nibble = nibble_of(&leaves[start].key, depth);
            let mut end = start;
            while end + 1 <= high && nibble_of(&leaves[end + 1].key, depth) == nibble {
                end += 1;
            }
            let child = self.subtree(leaves, cell, start, end, depth + 1);
            resolved[count] = (nibble, child);
            count += 1;
            start = end + 1;
        }
        let children_at = self.children.len() as u32;
        let mut index = 0usize;
        while index < count {
            self.children.push(resolved[index]);
            index += 1;
        }
        let branch = self.jobs.len() as u32;
        self.jobs.push(Job { kind: KIND_BRANCH, cell: cell as u32, owner: owner as u32, hang: hang as u8, top: depth == hang, start: children_at, count: count as u32, inner: 0, result: NodeRef::empty() });
        self.levels[2 * depth + 1].push(branch);
        if depth == hang {
            return Child::Job(branch);
        }
        let path_at = self.paths.len() as u32;
        let mut position = hang;
        while position < depth {
            self.paths.push(nibble_of(&leaves[low].key, position));
            position += 1;
        }
        let extension = self.jobs.len() as u32;
        self.jobs.push(Job { kind: KIND_EXTENSION, cell: cell as u32, owner: owner as u32, hang: hang as u8, top: true, start: path_at, count: (depth - hang) as u32, inner: branch, result: NodeRef::empty() });
        self.levels[2 * depth].push(extension);
        Child::Job(extension)
    }

    fn plan<V: LeafValue>(&mut self, leaves: &mut [Leaf<V>], cell: usize, depth: usize) {
        if leaves.len() == 0 {
            self.roots.push((Child::Ready(NodeRef::empty()), false));
            return;
        }
        self.dirty.clear();
        self.dirty.push(0);
        let mut index = 0usize;
        while index < leaves.len() {
            let mark = if leaves[index].clean { 0 } else { 1 };
            let last = self.dirty[index];
            self.dirty.push(last + mark);
            index += 1;
        }
        let branch = leaves.len() > 1 && shared_nibbles(&leaves[0].key, &leaves[leaves.len() - 1].key) == depth;
        let root = self.subtree(leaves, cell, 0, leaves.len() - 1, depth);
        self.roots.push((root, branch));
    }

    fn encode_job(&mut self, at: usize) -> (usize, usize) {
        let job = self.jobs[at];
        let start = self.nodes.len();
        if job.kind == KIND_BRANCH {
            let mut refs = [NodeRef::empty(); 16];
            let mut index = 0usize;
            while index < job.count as usize {
                let (nibble, child) = self.children[job.start as usize + index];
                refs[nibble as usize] = self.resolve(&child);
                index += 1;
            }
            let nothing: &[u8] = &[];
            encode_branch(&mut self.nodes, &refs, nothing);
        } else {
            let child = self.jobs[job.inner as usize].result;
            let mut path = [0u8; 64];
            let count = job.count as usize;
            path[0..count].copy_from_slice(&self.paths[job.start as usize..job.start as usize + count]);
            encode_extension(&mut self.nodes, &path[0..count], &child);
        }
        (start, self.nodes.len() - start)
    }

    fn hash_pending(&mut self, spans: &[(usize, usize)]) -> u64 {
        let nothing: &[u8] = &[];
        let mut hashed = 0u64;
        let mut at = 0usize;
        while at < self.pending.len() {
            let mut inputs: [&[u8]; HASH_LANES] = [nothing; HASH_LANES];
            let mut targets = [0usize; HASH_LANES];
            let mut count = 0usize;
            while at < self.pending.len() && count < HASH_LANES {
                let job = self.pending[at] as usize;
                let (start, len) = spans[at];
                if len < 32 {
                    self.jobs[job].result = NodeRef::of_node(&self.nodes[start..start + len]);
                } else {
                    inputs[count] = &self.nodes[start..start + len];
                    targets[count] = job;
                    count += 1;
                }
                at += 1;
            }
            let mut hashes = [[0u8; 32]; HASH_LANES];
            keccak256_batch(&inputs[0..count], &mut hashes[0..count]);
            let mut lane = 0usize;
            while lane < count {
                self.jobs[targets[lane]].result = NodeRef::hash(&hashes[lane]);
                lane += 1;
            }
            hashed += count as u64;
        }
        hashed
    }

    pub fn hash_cells<V: LeafValue>(&mut self, cells: &mut [Vec<Leaf<V>>], depths: &[usize], out: &mut Vec<CellRef>) {
        out.clear();
        let mut low = 0usize;
        while low < cells.len() {
            let mut high = low;
            let mut leaves = 0usize;
            while high < cells.len() && leaves < self.window {
                leaves += cells[high].len() + 1;
                high += 1;
            }
            self.hash_window(&mut cells[low..high], &depths[low..high], out);
            low = high;
        }
    }

    fn hash_window<V: LeafValue>(&mut self, cells: &mut [Vec<Leaf<V>>], depths: &[usize], out: &mut Vec<CellRef>) {
        self.reset();
        let mut cell = 0usize;
        while cell < cells.len() {
            self.plan(cells[cell].as_mut_slice(), cell, depths[cell]);
            cell += 1;
        }
        let mut spans: Vec<(usize, usize)> = Vec::new();
        self.pending.clear();
        let mut index = 0usize;
        while index < self.leaf_jobs.len() {
            let job = self.jobs[self.leaf_jobs[index] as usize];
            self.pending.push(self.leaf_jobs[index]);
            spans.push((job.start as usize, job.count as usize));
            index += 1;
        }
        self.leaves_hashed += self.hash_pending(spans.as_slice());
        let mut level = LEVELS;
        while level > 0 {
            level -= 1;
            if self.levels[level].len() == 0 {
                continue;
            }
            let list = std::mem::take(&mut self.levels[level]);
            spans.clear();
            self.pending.clear();
            index = 0;
            while index < list.len() {
                let span = self.encode_job(list[index] as usize);
                spans.push(span);
                self.pending.push(list[index]);
                index += 1;
            }
            self.nodes_hashed += self.hash_pending(spans.as_slice());
            self.levels[level] = list;
        }
        index = 0;
        while index < self.jobs.len() {
            let job = self.jobs[index];
            let leaves = &mut cells[job.cell as usize];
            if job.kind == KIND_LEAF {
                leaves[job.owner as usize].node = job.result;
                leaves[job.owner as usize].hang = job.hang;
            } else if job.top {
                leaves[job.owner as usize].split = job.result;
                leaves[job.owner as usize].split_hang = job.hang;
            }
            index += 1;
        }
        cell = 0;
        while cell < cells.len() {
            let (root, branch) = self.roots[cell];
            out.push(CellRef { node: self.resolve(&root), branch });
            let leaves = &mut cells[cell];
            index = 0;
            while index < leaves.len() {
                leaves[index].clean = true;
                index += 1;
            }
            cell += 1;
        }
    }
}
