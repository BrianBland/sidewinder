use crate::Error;
use keccak::keccak256;
use keccak::keccak256_batch;
use trie::decode_node;
use trie::encode_branch;
use trie::encode_extension;
use trie::encode_leaf;
use trie::ChildRef;
use trie::Node;
use trie::NodeRef;
use trie::EMPTY_ROOT;

pub const NO_CELLS: usize = 255;
pub const MAX_PROOF_NODES: usize = 512;
const BATCH: usize = 256;

pub struct Leaves {
    pub keys: Vec<[u8; 32]>,
    pub bytes: Vec<u8>,
    pub ends: Vec<u32>,
}

impl Leaves {
    pub fn new() -> Leaves {
        Leaves { keys: Vec::new(), bytes: Vec::new(), ends: Vec::new() }
    }

    pub fn clear(&mut self) {
        self.keys.clear();
        self.bytes.clear();
        self.ends.clear();
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn push(&mut self, key: &[u8; 32], value: &[u8]) {
        self.keys.push(*key);
        self.bytes.extend_from_slice(value);
        self.ends.push(self.bytes.len() as u32);
    }

    pub fn seal(&mut self, key: &[u8; 32]) {
        self.keys.push(*key);
        self.ends.push(self.bytes.len() as u32);
    }

    pub fn truncate(&mut self, count: usize) {
        if count < self.keys.len() {
            let end = if count == 0 { 0 } else { self.ends[count - 1] as usize };
            self.keys.truncate(count);
            self.ends.truncate(count);
            self.bytes.truncate(end);
        }
    }

    pub fn append(&mut self, other: &Leaves) {
        let mut index: usize = 0;
        while index < other.len() {
            self.push(&other.keys[index], other.value(index));
            index += 1;
        }
    }

    pub fn value(&self, index: usize) -> &[u8] {
        let start = if index == 0 { 0 } else { self.ends[index - 1] as usize };
        &self.bytes[start..self.ends[index] as usize]
    }
}

#[derive(Clone, Copy)]
pub struct Cell {
    pub prefix: u64,
    pub node: NodeRef,
    pub branch: bool,
    pub leaves: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Outcome {
    pub more: bool,
    pub head: usize,
    pub tail: usize,
}

pub fn nibble(key: &[u8; 32], at: usize) -> u8 {
    let byte = key[at / 2];
    if at % 2 == 0 { byte >> 4 } else { byte & 0x0f }
}

pub fn shared(left: &[u8; 32], right: &[u8; 32]) -> usize {
    let mut word: usize = 0;
    while word < 4 {
        let at = word * 8;
        let a = u64::from_be_bytes([left[at], left[at + 1], left[at + 2], left[at + 3], left[at + 4], left[at + 5], left[at + 6], left[at + 7]]);
        let b = u64::from_be_bytes([right[at], right[at + 1], right[at + 2], right[at + 3], right[at + 4], right[at + 5], right[at + 6], right[at + 7]]);
        let differ = a ^ b;
        if differ != 0 {
            return word * 16 + (differ.leading_zeros() / 4) as usize;
        }
        word += 1;
    }
    64
}

pub fn prefix(key: &[u8; 32], depth: usize) -> u64 {
    let mut out: u64 = 0;
    let mut at: usize = 0;
    while at < depth && at < 16 {
        out = (out << 4) | nibble(key, at) as u64;
        at += 1;
    }
    out
}

fn before(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut index: usize = 0;
    while index < 32 {
        if left[index] != right[index] {
            return left[index] < right[index];
        }
        index += 1;
    }
    false
}

fn order_in(key: &[u8; 32], target: &[u8; 32], depth: usize) -> i32 {
    let common = shared(key, target);
    if common >= depth {
        return 0;
    }
    if nibble(key, common) < nibble(target, common) { -1 } else { 1 }
}

fn with_nibble(key: &[u8; 32], at: usize, value: u8) -> [u8; 32] {
    let mut out = *key;
    let byte = out[at / 2];
    out[at / 2] = if at % 2 == 0 { (byte & 0x0f) | (value << 4) } else { (byte & 0xf0) | value };
    out
}

fn order_of_path(path: &[u8], key: &[u8; 32], depth: usize) -> i32 {
    let mut index: usize = 0;
    while index < path.len() {
        let theirs = nibble(key, depth + index);
        if path[index] != theirs {
            return if path[index] < theirs { -1 } else { 1 };
        }
        index += 1;
    }
    0
}

#[derive(Clone, Copy)]
enum Slot {
    Ref(NodeRef),
    Job(u32),
    Node(u32),
}

#[derive(Clone, Copy)]
struct Spine {
    branch: bool,
    depth: u8,
    span: u8,
    from_origin: bool,
    slots: [Slot; 16],
}

#[derive(Clone, Copy)]
struct Job {
    first: u32,
    end: u32,
    depth: u8,
    node: NodeRef,
}

pub struct Verifier {
    origin: [u8; 32],
    last: [u8; 32],
    hashes: Vec<[u8; 32]>,
    spine: Vec<Spine>,
    jobs: Vec<Job>,
    covered: usize,
    more: bool,
    fork: Vec<u8>,
    hang: Vec<u8>,
    refs: Vec<NodeRef>,
    encoded: Vec<u8>,
    spans: Vec<u32>,
    scratch: Vec<u8>,
    cell_first: usize,
    cell_end: usize,
    pub leaves_hashed: u64,
    pub nodes_hashed: u64,
}

fn unpack(key: &[u8; 32], out: &mut [u8; 64]) {
    let mut index: usize = 0;
    while index < 32 {
        out[index * 2] = key[index] >> 4;
        out[index * 2 + 1] = key[index] & 0x0f;
        index += 1;
    }
}

impl Verifier {
    pub fn new() -> Verifier {
        Verifier {
            origin: [0u8; 32],
            last: [0u8; 32],
            hashes: Vec::new(),
            spine: Vec::new(),
            jobs: Vec::new(),
            covered: 0,
            more: false,
            fork: Vec::new(),
            hang: Vec::new(),
            refs: Vec::new(),
            encoded: Vec::new(),
            spans: Vec::new(),
            scratch: Vec::new(),
            cell_first: usize::MAX,
            cell_end: 0,
            leaves_hashed: 0,
            nodes_hashed: 0,
        }
    }

    fn range_under(&self, keys: &[[u8; 32]], target: &[u8; 32], depth: usize) -> (usize, usize) {
        let mut low = self.covered;
        let mut high = keys.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if order_in(&keys[middle], target, depth) < 0 { low = middle + 1 } else { high = middle }
        }
        let first = low;
        high = keys.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if order_in(&keys[middle], target, depth) <= 0 { low = middle + 1 } else { high = middle }
        }
        (first, low)
    }

    fn job(&mut self, keys: &[[u8; 32]], target: &[u8; 32], depth: usize) -> Result<Slot, Error> {
        let (first, end) = self.range_under(keys, target, depth);
        if end > first {
            if first != self.covered {
                return Err(Error::Stray);
            }
            self.covered = end;
        }
        self.jobs.push(Job { first: first as u32, end: end as u32, depth: depth as u8, node: NodeRef::empty() });
        Ok(Slot::Job(self.jobs.len() as u32 - 1))
    }

    fn find(&mut self, hash: &[u8; 32]) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.hashes.len() {
            if &self.hashes[index] == hash {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn side(&self, left: bool) -> [u8; 32] {
        if left { self.origin } else { self.last }
    }

    fn resolve<'a>(&mut self, keys: &[[u8; 32]], proof: &[&'a [u8]], child: &ChildRef<'a>, depth: usize, left: bool, right: bool) -> Result<Slot, Error> {
        let along = self.side(left);
        let encoded: &'a [u8] = match child {
            ChildRef::Empty => return self.job(keys, &along, depth),
            ChildRef::Hash(hash) => match self.find(hash) {
                Some(index) => proof[index],
                None => return Err(Error::MissingNode),
            },
            ChildRef::Inline(raw) => *raw,
        };
        let node = match decode_node(encoded) {
            Ok(node) => node,
            Err(_) => return Err(Error::BadNode),
        };
        match node {
            Node::Leaf { path, value: _ } => {
                let rest = path.as_slice();
                if depth + rest.len() != 64 {
                    return Err(Error::BadNode);
                }
                let below = left && order_of_path(rest, &self.origin, depth) < 0;
                let above = right && order_of_path(rest, &self.last, depth) > 0;
                if below || above {
                    if above {
                        self.more = true;
                    }
                    return Ok(Slot::Ref(child.to_node_ref()));
                }
                self.job(keys, &along, depth)
            }
            Node::Extension { path, child: inner } => {
                let rest = path.as_slice();
                let span = rest.len();
                if span == 0 || depth + span >= 64 {
                    return Err(Error::BadNode);
                }
                let left_order = if left { order_of_path(rest, &self.origin, depth) } else { 1 };
                let right_order = if right { order_of_path(rest, &self.last, depth) } else { -1 };
                let on_left = left && left_order == 0;
                let on_right = right && right_order == 0;
                if on_left || on_right {
                    let at = self.spine.len();
                    self.spine.push(Spine { branch: false, depth: depth as u8, span: span as u8, from_origin: on_left, slots: [Slot::Ref(NodeRef::empty()); 16] });
                    let slot = self.resolve(keys, proof, &inner, depth + span, on_left, on_right)?;
                    self.spine[at].slots[0] = slot;
                    return Ok(Slot::Node(at as u32));
                }
                if left_order < 0 || right_order > 0 {
                    if right_order > 0 {
                        self.more = true;
                    }
                    return Ok(Slot::Ref(child.to_node_ref()));
                }
                self.job(keys, &along, depth)
            }
            Node::Branch { children, value } => {
                if value.len() != 0 || depth >= 64 {
                    return Err(Error::BadNode);
                }
                let left_nibble = nibble(&self.origin, depth);
                let right_nibble = nibble(&self.last, depth);
                let at = self.spine.len();
                self.spine.push(Spine { branch: true, depth: depth as u8, span: 0, from_origin: left, slots: [Slot::Ref(NodeRef::empty()); 16] });
                let mut index: usize = 0;
                while index < 16 {
                    let position = index as u8;
                    let slot = if left && position < left_nibble {
                        Slot::Ref(children[index].to_node_ref())
                    } else if right && position > right_nibble {
                        let reference = children[index].to_node_ref();
                        if !reference.is_empty() {
                            self.more = true;
                        }
                        Slot::Ref(reference)
                    } else {
                        let on_left = left && position == left_nibble;
                        let on_right = right && position == right_nibble;
                        if on_left || on_right {
                            self.resolve(keys, proof, &children[index], depth + 1, on_left, on_right)?
                        } else {
                            let target = with_nibble(&along, depth, position);
                            self.job(keys, &target, depth + 1)?
                        }
                    };
                    self.spine[at].slots[index] = slot;
                    index += 1;
                }
                Ok(Slot::Node(at as u32))
            }
        }
    }

    fn prepare(&mut self, leaves: &Leaves) {
        let count = leaves.len();
        self.fork.clear();
        self.hang.clear();
        self.refs.clear();
        let mut index: usize = 0;
        while index < count {
            let next = if index + 1 < count { shared(&leaves.keys[index], &leaves.keys[index + 1]) as u8 } else { 0 };
            self.fork.push(next);
            self.hang.push(0);
            self.refs.push(NodeRef::empty());
            index += 1;
        }
        let mut job: usize = 0;
        while job < self.jobs.len() {
            let first = self.jobs[job].first as usize;
            let end = self.jobs[job].end as usize;
            let depth = self.jobs[job].depth;
            index = first;
            while index < end {
                let mut hang = depth;
                if index > first && self.fork[index - 1] + 1 > hang {
                    hang = self.fork[index - 1] + 1;
                }
                if index + 1 < end && self.fork[index] + 1 > hang {
                    hang = self.fork[index] + 1;
                }
                self.hang[index] = hang;
                index += 1;
            }
            job += 1;
        }
        let mut encoded = std::mem::take(&mut self.encoded);
        let mut spans = std::mem::take(&mut self.spans);
        let mut path = [0u8; 64];
        let mut hashes = [[0u8; 32]; BATCH];
        let mut start: usize = 0;
        while start < count {
            let stop = if count - start < BATCH { count } else { start + BATCH };
            encoded.clear();
            spans.clear();
            spans.push(0);
            index = start;
            while index < stop {
                unpack(&leaves.keys[index], &mut path);
                let hang = self.hang[index] as usize;
                encode_leaf(&mut encoded, &path[hang..], leaves.value(index));
                spans.push(encoded.len() as u32);
                index += 1;
            }
            let mut inputs: Vec<&[u8]> = Vec::with_capacity(stop - start);
            index = 0;
            while index < stop - start {
                inputs.push(&encoded[spans[index] as usize..spans[index + 1] as usize]);
                index += 1;
            }
            keccak256_batch(inputs.as_slice(), &mut hashes[0..stop - start]);
            index = 0;
            while index < stop - start {
                self.refs[start + index] = if inputs[index].len() >= 32 { NodeRef::hash(&hashes[index]) } else { NodeRef::of_node(inputs[index]) };
                index += 1;
            }
            self.leaves_hashed += (stop - start) as u64;
            start = stop;
        }
        self.encoded = encoded;
        self.spans = spans;
    }

    fn hung(&mut self, leaves: &Leaves, index: usize, depth: usize) -> NodeRef {
        let mut path = [0u8; 64];
        unpack(&leaves.keys[index], &mut path);
        self.scratch.clear();
        encode_leaf(&mut self.scratch, &path[depth..], leaves.value(index));
        self.leaves_hashed += 1;
        NodeRef::of_node(self.scratch.as_slice())
    }

    fn extended(&mut self, key: &[u8; 32], from: usize, to: usize, child: &NodeRef) -> NodeRef {
        let mut path = [0u8; 64];
        unpack(key, &mut path);
        self.scratch.clear();
        encode_extension(&mut self.scratch, &path[from..to], child);
        self.nodes_hashed += 1;
        NodeRef::of_node(self.scratch.as_slice())
    }

    fn emit(&mut self, cells: &mut Vec<Cell>, leaves: &Leaves, first: usize, end: usize, cut: usize, node: &NodeRef, branch: bool) {
        if first < self.cell_first {
            self.cell_first = first;
        }
        if end > self.cell_end {
            self.cell_end = end;
        }
        cells.push(Cell { prefix: prefix(&leaves.keys[first], cut), node: *node, branch: branch, leaves: (end - first) as u32 });
    }

    fn edges(&self, leaves: &Leaves, cut: usize) -> (usize, usize) {
        let count = leaves.len();
        if self.cell_end > 0 {
            return (self.cell_first, self.cell_end);
        }
        if cut >= 64 {
            return (count, count);
        }
        let mut head: usize = 0;
        while head < count && shared(&leaves.keys[0], &leaves.keys[head]) >= cut {
            head += 1;
        }
        (head, head)
    }

    fn build(&mut self, leaves: &Leaves, first: usize, end: usize, depth: usize, cut: usize, cells: &mut Vec<Cell>) -> NodeRef {
        if end == first {
            return NodeRef::empty();
        }
        if end - first == 1 {
            let node = self.refs[first];
            if depth == cut {
                self.emit(cells, leaves, first, end, cut, &node, false);
            } else if depth < cut && cut < 64 {
                let lower = self.hung(leaves, first, cut);
                self.emit(cells, leaves, first, end, cut, &lower, false);
            }
            return node;
        }
        let fork = shared(&leaves.keys[first], &leaves.keys[end - 1]);
        let mut children = [NodeRef::empty(); 16];
        let mut at = first;
        while at < end {
            let position = nibble(&leaves.keys[at], fork) as usize;
            let mut stop = at + 1;
            while stop < end && self.fork[stop - 1] as usize > fork {
                stop += 1;
            }
            children[position] = self.build(leaves, at, stop, fork + 1, cut, cells);
            at = stop;
        }
        self.scratch.clear();
        encode_branch(&mut self.scratch, &children, &[]);
        self.nodes_hashed += 1;
        let branch = NodeRef::of_node(self.scratch.as_slice());
        let node = if fork > depth { self.extended(&leaves.keys[first], depth, fork, &branch) } else { branch };
        if depth == cut {
            self.emit(cells, leaves, first, end, cut, &node, fork == depth);
        } else if depth < cut && cut <= fork {
            let lower = if cut == fork { branch } else { self.extended(&leaves.keys[first], cut, fork, &branch) };
            self.emit(cells, leaves, first, end, cut, &lower, cut == fork);
        }
        node
    }

    fn assemble(&mut self, slot: &Slot) -> NodeRef {
        match slot {
            Slot::Ref(node) => *node,
            Slot::Job(index) => self.jobs[*index as usize].node,
            Slot::Node(index) => {
                let spine = self.spine[*index as usize];
                if spine.branch {
                    let mut children = [NodeRef::empty(); 16];
                    let mut position: usize = 0;
                    while position < 16 {
                        children[position] = self.assemble(&spine.slots[position]);
                        position += 1;
                    }
                    self.scratch.clear();
                    encode_branch(&mut self.scratch, &children, &[]);
                    self.nodes_hashed += 1;
                    NodeRef::of_node(self.scratch.as_slice())
                } else {
                    let child = self.assemble(&spine.slots[0]);
                    let along = self.side(spine.from_origin);
                    self.extended(&along, spine.depth as usize, spine.depth as usize + spine.span as usize, &child)
                }
            }
        }
    }

    fn check_order(origin: &[u8; 32], leaves: &Leaves) -> Result<(), Error> {
        let count = leaves.len();
        if leaves.ends.len() != count {
            return Err(Error::Order);
        }
        if count == 0 {
            return Ok(());
        }
        if before(&leaves.keys[0], origin) {
            return Err(Error::BeforeOrigin);
        }
        let mut index: usize = 0;
        while index < count {
            if leaves.value(index).len() == 0 {
                return Err(Error::EmptyValue);
            }
            if index + 1 < count && !before(&leaves.keys[index], &leaves.keys[index + 1]) {
                return Err(Error::Order);
            }
            index += 1;
        }
        Ok(())
    }

    pub fn subtree(&mut self, leaves: &Leaves, depth: usize, cut: usize, cells: &mut Vec<Cell>) -> Result<NodeRef, Error> {
        Verifier::check_order(&[0u8; 32], leaves)?;
        if leaves.len() > 1 && shared(&leaves.keys[0], &leaves.keys[leaves.len() - 1]) < depth {
            return Err(Error::Stray);
        }
        self.cell_first = usize::MAX;
        self.cell_end = 0;
        self.jobs.clear();
        self.jobs.push(Job { first: 0, end: leaves.len() as u32, depth: depth as u8, node: NodeRef::empty() });
        self.prepare(leaves);
        Ok(self.build(leaves, 0, leaves.len(), depth, cut, cells))
    }

    pub fn whole(&mut self, root: &[u8; 32], leaves: &Leaves, cut: usize, cells: &mut Vec<Cell>) -> Result<(), Error> {
        if leaves.len() == 0 {
            return if root == &EMPTY_ROOT { Ok(()) } else { Err(Error::Root) };
        }
        let before_cells = cells.len();
        let node = self.subtree(leaves, 0, cut, cells)?;
        match node.as_hash() {
            Some(hash) => {
                if &hash == root {
                    return Ok(());
                }
            }
            None => {}
        }
        cells.truncate(before_cells);
        Err(Error::Root)
    }

    pub fn verify(&mut self, root: &[u8; 32], origin: &[u8; 32], leaves: &Leaves, proof: &[&[u8]], cut: usize, cells: &mut Vec<Cell>) -> Result<Outcome, Error> {
        Verifier::check_order(origin, leaves)?;
        if proof.len() == 0 {
            self.whole(root, leaves, cut, cells)?;
            let (head, tail) = self.edges(leaves, cut);
            return Ok(Outcome { more: false, head: head, tail: tail });
        }
        if proof.len() > MAX_PROOF_NODES {
            return Err(Error::TooManyNodes);
        }
        let count = leaves.len();
        self.origin = *origin;
        self.last = if count > 0 { leaves.keys[count - 1] } else { [0xffu8; 32] };
        self.hashes.clear();
        self.spine.clear();
        self.jobs.clear();
        self.covered = 0;
        self.more = false;
        self.cell_first = usize::MAX;
        self.cell_end = 0;
        let mut index: usize = 0;
        while index < proof.len() {
            self.hashes.push(keccak256(proof[index]));
            index += 1;
        }
        let top = self.resolve(leaves.keys.as_slice(), proof, &ChildRef::Hash(*root), 0, true, count > 0)?;
        if self.covered != count {
            return Err(Error::Stray);
        }
        self.prepare(leaves);
        let before_cells = cells.len();
        let mut job: usize = 0;
        while job < self.jobs.len() {
            let task = self.jobs[job];
            let lowest = if task.depth as usize <= cut { cut } else { NO_CELLS };
            let node = self.build(leaves, task.first as usize, task.end as usize, task.depth as usize, lowest, cells);
            self.jobs[job].node = node;
            job += 1;
        }
        let rebuilt = self.assemble(&top);
        match rebuilt.as_hash() {
            Some(hash) => {
                if &hash == root {
                    let (head, tail) = self.edges(leaves, cut);
                    return Ok(Outcome { more: self.more, head: head, tail: tail });
                }
            }
            None => {}
        }
        cells.truncate(before_cells);
        Err(Error::Root)
    }
}
