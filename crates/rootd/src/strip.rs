use crate::cell::CellRef;
use crate::memo::{shared_nibbles, Leaf, LeafValue};
use keccak::{keccak256_many_padded, pad, RATE};
use trie::{encode_branch, encode_extension, NodeRef};

pub const ROW: usize = 320;
const HEAD: usize = 40;
const CLEAR: usize = 192;
const BRANCH_ROW: usize = 576;
const TIE_ROW: usize = 192;
const LANES: usize = 64;
const LEVELS: usize = 64;
const KNOT: u32 = 1 << 31;

#[derive(Clone, Copy)]
struct Kid {
    nibble: u8,
    at: u32,
}

#[derive(Clone, Copy)]
struct Knot {
    depth: u8,
    hang: u8,
    count: u8,
    leaf: u32,
    kids: u32,
}

pub struct Strip<V> {
    keys: Vec<[u8; 32]>,
    values: Vec<V>,
    hangs: Vec<u8>,
    rows: Vec<u8>,
    refs: Vec<NodeRef>,
    open: Vec<(usize, usize)>,
    pending: Vec<Kid>,
    kids: Vec<Kid>,
    knots: Vec<Knot>,
    knot_refs: Vec<NodeRef>,
    levels: Vec<Vec<u32>>,
    nodes: Vec<u8>,
    ties: Vec<u8>,
    tied: Vec<(u32, usize)>,
    encoded: Vec<u8>,
    spans: Vec<(usize, usize)>,
    ranges: Vec<(usize, usize, u32, bool)>,
    sealed: usize,
    pub leaves_hashed: u64,
    pub nodes_hashed: u64,
}

fn nibble_at(key: &[u8; 32], position: usize) -> u8 {
    let byte = key[position / 2];
    if position % 2 == 0 { byte >> 4 } else { byte & 0x0f }
}

pub fn encode_node<V: LeafValue>(row: &mut [u8; ROW], key: &[u8; 32], hang: usize, value: &V) -> (usize, usize) {
    let whole = hang / 2;
    let path = if hang % 2 == 0 { 33 - whole } else { 32 - whole };
    let mark = if hang % 2 == 0 { 0x20 } else { 0x30 | (key[whole] & 0x0f) };
    let at = HEAD - path;
    row[HEAD..HEAD + CLEAR].fill(0);
    row[HEAD - 32..HEAD].copy_from_slice(key);
    row[at] = mark;
    let start = if path > 1 {
        row[at - 1] = 0x80 + path as u8;
        at - 1
    } else {
        at
    };
    let end = HEAD + value.place(row, HEAD);
    let payload = end - start;
    if payload < 56 {
        row[start - 1] = 0xc0 + payload as u8;
        return (start - 1, end);
    }
    row[start - 1] = payload as u8;
    row[start - 2] = 0xf8;
    (start - 2, end)
}

fn hash_rows(rows: &mut [u8], width: usize, spans: &[(usize, usize)], out: &mut [NodeRef]) -> u64 {
    for (row, (start, end)) in rows.chunks_exact_mut(width).zip(spans.iter()) {
        if end - start >= RATE {
            pad(&mut row[*start..], end - start);
        } else if end - start >= 32 {
            row[*end] = 0x01;
            row[start + RATE - 1] |= 0x80;
        }
    }
    let nothing: &[u8] = &[];
    let mut hashed = 0u64;
    for ((rows, spans), out) in rows.chunks(LANES * width).zip(spans.chunks(LANES)).zip(out.chunks_mut(LANES)) {
        let mut inputs: [&[u8]; LANES] = [nothing; LANES];
        let mut targets = [0usize; LANES];
        let mut hashes = [[0u8; 32]; LANES];
        let mut lanes = 0usize;
        for (at, (row, (start, end))) in rows.chunks_exact(width).zip(spans.iter()).enumerate() {
            if end - start < 32 {
                out[at] = NodeRef::of_node(&row[*start..*end]);
                continue;
            }
            inputs[lanes] = &row[*start..start + ((end - start) / RATE + 1) * RATE];
            targets[lanes] = at;
            lanes += 1;
        }
        keccak256_many_padded(&inputs[0..lanes], &mut hashes[0..lanes]);
        for (target, hash) in targets[0..lanes].iter().zip(hashes[0..lanes].iter()) {
            out[*target] = NodeRef::hash(hash);
        }
        hashed += lanes as u64;
    }
    hashed
}

impl<V: LeafValue> Strip<V> {
    pub fn new() -> Strip<V> {
        Strip {
            keys: Vec::new(),
            values: Vec::new(),
            hangs: Vec::new(),
            rows: vec![0u8; LANES * ROW],
            refs: Vec::new(),
            open: Vec::new(),
            pending: Vec::new(),
            kids: Vec::new(),
            knots: Vec::new(),
            knot_refs: Vec::new(),
            levels: (0..LEVELS).map(|_| Vec::new()).collect(),
            nodes: vec![0u8; LANES * BRANCH_ROW],
            ties: vec![0u8; LANES * TIE_ROW],
            tied: Vec::with_capacity(LANES),
            encoded: Vec::with_capacity(TIE_ROW),
            spans: Vec::with_capacity(LANES),
            ranges: Vec::new(),
            sealed: 0,
            leaves_hashed: 0,
            nodes_hashed: 0,
        }
    }

    pub fn clear(&mut self) {
        self.keys.clear();
        self.values.clear();
        self.hangs.clear();
        self.kids.clear();
        self.knots.clear();
        self.ranges.clear();
        for level in self.levels.iter_mut() {
            level.clear();
        }
        self.sealed = 0;
    }

    pub fn push(&mut self, key: &[u8; 32], value: V) {
        self.keys.push(*key);
        self.values.push(value);
    }

    pub fn drop_open(&mut self) {
        self.keys.truncate(self.sealed);
        self.values.truncate(self.sealed);
    }

    pub fn ranges(&self) -> usize {
        self.ranges.len()
    }

    pub fn close(&mut self, base: usize) -> usize {
        let low = self.sealed;
        let high = self.keys.len();
        self.sealed = high;
        let mut root = (low, high, 0u32, false);
        self.open.clear();
        self.pending.clear();
        let mut left = base;
        let mut at = low;
        while at < high {
            let right = if at + 1 < high { shared_nibbles(&self.keys[at], &self.keys[at + 1]) + 1 } else { base };
            let hang = if left > right { left } else { right };
            self.hangs.push(hang as u8);
            if right > left {
                self.open.push((right, self.pending.len()));
            }
            if hang > base {
                self.pending.push(Kid { nibble: nibble_at(&self.keys[at], hang - 1), at: at as u32 });
            } else {
                root.2 = at as u32;
            }
            while let Some((below, first)) = self.open.last().copied() {
                if below <= right {
                    break;
                }
                self.open.pop();
                let outer = match self.open.last() {
                    Some((below, _)) => *below,
                    None => base,
                };
                let hang = if outer > right { outer } else { right };
                let depth = below - 1;
                let knot = self.knots.len() as u32;
                self.levels[depth].push(knot);
                self.knots.push(Knot { depth: depth as u8, hang: hang as u8, count: (self.pending.len() - first) as u8, leaf: at as u32, kids: self.kids.len() as u32 });
                self.kids.extend_from_slice(&self.pending[first..]);
                self.pending.truncate(first);
                if hang > outer {
                    self.open.push((hang, first));
                }
                if hang > base {
                    self.pending.push(Kid { nibble: nibble_at(&self.keys[at], hang - 1), at: KNOT | knot });
                } else {
                    root.2 = KNOT | knot;
                    root.3 = depth == base;
                }
            }
            left = right;
            at += 1;
        }
        self.ranges.push(root);
        high - low
    }

    fn find(&self, at: u32) -> NodeRef {
        if at & KNOT != 0 { self.knot_refs[(at ^ KNOT) as usize] } else { self.refs[at as usize] }
    }

    fn hash_leaves(&mut self) {
        let count = self.sealed;
        self.refs.resize(count, NodeRef::empty());
        let mut at = 0usize;
        while at < count {
            let end = if count - at < LANES { count } else { at + LANES };
            let mut spans = [(0usize, 0usize); LANES];
            let leaves = self.keys[at..end].iter().zip(self.values[at..end].iter()).zip(self.hangs[at..end].iter());
            for ((row, span), ((key, value), hang)) in self.rows.as_chunks_mut::<ROW>().0.iter_mut().zip(spans.iter_mut()).zip(leaves) {
                *span = encode_node(row, key, *hang as usize, value);
            }
            self.leaves_hashed += hash_rows(self.rows.as_mut_slice(), ROW, &spans[0..end - at], &mut self.refs[at..end]);
            at = end;
        }
    }

    fn encode_knot(&mut self, knot: Knot, at: usize) {
        let row = &mut self.nodes[at * BRANCH_ROW..(at + 1) * BRANCH_ROW];
        let kids = &self.kids[knot.kids as usize..knot.kids as usize + knot.count as usize];
        let payload = 17 + 32 * kids.len();
        let head = if payload < 256 {
            row[0] = 0xf8;
            row[1] = payload as u8;
            2
        } else {
            row[0] = 0xf9;
            row[1] = (payload >> 8) as u8;
            row[2] = payload as u8;
            3
        };
        row[head..head + payload].fill(0x80);
        let mut index = 0usize;
        while index < kids.len() {
            let kid = kids[index];
            let found = if kid.at & KNOT != 0 { &self.knot_refs[(kid.at ^ KNOT) as usize] } else { &self.refs[kid.at as usize] };
            let Some(hash) = found.as_hash() else {
                let mut refs = [NodeRef::empty(); 16];
                for kid in kids.iter() {
                    refs[kid.nibble as usize] = if kid.at & KNOT != 0 { self.knot_refs[(kid.at ^ KNOT) as usize] } else { self.refs[kid.at as usize] };
                }
                let mut encoded: Vec<u8> = Vec::with_capacity(BRANCH_ROW);
                encode_branch(&mut encoded, &refs, &[]);
                row.fill(0);
                row[0..encoded.len()].copy_from_slice(encoded.as_slice());
                self.spans.push((0, encoded.len()));
                return;
            };
            let slot = head + kid.nibble as usize + 32 * index;
            row[slot] = 0xa0;
            row[slot + 1..slot + 33].copy_from_slice(&hash);
            index += 1;
        }
        row[head + payload..].fill(0);
        self.spans.push((0, head + payload));
    }

    fn tie(&mut self, knot: Knot, index: u32, node: &NodeRef) {
        let key = &self.keys[knot.leaf as usize];
        let mut path = [0u8; 64];
        let count = (knot.depth - knot.hang) as usize;
        for (at, nibble) in path[0..count].iter_mut().enumerate() {
            *nibble = nibble_at(key, knot.hang as usize + at);
        }
        self.encoded.clear();
        encode_extension(&mut self.encoded, &path[0..count], node);
        let start = self.tied.len() * TIE_ROW;
        let row = &mut self.ties[start..start + TIE_ROW];
        row.fill(0);
        row[0..self.encoded.len()].copy_from_slice(self.encoded.as_slice());
        self.tied.push((index, self.encoded.len()));
    }

    fn hash_ties(&mut self) {
        self.spans.clear();
        self.spans.extend(self.tied.iter().map(|tie| (0, tie.1)));
        let mut found = [NodeRef::empty(); LANES];
        self.nodes_hashed += hash_rows(self.ties.as_mut_slice(), TIE_ROW, self.spans.as_slice(), &mut found[0..self.tied.len()]);
        for ((index, _), node) in self.tied.iter().zip(found.iter()) {
            self.knot_refs[*index as usize] = *node;
        }
        self.tied.clear();
    }

    fn hash_level(&mut self, depth: usize) {
        let level = std::mem::take(&mut self.levels[depth]);
        for list in level.chunks(LANES) {
            self.spans.clear();
            for (at, index) in list.iter().enumerate() {
                self.encode_knot(self.knots[*index as usize], at);
            }
            let mut found = [NodeRef::empty(); LANES];
            self.nodes_hashed += hash_rows(self.nodes.as_mut_slice(), BRANCH_ROW, self.spans.as_slice(), &mut found[0..list.len()]);
            for (index, node) in list.iter().zip(found.iter()) {
                let knot = self.knots[*index as usize];
                if knot.hang == knot.depth {
                    self.knot_refs[*index as usize] = *node;
                    continue;
                }
                self.tie(knot, *index, node);
                if self.tied.len() == LANES {
                    self.hash_ties();
                }
            }
        }
        if !self.tied.is_empty() {
            self.hash_ties();
        }
        self.levels[depth] = level;
    }

    pub fn hash(&mut self) {
        self.hash_leaves();
        self.knot_refs.clear();
        self.knot_refs.resize(self.knots.len(), NodeRef::empty());
        let mut depth = LEVELS;
        while depth > 0 {
            depth -= 1;
            if self.levels[depth].len() > 0 {
                self.hash_level(depth);
            }
        }
    }

    pub fn root(&self, range: usize) -> CellRef {
        let (low, high, at, branch) = self.ranges[range];
        CellRef { node: if low == high { NodeRef::empty() } else { self.find(at) }, branch }
    }

    pub fn leaves(&self, range: usize) -> Vec<Leaf<V>> {
        let (low, high, _, _) = self.ranges[range];
        let mut out = Vec::with_capacity(high - low);
        let mut at = low;
        while at < high {
            let mut leaf = Leaf::fresh(self.keys[at], self.values[at]);
            leaf.node = self.refs[at];
            leaf.hang = self.hangs[at];
            leaf.clean = true;
            out.push(leaf);
            at += 1;
        }
        out
    }
}
