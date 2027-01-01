use crate::deps;

const LANES: usize = 8;

const EMPTY_LEAF_PATH: u8 = 0x20;

const UNSEEN: [u8; 32] = [0u8; 32];

const BRANCH_BYTES: usize = 16 * 33 + 4;

fn part_of(bytes: &[u8], start: usize, end: usize) -> &[u8] {
    match bytes.get(start..end) {
        Some(part) => part,
        None => &[],
    }
}

struct Leaf<'a> {
    key: &'a [u8],
    value: &'a [u8],
    hash: Option<[u8; 32]>,
}

impl Leaf<'_> {
    fn nibbles(&self) -> usize {
        self.key.len() * 2
    }

    fn nibble(&self, index: usize) -> u8 {
        match self.key.get(index / 2) {
            Some(byte) if index % 2 == 0 => *byte >> 4,
            Some(byte) => *byte & 0x0f,
            None => 0,
        }
    }
}

fn push_path(out: &mut Vec<u8>, leaf: &Leaf, from: usize, to: usize, flag: u8) {
    let mut compact: Vec<u8> = Vec::new();
    let mut at = from;
    if to.saturating_sub(from) % 2 == 1 {
        compact.push(((flag | 1) << 4) | leaf.nibble(at));
        at += 1;
    } else {
        compact.push(flag << 4);
    }
    while at < to {
        compact.push((leaf.nibble(at) << 4) | leaf.nibble(at + 1));
        at = at.saturating_add(2);
    }
    deps::put_bytes(out, compact.as_slice());
}

enum Child {
    Empty,
    Hashed([u8; 32]),
    Node(Vec<u8>),
}

fn child_of(leaves: &[Leaf], depth: usize) -> Child {
    match leaves {
        [] => Child::Empty,
        [leaf] if leaf.nibbles() == depth => match leaf.hash {
            Some(hash) => Child::Hashed(hash),
            None => Child::Node(encode_node(leaves, depth)),
        },
        _ => Child::Node(encode_node(leaves, depth)),
    }
}

fn push_children(out: &mut Vec<u8>, children: &[Child]) {
    let mut long: Vec<&[u8]> = Vec::with_capacity(children.len());
    for child in children {
        match child {
            Child::Node(node) if node.len() >= 32 => long.push(node.as_slice()),
            _ => {}
        }
    }
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    hashes.resize(long.len(), [0u8; 32]);
    deps::keccak256_many(long.as_slice(), hashes.as_mut_slice());
    let mut hashed = hashes.iter();
    for child in children {
        match child {
            Child::Empty => out.push(0x80),
            Child::Hashed(hash) => deps::put_bytes(out, hash.as_slice()),
            Child::Node(node) if node.len() < 32 => out.extend_from_slice(node.as_slice()),
            Child::Node(_) => {
                if let Some(hash) = hashed.next() {
                    deps::put_bytes(out, hash.as_slice());
                }
            }
        }
    }
}

fn encode_node(leaves: &[Leaf], depth: usize) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::with_capacity(BRANCH_BYTES);
    if let (Some(first), Some(last)) = (leaves.first(), leaves.last()) {
        let mut reach = depth;
        while reach < first.nibbles() && first.nibble(reach) == last.nibble(reach) {
            reach += 1;
        }
        if leaves.len() == 1 {
            push_path(&mut payload, first, depth, first.nibbles(), 2);
            deps::put_bytes(&mut payload, first.value);
        } else if reach > depth {
            push_path(&mut payload, first, depth, reach, 0);
            push_children(&mut payload, &[child_of(leaves, reach)]);
        } else {
            let mut children: Vec<Child> = Vec::with_capacity(16);
            let mut rest = leaves;
            for nibble in 0..16u8 {
                let mut end: usize = 0;
                while end < rest.len() && rest[end].nibble(depth) == nibble {
                    end += 1;
                }
                let (group, after) = rest.split_at(end.min(rest.len()));
                children.push(child_of(group, depth.saturating_add(1)));
                rest = after;
            }
            push_children(&mut payload, children.as_slice());
            payload.push(0x80);
        }
    }
    let mut node: Vec<u8> = Vec::with_capacity(payload.len().saturating_add(4));
    deps::put_list(&mut node, payload.as_slice());
    node
}

pub fn ordered_trie_root(items: &[&[u8]]) -> [u8; 32] {
    ordered_trie_root_over(items, ordered_leaves(items).as_slice())
}

pub fn ordered_trie_root_over(items: &[&[u8]], hashes: &[[u8; 32]]) -> [u8; 32] {
    let count = items.len();
    if count == 0 {
        return deps::keccak256(&[0x80]);
    }
    let one_byte_keys = if count < 128 { count } else { 128 };
    let mut keys: Vec<u8> = Vec::with_capacity(count.saturating_mul(3));
    let mut places: Vec<(&[u8], Option<[u8; 32]>, usize)> = Vec::with_capacity(count);
    for position in 0..count {
        let index = if position + 1 < one_byte_keys {
            position + 1
        } else if position < one_byte_keys {
            0
        } else {
            position
        };
        deps::put_u64(&mut keys, index as u64);
        let value = items[index];
        let hash = if value.len() < 32 { None } else { hashes.get(index).copied() };
        places.push((value, hash, keys.len()));
    }
    let mut leaves: Vec<Leaf> = Vec::with_capacity(count);
    let mut start: usize = 0;
    for &(value, hash, end) in places.iter() {
        leaves.push(Leaf { key: part_of(keys.as_slice(), start, end), value, hash });
        start = end;
    }
    deps::keccak256(encode_node(leaves.as_slice(), 0).as_slice())
}

pub fn ordered_leaves(values: &[&[u8]]) -> Vec<[u8; 32]> {
    let mut root = OrderedRoot::new();
    root.nodes.reserve(values.iter().fold(0usize, |bytes, value| bytes.saturating_add(value.len()).saturating_add(16)));
    for value in values {
        root.push(value);
    }
    root.hash_nodes();
    root.hashes
}

pub(crate) fn has_path(index: usize, count: usize) -> bool {
    if count < 4 {
        return true;
    }
    if index == 0 {
        return count <= 128;
    }
    index.wrapping_add(1) == count && index % 16 == 0
}

#[derive(Clone, Copy)]
struct Span {
    start: usize,
    value: usize,
    end: usize,
}

pub struct OrderedRoot {
    nodes: Vec<u8>,
    spans: Vec<Option<Span>>,
    hashes: Vec<[u8; 32]>,
}

impl OrderedRoot {
    pub fn new() -> OrderedRoot {
        OrderedRoot { nodes: Vec::new(), spans: Vec::new(), hashes: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn push(&mut self, value: &[u8]) {
        let start = self.nodes.len();
        deps::put_list_header(&mut self.nodes, deps::bytes_len(value).saturating_add(1));
        self.nodes.push(EMPTY_LEAF_PATH);
        deps::put_bytes(&mut self.nodes, value);
        let end = self.nodes.len();
        self.spans.push(Some(Span { start, value: end.saturating_sub(value.len()), end }));
        if self.spans.len().saturating_sub(self.hashes.len()) == LANES {
            self.hash_nodes();
        }
    }

    pub fn push_hashed(&mut self, leaf: [u8; 32]) {
        self.hash_nodes();
        self.spans.push(None);
        self.hashes.push(leaf);
    }

    fn hash_nodes(&mut self) {
        let first = self.hashes.len();
        let mut inputs: [&[u8]; LANES] = [&[]; LANES];
        for (input, span) in inputs.iter_mut().zip(self.spans.iter().skip(first)) {
            if let Some(span) = span {
                *input = part_of(self.nodes.as_slice(), span.start, span.end);
            }
        }
        self.hashes.resize(self.spans.len(), [0u8; 32]);
        if let (Some(inputs), Some(hashes)) = (inputs.get(..self.hashes.len().saturating_sub(first)), self.hashes.get_mut(first..)) {
            deps::keccak256_many(inputs, hashes);
        }
    }

    pub fn root_with(&self, write: impl Fn(usize, &mut Vec<u8>)) -> [u8; 32] {
        let count = self.spans.len();
        let mut written: Vec<(usize, Vec<u8>)> = Vec::new();
        for index in 0..count {
            if self.spans[index].is_none() && has_path(index, count) {
                let mut value: Vec<u8> = Vec::new();
                write(index, &mut value);
                written.push((index, value));
            }
        }
        let mut items: Vec<&[u8]> = Vec::with_capacity(count);
        for span in self.spans.iter() {
            items.push(match span {
                Some(span) => part_of(self.nodes.as_slice(), span.value, span.end),
                None => UNSEEN.as_slice(),
            });
        }
        for (index, value) in written.iter() {
            if let Some(item) = items.get_mut(*index) {
                *item = value.as_slice();
            }
        }
        ordered_trie_root_over(items.as_slice(), self.hashes.as_slice())
    }
}
