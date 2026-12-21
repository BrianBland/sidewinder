use crate::deps;

fn nibble_count(key: &[u8]) -> usize {
    key.len() * 2
}

fn nibble_at(key: &[u8], index: usize) -> u8 {
    let byte = key[index / 2];
    if index % 2 == 0 {
        byte >> 4
    } else {
        byte & 0x0f
    }
}

fn push_path(out: &mut Vec<u8>, key: &[u8], from: usize, to: usize, leaf: bool) {
    let flag: u8 = if leaf { 2 } else { 0 };
    let mut compact: Vec<u8> = Vec::new();
    let mut at = from;
    if (to - from) % 2 == 1 {
        compact.push(((flag | 1) << 4) | nibble_at(key, at));
        at += 1;
    } else {
        compact.push(flag << 4);
    }
    while at < to {
        compact.push((nibble_at(key, at) << 4) | nibble_at(key, at + 1));
        at += 2;
    }
    deps::put_bytes(out, compact.as_slice());
}

fn push_reference(out: &mut Vec<u8>, node: &[u8]) {
    if node.len() < 32 {
        out.extend_from_slice(node);
        return;
    }
    let digest = deps::keccak256(node);
    deps::put_bytes(out, digest.as_slice());
}

fn shared_nibbles(first: &[u8], last: &[u8], depth: usize) -> usize {
    let first_count = nibble_count(first);
    let last_count = nibble_count(last);
    let mut shared: usize = 0;
    while depth + shared < first_count
        && depth + shared < last_count
        && nibble_at(first, depth + shared) == nibble_at(last, depth + shared)
    {
        shared += 1;
    }
    shared
}

fn encode_node(keys: &[&[u8]], values: &[&[u8]], low: usize, high: usize, depth: usize) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    let first = keys[low];
    if high - low == 1 {
        push_path(&mut payload, first, depth, nibble_count(first), true);
        deps::put_bytes(&mut payload, values[low]);
    } else {
        let shared = shared_nibbles(first, keys[high - 1], depth);
        if shared > 0 {
            let child = encode_node(keys, values, low, high, depth + shared);
            push_path(&mut payload, first, depth, depth + shared, false);
            push_reference(&mut payload, child.as_slice());
        } else {
            let mut at = low;
            while at < high && nibble_count(keys[at]) == depth {
                at += 1;
            }
            let mut nibble: u8 = 0;
            while nibble < 16 {
                let start = at;
                while at < high && nibble_at(keys[at], depth) == nibble {
                    at += 1;
                }
                if at > start {
                    let child = encode_node(keys, values, start, at, depth + 1);
                    push_reference(&mut payload, child.as_slice());
                } else {
                    payload.push(0x80);
                }
                nibble += 1;
            }
            if nibble_count(first) == depth {
                deps::put_bytes(&mut payload, values[low]);
            } else {
                payload.push(0x80);
            }
        }
    }
    let mut node: Vec<u8> = Vec::new();
    deps::put_list(&mut node, payload.as_slice());
    node
}

const NO_LEAF: usize = usize::MAX;

const BATCHED_LEAVES: usize = 4;

struct Leaves {
    depths: Vec<usize>,
    starts: Vec<usize>,
    ends: Vec<usize>,
    hashed: Vec<usize>,
    nodes: Vec<u8>,
    hashes: Vec<[u8; 32]>,
}

fn place_leaves(keys: &[&[u8]], low: usize, high: usize, depth: usize, depths: &mut Vec<usize>) {
    if high - low == 1 {
        depths[low] = depth;
        return;
    }
    let shared = shared_nibbles(keys[low], keys[high - 1], depth);
    if shared > 0 {
        place_leaves(keys, low, high, depth + shared, depths);
        return;
    }
    let mut at = low;
    while at < high && nibble_count(keys[at]) == depth {
        at += 1;
    }
    let mut nibble: u8 = 0;
    while nibble < 16 {
        let start = at;
        while at < high && nibble_at(keys[at], depth) == nibble {
            at += 1;
        }
        if at > start {
            place_leaves(keys, start, at, depth + 1, depths);
        }
        nibble += 1;
    }
}

fn hash_leaves(keys: &[&[u8]], values: &[&[u8]]) -> Leaves {
    let count = keys.len();
    let mut depths: Vec<usize> = Vec::with_capacity(count);
    let mut total: usize = 0;
    let mut index: usize = 0;
    while index < count {
        depths.push(NO_LEAF);
        total += values[index].len() + keys[index].len() + 12;
        index += 1;
    }
    place_leaves(keys, 0, count, 0, &mut depths);
    let mut nodes: Vec<u8> = Vec::with_capacity(total);
    let mut starts: Vec<usize> = Vec::with_capacity(count);
    let mut ends: Vec<usize> = Vec::with_capacity(count);
    let mut hashed: Vec<usize> = Vec::with_capacity(count);
    let mut payload: Vec<u8> = Vec::new();
    let mut wide: usize = 0;
    index = 0;
    while index < count {
        starts.push(nodes.len());
        hashed.push(NO_LEAF);
        let depth = depths[index];
        if depth != NO_LEAF {
            payload.clear();
            push_path(&mut payload, keys[index], depth, nibble_count(keys[index]), true);
            deps::put_bytes(&mut payload, values[index]);
            deps::put_list(&mut nodes, payload.as_slice());
            if nodes.len() - starts[index] >= 32 {
                hashed[index] = wide;
                wide += 1;
            }
        }
        ends.push(nodes.len());
        index += 1;
    }
    let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(wide);
    hashes.resize(wide, [0u8; 32]);
    {
        let all = nodes.as_slice();
        let mut inputs: Vec<&[u8]> = Vec::with_capacity(wide);
        index = 0;
        while index < count {
            if hashed[index] != NO_LEAF {
                inputs.push(&all[starts[index]..ends[index]]);
            }
            index += 1;
        }
        deps::keccak256_many(inputs.as_slice(), hashes.as_mut_slice());
    }
    Leaves { depths: depths, starts: starts, ends: ends, hashed: hashed, nodes: nodes, hashes: hashes }
}

const EMPTY_CHILD: usize = usize::MAX;

struct Shape {
    low: usize,
    depth: usize,
    shared: usize,
    kids: usize,
}

struct Shapes {
    nodes: Vec<Shape>,
    kids: Vec<usize>,
    heights: Vec<usize>,
}

fn shape(keys: &[&[u8]], low: usize, high: usize, depth: usize, leaves: &Leaves, shapes: &mut Shapes) -> (usize, usize) {
    if high - low == 1 && leaves.depths[low] != NO_LEAF {
        return (low * 2, 0);
    }
    let shared = shared_nibbles(keys[low], keys[high - 1], depth);
    let mut codes = [EMPTY_CHILD; 16];
    let mut tallest: usize = 0;
    if shared > 0 {
        let (code, height) = shape(keys, low, high, depth + shared, leaves, shapes);
        codes[0] = code;
        tallest = height;
    } else {
        let mut at = low;
        while at < high && nibble_count(keys[at]) == depth {
            at += 1;
        }
        let mut nibble: u8 = 0;
        while nibble < 16 {
            let start = at;
            while at < high && nibble_at(keys[at], depth) == nibble {
                at += 1;
            }
            if at > start {
                let (code, height) = shape(keys, start, at, depth + 1, leaves, shapes);
                codes[nibble as usize] = code;
                if height > tallest {
                    tallest = height;
                }
            }
            nibble += 1;
        }
    }
    let kids = shapes.kids.len();
    let width = if shared > 0 { 1 } else { 16 };
    let mut slot = 0;
    while slot < width {
        shapes.kids.push(codes[slot]);
        slot += 1;
    }
    let index = shapes.nodes.len();
    shapes.nodes.push(Shape { low: low, depth: depth, shared: shared, kids: kids });
    shapes.heights.push(tallest + 1);
    (index * 2 + 1, tallest + 1)
}

fn push_code(out: &mut Vec<u8>, code: usize, leaves: &Leaves, refs: &Vec<u8>, ref_starts: &Vec<usize>, ref_ends: &Vec<usize>) {
    if code == EMPTY_CHILD {
        out.push(0x80);
    } else if code % 2 == 0 {
        let leaf = code / 2;
        if leaves.hashed[leaf] != NO_LEAF {
            deps::put_bytes(out, leaves.hashes[leaves.hashed[leaf]].as_slice());
        } else {
            out.extend_from_slice(&leaves.nodes[leaves.starts[leaf]..leaves.ends[leaf]]);
        }
    } else {
        let node = code / 2;
        out.extend_from_slice(&refs[ref_starts[node]..ref_ends[node]]);
    }
}

fn root_of_shapes(keys: &[&[u8]], values: &[&[u8]], leaves: &Leaves, shapes: &Shapes) -> [u8; 32] {
    let count = shapes.nodes.len();
    let mut tallest: usize = 0;
    let mut index: usize = 0;
    while index < count {
        if shapes.heights[index] > tallest {
            tallest = shapes.heights[index];
        }
        index += 1;
    }
    let mut refs: Vec<u8> = Vec::with_capacity(count * 33);
    let mut ref_starts: Vec<usize> = Vec::with_capacity(count);
    let mut ref_ends: Vec<usize> = Vec::with_capacity(count);
    ref_starts.resize(count, 0);
    ref_ends.resize(count, 0);
    let mut level: Vec<u8> = Vec::new();
    let mut members: Vec<usize> = Vec::new();
    let mut starts: Vec<usize> = Vec::new();
    let mut ends: Vec<usize> = Vec::new();
    let mut payload: Vec<u8> = Vec::new();
    let mut root = [0u8; 32];
    let mut height: usize = 1;
    while height <= tallest {
        level.clear();
        members.clear();
        starts.clear();
        ends.clear();
        index = 0;
        while index < count {
            if shapes.heights[index] == height {
                let node = &shapes.nodes[index];
                payload.clear();
                if node.shared > 0 {
                    push_path(&mut payload, keys[node.low], node.depth, node.depth + node.shared, false);
                    push_code(&mut payload, shapes.kids[node.kids], leaves, &refs, &ref_starts, &ref_ends);
                } else {
                    let mut slot = 0;
                    while slot < 16 {
                        push_code(&mut payload, shapes.kids[node.kids + slot], leaves, &refs, &ref_starts, &ref_ends);
                        slot += 1;
                    }
                    if nibble_count(keys[node.low]) == node.depth {
                        deps::put_bytes(&mut payload, values[node.low]);
                    } else {
                        payload.push(0x80);
                    }
                }
                members.push(index);
                starts.push(level.len());
                deps::put_list(&mut level, payload.as_slice());
                ends.push(level.len());
            }
            index += 1;
        }
        let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(members.len());
        hashes.resize(members.len(), [0u8; 32]);
        {
            let all = level.as_slice();
            let mut inputs: Vec<&[u8]> = Vec::with_capacity(members.len());
            let mut member: usize = 0;
            while member < members.len() {
                inputs.push(&all[starts[member]..ends[member]]);
                member += 1;
            }
            deps::keccak256_many(inputs.as_slice(), hashes.as_mut_slice());
        }
        let mut member: usize = 0;
        while member < members.len() {
            let node = members[member];
            ref_starts[node] = refs.len();
            if ends[member] - starts[member] >= 32 {
                deps::put_bytes(&mut refs, hashes[member].as_slice());
            } else {
                refs.extend_from_slice(&level[starts[member]..ends[member]]);
            }
            ref_ends[node] = refs.len();
            if node == count - 1 {
                root = hashes[member];
            }
            member += 1;
        }
        height += 1;
    }
    root
}

pub fn sorted_trie_root(keys: &[&[u8]], values: &[&[u8]]) -> [u8; 32] {
    let count = keys.len();
    if count == 0 || values.len() != count {
        let empty = [0x80u8];
        return deps::keccak256(empty.as_slice());
    }
    if count < BATCHED_LEAVES {
        let node = encode_node(keys, values, 0, count, 0);
        return deps::keccak256(node.as_slice());
    }
    let leaves = hash_leaves(keys, values);
    let mut shapes = Shapes { nodes: Vec::new(), kids: Vec::new(), heights: Vec::new() };
    shape(keys, 0, count, 0, &leaves, &mut shapes);
    root_of_shapes(keys, values, &leaves, &shapes)
}

fn push_index_key(out: &mut Vec<u8>, index: usize) {
    deps::put_u64(out, index as u64);
}

pub fn ordered_trie_root(items: &[&[u8]]) -> [u8; 32] {
    let count = items.len();
    let mut order: Vec<usize> = Vec::with_capacity(count);
    let mut index: usize = 1;
    while index < count && index < 128 {
        order.push(index);
        index += 1;
    }
    if count > 0 {
        order.push(0);
    }
    index = 128;
    while index < count {
        order.push(index);
        index += 1;
    }
    let mut key_bytes: Vec<u8> = Vec::new();
    let mut key_ends: Vec<usize> = Vec::with_capacity(count);
    let mut position: usize = 0;
    while position < count {
        push_index_key(&mut key_bytes, order[position]);
        key_ends.push(key_bytes.len());
        position += 1;
    }
    let all_keys = key_bytes.as_slice();
    let mut keys: Vec<&[u8]> = Vec::with_capacity(count);
    let mut values: Vec<&[u8]> = Vec::with_capacity(count);
    let mut start: usize = 0;
    position = 0;
    while position < count {
        let end = key_ends[position];
        keys.push(&all_keys[start..end]);
        values.push(items[order[position]]);
        start = end;
        position += 1;
    }
    sorted_trie_root(keys.as_slice(), values.as_slice())
}

type SubtrieKey = (usize, usize, usize, usize);

pub struct OrderedRoot {
    bytes: Vec<u8>,
    spans: Vec<(usize, usize)>,
    memo: std::collections::BTreeMap<SubtrieKey, Vec<u8>>,
}

struct Ordered<'a> {
    keys: Vec<&'a [u8]>,
    values: Vec<&'a [u8]>,
    items: Vec<usize>,
}

fn reference_of(node: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    push_reference(&mut out, node);
    out
}

fn memo_reference(
    ordered: &Ordered,
    low: usize,
    high: usize,
    depth: usize,
    old: &std::collections::BTreeMap<SubtrieKey, Vec<u8>>,
    fresh: &mut std::collections::BTreeMap<SubtrieKey, Vec<u8>>,
) -> Vec<u8> {
    let key = (depth, ordered.items[low], ordered.items[high - 1], high - low);
    let reference = match old.get(&key) {
        Some(reference) => reference.clone(),
        None => {
            let node = memo_node(ordered, low, high, depth, old, fresh);
            reference_of(node.as_slice())
        }
    };
    fresh.insert(key, reference.clone());
    reference
}

fn memo_node(
    ordered: &Ordered,
    low: usize,
    high: usize,
    depth: usize,
    old: &std::collections::BTreeMap<SubtrieKey, Vec<u8>>,
    fresh: &mut std::collections::BTreeMap<SubtrieKey, Vec<u8>>,
) -> Vec<u8> {
    let keys = ordered.keys.as_slice();
    let mut payload: Vec<u8> = Vec::new();
    let first = keys[low];
    if high - low == 1 {
        push_path(&mut payload, first, depth, nibble_count(first), true);
        deps::put_bytes(&mut payload, ordered.values[low]);
    } else {
        let shared = shared_nibbles(first, keys[high - 1], depth);
        if shared > 0 {
            let child = memo_reference(ordered, low, high, depth + shared, old, fresh);
            push_path(&mut payload, first, depth, depth + shared, false);
            payload.extend_from_slice(child.as_slice());
        } else {
            let mut at = low;
            while at < high && nibble_count(keys[at]) == depth {
                at += 1;
            }
            let mut nibble: u8 = 0;
            while nibble < 16 {
                let start = at;
                while at < high && nibble_at(keys[at], depth) == nibble {
                    at += 1;
                }
                if at > start {
                    let child = memo_reference(ordered, start, at, depth + 1, old, fresh);
                    payload.extend_from_slice(child.as_slice());
                } else {
                    payload.push(0x80);
                }
                nibble += 1;
            }
            if nibble_count(first) == depth {
                deps::put_bytes(&mut payload, ordered.values[low]);
            } else {
                payload.push(0x80);
            }
        }
    }
    let mut node: Vec<u8> = Vec::new();
    deps::put_list(&mut node, payload.as_slice());
    node
}

impl OrderedRoot {
    pub fn new() -> OrderedRoot {
        OrderedRoot { bytes: Vec::new(), spans: Vec::new(), memo: std::collections::BTreeMap::new() }
    }

    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn push(&mut self, value: &[u8]) {
        self.spans.push((self.bytes.len(), value.len()));
        self.bytes.extend_from_slice(value);
    }

    pub fn root(&mut self) -> [u8; 32] {
        let count = self.spans.len();
        if count == 0 {
            let empty = [0x80u8];
            return deps::keccak256(empty.as_slice());
        }
        let mut items: Vec<usize> = Vec::with_capacity(count);
        let mut index: usize = 1;
        while index < count && index < 128 {
            items.push(index);
            index += 1;
        }
        items.push(0);
        index = 128;
        while index < count {
            items.push(index);
            index += 1;
        }
        let mut key_bytes: Vec<u8> = Vec::with_capacity(count * 3);
        let mut key_ends: Vec<usize> = Vec::with_capacity(count);
        let mut position: usize = 0;
        while position < count {
            push_index_key(&mut key_bytes, items[position]);
            key_ends.push(key_bytes.len());
            position += 1;
        }
        let mut ordered = Ordered { keys: Vec::with_capacity(count), values: Vec::with_capacity(count), items };
        let mut start: usize = 0;
        position = 0;
        while position < count {
            ordered.keys.push(&key_bytes[start..key_ends[position]]);
            let (at, len) = self.spans[ordered.items[position]];
            ordered.values.push(&self.bytes[at..at + len]);
            start = key_ends[position];
            position += 1;
        }
        let mut fresh: std::collections::BTreeMap<SubtrieKey, Vec<u8>> = std::collections::BTreeMap::new();
        let node = memo_node(&ordered, 0, count, 0, &self.memo, &mut fresh);
        drop(ordered);
        self.memo = fresh;
        deps::keccak256(node.as_slice())
    }
}
