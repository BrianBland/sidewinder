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

fn push_child(out: &mut Vec<u8>, keys: &[&[u8]], values: &[&[u8]], low: usize, high: usize, depth: usize, leaves: &Leaves) {
    if high - low == 1 && leaves.depths[low] != NO_LEAF {
        if leaves.hashed[low] != NO_LEAF {
            deps::put_bytes(out, leaves.hashes[leaves.hashed[low]].as_slice());
        } else {
            out.extend_from_slice(&leaves.nodes[leaves.starts[low]..leaves.ends[low]]);
        }
        return;
    }
    let child = encode_branches(keys, values, low, high, depth, leaves);
    push_reference(out, child.as_slice());
}

fn encode_branches(keys: &[&[u8]], values: &[&[u8]], low: usize, high: usize, depth: usize, leaves: &Leaves) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    let first = keys[low];
    let shared = shared_nibbles(first, keys[high - 1], depth);
    if shared > 0 {
        push_path(&mut payload, first, depth, depth + shared, false);
        push_child(&mut payload, keys, values, low, high, depth + shared, leaves);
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
                push_child(&mut payload, keys, values, start, at, depth + 1, leaves);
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
    let mut node: Vec<u8> = Vec::new();
    deps::put_list(&mut node, payload.as_slice());
    node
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
    let node = encode_branches(keys, values, 0, count, 0, &leaves);
    deps::keccak256(node.as_slice())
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
