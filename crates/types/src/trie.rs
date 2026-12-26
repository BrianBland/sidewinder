use crate::deps;

fn nibble_count(key: &[u8]) -> usize {
    key.len() * 2
}

const NO_NIBBLE: u8 = 16;

#[inline(always)]
fn nibble_at(key: &[u8], index: usize) -> u8 {
    match key.get(index / 2) {
        Some(byte) => {
            if index % 2 == 0 {
                *byte >> 4
            } else {
                *byte & 0x0f
            }
        }
        None => NO_NIBBLE,
    }
}

#[inline(always)]
fn slice_at<'a>(list: &[&'a [u8]], index: usize) -> &'a [u8] {
    match list.get(index) {
        Some(item) => *item,
        None => &[],
    }
}

#[inline(always)]
fn word_at(list: &[usize], index: usize) -> usize {
    match list.get(index) {
        Some(word) => *word,
        None => usize::MAX,
    }
}

#[inline(always)]
fn part_of(bytes: &[u8], start: usize, end: usize) -> &[u8] {
    match bytes.get(start..end) {
        Some(part) => part,
        None => &[],
    }
}

#[inline(always)]
fn hash_from(inputs: &[&[u8]], hashes: &mut [[u8; 32]], from: usize) {
    if let Some(out) = hashes.get_mut(from..) {
        let fitting = if inputs.len() < out.len() { inputs.len() } else { out.len() };
        if let Some(hashed) = inputs.get(..fitting) {
            deps::keccak256_many(hashed, out);
        }
    }
}

fn push_path(out: &mut Vec<u8>, key: &[u8], from: usize, to: usize, leaf: bool) {
    let flag: u8 = if leaf { 2 } else { 0 };
    let mut compact: Vec<u8> = Vec::new();
    let mut at = from;
    if to.saturating_sub(from) % 2 == 1 {
        compact.push(((flag | 1) << 4) | nibble_at(key, at));
        at += 1;
    } else {
        compact.push(flag << 4);
    }
    while at < to {
        compact.push((nibble_at(key, at) << 4) | nibble_at(key, at + 1));
        at = at.saturating_add(2);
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

fn shared_reach(first: &[u8], last: &[u8], depth: usize) -> usize {
    let first_count = nibble_count(first);
    let last_count = nibble_count(last);
    let mut reach: usize = depth;
    while reach < first_count && reach < last_count && nibble_at(first, reach) == nibble_at(last, reach) {
        reach += 1;
    }
    reach
}

fn encode_node(keys: &[&[u8]], values: &[&[u8]], low: usize, high: usize, depth: usize) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    let first = slice_at(keys, low);
    if high.saturating_sub(low) == 1 {
        push_path(&mut payload, first, depth, nibble_count(first), true);
        deps::put_bytes(&mut payload, slice_at(values, low));
    } else {
        let reach = shared_reach(first, slice_at(keys, high.wrapping_sub(1)), depth);
        if reach > depth {
            let child = encode_node(keys, values, low, high, reach);
            push_path(&mut payload, first, depth, reach, false);
            push_reference(&mut payload, child.as_slice());
        } else {
            let mut at = low;
            while at < high {
                match keys.get(at) {
                    Some(key) if nibble_count(key) == depth => at += 1,
                    _ => break,
                }
            }
            let mut nibble: u8 = 0;
            while nibble < 16 {
                let start = at;
                while at < high {
                    match keys.get(at) {
                        Some(key) if nibble_at(key, depth) == nibble => at += 1,
                        _ => break,
                    }
                }
                if at > start {
                    let child = encode_node(keys, values, start, at, depth.saturating_add(1));
                    push_reference(&mut payload, child.as_slice());
                } else {
                    payload.push(0x80);
                }
                nibble += 1;
            }
            if nibble_count(first) == depth {
                deps::put_bytes(&mut payload, slice_at(values, low));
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
    if high.saturating_sub(low) == 1 {
        if let Some(place) = depths.get_mut(low) {
            *place = depth;
        }
        return;
    }
    let reach = shared_reach(slice_at(keys, low), slice_at(keys, high.wrapping_sub(1)), depth);
    if reach > depth {
        place_leaves(keys, low, high, reach, depths);
        return;
    }
    let mut at = low;
    while at < high {
        match keys.get(at) {
            Some(key) if nibble_count(key) == depth => at += 1,
            _ => break,
        }
    }
    let mut nibble: u8 = 0;
    while nibble < 16 {
        let start = at;
        while at < high {
            match keys.get(at) {
                Some(key) if nibble_at(key, depth) == nibble => at += 1,
                _ => break,
            }
        }
        if at > start {
            place_leaves(keys, start, at, depth.saturating_add(1), depths);
        }
        nibble += 1;
    }
}

fn hash_leaves(keys: &[&[u8]], values: &[&[u8]], known: &[Option<[u8; 32]>]) -> Leaves {
    let count = keys.len();
    let mut depths: Vec<usize> = Vec::with_capacity(count);
    let mut total: usize = 0;
    let mut index: usize = 0;
    while index < count {
        depths.push(NO_LEAF);
        total = total.saturating_add(slice_at(values, index).len()).saturating_add(keys[index].len()).saturating_add(12);
        index += 1;
    }
    place_leaves(keys, 0, count, 0, &mut depths);
    let mut nodes: Vec<u8> = Vec::with_capacity(total);
    let mut starts: Vec<usize> = Vec::with_capacity(count);
    let mut ends: Vec<usize> = Vec::with_capacity(count);
    let mut hashed: Vec<usize> = Vec::with_capacity(count);
    hashed.resize(count, NO_LEAF);
    let mut payload: Vec<u8> = Vec::new();
    let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(count);
    index = 0;
    while index < known.len() {
        if let Some(hash) = known[index] {
            if word_at(depths.as_slice(), index) == nibble_count(slice_at(keys, index)) && slice_at(values, index).len() >= 32 {
                if let Some(place) = hashed.get_mut(index) {
                    *place = hashes.len();
                    hashes.push(hash);
                }
            }
        }
        index += 1;
    }
    let settled = hashes.len();
    let mut wide: usize = settled;
    index = 0;
    while index < count {
        let start = nodes.len();
        starts.push(start);
        let depth = word_at(depths.as_slice(), index);
        if word_at(hashed.as_slice(), index) == NO_LEAF && depth != NO_LEAF {
            payload.clear();
            let key = keys[index];
            push_path(&mut payload, key, depth, nibble_count(key), true);
            deps::put_bytes(&mut payload, slice_at(values, index));
            deps::put_list(&mut nodes, payload.as_slice());
            if nodes.len().saturating_sub(start) >= 32 {
                if let Some(place) = hashed.get_mut(index) {
                    *place = wide;
                    wide = wide.saturating_add(1);
                }
            }
        }
        ends.push(nodes.len());
        index += 1;
    }
    hashes.resize(wide, [0u8; 32]);
    {
        let all = nodes.as_slice();
        let mut inputs: Vec<&[u8]> = Vec::with_capacity(wide.saturating_sub(settled));
        index = 0;
        while index < count {
            let place = word_at(hashed.as_slice(), index);
            if place != NO_LEAF && place >= settled {
                inputs.push(part_of(all, word_at(starts.as_slice(), index), word_at(ends.as_slice(), index)));
            }
            index += 1;
        }
        hash_from(inputs.as_slice(), hashes.as_mut_slice(), settled);
    }
    Leaves { depths: depths, starts: starts, ends: ends, hashed: hashed, nodes: nodes, hashes: hashes }
}

const EMPTY_CHILD: usize = usize::MAX;

struct Shape {
    low: usize,
    depth: usize,
    reach: usize,
    kids: usize,
}

struct Shapes {
    nodes: Vec<Shape>,
    kids: Vec<usize>,
    heights: Vec<usize>,
}

fn shape(keys: &[&[u8]], low: usize, high: usize, depth: usize, leaves: &Leaves, shapes: &mut Shapes) -> (usize, usize) {
    if high.saturating_sub(low) == 1 && word_at(leaves.depths.as_slice(), low) != NO_LEAF {
        return (low.wrapping_mul(2), 0);
    }
    let reach = shared_reach(slice_at(keys, low), slice_at(keys, high.wrapping_sub(1)), depth);
    let mut codes = [EMPTY_CHILD; 16];
    let mut tallest: usize = 0;
    if reach > depth {
        let (code, height) = shape(keys, low, high, reach, leaves, shapes);
        codes[0] = code;
        tallest = height;
    } else {
        let mut at = low;
        while at < high {
            match keys.get(at) {
                Some(key) if nibble_count(key) == depth => at += 1,
                _ => break,
            }
        }
        let mut nibble: u8 = 0;
        while nibble < 16 {
            let start = at;
            while at < high {
                match keys.get(at) {
                    Some(key) if nibble_at(key, depth) == nibble => at += 1,
                    _ => break,
                }
            }
            if at > start {
                let (code, height) = shape(keys, start, at, depth.saturating_add(1), leaves, shapes);
                codes[nibble as usize] = code;
                if height > tallest {
                    tallest = height;
                }
            }
            nibble += 1;
        }
    }
    let kids = shapes.kids.len();
    let width = if reach > depth { 1 } else { 16 };
    let mut slot = 0;
    while slot < width {
        shapes.kids.push(codes[slot]);
        slot += 1;
    }
    let index = shapes.nodes.len();
    shapes.nodes.push(Shape { low: low, depth: depth, reach: reach, kids: kids });
    let height = tallest.saturating_add(1);
    shapes.heights.push(height);
    (index.wrapping_mul(2).wrapping_add(1), height)
}

fn push_code(out: &mut Vec<u8>, code: usize, leaves: &Leaves, refs: &Vec<u8>, ref_starts: &Vec<usize>, ref_ends: &Vec<usize>) {
    if code == EMPTY_CHILD {
        out.push(0x80);
    } else if code % 2 == 0 {
        let leaf = code / 2;
        let place = word_at(leaves.hashed.as_slice(), leaf);
        if place != NO_LEAF {
            if let Some(hash) = leaves.hashes.get(place) {
                deps::put_bytes(out, hash.as_slice());
            }
        } else {
            out.extend_from_slice(part_of(leaves.nodes.as_slice(), word_at(leaves.starts.as_slice(), leaf), word_at(leaves.ends.as_slice(), leaf)));
        }
    } else {
        let node = code / 2;
        out.extend_from_slice(part_of(refs.as_slice(), word_at(ref_starts.as_slice(), node), word_at(ref_ends.as_slice(), node)));
    }
}

#[inline(always)]
fn height_at(shapes: &Shapes, index: usize) -> usize {
    match shapes.heights.get(index) {
        Some(height) => *height,
        None => 0,
    }
}

fn root_of_shapes(keys: &[&[u8]], values: &[&[u8]], leaves: &Leaves, shapes: &Shapes) -> [u8; 32] {
    let count = shapes.nodes.len();
    let mut tallest: usize = 0;
    let mut index: usize = 0;
    while index < count {
        let height = height_at(shapes, index);
        if height > tallest {
            tallest = height;
        }
        index += 1;
    }
    let mut refs: Vec<u8> = Vec::with_capacity(count.saturating_mul(33));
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
            if height_at(shapes, index) == height {
                let node = &shapes.nodes[index];
                let key = slice_at(keys, node.low);
                payload.clear();
                if node.reach > node.depth {
                    push_path(&mut payload, key, node.depth, node.reach, false);
                    push_code(&mut payload, word_at(shapes.kids.as_slice(), node.kids), leaves, &refs, &ref_starts, &ref_ends);
                } else {
                    let mut slot = 0;
                    while slot < 16 {
                        push_code(&mut payload, word_at(shapes.kids.as_slice(), node.kids.wrapping_add(slot)), leaves, &refs, &ref_starts, &ref_ends);
                        slot += 1;
                    }
                    if nibble_count(key) == node.depth {
                        deps::put_bytes(&mut payload, slice_at(values, node.low));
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
                inputs.push(part_of(all, word_at(starts.as_slice(), member), word_at(ends.as_slice(), member)));
                member += 1;
            }
            hash_from(inputs.as_slice(), hashes.as_mut_slice(), 0);
        }
        let mut member: usize = 0;
        while member < members.len() {
            let node = members[member];
            let start = word_at(starts.as_slice(), member);
            let end = word_at(ends.as_slice(), member);
            let hash = hashes.get(member);
            if let Some(place) = ref_starts.get_mut(node) {
                *place = refs.len();
            }
            if end.saturating_sub(start) >= 32 {
                if let Some(hash) = hash {
                    deps::put_bytes(&mut refs, hash.as_slice());
                }
            } else {
                refs.extend_from_slice(part_of(level.as_slice(), start, end));
            }
            if let Some(place) = ref_ends.get_mut(node) {
                *place = refs.len();
            }
            if node == count.wrapping_sub(1) {
                if let Some(hash) = hash {
                    root = *hash;
                }
            }
            member += 1;
        }
        height = match height.checked_add(1) {
            Some(next) => next,
            None => break,
        };
    }
    root
}

pub fn sorted_trie_root(keys: &[&[u8]], values: &[&[u8]]) -> [u8; 32] {
    root_with(keys, values, &[])
}

fn root_with(keys: &[&[u8]], values: &[&[u8]], known: &[Option<[u8; 32]>]) -> [u8; 32] {
    let count = keys.len();
    if count == 0 || values.len() != count {
        let empty = [0x80u8];
        return deps::keccak256(empty.as_slice());
    }
    if count < BATCHED_LEAVES {
        let node = encode_node(keys, values, 0, count, 0);
        return deps::keccak256(node.as_slice());
    }
    let leaves = hash_leaves(keys, values, known);
    let mut shapes = Shapes { nodes: Vec::new(), kids: Vec::new(), heights: Vec::new() };
    shape(keys, 0, count, 0, &leaves, &mut shapes);
    root_of_shapes(keys, values, &leaves, &shapes)
}

fn push_index_key(out: &mut Vec<u8>, index: usize) {
    deps::put_u64(out, index as u64);
}

pub fn ordered_trie_root(items: &[&[u8]]) -> [u8; 32] {
    ordered_with(items, &[])
}

pub fn ordered_trie_root_over(items: &[&[u8]], leaves: &[[u8; 32]]) -> [u8; 32] {
    ordered_with(items, leaves)
}

fn push_pathless_leaf(out: &mut Vec<u8>, value: &[u8]) {
    deps::put_list_header(out, deps::bytes_len(value).saturating_add(1));
    out.push(EMPTY_LEAF_PATH);
    deps::put_bytes(out, value);
}

pub fn ordered_leaves(values: &[&[u8]]) -> Vec<[u8; 32]> {
    let mut total: usize = 0;
    let mut index: usize = 0;
    while index < values.len() {
        total = total.saturating_add(values[index].len()).saturating_add(16);
        index += 1;
    }
    let mut nodes: Vec<u8> = Vec::with_capacity(total);
    let mut ends: Vec<usize> = Vec::with_capacity(values.len());
    index = 0;
    while index < values.len() {
        push_pathless_leaf(&mut nodes, values[index]);
        ends.push(nodes.len());
        index += 1;
    }
    let all = nodes.as_slice();
    let mut inputs: Vec<&[u8]> = Vec::with_capacity(values.len());
    let mut start: usize = 0;
    index = 0;
    while index < ends.len() {
        inputs.push(part_of(all, start, ends[index]));
        start = ends[index];
        index += 1;
    }
    let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(values.len());
    hashes.resize(values.len(), [0u8; 32]);
    hash_from(inputs.as_slice(), hashes.as_mut_slice(), 0);
    hashes
}

fn ordered_with(items: &[&[u8]], hashes: &[[u8; 32]]) -> [u8; 32] {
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
        push_index_key(&mut key_bytes, word_at(order.as_slice(), position));
        key_ends.push(key_bytes.len());
        position += 1;
    }
    let all_keys = key_bytes.as_slice();
    let mut keys: Vec<&[u8]> = Vec::with_capacity(count);
    let mut values: Vec<&[u8]> = Vec::with_capacity(count);
    let mut known: Vec<Option<[u8; 32]>> = Vec::with_capacity(count);
    let mut start: usize = 0;
    position = 0;
    while position < count {
        let end = word_at(key_ends.as_slice(), position);
        let place = word_at(order.as_slice(), position);
        keys.push(part_of(all_keys, start, end));
        values.push(slice_at(items, place));
        known.push(hashes.get(place).copied());
        start = end;
        position += 1;
    }
    root_with(keys.as_slice(), values.as_slice(), known.as_slice())
}

const LANES: usize = 8;

const EMPTY_LEAF_PATH: u8 = 0x20;

const UNSEEN: [u8; 32] = [0u8; 32];

const NO_NODE: (usize, usize, usize) = (usize::MAX, 0, 0);

pub(crate) fn has_path(index: usize, count: usize) -> bool {
    if count < BATCHED_LEAVES {
        return true;
    }
    if index == 0 {
        return count <= 128;
    }
    index.wrapping_add(1) == count && index % 16 == 0
}

pub struct OrderedRoot {
    nodes: Vec<u8>,
    spans: Vec<(usize, usize, usize)>,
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
        push_pathless_leaf(&mut self.nodes, value);
        let end = self.nodes.len();
        self.spans.push((start, end.saturating_sub(value.len()), end));
        if self.spans.len().saturating_sub(self.hashes.len()) == LANES {
            self.hash_nodes();
        }
    }

    pub fn push_hashed(&mut self, leaf: [u8; 32]) {
        if self.spans.len() > self.hashes.len() {
            self.hash_nodes();
        }
        self.spans.push(NO_NODE);
        self.hashes.push(leaf);
    }

    fn hash_nodes(&mut self) {
        let first = self.hashes.len();
        let pending = match self.spans.get(first..) {
            Some(pending) => pending,
            None => return,
        };
        let count = if pending.len() < LANES { pending.len() } else { LANES };
        let mut inputs: [&[u8]; LANES] = [&[]; LANES];
        for (input, (start, _, end)) in inputs.iter_mut().zip(pending.iter()) {
            *input = part_of(self.nodes.as_slice(), *start, *end);
        }
        self.hashes.resize(self.spans.len(), [0u8; 32]);
        if let Some(hashed) = inputs.get(..count) {
            hash_from(hashed, self.hashes.as_mut_slice(), first);
        }
    }

    pub fn root_with(&self, write: impl Fn(usize, &mut Vec<u8>)) -> [u8; 32] {
        let count = self.spans.len();
        let mut written: Vec<(usize, Vec<u8>)> = Vec::new();
        for index in 0..count {
            if self.spans[index].0 == NO_NODE.0 && has_path(index, count) {
                let mut value: Vec<u8> = Vec::new();
                write(index, &mut value);
                written.push((index, value));
            }
        }
        let mut items: Vec<&[u8]> = Vec::with_capacity(count);
        for (start, value, end) in self.spans.iter() {
            items.push(if *start == NO_NODE.0 { UNSEEN.as_slice() } else { part_of(self.nodes.as_slice(), *value, *end) });
        }
        for (index, value) in written.iter() {
            if let Some(item) = items.get_mut(*index) {
                *item = value.as_slice();
            }
        }
        ordered_with(items.as_slice(), self.hashes.as_slice())
    }
}
