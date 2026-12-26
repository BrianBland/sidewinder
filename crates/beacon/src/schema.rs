use crate::hash::hash_pair;
use crate::hash::hash_pairs;
use crate::hash::joined_pair;

pub type TypeId = usize;
pub const UNLIMITED: u64 = u64::MAX;
const VARIABLE: usize = 0;
const OFFSET_BYTES: usize = 4;
const CHUNK_BYTES: usize = 32;
const DEEPEST: usize = 64;
const LEAST_WIDE_PAIRS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Uint(usize),
    Bool,
    Bytes(usize),
    ByteList(u64),
    ProgressiveBytes(u64),
    BitVector(usize),
    BitList(u64),
    ProgressiveBitList(u64),
    Vector(TypeId, usize),
    List(TypeId, u64),
    ProgressiveList(TypeId, u64),
    Container(Vec<TypeId>),
    ProgressiveContainer(Vec<TypeId>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn of<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        &bytes[self.start..self.end]
    }

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.end == self.start
    }
}

pub struct Schema {
    kinds: Vec<Kind>,
    sizes: Vec<usize>,
    zeros: Vec<[u8; 32]>,
}

fn offset_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize
}

fn chunks_for(bytes: u64) -> u64 {
    bytes / 32 + if bytes % 32 == 0 { 0 } else { 1 }
}

fn depth_for(limit: u64) -> usize {
    let mut depth: usize = 0;
    while depth < DEEPEST && (1u64 << depth) < limit {
        depth += 1;
    }
    depth
}

fn length_chunk(length: u64) -> [u8; 32] {
    let mut chunk = [0u8; 32];
    let bytes = length.to_le_bytes();
    let mut index: usize = 0;
    while index < 8 {
        chunk[index] = bytes[index];
        index += 1;
    }
    chunk
}

fn active_fields(count: usize) -> [u8; 32] {
    let mut chunk = [0u8; 32];
    let mut index: usize = 0;
    while index < count && index < 256 {
        chunk[index / 8] |= 1 << (index % 8);
        index += 1;
    }
    chunk
}

fn pack(bytes: &[u8]) -> Vec<[u8; 32]> {
    let mut chunks: Vec<[u8; 32]> = Vec::with_capacity(bytes.len() / CHUNK_BYTES + 1);
    let mut at: usize = 0;
    while at < bytes.len() {
        let end = if bytes.len() - at > CHUNK_BYTES { at + CHUNK_BYTES } else { bytes.len() };
        let mut chunk = [0u8; 32];
        chunk[..end - at].copy_from_slice(&bytes[at..end]);
        chunks.push(chunk);
        at = end;
    }
    chunks
}

fn bit_count(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let last = bytes[bytes.len() - 1];
    if last == 0 {
        return None;
    }
    Some(8 * bytes.len() - 1 - last.leading_zeros() as usize)
}

fn bits_without_end(bytes: &[u8], bits: usize) -> Vec<u8> {
    let mut plain: Vec<u8> = Vec::with_capacity(bytes.len());
    plain.extend_from_slice(bytes);
    let place = bits / 8;
    if place < plain.len() {
        plain[place] ^= 1 << (bits % 8);
        if bits % 8 == 0 {
            plain.truncate(place);
        }
    }
    plain
}

impl Schema {
    pub fn new() -> Schema {
        let mut zeros: Vec<[u8; 32]> = Vec::with_capacity(DEEPEST + 1);
        let mut zero = [0u8; 32];
        let mut level: usize = 0;
        while level <= DEEPEST {
            zeros.push(zero);
            zero = hash_pair(&zero, &zero);
            level += 1;
        }
        Schema { kinds: Vec::new(), sizes: Vec::new(), zeros: zeros }
    }

    fn sum_of_sizes(&self, fields: &[TypeId]) -> usize {
        let mut total: usize = 0;
        let mut index: usize = 0;
        while index < fields.len() {
            let size = self.sizes[fields[index]];
            if size == VARIABLE {
                return VARIABLE;
            }
            total += size;
            index += 1;
        }
        total
    }

    pub fn add(&mut self, kind: Kind) -> TypeId {
        let size = match &kind {
            Kind::Uint(size) => *size,
            Kind::Bool => 1,
            Kind::Bytes(size) => *size,
            Kind::BitVector(bits) => bits.div_ceil(8),
            Kind::Vector(element, length) => self.sizes[*element] * *length,
            Kind::Container(fields) => self.sum_of_sizes(fields.as_slice()),
            Kind::ProgressiveContainer(fields) => self.sum_of_sizes(fields.as_slice()),
            _ => VARIABLE,
        };
        self.kinds.push(kind);
        self.sizes.push(size);
        self.kinds.len() - 1
    }

    pub fn container(&mut self, fields: &[TypeId]) -> TypeId {
        let mut copy: Vec<TypeId> = Vec::with_capacity(fields.len());
        copy.extend_from_slice(fields);
        self.add(Kind::Container(copy))
    }

    pub fn progressive_container(&mut self, fields: &[TypeId]) -> TypeId {
        let mut copy: Vec<TypeId> = Vec::with_capacity(fields.len());
        copy.extend_from_slice(fields);
        self.add(Kind::ProgressiveContainer(copy))
    }

    pub fn fixed_size(&self, id: TypeId) -> Option<usize> {
        if self.sizes[id] == VARIABLE { None } else { Some(self.sizes[id]) }
    }

    pub fn kind(&self, id: TypeId) -> &Kind {
        &self.kinds[id]
    }

    fn fields_of(&self, id: TypeId) -> Option<&Vec<TypeId>> {
        match &self.kinds[id] {
            Kind::Container(fields) => Some(fields),
            Kind::ProgressiveContainer(fields) => Some(fields),
            _ => None,
        }
    }

    pub fn fields(&self, id: TypeId, bytes: &[u8]) -> Option<Vec<Span>> {
        let fields = self.fields_of(id)?;
        let mut spans: Vec<Span> = Vec::with_capacity(fields.len());
        let mut at: usize = 0;
        let mut open: Option<usize> = None;
        let mut index: usize = 0;
        while index < fields.len() {
            let size = self.sizes[fields[index]];
            let step = if size == VARIABLE { OFFSET_BYTES } else { size };
            if bytes.len() - at < step {
                return None;
            }
            if size == VARIABLE {
                let start = offset_at(bytes, at);
                if start > bytes.len() {
                    return None;
                }
                if let Some(earlier) = open {
                    if start < spans[earlier].start {
                        return None;
                    }
                    spans[earlier].end = start;
                }
                spans.push(Span { start: start, end: bytes.len() });
                open = Some(index);
            } else {
                spans.push(Span { start: at, end: at + size });
            }
            at += step;
            index += 1;
        }
        index = 0;
        while index < fields.len() {
            if self.sizes[fields[index]] == VARIABLE {
                return if spans[index].start == at { Some(spans) } else { None };
            }
            index += 1;
        }
        if at == bytes.len() { Some(spans) } else { None }
    }

    fn items_of(&self, element: TypeId, limit: u64, bytes: &[u8]) -> Option<Vec<Span>> {
        let mut spans: Vec<Span> = Vec::new();
        if bytes.is_empty() {
            return Some(spans);
        }
        let size = self.sizes[element];
        if size != VARIABLE {
            if bytes.len() % size != 0 || (bytes.len() / size) as u64 > limit {
                return None;
            }
            spans.reserve(bytes.len() / size);
            let mut at: usize = 0;
            while at < bytes.len() {
                spans.push(Span { start: at, end: at + size });
                at += size;
            }
            return Some(spans);
        }
        if bytes.len() < OFFSET_BYTES {
            return None;
        }
        let first = offset_at(bytes, 0);
        if first == 0 || first % OFFSET_BYTES != 0 || first > bytes.len() || (first / OFFSET_BYTES) as u64 > limit {
            return None;
        }
        let count = first / OFFSET_BYTES;
        spans.reserve(count);
        let mut start = first;
        let mut index: usize = 1;
        while index < count {
            let next = offset_at(bytes, index * OFFSET_BYTES);
            if next < start || next > bytes.len() {
                return None;
            }
            spans.push(Span { start: start, end: next });
            start = next;
            index += 1;
        }
        spans.push(Span { start: start, end: bytes.len() });
        Some(spans)
    }

    pub fn items(&self, id: TypeId, bytes: &[u8]) -> Option<Vec<Span>> {
        match &self.kinds[id] {
            Kind::List(element, limit) => self.items_of(*element, *limit, bytes),
            Kind::ProgressiveList(element, limit) => self.items_of(*element, *limit, bytes),
            Kind::Vector(element, length) => {
                let spans = self.items_of(*element, *length as u64, bytes)?;
                if spans.len() == *length { Some(spans) } else { None }
            }
            _ => None,
        }
    }

    pub fn merkleize(&self, mut layer: Vec<[u8; 32]>, depth: usize) -> [u8; 32] {
        let mut width = layer.len();
        if width == 0 {
            return self.zeros[depth];
        }
        let mut level: usize = 0;
        while level < depth {
            if width % 2 == 1 {
                if width < layer.len() {
                    layer[width] = self.zeros[level];
                } else {
                    layer.push(self.zeros[level]);
                }
                width += 1;
            }
            if width / 2 >= LEAST_WIDE_PAIRS {
                let mut blocks: Vec<[u8; 64]> = Vec::with_capacity(width / 2);
                let mut pair: usize = 0;
                while pair < width / 2 {
                    blocks.push(joined_pair(&layer[2 * pair], &layer[2 * pair + 1]));
                    pair += 1;
                }
                let mut above: Vec<[u8; 32]> = Vec::with_capacity(width / 2 + 1);
                hash_pairs(blocks.as_slice(), &mut above);
                layer = above;
            } else {
                let mut pair: usize = 0;
                while pair < width / 2 {
                    layer[pair] = hash_pair(&layer[2 * pair], &layer[2 * pair + 1]);
                    pair += 1;
                }
            }
            width /= 2;
            level += 1;
        }
        layer[0]
    }

    fn byte_list_roots(&self, limit: u64, spans: &[Span], bytes: &[u8]) -> Option<Vec<[u8; 32]>> {
        let depth = depth_for(chunks_for(limit));
        let mut layers: Vec<Vec<[u8; 32]>> = Vec::with_capacity(spans.len());
        let mut index: usize = 0;
        while index < spans.len() {
            let own = spans[index].of(bytes);
            if own.len() as u64 > limit {
                return None;
            }
            layers.push(pack(own));
            index += 1;
        }
        let mut blocks: Vec<[u8; 64]> = Vec::new();
        let mut above: Vec<[u8; 32]> = Vec::new();
        let mut level: usize = 0;
        while level < depth {
            blocks.clear();
            above.clear();
            index = 0;
            while index < layers.len() {
                let layer = &mut layers[index];
                if !layer.is_empty() {
                    if layer.len() % 2 == 1 {
                        layer.push(self.zeros[level]);
                    }
                    let mut pair: usize = 0;
                    while pair < layer.len() / 2 {
                        blocks.push(joined_pair(&layer[2 * pair], &layer[2 * pair + 1]));
                        pair += 1;
                    }
                }
                index += 1;
            }
            hash_pairs(blocks.as_slice(), &mut above);
            let mut taken: usize = 0;
            index = 0;
            while index < layers.len() {
                let layer = &mut layers[index];
                let pairs = layer.len() / 2;
                layer.clear();
                layer.extend_from_slice(&above[taken..taken + pairs]);
                taken += pairs;
                index += 1;
            }
            level += 1;
        }
        blocks.clear();
        index = 0;
        while index < layers.len() {
            let inner = if layers[index].is_empty() { self.zeros[depth] } else { layers[index][0] };
            blocks.push(joined_pair(&inner, &length_chunk(spans[index].of(bytes).len() as u64)));
            index += 1;
        }
        let mut roots: Vec<[u8; 32]> = Vec::with_capacity(spans.len() + 1);
        hash_pairs(blocks.as_slice(), &mut roots);
        Some(roots)
    }

    fn subtree_roots(&self, chunks: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let mut roots: Vec<[u8; 32]> = Vec::new();
        let mut at: usize = 0;
        let mut depth: usize = 0;
        while at < chunks.len() {
            let width: usize = 1 << depth;
            let end = if chunks.len() - at < width { chunks.len() } else { at + width };
            let mut layer: Vec<[u8; 32]> = Vec::with_capacity(end - at + 1);
            layer.extend_from_slice(&chunks[at..end]);
            roots.push(self.merkleize(layer, depth));
            at = end;
            depth += 2;
        }
        roots
    }

    fn fold_subtrees(roots: &[[u8; 32]], from: usize) -> [u8; 32] {
        let mut node = [0u8; 32];
        let mut index = roots.len();
        while index > from {
            index -= 1;
            node = hash_pair(&roots[index], &node);
        }
        node
    }

    pub fn merkleize_progressive(&self, chunks: &[[u8; 32]]) -> [u8; 32] {
        Schema::fold_subtrees(self.subtree_roots(chunks).as_slice(), 0)
    }

    fn element_roots(&self, element: TypeId, spans: &[Span], bytes: &[u8]) -> Option<Vec<[u8; 32]>> {
        if let Kind::ByteList(limit) = &self.kinds[element] {
            if spans.len() >= LEAST_WIDE_PAIRS {
                return self.byte_list_roots(*limit, spans, bytes);
            }
        }
        let mut roots: Vec<[u8; 32]> = Vec::with_capacity(spans.len() + 1);
        let mut index: usize = 0;
        while index < spans.len() {
            roots.push(self.root(element, spans[index].of(bytes))?);
            index += 1;
        }
        Some(roots)
    }

    fn packed_size(&self, element: TypeId) -> Option<u64> {
        match &self.kinds[element] {
            Kind::Uint(size) => Some(*size as u64),
            _ => None,
        }
    }

    pub fn field_roots(&self, id: TypeId, bytes: &[u8]) -> Option<Vec<[u8; 32]>> {
        let spans = self.fields(id, bytes)?;
        let fields = self.fields_of(id)?;
        let mut roots: Vec<[u8; 32]> = Vec::with_capacity(fields.len() + 1);
        let mut index: usize = 0;
        while index < fields.len() {
            roots.push(self.root(fields[index], spans[index].of(bytes))?);
            index += 1;
        }
        Some(roots)
    }

    pub fn root(&self, id: TypeId, bytes: &[u8]) -> Option<[u8; 32]> {
        let size = self.sizes[id];
        if size != VARIABLE && bytes.len() != size {
            return None;
        }
        match &self.kinds[id] {
            Kind::Uint(size) => Some(self.merkleize(pack(bytes), depth_for(chunks_for(*size as u64)))),
            Kind::Bool => if bytes[0] <= 1 { Some(length_chunk(bytes[0] as u64)) } else { None },
            Kind::Bytes(size) => Some(self.merkleize(pack(bytes), depth_for(chunks_for(*size as u64)))),
            Kind::ByteList(limit) => {
                if bytes.len() as u64 > *limit {
                    return None;
                }
                let inner = self.merkleize(pack(bytes), depth_for(chunks_for(*limit)));
                Some(hash_pair(&inner, &length_chunk(bytes.len() as u64)))
            }
            Kind::ProgressiveBytes(limit) => {
                if bytes.len() as u64 > *limit {
                    return None;
                }
                let inner = self.merkleize_progressive(pack(bytes).as_slice());
                Some(hash_pair(&inner, &length_chunk(bytes.len() as u64)))
            }
            Kind::BitVector(bits) => {
                if *bits % 8 != 0 && bytes[bytes.len() - 1] >> (*bits % 8) != 0 {
                    return None;
                }
                Some(self.merkleize(pack(bytes), depth_for(bits.div_ceil(256) as u64)))
            }
            Kind::BitList(limit) => {
                let bits = bit_count(bytes)?;
                if bits as u64 > *limit {
                    return None;
                }
                let plain = bits_without_end(bytes, bits);
                let inner = self.merkleize(pack(plain.as_slice()), depth_for(limit.div_ceil(256)));
                Some(hash_pair(&inner, &length_chunk(bits as u64)))
            }
            Kind::ProgressiveBitList(limit) => {
                let bits = bit_count(bytes)?;
                if bits as u64 > *limit {
                    return None;
                }
                let plain = bits_without_end(bytes, bits);
                let inner = self.merkleize_progressive(pack(plain.as_slice()).as_slice());
                Some(hash_pair(&inner, &length_chunk(bits as u64)))
            }
            Kind::Vector(element, length) => {
                let spans = self.items(id, bytes)?;
                match self.packed_size(*element) {
                    Some(size) => Some(self.merkleize(pack(bytes), depth_for(chunks_for(size.saturating_mul(*length as u64))))),
                    None => Some(self.merkleize(self.element_roots(*element, spans.as_slice(), bytes)?, depth_for(*length as u64))),
                }
            }
            Kind::List(element, limit) => {
                let spans = self.items(id, bytes)?;
                let inner = match self.packed_size(*element) {
                    Some(size) => self.merkleize(pack(bytes), depth_for(chunks_for(size.saturating_mul(*limit)))),
                    None => self.merkleize(self.element_roots(*element, spans.as_slice(), bytes)?, depth_for(*limit)),
                };
                Some(hash_pair(&inner, &length_chunk(spans.len() as u64)))
            }
            Kind::ProgressiveList(element, _) => {
                let spans = self.items(id, bytes)?;
                let chunks = match self.packed_size(*element) {
                    Some(_) => pack(bytes),
                    None => self.element_roots(*element, spans.as_slice(), bytes)?,
                };
                Some(hash_pair(&self.merkleize_progressive(chunks.as_slice()), &length_chunk(spans.len() as u64)))
            }
            Kind::Container(_) => self.joined(id, self.field_roots(id, bytes)?),
            Kind::ProgressiveContainer(_) => self.joined(id, self.field_roots(id, bytes)?),
        }
    }

    pub fn joined(&self, id: TypeId, roots: Vec<[u8; 32]>) -> Option<[u8; 32]> {
        match &self.kinds[id] {
            Kind::Container(fields) => {
                if roots.len() != fields.len() {
                    return None;
                }
                Some(self.merkleize(roots, depth_for(fields.len() as u64)))
            }
            Kind::ProgressiveContainer(fields) => {
                if roots.len() != fields.len() {
                    return None;
                }
                Some(hash_pair(&self.merkleize_progressive(roots.as_slice()), &active_fields(fields.len())))
            }
            _ => None,
        }
    }

    pub fn push_field_siblings(&self, id: TypeId, roots: &[[u8; 32]], field: usize, branch: &mut Vec<[u8; 32]>) -> bool {
        let count = match self.fields_of(id) {
            Some(fields) => fields.len(),
            None => return false,
        };
        if roots.len() != count || field >= count {
            return false;
        }
        match &self.kinds[id] {
            Kind::ProgressiveContainer(_) => {
                let mut start: usize = 0;
                let mut depth: usize = 0;
                let mut subtree: usize = 0;
                while field >= start + (1 << depth) {
                    start += 1 << depth;
                    depth += 2;
                    subtree += 1;
                }
                let end = if roots.len() < start + (1 << depth) { roots.len() } else { start + (1 << depth) };
                self.push_siblings(&roots[start..end], field - start, depth, branch);
                let tops = self.subtree_roots(roots);
                branch.push(Schema::fold_subtrees(tops.as_slice(), subtree + 1));
                while subtree > 0 {
                    subtree -= 1;
                    branch.push(tops[subtree]);
                }
                branch.push(active_fields(count));
            }
            _ => self.push_siblings(roots, field, depth_for(count as u64), branch),
        }
        true
    }

    pub fn push_siblings(&self, chunks: &[[u8; 32]], index: usize, depth: usize, branch: &mut Vec<[u8; 32]>) {
        let mut layer: Vec<[u8; 32]> = Vec::with_capacity(chunks.len() + 1);
        layer.extend_from_slice(chunks);
        let mut at = index;
        let mut level: usize = 0;
        while level < depth {
            let sibling = at ^ 1;
            branch.push(if sibling < layer.len() { layer[sibling] } else { self.zeros[level] });
            if layer.len() % 2 == 1 {
                layer.push(self.zeros[level]);
            }
            let mut pair: usize = 0;
            while pair < layer.len() / 2 {
                layer[pair] = hash_pair(&layer[2 * pair], &layer[2 * pair + 1]);
                pair += 1;
            }
            layer.truncate(pair);
            at /= 2;
            level += 1;
        }
    }

    pub fn prove(&self, id: TypeId, bytes: &[u8], path: &[usize], branch: &mut Vec<[u8; 32]>) -> Option<[u8; 32]> {
        if path.is_empty() {
            return self.root(id, bytes);
        }
        let fields = self.fields_of(id)?;
        let field = path[0];
        if field >= fields.len() {
            return None;
        }
        let spans = self.fields(id, bytes)?;
        let leaf = self.prove(fields[field], spans[field].of(bytes), &path[1..], branch)?;
        let roots = self.field_roots(id, bytes)?;
        if !self.push_field_siblings(id, roots.as_slice(), field, branch) {
            return None;
        }
        Some(leaf)
    }

    pub fn proof_index(&self, id: TypeId, path: &[usize]) -> Option<u64> {
        let mut index: u64 = 1;
        let mut at = id;
        let mut step: usize = 0;
        while step < path.len() {
            let fields = self.fields_of(at)?;
            let field = path[step];
            if field >= fields.len() {
                return None;
            }
            match &self.kinds[at] {
                Kind::ProgressiveContainer(_) => {
                    index *= 2;
                    let mut rest = field;
                    let mut width: usize = 1;
                    while rest >= width {
                        rest -= width;
                        width *= 4;
                        index = index * 2 + 1;
                    }
                    index = index * 2 * width as u64 + rest as u64;
                }
                _ => index = (index << depth_for(fields.len() as u64)) + field as u64,
            }
            at = fields[field];
            step += 1;
        }
        Some(index)
    }
}
