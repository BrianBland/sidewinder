fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut joined = [0u8; 64];
    let mut index: usize = 0;
    while index < 32 {
        joined[index] = left[index];
        joined[32 + index] = right[index];
        index += 1;
    }
    sha256::sha256_64(&joined)
}

fn depth_for(chunk_limit: u64) -> u32 {
    let mut depth: u32 = 0;
    while depth < 64 && (1u64 << depth) < chunk_limit {
        depth += 1;
    }
    depth
}

pub fn chunk_count(byte_len: u64) -> u64 {
    byte_len / 32 + if byte_len % 32 == 0 { 0 } else { 1 }
}

pub fn merkleize(chunks: &[[u8; 32]], chunk_limit: u64) -> Option<[u8; 32]> {
    if chunks.len() as u64 > chunk_limit {
        return None;
    }
    let depth = depth_for(chunk_limit);
    let mut layer: Vec<[u8; 32]> = Vec::with_capacity(chunks.len());
    let mut index: usize = 0;
    while index < chunks.len() {
        layer.push(chunks[index]);
        index += 1;
    }
    let mut width = chunks.len();
    let mut zero = [0u8; 32];
    let mut level: u32 = 0;
    while level < depth {
        let pairs = width / 2;
        let mut pair: usize = 0;
        while pair < pairs {
            layer[pair] = hash_pair(&layer[2 * pair], &layer[2 * pair + 1]);
            pair += 1;
        }
        if width % 2 == 1 {
            layer[pairs] = hash_pair(&layer[2 * pairs], &zero);
            width = pairs + 1;
        } else {
            width = pairs;
        }
        zero = hash_pair(&zero, &zero);
        level += 1;
    }
    if width == 0 {
        return Some(zero);
    }
    Some(layer[0])
}

pub fn mix_in_length(root: &[u8; 32], length: u64) -> [u8; 32] {
    let mut encoded = [0u8; 32];
    let bytes = length.to_le_bytes();
    let mut index: usize = 0;
    while index < 8 {
        encoded[index] = bytes[index];
        index += 1;
    }
    hash_pair(root, &encoded)
}

pub fn pack_bytes(bytes: &[u8]) -> Vec<[u8; 32]> {
    let count = chunk_count(bytes.len() as u64) as usize;
    let mut chunks: Vec<[u8; 32]> = Vec::with_capacity(count);
    let mut at: usize = 0;
    while at < bytes.len() {
        let mut chunk = [0u8; 32];
        let mut index: usize = 0;
        while index < 32 && at + index < bytes.len() {
            chunk[index] = bytes[at + index];
            index += 1;
        }
        chunks.push(chunk);
        at += 32;
    }
    chunks
}

pub fn root_of_byte_vector(bytes: &[u8]) -> [u8; 32] {
    let chunks = pack_bytes(bytes);
    match merkleize(chunks.as_slice(), chunks.len() as u64) {
        Some(root) => root,
        None => [0u8; 32],
    }
}

pub fn root_of_byte_list(bytes: &[u8], max_bytes: u64) -> Option<[u8; 32]> {
    if bytes.len() as u64 > max_bytes {
        return None;
    }
    let chunks = pack_bytes(bytes);
    match merkleize(chunks.as_slice(), chunk_count(max_bytes)) {
        Some(root) => Some(mix_in_length(&root, bytes.len() as u64)),
        None => None,
    }
}

pub fn root_of_list(item_roots: &[[u8; 32]], max_items: u64) -> Option<[u8; 32]> {
    match merkleize(item_roots, max_items) {
        Some(root) => Some(mix_in_length(&root, item_roots.len() as u64)),
        None => None,
    }
}

pub fn root_of_uint64(value: u64) -> [u8; 32] {
    let mut chunk = [0u8; 32];
    let bytes = value.to_le_bytes();
    let mut index: usize = 0;
    while index < 8 {
        chunk[index] = bytes[index];
        index += 1;
    }
    chunk
}

pub fn root_of_uint256_be(big_endian: &[u8; 32]) -> [u8; 32] {
    let mut chunk = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        chunk[index] = big_endian[31 - index];
        index += 1;
    }
    chunk
}
