pub fn hash_bytes(bytes: &[u8]) -> [u8; 32] {
    sha256::sha256(bytes)
}

pub fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut joined = [0u8; 64];
    let mut index: usize = 0;
    while index < 32 {
        joined[index] = left[index];
        joined[32 + index] = right[index];
        index += 1;
    }
    sha256::sha256_64(&joined)
}

pub fn joined_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 64] {
    let mut joined = [0u8; 64];
    joined[..32].copy_from_slice(left);
    joined[32..].copy_from_slice(right);
    joined
}

pub fn hash_pairs(blocks: &[[u8; 64]], out: &mut Vec<[u8; 32]>) {
    let mut at: usize = 0;
    while blocks.len() - at >= sha256::PAIR_LANES {
        let mut lanes: [&[u8; 64]; sha256::PAIR_LANES] = [&blocks[at]; sha256::PAIR_LANES];
        let mut lane: usize = 1;
        while lane < sha256::PAIR_LANES {
            lanes[lane] = &blocks[at + lane];
            lane += 1;
        }
        let digests = sha256::sha256_64_many(lanes);
        out.extend_from_slice(digests.as_slice());
        at += sha256::PAIR_LANES;
    }
    while at < blocks.len() {
        out.push(sha256::sha256_64(&blocks[at]));
        at += 1;
    }
}

pub fn hash_refs(blocks: &[&[u8; 64]], out: &mut Vec<[u8; 32]>) {
    let mut at: usize = 0;
    while blocks.len() - at >= sha256::PAIR_LANES {
        let mut lanes: [&[u8; 64]; sha256::PAIR_LANES] = [blocks[at]; sha256::PAIR_LANES];
        let mut lane: usize = 1;
        while lane < sha256::PAIR_LANES {
            lanes[lane] = blocks[at + lane];
            lane += 1;
        }
        let digests = sha256::sha256_64_many(lanes);
        out.extend_from_slice(digests.as_slice());
        at += sha256::PAIR_LANES;
    }
    while at < blocks.len() {
        out.push(sha256::sha256_64(blocks[at]));
        at += 1;
    }
}

pub fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

pub fn array32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 && index < bytes.len() {
        out[index] = bytes[index];
        index += 1;
    }
    out
}

pub fn is_zero(bytes: &[u8]) -> bool {
    let mut index: usize = 0;
    while index < bytes.len() {
        if bytes[index] != 0 {
            return false;
        }
        index += 1;
    }
    true
}

pub fn branch_root(leaf: &[u8; 32], branch: &[[u8; 32]], index: u64) -> [u8; 32] {
    let mut node = *leaf;
    let mut rest = index;
    let mut level: usize = 0;
    while level < branch.len() {
        node = if rest % 2 == 1 { hash_pair(&branch[level], &node) } else { hash_pair(&node, &branch[level]) };
        rest /= 2;
        level += 1;
    }
    node
}
