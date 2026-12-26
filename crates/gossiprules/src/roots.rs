use sha256::PAIR_LANES;
use sha256::sha256;
use sha256::sha256_64;
use sha256::sha256_64_many;

use crate::wire::Attestation;

pub const ZERO_LEVELS: usize = 48;
const EMPTY: [u8; 64] = [0u8; 64];

pub struct Zeros {
    pub levels: Vec<[u8; 32]>,
}

pub fn joined(left: &[u8; 32], right: &[u8; 32]) -> [u8; 64] {
    let mut both = [0u8; 64];
    both[0..32].copy_from_slice(left);
    both[32..64].copy_from_slice(right);
    both
}

pub fn pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    sha256_64(&joined(left, right))
}

pub fn chunk_of(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&value.to_le_bytes());
    out
}

pub fn chunk_at(bytes: &[u8], at: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    let end = if at + 32 < bytes.len() { at + 32 } else { bytes.len() };
    if at < end {
        out[0..end - at].copy_from_slice(&bytes[at..end]);
    }
    out
}

pub fn signing_root(object: &[u8; 32], domain: &[u8; 32]) -> [u8; 32] {
    pair(object, domain)
}

pub fn domain_of(kind: &[u8; 4], fork_data_root: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..4].copy_from_slice(kind);
    out[4..32].copy_from_slice(&fork_data_root[0..28]);
    out
}

pub fn fork_data_root(version: &[u8; 4], genesis_validators_root: &[u8; 32]) -> [u8; 32] {
    let mut left = [0u8; 32];
    left[0..4].copy_from_slice(version);
    pair(&left, genesis_validators_root)
}

impl Zeros {
    pub fn new() -> Zeros {
        let mut levels: Vec<[u8; 32]> = Vec::with_capacity(ZERO_LEVELS);
        let mut last = [0u8; 32];
        let mut at: usize = 0;
        while at < ZERO_LEVELS {
            levels.push(last);
            last = pair(&last, &last);
            at += 1;
        }
        Zeros { levels: levels }
    }

    pub fn tree(&self, leaves: &[[u8; 32]], depth: usize) -> [u8; 32] {
        if depth >= ZERO_LEVELS {
            return [0u8; 32];
        }
        if leaves.is_empty() {
            return self.levels[depth];
        }
        let mut layer: Vec<[u8; 32]> = Vec::with_capacity(leaves.len());
        layer.extend_from_slice(leaves);
        let mut level: usize = 0;
        while level < depth {
            let pairs = (layer.len() + 1) / 2;
            let mut blocks: Vec<[u8; 64]> = Vec::with_capacity(pairs);
            let mut at: usize = 0;
            while at < pairs {
                let right = if 2 * at + 1 < layer.len() { layer[2 * at + 1] } else { self.levels[level] };
                blocks.push(joined(&layer[2 * at], &right));
                at += 1;
            }
            layer.clear();
            hash_blocks(blocks.as_slice(), &mut layer);
            level += 1;
        }
        layer[0]
    }

    pub fn bytes_tree(&self, bytes: &[u8], depth: usize) -> [u8; 32] {
        let count = (bytes.len() + 31) / 32;
        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(count);
        let mut at: usize = 0;
        while at < count {
            leaves.push(chunk_at(bytes, 32 * at));
            at += 1;
        }
        self.tree(leaves.as_slice(), depth)
    }

    pub fn bitlist(&self, bytes: &[u8], bit_count: usize, depth: usize) -> [u8; 32] {
        let whole = (bit_count + 7) / 8;
        let count = (whole + 31) / 32;
        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(count);
        let mut at: usize = 0;
        while at < count {
            let end = if 32 * at + 32 < whole { 32 * at + 32 } else { whole };
            let mut leaf = [0u8; 32];
            leaf[0..end - 32 * at].copy_from_slice(&bytes[32 * at..end]);
            if end == whole && bit_count % 8 != 0 {
                leaf[end - 32 * at - 1] &= (1u8 << (bit_count % 8)) - 1;
            }
            leaves.push(leaf);
            at += 1;
        }
        pair(&self.tree(leaves.as_slice(), depth), &chunk_of(bit_count as u64))
    }
}

pub fn hash_blocks(blocks: &[[u8; 64]], out: &mut Vec<[u8; 32]>) {
    let mut at: usize = 0;
    while at < blocks.len() {
        if blocks.len() - at == 1 {
            out.push(sha256_64(&blocks[at]));
            return;
        }
        let mut lanes: [&[u8; 64]; PAIR_LANES] = [&EMPTY; PAIR_LANES];
        let mut lane: usize = 0;
        while lane < PAIR_LANES && at + lane < blocks.len() {
            lanes[lane] = &blocks[at + lane];
            lane += 1;
        }
        let digests = sha256_64_many(lanes);
        out.extend_from_slice(&digests[0..lane]);
        at += lane;
    }
}

fn many3(first: &[u8; 64], second: &[u8; 64], third: &[u8; 64]) -> [[u8; 32]; 3] {
    let mut lanes: [&[u8; 64]; PAIR_LANES] = [&EMPTY; PAIR_LANES];
    lanes[0] = first;
    lanes[1] = second;
    lanes[2] = third;
    let digests = sha256_64_many(lanes);
    [digests[0], digests[1], digests[2]]
}

pub fn data_root(zeros: &Zeros, bytes: &[u8]) -> [u8; 32] {
    if bytes.len() != 128 {
        return [0u8; 32];
    }
    let mut source = [0u8; 64];
    source[0..8].copy_from_slice(&bytes[48..56]);
    source[32..64].copy_from_slice(&bytes[56..88]);
    let mut target = [0u8; 64];
    target[0..8].copy_from_slice(&bytes[88..96]);
    target[32..64].copy_from_slice(&bytes[96..128]);
    let mut numbers = [0u8; 64];
    numbers[0..8].copy_from_slice(&bytes[0..8]);
    numbers[32..40].copy_from_slice(&bytes[8..16]);
    let first = many3(&source, &target, &numbers);
    let mut voted = [0u8; 64];
    voted[0..32].copy_from_slice(&bytes[16..48]);
    voted[32..64].copy_from_slice(&first[0]);
    let aimed = joined(&first[1], &zeros.levels[0]);
    let second = many3(&voted, &aimed, &EMPTY);
    let left = pair(&first[2], &second[0]);
    let right = pair(&second[1], &zeros.levels[1]);
    pair(&left, &right)
}

pub fn signature_root(bytes: &[u8]) -> [u8; 32] {
    if bytes.len() != 96 {
        return [0u8; 32];
    }
    let mut left = [0u8; 64];
    left.copy_from_slice(&bytes[0..64]);
    let mut right = [0u8; 64];
    right[0..32].copy_from_slice(&bytes[64..96]);
    pair(&sha256_64(&left), &sha256_64(&right))
}

pub fn key_root(bytes: &[u8]) -> [u8; 32] {
    if bytes.len() != 48 {
        return [0u8; 32];
    }
    let mut both = [0u8; 64];
    both[0..48].copy_from_slice(bytes);
    sha256_64(&both)
}

pub fn four(first: &[u8; 32], second: &[u8; 32], third: &[u8; 32], fourth: &[u8; 32]) -> [u8; 32] {
    pair(&pair(first, second), &pair(third, fourth))
}

pub fn attestation_root(zeros: &Zeros, attestation: &Attestation, data: &[u8; 32], bit_depth: usize) -> [u8; 32] {
    let bits = zeros.bitlist(attestation.bits, attestation.bit_count, bit_depth);
    let committees = chunk_at(attestation.committee_bits, 0);
    four(&bits, data, &signature_root(attestation.signature), &committees)
}

pub fn aggregate_and_proof_root(zeros: &Zeros, aggregator: u64, attestation: &[u8; 32], selection_proof: &[u8]) -> [u8; 32] {
    four(&chunk_of(aggregator), attestation, &signature_root(selection_proof), &zeros.levels[0])
}

pub fn header_root(zeros: &Zeros, bytes: &[u8]) -> [u8; 32] {
    if bytes.len() != 112 {
        return [0u8; 32];
    }
    let numbers = pair(&chunk_at(&bytes[0..8], 0), &chunk_at(&bytes[8..16], 0));
    let roots = pair(&chunk_at(bytes, 16), &chunk_at(bytes, 48));
    let last = pair(&chunk_at(bytes, 80), &zeros.levels[0]);
    pair(&pair(&numbers, &roots), &pair(&last, &zeros.levels[1]))
}

pub fn exit_root(epoch: u64, validator: u64) -> [u8; 32] {
    pair(&chunk_of(epoch), &chunk_of(validator))
}

pub fn bls_change_root(zeros: &Zeros, message: &[u8]) -> [u8; 32] {
    if message.len() != 76 {
        return [0u8; 32];
    }
    four(&chunk_at(&message[0..8], 0), &key_root(&message[8..56]), &chunk_at(&message[56..76], 0), &zeros.levels[0])
}

pub fn selection_data_root(slot: u64, subcommittee: u64) -> [u8; 32] {
    pair(&chunk_of(slot), &chunk_of(subcommittee))
}

pub fn contribution_root(zeros: &Zeros, slot: u64, block_root: &[u8; 32], subcommittee: u64, bits: &[u8], signature: &[u8]) -> [u8; 32] {
    let first = four(&chunk_of(slot), block_root, &chunk_of(subcommittee), &chunk_at(bits, 0));
    let second = pair(&pair(&signature_root(signature), &zeros.levels[0]), &zeros.levels[1]);
    pair(&first, &second)
}

pub fn contribution_and_proof_root(zeros: &Zeros, aggregator: u64, contribution: &[u8; 32], selection_proof: &[u8]) -> [u8; 32] {
    four(&chunk_of(aggregator), contribution, &signature_root(selection_proof), &zeros.levels[0])
}

pub fn branch_holds(leaf: &[u8; 32], branch: &[u8], index: u64, root: &[u8; 32]) -> bool {
    if branch.len() % 32 != 0 || branch.len() / 32 > 63 {
        return false;
    }
    let mut value = *leaf;
    let mut at: usize = 0;
    while at < branch.len() / 32 {
        let sibling = chunk_at(branch, 32 * at);
        value = if (index >> at) & 1 == 1 { pair(&sibling, &value) } else { pair(&value, &sibling) };
        at += 1;
    }
    value == *root
}

pub fn first_eight(bytes: &[u8]) -> u64 {
    let digest = sha256(bytes);
    let mut value: u64 = 0;
    let mut index: usize = 8;
    while index > 0 {
        index -= 1;
        value = (value << 8) | (digest[index] as u64);
    }
    value
}
