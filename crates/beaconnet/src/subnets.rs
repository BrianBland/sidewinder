use beacon::custody;
use beacon::hash::hash_bytes;
use beacon::light::number;

pub const ATTESTATION_SUBNETS: u64 = 64;
pub const SUBNETS_PER_NODE: usize = 2;
pub const EPOCHS_PER_SUBSCRIPTION: u64 = 256;
pub const SHUFFLE_ROUNDS: u8 = 90;
pub const SAMPLES_PER_SLOT: u64 = 8;
pub const CUSTODY_REQUIREMENT: u64 = 4;
const PREFIX_BITS: u32 = 6;

pub fn shuffled_index(index: u64, count: u64, seed: &[u8; 32], rounds: u8) -> u64 {
    if index >= count {
        return index;
    }
    let mut at = index;
    let mut pivot_input = [0u8; 33];
    let mut source_input = [0u8; 37];
    let mut byte: usize = 0;
    while byte < 32 {
        pivot_input[byte] = seed[byte];
        source_input[byte] = seed[byte];
        byte += 1;
    }
    let mut round: u8 = 0;
    while round < rounds {
        pivot_input[32] = round;
        let pivot = number(&hash_bytes(pivot_input.as_slice())[0..8]) % count;
        let flip = if pivot >= at { pivot - at } else { pivot.wrapping_add(count.wrapping_sub(at)) };
        let position = if at > flip { at } else { flip };
        source_input[32] = round;
        let window = ((position / 256) as u32).to_le_bytes();
        source_input[33] = window[0];
        source_input[34] = window[1];
        source_input[35] = window[2];
        source_input[36] = window[3];
        let source = hash_bytes(source_input.as_slice());
        let bit = source[((position % 256) / 8) as usize] >> (position % 8) & 1;
        if bit == 1 {
            at = flip;
        }
        round += 1;
    }
    at
}

pub fn subscribed_subnets(node_id: &[u8; 32], epoch: u64) -> [u64; SUBNETS_PER_NODE] {
    let prefix = (node_id[0] >> (8 - PREFIX_BITS)) as u64;
    let offset = node_id[31] as u64;
    let period = epoch.saturating_add(offset) / EPOCHS_PER_SUBSCRIPTION;
    let seed = hash_bytes(period.to_le_bytes().as_slice());
    let first = shuffled_index(prefix, 1 << PREFIX_BITS, &seed, SHUFFLE_ROUNDS);
    let mut out = [0u64; SUBNETS_PER_NODE];
    let mut index: usize = 0;
    while index < SUBNETS_PER_NODE {
        out[index] = first.wrapping_add(index as u64) % ATTESTATION_SUBNETS;
        index += 1;
    }
    out
}

pub fn subnet_bits(subnets: &[u64]) -> u64 {
    let mut bits: u64 = 0;
    let mut index: usize = 0;
    while index < subnets.len() {
        bits |= 1u64 << (subnets[index] % ATTESTATION_SUBNETS);
        index += 1;
    }
    bits
}

pub fn column_bits(columns: &[u64]) -> u128 {
    let mut bits: u128 = 0;
    let mut index: usize = 0;
    while index < columns.len() {
        if columns[index] < 128 {
            bits |= 1u128 << columns[index];
        }
        index += 1;
    }
    bits
}

pub fn custody_columns(node_id: &[u8; 32], groups: u64) -> Vec<u64> {
    let held = custody::groups(node_id, groups);
    let mut columns: Vec<u64> = Vec::with_capacity(held.len());
    let mut index: usize = 0;
    while index < held.len() {
        columns.extend_from_slice(custody::columns_of_group(held[index]).as_slice());
        index += 1;
    }
    columns
}

pub fn sampled_columns(node_id: &[u8; 32], groups: u64) -> Vec<u64> {
    custody_columns(node_id, if groups > SAMPLES_PER_SLOT { groups } else { SAMPLES_PER_SLOT })
}
