use beacon::custody;

pub const SAMPLES_PER_SLOT: u64 = 8;
pub const CUSTODY_REQUIREMENT: u64 = 4;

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
