pub fn listed(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut next = 4 * items.len();
    for item in items {
        out.extend_from_slice(&(next as u32).to_le_bytes());
        next += item.len();
    }
    out.extend_from_slice(items.concat().as_slice());
    out
}

pub fn bitvector(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (at, bit) in bits.iter().enumerate() {
        out[at / 8] |= u8::from(*bit) << (at % 8);
    }
    out
}

pub fn bitlist(bits: &[bool]) -> Vec<u8> {
    bitvector(&[bits, &[true]].concat())
}

pub fn numbers(values: &[u64]) -> Vec<u8> {
    values.iter().flat_map(|value| value.to_le_bytes()).collect()
}
