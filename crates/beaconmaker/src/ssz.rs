pub fn joined(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut at: usize = 0;
    while at < items.len() {
        out.extend_from_slice(items[at].as_slice());
        at += 1;
    }
    out
}

pub fn listed(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut next = 4 * items.len();
    let mut at: usize = 0;
    while at < items.len() {
        out.extend_from_slice(&(next as u32).to_le_bytes());
        next += items[at].len();
        at += 1;
    }
    at = 0;
    while at < items.len() {
        out.extend_from_slice(items[at].as_slice());
        at += 1;
    }
    out
}

pub fn bitvector(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    let mut at: usize = 0;
    while at < bits.len() {
        if bits[at] {
            out[at / 8] |= 1 << (at % 8);
        }
        at += 1;
    }
    out
}

pub fn bitlist(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len() / 8 + 1];
    let mut at: usize = 0;
    while at < bits.len() {
        if bits[at] {
            out[at / 8] |= 1 << (at % 8);
        }
        at += 1;
    }
    out[bits.len() / 8] |= 1 << (bits.len() % 8);
    out
}

pub fn numbers(values: &[u64]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(values.len() * 8);
    let mut at: usize = 0;
    while at < values.len() {
        out.extend_from_slice(&values[at].to_le_bytes());
        at += 1;
    }
    out
}
