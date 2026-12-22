use u256::U256;

pub const PAGE_SIZE: usize = 4096;
pub const ACCOUNT_MAX: usize = 117;
pub const LOCATOR_NONE: u8 = 0;
pub const LOCATOR_SMALL: u8 = 1;
pub const LOCATOR_EXTENT: u8 = 2;

pub const EMPTY_CODE_HASH: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];
pub const EMPTY_STORAGE_ROOT: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccountValue {
    pub nonce: u64,
    pub balance: U256,
    pub code_hash: [u8; 32],
    pub storage_root: [u8; 32],
}

impl AccountValue {
    pub fn empty() -> AccountValue {
        AccountValue { nonce: 0, balance: U256::ZERO, code_hash: EMPTY_CODE_HASH, storage_root: EMPTY_STORAGE_ROOT }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Locator {
    pub kind: u8,
    pub bits: u8,
    pub base: u64,
    pub count: u64,
}

impl Locator {
    pub fn none() -> Locator {
        Locator { kind: LOCATOR_NONE, bits: 0, base: 0, count: 0 }
    }
}

pub fn get_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

pub fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    let encoded = value.to_le_bytes();
    bytes[at] = encoded[0];
    bytes[at + 1] = encoded[1];
}

pub fn get_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

pub fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    let encoded = value.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        bytes[at + i] = encoded[i];
        i += 1;
    }
}

pub fn get_u64(bytes: &[u8], at: usize) -> u64 {
    let mut value = 0u64;
    let mut i = 8;
    while i > 0 {
        i -= 1;
        value = (value << 8) | bytes[at + i] as u64;
    }
    value
}

pub fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    let encoded = value.to_le_bytes();
    let mut i = 0;
    while i < 8 {
        bytes[at + i] = encoded[i];
        i += 1;
    }
}

pub fn push_u32(out: &mut Vec<u8>, value: u32) {
    let encoded = value.to_le_bytes();
    out.extend_from_slice(encoded.as_slice());
}

pub fn push_u64(out: &mut Vec<u8>, value: u64) {
    let encoded = value.to_le_bytes();
    out.extend_from_slice(encoded.as_slice());
}

pub fn compare(left: &[u8], right: &[u8]) -> i32 {
    let shared = if left.len() < right.len() { left.len() } else { right.len() };
    let mut i = 0;
    while shared - i >= 8 {
        let (from, to) = (get_u64(left, i).swap_bytes(), get_u64(right, i).swap_bytes());
        if from != to {
            return if from < to { -1 } else { 1 };
        }
        i += 8;
    }
    while i < shared {
        if left[i] != right[i] {
            return if left[i] < right[i] { -1 } else { 1 };
        }
        i += 1;
    }
    if left.len() == right.len() {
        0
    } else if left.len() < right.len() {
        -1
    } else {
        1
    }
}

pub fn key32(bytes: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes[0..32]);
    key
}

fn mix(state: u64, word: u64) -> u64 {
    let stirred = (state ^ word).wrapping_mul(0xff51_afd7_ed55_8ccd);
    stirred.rotate_left(29) ^ (stirred >> 31)
}

pub fn checksum(bytes: &[u8]) -> u64 {
    let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ bytes.len() as u64;
    let mut at = 0usize;
    while at + 8 <= bytes.len() {
        state = mix(state, get_u64(bytes, at));
        at += 8;
    }
    let mut tail = 0u64;
    let mut shift = 0u32;
    while at < bytes.len() {
        tail |= (bytes[at] as u64) << shift;
        shift += 8;
        at += 1;
    }
    state = mix(state, tail);
    mix(state, 0xc4ce_b9fe_1a85_ec53)
}

const WIDE_KEYS: [u64; 8] = [
    0x1cad_21f7_2c81_017c,
    0xdb97_9083_e96d_d4de,
    0x7e43_4b1c_d9f8_e7c9,
    0xa4c6_3b0e_8f2d_5175,
    0x58ef_9a6c_31b0_d4e2,
    0x2d1e_c7f3_6a95_0b88,
    0xf06b_a25d_9c47_e013,
    0x93d7_1e8a_4cb6_f259,
];

pub fn wide_sum(bytes: &[u8]) -> u64 {
    let mut lanes = WIDE_KEYS;
    let mut blocks = bytes.chunks_exact(64);
    for block in &mut blocks {
        let mut words = [0u64; 8];
        for lane in 0..8 {
            words[lane] = u64::from_le_bytes(block[lane * 8..lane * 8 + 8].try_into().unwrap());
        }
        let mut swapped = [0u64; 8];
        for lane in 0..8 {
            swapped[lane] = words[lane ^ 1];
        }
        for lane in 0..8 {
            let keyed = words[lane] ^ WIDE_KEYS[lane];
            lanes[lane] = lanes[lane].wrapping_add((keyed & 0xffff_ffff).wrapping_mul(keyed >> 32)).wrapping_add(swapped[lane]);
        }
    }
    let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ bytes.len() as u64;
    for lane in lanes {
        state = mix(state, lane);
    }
    for piece in blocks.remainder().chunks(8) {
        let mut word = [0u8; 8];
        word[..piece.len()].copy_from_slice(piece);
        state = mix(state, u64::from_le_bytes(word));
    }
    mix(state, 0xc4ce_b9fe_1a85_ec53)
}

fn trimmed_start(bytes: &[u8]) -> usize {
    let mut start = 0usize;
    while start < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    start
}

pub fn encode_word(value: U256, out: &mut [u8; 32]) -> usize {
    let bytes = value.to_be_bytes();
    let start = trimmed_start(bytes.as_slice());
    let len = 32 - start;
    out[0..len].copy_from_slice(&bytes[start..32]);
    len
}

pub fn decode_word(bytes: &[u8]) -> Option<U256> {
    if bytes.len() > 32 || (bytes.len() > 0 && bytes[0] == 0) {
        return None;
    }
    Some(U256::from_be_slice(bytes))
}

pub fn encode_account(value: &AccountValue, locator: &Locator, out: &mut [u8; ACCOUNT_MAX]) -> usize {
    let nonce = value.nonce.to_be_bytes();
    let nonce_start = trimmed_start(nonce.as_slice());
    let balance = value.balance.to_be_bytes();
    let balance_start = trimmed_start(balance.as_slice());
    let has_code = value.code_hash != EMPTY_CODE_HASH;
    let has_root = value.storage_root != EMPTY_STORAGE_ROOT;
    let mut head = ((8 - nonce_start) as u8) << 4 | locator.kind << 2;
    if has_code {
        head |= 1;
    }
    if has_root {
        head |= 2;
    }
    out[0] = head;
    out[1] = (32 - balance_start) as u8;
    let mut at = 2usize;
    out[at..at + 8 - nonce_start].copy_from_slice(&nonce[nonce_start..8]);
    at += 8 - nonce_start;
    out[at..at + 32 - balance_start].copy_from_slice(&balance[balance_start..32]);
    at += 32 - balance_start;
    if has_code {
        out[at..at + 32].copy_from_slice(value.code_hash.as_slice());
        at += 32;
    }
    if has_root {
        out[at..at + 32].copy_from_slice(value.storage_root.as_slice());
        at += 32;
    }
    if locator.kind == LOCATOR_EXTENT {
        let base = locator.base.to_le_bytes();
        out[at..at + 5].copy_from_slice(&base[0..5]);
        out[at + 5] = locator.bits;
        let count = locator.count.to_le_bytes();
        out[at + 6..at + 11].copy_from_slice(&count[0..5]);
        at += 11;
    }
    at
}

pub fn decode_account(bytes: &[u8]) -> Option<(AccountValue, Locator)> {
    if bytes.len() < 2 {
        return None;
    }
    let head = bytes[0];
    let nonce_len = (head >> 4) as usize;
    let kind = (head >> 2) & 3;
    let balance_len = bytes[1] as usize;
    if nonce_len > 8 || balance_len > 32 || kind > LOCATOR_EXTENT {
        return None;
    }
    let mut need = 2 + nonce_len + balance_len;
    if head & 1 != 0 {
        need += 32;
    }
    if head & 2 != 0 {
        need += 32;
    }
    if kind == LOCATOR_EXTENT {
        need += 11;
    }
    if bytes.len() != need {
        return None;
    }
    let mut at = 2usize;
    let mut nonce = 0u64;
    let mut i = 0;
    while i < nonce_len {
        nonce = (nonce << 8) | bytes[at + i] as u64;
        i += 1;
    }
    if nonce_len > 0 && bytes[at] == 0 {
        return None;
    }
    at += nonce_len;
    if balance_len > 0 && bytes[at] == 0 {
        return None;
    }
    let balance = U256::from_be_slice(&bytes[at..at + balance_len]);
    at += balance_len;
    let mut value = AccountValue { nonce, balance, code_hash: EMPTY_CODE_HASH, storage_root: EMPTY_STORAGE_ROOT };
    if head & 1 != 0 {
        value.code_hash = key32(&bytes[at..at + 32]);
        at += 32;
    }
    if head & 2 != 0 {
        value.storage_root = key32(&bytes[at..at + 32]);
        at += 32;
    }
    let mut locator = Locator { kind, bits: 0, base: 0, count: 0 };
    if kind == LOCATOR_EXTENT {
        let mut base = [0u8; 8];
        base[0..5].copy_from_slice(&bytes[at..at + 5]);
        let mut count = [0u8; 8];
        count[0..5].copy_from_slice(&bytes[at + 6..at + 11]);
        locator.base = u64::from_le_bytes(base);
        locator.bits = bytes[at + 5];
        locator.count = u64::from_le_bytes(count);
        if locator.bits > 40 {
            return None;
        }
    }
    Some((value, locator))
}
