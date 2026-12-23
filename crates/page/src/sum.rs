use crate::bytes::get_u64;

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
