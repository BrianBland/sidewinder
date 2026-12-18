#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub const BLOCK_BYTES: usize = 64;
pub const DIGEST_BYTES: usize = 20;

pub const INITIAL_STATE: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

const LEFT_CONSTANTS: [u32; 5] = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const RIGHT_CONSTANTS: [u32; 5] = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

const LEFT_WORD_ORDER: [u8; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];

const RIGHT_WORD_ORDER: [u8; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];

const LEFT_ROTATIONS: [u8; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];

const RIGHT_ROTATIONS: [u8; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

fn selector(stage: usize, x: u32, y: u32, z: u32) -> u32 {
    if stage == 0 {
        x ^ y ^ z
    } else if stage == 1 {
        (x & y) | (!x & z)
    } else if stage == 2 {
        (x | !y) ^ z
    } else if stage == 3 {
        (x & z) | (y & !z)
    } else {
        x ^ (y | !z)
    }
}

fn mix_words(state: &mut [u32; 5], block_words: &[u32; 16]) {
    let mut left_a = state[0];
    let mut left_b = state[1];
    let mut left_c = state[2];
    let mut left_d = state[3];
    let mut left_e = state[4];
    let mut right_a = state[0];
    let mut right_b = state[1];
    let mut right_c = state[2];
    let mut right_d = state[3];
    let mut right_e = state[4];

    let mut step: usize = 0;
    while step < 80 {
        let stage = step / 16;

        let left_sum = left_a
            .wrapping_add(selector(stage, left_b, left_c, left_d))
            .wrapping_add(block_words[LEFT_WORD_ORDER[step] as usize])
            .wrapping_add(LEFT_CONSTANTS[stage]);
        let left_next = left_sum.rotate_left(LEFT_ROTATIONS[step] as u32).wrapping_add(left_e);
        left_a = left_e;
        left_e = left_d;
        left_d = left_c.rotate_left(10);
        left_c = left_b;
        left_b = left_next;

        let right_sum = right_a
            .wrapping_add(selector(4 - stage, right_b, right_c, right_d))
            .wrapping_add(block_words[RIGHT_WORD_ORDER[step] as usize])
            .wrapping_add(RIGHT_CONSTANTS[stage]);
        let right_next = right_sum.rotate_left(RIGHT_ROTATIONS[step] as u32).wrapping_add(right_e);
        right_a = right_e;
        right_e = right_d;
        right_d = right_c.rotate_left(10);
        right_c = right_b;
        right_b = right_next;

        step += 1;
    }

    let carried = state[1].wrapping_add(left_c).wrapping_add(right_d);
    state[1] = state[2].wrapping_add(left_d).wrapping_add(right_e);
    state[2] = state[3].wrapping_add(left_e).wrapping_add(right_a);
    state[3] = state[4].wrapping_add(left_a).wrapping_add(right_b);
    state[4] = state[0].wrapping_add(left_b).wrapping_add(right_c);
    state[0] = carried;
}

pub fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut block_words = [0u32; 16];
    let mut index: usize = 0;
    while index < 16 {
        let at = index * 4;
        block_words[index] = u32::from_le_bytes([block[at], block[at + 1], block[at + 2], block[at + 3]]);
        index += 1;
    }
    mix_words(state, &block_words);
}

fn compress_at(state: &mut [u32; 5], data: &[u8], offset: usize) {
    let mut block_words = [0u32; 16];
    let mut index: usize = 0;
    while index < 16 {
        let at = offset + index * 4;
        block_words[index] = u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
        index += 1;
    }
    mix_words(state, &block_words);
}

fn hash_into(data: &[u8], output: &mut [u8; 32], output_offset: usize) {
    let mut state = INITIAL_STATE;
    let total = data.len();
    let mut consumed: usize = 0;
    while total - consumed >= 64 {
        compress_at(&mut state, data, consumed);
        consumed += 64;
    }
    let remaining = total - consumed;
    let mut block = [0u8; 64];
    let mut index: usize = 0;
    while index < remaining {
        block[index] = data[consumed + index];
        index += 1;
    }
    block[remaining] = 0x80;
    if remaining >= 56 {
        compress(&mut state, &block);
        block = [0u8; 64];
    }
    let bit_length = (total as u64).wrapping_mul(8).to_le_bytes();
    let mut byte: usize = 0;
    while byte < 8 {
        block[56 + byte] = bit_length[byte];
        byte += 1;
    }
    compress(&mut state, &block);

    let mut word_index: usize = 0;
    while word_index < 5 {
        let word = state[word_index].to_le_bytes();
        let at = output_offset + word_index * 4;
        output[at] = word[0];
        output[at + 1] = word[1];
        output[at + 2] = word[2];
        output[at + 3] = word[3];
        word_index += 1;
    }
}

pub fn ripemd160_precompile_output(data: &[u8]) -> [u8; 32] {
    let mut output = [0u8; 32];
    hash_into(data, &mut output, 12);
    output
}

pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    let mut padded = [0u8; 32];
    hash_into(data, &mut padded, 0);
    let mut digest = [0u8; 20];
    let mut index: usize = 0;
    while index < 20 {
        digest[index] = padded[index];
        index += 1;
    }
    digest
}
