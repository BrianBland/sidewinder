#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub const PRECOMPILE_INPUT_BYTES: usize = 213;
pub const PRECOMPILE_OUTPUT_BYTES: usize = 64;

pub const INITIALIZATION_VECTOR: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const MESSAGE_PERMUTATIONS: [u8; 160] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
    11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
    7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
    9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
    2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
    12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
    13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
    6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
    10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
];

fn mix_quarter(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

pub fn blake2f(rounds: u32, h: &mut [u64; 8], m: &[u64; 16], t: [u64; 2], f: bool) {
    let mut v = [0u64; 16];
    let mut index: usize = 0;
    while index < 8 {
        v[index] = h[index];
        v[index + 8] = INITIALIZATION_VECTOR[index];
        index += 1;
    }
    v[12] = v[12] ^ t[0];
    v[13] = v[13] ^ t[1];
    if f {
        v[14] = !v[14];
    }

    let mut round: u32 = 0;
    while round < rounds {
        let row = ((round % 10) as usize) * 16;
        let mut word = [0u64; 16];
        let mut position: usize = 0;
        while position < 16 {
            word[position] = m[MESSAGE_PERMUTATIONS[row + position] as usize];
            position += 1;
        }
        mix_quarter(&mut v, 0, 4, 8, 12, word[0], word[1]);
        mix_quarter(&mut v, 1, 5, 9, 13, word[2], word[3]);
        mix_quarter(&mut v, 2, 6, 10, 14, word[4], word[5]);
        mix_quarter(&mut v, 3, 7, 11, 15, word[6], word[7]);
        mix_quarter(&mut v, 0, 5, 10, 15, word[8], word[9]);
        mix_quarter(&mut v, 1, 6, 11, 12, word[10], word[11]);
        mix_quarter(&mut v, 2, 7, 8, 13, word[12], word[13]);
        mix_quarter(&mut v, 3, 4, 9, 14, word[14], word[15]);
        round += 1;
    }

    let mut output: usize = 0;
    while output < 8 {
        h[output] = h[output] ^ v[output] ^ v[output + 8];
        output += 1;
    }
}

fn load_little_endian_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

fn load_rounds(input: &[u8]) -> u32 {
    u32::from_be_bytes([input[0], input[1], input[2], input[3]])
}

pub fn gas(input: &[u8]) -> Option<u64> {
    if input.len() != PRECOMPILE_INPUT_BYTES {
        return None;
    }
    Some(load_rounds(input) as u64)
}

pub fn precompile(input: &[u8]) -> Option<[u8; 64]> {
    if input.len() != PRECOMPILE_INPUT_BYTES {
        return None;
    }
    let final_flag = input[212];
    if final_flag > 1 {
        return None;
    }
    let rounds = load_rounds(input);

    let mut h = [0u64; 8];
    let mut index: usize = 0;
    while index < 8 {
        h[index] = load_little_endian_u64(input, 4 + index * 8);
        index += 1;
    }
    let mut m = [0u64; 16];
    index = 0;
    while index < 16 {
        m[index] = load_little_endian_u64(input, 68 + index * 8);
        index += 1;
    }
    let t = [load_little_endian_u64(input, 196), load_little_endian_u64(input, 204)];

    blake2f(rounds, &mut h, &m, t, final_flag == 1);

    let mut output = [0u8; 64];
    index = 0;
    while index < 8 {
        let word = h[index].to_le_bytes();
        let mut byte: usize = 0;
        while byte < 8 {
            output[index * 8 + byte] = word[byte];
            byte += 1;
        }
        index += 1;
    }
    Some(output)
}
