#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub const BLOCK_BYTES: usize = 64;
pub const DIGEST_BYTES: usize = 32;

pub const INITIAL_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const ROUND_CONSTANTS: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn mix_words(state: &mut [u32; 8], block_words: &[u32; 16]) {
    let mut schedule = [0u32; 64];
    let mut index: usize = 0;
    while index < 16 {
        schedule[index] = block_words[index];
        index += 1;
    }
    while index < 64 {
        let early = schedule[index - 15];
        let late = schedule[index - 2];
        let small_sigma_0 = early.rotate_right(7) ^ early.rotate_right(18) ^ (early >> 3);
        let small_sigma_1 = late.rotate_right(17) ^ late.rotate_right(19) ^ (late >> 10);
        schedule[index] = schedule[index - 16]
            .wrapping_add(small_sigma_0)
            .wrapping_add(schedule[index - 7])
            .wrapping_add(small_sigma_1);
        index += 1;
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    let mut round: usize = 0;
    while round < 64 {
        let big_sigma_1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choice = (e & f) ^ (!e & g);
        let first = h
            .wrapping_add(big_sigma_1)
            .wrapping_add(choice)
            .wrapping_add(ROUND_CONSTANTS[round])
            .wrapping_add(schedule[round]);
        let big_sigma_0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let second = big_sigma_0.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(first);
        d = c;
        c = b;
        b = a;
        a = first.wrapping_add(second);
        round += 1;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut block_words = [0u32; 16];
    let mut index: usize = 0;
    while index < 16 {
        let at = index * 4;
        block_words[index] = u32::from_be_bytes([block[at], block[at + 1], block[at + 2], block[at + 3]]);
        index += 1;
    }
    mix_words(state, &block_words);
}

fn compress_at(state: &mut [u32; 8], data: &[u8], offset: usize) {
    let mut block_words = [0u32; 16];
    let mut index: usize = 0;
    while index < 16 {
        let at = offset + index * 4;
        block_words[index] = u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
        index += 1;
    }
    mix_words(state, &block_words);
}

pub fn compress_blocks(state: &mut [u32; 8], data: &[u8]) -> usize {
    let total = data.len();
    let mut position: usize = 0;
    while total - position >= 64 {
        compress_at(state, data, position);
        position += 64;
    }
    position
}

pub fn state_to_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut digest = [0u8; 32];
    let mut index: usize = 0;
    while index < 8 {
        let word = state[index].to_be_bytes();
        let at = index * 4;
        digest[at] = word[0];
        digest[at + 1] = word[1];
        digest[at + 2] = word[2];
        digest[at + 3] = word[3];
        index += 1;
    }
    digest
}

pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffered: usize,
    total_bytes: u64,
}

impl Sha256 {
    pub fn new() -> Sha256 {
        Sha256 {
            state: INITIAL_STATE,
            buffer: [0u8; 64],
            buffered: 0,
            total_bytes: 0,
        }
    }

    pub fn from_midstate(state: [u32; 8], blocks_absorbed: u64) -> Sha256 {
        Sha256 {
            state: state,
            buffer: [0u8; 64],
            buffered: 0,
            total_bytes: blocks_absorbed.wrapping_mul(64),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        let total = data.len();
        self.total_bytes = self.total_bytes.wrapping_add(total as u64);
        let mut position: usize = 0;
        if self.buffered > 0 {
            while position < total && self.buffered < 64 {
                self.buffer[self.buffered] = data[position];
                self.buffered += 1;
                position += 1;
            }
            if self.buffered < 64 {
                return;
            }
            compress(&mut self.state, &self.buffer);
            self.buffered = 0;
        }
        while total - position >= 64 {
            compress_at(&mut self.state, data, position);
            position += 64;
        }
        while position < total {
            self.buffer[self.buffered] = data[position];
            self.buffered += 1;
            position += 1;
        }
    }

    pub fn finalize(self) -> [u8; 32] {
        let mut state = self.state;
        let mut block = self.buffer;
        let mut index = self.buffered;
        block[index] = 0x80;
        index += 1;
        while index < 64 {
            block[index] = 0;
            index += 1;
        }
        if self.buffered >= 56 {
            compress(&mut state, &block);
            block = [0u8; 64];
        }
        let bit_length = self.total_bytes.wrapping_mul(8).to_be_bytes();
        let mut byte: usize = 0;
        while byte < 8 {
            block[56 + byte] = bit_length[byte];
            byte += 1;
        }
        compress(&mut state, &block);
        state_to_bytes(&state)
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = INITIAL_STATE;
    let total = data.len();
    let consumed = compress_blocks(&mut state, data);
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
    let bit_length = (total as u64).wrapping_mul(8).to_be_bytes();
    let mut byte: usize = 0;
    while byte < 8 {
        block[56 + byte] = bit_length[byte];
        byte += 1;
    }
    compress(&mut state, &block);
    state_to_bytes(&state)
}

pub fn sha256_32(input: &[u8; 32]) -> [u8; 32] {
    let mut block = [0u8; 64];
    let mut index: usize = 0;
    while index < 32 {
        block[index] = input[index];
        index += 1;
    }
    block[32] = 0x80;
    block[62] = 0x01;
    let mut state = INITIAL_STATE;
    compress(&mut state, &block);
    state_to_bytes(&state)
}

pub fn sha256_64(input: &[u8; 64]) -> [u8; 32] {
    let mut state = INITIAL_STATE;
    compress(&mut state, input);
    let mut padding = [0u8; 64];
    padding[0] = 0x80;
    padding[62] = 0x02;
    compress(&mut state, &padding);
    state_to_bytes(&state)
}
