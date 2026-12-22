#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1"))]
#[path = "kernel_sha.rs"]
mod kernel;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1")))]
#[path = "kernel_plain.rs"]
mod kernel;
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

#[inline(always)]
pub fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    kernel::absorb(state, block);
}

pub fn compress_blocks(state: &mut [u32; 8], data: &[u8]) -> usize {
    kernel::absorb(state, data)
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
            let room = 64 - self.buffered;
            let taken = if total < room { total } else { room };
            self.buffer[self.buffered..self.buffered + taken].copy_from_slice(&data[..taken]);
            self.buffered += taken;
            position = taken;
            if self.buffered < 64 {
                return;
            }
            compress(&mut self.state, &self.buffer);
            self.buffered = 0;
        }
        position += compress_blocks(&mut self.state, &data[position..]);
        let left = total - position;
        self.buffer[..left].copy_from_slice(&data[position..]);
        self.buffered = left;
    }

    pub fn finalize(self) -> [u8; 32] {
        kernel::finish(&self.state, &self.buffer[..self.buffered], self.total_bytes.wrapping_mul(8))
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    kernel::finish(&INITIAL_STATE, data, (data.len() as u64).wrapping_mul(8))
}

#[inline]
pub fn sha256_32(input: &[u8; 32]) -> [u8; 32] {
    kernel::finish(&INITIAL_STATE, input, 256)
}

#[inline]
pub fn sha256_64(input: &[u8; 64]) -> [u8; 32] {
    kernel::finish(&INITIAL_STATE, input, 512)
}
