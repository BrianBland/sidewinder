#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f")))]
use crate::narrow::{fill, mix_whole, PAD_BYTES};
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f"))]
use crate::wide::{fill, mix_whole, PAD_BYTES};

pub(crate) const BLOCK_BYTES: usize = 64;

#[inline(always)]
fn quarter_round(a: u32, b: u32, c: u32, d: u32) -> (u32, u32, u32, u32) {
    let a = a.wrapping_add(b);
    let d = (d ^ a).rotate_left(16);
    let c = c.wrapping_add(d);
    let b = (b ^ c).rotate_left(12);
    let a = a.wrapping_add(b);
    let d = (d ^ a).rotate_left(8);
    let c = c.wrapping_add(d);
    let b = (b ^ c).rotate_left(7);
    (a, b, c, d)
}

fn initial_state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for index in 0..8 {
        state[4 + index] = u32::from_le_bytes([
            key[4 * index],
            key[4 * index + 1],
            key[4 * index + 2],
            key[4 * index + 3],
        ]);
    }
    state[12] = counter;
    for index in 0..3 {
        state[13 + index] = u32::from_le_bytes([
            nonce[4 * index],
            nonce[4 * index + 1],
            nonce[4 * index + 2],
            nonce[4 * index + 3],
        ]);
    }
    state
}

fn permuted_sum(initial: &[u32; 16]) -> [u32; 16] {
    let mut x0 = initial[0];
    let mut x1 = initial[1];
    let mut x2 = initial[2];
    let mut x3 = initial[3];
    let mut x4 = initial[4];
    let mut x5 = initial[5];
    let mut x6 = initial[6];
    let mut x7 = initial[7];
    let mut x8 = initial[8];
    let mut x9 = initial[9];
    let mut x10 = initial[10];
    let mut x11 = initial[11];
    let mut x12 = initial[12];
    let mut x13 = initial[13];
    let mut x14 = initial[14];
    let mut x15 = initial[15];
    for _ in 0..10 {
        let q = quarter_round(x0, x4, x8, x12);
        x0 = q.0;
        x4 = q.1;
        x8 = q.2;
        x12 = q.3;
        let q = quarter_round(x1, x5, x9, x13);
        x1 = q.0;
        x5 = q.1;
        x9 = q.2;
        x13 = q.3;
        let q = quarter_round(x2, x6, x10, x14);
        x2 = q.0;
        x6 = q.1;
        x10 = q.2;
        x14 = q.3;
        let q = quarter_round(x3, x7, x11, x15);
        x3 = q.0;
        x7 = q.1;
        x11 = q.2;
        x15 = q.3;
        let q = quarter_round(x0, x5, x10, x15);
        x0 = q.0;
        x5 = q.1;
        x10 = q.2;
        x15 = q.3;
        let q = quarter_round(x1, x6, x11, x12);
        x1 = q.0;
        x6 = q.1;
        x11 = q.2;
        x12 = q.3;
        let q = quarter_round(x2, x7, x8, x13);
        x2 = q.0;
        x7 = q.1;
        x8 = q.2;
        x13 = q.3;
        let q = quarter_round(x3, x4, x9, x14);
        x3 = q.0;
        x4 = q.1;
        x9 = q.2;
        x14 = q.3;
    }
    [
        x0.wrapping_add(initial[0]),
        x1.wrapping_add(initial[1]),
        x2.wrapping_add(initial[2]),
        x3.wrapping_add(initial[3]),
        x4.wrapping_add(initial[4]),
        x5.wrapping_add(initial[5]),
        x6.wrapping_add(initial[6]),
        x7.wrapping_add(initial[7]),
        x8.wrapping_add(initial[8]),
        x9.wrapping_add(initial[9]),
        x10.wrapping_add(initial[10]),
        x11.wrapping_add(initial[11]),
        x12.wrapping_add(initial[12]),
        x13.wrapping_add(initial[13]),
        x14.wrapping_add(initial[14]),
        x15.wrapping_add(initial[15]),
    ]
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u8; BLOCK_BYTES]) {
    fill_block(&mut initial_state(key, counter, nonce), out);
}

pub(crate) fn fill_block(state: &mut [u32; 16], pad: &mut [u8; BLOCK_BYTES]) {
    let words = permuted_sum(state);
    for index in 0..16 {
        let encoded = words[index].to_le_bytes();
        for offset in 0..4 {
            pad[4 * index + offset] = encoded[offset];
        }
    }
    state[12] = state[12].wrapping_add(1);
}

pub(crate) struct Pad {
    state: [u32; 16],
    bytes: [u8; PAD_BYTES],
    used: usize,
}

impl Pad {
    pub(crate) fn new(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> Pad {
        Pad { state: initial_state(key, counter, nonce), bytes: [0u8; PAD_BYTES], used: PAD_BYTES }
    }

    pub(crate) fn one_time_key(&mut self) -> [u8; 32] {
        fill(&mut self.state, &mut self.bytes);
        self.used = BLOCK_BYTES;
        let mut key = [0u8; 32];
        for index in 0..32 {
            key[index] = self.bytes[index];
        }
        key
    }

    pub(crate) fn mix(&mut self, data: &mut [u8]) {
        let length = data.len();
        let mut at = 0;
        while at < length {
            if self.used == PAD_BYTES {
                at += mix_whole(&mut self.state, &mut data[at..]);
                if at == length {
                    return;
                }
                fill(&mut self.state, &mut self.bytes);
                self.used = 0;
            }
            let mut take = PAD_BYTES - self.used;
            if take > length - at {
                take = length - at;
            }
            let pad = &self.bytes[self.used..self.used + take];
            let part = &mut data[at..at + take];
            for offset in 0..take {
                part[offset] ^= pad[offset];
            }
            self.used += take;
            at += take;
        }
    }
}

pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    Pad::new(key, counter, nonce).mix(data);
}
