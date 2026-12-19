mod many;
mod permutation;
#[cfg(not(feature = "rattle"))]
mod wide;
#[cfg(feature = "rattle")]
mod narrow;
#[cfg(not(feature = "rattle"))]
use crate::wide as group;
#[cfg(feature = "rattle")]
use crate::narrow as group;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use crate::many::keccak256_many;
pub use crate::permutation::keccak_f1600;

const RATE: usize = 136;
const RATE_LANES: usize = 17;
const FINAL_LANE: usize = 16;
const FINAL_BIT: u64 = 0x8000000000000000;
const DOMAIN_BYTE: u8 = 0x01;

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f"))]
pub(crate) const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

fn load_lane(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        data[at],
        data[at + 1],
        data[at + 2],
        data[at + 3],
        data[at + 4],
        data[at + 5],
        data[at + 6],
        data[at + 7],
    ])
}

fn absorb_byte(state: &mut [u64; 25], position: usize, byte: u8) {
    let shift = ((position & 7) as u64) * 8;
    state[position >> 3] ^= (byte as u64) << shift;
}

fn absorb_block(state: &mut [u64; 25], data: &[u8], at: usize) {
    let mut lane = 0;
    while lane < RATE_LANES {
        state[lane] ^= load_lane(data, at + lane * 8);
        lane += 1;
    }
    keccak_f1600(state);
}

fn absorb_blocks(state: &mut [u64; 25], data: &[u8], start: usize) -> usize {
    let length = data.len();
    let mut at = start;
    while length - at >= RATE {
        absorb_block(state, data, at);
        at += RATE;
    }
    at
}

fn absorb_remainder(state: &mut [u64; 25], data: &[u8], start: usize) -> usize {
    let length = data.len();
    let mut at = start;
    let mut lane = 0;
    while length - at >= 8 {
        state[lane] ^= load_lane(data, at);
        lane += 1;
        at += 8;
    }
    let mut position = lane * 8;
    while at < length {
        absorb_byte(state, position, data[at]);
        position += 1;
        at += 1;
    }
    position
}

fn finish(state: &mut [u64; 25], position: usize) -> [u8; 32] {
    absorb_byte(state, position, DOMAIN_BYTE);
    state[FINAL_LANE] ^= FINAL_BIT;
    keccak_f1600(state);
    squeeze(state)
}

fn squeeze(state: &[u64; 25]) -> [u8; 32] {
    let mut digest = [0u8; 32];
    let mut lane = 0;
    while lane < 4 {
        let bytes = state[lane].to_le_bytes();
        let mut index = 0;
        while index < 8 {
            digest[lane * 8 + index] = bytes[index];
            index += 1;
        }
        lane += 1;
    }
    digest
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let at = absorb_blocks(&mut state, data, 0);
    let position = absorb_remainder(&mut state, data, at);
    finish(&mut state, position)
}

pub fn keccak256_20(data: &[u8; 20]) -> [u8; 32] {
    let bytes = data.as_slice();
    let mut state = [0u64; 25];
    state[0] = load_lane(bytes, 0);
    state[1] = load_lane(bytes, 8);
    state[2] = (bytes[16] as u64)
        | ((bytes[17] as u64) << 8)
        | ((bytes[18] as u64) << 16)
        | ((bytes[19] as u64) << 24)
        | ((DOMAIN_BYTE as u64) << 32);
    state[FINAL_LANE] = FINAL_BIT;
    keccak_f1600(&mut state);
    squeeze(&state)
}

pub fn keccak256_32(data: &[u8; 32]) -> [u8; 32] {
    let bytes = data.as_slice();
    let mut state = [0u64; 25];
    state[0] = load_lane(bytes, 0);
    state[1] = load_lane(bytes, 8);
    state[2] = load_lane(bytes, 16);
    state[3] = load_lane(bytes, 24);
    state[4] = DOMAIN_BYTE as u64;
    state[FINAL_LANE] = FINAL_BIT;
    keccak_f1600(&mut state);
    squeeze(&state)
}

pub fn keccak256_64(data: &[u8; 64]) -> [u8; 32] {
    let bytes = data.as_slice();
    let mut state = [0u64; 25];
    state[0] = load_lane(bytes, 0);
    state[1] = load_lane(bytes, 8);
    state[2] = load_lane(bytes, 16);
    state[3] = load_lane(bytes, 24);
    state[4] = load_lane(bytes, 32);
    state[5] = load_lane(bytes, 40);
    state[6] = load_lane(bytes, 48);
    state[7] = load_lane(bytes, 56);
    state[8] = DOMAIN_BYTE as u64;
    state[FINAL_LANE] = FINAL_BIT;
    keccak_f1600(&mut state);
    squeeze(&state)
}

pub fn keccak256_batch(inputs: &[&[u8]], out: &mut [[u8; 32]]) {
    keccak256_many(inputs, out);
}

pub struct Keccak256 {
    state: [u64; 25],
    position: usize,
}

impl Keccak256 {
    pub fn new() -> Keccak256 {
        Keccak256 { state: [0u64; 25], position: 0 }
    }

    pub fn update(&mut self, data: &[u8]) {
        let length = data.len();
        let mut state = self.state;
        let mut position = self.position;
        let mut at = 0;
        if position != 0 {
            while at < length && position < RATE {
                absorb_byte(&mut state, position, data[at]);
                position += 1;
                at += 1;
            }
            if position == RATE {
                keccak_f1600(&mut state);
                position = 0;
            }
        }
        if position == 0 {
            at = absorb_blocks(&mut state, data, at);
            position = absorb_remainder(&mut state, data, at);
        }
        self.state = state;
        self.position = position;
    }

    pub fn finalize(self) -> [u8; 32] {
        let mut state = self.state;
        finish(&mut state, self.position)
    }
}
