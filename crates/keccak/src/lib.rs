mod many;
mod permutation;
mod plain;
#[cfg(not(feature = "rattle"))]
mod single;
#[cfg(not(feature = "rattle"))]
mod wide;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f"))]
mod wide_rounds;
#[cfg(feature = "rattle")]
mod narrow;
#[cfg(not(feature = "rattle"))]
use crate::wide as group;
#[cfg(feature = "rattle")]
use crate::narrow as group;
#[cfg(feature = "rattle")]
use crate::plain as single;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use crate::many::{keccak256_many, keccak256_many_padded, pad};
#[cfg(feature = "rattle")]
pub use crate::permutation::keccak_f1600;
#[cfg(not(feature = "rattle"))]
pub use crate::single::keccak_f1600;

use crate::plain::{absorb_blocks, absorb_remainder, finish};

pub const RATE: usize = 136;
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

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    if let Some(pair) = whole::<64>(data) {
        return keccak256_64(pair);
    }
    if let Some(word) = whole::<32>(data) {
        return keccak256_32(word);
    }
    single::keccak256(data)
}

fn whole<const N: usize>(data: &[u8]) -> Option<&[u8; N]> {
    if data.len() == N { data.first_chunk::<N>() } else { None }
}

pub fn keccak256_20(data: &[u8; 20]) -> [u8; 32] {
    let bytes = data.as_slice();
    let last = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    single::keccak256_words(&[load_lane(bytes, 0), load_lane(bytes, 8)], (last as u64) | ((DOMAIN_BYTE as u64) << 32))
}

pub fn keccak256_32(data: &[u8; 32]) -> [u8; 32] {
    let bytes = data.as_slice();
    single::keccak256_words(&[load_lane(bytes, 0), load_lane(bytes, 8), load_lane(bytes, 16), load_lane(bytes, 24)], DOMAIN_BYTE as u64)
}

pub fn keccak256_64(data: &[u8; 64]) -> [u8; 32] {
    let bytes = data.as_slice();
    let words = [
        load_lane(bytes, 0),
        load_lane(bytes, 8),
        load_lane(bytes, 16),
        load_lane(bytes, 24),
        load_lane(bytes, 32),
        load_lane(bytes, 40),
        load_lane(bytes, 48),
        load_lane(bytes, 56),
    ];
    single::keccak256_words(&words, DOMAIN_BYTE as u64)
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
