use crate::{absorb_byte, keccak_f1600, load_lane, DOMAIN_BYTE, FINAL_BIT, FINAL_LANE, RATE, RATE_LANES};

fn absorb_block(state: &mut [u64; 25], data: &[u8], at: usize) {
    let mut lane = 0;
    while lane < RATE_LANES {
        state[lane] ^= load_lane(data, at + lane * 8);
        lane += 1;
    }
    keccak_f1600(state);
}

pub(crate) fn absorb_blocks(state: &mut [u64; 25], data: &[u8], start: usize) -> usize {
    let length = data.len();
    let mut at = start;
    while length - at >= RATE {
        absorb_block(state, data, at);
        at += RATE;
    }
    at
}

pub(crate) fn absorb_remainder(state: &mut [u64; 25], data: &[u8], start: usize) -> usize {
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

pub(crate) fn finish(state: &mut [u64; 25], position: usize) -> [u8; 32] {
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

pub fn keccak256_padded(blocks: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    absorb_blocks(&mut state, blocks, 0);
    squeeze(&state)
}

pub fn keccak256_words<const N: usize>(words: &[u64; N], tail: u64) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut index = 0;
    while index < N && index < FINAL_LANE {
        state[index] = words[index];
        index += 1;
    }
    state[index] ^= tail;
    state[FINAL_LANE] ^= FINAL_BIT;
    keccak_f1600(&mut state);
    squeeze(&state)
}
