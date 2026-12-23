#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "aes", target_feature = "sse4.1")))]
mod bitslice;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "aes", target_feature = "sse4.1"))]
mod native;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "aes", target_feature = "sse4.1")))]
mod plain;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "aes", target_feature = "sse4.1"))]
use crate::native::{encrypt_batch, encrypt_one, schedule_of, stream, substitute_word, Schedule};
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "aes", target_feature = "sse4.1")))]
use crate::plain::{encrypt_batch, encrypt_one, schedule_of, stream, substitute_word, Schedule};

const MAX_ROUND_KEYS: usize = 15;
const KEY_BYTES: usize = 16 * MAX_ROUND_KEYS;
const BATCH_BYTES: usize = 64;

fn expand(key: &[u8; 32], key_words: usize, rounds: usize) -> Schedule {
    let mut expanded = [0u8; KEY_BYTES];
    for index in 0..4 * key_words {
        expanded[index] = key[index];
    }
    let total_words = 4 * (rounds + 1);
    let mut round_constant: u8 = 1;
    let mut word = key_words;
    while word < total_words {
        let at = 4 * word;
        let mut mixed = [expanded[at - 4], expanded[at - 3], expanded[at - 2], expanded[at - 1]];
        if word % key_words == 0 {
            mixed = substitute_word([mixed[1], mixed[2], mixed[3], mixed[0]]);
            mixed[0] ^= round_constant;
            round_constant = ((round_constant & 0x7f) << 1) ^ ((round_constant >> 7) * 0x1b);
        } else if key_words == 8 && word % key_words == 4 {
            mixed = substitute_word(mixed);
        }
        let back = 4 * (word - key_words);
        for index in 0..4 {
            expanded[at + index] = expanded[back + index] ^ mixed[index];
        }
        word += 1;
    }
    schedule_of(&expanded, rounds)
}

fn expand_128(key: &[u8; 16]) -> Schedule {
    let mut padded = [0u8; 32];
    for index in 0..16 {
        padded[index] = key[index];
    }
    expand(&padded, 4, 10)
}

fn expand_256(key: &[u8; 32]) -> Schedule {
    expand(key, 8, 14)
}

struct Counter {
    schedule: Schedule,
    counter: [u8; 16],
    keystream: [u8; BATCH_BYTES],
    used: usize,
}

fn new_counter(schedule: Schedule, iv: &[u8; 16]) -> Counter {
    Counter { schedule: schedule, counter: *iv, keystream: [0u8; BATCH_BYTES], used: BATCH_BYTES }
}

fn increment_big_endian(counter: &mut [u8; 16]) {
    let mut index = 16;
    while index > 0 {
        index -= 1;
        counter[index] = counter[index].wrapping_add(1);
        if counter[index] != 0 {
            return;
        }
    }
}

fn refill(state: &mut Counter) {
    for block in 0..4 {
        for index in 0..16 {
            state.keystream[16 * block + index] = state.counter[index];
        }
        increment_big_endian(&mut state.counter);
    }
    encrypt_batch(&state.schedule, &mut state.keystream);
    state.used = 0;
}

fn apply(state: &mut Counter, data: &mut [u8]) {
    let length = data.len();
    let mut index = 0;
    while index < length {
        if state.used == BATCH_BYTES {
            index += stream(&state.schedule, &mut state.counter, &mut data[index..]);
            if index == length {
                return;
            }
            refill(state);
        }
        let mut take = BATCH_BYTES - state.used;
        if take > length - index {
            take = length - index;
        }
        for offset in 0..take {
            data[index + offset] ^= state.keystream[state.used + offset];
        }
        state.used += take;
        index += take;
    }
}

pub struct Aes128 {
    schedule: Schedule,
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Aes128 {
        Aes128 { schedule: expand_128(key) }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        encrypt_one(&self.schedule, block);
    }

    pub fn encrypt_four_blocks(&self, blocks: &mut [u8; 64]) {
        encrypt_batch(&self.schedule, blocks);
    }
}

pub struct Aes256 {
    schedule: Schedule,
}

impl Aes256 {
    pub fn new(key: &[u8; 32]) -> Aes256 {
        Aes256 { schedule: expand_256(key) }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        encrypt_one(&self.schedule, block);
    }

    pub fn encrypt_four_blocks(&self, blocks: &mut [u8; 64]) {
        encrypt_batch(&self.schedule, blocks);
    }
}

pub struct Aes128Ctr {
    state: Counter,
}

impl Aes128Ctr {
    pub fn new(key: &[u8; 16], iv: &[u8; 16]) -> Aes128Ctr {
        Aes128Ctr { state: new_counter(expand_128(key), iv) }
    }

    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        apply(&mut self.state, data);
    }
}

pub struct Aes256Ctr {
    state: Counter,
}

impl Aes256Ctr {
    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Aes256Ctr {
        Aes256Ctr { state: new_counter(expand_256(key), iv) }
    }

    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        apply(&mut self.state, data);
    }
}
