mod bitslice;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

const PLANES_PER_ROUND_KEY: usize = 8;
const MAX_ROUND_KEYS: usize = 15;
const BATCH_BYTES: usize = 64;

struct Schedule {
    planes: [u64; PLANES_PER_ROUND_KEY * MAX_ROUND_KEYS],
    rounds: usize,
}

fn swap_bits(q: &mut [u64; 8], low: usize, high: usize, mask: u64, shift: u32) {
    let a = q[low];
    let b = q[high];
    q[low] = (a & mask) | ((b & mask) << shift);
    q[high] = ((a >> shift) & mask) | (b & !mask);
}

fn transpose(q: &mut [u64; 8]) {
    swap_bits(q, 0, 1, 0x5555555555555555, 1);
    swap_bits(q, 2, 3, 0x5555555555555555, 1);
    swap_bits(q, 4, 5, 0x5555555555555555, 1);
    swap_bits(q, 6, 7, 0x5555555555555555, 1);
    swap_bits(q, 0, 2, 0x3333333333333333, 2);
    swap_bits(q, 1, 3, 0x3333333333333333, 2);
    swap_bits(q, 4, 6, 0x3333333333333333, 2);
    swap_bits(q, 5, 7, 0x3333333333333333, 2);
    swap_bits(q, 0, 4, 0x0f0f0f0f0f0f0f0f, 4);
    swap_bits(q, 1, 5, 0x0f0f0f0f0f0f0f0f, 4);
    swap_bits(q, 2, 6, 0x0f0f0f0f0f0f0f0f, 4);
    swap_bits(q, 3, 7, 0x0f0f0f0f0f0f0f0f, 4);
}

fn pack(bytes: &[u8; BATCH_BYTES]) -> [u64; 8] {
    let mut q = [0u64; 8];
    for word in 0..8 {
        let at = 8 * word;
        q[word] = u64::from_le_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        ]);
    }
    transpose(&mut q);
    q
}

fn unpack(planes: &[u64; 8], bytes: &mut [u8; BATCH_BYTES]) {
    let mut q = *planes;
    transpose(&mut q);
    for word in 0..8 {
        let encoded = q[word].to_le_bytes();
        for index in 0..8 {
            bytes[8 * word + index] = encoded[index];
        }
    }
}

fn rotate_rows_once(x: u64) -> u64 {
    ((x >> 8) & 0x00ffffff00ffffff) | ((x << 24) & 0xff000000ff000000)
}

fn rotate_rows_twice(x: u64) -> u64 {
    ((x >> 16) & 0x0000ffff0000ffff) | ((x << 16) & 0xffff0000ffff0000)
}

fn shift_rows(q: &mut [u64; 8]) {
    for plane in 0..8 {
        q[plane] = bitslice::shift_rows_plane(q[plane]);
    }
}

fn mix_columns(q: &mut [u64; 8]) {
    let r0 = rotate_rows_once(q[0]);
    let r1 = rotate_rows_once(q[1]);
    let r2 = rotate_rows_once(q[2]);
    let r3 = rotate_rows_once(q[3]);
    let r4 = rotate_rows_once(q[4]);
    let r5 = rotate_rows_once(q[5]);
    let r6 = rotate_rows_once(q[6]);
    let r7 = rotate_rows_once(q[7]);
    let t0 = q[0] ^ r0;
    let t1 = q[1] ^ r1;
    let t2 = q[2] ^ r2;
    let t3 = q[3] ^ r3;
    let t4 = q[4] ^ r4;
    let t5 = q[5] ^ r5;
    let t6 = q[6] ^ r6;
    let t7 = q[7] ^ r7;
    q[0] = t7 ^ r0 ^ rotate_rows_twice(t0);
    q[1] = t0 ^ t7 ^ r1 ^ rotate_rows_twice(t1);
    q[2] = t1 ^ r2 ^ rotate_rows_twice(t2);
    q[3] = t2 ^ t7 ^ r3 ^ rotate_rows_twice(t3);
    q[4] = t3 ^ t7 ^ r4 ^ rotate_rows_twice(t4);
    q[5] = t4 ^ r5 ^ rotate_rows_twice(t5);
    q[6] = t5 ^ r6 ^ rotate_rows_twice(t6);
    q[7] = t6 ^ r7 ^ rotate_rows_twice(t7);
}

fn add_round_key(q: &mut [u64; 8], schedule: &Schedule, round: usize) {
    for plane in 0..8 {
        q[plane] ^= schedule.planes[PLANES_PER_ROUND_KEY * round + plane];
    }
}

fn encrypt_batch(schedule: &Schedule, bytes: &mut [u8; BATCH_BYTES]) {
    let mut q = pack(bytes);
    add_round_key(&mut q, schedule, 0);
    let mut round = 1;
    while round < schedule.rounds {
        bitslice::sub_bytes(&mut q);
        shift_rows(&mut q);
        mix_columns(&mut q);
        add_round_key(&mut q, schedule, round);
        round += 1;
    }
    bitslice::sub_bytes(&mut q);
    shift_rows(&mut q);
    add_round_key(&mut q, schedule, schedule.rounds);
    unpack(&q, bytes);
}

fn encrypt_one(schedule: &Schedule, block: &mut [u8; 16]) {
    let mut batch = [0u8; BATCH_BYTES];
    for index in 0..16 {
        batch[index] = block[index];
    }
    encrypt_batch(schedule, &mut batch);
    for index in 0..16 {
        block[index] = batch[index];
    }
}

fn substitute_word(word: [u8; 4]) -> [u8; 4] {
    let mut batch = [0u8; BATCH_BYTES];
    for index in 0..4 {
        batch[index] = word[index];
    }
    let mut q = pack(&batch);
    bitslice::sub_bytes(&mut q);
    unpack(&q, &mut batch);
    [batch[0], batch[1], batch[2], batch[3]]
}

fn expand(key: &[u8; 32], key_words: usize, rounds: usize) -> Schedule {
    let mut expanded = [0u8; 16 * MAX_ROUND_KEYS];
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
    let mut schedule = Schedule { planes: [0u64; PLANES_PER_ROUND_KEY * MAX_ROUND_KEYS], rounds: rounds };
    for round in 0..rounds + 1 {
        let mut batch = [0u8; BATCH_BYTES];
        for index in 0..BATCH_BYTES {
            batch[index] = expanded[16 * round + (index & 15)];
        }
        let q = pack(&batch);
        for plane in 0..8 {
            schedule.planes[PLANES_PER_ROUND_KEY * round + plane] = q[plane];
        }
    }
    schedule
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
