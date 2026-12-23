use crate::{bitslice, BATCH_BYTES, KEY_BYTES, MAX_ROUND_KEYS};

const PLANES_PER_ROUND_KEY: usize = 8;

pub(crate) struct Schedule {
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

pub(crate) fn encrypt_batch(schedule: &Schedule, bytes: &mut [u8; BATCH_BYTES]) {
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

pub(crate) fn encrypt_one(schedule: &Schedule, block: &mut [u8; 16]) {
    let mut batch = [0u8; BATCH_BYTES];
    for index in 0..16 {
        batch[index] = block[index];
    }
    encrypt_batch(schedule, &mut batch);
    for index in 0..16 {
        block[index] = batch[index];
    }
}

pub(crate) fn substitute_word(word: [u8; 4]) -> [u8; 4] {
    let mut batch = [0u8; BATCH_BYTES];
    for index in 0..4 {
        batch[index] = word[index];
    }
    let mut q = pack(&batch);
    bitslice::sub_bytes(&mut q);
    unpack(&q, &mut batch);
    [batch[0], batch[1], batch[2], batch[3]]
}

pub(crate) fn schedule_of(expanded: &[u8; KEY_BYTES], rounds: usize) -> Schedule {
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

pub(crate) fn stream(_schedule: &Schedule, _counter: &mut [u8; 16], _data: &mut [u8]) -> usize {
    0
}
