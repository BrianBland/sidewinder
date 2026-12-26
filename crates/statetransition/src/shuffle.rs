use beacon::hash::hash_bytes;

use crate::math;

fn pivot_of(seed: &[u8; 32], round: u8, count: u64) -> u64 {
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(seed);
    input[32] = round;
    let digest = hash_bytes(input.as_slice());
    let mut word = [0u8; 8];
    word.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(word) % count
}

fn source_of(seed: &[u8; 32], round: u8, bucket: u64) -> [u8; 32] {
    let mut block = source_block(seed);
    block[32] = round;
    block[33..37].copy_from_slice(&(bucket as u32).to_le_bytes());
    let mut state = sha256::INITIAL_STATE;
    sha256::compress(&mut state, &block);
    sha256::state_to_bytes(&state)
}

pub fn shuffled_index(index: u64, count: u64, seed: &[u8; 32], rounds: u8) -> Option<u64> {
    if index >= count {
        return None;
    }
    let mut at = index;
    let mut round: u8 = 0;
    while round < rounds {
        let pivot = pivot_of(seed, round, count);
        let flip = math::flipped(pivot, at, count);
        let position = math::larger(at, flip);
        let source = source_of(seed, round, position / 256);
        let byte = source[((position % 256) / 8) as usize];
        if (byte >> (position % 8)) & 1 == 1 {
            at = flip;
        }
        round += 1;
    }
    Some(at)
}

pub struct Pivots {
    pub count: u64,
    pub seed: [u8; 32],
    pub pivots: Vec<u64>,
}

pub fn pivots(count: u64, seed: &[u8; 32], rounds: u8) -> Pivots {
    let mut held: Vec<u64> = Vec::with_capacity(rounds as usize);
    let mut round: u8 = 0;
    while round < rounds && count > 0 {
        held.push(pivot_of(seed, round, count));
        round += 1;
    }
    Pivots { count: count, seed: *seed, pivots: held }
}

pub fn shuffled_index_with(index: u64, held: &Pivots) -> Option<u64> {
    let count = held.count;
    if index >= count {
        return None;
    }
    let mut at = index;
    let mut round: usize = 0;
    while round < held.pivots.len() {
        let pivot = held.pivots[round];
        let flip = math::flipped(pivot, at, count);
        let position = math::larger(at, flip);
        let source = source_of(&held.seed, round as u8, position / 256);
        let byte = source[((position % 256) / 8) as usize];
        if (byte >> (position % 8)) & 1 == 1 {
            at = flip;
        }
        round += 1;
    }
    Some(at)
}

fn source_block(seed: &[u8; 32]) -> [u8; 64] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(seed);
    block[37] = 0x80;
    block[62] = 1;
    block[63] = 40;
    block
}

fn fill_table(table: &mut [u8], block: &mut [u8; 64], round: u8) {
    block[32] = round;
    let mut bucket: u32 = 0;
    for digest in table.chunks_exact_mut(32) {
        block[33..37].copy_from_slice(&bucket.to_le_bytes());
        let mut state = sha256::INITIAL_STATE;
        sha256::compress(&mut state, block);
        digest.copy_from_slice(&sha256::state_to_bytes(&state));
        bucket = bucket.wrapping_add(1);
    }
}

fn bit_tables(count: usize, seed: &[u8; 32], rounds: usize, threads: usize) -> Vec<u8> {
    let each = count.div_ceil(256) * 32;
    let mut tables = vec![0u8; each * rounds + 4];
    let lanes = if threads < 1 { 1 } else if threads > rounds { rounds } else { threads };
    let per_lane = rounds.div_ceil(lanes);
    let filled = each * rounds;
    if lanes < 2 || count < 4096 {
        let mut block = source_block(seed);
        for (round, table) in tables[..filled].chunks_exact_mut(each).enumerate() {
            fill_table(table, &mut block, round as u8);
        }
        return tables;
    }
    std::thread::scope(|scope| {
        let mut running = Vec::with_capacity(lanes);
        for (lane, part) in tables[..filled].chunks_mut(each * per_lane).enumerate() {
            running.push(scope.spawn(move || {
                let mut block = source_block(seed);
                for (at, table) in part.chunks_exact_mut(each).enumerate() {
                    fill_table(table, &mut block, (lane * per_lane + at) as u8);
                }
            }));
        }
        for lane in running {
            lane.join().expect("a thread that hashes for the shuffle has stopped");
        }
    });
    tables
}

fn window(table: &[u8], position: usize) -> u32 {
    let at = position >> 3;
    let word = (table[at] as u32) | ((table[at + 1] as u32) << 8) | ((table[at + 2] as u32) << 16);
    word >> (position & 7)
}

fn swap_run(low: &mut [u32], high: &mut [u32], table: &[u8], first: usize) {
    let (low_whole, low_rest) = low.as_chunks_mut::<16>();
    let (high_rest, high_whole) = high.as_rchunks_mut::<16>();
    let rest = high_rest.len();
    let mut start = rest + high_whole.len() * 16;
    for (a, b) in low_whole.iter_mut().zip(high_whole.iter_mut().rev()) {
        start -= 16;
        let bits = window(table, first + start);
        let mut lane: usize = 0;
        while lane < 16 {
            let mask = 0u32.wrapping_sub((bits >> lane) & 1);
            let x = a[15 - lane];
            let y = b[lane];
            let both = (x ^ y) & mask;
            a[15 - lane] = x ^ both;
            b[lane] = y ^ both;
            lane += 1;
        }
    }
    let mut at: usize = 0;
    while at < rest {
        let position = first + at;
        if (table[position >> 3] >> (position & 7)) & 1 == 1 {
            std::mem::swap(&mut low_rest[rest - 1 - at], &mut high_rest[at]);
        }
        at += 1;
    }
}

pub fn shuffle_list(list: &mut [u32], seed: &[u8; 32], rounds: u8, threads: usize) {
    let count = list.len();
    if count < 2 {
        return;
    }
    let each = count.div_ceil(256) * 32;
    let tables = bit_tables(count, seed, rounds as usize, threads);
    let mut round = rounds as usize;
    while round > 0 {
        round -= 1;
        let table = &tables[round * each..(round + 1) * each + 4];
        let pivot = pivot_of(seed, round as u8, count as u64) as usize;
        let pairs = (pivot + 1) / 2;
        {
            let (low, rest) = list.split_at_mut(pairs);
            let first = pivot + 1 - pairs;
            let high = &mut rest[first - pairs..first];
            swap_run(low, high, table, first);
        }
        let pairs = (count - pivot - 1) / 2;
        {
            let (_, upper) = list.split_at_mut(pivot + 1);
            let (low, rest) = upper.split_at_mut(pairs);
            let first = count - pairs;
            let skipped = rest.len() - pairs;
            swap_run(low, &mut rest[skipped..], table, first);
        }
    }
}
