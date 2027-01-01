use beacon::hash::hash_bytes;

use crate::math;

fn pivot_of(seed: &[u8; 32], round: u8, count: u64) -> u64 {
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(seed);
    input[32] = round;
    let digest = hash_bytes(input.as_slice());
    let mut word = [0u8; 8];
    word.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(word).checked_rem(count).unwrap_or(0)
}

fn source_of(seed: &[u8; 32], round: u8, bucket: u64) -> [u8; 32] {
    let mut block = source_block(seed);
    block[32] = round;
    block[33..37].copy_from_slice(&(bucket as u32).to_le_bytes());
    let mut state = sha256::INITIAL_STATE;
    sha256::compress(&mut state, &block);
    sha256::state_to_bytes(&state)
}

pub struct Pivots {
    pub count: u64,
    pub seed: [u8; 32],
    pub pivots: Vec<u64>,
}

pub fn pivots(count: u64, seed: &[u8; 32], rounds: u8) -> Pivots {
    Pivots { count: count, seed: *seed, pivots: (0..rounds).map(|round| pivot_of(seed, round, count)).collect() }
}

pub fn shuffled_index_with(index: u64, held: &Pivots) -> Option<u64> {
    let count = held.count;
    if index >= count {
        return None;
    }
    let mut at = index;
    for (round, pivot) in held.pivots.iter().enumerate() {
        let flip = math::flipped(*pivot, at, count);
        let position = math::larger(at, flip);
        let source = source_of(&held.seed, round as u8, position / 256);
        let byte = source[((position % 256) / 8) as usize];
        if (byte >> (position % 8)) & 1 == 1 {
            at = flip;
        }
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
    let (digests, _) = table.as_chunks_mut::<32>();
    for digest in digests.iter_mut() {
        block[33..37].copy_from_slice(&bucket.to_le_bytes());
        let mut state = sha256::INITIAL_STATE;
        sha256::compress(&mut state, block);
        *digest = sha256::state_to_bytes(&state);
        bucket = bucket.wrapping_add(1);
    }
}

fn table_bytes(count: usize) -> usize {
    count.div_ceil(256).saturating_mul(32).max(32)
}

struct Lane<'a> {
    seed: &'a [u8; 32],
    each: usize,
    first: usize,
    part: &'a mut [u8],
}

fn fill_lane(lane: Lane) {
    if lane.each == 0 {
        return;
    }
    let mut block = source_block(lane.seed);
    for (at, table) in lane.part.chunks_exact_mut(lane.each).enumerate() {
        fill_table(table, &mut block, lane.first.wrapping_add(at) as u8);
    }
}

fn bit_tables(count: usize, seed: &[u8; 32], rounds: usize, threads: usize) -> Option<Vec<u8>> {
    let each = table_bytes(count);
    let filled = each.checked_mul(rounds)?;
    let mut tables = vec![0u8; filled.checked_add(4)?];
    let lanes = threads.min(rounds).max(1);
    let per_lane = rounds.div_ceil(lanes).max(1);
    let whole = tables.get_mut(..filled)?;
    if lanes < 2 || count < 4096 {
        fill_lane(Lane { seed: seed, each: each, first: 0, part: whole });
        return Some(tables);
    }
    let stride = each.saturating_mul(per_lane);
    if stride == 0 {
        return None;
    }
    let mut asked: Vec<Lane> = Vec::with_capacity(lanes);
    for (lane, part) in whole.chunks_mut(stride).enumerate() {
        asked.push(Lane { seed: seed, each: each, first: lane.wrapping_mul(per_lane), part: part });
    }
    if spread::each(asked, &fill_lane).iter().all(Option::is_some) { Some(tables) } else { None }
}

fn window(table: &[u8], position: usize) -> u32 {
    let at = position >> 3;
    match table.get(at..at.wrapping_add(3)) {
        Some([low, middle, high]) => ((*low as u32) | ((*middle as u32) << 8) | ((*high as u32) << 16)) >> (position & 7),
        _ => 0,
    }
}

fn swap_run(low: &mut [u32], high: &mut [u32], table: &[u8], first: usize) {
    let (low_whole, low_rest) = low.as_chunks_mut::<16>();
    let (high_rest, high_whole) = high.as_rchunks_mut::<16>();
    let rest = high_rest.len();
    let mut start = rest.wrapping_add(high_whole.len().wrapping_mul(16));
    for (a, b) in low_whole.iter_mut().zip(high_whole.iter_mut().rev()) {
        start = start.wrapping_sub(16);
        let bits = window(table, first.wrapping_add(start));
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
    for (at, (x, y)) in low_rest.iter_mut().rev().zip(high_rest.iter_mut()).enumerate() {
        let position = first.wrapping_add(at);
        if let Some(byte) = table.get(position >> 3) {
            if (*byte >> (position & 7)) & 1 == 1 {
                std::mem::swap(x, y);
            }
        }
    }
}

pub fn shuffle_list(list: &mut [u32], seed: &[u8; 32], rounds: u8, threads: usize) -> Option<()> {
    let count = list.len();
    if count < 2 {
        return Some(());
    }
    let each = table_bytes(count);
    let tables = bit_tables(count, seed, rounds as usize, threads)?;
    for round in (0..rounds).rev() {
        let from = (round as usize).saturating_mul(each);
        let table = tables.get(from..from.saturating_add(each).saturating_add(4))?;
        swap_around(list, table, pivot_of(seed, round, count as u64) as usize)?;
    }
    Some(())
}

fn swap_around(list: &mut [u32], table: &[u8], pivot: usize) -> Option<()> {
    let count = list.len();
    let next = pivot.saturating_add(1);
    let pairs = next / 2;
    let first = next.saturating_sub(pairs);
    let (low, rest) = list.split_at_mut_checked(pairs)?;
    swap_run(low, rest.get_mut(first.saturating_sub(pairs)..first)?, table, first);
    let pairs = count.saturating_sub(next) / 2;
    let first = count.saturating_sub(pairs);
    let (_, upper) = list.split_at_mut_checked(next)?;
    let (low, rest) = upper.split_at_mut_checked(pairs)?;
    let skipped = rest.len().saturating_sub(pairs);
    swap_run(low, rest.get_mut(skipped..)?, table, first);
    Some(())
}
