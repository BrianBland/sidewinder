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
    let lanes = if threads < 1 { 1 } else if threads > rounds { rounds } else { threads };
    let per_lane = match rounds.checked_div(lanes) {
        Some(whole) => whole.saturating_add(if rounds.checked_rem(lanes) == Some(0) { 0 } else { 1 }).max(1),
        None => 1,
    };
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
    for done in spread::each(asked, &fill_lane).iter() {
        if done.is_none() {
            return None;
        }
    }
    Some(tables)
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

pub fn shuffle_list(list: &mut [u32], seed: &[u8; 32], rounds: u8, threads: usize) -> bool {
    let count = list.len();
    if count < 2 {
        return true;
    }
    let each = table_bytes(count);
    let tables = match bit_tables(count, seed, rounds as usize, threads) {
        Some(tables) => tables,
        None => return false,
    };
    let mut round = rounds as usize;
    while round > 0 {
        round -= 1;
        let from = round.saturating_mul(each);
        let table = match tables.get(from..from.saturating_add(each).saturating_add(4)) {
            Some(table) => table,
            None => return false,
        };
        let pivot = pivot_of(seed, round as u8, count as u64) as usize;
        if !swap_around(list, table, pivot) {
            return false;
        }
    }
    true
}

fn swap_around(list: &mut [u32], table: &[u8], pivot: usize) -> bool {
    let count = list.len();
    let next = pivot.saturating_add(1);
    let pairs = next / 2;
    let first = next.saturating_sub(pairs);
    match list.split_at_mut_checked(pairs) {
        Some((low, rest)) => match rest.get_mut(first.saturating_sub(pairs)..first) {
            Some(high) => swap_run(low, high, table, first),
            None => return false,
        },
        None => return false,
    }
    let pairs = count.saturating_sub(next) / 2;
    let first = count.saturating_sub(pairs);
    match list.split_at_mut_checked(next) {
        Some((_, upper)) => match upper.split_at_mut_checked(pairs) {
            Some((low, rest)) => {
                let skipped = rest.len().saturating_sub(pairs);
                match rest.get_mut(skipped..) {
                    Some(high) => swap_run(low, high, table, first),
                    None => return false,
                }
            }
            None => return false,
        },
        None => return false,
    }
    true
}
