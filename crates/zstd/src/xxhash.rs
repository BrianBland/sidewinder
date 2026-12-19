use crate::{le32, le64};

const PRIME_1: u64 = 11400714785074694791;
const PRIME_2: u64 = 14029467366897019727;
const PRIME_3: u64 = 1609587929392839161;
const PRIME_4: u64 = 9650029242287828579;
const PRIME_5: u64 = 2870177450012600261;

fn round(accumulator: u64, lane: u64) -> u64 {
    accumulator.wrapping_add(lane.wrapping_mul(PRIME_2)).rotate_left(31).wrapping_mul(PRIME_1)
}

fn merge(hash: u64, accumulator: u64) -> u64 {
    (hash ^ round(0, accumulator)).wrapping_mul(PRIME_1).wrapping_add(PRIME_4)
}

pub fn xxh64(data: &[u8], seed: u64) -> u64 {
    let length = data.len();
    let mut at = 0;
    let mut hash;
    if length >= 32 {
        let mut first = seed.wrapping_add(PRIME_1).wrapping_add(PRIME_2);
        let mut second = seed.wrapping_add(PRIME_2);
        let mut third = seed;
        let mut fourth = seed.wrapping_sub(PRIME_1);
        while at + 32 <= length {
            let block = &data[at..at + 32];
            first = round(first, le64(block, 0));
            second = round(second, le64(block, 8));
            third = round(third, le64(block, 16));
            fourth = round(fourth, le64(block, 24));
            at += 32;
        }
        hash = first
            .rotate_left(1)
            .wrapping_add(second.rotate_left(7))
            .wrapping_add(third.rotate_left(12))
            .wrapping_add(fourth.rotate_left(18));
        hash = merge(hash, first);
        hash = merge(hash, second);
        hash = merge(hash, third);
        hash = merge(hash, fourth);
    } else {
        hash = seed.wrapping_add(PRIME_5);
    }
    hash = hash.wrapping_add(length as u64);
    while at + 8 <= length {
        hash = (hash ^ round(0, le64(data, at))).rotate_left(27).wrapping_mul(PRIME_1).wrapping_add(PRIME_4);
        at += 8;
    }
    if at + 4 <= length {
        hash = (hash ^ (le32(data, at) as u64).wrapping_mul(PRIME_1))
            .rotate_left(23)
            .wrapping_mul(PRIME_2)
            .wrapping_add(PRIME_3);
        at += 4;
    }
    while at < length {
        hash = (hash ^ (data[at] as u64).wrapping_mul(PRIME_5)).rotate_left(11).wrapping_mul(PRIME_1);
        at += 1;
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(PRIME_2);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(PRIME_3);
    hash ^= hash >> 32;
    hash
}
