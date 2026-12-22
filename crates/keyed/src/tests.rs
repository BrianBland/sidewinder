use std::hash::BuildHasher;
use std::hash::Hash;
use std::hash::Hasher;

use crate::Keyed;

const SEEDS: [(u64, u64); 3] = [(0, 0), (0x4528_21e6_38d0_1377, 0x1319_8a2e_0370_7344), (u64::MAX, 0xa409_3822_299f_31d0)];

fn of<T: Hash>(state: &Keyed, value: &T) -> u64 {
    let mut hasher = state.build_hasher();
    value.hash(&mut hasher);
    hasher.finish()
}

fn raw(state: &Keyed, bytes: &[u8]) -> u64 {
    let mut hasher = state.build_hasher();
    hasher.write(bytes);
    hasher.finish()
}

fn assert_spread(hashes: &[u64]) {
    let mut sorted: Vec<u64> = hashes.to_vec();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), hashes.len());
    let mean = (hashes.len() / 128) as u32;
    let mut low: Vec<u32> = vec![0; 128];
    let mut high: Vec<u32> = vec![0; 128];
    for hash in hashes.iter() {
        low[(*hash & 127) as usize] += 1;
        high[(*hash >> 57) as usize] += 1;
    }
    for count in low.iter().chain(high.iter()) {
        assert!(*count > mean / 2 && *count < mean * 2);
    }
}

#[test]
fn structured_keys_spread_over_both_index_and_tag_bits() {
    for (state, key) in SEEDS.iter() {
        let keyed = Keyed::from_seed(*state, *key);
        let numbers: Vec<u64> = (0u64..16384).map(|n| of(&keyed, &n)).collect();
        assert_spread(numbers.as_slice());
        let aligned: Vec<u64> = (0u64..16384).map(|n| of(&keyed, &(n << 48))).collect();
        assert_spread(aligned.as_slice());
        for limb in 0usize..4 {
            let slots: Vec<u64> = (0u64..16384)
                .map(|n| {
                    let mut slot = [0u64; 4];
                    slot[limb] = n;
                    of(&keyed, &([0x42u8; 20], slot))
                })
                .collect();
            assert_spread(slots.as_slice());
        }
        for at in 0usize..19 {
            let addresses: Vec<u64> = (0u64..16384)
                .map(|n| {
                    let mut address = [0u8; 20];
                    address[at] = n as u8;
                    address[at + 1] = (n >> 8) as u8;
                    of(&keyed, &address)
                })
                .collect();
            assert_spread(addresses.as_slice());
        }
    }
}

#[test]
fn every_input_bit_reaches_half_of_the_hash() {
    let keyed = Keyed::from_seed(SEEDS[1].0, SEEDS[1].1);
    for length in 1usize..53 {
        for at in 0..length * 8 {
            let mut flipped: u32 = 0;
            for sample in 0u64..64 {
                let mut bytes: Vec<u8> = (0..length).map(|n| (sample.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (n % 57)) as u8).collect();
                let before = raw(&keyed, bytes.as_slice());
                bytes[at / 8] ^= 1 << (at % 8);
                flipped += (before ^ raw(&keyed, bytes.as_slice())).count_ones();
            }
            assert!(flipped > 64 * 24 && flipped < 64 * 40);
        }
    }
}

#[test]
fn boundaries_between_fields_change_the_hash() {
    let keyed = Keyed::from_seed(SEEDS[1].0, SEEDS[1].1);
    assert!(of(&keyed, &(1usize, 2usize)) != of(&keyed, &(2usize, 1usize)));
    assert!(of(&keyed, &(vec![1u8, 2], vec![3u8])) != of(&keyed, &(vec![1u8], vec![2u8, 3])));
    assert!(of(&keyed, &vec![0u8; 4]) != of(&keyed, &vec![0u8; 5]));
}

#[test]
fn collisions_under_one_seed_do_not_carry_to_another() {
    let mut buckets: Vec<Vec<[u64; 4]>> = vec![Vec::new(); 1024];
    let first = Keyed::from_seed(SEEDS[1].0, SEEDS[1].1);
    for n in 0u64..65536 {
        let slot = [n, 0, 0, 0];
        buckets[(of(&first, &slot) & 1023) as usize].push(slot);
    }
    let second = Keyed::from_seed(SEEDS[1].1, SEEDS[1].0);
    let mut seen: Vec<u64> = buckets[0].iter().map(|slot| of(&second, slot) & 1023).collect();
    let crowded = seen.len();
    assert!(crowded > 32);
    seen.sort();
    seen.dedup();
    assert!(seen.len() * 10 > crowded * 9);
}

#[test]
fn maps_of_one_process_share_a_seed() {
    assert_eq!(Keyed::default(), Keyed::default());
    assert!(Keyed::default() != Keyed::from_seed(0, 0));
}
