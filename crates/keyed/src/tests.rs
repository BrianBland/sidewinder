use std::hash::BuildHasher;
use std::hash::Hash;
use std::hash::Hasher;

use crate::{Keyed, Places};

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

fn places_of(places: &Places, tag: u32) -> Vec<usize> {
    let mut found = Vec::new();
    let mut at = places.first(tag);
    while let Some(place) = places.next(tag, &mut at) {
        found.push(place);
    }
    found.sort();
    found
}

#[test]
fn places_are_found_under_their_tag_and_only_there() {
    let mut places = Places::new();
    let mut tags: Vec<u32> = Vec::new();
    assert!(places_of(&places, 7).is_empty());
    for turn in 0u32..3 {
        for n in 0u32..1500 {
            let tag = if n % 3 == 0 { (n % 40).wrapping_sub(20) } else { n.wrapping_mul(0x9e37_79b9) ^ turn };
            places.push(tag);
            tags.push(tag);
            assert_eq!(places.count(), tags.len());
            let wanted: Vec<usize> = (0..tags.len()).filter(|at| tags[*at] == tag).collect();
            assert_eq!(places_of(&places, tag), wanted);
        }
        for tag in tags.iter() {
            assert!(!places_of(&places, *tag).is_empty());
        }
        assert!(places_of(&places, 0x7fff_1234).is_empty());
        places.clear();
        assert_eq!(places.count(), 0);
        assert!(places_of(&places, tags[1]).is_empty());
        tags.clear();
    }
}

#[test]
fn tags_depend_on_every_part_of_a_key() {
    let keyed = Keyed::from_seed(3, 0x1319_8a2e_0370_7344);
    let address = [7u8; 20];
    let key = [1u64, 2, 3, 4];
    for at in 0usize..20 {
        let mut other = address;
        other[at] ^= 1;
        assert!(keyed.tag_of_address(&other) != keyed.tag_of_address(&address));
        assert!(keyed.tag_of_both(&other, &key) != keyed.tag_of_both(&address, &key));
    }
    for at in 0usize..4 {
        let mut other = key;
        other[at] ^= 1;
        assert!(keyed.tag_of_key(&other) != keyed.tag_of_key(&key));
        assert!(keyed.tag_of_both(&address, &other) != keyed.tag_of_both(&address, &key));
    }
}

#[test]
fn two_draws_of_the_seed_differ() {
    let first = crate::drawn();
    let second = crate::drawn();
    assert_ne!(first, second);
    assert_ne!(first.0, first.1);
}

mod lawful_keys {
    use crate::lawful::{BTreeMap, Eq, Hash, HashMap, HashSet, Ord, PartialEq, PartialOrd};
    use crate::Shelf;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    struct Name {
        number: u64,
        hash: [u8; 32],
    }

    fn name(number: u64) -> Name {
        Name { number, hash: [number as u8; 32] }
    }

    #[test]
    fn a_lawful_map_keeps_what_was_put_under_a_derived_key() {
        let mut map: HashMap<Name, u64> = HashMap::default();
        for number in 0..500u64 {
            assert_eq!(map.insert(name(number), number * 3), None);
        }
        assert_eq!(map.len(), 500);
        assert_eq!(map.get(&name(77)), Some(&231));
        assert_eq!(map.get(&Name { number: 77, hash: [78; 32] }), None);
        assert_eq!(map.insert(name(77), 1), Some(231));
        assert_eq!(map.remove(&name(77)), Some(1));
        assert!(!map.contains_key(&name(77)));
        *map.entry(name(77)).or_insert(5) += 1;
        assert_eq!(map.get(&name(77)), Some(&6));
        map.retain(|key, _| key.number % 2 == 1);
        assert_eq!(map.len(), 250);
    }

    #[test]
    fn a_lawful_set_and_tree_answer_as_the_loose_ones() {
        let mut set: HashSet<(u64, [u8; 20])> = HashSet::default();
        assert!(set.insert((1, [2; 20])));
        assert!(!set.insert((1, [2; 20])));
        assert!(set.contains(&(1, [2; 20])) && !set.contains(&(1, [3; 20])));
        assert!(set.remove(&(1, [2; 20])) && set.is_empty());
        let mut tree: BTreeMap<Name, u64> = BTreeMap::new();
        for number in [5u64, 1, 9, 3] {
            tree.insert(name(number), number);
        }
        let order: Vec<u64> = tree.values().copied().collect();
        assert_eq!(order, vec![1, 3, 5, 9]);
        let later: Vec<u64> = tree.range(name(4)..).map(|(_, value)| *value).collect();
        assert_eq!(later, vec![5, 9]);
        assert_eq!(tree.pop_first(), Some((name(1), 1)));
        assert_eq!(tree.remove(&name(9)), Some(9));
        assert_eq!(tree.len(), 2);
    }

    #[test]
    fn a_lawful_map_is_a_shelf() {
        let mut shelf: HashMap<u64, u64> = Shelf::bare();
        shelf.put(4, 40);
        shelf.put(4, 41);
        shelf.put(5, 50);
        assert!(shelf.has(&4) && !shelf.has(&6));
        assert_eq!(shelf.find(&4), Some(&41));
        if let Some(value) = shelf.find_mut(&5) {
            *value = 51;
        }
        assert_eq!(shelf.take_out(&5), Some(51));
        assert_eq!(shelf.take_out(&5), None);
        assert_eq!(shelf.count(), 1);
    }
}
