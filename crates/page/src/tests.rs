use crate::bytes::{compare, get_u16, get_u64, key32, put_u16, put_u64};
use crate::filter;
use crate::leaf::*;
use crate::sum::{checksum, wide_sum};
use crate::word::{pack, stored_length, unpack};
use std::collections::BTreeMap;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 16) % bound as u64) as usize
    }
}

fn key_of(number: usize, len: usize) -> Vec<u8> {
    let mut key = vec![0u8; len];
    key[0] = (number % 7) as u8 * 40;
    key[7] = (number / 7 % 5) as u8;
    key[len - 1] = (number / 35) as u8;
    key
}

fn fraction_of(key: &[u8]) -> u64 {
    get_u64(key, 0).swap_bytes()
}

fn widened(value: &[u8]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[32 - value.len()..].copy_from_slice(value);
    word
}

fn weight(kind: u8, key: &[u8], value: &[u8]) -> usize {
    key.len() + if kind == KIND_SLOT { 1 + pack(value).unwrap().stored().len() } else { 2 + value.len() }
}

fn built(kind: u8, skipped: usize, model: &BTreeMap<Vec<u8>, Vec<u8>>) -> [u8; PAGE_SIZE] {
    let mut page = [0u8; PAGE_SIZE];
    init(page.as_mut_slice(), kind, skipped, 9);
    for (index, (key, value)) in model.iter().enumerate() {
        assert!(insert(page.as_mut_slice(), index, key.as_slice(), value.as_slice()));
    }
    page
}

fn columns(kind: u8, model: &BTreeMap<Vec<u8>, Vec<u8>>) -> [Vec<u8>; 3] {
    let coded: Vec<Coded<'_>> = model.values().map(|value| Coded::of(kind, value).unwrap()).collect();
    let sizes = coded.iter().flat_map(|coded| coded.size().to_le_bytes().into_iter().take(size_width(kind))).collect();
    [model.keys().flatten().copied().collect(), sizes, coded.iter().rev().flat_map(|coded| coded.stored().to_vec()).collect()]
}

fn laid(kind: u8, skipped: usize, model: &BTreeMap<Vec<u8>, Vec<u8>>) -> Option<[u8; PAGE_SIZE]> {
    let [keys, sizes, values] = columns(kind, model);
    let mut page = [0xa5u8; PAGE_SIZE];
    init(page.as_mut_slice(), kind, skipped, 9);
    lay(page.as_mut_slice(), model.len(), keys.as_slice(), sizes.as_slice(), values.as_slice()).then_some(page)
}

fn agrees(page: &[u8], kind: u8, skipped: usize, model: &BTreeMap<Vec<u8>, Vec<u8>>) {
    let mut used = 0usize;
    for (index, (key, value)) in model.iter().enumerate() {
        assert_eq!(key_at(page, index), key.as_slice());
        if kind == KIND_SLOT {
            assert_eq!(slot_at(page, index), Some(widened(value.as_slice())));
            assert_eq!(unpack(size_at(page, index) as u8, value_at(page, index)), Some(widened(value.as_slice())));
        } else {
            assert_eq!(value_at(page, index), value.as_slice());
            assert_eq!(slot_at(page, index), None);
        }
        assert_eq!(entry_bytes(page, index), weight(kind, key.as_slice(), value.as_slice()));
        used += entry_bytes(page, index);
    }
    assert_eq!(slot_at(page, model.len()), None);
    assert_eq!(count(page), model.len());
    assert_eq!(used_bytes(page), used);
    assert_eq!(free_bytes(page), CAPACITY - used);
    assert!(check_entries(page).is_some());
    assert_eq!(page, built(kind, skipped, model).as_slice());
    assert_eq!(page, laid(kind, skipped, model).unwrap().as_slice());
}

fn value_of(dice: &mut Dice, kind: u8, longest: usize) -> Vec<u8> {
    let len = dice.roll(longest + 1);
    let mut value = vec![dice.roll(255) as u8 + 1; len];
    if kind == KIND_SLOT && len > 2 {
        for _ in 0..dice.roll(3) {
            let from = 1 + dice.roll(len - 1);
            for byte in value[from..from + dice.roll(len - from + 1)].iter_mut() {
                *byte = 0;
            }
        }
    }
    if kind == KIND_SLOT && dice.roll(4) == 0 { [vec![1u8], vec![2u8], vec![255u8; 32]][dice.roll(3)].clone() } else { value }
}

fn exercise(kind: u8, skipped: usize, longest: usize, seed: u64) {
    let len = 32 - skipped;
    let mut dice = Dice(seed);
    let mut page = [0xa5u8; PAGE_SIZE];
    init(page.as_mut_slice(), kind, skipped, 9);
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut refused = 0usize;
    for _ in 0..3000usize {
        let key = key_of(dice.roll(400), len);
        let value = value_of(&mut dice, kind, longest);
        let (found, at) = search(page.as_slice(), key.as_slice());
        assert_eq!(found, model.contains_key(&key));
        assert_eq!(at, model.keys().filter(|other| **other < key).count());
        for fraction in [0u64, fraction_of(key.as_slice()), u64::MAX] {
            assert_eq!(search_near(page.as_slice(), key.as_slice(), fraction), (found, at));
        }
        if found && dice.roll(3) == 0 {
            remove(page.as_mut_slice(), at);
            model.remove(&key);
        } else {
            let old = model.get(&key).map_or(0, |value| weight(kind, key.as_slice(), value.as_slice()));
            let after = used_bytes(page.as_slice()) - old + weight(kind, key.as_slice(), value.as_slice());
            let done = if found {
                replace(page.as_mut_slice(), at, value.as_slice())
            } else {
                insert(page.as_mut_slice(), at, key.as_slice(), value.as_slice())
            };
            assert_eq!(done, after <= CAPACITY);
            if done {
                model.insert(key, value);
            } else {
                let mut over = model.clone();
                over.insert(key, value);
                assert_eq!(laid(kind, skipped, &over), None);
                refused += 1;
            }
        }
        agrees(page.as_slice(), kind, skipped, &model);
        assert_eq!((skip(page.as_slice()), id(page.as_slice())), (skipped, 9));
    }
    assert!(refused > 0);
}

#[test]
fn a_page_is_a_sorted_map() {
    exercise(KIND_ACCOUNT, 0, 100, 11);
    exercise(KIND_SMALL, 5, 300, 12);
}

#[test]
fn a_page_of_slots_is_a_sorted_map() {
    exercise(KIND_SLOT, 1, 32, 13);
    exercise(KIND_SLOT, 5, 4, 14);
}

#[test]
fn a_page_of_constants_holds_all_that_fit() {
    let mut page = [0u8; PAGE_SIZE];
    init(page.as_mut_slice(), KIND_SLOT, 5, 9);
    for index in 0..144usize {
        let mut key = [7u8; 27];
        key[0] = index as u8;
        assert!(insert(page.as_mut_slice(), index, &key, &[1u8]));
    }
    assert!(!insert(page.as_mut_slice(), 144, &[200u8; 27], &[1u8]));
    assert!((0..144usize).all(|index| slot_at(page.as_slice(), index) == Some(widened(&[1u8]))));
    assert!(check_entries(page.as_slice()).is_some());
}

#[test]
fn a_word_has_the_shape_of_the_format() {
    let ether = 1_000_000_000_000_000_000u128.to_be_bytes();
    for (value, shape, stored) in [
        (&[][..], 0u8, &[][..]),
        (&[1], 33, &[]),
        (&[1, 1], 37, &[]),
        (&ether[8..], 39, &[]),
        (&[255; 26], 62, &[]),
        (&[255; 32], 63, &[]),
        (&[4], 1, &[4]),
        (&[4, 0], 2, &[4, 0]),
        (&[4, 0, 0], 129, &[0x21, 4]),
        (&[4, 0, 0, 5, 0, 0, 6], 133, &[0x21, 4, 5, 0, 0, 6]),
        (&[4, 0, 0, 5, 0, 0, 0, 6], 133, &[0x44, 4, 0, 0, 5, 6]),
        (&[9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8], 130 + 32, &[0x01, 9, 8]),
    ] {
        let packed = pack(value).unwrap();
        assert_eq!((packed.shape, packed.stored()), (shape, stored));
        assert_eq!(unpack(shape, stored), Some(widened(value)));
    }
    let mut longest = [0u8; 32];
    longest[0] = 7;
    assert_eq!(pack(&longest).unwrap().stored(), &[0xc1, 7]);
    assert!(pack(&[0u8]).is_none() && pack(&[0u8, 1]).is_none() && pack(&[1u8; 33]).is_none());
}

#[test]
fn a_word_comes_back_from_its_shape() {
    let mut dice = Dice(21);
    for _ in 0..20000usize {
        let value = value_of(&mut dice, KIND_SLOT, 32);
        let packed = pack(value.as_slice()).unwrap();
        assert_eq!(packed.stored().len(), stored_length(packed.shape) as usize);
        assert!(packed.stored().len() <= value.len());
        assert_eq!(unpack(packed.shape, packed.stored()), Some(widened(value.as_slice())));
    }
    for shape in 64..128usize {
        assert!(unpack(shape as u8, &[]).is_none());
    }
    assert!(unpack(129, &[2, 4]).is_none() && unpack(159, &[0xe0; 32]).is_none() && unpack(3, &[1, 2]).is_none());
}

#[test]
fn bytes_lie_where_the_format_says() {
    let mut page = [0xffu8; PAGE_SIZE];
    init(page.as_mut_slice(), KIND_ACCOUNT, 2, 0x0102_0304_0506_0708);
    set_next(page.as_mut_slice(), 0x11);
    set_lsn(page.as_mut_slice(), 0x2200);
    let key = [7u8; 30];
    assert!(insert(page.as_mut_slice(), 0, &key[0..30], &[1u8, 2, 3][0..3]));
    let mut want = [0u8; PAGE_SIZE];
    want[0] = KIND_ACCOUNT;
    want[1] = 2;
    want[2] = 1;
    want[4] = 3;
    want[8] = 0x11;
    want[17] = 0x22;
    for index in 0..8usize {
        want[24 + index] = 8 - index as u8;
    }
    for index in 0..30usize {
        want[40 + index] = 7;
    }
    want[70] = 3;
    want[4093] = 1;
    want[4094] = 2;
    want[4095] = 3;
    assert_eq!(page.as_slice(), want.as_slice());
    init(page.as_mut_slice(), KIND_SLOT, 2, 0);
    assert!(insert(page.as_mut_slice(), 0, &key[0..30], &[5u8]));
    assert!(insert(page.as_mut_slice(), 1, &[8u8; 30], &[6u8, 0, 0, 0]));
    let mut want = [0u8; PAGE_SIZE];
    want[0..6].copy_from_slice(&[KIND_SLOT, 2, 2, 0, 3, 0]);
    want[40..70].copy_from_slice(&key);
    want[70..100].copy_from_slice(&[8u8; 30]);
    want[100..102].copy_from_slice(&[1, 129]);
    want[4093..4096].copy_from_slice(&[0x41, 6, 5]);
    assert_eq!(page.as_slice(), want.as_slice());
}

#[test]
fn a_flip_breaks_the_seal() {
    let mut page = [0u8; PAGE_SIZE];
    init(page.as_mut_slice(), KIND_SLOT, 0, 77);
    let key = [9u8; 32];
    assert!(insert(page.as_mut_slice(), 0, &key[0..32], &key[0..5]));
    assert!(!verify(page.as_slice(), 77));
    seal(page.as_mut_slice());
    assert!(verify(page.as_slice(), 77));
    assert!(!verify(page.as_slice(), 78));
    assert_eq!(kind(page.as_slice()), KIND_SLOT);
    assert_eq!(value_at(page.as_slice(), 0), &key[0..5]);
    for at in (0..PAGE_SIZE).step_by(5) {
        page[at] ^= 16;
        assert!(!verify(page.as_slice(), 77), "flip at {}", at);
        page[at] ^= 16;
    }
}

#[test]
fn numbers_are_little_endian() {
    let mut bytes = [0u8; 40];
    put_u16(bytes.as_mut_slice(), 1, 0x0102);
    put_u64(bytes.as_mut_slice(), 3, 0x0102_0304_0506_0708);
    assert_eq!(&bytes[0..12], &[0u8, 2, 1, 8, 7, 6, 5, 4, 3, 2, 1, 0][0..12]);
    assert_eq!(get_u16(&bytes[0..40], 1), 0x0102);
    assert_eq!(get_u64(&bytes[0..40], 3), 0x0102_0304_0506_0708);
    assert_eq!(key32(&bytes[1..40])[0], 2);
}

#[test]
fn compare_orders_like_slices() {
    let mut dice = Dice(5);
    for _ in 0..4000usize {
        let shared = dice.roll(20);
        let mut left = vec![200u8; shared];
        let mut right = left.clone();
        for _ in 0..dice.roll(3) {
            left.push(dice.roll(3) as u8 * 100);
        }
        for _ in 0..dice.roll(3) {
            right.push(dice.roll(3) as u8 * 100);
        }
        let want = if left < right { -1 } else if left == right { 0 } else { 1 };
        assert_eq!(compare(left.as_slice(), right.as_slice()), want);
    }
}

#[test]
fn sums_are_those_of_stores_on_disk() {
    let bytes: Vec<u8> = (0..4056usize).map(|index| (index * 7 + index / 256 * 31 + 3) as u8).collect();
    for (len, narrow, wide) in [
        (0usize, 0x73fb_56db_75e7_6955u64, 0xf1cc_004f_443a_f90fu64),
        (7, 0x5112_e71d_b699_51d7, 0x96d8_e06e_1040_cf9f),
        (32, 0xe54a_7b50_df87_8560, 0xad79_3ed2_f3ed_5414),
        (100, 0x2987_19d1_6b11_360b, 0xfd2b_e1db_abbe_0e04),
        (4056, 0xd1d7_004d_54fd_78b6, 0x2910_3a34_c454_2ec7),
    ] {
        assert_eq!(checksum(&bytes[0..len]), narrow, "{} bytes", len);
        assert_eq!(wide_sum(&bytes[0..len]), wide, "{} bytes", len);
    }
}

#[test]
fn check_entries_takes_only_what_the_entries_give() {
    for kind in [KIND_ACCOUNT, KIND_SLOT] {
        let mut page = [0u8; PAGE_SIZE];
        init(&mut page, kind, 0, 1);
        assert!(check_entries(&page).is_some());
        assert!(insert(&mut page, 0, &[1u8; 32], b"first"));
        assert!(insert(&mut page, 1, &[2u8; 32], b"second"));
        assert!(check_entries(&page).is_some());
        let sizes = HEADER + 64;
        let width = if kind == KIND_SLOT { 1 } else { 2 };
        for (at, byte) in [(2usize, 1u8), (2, 3), (4, 10), (4, 12), (6, 1), (HEADER, 3), (sizes, 6), (sizes + width, 5), (sizes + 2 * width, 1), (4084, 9)] {
            let mut bad = page;
            assert_ne!(bad[at], byte);
            bad[at] = byte;
            assert!(check_entries(&bad).is_none(), "byte {} of kind {}", at, kind);
        }
    }
}

#[test]
fn check_entries_takes_only_the_shortest_shape() {
    for (size, stored) in [
        (1usize, &[1u8][..]),
        (3, &[5, 0, 0]),
        (2, &[0, 5]),
        (64, &[]),
        (130, &[0x01, 5, 6]),
        (131, &[0x21, 5, 0, 6]),
        (132, &[0x24, 5, 0, 0, 6]),
        (160, &[0]),
    ] {
        let mut page = [0u8; PAGE_SIZE];
        init(&mut page, KIND_SLOT, 0, 1);
        assert!(insert_stored(&mut page, 0, &[1u8; 32], size, stored));
        assert!(check_entries(&page).is_none(), "shape {}", size);
    }
}

fn spread(dice: &mut Dice) -> [u8; 32] {
    let mut key = [0u8; 32];
    for byte in key.iter_mut() {
        *byte = dice.roll(256) as u8;
    }
    key
}

fn grouped(depth: u32, count: usize, seed: u64) -> Vec<[u8; 32]> {
    let mut dice = Dice(seed);
    let first = u64::from_be_bytes([0x5a; 8]);
    let keep = if depth == 0 { 0 } else { u64::MAX << (64 - depth) };
    let within = |mut key: [u8; 32]| {
        let own = fraction_of(&key);
        key[..8].copy_from_slice(&(first & keep | own & !keep).to_be_bytes());
        key
    };
    (0..count).map(|_| within(spread(&mut dice))).collect()
}

fn asks(page: &[u8], depth: u32, key: &[u8; 32]) -> bool {
    filter::holds(page, depth, fraction_of(key), filter::word(key))
}

fn filtered(depth: u32, keys: &[[u8; 32]]) -> [u8; PAGE_SIZE] {
    let mut page = [0xa5u8; PAGE_SIZE];
    filter::blank(&mut page, 9);
    for key in keys {
        filter::admit(&mut page, depth, fraction_of(key), filter::word(key));
    }
    filter::finish(&mut page);
    page
}

#[test]
fn a_filter_knows_its_keys_and_denies_most_others() {
    for (depth, count, most) in [(0u32, 3_584usize, 20usize), (9, 3_584, 20), (37, 3_584, 20), (3, 5_760, 75), (20, 900, 1)] {
        let keys = grouped(depth, count, 77 + depth as u64);
        let page = filtered(depth, &keys);
        assert!(keys.iter().all(|key| asks(&page, depth, key)));
        let others = grouped(depth, 20_000, 1_234);
        let passed = others.iter().filter(|key| asks(&page, depth, key)).count();
        assert!(passed * 1_000 < others.len() * most, "{} of {} at {} keys", passed, others.len(), count);
    }
}

#[test]
fn a_filter_of_a_deep_group_works_to_the_last_bit() {
    for depth in [58u32, 59, 62, 63, 64] {
        let keys = grouped(depth, 200, 3);
        let page = filtered(depth, &keys);
        assert!(keys.iter().all(|key| asks(&page, depth, key)), "depth {}", depth);
        assert!(!asks(&[0u8; PAGE_SIZE], depth, &keys[0]));
    }
}

#[test]
fn halves_of_a_filter_know_the_keys_of_their_side() {
    for depth in [0u32, 1, 13, 57, 58, 63] {
        let keys = grouped(depth, 2_000, 5);
        let whole = filtered(depth, &keys);
        let sides = [0usize, 1].map(|side| {
            let mut page = [0xa5u8; PAGE_SIZE];
            filter::half(&mut page, &whole, side, 40 + side as u64);
            assert_eq!((kind(&page), id(&page), check_entries(&page)), (KIND_FILTER, 40 + side as u64, Some(())));
            page
        });
        let side_of = |key: &[u8; 32]| (fraction_of(key) << depth >> 63) as usize;
        assert!(keys.iter().all(|key| asks(&sides[side_of(key)], depth + 1, key)), "depth {}", depth);
        if depth < 50 {
            let swapped = keys.iter().filter(|key| asks(&sides[1 - side_of(key)], depth + 1, key)).count();
            assert!(swapped * 8 < keys.len(), "{} of {} at depth {}", swapped, keys.len(), depth);
        }
    }
}

#[test]
fn a_filter_takes_in_every_key_of_a_page() {
    for skipped in [0usize, 1, 5] {
        let depth = 8 * skipped as u32 + 3;
        let mut keys = grouped(depth, 90, 21);
        keys.sort_unstable();
        let model: BTreeMap<Vec<u8>, Vec<u8>> = keys.iter().map(|key| (key[skipped..].to_vec(), vec![7u8])).collect();
        let data = laid(KIND_SLOT, skipped, &model).unwrap();
        let mut page = filtered(depth, &[]);
        assert!(!keys.iter().any(|key| asks(&page, depth, key)));
        filter::take_in(&mut page, depth, &data, fraction_of(&keys[0]));
        assert!(keys.iter().all(|key| asks(&page, depth, key)), "{} bytes skipped", skipped);
    }
}

#[test]
fn a_filter_counts_as_crowded_once_past_its_limit() {
    let keys = grouped(0, 9_000, 8);
    let mut page = filtered(0, &keys[..3_500]);
    assert!(!filter::is_crowded(&page));
    let mut took = 3_500;
    while !filter::is_crowded(&page) {
        filter::admit(&mut page, 0, fraction_of(&keys[took]), filter::word(&keys[took]));
        took += 1;
    }
    assert!((5_300..5_900).contains(&took), "{}", took);
    filter::finish(&mut page);
    assert!(!filter::is_crowded(&page));
    assert!(keys[..took].iter().all(|key| asks(&page, 0, key)));
}

#[test]
fn a_filter_page_is_sealed_and_checked_like_any_other() {
    let mut page = filtered(4, &grouped(4, 500, 2));
    assert_eq!((kind(&page), used_bytes(&page), check_entries(&page)), (KIND_FILTER, 0, Some(())));
    seal(&mut page);
    assert!(verify(&page, 9) && !verify(&page, 8));
    for at in [1usize, 2, 4, 6, 8, 48, 63] {
        let mut bad = page;
        bad[at] ^= 1;
        assert!(check_entries(&bad).is_none(), "byte {}", at);
    }
    page[0] = KIND_FILTER + 1;
    seal(&mut page);
    assert!(!verify(&page, 9));
}
