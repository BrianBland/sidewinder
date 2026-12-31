use crate::bytes::{compare, get_u16, get_u64, key32, put_u16, put_u64};
use crate::leaf::*;
use crate::sum::{checksum, wide_sum};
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

fn agrees(page: &[u8], model: &BTreeMap<Vec<u8>, Vec<u8>>) {
    let mut used = 0usize;
    for (index, (key, value)) in model.iter().enumerate() {
        assert_eq!(key_at(page, index), key.as_slice());
        assert_eq!(value_at(page, index), value.as_slice());
        assert_eq!(entry_bytes(page, index), key.len() + value.len() + 4);
        used += key.len() + value.len() + 4;
    }
    assert_eq!(count(page), model.len());
    assert_eq!(used_bytes(page), used);
    assert_eq!(free_bytes(page), CAPACITY - used);
}

fn exercise(skipped: usize, longest: usize, seed: u64) {
    let len = 32 - skipped;
    let mut dice = Dice(seed);
    let mut page = [0xa5u8; PAGE_SIZE];
    init(page.as_mut_slice(), KIND_SLOT, skipped, 9);
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut refused = 0usize;
    for step in 0..3000usize {
        let key = key_of(dice.roll(400), len);
        let value = vec![step as u8; dice.roll(longest + 1)];
        let (found, at) = search(page.as_slice(), key.as_slice());
        assert_eq!(found, model.contains_key(&key));
        assert_eq!(at, model.keys().filter(|other| **other < key).count());
        for fraction in [0u64, fraction_of(key.as_slice()), u64::MAX] {
            assert_eq!(search_near(page.as_slice(), key.as_slice(), fraction), (found, at));
        }
        let used: usize = model.iter().map(|(key, value)| key.len() + value.len() + 4).sum();
        let old = model.get(&key).map(|value| value.len());
        if found && dice.roll(3) == 0 {
            remove(page.as_mut_slice(), at);
            model.remove(&key);
        } else {
            let done = if found {
                replace(page.as_mut_slice(), at, value.as_slice())
            } else {
                insert(page.as_mut_slice(), at, key.as_slice(), value.as_slice())
            };
            let after = match old {
                Some(old) => used - old + value.len(),
                None => used + len + 4 + value.len(),
            };
            assert_eq!(done, after <= CAPACITY);
            if done {
                model.insert(key, value);
            } else {
                refused += 1;
            }
        }
        agrees(page.as_slice(), &model);
        assert_eq!((skip(page.as_slice()), id(page.as_slice())), (skipped, 9));
    }
    assert!(refused > 0);
}

#[test]
fn a_page_is_a_sorted_map() {
    exercise(0, 100, 11);
    exercise(5, 300, 12);
}

#[test]
fn a_page_of_short_values_is_a_sorted_map() {
    exercise(1, 24, 13);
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
    want[4] = 0xdd;
    want[5] = 0x0f;
    want[8] = 0x11;
    want[17] = 0x22;
    for index in 0..8usize {
        want[24 + index] = 8 - index as u8;
    }
    want[40] = 0xdd;
    want[41] = 0x0f;
    for index in 0..30usize {
        want[4061 + index] = 7;
    }
    want[4091] = 3;
    want[4093] = 1;
    want[4094] = 2;
    want[4095] = 3;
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
fn check_entries_rejects_broken_directories() {
    let mut page = [0u8; PAGE_SIZE];
    init(&mut page, KIND_ACCOUNT, 0, 1);
    assert!(check_entries(&page).is_some());
    assert!(insert(&mut page, 0, &[1u8; 32], b"first"));
    assert!(insert(&mut page, 1, &[2u8; 32], b"second"));
    assert!(check_entries(&page).is_some());
    let first = entry_start(&page, 0) as u16;
    let second = entry_start(&page, 1) as u16;
    for (left, right) in [(u16::MAX, second), (second, first), (first, first)] {
        let mut bad = page;
        put_u16(&mut bad, HEADER, left);
        put_u16(&mut bad, HEADER + 2, right);
        assert!(check_entries(&bad).is_none());
    }
}
