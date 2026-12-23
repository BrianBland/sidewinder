use crate::flz_compress_len;
use crate::vectors::{MAINNET_CASES, PROPERTY_CASES, REFERENCE_CASES, ZERO_RUN_CASES};

fn hex_digit(digit: u8) -> u8 {
    if digit >= b'0' && digit <= b'9' {
        digit - b'0'
    } else if digit >= b'a' && digit <= b'f' {
        digit - b'a' + 10
    } else if digit >= b'A' && digit <= b'F' {
        digit - b'A' + 10
    } else {
        panic!("vector holds a character that is not a hex digit");
    }
}

fn unhex(digits: &[u8]) -> Vec<u8> {
    assert!(digits.len() % 2 == 0);
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    let mut index = 0;
    while index < digits.len() {
        bytes.push(hex_digit(digits[index]) * 16 + hex_digit(digits[index + 1]));
        index += 2;
    }
    bytes
}

#[test]
fn reference_crate_vectors() {
    assert!(REFERENCE_CASES.len() == 6);
    for case in REFERENCE_CASES {
        let data = unhex(case.1);
        assert!(flz_compress_len(&data) == case.2, "{}", case.0);
    }
}

#[test]
fn mainnet_receipts_bound_the_length() {
    let mut exact = 0;
    for case in MAINNET_CASES {
        let data = unhex(case.2);
        let length = flz_compress_len(&data);
        assert!(length >= case.4 && length <= case.5, "block {} index {}", case.0, case.1);
        if case.4 == case.5 {
            exact += 1;
        }
    }
    assert!(exact >= 50);
}

#[test]
fn mainnet_receipts_l1_gas_used() {
    for case in MAINNET_CASES {
        let data = unhex(case.2);
        let length = flz_compress_len(&data) as u64;
        let linear = (length * 836_500).saturating_sub(42_585_600);
        let estimated = if linear < 100_000_000 { 100_000_000 } else { linear };
        assert!(estimated * 16 / 1_000_000 == case.3 as u64, "block {} index {}", case.0, case.1);
    }
}

#[test]
fn zero_runs() {
    for case in ZERO_RUN_CASES {
        let mut data: Vec<u8> = Vec::new();
        data.resize(case.0, 0u8);
        assert!(flz_compress_len(&data) == case.1, "{}", case.0);
    }
}

#[test]
fn inputs_by_rule() {
    for case in PROPERTY_CASES {
        let data = unhex(case.1);
        assert!(flz_compress_len(&data) == case.2, "{}", case.0);
    }
}

fn length_by_the_book(data: &[u8]) -> u32 {
    let word = |at: usize| (data[at] as u32) | ((data[at + 1] as u32) << 8) | ((data[at + 2] as u32) << 16);
    let slot = |at: usize| ((word(at) as u64 * 2654435769) >> 19 & 0x1fff) as usize;
    let literals = |run: usize| run + run.div_ceil(32);
    let limit = data.len().saturating_sub(13);
    let mut seen = vec![0usize; 1 << 13];
    let (mut at, mut from, mut length) = (2usize, 0usize, 0usize);
    while at < limit {
        let earlier = std::mem::replace(&mut seen[slot(at)], at);
        if at - earlier >= 1 << 13 || word(at) != word(earlier) || at + 1 >= limit {
            at += 1;
            continue;
        }
        length += literals(at - from);
        let run = 1 + (3..limit + 9 - at).take_while(|step| data[earlier + step] == data[at + step]).count();
        let run = run.min(limit + 9 - at - 3);
        length += 3 * ((run - 1) / 262) + if (run - 1) % 262 >= 6 { 3 } else { 2 };
        at += run;
        for _ in 0..2 {
            seen[slot(at)] = at;
            at += 1;
        }
        from = at;
    }
    (length + literals(data.len() - from)) as u32
}

#[test]
fn every_table_width_measures_what_the_plain_walk_measures() {
    let mut state: u64 = 0x51ed;
    let mut draw = |bound: usize| {
        state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        ((state >> 33) as usize) % bound
    };
    let sizes: Vec<usize> = (0..300).chain([510, 1023, 2047, 2048, 2049, 9000, 65_535, 65_536, 65_537, 140_000]).collect();
    for size in sizes {
        for alphabet in [1usize, 2, 7, 256] {
            let mut data: Vec<u8> = Vec::new();
            while data.len() < size {
                if data.len() > 8 && draw(6) == 0 {
                    let from = draw(data.len() - 4);
                    let copied: Vec<u8> = data[from..data.len().min(from + 3 + draw(300))].to_vec();
                    data.extend_from_slice(&copied);
                } else {
                    data.push(draw(alphabet) as u8);
                }
            }
            data.truncate(size);
            assert_eq!(crate::flz_compress_len(&data), length_by_the_book(&data));
        }
    }
}
