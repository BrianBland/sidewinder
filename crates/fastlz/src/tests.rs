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

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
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
