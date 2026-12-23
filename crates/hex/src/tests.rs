use super::*;
use crate::vectors;

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

#[test]
fn encodes_like_python() {
    let mut index = 0;
    while index < vectors::ROUND_TRIPS.len() {
        let (payload, text) = vectors::ROUND_TRIPS[index];
        let mut plain = Vec::new();
        encode_into(payload, &mut plain);
        assert!(same_bytes(plain.as_slice(), text));
        let mut prefixed = Vec::new();
        prefixed.push(b'#');
        encode_prefixed(payload, &mut prefixed);
        assert!(prefixed.len() == text.len() + 3);
        assert!(prefixed[0] == b'#' && prefixed[1] == b'0' && prefixed[2] == b'x');
        assert!(same_bytes(&prefixed.as_slice()[3..], text));
        index += 1;
    }
}

#[test]
fn decodes_what_python_encoded() {
    let mut index = 0;
    while index < vectors::ROUND_TRIPS.len() {
        let (payload, text) = vectors::ROUND_TRIPS[index];
        match decode(text) {
            Ok(decoded) => assert!(same_bytes(decoded.as_slice(), payload)),
            Err(_) => assert!(false),
        }
        index += 1;
    }
}

#[test]
fn decodes_prefixes_and_uppercase() {
    let mut index = 0;
    while index < vectors::DECODE_ACCEPTED.len() {
        let (text, payload) = vectors::DECODE_ACCEPTED[index];
        match decode(text) {
            Ok(decoded) => assert!(same_bytes(decoded.as_slice(), payload)),
            Err(_) => assert!(false),
        }
        index += 1;
    }
}

#[test]
fn rejects_malformed_data() {
    let mut index = 0;
    while index < vectors::DECODE_REJECTED.len() {
        let text = vectors::DECODE_REJECTED[index];
        assert!(decode(text).is_err());
        let mut kept = Vec::new();
        kept.push(7u8);
        assert!(decode_into(text, &mut kept).is_err());
        assert!(kept.len() == 1 && kept[0] == 7);
        index += 1;
    }
}

#[test]
fn decodes_fixed_arrays_of_exact_length() {
    let mut seen_20 = 0;
    let mut seen_32 = 0;
    let mut index = 0;
    while index < vectors::ROUND_TRIPS.len() {
        let (payload, text) = vectors::ROUND_TRIPS[index];
        let mut prefixed = Vec::new();
        encode_prefixed(payload, &mut prefixed);
        let as_20 = decode_into_array::<20>(text);
        let as_32 = decode_into_array::<32>(prefixed.as_slice());
        if payload.len() == 20 {
            seen_20 += 1;
            match as_20 {
                Ok(array) => assert!(same_bytes(&array, payload)),
                Err(_) => assert!(false),
            }
        } else {
            assert!(as_20 == Err(Error::InvalidLength));
        }
        if payload.len() == 32 {
            seen_32 += 1;
            match as_32 {
                Ok(array) => assert!(same_bytes(&array, payload)),
                Err(_) => assert!(false),
            }
        } else {
            assert!(as_32 == Err(Error::InvalidLength));
        }
        index += 1;
    }
    assert!(seen_20 >= 3 && seen_32 >= 3);
    assert!(decode_into_array::<1>(b"0g") == Err(Error::InvalidDigit));
    assert!(decode_into_array::<1>(b"g0") == Err(Error::InvalidDigit));
    assert!(decode_into_array::<1>(b"0x0") == Err(Error::OddLength));
    assert!(decode_into_array::<0>(b"0x").is_ok());
    assert!(decode_into_array::<0>(b"").is_ok());
}

#[test]
fn slice_variants_agree_with_python() {
    let mut index = 0;
    while index < vectors::ROUND_TRIPS.len() {
        let (payload, text) = vectors::ROUND_TRIPS[index];
        if payload.len() == 32 {
            let mut decoded = [0u8; 32];
            assert!(decode_to_slice(text, &mut decoded).is_ok());
            assert!(same_bytes(&decoded, payload));
            let mut encoded = [0u8; 64];
            assert!(encode_to_slice(payload, &mut encoded).is_ok());
            assert!(same_bytes(&encoded, text));
            let mut short = [0u8; 31];
            assert!(decode_to_slice(text, &mut short) == Err(Error::InvalidLength));
            let mut narrow = [0u8; 63];
            assert!(encode_to_slice(payload, &mut narrow) == Err(Error::InvalidLength));
        }
        index += 1;
    }
}

#[test]
fn quantities_match_python() {
    let mut index = 0;
    while index < vectors::QUANTITIES.len() {
        let (value, text) = vectors::QUANTITIES[index];
        let mut encoded = Vec::new();
        encode_quantity_u64(value, &mut encoded);
        assert!(same_bytes(encoded.as_slice(), text));
        assert!(decode_quantity_u64(text) == Ok(value));
        index += 1;
    }
    let mut index = 0;
    while index < vectors::QUANTITY_ACCEPTED.len() {
        let (text, value) = vectors::QUANTITY_ACCEPTED[index];
        assert!(decode_quantity_u64(text) == Ok(value));
        index += 1;
    }
}

#[test]
fn rejects_malformed_quantities() {
    let mut index = 0;
    while index < vectors::QUANTITY_REJECTED.len() {
        assert!(decode_quantity_u64(vectors::QUANTITY_REJECTED[index]).is_err());
        index += 1;
    }
    assert!(decode_quantity_u64(b"0x") == Err(Error::EmptyQuantity));
    assert!(decode_quantity_u64(b"0x00") == Err(Error::LeadingZero));
    assert!(decode_quantity_u64(b"1") == Err(Error::MissingPrefix));
    assert!(decode_quantity_u64(b"0x10000000000000000") == Err(Error::Overflow));
}

#[test]
fn every_length_and_every_digit_is_read_as_the_standard_library_reads_it() {
    let mut bytes: Vec<u8> = Vec::new();
    while bytes.len() < 140 {
        let mut text: Vec<u8> = vec![b'<'];
        super::encode_into(&bytes, &mut text);
        let expected: String = bytes.iter().map(|byte| format!("{:02x}", byte)).collect();
        assert!(text[0] == b'<' && &text[1..] == expected.as_bytes());
        assert!(super::decode(&text[1..]) == Ok(bytes.clone()));
        let mut upper = vec![0u8; bytes.len()];
        assert!(super::decode_to_slice(expected.to_uppercase().as_bytes(), &mut upper) == Ok(()) && upper == bytes);
        bytes.push((bytes.len() as u8).wrapping_mul(181).wrapping_add(7));
    }
    for size in [9usize, 32, 47, 70] {
        for at in 0..2 * size {
            let mut text = vec![b'0'; 2 * size];
            for digit in 0..=255u8 {
                text[at] = digit;
                let mut out: Vec<u8> = vec![0xee];
                let decoded = super::decode_into(&text, &mut out);
                match (digit as char).to_digit(16) {
                    Some(value) => {
                        assert!(decoded == Ok(()) && out.len() == size + 1);
                        for (index, byte) in out[1..].iter().enumerate() {
                            let expected = if index != at / 2 { 0 } else if at % 2 == 0 { 16 * value as u8 } else { value as u8 };
                            assert!(*byte == expected);
                        }
                    }
                    None => {
                        let expected = if at == 1 && (digit == b'x' || digit == b'X') { Ok(()) } else { Err(super::Error::InvalidDigit) };
                        assert!(decoded == expected && (expected.is_ok() || out == [0xee]));
                    }
                }
            }
        }
    }
}
