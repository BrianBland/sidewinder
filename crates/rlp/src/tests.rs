use crate::decode_exact;
use crate::decode_header;
use crate::encode_be_trimmed;
use crate::encode_bytes;
use crate::encode_list_header;
use crate::encode_u64;
use crate::encoded_len_be_trimmed;
use crate::encoded_len_bytes;
use crate::encoded_len_list;
use crate::encoded_len_u64;
use crate::vectors;
use crate::Encoder;
use crate::Error;
use crate::Rlp;

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < left.len() {
        if left[i] != right[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn hex_digit(nibble: u8) -> u8 {
    if nibble < 10 {
        48 + nibble
    } else {
        87 + nibble
    }
}

fn describe(item: &Rlp, out: &mut Vec<u8>) -> Result<(), Error> {
    if !item.is_list() {
        let bytes = item.as_bytes()?;
        out.push(120);
        let mut i: usize = 0;
        while i < bytes.len() {
            out.push(hex_digit(bytes[i] >> 4));
            out.push(hex_digit(bytes[i] & 15));
            i += 1;
        }
        return Ok(());
    }
    out.push(91);
    let mut cursor = item.items()?;
    let mut first = true;
    loop {
        match cursor.next() {
            None => {
                break;
            }
            Some(Err(error)) => {
                return Err(error);
            }
            Some(Ok(child)) => {
                if !first {
                    out.push(44);
                }
                first = false;
                describe(&child, out)?;
            }
        }
    }
    out.push(93);
    Ok(())
}

fn describe_input(input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let item = decode_exact(input)?;
    describe(&item, out)
}

fn reencode_with_markers(item: &Rlp, encoder: &mut Encoder) -> Result<(), Error> {
    if !item.is_list() {
        encoder.put_bytes(item.as_bytes()?);
        return Ok(());
    }
    let marker = encoder.begin_list();
    let mut cursor = item.items()?;
    loop {
        match cursor.next() {
            None => {
                break;
            }
            Some(Err(error)) => {
                return Err(error);
            }
            Some(Ok(child)) => {
                reencode_with_markers(&child, encoder)?;
            }
        }
    }
    encoder.end_list(marker);
    Ok(())
}

fn precomputed_len(item: &Rlp) -> Result<usize, Error> {
    if !item.is_list() {
        return Ok(encoded_len_bytes(item.as_bytes()?));
    }
    Ok(encoded_len_list(precomputed_payload_len(item)?))
}

fn precomputed_payload_len(item: &Rlp) -> Result<usize, Error> {
    let mut cursor = item.items()?;
    let mut total: usize = 0;
    loop {
        match cursor.next() {
            None => {
                return Ok(total);
            }
            Some(Err(error)) => {
                return Err(error);
            }
            Some(Ok(child)) => {
                total += precomputed_len(&child)?;
            }
        }
    }
}

fn reencode_with_precomputed_lengths(item: &Rlp, out: &mut Vec<u8>) -> Result<(), Error> {
    if !item.is_list() {
        encode_bytes(out, item.as_bytes()?);
        return Ok(());
    }
    encode_list_header(out, precomputed_payload_len(item)?);
    let mut cursor = item.items()?;
    loop {
        match cursor.next() {
            None => {
                return Ok(());
            }
            Some(Err(error)) => {
                return Err(error);
            }
            Some(Ok(child)) => {
                reencode_with_precomputed_lengths(&child, out)?;
            }
        }
    }
}

#[test]
fn valid_vectors_decode_to_the_described_structure() {
    let mut i: usize = 0;
    while i < vectors::VALID.len() {
        let (description, count, encoded) = vectors::VALID[i];
        let mut rendered: Vec<u8> = Vec::new();
        assert!(describe_input(encoded, &mut rendered) == Ok(()));
        assert!(same_bytes(rendered.as_slice(), description.as_bytes()));
        let item = decode_exact(encoded).unwrap();
        assert!(same_bytes(item.raw(), encoded));
        if count < 0 {
            assert!(!item.is_list());
            assert!(item.item_count() == Err(Error::ExpectedList));
        } else {
            assert!(item.is_list());
            assert!(item.item_count() == Ok(count as usize));
            assert!(item.as_bytes().is_err());
        }
        i += 1;
    }
}

#[test]
fn valid_vectors_reencode_identically_with_markers() {
    let mut encoder = Encoder::new();
    let mut i: usize = 0;
    while i < vectors::VALID.len() {
        let (_, _, encoded) = vectors::VALID[i];
        let item = decode_exact(encoded).unwrap();
        encoder.clear();
        encoder.put_u64(0x1234);
        assert!(reencode_with_markers(&item, &mut encoder) == Ok(()));
        let produced = encoder.as_slice();
        assert!(produced.len() == encoded.len() + 3);
        assert!(same_bytes(&produced[3..], encoded));
        assert!(same_bytes(&produced[..3], &[0x82, 0x12, 0x34]));
        i += 1;
    }
}

#[test]
fn valid_vectors_reencode_identically_with_precomputed_lengths() {
    let mut i: usize = 0;
    while i < vectors::VALID.len() {
        let (_, _, encoded) = vectors::VALID[i];
        let item = decode_exact(encoded).unwrap();
        assert!(precomputed_len(&item) == Ok(encoded.len()));
        let mut out: Vec<u8> = Vec::new();
        assert!(reencode_with_precomputed_lengths(&item, &mut out) == Ok(()));
        assert!(same_bytes(out.as_slice(), encoded));
        i += 1;
    }
}

#[test]
fn valid_vectors_decode_at_an_offset() {
    let mut i: usize = 0;
    while i < vectors::VALID.len() {
        let (_, _, encoded) = vectors::VALID[i];
        let mut shifted: Vec<u8> = Vec::new();
        shifted.push(0xc0);
        shifted.push(0x7f);
        shifted.extend_from_slice(encoded);
        shifted.push(0x80);
        let at_zero = decode_header(encoded, 0).unwrap();
        let at_two = decode_header(shifted.as_slice(), 2).unwrap();
        assert!(at_two.list == at_zero.list);
        assert!(at_two.payload_len == at_zero.payload_len);
        assert!(at_two.payload_offset == at_zero.payload_offset + 2);
        assert!(at_two.end() == encoded.len() + 2);
        assert!(decode_header(shifted.as_slice(), shifted.len()) == Err(Error::InputTooShort));
        i += 1;
    }
}

#[test]
fn invalid_vectors_are_rejected_with_the_expected_error() {
    let mut i: usize = 0;
    while i < vectors::INVALID.len() {
        let (_, encoded, expected) = vectors::INVALID[i];
        let mut rendered: Vec<u8> = Vec::new();
        assert!(describe_input(encoded, &mut rendered) == Err(expected));
        i += 1;
    }
}

#[test]
fn u64_vectors_round_trip() {
    let mut i: usize = 0;
    while i < vectors::U64.len() {
        let (value, encoded) = vectors::U64[i];
        let mut out: Vec<u8> = Vec::new();
        encode_u64(&mut out, value);
        assert!(same_bytes(out.as_slice(), encoded));
        assert!(encoded_len_u64(value) == encoded.len());
        assert!(decode_exact(encoded).unwrap().as_u64() == Ok(value));
        let wide = value.to_be_bytes();
        let mut trimmed: Vec<u8> = Vec::new();
        encode_be_trimmed(&mut trimmed, &wide);
        assert!(same_bytes(trimmed.as_slice(), encoded));
        assert!(encoded_len_be_trimmed(&wide) == encoded.len());
        i += 1;
    }
}

#[test]
fn non_canonical_u64_is_rejected() {
    let mut i: usize = 0;
    while i < vectors::INVALID_U64.len() {
        let (encoded, expected) = vectors::INVALID_U64[i];
        assert!(decode_exact(encoded).unwrap().as_u64() == Err(expected));
        i += 1;
    }
}

#[test]
fn u256_vectors_round_trip() {
    let mut i: usize = 0;
    while i < vectors::U256.len() {
        let (word, encoded) = vectors::U256[i];
        let mut out: Vec<u8> = Vec::new();
        encode_be_trimmed(&mut out, &word);
        assert!(same_bytes(out.as_slice(), encoded));
        assert!(encoded_len_be_trimmed(&word) == encoded.len());
        let decoded = decode_exact(encoded).unwrap().as_u256_bytes().unwrap();
        assert!(same_bytes(&decoded, &word));
        i += 1;
    }
}

#[test]
fn non_canonical_u256_is_rejected() {
    let mut i: usize = 0;
    while i < vectors::INVALID_U256.len() {
        let (encoded, expected) = vectors::INVALID_U256[i];
        assert!(decode_exact(encoded).unwrap().as_u256_bytes() == Err(expected));
        i += 1;
    }
}

#[test]
fn fixed_width_accessors_check_the_length() {
    let mut i: usize = 0;
    while i < vectors::FIXED_WIDTH.len() {
        let (encoded, is_string, is_address, is_hash) = vectors::FIXED_WIDTH[i];
        let item = decode_exact(encoded).unwrap();
        let wrong = if is_string { Error::WrongLength } else { Error::ExpectedString };
        match item.as_address() {
            Ok(address) => {
                assert!(is_address);
                assert!(same_bytes(&address, item.payload()));
            }
            Err(error) => {
                assert!(!is_address);
                assert!(error == wrong);
            }
        }
        match item.as_hash() {
            Ok(hash) => {
                assert!(is_hash);
                assert!(same_bytes(&hash, item.payload()));
            }
            Err(error) => {
                assert!(!is_hash);
                assert!(error == wrong);
            }
        }
        i += 1;
    }
}

#[test]
fn bool_vectors_decode() {
    let mut i: usize = 0;
    while i < vectors::BOOL.len() {
        let (encoded, code) = vectors::BOOL[i];
        let decoded = decode_exact(encoded).unwrap().as_bool();
        if code == 0 {
            assert!(decoded == Ok(false));
        } else if code == 1 {
            assert!(decoded == Ok(true));
        } else {
            assert!(decoded == Err(Error::InvalidBool));
        }
        i += 1;
    }
}
