use crate::vectors::BYTE_LISTS;
use crate::vectors::BYTE_VECTORS;
use crate::vectors::LISTS;
use crate::vectors::LIST_VERDICTS;
use crate::vectors::MERKLE;
use crate::vectors::MIX;
use crate::vectors::PART_VERDICTS;
use crate::vectors::PATTERNS;
use crate::Error;
use crate::VariableList;

fn hex_digit(character: u8) -> u8 {
    if character >= 0x30 && character <= 0x39 {
        return character - 0x30;
    }
    character - 0x61 + 10
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(digits.len() / 2);
    let mut i: usize = 0;
    while i + 1 < digits.len() {
        out.push((hex_digit(digits[i]) << 4) | hex_digit(digits[i + 1]));
        i += 2;
    }
    out
}

fn word(text: &str) -> [u8; 32] {
    let bytes = unhex(text);
    let mut out = [0u8; 32];
    let mut i: usize = 0;
    while i < 32 {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

fn pattern(seed: u64, length: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(length + 32);
    let mut counter: u64 = 0;
    while out.len() < length {
        let mut block: Vec<u8> = Vec::with_capacity(16);
        block.extend_from_slice(seed.to_le_bytes().as_slice());
        block.extend_from_slice(counter.to_le_bytes().as_slice());
        let digest = sha256::sha256(block.as_slice());
        let mut i: usize = 0;
        while i < 32 && out.len() < length {
            out.push(digest[i]);
            i += 1;
        }
        counter += 1;
    }
    out
}

fn verdict_name(result: Result<(), Error>) -> &'static str {
    match result {
        Ok(()) => "Ok",
        Err(Error::Truncated) => "Truncated",
        Err(Error::OffsetIntoFixedPart) => "OffsetIntoFixedPart",
        Err(Error::OffsetSkipsBytes) => "OffsetSkipsBytes",
        Err(Error::OffsetsDecreasing) => "OffsetsDecreasing",
        Err(Error::OffsetOutOfBounds) => "OffsetOutOfBounds",
        Err(Error::ListOffsetsMisaligned) => "ListOffsetsMisaligned",
        Err(Error::TooManyItems) => "TooManyItems",
        Err(Error::LengthNotMultipleOfItem) => "LengthNotMultipleOfItem",
        Err(Error::TooLong) => "TooLong",
    }
}

#[test]
fn pattern_helper_matches_generator() {
    for case in PATTERNS {
        assert_eq!(pattern(case.0, case.1), unhex(case.2));
    }
}

#[test]
fn merkleize_matches_recursive_reference() {
    for case in MERKLE {
        let data = pattern(1000 + case.0 as u64, 32 * case.0);
        let chunks = crate::pack_bytes(data.as_slice());
        assert_eq!(chunks.len(), case.0);
        assert_eq!(crate::merkleize(chunks.as_slice(), case.1), Some(word(case.2)));
    }
}

#[test]
fn merkleize_rejects_chunks_over_limit() {
    let data = pattern(1, 96);
    let chunks = crate::pack_bytes(data.as_slice());
    assert_eq!(crate::merkleize(chunks.as_slice(), 2), None);
    assert_eq!(crate::root_of_byte_list(data.as_slice(), 95), None);
    assert_eq!(crate::root_of_list(chunks.as_slice(), 2), None);
}

#[test]
fn mix_in_length_matches_reference() {
    for case in MIX {
        assert_eq!(crate::mix_in_length(&word(case.0), case.1), word(case.2));
    }
}

#[test]
fn byte_list_roots_match_reference() {
    for case in BYTE_LISTS {
        let data = pattern(2000 + case.0 as u64, case.0);
        assert_eq!(crate::root_of_byte_list(data.as_slice(), case.1), Some(word(case.2)));
    }
}

#[test]
fn byte_vector_roots_match_reference() {
    for case in BYTE_VECTORS {
        let data = pattern(3000 + case.0 as u64, case.0);
        assert_eq!(crate::root_of_byte_vector(data.as_slice()), word(case.1));
    }
}

#[test]
fn variable_lists_decode_and_reencode() {
    for case in LISTS {
        let encoded = unhex(case.0);
        let list = VariableList::decode(encoded.as_slice(), 64).unwrap();
        assert_eq!(list.len(), case.1.len());
        let mut items: Vec<&[u8]> = Vec::new();
        list.collect(&mut items);
        assert_eq!(items.len(), case.1.len());
        let mut index: usize = 0;
        while index < items.len() {
            assert_eq!(items[index], unhex(case.1[index]).as_slice());
            assert_eq!(list.get(index), Some(items[index]));
            index += 1;
        }
        assert_eq!(list.get(items.len()), None);
        let mut again: Vec<u8> = Vec::new();
        crate::put_variable_list(&mut again, items.len(), |index, out| -> Result<(), ()> { out.extend_from_slice(items[index]); Ok(()) }).unwrap();
        assert_eq!(again, encoded);
    }
}

#[test]
fn variable_list_verdicts_match_reference() {
    for case in LIST_VERDICTS {
        let encoded = unhex(case.0);
        let result = match VariableList::decode(encoded.as_slice(), case.1) {
            Ok(list) => {
                let mut total: usize = 0;
                let mut index: usize = 0;
                while index < list.len() {
                    total += list.get(index).unwrap().len();
                    index += 1;
                }
                assert_eq!(total + 4 * list.len(), encoded.len());
                Ok(())
            }
            Err(error) => Err(error),
        };
        assert_eq!(verdict_name(result), case.2);
    }
}

#[test]
fn container_part_verdicts_match_reference() {
    for case in PART_VERDICTS {
        let result = match crate::variable_parts(case.0, case.1, &case.2) {
            Ok(parts) => {
                assert_eq!(parts[0].offset, case.1);
                assert_eq!(parts[0].end(), parts[1].offset);
                assert_eq!(parts[1].end(), parts[2].offset);
                assert_eq!(parts[2].end(), case.0);
                Ok(())
            }
            Err(error) => Err(error),
        };
        assert_eq!(verdict_name(result), case.3);
    }
}

#[test]
fn scalar_reads_reject_truncation() {
    let data = pattern(77, 40);
    assert_eq!(crate::uint64(data.as_slice(), 33), Err(Error::Truncated));
    assert_eq!(crate::offset(data.as_slice(), 37), Err(Error::Truncated));
    assert_eq!(crate::uint256_be(data.as_slice(), 9), Err(Error::Truncated));
    assert_eq!(crate::fixed::<20>(data.as_slice(), 21), Err(Error::Truncated));
    assert_eq!(crate::slice(data.as_slice(), usize::MAX, 2), Err(Error::Truncated));
    assert_eq!(crate::slice(data.as_slice(), 2, usize::MAX), Err(Error::Truncated));
    assert_eq!(crate::fixed_item_count(88, 44, 1), Err(Error::TooManyItems));
    assert_eq!(crate::fixed_item_count(87, 44, 16), Err(Error::LengthNotMultipleOfItem));
    assert_eq!(crate::fixed_item_count(88, 44, 16), Ok(2));
}

#[test]
fn scalar_round_trips_through_generated_roots() {
    let data = pattern(78, 32);
    let big_endian = crate::uint256_be(data.as_slice(), 0).unwrap();
    let mut again: Vec<u8> = Vec::new();
    crate::put_uint256_be(&mut again, &big_endian);
    assert_eq!(again, data);
    assert_eq!(crate::root_of_uint256_be(&big_endian).as_slice(), data.as_slice());
    let value = crate::uint64(data.as_slice(), 3).unwrap();
    let mut encoded: Vec<u8> = Vec::new();
    crate::put_uint64(&mut encoded, value);
    assert_eq!(encoded.as_slice(), &data.as_slice()[3..11]);
    assert_eq!(&crate::root_of_uint64(value).as_slice()[0..8], &data.as_slice()[3..11]);
}
