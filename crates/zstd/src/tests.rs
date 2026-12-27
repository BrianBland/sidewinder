use crate::dictionary::Dictionary;
use crate::frame::Decoder;
use crate::vectors;
use crate::xxhash::xxh64;
use crate::{Error, decompress, le32};

const NO_LIMIT: usize = 1 << 30;

fn nibble(digit: u8) -> u8 {
    if digit >= b'a' { digit - b'a' + 10 } else { digit - b'0' }
}

fn unhex_into(digits: &[u8], out: &mut Vec<u8>) {
    let mut at = 0;
    while at + 1 < digits.len() {
        out.push(nibble(digits[at]) << 4 | nibble(digits[at + 1]));
        at += 2;
    }
}

fn unhex(digits: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(digits.len() / 2);
    unhex_into(digits, &mut out);
    out
}

fn unhex_chunks(chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for digits in chunks {
        unhex_into(digits, &mut out);
    }
    out
}

fn dictionaries() -> Vec<Dictionary> {
    let mut out = Vec::new();
    for text in vectors::DICTIONARIES {
        out.push(Dictionary::parse(&unhex(text)).unwrap());
    }
    out
}

fn pick(all: &[Dictionary], index: usize) -> Option<&Dictionary> {
    if index == 0 { None } else { Some(&all[index - 1]) }
}

#[test]
fn small_frames_match_reference_output() {
    let all = dictionaries();
    assert!(all[0].has_entropy);
    assert!(!all[1].has_entropy);
    let mut decoder = Decoder::new();
    for (name, dictionary, compressed, expected) in vectors::CASES {
        let mut out = Vec::new();
        out.extend_from_slice(b"prefix");
        let result = decoder.decompress(&unhex(compressed), pick(&all, *dictionary), NO_LIMIT, &mut out);
        assert_eq!(result, Ok(()), "{}", name);
        assert_eq!(&out[..6], b"prefix", "{}", name);
        assert!(out[6..] == unhex(expected)[..], "{}", name);
    }
}

#[test]
fn large_frames_match_reference_length_edges_and_checksum() {
    let mut decoder = Decoder::new();
    for (name, compressed, length, head, tail) in vectors::LARGE {
        let mut out = Vec::new();
        let result = decoder.decompress(&unhex_chunks(compressed), None, NO_LIMIT, &mut out);
        assert_eq!(result, Ok(()), "{}", name);
        assert_eq!(out.len(), *length, "{}", name);
        assert!(out[..32] == unhex(head)[..], "{}", name);
        assert!(out[out.len() - 32..] == unhex(tail)[..], "{}", name);
    }
}

#[test]
fn frame_checksum_field_is_reference_xxh64_of_content() {
    let mut checked = 0;
    for (name, dictionary, compressed, expected) in vectors::CASES {
        let packed = unhex(compressed);
        if *dictionary != 0 || packed[4] & 0x04 == 0 || *name == "two_frames" || *name == "skippable" {
            continue;
        }
        let stored = le32(&packed, packed.len() - 4);
        assert_eq!(xxh64(&unhex(expected), 0) as u32, stored, "{}", name);
        checked += 1;
    }
    assert!(checked >= 8);
}

#[test]
fn every_truncation_is_rejected() {
    let all = dictionaries();
    for (name, dictionary, compressed, _) in vectors::CASES {
        if *name == "two_frames" || *name == "skippable" {
            continue;
        }
        let packed = unhex(compressed);
        let mut length = 0;
        while length < packed.len() {
            let mut out = Vec::new();
            let result = decompress(&packed[..length], pick(&all, *dictionary), NO_LIMIT, &mut out);
            assert!(result.is_err(), "{} {}", name, length);
            length += 1;
        }
    }
}

#[test]
fn every_bit_flip_fails_or_preserves_content() {
    let all = dictionaries();
    for (name, dictionary, compressed, expected) in vectors::CASES {
        let packed = unhex(compressed);
        if packed.len() > 700 {
            continue;
        }
        let wanted = unhex(expected);
        let mut bit = 0;
        while bit < packed.len() * 8 {
            let mut damaged = packed.clone();
            damaged[bit / 8] ^= 1 << (bit % 8);
            let mut out = Vec::new();
            let result = decompress(&damaged, pick(&all, *dictionary), 1 << 20, &mut out);
            if result.is_ok() && packed[4] & 0x04 != 0 && *name != "skippable" {
                assert!(out == wanted, "{} {}", name, bit);
            }
            bit += 1;
        }
    }
}

#[test]
fn output_limit_is_enforced() {
    let all = dictionaries();
    for (name, dictionary, compressed, expected) in vectors::CASES {
        let wanted = unhex(expected);
        if wanted.len() == 0 {
            continue;
        }
        let packed = unhex(compressed);
        let mut out = Vec::new();
        let result = decompress(&packed, pick(&all, *dictionary), wanted.len() - 1, &mut out);
        assert_eq!(result, Err(Error::OutputTooLarge), "{}", name);
        let mut exact = Vec::new();
        assert_eq!(decompress(&packed, pick(&all, *dictionary), wanted.len(), &mut exact), Ok(()), "{}", name);
    }
}

#[test]
fn dictionary_frames_need_their_dictionary() {
    let all = dictionaries();
    let mut seen = 0;
    for (name, dictionary, compressed, _) in vectors::CASES {
        if *dictionary != 1 {
            continue;
        }
        let packed = unhex(compressed);
        let mut out = Vec::new();
        assert_eq!(decompress(&packed, None, NO_LIMIT, &mut out), Err(Error::DictionaryMismatch), "{}", name);
        assert_eq!(decompress(&packed, Some(&all[1]), NO_LIMIT, &mut out), Err(Error::DictionaryMismatch), "{}", name);
        seen += 1;
    }
    assert!(seen >= 6);
}

#[test]
fn truncated_dictionaries_never_parse_as_entropy_dictionaries_with_content() {
    let full = unhex(vectors::DICTIONARIES[0]);
    let whole = Dictionary::parse(&full).unwrap();
    let header = full.len() - whole.content.len();
    let mut length = 8;
    while length < header {
        assert!(Dictionary::parse(&full[..length]).is_err(), "{}", length);
        length += 1;
    }
}

#[test]
fn a_table_whose_spread_leaves_states_without_a_symbol_is_refused() {
    let mut table = crate::fse::FseTable::new();
    assert!(table.build(&[0, 8], 3).is_err());
    assert!(table.build(&[0, 2], 1).is_err());
    assert!(table.build(&[8], 3).is_ok());
}
