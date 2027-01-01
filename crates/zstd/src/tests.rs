use crate::dictionary::Dictionary;
use crate::encode::{write_size, Encoder, Past};
use crate::frame::Decoder;
use crate::vectors;
use crate::{Error, decompress};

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

fn bare(frame: &[u8], size: usize) -> Vec<u8> {
    let (flags, mut out) = (frame[4] as usize, Vec::new());
    let (single, checked) = (flags >> 5 & 1, flags >> 2 & 1);
    let start = 5 + (1 - single) + [0, 1, 2, 4][flags & 3] + [single, 2, 4, 8][flags >> 6];
    write_size(size, &mut out);
    out.extend_from_slice(&frame[start..frame.len() - checked * 4]);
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
        let result = decoder.decompress(&bare(&unhex(compressed), expected.len() / 2), pick(&all, *dictionary), NO_LIMIT, &mut out);
        assert_eq!(result, Ok(()), "{}", name);
        assert_eq!(&out[..6], b"prefix", "{}", name);
        assert!(out[6..] == unhex(expected)[..], "{}", name);
    }
}

#[test]
fn large_frames_match_reference_length_and_edges() {
    let mut decoder = Decoder::new();
    for (name, compressed, length, head, tail) in vectors::LARGE {
        let mut out = Vec::new();
        let result = decoder.decompress(&bare(&unhex_chunks(compressed), *length), None, NO_LIMIT, &mut out);
        assert_eq!(result, Ok(()), "{}", name);
        assert_eq!(out.len(), *length, "{}", name);
        assert!(out[..32] == unhex(head)[..], "{}", name);
        assert!(out[out.len() - 32..] == unhex(tail)[..], "{}", name);
    }
}

#[test]
fn every_truncation_is_rejected() {
    let all = dictionaries();
    for (name, dictionary, compressed, expected) in vectors::CASES {
        let packed = bare(&unhex(compressed), expected.len() / 2);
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
fn no_flipped_bit_makes_more_than_the_limit() {
    let all = dictionaries();
    for (name, dictionary, compressed, expected) in vectors::CASES {
        let packed = bare(&unhex(compressed), expected.len() / 2);
        if packed.len() > 700 {
            continue;
        }
        let mut bit = 0;
        while bit < packed.len() * 8 {
            let mut damaged = packed.clone();
            damaged[bit / 8] ^= 1 << (bit % 8);
            let mut out = Vec::new();
            let result = decompress(&damaged, pick(&all, *dictionary), 1 << 20, &mut out);
            assert!(result.is_err() || out.len() <= 1 << 20, "{} {}", name, bit);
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
        let packed = bare(&unhex(compressed), expected.len() / 2);
        let mut out = Vec::new();
        let result = decompress(&packed, pick(&all, *dictionary), wanted.len() - 1, &mut out);
        assert_eq!(result, Err(Error::OutputTooLarge), "{}", name);
        let mut exact = Vec::new();
        assert_eq!(decompress(&packed, pick(&all, *dictionary), wanted.len(), &mut exact), Ok(()), "{}", name);
    }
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

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn prose(size: usize, seed: u64) -> Vec<u8> {
    let (mut state, mut out) = (seed, Vec::new());
    while out.len() < size {
        let (kind, length) = (next(&mut state) % 4, next(&mut state) as usize % 90 + 1);
        for at in 0..length {
            out.push(match kind {
                0 => next(&mut state) as u8,
                1 => 0,
                2 if out.len() > 700 => out[out.len() - 1 - (seed as usize + length * 7) % 600],
                _ => b'a' + (next(&mut state) % 5 * (at as u64 % 3)) as u8,
            });
        }
    }
    out.truncate(size);
    out
}

#[test]
fn encoded_frames_decode_to_the_same_bytes() {
    let (mut encoder, mut decoder) = (Encoder::new(), Decoder::new());
    let sizes = [0, 1, 2, 3, 4, 5, 31, 32, 33, 63, 255, 256, 257, 1023, 1024, 4095, 4096, 20_000, 65_791, 65_792, 131_071, 131_072, 131_073, 400_000];
    let history = prose(90_000, 5);
    let samples: Vec<Vec<u8>> = (0..40).map(|seed| prose(2_000, seed + 50)).collect();
    let trained = Past::trained(history.clone(), &samples);
    let learned = Dictionary::parse(&trained.dictionary()).unwrap();
    assert!(trained.dictionary().ends_with(&history));
    for (seed, size) in sizes.into_iter().enumerate() {
        let mut input = prose(size, seed as u64 + 9);
        if size > 4_000 {
            input[900..3_900].copy_from_slice(&history[87_000..]);
        }
        for (past, dictionary) in [(None, None), (Some(&trained), Some(&learned))] {
            let (mut packed, mut out) = (Vec::new(), Vec::new());
            encoder.compress(&input, past, &mut packed);
            assert_eq!(decoder.decompress(&packed, dictionary, size, &mut out), Ok(()), "{size}");
            assert!(out == input, "{size}");
            assert!(size < 64 || packed.len() < size, "{size} {}", packed.len());
        }
    }
}

#[test]
fn a_past_read_back_from_its_dictionary_packs_the_same_bytes() {
    let samples: Vec<Vec<u8>> = (0..200).map(|seed| prose(300, seed + 50)).collect();
    let trained = Past::trained(prose(9_000, 5), &samples);
    let (bytes, packed) = (trained.dictionary(), |past: &Past, seed| {
        let mut packed = Vec::new();
        Encoder::new().compress(&prose(2_000, seed), Some(past), &mut packed);
        packed
    });
    let again = Past::parse(&bytes).unwrap();
    assert!(again.dictionary() == bytes);
    assert!((500..600).all(|seed| packed(&again, seed) == packed(&trained, seed)));
    assert!((0..bytes.len() - 9_000).all(|short| Past::parse(&bytes[..short]).is_none()));
}

#[test]
fn a_dictionary_has_content_and_tables_or_nothing() {
    let samples: Vec<Vec<u8>> = (0..200).map(|seed| prose(300, seed + 50)).collect();
    let size = |past: Option<&Past>| {
        let mut packed = Vec::new();
        (500..600).for_each(|seed| Encoder::new().compress(&prose(300, seed), past, &mut packed));
        packed.len()
    };
    let (trained, alone) = (size(Some(&Past::trained(prose(2_000, 5), &samples))), size(None));
    assert!(trained * 6 < alone * 5, "{trained} {alone}");
    let bytes = b"\x37\xa4\x30\xecalso the start of a dictionary";
    assert!(Past::trained(bytes.to_vec(), &[]).dictionary().is_empty());
    assert!((0..8).all(|short| Past::trained(vec![7; short], &samples).dictionary().is_empty()));
    assert!(Dictionary::parse(&Past::trained(bytes.to_vec(), &samples).dictionary()).is_ok());
}

#[test]
fn every_byte_and_uneven_shares_round_trip() {
    let (mut encoder, mut decoder) = (Encoder::new(), Decoder::new());
    for seed in 1..400u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let size = next(&mut state) as usize % 3_000;
        let spread = next(&mut state) % 9 + 1;
        let input: Vec<u8> = (0..size).map(|_| (0..spread).fold(255, |least, _| (next(&mut state) as u8).min(least))).collect();
        let (mut packed, mut out) = (Vec::new(), Vec::new());
        encoder.compress(&input, None, &mut packed);
        assert_eq!(decoder.decompress(&packed, None, size, &mut out), Ok(()), "{seed}");
        assert!(out == input, "{seed}");
    }
}

#[test]
fn a_chosen_dictionary_holds_what_comes_often() {
    let mut state = 77;
    let common: Vec<u8> = (0..900).map(|_| next(&mut state) as u8).collect();
    let mut samples = Vec::new();
    for _ in 0..60 {
        samples.extend((0..3_000).map(|_| next(&mut state) as u8));
        samples.extend_from_slice(&common);
    }
    let chosen = crate::choose(&samples, 8_192);
    assert!(chosen.len() <= 8_192 && chosen.windows(800).any(|piece| piece == &common[50..850]));
    assert!(crate::choose(&common, 8_192) == common && crate::choose(&samples, 0).is_empty());
}
