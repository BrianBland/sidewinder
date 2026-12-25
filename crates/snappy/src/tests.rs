use crate::frame::checksum;
use crate::frame::encode;
use crate::frame::Decoder;
use crate::frame::FrameError;
use crate::vectors::{ENCODED_CASES, GENERATED_CASES, HAND_CASES, HAND_LARGE_CASES, MALFORMED_CASES};
use crate::{SnappyError, compress, decompress, decompressed_len, max_compressed_len};

const GOSSIP_MAX: usize = 10 * 1024 * 1024;
const KIND_RANDOM: u8 = 0;
const KIND_REPETITIVE: u8 = 1;
const KIND_MIXED: u8 = 2;

fn hex_digit(digit: u8) -> u8 {
    if digit >= b'0' && digit <= b'9' {
        digit - b'0'
    } else if digit >= b'a' && digit <= b'f' {
        digit - b'a' + 10
    } else {
        panic!("vector holds a character that is not a lowercase hex digit");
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

fn same_text(left: &str, right: &str) -> bool {
    same_bytes(left.as_bytes(), right.as_bytes())
}

fn error_name(error: SnappyError) -> &'static str {
    match error {
        SnappyError::TruncatedLength => "TruncatedLength",
        SnappyError::LengthOverflow => "LengthOverflow",
        SnappyError::TooLarge => "TooLarge",
        SnappyError::TruncatedTag => "TruncatedTag",
        SnappyError::TruncatedLiteral => "TruncatedLiteral",
        SnappyError::ZeroOffset => "ZeroOffset",
        SnappyError::OffsetBeyondOutput => "OffsetBeyondOutput",
        SnappyError::OutputOverrun => "OutputOverrun",
        SnappyError::LengthMismatch => "LengthMismatch",
    }
}

fn fnv1a64(data: &[u8]) -> u64 {
    let mut value: u64 = 0xcbf2_9ce4_8422_2325;
    let mut index = 0;
    while index < data.len() {
        value = (value ^ (data[index] as u64)).wrapping_mul(0x0000_0100_0000_01b3);
        index += 1;
    }
    value
}

struct Xorshift {
    state: u64,
}

fn next_word(generator: &mut Xorshift) -> u64 {
    let mut state = generator.state;
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    generator.state = state;
    state
}

fn next_byte(generator: &mut Xorshift) -> u8 {
    (next_word(generator) >> 56) as u8
}

fn generate(kind: u8, seed: u64, length: usize) -> Vec<u8> {
    let mut generator = Xorshift { state: seed };
    let mut out: Vec<u8> = Vec::with_capacity(length + 512);
    if kind == KIND_RANDOM {
        while out.len() < length {
            let byte = next_byte(&mut generator);
            out.push(byte);
        }
    } else if kind == KIND_REPETITIVE {
        let period = (next_word(&mut generator) % 97 + 1) as usize;
        let mut unit: Vec<u8> = Vec::with_capacity(period);
        while unit.len() < period {
            let byte = next_byte(&mut generator);
            unit.push(byte);
        }
        while out.len() < length {
            let byte = unit[out.len() % period];
            out.push(byte);
        }
    } else {
        while out.len() < length {
            let draw = next_word(&mut generator);
            let mode = draw % 4;
            if mode == 0 {
                let count = (draw >> 8) % 8 + 1;
                let mut done = 0;
                while done < count {
                    let byte = next_byte(&mut generator);
                    out.push(byte);
                    done += 1;
                }
            } else if mode == 1 {
                let value = ((draw >> 40) & 0xff) as u8;
                let count = (draw >> 8) % 300 + 1;
                let mut done = 0;
                while done < count {
                    out.push(value);
                    done += 1;
                }
            } else if mode == 2 {
                if out.len() > 0 {
                    let reach = if out.len() < 100000 { out.len() as u64 } else { 100000 };
                    let distance = ((draw >> 8) % reach + 1) as usize;
                    let count = (draw >> 40) % 200 + 4;
                    let mut done = 0;
                    while done < count {
                        let byte = out[out.len() - distance];
                        out.push(byte);
                        done += 1;
                    }
                }
            } else {
                let count = (draw >> 8) % 30 + 1;
                let mut done = 0;
                while done < count {
                    let byte = 97 + next_byte(&mut generator) % 4;
                    out.push(byte);
                    done += 1;
                }
            }
        }
        out.truncate(length);
    }
    out
}

fn decodes_to(stream: &[u8], expected: &[u8]) -> bool {
    let mut output: Vec<u8> = Vec::new();
    output.push(0xee);
    match decompress(stream, expected.len(), &mut output) {
        Ok(()) => {}
        Err(_) => return false,
    }
    if !same_bytes(&output, expected) {
        return false;
    }
    match decompressed_len(stream) {
        Ok(length) => length == expected.len(),
        Err(_) => false,
    }
}

fn round_trips(input: &[u8]) -> bool {
    let mut stream: Vec<u8> = Vec::new();
    match compress(input, &mut stream) {
        Ok(()) => {}
        Err(_) => return false,
    }
    if stream.len() > max_compressed_len(input.len()) {
        return false;
    }
    decodes_to(&stream, input)
}

#[test]
fn decodes_python_encoded_inputs() {
    assert!(ENCODED_CASES.len() >= 60);
    for case in ENCODED_CASES {
        let input = unhex(case.1);
        assert!(decodes_to(&unhex(case.2), &input), "{} unblocked", case.0);
        assert!(decodes_to(&unhex(case.3), &input), "{} blocked", case.0);
    }
}

#[test]
fn compressor_matches_python_block_encoder() {
    for case in ENCODED_CASES {
        let input = unhex(case.1);
        let mut stream: Vec<u8> = Vec::new();
        stream.push(0xee);
        assert!(compress(&input, &mut stream).is_ok(), "{}", case.0);
        assert!(same_bytes(&stream, &unhex(case.3)), "{}", case.0);
    }
}

#[test]
fn generated_inputs_against_python() {
    assert!(GENERATED_CASES.len() >= 8);
    for case in GENERATED_CASES {
        let input = generate(case.0, case.1, case.2);
        assert!(input.len() == case.2);
        assert!(fnv1a64(&input) == case.3, "generator kind {} length {}", case.0, case.2);
        assert!(decodes_to(&unhex(case.4), &input), "unblocked kind {} length {}", case.0, case.2);
        assert!(decodes_to(&unhex(case.5), &input), "blocked kind {} length {}", case.0, case.2);
        let mut stream: Vec<u8> = Vec::new();
        assert!(compress(&input, &mut stream).is_ok());
        assert!(same_bytes(&stream, &unhex(case.5)), "compress kind {} length {}", case.0, case.2);
    }
}

#[test]
fn decodes_streams_built_tag_by_tag() {
    assert!(HAND_CASES.len() >= 150);
    for case in HAND_CASES {
        assert!(decodes_to(&unhex(case.1), &unhex(case.2)), "{}", case.0);
    }
}

#[test]
fn decodes_large_streams_built_tag_by_tag() {
    assert!(HAND_LARGE_CASES.len() >= 30);
    for case in HAND_LARGE_CASES {
        let stream = unhex(case.1);
        let mut output: Vec<u8> = Vec::new();
        assert!(decompress(&stream, GOSSIP_MAX, &mut output).is_ok(), "{}", case.0);
        assert!(output.len() == case.2, "{}", case.0);
        assert!(fnv1a64(&output) == case.3, "{}", case.0);
        match decompressed_len(&stream) {
            Ok(length) => assert!(length == case.2, "{}", case.0),
            Err(_) => panic!("{}", case.0),
        }
    }
}

#[test]
fn rejects_malformed_streams() {
    assert!(MALFORMED_CASES.len() >= 60);
    for case in MALFORMED_CASES {
        let stream = unhex(case.1);
        let mut output: Vec<u8> = Vec::new();
        match decompress(&stream, case.2, &mut output) {
            Ok(()) => panic!("{} was accepted", case.0),
            Err(error) => assert!(same_text(error_name(error), case.3), "{} gave {}", case.0, error_name(error)),
        }
    }
}

#[test]
fn header_errors_from_decompressed_len() {
    let mut header_cases = 0;
    for case in MALFORMED_CASES {
        let stream = unhex(case.1);
        let header_error = same_text(case.3, "TruncatedLength") || same_text(case.3, "LengthOverflow");
        match decompressed_len(&stream) {
            Ok(_) => assert!(!header_error, "{}", case.0),
            Err(error) => {
                assert!(header_error, "{}", case.0);
                assert!(same_text(error_name(error), case.3), "{}", case.0);
                header_cases += 1;
            }
        }
    }
    assert!(header_cases >= 10);
}

#[test]
fn every_prefix_of_a_valid_stream_is_rejected() {
    for case in ENCODED_CASES {
        let input = unhex(case.1);
        let stream = unhex(case.2);
        let mut output: Vec<u8> = Vec::new();
        let mut cut = 0;
        while cut < stream.len() {
            assert!(decompress(&stream[0..cut], input.len(), &mut output).is_err(), "{} cut {}", case.0, cut);
            cut += 1;
        }
    }
}

#[test]
fn limit_is_inclusive() {
    for case in ENCODED_CASES {
        let input = unhex(case.1);
        let stream = unhex(case.3);
        let mut output: Vec<u8> = Vec::new();
        assert!(decompress(&stream, input.len(), &mut output).is_ok(), "{}", case.0);
        if input.len() > 0 {
            match decompress(&stream, input.len() - 1, &mut output) {
                Err(SnappyError::TooLarge) => {}
                _ => panic!("{} passed a limit below its length", case.0),
            }
        }
    }
}

#[test]
fn round_trips_every_small_length() {
    let mut length = 0;
    while length < 300 {
        assert!(round_trips(&generate(KIND_RANDOM, 0x7000 + length as u64, length)), "random {}", length);
        assert!(round_trips(&generate(KIND_REPETITIVE, 0x8000 + length as u64, length)), "repetitive {}", length);
        assert!(round_trips(&generate(KIND_MIXED, 0x9000 + length as u64, length)), "mixed {}", length);
        length += 1;
    }
}

#[test]
fn round_trips_around_block_boundaries() {
    let lengths: [usize; 14] =
        [1000, 4095, 16384, 65521, 65535, 65536, 65537, 65540, 70000, 131071, 131072, 131073, 199999, 200000];
    let mut index = 0;
    while index < lengths.len() {
        let length = lengths[index];
        index += 1;
        assert!(round_trips(&generate(KIND_RANDOM, 0xa000 + length as u64, length)), "random {}", length);
        assert!(round_trips(&generate(KIND_REPETITIVE, 0xb000 + length as u64, length)), "repetitive {}", length);
        assert!(round_trips(&generate(KIND_MIXED, 0xc000 + length as u64, length)), "mixed {}", length);
    }
}

#[test]
fn round_trips_zero_runs() {
    let lengths: [usize; 12] = [1, 3, 4, 5, 67, 68, 69, 72, 131, 132, 65536, 200000];
    let mut index = 0;
    while index < lengths.len() {
        let length = lengths[index];
        index += 1;
        let mut zeros: Vec<u8> = Vec::new();
        zeros.resize(length, 0u8);
        assert!(round_trips(&zeros), "{}", length);
    }
}

fn unframed(input: &[u8], wanted: usize, step: usize) -> Result<Vec<u8>, FrameError> {
    let mut decoder = Decoder::new(wanted);
    let mut held: Vec<u8> = Vec::new();
    let mut at: usize = 0;
    while at < input.len() && !decoder.is_done() {
        let end = if at + step > input.len() { input.len() } else { at + step };
        held.extend_from_slice(&input[at..end]);
        let used = decoder.feed(held.as_slice())?;
        held = held[used..].to_vec();
        at = end;
    }
    if decoder.is_done() && held.is_empty() && at == input.len() { Ok(decoder.plain) } else { Err(FrameError::Length) }
}

#[test]
fn the_frame_checksum_is_masked_castagnoli() {
    let mut bytes = [0u8; 32];
    assert!(checksum(&bytes) == 0x8a91_36aau32.rotate_right(15).wrapping_add(0xa282_ead8));
    bytes = [0xff; 32];
    assert!(checksum(&bytes) == 0x62a8_ab43u32.rotate_right(15).wrapping_add(0xa282_ead8));
    assert!(checksum(b"123456789") == 0xe306_9283u32.rotate_right(15).wrapping_add(0xa282_ead8));
}

#[test]
fn frames_survive_any_split_and_no_damage() {
    let mut length: usize = 1;
    while length < 200_000 {
        let plain = generate((length % 4) as u8, length as u64, length);
        let mut framed: Vec<u8> = Vec::new();
        encode(plain.as_slice(), &mut framed);
        assert!(unframed(framed.as_slice(), length, 1000).unwrap() == plain);
        assert!(unframed(framed.as_slice(), length, framed.len()).unwrap() == plain);
        assert!(unframed(framed.as_slice(), length + 1, 1000).is_err());
        assert!(unframed(framed.as_slice(), length - 1, 1000).is_err());
        assert!(unframed(&framed[..framed.len() - 1], length, 1000).is_err());
        let place = 10 + (length * 7) % (framed.len() - 10);
        framed[place] ^= 0x10;
        assert!(unframed(framed.as_slice(), length, 1000).is_err());
        length = length * 3 + 1;
    }
}

#[test]
fn skippable_chunks_survive_byte_by_byte_feeding() {
    let plain = b"hello snappy framed stream";
    let mut framed: Vec<u8> = Vec::new();
    encode(plain.as_slice(), &mut framed);
    let mut stream: Vec<u8> = framed[..10].to_vec();
    stream.extend_from_slice(&[0x80, 20, 0, 0]);
    stream.extend_from_slice(&[0xaa; 20]);
    stream.extend_from_slice(&framed[10..]);
    assert!(unframed(stream.as_slice(), plain.len(), stream.len()).unwrap() == plain.to_vec());
    assert!(unframed(stream.as_slice(), plain.len(), 1).unwrap() == plain.to_vec());
    let mut many: Vec<u8> = framed[..10].to_vec();
    let mut count: usize = 0;
    while count < 16 {
        many.extend_from_slice(&[0x80, 2, 0, 0, 1, 2]);
        count += 1;
    }
    let mut too_many = many.clone();
    too_many.extend_from_slice(&[0x80, 2, 0, 0, 1, 2]);
    many.extend_from_slice(&framed[10..]);
    too_many.extend_from_slice(&framed[10..]);
    assert!(unframed(many.as_slice(), plain.len(), 1).unwrap() == plain.to_vec());
    assert!(unframed(too_many.as_slice(), plain.len(), 1) == Err(FrameError::Overlong));
}
