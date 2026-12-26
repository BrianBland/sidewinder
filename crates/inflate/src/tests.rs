use crate::adler32;
use crate::decompress_raw;
use crate::decompress_zlib;
use crate::vectors::ADLER_RUN_CASES;
use crate::vectors::INVALID_RAW_CASES;
use crate::vectors::MUTATED_CASES;
use crate::vectors::PLAINS;
use crate::vectors::RAW_CASES;
use crate::vectors::RUN_CASES;
use crate::vectors::ZLIB_CASES;
use crate::Error;
use crate::Stream;
use crate::WINDOW;
use crate::forget;

const NO_LIMIT: usize = 100000000;
const EXHAUSTIVE_PREFIX_LENGTH: usize = 400;

fn same(left: &[u8], right: &[u8]) -> bool {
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

fn starts_with(whole: &[u8], prefix: &[u8]) -> bool {
    if prefix.len() > whole.len() {
        return false;
    }
    same(&whole[0..prefix.len()], prefix)
}

fn consumed_all(result: Result<usize, Error>, length: usize) -> bool {
    match result {
        Ok(consumed) => consumed == length,
        Err(_) => false,
    }
}

fn failed_with(result: Result<usize, Error>, expected: Error) -> bool {
    match result {
        Ok(_) => false,
        Err(error) => error == expected,
    }
}

fn failed(result: Result<usize, Error>) -> bool {
    match result {
        Ok(_) => false,
        Err(_) => true,
    }
}

#[test]
fn zlib_streams_match_oracle() {
    let mut output: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < ZLIB_CASES.len() {
        let stream = ZLIB_CASES[case].0;
        let plain = PLAINS[ZLIB_CASES[case].1];
        let result = decompress_zlib(stream, NO_LIMIT, &mut output);
        assert!(consumed_all(result, stream.len()));
        assert!(same(output.as_slice(), plain));
        case += 1;
    }
}

#[test]
fn raw_streams_match_oracle() {
    let mut output: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < RAW_CASES.len() {
        let stream = RAW_CASES[case].0;
        let plain = PLAINS[RAW_CASES[case].1];
        let result = decompress_raw(stream, NO_LIMIT, &mut output);
        assert!(consumed_all(result, stream.len()));
        assert!(same(output.as_slice(), plain));
        case += 1;
    }
}

fn run_matches(output: &[u8], head: &[u8], fill: u8, count: usize, tail: &[u8]) -> bool {
    if output.len() != head.len() + count + tail.len() {
        return false;
    }
    if !starts_with(output, head) {
        return false;
    }
    let mut index = head.len();
    while index < head.len() + count {
        if output[index] != fill {
            return false;
        }
        index += 1;
    }
    same(&output[index..output.len()], tail)
}

#[test]
fn long_runs_match_oracle_and_respect_limit() {
    let mut output: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < RUN_CASES.len() {
        let wrapped = RUN_CASES[case].0;
        let stream = RUN_CASES[case].1;
        let head = RUN_CASES[case].2;
        let fill = RUN_CASES[case].3;
        let count = RUN_CASES[case].4;
        let tail = RUN_CASES[case].5;
        let total = head.len() + count + tail.len();
        let result = if wrapped {
            decompress_zlib(stream, total, &mut output)
        } else {
            decompress_raw(stream, total, &mut output)
        };
        assert!(consumed_all(result, stream.len()));
        assert!(run_matches(output.as_slice(), head, fill, count, tail));
        let mut bounded: Vec<u8> = Vec::new();
        let limit = head.len() + count / 2;
        let limited = if wrapped {
            decompress_zlib(stream, limit, &mut bounded)
        } else {
            decompress_raw(stream, limit, &mut bounded)
        };
        assert!(failed_with(limited, Error::OutputLimit));
        assert!(bounded.len() == limit);
        assert!(bounded.capacity() <= limit);
        assert!(starts_with(output.as_slice(), bounded.as_slice()));
        case += 1;
    }
}

#[test]
fn truncated_streams_fail_with_a_prefix_of_the_plain_bytes() {
    let mut output: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < ZLIB_CASES.len() {
        let stream = ZLIB_CASES[case].0;
        let plain = PLAINS[ZLIB_CASES[case].1];
        let step = if stream.len() <= EXHAUSTIVE_PREFIX_LENGTH { 1 } else { 37 };
        let mut kept = 0;
        while kept < stream.len() {
            let result = decompress_zlib(&stream[0..kept], NO_LIMIT, &mut output);
            assert!(failed_with(result, Error::Truncated));
            assert!(starts_with(plain, output.as_slice()));
            kept += step;
        }
        case += 1;
    }
    case = 0;
    while case < RAW_CASES.len() {
        let stream = RAW_CASES[case].0;
        let plain = PLAINS[RAW_CASES[case].1];
        let step = if stream.len() <= EXHAUSTIVE_PREFIX_LENGTH { 1 } else { 37 };
        let mut kept = 0;
        while kept < stream.len() {
            let result = decompress_raw(&stream[0..kept], NO_LIMIT, &mut output);
            assert!(failed_with(result, Error::Truncated));
            assert!(starts_with(plain, output.as_slice()));
            kept += step;
        }
        case += 1;
    }
}

#[test]
fn trailing_bytes_are_left_unconsumed() {
    let mut output: Vec<u8> = Vec::new();
    let mut extended: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < ZLIB_CASES.len() {
        let stream = ZLIB_CASES[case].0;
        let plain = PLAINS[ZLIB_CASES[case].1];
        let mut extra = 1;
        while extra <= 9 {
            extended.clear();
            extended.extend_from_slice(stream);
            let mut added = 0;
            while added < extra {
                extended.push(0xA5);
                added += 1;
            }
            let result = decompress_zlib(extended.as_slice(), NO_LIMIT, &mut output);
            assert!(consumed_all(result, stream.len()));
            assert!(same(output.as_slice(), plain));
            extra += 4;
        }
        case += 1;
    }
}

#[test]
fn output_limit_truncates_exactly() {
    let mut output: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < ZLIB_CASES.len() {
        let stream = ZLIB_CASES[case].0;
        let plain = PLAINS[ZLIB_CASES[case].1];
        let exact = decompress_zlib(stream, plain.len(), &mut output);
        assert!(consumed_all(exact, stream.len()));
        assert!(same(output.as_slice(), plain));
        if plain.len() > 0 {
            let limits = [0, plain.len() / 2, plain.len() - 1];
            let mut which = 0;
            while which < 3 {
                let limit = limits[which];
                let result = decompress_zlib(stream, limit, &mut output);
                assert!(failed_with(result, Error::OutputLimit));
                assert!(same(output.as_slice(), &plain[0..limit]));
                which += 1;
            }
        }
        case += 1;
    }
}

#[test]
fn invalid_raw_streams_are_rejected() {
    let mut output: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < INVALID_RAW_CASES.len() {
        let result = decompress_raw(INVALID_RAW_CASES[case], NO_LIMIT, &mut output);
        assert!(failed(result));
        assert!(!failed_with(result, Error::Truncated));
        assert!(!failed_with(result, Error::OutputLimit));
        case += 1;
    }
}

#[test]
fn mutated_streams_get_the_oracle_verdict() {
    let mut output: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < MUTATED_CASES.len() {
        let stream = MUTATED_CASES[case].0;
        let accepted = MUTATED_CASES[case].1;
        let plain = MUTATED_CASES[case].2;
        let result = decompress_zlib(stream, NO_LIMIT, &mut output);
        if accepted {
            assert!(consumed_all(result, stream.len()));
            assert!(same(output.as_slice(), plain));
        } else {
            assert!(failed(result));
        }
        case += 1;
    }
}

#[test]
fn adler32_matches_oracle() {
    let mut data: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < ADLER_RUN_CASES.len() {
        let length = ADLER_RUN_CASES[case].0;
        data.clear();
        while data.len() < length {
            data.push(ADLER_RUN_CASES[case].1);
        }
        assert!(adler32(data.as_slice()) == ADLER_RUN_CASES[case].2);
        case += 1;
    }
}

fn streamed(stream: &[u8], start: usize, step: usize) -> Option<(Vec<u8>, usize, usize)> {
    let mut reader = Stream::new(stream, start).ok()?;
    let mut held: Vec<u8> = Vec::new();
    let mut used: usize = 0;
    let mut whole: Vec<u8> = Vec::new();
    let mut most: usize = 0;
    loop {
        let done = reader.more(&mut held, used + step).ok()?;
        if held.len() > most {
            most = held.len();
        }
        whole.extend_from_slice(&held[used..]);
        used = held.len();
        used -= forget(&mut held, used);
        if done {
            return Some((whole, reader.end(), most));
        }
    }
}

#[test]
fn a_stream_read_in_steps_gives_the_same_bytes_and_keeps_only_its_window() {
    let steps = [1usize, 7, 300, 70000];
    let mut plain: Vec<u8> = Vec::new();
    for step in steps {
        let mut case = 0;
        while case < RAW_CASES.len() {
            let stream = RAW_CASES[case].0;
            let (whole, end, _) = streamed(stream, 0, step).expect("a right stream");
            assert!(end == stream.len());
            assert!(same(whole.as_slice(), PLAINS[RAW_CASES[case].1]));
            case += 1;
        }
        case = 0;
        while case < RUN_CASES.len() {
            let wrapped = RUN_CASES[case].0;
            let stream = RUN_CASES[case].1;
            let result = if wrapped { decompress_zlib(stream, NO_LIMIT, &mut plain) } else { decompress_raw(stream, NO_LIMIT, &mut plain) };
            assert!(consumed_all(result, stream.len()));
            let (whole, end, most) = streamed(stream, if wrapped { 2 } else { 0 }, step).expect("a right stream");
            assert!(end == if wrapped { stream.len() - 4 } else { stream.len() });
            assert!(same(whole.as_slice(), plain.as_slice()));
            assert!(most <= WINDOW + step + 65535);
            case += 1;
        }
    }
}

#[test]
fn a_broken_stream_read_in_steps_is_refused() {
    let mut case = 0;
    while case < INVALID_RAW_CASES.len() {
        assert!(streamed(INVALID_RAW_CASES[case], 0, 64).is_none());
        case += 1;
    }
    let stream = RAW_CASES[0].0;
    assert!(streamed(&stream[..stream.len() - 1], 0, 64).is_none());
    assert!(Stream::new(stream, stream.len() + 1).is_err());
}
