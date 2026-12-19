use crate::decompress;
use crate::vectors::CASES;
use crate::vectors::CRAFTED_CASES;
use crate::vectors::INVALID_CASES;
use crate::vectors::MUTATED_CASES;
use crate::vectors::PLAINS;
use crate::vectors::RUN_CASES;
use crate::Error;

const NO_LIMIT: usize = 100000000;
const EXHAUSTIVE_PREFIX_LENGTH: usize = 300;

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
fn encoder_streams_match_oracle() {
    let mut output: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < CASES.len() {
        let stream = CASES[case].0;
        let plain = PLAINS[CASES[case].1];
        let result = decompress(stream, NO_LIMIT, &mut output);
        assert!(consumed_all(result, stream.len()));
        assert!(same(output.as_slice(), plain));
        case += 1;
    }
}

#[test]
fn crafted_streams_match_oracle() {
    let mut output: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < CRAFTED_CASES.len() {
        let stream = CRAFTED_CASES[case].0;
        let result = decompress(stream, NO_LIMIT, &mut output);
        assert!(consumed_all(result, stream.len()));
        assert!(same(output.as_slice(), CRAFTED_CASES[case].1));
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
        let stream = RUN_CASES[case].0;
        let head = RUN_CASES[case].1;
        let fill = RUN_CASES[case].2;
        let count = RUN_CASES[case].3;
        let tail = RUN_CASES[case].4;
        let total = head.len() + count + tail.len();
        let result = decompress(stream, total, &mut output);
        assert!(consumed_all(result, stream.len()));
        assert!(run_matches(output.as_slice(), head, fill, count, tail));
        let mut bounded: Vec<u8> = Vec::new();
        let limit = head.len() + count / 2;
        let limited = decompress(stream, limit, &mut bounded);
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
    while case < CASES.len() {
        let stream = CASES[case].0;
        let plain = PLAINS[CASES[case].1];
        let step = if stream.len() <= EXHAUSTIVE_PREFIX_LENGTH { 1 } else { 41 };
        let mut kept = 0;
        while kept < stream.len() {
            let result = decompress(&stream[0..kept], NO_LIMIT, &mut output);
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
    while case < CASES.len() {
        let stream = CASES[case].0;
        let plain = PLAINS[CASES[case].1];
        let mut extra = 1;
        while extra <= 9 {
            extended.clear();
            extended.extend_from_slice(stream);
            let mut added = 0;
            while added < extra {
                extended.push(0xA5);
                added += 1;
            }
            let result = decompress(extended.as_slice(), NO_LIMIT, &mut output);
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
    while case < CASES.len() {
        let stream = CASES[case].0;
        let plain = PLAINS[CASES[case].1];
        let exact = decompress(stream, plain.len(), &mut output);
        assert!(consumed_all(exact, stream.len()));
        assert!(same(output.as_slice(), plain));
        if plain.len() > 0 {
            let limits = [0, plain.len() / 2, plain.len() - 1];
            let mut which = 0;
            while which < 3 {
                let limit = limits[which];
                let result = decompress(stream, limit, &mut output);
                assert!(failed_with(result, Error::OutputLimit));
                assert!(same(output.as_slice(), &plain[0..limit]));
                which += 1;
            }
        }
        case += 1;
    }
    case = 0;
    while case < CRAFTED_CASES.len() {
        let stream = CRAFTED_CASES[case].0;
        let plain = CRAFTED_CASES[case].1;
        if plain.len() > 0 {
            let limit = plain.len() - 1;
            let result = decompress(stream, limit, &mut output);
            assert!(failed_with(result, Error::OutputLimit));
            assert!(same(output.as_slice(), &plain[0..limit]));
        }
        case += 1;
    }
}

#[test]
fn invalid_streams_are_rejected() {
    let mut output: Vec<u8> = Vec::new();
    let mut case = 0;
    while case < INVALID_CASES.len() {
        let result = decompress(INVALID_CASES[case], NO_LIMIT, &mut output);
        assert!(failed(result));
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
        let result = decompress(stream, NO_LIMIT, &mut output);
        if accepted {
            assert!(consumed_all(result, MUTATED_CASES[case].2));
            assert!(same(output.as_slice(), MUTATED_CASES[case].3));
        } else {
            assert!(failed(result));
        }
        case += 1;
    }
}
