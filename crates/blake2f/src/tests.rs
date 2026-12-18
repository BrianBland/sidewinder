use crate::vectors::{
    BAD_LENGTHS, F_CASES, LONG_INPUT, PRECOMPILE_CASES, VALID_LENGTH, VALID_LENGTH_GAS, VALID_LENGTH_OUTPUT,
};
use crate::{blake2f, gas, precompile};

#[test]
fn compression_matches_reference_for_every_round_count() {
    let mut index: usize = 0;
    while index < F_CASES.len() {
        let (rounds, initial, message, counter, final_block, expected) = F_CASES[index];
        let mut state = initial;
        blake2f(rounds, &mut state, &message, counter, final_block);
        assert!(state == expected);
        index += 1;
    }
}

#[test]
fn precompile_matches_reference_and_rejects_bad_final_flags() {
    let mut index: usize = 0;
    while index < PRECOMPILE_CASES.len() {
        let (input, valid, expected, expected_gas) = PRECOMPILE_CASES[index];
        match precompile(input.as_slice()) {
            Some(output) => {
                assert!(valid);
                assert!(output == expected);
            }
            None => {
                assert!(!valid);
            }
        }
        match gas(input.as_slice()) {
            Some(charged) => {
                assert!(charged == expected_gas);
            }
            None => {
                assert!(false);
            }
        }
        index += 1;
    }
}

#[test]
fn precompile_rejects_every_wrong_length() {
    let long_input = LONG_INPUT.as_slice();
    match precompile(&long_input[0..VALID_LENGTH]) {
        Some(output) => {
            assert!(output == VALID_LENGTH_OUTPUT);
        }
        None => {
            assert!(false);
        }
    }
    match gas(&long_input[0..VALID_LENGTH]) {
        Some(charged) => {
            assert!(charged == VALID_LENGTH_GAS);
        }
        None => {
            assert!(false);
        }
    }
    let mut index: usize = 0;
    while index < BAD_LENGTHS.len() {
        let length = BAD_LENGTHS[index];
        assert!(precompile(&long_input[0..length]).is_none());
        assert!(gas(&long_input[0..length]).is_none());
        index += 1;
    }
}
