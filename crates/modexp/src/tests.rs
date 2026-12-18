use crate::gas;
use crate::run;
use crate::vectors::CASES;
use crate::Error;
use crate::Rules;

const OK: u8 = 0;
const LENGTH_LIMIT: u8 = 1;
const GAS_CEILING: u8 = 2;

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

fn gas_matches(input: &[u8], rules: Rules, status: u8, expected: u64) -> bool {
    match gas(input, rules) {
        Ok(cost) => status != LENGTH_LIMIT && cost == expected,
        Err(error) => status == LENGTH_LIMIT && error == Error::LengthLimit,
    }
}

fn run_matches(input: &[u8], rules: Rules, status: u8, expected: &[u8]) -> bool {
    match run(input, rules) {
        Ok(output) => status == OK && same_bytes(&output, expected),
        Err(Error::LengthLimit) => status == LENGTH_LIMIT,
        Err(Error::GasCeiling) => status == GAS_CEILING,
    }
}

#[test]
fn gas_matches_oracle_under_berlin() {
    let mut index = 0;
    while index < CASES.len() {
        let (input, status, expected, _, _, _) = CASES[index];
        assert!(gas_matches(input, Rules::Berlin, status, expected));
        index += 1;
    }
}

#[test]
fn gas_matches_oracle_under_osaka() {
    let mut index = 0;
    while index < CASES.len() {
        let (input, _, _, status, expected, _) = CASES[index];
        assert!(gas_matches(input, Rules::Osaka, status, expected));
        index += 1;
    }
}

#[test]
fn output_matches_oracle_under_berlin() {
    let mut index = 0;
    while index < CASES.len() {
        let (input, status, _, _, _, expected) = CASES[index];
        assert!(run_matches(input, Rules::Berlin, status, expected));
        index += 1;
    }
}

#[test]
fn output_matches_oracle_under_osaka() {
    let mut index = 0;
    while index < CASES.len() {
        let (input, _, _, status, _, expected) = CASES[index];
        assert!(run_matches(input, Rules::Osaka, status, expected));
        index += 1;
    }
}
