use crate::fp::{fp_add, fp_from_be_bytes, fp_mul, fp_neg, fp_square, fp_sub, fp_to_be_bytes};
use crate::vectors::{
    ADD_CASES, ADD_GAS, FP_CASES, MUL_CASES, MUL_GAS, PAIRING_CAP_CASES, PAIRING_CASES, PAIRING_GAS_CASES,
    RULES_GRANITE, RULES_JOVIAN, RULES_UNCAPPED, STATUS_COORDINATE_NOT_IN_FIELD,
    STATUS_INPUT_TOO_LONG, STATUS_INVALID_LENGTH, STATUS_OK, STATUS_POINT_NOT_IN_SUBGROUP,
    STATUS_POINT_NOT_ON_CURVE,
};
use crate::{
    ecadd, ecadd_gas, ecmul, ecmul_gas, ecpairing, ecpairing_gas, ecpairing_with_rules, Error,
    Rules,
};

fn status_of(error: Error) -> u8 {
    match error {
        Error::InputTooLong => STATUS_INPUT_TOO_LONG,
        Error::InvalidLength => STATUS_INVALID_LENGTH,
        Error::CoordinateNotInField => STATUS_COORDINATE_NOT_IN_FIELD,
        Error::PointNotOnCurve => STATUS_POINT_NOT_ON_CURVE,
        Error::PointNotInSubgroup => STATUS_POINT_NOT_IN_SUBGROUP,
    }
}

fn rules_of(code: u8) -> Rules {
    if code == RULES_GRANITE {
        Rules::Granite
    } else if code == RULES_JOVIAN {
        Rules::Jovian
    } else {
        assert!(code == RULES_UNCAPPED);
        Rules::Uncapped
    }
}

fn point_result_matches(result: Result<[u8; 64], Error>, expected: &[u8], status: u8) -> bool {
    match result {
        Ok(bytes) => {
            if status != STATUS_OK || expected.len() != 64 {
                return false;
            }
            let mut i = 0;
            while i < 64 {
                if bytes[i] != expected[i] {
                    return false;
                }
                i += 1;
            }
            true
        }
        Err(error) => status != STATUS_OK && status_of(error) == status,
    }
}

fn pairing_result_matches(result: Result<[u8; 32], Error>, expected: u8, status: u8) -> bool {
    match result {
        Ok(bytes) => {
            if status != STATUS_OK {
                return false;
            }
            let mut i = 0;
            while i < 31 {
                if bytes[i] != 0 {
                    return false;
                }
                i += 1;
            }
            bytes[31] == expected
        }
        Err(error) => status != STATUS_OK && status_of(error) == status,
    }
}

#[test]
fn ecadd_matches_oracle() {
    let mut i = 0;
    while i < ADD_CASES.len() {
        let (name, input, expected, status) = ADD_CASES[i];
        assert!(point_result_matches(ecadd(input), expected, status), "{}", name);
        i += 1;
    }
}

#[test]
fn ecmul_matches_oracle() {
    let mut i = 0;
    while i < MUL_CASES.len() {
        let (name, input, expected, status) = MUL_CASES[i];
        assert!(point_result_matches(ecmul(input), expected, status), "{}", name);
        i += 1;
    }
}

#[test]
fn ecpairing_matches_oracle() {
    let mut i = 0;
    while i < PAIRING_CASES.len() {
        let (name, input, expected, status) = PAIRING_CASES[i];
        assert!(pairing_result_matches(ecpairing(input), expected, status), "{}", name);
        assert!(
            pairing_result_matches(ecpairing_with_rules(input, Rules::Jovian), expected, status),
            "{}",
            name
        );
        i += 1;
    }
}

#[test]
fn ecpairing_input_caps_match_base_rules() {
    let mut i = 0;
    while i < PAIRING_CAP_CASES.len() {
        let (length, rules, status) = PAIRING_CAP_CASES[i];
        let mut input: Vec<u8> = Vec::with_capacity(length);
        let mut j = 0;
        while j < length {
            input.push(0);
            j += 1;
        }
        let result = ecpairing_with_rules(input.as_slice(), rules_of(rules));
        assert!(pairing_result_matches(result, 1, status), "{} {}", length, rules);
        i += 1;
    }
}

#[test]
fn gas_matches_eip_1108() {
    assert!(ecadd_gas() == ADD_GAS);
    assert!(ecmul_gas() == MUL_GAS);
    let mut i = 0;
    while i < PAIRING_GAS_CASES.len() {
        let (length, gas) = PAIRING_GAS_CASES[i];
        assert!(ecpairing_gas(length) == gas, "{}", length);
        i += 1;
    }
}

#[test]
fn field_arithmetic_matches_oracle() {
    let mut index = 0usize;
    while index < FP_CASES.len() {
        let (a_bytes, b_bytes, product, sum, difference) = FP_CASES[index];
        let a = fp_from_be_bytes(a_bytes.as_slice()).unwrap();
        let b = fp_from_be_bytes(b_bytes.as_slice()).unwrap();
        assert!(fp_to_be_bytes(&a) == a_bytes);
        assert!(fp_to_be_bytes(&fp_mul(&a, &b)) == product);
        assert!(fp_to_be_bytes(&fp_mul(&b, &a)) == product);
        assert!(fp_to_be_bytes(&fp_add(&a, &b)) == sum);
        assert!(fp_to_be_bytes(&fp_sub(&a, &b)) == difference);
        assert!(fp_to_be_bytes(&fp_add(&fp_neg(&b), &a)) == difference);
        if a_bytes == b_bytes {
            assert!(fp_to_be_bytes(&fp_square(&a)) == product);
        }
        index += 1;
    }
}
