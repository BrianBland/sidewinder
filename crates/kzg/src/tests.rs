use bls12_381::g2::{g2_affine_in_subgroup, g2_affine_is_on_curve};
use bls12_381::fp::fp_to_be_bytes;

use crate::constants::{POINT_EVALUATION_RETURN, TRUSTED_SETUP_TAU_G2};
use crate::vectors::{PRECOMPILE_CASES, TAU_G2_COMPRESSED, VERIFY_CASES};
use crate::{execute, point_evaluation_precompile, verify_kzg_proof};

fn is_return_value(bytes: &[u8; 64]) -> bool {
    let mut index: usize = 0;
    while index < 64 {
        if bytes[index] != POINT_EVALUATION_RETURN[index] {
            return false;
        }
        index += 1;
    }
    true
}

#[test]
fn verify_matches_consensus_spec_vectors() {
    let mut index: usize = 0;
    while index < VERIFY_CASES.len() {
        let (commitment, z, y, proof, expected) = VERIFY_CASES[index];
        assert!(verify_kzg_proof(&commitment, &z, &y, &proof) == expected);
        index += 1;
    }
}

#[test]
fn precompile_matches_oracle_and_nodes() {
    let mut accepted: usize = 0;
    let mut index: usize = 0;
    while index < PRECOMPILE_CASES.len() {
        let (input, expected) = PRECOMPILE_CASES[index];
        match point_evaluation_precompile(input) {
            Some(output) => {
                assert!(expected);
                assert!(is_return_value(&output));
                accepted += 1;
                match execute(input, 50000) {
                    Some((gas, bytes)) => {
                        assert!(gas == 50000);
                        assert!(is_return_value(&bytes));
                    }
                    None => panic!("exact gas has to be enough"),
                }
                assert!(execute(input, 49999).is_none());
            }
            None => assert!(!expected),
        }
        index += 1;
    }
    assert!(accepted > 10);
}

#[test]
fn trusted_setup_point_is_the_ceremony_point() {
    assert!(g2_affine_is_on_curve(&TRUSTED_SETUP_TAU_G2));
    assert!(g2_affine_in_subgroup(&TRUSTED_SETUP_TAU_G2));
    let x1 = fp_to_be_bytes(&TRUSTED_SETUP_TAU_G2.x.c1);
    let x0 = fp_to_be_bytes(&TRUSTED_SETUP_TAU_G2.x.c0);
    let mut index: usize = 0;
    while index < 48 {
        let mut first = TAU_G2_COMPRESSED[index];
        if index == 0 {
            first &= 0x1f;
        }
        assert!(x1[index] == first);
        assert!(x0[index] == TAU_G2_COMPRESSED[48 + index]);
        index += 1;
    }
}
