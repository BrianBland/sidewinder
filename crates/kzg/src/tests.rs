use bls12_381::g2::{g2_affine_in_subgroup, g2_affine_is_on_curve};
use bls12_381::fp::fp_to_be_bytes;

use crate::constants::{POINT_EVALUATION_RETURN, TRUSTED_SETUP_TAU_G2};
use crate::vectors::{POLYNOMIAL, POLYNOMIAL_COMMITMENT, PRECOMPILE_CASES, ROOT_OF_UNITY, TAU_G2_COMPRESSED, VERIFY_CASES};
use crate::{execute, point_evaluation_precompile, verify_kzg_proof, Committer};
use bls12_381::constants::SCALAR_MODULUS_BE;
use u256::U256;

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

fn evaluations(coefficients: &[[u8; 32]]) -> Vec<u8> {
    let modulus = U256::from_be_bytes(&SCALAR_MODULUS_BE);
    let root = U256::from_be_bytes(&ROOT_OF_UNITY);
    let mut blob = vec![0u8; 131072];
    let mut x = U256::from_u64(1);
    for power in 0..4096u32 {
        let mut value = U256::ZERO;
        for coefficient in coefficients.iter().rev() {
            value = value.mulmod(x, modulus).addmod(U256::from_be_bytes(coefficient), modulus);
        }
        let at = 32 * (power.reverse_bits() >> 20) as usize;
        blob[at..at + 32].copy_from_slice(value.to_be_bytes().as_slice());
        x = x.mulmod(root, modulus);
    }
    assert!(x == U256::from_u64(1));
    blob
}

#[test]
fn a_commitment_follows_from_the_blob() {
    let committer = Committer::new();
    let negated_generator = VERIFY_CASES.iter().map(|case| case.0).find(|bytes| bytes[..4] == [0xb7, 0xf1, 0xd3, 0xa7]).unwrap();
    let mut minus_one = SCALAR_MODULUS_BE;
    minus_one[31] -= 1;
    let mut infinity = [0u8; 48];
    infinity[0] = 0xc0;
    let blob = evaluations(&POLYNOMIAL);
    assert!(committer.commit(blob.as_slice()) == Some(POLYNOMIAL_COMMITMENT));
    assert!(committer.commit(evaluations(&[minus_one]).as_slice()) == Some(negated_generator));
    assert!(committer.commit(evaluations(&[]).as_slice()) == Some(infinity));
    let mut bent = blob.clone();
    bent[32 * 1777 + 31] ^= 1;
    assert!(committer.commit(bent.as_slice()).is_some_and(|commitment| commitment != POLYNOMIAL_COMMITMENT));
    bent[..32].copy_from_slice(&SCALAR_MODULUS_BE);
    assert!(committer.commit(bent.as_slice()).is_none());
    assert!(committer.commit(&blob[..131040]).is_none());
}
