use bls12_381::fp2::fp2_eq;
use bls12_381::g2::{g2_affine_from_compressed, g2_affine_in_subgroup, g2_affine_is_on_curve};
use bls12_381::fp::fp_to_be_bytes;

use crate::cells::BYTES_PER_CELL;
use crate::constants::{POINT_EVALUATION_RETURN, TRUSTED_SETUP_TAU_G2};
use crate::vectors::{BLOB_PROOFS, CELL_COMMITMENTS, CELL_POLYNOMIALS, CELL_PROOFS};
use crate::vectors::{POLYNOMIAL, POLYNOMIAL_COMMITMENT, PRECOMPILE_CASES, ROOT_OF_UNITY, TAU_G2_COMPRESSED, VERIFY_CASES};
use crate::{execute, point_evaluation_precompile, verify_kzg_proof, Cells, Committer};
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

fn cell_blob(terms: &[[u8; 32]; 3]) -> Vec<u8> {
    let mut coefficients = vec![[0u8; 32]; 131];
    coefficients[0] = terms[0];
    coefficients[65] = terms[1];
    coefficients[130] = terms[2];
    evaluations(coefficients.as_slice())
}

fn cell(extended: &[u8], column: usize) -> &[u8] {
    &extended[BYTES_PER_CELL * column..BYTES_PER_CELL * column + BYTES_PER_CELL]
}

#[test]
fn any_half_of_the_columns_gives_the_blob() {
    let cells = Cells::new();
    let blob = cell_blob(&CELL_POLYNOMIALS[0]);
    let extended = cells.extend(blob.as_slice()).unwrap();
    assert!(extended[..blob.len()] == blob[..]);
    let odd: Vec<usize> = (0..64).map(|at| 2 * at + 1).collect();
    let late: Vec<usize> = (0..64).map(|at| 127 - at).collect();
    let first: Vec<usize> = (0..64).collect();
    let mixed: Vec<usize> = (0..64).map(|at| (at * 37 + 11) % 128).collect();
    for columns in [odd, late, first, mixed] {
        let recovery = cells.recovery(columns.as_slice()).unwrap();
        let mut given: Vec<&[u8]> = columns.iter().map(|&column| cell(extended.as_slice(), column)).collect();
        assert!(cells.blob(&recovery, given.as_slice()).unwrap() == blob);
        let mut bent = given[17].to_vec();
        bent[95] ^= 1;
        given[17] = bent.as_slice();
        assert!(cells.blob(&recovery, given.as_slice()).is_none_or(|other| other != blob));
        assert!(cells.blob(&recovery, &given[..63]).is_none());
    }
    assert!(cells.recovery([3usize; 64].as_slice()).is_none());
    assert!(cells.recovery([3usize; 63].as_slice()).is_none());
}

#[test]
fn cell_proofs_name_the_bent_column() {
    let cells = Cells::new();
    let extended: Vec<Vec<u8>> = CELL_POLYNOMIALS.iter().map(|terms| cells.extend(cell_blob(terms).as_slice()).unwrap()).collect();
    let commitments: Vec<&[u8]> = CELL_COMMITMENTS.iter().map(|bytes| bytes.as_slice()).collect();
    for (column, proofs) in CELL_PROOFS {
        let proofs: Vec<&[u8]> = proofs.iter().map(|bytes| bytes.as_slice()).collect();
        let mut given: Vec<&[u8]> = extended.iter().map(|all| cell(all.as_slice(), column)).collect();
        assert!(cells.column_holds(column, given.as_slice(), commitments.as_slice(), proofs.as_slice()));
        assert!(cells.column_holds(column, &given[1..], &commitments[1..], &proofs[1..]));
        assert!(!cells.column_holds(column ^ 1, given.as_slice(), commitments.as_slice(), proofs.as_slice()));
        assert!(!cells.column_holds(column, given.as_slice(), &[commitments[1], commitments[0]], proofs.as_slice()));
        assert!(!cells.column_holds(column, given.as_slice(), commitments.as_slice(), &[proofs[1], proofs[0]]));
        assert!(!cells.column_holds(column, given.as_slice(), commitments.as_slice(), &proofs[..1]));
        let mut bent = given[1].to_vec();
        bent[2047] ^= 1;
        given[1] = bent.as_slice();
        assert!(!cells.column_holds(column, given.as_slice(), commitments.as_slice(), proofs.as_slice()));
    }
    assert!(!cells.column_holds(0, &[], &[], &[]));
}

#[test]
fn a_compressed_second_group_point_is_read_back() {
    let point = g2_affine_from_compressed(&TAU_G2_COMPRESSED).unwrap();
    assert!(fp2_eq(&point.x, &TRUSTED_SETUP_TAU_G2.x) && fp2_eq(&point.y, &TRUSTED_SETUP_TAU_G2.y));
    let mut other = TAU_G2_COMPRESSED;
    other[0] ^= 0x20;
    let mirrored = g2_affine_from_compressed(&other).unwrap();
    assert!(fp2_eq(&mirrored.x, &point.x) && !fp2_eq(&mirrored.y, &point.y) && g2_affine_is_on_curve(&mirrored));
    other[0] &= 0x7f;
    assert!(g2_affine_from_compressed(&other).is_none());
    let mut infinity = [0u8; 96];
    infinity[0] = 0xc0;
    assert!(g2_affine_from_compressed(&infinity).unwrap().infinity);
    infinity[95] = 1;
    assert!(g2_affine_from_compressed(&infinity).is_none());
}

#[test]
fn a_grid_of_cells_is_checked_at_once() {
    let cells = Cells::new();
    let committer = Committer::new();
    let blobs: Vec<Vec<u8>> = CELL_POLYNOMIALS.iter().map(|terms| cell_blob(terms)).collect();
    let extended: Vec<Vec<u8>> = blobs.iter().map(|blob| cells.extend(blob.as_slice()).unwrap()).collect();
    let proofs: Vec<Vec<[u8; 48]>> = blobs.iter().map(|blob| cells.prove(&committer, blob.as_slice()).unwrap()).collect();
    for (column, known) in CELL_PROOFS {
        assert!(proofs[0][column] == known[0] && proofs[1][column] == known[1]);
    }
    let commitments: Vec<&[u8]> = CELL_COMMITMENTS.iter().map(|bytes| bytes.as_slice()).collect();
    let mut places: Vec<(usize, usize)> = Vec::new();
    let mut given: Vec<&[u8]> = Vec::new();
    let mut shown: Vec<&[u8]> = Vec::new();
    for row in 0..2 {
        for column in 0..128 {
            places.push((row, column));
            given.push(cell(extended[row].as_slice(), column));
            shown.push(proofs[row][column].as_slice());
        }
    }
    assert!(cells.grid_holds(commitments.as_slice(), places.as_slice(), given.as_slice(), shown.as_slice()));
    assert!(cells.grid_holds(commitments.as_slice(), &places[77..200], &given[77..200], &shown[77..200]));
    assert!(cells.grid_holds(commitments.as_slice(), &[], &[], &[]));
    assert!(!cells.grid_holds(&[commitments[1], commitments[0]], places.as_slice(), given.as_slice(), shown.as_slice()));
    assert!(!cells.grid_holds(&commitments[..1], places.as_slice(), given.as_slice(), shown.as_slice()));
    assert!(!cells.grid_holds(commitments.as_slice(), &places[1..], given.as_slice(), shown.as_slice()));
    shown.swap(3, 4);
    assert!(!cells.grid_holds(commitments.as_slice(), places.as_slice(), given.as_slice(), shown.as_slice()));
    shown.swap(3, 4);
    for at in [0usize, 100, 128, 255] {
        let mut bent = given[at].to_vec();
        bent[31] ^= 1;
        let mut high = given[at].to_vec();
        high[..32].copy_from_slice(&SCALAR_MODULUS_BE);
        for other in [bent.as_slice(), high.as_slice()] {
            let mut changed = given.clone();
            changed[at] = other;
            assert!(!cells.grid_holds(commitments.as_slice(), places.as_slice(), changed.as_slice(), shown.as_slice()));
        }
    }
}

#[test]
fn a_blob_proof_covers_the_whole_blob() {
    let cells = Cells::new();
    let committer = Committer::new();
    for index in 0..2 {
        let blob = cell_blob(&CELL_POLYNOMIALS[index]);
        assert!(cells.prove_blob(&committer, blob.as_slice(), &CELL_COMMITMENTS[index]) == Some(BLOB_PROOFS[index]));
        assert!(cells.blob_holds(blob.as_slice(), &CELL_COMMITMENTS[index], &BLOB_PROOFS[index]));
        assert!(!cells.blob_holds(blob.as_slice(), &CELL_COMMITMENTS[index ^ 1], &BLOB_PROOFS[index]));
        assert!(!cells.blob_holds(blob.as_slice(), &CELL_COMMITMENTS[index], &BLOB_PROOFS[index ^ 1]));
        assert!(!cells.blob_holds(&blob[..131040], &CELL_COMMITMENTS[index], &BLOB_PROOFS[index]));
        let mut bent = blob.clone();
        bent[131071] ^= 1;
        assert!(!cells.blob_holds(bent.as_slice(), &CELL_COMMITMENTS[index], &BLOB_PROOFS[index]));
    }
}
