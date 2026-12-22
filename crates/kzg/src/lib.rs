mod blob;
mod ceremony;
pub mod constants;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use bls12_381::g1::{
    g1_add_affine, g1_affine_from_compressed, g1_affine_in_subgroup, g1_affine_neg,
    g1_from_affine, g1_mul_scalar, g1_to_affine, G1Affine, G1_GENERATOR,
};
use bls12_381::g2::{
    g2_add_affine, g2_affine_neg, g2_from_affine, g2_mul_scalar, g2_to_affine, G2Affine,
    G2_GENERATOR,
};
use bls12_381::pairing::pairing_product_is_one;
use bls12_381::scalar::scalar_is_canonical;

use crate::constants::{
    POINT_EVALUATION_GAS, POINT_EVALUATION_INPUT_BYTES, POINT_EVALUATION_RETURN,
    TRUSTED_SETUP_TAU_G2, VERSIONED_HASH_VERSION_KZG,
};

pub use crate::blob::{BlobClaim, Committer, BYTES_PER_BLOB};

pub const POINT_EVALUATION_ADDRESS: u8 = 0x0a;

pub fn kzg_to_versioned_hash(commitment: &[u8; 48]) -> [u8; 32] {
    let mut hash = sha256::sha256(commitment.as_slice());
    hash[0] = VERSIONED_HASH_VERSION_KZG;
    hash
}

fn decode_g1_in_subgroup(bytes: &[u8; 48]) -> Option<G1Affine> {
    let point = match g1_affine_from_compressed(bytes) {
        Some(point) => point,
        None => return None,
    };
    if !g1_affine_in_subgroup(&point) {
        return None;
    }
    Some(point)
}

pub fn verify_kzg_proof(commitment: &[u8; 48], z: &[u8; 32], y: &[u8; 32], proof: &[u8; 48]) -> bool {
    let commitment_point = match decode_g1_in_subgroup(commitment) {
        Some(point) => point,
        None => return false,
    };
    let proof_point = match decode_g1_in_subgroup(proof) {
        Some(point) => point,
        None => return false,
    };
    if !scalar_is_canonical(z) || !scalar_is_canonical(y) {
        return false;
    }
    let y_g1 = g1_to_affine(&g1_mul_scalar(&g1_from_affine(&G1_GENERATOR), y));
    let commitment_minus_y = g1_to_affine(&g1_add_affine(
        &g1_from_affine(&commitment_point),
        &g1_affine_neg(&y_g1),
    ));
    let z_g2 = g2_to_affine(&g2_mul_scalar(&g2_from_affine(&G2_GENERATOR), z));
    let tau_minus_z = g2_to_affine(&g2_add_affine(
        &g2_from_affine(&TRUSTED_SETUP_TAU_G2),
        &g2_affine_neg(&z_g2),
    ));
    let g1_points: [G1Affine; 2] = [commitment_minus_y, proof_point];
    let g2_points: [G2Affine; 2] = [g2_affine_neg(&G2_GENERATOR), tau_minus_z];
    pairing_product_is_one(g1_points.as_slice(), g2_points.as_slice())
}

pub fn point_evaluation_precompile(input: &[u8]) -> Option<[u8; 64]> {
    if input.len() != POINT_EVALUATION_INPUT_BYTES {
        return None;
    }
    let mut z = [0u8; 32];
    let mut y = [0u8; 32];
    let mut commitment = [0u8; 48];
    let mut proof = [0u8; 48];
    let mut index: usize = 0;
    while index < 32 {
        z[index] = input[32 + index];
        y[index] = input[64 + index];
        index += 1;
    }
    index = 0;
    while index < 48 {
        commitment[index] = input[96 + index];
        proof[index] = input[144 + index];
        index += 1;
    }
    let expected_hash = kzg_to_versioned_hash(&commitment);
    index = 0;
    while index < 32 {
        if input[index] != expected_hash[index] {
            return None;
        }
        index += 1;
    }
    if !verify_kzg_proof(&commitment, &z, &y, &proof) {
        return None;
    }
    Some(POINT_EVALUATION_RETURN)
}

pub fn execute(input: &[u8], gas_limit: u64) -> Option<(u64, [u8; 64])> {
    if gas_limit < POINT_EVALUATION_GAS {
        return None;
    }
    match point_evaluation_precompile(input) {
        Some(output) => Some((POINT_EVALUATION_GAS, output)),
        None => None,
    }
}
