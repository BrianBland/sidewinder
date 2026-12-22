use bls12_381::constants::SCALAR_MODULUS_BE;
use bls12_381::g1::{g1_affine_from_compressed, g1_eq, g1_msm, G1Affine};
use u256::U256;

use crate::ceremony::{POINTS_0, POINTS_1, POINTS_2, POINTS_3};
use crate::decode_g1_in_subgroup;

const ELEMENTS_PER_BLOB: usize = 4096;
pub const BYTES_PER_BLOB: usize = 32 * ELEMENTS_PER_BLOB;

pub struct BlobClaim<'a> {
    pub commitment: &'a [u8; 48],
    pub blob: &'a [u8],
}

pub struct Committer {
    points: Vec<G1Affine>,
}

fn load(points: &mut Vec<G1Affine>, table: &[[u64; 6]; 1024]) {
    for words in table.iter() {
        let mut bytes = [0u8; 48];
        for (at, word) in words.iter().enumerate() {
            bytes[8 * at..8 * at + 8].copy_from_slice(word.to_be_bytes().as_slice());
        }
        points.push(g1_affine_from_compressed(&bytes).expect("ceremony point"));
    }
}

fn weights(claims: &[BlobClaim]) -> Vec<[u8; 32]> {
    let mut seen: Vec<u8> = Vec::with_capacity(80 * claims.len());
    for claim in claims.iter() {
        seen.extend_from_slice(claim.commitment.as_slice());
        seen.extend_from_slice(sha256::sha256(claim.blob).as_slice());
    }
    let seed = sha256::sha256(seen.as_slice());
    let mut weights: Vec<[u8; 32]> = Vec::with_capacity(claims.len());
    for index in 0..claims.len() {
        let mut weight = [0u8; 32];
        if index == 0 {
            weight[31] = 1;
        } else {
            let mut each = [0u8; 40];
            each[..32].copy_from_slice(seed.as_slice());
            each[32..].copy_from_slice((index as u64).to_be_bytes().as_slice());
            weight[16..].copy_from_slice(&sha256::sha256(each.as_slice())[..16]);
        }
        weights.push(weight);
    }
    weights
}

impl Committer {
    pub fn new() -> Committer {
        let mut points: Vec<G1Affine> = Vec::with_capacity(ELEMENTS_PER_BLOB);
        load(&mut points, &POINTS_0);
        load(&mut points, &POINTS_1);
        load(&mut points, &POINTS_2);
        load(&mut points, &POINTS_3);
        Committer { points: points }
    }

    fn hold(&self, claims: &[BlobClaim]) -> bool {
        let modulus = U256::from_be_bytes(&SCALAR_MODULUS_BE);
        let weights = weights(claims);
        let mut commitments: Vec<G1Affine> = Vec::with_capacity(claims.len());
        let mut sums: Vec<U256> = vec![U256::ZERO; ELEMENTS_PER_BLOB];
        for (claim, weight) in claims.iter().zip(weights.iter()) {
            let Some(commitment) = decode_g1_in_subgroup(claim.commitment) else { return false };
            commitments.push(commitment);
            if claim.blob.len() != BYTES_PER_BLOB {
                return false;
            }
            let weight = U256::from_be_bytes(weight);
            for (sum, element) in sums.iter_mut().zip(claim.blob.chunks_exact(32)) {
                let element = U256::from_be_slice(element);
                if !element.lt(modulus) {
                    return false;
                }
                *sum = sum.addmod(weight.mulmod(element, modulus), modulus);
            }
        }
        let scalars: Vec<[u8; 32]> = sums.iter().map(|sum| sum.to_be_bytes()).collect();
        g1_eq(&g1_msm(commitments.as_slice(), weights.as_slice()), &g1_msm(self.points.as_slice(), scalars.as_slice()))
    }

    pub fn first_wrong(&self, claims: &[BlobClaim]) -> Option<usize> {
        if self.hold(claims) {
            return None;
        }
        (0..claims.len()).find(|index| !self.hold(&claims[*index..*index + 1]))
    }
}
