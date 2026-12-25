use bls12_381::constants::SCALAR_MODULUS_BE;
use bls12_381::g1::{g1_affine_from_compressed, g1_affine_to_compressed, g1_subgroup_msm, g1_to_affine, G1Affine};
use u256::U256;

use crate::ceremony::{POINTS_0, POINTS_1, POINTS_2, POINTS_3};

const ELEMENTS_PER_BLOB: usize = 4096;
pub const BYTES_PER_BLOB: usize = 32 * ELEMENTS_PER_BLOB;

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

impl Committer {
    pub fn new() -> Committer {
        let mut points: Vec<G1Affine> = Vec::with_capacity(ELEMENTS_PER_BLOB);
        load(&mut points, &POINTS_0);
        load(&mut points, &POINTS_1);
        load(&mut points, &POINTS_2);
        load(&mut points, &POINTS_3);
        Committer { points: points }
    }

    pub fn commit(&self, blob: &[u8]) -> Option<[u8; 48]> {
        if blob.len() != BYTES_PER_BLOB {
            return None;
        }
        let modulus = U256::from_be_bytes(&SCALAR_MODULUS_BE);
        let mut scalars: Vec<[u8; 32]> = Vec::with_capacity(ELEMENTS_PER_BLOB);
        for element in blob.chunks_exact(32) {
            let scalar = U256::from_be_slice(element);
            if !scalar.lt(modulus) {
                return None;
            }
            scalars.push(scalar.to_be_bytes());
        }
        Some(g1_affine_to_compressed(&g1_to_affine(&g1_subgroup_msm(self.points.as_slice(), scalars.as_slice()))))
    }
}
