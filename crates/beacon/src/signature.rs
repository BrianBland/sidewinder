use bls12_381::fp::fp_add;
use bls12_381::fp::fp_from_be_bytes;
use bls12_381::fp::fp_is_lexicographically_largest;
use bls12_381::fp::fp_is_zero;
use bls12_381::fp::fp_mul;
use bls12_381::fp::fp_to_be_bytes;
use bls12_381::fp::Fp;
use bls12_381::fp::FP_ZERO;
use bls12_381::fp12::Fp12;
use bls12_381::fp2::Fp2;
use bls12_381::g1::g1_add_affine;
use bls12_381::g1::g1_affine_from_compressed;
use bls12_381::g1::g1_affine_in_subgroup;
use bls12_381::g1::g1_affine_neg;
use bls12_381::g1::g1_is_infinity;
use bls12_381::g1::g1_to_affine;
use bls12_381::g1::G1Affine;
use bls12_381::g1::G1_GENERATOR;
use bls12_381::g1::G1_INFINITY;
use bls12_381::g2::g2_add_affine;
use bls12_381::g2::g2_affine_from_compressed;
use bls12_381::g2::g2_affine_in_subgroup;
use bls12_381::g2::g2_from_affine;
use bls12_381::g2::g2_to_affine;
use bls12_381::g2::G2Affine;
use bls12_381::g2::G2_INFINITY;
use bls12_381::map::map_fp2_to_g2;
use bls12_381::pairing::final_exponentiation;
use bls12_381::pairing::miller_loop;
use bls12_381::pairing::pairing_product_is_one;

use crate::hash::hash_bytes;

const TAG: &[u8; 43] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const BLOCKS: usize = 8;

fn expand(message: &[u8]) -> [u8; 256] {
    let mut first: Vec<u8> = Vec::with_capacity(64 + message.len() + 3 + 44);
    first.extend_from_slice([0u8; 64].as_slice());
    first.extend_from_slice(message);
    first.extend_from_slice([1u8, 0, 0].as_slice());
    first.extend_from_slice(TAG.as_slice());
    first.push(43);
    let seed = hash_bytes(first.as_slice());
    let mut out = [0u8; 256];
    let mut last = [0u8; 32];
    let mut block: usize = 0;
    while block < BLOCKS {
        let mut plain: Vec<u8> = Vec::with_capacity(32 + 1 + 44);
        let mut index: usize = 0;
        while index < 32 {
            plain.push(seed[index] ^ last[index]);
            index += 1;
        }
        plain.push(block as u8 + 1);
        plain.extend_from_slice(TAG.as_slice());
        plain.push(43);
        last = hash_bytes(plain.as_slice());
        index = 0;
        while index < 32 {
            out[32 * block + index] = last[index];
            index += 1;
        }
        block += 1;
    }
    out
}

fn half(bytes: &[u8; 256], at: usize) -> Fp {
    let mut wide = [0u8; 48];
    let mut index: usize = 0;
    while index < 32 {
        wide[16 + index] = bytes[at + index];
        index += 1;
    }
    match fp_from_be_bytes(&wide) {
        Some(value) => value,
        None => FP_ZERO,
    }
}

fn reduced(bytes: &[u8; 256], at: usize) -> Fp {
    let mut shift = [0u8; 48];
    shift[15] = 1;
    match fp_from_be_bytes(&shift) {
        Some(power) => fp_add(&fp_mul(&half(bytes, at), &power), &half(bytes, at + 32)),
        None => FP_ZERO,
    }
}

pub fn hash_to_curve(message: &[u8]) -> G2Affine {
    let bytes = expand(message);
    let first = Fp2 { c0: reduced(&bytes, 0), c1: reduced(&bytes, 64) };
    let second = Fp2 { c0: reduced(&bytes, 128), c1: reduced(&bytes, 192) };
    g2_to_affine(&g2_add_affine(&g2_from_affine(&map_fp2_to_g2(&first)), &map_fp2_to_g2(&second)))
}

pub fn public_key(bytes: &[u8]) -> Option<G1Affine> {
    if bytes.len() != 48 {
        return None;
    }
    let mut plain = [0u8; 48];
    let mut index: usize = 0;
    while index < 48 {
        plain[index] = bytes[index];
        index += 1;
    }
    let point = g1_affine_from_compressed(&plain)?;
    if point.infinity || !g1_affine_in_subgroup(&point) { None } else { Some(point) }
}

pub fn compressed(point: &G2Affine) -> [u8; 96] {
    let mut out = [0u8; 96];
    out[0..48].copy_from_slice(&fp_to_be_bytes(&point.x.c1));
    out[48..96].copy_from_slice(&fp_to_be_bytes(&point.x.c0));
    let leading = if fp_is_zero(&point.y.c1) { &point.y.c0 } else { &point.y.c1 };
    out[0] |= if fp_is_lexicographically_largest(leading) { 0xa0 } else { 0x80 };
    out
}

pub fn joined(signatures: &[[u8; 96]]) -> Option<[u8; 96]> {
    let mut total = G2_INFINITY;
    for signature in signatures {
        total = g2_add_affine(&total, &g2_affine_from_compressed(signature)?);
    }
    let sum = g2_to_affine(&total);
    if sum.infinity { None } else { Some(compressed(&sum)) }
}

pub fn aggregate_holds(keys: &[G1Affine], message: &[u8], signature: &[u8; 96]) -> bool {
    match g2_affine_from_compressed(signature) {
        Some(signed) => holds(keys, &hash_to_curve(message), &signed),
        None => false,
    }
}

pub fn paired(key: &G1Affine, point: &G2Affine) -> Fp12 {
    final_exponentiation(&miller_loop(&[*key], &[*point]))
}

pub fn holds(keys: &[G1Affine], message: &G2Affine, signed: &G2Affine) -> bool {
    if signed.infinity || !g2_affine_in_subgroup(signed) {
        return false;
    }
    let mut total = G1_INFINITY;
    let mut index: usize = 0;
    while index < keys.len() {
        total = g1_add_affine(&total, &keys[index]);
        index += 1;
    }
    if g1_is_infinity(&total) {
        return false;
    }
    let left = [g1_to_affine(&total), g1_affine_neg(&G1_GENERATOR)];
    let right = [*message, *signed];
    pairing_product_is_one(left.as_slice(), right.as_slice())
}
