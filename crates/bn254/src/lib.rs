mod constants;
mod fp;
mod fp12;
mod fp2;
mod fp6;
mod g1;
mod g2;
mod pairing;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use crate::g1::{g1_add, g1_decode, g1_encode, g1_from_affine, g1_mul, g1_to_affine};
use crate::g2::g2_decode;
use crate::pairing::{miller_pair, pairing_product_is_one, MillerPair};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    InputTooLong,
    InvalidLength,
    CoordinateNotInField,
    PointNotOnCurve,
    PointNotInSubgroup,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rules {
    Uncapped,
    Granite,
    Jovian,
}

pub const ECADD_GAS: u64 = 150;
pub const ECMUL_GAS: u64 = 6000;
pub const ECPAIRING_BASE_GAS: u64 = 45000;
pub const ECPAIRING_PER_PAIR_GAS: u64 = 34000;
pub const ECADD_INPUT_LEN: usize = 128;
pub const ECMUL_INPUT_LEN: usize = 96;
pub const ECPAIRING_PAIR_LEN: usize = 192;
pub const GRANITE_MAX_PAIRING_INPUT_LEN: usize = 112687;
pub const JOVIAN_MAX_PAIRING_INPUT_LEN: usize = 81984;

pub fn ecadd_gas() -> u64 {
    ECADD_GAS
}

pub fn ecmul_gas() -> u64 {
    ECMUL_GAS
}

pub fn ecpairing_gas(input_len: usize) -> u64 {
    let pairs = (input_len / ECPAIRING_PAIR_LEN) as u64;
    ECPAIRING_BASE_GAS + pairs * ECPAIRING_PER_PAIR_GAS
}

pub fn ecpairing_input_len_allowed(rules: Rules, input_len: usize) -> bool {
    match rules {
        Rules::Uncapped => true,
        Rules::Granite => input_len <= GRANITE_MAX_PAIRING_INPUT_LEN,
        Rules::Jovian => input_len <= JOVIAN_MAX_PAIRING_INPUT_LEN,
    }
}

pub fn ecadd(input: &[u8]) -> Result<[u8; 64], Error> {
    let mut padded = [0u8; 128];
    let mut i = 0;
    while i < 128 && i < input.len() {
        padded[i] = input[i];
        i += 1;
    }
    let left = match g1_decode(&padded[0..64]) {
        Ok(point) => point,
        Err(error) => return Err(error),
    };
    let right = match g1_decode(&padded[64..128]) {
        Ok(point) => point,
        Err(error) => return Err(error),
    };
    let sum = g1_add(&g1_from_affine(&left), &g1_from_affine(&right));
    Ok(g1_encode(&g1_to_affine(&sum)))
}

pub fn ecmul(input: &[u8]) -> Result<[u8; 64], Error> {
    let mut padded = [0u8; 96];
    let mut i = 0;
    while i < 96 && i < input.len() {
        padded[i] = input[i];
        i += 1;
    }
    let point = match g1_decode(&padded[0..64]) {
        Ok(point) => point,
        Err(error) => return Err(error),
    };
    let mut scalar = [0u8; 32];
    let mut j = 0;
    while j < 32 {
        scalar[j] = padded[64 + j];
        j += 1;
    }
    let product = g1_mul(&point, &scalar);
    Ok(g1_encode(&g1_to_affine(&product)))
}

pub fn ecpairing(input: &[u8]) -> Result<[u8; 32], Error> {
    ecpairing_with_rules(input, Rules::Uncapped)
}

pub fn ecpairing_with_rules(input: &[u8], rules: Rules) -> Result<[u8; 32], Error> {
    if !ecpairing_input_len_allowed(rules, input.len()) {
        return Err(Error::InputTooLong);
    }
    if input.len() % ECPAIRING_PAIR_LEN != 0 {
        return Err(Error::InvalidLength);
    }
    let count = input.len() / ECPAIRING_PAIR_LEN;
    let mut pairs: Vec<MillerPair> = Vec::with_capacity(count);
    let mut index = 0;
    while index < count {
        let start = index * ECPAIRING_PAIR_LEN;
        let g1 = match g1_decode(&input[start..start + 64]) {
            Ok(point) => point,
            Err(error) => return Err(error),
        };
        let g2 = match g2_decode(&input[start + 64..start + 192]) {
            Ok(point) => point,
            Err(error) => return Err(error),
        };
        if !g1.infinity && !g2.infinity {
            pairs.push(miller_pair(&g1, &g2));
        }
        index += 1;
    }
    let mut out = [0u8; 32];
    if pairing_product_is_one(pairs.as_mut_slice()) {
        out[31] = 1;
    }
    Ok(out)
}
