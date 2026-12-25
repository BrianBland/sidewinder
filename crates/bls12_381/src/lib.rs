#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
mod packed;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
mod ifma;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
mod lanes;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
mod batch;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "adx", target_feature = "bmi2"))]
mod adx;
pub mod constants;
pub mod fp;
pub mod fp12;
pub mod fp2;
pub mod g1;
pub mod g2;
pub mod map;
mod modinv;
pub mod pairing;
pub mod scalar;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use crate::constants::{
    G1_ADD_GAS, G1_MSM_BASE_GAS, G1_MSM_DISCOUNT, G2_ADD_GAS, G2_MSM_BASE_GAS, G2_MSM_DISCOUNT,
    ISTHMUS_G1_MSM_MAX_INPUT_BYTES, ISTHMUS_G2_MSM_MAX_INPUT_BYTES,
    ISTHMUS_PAIRING_MAX_INPUT_BYTES, JOVIAN_G1_MSM_MAX_INPUT_BYTES,
    JOVIAN_G2_MSM_MAX_INPUT_BYTES, JOVIAN_PAIRING_MAX_INPUT_BYTES, MAP_FP2_TO_G2_GAS,
    MAP_FP_TO_G1_GAS, MSM_GAS_MULTIPLIER, PAIRING_BASE_GAS, PAIRING_PER_PAIR_GAS,
};
use crate::fp::{fp_from_be_bytes, fp_is_zero, fp_to_be_bytes, Fp};
use crate::fp2::{fp2_is_zero, Fp2};
use crate::g1::{
    g1_affine_in_subgroup, g1_affine_is_on_curve, g1_subgroup_msm,
    g1_to_affine, G1Affine, G1_AFFINE_INFINITY,
};
use crate::g2::{
    g2_affine_in_subgroup, g2_affine_is_on_curve, g2_subgroup_msm,
    g2_to_affine, G2Affine, G2_AFFINE_INFINITY,
};
use crate::map::{map_fp2_to_g2, map_fp_to_g1};
use crate::pairing::pairing_product_is_one;
use crate::scalar::scalar_is_zero;

pub const G1_ADD_ADDRESS: u8 = 0x0b;
pub const G1_MSM_ADDRESS: u8 = 0x0c;
pub const G2_ADD_ADDRESS: u8 = 0x0d;
pub const G2_MSM_ADDRESS: u8 = 0x0e;
pub const PAIRING_CHECK_ADDRESS: u8 = 0x0f;
pub const MAP_FP_TO_G1_ADDRESS: u8 = 0x10;
pub const MAP_FP2_TO_G2_ADDRESS: u8 = 0x11;

pub const FP_ENCODED_BYTES: usize = 64;
pub const G1_ENCODED_BYTES: usize = 128;
pub const G2_ENCODED_BYTES: usize = 256;
pub const SCALAR_BYTES: usize = 32;
pub const G1_MSM_ITEM_BYTES: usize = 160;
pub const G2_MSM_ITEM_BYTES: usize = 288;
pub const PAIRING_ITEM_BYTES: usize = 384;
pub const MAX_OUTPUT_BYTES: usize = 256;

#[derive(Clone, Copy)]
pub struct InputLimits {
    pub g1_msm_bytes: usize,
    pub g2_msm_bytes: usize,
    pub pairing_bytes: usize,
}

pub const UNLIMITED_INPUT_BYTES: usize = 0xffff_ffff_ffff_ffff;

pub const PRAGUE_LIMITS: InputLimits = InputLimits {
    g1_msm_bytes: UNLIMITED_INPUT_BYTES,
    g2_msm_bytes: UNLIMITED_INPUT_BYTES,
    pairing_bytes: UNLIMITED_INPUT_BYTES,
};

pub const ISTHMUS_LIMITS: InputLimits = InputLimits {
    g1_msm_bytes: ISTHMUS_G1_MSM_MAX_INPUT_BYTES,
    g2_msm_bytes: ISTHMUS_G2_MSM_MAX_INPUT_BYTES,
    pairing_bytes: ISTHMUS_PAIRING_MAX_INPUT_BYTES,
};

pub const JOVIAN_LIMITS: InputLimits = InputLimits {
    g1_msm_bytes: JOVIAN_G1_MSM_MAX_INPUT_BYTES,
    g2_msm_bytes: JOVIAN_G2_MSM_MAX_INPUT_BYTES,
    pairing_bytes: JOVIAN_PAIRING_MAX_INPUT_BYTES,
};

fn decode_fp(input: &[u8], offset: usize) -> Option<Fp> {
    let mut index: usize = 0;
    while index < 16 {
        if input[offset + index] != 0 {
            return None;
        }
        index += 1;
    }
    let mut bytes = [0u8; 48];
    index = 0;
    while index < 48 {
        bytes[index] = input[offset + 16 + index];
        index += 1;
    }
    fp_from_be_bytes(&bytes)
}

fn decode_fp2(input: &[u8], offset: usize) -> Option<Fp2> {
    let c0 = match decode_fp(input, offset) {
        Some(value) => value,
        None => return None,
    };
    let c1 = match decode_fp(input, offset + 64) {
        Some(value) => value,
        None => return None,
    };
    Some(Fp2 { c0: c0, c1: c1 })
}

fn decode_g1(input: &[u8], offset: usize, check_subgroup: bool) -> Option<G1Affine> {
    let x = match decode_fp(input, offset) {
        Some(value) => value,
        None => return None,
    };
    let y = match decode_fp(input, offset + 64) {
        Some(value) => value,
        None => return None,
    };
    if fp_is_zero(&x) && fp_is_zero(&y) {
        return Some(G1_AFFINE_INFINITY);
    }
    let point = G1Affine { x: x, y: y, infinity: false };
    if !g1_affine_is_on_curve(&point) {
        return None;
    }
    if check_subgroup && !g1_affine_in_subgroup(&point) {
        return None;
    }
    Some(point)
}

fn decode_g2(input: &[u8], offset: usize, check_subgroup: bool) -> Option<G2Affine> {
    let x = match decode_fp2(input, offset) {
        Some(value) => value,
        None => return None,
    };
    let y = match decode_fp2(input, offset + 128) {
        Some(value) => value,
        None => return None,
    };
    if fp2_is_zero(&x) && fp2_is_zero(&y) {
        return Some(G2_AFFINE_INFINITY);
    }
    let point = G2Affine { x: x, y: y, infinity: false };
    if !g2_affine_is_on_curve(&point) {
        return None;
    }
    if check_subgroup && !g2_affine_in_subgroup(&point) {
        return None;
    }
    Some(point)
}

fn decode_scalar(input: &[u8], offset: usize) -> [u8; 32] {
    let mut scalar = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        scalar[index] = input[offset + index];
        index += 1;
    }
    scalar
}

pub fn encode_g1(point: &G1Affine) -> [u8; 128] {
    let mut out = [0u8; 128];
    if point.infinity {
        return out;
    }
    let x = fp_to_be_bytes(&point.x);
    let y = fp_to_be_bytes(&point.y);
    let mut index: usize = 0;
    while index < 48 {
        out[16 + index] = x[index];
        out[80 + index] = y[index];
        index += 1;
    }
    out
}

pub fn encode_g2(point: &G2Affine) -> [u8; 256] {
    let mut out = [0u8; 256];
    if point.infinity {
        return out;
    }
    let x0 = fp_to_be_bytes(&point.x.c0);
    let x1 = fp_to_be_bytes(&point.x.c1);
    let y0 = fp_to_be_bytes(&point.y.c0);
    let y1 = fp_to_be_bytes(&point.y.c1);
    let mut index: usize = 0;
    while index < 48 {
        out[16 + index] = x0[index];
        out[80 + index] = x1[index];
        out[144 + index] = y0[index];
        out[208 + index] = y1[index];
        index += 1;
    }
    out
}

fn msm_gas(pairs: usize, discounts: &[u16; 128], base_gas: u64) -> Option<u64> {
    if pairs == 0 {
        return None;
    }
    let mut position = pairs - 1;
    if position > 127 {
        position = 127;
    }
    let product = (pairs as u128) * (discounts[position] as u128) * (base_gas as u128);
    let gas = product / (MSM_GAS_MULTIPLIER as u128);
    if gas > 0xffff_ffff_ffff_ffff {
        return None;
    }
    Some(gas as u64)
}

pub fn g1_msm_gas(input_bytes: usize) -> Option<u64> {
    if input_bytes == 0 || input_bytes % G1_MSM_ITEM_BYTES != 0 {
        return None;
    }
    msm_gas(input_bytes / G1_MSM_ITEM_BYTES, &G1_MSM_DISCOUNT, G1_MSM_BASE_GAS)
}

pub fn g2_msm_gas(input_bytes: usize) -> Option<u64> {
    if input_bytes == 0 || input_bytes % G2_MSM_ITEM_BYTES != 0 {
        return None;
    }
    msm_gas(input_bytes / G2_MSM_ITEM_BYTES, &G2_MSM_DISCOUNT, G2_MSM_BASE_GAS)
}

pub fn pairing_check_gas(input_bytes: usize) -> Option<u64> {
    if input_bytes == 0 || input_bytes % PAIRING_ITEM_BYTES != 0 {
        return None;
    }
    let pairs = (input_bytes / PAIRING_ITEM_BYTES) as u128;
    let gas = pairs * (PAIRING_PER_PAIR_GAS as u128) + (PAIRING_BASE_GAS as u128);
    if gas > 0xffff_ffff_ffff_ffff {
        return None;
    }
    Some(gas as u64)
}

pub fn required_gas(address: u8, input_bytes: usize, limits: &InputLimits) -> Option<u64> {
    if address == G1_ADD_ADDRESS {
        if input_bytes == 2 * G1_ENCODED_BYTES {
            return Some(G1_ADD_GAS);
        }
        return None;
    }
    if address == G2_ADD_ADDRESS {
        if input_bytes == 2 * G2_ENCODED_BYTES {
            return Some(G2_ADD_GAS);
        }
        return None;
    }
    if address == G1_MSM_ADDRESS {
        if input_bytes > limits.g1_msm_bytes {
            return None;
        }
        return g1_msm_gas(input_bytes);
    }
    if address == G2_MSM_ADDRESS {
        if input_bytes > limits.g2_msm_bytes {
            return None;
        }
        return g2_msm_gas(input_bytes);
    }
    if address == PAIRING_CHECK_ADDRESS {
        if input_bytes > limits.pairing_bytes {
            return None;
        }
        return pairing_check_gas(input_bytes);
    }
    if address == MAP_FP_TO_G1_ADDRESS {
        if input_bytes == FP_ENCODED_BYTES {
            return Some(MAP_FP_TO_G1_GAS);
        }
        return None;
    }
    if address == MAP_FP2_TO_G2_ADDRESS {
        if input_bytes == 2 * FP_ENCODED_BYTES {
            return Some(MAP_FP2_TO_G2_GAS);
        }
        return None;
    }
    None
}

pub fn declared_gas(address: u8, input_bytes: usize) -> u64 {
    let price = match address {
        G1_ADD_ADDRESS => Some(G1_ADD_GAS),
        G2_ADD_ADDRESS => Some(G2_ADD_GAS),
        G1_MSM_ADDRESS => g1_msm_gas(input_bytes - input_bytes % G1_MSM_ITEM_BYTES),
        G2_MSM_ADDRESS => g2_msm_gas(input_bytes - input_bytes % G2_MSM_ITEM_BYTES),
        PAIRING_CHECK_ADDRESS if input_bytes < PAIRING_ITEM_BYTES => Some(PAIRING_BASE_GAS),
        PAIRING_CHECK_ADDRESS => pairing_check_gas(input_bytes - input_bytes % PAIRING_ITEM_BYTES),
        MAP_FP_TO_G1_ADDRESS => Some(MAP_FP_TO_G1_GAS),
        MAP_FP2_TO_G2_ADDRESS => Some(MAP_FP2_TO_G2_GAS),
        _ => None,
    };
    price.unwrap_or(0)
}

pub fn g1_add_precompile(input: &[u8]) -> Option<[u8; 128]> {
    if input.len() != 2 * G1_ENCODED_BYTES {
        return None;
    }
    let left = match decode_g1(input, 0, false) {
        Some(point) => point,
        None => return None,
    };
    let right = match decode_g1(input, G1_ENCODED_BYTES, false) {
        Some(point) => point,
        None => return None,
    };
    Some(encode_g1(&crate::g1::g1_sum(&left, &right)))
}

pub fn g2_add_precompile(input: &[u8]) -> Option<[u8; 256]> {
    if input.len() != 2 * G2_ENCODED_BYTES {
        return None;
    }
    let left = match decode_g2(input, 0, false) {
        Some(point) => point,
        None => return None,
    };
    let right = match decode_g2(input, G2_ENCODED_BYTES, false) {
        Some(point) => point,
        None => return None,
    };
    Some(encode_g2(&crate::g2::g2_sum(&left, &right)))
}

pub fn g1_msm_precompile(input: &[u8]) -> Option<[u8; 128]> {
    let total = input.len();
    if total == 0 || total % G1_MSM_ITEM_BYTES != 0 {
        return None;
    }
    let mut points: Vec<G1Affine> = Vec::new();
    let mut scalars: Vec<[u8; 32]> = Vec::new();
    let mut offset: usize = 0;
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
    while total - offset >= 4 * G1_MSM_ITEM_BYTES {
        let lanes = ((total - offset) / G1_MSM_ITEM_BYTES).min(8);
        let mut group = [G1_AFFINE_INFINITY; 8];
        for i in 0..lanes {
            let pos = offset + i * G1_MSM_ITEM_BYTES;
            group[i] = decode_g1(input, pos, false)?;
            let scalar = decode_scalar(input, pos + G1_ENCODED_BYTES);
            if !group[i].infinity && !scalar_is_zero(&scalar) {
                points.push(group[i]);
                scalars.push(scalar);
            }
        }
        if !batch::g1_valid(&group) {
            return None;
        }
        offset += lanes * G1_MSM_ITEM_BYTES;
    }
    while offset < total {
        let point = match decode_g1(input, offset, true) {
            Some(point) => point,
            None => return None,
        };
        let scalar = decode_scalar(input, offset + G1_ENCODED_BYTES);
        if !point.infinity && !scalar_is_zero(&scalar) {
            points.push(point);
            scalars.push(scalar);
        }
        offset += G1_MSM_ITEM_BYTES;
    }
    let sum = g1_subgroup_msm(points.as_slice(), scalars.as_slice());
    Some(encode_g1(&g1_to_affine(&sum)))
}

pub fn g2_msm_precompile(input: &[u8]) -> Option<[u8; 256]> {
    let total = input.len();
    if total == 0 || total % G2_MSM_ITEM_BYTES != 0 {
        return None;
    }
    let mut points: Vec<G2Affine> = Vec::new();
    let mut scalars: Vec<[u8; 32]> = Vec::new();
    let mut offset: usize = 0;
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
    while total - offset >= 4 * G2_MSM_ITEM_BYTES {
        let lanes = ((total - offset) / G2_MSM_ITEM_BYTES).min(8);
        let mut group = [G2_AFFINE_INFINITY; 8];
        for i in 0..lanes {
            let pos = offset + i * G2_MSM_ITEM_BYTES;
            group[i] = decode_g2(input, pos, false)?;
            let scalar = decode_scalar(input, pos + G2_ENCODED_BYTES);
            if !group[i].infinity && !scalar_is_zero(&scalar) {
                points.push(group[i]);
                scalars.push(scalar);
            }
        }
        if !batch::g2_valid(&group) {
            return None;
        }
        offset += lanes * G2_MSM_ITEM_BYTES;
    }
    while offset < total {
        let point = match decode_g2(input, offset, true) {
            Some(point) => point,
            None => return None,
        };
        let scalar = decode_scalar(input, offset + G2_ENCODED_BYTES);
        if !point.infinity && !scalar_is_zero(&scalar) {
            points.push(point);
            scalars.push(scalar);
        }
        offset += G2_MSM_ITEM_BYTES;
    }
    let sum = g2_subgroup_msm(points.as_slice(), scalars.as_slice());
    Some(encode_g2(&g2_to_affine(&sum)))
}

pub fn pairing_check_precompile(input: &[u8]) -> Option<[u8; 32]> {
    let total = input.len();
    if total == 0 || total % PAIRING_ITEM_BYTES != 0 {
        return None;
    }
    let mut g1_points: Vec<G1Affine> = Vec::new();
    let mut g2_points: Vec<G2Affine> = Vec::new();
    let mut offset: usize = 0;
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
    while total - offset >= 4 * PAIRING_ITEM_BYTES {
        let lanes = ((total - offset) / PAIRING_ITEM_BYTES).min(8);
        let mut left = [G1_AFFINE_INFINITY; 8];
        let mut right = [G2_AFFINE_INFINITY; 8];
        for i in 0..lanes {
            let pos = offset + i * PAIRING_ITEM_BYTES;
            left[i] = decode_g1(input, pos, false)?;
            right[i] = decode_g2(input, pos + G1_ENCODED_BYTES, false)?;
            if !left[i].infinity && !right[i].infinity {
                g1_points.push(left[i]);
                g2_points.push(right[i]);
            }
        }
        if !batch::g1_valid(&left) || !batch::g2_valid(&right) {
            return None;
        }
        offset += lanes * PAIRING_ITEM_BYTES;
    }
    while offset < total {
        let g1_point = match decode_g1(input, offset, true) {
            Some(point) => point,
            None => return None,
        };
        let g2_point = match decode_g2(input, offset + G1_ENCODED_BYTES, true) {
            Some(point) => point,
            None => return None,
        };
        if !g1_point.infinity && !g2_point.infinity {
            g1_points.push(g1_point);
            g2_points.push(g2_point);
        }
        offset += PAIRING_ITEM_BYTES;
    }
    let mut out = [0u8; 32];
    if pairing_product_is_one(g1_points.as_slice(), g2_points.as_slice()) {
        out[31] = 1;
    }
    Some(out)
}

pub fn map_fp_to_g1_precompile(input: &[u8]) -> Option<[u8; 128]> {
    if input.len() != FP_ENCODED_BYTES {
        return None;
    }
    let u = match decode_fp(input, 0) {
        Some(value) => value,
        None => return None,
    };
    Some(encode_g1(&map_fp_to_g1(&u)))
}

pub fn map_fp2_to_g2_precompile(input: &[u8]) -> Option<[u8; 256]> {
    if input.len() != 2 * FP_ENCODED_BYTES {
        return None;
    }
    let u = match decode_fp2(input, 0) {
        Some(value) => value,
        None => return None,
    };
    Some(encode_g2(&map_fp2_to_g2(&u)))
}

fn copy_128(result: Option<[u8; 128]>, output: &mut [u8; 256]) -> Option<usize> {
    match result {
        Some(bytes) => {
            let mut index: usize = 0;
            while index < 128 {
                output[index] = bytes[index];
                index += 1;
            }
            Some(128)
        }
        None => None,
    }
}

fn copy_256(result: Option<[u8; 256]>, output: &mut [u8; 256]) -> Option<usize> {
    match result {
        Some(bytes) => {
            *output = bytes;
            Some(256)
        }
        None => None,
    }
}

pub fn execute(
    address: u8,
    input: &[u8],
    gas_limit: u64,
    limits: &InputLimits,
    output: &mut [u8; 256],
) -> Option<(u64, usize)> {
    let gas = match required_gas(address, input.len(), limits) {
        Some(gas) => gas,
        None => return None,
    };
    if gas > gas_limit {
        return None;
    }
    let written = if address == G1_ADD_ADDRESS {
        copy_128(g1_add_precompile(input), output)
    } else if address == G1_MSM_ADDRESS {
        copy_128(g1_msm_precompile(input), output)
    } else if address == G2_ADD_ADDRESS {
        copy_256(g2_add_precompile(input), output)
    } else if address == G2_MSM_ADDRESS {
        copy_256(g2_msm_precompile(input), output)
    } else if address == PAIRING_CHECK_ADDRESS {
        match pairing_check_precompile(input) {
            Some(bytes) => {
                let mut index: usize = 0;
                while index < 32 {
                    output[index] = bytes[index];
                    index += 1;
                }
                Some(32)
            }
            None => None,
        }
    } else if address == MAP_FP_TO_G1_ADDRESS {
        copy_128(map_fp_to_g1_precompile(input), output)
    } else {
        copy_256(map_fp2_to_g2_precompile(input), output)
    };
    match written {
        Some(length) => Some((gas, length)),
        None => None,
    }
}
