#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
mod fixed;

use crate::constants::{CURVE_B, FP_ONE, GLV_BETA, GLV_U, GLV_V, GLV_U_SCALED, GLV_V_SCALED};
use crate::fp::{
    fp_add, fp_double, fp_half, fp_eq, fp_from_be_bytes, fp_inv, fp_is_zero, fp_mul, fp_neg, fp_square,
    fp_sub, fp_to_be_bytes, Fp, FP_ZERO,
};
use crate::Error;

#[derive(Clone, Copy)]
pub struct G1Affine {
    pub x: Fp,
    pub y: Fp,
    pub infinity: bool,
}

#[derive(Clone, Copy)]
pub struct G1Jacobian {
    pub x: Fp,
    pub y: Fp,
    pub z: Fp,
}

pub const G1_INFINITY: G1Jacobian = G1Jacobian { x: FP_ONE, y: FP_ONE, z: FP_ZERO };

pub fn g1_decode(bytes: &[u8]) -> Result<G1Affine, Error> {
    if bytes.len() != 64 {
        return Err(Error::InvalidLength);
    }
    let x = match fp_from_be_bytes(&bytes[0..32]) {
        Some(value) => value,
        None => return Err(Error::CoordinateNotInField),
    };
    let y = match fp_from_be_bytes(&bytes[32..64]) {
        Some(value) => value,
        None => return Err(Error::CoordinateNotInField),
    };
    if fp_is_zero(&x) && fp_is_zero(&y) {
        return Ok(G1Affine { x: FP_ZERO, y: FP_ZERO, infinity: true });
    }
    let left = fp_square(&y);
    let right = fp_add(&fp_mul(&fp_square(&x), &x), &CURVE_B);
    if !fp_eq(&left, &right) {
        return Err(Error::PointNotOnCurve);
    }
    Ok(G1Affine { x, y, infinity: false })
}

pub fn g1_encode(point: &G1Affine) -> [u8; 64] {
    let mut out = [0u8; 64];
    if point.infinity {
        return out;
    }
    let x = fp_to_be_bytes(&point.x);
    let y = fp_to_be_bytes(&point.y);
    let mut i = 0;
    while i < 32 {
        out[i] = x[i];
        out[32 + i] = y[i];
        i += 1;
    }
    out
}

pub fn g1_from_affine(point: &G1Affine) -> G1Jacobian {
    if point.infinity {
        G1_INFINITY
    } else {
        G1Jacobian { x: point.x, y: point.y, z: FP_ONE }
    }
}

pub fn g1_to_affine(point: &G1Jacobian) -> G1Affine {
    if fp_is_zero(&point.z) {
        return G1Affine { x: FP_ZERO, y: FP_ZERO, infinity: true };
    }
    let z_inverse = fp_inv(&point.z);
    let z_inverse_squared = fp_square(&z_inverse);
    let z_inverse_cubed = fp_mul(&z_inverse_squared, &z_inverse);
    G1Affine {
        x: fp_mul(&point.x, &z_inverse_squared),
        y: fp_mul(&point.y, &z_inverse_cubed),
        infinity: false,
    }
}

pub fn g1_double(point: &G1Jacobian) -> G1Jacobian {
    if fp_is_zero(&point.z) {
        return G1_INFINITY;
    }
    let a = fp_square(&point.x);
    let b = fp_square(&point.y);
    let c = fp_square(&b);
    let d = fp_mul(&point.x, &b);
    let e = fp_add(&fp_half(&a), &a);
    let x3 = fp_sub(&fp_square(&e), &fp_double(&d));
    let y3 = fp_sub(&fp_mul(&e, &fp_sub(&d, &x3)), &c);
    let z3 = fp_mul(&point.y, &point.z);
    G1Jacobian { x: x3, y: y3, z: z3 }
}

pub fn g1_sum(a: &G1Affine, b: &G1Affine) -> G1Affine {
    if a.infinity {
        return *b;
    }
    if b.infinity {
        return *a;
    }
    let (num, den) = if fp_eq(&a.x, &b.x) {
        if !fp_eq(&a.y, &b.y) || fp_is_zero(&a.y) {
            return G1Affine { x: FP_ZERO, y: FP_ZERO, infinity: true };
        }
        let xx = fp_square(&a.x);
        (fp_add(&fp_double(&xx), &xx), fp_double(&a.y))
    } else {
        (fp_sub(&b.y, &a.y), fp_sub(&b.x, &a.x))
    };
    let slope = fp_mul(&num, &fp_inv(&den));
    let x = fp_sub(&fp_sub(&fp_square(&slope), &a.x), &b.x);
    let y = fp_sub(&fp_mul(&slope, &fp_sub(&a.x, &x)), &a.y);
    G1Affine { x, y, infinity: false }
}

fn mixed(left: &G1Jacobian, right: &G1Affine) -> (G1Jacobian, Fp) {
    if fp_is_zero(&left.z) {
        return (g1_from_affine(right), FP_ONE);
    }
    let zz = fp_square(&left.z);
    let h = fp_sub(&fp_mul(&right.x, &zz), &left.x);
    let r = fp_sub(&fp_mul(&right.y, &fp_mul(&zz, &left.z)), &left.y);
    if fp_is_zero(&h) {
        if fp_is_zero(&r) {
            return (g1_double(left), left.y);
        }
        return (G1_INFINITY, FP_ZERO);
    }
    let hh = fp_square(&h);
    let hhh = fp_mul(&hh, &h);
    let v = fp_mul(&left.x, &hh);
    let x = fp_sub(&fp_sub(&fp_square(&r), &hhh), &fp_double(&v));
    let y = fp_sub(&fp_mul(&r, &fp_sub(&v, &x)), &fp_mul(&left.y, &hhh));
    let z = fp_mul(&left.z, &h);
    (G1Jacobian { x, y, z }, h)
}

fn scale(point: &G1Affine, z: &Fp) -> G1Affine {
    let zz = fp_square(z);
    G1Affine {
        x: fp_mul(&point.x, &zz),
        y: fp_mul(&point.y, &fp_mul(&zz, z)),
        infinity: false,
    }
}

fn odd_multiples(point: &G1Affine) -> ([G1Affine; 8], Fp) {
    let doubled = g1_double(&g1_from_affine(point));
    let step = G1Affine { x: doubled.x, y: doubled.y, infinity: false };
    let mut odd = [scale(point, &doubled.z); 8];
    let mut ratios = [FP_ONE; 8];
    let mut running = g1_from_affine(&odd[0]);
    let mut i = 1;
    while i < 8 {
        let (next, ratio) = mixed(&running, &step);
        running = next;
        odd[i] = G1Affine { x: next.x, y: next.y, infinity: false };
        ratios[i] = ratio;
        i += 1;
    }
    let mut suffix = FP_ONE;
    i = 7;
    while i > 0 {
        suffix = fp_mul(&suffix, &ratios[i]);
        i -= 1;
        odd[i] = scale(&odd[i], &suffix);
    }
    (odd, fp_mul(&running.z, &doubled.z))
}

fn rounded_product(k: &[u64; 4], multiplier: &[u64; 3]) -> u128 {
    let mut product = [0u64; 7];
    product[3] = 0x8000000000000000;
    let mut i = 0;
    while i < 3 {
        let mut carry = 0;
        let mut j = 0;
        while j < 4 {
            let (lo, hi) = multiplier[i].carrying_mul_add(k[j], product[i + j], carry);
            product[i + j] = lo;
            carry = hi;
            j += 1;
        }
        product[i + 4] = carry;
        i += 1;
    }
    (product[4] as u128) | ((product[5] as u128) << 64)
}

fn split_scalar(bytes: &[u8; 32]) -> (i128, i128) {
    let mut k = [0u64; 4];
    let mut i = 0;
    while i < 32 {
        let limb = 3 - i / 8;
        k[limb] = (k[limb] << 8) | bytes[i] as u64;
        i += 1;
    }
    let a = rounded_product(&k, &GLV_U_SCALED);
    let b = rounded_product(&k, &GLV_V_SCALED);
    let low = (k[0] as u128) | ((k[1] as u128) << 64);
    let first = low.wrapping_sub(a.wrapping_mul(GLV_U)).wrapping_sub(b.wrapping_mul(GLV_V + GLV_U));
    let second = a.wrapping_mul(GLV_V).wrapping_sub(b.wrapping_mul(GLV_U));
    (first as i128, second as i128)
}

fn signed_window(value: u128) -> [i8; 129] {
    let mut digits = [0i8; 129];
    let mut k = value;
    let mut index = 0;
    while k > 0 {
        if k & 1 != 0 {
            let digit = ((k & 31) as i8 + 16) % 32 - 16;
            digits[index] = digit;
            if digit < 0 {
                k += (-digit) as u128;
            } else {
                k -= digit as u128;
            }
        }
        k >>= 1;
        index += 1;
    }
    digits
}

pub fn g1_mul(point: &G1Affine, scalar_be: &[u8; 32]) -> G1Jacobian {
    if point.infinity {
        return G1_INFINITY;
    }
    let (a, b) = split_scalar(scalar_be);
    let digits = [signed_window(a.unsigned_abs()), signed_window(b.unsigned_abs())];
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
    if let Some(product) = fixed::multiply(point, &digits, [a < 0, b < 0]) {
        return product;
    }
    let (mut odd, common_z) = odd_multiples(point);
    let mut image = odd;
    let mut i = 0;
    while i < 8 {
        image[i].x = fp_mul(&odd[i].x, &GLV_BETA);
        if a < 0 {
            odd[i].y = fp_neg(&odd[i].y);
        }
        if b < 0 {
            image[i].y = fp_neg(&image[i].y);
        }
        i += 1;
    }
    let mut acc = G1_INFINITY;
    let mut bit = 129;
    while bit > 0 {
        bit -= 1;
        acc = g1_double(&acc);
        i = 0;
        while i < 2 {
            let d = digits[i][bit];
            if d != 0 {
                let index = d.unsigned_abs() as usize / 2;
                let mut term = if i == 0 { odd[index] } else { image[index] };
                if d < 0 {
                    term.y = fp_neg(&term.y);
                }
                acc = mixed(&acc, &term).0;
            }
            i += 1;
        }
    }
    acc.z = fp_mul(&acc.z, &common_z);
    acc
}
