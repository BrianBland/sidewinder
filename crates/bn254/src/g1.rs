use crate::constants::{CURVE_B, FP_ONE};
use crate::fp::{
    fp_add, fp_double, fp_eq, fp_from_be_bytes, fp_inv, fp_is_zero, fp_mul, fp_square,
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
    let x_plus_b = fp_add(&point.x, &b);
    let d = fp_double(&fp_sub(&fp_sub(&fp_square(&x_plus_b), &a), &c));
    let e = fp_add(&fp_double(&a), &a);
    let f = fp_square(&e);
    let x3 = fp_sub(&f, &fp_double(&d));
    let eight_c = fp_double(&fp_double(&fp_double(&c)));
    let y3 = fp_sub(&fp_mul(&e, &fp_sub(&d, &x3)), &eight_c);
    let z3 = fp_double(&fp_mul(&point.y, &point.z));
    G1Jacobian { x: x3, y: y3, z: z3 }
}

pub fn g1_add(left: &G1Jacobian, right: &G1Jacobian) -> G1Jacobian {
    if fp_is_zero(&left.z) {
        return *right;
    }
    if fp_is_zero(&right.z) {
        return *left;
    }
    let z1z1 = fp_square(&left.z);
    let z2z2 = fp_square(&right.z);
    let u1 = fp_mul(&left.x, &z2z2);
    let u2 = fp_mul(&right.x, &z1z1);
    let s1 = fp_mul(&left.y, &fp_mul(&z2z2, &right.z));
    let s2 = fp_mul(&right.y, &fp_mul(&z1z1, &left.z));
    if fp_eq(&u1, &u2) {
        if fp_eq(&s1, &s2) {
            return g1_double(left);
        }
        return G1_INFINITY;
    }
    let h = fp_sub(&u2, &u1);
    let r = fp_sub(&s2, &s1);
    let hh = fp_square(&h);
    let hhh = fp_mul(&hh, &h);
    let v = fp_mul(&u1, &hh);
    let x3 = fp_sub(&fp_sub(&fp_square(&r), &hhh), &fp_double(&v));
    let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_mul(&s1, &hhh));
    let z3 = fp_mul(&fp_mul(&left.z, &right.z), &h);
    G1Jacobian { x: x3, y: y3, z: z3 }
}

pub fn g1_mul(point: &G1Affine, scalar_be: &[u8; 32]) -> G1Jacobian {
    if point.infinity {
        return G1_INFINITY;
    }
    let mut table = [G1_INFINITY; 16];
    table[1] = g1_from_affine(point);
    let mut i = 2;
    while i < 16 {
        table[i] = g1_add(&table[i - 1], &table[1]);
        i += 1;
    }
    let mut acc = G1_INFINITY;
    let mut index = 0;
    while index < 32 {
        let byte = scalar_be[index];
        let high = (byte >> 4) as usize;
        let low = (byte & 15) as usize;
        acc = g1_double(&g1_double(&g1_double(&g1_double(&acc))));
        if high != 0 {
            acc = g1_add(&acc, &table[high]);
        }
        acc = g1_double(&g1_double(&g1_double(&g1_double(&acc))));
        if low != 0 {
            acc = g1_add(&acc, &table[low]);
        }
        index += 1;
    }
    acc
}
