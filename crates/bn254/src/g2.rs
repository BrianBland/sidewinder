use crate::constants::{BN_X, BN_X_BITS, FP_ONE, FROBENIUS_1, TWIST_B};
use crate::fp::{fp_from_be_bytes, FP_ZERO};
use crate::fp2::{
    fp2_add, fp2_conjugate, fp2_double, fp2_half, fp2_eq, fp2_is_zero, fp2_mul, fp2_neg, fp2_square,
    fp2_sub, Fp2, FP2_ZERO,
};
use crate::Error;

#[derive(Clone, Copy)]
pub struct G2Affine {
    pub x: Fp2,
    pub y: Fp2,
    pub infinity: bool,
}

#[derive(Clone, Copy)]
pub struct G2Jacobian {
    pub x: Fp2,
    pub y: Fp2,
    pub z: Fp2,
}

pub const FP2_ONE: Fp2 = Fp2 { c0: FP_ONE, c1: FP_ZERO };

pub const G2_INFINITY: G2Jacobian = G2Jacobian { x: FP2_ONE, y: FP2_ONE, z: FP2_ZERO };

fn fp2_decode(bytes: &[u8]) -> Result<Fp2, Error> {
    let imaginary = match fp_from_be_bytes(&bytes[0..32]) {
        Some(value) => value,
        None => return Err(Error::CoordinateNotInField),
    };
    let real = match fp_from_be_bytes(&bytes[32..64]) {
        Some(value) => value,
        None => return Err(Error::CoordinateNotInField),
    };
    Ok(Fp2 { c0: real, c1: imaginary })
}

pub fn decode_curve(bytes: &[u8]) -> Result<G2Affine, Error> {
    if bytes.len() != 128 {
        return Err(Error::InvalidLength);
    }
    let x = match fp2_decode(&bytes[0..64]) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let y = match fp2_decode(&bytes[64..128]) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    if fp2_is_zero(&x) && fp2_is_zero(&y) {
        return Ok(G2Affine { x: FP2_ZERO, y: FP2_ZERO, infinity: true });
    }
    let left = fp2_square(&y);
    let right = fp2_add(&fp2_mul(&fp2_square(&x), &x), &TWIST_B);
    if !fp2_eq(&left, &right) {
        return Err(Error::PointNotOnCurve);
    }
    Ok(G2Affine { x, y, infinity: false })
}

pub fn g2_decode(bytes: &[u8]) -> Result<G2Affine, Error> {
    let point = match decode_curve(bytes) {
        Ok(point) => point,
        Err(error) => return Err(error),
    };
    if !g2_in_subgroup(&point) {
        return Err(Error::PointNotInSubgroup);
    }
    Ok(point)
}

pub fn g2_from_affine(point: &G2Affine) -> G2Jacobian {
    if point.infinity {
        G2_INFINITY
    } else {
        G2Jacobian { x: point.x, y: point.y, z: FP2_ONE }
    }
}

pub fn g2_affine_neg(point: &G2Affine) -> G2Affine {
    G2Affine { x: point.x, y: fp2_neg(&point.y), infinity: point.infinity }
}

pub fn g2_affine_psi(point: &G2Affine) -> G2Affine {
    G2Affine {
        x: fp2_mul(&fp2_conjugate(&point.x), &FROBENIUS_1[2]),
        y: fp2_mul(&fp2_conjugate(&point.y), &FROBENIUS_1[3]),
        infinity: point.infinity,
    }
}

pub fn g2_psi(point: &G2Jacobian) -> G2Jacobian {
    G2Jacobian {
        x: fp2_mul(&fp2_conjugate(&point.x), &FROBENIUS_1[2]),
        y: fp2_mul(&fp2_conjugate(&point.y), &FROBENIUS_1[3]),
        z: fp2_conjugate(&point.z),
    }
}

pub fn g2_double(point: &G2Jacobian) -> G2Jacobian {
    if fp2_is_zero(&point.z) {
        return G2_INFINITY;
    }
    let a = fp2_square(&point.x);
    let b = fp2_square(&point.y);
    let c = fp2_square(&b);
    let d = fp2_mul(&point.x, &b);
    let e = fp2_add(&fp2_half(&a), &a);
    let x3 = fp2_sub(&fp2_square(&e), &fp2_double(&d));
    let y3 = fp2_sub(&fp2_mul(&e, &fp2_sub(&d, &x3)), &c);
    let z3 = fp2_mul(&point.y, &point.z);
    G2Jacobian { x: x3, y: y3, z: z3 }
}

pub fn g2_add(left: &G2Jacobian, right: &G2Jacobian) -> G2Jacobian {
    if fp2_is_zero(&left.z) {
        return *right;
    }
    if fp2_is_zero(&right.z) {
        return *left;
    }
    let z1z1 = fp2_square(&left.z);
    let z2z2 = fp2_square(&right.z);
    let u1 = fp2_mul(&left.x, &z2z2);
    let u2 = fp2_mul(&right.x, &z1z1);
    let s1 = fp2_mul(&left.y, &fp2_mul(&z2z2, &right.z));
    let s2 = fp2_mul(&right.y, &fp2_mul(&z1z1, &left.z));
    if fp2_eq(&u1, &u2) {
        if fp2_eq(&s1, &s2) {
            return g2_double(left);
        }
        return G2_INFINITY;
    }
    let h = fp2_sub(&u2, &u1);
    let r = fp2_sub(&s2, &s1);
    let hh = fp2_square(&h);
    let hhh = fp2_mul(&hh, &h);
    let v = fp2_mul(&u1, &hh);
    let x3 = fp2_sub(&fp2_sub(&fp2_square(&r), &hhh), &fp2_double(&v));
    let y3 = fp2_sub(&fp2_mul(&r, &fp2_sub(&v, &x3)), &fp2_mul(&s1, &hhh));
    let z3 = fp2_mul(&fp2_mul(&left.z, &right.z), &h);
    G2Jacobian { x: x3, y: y3, z: z3 }
}

pub fn g2_eq(left: &G2Jacobian, right: &G2Jacobian) -> bool {
    let left_infinite = fp2_is_zero(&left.z);
    let right_infinite = fp2_is_zero(&right.z);
    if left_infinite || right_infinite {
        return left_infinite && right_infinite;
    }
    let z1z1 = fp2_square(&left.z);
    let z2z2 = fp2_square(&right.z);
    let u1 = fp2_mul(&left.x, &z2z2);
    let u2 = fp2_mul(&right.x, &z1z1);
    let s1 = fp2_mul(&left.y, &fp2_mul(&z2z2, &right.z));
    let s2 = fp2_mul(&right.y, &fp2_mul(&z1z1, &left.z));
    fp2_eq(&u1, &u2) && fp2_eq(&s1, &s2)
}

pub fn g2_mul_by_x(point: &G2Jacobian) -> G2Jacobian {
    let mut acc = G2_INFINITY;
    let mut bit = BN_X_BITS;
    while bit > 0 {
        bit -= 1;
        acc = g2_double(&acc);
        if (BN_X >> bit) & 1 == 1 {
            acc = g2_add(&acc, point);
        }
    }
    acc
}

pub fn g2_in_subgroup(point: &G2Affine) -> bool {
    if point.infinity {
        return true;
    }
    let base = g2_from_affine(point);
    let x_times = g2_mul_by_x(&base);
    check_subgroup(&base, &x_times)
}

pub fn check_subgroup(base: &G2Jacobian, x_times: &G2Jacobian) -> bool {
    let psi_1 = g2_psi(x_times);
    let psi_2 = g2_psi(&psi_1);
    let left = g2_add(&g2_add(&g2_add(x_times, base), &psi_1), &psi_2);
    let right = g2_psi(&g2_psi(&g2_psi(&g2_double(x_times))));
    g2_eq(&left, &right)
}
