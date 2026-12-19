use crate::fp2::{
    fp2_add, fp2_eq, fp2_inv, fp2_is_zero, fp2_mul, fp2_mul_xi, fp2_neg, fp2_square, fp2_sub, Fp2,
    FP2_ZERO,
};

#[derive(Clone, Copy)]
pub struct Fp6 {
    pub c0: Fp2,
    pub c1: Fp2,
    pub c2: Fp2,
}

pub const FP6_ZERO: Fp6 = Fp6 { c0: FP2_ZERO, c1: FP2_ZERO, c2: FP2_ZERO };

pub fn fp6_is_zero(a: &Fp6) -> bool {
    fp2_is_zero(&a.c0) && fp2_is_zero(&a.c1) && fp2_is_zero(&a.c2)
}

pub fn fp6_eq(a: &Fp6, b: &Fp6) -> bool {
    fp2_eq(&a.c0, &b.c0) && fp2_eq(&a.c1, &b.c1) && fp2_eq(&a.c2, &b.c2)
}

pub fn fp6_add(a: &Fp6, b: &Fp6) -> Fp6 {
    Fp6 { c0: fp2_add(&a.c0, &b.c0), c1: fp2_add(&a.c1, &b.c1), c2: fp2_add(&a.c2, &b.c2) }
}

pub fn fp6_sub(a: &Fp6, b: &Fp6) -> Fp6 {
    Fp6 { c0: fp2_sub(&a.c0, &b.c0), c1: fp2_sub(&a.c1, &b.c1), c2: fp2_sub(&a.c2, &b.c2) }
}

pub fn fp6_neg(a: &Fp6) -> Fp6 {
    Fp6 { c0: fp2_neg(&a.c0), c1: fp2_neg(&a.c1), c2: fp2_neg(&a.c2) }
}

pub fn fp6_mul(a: &Fp6, b: &Fp6) -> Fp6 {
    let v0 = fp2_mul(&a.c0, &b.c0);
    let v1 = fp2_mul(&a.c1, &b.c1);
    let v2 = fp2_mul(&a.c2, &b.c2);
    let cross12 = fp2_mul(&fp2_add(&a.c1, &a.c2), &fp2_add(&b.c1, &b.c2));
    let cross01 = fp2_mul(&fp2_add(&a.c0, &a.c1), &fp2_add(&b.c0, &b.c1));
    let cross02 = fp2_mul(&fp2_add(&a.c0, &a.c2), &fp2_add(&b.c0, &b.c2));
    let c0 = fp2_add(&v0, &fp2_mul_xi(&fp2_sub(&fp2_sub(&cross12, &v1), &v2)));
    let c1 = fp2_add(&fp2_sub(&fp2_sub(&cross01, &v0), &v1), &fp2_mul_xi(&v2));
    let c2 = fp2_add(&fp2_sub(&fp2_sub(&cross02, &v0), &v2), &v1);
    Fp6 { c0, c1, c2 }
}

pub fn fp6_square(a: &Fp6) -> Fp6 {
    fp6_mul(a, a)
}

pub fn fp6_mul_by_v(a: &Fp6) -> Fp6 {
    Fp6 { c0: fp2_mul_xi(&a.c2), c1: a.c0, c2: a.c1 }
}

pub fn fp6_mul_fp2(a: &Fp6, b: &Fp2) -> Fp6 {
    Fp6 { c0: fp2_mul(&a.c0, b), c1: fp2_mul(&a.c1, b), c2: fp2_mul(&a.c2, b) }
}

pub fn fp6_mul_by_01(a: &Fp6, b0: &Fp2, b1: &Fp2) -> Fp6 {
    let v0 = fp2_mul(&a.c0, b0);
    let v1 = fp2_mul(&a.c1, b1);
    let cross12 = fp2_mul(&fp2_add(&a.c1, &a.c2), b1);
    let cross01 = fp2_mul(&fp2_add(&a.c0, &a.c1), &fp2_add(b0, b1));
    let cross02 = fp2_mul(&fp2_add(&a.c0, &a.c2), b0);
    let c0 = fp2_add(&v0, &fp2_mul_xi(&fp2_sub(&cross12, &v1)));
    let c1 = fp2_sub(&fp2_sub(&cross01, &v0), &v1);
    let c2 = fp2_add(&fp2_sub(&cross02, &v0), &v1);
    Fp6 { c0, c1, c2 }
}

pub fn fp6_inv(a: &Fp6) -> Fp6 {
    let t0 = fp2_sub(&fp2_square(&a.c0), &fp2_mul_xi(&fp2_mul(&a.c1, &a.c2)));
    let t1 = fp2_sub(&fp2_mul_xi(&fp2_square(&a.c2)), &fp2_mul(&a.c0, &a.c1));
    let t2 = fp2_sub(&fp2_square(&a.c1), &fp2_mul(&a.c0, &a.c2));
    let tail = fp2_add(&fp2_mul(&a.c2, &t1), &fp2_mul(&a.c1, &t2));
    let norm = fp2_add(&fp2_mul(&a.c0, &t0), &fp2_mul_xi(&tail));
    let inverse = fp2_inv(&norm);
    Fp6 { c0: fp2_mul(&t0, &inverse), c1: fp2_mul(&t1, &inverse), c2: fp2_mul(&t2, &inverse) }
}
