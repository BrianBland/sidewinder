use crate::constants::{FP_ONE, FROBENIUS_1, FROBENIUS_2, FROBENIUS_3};
use crate::fp::FP_ZERO;
use crate::fp2::{
    fp2_add, fp2_conjugate, fp2_double, fp2_mul, fp2_mul_xi, fp2_sub, Fp2, FP2_ZERO,
};
use crate::fp6::{
    fp6_add, fp6_eq, fp6_inv, fp6_is_zero, fp6_mul, fp6_mul_by_01, fp6_mul_by_v, fp6_mul_fp2,
    fp6_neg, fp6_square, fp6_sub, Fp6, FP6_ZERO,
};

#[derive(Clone, Copy)]
pub struct Fp12 {
    pub c0: Fp6,
    pub c1: Fp6,
}

pub const FP12_ONE: Fp12 = Fp12 {
    c0: Fp6 { c0: Fp2 { c0: FP_ONE, c1: FP_ZERO }, c1: FP2_ZERO, c2: FP2_ZERO },
    c1: FP6_ZERO,
};

pub fn fp12_is_one(a: &Fp12) -> bool {
    fp6_eq(&a.c0, &FP12_ONE.c0) && fp6_is_zero(&a.c1)
}

pub fn fp12_mul(a: &Fp12, b: &Fp12) -> Fp12 {
    let v0 = fp6_mul(&a.c0, &b.c0);
    let v1 = fp6_mul(&a.c1, &b.c1);
    let cross = fp6_mul(&fp6_add(&a.c0, &a.c1), &fp6_add(&b.c0, &b.c1));
    Fp12 {
        c0: fp6_add(&v0, &fp6_mul_by_v(&v1)),
        c1: fp6_sub(&fp6_sub(&cross, &v0), &v1),
    }
}

pub fn fp12_square(a: &Fp12) -> Fp12 {
    let product = fp6_mul(&a.c0, &a.c1);
    let left = fp6_add(&a.c0, &a.c1);
    let right = fp6_add(&a.c0, &fp6_mul_by_v(&a.c1));
    let whole = fp6_mul(&left, &right);
    Fp12 {
        c0: fp6_sub(&fp6_sub(&whole, &product), &fp6_mul_by_v(&product)),
        c1: fp6_add(&product, &product),
    }
}

pub fn fp12_conjugate(a: &Fp12) -> Fp12 {
    Fp12 { c0: a.c0, c1: fp6_neg(&a.c1) }
}

pub fn fp12_inv(a: &Fp12) -> Fp12 {
    let norm = fp6_sub(&fp6_square(&a.c0), &fp6_mul_by_v(&fp6_square(&a.c1)));
    let inverse = fp6_inv(&norm);
    Fp12 { c0: fp6_mul(&a.c0, &inverse), c1: fp6_neg(&fp6_mul(&a.c1, &inverse)) }
}

pub fn fp12_mul_by_line(f: &Fp12, constant: &Fp2, w1: &Fp2, w3: &Fp2) -> Fp12 {
    let v0 = fp6_mul_fp2(&f.c0, constant);
    let v1 = fp6_mul_by_01(&f.c1, w1, w3);
    let cross = fp6_mul_by_01(&fp6_add(&f.c0, &f.c1), &fp2_add(constant, w1), w3);
    Fp12 {
        c0: fp6_add(&v0, &fp6_mul_by_v(&v1)),
        c1: fp6_sub(&fp6_sub(&cross, &v0), &v1),
    }
}

fn frobenius_with(a: &Fp12, table: &[Fp2; 6], conjugate: bool) -> Fp12 {
    let mut w0 = a.c0.c0;
    let mut w1 = a.c1.c0;
    let mut w2 = a.c0.c1;
    let mut w3 = a.c1.c1;
    let mut w4 = a.c0.c2;
    let mut w5 = a.c1.c2;
    if conjugate {
        w0 = fp2_conjugate(&w0);
        w1 = fp2_conjugate(&w1);
        w2 = fp2_conjugate(&w2);
        w3 = fp2_conjugate(&w3);
        w4 = fp2_conjugate(&w4);
        w5 = fp2_conjugate(&w5);
    }
    Fp12 {
        c0: Fp6 { c0: w0, c1: fp2_mul(&w2, &table[2]), c2: fp2_mul(&w4, &table[4]) },
        c1: Fp6 {
            c0: fp2_mul(&w1, &table[1]),
            c1: fp2_mul(&w3, &table[3]),
            c2: fp2_mul(&w5, &table[5]),
        },
    }
}

pub fn fp12_frobenius_1(a: &Fp12) -> Fp12 {
    frobenius_with(a, &FROBENIUS_1, true)
}

pub fn fp12_frobenius_2(a: &Fp12) -> Fp12 {
    frobenius_with(a, &FROBENIUS_2, false)
}

pub fn fp12_frobenius_3(a: &Fp12) -> Fp12 {
    frobenius_with(a, &FROBENIUS_3, true)
}

fn fp4_square(a: &Fp2, b: &Fp2) -> (Fp2, Fp2) {
    let product = fp2_mul(a, b);
    let whole = fp2_mul(&fp2_add(a, b), &fp2_add(a, &fp2_mul_xi(b)));
    let real = fp2_sub(&fp2_sub(&whole, &product), &fp2_mul_xi(&product));
    (real, fp2_double(&product))
}

fn triple_minus_double(t: &Fp2, z: &Fp2) -> Fp2 {
    let difference = fp2_sub(t, z);
    fp2_add(&fp2_double(&difference), t)
}

fn triple_plus_double(t: &Fp2, z: &Fp2) -> Fp2 {
    let sum = fp2_add(t, z);
    fp2_add(&fp2_double(&sum), t)
}

pub fn fp12_cyclotomic_square(a: &Fp12) -> Fp12 {
    let (t0, t1) = fp4_square(&a.c0.c0, &a.c1.c1);
    let (t2, t3) = fp4_square(&a.c1.c0, &a.c0.c2);
    let (t4, t5) = fp4_square(&a.c0.c1, &a.c1.c2);
    Fp12 {
        c0: Fp6 {
            c0: triple_minus_double(&t0, &a.c0.c0),
            c1: triple_minus_double(&t2, &a.c0.c1),
            c2: triple_minus_double(&t4, &a.c0.c2),
        },
        c1: Fp6 {
            c0: triple_plus_double(&fp2_mul_xi(&t5), &a.c1.c0),
            c1: triple_plus_double(&t1, &a.c1.c1),
            c2: triple_plus_double(&t3, &a.c1.c2),
        },
    }
}
