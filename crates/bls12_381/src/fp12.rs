use crate::constants::{FROBENIUS_COEFFICIENTS, FROBENIUS_SQUARED_COEFFICIENTS};
use crate::fp2::{
    fp2_add, fp2_conjugate, fp2_double, fp2_eq, fp2_inv, fp2_is_zero, fp2_mul, fp2_mul_by_nonresidue,
    fp2_mul_fp, fp2_neg, fp2_square, fp2_sub, Fp2, FP2_ONE, FP2_ZERO,
};

#[derive(Clone, Copy)]
pub struct Fp6 {
    pub c0: Fp2,
    pub c1: Fp2,
    pub c2: Fp2,
}

#[derive(Clone, Copy)]
pub struct Fp12 {
    pub c0: Fp6,
    pub c1: Fp6,
}

pub const FP6_ZERO: Fp6 = Fp6 { c0: FP2_ZERO, c1: FP2_ZERO, c2: FP2_ZERO };
pub const FP6_ONE: Fp6 = Fp6 { c0: FP2_ONE, c1: FP2_ZERO, c2: FP2_ZERO };
pub const FP12_ONE: Fp12 = Fp12 { c0: FP6_ONE, c1: FP6_ZERO };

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
    let t0 = fp2_mul(&a.c0, &b.c0);
    let t1 = fp2_mul(&a.c1, &b.c1);
    let t2 = fp2_mul(&a.c2, &b.c2);
    let cross12 = fp2_mul(&fp2_add(&a.c1, &a.c2), &fp2_add(&b.c1, &b.c2));
    let cross01 = fp2_mul(&fp2_add(&a.c0, &a.c1), &fp2_add(&b.c0, &b.c1));
    let cross02 = fp2_mul(&fp2_add(&a.c0, &a.c2), &fp2_add(&b.c0, &b.c2));
    let c0 = fp2_add(&t0, &fp2_mul_by_nonresidue(&fp2_sub(&fp2_sub(&cross12, &t1), &t2)));
    let c1 = fp2_add(&fp2_sub(&fp2_sub(&cross01, &t0), &t1), &fp2_mul_by_nonresidue(&t2));
    let c2 = fp2_add(&fp2_sub(&fp2_sub(&cross02, &t0), &t2), &t1);
    Fp6 { c0: c0, c1: c1, c2: c2 }
}

pub fn fp6_mul_by_v(a: &Fp6) -> Fp6 {
    Fp6 { c0: fp2_mul_by_nonresidue(&a.c2), c1: a.c0, c2: a.c1 }
}

pub fn fp6_inv(a: &Fp6) -> Fp6 {
    let t0 = fp2_sub(&fp2_square(&a.c0), &fp2_mul_by_nonresidue(&fp2_mul(&a.c1, &a.c2)));
    let t1 = fp2_sub(&fp2_mul_by_nonresidue(&fp2_square(&a.c2)), &fp2_mul(&a.c0, &a.c1));
    let t2 = fp2_sub(&fp2_square(&a.c1), &fp2_mul(&a.c0, &a.c2));
    let inner = fp2_add(&fp2_mul(&a.c2, &t1), &fp2_mul(&a.c1, &t2));
    let denominator = fp2_add(&fp2_mul(&a.c0, &t0), &fp2_mul_by_nonresidue(&inner));
    let scale = fp2_inv(&denominator);
    Fp6 { c0: fp2_mul(&t0, &scale), c1: fp2_mul(&t1, &scale), c2: fp2_mul(&t2, &scale) }
}

pub fn fp12_mul(a: &Fp12, b: &Fp12) -> Fp12 {
    let t0 = fp6_mul(&a.c0, &b.c0);
    let t1 = fp6_mul(&a.c1, &b.c1);
    let cross = fp6_mul(&fp6_add(&a.c0, &a.c1), &fp6_add(&b.c0, &b.c1));
    Fp12 { c0: fp6_add(&t0, &fp6_mul_by_v(&t1)), c1: fp6_sub(&fp6_sub(&cross, &t0), &t1) }
}

pub fn fp12_square(a: &Fp12) -> Fp12 {
    let product = fp6_mul(&a.c0, &a.c1);
    let sum = fp6_add(&a.c0, &a.c1);
    let twisted = fp6_add(&a.c0, &fp6_mul_by_v(&a.c1));
    let mixed = fp6_mul(&sum, &twisted);
    let c0 = fp6_sub(&fp6_sub(&mixed, &product), &fp6_mul_by_v(&product));
    Fp12 { c0: c0, c1: fp6_add(&product, &product) }
}

pub fn fp12_conjugate(a: &Fp12) -> Fp12 {
    Fp12 { c0: a.c0, c1: fp6_neg(&a.c1) }
}

pub fn fp12_inv(a: &Fp12) -> Fp12 {
    let c0_squared = fp6_mul(&a.c0, &a.c0);
    let c1_squared = fp6_mul(&a.c1, &a.c1);
    let scale = fp6_inv(&fp6_sub(&c0_squared, &fp6_mul_by_v(&c1_squared)));
    Fp12 { c0: fp6_mul(&a.c0, &scale), c1: fp6_neg(&fp6_mul(&a.c1, &scale)) }
}

pub fn fp12_frobenius(a: &Fp12) -> Fp12 {
    Fp12 {
        c0: Fp6 {
            c0: fp2_conjugate(&a.c0.c0),
            c1: fp2_mul(&fp2_conjugate(&a.c0.c1), &FROBENIUS_COEFFICIENTS[2]),
            c2: fp2_mul(&fp2_conjugate(&a.c0.c2), &FROBENIUS_COEFFICIENTS[4]),
        },
        c1: Fp6 {
            c0: fp2_mul(&fp2_conjugate(&a.c1.c0), &FROBENIUS_COEFFICIENTS[1]),
            c1: fp2_mul(&fp2_conjugate(&a.c1.c1), &FROBENIUS_COEFFICIENTS[3]),
            c2: fp2_mul(&fp2_conjugate(&a.c1.c2), &FROBENIUS_COEFFICIENTS[5]),
        },
    }
}

pub fn fp12_frobenius_squared(a: &Fp12) -> Fp12 {
    Fp12 {
        c0: Fp6 {
            c0: a.c0.c0,
            c1: fp2_mul_fp(&a.c0.c1, &FROBENIUS_SQUARED_COEFFICIENTS[2]),
            c2: fp2_mul_fp(&a.c0.c2, &FROBENIUS_SQUARED_COEFFICIENTS[4]),
        },
        c1: Fp6 {
            c0: fp2_mul_fp(&a.c1.c0, &FROBENIUS_SQUARED_COEFFICIENTS[1]),
            c1: fp2_mul_fp(&a.c1.c1, &FROBENIUS_SQUARED_COEFFICIENTS[3]),
            c2: fp2_mul_fp(&a.c1.c2, &FROBENIUS_SQUARED_COEFFICIENTS[5]),
        },
    }
}

pub fn fp12_is_one(a: &Fp12) -> bool {
    fp2_eq(&a.c0.c0, &FP2_ONE)
        && fp2_is_zero(&a.c0.c1)
        && fp2_is_zero(&a.c0.c2)
        && fp2_is_zero(&a.c1.c0)
        && fp2_is_zero(&a.c1.c1)
        && fp2_is_zero(&a.c1.c2)
}

pub fn fp12_eq(a: &Fp12, b: &Fp12) -> bool {
    fp2_eq(&a.c0.c0, &b.c0.c0)
        && fp2_eq(&a.c0.c1, &b.c0.c1)
        && fp2_eq(&a.c0.c2, &b.c0.c2)
        && fp2_eq(&a.c1.c0, &b.c1.c0)
        && fp2_eq(&a.c1.c1, &b.c1.c1)
        && fp2_eq(&a.c1.c2, &b.c1.c2)
}

fn fp4_square(a: &Fp2, b: &Fp2) -> (Fp2, Fp2) {
    let product = fp2_mul(a, b);
    let whole = fp2_mul(&fp2_add(a, b), &fp2_add(a, &fp2_mul_by_nonresidue(b)));
    let real = fp2_sub(&fp2_sub(&whole, &product), &fp2_mul_by_nonresidue(&product));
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
            c0: triple_plus_double(&fp2_mul_by_nonresidue(&t5), &a.c1.c0),
            c1: triple_plus_double(&t1, &a.c1.c1),
            c2: triple_plus_double(&t3, &a.c1.c2),
        },
    }
}

fn fp6_mul_by_01(a: &Fp6, b0: &Fp2, b1: &Fp2) -> Fp6 {
    let u = fp2_mul(&a.c0, b0);
    let v = fp2_mul(&a.c1, b1);
    let cross = fp2_mul(&fp2_add(&a.c0, &a.c1), &fp2_add(b0, b1));
    Fp6 {
        c0: fp2_add(&u, &fp2_mul_by_nonresidue(&fp2_mul(&a.c2, b1))),
        c1: fp2_sub(&fp2_sub(&cross, &u), &v),
        c2: fp2_add(&v, &fp2_mul(&a.c2, b0)),
    }
}

pub fn fp12_mul_by_line(a: &Fp12, b0: &Fp2, b1: &Fp2, b4: &Fp2) -> Fp12 {
    let u = fp6_mul_by_01(&a.c0, b0, b1);
    let v = Fp6 {
        c0: fp2_mul_by_nonresidue(&fp2_mul(&a.c1.c2, b4)),
        c1: fp2_mul(&a.c1.c0, b4),
        c2: fp2_mul(&a.c1.c1, b4),
    };
    let cross = fp6_mul_by_01(&fp6_add(&a.c0, &a.c1), b0, &fp2_add(b1, b4));
    Fp12 { c0: fp6_add(&u, &fp6_mul_by_v(&v)), c1: fp6_sub(&fp6_sub(&cross, &u), &v) }
}
