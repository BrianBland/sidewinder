use crate::fp::{
    fp_add, fp_add_loose, fp_half, fp_double, fp_eq, fp_inv, fp_is_zero, fp_mul, fp_neg, fp_square, fp_sub, Fp, FP_ZERO,
};

#[derive(Clone, Copy)]
pub struct Fp2 {
    pub c0: Fp,
    pub c1: Fp,
}

pub const FP2_ZERO: Fp2 = Fp2 { c0: FP_ZERO, c1: FP_ZERO };

pub fn fp2_is_zero(a: &Fp2) -> bool {
    fp_is_zero(&a.c0) && fp_is_zero(&a.c1)
}

pub fn fp2_eq(a: &Fp2, b: &Fp2) -> bool {
    fp_eq(&a.c0, &b.c0) && fp_eq(&a.c1, &b.c1)
}

pub fn fp2_add(a: &Fp2, b: &Fp2) -> Fp2 {
    Fp2 { c0: fp_add(&a.c0, &b.c0), c1: fp_add(&a.c1, &b.c1) }
}

pub fn fp2_double(a: &Fp2) -> Fp2 {
    Fp2 { c0: fp_double(&a.c0), c1: fp_double(&a.c1) }
}

pub fn fp2_sub(a: &Fp2, b: &Fp2) -> Fp2 {
    Fp2 { c0: fp_sub(&a.c0, &b.c0), c1: fp_sub(&a.c1, &b.c1) }
}

pub fn fp2_half(a: &Fp2) -> Fp2 {
    Fp2 { c0: fp_half(&a.c0), c1: fp_half(&a.c1) }
}

pub fn fp2_neg(a: &Fp2) -> Fp2 {
    Fp2 { c0: fp_neg(&a.c0), c1: fp_neg(&a.c1) }
}

pub fn fp2_conjugate(a: &Fp2) -> Fp2 {
    Fp2 { c0: a.c0, c1: fp_neg(&a.c1) }
}

pub fn fp2_mul(a: &Fp2, b: &Fp2) -> Fp2 {
    let low = fp_mul(&a.c0, &b.c0);
    let high = fp_mul(&a.c1, &b.c1);
    let cross = fp_mul(&fp_add_loose(&a.c0, &a.c1), &fp_add_loose(&b.c0, &b.c1));
    Fp2 { c0: fp_sub(&low, &high), c1: fp_sub(&fp_sub(&cross, &low), &high) }
}

pub fn fp2_square(a: &Fp2) -> Fp2 {
    let sum = fp_add_loose(&a.c0, &a.c1);
    let difference = fp_sub(&a.c0, &a.c1);
    let doubled = fp_add_loose(&a.c0, &a.c0);
    Fp2 { c0: fp_mul(&sum, &difference), c1: fp_mul(&doubled, &a.c1) }
}

pub fn fp2_mul_fp(a: &Fp2, b: &Fp) -> Fp2 {
    Fp2 { c0: fp_mul(&a.c0, b), c1: fp_mul(&a.c1, b) }
}

fn fp_times_nine(a: &Fp) -> Fp {
    let eight = fp_double(&fp_double(&fp_double(a)));
    fp_add(&eight, a)
}

pub fn fp2_mul_xi(a: &Fp2) -> Fp2 {
    Fp2 {
        c0: fp_sub(&fp_times_nine(&a.c0), &a.c1),
        c1: fp_add(&fp_times_nine(&a.c1), &a.c0),
    }
}

pub fn fp2_inv(a: &Fp2) -> Fp2 {
    let norm = fp_add(&fp_square(&a.c0), &fp_square(&a.c1));
    let inverse = fp_inv(&norm);
    Fp2 { c0: fp_mul(&a.c0, &inverse), c1: fp_neg(&fp_mul(&a.c1, &inverse)) }
}
