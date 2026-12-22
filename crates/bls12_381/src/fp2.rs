use crate::constants::FP_ONE;
use crate::fp::{
    fp_add, fp_add_loose, fp_half, fp_double, fp_eq, fp_inv, fp_is_odd, fp_is_zero, fp_legendre, fp_mul, fp_neg,
    fp_progenitor, fp_square, fp_sub, Fp, FP_ZERO,
};

#[derive(Clone, Copy)]
pub struct Fp2 {
    pub c0: Fp,
    pub c1: Fp,
}

pub const FP2_ZERO: Fp2 = Fp2 { c0: FP_ZERO, c1: FP_ZERO };
pub const FP2_ONE: Fp2 = Fp2 { c0: FP_ONE, c1: FP_ZERO };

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

pub fn fp2_mul_by_nonresidue(a: &Fp2) -> Fp2 {
    Fp2 { c0: fp_sub(&a.c0, &a.c1), c1: fp_add(&a.c0, &a.c1) }
}

pub fn fp2_norm(a: &Fp2) -> Fp {
    fp_add(&fp_square(&a.c0), &fp_square(&a.c1))
}

pub fn fp2_inv(a: &Fp2) -> Fp2 {
    let norm_inverse = fp_inv(&fp2_norm(a));
    Fp2 { c0: fp_mul(&a.c0, &norm_inverse), c1: fp_neg(&fp_mul(&a.c1, &norm_inverse)) }
}

pub fn fp2_is_square(a: &Fp2) -> bool {
    fp_legendre(&fp2_norm(a)) >= 0
}

pub fn fp2_sqrt(a: &Fp2) -> Option<Fp2> {
    let norm = fp2_norm(a);
    let norm_root = fp_mul(&fp_progenitor(&norm), &norm);
    sqrt_with_norm(a, &norm_root)
}

pub(crate) fn sqrt_with_norm(a: &Fp2, norm_root: &Fp) -> Option<Fp2> {
    if fp_is_zero(&a.c1) {
        if fp_legendre(&a.c0) >= 0 {
            let root = fp_mul(&fp_progenitor(&a.c0), &a.c0);
            return Some(Fp2 { c0: root, c1: FP_ZERO });
        }
        let negated = fp_neg(&a.c0);
        let root = fp_mul(&fp_progenitor(&negated), &negated);
        return Some(Fp2 { c0: FP_ZERO, c1: root });
    }
    let half = fp_half(&fp_add(&a.c0, norm_root));
    let progenitor = fp_progenitor(&half);
    let real = fp_mul(&progenitor, &half);
    let imaginary = fp_half(&fp_mul(&a.c1, &progenitor));
    let root = Fp2 { c0: real, c1: imaginary };
    let square = fp2_square(&root);
    if fp2_eq(&square, a) {
        Some(root)
    } else if fp2_eq(&fp2_neg(&square), a) {
        Some(Fp2 { c0: fp_neg(&imaginary), c1: real })
    } else {
        None
    }
}

pub fn fp2_sign(a: &Fp2) -> bool {
    if fp_is_zero(&a.c0) {
        fp_is_odd(&a.c1)
    } else {
        fp_is_odd(&a.c0)
    }
}
