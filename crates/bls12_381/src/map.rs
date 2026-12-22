use crate::constants::{
    FP_ONE, G1_ISOGENY_X_DENOMINATOR, G1_ISOGENY_X_NUMERATOR, G1_ISOGENY_Y_DENOMINATOR,
    G1_ISOGENY_Y_NUMERATOR, G1_SSWU_A, G1_SSWU_B, G1_SSWU_B_OVER_ZA, G1_SSWU_MINUS_B_OVER_A,
    G1_SSWU_Z, G1_SSWU_ROOT, G2_SSWU_NORM_ROOT, G2_ISOGENY_X_DENOMINATOR, G2_ISOGENY_X_NUMERATOR, G2_ISOGENY_Y_DENOMINATOR,
    G2_ISOGENY_Y_NUMERATOR, G2_SSWU_A, G2_SSWU_B, G2_SSWU_B_OVER_ZA, G2_SSWU_MINUS_B_OVER_A,
    G2_SSWU_Z,
};
use crate::fp::{
    fp_add, fp_eq, fp_inv, fp_is_odd, fp_is_zero, fp_mul, fp_neg, fp_progenitor, fp_square, Fp, FP_ZERO,
};
use crate::fp2::{
    fp2_add, fp2_conjugate, fp2_inv, fp2_is_zero, fp2_mul, fp2_mul_fp, fp2_neg, fp2_norm,
    fp2_sign, fp2_square, sqrt_with_norm, Fp2,
    FP2_ONE, FP2_ZERO,
};
use crate::g1::{g1_clear_cofactor, g1_to_affine, G1Affine, G1Projective};
use crate::g2::{g2_clear_cofactor, g2_to_affine, G2Affine, G2Projective};

fn g1_sswu(u: &Fp) -> (Fp, Fp) {
    let zu2 = fp_mul(&G1_SSWU_Z, &fp_square(u));
    let d = fp_add(&fp_square(&zu2), &zu2);
    let (n, d) = if fp_is_zero(&d) {
        (G1_SSWU_B_OVER_ZA, FP_ONE)
    } else {
        (fp_mul(&G1_SSWU_MINUS_B_OVER_A, &fp_add(&d, &FP_ONE)), d)
    };
    let dd = fp_square(&d);
    let linear = fp_add(&fp_mul(&G1_SSWU_A, &n), &fp_mul(&G1_SSWU_B, &d));
    let m = fp_add(&fp_mul(&fp_square(&n), &n), &fp_mul(&linear, &dd));
    if fp_is_zero(&m) {
        return (fp_mul(&n, &fp_inv(&d)), FP_ZERO);
    }
    let h = fp_mul(&m, &d);
    let w = fp_progenitor(&h);
    let root = fp_mul(&h, &w);
    let inverse = fp_mul(&m, &fp_square(&w));
    let (x, root) = if fp_eq(&fp_square(&root), &h) {
        (fp_mul(&n, &inverse), root)
    } else {
        let x2 = fp_mul(&zu2, &fp_mul(&n, &fp_neg(&inverse)));
        let factor = fp_mul(&G1_SSWU_ROOT, &fp_mul(&zu2, u));
        (x2, fp_mul(&root, &factor))
    };
    let root = fp_mul(&root, &fp_square(&inverse));
    let y = if fp_is_odd(u) == fp_is_odd(&root) { root } else { fp_neg(&root) };
    (x, y)
}

fn fp_horner(coefficients: &[Fp], x: &Fp) -> Fp {
    let mut result = FP_ZERO;
    let mut index = coefficients.len();
    while index > 0 {
        index -= 1;
        result = fp_add(&fp_mul(&result, x), &coefficients[index]);
    }
    result
}

fn g1_isogeny(x: &Fp, y: &Fp) -> G1Projective {
    let x_numerator = fp_horner(G1_ISOGENY_X_NUMERATOR.as_slice(), x);
    let x_denominator = fp_horner(G1_ISOGENY_X_DENOMINATOR.as_slice(), x);
    let y_numerator = fp_horner(G1_ISOGENY_Y_NUMERATOR.as_slice(), x);
    let y_denominator = fp_horner(G1_ISOGENY_Y_DENOMINATOR.as_slice(), x);
    let z = fp_mul(&x_denominator, &y_denominator);
    let y_denominator_squared = fp_square(&y_denominator);
    let out_x = fp_mul(&fp_mul(&x_numerator, &x_denominator), &y_denominator_squared);
    let x_denominator_cubed = fp_mul(&fp_square(&x_denominator), &x_denominator);
    let out_y = fp_mul(&fp_mul(&fp_mul(y, &y_numerator), &x_denominator_cubed), &y_denominator_squared);
    G1Projective { x: out_x, y: out_y, z: z }
}

pub fn map_fp_to_g1(u: &Fp) -> G1Affine {
    let (x, y) = g1_sswu(u);
    g1_to_affine(&g1_clear_cofactor(&g1_isogeny(&x, &y)))
}

fn g2_sswu(u: &Fp2) -> (Fp2, Fp2) {
    let zu2 = fp2_mul(&G2_SSWU_Z, &fp2_square(u));
    let d = fp2_add(&fp2_square(&zu2), &zu2);
    let (n, d) = if fp2_is_zero(&d) {
        (G2_SSWU_B_OVER_ZA, FP2_ONE)
    } else {
        (fp2_mul(&G2_SSWU_MINUS_B_OVER_A, &fp2_add(&d, &FP2_ONE)), d)
    };
    let dd = fp2_square(&d);
    let linear = fp2_add(&fp2_mul(&G2_SSWU_A, &n), &fp2_mul(&G2_SSWU_B, &d));
    let m = fp2_add(&fp2_mul(&fp2_square(&n), &n), &fp2_mul(&linear, &dd));
    if fp2_is_zero(&m) {
        return (fp2_mul(&n, &fp2_inv(&d)), FP2_ZERO);
    }
    let h = fp2_mul(&m, &d);
    let norm = fp2_norm(&h);
    let w = fp_progenitor(&norm);
    let norm_root = fp_mul(&norm, &w);
    let scale = fp_mul(&fp2_norm(&m), &fp_square(&w));
    let inverse = fp2_mul_fp(&fp2_conjugate(&d), &scale);
    let (x, target, norm_root, factor) = if fp_eq(&fp_square(&norm_root), &norm) {
        (fp2_mul(&n, &inverse), h, norm_root, FP2_ONE)
    } else {
        let x2 = fp2_mul(&zu2, &fp2_mul(&n, &fp2_neg(&inverse)));
        let alt = fp_mul(&norm_root, &G2_SSWU_NORM_ROOT);
        (x2, fp2_mul(&G2_SSWU_Z, &h), alt, fp2_mul(&zu2, u))
    };
    let root = match sqrt_with_norm(&target, &norm_root) {
        Some(found) => fp2_mul(&found, &fp2_mul(&factor, &fp2_square(&inverse))),
        None => FP2_ZERO,
    };
    let y = if fp2_sign(u) == fp2_sign(&root) { root } else { fp2_neg(&root) };
    (x, y)
}

fn fp2_horner(coefficients: &[Fp2], x: &Fp2) -> Fp2 {
    let mut result = FP2_ZERO;
    let mut index = coefficients.len();
    while index > 0 {
        index -= 1;
        result = fp2_add(&fp2_mul(&result, x), &coefficients[index]);
    }
    result
}

fn g2_isogeny(x: &Fp2, y: &Fp2) -> G2Projective {
    let x_numerator = fp2_horner(G2_ISOGENY_X_NUMERATOR.as_slice(), x);
    let x_denominator = fp2_horner(G2_ISOGENY_X_DENOMINATOR.as_slice(), x);
    let y_numerator = fp2_horner(G2_ISOGENY_Y_NUMERATOR.as_slice(), x);
    let y_denominator = fp2_horner(G2_ISOGENY_Y_DENOMINATOR.as_slice(), x);
    let z = fp2_mul(&x_denominator, &y_denominator);
    let y_denominator_squared = fp2_square(&y_denominator);
    let out_x = fp2_mul(&fp2_mul(&x_numerator, &x_denominator), &y_denominator_squared);
    let x_denominator_cubed = fp2_mul(&fp2_square(&x_denominator), &x_denominator);
    let out_y = fp2_mul(&fp2_mul(&fp2_mul(y, &y_numerator), &x_denominator_cubed), &y_denominator_squared);
    G2Projective { x: out_x, y: out_y, z: z }
}

pub fn map_fp2_to_g2(u: &Fp2) -> G2Affine {
    let (x, y) = g2_sswu(u);
    g2_to_affine(&g2_clear_cofactor(&g2_isogeny(&x, &y)))
}
