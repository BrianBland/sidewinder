use crate::constants::SEED_MAGNITUDE;
use crate::fp12::{
    fp12_conjugate, fp12_frobenius, fp12_frobenius_squared, fp12_inv, fp12_is_one, fp12_mul,
    fp12_square, Fp12, Fp6, FP12_ONE,
};
use crate::fp2::{fp2_add, fp2_double, fp2_mul, fp2_mul_fp, fp2_neg, fp2_square, fp2_sub, Fp2, FP2_ZERO};
use crate::g1::G1Affine;
use crate::g2::{g2_add_affine, g2_double, g2_from_affine, G2Affine, G2Projective};

fn sparse_line(constant: &Fp2, at_w_squared: &Fp2, at_w_cubed: &Fp2) -> Fp12 {
    Fp12 {
        c0: Fp6 { c0: *constant, c1: *at_w_squared, c2: FP2_ZERO },
        c1: Fp6 { c0: FP2_ZERO, c1: *at_w_cubed, c2: FP2_ZERO },
    }
}

fn tangent_line(point: &G2Projective, doubled: &G2Projective, at: &G1Affine) -> Fp12 {
    let x_squared = fp2_square(&point.x);
    let three_x_squared = fp2_add(&fp2_double(&x_squared), &x_squared);
    let z_squared = fp2_square(&point.z);
    let constant = fp2_sub(&fp2_mul(&three_x_squared, &point.x), &fp2_double(&fp2_square(&point.y)));
    let slope_part = fp2_neg(&fp2_mul(&three_x_squared, &z_squared));
    let scale_part = fp2_mul(&doubled.z, &z_squared);
    sparse_line(&constant, &fp2_mul_fp(&slope_part, &at.x), &fp2_mul_fp(&scale_part, &at.y))
}

fn chord_line(point: &G2Projective, base: &G2Affine, at: &G1Affine) -> Fp12 {
    let z_squared = fp2_square(&point.z);
    let z_cubed = fp2_mul(&z_squared, &point.z);
    let numerator = fp2_sub(&fp2_mul(&base.y, &z_cubed), &point.y);
    let denominator = fp2_mul(&point.z, &fp2_sub(&fp2_mul(&base.x, &z_squared), &point.x));
    let constant = fp2_sub(&fp2_mul(&numerator, &base.x), &fp2_mul(&denominator, &base.y));
    sparse_line(
        &constant,
        &fp2_mul_fp(&fp2_neg(&numerator), &at.x),
        &fp2_mul_fp(&denominator, &at.y),
    )
}

pub fn miller_loop(g1_points: &[G1Affine], g2_points: &[G2Affine]) -> Fp12 {
    let mut count = g1_points.len();
    if g2_points.len() < count {
        count = g2_points.len();
    }
    let mut running: Vec<G2Projective> = Vec::new();
    let mut index: usize = 0;
    while index < count {
        running.push(g2_from_affine(&g2_points[index]));
        index += 1;
    }
    let mut value = FP12_ONE;
    let mut bit: u32 = 63 - SEED_MAGNITUDE.leading_zeros();
    while bit > 0 {
        bit -= 1;
        value = fp12_square(&value);
        let take = (SEED_MAGNITUDE >> bit) & 1 == 1;
        index = 0;
        while index < count {
            if !g1_points[index].infinity && !g2_points[index].infinity {
                let current = running[index];
                let doubled = g2_double(&current);
                value = fp12_mul(&value, &tangent_line(&current, &doubled, &g1_points[index]));
                if take {
                    value = fp12_mul(&value, &chord_line(&doubled, &g2_points[index], &g1_points[index]));
                    running[index] = g2_add_affine(&doubled, &g2_points[index]);
                } else {
                    running[index] = doubled;
                }
            }
            index += 1;
        }
    }
    fp12_conjugate(&value)
}

fn power_of_seed(base: &Fp12) -> Fp12 {
    let mut result = FP12_ONE;
    let mut bit: u32 = 64;
    while bit > 0 {
        bit -= 1;
        result = fp12_square(&result);
        if (SEED_MAGNITUDE >> bit) & 1 == 1 {
            result = fp12_mul(&result, base);
        }
    }
    fp12_conjugate(&result)
}

pub fn final_exponentiation(value: &Fp12) -> Fp12 {
    let inverse = fp12_inv(value);
    let sixth = fp12_mul(&fp12_conjugate(value), &inverse);
    let easy = fp12_mul(&fp12_frobenius_squared(&sixth), &sixth);
    let step0 = fp12_mul(&power_of_seed(&easy), &fp12_conjugate(&easy));
    let step1 = fp12_mul(&power_of_seed(&step0), &fp12_conjugate(&step0));
    let step2 = fp12_mul(&power_of_seed(&step1), &fp12_frobenius(&step1));
    let seed_twice = power_of_seed(&power_of_seed(&step2));
    let step3 = fp12_mul(&fp12_mul(&seed_twice, &fp12_frobenius_squared(&step2)), &fp12_conjugate(&step2));
    let cube = fp12_mul(&fp12_square(&easy), &easy);
    fp12_mul(&step3, &cube)
}

pub fn pairing_product_is_one(g1_points: &[G1Affine], g2_points: &[G2Affine]) -> bool {
    let value = miller_loop(g1_points, g2_points);
    fp12_is_one(&final_exponentiation(&value))
}
