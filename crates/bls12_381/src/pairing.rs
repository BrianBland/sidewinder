use crate::constants::SEED_MAGNITUDE;
use crate::fp12::{
    fp12_conjugate, fp12_frobenius, fp12_frobenius_squared, fp12_inv, fp12_is_one, fp12_mul,
    fp12_square, fp12_mul_by_line, fp12_cyclotomic_square, Fp12, FP12_ONE,
};
use crate::fp2::{fp2_add, fp2_double, fp2_mul, fp2_mul_fp, fp2_neg, fp2_square, fp2_sub, fp2_mul_by_nonresidue, Fp2, FP2_ONE};
use crate::g1::G1Affine;
use crate::g2::G2Affine;

#[derive(Clone, Copy)]
struct Homogeneous {
    x: Fp2,
    y: Fp2,
    z: Fp2,
}

fn triple(a: &Fp2) -> Fp2 {
    fp2_add(a, &fp2_double(a))
}

fn tangent(value: &Fp12, point: &mut Homogeneous, at: &G1Affine) -> Fp12 {
    let xx = fp2_square(&point.x);
    let yy = fp2_square(&point.y);
    let zz = fp2_square(&point.z);
    let xy = fp2_mul(&point.x, &point.y);
    let yz = fp2_double(&fp2_mul(&point.y, &point.z));
    let e = triple(&fp2_double(&fp2_double(&fp2_mul_by_nonresidue(&zz))));
    let f = triple(&e);
    let x = fp2_mul(&fp2_double(&xy), &fp2_sub(&yy, &f));
    let y = fp2_sub(&fp2_square(&fp2_add(&yy, &f)), &triple(&fp2_square(&fp2_double(&e))));
    let z = fp2_double(&fp2_double(&fp2_mul(&yy, &yz)));
    *point = Homogeneous { x, y, z };
    fp12_mul_by_line(value, &fp2_sub(&e, &yy), &fp2_mul_fp(&triple(&xx), &at.x), &fp2_mul_fp(&fp2_neg(&yz), &at.y))
}

fn chord(value: &Fp12, point: &mut Homogeneous, q: &G2Affine, at: &G1Affine) -> Fp12 {
    let d = fp2_sub(&point.x, &fp2_mul(&point.z, &q.x));
    let n = fp2_sub(&point.y, &fp2_mul(&point.z, &q.y));
    let dd = fp2_square(&d);
    let ddd = fp2_mul(&dd, &d);
    let u = fp2_mul(&point.x, &dd);
    let v = fp2_sub(&fp2_add(&fp2_mul(&point.z, &fp2_square(&n)), &ddd), &fp2_double(&u));
    let x = fp2_mul(&d, &v);
    let y = fp2_sub(&fp2_mul(&n, &fp2_sub(&u, &v)), &fp2_mul(&point.y, &ddd));
    let z = fp2_mul(&point.z, &ddd);
    *point = Homogeneous { x, y, z };
    let constant = fp2_sub(&fp2_mul(&n, &q.x), &fp2_mul(&d, &q.y));
    fp12_mul_by_line(value, &constant, &fp2_mul_fp(&fp2_neg(&n), &at.x), &fp2_mul_fp(&d, &at.y))
}

pub fn miller_loop(g1_points: &[G1Affine], g2_points: &[G2Affine]) -> Fp12 {
    let mut count = g1_points.len();
    if g2_points.len() < count {
        count = g2_points.len();
    }
    let mut running: Vec<Homogeneous> = Vec::with_capacity(count);
    let mut index: usize = 0;
    while index < count {
        let q = g2_points[index];
        running.push(Homogeneous { x: q.x, y: q.y, z: FP2_ONE });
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
                value = tangent(&value, &mut running[index], &g1_points[index]);
                if take {
                    value = chord(&value, &mut running[index], &g2_points[index], &g1_points[index]);
                }
            }
            index += 1;
        }
    }
    fp12_conjugate(&value)
}

fn square_run(value: &Fp12, count: u32) -> Fp12 {
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
    if count >= 8 {
        return crate::ifma::cyclotomic_run(value, count);
    }
    let mut result = *value;
    let mut i = 0;
    while i < count {
        result = fp12_cyclotomic_square(&result);
        i += 1;
    }
    result
}

fn power_of_seed(base: &Fp12) -> Fp12 {
    let mut result = *base;
    let mut previous = 63;
    let mut bit = 63;
    while bit > 0 {
        bit -= 1;
        if (SEED_MAGNITUDE >> bit) & 1 == 1 {
            result = fp12_mul(&square_run(&result, previous - bit), base);
            previous = bit;
        }
    }
    fp12_conjugate(&square_run(&result, previous))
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
    let cube = fp12_mul(&fp12_cyclotomic_square(&easy), &easy);
    fp12_mul(&step3, &cube)
}

pub fn pairing_product_is_one(g1_points: &[G1Affine], g2_points: &[G2Affine]) -> bool {
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
    if g1_points.len() >= 4 && g1_points.len() == g2_points.len()
        && !g1_points.iter().any(|p| p.infinity) && !g2_points.iter().any(|p| p.infinity)
    {
        return fp12_is_one(&final_exponentiation(&crate::lanes::miller(g1_points, g2_points)));
    }
    let value = miller_loop(g1_points, g2_points);
    fp12_is_one(&final_exponentiation(&value))
}

pub fn prepared_pairing_check(points: &[G1Affine; 2], lines: &[[[Fp2; 2]; 2]; 68]) -> bool {
    if points[0].infinity || points[1].infinity {
        return points[0].infinity && points[1].infinity;
    }
    let mut value = FP12_ONE;
    let mut step = 0;
    let mut bit = 63;
    while bit > 0 {
        bit -= 1;
        value = fp12_square(&value);
        let end = step + 1 + ((SEED_MAGNITUDE >> bit) & 1) as usize;
        while step < end {
            let mut i = 0;
            while i < 2 {
                let line = &lines[step][i];
                let x = fp2_mul_fp(&line[1], &points[i].x);
                let y = Fp2 { c0: points[i].y, c1: crate::fp::FP_ZERO };
                value = fp12_mul_by_line(&value, &line[0], &x, &y);
                i += 1;
            }
            step += 1;
        }
    }
    fp12_is_one(&final_exponentiation(&fp12_conjugate(&value)))
}
