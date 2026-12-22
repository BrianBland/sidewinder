use crate::constants::{ATE_LOOP_NAF, ATE_LOOP_NAF_LEN, X_WINDOW};
use crate::fp::Fp;
use crate::fp12::{
    fp12_conjugate, fp12_cyclotomic_square, fp12_frobenius_1, fp12_frobenius_2,
    fp12_frobenius_3, fp12_inv, fp12_is_one, fp12_mul, fp12_mul_by_line, fp12_square, Fp12,
    FP12_ONE,
};
use crate::fp2::{fp2_add, fp2_double, fp2_mul, fp2_mul_fp, fp2_neg, fp2_square, fp2_sub, Fp2};
use crate::g1::G1Affine;
use crate::g2::{g2_affine_neg, g2_affine_psi, g2_from_affine, G2Affine, G2Jacobian};

#[derive(Clone, Copy)]
pub struct MillerPair {
    pub g1_x: Fp,
    pub g1_y: Fp,
    pub g2: G2Affine,
    pub g2_negated: G2Affine,
    pub running: G2Jacobian,
}

pub fn miller_pair(g1: &G1Affine, g2: &G2Affine) -> MillerPair {
    MillerPair {
        g1_x: g1.x,
        g1_y: g1.y,
        g2: *g2,
        g2_negated: g2_affine_neg(g2),
        running: g2_from_affine(g2),
    }
}

pub struct Line {
    pub constant: Fp2,
    pub x: Fp2,
    pub intercept: Fp2,
}

pub fn double_line(pair: &mut MillerPair) -> Line {
    let t = pair.running;
    let a = fp2_square(&t.x);
    let b = fp2_square(&t.y);
    let c = fp2_square(&b);
    let zz = fp2_square(&t.z);
    let x_plus_b = fp2_add(&t.x, &b);
    let d = fp2_double(&fp2_sub(&fp2_sub(&fp2_square(&x_plus_b), &a), &c));
    let e = fp2_add(&fp2_double(&a), &a);
    let x3 = fp2_sub(&fp2_square(&e), &fp2_double(&d));
    let eight_c = fp2_double(&fp2_double(&fp2_double(&c)));
    let y3 = fp2_sub(&fp2_mul(&e, &fp2_sub(&d, &x3)), &eight_c);
    let z3 = fp2_double(&fp2_mul(&t.y, &t.z));
    pair.running = G2Jacobian { x: x3, y: y3, z: z3 };
    let constant = fp2_mul(&z3, &zz);
    let x = fp2_neg(&fp2_mul(&e, &zz));
    let intercept = fp2_sub(&fp2_mul(&e, &t.x), &fp2_double(&b));
    Line { constant, x, intercept }
}

pub fn add_line(pair: &mut MillerPair, q: &G2Affine) -> Line {
    let t = pair.running;
    let zz = fp2_square(&t.z);
    let h = fp2_sub(&fp2_mul(&q.x, &zz), &t.x);
    let r = fp2_sub(&fp2_mul(&q.y, &fp2_mul(&zz, &t.z)), &t.y);
    let hh = fp2_square(&h);
    let hhh = fp2_mul(&hh, &h);
    let v = fp2_mul(&t.x, &hh);
    let x3 = fp2_sub(&fp2_sub(&fp2_square(&r), &hhh), &fp2_double(&v));
    let y3 = fp2_sub(&fp2_mul(&r, &fp2_sub(&v, &x3)), &fp2_mul(&t.y, &hhh));
    let z3 = fp2_mul(&t.z, &h);
    pair.running = G2Jacobian { x: x3, y: y3, z: z3 };
    let constant = z3;
    let x = fp2_neg(&r);
    let intercept = fp2_sub(&fp2_mul(&r, &q.x), &fp2_mul(&z3, &q.y));
    Line { constant, x, intercept }
}

fn evaluate(f: &Fp12, pair: &MillerPair, line: &Line) -> Fp12 {
    let constant = fp2_mul_fp(&line.constant, &pair.g1_y);
    let w1 = fp2_mul_fp(&line.x, &pair.g1_x);
    fp12_mul_by_line(f, &constant, &w1, &line.intercept)
}

fn double_step(f: &Fp12, pair: &mut MillerPair) -> Fp12 {
    let line = double_line(pair);
    evaluate(f, pair, &line)
}

fn add_step(f: &Fp12, pair: &mut MillerPair, q: &G2Affine) -> Fp12 {
    let line = add_line(pair, q);
    evaluate(f, pair, &line)
}

pub fn multi_miller_loop(pairs: &mut [MillerPair]) -> Fp12 {
    let count = pairs.len();
    let mut f = FP12_ONE;
    let mut digit = ATE_LOOP_NAF_LEN - 1;
    while digit > 0 {
        digit -= 1;
        f = fp12_square(&f);
        let naf = ATE_LOOP_NAF[digit];
        let mut i = 0;
        while i < count {
            f = double_step(&f, &mut pairs[i]);
            if naf == 1 {
                let q = pairs[i].g2;
                f = add_step(&f, &mut pairs[i], &q);
            } else if naf == 2 {
                let q = pairs[i].g2_negated;
                f = add_step(&f, &mut pairs[i], &q);
            }
            i += 1;
        }
    }
    let mut i = 0;
    while i < count {
        let q1 = g2_affine_psi(&pairs[i].g2);
        let q2 = g2_affine_neg(&g2_affine_psi(&q1));
        f = add_step(&f, &mut pairs[i], &q1);
        f = add_step(&f, &mut pairs[i], &q2);
        i += 1;
    }
    f
}

fn cyclotomic_pow_x(a: &Fp12) -> Fp12 {
    let squared = fp12_cyclotomic_square(a);
    let mut odd = [*a; 4];
    let mut i = 1;
    while i < 4 {
        odd[i] = fp12_mul(&odd[i - 1], &squared);
        i += 1;
    }
    let mut bit = X_WINDOW.len() - 1;
    let mut acc = odd[X_WINDOW[bit] as usize / 2];
    let mut previous = bit;
    while bit > 0 {
        bit -= 1;
        let digit = X_WINDOW[bit];
        if digit != 0 {
            #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
            if previous - bit >= 4 {
                acc = crate::ifma::cyclotomic_run(&acc, (previous - bit) as u32);
                previous = bit;
            }
            while previous > bit {
                acc = fp12_cyclotomic_square(&acc);
                previous -= 1;
            }
            let term = odd[digit.unsigned_abs() as usize / 2];
            if digit < 0 {
                acc = fp12_mul(&acc, &fp12_conjugate(&term));
            } else {
                acc = fp12_mul(&acc, &term);
            }
        }
    }
    acc
}

pub fn final_exponentiation(f: &Fp12) -> Fp12 {
    let easy_1 = fp12_mul(&fp12_conjugate(f), &fp12_inv(f));
    let m = fp12_mul(&fp12_frobenius_2(&easy_1), &easy_1);
    let m_x = cyclotomic_pow_x(&m);
    let m_2x = fp12_cyclotomic_square(&m_x);
    let m_4x = fp12_cyclotomic_square(&m_2x);
    let m_6x = fp12_mul(&m_4x, &m_2x);
    let m_6x2 = cyclotomic_pow_x(&m_6x);
    let m_12x2 = fp12_cyclotomic_square(&m_6x2);
    let m_12x3 = cyclotomic_pow_x(&m_12x2);
    let a = fp12_mul(&fp12_mul(&m_12x3, &m_6x2), &m_4x);
    let part_0 = fp12_mul(&fp12_mul(&a, &m_6x2), &fp12_mul(&m_2x, &m));
    let part_1 = fp12_frobenius_1(&a);
    let part_2 = fp12_frobenius_2(&fp12_mul(&a, &m_2x));
    let part_3 = fp12_frobenius_3(&fp12_mul(&a, &fp12_conjugate(&m)));
    fp12_mul(&fp12_mul(&part_0, &part_1), &fp12_mul(&part_2, &part_3))
}

pub fn pairing_product_is_one(pairs: &mut [MillerPair]) -> bool {
    if pairs.len() <= 1 {
        return pairs.len() == 0;
    }
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
    if pairs.len() >= 2 {
        return fp12_is_one(&final_exponentiation(&crate::lanes::miller(pairs)));
    }
    let f = multi_miller_loop(pairs);
    fp12_is_one(&final_exponentiation(&f))
}
