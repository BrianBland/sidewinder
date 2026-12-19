use crate::constants::{G2_B, G2_GENERATOR_X, G2_GENERATOR_Y, G2_PSI_X, G2_PSI_Y, SEED_MAGNITUDE};
use crate::fp2::{
    fp2_add, fp2_conjugate, fp2_double, fp2_eq, fp2_inv, fp2_is_zero, fp2_mul, fp2_neg,
    fp2_square, fp2_sub, Fp2, FP2_ONE, FP2_ZERO,
};
use crate::scalar::{msm_window_width, scalar_is_zero, scalar_window, MSM_BUCKET_THRESHOLD};

#[derive(Clone, Copy)]
pub struct G2Affine {
    pub x: Fp2,
    pub y: Fp2,
    pub infinity: bool,
}

#[derive(Clone, Copy)]
pub struct G2Projective {
    pub x: Fp2,
    pub y: Fp2,
    pub z: Fp2,
}

pub const G2_AFFINE_INFINITY: G2Affine = G2Affine { x: FP2_ZERO, y: FP2_ZERO, infinity: true };
pub const G2_INFINITY: G2Projective = G2Projective { x: FP2_ZERO, y: FP2_ONE, z: FP2_ZERO };
pub const G2_GENERATOR: G2Affine = G2Affine { x: G2_GENERATOR_X, y: G2_GENERATOR_Y, infinity: false };

pub fn g2_is_infinity(point: &G2Projective) -> bool {
    fp2_is_zero(&point.z)
}

pub fn g2_from_affine(point: &G2Affine) -> G2Projective {
    if point.infinity {
        G2_INFINITY
    } else {
        G2Projective { x: point.x, y: point.y, z: FP2_ONE }
    }
}

pub fn g2_to_affine(point: &G2Projective) -> G2Affine {
    if g2_is_infinity(point) {
        return G2_AFFINE_INFINITY;
    }
    let z_inverse = fp2_inv(&point.z);
    let z_inverse_squared = fp2_square(&z_inverse);
    let z_inverse_cubed = fp2_mul(&z_inverse_squared, &z_inverse);
    G2Affine {
        x: fp2_mul(&point.x, &z_inverse_squared),
        y: fp2_mul(&point.y, &z_inverse_cubed),
        infinity: false,
    }
}

pub fn g2_affine_is_on_curve(point: &G2Affine) -> bool {
    if point.infinity {
        return true;
    }
    let right = fp2_add(&fp2_mul(&fp2_square(&point.x), &point.x), &G2_B);
    fp2_eq(&fp2_square(&point.y), &right)
}

pub fn g2_affine_neg(point: &G2Affine) -> G2Affine {
    G2Affine { x: point.x, y: fp2_neg(&point.y), infinity: point.infinity }
}

pub fn g2_neg(point: &G2Projective) -> G2Projective {
    G2Projective { x: point.x, y: fp2_neg(&point.y), z: point.z }
}

pub fn g2_double(point: &G2Projective) -> G2Projective {
    let a = fp2_square(&point.x);
    let b = fp2_square(&point.y);
    let c = fp2_square(&b);
    let x_plus_b = fp2_add(&point.x, &b);
    let d = fp2_double(&fp2_sub(&fp2_sub(&fp2_square(&x_plus_b), &a), &c));
    let e = fp2_add(&fp2_double(&a), &a);
    let f = fp2_square(&e);
    let x3 = fp2_sub(&f, &fp2_double(&d));
    let eight_c = fp2_double(&fp2_double(&fp2_double(&c)));
    let y3 = fp2_sub(&fp2_mul(&e, &fp2_sub(&d, &x3)), &eight_c);
    let z3 = fp2_double(&fp2_mul(&point.y, &point.z));
    G2Projective { x: x3, y: y3, z: z3 }
}

pub fn g2_add(left: &G2Projective, right: &G2Projective) -> G2Projective {
    if g2_is_infinity(left) {
        return *right;
    }
    if g2_is_infinity(right) {
        return *left;
    }
    let z1z1 = fp2_square(&left.z);
    let z2z2 = fp2_square(&right.z);
    let u1 = fp2_mul(&left.x, &z2z2);
    let u2 = fp2_mul(&right.x, &z1z1);
    let s1 = fp2_mul(&fp2_mul(&left.y, &right.z), &z2z2);
    let s2 = fp2_mul(&fp2_mul(&right.y, &left.z), &z1z1);
    if fp2_eq(&u1, &u2) {
        if fp2_eq(&s1, &s2) {
            return g2_double(left);
        }
        return G2_INFINITY;
    }
    let h = fp2_sub(&u2, &u1);
    let i = fp2_square(&fp2_double(&h));
    let j = fp2_mul(&h, &i);
    let r = fp2_double(&fp2_sub(&s2, &s1));
    let v = fp2_mul(&u1, &i);
    let x3 = fp2_sub(&fp2_sub(&fp2_square(&r), &j), &fp2_double(&v));
    let y3 = fp2_sub(&fp2_mul(&r, &fp2_sub(&v, &x3)), &fp2_double(&fp2_mul(&s1, &j)));
    let z_sum = fp2_add(&left.z, &right.z);
    let z3 = fp2_mul(&fp2_sub(&fp2_sub(&fp2_square(&z_sum), &z1z1), &z2z2), &h);
    G2Projective { x: x3, y: y3, z: z3 }
}

pub fn g2_add_affine(left: &G2Projective, right: &G2Affine) -> G2Projective {
    if right.infinity {
        return *left;
    }
    if g2_is_infinity(left) {
        return g2_from_affine(right);
    }
    let z1z1 = fp2_square(&left.z);
    let u2 = fp2_mul(&right.x, &z1z1);
    let s2 = fp2_mul(&fp2_mul(&right.y, &left.z), &z1z1);
    if fp2_eq(&left.x, &u2) {
        if fp2_eq(&left.y, &s2) {
            return g2_double(left);
        }
        return G2_INFINITY;
    }
    let h = fp2_sub(&u2, &left.x);
    let hh = fp2_square(&h);
    let i = fp2_double(&fp2_double(&hh));
    let j = fp2_mul(&h, &i);
    let r = fp2_double(&fp2_sub(&s2, &left.y));
    let v = fp2_mul(&left.x, &i);
    let x3 = fp2_sub(&fp2_sub(&fp2_square(&r), &j), &fp2_double(&v));
    let y3 = fp2_sub(&fp2_mul(&r, &fp2_sub(&v, &x3)), &fp2_double(&fp2_mul(&left.y, &j)));
    let z_sum = fp2_add(&left.z, &h);
    let z3 = fp2_sub(&fp2_sub(&fp2_square(&z_sum), &z1z1), &hh);
    G2Projective { x: x3, y: y3, z: z3 }
}

pub fn g2_eq(left: &G2Projective, right: &G2Projective) -> bool {
    let left_infinity = g2_is_infinity(left);
    let right_infinity = g2_is_infinity(right);
    if left_infinity || right_infinity {
        return left_infinity && right_infinity;
    }
    let z1z1 = fp2_square(&left.z);
    let z2z2 = fp2_square(&right.z);
    let u1 = fp2_mul(&left.x, &z2z2);
    let u2 = fp2_mul(&right.x, &z1z1);
    let s1 = fp2_mul(&fp2_mul(&left.y, &right.z), &z2z2);
    let s2 = fp2_mul(&fp2_mul(&right.y, &left.z), &z1z1);
    fp2_eq(&u1, &u2) && fp2_eq(&s1, &s2)
}

pub fn g2_mul_u64(point: &G2Projective, scalar: u64) -> G2Projective {
    let mut result = G2_INFINITY;
    let mut bit: u32 = 64;
    while bit > 0 {
        bit -= 1;
        result = g2_double(&result);
        if (scalar >> bit) & 1 == 1 {
            result = g2_add(&result, point);
        }
    }
    result
}

pub fn g2_mul_scalar(point: &G2Projective, scalar: &[u8; 32]) -> G2Projective {
    let mut table = [G2_INFINITY; 16];
    let mut entry: usize = 1;
    while entry < 16 {
        table[entry] = g2_add(&table[entry - 1], point);
        entry += 1;
    }
    let mut result = G2_INFINITY;
    let mut index: usize = 0;
    while index < 32 {
        let byte = scalar[index];
        result = g2_double(&g2_double(&g2_double(&g2_double(&result))));
        result = g2_add(&result, &table[(byte >> 4) as usize]);
        result = g2_double(&g2_double(&g2_double(&g2_double(&result))));
        result = g2_add(&result, &table[(byte & 15) as usize]);
        index += 1;
    }
    result
}

pub fn g2_msm(points: &[G2Affine], scalars: &[[u8; 32]]) -> G2Projective {
    let mut count = points.len();
    if scalars.len() < count {
        count = scalars.len();
    }
    let mut result = G2_INFINITY;
    if count < MSM_BUCKET_THRESHOLD {
        let mut index: usize = 0;
        while index < count {
            if !points[index].infinity && !scalar_is_zero(&scalars[index]) {
                let term = g2_mul_scalar(&g2_from_affine(&points[index]), &scalars[index]);
                result = g2_add(&result, &term);
            }
            index += 1;
        }
        return result;
    }
    g2_msm_buckets(points, scalars, count, msm_window_width(count))
}

pub fn g2_msm_buckets(points: &[G2Affine], scalars: &[[u8; 32]], count: usize, width: usize) -> G2Projective {
    let mut result = G2_INFINITY;
    let bucket_count = (1usize << (width as u32)) - 1;
    let mut buckets: Vec<G2Projective> = Vec::new();
    let mut fill: usize = 0;
    while fill < bucket_count {
        buckets.push(G2_INFINITY);
        fill += 1;
    }
    let mut window = (256 + width - 1) / width;
    while window > 0 {
        window -= 1;
        let mut doubling: usize = 0;
        while doubling < width {
            result = g2_double(&result);
            doubling += 1;
        }
        let mut reset: usize = 0;
        while reset < bucket_count {
            buckets[reset] = G2_INFINITY;
            reset += 1;
        }
        let mut index: usize = 0;
        while index < count {
            let digit = scalar_window(&scalars[index], window * width, width);
            if digit != 0 {
                let updated = g2_add_affine(&buckets[digit - 1], &points[index]);
                buckets[digit - 1] = updated;
            }
            index += 1;
        }
        let mut running = G2_INFINITY;
        let mut sum = G2_INFINITY;
        let mut bucket = bucket_count;
        while bucket > 0 {
            bucket -= 1;
            running = g2_add(&running, &buckets[bucket]);
            sum = g2_add(&sum, &running);
        }
        result = g2_add(&result, &sum);
    }
    result
}

pub fn g2_psi(point: &G2Projective) -> G2Projective {
    G2Projective {
        x: fp2_mul(&fp2_conjugate(&point.x), &G2_PSI_X),
        y: fp2_mul(&fp2_conjugate(&point.y), &G2_PSI_Y),
        z: fp2_conjugate(&point.z),
    }
}

pub fn g2_mul_seed(point: &G2Projective) -> G2Projective {
    g2_neg(&g2_mul_u64(point, SEED_MAGNITUDE))
}

pub fn g2_affine_in_subgroup(point: &G2Affine) -> bool {
    if point.infinity {
        return true;
    }
    let projective = g2_from_affine(point);
    g2_eq(&g2_psi(&projective), &g2_mul_seed(&projective))
}

pub fn g2_clear_cofactor(point: &G2Projective) -> G2Projective {
    let t1 = g2_mul_seed(point);
    let t2 = g2_psi(point);
    let doubled = g2_double(point);
    let t3 = g2_add(&g2_psi(&g2_psi(&doubled)), &g2_neg(&t2));
    let t4 = g2_mul_seed(&g2_add(&t1, &t2));
    let t5 = g2_add(&g2_add(&t3, &t4), &g2_neg(&t1));
    g2_add(&t5, &g2_neg(point))
}
