use crate::constants::{
    FP_ONE, G1_B, G1_COFACTOR_EFFECTIVE, G1_ENDOMORPHISM_BETA, G1_GENERATOR_X, G1_GENERATOR_Y,
    SEED_MAGNITUDE,
};
use crate::fp::{
    fp_add, fp_double, fp_eq, fp_from_be_bytes, fp_inv, fp_is_lexicographically_largest,
    fp_is_zero, fp_mul, fp_neg, fp_sqrt, fp_square, fp_sub, Fp, FP_ZERO,
};
use crate::scalar::{msm_window_width, scalar_is_zero, scalar_window, MSM_BUCKET_THRESHOLD};

#[derive(Clone, Copy)]
pub struct G1Affine {
    pub x: Fp,
    pub y: Fp,
    pub infinity: bool,
}

#[derive(Clone, Copy)]
pub struct G1Projective {
    pub x: Fp,
    pub y: Fp,
    pub z: Fp,
}

pub const G1_AFFINE_INFINITY: G1Affine = G1Affine { x: FP_ZERO, y: FP_ZERO, infinity: true };
pub const G1_INFINITY: G1Projective = G1Projective { x: FP_ZERO, y: FP_ONE, z: FP_ZERO };
pub const G1_GENERATOR: G1Affine = G1Affine { x: G1_GENERATOR_X, y: G1_GENERATOR_Y, infinity: false };

pub fn g1_is_infinity(point: &G1Projective) -> bool {
    fp_is_zero(&point.z)
}

pub fn g1_from_affine(point: &G1Affine) -> G1Projective {
    if point.infinity {
        G1_INFINITY
    } else {
        G1Projective { x: point.x, y: point.y, z: FP_ONE }
    }
}

pub fn g1_to_affine(point: &G1Projective) -> G1Affine {
    if g1_is_infinity(point) {
        return G1_AFFINE_INFINITY;
    }
    let z_inverse = fp_inv(&point.z);
    let z_inverse_squared = fp_square(&z_inverse);
    let z_inverse_cubed = fp_mul(&z_inverse_squared, &z_inverse);
    G1Affine {
        x: fp_mul(&point.x, &z_inverse_squared),
        y: fp_mul(&point.y, &z_inverse_cubed),
        infinity: false,
    }
}

pub fn g1_affine_is_on_curve(point: &G1Affine) -> bool {
    if point.infinity {
        return true;
    }
    let right = fp_add(&fp_mul(&fp_square(&point.x), &point.x), &G1_B);
    fp_eq(&fp_square(&point.y), &right)
}

pub fn g1_affine_neg(point: &G1Affine) -> G1Affine {
    G1Affine { x: point.x, y: fp_neg(&point.y), infinity: point.infinity }
}

pub fn g1_neg(point: &G1Projective) -> G1Projective {
    G1Projective { x: point.x, y: fp_neg(&point.y), z: point.z }
}

pub fn g1_double(point: &G1Projective) -> G1Projective {
    let a = fp_square(&point.x);
    let b = fp_square(&point.y);
    let c = fp_square(&b);
    let x_plus_b = fp_add(&point.x, &b);
    let d = fp_double(&fp_sub(&fp_sub(&fp_square(&x_plus_b), &a), &c));
    let e = fp_add(&fp_double(&a), &a);
    let f = fp_square(&e);
    let x3 = fp_sub(&f, &fp_double(&d));
    let eight_c = fp_double(&fp_double(&fp_double(&c)));
    let y3 = fp_sub(&fp_mul(&e, &fp_sub(&d, &x3)), &eight_c);
    let z3 = fp_double(&fp_mul(&point.y, &point.z));
    G1Projective { x: x3, y: y3, z: z3 }
}

pub fn g1_add(left: &G1Projective, right: &G1Projective) -> G1Projective {
    if g1_is_infinity(left) {
        return *right;
    }
    if g1_is_infinity(right) {
        return *left;
    }
    let z1z1 = fp_square(&left.z);
    let z2z2 = fp_square(&right.z);
    let u1 = fp_mul(&left.x, &z2z2);
    let u2 = fp_mul(&right.x, &z1z1);
    let s1 = fp_mul(&fp_mul(&left.y, &right.z), &z2z2);
    let s2 = fp_mul(&fp_mul(&right.y, &left.z), &z1z1);
    if fp_eq(&u1, &u2) {
        if fp_eq(&s1, &s2) {
            return g1_double(left);
        }
        return G1_INFINITY;
    }
    let h = fp_sub(&u2, &u1);
    let i = fp_square(&fp_double(&h));
    let j = fp_mul(&h, &i);
    let r = fp_double(&fp_sub(&s2, &s1));
    let v = fp_mul(&u1, &i);
    let x3 = fp_sub(&fp_sub(&fp_square(&r), &j), &fp_double(&v));
    let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_double(&fp_mul(&s1, &j)));
    let z_sum = fp_add(&left.z, &right.z);
    let z3 = fp_mul(&fp_sub(&fp_sub(&fp_square(&z_sum), &z1z1), &z2z2), &h);
    G1Projective { x: x3, y: y3, z: z3 }
}

pub fn g1_add_affine(left: &G1Projective, right: &G1Affine) -> G1Projective {
    if right.infinity {
        return *left;
    }
    if g1_is_infinity(left) {
        return g1_from_affine(right);
    }
    let z1z1 = fp_square(&left.z);
    let u2 = fp_mul(&right.x, &z1z1);
    let s2 = fp_mul(&fp_mul(&right.y, &left.z), &z1z1);
    if fp_eq(&left.x, &u2) {
        if fp_eq(&left.y, &s2) {
            return g1_double(left);
        }
        return G1_INFINITY;
    }
    let h = fp_sub(&u2, &left.x);
    let hh = fp_square(&h);
    let i = fp_double(&fp_double(&hh));
    let j = fp_mul(&h, &i);
    let r = fp_double(&fp_sub(&s2, &left.y));
    let v = fp_mul(&left.x, &i);
    let x3 = fp_sub(&fp_sub(&fp_square(&r), &j), &fp_double(&v));
    let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_double(&fp_mul(&left.y, &j)));
    let z_sum = fp_add(&left.z, &h);
    let z3 = fp_sub(&fp_sub(&fp_square(&z_sum), &z1z1), &hh);
    G1Projective { x: x3, y: y3, z: z3 }
}

pub fn g1_eq(left: &G1Projective, right: &G1Projective) -> bool {
    let left_infinity = g1_is_infinity(left);
    let right_infinity = g1_is_infinity(right);
    if left_infinity || right_infinity {
        return left_infinity && right_infinity;
    }
    let z1z1 = fp_square(&left.z);
    let z2z2 = fp_square(&right.z);
    let u1 = fp_mul(&left.x, &z2z2);
    let u2 = fp_mul(&right.x, &z1z1);
    let s1 = fp_mul(&fp_mul(&left.y, &right.z), &z2z2);
    let s2 = fp_mul(&fp_mul(&right.y, &left.z), &z1z1);
    fp_eq(&u1, &u2) && fp_eq(&s1, &s2)
}

pub fn g1_mul_u64(point: &G1Projective, scalar: u64) -> G1Projective {
    let mut result = G1_INFINITY;
    let mut bit: u32 = 64;
    while bit > 0 {
        bit -= 1;
        result = g1_double(&result);
        if (scalar >> bit) & 1 == 1 {
            result = g1_add(&result, point);
        }
    }
    result
}

pub fn g1_mul_scalar(point: &G1Projective, scalar: &[u8; 32]) -> G1Projective {
    let mut table = [G1_INFINITY; 16];
    let mut entry: usize = 1;
    while entry < 16 {
        table[entry] = g1_add(&table[entry - 1], point);
        entry += 1;
    }
    let mut result = G1_INFINITY;
    let mut index: usize = 0;
    while index < 32 {
        let byte = scalar[index];
        result = g1_double(&g1_double(&g1_double(&g1_double(&result))));
        result = g1_add(&result, &table[(byte >> 4) as usize]);
        result = g1_double(&g1_double(&g1_double(&g1_double(&result))));
        result = g1_add(&result, &table[(byte & 15) as usize]);
        index += 1;
    }
    result
}

pub fn g1_msm(points: &[G1Affine], scalars: &[[u8; 32]]) -> G1Projective {
    let mut count = points.len();
    if scalars.len() < count {
        count = scalars.len();
    }
    let mut result = G1_INFINITY;
    if count < MSM_BUCKET_THRESHOLD {
        let mut index: usize = 0;
        while index < count {
            if !points[index].infinity && !scalar_is_zero(&scalars[index]) {
                let term = g1_mul_scalar(&g1_from_affine(&points[index]), &scalars[index]);
                result = g1_add(&result, &term);
            }
            index += 1;
        }
        return result;
    }
    g1_msm_buckets(points, scalars, count, msm_window_width(count))
}

pub fn g1_msm_buckets(points: &[G1Affine], scalars: &[[u8; 32]], count: usize, width: usize) -> G1Projective {
    let mut result = G1_INFINITY;
    let bucket_count = (1usize << (width as u32)) - 1;
    let mut buckets: Vec<G1Projective> = Vec::new();
    let mut fill: usize = 0;
    while fill < bucket_count {
        buckets.push(G1_INFINITY);
        fill += 1;
    }
    let mut window = (256 + width - 1) / width;
    while window > 0 {
        window -= 1;
        let mut doubling: usize = 0;
        while doubling < width {
            result = g1_double(&result);
            doubling += 1;
        }
        let mut reset: usize = 0;
        while reset < bucket_count {
            buckets[reset] = G1_INFINITY;
            reset += 1;
        }
        let mut index: usize = 0;
        while index < count {
            let digit = scalar_window(&scalars[index], window * width, width);
            if digit != 0 {
                let updated = g1_add_affine(&buckets[digit - 1], &points[index]);
                buckets[digit - 1] = updated;
            }
            index += 1;
        }
        let mut running = G1_INFINITY;
        let mut sum = G1_INFINITY;
        let mut bucket = bucket_count;
        while bucket > 0 {
            bucket -= 1;
            running = g1_add(&running, &buckets[bucket]);
            sum = g1_add(&sum, &running);
        }
        result = g1_add(&result, &sum);
    }
    result
}

pub fn g1_affine_in_subgroup(point: &G1Affine) -> bool {
    if point.infinity {
        return true;
    }
    let projective = g1_from_affine(point);
    let seed_squared = g1_mul_u64(&g1_mul_u64(&projective, SEED_MAGNITUDE), SEED_MAGNITUDE);
    let endomorphism = G1Projective {
        x: fp_mul(&point.x, &G1_ENDOMORPHISM_BETA),
        y: point.y,
        z: FP_ONE,
    };
    g1_is_infinity(&g1_add(&endomorphism, &seed_squared))
}

pub fn g1_clear_cofactor(point: &G1Projective) -> G1Projective {
    g1_mul_u64(point, G1_COFACTOR_EFFECTIVE)
}

pub fn g1_affine_from_compressed(bytes: &[u8; 48]) -> Option<G1Affine> {
    let flags = bytes[0];
    if flags & 0x80 == 0 {
        return None;
    }
    if flags & 0x40 != 0 {
        if flags != 0xc0 {
            return None;
        }
        let mut index: usize = 1;
        while index < 48 {
            if bytes[index] != 0 {
                return None;
            }
            index += 1;
        }
        return Some(G1_AFFINE_INFINITY);
    }
    let mut stripped = *bytes;
    stripped[0] = flags & 0x1f;
    let x = match fp_from_be_bytes(&stripped) {
        Some(value) => value,
        None => return None,
    };
    let right = fp_add(&fp_mul(&fp_square(&x), &x), &G1_B);
    let root = match fp_sqrt(&right) {
        Some(value) => value,
        None => return None,
    };
    let wants_largest = flags & 0x20 != 0;
    let y = if fp_is_lexicographically_largest(&root) == wants_largest {
        root
    } else {
        fp_neg(&root)
    };
    Some(G1Affine { x: x, y: y, infinity: false })
}
