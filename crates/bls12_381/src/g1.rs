use crate::constants::{
    FP_ONE, FP_TWICE_MODULUS, G1_B, G1_COFACTOR_EFFECTIVE, G1_ENDOMORPHISM_BETA, G1_GENERATOR_X, G1_GENERATOR_Y,
    SEED_MAGNITUDE,
};
use crate::fp::{
    fp_add, fp_add_loose, fp_mul_loose, reduce_once, sub_mod, fp_double, fp_half, fp_eq, fp_from_be_bytes, fp_to_be_bytes, fp_inv, fp_is_lexicographically_largest,
    fp_is_zero, fp_mul, fp_neg, fp_sqrt, fp_square, fp_sub, Fp, FP_ZERO,
};
use crate::scalar::{booth, msm_window_width, scalar_is_zero, seed_digits, signed_window, MSM_BUCKET_THRESHOLD};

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

pub(crate) fn g1_sum(a: &G1Affine, b: &G1Affine) -> G1Affine {
    if a.infinity {
        return *b;
    }
    if b.infinity {
        return *a;
    }
    let (numerator, denominator) = if fp_eq(&a.x, &b.x) {
        if !fp_eq(&a.y, &b.y) || fp_is_zero(&a.y) {
            return G1_AFFINE_INFINITY;
        }
        let xx = fp_square(&a.x);
        (fp_add(&fp_double(&xx), &xx), fp_double(&a.y))
    } else {
        (fp_sub(&b.y, &a.y), fp_sub(&b.x, &a.x))
    };
    let slope = fp_mul(&numerator, &fp_inv(&denominator));
    let x = fp_sub(&fp_sub(&fp_square(&slope), &a.x), &b.x);
    let y = fp_sub(&fp_mul(&slope, &fp_sub(&a.x, &x)), &a.y);
    G1Affine { x, y, infinity: false }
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
    let d = fp_mul(&point.x, &b);
    let e = fp_add(&fp_half(&a), &a);
    let x3 = fp_sub(&fp_square(&e), &fp_double(&d));
    let y3 = fp_sub(&fp_mul(&e, &fp_sub(&d, &x3)), &c);
    let z3 = fp_mul(&point.y, &point.z);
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
    let i = fp_square(&h);
    let j = fp_mul(&h, &i);
    let r = fp_sub(&s2, &s1);
    let v = fp_mul(&u1, &i);
    let x3 = fp_sub(&fp_sub(&fp_square(&r), &j), &fp_double(&v));
    let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_mul(&s1, &j));
    let z3 = fp_mul(&fp_mul(&left.z, &right.z), &h);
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
    let i = hh;
    let j = fp_mul(&h, &i);
    let r = fp_sub(&s2, &left.y);
    let v = fp_mul(&left.x, &i);
    let x3 = fp_sub(&fp_sub(&fp_square(&r), &j), &fp_double(&v));
    let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_mul(&left.y, &j));
    let z3 = fp_mul(&left.z, &h);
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

fn double_loose(p: &G1Projective) -> G1Projective {
    let a = fp_mul_loose(&p.x, &p.x);
    let b = fp_mul_loose(&p.y, &p.y);
    let c = fp_mul_loose(&b, &b);
    let d = fp_mul(&p.x, &b);
    let e = fp_add_loose(&fp_half(&a), &a);
    let x = sub_mod(&fp_mul_loose(&e, &e), &fp_add_loose(&d, &d), &FP_TWICE_MODULUS);
    let delta = sub_mod(&d, &x, &FP_TWICE_MODULUS);
    let y = sub_mod(&fp_mul_loose(&e, &delta), &c, &FP_TWICE_MODULUS);
    let z = fp_mul_loose(&p.y, &p.z);
    G1Projective { x, y, z }
}

pub fn g1_mul_u64(point: &G1Projective, scalar: u64) -> G1Projective {
    if scalar == 0 {
        return G1_INFINITY;
    }
    let mut result = *point;
    let mut bit: u32 = 63 - scalar.leading_zeros();
    while bit > 0 {
        bit -= 1;
        result = double_loose(&result);
        let add = (scalar >> bit) & 1 == 1;
        if add || bit == 0 {
            result.x = reduce_once(result.x.limbs);
            result.y = reduce_once(result.y.limbs);
            result.z = reduce_once(result.z.limbs);
        }
        if add {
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

pub fn g1_subgroup_msm(points: &[G1Affine], scalars: &[[u8; 32]]) -> G1Projective {
    let count = points.len().min(scalars.len());
    if count >= 64 {
        return g1_batch_buckets(points, scalars, count, msm_window_width(count));
    }
    if count >= 16 {
        return g1_msm_buckets(points, scalars, count, msm_window_width(count));
    }
    let mut digits: Vec<[i8; 129]> = Vec::new();
    let mut tables: Vec<[G1Projective; 8]> = Vec::new();
    let mut index = 0;
    while index < count {
        let words = seed_digits(&scalars[index]);
        if points[index].infinity || (words[0] | words[1] | words[2] | words[3]) == 0 {
            index += 1;
            continue;
        }
        let seed = SEED_MAGNITUDE as u128;
        let parts = [
            words[0] as u128 + seed * words[1] as u128,
            words[2] as u128 + seed * words[3] as u128,
        ];
        let mut odd = [g1_from_affine(&points[index]); 8];
        let step = g1_double(&odd[0]);
        let mut i = 1;
        while i < 8 {
            odd[i] = g1_add(&odd[i - 1], &step);
            i += 1;
        }
        let mut part = 0;
        while part < parts.len() {
            if parts[part] != 0 {
                digits.push(signed_window(parts[part]));
                tables.push(odd);
            }
            part += 1;
            if part < parts.len() {
                i = 0;
                while i < 8 {
                    odd[i].x = fp_mul(&odd[i].x, &G1_ENDOMORPHISM_BETA);
                    odd[i].y = fp_neg(&odd[i].y);
                    i += 1;
                }
            }
        }
        index += 1;
    }
    if digits.len() == 0 {
        return G1_INFINITY;
    }
    let mut result = G1_INFINITY;
    let mut bit = 129;
    while bit > 0 {
        bit -= 1;
        if !g1_is_infinity(&result) {
            result = g1_double(&result);
        }
        let mut i = 0;
        while i < digits.len() {
            let d = digits[i][bit];
            if d != 0 {
                let mut term = tables[i][d.unsigned_abs() as usize / 2];
                if d < 0 {
                    term = g1_neg(&term);
                }
                result = g1_add(&result, &term);
            }
            i += 1;
        }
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
    let bucket_count = 1usize << ((width - 1) as u32);
    let mut buckets: Vec<G1Projective> = Vec::new();
    let mut fill: usize = 0;
    while fill < bucket_count {
        buckets.push(G1_INFINITY);
        fill += 1;
    }
    let mut window = 256 / width + 1;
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
            let digit = booth(&scalars[index], window * width, width);
            if digit != 0 {
                let bucket = digit.unsigned_abs() as usize - 1;
                let term = if digit < 0 { g1_affine_neg(&points[index]) } else { points[index] };
                buckets[bucket] = g1_add_affine(&buckets[bucket], &term);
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

pub fn g1_affine_to_compressed(point: &G1Affine) -> [u8; 48] {
    if point.infinity {
        let mut bytes = [0u8; 48];
        bytes[0] = 0xc0;
        return bytes;
    }
    let mut bytes = fp_to_be_bytes(&point.x);
    bytes[0] |= if fp_is_lexicographically_largest(&point.y) { 0xa0 } else { 0x80 };
    bytes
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

fn g1_batch_buckets(points: &[G1Affine], scalars: &[[u8; 32]], count: usize, width: usize) -> G1Projective {
    let size = 1usize << (width - 1);
    let mut result = G1_INFINITY;
    let mut window = 256 / width + 1;
    let mut nodes: Vec<G1Affine> = Vec::new();
    let mut next: Vec<usize> = Vec::new();
    let mut heads = vec![0usize; size * 4];
    let mut jobs: Vec<(usize, usize, Fp)> = Vec::new();
    while window > 0 {
        let end = window;
        window = window.saturating_sub(4);
        let bound = size * (end - window);
        nodes.clear();
        next.clear();
        nodes.push(G1_AFFINE_INFINITY);
        next.push(0);
        let mut w = window;
        while w < end {
            let mut i = 0;
            while i < count {
                let digit = booth(&scalars[i], w * width, width);
                if digit != 0 && !points[i].infinity {
                    let slot = (w - window) * size + digit.unsigned_abs() as usize - 1;
                    let term = if digit < 0 { g1_affine_neg(&points[i]) } else { points[i] };
                    next.push(heads[slot]);
                    heads[slot] = nodes.len();
                    nodes.push(term);
                }
                i += 1;
            }
            w += 1;
        }
        loop {
            let mut product = FP_ONE;
            jobs.clear();
            let mut again = false;
            let mut k = 0;
            while k < bound {
                let mut a = heads[k];
                while a != 0 && next[a] != 0 {
                    let b = next[a];
                    next[a] = next[b];
                    if next[a] != 0 {
                        again = true;
                    }
                    let p = nodes[a];
                    let q = nodes[b];
                    if p.infinity {
                        nodes[a] = q;
                    } else if !q.infinity {
                        if fp_eq(&p.x, &q.x) {
                            if fp_eq(&p.y, &q.y) && !fp_is_zero(&p.y) {
                                jobs.push((a, b, product));
                                product = fp_mul(&product, &fp_double(&p.y));
                            } else {
                                nodes[a] = G1_AFFINE_INFINITY;
                            }
                        } else {
                            jobs.push((a, b, product));
                            product = fp_mul(&product, &fp_sub(&q.x, &p.x));
                        }
                    }
                    a = next[a];
                }
                k += 1;
            }
            let mut inverse = if jobs.is_empty() { FP_ONE } else { fp_inv(&product) };
            let mut j = jobs.len();
            while j > 0 {
                j -= 1;
                let (a, b, prefix) = jobs[j];
                let p = nodes[a];
                let q = nodes[b];
                let (numerator, denominator) = if fp_eq(&p.x, &q.x) {
                    let xx = fp_square(&p.x);
                    (fp_add(&fp_double(&xx), &xx), fp_double(&p.y))
                } else {
                    (fp_sub(&q.y, &p.y), fp_sub(&q.x, &p.x))
                };
                let slope = fp_mul(&numerator, &fp_mul(&prefix, &inverse));
                inverse = fp_mul(&inverse, &denominator);
                let x = fp_sub(&fp_sub(&fp_square(&slope), &p.x), &q.x);
                let y = fp_sub(&fp_mul(&slope, &fp_sub(&p.x, &x)), &p.y);
                nodes[a] = G1Affine { x, y, infinity: false };
            }
            if !again {
                break;
            }
        }
        let mut top = bound;
        while top > 0 {
            let mut bit = 0;
            while bit < width {
                result = g1_double(&result);
                bit += 1;
            }
            let mut running = G1_INFINITY;
            let mut sum = G1_INFINITY;
            let low = top - size;
            while top > low {
                top -= 1;
                running = g1_add_affine(&running, &nodes[heads[top]]);
                heads[top] = 0;
                sum = g1_add(&sum, &running);
            }
            result = g1_add(&result, &sum);
        }
    }
    result
}
