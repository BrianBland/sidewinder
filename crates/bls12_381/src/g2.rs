use crate::constants::{G2_B, G2_GENERATOR_X, G2_GENERATOR_Y, G2_PSI_X, G2_PSI_Y, SEED_MAGNITUDE};
use crate::fp::{fp_from_be_bytes, fp_is_lexicographically_largest, fp_is_zero};
use crate::fp2::{
    fp2_add, fp2_conjugate, fp2_double, fp2_half, fp2_eq, fp2_inv, fp2_is_zero, fp2_mul, fp2_neg, fp2_sqrt,
    fp2_square, fp2_sub, Fp2, FP2_ONE, FP2_ZERO,
};
use crate::scalar::{booth, msm_window_width, scalar_is_zero, seed_digits, signed_window, MSM_BUCKET_THRESHOLD};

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

pub(crate) fn g2_sum(a: &G2Affine, b: &G2Affine) -> G2Affine {
    if a.infinity {
        return *b;
    }
    if b.infinity {
        return *a;
    }
    let (numerator, denominator) = if fp2_eq(&a.x, &b.x) {
        if !fp2_eq(&a.y, &b.y) || fp2_is_zero(&a.y) {
            return G2_AFFINE_INFINITY;
        }
        let xx = fp2_square(&a.x);
        (fp2_add(&fp2_double(&xx), &xx), fp2_double(&a.y))
    } else {
        (fp2_sub(&b.y, &a.y), fp2_sub(&b.x, &a.x))
    };
    let slope = fp2_mul(&numerator, &fp2_inv(&denominator));
    let x = fp2_sub(&fp2_sub(&fp2_square(&slope), &a.x), &b.x);
    let y = fp2_sub(&fp2_mul(&slope, &fp2_sub(&a.x, &x)), &a.y);
    G2Affine { x, y, infinity: false }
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
    let d = fp2_mul(&point.x, &b);
    let e = fp2_add(&fp2_half(&a), &a);
    let x3 = fp2_sub(&fp2_square(&e), &fp2_double(&d));
    let y3 = fp2_sub(&fp2_mul(&e, &fp2_sub(&d, &x3)), &c);
    let z3 = fp2_mul(&point.y, &point.z);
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
    let i = fp2_square(&h);
    let j = fp2_mul(&h, &i);
    let r = fp2_sub(&s2, &s1);
    let v = fp2_mul(&u1, &i);
    let x3 = fp2_sub(&fp2_sub(&fp2_square(&r), &j), &fp2_double(&v));
    let y3 = fp2_sub(&fp2_mul(&r, &fp2_sub(&v, &x3)), &fp2_mul(&s1, &j));
    let z3 = fp2_mul(&fp2_mul(&left.z, &right.z), &h);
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
    let i = hh;
    let j = fp2_mul(&h, &i);
    let r = fp2_sub(&s2, &left.y);
    let v = fp2_mul(&left.x, &i);
    let x3 = fp2_sub(&fp2_sub(&fp2_square(&r), &j), &fp2_double(&v));
    let y3 = fp2_sub(&fp2_mul(&r, &fp2_sub(&v, &x3)), &fp2_mul(&left.y, &j));
    let z3 = fp2_mul(&left.z, &h);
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
    if scalar == 0 {
        return G2_INFINITY;
    }
    let mut result = *point;
    let mut bit: u32 = 63 - scalar.leading_zeros();
    while bit > 0 {
        let mut start = bit;
        bit -= 1;
        while bit > 0 && (scalar >> bit) & 1 == 0 {
            bit -= 1;
        }
        #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
        if start - bit >= 6 {
            result = crate::packed::doubles(&result, start - bit);
            start = bit;
        }
        while start > bit {
            result = g2_double(&result);
            start -= 1;
        }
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

pub fn g2_subgroup_msm(points: &[G2Affine], scalars: &[[u8; 32]]) -> G2Projective {
    let count = points.len().min(scalars.len());
    if count >= 64 {
        return g2_batch_buckets(points, scalars, count, msm_window_width(count));
    }
    if count >= 16 {
        return g2_msm_buckets(points, scalars, count, msm_window_width(count));
    }
    let mut digits: Vec<[i8; 129]> = Vec::new();
    let mut tables: Vec<[G2Projective; 8]> = Vec::new();
    let mut index = 0;
    while index < count {
        let words = seed_digits(&scalars[index]);
        if points[index].infinity || (words[0] | words[1] | words[2] | words[3]) == 0 {
            index += 1;
            continue;
        }
        let parts = [words[0] as u128, words[1] as u128, words[2] as u128, words[3] as u128];
        let mut odd = [g2_from_affine(&points[index]); 8];
        let step = g2_double(&odd[0]);
        let mut i = 1;
        while i < 8 {
            odd[i] = g2_add(&odd[i - 1], &step);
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
                    odd[i] = g2_neg(&g2_psi(&odd[i]));
                    i += 1;
                }
            }
        }
        index += 1;
    }
    if digits.len() == 0 {
        return G2_INFINITY;
    }
    let mut result = G2_INFINITY;
    let mut bit = 65;
    while bit > 0 {
        bit -= 1;
        if !g2_is_infinity(&result) {
            result = g2_double(&result);
        }
        let mut i = 0;
        while i < digits.len() {
            let d = digits[i][bit];
            if d != 0 {
                let mut term = tables[i][d.unsigned_abs() as usize / 2];
                if d < 0 {
                    term = g2_neg(&term);
                }
                result = g2_add(&result, &term);
            }
            i += 1;
        }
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
    let bucket_count = 1usize << ((width - 1) as u32);
    let mut buckets: Vec<G2Projective> = Vec::new();
    let mut fill: usize = 0;
    while fill < bucket_count {
        buckets.push(G2_INFINITY);
        fill += 1;
    }
    let mut window = 256 / width + 1;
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
            let digit = booth(&scalars[index], window * width, width);
            if digit != 0 {
                let bucket = digit.unsigned_abs() as usize - 1;
                let term = if digit < 0 { g2_affine_neg(&points[index]) } else { points[index] };
                buckets[bucket] = g2_add_affine(&buckets[bucket], &term);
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

fn g2_batch_buckets(points: &[G2Affine], scalars: &[[u8; 32]], count: usize, width: usize) -> G2Projective {
    let size = 1usize << (width - 1);
    let mut result = G2_INFINITY;
    let mut window = 256 / width + 1;
    let mut nodes: Vec<G2Affine> = Vec::new();
    let mut next: Vec<usize> = Vec::new();
    let mut heads = vec![0usize; size * 4];
    let mut jobs: Vec<(usize, usize, Fp2)> = Vec::new();
    while window > 0 {
        let end = window;
        window = window.saturating_sub(4);
        let bound = size * (end - window);
        nodes.clear();
        next.clear();
        nodes.push(G2_AFFINE_INFINITY);
        next.push(0);
        let mut w = window;
        while w < end {
            let mut i = 0;
            while i < count {
                let digit = booth(&scalars[i], w * width, width);
                if digit != 0 && !points[i].infinity {
                    let slot = (w - window) * size + digit.unsigned_abs() as usize - 1;
                    let term = if digit < 0 { g2_affine_neg(&points[i]) } else { points[i] };
                    next.push(heads[slot]);
                    heads[slot] = nodes.len();
                    nodes.push(term);
                }
                i += 1;
            }
            w += 1;
        }
        loop {
            let mut product = FP2_ONE;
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
                        if fp2_eq(&p.x, &q.x) {
                            if fp2_eq(&p.y, &q.y) && !fp2_is_zero(&p.y) {
                                jobs.push((a, b, product));
                                product = fp2_mul(&product, &fp2_double(&p.y));
                            } else {
                                nodes[a] = G2_AFFINE_INFINITY;
                            }
                        } else {
                            jobs.push((a, b, product));
                            product = fp2_mul(&product, &fp2_sub(&q.x, &p.x));
                        }
                    }
                    a = next[a];
                }
                k += 1;
            }
            let mut inverse = if jobs.is_empty() { FP2_ONE } else { fp2_inv(&product) };
            let mut j = jobs.len();
            while j > 0 {
                j -= 1;
                let (a, b, prefix) = jobs[j];
                let p = nodes[a];
                let q = nodes[b];
                let (numerator, denominator) = if fp2_eq(&p.x, &q.x) {
                    let xx = fp2_square(&p.x);
                    (fp2_add(&fp2_double(&xx), &xx), fp2_double(&p.y))
                } else {
                    (fp2_sub(&q.y, &p.y), fp2_sub(&q.x, &p.x))
                };
                let slope = fp2_mul(&numerator, &fp2_mul(&prefix, &inverse));
                inverse = fp2_mul(&inverse, &denominator);
                let x = fp2_sub(&fp2_sub(&fp2_square(&slope), &p.x), &q.x);
                let y = fp2_sub(&fp2_mul(&slope, &fp2_sub(&p.x, &x)), &p.y);
                nodes[a] = G2Affine { x, y, infinity: false };
            }
            if !again {
                break;
            }
        }
        let mut top = bound;
        while top > 0 {
            let mut bit = 0;
            while bit < width {
                result = g2_double(&result);
                bit += 1;
            }
            let mut running = G2_INFINITY;
            let mut sum = G2_INFINITY;
            let low = top - size;
            while top > low {
                top -= 1;
                running = g2_add_affine(&running, &nodes[heads[top]]);
                heads[top] = 0;
                sum = g2_add(&sum, &running);
            }
            result = g2_add(&result, &sum);
        }
    }
    result
}

pub fn g2_affine_from_compressed(bytes: &[u8; 96]) -> Option<G2Affine> {
    let flags = bytes[0];
    if flags & 0x80 == 0 {
        return None;
    }
    if flags & 0x40 != 0 {
        if flags != 0xc0 {
            return None;
        }
        let mut index: usize = 1;
        while index < 96 {
            if bytes[index] != 0 {
                return None;
            }
            index += 1;
        }
        return Some(G2_AFFINE_INFINITY);
    }
    let mut high = [0u8; 48];
    let mut low = [0u8; 48];
    let mut index: usize = 0;
    while index < 48 {
        high[index] = bytes[index];
        low[index] = bytes[48 + index];
        index += 1;
    }
    high[0] = flags & 0x1f;
    let c1 = match fp_from_be_bytes(&high) {
        Some(value) => value,
        None => return None,
    };
    let c0 = match fp_from_be_bytes(&low) {
        Some(value) => value,
        None => return None,
    };
    let x = Fp2 { c0: c0, c1: c1 };
    let right = fp2_add(&fp2_mul(&fp2_square(&x), &x), &G2_B);
    let root = match fp2_sqrt(&right) {
        Some(value) => value,
        None => return None,
    };
    let largest =
        if fp_is_zero(&root.c1) { fp_is_lexicographically_largest(&root.c0) } else { fp_is_lexicographically_largest(&root.c1) };
    let y = if largest == (flags & 0x20 != 0) { root } else { fp2_neg(&root) };
    Some(G2Affine { x: x, y: y, infinity: false })
}
