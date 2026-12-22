use crate::constants::{
    FP_MODULUS, FP_SIGNED62, FP_INVERSE62, FP_R_CUBED, FP_MONTGOMERY_INVERSE, FP_MONTGOMERY_R2,
};

#[derive(Clone, Copy)]
pub struct Fp(pub [u64; 4]);

pub const FP_ZERO: Fp = Fp([0, 0, 0, 0]);

fn limbs_less_than(a: &[u64; 4], b: &[u64; 4]) -> bool {
    let mut i = 4;
    while i > 0 {
        i -= 1;
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
    }
    false
}

#[inline(always)]
pub(crate) fn reduce_once(limbs: [u64; 4]) -> Fp {
    let mut out = [0u64; 4];
    let mut borrow = false;
    let mut i = 0;
    while i < 4 {
        let (word, next) = limbs[i].borrowing_sub(FP_MODULUS[i], borrow);
        out[i] = word;
        borrow = next;
        i += 1;
    }
    i = 0;
    while i < 4 {
        out[i] = if borrow { limbs[i] } else { out[i] };
        i += 1;
    }
    Fp(out)
}

pub fn fp_is_zero(a: &Fp) -> bool {
    (a.0[0] | a.0[1] | a.0[2] | a.0[3]) == 0
}

pub fn fp_eq(a: &Fp, b: &Fp) -> bool {
    a.0[0] == b.0[0] && a.0[1] == b.0[1] && a.0[2] == b.0[2] && a.0[3] == b.0[3]
}

#[inline(always)]
pub(crate) fn fp_add_loose(a: &Fp, b: &Fp) -> Fp {
    let mut out = [0u64; 4];
    let mut carry = false;
    let mut i = 0;
    while i < 4 {
        let (sum, next) = a.0[i].carrying_add(b.0[i], carry);
        out[i] = sum;
        carry = next;
        i += 1;
    }
    Fp(out)
}

#[inline(always)]
pub fn fp_add(a: &Fp, b: &Fp) -> Fp {
    reduce_once(fp_add_loose(a, b).0)
}

#[inline(always)]
pub fn fp_double(a: &Fp) -> Fp {
    fp_add(a, a)
}

#[inline(always)]
pub fn fp_sub(a: &Fp, b: &Fp) -> Fp {
    let mut out = [0u64; 4];
    let mut borrow = false;
    let mut i = 0;
    while i < 4 {
        let (word, next) = a.0[i].borrowing_sub(b.0[i], borrow);
        out[i] = word;
        borrow = next;
        i += 1;
    }
    let mask = 0u64.wrapping_sub(borrow as u64);
    let mut carry = false;
    i = 0;
    while i < 4 {
        let (word, next) = out[i].carrying_add(FP_MODULUS[i] & mask, carry);
        out[i] = word;
        carry = next;
        i += 1;
    }
    Fp(out)
}

#[inline(always)]
pub fn fp_half(a: &Fp) -> Fp {
    let mask = 0u64.wrapping_sub(a.0[0] & 1);
    let mut carry = false;
    let mut words = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        let (word, next) = a.0[i].carrying_add(FP_MODULUS[i] & mask, carry);
        words[i] = word;
        carry = next;
        i += 1;
    }
    i = 0;
    while i + 1 < 4 {
        words[i] = (words[i] >> 1) | (words[i + 1] << 63);
        i += 1;
    }
    words[4 - 1] >>= 1;
    Fp(words)
}

pub fn fp_neg(a: &Fp) -> Fp {
    fp_sub(&FP_ZERO, a)
}

#[inline(never)]
pub fn fp_mul(a: &Fp, b: &Fp) -> Fp {
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "adx", target_feature = "bmi2"))]
    {
        let product = crate::adx::product(&a.0, &b.0);
        if product[3] < FP_MODULUS[3] {
            return Fp(product);
        }
        reduce_once(product)
    }
    #[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "adx", target_feature = "bmi2")))]
    {
        portable_mul(a, b)
    }
}

pub(crate) fn portable_mul(a: &Fp, b: &Fp) -> Fp {
    let mut acc = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        let (lo, mut hi) = a.0[0].carrying_mul_add(b.0[i], acc[0], 0);
        let m = lo.wrapping_mul(FP_MONTGOMERY_INVERSE);
        let (_, mut upper) = m.carrying_mul_add(FP_MODULUS[0], lo, 0);
        let mut j = 1;
        while j < 4 {
            let (word, next) = a.0[j].carrying_mul_add(b.0[i], acc[j], hi);
            hi = next;
            let (low, high) = m.carrying_mul_add(FP_MODULUS[j], word, upper);
            acc[j - 1] = low;
            upper = high;
            j += 1;
        }
        acc[3] = hi + upper;
        i += 1;
    }
    reduce_once(acc)
}

pub fn fp_square(a: &Fp) -> Fp {
    fp_mul(a, a)
}

pub fn fp_inv(a: &Fp) -> Fp {
    let raw = crate::modinv::invert_var(&a.0, &FP_SIGNED62, FP_INVERSE62);
    fp_mul(&Fp(raw), &FP_R_CUBED)
}

pub fn fp_from_be_bytes(bytes: &[u8]) -> Option<Fp> {
    if bytes.len() != 32 {
        return None;
    }
    let mut limbs = [0u64; 4];
    let mut i = 0;
    while i < 32 {
        let limb = 3 - i / 8;
        limbs[limb] = (limbs[limb] << 8) | (bytes[i] as u64);
        i += 1;
    }
    if !limbs_less_than(&limbs, &FP_MODULUS) {
        return None;
    }
    Some(fp_mul(&Fp(limbs), &FP_MONTGOMERY_R2))
}

pub fn fp_to_be_bytes(a: &Fp) -> [u8; 32] {
    let plain = fp_mul(a, &Fp([1, 0, 0, 0]));
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let limb = 3 - i / 8;
        let shift = 56 - 8 * (i % 8);
        out[i] = (plain.0[limb] >> shift) as u8;
        i += 1;
    }
    out
}
