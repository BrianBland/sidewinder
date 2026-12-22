use crate::constants::{
    FP_HALF_MODULUS, FP_MODULUS, FP_MODULUS_INVERSE62, FP_MODULUS_MINUS_TWO, FP_MODULUS_SIGNED62,
    FP_NEGATIVE_INVERSE, FP_ONE, FP_PROGENITOR_EXPONENT, FP_R_CUBED, FP_R_SQUARED,
};
use crate::modinv::{invert_var, jacobi_var};

#[derive(Clone, Copy)]
pub struct Fp {
    pub limbs: [u64; 6],
}

pub const FP_ZERO: Fp = Fp { limbs: [0, 0, 0, 0, 0, 0] };

fn limbs_at_least_modulus(limbs: &[u64; 6]) -> bool {
    let mut index: usize = 6;
    while index > 0 {
        index -= 1;
        if limbs[index] > FP_MODULUS[index] {
            return true;
        }
        if limbs[index] < FP_MODULUS[index] {
            return false;
        }
    }
    true
}

#[inline(always)]
pub(crate) fn reduce_once(limbs: [u64; 6]) -> Fp {
    let mut out = [0u64; 6];
    let mut borrow = false;
    let mut i = 0;
    while i < 6 {
        let (word, next) = limbs[i].borrowing_sub(FP_MODULUS[i], borrow);
        out[i] = word;
        borrow = next;
        i += 1;
    }
    i = 0;
    while i < 6 {
        out[i] = if borrow { limbs[i] } else { out[i] };
        i += 1;
    }
    Fp { limbs: out }
}

pub fn fp_is_zero(a: &Fp) -> bool {
    (a.limbs[0] | a.limbs[1] | a.limbs[2] | a.limbs[3] | a.limbs[4] | a.limbs[5]) == 0
}

pub fn fp_eq(a: &Fp, b: &Fp) -> bool {
    let mut difference: u64 = 0;
    let mut index: usize = 0;
    while index < 6 {
        difference |= a.limbs[index] ^ b.limbs[index];
        index += 1;
    }
    difference == 0
}

#[inline(always)]
pub(crate) fn fp_add_loose(a: &Fp, b: &Fp) -> Fp {
    let mut out = [0u64; 6];
    let mut carry = false;
    let mut i = 0;
    while i < 6 {
        let (sum, next) = a.limbs[i].carrying_add(b.limbs[i], carry);
        out[i] = sum;
        carry = next;
        i += 1;
    }
    Fp { limbs: out }
}

#[inline(always)]
pub fn fp_add(a: &Fp, b: &Fp) -> Fp {
    reduce_once(fp_add_loose(a, b).limbs)
}

#[inline(always)]
pub fn fp_double(a: &Fp) -> Fp {
    fp_add(a, a)
}

#[inline(always)]
pub fn fp_sub(a: &Fp, b: &Fp) -> Fp {
    sub_mod(a, b, &FP_MODULUS)
}

#[inline(always)]
pub(crate) fn sub_mod(a: &Fp, b: &Fp, modulus: &[u64; 6]) -> Fp {
    let mut out = [0u64; 6];
    let mut borrow = false;
    let mut i = 0;
    while i < 6 {
        let (word, next) = a.limbs[i].borrowing_sub(b.limbs[i], borrow);
        out[i] = word;
        borrow = next;
        i += 1;
    }
    let mask = 0u64.wrapping_sub(borrow as u64);
    let mut carry = false;
    i = 0;
    while i < 6 {
        let (word, next) = out[i].carrying_add(modulus[i] & mask, carry);
        out[i] = word;
        carry = next;
        i += 1;
    }
    Fp { limbs: out }
}

#[inline(always)]
pub fn fp_half(a: &Fp) -> Fp {
    let mask = 0u64.wrapping_sub(a.limbs[0] & 1);
    let mut carry = false;
    let mut words = [0u64; 6];
    let mut i = 0;
    while i < 6 {
        let (word, next) = a.limbs[i].carrying_add(FP_MODULUS[i] & mask, carry);
        words[i] = word;
        carry = next;
        i += 1;
    }
    i = 0;
    while i + 1 < 6 {
        words[i] = (words[i] >> 1) | (words[i + 1] << 63);
        i += 1;
    }
    words[6 - 1] >>= 1;
    Fp { limbs: words }
}

pub fn fp_neg(a: &Fp) -> Fp {
    fp_sub(&FP_ZERO, a)
}

#[inline(always)]
fn product_loose(a: &Fp, b: &Fp) -> Fp {
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "adx", target_feature = "bmi2"))]
    {
        Fp { limbs: crate::adx::product(&a.limbs, &b.limbs) }
    }
    #[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "adx", target_feature = "bmi2")))]
    {
        portable_product(a, b)
    }
}

fn portable_product(a: &Fp, b: &Fp) -> Fp {
    let mut acc = [0u64; 6];
    let mut i = 0;
    while i < 6 {
        let (lo, mut hi) = a.limbs[0].carrying_mul_add(b.limbs[i], acc[0], 0);
        let m = lo.wrapping_mul(FP_NEGATIVE_INVERSE);
        let (_, mut upper) = m.carrying_mul_add(FP_MODULUS[0], lo, 0);
        let mut j = 1;
        while j < 6 {
            let (word, next) = a.limbs[j].carrying_mul_add(b.limbs[i], acc[j], hi);
            hi = next;
            let (low, high) = m.carrying_mul_add(FP_MODULUS[j], word, upper);
            acc[j - 1] = low;
            upper = high;
            j += 1;
        }
        acc[5] = hi + upper;
        i += 1;
    }
    Fp { limbs: acc }
}

#[inline(never)]
pub(crate) fn fp_mul_loose(a: &Fp, b: &Fp) -> Fp {
    product_loose(a, b)
}

#[inline(never)]
pub fn fp_mul(a: &Fp, b: &Fp) -> Fp {
    let product = product_loose(a, b);
    if product.limbs[5] < FP_MODULUS[5] {
        return product;
    }
    reduce_once(product.limbs)
}

#[cfg(test)]
pub(crate) fn portable_mul(a: &Fp, b: &Fp) -> Fp {
    reduce_once(portable_product(a, b).limbs)
}

pub fn fp_square(a: &Fp) -> Fp {
    fp_mul(a, a)
}

pub fn fp_pow(a: &Fp, exponent: &[u64; 6]) -> Fp {
    let mut result = FP_ONE;
    let mut limb: usize = 6;
    while limb > 0 {
        limb -= 1;
        let word = exponent[limb];
        let mut bit: u32 = 64;
        while bit > 0 {
            bit -= 1;
            result = fp_square(&result);
            if (word >> bit) & 1 == 1 {
                result = fp_mul(&result, a);
            }
        }
    }
    result
}

pub fn fp_pow_window(a: &Fp, exponent: &[u64; 6]) -> Fp {
    let mut odd = [*a; 16];
    let squared = fp_mul_loose(a, a);
    let mut index: usize = 1;
    while index < 16 {
        odd[index] = fp_mul_loose(&odd[index - 1], &squared);
        index += 1;
    }
    let mut result = FP_ONE;
    let mut started = false;
    let mut bit: i32 = 383;
    while bit >= 0 {
        if (exponent[(bit / 64) as usize] >> (bit % 64)) & 1 == 0 {
            if started {
                result = fp_mul_loose(&result, &result);
            }
            bit -= 1;
            continue;
        }
        let mut low = if bit >= 4 { bit - 4 } else { 0 };
        while (exponent[(low / 64) as usize] >> (low % 64)) & 1 == 0 {
            low += 1;
        }
        let mut window: usize = 0;
        let mut at = bit;
        while at >= low {
            window = (window << 1) | ((exponent[(at / 64) as usize] >> (at % 64)) & 1) as usize;
            if started {
                result = fp_mul_loose(&result, &result);
            }
            at -= 1;
        }
        result = if started { fp_mul_loose(&result, &odd[window >> 1]) } else { odd[window >> 1] };
        started = true;
        bit = low - 1;
    }
    reduce_once(result.limbs)
}

pub fn fp_inv(a: &Fp) -> Fp {
    let raw = Fp { limbs: invert_var(&a.limbs, &FP_MODULUS_SIGNED62, FP_MODULUS_INVERSE62) };
    fp_mul(&raw, &FP_R_CUBED)
}

pub fn fp_inv_fermat(a: &Fp) -> Fp {
    fp_pow(a, &FP_MODULUS_MINUS_TWO)
}

pub fn fp_legendre(a: &Fp) -> i32 {
    let symbol = jacobi_var(&a.limbs, &FP_MODULUS_SIGNED62);
    if symbol != 2 {
        return symbol;
    }
    let progenitor = fp_pow_window(a, &FP_PROGENITOR_EXPONENT);
    let euler = fp_mul(&fp_square(&progenitor), a);
    if fp_is_zero(&euler) {
        0
    } else if fp_eq(&euler, &FP_ONE) {
        1
    } else {
        -1
    }
}

pub fn fp_progenitor(a: &Fp) -> Fp {
    fp_pow_window(a, &FP_PROGENITOR_EXPONENT)
}

pub fn fp_sqrt(a: &Fp) -> Option<Fp> {
    let candidate = fp_mul(&fp_progenitor(a), a);
    if fp_eq(&fp_square(&candidate), a) {
        Some(candidate)
    } else {
        None
    }
}

pub fn fp_from_canonical_limbs(limbs: &[u64; 6]) -> Option<Fp> {
    if limbs_at_least_modulus(limbs) {
        return None;
    }
    let raw = Fp { limbs: *limbs };
    Some(fp_mul(&raw, &FP_R_SQUARED))
}

pub fn fp_to_canonical_limbs(a: &Fp) -> [u64; 6] {
    let raw_one = Fp { limbs: [1, 0, 0, 0, 0, 0] };
    fp_mul(a, &raw_one).limbs
}

pub fn fp_from_be_bytes(bytes: &[u8; 48]) -> Option<Fp> {
    let mut limbs = [0u64; 6];
    let mut index: usize = 0;
    while index < 6 {
        let start = 40 - index * 8;
        let mut word: u64 = 0;
        let mut offset: usize = 0;
        while offset < 8 {
            word = (word << 8) | (bytes[start + offset] as u64);
            offset += 1;
        }
        limbs[index] = word;
        index += 1;
    }
    fp_from_canonical_limbs(&limbs)
}

pub fn fp_to_be_bytes(a: &Fp) -> [u8; 48] {
    let limbs = fp_to_canonical_limbs(a);
    let mut out = [0u8; 48];
    let mut index: usize = 0;
    while index < 6 {
        let start = 40 - index * 8;
        let word = limbs[index];
        let mut offset: usize = 0;
        while offset < 8 {
            out[start + offset] = (word >> (56 - 8 * (offset as u32))) as u8;
            offset += 1;
        }
        index += 1;
    }
    out
}

pub fn fp_is_odd(a: &Fp) -> bool {
    fp_to_canonical_limbs(a)[0] & 1 == 1
}

pub fn fp_is_lexicographically_largest(a: &Fp) -> bool {
    let limbs = fp_to_canonical_limbs(a);
    let mut index: usize = 6;
    while index > 0 {
        index -= 1;
        if limbs[index] > FP_HALF_MODULUS[index] {
            return true;
        }
        if limbs[index] < FP_HALF_MODULUS[index] {
            return false;
        }
    }
    false
}
