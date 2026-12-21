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

fn limbs_minus_modulus(limbs: &[u64; 6]) -> [u64; 6] {
    let mut out = [0u64; 6];
    let mut borrow = false;
    let mut index: usize = 0;
    while index < 6 {
        let (difference, next) = limbs[index].borrowing_sub(FP_MODULUS[index], borrow);
        out[index] = difference;
        borrow = next;
        index += 1;
    }
    out
}

fn limbs_plus_modulus(limbs: &[u64; 6]) -> [u64; 6] {
    let mut out = [0u64; 6];
    let mut carry = false;
    let mut index: usize = 0;
    while index < 6 {
        let (sum, next) = limbs[index].carrying_add(FP_MODULUS[index], carry);
        out[index] = sum;
        carry = next;
        index += 1;
    }
    out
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

pub fn fp_add(a: &Fp, b: &Fp) -> Fp {
    let mut out = [0u64; 6];
    let mut carry = false;
    let mut index: usize = 0;
    while index < 6 {
        let (sum, next) = a.limbs[index].carrying_add(b.limbs[index], carry);
        out[index] = sum;
        carry = next;
        index += 1;
    }
    if limbs_at_least_modulus(&out) {
        out = limbs_minus_modulus(&out);
    }
    Fp { limbs: out }
}

pub fn fp_double(a: &Fp) -> Fp {
    fp_add(a, a)
}

pub fn fp_sub(a: &Fp, b: &Fp) -> Fp {
    let mut out = [0u64; 6];
    let mut borrow = false;
    let mut index: usize = 0;
    while index < 6 {
        let (difference, next) = a.limbs[index].borrowing_sub(b.limbs[index], borrow);
        out[index] = difference;
        borrow = next;
        index += 1;
    }
    if borrow {
        out = limbs_plus_modulus(&out);
    }
    Fp { limbs: out }
}

pub fn fp_neg(a: &Fp) -> Fp {
    fp_sub(&FP_ZERO, a)
}

pub fn fp_mul(a: &Fp, b: &Fp) -> Fp {
    let mut acc = [0u64; 6];
    let mut acc_high: u64 = 0;
    let mut outer: usize = 0;
    while outer < 6 {
        let multiplier = b.limbs[outer];
        let mut carry: u64 = 0;
        let mut inner: usize = 0;
        while inner < 6 {
            let (low, high) = a.limbs[inner].carrying_mul_add(multiplier, acc[inner], carry);
            acc[inner] = low;
            carry = high;
            inner += 1;
        }
        let (top, top_carry) = acc_high.carrying_add(carry, false);
        let reducer = acc[0].wrapping_mul(FP_NEGATIVE_INVERSE);
        let (_, first_high) = reducer.carrying_mul_add(FP_MODULUS[0], acc[0], 0);
        carry = first_high;
        inner = 1;
        while inner < 6 {
            let (low, high) = reducer.carrying_mul_add(FP_MODULUS[inner], acc[inner], carry);
            acc[inner - 1] = low;
            carry = high;
            inner += 1;
        }
        let (last, last_carry) = top.carrying_add(carry, false);
        acc[5] = last;
        acc_high = 0;
        if top_carry {
            acc_high += 1;
        }
        if last_carry {
            acc_high += 1;
        }
        outer += 1;
    }
    if acc_high != 0 || limbs_at_least_modulus(&acc) {
        acc = limbs_minus_modulus(&acc);
    }
    Fp { limbs: acc }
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
    let squared = fp_square(a);
    let mut index: usize = 1;
    while index < 16 {
        odd[index] = fp_mul(&odd[index - 1], &squared);
        index += 1;
    }
    let mut result = FP_ONE;
    let mut started = false;
    let mut bit: i32 = 383;
    while bit >= 0 {
        if (exponent[(bit / 64) as usize] >> (bit % 64)) & 1 == 0 {
            if started {
                result = fp_square(&result);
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
                result = fp_square(&result);
            }
            at -= 1;
        }
        result = if started { fp_mul(&result, &odd[window >> 1]) } else { odd[window >> 1] };
        started = true;
        bit = low - 1;
    }
    result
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
