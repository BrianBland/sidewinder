use crate::constants::{
    FP_MODULUS, FP_MODULUS_MINUS_TWO, FP_MONTGOMERY_INVERSE, FP_MONTGOMERY_R2, FP_ONE,
};

#[derive(Clone, Copy)]
pub struct Fp(pub [u64; 4]);

pub const FP_ZERO: Fp = Fp([0, 0, 0, 0]);

fn add_with_carry(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let wide = (a as u128) + (b as u128) + (carry as u128);
    (wide as u64, (wide >> 64) as u64)
}

fn sub_with_borrow(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let (first, first_borrow) = a.overflowing_sub(b);
    let (second, second_borrow) = first.overflowing_sub(borrow);
    if first_borrow || second_borrow {
        (second, 1)
    } else {
        (second, 0)
    }
}

fn mul_add_carry(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let wide = (acc as u128) + (a as u128) * (b as u128) + (carry as u128);
    (wide as u64, (wide >> 64) as u64)
}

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

fn limbs_sub(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    let mut i = 0;
    while i < 4 {
        let (limb, next) = sub_with_borrow(a[i], b[i], borrow);
        out[i] = limb;
        borrow = next;
        i += 1;
    }
    (out, borrow)
}

fn limbs_add(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    let mut i = 0;
    while i < 4 {
        let (limb, next) = add_with_carry(a[i], b[i], carry);
        out[i] = limb;
        carry = next;
        i += 1;
    }
    (out, carry)
}

fn reduce_once(limbs: [u64; 4]) -> Fp {
    if limbs_less_than(&limbs, &FP_MODULUS) {
        Fp(limbs)
    } else {
        let (reduced, _) = limbs_sub(&limbs, &FP_MODULUS);
        Fp(reduced)
    }
}

pub fn fp_is_zero(a: &Fp) -> bool {
    (a.0[0] | a.0[1] | a.0[2] | a.0[3]) == 0
}

pub fn fp_eq(a: &Fp, b: &Fp) -> bool {
    a.0[0] == b.0[0] && a.0[1] == b.0[1] && a.0[2] == b.0[2] && a.0[3] == b.0[3]
}

pub fn fp_add(a: &Fp, b: &Fp) -> Fp {
    let (sum, _) = limbs_add(&a.0, &b.0);
    reduce_once(sum)
}

pub fn fp_double(a: &Fp) -> Fp {
    fp_add(a, a)
}

pub fn fp_sub(a: &Fp, b: &Fp) -> Fp {
    let (difference, borrow) = limbs_sub(&a.0, &b.0);
    if borrow == 0 {
        Fp(difference)
    } else {
        let (wrapped, _) = limbs_add(&difference, &FP_MODULUS);
        Fp(wrapped)
    }
}

pub fn fp_neg(a: &Fp) -> Fp {
    if fp_is_zero(a) {
        FP_ZERO
    } else {
        let (negated, _) = limbs_sub(&FP_MODULUS, &a.0);
        Fp(negated)
    }
}

pub fn fp_mul(a: &Fp, b: &Fp) -> Fp {
    let mut t = [0u64; 6];
    let mut i = 0;
    while i < 4 {
        let mut carry = 0u64;
        let mut j = 0;
        while j < 4 {
            let (low, high) = mul_add_carry(t[j], a.0[j], b.0[i], carry);
            t[j] = low;
            carry = high;
            j += 1;
        }
        let (low, high) = add_with_carry(t[4], carry, 0);
        t[4] = low;
        t[5] = high;
        let m = t[0].wrapping_mul(FP_MONTGOMERY_INVERSE);
        let (_, first_carry) = mul_add_carry(t[0], m, FP_MODULUS[0], 0);
        carry = first_carry;
        j = 1;
        while j < 4 {
            let (low, high) = mul_add_carry(t[j], m, FP_MODULUS[j], carry);
            t[j - 1] = low;
            carry = high;
            j += 1;
        }
        let (low, high) = add_with_carry(t[4], carry, 0);
        t[3] = low;
        t[4] = t[5].wrapping_add(high);
        t[5] = 0;
        i += 1;
    }
    reduce_once([t[0], t[1], t[2], t[3]])
}

pub fn fp_square(a: &Fp) -> Fp {
    fp_mul(a, a)
}

pub fn fp_inv(a: &Fp) -> Fp {
    let mut acc = FP_ONE;
    let mut limb = 4;
    while limb > 0 {
        limb -= 1;
        let mut bit = 64;
        while bit > 0 {
            bit -= 1;
            acc = fp_square(&acc);
            if (FP_MODULUS_MINUS_TWO[limb] >> bit) & 1 == 1 {
                acc = fp_mul(&acc, a);
            }
        }
    }
    acc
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
