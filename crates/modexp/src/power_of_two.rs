use crate::exponent;
use crate::exponent::Exponent;
use crate::limbs;

pub fn limb_count(bits: usize) -> usize {
    let mut count = bits / 64;
    if bits % 64 != 0 {
        count += 1;
    }
    count
}

pub fn mask(value: &mut [u64], bits: usize) {
    let partial = (bits % 64) as u32;
    if partial != 0 {
        let top = value.len() - 1;
        value[top] &= (1u64 << partial) - 1;
    }
}

pub fn low_product(out: &mut [u64], left: &[u64], right: &[u64], bits: usize) {
    let count = out.len();
    let mut index = 0;
    while index < count {
        out[index] = 0;
        index += 1;
    }
    index = 0;
    while index < count {
        let mut carry = 0u64;
        let mut other = 0;
        while index + other < count {
            let (low, high) = limbs::mul_add(left[index], right[other], out[index + other], carry);
            out[index + other] = low;
            carry = high;
            other += 1;
        }
        index += 1;
    }
    mask(out, bits);
}

fn widened(value: &[u64], bits: usize) -> Vec<u64> {
    let count = limb_count(bits);
    let mut wide = vec![0u64; count];
    let mut index = 0;
    while index < count && index < value.len() {
        wide[index] = value[index];
        index += 1;
    }
    mask(&mut wide, bits);
    wide
}

pub fn power(base: &[u64], exponent: &Exponent, bits: usize) -> Vec<u64> {
    let count = limb_count(bits);
    let reduced = widened(base, bits);
    let mut current = vec![0u64; count];
    current[0] = 1;
    mask(&mut current, bits);
    let mut spare = vec![0u64; count];
    let mut remaining = exponent::bit_length(exponent);
    while remaining > 0 {
        remaining -= 1;
        low_product(&mut spare, &current, &current, bits);
        std::mem::swap(&mut current, &mut spare);
        if exponent::bit(exponent, remaining) {
            low_product(&mut spare, &current, &reduced, bits);
            std::mem::swap(&mut current, &mut spare);
        }
    }
    let mut doubling = 0u64;
    while doubling < exponent.doublings && !limbs::is_zero(&current) {
        low_product(&mut spare, &current, &current, bits);
        std::mem::swap(&mut current, &mut spare);
        doubling += 1;
    }
    current
}

fn two_minus(value: &mut [u64]) {
    let mut carry = 3u64;
    let mut index = 0;
    while index < value.len() {
        let (sum, carried) = limbs::add_carry(!value[index], carry, 0);
        value[index] = sum;
        carry = carried;
        index += 1;
    }
}

pub fn inverse(odd: &[u64], bits: usize) -> Vec<u64> {
    let count = limb_count(bits);
    let full = count * 64;
    let reduced = widened(odd, full);
    let mut current = vec![0u64; count];
    current[0] = limbs::inverse_limb(odd[0]);
    let mut correction = vec![0u64; count];
    let mut spare = vec![0u64; count];
    let mut exact = 1;
    while exact < count {
        low_product(&mut correction, &reduced, &current, full);
        two_minus(&mut correction);
        low_product(&mut spare, &current, &correction, full);
        std::mem::swap(&mut current, &mut spare);
        exact *= 2;
    }
    mask(&mut current, bits);
    current
}

pub fn combine(residue: &[u64], low: &[u64], odd: &[u64], bits: usize) -> Vec<u64> {
    let count = low.len();
    let mut difference = vec![0u64; count];
    let mut borrow = 0u64;
    let mut index = 0;
    while index < count {
        let mut amount = 0u64;
        if index < residue.len() {
            amount = residue[index];
        }
        let (limb, borrowed) = limbs::sub_borrow(low[index], amount, borrow);
        difference[index] = limb;
        borrow = borrowed;
        index += 1;
    }
    mask(&mut difference, bits);
    let inverted = inverse(odd, bits);
    let mut factor = vec![0u64; count];
    low_product(&mut factor, &difference, &inverted, bits);
    let mut combined = vec![0u64; odd.len() + count];
    index = 0;
    while index < residue.len() {
        combined[index] = residue[index];
        index += 1;
    }
    index = 0;
    while index < count {
        let mut carry = 0u64;
        let mut other = 0;
        while other < odd.len() {
            let (limb, high) = limbs::mul_add(factor[index], odd[other], combined[index + other], carry);
            combined[index + other] = limb;
            carry = high;
            other += 1;
        }
        let mut place = index + odd.len();
        while carry != 0 && place < combined.len() {
            let (sum, carried) = limbs::add_carry(combined[place], carry, 0);
            combined[place] = sum;
            carry = carried;
            place += 1;
        }
        index += 1;
    }
    combined
}
