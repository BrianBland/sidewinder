use crate::exponent;
use crate::exponent::Exponent;
use crate::limbs;

fn finish(out: &mut [u64], scratch: &mut [u64], offset: usize, overflow: u64, modulus: &[u64]) {
    let count = modulus.len();
    let mut index = 0;
    while index < count {
        out[index] = scratch[offset + index];
        index += 1;
    }
    if overflow != 0 || limbs::at_least(out, modulus, count) {
        limbs::subtract_in_place(out, modulus, count);
    }
}

fn multiply_row(scratch: &mut [u64], left: &[u64], factor: u64, modulus: &[u64], negated_inverse: u64) {
    let count = modulus.len();
    let mut carry = 0u64;
    let mut index = 0;
    while index < count {
        let (low, high) = limbs::mul_add(left[index], factor, scratch[index], carry);
        scratch[index] = low;
        carry = high;
        index += 1;
    }
    let (low, high) = limbs::add_carry(scratch[count], carry, 0);
    scratch[count] = low;
    scratch[count + 1] = high;
    let quotient = scratch[0].wrapping_mul(negated_inverse);
    let (_, first) = limbs::mul_add(quotient, modulus[0], scratch[0], 0);
    carry = first;
    index = 1;
    while index < count {
        let (low, high) = limbs::mul_add(quotient, modulus[index], scratch[index], carry);
        scratch[index - 1] = low;
        carry = high;
        index += 1;
    }
    let (low, high) = limbs::add_carry(scratch[count], carry, 0);
    scratch[count - 1] = low;
    scratch[count] = scratch[count + 1].wrapping_add(high);
}

pub fn multiply(
    out: &mut [u64],
    left: &[u64],
    right: &[u64],
    modulus: &[u64],
    negated_inverse: u64,
    scratch: &mut [u64],
) {
    let count = modulus.len();
    let mut index = 0;
    while index < count + 2 {
        scratch[index] = 0;
        index += 1;
    }
    index = 0;
    while index < count {
        multiply_row(scratch, left, right[index], modulus, negated_inverse);
        index += 1;
    }
    let overflow = scratch[count];
    finish(out, scratch, 0, overflow, modulus);
}

fn square_wide(scratch: &mut [u64], value: &[u64]) {
    let count = value.len();
    let mut index = 0;
    while index < 2 * count {
        scratch[index] = 0;
        index += 1;
    }
    index = 0;
    while index < count {
        let mut carry = 0u64;
        let mut other = index + 1;
        while other < count {
            let (low, high) = limbs::mul_add(value[index], value[other], scratch[index + other], carry);
            scratch[index + other] = low;
            carry = high;
            other += 1;
        }
        scratch[index + count] = carry;
        index += 1;
    }
    let mut shifted_out = 0u64;
    index = 0;
    while index < 2 * count {
        let limb = scratch[index];
        scratch[index] = (limb << 1) | shifted_out;
        shifted_out = limb >> 63;
        index += 1;
    }
    let mut carry = 0u64;
    index = 0;
    while index < count {
        let (low, high) = limbs::mul_add(value[index], value[index], scratch[2 * index], carry);
        scratch[2 * index] = low;
        let (sum, carried) = limbs::add_carry(scratch[2 * index + 1], high, 0);
        scratch[2 * index + 1] = sum;
        carry = carried;
        index += 1;
    }
}

fn reduce_wide(scratch: &mut [u64], modulus: &[u64], negated_inverse: u64) -> u64 {
    let count = modulus.len();
    let mut overflow = 0u64;
    let mut index = 0;
    while index < count {
        let quotient = scratch[index].wrapping_mul(negated_inverse);
        let mut carry = 0u64;
        let mut other = 0;
        while other < count {
            let (low, high) = limbs::mul_add(quotient, modulus[other], scratch[index + other], carry);
            scratch[index + other] = low;
            carry = high;
            other += 1;
        }
        let (sum, carried) = limbs::add_carry(scratch[index + count], carry, overflow);
        scratch[index + count] = sum;
        overflow = carried;
        index += 1;
    }
    overflow
}

pub fn square(out: &mut [u64], value: &[u64], modulus: &[u64], negated_inverse: u64, scratch: &mut [u64]) {
    square_wide(scratch, value);
    let overflow = reduce_wide(scratch, modulus, negated_inverse);
    finish(out, scratch, modulus.len(), overflow, modulus);
}

pub fn window_width(bits: usize) -> usize {
    if bits <= 8 {
        1
    } else if bits <= 24 {
        2
    } else if bits <= 80 {
        3
    } else if bits <= 240 {
        4
    } else if bits <= 672 {
        5
    } else {
        6
    }
}

fn radix_residue(modulus: &[u64]) -> Vec<u64> {
    let count = modulus.len();
    let mut radix = vec![0u64; count + 1];
    radix[count] = 1;
    limbs::remainder(&radix, modulus)
}

fn lifted(base: &[u64], modulus: &[u64]) -> Vec<u64> {
    let count = modulus.len();
    let reduced = limbs::remainder(base, modulus);
    let mut wide = vec![0u64; 2 * count];
    let mut index = 0;
    while index < count {
        wide[count + index] = reduced[index];
        index += 1;
    }
    limbs::remainder(&wide, modulus)
}

fn odd_powers(
    first: Vec<u64>,
    width: usize,
    modulus: &[u64],
    negated_inverse: u64,
    scratch: &mut [u64],
) -> Vec<Vec<u64>> {
    let count = modulus.len();
    let entries = 1usize << ((width - 1) as u32);
    let mut doubled = vec![0u64; count];
    square(&mut doubled, &first, modulus, negated_inverse, scratch);
    let mut table: Vec<Vec<u64>> = Vec::new();
    table.push(first);
    let mut index = 1;
    while index < entries {
        let mut next = vec![0u64; count];
        multiply(&mut next, &table[index - 1], &doubled, modulus, negated_inverse, scratch);
        table.push(next);
        index += 1;
    }
    table
}

pub fn power(base: &[u64], exponent: &Exponent, modulus: &[u64]) -> Vec<u64> {
    let count = modulus.len();
    let negated_inverse = limbs::inverse_limb(modulus[0]).wrapping_neg();
    let mut scratch = vec![0u64; 2 * count + 2];
    let bits = exponent::bit_length(exponent);
    let width = window_width(bits);
    let table = odd_powers(lifted(base, modulus), width, modulus, negated_inverse, &mut scratch);
    let mut current = radix_residue(modulus);
    let mut spare = vec![0u64; count];
    let mut remaining = bits;
    while remaining > 0 {
        if exponent::bit(exponent, remaining - 1) {
            let mut low = 0;
            if remaining > width {
                low = remaining - width;
            }
            while !exponent::bit(exponent, low) {
                low += 1;
            }
            let mut digit = 0usize;
            while remaining > low {
                remaining -= 1;
                digit <<= 1;
                if exponent::bit(exponent, remaining) {
                    digit |= 1;
                }
                square(&mut spare, &current, modulus, negated_inverse, &mut scratch);
                std::mem::swap(&mut current, &mut spare);
            }
            multiply(&mut spare, &current, &table[digit >> 1], modulus, negated_inverse, &mut scratch);
            std::mem::swap(&mut current, &mut spare);
        } else {
            square(&mut spare, &current, modulus, negated_inverse, &mut scratch);
            std::mem::swap(&mut current, &mut spare);
            remaining -= 1;
        }
    }
    let mut doubling = 0u64;
    while doubling < exponent.doublings {
        square(&mut spare, &current, modulus, negated_inverse, &mut scratch);
        std::mem::swap(&mut current, &mut spare);
        doubling += 1;
    }
    let mut unit = vec![0u64; count];
    unit[0] = 1;
    multiply(&mut spare, &current, &unit, modulus, negated_inverse, &mut scratch);
    spare
}
