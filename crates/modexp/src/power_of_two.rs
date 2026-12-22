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

fn narrow_power(base: u64, power: &Exponent, live: usize) -> u64 {
    let mut result = 1u64;
    let mut square = base;
    let mut left = exponent::low_word(power);
    if live < 64 {
        left &= (1u64 << (live as u32)) - 1;
    }
    while left != 0 {
        if left & 1 == 1 {
            result = result.wrapping_mul(square);
        }
        square = square.wrapping_mul(square);
        left >>= 1;
    }
    let mut doubling = 0u64;
    while doubling < power.doublings && doubling < 64 {
        result = result.wrapping_mul(result);
        doubling += 1;
    }
    result
}

pub fn power(base: &[u64], power: &Exponent, bits: usize) -> Vec<u64> {
    let count = limb_count(bits);
    let reduced = widened(base, bits);
    let zeros = limbs::trailing_zero_bits(&reduced) as u64;
    if zeros > 0 && zeros.saturating_mul(exponent::value_up_to(power, bits as u64)) >= bits as u64 {
        return vec![0u64; count];
    }
    let mut live = exponent::bit_length(power);
    if power.doublings >= bits as u64 {
        live = 0;
    } else if live > bits - power.doublings as usize {
        live = bits - power.doublings as usize;
    }
    if count == 1 {
        let mut single = vec![narrow_power(reduced[0], power, live)];
        mask(&mut single, bits);
        return single;
    }
    wide_power(&reduced, power, live, bits)
}

fn wide_power(base: &[u64], power: &Exponent, live: usize, bits: usize) -> Vec<u64> {
    let count = base.len();
    let mut spare = vec![0u64; count];
    let mut current = vec![0u64; count];
    current[0] = 1;
    if live == 0 {
        return current;
    }
    let width = exponent::window_width(power, live);
    let mut table: Vec<Vec<u64>> = Vec::new();
    table.push(base.to_vec());
    if width > 1 {
        let mut doubled = vec![0u64; count];
        low_product(&mut doubled, base, base, bits);
        let mut index = 1;
        while index < 1usize << ((width - 1) as u32) {
            let mut next = vec![0u64; count];
            low_product(&mut next, &table[index - 1], &doubled, bits);
            table.push(next);
            index += 1;
        }
    }
    let mut remaining = live;
    let mut started = false;
    while remaining > 0 {
        let turn = exponent::turn(power, remaining, width);
        remaining = turn.left;
        if !started {
            if turn.digit != 0 {
                current.copy_from_slice(&table[turn.digit >> 1]);
                started = true;
            }
            continue;
        }
        let mut index = 0;
        while index < turn.squarings {
            low_product(&mut spare, &current, &current, bits);
            std::mem::swap(&mut current, &mut spare);
            index += 1;
        }
        if turn.digit != 0 {
            low_product(&mut spare, &current, &table[turn.digit >> 1], bits);
            std::mem::swap(&mut current, &mut spare);
        }
    }
    let mut doubling = 0u64;
    while started && doubling < power.doublings {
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

fn combine_narrow(residue: &[u64], low: u64, odd: &[u64], bits: usize) -> Vec<u64> {
    let mut factor = vec![low.wrapping_sub(residue[0]).wrapping_mul(limbs::inverse_limb(odd[0]))];
    mask(&mut factor, bits);
    let mut combined = vec![0u64; odd.len() + 1];
    let mut carry = 0u64;
    let mut index = 0;
    while index < odd.len() {
        let (limb, high) = limbs::mul_add(factor[0], odd[index], residue[index], carry);
        combined[index] = limb;
        carry = high;
        index += 1;
    }
    combined[index] = carry;
    combined
}

pub fn combine(residue: &[u64], low: &[u64], odd: &[u64], bits: usize) -> Vec<u64> {
    let count = low.len();
    if count == 1 {
        return combine_narrow(residue, low[0], odd, bits);
    }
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
