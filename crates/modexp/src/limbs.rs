pub fn mul_add(left: u64, right: u64, addend: u64, carry: u64) -> (u64, u64) {
    let wide = (left as u128) * (right as u128) + (addend as u128) + (carry as u128);
    (wide as u64, (wide >> 64) as u64)
}

pub fn add_carry(left: u64, right: u64, carry: u64) -> (u64, u64) {
    let wide = (left as u128) + (right as u128) + (carry as u128);
    (wide as u64, (wide >> 64) as u64)
}

pub fn sub_borrow(left: u64, right: u64, borrow: u64) -> (u64, u64) {
    let (first, first_borrowed) = left.overflowing_sub(right);
    let (second, second_borrowed) = first.overflowing_sub(borrow);
    if first_borrowed || second_borrowed {
        (second, 1)
    } else {
        (second, 0)
    }
}

pub fn inverse_limb(odd: u64) -> u64 {
    let mut inverse = odd;
    let mut round = 0;
    while round < 5 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(odd.wrapping_mul(inverse)));
        round += 1;
    }
    inverse
}

pub fn significant(value: &[u64]) -> usize {
    let mut count = value.len();
    while count > 0 && value[count - 1] == 0 {
        count -= 1;
    }
    count
}

pub fn is_zero(value: &[u64]) -> bool {
    significant(value) == 0
}

pub fn is_one(value: &[u64]) -> bool {
    significant(value) == 1 && value[0] == 1
}

pub fn at_least(left: &[u64], right: &[u64], count: usize) -> bool {
    let mut index = count;
    while index > 0 {
        index -= 1;
        if left[index] > right[index] {
            return true;
        }
        if left[index] < right[index] {
            return false;
        }
    }
    true
}

pub fn subtract_in_place(target: &mut [u64], amount: &[u64], count: usize) -> u64 {
    let mut borrow = 0u64;
    let mut index = 0;
    while index < count {
        let (difference, borrowed) = sub_borrow(target[index], amount[index], borrow);
        target[index] = difference;
        borrow = borrowed;
        index += 1;
    }
    borrow
}

pub fn from_padded_bytes(input: &[u8], start: u64, length: usize) -> Vec<u64> {
    let mut count = length / 8;
    if length % 8 != 0 {
        count += 1;
    }
    let mut limbs = vec![0u64; count];
    if start >= input.len() as u64 {
        return limbs;
    }
    let begin = start as usize;
    let mut available = input.len() - begin;
    if available > length {
        available = length;
    }
    let mut end = available;
    let mut place = length - available;
    while place % 8 != 0 && end > 0 {
        end -= 1;
        limbs[place / 8] |= (input[begin + end] as u64) << ((place % 8 * 8) as u32);
        place += 1;
    }
    while end >= 8 {
        end -= 8;
        limbs[place / 8] = big_endian(input, begin + end);
        place += 8;
    }
    while end > 0 {
        end -= 1;
        limbs[place / 8] |= (input[begin + end] as u64) << ((place % 8 * 8) as u32);
        place += 1;
    }
    limbs
}

fn big_endian(input: &[u8], at: usize) -> u64 {
    let bytes = &input[at..at + 8];
    u64::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]])
}

pub fn to_padded_bytes(value: &[u64], length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    let mut end = length;
    let mut index = 0;
    while index < value.len() && end > 0 {
        let limb = value[index].to_be_bytes();
        if end >= 8 {
            bytes[end - 8..end].copy_from_slice(&limb);
            end -= 8;
        } else {
            bytes[0..end].copy_from_slice(&limb[8 - end..8]);
            end = 0;
        }
        index += 1;
    }
    bytes
}

pub fn trailing_zero_bits(value: &[u64]) -> usize {
    let mut index = 0;
    while index < value.len() && value[index] == 0 {
        index += 1;
    }
    if index == value.len() {
        return index * 64;
    }
    index * 64 + value[index].trailing_zeros() as usize
}

pub fn shifted_left(value: &[u64], shift: u32, length: usize) -> Vec<u64> {
    let mut shifted = vec![0u64; length];
    let mut index = 0;
    while index < length {
        let mut limb = 0u64;
        if index < value.len() {
            limb = value[index] << shift;
        }
        if shift != 0 && index > 0 && index - 1 < value.len() {
            limb |= value[index - 1] >> (64 - shift);
        }
        shifted[index] = limb;
        index += 1;
    }
    shifted
}

pub fn shifted_right(value: &[u64], bits: usize, length: usize) -> Vec<u64> {
    let skipped = bits / 64;
    let shift = (bits % 64) as u32;
    let mut shifted = vec![0u64; length];
    let mut index = 0;
    while index < length {
        let source = index + skipped;
        let mut limb = 0u64;
        if source < value.len() {
            limb = value[source] >> shift;
        }
        if shift != 0 && source + 1 < value.len() {
            limb |= value[source + 1] << (64 - shift);
        }
        shifted[index] = limb;
        index += 1;
    }
    shifted
}

fn reciprocal(divisor: u64) -> u64 {
    ((((!divisor) as u128) << 64 | u64::MAX as u128) / (divisor as u128)) as u64
}

fn reciprocal_of_pair(high: u64, low: u64) -> u64 {
    let mut inverse = reciprocal(high);
    let mut rest = high.wrapping_mul(inverse).wrapping_add(low);
    if rest < low {
        inverse = inverse.wrapping_sub(1);
        if rest >= high {
            inverse = inverse.wrapping_sub(1);
            rest = rest.wrapping_sub(high);
        }
        rest = rest.wrapping_sub(high);
    }
    let product = (inverse as u128) * (low as u128);
    let carried = (product >> 64) as u64;
    rest = rest.wrapping_add(carried);
    if rest < carried {
        inverse = inverse.wrapping_sub(1);
        let whole = ((rest as u128) << 64) | (product as u64 as u128);
        if whole >= (((high as u128) << 64) | (low as u128)) {
            inverse = inverse.wrapping_sub(1);
        }
    }
    inverse
}

fn step_by_limb(rest: u64, next: u64, divisor: u64, inverse: u64) -> u64 {
    let product = (inverse as u128) * (rest as u128);
    let sum = product.wrapping_add(((rest as u128) << 64) | (next as u128));
    let quotient = ((sum >> 64) as u64).wrapping_add(1);
    let mut left = next.wrapping_sub(quotient.wrapping_mul(divisor));
    if left > sum as u64 {
        left = left.wrapping_add(divisor);
    }
    if left >= divisor {
        left -= divisor;
    }
    left
}

fn remainder_by_limb(value: &[u64], divisor: u64) -> u64 {
    let shift = divisor.leading_zeros();
    let scaled = divisor << shift;
    let inverse = reciprocal(scaled);
    let mut index = value.len();
    let mut rest = 0u64;
    if shift != 0 && index > 0 {
        rest = value[index - 1] >> (64 - shift);
    }
    while index > 0 {
        index -= 1;
        let mut next = value[index] << shift;
        if shift != 0 && index > 0 {
            next |= value[index - 1] >> (64 - shift);
        }
        rest = step_by_limb(rest, next, scaled, inverse);
    }
    rest >> shift
}

fn quotient_estimate(work: &[u64], place: usize, count: usize, high: u64, low: u64, inverse: u64) -> u64 {
    let top = work[place + count];
    let middle = work[place + count - 1];
    let bottom = work[place + count - 2];
    let divisor = ((high as u128) << 64) | (low as u128);
    if ((top as u128) << 64) | (middle as u128) >= divisor {
        return u64::MAX;
    }
    let product = (inverse as u128) * (top as u128);
    let sum = product.wrapping_add(((top as u128) << 64) | (middle as u128));
    let mut quotient = (sum >> 64) as u64;
    let left = middle.wrapping_sub(quotient.wrapping_mul(high));
    let mut rest = (((left as u128) << 64) | (bottom as u128))
        .wrapping_sub((low as u128) * (quotient as u128))
        .wrapping_sub(divisor);
    quotient = quotient.wrapping_add(1);
    if (rest >> 64) as u64 >= sum as u64 {
        quotient = quotient.wrapping_sub(1);
        rest = rest.wrapping_add(divisor);
    }
    if rest >= divisor {
        quotient = quotient.wrapping_add(1);
    }
    quotient
}

fn add_back(work: &mut [u64], divisor: &[u64], place: usize) {
    let count = divisor.len();
    let mut carry = 0u64;
    let mut index = 0;
    while index < count {
        let (sum, carried) = add_carry(work[place + index], divisor[index], carry);
        work[place + index] = sum;
        carry = carried;
        index += 1;
    }
    work[place + count] = work[place + count].wrapping_add(carry);
}

fn reduce_place(work: &mut [u64], divisor: &[u64], place: usize, inverse: u64) {
    let count = divisor.len();
    let estimate = quotient_estimate(work, place, count, divisor[count - 1], divisor[count - 2], inverse);
    let row = &mut work[place..place + count];
    let mut carry = 0u64;
    let mut index = 0;
    while index < count {
        let wide = (estimate as u128) * (divisor[index] as u128) + (carry as u128);
        let (difference, borrowed) = row[index].overflowing_sub(wide as u64);
        row[index] = difference;
        carry = ((wide >> 64) as u64).wrapping_add(borrowed as u64);
        index += 1;
    }
    let (difference, borrowed) = work[place + count].overflowing_sub(carry);
    work[place + count] = difference;
    if borrowed {
        add_back(work, divisor, place);
    }
}

pub fn remainder(value: &[u64], modulus: &[u64]) -> Vec<u64> {
    let count = modulus.len();
    if count == 1 {
        let mut single = vec![0u64; 1];
        single[0] = remainder_by_limb(value, modulus[0]);
        return single;
    }
    let shift = modulus[count - 1].leading_zeros();
    let mut total = value.len();
    if total < count {
        total = count;
    }
    let divisor = shifted_left(modulus, shift, count);
    let mut work = shifted_left(value, shift, total + 1);
    let inverse = reciprocal_of_pair(divisor[count - 1], divisor[count - 2]);
    let mut place = total - count + 1;
    while place > 0 {
        place -= 1;
        reduce_place(&mut work, &divisor, place, inverse);
    }
    shifted_right(&work, shift as usize, count)
}

pub fn remainder_of_lifted(value: &[u64], places: usize, modulus: &[u64]) -> Vec<u64> {
    let kept = significant(value);
    let mut raised = vec![0u64; places + kept];
    raised[places..places + kept].copy_from_slice(&value[0..kept]);
    remainder(&raised, modulus)
}
