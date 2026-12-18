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
    let mut index = 0;
    while index < available {
        let place = length - 1 - index;
        let shift = ((place % 8) * 8) as u32;
        limbs[place / 8] |= (input[begin + index] as u64) << shift;
        index += 1;
    }
    limbs
}

pub fn to_padded_bytes(value: &[u64], length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    let mut place = 0;
    while place < length && place / 8 < value.len() {
        let shift = ((place % 8) * 8) as u32;
        bytes[length - 1 - place] = (value[place / 8] >> shift) as u8;
        place += 1;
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

fn remainder_by_limb(value: &[u64], divisor: u64) -> u64 {
    let mut rest = 0u128;
    let mut index = value.len();
    while index > 0 {
        index -= 1;
        rest = ((rest << 64) | (value[index] as u128)) % (divisor as u128);
    }
    rest as u64
}

fn quotient_estimate(work: &[u64], divisor: &[u64], place: usize) -> u64 {
    let count = divisor.len();
    let top = divisor[count - 1] as u128;
    let next = divisor[count - 2] as u128;
    let radix = 1u128 << 64;
    let numerator = ((work[place + count] as u128) << 64) | (work[place + count - 1] as u128);
    let mut estimate = numerator / top;
    let mut rest = numerator % top;
    while estimate >= radix || estimate * next > ((rest << 64) | (work[place + count - 2] as u128)) {
        estimate -= 1;
        rest += top;
        if rest >= radix {
            break;
        }
    }
    estimate as u64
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

fn reduce_place(work: &mut [u64], divisor: &[u64], place: usize) {
    let count = divisor.len();
    let estimate = quotient_estimate(work, divisor, place);
    let mut carry = 0u64;
    let mut borrow = 0u64;
    let mut index = 0;
    while index < count {
        let (low, high) = mul_add(estimate, divisor[index], 0, carry);
        carry = high;
        let (difference, borrowed) = sub_borrow(work[place + index], low, borrow);
        work[place + index] = difference;
        borrow = borrowed;
        index += 1;
    }
    let (difference, borrowed) = sub_borrow(work[place + count], carry, borrow);
    work[place + count] = difference;
    if borrowed != 0 {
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
    let mut place = total - count + 1;
    while place > 0 {
        place -= 1;
        reduce_place(&mut work, &divisor, place);
    }
    shifted_right(&work, shift as usize, count)
}
