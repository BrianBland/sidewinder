use crate::U256;

const LIMB_MAX: u128 = 0xffff_ffff_ffff_ffff;

#[inline]
pub(crate) fn significant_limbs_4(limbs: &[u64; 4]) -> usize {
    let mut count = 4usize;
    while count > 0 && limbs[count - 1] == 0 {
        count -= 1;
    }
    count
}

#[inline]
pub(crate) fn significant_limbs_8(limbs: &[u64; 8]) -> usize {
    let mut count = 8usize;
    while count > 0 && limbs[count - 1] == 0 {
        count -= 1;
    }
    count
}

#[inline]
fn bits_above(word: u64, shift: u32) -> u64 {
    if shift == 0 {
        0
    } else {
        word >> (64 - shift)
    }
}

#[inline]
fn bits_below(word: u64, shift: u32) -> u64 {
    if shift == 0 {
        0
    } else {
        word << (64 - shift)
    }
}

#[inline]
pub(crate) fn rem_by_limb(numerator: &[u64; 4], divisor: u64) -> u64 {
    if divisor == 0 {
        return 0;
    }
    let wide_divisor = divisor as u128;
    let mut remainder = 0u64;
    let mut index = 4usize;
    while index > 0 {
        index -= 1;
        let current = ((remainder as u128) << 64) | (numerator[index] as u128);
        remainder = (current % wide_divisor) as u64;
    }
    remainder
}

pub(crate) fn div_rem_limbs(
    numerator: &[u64; 8],
    numerator_len: usize,
    divisor: &[u64; 4],
    divisor_len: usize,
) -> ([u64; 8], [u64; 4]) {
    let mut quotient = [0u64; 8];
    let mut remainder = [0u64; 4];
    if divisor_len == 0 || divisor_len > 4 || numerator_len > 8 {
        return (quotient, remainder);
    }
    if numerator_len < divisor_len {
        let mut index = 0usize;
        while index < numerator_len {
            remainder[index] = numerator[index];
            index += 1;
        }
        return (quotient, remainder);
    }
    if divisor_len == 1 {
        let wide_divisor = divisor[0] as u128;
        if wide_divisor == 0 {
            return (quotient, remainder);
        }
        let mut carried = 0u64;
        let mut index = numerator_len;
        while index > 0 {
            index -= 1;
            let current = ((carried as u128) << 64) | (numerator[index] as u128);
            quotient[index] = (current / wide_divisor) as u64;
            carried = (current % wide_divisor) as u64;
        }
        remainder[0] = carried;
        return (quotient, remainder);
    }
    if divisor[divisor_len - 1] == 0 {
        return (quotient, remainder);
    }

    let shift = divisor[divisor_len - 1].leading_zeros();
    let mut scaled_divisor = [0u64; 4];
    let mut index = divisor_len - 1;
    while index > 0 {
        scaled_divisor[index] = (divisor[index] << shift) | bits_above(divisor[index - 1], shift);
        index -= 1;
    }
    scaled_divisor[0] = divisor[0] << shift;

    let mut working = [0u64; 9];
    working[numerator_len] = bits_above(numerator[numerator_len - 1], shift);
    index = numerator_len - 1;
    while index > 0 {
        working[index] = (numerator[index] << shift) | bits_above(numerator[index - 1], shift);
        index -= 1;
    }
    working[0] = numerator[0] << shift;

    let leading = scaled_divisor[divisor_len - 1] as u128;
    let following = scaled_divisor[divisor_len - 2] as u128;
    let mut position = numerator_len - divisor_len + 1;
    while position > 0 {
        position -= 1;
        let top = position + divisor_len;
        let window = ((working[top] as u128) << 64) | (working[top - 1] as u128);
        let mut estimate = window / leading;
        let mut rest = window % leading;
        let below = working[top - 2] as u128;
        while estimate > LIMB_MAX || estimate * following > ((rest << 64) | below) {
            estimate -= 1;
            rest += leading;
            if rest > LIMB_MAX {
                break;
            }
        }
        let mut digit = estimate as u64;

        let mut carry = 0u64;
        let mut borrow = false;
        let mut offset = 0usize;
        while offset < divisor_len {
            let (low, high) = digit.carrying_mul(scaled_divisor[offset], carry);
            carry = high;
            let (difference, borrowed) = working[position + offset].borrowing_sub(low, borrow);
            working[position + offset] = difference;
            borrow = borrowed;
            offset += 1;
        }
        let (difference, borrowed) = working[top].borrowing_sub(carry, borrow);
        working[top] = difference;

        if borrowed {
            digit = digit.wrapping_sub(1);
            let mut carried = false;
            offset = 0;
            while offset < divisor_len {
                let (sum, overflowed) =
                    working[position + offset].carrying_add(scaled_divisor[offset], carried);
                working[position + offset] = sum;
                carried = overflowed;
                offset += 1;
            }
            working[top] = working[top].wrapping_add(carried as u64);
        }
        quotient[position] = digit;
    }

    index = 0;
    while index < divisor_len {
        remainder[index] = (working[index] >> shift) | bits_below(working[index + 1], shift);
        index += 1;
    }
    (quotient, remainder)
}

impl U256 {
    pub fn div_rem(self, divisor: U256) -> (U256, U256) {
        let divisor_len = significant_limbs_4(&divisor.0);
        if divisor_len == 0 {
            return (U256::ZERO, U256::ZERO);
        }
        let numerator_len = significant_limbs_4(&self.0);
        if numerator_len <= 1 && divisor_len == 1 {
            return (
                U256::from_u64(self.0[0] / divisor.0[0]),
                U256::from_u64(self.0[0] % divisor.0[0]),
            );
        }
        if self.lt(divisor) {
            return (U256::ZERO, self);
        }
        let numerator = [self.0[0], self.0[1], self.0[2], self.0[3], 0, 0, 0, 0];
        let (quotient, remainder) = div_rem_limbs(&numerator, numerator_len, &divisor.0, divisor_len);
        (
            U256([quotient[0], quotient[1], quotient[2], quotient[3]]),
            U256(remainder),
        )
    }

    #[inline]
    pub fn div(self, divisor: U256) -> U256 {
        let (quotient, _) = self.div_rem(divisor);
        quotient
    }

    #[inline]
    pub fn rem(self, divisor: U256) -> U256 {
        let (_, remainder) = self.div_rem(divisor);
        remainder
    }
}
