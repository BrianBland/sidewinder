use crate::reciprocal::{divide_three, divide_two, of_limb, of_pair};
use crate::{U256, U512};

#[inline(always)]
pub(crate) fn above(word: u64, shift: u32) -> u64 {
    (word >> 1) >> (63 - shift)
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Divisor {
    pub value: U256,
    pub scaled: U256,
    pub inverse: u64,
    pub shift: u32,
}

impl Divisor {
    #[inline(always)]
    pub fn new(value: U256) -> Divisor {
        let [a, b, c, d] = value.0;
        let top = if d != 0 {
            d
        } else if c != 0 {
            c
        } else if b != 0 {
            b
        } else {
            a
        };
        let shift = top.leading_zeros() & 63;
        let scaled = [a << shift, (b << shift) | above(a, shift), (c << shift) | above(b, shift), (d << shift) | above(c, shift)];
        let inverse = if d != 0 {
            of_pair(scaled[3], scaled[2])
        } else if c != 0 {
            of_pair(scaled[2], scaled[1])
        } else if b != 0 {
            of_pair(scaled[1], scaled[0])
        } else {
            of_limb(scaled[0])
        };
        Divisor { value, scaled: U256(scaled), inverse, shift }
    }

    pub fn words(&self) -> [u64; 10] {
        let ([a, b, c, d], [e, f, g, h]) = (self.value.0, self.scaled.0);
        [a, b, c, d, e, f, g, h, self.inverse, self.shift as u64]
    }
}

#[inline(always)]
fn by_limb<const N: usize>(numerator: &[u64; N], divisor: &Divisor) -> ([u64; N], u64) {
    let mut quotient = [0u64; N];
    if N == 0 {
        return (quotient, 0);
    }
    let shift = divisor.shift & 63;
    let scaled = divisor.scaled.0[0];
    let mut held = numerator[N - 1];
    let mut rest = above(held, shift);
    let mut index = N;
    while index > 1 {
        index -= 1;
        let next = numerator[index - 1];
        (quotient[index], rest) = divide_two(rest, (held << shift) | above(next, shift), scaled, divisor.inverse);
        held = next;
    }
    (quotient[0], rest) = divide_two(rest, held << shift, scaled, divisor.inverse);
    (quotient, rest >> shift)
}

#[inline(always)]
fn step<const M: usize>(rest: &mut [u64; M], next: u64, divisor: &[u64; M], inverse: u64) -> u64 {
    if M < 2 {
        return 0;
    }
    let below = if M > 2 { rest[M - 3] } else { next };
    let (upper, lower) = (divisor[M - 1], divisor[M - 2]);
    let (high, middle) = (rest[M - 1], rest[M - 2]);
    if high > upper || (high == upper && middle >= lower) {
        core::hint::cold_path();
        return overflowing_step(rest, next, divisor);
    }
    let (mut digit, top, second) = divide_three(high, middle, below, upper, lower, inverse);
    let mut carry = 0u64;
    let mut borrow = false;
    let mut incoming = next;
    let mut index = 0usize;
    while index + 2 < M {
        let (low, high) = digit.carrying_mul(divisor[index], carry);
        carry = high;
        let held = rest[index];
        (rest[index], borrow) = incoming.borrowing_sub(low, borrow);
        incoming = held;
        index += 1;
    }
    let (second, borrow) = second.borrowing_sub(carry, borrow);
    let (top, short) = top.borrowing_sub(0, borrow);
    rest[M - 2] = second;
    rest[M - 1] = top;
    if short {
        core::hint::cold_path();
        digit = digit.wrapping_sub(1);
        add_back(rest, divisor);
    }
    digit
}

#[inline(always)]
fn add_back<const M: usize>(rest: &mut [u64; M], divisor: &[u64; M]) {
    let mut carried = false;
    let mut index = 0usize;
    while index < M {
        (rest[index], carried) = rest[index].carrying_add(divisor[index], carried);
        index += 1;
    }
}

#[cold]
fn overflowing_step<const M: usize>(rest: &mut [u64; M], next: u64, divisor: &[u64; M]) -> u64 {
    let mut digit = u64::MAX;
    let mut carry = 0u64;
    let mut borrow = false;
    let mut incoming = next;
    let mut index = 0usize;
    while index < M {
        let (low, high) = digit.carrying_mul(divisor[index], carry);
        carry = high;
        let held = rest[index];
        (rest[index], borrow) = incoming.borrowing_sub(low, borrow);
        incoming = held;
        index += 1;
    }
    let (_, short) = incoming.borrowing_sub(carry, borrow);
    if short {
        digit = digit.wrapping_sub(1);
        add_back(rest, divisor);
    }
    digit
}

#[inline(always)]
fn long<const N: usize, const M: usize>(numerator: &[u64; N], divisor: &Divisor) -> ([u64; N], [u64; 4]) {
    let mut quotient = [0u64; N];
    let mut remainder = [0u64; 4];
    if M < 2 || M > 4 || N < M {
        return (quotient, remainder);
    }
    let shift = divisor.shift & 63;
    let mut scaled = [0u64; M];
    let mut rest = [0u64; M];
    scaled[0] = divisor.scaled.0[0];
    rest[M - 1] = above(numerator[N - 1], shift);
    let mut index = 1usize;
    while index < M {
        scaled[index] = divisor.scaled.0[index];
        rest[M - 1 - index] = (numerator[N - index] << shift) | above(numerator[N - 1 - index], shift);
        index += 1;
    }
    let mut position = N - M + 1;
    while position > 0 {
        position -= 1;
        let lower = if position > 0 { above(numerator[position - 1], shift) } else { 0 };
        quotient[position] = step(&mut rest, (numerator[position] << shift) | lower, &scaled, divisor.inverse);
    }
    index = 0;
    while index < M {
        let upper = if index + 1 < M { rest[index + 1] } else { 0 };
        remainder[index] = (rest[index] >> shift) | ((upper << 1) << (63 - shift));
        index += 1;
    }
    (quotient, remainder)
}

#[inline(always)]
fn by_any<const N: usize>(numerator: &[u64; N], divisor: &Divisor) -> ([u64; N], [u64; 4]) {
    let [_, b, c, d] = divisor.value.0;
    if d != 0 {
        long::<N, 4>(numerator, divisor)
    } else if c != 0 {
        long::<N, 3>(numerator, divisor)
    } else if b != 0 {
        long::<N, 2>(numerator, divisor)
    } else {
        let (quotient, rest) = by_limb(numerator, divisor);
        (quotient, [rest, 0, 0, 0])
    }
}

#[inline(always)]
fn rem_wide(numerator: &[u64; 8], divisor: &Divisor) -> [u64; 4] {
    let [a, b, c, d, e, f, g, h] = *numerator;
    if h != 0 {
        by_any(numerator, divisor).1
    } else if g != 0 {
        by_any(&[a, b, c, d, e, f, g], divisor).1
    } else {
        by_any(&[a, b, c, d, e, f], divisor).1
    }
}

pub(crate) fn quotient_wide(numerator: &[u64; 8], divisor: U256) -> U256 {
    let ([a, b, c, d, ..], _) = by_any(numerator, &Divisor::new(divisor));
    U256([a, b, c, d])
}

impl U512 {
    pub fn rem_u256(self, modulus: U256) -> U256 {
        if self.fits_u256() {
            return self.low_u256().rem(modulus);
        }
        if modulus.is_zero() {
            return U256::ZERO;
        }
        U256(rem_wide(&self.0, &Divisor::new(modulus)))
    }
}

impl U256 {
    #[inline(always)]
    fn split(self, divisor: U256) -> (U256, U256) {
        let [a, b, c, d] = self.0;
        let [e, f, g, h] = divisor.0;
        if f | g | h == 0 {
            if e == 0 {
                return (U256::ZERO, U256::ZERO);
            }
            if b | c | d == 0 {
                return (U256::from_u64(a / e), U256::from_u64(a % e));
            }
        } else {
            let (_, less) = self.overflowing_sub(divisor);
            if less {
                return (U256::ZERO, self);
            }
        }
        self.split_by(&Divisor::new(divisor))
    }

    #[inline(always)]
    fn split_by(self, divisor: &Divisor) -> (U256, U256) {
        let [a, b, c, d] = self.0;
        if d != 0 {
            let (quotient, remainder) = by_any(&[a, b, c, d], divisor);
            (U256(quotient), U256(remainder))
        } else if c != 0 {
            let ([x, y, z], remainder) = by_any(&[a, b, c], divisor);
            (U256([x, y, z, 0]), U256(remainder))
        } else {
            let ([x, y], remainder) = by_any(&[a, b], divisor);
            (U256([x, y, 0, 0]), U256(remainder))
        }
    }

    #[inline(always)]
    fn split_known(self, divisor: &Divisor) -> (U256, U256) {
        let (_, less) = self.overflowing_sub(divisor.value);
        if less || divisor.value.is_zero() {
            return (U256::ZERO, if less { self } else { U256::ZERO });
        }
        self.split_by(divisor)
    }

    #[inline]
    pub fn div_by(self, divisor: &Divisor) -> U256 {
        self.split_known(divisor).0
    }

    #[inline]
    pub fn rem_by(self, divisor: &Divisor) -> U256 {
        self.split_known(divisor).1
    }

    #[inline(never)]
    pub fn div_rem(self, divisor: U256) -> (U256, U256) {
        self.split(divisor)
    }

    #[inline(never)]
    pub fn div(self, divisor: U256) -> U256 {
        self.split(divisor).0
    }

    #[inline(never)]
    pub fn rem(self, divisor: U256) -> U256 {
        self.split(divisor).1
    }
}
