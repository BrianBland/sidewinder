use crate::div::{above, quotient_wide};
use crate::U256;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Modulus {
    pub value: U256,
    scaled: U256,
    inverse: U256,
    shift: u32,
}

#[inline(always)]
fn raised(limbs: [u64; 4], below: u64, shift: u32) -> U256 {
    let [a, b, c, d] = limbs;
    U256([(a << shift) | above(below, shift), (b << shift) | above(a, shift), (c << shift) | above(b, shift), (d << shift) | above(c, shift)])
}

impl Modulus {
    pub fn new(value: U256) -> Modulus {
        if value.0[3] == 0 {
            return Modulus { value, scaled: U256::ZERO, inverse: U256::ZERO, shift: 0 };
        }
        let shift = value.0[3].leading_zeros() & 63;
        let scaled = raised(value.0, 0, shift);
        let [e, f, g, h] = scaled.not().0;
        Modulus { value, scaled, inverse: quotient_wide(&[u64::MAX, u64::MAX, u64::MAX, u64::MAX, e, f, g, h], scaled), shift }
    }

    pub fn words(&self) -> [u64; 13] {
        let ([a, b, c, d], [e, f, g, h], [i, j, k, l]) = (self.value.0, self.scaled.0, self.inverse.0);
        [a, b, c, d, e, f, g, h, i, j, k, l, self.shift as u64]
    }

    #[inline]
    pub fn mulmod(&self, left: U256, right: U256) -> U256 {
        if self.value.0[3] == 0 {
            return left.mulmod(right, self.value);
        }
        let left = if left.lt(self.value) { left } else { left.rem(self.value) };
        let [a, b, c, d, e, f, g, h] = left.mul_full(right).0;
        let shift = self.shift & 63;
        let low = raised([a, b, c, d], 0, shift);
        let high = raised([e, f, g, h], d, shift);
        let [a, b, c, d, e, f, g, h] = high.mul_full(self.inverse).0;
        let (below, carried) = U256([a, b, c, d]).overflowing_add(low);
        let digit = U256([e, f, g, h]).add(high).add(U256([1 + carried as u64, 0, 0, 0]));
        let rest = low.sub(digit.mul(self.scaled));
        let (_, much) = below.overflowing_sub(rest);
        let rest = rest.add(if much { self.scaled } else { U256::ZERO });
        let (less, under) = rest.overflowing_sub(self.scaled);
        let [a, b, c, d] = if under { rest.0 } else { less.0 };
        U256([
            (a >> shift) | ((b << 1) << (63 - shift)),
            (b >> shift) | ((c << 1) << (63 - shift)),
            (c >> shift) | ((d << 1) << (63 - shift)),
            d >> shift,
        ])
    }
}

impl U256 {
    pub fn addmod(self, other: U256, modulus: U256) -> U256 {
        let left = if self.lt(modulus) { self } else { self.rem(modulus) };
        let right = if other.lt(modulus) { other } else { other.rem(modulus) };
        let (sum, carried) = left.overflowing_add(right);
        if carried || !sum.lt(modulus) {
            sum.sub(modulus)
        } else {
            sum
        }
    }

    pub fn mulmod(self, other: U256, modulus: U256) -> U256 {
        let product = self.mul_full(other);
        if modulus == U256::MAX {
            let [a, b, c, d, e, f, g, h] = product.0;
            let (sum, carried) = U256([a, b, c, d]).overflowing_add(U256([e, f, g, h]));
            let folded = if carried { sum.add(U256::ONE) } else { sum };
            return if folded == U256::MAX { U256::ZERO } else { folded };
        }
        product.rem_u256(modulus)
    }
}
