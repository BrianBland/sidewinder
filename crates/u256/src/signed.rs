use crate::U256;

impl U256 {
    #[inline]
    pub fn is_negative(self) -> bool {
        (self.0[3] >> 63) == 1
    }

    #[inline]
    pub fn abs(self) -> U256 {
        if self.is_negative() {
            self.neg()
        } else {
            self
        }
    }

    pub fn sdiv(self, divisor: U256) -> U256 {
        if divisor.is_zero() {
            return U256::ZERO;
        }
        let quotient = self.abs().div(divisor.abs());
        if self.is_negative() != divisor.is_negative() {
            quotient.neg()
        } else {
            quotient
        }
    }

    pub fn smod(self, divisor: U256) -> U256 {
        if divisor.is_zero() {
            return U256::ZERO;
        }
        let remainder = self.abs().rem(divisor.abs());
        if self.is_negative() {
            remainder.neg()
        } else {
            remainder
        }
    }

    #[inline]
    pub fn slt(self, other: U256) -> bool {
        let negative = self.is_negative();
        if negative != other.is_negative() {
            negative
        } else {
            self.lt(other)
        }
    }

    #[inline]
    pub fn sgt(self, other: U256) -> bool {
        other.slt(self)
    }

    #[inline]
    pub fn signextend(self, byte_index: U256) -> U256 {
        if !byte_index.fits_u64() || byte_index.0[0] >= 31 {
            return self;
        }
        let sign_position = (byte_index.0[0] as u32) * 8 + 7;
        let upper = U256::MAX.shl_bits(sign_position + 1);
        if self.bit(sign_position) {
            self.or(upper)
        } else {
            self.and(upper.not())
        }
    }
}
