use crate::U256;

impl U256 {
    #[inline]
    pub fn is_negative(self) -> bool {
        (self.0[3] >> 63) == 1
    }

    #[inline]
    pub fn negated_if(self, negative: bool) -> U256 {
        let mask = 0u64.wrapping_sub(negative as u64);
        let [a, b, c, d] = self.0;
        U256([a ^ mask, b ^ mask, c ^ mask, d ^ mask]).add(U256([negative as u64, 0, 0, 0]))
    }

    #[inline]
    pub fn abs(self) -> U256 {
        self.negated_if(self.is_negative())
    }

    #[inline]
    pub fn sdiv(self, divisor: U256) -> U256 {
        self.abs().div(divisor.abs()).negated_if(self.is_negative() != divisor.is_negative())
    }

    #[inline]
    pub fn smod(self, divisor: U256) -> U256 {
        self.abs().rem(divisor.abs()).negated_if(self.is_negative())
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
        let place = (byte_index.0[0] / 8) as usize;
        let spare = 56 - (byte_index.0[0] % 8) as u32 * 8;
        let top = (((self.0[place] << spare) as i64) >> spare) as u64;
        let fill = ((top as i64) >> 63) as u64;
        let mut limbs = self.0;
        let mut index: usize = 0;
        while index < 4 {
            limbs[index] = if index < place {
                limbs[index]
            } else if index == place {
                top
            } else {
                fill
            };
            index += 1;
        }
        U256(limbs)
    }
}
