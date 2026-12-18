use crate::U256;

impl U256 {
    #[inline]
    pub fn shl_bits(self, bits: u32) -> U256 {
        if bits >= 256 {
            return U256::ZERO;
        }
        let limb_shift = (bits / 64) as usize;
        let bit_shift = bits % 64;
        let mut shifted = [0u64; 4];
        let mut index = limb_shift;
        while index < 4 {
            let source = index - limb_shift;
            let mut word = self.0[source] << bit_shift;
            if bit_shift != 0 && source > 0 {
                word |= self.0[source - 1] >> (64 - bit_shift);
            }
            shifted[index] = word;
            index += 1;
        }
        U256(shifted)
    }

    #[inline]
    pub fn shr_bits(self, bits: u32) -> U256 {
        if bits >= 256 {
            return U256::ZERO;
        }
        let limb_shift = (bits / 64) as usize;
        let bit_shift = bits % 64;
        let mut shifted = [0u64; 4];
        let mut index = 0usize;
        while index + limb_shift < 4 {
            let source = index + limb_shift;
            let mut word = self.0[source] >> bit_shift;
            if bit_shift != 0 && source < 3 {
                word |= self.0[source + 1] << (64 - bit_shift);
            }
            shifted[index] = word;
            index += 1;
        }
        U256(shifted)
    }

    #[inline]
    pub fn sar_bits(self, bits: u32) -> U256 {
        if !self.is_negative() {
            return self.shr_bits(bits);
        }
        if bits >= 256 {
            return U256::MAX;
        }
        if bits == 0 {
            return self;
        }
        self.shr_bits(bits).or(U256::MAX.shl_bits(256 - bits))
    }

    #[inline]
    fn shift_amount(amount: U256) -> u32 {
        if !amount.fits_u64() || amount.0[0] >= 256 {
            256
        } else {
            amount.0[0] as u32
        }
    }

    #[inline]
    pub fn shl(self, amount: U256) -> U256 {
        self.shl_bits(U256::shift_amount(amount))
    }

    #[inline]
    pub fn shr(self, amount: U256) -> U256 {
        self.shr_bits(U256::shift_amount(amount))
    }

    #[inline]
    pub fn sar(self, amount: U256) -> U256 {
        self.sar_bits(U256::shift_amount(amount))
    }
}
