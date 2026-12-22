use crate::U256;

impl U256 {
    #[inline]
    pub fn and(self, other: U256) -> U256 {
        U256([
            self.0[0] & other.0[0],
            self.0[1] & other.0[1],
            self.0[2] & other.0[2],
            self.0[3] & other.0[3],
        ])
    }

    #[inline]
    pub fn or(self, other: U256) -> U256 {
        U256([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
        ])
    }

    #[inline]
    pub fn xor(self, other: U256) -> U256 {
        U256([
            self.0[0] ^ other.0[0],
            self.0[1] ^ other.0[1],
            self.0[2] ^ other.0[2],
            self.0[3] ^ other.0[3],
        ])
    }

    #[inline]
    pub fn not(self) -> U256 {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    #[inline]
    pub fn eq(self, other: U256) -> bool {
        self.0[0] == other.0[0]
            && self.0[1] == other.0[1]
            && self.0[2] == other.0[2]
            && self.0[3] == other.0[3]
    }

    #[inline]
    pub fn eq_u64(self, value: u64) -> bool {
        ((self.0[0] ^ value) | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    #[inline]
    pub fn lt_u64(self, value: u64) -> bool {
        (self.0[1] | self.0[2] | self.0[3]) == 0 && self.0[0] < value
    }

    #[inline]
    pub fn gt_u64(self, value: u64) -> bool {
        (self.0[1] | self.0[2] | self.0[3]) != 0 || self.0[0] > value
    }

    #[inline]
    pub fn iszero(self) -> bool {
        self.is_zero()
    }

    #[inline]
    pub fn lt(self, other: U256) -> bool {
        let mut limb = 4usize;
        while limb > 0 {
            limb -= 1;
            if self.0[limb] != other.0[limb] {
                return self.0[limb] < other.0[limb];
            }
        }
        false
    }

    #[inline]
    pub fn gt(self, other: U256) -> bool {
        other.lt(self)
    }

    #[inline]
    pub fn leading_zeros(self) -> u32 {
        let mut zeros = 0u32;
        let mut limb = 4usize;
        while limb > 0 {
            limb -= 1;
            if self.0[limb] != 0 {
                return zeros + self.0[limb].leading_zeros();
            }
            zeros += 64;
        }
        zeros
    }

    #[inline]
    pub fn bit_len(self) -> u32 {
        256 - self.leading_zeros()
    }

    #[inline]
    pub fn clz(self) -> U256 {
        U256::from_u64(self.leading_zeros() as u64)
    }

    #[inline]
    pub fn bit(self, index: u32) -> bool {
        if index >= 256 {
            return false;
        }
        let limb = (index / 64) as usize;
        ((self.0[limb] >> (index % 64)) & 1) == 1
    }

    #[inline]
    pub fn byte(self, index: U256) -> U256 {
        if !index.fits_u64() || index.0[0] >= 32 {
            return U256::ZERO;
        }
        let from_low = 31 - (index.0[0] as usize);
        let shift = ((from_low % 8) * 8) as u32;
        U256::from_u64((self.0[from_low / 8] >> shift) & 0xff)
    }
}
