use crate::U256;
use crate::U512;

impl U256 {
    #[inline]
    pub fn from_u64(value: u64) -> U256 {
        U256([value, 0, 0, 0])
    }

    #[inline]
    pub fn from_u128(value: u128) -> U256 {
        U256([value as u64, (value >> 64) as u64, 0, 0])
    }

    #[inline]
    pub fn from_bool(value: bool) -> U256 {
        if value {
            U256::ONE
        } else {
            U256::ZERO
        }
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> U256 {
        let mut limbs = [0u64; 4];
        let mut limb = 0usize;
        while limb < 4 {
            let start = (3 - limb) * 8;
            let mut word = 0u64;
            let mut offset = 0usize;
            while offset < 8 {
                word = (word << 8) | (bytes[start + offset] as u64);
                offset += 1;
            }
            limbs[limb] = word;
            limb += 1;
        }
        U256(limbs)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        let mut limb = 0usize;
        while limb < 4 {
            let start = (3 - limb) * 8;
            let mut word = self.0[limb];
            let mut offset = 8usize;
            while offset > 0 {
                offset -= 1;
                bytes[start + offset] = word as u8;
                word >>= 8;
            }
            limb += 1;
        }
        bytes
    }

    pub fn from_be_slice(bytes: &[u8]) -> U256 {
        let length = bytes.len();
        let used = if length > 32 { 32 } else { length };
        let mut limbs = [0u64; 4];
        let mut index = 0usize;
        while index < used {
            let value = bytes[length - 1 - index] as u64;
            let shift = ((index % 8) * 8) as u32;
            limbs[index / 8] |= value << shift;
            index += 1;
        }
        U256(limbs)
    }

    pub fn try_from_be_slice(bytes: &[u8]) -> Option<U256> {
        if bytes.len() > 32 {
            None
        } else {
            Some(U256::from_be_slice(bytes))
        }
    }

    #[inline]
    pub fn low_u64(self) -> u64 {
        self.0[0]
    }

    #[inline]
    pub fn low_u128(self) -> u128 {
        ((self.0[1] as u128) << 64) | (self.0[0] as u128)
    }

    #[inline]
    pub fn fits_u64(self) -> bool {
        (self.0[1] | self.0[2] | self.0[3]) == 0
    }

    #[inline]
    pub fn fits_u128(self) -> bool {
        (self.0[2] | self.0[3]) == 0
    }

    #[inline]
    pub fn fits_usize(self) -> bool {
        self.fits_u64()
    }

    #[inline]
    pub fn as_u64_saturating(self) -> u64 {
        if self.fits_u64() {
            self.0[0]
        } else {
            0xffff_ffff_ffff_ffff
        }
    }

    #[inline]
    pub fn as_usize_saturating(self) -> usize {
        self.as_u64_saturating() as usize
    }

    #[inline]
    pub fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }
}

impl U512 {
    #[inline]
    pub fn from_u256(value: U256) -> U512 {
        U512([value.0[0], value.0[1], value.0[2], value.0[3], 0, 0, 0, 0])
    }

    #[inline]
    pub fn low_u256(self) -> U256 {
        U256([self.0[0], self.0[1], self.0[2], self.0[3]])
    }

    #[inline]
    pub fn high_u256(self) -> U256 {
        U256([self.0[4], self.0[5], self.0[6], self.0[7]])
    }

    #[inline]
    pub fn fits_u256(self) -> bool {
        (self.0[4] | self.0[5] | self.0[6] | self.0[7]) == 0
    }

    #[inline]
    pub fn is_zero(self) -> bool {
        self.fits_u256() && self.low_u256().is_zero()
    }
}
