use crate::U256;
use crate::U512;

pub fn short_be(bytes: &[u8]) -> u64 {
    let count = bytes.len() as u32;
    match (bytes.first_chunk::<8>(), bytes.first_chunk::<4>(), bytes.last_chunk::<4>()) {
        (Some(all), _, _) => return u64::from_be_bytes(*all),
        (None, Some(first), Some(last)) => return (u32::from_be_bytes(*first) as u64) << (8 * (count - 4)) | u32::from_be_bytes(*last) as u64,
        _ => {}
    }
    match (bytes.first_chunk::<2>(), bytes.last_chunk::<2>()) {
        (Some(first), Some(last)) => (u16::from_be_bytes(*first) as u64) << (8 * (count - 2)) | u16::from_be_bytes(*last) as u64,
        _ => bytes.first().map_or(0, |byte| *byte as u64),
    }
}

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

    #[inline]
    pub fn from_be_bytes(bytes: &[u8; 32]) -> U256 {
        U256([
            u64::from_be_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
            ]),
            u64::from_be_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
            ]),
            u64::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]]),
            u64::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]),
        ])
    }

    #[inline]
    pub fn to_be_bytes(self) -> [u8; 32] {
        let a = self.0[3].to_be_bytes();
        let b = self.0[2].to_be_bytes();
        let c = self.0[1].to_be_bytes();
        let d = self.0[0].to_be_bytes();
        [
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], c[0], c[1],
            c[2], c[3], c[4], c[5], c[6], c[7], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
        ]
    }

    #[inline]
    pub fn from_be_window(window: &[u8; 32], count: usize) -> U256 {
        let full = U256::from_be_bytes(window);
        if count >= 32 {
            full
        } else {
            full.shr_bits(((32 - count) * 8) as u32)
        }
    }

    pub fn from_be_slice(bytes: &[u8]) -> U256 {
        if let Some(whole) = bytes.as_array::<32>() {
            return U256::from_be_bytes(whole);
        }
        let mut limbs = [0u64; 4];
        let mut rest = bytes;
        for limb in limbs.iter_mut() {
            match rest.split_last_chunk::<8>() {
                Some((front, last)) => {
                    *limb = u64::from_be_bytes(*last);
                    rest = front;
                }
                None => {
                    *limb = short_be(rest);
                    break;
                }
            }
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
