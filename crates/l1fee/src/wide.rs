#[derive(Clone, Copy)]
pub struct Wide(pub [u64; 4]);

pub const WIDE_ZERO: Wide = Wide([0, 0, 0, 0]);
pub const WIDE_MAX: Wide = Wide([
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
]);

impl Wide {
    pub fn from_u64(value: u64) -> Wide {
        Wide([value, 0, 0, 0])
    }

    pub fn from_u128(value: u128) -> Wide {
        Wide([value as u64, (value >> 64) as u64, 0, 0])
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Wide {
        let mut limbs = [0u64; 4];
        let mut limb = 0;
        while limb < 4 {
            let start = 24 - limb * 8;
            let mut value = 0u64;
            let mut index = 0;
            while index < 8 {
                value = (value << 8) | (bytes[start + index] as u64);
                index += 1;
            }
            limbs[limb] = value;
            limb += 1;
        }
        Wide(limbs)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        let mut limb = 0;
        while limb < 4 {
            let start = 24 - limb * 8;
            let value = self.0[limb];
            let mut index = 0;
            while index < 8 {
                bytes[start + index] = (value >> (56 - 8 * index)) as u8;
                index += 1;
            }
            limb += 1;
        }
        bytes
    }

    pub fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    pub fn to_u128_saturating(self) -> u128 {
        if (self.0[2] | self.0[3]) != 0 {
            return 0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff;
        }
        ((self.0[1] as u128) << 64) | (self.0[0] as u128)
    }

    pub fn saturating_add(self, other: Wide) -> Wide {
        let mut limbs = [0u64; 4];
        let mut carry = 0u128;
        let mut index = 0;
        while index < 4 {
            let sum = (self.0[index] as u128) + (other.0[index] as u128) + carry;
            limbs[index] = sum as u64;
            carry = sum >> 64;
            index += 1;
        }
        if carry != 0 {
            return WIDE_MAX;
        }
        Wide(limbs)
    }


    pub fn saturating_mul(self, other: Wide) -> Wide {
        let mut product = [0u64; 8];
        let mut outer = 0;
        while outer < 4 {
            let mut carry = 0u128;
            let mut inner = 0;
            while inner < 4 {
                let term = (self.0[outer] as u128) * (other.0[inner] as u128)
                    + (product[outer + inner] as u128)
                    + carry;
                product[outer + inner] = term as u64;
                carry = term >> 64;
                inner += 1;
            }
            product[outer + 4] = carry as u64;
            outer += 1;
        }
        if (product[4] | product[5] | product[6] | product[7]) != 0 {
            return WIDE_MAX;
        }
        Wide([product[0], product[1], product[2], product[3]])
    }

    pub fn div_u64(self, divisor: u64) -> Wide {
        if divisor == 0 {
            return WIDE_ZERO;
        }
        let mut limbs = [0u64; 4];
        let mut remainder = 0u128;
        let mut step = 0;
        while step < 4 {
            let index = 3 - step;
            let current = (remainder << 64) | (self.0[index] as u128);
            limbs[index] = (current / (divisor as u128)) as u64;
            remainder = current % (divisor as u128);
            step += 1;
        }
        Wide(limbs)
    }
}
