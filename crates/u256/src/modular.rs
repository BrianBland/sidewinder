use crate::div::div_rem_limbs;
use crate::div::rem_by_limb;
use crate::div::significant_limbs_4;
use crate::div::significant_limbs_8;
use crate::U256;
use crate::U512;

impl U512 {
    pub fn rem_u256(self, modulus: U256) -> U256 {
        let modulus_len = significant_limbs_4(&modulus.0);
        if modulus_len == 0 {
            return U256::ZERO;
        }
        if self.fits_u256() {
            return self.low_u256().rem(modulus);
        }
        let numerator_len = significant_limbs_8(&self.0);
        let (_, remainder) = div_rem_limbs(&self.0, numerator_len, &modulus.0, modulus_len);
        U256(remainder)
    }
}

impl U256 {
    pub fn addmod(self, other: U256, modulus: U256) -> U256 {
        if modulus.is_zero() {
            return U256::ZERO;
        }
        if modulus.fits_u64() {
            let divisor = modulus.0[0];
            let left = rem_by_limb(&self.0, divisor) as u128;
            let right = rem_by_limb(&other.0, divisor) as u128;
            return U256::from_u64(((left + right) % (divisor as u128)) as u64);
        }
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
        if modulus.is_zero() {
            return U256::ZERO;
        }
        if modulus.fits_u64() {
            let divisor = modulus.0[0];
            let left = rem_by_limb(&self.0, divisor) as u128;
            let right = rem_by_limb(&other.0, divisor) as u128;
            return U256::from_u64(((left * right) % (divisor as u128)) as u64);
        }
        self.mul_full(other).rem_u256(modulus)
    }
}
