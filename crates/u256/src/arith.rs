use crate::U256;
use crate::U512;

impl U256 {
    #[inline]
    pub fn overflowing_add(self, other: U256) -> (U256, bool) {
        let (limb0, carry0) = self.0[0].carrying_add(other.0[0], false);
        let (limb1, carry1) = self.0[1].carrying_add(other.0[1], carry0);
        let (limb2, carry2) = self.0[2].carrying_add(other.0[2], carry1);
        let (limb3, carry3) = self.0[3].carrying_add(other.0[3], carry2);
        (U256([limb0, limb1, limb2, limb3]), carry3)
    }

    #[inline]
    pub fn overflowing_sub(self, other: U256) -> (U256, bool) {
        let (limb0, borrow0) = self.0[0].borrowing_sub(other.0[0], false);
        let (limb1, borrow1) = self.0[1].borrowing_sub(other.0[1], borrow0);
        let (limb2, borrow2) = self.0[2].borrowing_sub(other.0[2], borrow1);
        let (limb3, borrow3) = self.0[3].borrowing_sub(other.0[3], borrow2);
        (U256([limb0, limb1, limb2, limb3]), borrow3)
    }

    #[inline]
    pub fn add(self, other: U256) -> U256 {
        let (sum, _) = self.overflowing_add(other);
        sum
    }

    #[inline]
    pub fn add_u64(self, value: u64) -> U256 {
        let (limb0, carry0) = self.0[0].carrying_add(value, false);
        let (limb1, carry1) = self.0[1].carrying_add(0, carry0);
        let (limb2, carry2) = self.0[2].carrying_add(0, carry1);
        let (limb3, _) = self.0[3].carrying_add(0, carry2);
        U256([limb0, limb1, limb2, limb3])
    }

    #[inline]
    pub fn sub(self, other: U256) -> U256 {
        let (difference, _) = self.overflowing_sub(other);
        difference
    }

    #[inline]
    pub fn sub_u64(self, value: u64) -> U256 {
        let (limb0, borrow0) = self.0[0].borrowing_sub(value, false);
        let (limb1, borrow1) = self.0[1].borrowing_sub(0, borrow0);
        let (limb2, borrow2) = self.0[2].borrowing_sub(0, borrow1);
        let (limb3, _) = self.0[3].borrowing_sub(0, borrow2);
        U256([limb0, limb1, limb2, limb3])
    }

    #[inline]
    pub fn rsub_u64(self, value: u64) -> U256 {
        let (limb0, borrow0) = value.borrowing_sub(self.0[0], false);
        let (limb1, borrow1) = 0u64.borrowing_sub(self.0[1], borrow0);
        let (limb2, borrow2) = 0u64.borrowing_sub(self.0[2], borrow1);
        let (limb3, _) = 0u64.borrowing_sub(self.0[3], borrow2);
        U256([limb0, limb1, limb2, limb3])
    }

    #[inline]
    pub fn neg(self) -> U256 {
        U256::ZERO.sub(self)
    }

    #[inline]
    pub fn mul(self, other: U256) -> U256 {
        let mut product = [0u64; 4];
        let mut i = 0usize;
        while i < 4 {
            let mut carry = 0u64;
            let mut j = 0usize;
            while i + j < 4 {
                let (low, high) = self.0[i].carrying_mul_add(other.0[j], product[i + j], carry);
                product[i + j] = low;
                carry = high;
                j += 1;
            }
            i += 1;
        }
        U256(product)
    }

    #[inline]
    pub fn mul_u64(self, factor: u64) -> (U256, u64) {
        let (limb0, carry0) = self.0[0].carrying_mul(factor, 0);
        let (limb1, carry1) = self.0[1].carrying_mul(factor, carry0);
        let (limb2, carry2) = self.0[2].carrying_mul(factor, carry1);
        let (limb3, carry3) = self.0[3].carrying_mul(factor, carry2);
        (U256([limb0, limb1, limb2, limb3]), carry3)
    }

    #[inline]
    pub fn mul_full(self, other: U256) -> U512 {
        let mut product = [0u64; 8];
        let mut i = 0usize;
        while i < 4 {
            let mut carry = 0u64;
            let mut j = 0usize;
            while j < 4 {
                let (low, high) = self.0[i].carrying_mul_add(other.0[j], product[i + j], carry);
                product[i + j] = low;
                carry = high;
                j += 1;
            }
            product[i + 4] = carry;
            i += 1;
        }
        U512(product)
    }

    pub fn exp(self, exponent: U256) -> U256 {
        let bits = exponent.bit_len();
        let mut result = U256::ONE;
        let mut power = self;
        let mut index = 0u32;
        while index < bits {
            if exponent.bit(index) {
                result = result.mul(power);
            }
            index += 1;
            if index < bits {
                power = power.mul(power);
            }
        }
        result
    }
}
