use crate::consts::GLV_G1;
use crate::consts::GLV_G2;
use crate::consts::GLV_M1;
use crate::consts::GLV_M2;
use crate::consts::MINUS_LAMBDA;
use crate::consts::ORDER_COMPLEMENT;
use crate::consts::ORDER_HALF;
use crate::consts::ORDER_N;
use crate::consts::ORDER_N_INV62;
use crate::consts::ORDER_N_MINUS_2;
use crate::consts::ORDER_N_SIGNED62;
use crate::limbs::adc;
use crate::limbs::add4;
use crate::limbs::equal4;
use crate::limbs::from_be_bytes32;
use crate::limbs::is_zero4;
use crate::limbs::less_than4;
use crate::limbs::mac;
use crate::limbs::mask_from_bit;
use crate::limbs::mul_wide;
use crate::limbs::select4;
use crate::limbs::sub4;
use crate::limbs::to_be_bytes32;
use crate::modinv::invert_var;

#[derive(Clone, Copy)]
pub struct Scalar(pub [u64; 4]);

#[inline(always)]
fn reduce_wide(wide: &[u64; 8]) -> [u64; 4] {
    let c0 = ORDER_COMPLEMENT[0];
    let c1 = ORDER_COMPLEMENT[1];
    let (m0, carry) = mac(wide[0], wide[4], c0, 0);
    let (m1, carry) = mac(wide[1], wide[5], c0, carry);
    let (m2, carry) = mac(wide[2], wide[6], c0, carry);
    let (m3, m4) = mac(wide[3], wide[7], c0, carry);
    let (m1, carry) = mac(m1, wide[4], c1, 0);
    let (m2, carry) = mac(m2, wide[5], c1, carry);
    let (m3, carry) = mac(m3, wide[6], c1, carry);
    let (m4, m5) = mac(m4, wide[7], c1, carry);
    let (m2, carry) = adc(m2, wide[4], 0);
    let (m3, carry) = adc(m3, wide[5], carry);
    let (m4, carry) = adc(m4, wide[6], carry);
    let (m5, m6) = adc(m5, wide[7], carry);
    let (p0, carry) = mac(m0, m4, c0, 0);
    let (p1, carry) = mac(m1, m5, c0, carry);
    let (p2, carry) = mac(m2, m6, c0, carry);
    let (p3, p4) = adc(m3, 0, carry);
    let (p1, carry) = mac(p1, m4, c1, 0);
    let (p2, carry) = mac(p2, m5, c1, carry);
    let (p3, carry) = mac(p3, m6, c1, carry);
    let p4 = p4.wrapping_add(carry);
    let (p2, carry) = adc(p2, m4, 0);
    let (p3, carry) = adc(p3, m5, carry);
    let p4 = p4.wrapping_add(m6).wrapping_add(carry);
    let (r0, carry) = mac(p0, p4, c0, 0);
    let (r1, carry) = mac(p1, p4, c1, carry);
    let (r2, carry) = adc(p2, p4, carry);
    let (r3, top) = adc(p3, 0, carry);
    let limbs = [r0, r1, r2, r3];
    let (reduced, borrow) = sub4(&limbs, &ORDER_N);
    select4(mask_from_bit(top | (1 - borrow)), &reduced, &limbs)
}

impl Scalar {
    #[cfg(test)]
    pub fn zero() -> Scalar {
        Scalar([0, 0, 0, 0])
    }

    #[cfg(test)]
    pub fn from_be_bytes_checked(bytes: &[u8; 32]) -> Option<Scalar> {
        let limbs = from_be_bytes32(bytes);
        if less_than4(&limbs, &ORDER_N) {
            Some(Scalar(limbs))
        } else {
            None
        }
    }

    pub fn from_be_bytes_nonzero(bytes: &[u8; 32]) -> Option<Scalar> {
        let limbs = from_be_bytes32(bytes);
        if less_than4(&limbs, &ORDER_N) && !is_zero4(&limbs) {
            Some(Scalar(limbs))
        } else {
            None
        }
    }

    pub fn from_be_bytes_reduced(bytes: &[u8; 32]) -> Scalar {
        let limbs = from_be_bytes32(bytes);
        let (reduced, borrow) = sub4(&limbs, &ORDER_N);
        Scalar(select4(mask_from_bit(1 - borrow), &reduced, &limbs))
    }

    pub fn from_wide(wide: &[u64; 8]) -> Scalar {
        Scalar(reduce_wide(wide))
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        to_be_bytes32(&self.0)
    }

    pub fn is_zero(&self) -> bool {
        is_zero4(&self.0)
    }

    pub fn is_high(&self) -> bool {
        less_than4(&ORDER_HALF, &self.0)
    }

    pub fn equals(&self, other: &Scalar) -> bool {
        equal4(&self.0, &other.0)
    }

    pub fn add(&self, other: &Scalar) -> Scalar {
        let (sum, carry) = add4(&self.0, &other.0);
        let (reduced, borrow) = sub4(&sum, &ORDER_N);
        Scalar(select4(mask_from_bit(carry | (1 - borrow)), &reduced, &sum))
    }

    pub fn neg(&self) -> Scalar {
        let (difference, _) = sub4(&ORDER_N, &self.0);
        let nonzero = (self.0[0] | self.0[1] | self.0[2] | self.0[3]) != 0;
        Scalar(select4(mask_from_bit(nonzero as u64), &difference, &self.0))
    }

    pub fn mul(&self, other: &Scalar) -> Scalar {
        Scalar::from_wide(&mul_wide(&self.0, &other.0))
    }

    pub fn inv(&self) -> Scalar {
        let mut result = Scalar([1, 0, 0, 0]);
        let mut bit = 256usize;
        while bit > 0 {
            bit -= 1;
            result = result.mul(&result);
            if ((ORDER_N_MINUS_2[bit >> 6] >> (bit & 63)) & 1) == 1 {
                result = result.mul(self);
            }
        }
        result
    }

    pub fn inv_var(&self) -> Scalar {
        Scalar(invert_var(&self.0, &ORDER_N_SIGNED62, ORDER_N_INV62))
    }

    fn mul_shift_384_rounded(&self, factor: &[u64; 4]) -> Scalar {
        let wide = mul_wide(&self.0, factor);
        let (l0, carry) = adc(wide[6], wide[5] >> 63, 0);
        let (l1, carry) = adc(wide[7], 0, carry);
        Scalar([l0, l1, carry, 0])
    }

    pub fn split_lambda(&self) -> (Scalar, Scalar) {
        let c1 = self.mul_shift_384_rounded(&GLV_G1).mul(&Scalar(GLV_M1));
        let c2 = self.mul_shift_384_rounded(&GLV_G2).mul(&Scalar(GLV_M2));
        let second = c1.add(&c2);
        let first = second.mul(&Scalar(MINUS_LAMBDA)).add(self);
        (first, second)
    }
}
