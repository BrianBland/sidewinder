use crate::consts::FIELD_COMPLEMENT;
use crate::consts::FIELD_P;
use crate::consts::FIELD_P_INV62;
use crate::consts::FIELD_P_MINUS_2;
use crate::consts::FIELD_P_SIGNED62;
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
pub struct Fe(pub [u64; 4]);

#[inline(always)]
fn reduce_wide(wide: &[u64; 8]) -> Fe {
    let (l0, carry) = mac(wide[0], wide[4], FIELD_COMPLEMENT, 0);
    let (l1, carry) = mac(wide[1], wide[5], FIELD_COMPLEMENT, carry);
    let (l2, carry) = mac(wide[2], wide[6], FIELD_COMPLEMENT, carry);
    let (l3, top) = mac(wide[3], wide[7], FIELD_COMPLEMENT, carry);
    let (l0, carry) = mac(l0, top, FIELD_COMPLEMENT, 0);
    let (l1, carry) = adc(l1, 0, carry);
    let (l2, carry) = adc(l2, 0, carry);
    let (l3, wrapped) = adc(l3, 0, carry);
    let (l0, carry) = adc(l0, FIELD_COMPLEMENT & mask_from_bit(wrapped), 0);
    let (l1, carry) = adc(l1, 0, carry);
    let (l2, carry) = adc(l2, 0, carry);
    let (l3, _) = adc(l3, 0, carry);
    let limbs = [l0, l1, l2, l3];
    let (reduced, borrow) = sub4(&limbs, &FIELD_P);
    Fe(select4(mask_from_bit(1 - borrow), &reduced, &limbs))
}

impl Fe {
    pub fn zero() -> Fe {
        Fe([0, 0, 0, 0])
    }

    pub fn one() -> Fe {
        Fe([1, 0, 0, 0])
    }

    pub fn from_word(word: u64) -> Fe {
        Fe([word, 0, 0, 0])
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Option<Fe> {
        let limbs = from_be_bytes32(bytes);
        if less_than4(&limbs, &FIELD_P) {
            Some(Fe(limbs))
        } else {
            None
        }
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        to_be_bytes32(&self.0)
    }

    pub fn is_zero(&self) -> bool {
        is_zero4(&self.0)
    }

    pub fn is_odd(&self) -> bool {
        (self.0[0] & 1) == 1
    }

    pub fn equals(&self, other: &Fe) -> bool {
        equal4(&self.0, &other.0)
    }

    pub fn add(&self, other: &Fe) -> Fe {
        let (sum, carry) = add4(&self.0, &other.0);
        let (reduced, borrow) = sub4(&sum, &FIELD_P);
        Fe(select4(mask_from_bit(carry | (1 - borrow)), &reduced, &sum))
    }

    pub fn sub(&self, other: &Fe) -> Fe {
        let (difference, borrow) = sub4(&self.0, &other.0);
        let (wrapped, _) = add4(&difference, &FIELD_P);
        Fe(select4(mask_from_bit(borrow), &wrapped, &difference))
    }

    pub fn neg(&self) -> Fe {
        Fe::zero().sub(self)
    }

    pub fn double(&self) -> Fe {
        self.add(self)
    }

    pub fn mul(&self, other: &Fe) -> Fe {
        reduce_wide(&mul_wide(&self.0, &other.0))
    }

    pub fn sqr(&self) -> Fe {
        reduce_wide(&mul_wide(&self.0, &self.0))
    }

    pub fn mul_word(&self, word: u64) -> Fe {
        let mut wide = [0u64; 8];
        let mut carry = 0u64;
        let mut i = 0;
        while i < 4 {
            let total = (self.0[i] as u128) * (word as u128) + (carry as u128);
            wide[i] = total as u64;
            carry = (total >> 64) as u64;
            i += 1;
        }
        wide[4] = carry;
        reduce_wide(&wide)
    }

    pub fn select(mask: u64, chosen: &Fe, otherwise: &Fe) -> Fe {
        Fe(select4(mask, &chosen.0, &otherwise.0))
    }

    fn sqr_times(&self, count: u32) -> Fe {
        let mut value = *self;
        let mut i = 0;
        while i < count {
            value = value.sqr();
            i += 1;
        }
        value
    }

    pub fn inv(&self) -> Fe {
        let mut result = Fe::one();
        let mut bit = 256usize;
        while bit > 0 {
            bit -= 1;
            result = result.sqr();
            if ((FIELD_P_MINUS_2[bit >> 6] >> (bit & 63)) & 1) == 1 {
                result = result.mul(self);
            }
        }
        result
    }

    pub fn inv_var(&self) -> Fe {
        Fe(invert_var(&self.0, &FIELD_P_SIGNED62, FIELD_P_INV62))
    }

    pub fn sqrt(&self) -> Option<Fe> {
        let x2 = self.sqr().mul(self);
        let x3 = x2.sqr().mul(self);
        let x6 = x3.sqr_times(3).mul(&x3);
        let x9 = x6.sqr_times(3).mul(&x3);
        let x11 = x9.sqr_times(2).mul(&x2);
        let x22 = x11.sqr_times(11).mul(&x11);
        let x44 = x22.sqr_times(22).mul(&x22);
        let x88 = x44.sqr_times(44).mul(&x44);
        let x176 = x88.sqr_times(88).mul(&x88);
        let x220 = x176.sqr_times(44).mul(&x44);
        let x223 = x220.sqr_times(3).mul(&x3);
        let tail = x223.sqr_times(23).mul(&x22);
        let candidate = tail.sqr_times(6).mul(&x2).sqr_times(2);
        if candidate.sqr().equals(self) {
            Some(candidate)
        } else {
            None
        }
    }
}
