use crate::consts::FIELD_P;
use crate::consts::FIELD_P_INV62;
use crate::consts::FIELD_P_SIGNED62;
use crate::kernel;
use crate::limbs::{equal4, from_be_bytes32, is_zero4, less_than4, to_be_bytes32};
use crate::modinv::invert_var;

const FOLD: u64 = 0x1000003d1;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Fe4(pub [u64; 4]);

impl Fe4 {
    pub const ZERO: Fe4 = Fe4([0, 0, 0, 0]);
    pub const ONE: Fe4 = Fe4([1, 0, 0, 0]);

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Option<Fe4> {
        let limbs = from_be_bytes32(bytes);
        if less_than4(&limbs, &FIELD_P) { Some(Fe4(limbs)) } else { None }
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        to_be_bytes32(&self.normalize().0)
    }

    #[inline(always)]
    pub fn normalize(&self) -> Fe4 {
        let (r0, c0) = self.0[0].overflowing_add(FOLD);
        let (r1, c1) = self.0[1].overflowing_add(c0 as u64);
        let (r2, c2) = self.0[2].overflowing_add(c1 as u64);
        let (r3, c3) = self.0[3].overflowing_add(c2 as u64);
        if c3 { Fe4([r0, r1, r2, r3]) } else { *self }
    }

    #[inline(always)]
    pub fn is_zero(&self) -> bool {
        is_zero4(&self.0) || equal4(&self.0, &FIELD_P)
    }

    #[inline(always)]
    pub fn add(&self, other: &Fe4) -> Fe4 {
        Fe4(kernel::add(&self.0, &other.0))
    }

    #[inline(always)]
    pub fn sub(&self, other: &Fe4) -> Fe4 {
        Fe4(kernel::sub(&self.0, &other.0))
    }

    #[inline(always)]
    pub fn twice(&self) -> Fe4 {
        self.add(self)
    }

    #[inline(always)]
    pub fn neg(&self) -> Fe4 {
        Fe4::ZERO.sub(self)
    }

    #[inline(always)]
    pub fn half(&self) -> Fe4 {
        let odd = 0u64.wrapping_sub(self.0[0] & 1);
        let (s0, b0) = self.0[0].overflowing_sub(FOLD & odd);
        let (s1, b1) = self.0[1].overflowing_sub(b0 as u64);
        let (s2, b2) = self.0[2].overflowing_sub(b1 as u64);
        let (s3, b3) = self.0[3].overflowing_sub(b2 as u64);
        let top = odd.wrapping_add(b3 as u64);
        Fe4([(s0 >> 1) | (s1 << 63), (s1 >> 1) | (s2 << 63), (s2 >> 1) | (s3 << 63), (s3 >> 1) | (top << 63)])
    }

    #[inline(always)]
    pub fn mul(&self, other: &Fe4) -> Fe4 {
        Fe4(kernel::mul(&self.0, &other.0))
    }

    #[inline(always)]
    pub fn sqr(&self) -> Fe4 {
        Fe4(kernel::sqr(&self.0))
    }

    pub fn sqr_times(&self, count: u32) -> Fe4 {
        Fe4(kernel::sqr_times(&self.0, count))
    }

    pub fn inv_var(&self) -> Fe4 {
        Fe4(invert_var(&self.normalize().0, &FIELD_P_SIGNED62, FIELD_P_INV62))
    }

    pub fn sqrt(&self) -> Option<Fe4> {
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
        if candidate.sqr().sub(self).is_zero() { Some(candidate) } else { None }
    }
}
