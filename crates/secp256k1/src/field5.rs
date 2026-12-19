use crate::consts::FIELD_P_INV62;
use crate::consts::FIELD_P_SIGNED62;
use crate::modinv::invert_var;

const LIMB_MASK: u64 = 0xfffffffffffff;
const TOP_MASK: u64 = 0xffffffffffff;
const FOLD: u64 = 0x1000003d10;
const FOLD_HIGH: u64 = 0x1000003d10000;
const FOLD_LOW: u64 = 0x1000003d1;
const P0: u64 = 0xffffefffffc2f;

#[derive(Clone, Copy)]
pub struct Fe5(pub [u64; 5]);

#[inline(always)]
fn wide(left: u64, right: u64) -> u128 {
    (left as u128) * (right as u128)
}

#[inline(always)]
fn mul_limbs(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    let a0 = a[0];
    let a1 = a[1];
    let a2 = a[2];
    let a3 = a[3];
    let a4 = a[4];
    let b0 = b[0];
    let b1 = b[1];
    let b2 = b[2];
    let b3 = b[3];
    let b4 = b[4];
    let mut d = wide(a0, b3).wrapping_add(wide(a1, b2)).wrapping_add(wide(a2, b1)).wrapping_add(wide(a3, b0));
    let mut c = wide(a4, b4);
    d = d.wrapping_add(wide(FOLD, c as u64));
    c >>= 64;
    let t3 = (d as u64) & LIMB_MASK;
    d >>= 52;
    d = d
        .wrapping_add(wide(a0, b4))
        .wrapping_add(wide(a1, b3))
        .wrapping_add(wide(a2, b2))
        .wrapping_add(wide(a3, b1))
        .wrapping_add(wide(a4, b0));
    d = d.wrapping_add(wide(FOLD_HIGH, c as u64));
    let t4_full = (d as u64) & LIMB_MASK;
    d >>= 52;
    let tx = t4_full >> 48;
    let t4 = t4_full & TOP_MASK;
    c = wide(a0, b0);
    d = d.wrapping_add(wide(a1, b4)).wrapping_add(wide(a2, b3)).wrapping_add(wide(a3, b2)).wrapping_add(wide(a4, b1));
    let u0 = (((d as u64) & LIMB_MASK) << 4) | tx;
    d >>= 52;
    c = c.wrapping_add(wide(u0, FOLD_LOW));
    let r0 = (c as u64) & LIMB_MASK;
    c >>= 52;
    c = c.wrapping_add(wide(a0, b1)).wrapping_add(wide(a1, b0));
    d = d.wrapping_add(wide(a2, b4)).wrapping_add(wide(a3, b3)).wrapping_add(wide(a4, b2));
    c = c.wrapping_add(wide((d as u64) & LIMB_MASK, FOLD));
    d >>= 52;
    let r1 = (c as u64) & LIMB_MASK;
    c >>= 52;
    c = c.wrapping_add(wide(a0, b2)).wrapping_add(wide(a1, b1)).wrapping_add(wide(a2, b0));
    d = d.wrapping_add(wide(a3, b4)).wrapping_add(wide(a4, b3));
    c = c.wrapping_add(wide(FOLD, d as u64));
    d >>= 64;
    let r2 = (c as u64) & LIMB_MASK;
    c >>= 52;
    c = c.wrapping_add(wide(FOLD_HIGH, d as u64)).wrapping_add(t3 as u128);
    let r3 = (c as u64) & LIMB_MASK;
    c >>= 52;
    let r4 = (c as u64).wrapping_add(t4);
    [r0, r1, r2, r3, r4]
}

#[inline(always)]
fn sqr_limbs(a: &[u64; 5]) -> [u64; 5] {
    let a0 = a[0];
    let a1 = a[1];
    let a2 = a[2];
    let a3 = a[3];
    let a4 = a[4];
    let a0_twice = a0 << 1;
    let a1_twice = a1 << 1;
    let a2_twice = a2 << 1;
    let a4_twice = a4 << 1;
    let mut d = wide(a0_twice, a3).wrapping_add(wide(a1_twice, a2));
    let mut c = wide(a4, a4);
    d = d.wrapping_add(wide(FOLD, c as u64));
    c >>= 64;
    let t3 = (d as u64) & LIMB_MASK;
    d >>= 52;
    d = d.wrapping_add(wide(a0, a4_twice)).wrapping_add(wide(a1_twice, a3)).wrapping_add(wide(a2, a2));
    d = d.wrapping_add(wide(FOLD_HIGH, c as u64));
    let t4_full = (d as u64) & LIMB_MASK;
    d >>= 52;
    let tx = t4_full >> 48;
    let t4 = t4_full & TOP_MASK;
    c = wide(a0, a0);
    d = d.wrapping_add(wide(a1, a4_twice)).wrapping_add(wide(a2_twice, a3));
    let u0 = (((d as u64) & LIMB_MASK) << 4) | tx;
    d >>= 52;
    c = c.wrapping_add(wide(u0, FOLD_LOW));
    let r0 = (c as u64) & LIMB_MASK;
    c >>= 52;
    c = c.wrapping_add(wide(a0_twice, a1));
    d = d.wrapping_add(wide(a2, a4_twice)).wrapping_add(wide(a3, a3));
    c = c.wrapping_add(wide((d as u64) & LIMB_MASK, FOLD));
    d >>= 52;
    let r1 = (c as u64) & LIMB_MASK;
    c >>= 52;
    c = c.wrapping_add(wide(a0_twice, a2)).wrapping_add(wide(a1, a1));
    d = d.wrapping_add(wide(a3, a4_twice));
    c = c.wrapping_add(wide(FOLD, d as u64));
    d >>= 64;
    let r2 = (c as u64) & LIMB_MASK;
    c >>= 52;
    c = c.wrapping_add(wide(FOLD_HIGH, d as u64)).wrapping_add(t3 as u128);
    let r3 = (c as u64) & LIMB_MASK;
    c >>= 52;
    let r4 = (c as u64).wrapping_add(t4);
    [r0, r1, r2, r3, r4]
}

impl Fe5 {
    pub fn zero() -> Fe5 {
        Fe5([0, 0, 0, 0, 0])
    }

    pub fn one() -> Fe5 {
        Fe5([1, 0, 0, 0, 0])
    }

    pub fn from_word(word: u64) -> Fe5 {
        Fe5([word & LIMB_MASK, word >> 52, 0, 0, 0])
    }

    #[inline(always)]
    pub fn from_limbs4(limbs: &[u64; 4]) -> Fe5 {
        Fe5([
            limbs[0] & LIMB_MASK,
            ((limbs[0] >> 52) | (limbs[1] << 12)) & LIMB_MASK,
            ((limbs[1] >> 40) | (limbs[2] << 24)) & LIMB_MASK,
            ((limbs[2] >> 28) | (limbs[3] << 36)) & LIMB_MASK,
            limbs[3] >> 16,
        ])
    }

    pub fn to_limbs4(&self) -> [u64; 4] {
        let n = self.normalize().0;
        [n[0] | (n[1] << 52), (n[1] >> 12) | (n[2] << 40), (n[2] >> 24) | (n[3] << 28), (n[3] >> 36) | (n[4] << 16)]
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Option<Fe5> {
        let limbs = crate::limbs::from_be_bytes32(bytes);
        if crate::limbs::less_than4(&limbs, &crate::consts::FIELD_P) {
            Some(Fe5::from_limbs4(&limbs))
        } else {
            None
        }
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        crate::limbs::to_be_bytes32(&self.to_limbs4())
    }

    pub fn normalize(&self) -> Fe5 {
        let mut t0 = self.0[0];
        let mut t1 = self.0[1];
        let mut t2 = self.0[2];
        let mut t3 = self.0[3];
        let mut t4 = self.0[4];
        let mut x = t4 >> 48;
        t4 &= TOP_MASK;
        t0 = t0.wrapping_add(x.wrapping_mul(FOLD_LOW));
        t1 = t1.wrapping_add(t0 >> 52);
        t0 &= LIMB_MASK;
        t2 = t2.wrapping_add(t1 >> 52);
        t1 &= LIMB_MASK;
        let mut m = t1;
        t3 = t3.wrapping_add(t2 >> 52);
        t2 &= LIMB_MASK;
        m &= t2;
        t4 = t4.wrapping_add(t3 >> 52);
        t3 &= LIMB_MASK;
        m &= t3;
        let at_least_p = (t4 == TOP_MASK) && (m == LIMB_MASK) && (t0 >= P0);
        x = (t4 >> 48) | (at_least_p as u64);
        t0 = t0.wrapping_add(x.wrapping_mul(FOLD_LOW));
        t1 = t1.wrapping_add(t0 >> 52);
        t0 &= LIMB_MASK;
        t2 = t2.wrapping_add(t1 >> 52);
        t1 &= LIMB_MASK;
        t3 = t3.wrapping_add(t2 >> 52);
        t2 &= LIMB_MASK;
        t4 = t4.wrapping_add(t3 >> 52);
        t3 &= LIMB_MASK;
        t4 &= TOP_MASK;
        Fe5([t0, t1, t2, t3, t4])
    }

    pub fn normalize_weak(&self) -> Fe5 {
        let mut t0 = self.0[0];
        let mut t1 = self.0[1];
        let mut t2 = self.0[2];
        let mut t3 = self.0[3];
        let mut t4 = self.0[4];
        let x = t4 >> 48;
        t4 &= TOP_MASK;
        t0 = t0.wrapping_add(x.wrapping_mul(FOLD_LOW));
        t1 = t1.wrapping_add(t0 >> 52);
        t0 &= LIMB_MASK;
        t2 = t2.wrapping_add(t1 >> 52);
        t1 &= LIMB_MASK;
        t3 = t3.wrapping_add(t2 >> 52);
        t2 &= LIMB_MASK;
        t4 = t4.wrapping_add(t3 >> 52);
        t3 &= LIMB_MASK;
        Fe5([t0, t1, t2, t3, t4])
    }

    pub fn normalizes_to_zero(&self) -> bool {
        let mut t0 = self.0[0];
        let mut t1 = self.0[1];
        let mut t2 = self.0[2];
        let mut t3 = self.0[3];
        let mut t4 = self.0[4];
        let x = t4 >> 48;
        t4 &= TOP_MASK;
        t0 = t0.wrapping_add(x.wrapping_mul(FOLD_LOW));
        t1 = t1.wrapping_add(t0 >> 52);
        t0 &= LIMB_MASK;
        let mut z0 = t0;
        let mut z1 = t0 ^ 0x1000003d0;
        t2 = t2.wrapping_add(t1 >> 52);
        t1 &= LIMB_MASK;
        z0 |= t1;
        z1 &= t1;
        t3 = t3.wrapping_add(t2 >> 52);
        t2 &= LIMB_MASK;
        z0 |= t2;
        z1 &= t2;
        t4 = t4.wrapping_add(t3 >> 52);
        t3 &= LIMB_MASK;
        z0 |= t3;
        z1 &= t3;
        z0 |= t4;
        z1 &= t4 ^ 0xf000000000000;
        (z0 == 0) || (z1 == LIMB_MASK)
    }

    pub fn is_odd_normalized(&self) -> bool {
        (self.0[0] & 1) == 1
    }

    #[inline(always)]
    pub fn add(&self, other: &Fe5) -> Fe5 {
        Fe5([
            self.0[0].wrapping_add(other.0[0]),
            self.0[1].wrapping_add(other.0[1]),
            self.0[2].wrapping_add(other.0[2]),
            self.0[3].wrapping_add(other.0[3]),
            self.0[4].wrapping_add(other.0[4]),
        ])
    }

    #[inline(always)]
    pub fn negate(&self, magnitude: u64) -> Fe5 {
        let factor = magnitude.wrapping_add(1) << 1;
        Fe5([
            P0.wrapping_mul(factor).wrapping_sub(self.0[0]),
            LIMB_MASK.wrapping_mul(factor).wrapping_sub(self.0[1]),
            LIMB_MASK.wrapping_mul(factor).wrapping_sub(self.0[2]),
            LIMB_MASK.wrapping_mul(factor).wrapping_sub(self.0[3]),
            TOP_MASK.wrapping_mul(factor).wrapping_sub(self.0[4]),
        ])
    }

    #[inline(always)]
    pub fn mul_small(&self, factor: u64) -> Fe5 {
        Fe5([
            self.0[0].wrapping_mul(factor),
            self.0[1].wrapping_mul(factor),
            self.0[2].wrapping_mul(factor),
            self.0[3].wrapping_mul(factor),
            self.0[4].wrapping_mul(factor),
        ])
    }

    #[inline(always)]
    pub fn half(&self) -> Fe5 {
        let mask = 0u64.wrapping_sub(self.0[0] & 1) >> 12;
        let t0 = self.0[0].wrapping_add(P0 & mask);
        let t1 = self.0[1].wrapping_add(mask);
        let t2 = self.0[2].wrapping_add(mask);
        let t3 = self.0[3].wrapping_add(mask);
        let t4 = self.0[4].wrapping_add(mask >> 4);
        Fe5([
            (t0 >> 1).wrapping_add((t1 & 1) << 51),
            (t1 >> 1).wrapping_add((t2 & 1) << 51),
            (t2 >> 1).wrapping_add((t3 & 1) << 51),
            (t3 >> 1).wrapping_add((t4 & 1) << 51),
            t4 >> 1,
        ])
    }

    #[inline(always)]
    pub fn mul(&self, other: &Fe5) -> Fe5 {
        Fe5(mul_limbs(&self.0, &other.0))
    }

    #[inline(always)]
    pub fn sqr(&self) -> Fe5 {
        Fe5(sqr_limbs(&self.0))
    }

    fn sqr_times(&self, count: u32) -> Fe5 {
        let mut value = self.0;
        let mut i = 0;
        while i < count {
            value = sqr_limbs(&value);
            i += 1;
        }
        Fe5(value)
    }

    pub fn inv_var(&self) -> Fe5 {
        Fe5::from_limbs4(&invert_var(&self.to_limbs4(), &FIELD_P_SIGNED62, FIELD_P_INV62))
    }

    pub fn sqrt(&self) -> Option<Fe5> {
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
        if candidate.sqr().negate(1).add(self).normalizes_to_zero() {
            Some(candidate)
        } else {
            None
        }
    }
}
