mod arith;
mod bits;
mod convert;
mod div;
mod modular;
mod parse;
mod reciprocal;
mod shift;
mod signed;
pub mod slot;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use div::Divisor;
pub use modular::Modulus;

#[derive(Clone, Copy, Eq, Debug)]
pub struct U256(pub [u64; 4]);

impl PartialEq for U256 {
    #[inline(always)]
    fn eq(&self, other: &U256) -> bool {
        let (a, b) = (&self.0, &other.0);
        a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct U512(pub [u64; 8]);

impl U256 {
    pub const ZERO: U256 = U256([0, 0, 0, 0]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);
    pub const MAX: U256 = U256([
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ]);
    pub const SIGN_BIT: U256 = U256([0, 0, 0, 0x8000_0000_0000_0000]);
}

impl U512 {
    pub const ZERO: U512 = U512([0, 0, 0, 0, 0, 0, 0, 0]);
}

#[inline]
pub fn mul_full(left: U256, right: U256) -> U512 {
    left.mul_full(right)
}
