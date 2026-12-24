mod arith;
mod bits;
#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
mod cell;
mod convert;
mod div;
mod modular;
mod parse;
mod reciprocal;
mod shift;
mod signed;
pub mod slot;
#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
mod whole;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use convert::short_be;
pub use div::Divisor;
pub use modular::Modulus;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct U256(pub [u64; 4]);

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
