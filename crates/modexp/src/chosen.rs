use crate::exponent::Exponent;

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
pub mod wide;

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
pub fn power(base: &[u64], power: &Exponent, modulus: &[u64]) -> Option<Vec<u64>> {
    wide::power(base, power, modulus)
}

#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma")))]
pub fn power(_base: &[u64], _power: &Exponent, _modulus: &[u64]) -> Option<Vec<u64>> {
    None
}
