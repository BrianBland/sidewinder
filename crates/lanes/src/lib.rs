#[cfg_attr(not(feature = "rattle"), allow(dead_code))]
mod reference;

#[cfg(feature = "rattle")]
mod vector;
#[cfg(feature = "rattle")]
use vector as representation;

#[cfg(not(feature = "rattle"))]
mod portable;
#[cfg(not(feature = "rattle"))]
use portable as representation;

#[cfg(not(feature = "rattle"))]
mod dispatch;
#[cfg(all(test, not(feature = "rattle")))]
mod tests;
#[cfg(all(test, feature = "rattle"))]
mod checks;
#[cfg(test)]
mod vectors;

#[cfg(feature = "rattle")]
pub type W = core::simd::Simd<u64, 4>;

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64"))]
pub type W = core::arch::x86_64::__m256i;

#[cfg(all(not(feature = "rattle"), not(target_arch = "x86_64")))]
pub type W = [u64; 4];

#[cfg(not(feature = "rattle"))]
pub use dispatch::*;
#[cfg(feature = "rattle")]
pub use reference::*;

#[cfg(not(feature = "rattle"))]
pub use reference::{from_low, to_low};

pub use representation::{from_bytes, from_words, to_bytes, to_words};
