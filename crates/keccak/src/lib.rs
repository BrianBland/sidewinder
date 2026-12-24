mod many;
mod message;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2")))]
mod narrow;
#[cfg_attr(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512vl"), allow(dead_code))]
mod permutation;
#[cfg_attr(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512vl"), allow(dead_code))]
mod plain;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512vl"))]
mod single;
mod stream;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2"))]
mod wide;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2"))]
mod wide_rounds;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2")))]
use crate::narrow as group;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512vl")))]
use crate::plain as single;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2"))]
use crate::wide as group;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use crate::many::{keccak256_batch, keccak256_many, keccak256_many_padded, pad};
pub use crate::message::{keccak256, keccak256_20, keccak256_32, keccak256_64};
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512vl")))]
pub use crate::permutation::keccak_f1600;
pub use crate::plain::RATE;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512vl"))]
pub use crate::single::keccak_f1600;
pub use crate::stream::Keccak256;
