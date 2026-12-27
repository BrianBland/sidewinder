#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512vl"))]
pub mod single;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2"))]
pub mod wide;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2"))]
pub mod wide_rounds;

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2"))]
pub(crate) use self::wide as group;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2")))]
pub(crate) use crate::narrow as group;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512vl")))]
pub(crate) use crate::plain as single;

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512vl"))]
pub use self::single::keccak_f1600;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512vl")))]
pub use crate::permutation::keccak_f1600;
