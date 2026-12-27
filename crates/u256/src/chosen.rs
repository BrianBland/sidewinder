#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
pub mod cell;
#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
pub mod whole;
