#[cfg(all(
    not(any(feature = "rattle", debug_assertions)),
    target_arch = "x86_64",
    target_feature = "avx512vl",
    target_feature = "avx512vbmi",
    target_feature = "avx512vbmi2"
))]
mod fast;

#[cfg(not(all(
    not(any(feature = "rattle", debug_assertions)),
    target_arch = "x86_64",
    target_feature = "avx512vl",
    target_feature = "avx512vbmi",
    target_feature = "avx512vbmi2"
)))]
mod safe;

#[cfg(all(
    not(any(feature = "rattle", debug_assertions)),
    target_arch = "x86_64",
    target_feature = "avx512vl",
    target_feature = "avx512vbmi",
    target_feature = "avx512vbmi2"
))]
pub use fast::*;

#[cfg(not(all(
    not(any(feature = "rattle", debug_assertions)),
    target_arch = "x86_64",
    target_feature = "avx512vl",
    target_feature = "avx512vbmi",
    target_feature = "avx512vbmi2"
)))]
pub use safe::*;
