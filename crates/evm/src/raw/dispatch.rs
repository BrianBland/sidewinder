#[cfg(all(
    not(any(feature = "rattle", debug_assertions)),
    target_arch = "x86_64",
    target_feature = "avx512vl",
    target_feature = "avx512vbmi",
    target_feature = "avx512vbmi2"
))]
pub mod fast;

#[cfg(not(any(feature = "rattle", debug_assertions)))]
pub(crate) use crate::walk::act as turn;

#[cfg(any(feature = "rattle", debug_assertions))]
pub mod plain;

#[cfg(any(feature = "rattle", debug_assertions))]
pub(crate) use plain::turn;
