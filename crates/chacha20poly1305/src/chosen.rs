#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f"))]
#[path = "wide.rs"]
pub mod stream;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f")))]
pub mod stream;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
#[path = "ifma.rs"]
pub mod tags;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma")))]
pub mod tags;
