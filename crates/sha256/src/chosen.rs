#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1"))]
#[path = "kernel_sha.rs"]
pub mod kernel;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1")))]
pub mod kernel;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw"))]
#[path = "lanes.rs"]
pub mod lanes;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw")))]
#[path = "lanes_plain.rs"]
pub mod lanes;
