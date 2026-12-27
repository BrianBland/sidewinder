#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "aes", target_feature = "sse4.1")))]
#[path = "bitslice.rs"]
pub mod bitslice;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "aes", target_feature = "sse4.1"))]
#[path = "native.rs"]
pub mod cipher;
#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "aes", target_feature = "sse4.1")))]
pub mod cipher;
