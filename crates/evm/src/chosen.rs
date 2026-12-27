#[cfg(any(test, not(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))))]
#[path = "exec.rs"]
pub mod exec;
#[cfg(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))]
#[path = "threaded.rs"]
pub mod threaded;
#[cfg(not(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
pub use exec as engine;
#[cfg(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))]
pub use threaded as engine;
#[cfg(all(test, not(feature = "rattle")))]
#[path = "contest.rs"]
pub mod contest;
#[cfg(all(test, not(feature = "rattle")))]
#[path = "watch_tests.rs"]
pub mod watch_tests;
