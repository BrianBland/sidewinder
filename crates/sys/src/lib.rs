pub mod errno;
pub mod file;
pub mod net;
pub mod numbers;
pub mod thread;
pub mod time;

#[cfg(not(feature = "rattle"))]
mod standin;

#[cfg(feature = "rattle")]
use std::os::linux as kernel;

#[cfg(not(feature = "rattle"))]
use crate::standin as kernel;

#[cfg(test)]
mod tests;

pub use crate::errno::Errno;
