#[cfg(not(feature = "rattle"))]
pub mod standin;

#[cfg(feature = "rattle")]
pub use std::os::linux as calls;

#[cfg(not(feature = "rattle"))]
pub use self::standin as calls;
