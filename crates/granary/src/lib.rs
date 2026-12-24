mod class;
#[cfg(not(feature = "rattle"))]
mod depot;
#[cfg(not(feature = "rattle"))]
mod shelf;
#[cfg(feature = "rattle")]
mod still;
#[cfg(not(feature = "rattle"))]
mod yard;

#[cfg(all(test, not(feature = "rattle")))]
mod heap_tests;
#[cfg(test)]
mod tests;

pub use crate::class::{bytes_of, class_of, need, CLASSES, LARGEST};
#[cfg(not(feature = "rattle"))]
pub use crate::depot::reserved_bytes;
#[cfg(not(feature = "rattle"))]
pub use crate::shelf::Heap;
#[cfg(not(feature = "rattle"))]
pub use crate::yard::{allow_idle, held_bytes, idle_bytes, returned_bytes, tidy};
#[cfg(feature = "rattle")]
pub use crate::still::{allow_idle, held_bytes, idle_bytes, reserved_bytes, returned_bytes, tidy};
