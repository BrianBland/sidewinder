mod class;
#[cfg(not(feature = "rattle"))]
mod depot;
#[cfg(not(feature = "rattle"))]
mod shelf;

#[cfg(all(test, not(feature = "rattle")))]
mod heap_tests;
#[cfg(test)]
mod tests;

pub use crate::class::{bytes_of, class_of, need, CLASSES, LARGEST};
#[cfg(not(feature = "rattle"))]
pub use crate::depot::reserved_bytes;
#[cfg(not(feature = "rattle"))]
pub use crate::shelf::Heap;
