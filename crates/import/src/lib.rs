pub mod arena;
pub mod finish;
pub mod importer;
pub mod plan;
pub mod writer;

#[cfg(test)]
mod tests;

pub use crate::arena::{Arena, Chunk, Pages};
pub use crate::finish::{CodeSink, allocator_for, finalize, open_pages};
pub use crate::importer::{Importer, Totals};
pub use crate::plan::{Plan, SLOT_MEAN_BYTES, extent_size, pages_size};
pub use crate::writer::RangeWriter;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Coil(coil::Error),
    Order,
    Range,
    State,
    Plan,
}

pub fn from_coil<T>(result: Result<T, coil::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Coil(error)),
    }
}
