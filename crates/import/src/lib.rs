pub mod arena;
pub mod finish;
pub mod importer;
pub mod plan;
pub mod sync;
pub mod writer;

#[cfg(test)]
mod sync_tests;
#[cfg(test)]
mod tests;

pub use crate::arena::{Arena, Chunk, Pages, Run};
pub use crate::finish::{CodeLog, CodeSink, allocator_for, finalize, open_pages, reopen_pages};
pub use crate::importer::{Importer, Totals};
pub use crate::plan::{Plan, SLOT_MEAN_BYTES, extent_size, pages_size};
pub use crate::sync::{Counts, Hand, Planted, Shared};
pub use crate::writer::RangeWriter;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Coil(coil::Error),
    Order,
    Range,
    State,
    Plan,
    Value,
    Manifest,
    Cells,
    Large(u64),
    Missing(u64),
    List(u64),
    Root([u8; 32]),
    Roots(rootd::Error),
}

pub fn from_coil<T>(result: Result<T, coil::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Coil(error)),
    }
}
