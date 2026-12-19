pub mod bodies;
pub mod compact;
pub mod config;
pub mod dictionaries;
pub mod header;
pub mod jar;
pub mod lz4;
pub mod store;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use crate::bodies::{BodyIndex, TxRange, decode_body_indices};
pub use crate::compact::{Log, LogCursor, Receipt, decode_receipt, transaction_to_raw};
pub use crate::config::{Compression, Config, SegmentKind};
pub use crate::header::decode_header;
pub use crate::jar::Jar;
pub use crate::store::{Batch, BatchCursor, HeaderRow, StaticFiles};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io(i32),
    ShortRead,
    BadConfig,
    UnsupportedVersion,
    UnsupportedCompression,
    WrongSegment,
    OutOfRange,
    InconsistentOffsets,
    Lz4,
    RowTooLarge,
    Zstd(zstd::Error),
    BadDictionary,
    Compact,
    UnsupportedTransactionType,
    UnsupportedHeaderField,
    Mdbx(mdbx::Error),
    UnstableSnapshot,
}
