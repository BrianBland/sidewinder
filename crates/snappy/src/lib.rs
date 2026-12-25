mod compress;
mod decompress;
pub mod frame;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use compress::{compress, max_compressed_len};
pub use decompress::{decompress, decompressed_len};

pub const MAX_UNCOMPRESSED_LEN: usize = 0xffff_ffff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnappyError {
    TruncatedLength,
    LengthOverflow,
    TooLarge,
    TruncatedTag,
    TruncatedLiteral,
    ZeroOffset,
    OffsetBeyondOutput,
    OutputOverrun,
    LengthMismatch,
}
