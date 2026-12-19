pub mod bits;
pub mod dictionary;
pub mod frame;
pub mod fse;
pub mod huffman;
pub mod xxhash;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use crate::dictionary::Dictionary;
pub use crate::frame::Decoder;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    BadMagic,
    Reserved,
    Corrupt,
    WindowTooLarge,
    DictionaryMismatch,
    OutputTooLarge,
    Checksum,
}

pub fn le16(bytes: &[u8], at: usize) -> usize {
    bytes[at] as usize | (bytes[at + 1] as usize) << 8
}

pub fn le32(bytes: &[u8], at: usize) -> u32 {
    bytes[at] as u32 | (bytes[at + 1] as u32) << 8 | (bytes[at + 2] as u32) << 16 | (bytes[at + 3] as u32) << 24
}

pub fn le64(bytes: &[u8], at: usize) -> u64 {
    le32(bytes, at) as u64 | (le32(bytes, at + 4) as u64) << 32
}

pub fn highest_bit(value: u32) -> u32 {
    31 - value.leading_zeros()
}

pub fn decompress(input: &[u8], dictionary: Option<&Dictionary>, limit: usize, out: &mut Vec<u8>) -> Result<(), Error> {
    let mut decoder = Decoder::new();
    decoder.decompress(input, dictionary, limit, out)
}
