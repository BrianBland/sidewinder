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

#[inline(always)]
pub fn le16(bytes: &[u8], at: usize) -> usize {
    bytes[at] as usize | (bytes[at + 1] as usize) << 8
}

#[inline(always)]
pub fn le32(bytes: &[u8], at: usize) -> u32 {
    let chunk = &bytes[at..at + 4];
    u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
}

#[inline(always)]
pub fn le64(bytes: &[u8], at: usize) -> u64 {
    let chunk = &bytes[at..at + 8];
    u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7]])
}

pub fn highest_bit(value: u32) -> u32 {
    31 - value.leading_zeros()
}

pub fn decompress(input: &[u8], dictionary: Option<&Dictionary>, limit: usize, out: &mut Vec<u8>) -> Result<(), Error> {
    let mut decoder = Decoder::new();
    decoder.decompress(input, dictionary, limit, out)
}
