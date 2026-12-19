mod bits;
mod deflate;
mod huffman;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Truncated,
    InvalidHeader,
    PresetDictionary,
    InvalidBlockType,
    StoredLengthMismatch,
    InvalidCodeLengths,
    InvalidSymbol,
    InvalidDistance,
    ChecksumMismatch,
    OutputLimit,
}

const ADLER_MODULUS: u32 = 65521;
const ADLER_CHUNK: usize = 5552;
const ADLER_EVEN_BYTES: u64 = 0x00FF_00FF_00FF_00FF;
const ZLIB_METHOD_DEFLATE: u8 = 8;
const ZLIB_MAX_WINDOW_BITS: u8 = 7;
const ZLIB_PRESET_DICTIONARY: u8 = 0x20;

pub fn adler32(data: &[u8]) -> u32 {
    let total = data.len();
    let mut low = 1u32;
    let mut high = 0u32;
    let mut at = 0;
    while at < total {
        let mut end = at + ADLER_CHUNK;
        if end > total {
            end = total;
        }
        while at + 8 <= end {
            let chunk = &data[at..at + 8];
            let word =
                u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7]]);
            let even = word & ADLER_EVEN_BYTES;
            let odd = (word >> 8) & ADLER_EVEN_BYTES;
            let sum = ((even + odd).wrapping_mul(0x0001_0001_0001_0001) >> 48) as u32;
            let weighted = ((even.wrapping_mul(0x0008_0006_0004_0002) >> 48)
                + (odd.wrapping_mul(0x0007_0005_0003_0001) >> 48)) as u32;
            high += 8 * low + weighted;
            low += sum;
            at += 8;
        }
        while at < end {
            low += data[at] as u32;
            high += low;
            at += 1;
        }
        low %= ADLER_MODULUS;
        high %= ADLER_MODULUS;
    }
    (high << 16) | low
}

pub fn decompress_raw(input: &[u8], limit: usize, output: &mut Vec<u8>) -> Result<usize, Error> {
    output.clear();
    deflate::inflate(input, 0, limit, output)
}

pub fn decompress_zlib(input: &[u8], limit: usize, output: &mut Vec<u8>) -> Result<usize, Error> {
    output.clear();
    let total = input.len();
    if total < 2 {
        return Err(Error::Truncated);
    }
    let method = input[0];
    let flags = input[1];
    let header = ((method as u32) << 8) | (flags as u32);
    if (method & 0x0F) != ZLIB_METHOD_DEFLATE || (method >> 4) > ZLIB_MAX_WINDOW_BITS || header % 31 != 0 {
        return Err(Error::InvalidHeader);
    }
    if (flags & ZLIB_PRESET_DICTIONARY) != 0 {
        return Err(Error::PresetDictionary);
    }
    let end = deflate::inflate(input, 2, limit, output)?;
    if total - end < 4 {
        return Err(Error::Truncated);
    }
    let stored = u32::from_be_bytes([input[end], input[end + 1], input[end + 2], input[end + 3]]);
    if stored != adler32(output.as_slice()) {
        return Err(Error::ChecksumMismatch);
    }
    Ok(end + 4)
}
