use chainspec::ChainConfig;

use crate::batch::decode_batch;
use crate::batch::Batch;

pub const ZLIB_DEFLATE_COMPRESSION_METHOD: u8 = 8;
pub const ZLIB_RESERVED_COMPRESSION_METHOD: u8 = 15;
pub const CHANNEL_VERSION_BROTLI: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecompressionError {
    EmptyData,
    UnsupportedType(u8),
    Brotli,
    Zlib,
}

pub struct BatchReader {
    pub decompressed: Vec<u8>,
    pub cursor: usize,
    pub brotli_used: bool,
}

pub fn decompress_channel(data: &[u8], max_rlp_bytes_per_channel: usize, brotli_supported: bool) -> Result<(Vec<u8>, bool), DecompressionError> {
    if data.is_empty() {
        return Err(DecompressionError::EmptyData);
    }
    let compression_type = data[0];
    let mut output: Vec<u8> = Vec::new();
    if (compression_type & 0x0f) == ZLIB_DEFLATE_COMPRESSION_METHOD || (compression_type & 0x0f) == ZLIB_RESERVED_COMPRESSION_METHOD {
        match inflate::decompress_zlib(data, max_rlp_bytes_per_channel, &mut output) {
            Ok(_) => {}
            Err(_) => {
                if output.is_empty() {
                    return Err(DecompressionError::Zlib);
                }
            }
        }
        return Ok((output, false));
    }
    if compression_type == CHANNEL_VERSION_BROTLI && brotli_supported {
        match brotli::decompress(&data[1..], max_rlp_bytes_per_channel, &mut output) {
            Ok(_) => {}
            Err(_) => {}
        }
        if output.is_empty() {
            return Err(DecompressionError::Brotli);
        }
        return Ok((output, true));
    }
    Err(DecompressionError::UnsupportedType(compression_type))
}

impl BatchReader {
    pub fn new(data: &[u8], max_rlp_bytes_per_channel: usize, brotli_supported: bool) -> Result<BatchReader, DecompressionError> {
        let (decompressed, brotli_used) = decompress_channel(data, max_rlp_bytes_per_channel, brotli_supported)?;
        Ok(BatchReader { decompressed: decompressed, cursor: 0, brotli_used: brotli_used })
    }

    pub fn next_batch(&mut self, cfg: &ChainConfig) -> Option<Batch> {
        if self.cursor >= self.decompressed.len() {
            return None;
        }
        let (item, end) = match rlp::decode_prefix(self.decompressed.as_slice(), self.cursor) {
            Ok(decoded) => decoded,
            Err(_) => return None,
        };
        let bytes = match item.as_bytes() {
            Ok(bytes) => bytes,
            Err(_) => return None,
        };
        let batch = match decode_batch(bytes, cfg) {
            Ok(batch) => batch,
            Err(_) => return None,
        };
        self.cursor = end;
        Some(batch)
    }
}
