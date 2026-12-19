mod bits;
mod decode;
mod dictionary;
mod huffman;
mod prefix;
mod tables;
mod transform;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Truncated,
    InvalidWindowBits,
    InvalidMetaBlockHeader,
    InvalidPadding,
    InvalidPrefixCode,
    InvalidContextMap,
    InvalidDistance,
    InvalidDictionaryReference,
    MetaBlockLengthExceeded,
    OutputLimit,
}

pub fn decompress(input: &[u8], limit: usize, output: &mut Vec<u8>) -> Result<usize, Error> {
    output.clear();
    decode::decode_stream(input, limit, output)
}
