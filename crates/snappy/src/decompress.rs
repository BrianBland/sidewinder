use crate::SnappyError;

const VARINT_MAX_BYTES: usize = 10;

fn read_length_header(input: &[u8]) -> Result<(usize, usize), SnappyError> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    let mut index: usize = 0;
    while index < input.len() {
        if index == VARINT_MAX_BYTES {
            return Err(SnappyError::LengthOverflow);
        }
        let byte = input[index];
        if byte < 0x80 {
            if index == VARINT_MAX_BYTES - 1 && byte > 1 {
                return Err(SnappyError::LengthOverflow);
            }
            value |= (byte as u64) << shift;
            if value > 0xffff_ffff {
                return Err(SnappyError::LengthOverflow);
            }
            return Ok((value as usize, index + 1));
        }
        value |= ((byte & 0x7f) as u64) << shift;
        shift += 7;
        index += 1;
    }
    Err(SnappyError::TruncatedLength)
}

pub fn decompressed_len(input: &[u8]) -> Result<usize, SnappyError> {
    match read_length_header(input) {
        Ok(header) => Ok(header.0),
        Err(error) => Err(error),
    }
}

fn read_little_endian(input: &[u8], start: usize, count: usize) -> usize {
    let mut value: usize = 0;
    let mut index: usize = 0;
    while index < count {
        value |= (input[start + index] as usize) << (8 * index);
        index += 1;
    }
    value
}

pub fn decompress(input: &[u8], max_len: usize, output: &mut Vec<u8>) -> Result<(), SnappyError> {
    output.clear();
    let header = match read_length_header(input) {
        Ok(header) => header,
        Err(error) => return Err(error),
    };
    let expected = header.0;
    if expected > max_len {
        return Err(SnappyError::TooLarge);
    }
    output.reserve(expected);
    let total = input.len();
    let mut cursor = header.1;
    while cursor < total {
        let tag = input[cursor];
        let kind = tag & 3;
        let upper = (tag >> 2) as usize;
        cursor += 1;
        if kind == 0 {
            let mut length = upper;
            if upper >= 60 {
                let extra = upper - 59;
                if total - cursor < extra {
                    return Err(SnappyError::TruncatedTag);
                }
                length = read_little_endian(input, cursor, extra);
                cursor += extra;
            }
            length += 1;
            if length > expected - output.len() {
                return Err(SnappyError::OutputOverrun);
            }
            if length > total - cursor {
                return Err(SnappyError::TruncatedLiteral);
            }
            output.extend_from_slice(&input[cursor..cursor + length]);
            cursor += length;
        } else {
            let width: usize = if kind == 1 {
                1
            } else if kind == 2 {
                2
            } else {
                4
            };
            if total - cursor < width {
                return Err(SnappyError::TruncatedTag);
            }
            let trailer = read_little_endian(input, cursor, width);
            cursor += width;
            let length = if kind == 1 { 4 + (upper & 7) } else { upper + 1 };
            let offset = if kind == 1 { ((upper >> 3) << 8) | trailer } else { trailer };
            let produced = output.len();
            if offset == 0 {
                return Err(SnappyError::ZeroOffset);
            }
            if offset > produced {
                return Err(SnappyError::OffsetBeyondOutput);
            }
            if length > expected - produced {
                return Err(SnappyError::OutputOverrun);
            }
            let source = produced - offset;
            let mut copied: usize = 0;
            while copied < length {
                let byte = output[source + copied];
                output.push(byte);
                copied += 1;
            }
        }
    }
    if output.len() != expected {
        return Err(SnappyError::LengthMismatch);
    }
    Ok(())
}
