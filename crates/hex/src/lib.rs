#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    OddLength,
    InvalidDigit,
    InvalidLength,
    MissingPrefix,
    EmptyQuantity,
    LeadingZero,
    Overflow,
}

const INVALID_DIGIT: u8 = 255;
const BLOCK: usize = 32;

static ENCODE_LOWER: [u8; 16] = [
    b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'a', b'b', b'c', b'd', b'e', b'f',
];

static DECODE: [u8; 256] = [
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 255, 255, 255, 255, 255, 255,
    255, 10, 11, 12, 13, 14, 15, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 10, 11, 12, 13, 14, 15, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
];

pub fn has_prefix(input: &[u8]) -> bool {
    input.len() >= 2 && input[0] == b'0' && (input[1] == b'x' || input[1] == b'X')
}

pub fn strip_prefix(input: &[u8]) -> &[u8] {
    if has_prefix(input) {
        return &input[2..];
    }
    input
}

fn letter_of(nibble: u8) -> u8 {
    nibble + if nibble > 9 { b'a' - 10 } else { b'0' }
}

fn encode_block(input: &[u8; BLOCK], output: &mut [u8; 2 * BLOCK]) {
    for (pair, byte) in output.chunks_exact_mut(2).zip(input.iter()) {
        pair[0] = letter_of(byte >> 4);
        pair[1] = letter_of(byte & 0x0f);
    }
}

fn encode_digits(input: &[u8], output: &mut [u8]) {
    if let (Some(block), Some(digits)) = (input.last_chunk::<BLOCK>(), output.last_chunk_mut::<{ 2 * BLOCK }>()) {
        encode_block(block, digits);
        for (block, digits) in input.as_chunks::<BLOCK>().0.iter().zip(output.as_chunks_mut::<{ 2 * BLOCK }>().0.iter_mut()) {
            encode_block(block, digits);
        }
        return;
    }
    for (byte, pair) in input.iter().zip(output.chunks_exact_mut(2)) {
        pair[0] = ENCODE_LOWER[(byte >> 4) as usize];
        pair[1] = ENCODE_LOWER[(byte & 0x0f) as usize];
    }
}

pub fn encode_into(input: &[u8], output: &mut Vec<u8>) {
    let start = output.len();
    output.resize(start + input.len() * 2, 0);
    encode_digits(input, &mut output[start..]);
}

pub fn encode_prefixed(input: &[u8], output: &mut Vec<u8>) {
    output.reserve(input.len() * 2 + 2);
    output.push(b'0');
    output.push(b'x');
    encode_into(input, output);
}

pub fn encode_to_slice(input: &[u8], output: &mut [u8]) -> Result<(), Error> {
    if output.len() != input.len() * 2 {
        return Err(Error::InvalidLength);
    }
    encode_digits(input, output);
    Ok(())
}

fn decode_block(digits: &[u8; 2 * BLOCK], output: &mut [u8; BLOCK]) -> u8 {
    let mut values = [0u8; 2 * BLOCK];
    let mut wrong: u8 = 0;
    for (value, digit) in values.iter_mut().zip(digits.iter()) {
        let decimal = digit.wrapping_sub(b'0');
        let letter = (digit | 0x20).wrapping_sub(b'a');
        wrong |= (decimal > 9) as u8 & (letter > 5) as u8;
        *value = if decimal > 9 { letter.wrapping_add(10) } else { decimal };
    }
    for (byte, pair) in output.iter_mut().zip(values.chunks_exact(2)) {
        *byte = (pair[0] << 4) | (pair[1] & 0x0f);
    }
    wrong
}

fn decode_digits(digits: &[u8], output: &mut [u8]) -> Result<(), Error> {
    if digits.len() != output.len() * 2 {
        return Err(Error::InvalidLength);
    }
    if let (Some(block), Some(bytes)) = (digits.last_chunk::<{ 2 * BLOCK }>(), output.last_chunk_mut::<BLOCK>()) {
        let mut wrong = decode_block(block, bytes);
        for (block, bytes) in digits.as_chunks::<{ 2 * BLOCK }>().0.iter().zip(output.as_chunks_mut::<BLOCK>().0.iter_mut()) {
            wrong |= decode_block(block, bytes);
        }
        return if wrong == 0 { Ok(()) } else { Err(Error::InvalidDigit) };
    }
    let mut seen: u8 = 0;
    let mut index = 0;
    while index < output.len() {
        let high = DECODE[digits[index * 2] as usize];
        let low = DECODE[digits[index * 2 + 1] as usize];
        seen |= high | low;
        output[index] = ((high & 0x0f) << 4) | (low & 0x0f);
        index += 1;
    }
    if (seen & 0xf0) != 0 {
        return Err(Error::InvalidDigit);
    }
    Ok(())
}

pub fn decode_to_slice(input: &[u8], output: &mut [u8]) -> Result<(), Error> {
    let digits = strip_prefix(input);
    if digits.len() % 2 != 0 {
        return Err(Error::OddLength);
    }
    decode_digits(digits, output)
}

pub fn decode_into_array<const N: usize>(input: &[u8]) -> Result<[u8; N], Error> {
    let digits = strip_prefix(input);
    if digits.len() % 2 != 0 {
        return Err(Error::OddLength);
    }
    if digits.len() / 2 != N {
        return Err(Error::InvalidLength);
    }
    let mut output = [0u8; N];
    let mut seen: u8 = 0;
    let mut index = 0;
    while index < N {
        let high = DECODE[digits[index * 2] as usize];
        let low = DECODE[digits[index * 2 + 1] as usize];
        seen |= high | low;
        output[index] = ((high & 0x0f) << 4) | (low & 0x0f);
        index += 1;
    }
    if (seen & 0xf0) != 0 {
        return Err(Error::InvalidDigit);
    }
    Ok(output)
}

pub fn decode_into(input: &[u8], output: &mut Vec<u8>) -> Result<(), Error> {
    let digits = strip_prefix(input);
    if digits.len() % 2 != 0 {
        return Err(Error::OddLength);
    }
    let original_length = output.len();
    output.resize(original_length + digits.len() / 2, 0);
    let decoded = decode_digits(digits, &mut output[original_length..]);
    if decoded.is_err() {
        output.truncate(original_length);
    }
    decoded
}

pub fn decode(input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    match decode_into(input, &mut output) {
        Ok(()) => Ok(output),
        Err(error) => Err(error),
    }
}

pub fn decode_quantity_u64(input: &[u8]) -> Result<u64, Error> {
    if !has_prefix(input) {
        return Err(Error::MissingPrefix);
    }
    let digits = &input[2..];
    if digits.len() == 0 {
        return Err(Error::EmptyQuantity);
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return Err(Error::LeadingZero);
    }
    let mut value: u64 = 0;
    let mut index = 0;
    while index < digits.len() {
        let digit = DECODE[digits[index] as usize];
        if digit == INVALID_DIGIT {
            return Err(Error::InvalidDigit);
        }
        if index >= 16 {
            return Err(Error::Overflow);
        }
        value = (value << 4) | (digit as u64);
        index += 1;
    }
    Ok(value)
}

pub const QUANTITY_U64_MAX_LENGTH: usize = 18;

pub fn encode_quantity_u64_to_array(value: u64) -> ([u8; 18], usize) {
    let mut output = [0u8; 18];
    output[0] = b'0';
    output[1] = b'x';
    let mut digits = [0u8; 16];
    let mut count = 0;
    let mut rest = value;
    loop {
        digits[count] = ENCODE_LOWER[(rest & 0x0f) as usize];
        count += 1;
        rest = rest >> 4;
        if rest == 0 {
            break;
        }
    }
    let mut index = 0;
    while index < count {
        output[2 + index] = digits[count - 1 - index];
        index += 1;
    }
    (output, count + 2)
}

pub fn encode_quantity_u64(value: u64, output: &mut Vec<u8>) {
    let (encoded, length) = encode_quantity_u64_to_array(value);
    let mut index = 0;
    while index < length {
        output.push(encoded[index]);
        index += 1;
    }
}
