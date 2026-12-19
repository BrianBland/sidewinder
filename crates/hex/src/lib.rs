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

pub fn encode_into(input: &[u8], output: &mut Vec<u8>) {
    output.reserve(input.len() * 2);
    let mut index = 0;
    while index < input.len() {
        let byte = input[index];
        output.push(ENCODE_LOWER[(byte >> 4) as usize]);
        output.push(ENCODE_LOWER[(byte & 0x0f) as usize]);
        index += 1;
    }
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
    let mut index = 0;
    while index < input.len() {
        let byte = input[index];
        output[index * 2] = ENCODE_LOWER[(byte >> 4) as usize];
        output[index * 2 + 1] = ENCODE_LOWER[(byte & 0x0f) as usize];
        index += 1;
    }
    Ok(())
}

fn decode_digits(digits: &[u8], output: &mut [u8]) -> Result<(), Error> {
    if digits.len() != output.len() * 2 {
        return Err(Error::InvalidLength);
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
    let count = digits.len() / 2;
    output.reserve(count);
    let mut seen: u8 = 0;
    let mut index = 0;
    while index < count {
        let high = DECODE[digits[index * 2] as usize];
        let low = DECODE[digits[index * 2 + 1] as usize];
        seen |= high | low;
        output.push(((high & 0x0f) << 4) | (low & 0x0f));
        index += 1;
    }
    if (seen & 0xf0) != 0 {
        output.truncate(original_length);
        return Err(Error::InvalidDigit);
    }
    Ok(())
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
