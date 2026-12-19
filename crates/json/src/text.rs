pub fn hex_digit_value(byte: u8) -> u32 {
    if byte >= b'0' && byte <= b'9' {
        return (byte - b'0') as u32;
    }
    if byte >= b'a' && byte <= b'f' {
        return (byte - b'a') as u32 + 10;
    }
    if byte >= b'A' && byte <= b'F' {
        return (byte - b'A') as u32 + 10;
    }
    255
}

pub fn read_four_hex(input: &[u8], position: usize) -> Option<u32> {
    if position + 4 > input.len() {
        return None;
    }
    let mut value: u32 = 0;
    let mut index = 0;
    while index < 4 {
        let digit = hex_digit_value(input[position + index]);
        if digit > 15 {
            return None;
        }
        value = (value << 4) | digit;
        index += 1;
    }
    Some(value)
}

pub fn is_high_surrogate(unit: u32) -> bool {
    unit >= 0xd800 && unit <= 0xdbff
}

pub fn is_low_surrogate(unit: u32) -> bool {
    unit >= 0xdc00 && unit <= 0xdfff
}

pub fn escape_end(input: &[u8], position: usize) -> Option<usize> {
    if position + 1 >= input.len() {
        return None;
    }
    let byte = input[position + 1];
    if byte == b'"'
        || byte == b'\\'
        || byte == b'/'
        || byte == b'b'
        || byte == b'f'
        || byte == b'n'
        || byte == b'r'
        || byte == b't'
    {
        return Some(position + 2);
    }
    if byte != b'u' {
        return None;
    }
    let first = read_four_hex(input, position + 2)?;
    if is_low_surrogate(first) {
        return None;
    }
    if !is_high_surrogate(first) {
        return Some(position + 6);
    }
    if position + 8 > input.len() || input[position + 6] != b'\\' || input[position + 7] != b'u' {
        return None;
    }
    let second = read_four_hex(input, position + 8)?;
    if !is_low_surrogate(second) {
        return None;
    }
    Some(position + 12)
}

fn is_continuation(byte: u8) -> bool {
    (byte & 0xc0) == 0x80
}

pub fn utf8_sequence_end(input: &[u8], position: usize) -> Option<usize> {
    let lead = input[position];
    if lead < 0x80 {
        return Some(position + 1);
    }
    if lead < 0xc2 || lead > 0xf4 {
        return None;
    }
    let length = if lead < 0xe0 {
        2
    } else if lead < 0xf0 {
        3
    } else {
        4
    };
    if position + length > input.len() {
        return None;
    }
    let second = input[position + 1];
    if !is_continuation(second) {
        return None;
    }
    if lead == 0xe0 && second < 0xa0 {
        return None;
    }
    if lead == 0xed && second > 0x9f {
        return None;
    }
    if lead == 0xf0 && second < 0x90 {
        return None;
    }
    if lead == 0xf4 && second > 0x8f {
        return None;
    }
    if length >= 3 && !is_continuation(input[position + 2]) {
        return None;
    }
    if length == 4 && !is_continuation(input[position + 3]) {
        return None;
    }
    Some(position + length)
}

pub struct Decoded {
    pub bytes: [u8; 4],
    pub length: usize,
    pub next: usize,
}

fn encode_scalar(scalar: u32, next: usize) -> Decoded {
    let mut bytes = [0u8; 4];
    if scalar < 0x80 {
        bytes[0] = scalar as u8;
        return Decoded { bytes, length: 1, next };
    }
    if scalar < 0x800 {
        bytes[0] = (0xc0 | (scalar >> 6)) as u8;
        bytes[1] = (0x80 | (scalar & 0x3f)) as u8;
        return Decoded { bytes, length: 2, next };
    }
    if scalar < 0x10000 {
        bytes[0] = (0xe0 | (scalar >> 12)) as u8;
        bytes[1] = (0x80 | ((scalar >> 6) & 0x3f)) as u8;
        bytes[2] = (0x80 | (scalar & 0x3f)) as u8;
        return Decoded { bytes, length: 3, next };
    }
    bytes[0] = (0xf0 | ((scalar >> 18) & 0x07)) as u8;
    bytes[1] = (0x80 | ((scalar >> 12) & 0x3f)) as u8;
    bytes[2] = (0x80 | ((scalar >> 6) & 0x3f)) as u8;
    bytes[3] = (0x80 | (scalar & 0x3f)) as u8;
    Decoded { bytes, length: 4, next }
}

pub fn decode_escape(raw: &[u8], position: usize) -> Option<Decoded> {
    let end = escape_end(raw, position)?;
    let byte = raw[position + 1];
    if byte == b'u' {
        let first = read_four_hex(raw, position + 2)?;
        if end == position + 6 {
            return Some(encode_scalar(first, end));
        }
        let second = read_four_hex(raw, position + 8)?;
        let scalar = 0x10000 + (((first & 0x3ff) << 10) | (second & 0x3ff));
        return Some(encode_scalar(scalar, end));
    }
    let plain: u32 = if byte == b'b' {
        0x08
    } else if byte == b'f' {
        0x0c
    } else if byte == b'n' {
        0x0a
    } else if byte == b'r' {
        0x0d
    } else if byte == b't' {
        0x09
    } else {
        byte as u32
    };
    Some(encode_scalar(plain, end))
}

pub fn unescape_into(raw: &[u8], output: &mut Vec<u8>) -> bool {
    let original_length = output.len();
    output.reserve(raw.len());
    let mut position = 0;
    while position < raw.len() {
        let byte = raw[position];
        if byte != b'\\' {
            output.push(byte);
            position += 1;
            continue;
        }
        match decode_escape(raw, position) {
            Some(decoded) => {
                let mut index = 0;
                while index < decoded.length {
                    output.push(decoded.bytes[index]);
                    index += 1;
                }
                position = decoded.next;
            }
            None => {
                output.truncate(original_length);
                return false;
            }
        }
    }
    true
}

pub fn escaped_equals(raw: &[u8], plain: &[u8]) -> bool {
    let mut position = 0;
    let mut matched = 0;
    while position < raw.len() {
        let byte = raw[position];
        if byte != b'\\' {
            if matched >= plain.len() || plain[matched] != byte {
                return false;
            }
            matched += 1;
            position += 1;
            continue;
        }
        match decode_escape(raw, position) {
            Some(decoded) => {
                let mut index = 0;
                while index < decoded.length {
                    if matched >= plain.len() || plain[matched] != decoded.bytes[index] {
                        return false;
                    }
                    matched += 1;
                    index += 1;
                }
                position = decoded.next;
            }
            None => return false,
        }
    }
    matched == plain.len()
}

pub fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}
