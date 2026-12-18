use crate::U256;

#[inline]
fn hex_digit_value(byte: u8) -> Option<u64> {
    if byte >= b'0' && byte <= b'9' {
        Some((byte - b'0') as u64)
    } else if byte >= b'a' && byte <= b'f' {
        Some((byte - b'a') as u64 + 10)
    } else if byte >= b'A' && byte <= b'F' {
        Some((byte - b'A') as u64 + 10)
    } else {
        None
    }
}

impl U256 {
    pub fn from_dec_str(text: &str) -> Option<U256> {
        let bytes = text.as_bytes();
        let length = bytes.len();
        if length == 0 {
            return None;
        }
        let mut value = U256::ZERO;
        let mut index = 0usize;
        while index < length {
            let byte = bytes[index];
            if byte < b'0' || byte > b'9' {
                return None;
            }
            let (scaled, carry) = value.mul_u64(10);
            if carry != 0 {
                return None;
            }
            let (sum, overflowed) = scaled.overflowing_add(U256::from_u64((byte - b'0') as u64));
            if overflowed {
                return None;
            }
            value = sum;
            index += 1;
        }
        Some(value)
    }

    pub fn from_hex_str(text: &str) -> Option<U256> {
        let bytes = text.as_bytes();
        let length = bytes.len();
        let mut start = 0usize;
        if length >= 2 && bytes[0] == b'0' && (bytes[1] == b'x' || bytes[1] == b'X') {
            start = 2;
        }
        let digits = length - start;
        if digits == 0 || digits > 64 {
            return None;
        }
        let mut limbs = [0u64; 4];
        let mut index = 0usize;
        while index < digits {
            let value = match hex_digit_value(bytes[length - 1 - index]) {
                Some(value) => value,
                None => return None,
            };
            let shift = ((index % 16) * 4) as u32;
            limbs[index / 16] |= value << shift;
            index += 1;
        }
        Some(U256(limbs))
    }
}
