const PAIRS: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
const HEX: &[u8; 16] = b"0123456789abcdef";
const TEN_19: u64 = 10_000_000_000_000_000_000;
const NOT_A_DIGIT: u8 = 255;

pub fn put_decimal(out: &mut Vec<u8>, number: u64) {
    let mut digits = [0u8; 20];
    let mut at: usize = 20;
    let mut value = number;
    while value >= 100 {
        let pair = (value % 100) as usize * 2;
        value /= 100;
        at = at.saturating_sub(2);
        digits[at] = PAIRS[pair];
        digits[at + 1] = PAIRS[pair + 1];
    }
    if value >= 10 {
        let pair = value as usize * 2;
        at = at.saturating_sub(2);
        digits[at] = PAIRS[pair];
        digits[at + 1] = PAIRS[pair + 1];
    } else {
        at = at.saturating_sub(1);
        digits[at] = b'0' + value as u8;
    }
    out.extend_from_slice(&digits[at..]);
}

pub fn put_quoted_decimal(out: &mut Vec<u8>, number: u64) {
    out.push(b'"');
    put_decimal(out, number);
    out.push(b'"');
}

fn put_padded(out: &mut Vec<u8>, number: u64) {
    let mut digits = [b'0'; 19];
    let mut at: usize = 19;
    let mut value = number;
    while at > 0 {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    out.extend_from_slice(&digits);
}

pub fn limbs_of(bytes: &[u8]) -> Option<[u64; 4]> {
    if bytes.len() > 32 || bytes.len() % 8 != 0 {
        return None;
    }
    let mut limbs = [0u64; 4];
    let mut limb: usize = 0;
    while limb < 4 && limb * 8 + 8 <= bytes.len() {
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[limb * 8..limb * 8 + 8]);
        limbs[limb] = u64::from_le_bytes(word);
        limb += 1;
    }
    Some(limbs)
}

pub fn put_wide(out: &mut Vec<u8>, bytes: &[u8]) -> bool {
    let mut limbs = match limbs_of(bytes) {
        Some(limbs) => limbs,
        None => return false,
    };
    let mut parts = [0u64; 5];
    let mut count: usize = 0;
    while limbs[1] != 0 || limbs[2] != 0 || limbs[3] != 0 {
        let mut rest: u64 = 0;
        let mut limb: usize = 4;
        while limb > 0 {
            limb -= 1;
            let whole = ((rest as u128) << 64) | limbs[limb] as u128;
            limbs[limb] = (whole / TEN_19 as u128) as u64;
            rest = (whole % TEN_19 as u128) as u64;
        }
        match parts.get_mut(count) {
            Some(part) => *part = rest,
            None => return false,
        }
        count += 1;
    }
    if limbs[0] >= TEN_19 {
        match parts.get_mut(count) {
            Some(part) => *part = limbs[0] % TEN_19,
            None => return false,
        }
        count += 1;
        limbs[0] /= TEN_19;
    }
    put_decimal(out, limbs[0]);
    while count > 0 {
        count -= 1;
        put_padded(out, parts[count]);
    }
    true
}

fn spread(word: u32) -> u64 {
    let mut lanes = word as u64;
    lanes = (lanes | (lanes << 16)) & 0x0000_ffff_0000_ffff;
    lanes = (lanes | (lanes << 8)) & 0x00ff_00ff_00ff_00ff;
    let nibbles = ((lanes >> 4) & 0x000f_000f_000f_000f) | ((lanes & 0x000f_000f_000f_000f) << 8);
    let letters = (nibbles.wrapping_add(0x0606_0606_0606_0606) >> 4) & 0x0101_0101_0101_0101;
    nibbles.wrapping_add(0x3030_3030_3030_3030).wrapping_add(letters.wrapping_mul(39))
}

pub fn put_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    let start = out.len();
    out.resize((start + 2).saturating_add(2 * bytes.len()), b'0');
    out[start + 1] = b'x';
    let digits = &mut out[start + 2..];
    let mut at: usize = 0;
    while at + 4 <= bytes.len() {
        let word = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        digits[2 * at..2 * at + 8].copy_from_slice(&spread(word).to_le_bytes());
        at += 4;
    }
    while at < bytes.len() {
        digits[2 * at] = HEX[(bytes[at] >> 4) as usize];
        digits[2 * at + 1] = HEX[(bytes[at] & 15) as usize];
        at += 1;
    }
}

pub fn put_quoted_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'"');
    put_hex(out, bytes);
    out.push(b'"');
}

pub fn decimal(text: &[u8]) -> Option<u64> {
    let digits = if !text.is_empty() && text[0] == b'+' { &text[1..] } else { text };
    if digits.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    let mut at: usize = 0;
    while at < digits.len() {
        let digit = digits[at].wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(digit as u64)?;
        at += 1;
    }
    Some(value)
}

pub fn wide(text: &[u8], width: usize) -> Option<[u8; 32]> {
    if text.is_empty() || width > 32 {
        return None;
    }
    let mut limbs = [0u64; 4];
    let mut at: usize = 0;
    while at < text.len() {
        let digit = text[at].wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        let mut carry = digit as u128;
        let mut limb: usize = 0;
        while limb < 4 {
            let whole = (limbs[limb] as u128).wrapping_mul(10).wrapping_add(carry);
            limbs[limb] = whole as u64;
            carry = whole >> 64;
            limb += 1;
        }
        if carry != 0 {
            return None;
        }
        at += 1;
    }
    let mut out = [0u8; 32];
    let mut limb: usize = 0;
    while limb < 4 {
        out[limb * 8..limb * 8 + 8].copy_from_slice(&limbs[limb].to_le_bytes());
        limb += 1;
    }
    let mut over = width;
    while over < 32 {
        if out[over] != 0 {
            return None;
        }
        over += 1;
    }
    Some(out)
}

fn nibble(letter: u8) -> u8 {
    if letter.wrapping_sub(b'0') < 10 {
        letter - b'0'
    } else if letter.wrapping_sub(b'a') < 6 {
        letter - b'a' + 10
    } else if letter.wrapping_sub(b'A') < 6 {
        letter - b'A' + 10
    } else {
        NOT_A_DIGIT
    }
}

pub fn hex_length(text: &[u8]) -> Option<usize> {
    if text.len() < 2 || text[0] != b'0' || text[1] != b'x' || text.len() % 2 != 0 {
        return None;
    }
    Some(text.len() / 2 - 1)
}

pub fn hex_into(text: &[u8], out: &mut Vec<u8>) -> bool {
    let length = match hex_length(text) {
        Some(length) => length,
        None => return false,
    };
    let start = out.len();
    out.reserve(length);
    let mut at: usize = 2;
    while at + 1 < text.len() {
        let high = nibble(text[at]);
        let low = nibble(text[at + 1]);
        if high == NOT_A_DIGIT || low == NOT_A_DIGIT {
            out.truncate(start);
            return false;
        }
        out.push(high << 4 | low);
        at += 2;
    }
    true
}
