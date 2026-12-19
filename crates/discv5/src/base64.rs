const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn value_of(symbol: u8) -> Option<u32> {
    if symbol >= b'A' && symbol <= b'Z' {
        return Some((symbol - b'A') as u32);
    }
    if symbol >= b'a' && symbol <= b'z' {
        return Some((symbol - b'a') as u32 + 26);
    }
    if symbol >= b'0' && symbol <= b'9' {
        return Some((symbol - b'0') as u32 + 52);
    }
    if symbol == b'-' {
        return Some(62);
    }
    if symbol == b'_' {
        return Some(63);
    }
    None
}

pub fn encode_url(input: &[u8], out: &mut Vec<u8>) {
    let total = input.len();
    let mut at: usize = 0;
    while at < total {
        let available = total - at;
        let first = input[at] as u32;
        let second = if available > 1 { input[at + 1] as u32 } else { 0 };
        let third = if available > 2 { input[at + 2] as u32 } else { 0 };
        let group = (first << 16) | (second << 8) | third;
        out.push(ALPHABET[((group >> 18) & 63) as usize]);
        out.push(ALPHABET[((group >> 12) & 63) as usize]);
        if available > 1 {
            out.push(ALPHABET[((group >> 6) & 63) as usize]);
        }
        if available > 2 {
            out.push(ALPHABET[(group & 63) as usize]);
        }
        at += 3;
    }
}

pub fn decode_url(input: &[u8], out: &mut Vec<u8>) -> bool {
    let total = input.len();
    if total % 4 == 1 {
        return false;
    }
    let mut at: usize = 0;
    while at < total {
        let available = if total - at < 4 { total - at } else { 4 };
        let mut group: u32 = 0;
        let mut index: usize = 0;
        while index < 4 {
            group <<= 6;
            if index < available {
                match value_of(input[at + index]) {
                    Some(value) => group |= value,
                    None => return false,
                }
            }
            index += 1;
        }
        if available == 4 {
            out.push((group >> 16) as u8);
            out.push((group >> 8) as u8);
            out.push(group as u8);
        } else if available == 3 {
            if (group & 0xff) != 0 {
                return false;
            }
            out.push((group >> 16) as u8);
            out.push((group >> 8) as u8);
        } else {
            if (group & 0xffff) != 0 {
                return false;
            }
            out.push((group >> 16) as u8);
        }
        at += 4;
    }
    true
}
