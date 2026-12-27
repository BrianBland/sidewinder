use crate::Error;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn encode(input: &[u8], out: &mut Vec<u8>) {
    let mut at: usize = 0;
    while input.len() - at >= 3 {
        let group = ((input[at] as u32) << 16) | ((input[at + 1] as u32) << 8) | (input[at + 2] as u32);
        out.push(ALPHABET[((group >> 18) & 63) as usize]);
        out.push(ALPHABET[((group >> 12) & 63) as usize]);
        out.push(ALPHABET[((group >> 6) & 63) as usize]);
        out.push(ALPHABET[(group & 63) as usize]);
        at += 3;
    }
    let left = input.len() - at;
    if left == 1 {
        let group = (input[at] as u32) << 16;
        out.push(ALPHABET[((group >> 18) & 63) as usize]);
        out.push(ALPHABET[((group >> 12) & 63) as usize]);
    } else if left == 2 {
        let group = ((input[at] as u32) << 16) | ((input[at + 1] as u32) << 8);
        out.push(ALPHABET[((group >> 18) & 63) as usize]);
        out.push(ALPHABET[((group >> 12) & 63) as usize]);
        out.push(ALPHABET[((group >> 6) & 63) as usize]);
    }
}

fn sextet(symbol: u8) -> Result<u32, Error> {
    if symbol >= b'A' && symbol <= b'Z' {
        Ok((symbol - b'A') as u32)
    } else if symbol >= b'a' && symbol <= b'z' {
        Ok((symbol - b'a') as u32 + 26)
    } else if symbol >= b'0' && symbol <= b'9' {
        Ok((symbol - b'0') as u32 + 52)
    } else if symbol == b'-' {
        Ok(62)
    } else if symbol == b'_' {
        Ok(63)
    } else {
        Err(Error::InvalidBase64)
    }
}

pub fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let left = input.len() % 4;
    if left == 1 {
        return Err(Error::InvalidBase64);
    }
    let whole = input.len() - left;
    let mut at: usize = 0;
    while whole - at >= 4 {
        let group = (sextet(input[at])? << 18)
            | (sextet(input[at + 1])? << 12)
            | (sextet(input[at + 2])? << 6)
            | sextet(input[at + 3])?;
        out.push((group >> 16) as u8);
        out.push((group >> 8) as u8);
        out.push(group as u8);
        at += 4;
    }
    if left == 2 {
        let group = (sextet(input[whole])? << 18) | (sextet(input[whole + 1])? << 12);
        if (group & 0xffff) != 0 {
            return Err(Error::InvalidBase64);
        }
        out.push((group >> 16) as u8);
    } else if left == 3 {
        let group = (sextet(input[whole])? << 18) | (sextet(input[whole + 1])? << 12) | (sextet(input[whole + 2])? << 6);
        if (group & 0xff) != 0 {
            return Err(Error::InvalidBase64);
        }
        out.push((group >> 16) as u8);
        out.push((group >> 8) as u8);
    }
    Ok(())
}
