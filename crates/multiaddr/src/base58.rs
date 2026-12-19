use crate::Error;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn digit_value(character: u8) -> Option<u32> {
    for index in 0..58 {
        if ALPHABET[index] == character {
            return Some(index as u32);
        }
    }
    None
}

pub fn encode(input: &[u8], out: &mut Vec<u8>) {
    let mut zeros = 0;
    while zeros < input.len() && input[zeros] == 0 {
        zeros += 1;
    }
    let mut digits: Vec<u8> = Vec::new();
    for index in zeros..input.len() {
        let mut carry = input[index] as u32;
        for position in 0..digits.len() {
            let value = (digits[position] as u32) * 256 + carry;
            digits[position] = (value % 58) as u8;
            carry = value / 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    for _ in 0..zeros {
        out.push(ALPHABET[0]);
    }
    let mut position = digits.len();
    while position > 0 {
        position -= 1;
        out.push(ALPHABET[digits[position] as usize]);
    }
}

pub fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let mut zeros = 0;
    while zeros < input.len() && input[zeros] == ALPHABET[0] {
        zeros += 1;
    }
    let mut bytes: Vec<u8> = Vec::new();
    for index in zeros..input.len() {
        let mut carry = match digit_value(input[index]) {
            Some(value) => value,
            None => return Err(Error::InvalidBase58),
        };
        for position in 0..bytes.len() {
            let value = (bytes[position] as u32) * 58 + carry;
            bytes[position] = value as u8;
            carry = value >> 8;
        }
        while carry > 0 {
            bytes.push(carry as u8);
            carry >>= 8;
        }
    }
    for _ in 0..zeros {
        out.push(0);
    }
    let mut position = bytes.len();
    while position > 0 {
        position -= 1;
        out.push(bytes[position]);
    }
    Ok(())
}
