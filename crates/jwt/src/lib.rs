#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub const SECRET_BYTES: usize = 32;
pub const MAX_IAT_DRIFT_SECONDS: u64 = 60;
pub const EXP_GRACE_SECONDS: u64 = 60;
pub const MAX_TOKEN_BYTES: usize = 2048;
pub const MINTED_HEADER: &[u8] = b"{\"typ\":\"JWT\",\"alg\":\"HS256\"}";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Malformed,
    BadEncoding,
    BadHeader,
    UnsupportedAlgorithm,
    BadSignature,
    BadClaims,
    StaleIat,
    Expired,
    SecretLength,
    SecretDigit,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Claims {
    pub iat: u64,
    pub exp: Option<u64>,
}

fn is_blank(byte: u8) -> bool {
    byte == b' ' || byte == b'\t' || byte == b'\n' || byte == b'\r' || byte == 0x0b || byte == 0x0c
}

fn trim(text: &[u8]) -> &[u8] {
    let mut start: usize = 0;
    let mut end = text.len();
    while start < end && is_blank(text[start]) {
        start += 1;
    }
    while end > start && is_blank(text[end - 1]) {
        end -= 1;
    }
    &text[start..end]
}

pub fn parse_secret(text: &[u8]) -> Result<[u8; 32], Error> {
    let digits = hex::strip_prefix(trim(text));
    if digits.len() != SECRET_BYTES * 2 {
        return Err(Error::SecretLength);
    }
    let mut secret = [0u8; 32];
    match hex::decode_to_slice(digits, &mut secret) {
        Ok(()) => Ok(secret),
        Err(_) => Err(Error::SecretDigit),
    }
}

fn sextet(byte: u8) -> Option<u8> {
    if byte >= b'A' && byte <= b'Z' {
        return Some(byte - b'A');
    }
    if byte >= b'a' && byte <= b'z' {
        return Some(byte - b'a' + 26);
    }
    if byte >= b'0' && byte <= b'9' {
        return Some(byte - b'0' + 52);
    }
    if byte == b'-' {
        return Some(62);
    }
    if byte == b'_' {
        return Some(63);
    }
    None
}

fn symbol(value: u8) -> u8 {
    if value < 26 {
        return b'A' + value;
    }
    if value < 52 {
        return b'a' + (value - 26);
    }
    if value < 62 {
        return b'0' + (value - 52);
    }
    if value == 62 {
        return b'-';
    }
    b'_'
}

pub fn base64url_decode(input: &[u8], out: &mut Vec<u8>) -> bool {
    let tail = input.len() % 4;
    if tail == 1 {
        return false;
    }
    let original = out.len();
    let mut accumulator: u32 = 0;
    let mut bits: u32 = 0;
    let mut index: usize = 0;
    while index < input.len() {
        let value = match sextet(input[index]) {
            Some(value) => value,
            None => {
                out.truncate(original);
                return false;
            }
        };
        accumulator = ((accumulator << 6) | (value as u32)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
        }
        index += 1;
    }
    let leftover = accumulator & ((1u32 << bits) - 1);
    if leftover != 0 {
        out.truncate(original);
        return false;
    }
    true
}

pub fn base64url_encode(input: &[u8], out: &mut Vec<u8>) {
    let mut index: usize = 0;
    while index + 3 <= input.len() {
        let first = input[index];
        let second = input[index + 1];
        let third = input[index + 2];
        out.push(symbol(first >> 2));
        out.push(symbol(((first & 0x03) << 4) | (second >> 4)));
        out.push(symbol(((second & 0x0f) << 2) | (third >> 6)));
        out.push(symbol(third & 0x3f));
        index += 3;
    }
    let rest = input.len() - index;
    if rest == 1 {
        let first = input[index];
        out.push(symbol(first >> 2));
        out.push(symbol((first & 0x03) << 4));
    } else if rest == 2 {
        let first = input[index];
        let second = input[index + 1];
        out.push(symbol(first >> 2));
        out.push(symbol(((first & 0x03) << 4) | (second >> 4)));
        out.push(symbol((second & 0x0f) << 2));
    }
}

pub fn constant_time_equals(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference: u8 = 0;
    let mut index: usize = 0;
    while index < 32 {
        difference |= left[index] ^ right[index];
        index += 1;
    }
    difference == 0
}

pub fn bearer_token(authorization: &[u8]) -> Option<&[u8]> {
    let prefix = b"Bearer ";
    if authorization.len() < prefix.len() {
        return None;
    }
    let mut index: usize = 0;
    while index < prefix.len() {
        if authorization[index] != prefix[index] {
            return None;
        }
        index += 1;
    }
    Some(trim(&authorization[prefix.len()..]))
}

fn dot_after(token: &[u8], start: usize) -> Option<usize> {
    let mut index = start;
    while index < token.len() {
        if token[index] == b'.' {
            return Some(index);
        }
        index += 1;
    }
    None
}

pub fn validate(secret: &[u8; 32], token: &[u8], now: u64) -> Result<Claims, Error> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(Error::Malformed);
    }
    let first_dot = match dot_after(token, 0) {
        Some(at) => at,
        None => return Err(Error::Malformed),
    };
    let second_dot = match dot_after(token, first_dot + 1) {
        Some(at) => at,
        None => return Err(Error::Malformed),
    };
    if dot_after(token, second_dot + 1).is_some() {
        return Err(Error::Malformed);
    }
    let mut header_text: Vec<u8> = Vec::new();
    if !base64url_decode(&token[0..first_dot], &mut header_text) {
        return Err(Error::BadEncoding);
    }
    {
        let header = match json::Document::parse_with_max_depth(header_text.as_slice(), 4) {
            Ok(header) => header,
            Err(_) => return Err(Error::BadHeader),
        };
        let algorithm = match header.root().get(b"alg") {
            Some(algorithm) => algorithm,
            None => return Err(Error::BadHeader),
        };
        if algorithm.kind() != json::Kind::String {
            return Err(Error::BadHeader);
        }
        if !algorithm.str_equals(b"HS256") {
            return Err(Error::UnsupportedAlgorithm);
        }
    }
    let mut signature: Vec<u8> = Vec::new();
    if !base64url_decode(&token[second_dot + 1..], &mut signature) {
        return Err(Error::BadEncoding);
    }
    if signature.len() != 32 {
        return Err(Error::BadSignature);
    }
    let mut presented = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        presented[index] = signature[index];
        index += 1;
    }
    let expected = hmac::hmac_sha256(secret.as_slice(), &token[0..second_dot]);
    if !constant_time_equals(&expected, &presented) {
        return Err(Error::BadSignature);
    }
    let mut claims_text: Vec<u8> = Vec::new();
    if !base64url_decode(&token[first_dot + 1..second_dot], &mut claims_text) {
        return Err(Error::BadEncoding);
    }
    let document = match json::Document::parse_with_max_depth(claims_text.as_slice(), 8) {
        Ok(document) => document,
        Err(_) => return Err(Error::BadClaims),
    };
    let root = document.root();
    let iat = match root.get(b"iat") {
        Some(value) => match value.as_u64() {
            Some(iat) => iat,
            None => return Err(Error::BadClaims),
        },
        None => return Err(Error::BadClaims),
    };
    let exp = match root.get(b"exp") {
        Some(value) => {
            if value.is_null() {
                None
            } else {
                match value.as_u64() {
                    Some(exp) => Some(exp),
                    None => return Err(Error::BadClaims),
                }
            }
        }
        None => None,
    };
    let drift = if now >= iat { now - iat } else { iat - now };
    if drift > MAX_IAT_DRIFT_SECONDS {
        return Err(Error::StaleIat);
    }
    match exp {
        Some(exp) => {
            if exp.saturating_add(EXP_GRACE_SECONDS) < now {
                return Err(Error::Expired);
            }
        }
        None => {}
    }
    Ok(Claims { iat, exp })
}

pub fn mint(secret: &[u8; 32], iat: u64, out: &mut Vec<u8>) {
    let start = out.len();
    base64url_encode(MINTED_HEADER, out);
    out.push(b'.');
    let mut claims = json::Writer::new();
    claims.begin_object();
    claims.key(b"iat");
    claims.number_u64(iat);
    claims.end_object();
    base64url_encode(claims.as_slice(), out);
    let signature = hmac::hmac_sha256(secret.as_slice(), &out[start..]);
    out.push(b'.');
    base64url_encode(signature.as_slice(), out);
}
