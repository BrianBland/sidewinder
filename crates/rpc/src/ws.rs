use crate::connection::Cors;

pub const OPCODE_CONTINUATION: u8 = 0x0;
pub const OPCODE_TEXT: u8 = 0x1;
pub const OPCODE_BINARY: u8 = 0x2;
pub const OPCODE_CLOSE: u8 = 0x8;
pub const OPCODE_PING: u8 = 0x9;
pub const OPCODE_PONG: u8 = 0xA;

pub const CLOSE_NORMAL: u16 = 1000;
pub const CLOSE_GOING_AWAY: u16 = 1001;
pub const CLOSE_PROTOCOL_ERROR: u16 = 1002;
pub const CLOSE_UNSUPPORTED_DATA: u16 = 1003;
pub const CLOSE_INVALID_DATA: u16 = 1007;
pub const CLOSE_POLICY_VIOLATION: u16 = 1008;
pub const CLOSE_MESSAGE_TOO_BIG: u16 = 1009;

pub const MAX_CONTROL_PAYLOAD: usize = 125;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const BASE64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub mask: Option<[u8; 4]>,
    pub payload_start: usize,
    pub payload_end: usize,
    pub total_len: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameStep {
    NeedMore,
    Frame(Frame),
    Error(u16),
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    let mut index: usize = 0;
    while index < 16 {
        let at = index * 4;
        w[index] = u32::from_be_bytes([block[at], block[at + 1], block[at + 2], block[at + 3]]);
        index += 1;
    }
    while index < 80 {
        w[index] = (w[index - 3] ^ w[index - 8] ^ w[index - 14] ^ w[index - 16]).rotate_left(1);
        index += 1;
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut round: usize = 0;
    while round < 80 {
        let (f, k) = if round < 20 {
            ((b & c) | ((!b) & d), 0x5A827999u32)
        } else if round < 40 {
            (b ^ c ^ d, 0x6ED9EBA1u32)
        } else if round < 60 {
            ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32)
        } else {
            (b ^ c ^ d, 0xCA62C1D6u32)
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(w[round]);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
        round += 1;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

fn sha1_for_ws_accept_key_not_for_security(input: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut offset: usize = 0;
    while offset + 64 <= input.len() {
        let mut block = [0u8; 64];
        block.copy_from_slice(&input[offset..offset + 64]);
        sha1_compress(&mut state, &block);
        offset += 64;
    }
    let rem = input.len() - offset;
    let mut tail = [0u8; 64];
    tail[0..rem].copy_from_slice(&input[offset..input.len()]);
    tail[rem] = 0x80;
    if rem >= 56 {
        sha1_compress(&mut state, &tail);
        tail = [0u8; 64];
    }
    let bit_len = (input.len() as u64).wrapping_mul(8).to_be_bytes();
    tail[56..64].copy_from_slice(&bit_len);
    sha1_compress(&mut state, &tail);
    let mut out = [0u8; 20];
    let mut index: usize = 0;
    while index < 5 {
        let bytes = state[index].to_be_bytes();
        let at = index * 4;
        out[at] = bytes[0];
        out[at + 1] = bytes[1];
        out[at + 2] = bytes[2];
        out[at + 3] = bytes[3];
        index += 1;
    }
    out
}

fn base64_sextet(byte: u8) -> Option<u8> {
    if byte >= b'A' && byte <= b'Z' {
        return Some(byte - b'A');
    }
    if byte >= b'a' && byte <= b'z' {
        return Some(byte - b'a' + 26);
    }
    if byte >= b'0' && byte <= b'9' {
        return Some(byte - b'0' + 52);
    }
    if byte == b'+' {
        return Some(62);
    }
    if byte == b'/' {
        return Some(63);
    }
    None
}

pub fn is_valid_ws_key(key: &[u8]) -> bool {
    if key.len() != 24 {
        return false;
    }
    if key[22] != b'=' || key[23] != b'=' {
        return false;
    }
    let mut index: usize = 0;
    while index < 22 {
        match base64_sextet(key[index]) {
            Some(value) => {
                if index == 21 && (value & 0x0f) != 0 {
                    return false;
                }
            }
            None => return false,
        }
        index += 1;
    }
    true
}

fn base64_encode_20(digest: &[u8; 20]) -> [u8; 28] {
    let mut out = [b'='; 28];
    let mut src: usize = 0;
    let mut dst: usize = 0;
    while src < 18 {
        let b0 = digest[src] as usize;
        let b1 = digest[src + 1] as usize;
        let b2 = digest[src + 2] as usize;
        out[dst] = BASE64_ALPHABET[b0 >> 2];
        out[dst + 1] = BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
        out[dst + 2] = BASE64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
        out[dst + 3] = BASE64_ALPHABET[b2 & 0x3f];
        src += 3;
        dst += 4;
    }
    let b0 = digest[18] as usize;
    let b1 = digest[19] as usize;
    out[24] = BASE64_ALPHABET[b0 >> 2];
    out[25] = BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    out[26] = BASE64_ALPHABET[(b1 & 0x0f) << 2];
    out[27] = b'=';
    out
}

pub fn accept_key(client_key: &[u8]) -> [u8; 28] {
    let mut combined: Vec<u8> = Vec::with_capacity(client_key.len() + WS_GUID.len());
    combined.extend_from_slice(client_key);
    combined.extend_from_slice(WS_GUID);
    let digest = sha1_for_ws_accept_key_not_for_security(combined.as_slice());
    base64_encode_20(&digest)
}

fn same_origin(host: &[u8], origin: &[u8]) -> bool {
    if host.is_empty() {
        return false;
    }
    let authority = if origin.len() > 7 && http::equals_ignore_case(&origin[0..7], b"http://") {
        &origin[7..]
    } else if origin.len() > 8 && http::equals_ignore_case(&origin[0..8], b"https://") {
        &origin[8..]
    } else {
        return false;
    };
    http::equals_ignore_case(authority, host)
}

pub fn origin_allowed(cors: Cors, host: &[u8], origin: Option<&[u8]>) -> bool {
    match origin {
        None => true,
        Some(origin) => match cors {
            Cors::Any => true,
            Cors::Origin { .. } => cors.matches_origin(origin),
            Cors::Off => same_origin(host, origin),
        },
    }
}

pub fn is_valid_utf8(bytes: &[u8]) -> bool {
    let mut index: usize = 0;
    while index < bytes.len() {
        let b0 = bytes[index];
        if b0 <= 0x7f {
            index += 1;
        } else if b0 >= 0xc2 && b0 <= 0xdf {
            if index + 1 >= bytes.len() {
                return false;
            }
            let b1 = bytes[index + 1];
            if (b1 & 0xc0) != 0x80 {
                return false;
            }
            index += 2;
        } else if b0 == 0xe0 {
            if index + 2 >= bytes.len() {
                return false;
            }
            let b1 = bytes[index + 1];
            let b2 = bytes[index + 2];
            if b1 < 0xa0 || b1 > 0xbf || (b2 & 0xc0) != 0x80 {
                return false;
            }
            index += 3;
        } else if (b0 >= 0xe1 && b0 <= 0xec) || b0 == 0xee || b0 == 0xef {
            if index + 2 >= bytes.len() {
                return false;
            }
            let b1 = bytes[index + 1];
            let b2 = bytes[index + 2];
            if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 {
                return false;
            }
            index += 3;
        } else if b0 == 0xed {
            if index + 2 >= bytes.len() {
                return false;
            }
            let b1 = bytes[index + 1];
            let b2 = bytes[index + 2];
            if b1 < 0x80 || b1 > 0x9f || (b2 & 0xc0) != 0x80 {
                return false;
            }
            index += 3;
        } else if b0 == 0xf0 {
            if index + 3 >= bytes.len() {
                return false;
            }
            let b1 = bytes[index + 1];
            let b2 = bytes[index + 2];
            let b3 = bytes[index + 3];
            if b1 < 0x90 || b1 > 0xbf || (b2 & 0xc0) != 0x80 || (b3 & 0xc0) != 0x80 {
                return false;
            }
            index += 4;
        } else if b0 >= 0xf1 && b0 <= 0xf3 {
            if index + 3 >= bytes.len() {
                return false;
            }
            let b1 = bytes[index + 1];
            let b2 = bytes[index + 2];
            let b3 = bytes[index + 3];
            if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 || (b3 & 0xc0) != 0x80 {
                return false;
            }
            index += 4;
        } else if b0 == 0xf4 {
            if index + 3 >= bytes.len() {
                return false;
            }
            let b1 = bytes[index + 1];
            let b2 = bytes[index + 2];
            let b3 = bytes[index + 3];
            if b1 < 0x80 || b1 > 0x8f || (b2 & 0xc0) != 0x80 || (b3 & 0xc0) != 0x80 {
                return false;
            }
            index += 4;
        } else {
            return false;
        }
    }
    true
}

pub fn is_valid_close_code(code: u16) -> bool {
    (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1011) || (code >= 3000 && code <= 4999)
}

fn is_valid_opcode(opcode: u8) -> bool {
    opcode == OPCODE_CONTINUATION
        || opcode == OPCODE_TEXT
        || opcode == OPCODE_BINARY
        || opcode == OPCODE_CLOSE
        || opcode == OPCODE_PING
        || opcode == OPCODE_PONG
}

pub fn is_control_opcode(opcode: u8) -> bool {
    (opcode & 0x08) != 0
}

pub fn parse_frame(input: &[u8], max_payload: usize, require_mask: bool) -> FrameStep {
    if input.len() < 2 {
        return FrameStep::NeedMore;
    }
    let b0 = input[0];
    let b1 = input[1];
    let fin = (b0 & 0x80) != 0;
    let rsv = b0 & 0x70;
    let opcode = b0 & 0x0f;
    if rsv != 0 || !is_valid_opcode(opcode) {
        return FrameStep::Error(CLOSE_PROTOCOL_ERROR);
    }
    let masked = (b1 & 0x80) != 0;
    if require_mask && !masked {
        return FrameStep::Error(CLOSE_PROTOCOL_ERROR);
    }
    let len7 = (b1 & 0x7f) as usize;
    if is_control_opcode(opcode) && (!fin || len7 > MAX_CONTROL_PAYLOAD) {
        return FrameStep::Error(CLOSE_PROTOCOL_ERROR);
    }
    let (header_len, payload_len): (usize, u64) = if len7 < 126 {
        (2, len7 as u64)
    } else if len7 == 126 {
        if input.len() < 4 {
            return FrameStep::NeedMore;
        }
        let extended = u16::from_be_bytes([input[2], input[3]]) as u64;
        if extended < 126 {
            return FrameStep::Error(CLOSE_PROTOCOL_ERROR);
        }
        (4, extended)
    } else {
        if input.len() < 10 {
            return FrameStep::NeedMore;
        }
        let extended = u64::from_be_bytes([
            input[2], input[3], input[4], input[5], input[6], input[7], input[8], input[9],
        ]);
        if (extended >> 63) != 0 || extended < 65536 {
            return FrameStep::Error(CLOSE_PROTOCOL_ERROR);
        }
        (10, extended)
    };
    if !is_control_opcode(opcode) && payload_len > max_payload as u64 {
        return FrameStep::Error(CLOSE_MESSAGE_TOO_BIG);
    }
    let mask_len: usize = if masked { 4 } else { 0 };
    let payload_start = header_len + mask_len;
    let total_len = payload_start + payload_len as usize;
    if input.len() < total_len {
        return FrameStep::NeedMore;
    }
    let mask = if masked {
        Some([input[header_len], input[header_len + 1], input[header_len + 2], input[header_len + 3]])
    } else {
        None
    };
    FrameStep::Frame(Frame { fin, opcode, mask, payload_start, payload_end: total_len, total_len })
}

pub fn unmask_into(src: &[u8], mask: Option<[u8; 4]>, out: &mut Vec<u8>) {
    match mask {
        None => out.extend_from_slice(src),
        Some(key) => {
            out.reserve(src.len());
            let mut index: usize = 0;
            while index < src.len() {
                out.push(src[index] ^ key[index & 3]);
                index += 1;
            }
        }
    }
}

pub fn frame_header_len(payload_len: usize) -> usize {
    if payload_len < 126 {
        2
    } else if payload_len <= 65535 {
        4
    } else {
        10
    }
}

pub fn write_frame_head(out: &mut Vec<u8>, fin: bool, opcode: u8, payload_len: usize) {
    let first = (if fin { 0x80 } else { 0 }) | (opcode & 0x0f);
    out.push(first);
    if payload_len < 126 {
        out.push(payload_len as u8);
    } else if payload_len <= 65535 {
        out.push(126);
        let bytes = (payload_len as u16).to_be_bytes();
        out.extend_from_slice(&bytes);
    } else {
        out.push(127);
        let bytes = (payload_len as u64).to_be_bytes();
        out.extend_from_slice(&bytes);
    }
}

pub fn write_control_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) {
    let len = if payload.len() > MAX_CONTROL_PAYLOAD { MAX_CONTROL_PAYLOAD } else { payload.len() };
    write_frame_head(out, true, opcode, len);
    out.extend_from_slice(&payload[0..len]);
}

pub fn write_close_frame(out: &mut Vec<u8>, code: u16) {
    let bytes = code.to_be_bytes();
    write_frame_head(out, true, OPCODE_CLOSE, 2);
    out.extend_from_slice(&bytes);
}

#[cfg(test)]
pub fn sha1_digest_for_test(input: &[u8]) -> [u8; 20] {
    sha1_for_ws_accept_key_not_for_security(input)
}
