use crate::compress;
use crate::decompress;
use crate::max_compressed_len;

pub const MAX_CHUNK_BYTES: usize = 65536;
const IDENTIFIER: [u8; 10] = [0xff, 6, 0, 0, b's', b'N', b'a', b'P', b'p', b'Y'];
const COMPRESSED: u8 = 0;
const PLAIN: u8 = 1;
const FIRST_SKIPPABLE: u8 = 0x80;
const CASTAGNOLI: u32 = 0x82f6_3b78;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    Identifier,
    Kind,
    Length,
    Checksum,
    Corrupt,
    Overlong,
}

const fn table() -> [u32; 256] {
    let mut out = [0u32; 256];
    let mut index: usize = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit: usize = 0;
        while bit < 8 {
            value = if value & 1 == 1 { value >> 1 ^ CASTAGNOLI } else { value >> 1 };
            bit += 1;
        }
        out[index] = value;
        index += 1;
    }
    out
}

const TABLE: [u32; 256] = table();

pub fn checksum(bytes: &[u8]) -> u32 {
    let mut value: u32 = 0xffff_ffff;
    let mut index: usize = 0;
    while index < bytes.len() {
        value = value >> 8 ^ TABLE[((value ^ bytes[index] as u32) & 0xff) as usize];
        index += 1;
    }
    let plain = !value;
    plain.rotate_right(15).wrapping_add(0xa282_ead8)
}

pub fn encode(input: &[u8], output: &mut Vec<u8>) {
    output.extend_from_slice(IDENTIFIER.as_slice());
    let mut at: usize = 0;
    while at < input.len() {
        let end = if input.len() - at > MAX_CHUNK_BYTES { at + MAX_CHUNK_BYTES } else { input.len() };
        let plain = &input[at..end];
        let mut packed: Vec<u8> = Vec::with_capacity(max_compressed_len(plain.len()));
        let smaller = compress(plain, &mut packed).is_ok() && packed.len() < plain.len();
        let body = if smaller { packed.as_slice() } else { plain };
        let length = (body.len() + 4).to_le_bytes();
        output.push(if smaller { COMPRESSED } else { PLAIN });
        output.extend_from_slice(&length[0..3]);
        output.extend_from_slice(checksum(plain).to_le_bytes().as_slice());
        output.extend_from_slice(body);
        at = end;
    }
}

pub struct Decoder {
    pub plain: Vec<u8>,
    wanted: usize,
    named: bool,
    skipped: usize,
}

impl Decoder {
    pub fn new(wanted: usize) -> Decoder {
        Decoder { plain: Vec::new(), wanted: wanted, named: false, skipped: 0 }
    }

    pub fn is_done(&self) -> bool {
        self.named && self.plain.len() == self.wanted
    }

    pub fn feed(&mut self, input: &[u8]) -> Result<usize, FrameError> {
        let mut at: usize = 0;
        while !self.is_done() && input.len() - at >= 4 {
            let kind = input[at];
            let length = input[at + 1] as usize | (input[at + 2] as usize) << 8 | (input[at + 3] as usize) << 16;
            if !self.named {
                if length != 6 || kind != IDENTIFIER[0] {
                    return Err(FrameError::Identifier);
                }
            } else if kind == COMPRESSED || kind == PLAIN {
                if length < 4 || length > 4 + max_compressed_len(MAX_CHUNK_BYTES) {
                    return Err(FrameError::Length);
                }
            } else if kind < FIRST_SKIPPABLE {
                return Err(FrameError::Kind);
            } else if self.skipped >= 16 || length > 256 {
                return Err(FrameError::Overlong);
            }
            if input.len() - at - 4 < length {
                break;
            }
            let body = &input[at + 4..at + 4 + length];
            if !self.named {
                self.identify(body)?;
            } else if kind == COMPRESSED || kind == PLAIN {
                self.take(kind, body)?;
            } else {
                self.skipped += 1;
                if kind == IDENTIFIER[0] {
                    self.identify(body)?;
                }
            }
            at += 4 + length;
        }
        Ok(at)
    }

    fn identify(&mut self, body: &[u8]) -> Result<(), FrameError> {
        if body.len() != 6 {
            return Err(FrameError::Identifier);
        }
        let mut index: usize = 0;
        while index < 6 {
            if body[index] != IDENTIFIER[4 + index] {
                return Err(FrameError::Identifier);
            }
            index += 1;
        }
        self.named = true;
        Ok(())
    }

    fn take(&mut self, kind: u8, body: &[u8]) -> Result<(), FrameError> {
        let expected = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let left = self.wanted - self.plain.len();
        let most = if left < MAX_CHUNK_BYTES { left } else { MAX_CHUNK_BYTES };
        let before = self.plain.len();
        if kind == PLAIN {
            if body.len() - 4 > most {
                return Err(FrameError::Overlong);
            }
            self.plain.extend_from_slice(&body[4..]);
        } else {
            let mut chunk: Vec<u8> = Vec::new();
            if decompress(&body[4..], most, &mut chunk).is_err() {
                return Err(FrameError::Corrupt);
            }
            self.plain.extend_from_slice(chunk.as_slice());
        }
        if self.plain.len() == before {
            return Err(FrameError::Corrupt);
        }
        if checksum(&self.plain[before..]) != expected { Err(FrameError::Checksum) } else { Ok(()) }
    }
}
