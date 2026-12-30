use u256::U256;

use crate::words::put_quantity;

const ERROR: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];
const PANIC: [u8; 4] = [0x4e, 0x48, 0x7b, 0x71];

fn word_at(data: &[u8], offset: usize) -> Option<U256> {
    let end = offset.checked_add(32)?;
    if end > data.len() { None } else { Some(U256::from_be_slice(&data[offset..end])) }
}

fn panic_text(code: u64) -> &'static [u8] {
    match code {
        0x00 => b"generic panic",
        0x01 => b"assert(false)",
        0x11 => b"arithmetic underflow or overflow",
        0x12 => b"division or modulo by zero",
        0x21 => b"enum overflow",
        0x22 => b"invalid encoded storage byte array accessed",
        0x31 => b"out-of-bounds array access; popping on an empty array",
        0x32 => b"out-of-bounds access of an array or bytesN",
        0x41 => b"out of memory",
        0x51 => b"uninitialized function",
        _ => b"",
    }
}

fn sequence_len(text: &[u8]) -> usize {
    let Some(&first) = text.first() else {
        return 0;
    };
    if first < 0x80 {
        return 1;
    }
    let (len, low, high) = match first {
        0xc2..=0xdf => (2, 0x80, 0xbf),
        0xe0 => (3, 0xa0, 0xbf),
        0xed => (3, 0x80, 0x9f),
        0xe1..=0xef => (3, 0x80, 0xbf),
        0xf0 => (4, 0x90, 0xbf),
        0xf1..=0xf3 => (4, 0x80, 0xbf),
        0xf4 => (4, 0x80, 0x8f),
        _ => return 0,
    };
    if text.len() < len || text[1] < low || text[1] > high {
        return 0;
    }
    let mut at = 2;
    while at < len {
        if text[at] & 0xc0 != 0x80 {
            return 0;
        }
        at += 1;
    }
    len
}

pub fn put_text(out: &mut Vec<u8>, text: &[u8]) {
    let mut at = 0;
    while at < text.len() {
        let len = sequence_len(&text[at..]);
        if len == 0 {
            out.extend_from_slice(&[0xef, 0xbf, 0xbd]);
            at += 1;
        } else {
            let end = at.saturating_add(len);
            if let Some(slice) = text.get(at..end) {
                out.extend_from_slice(slice);
            }
            at = end;
        }
    }
}

pub fn revert_reason(output: &[u8]) -> Vec<u8> {
    let mut reason = Vec::new();
    if output.len() < 4 {
        return reason;
    }
    let data = &output[4..];
    if output[..4] == ERROR {
        let Some(offset) = word_at(data, 0) else {
            return reason;
        };
        if !offset.fits_u64() || offset.low_u64() > data.len() as u64 {
            return reason;
        }
        let start = offset.low_u64() as usize;
        let Some(len) = word_at(data, start) else {
            return reason;
        };
        let Some(start) = start.checked_add(32) else {
            return reason;
        };
        if start <= data.len() && len.fits_u64() && len.low_u64() <= (data.len() - start) as u64 {
            let end = start.saturating_add(len.low_u64() as usize);
            if let Some(slice) = data.get(start..end) {
                put_text(&mut reason, slice);
            }
        }
    } else if output[..4] == PANIC {
        let Some(code) = word_at(data, 0) else {
            return reason;
        };
        let known = if code.fits_u64() { panic_text(code.low_u64()) } else { b"" };
        reason.extend_from_slice(known);
        if known.is_empty() {
            let mut digits = Vec::new();
            put_quantity(&mut digits, &code);
            reason.extend_from_slice(b"unknown panic code: ");
            if digits.len() >= 2 {
                reason.extend_from_slice(&digits[1..digits.len() - 1]);
            }
        }
    }
    reason
}
