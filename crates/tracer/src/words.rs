use json::Writer;
use u256::U256;

fn digits(word: &U256) -> [u8; 64] {
    let mut text = [0u8; 64];
    let _ = hex::encode_to_slice(&word.to_be_bytes(), &mut text);
    text
}

pub fn put_quantity(out: &mut Vec<u8>, word: &U256) {
    let text = digits(word);
    let mut start = 0;
    while start < 63 && text[start] == b'0' {
        start += 1;
    }
    out.extend_from_slice(b"\"0x");
    if let Some(rest) = text.get(start..) {
        out.extend_from_slice(rest);
    }
    out.push(b'"');
}

pub fn put_word(out: &mut Vec<u8>, word: &U256) {
    out.extend_from_slice(b"\"0x");
    out.extend_from_slice(&digits(word));
    out.push(b'"');
}

pub fn put_decimal(out: &mut Vec<u8>, value: u64) {
    let mut text = [0u8; 20];
    let mut start = 20;
    let mut rest = value;
    while start > 0 && start <= 20 {
        start -= 1;
        text[start] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    if let Some(digits) = text.get(start..) {
        out.extend_from_slice(digits);
    }
}

pub fn put_signed(out: &mut Vec<u8>, value: i64) {
    if value < 0 {
        out.push(b'-');
    }
    put_decimal(out, value.unsigned_abs());
}

pub fn quantity(writer: &mut Writer, word: &U256) {
    writer.raw(b"");
    put_quantity(&mut writer.buf, word);
}

pub fn word(writer: &mut Writer, word: &U256) {
    writer.raw(b"");
    put_word(&mut writer.buf, word);
}

pub fn signed_quantity(writer: &mut Writer, value: i64) {
    writer.raw(if value < 0 { b"\"-0x" } else { b"\"0x" });
    let size = value.unsigned_abs();
    let digits = if size == 0 { 1 } else { 16 - size.leading_zeros() as usize / 4 };
    let mut place = digits.min(16);
    while place > 0 && place <= 16 {
        place -= 1;
        let digit = (size >> (4 * place)) as u8 & 15;
        writer.buf.push(if digit < 10 { b'0' + digit } else { b'a' + digit - 10 });
    }
    writer.buf.push(b'"');
}
