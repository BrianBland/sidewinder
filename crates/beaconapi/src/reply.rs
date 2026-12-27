use beaconjson::text::put_decimal;

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn begin(out: &mut Vec<u8>, status: u16, kind: &[u8]) {
    out.extend_from_slice(b"HTTP/1.1 ");
    put_decimal(out, status as u64);
    out.push(b' ');
    out.extend_from_slice(http::reason_phrase(status));
    out.extend_from_slice(b"\r\n");
    if !kind.is_empty() {
        header(out, b"Content-Type", kind);
    }
}

pub fn header(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

pub fn finish(out: &mut Vec<u8>, length: Option<u64>, keep: bool) {
    match length {
        Some(length) => {
            out.extend_from_slice(b"Content-Length: ");
            put_decimal(out, length);
            out.extend_from_slice(b"\r\n");
        }
        None => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
    }
    if !keep {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

pub fn frame(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut digits = [0u8; 16];
    let mut count: usize = 0;
    let mut rest = bytes.len() as u64;
    loop {
        match digits.get_mut(count) {
            Some(digit) => *digit = HEX[(rest & 15) as usize],
            None => break,
        }
        count += 1;
        rest = rest >> 4;
        if rest == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
}
