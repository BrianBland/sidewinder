fn put_integer(out: &mut Vec<u8>, value: &[u8]) {
    let mut start = 0;
    while start + 1 < value.len() && value[start] == 0 {
        start += 1;
    }
    let pad = value[start] & 0x80 != 0;
    out.push(0x02);
    out.push((value.len() - start + if pad { 1 } else { 0 }) as u8);
    if pad {
        out.push(0);
    }
    out.extend_from_slice(&value[start..]);
}

pub fn encode_ecdsa_signature(signature: &[u8; 64], out: &mut Vec<u8>) {
    let mut body = Vec::new();
    put_integer(&mut body, &signature[0..32]);
    put_integer(&mut body, &signature[32..64]);
    out.push(0x30);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
}

fn read_integer(input: &[u8], at: usize, target: &mut [u8]) -> Option<usize> {
    if input.len() < at + 2 || input[at] != 0x02 {
        return None;
    }
    let length = input[at + 1] as usize;
    let start = at + 2;
    if length == 0 || length > 33 || input.len() < start + length {
        return None;
    }
    let first = input[start];
    if first & 0x80 != 0 {
        return None;
    }
    if first == 0 && (length == 1 || input[start + 1] & 0x80 == 0) {
        return None;
    }
    let skip = if first == 0 { 1 } else { 0 };
    let digits = length - skip;
    if digits > 32 {
        return None;
    }
    for index in 0..digits {
        target[32 - digits + index] = input[start + skip + index];
    }
    Some(start + length)
}

pub fn decode_ecdsa_signature(input: &[u8]) -> Option<[u8; 64]> {
    if input.len() < 2 || input[0] != 0x30 || input[1] >= 0x80 {
        return None;
    }
    if input.len() != 2 + input[1] as usize {
        return None;
    }
    let mut signature = [0u8; 64];
    let after_r = read_integer(input, 2, &mut signature[0..32])?;
    let after_s = read_integer(input, after_r, &mut signature[32..64])?;
    if after_s != input.len() {
        return None;
    }
    Some(signature)
}
