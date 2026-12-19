const MAX_U64_VARINT_INDEX: usize = 9;

pub fn read_uvarint(input: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut index = 0usize;
    while at + index < input.len() {
        let byte = input[at + index];
        let low = (byte & 0x7f) as u64;
        value |= low << (index * 7);
        if byte & 0x80 == 0 {
            if byte == 0 && index > 0 {
                return None;
            }
            return Some((value, at + index + 1));
        }
        if index == MAX_U64_VARINT_INDEX {
            return None;
        }
        index += 1;
    }
    None
}

pub fn write_uvarint(out: &mut Vec<u8>, value: u64) {
    let mut rest = value;
    while rest >= 0x80 {
        out.push((rest as u8 & 0x7f) | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

pub fn copy_bytes(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    out.extend_from_slice(data);
    out
}
