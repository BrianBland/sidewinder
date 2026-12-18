fn significant_bytes(value: u64) -> usize {
    8 - ((value.leading_zeros() / 8) as usize)
}

fn push_length_prefix(out: &mut Vec<u8>, short_base: u8, payload_len: usize) {
    if payload_len < 56 {
        out.push(short_base + (payload_len as u8));
        return;
    }
    let wide = payload_len as u64;
    let count = significant_bytes(wide);
    out.push(short_base + 55 + (count as u8));
    let be = wide.to_be_bytes();
    let mut i: usize = 8 - count;
    while i < 8 {
        out.push(be[i]);
        i += 1;
    }
}

pub fn encoded_len_list_header(payload_len: usize) -> usize {
    if payload_len < 56 {
        1
    } else {
        1 + significant_bytes(payload_len as u64)
    }
}

pub fn encoded_len_list(payload_len: usize) -> usize {
    encoded_len_list_header(payload_len) + payload_len
}

pub fn encoded_len_string_of_len(payload_len: usize) -> usize {
    encoded_len_list_header(payload_len) + payload_len
}

pub fn encoded_len_bytes(bytes: &[u8]) -> usize {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        1
    } else {
        encoded_len_string_of_len(bytes.len())
    }
}

pub fn encoded_len_u64(value: u64) -> usize {
    if value < 0x80 {
        1
    } else {
        1 + significant_bytes(value)
    }
}

fn leading_zero_count(bytes: &[u8]) -> usize {
    let mut start: usize = 0;
    while start < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    start
}

pub fn encoded_len_be_trimmed(bytes: &[u8]) -> usize {
    let start = leading_zero_count(bytes);
    encoded_len_bytes(&bytes[start..])
}

pub fn encode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        out.push(bytes[0]);
        return;
    }
    push_length_prefix(out, 0x80, bytes.len());
    out.extend_from_slice(bytes);
}

pub fn encode_u64(out: &mut Vec<u8>, value: u64) {
    if value == 0 {
        out.push(0x80);
        return;
    }
    if value < 0x80 {
        out.push(value as u8);
        return;
    }
    let count = significant_bytes(value);
    out.push(0x80 + (count as u8));
    let be = value.to_be_bytes();
    let mut i: usize = 8 - count;
    while i < 8 {
        out.push(be[i]);
        i += 1;
    }
}

pub fn encode_bool(out: &mut Vec<u8>, value: bool) {
    if value {
        out.push(0x01);
    } else {
        out.push(0x80);
    }
}

pub fn encode_be_trimmed(out: &mut Vec<u8>, bytes: &[u8]) {
    let start = leading_zero_count(bytes);
    encode_bytes(out, &bytes[start..]);
}

pub fn encode_list_header(out: &mut Vec<u8>, payload_len: usize) {
    push_length_prefix(out, 0xc0, payload_len);
}

pub struct ListMarker {
    payload_start: usize,
}

pub fn begin_list(out: &mut Vec<u8>) -> ListMarker {
    ListMarker { payload_start: out.len() }
}

pub fn end_list(out: &mut Vec<u8>, marker: ListMarker) {
    let start = marker.payload_start;
    let payload_end = out.len();
    let payload_len = payload_end - start;
    let header_len = encoded_len_list_header(payload_len);
    let mut pad: usize = 0;
    while pad < header_len {
        out.push(0);
        pad += 1;
    }
    let bytes = out.as_mut_slice();
    bytes.copy_within(start..payload_end, start + header_len);
    if payload_len < 56 {
        bytes[start] = 0xc0 + (payload_len as u8);
        return;
    }
    let count = header_len - 1;
    bytes[start] = 0xf7 + (count as u8);
    let be = (payload_len as u64).to_be_bytes();
    let mut i: usize = 0;
    while i < count {
        bytes[start + 1 + i] = be[8 - count + i];
        i += 1;
    }
}

pub struct Encoder {
    out: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Encoder {
        Encoder { out: Vec::new() }
    }

    pub fn with_capacity(capacity: usize) -> Encoder {
        Encoder { out: Vec::with_capacity(capacity) }
    }

    pub fn from_vec(out: Vec<u8>) -> Encoder {
        Encoder { out: out }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.out
    }

    pub fn as_slice(&self) -> &[u8] {
        self.out.as_slice()
    }

    pub fn len(&self) -> usize {
        self.out.len()
    }

    pub fn clear(&mut self) {
        self.out.clear();
    }

    pub fn put_bytes(&mut self, bytes: &[u8]) {
        encode_bytes(&mut self.out, bytes);
    }

    pub fn put_u64(&mut self, value: u64) {
        encode_u64(&mut self.out, value);
    }

    pub fn put_bool(&mut self, value: bool) {
        encode_bool(&mut self.out, value);
    }

    pub fn put_be_trimmed(&mut self, bytes: &[u8]) {
        encode_be_trimmed(&mut self.out, bytes);
    }

    pub fn put_raw(&mut self, encoded: &[u8]) {
        self.out.extend_from_slice(encoded);
    }

    pub fn begin_list(&mut self) -> ListMarker {
        begin_list(&mut self.out)
    }

    pub fn end_list(&mut self, marker: ListMarker) {
        end_list(&mut self.out, marker);
    }
}
