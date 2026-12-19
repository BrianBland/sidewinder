static HEX_LOWER: [u8; 16] = [
    b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'a', b'b', b'c', b'd', b'e', b'f',
];

pub struct Writer {
    pub buf: Vec<u8>,
    needs_comma: bool,
}

impl Writer {
    pub fn new() -> Writer {
        Writer { buf: Vec::new(), needs_comma: false }
    }

    pub fn with_capacity(capacity: usize) -> Writer {
        Writer { buf: Vec::with_capacity(capacity), needs_comma: false }
    }

    pub fn from_buffer(buf: Vec<u8>) -> Writer {
        Writer { buf, needs_comma: false }
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.needs_comma = false;
    }

    pub fn as_slice(&self) -> &[u8] {
        self.buf.as_slice()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    fn before_value(&mut self) {
        if self.needs_comma {
            self.buf.push(b',');
        }
        self.needs_comma = true;
    }

    fn quoted(&mut self, text: &[u8]) {
        self.buf.reserve(text.len() + 2);
        self.buf.push(b'"');
        let mut run_start = 0;
        let mut index = 0;
        while index < text.len() {
            let byte = text[index];
            if byte >= 0x20 && byte != b'"' && byte != b'\\' {
                index += 1;
                continue;
            }
            self.buf.extend_from_slice(&text[run_start..index]);
            self.buf.push(b'\\');
            if byte == b'"' || byte == b'\\' {
                self.buf.push(byte);
            } else if byte == 0x08 {
                self.buf.push(b'b');
            } else if byte == 0x0c {
                self.buf.push(b'f');
            } else if byte == 0x0a {
                self.buf.push(b'n');
            } else if byte == 0x0d {
                self.buf.push(b'r');
            } else if byte == 0x09 {
                self.buf.push(b't');
            } else {
                self.buf.push(b'u');
                self.buf.push(b'0');
                self.buf.push(b'0');
                self.buf.push(HEX_LOWER[(byte >> 4) as usize]);
                self.buf.push(HEX_LOWER[(byte & 0x0f) as usize]);
            }
            index += 1;
            run_start = index;
        }
        self.buf.extend_from_slice(&text[run_start..]);
        self.buf.push(b'"');
    }

    pub fn begin_object(&mut self) {
        self.before_value();
        self.buf.push(b'{');
        self.needs_comma = false;
    }

    pub fn end_object(&mut self) {
        self.buf.push(b'}');
        self.needs_comma = true;
    }

    pub fn begin_array(&mut self) {
        self.before_value();
        self.buf.push(b'[');
        self.needs_comma = false;
    }

    pub fn end_array(&mut self) {
        self.buf.push(b']');
        self.needs_comma = true;
    }

    pub fn key(&mut self, name: &[u8]) {
        if self.needs_comma {
            self.buf.push(b',');
        }
        self.quoted(name);
        self.buf.push(b':');
        self.needs_comma = false;
    }

    pub fn string(&mut self, text: &[u8]) {
        self.before_value();
        self.quoted(text);
    }

    pub fn raw(&mut self, value: &[u8]) {
        self.before_value();
        self.buf.extend_from_slice(value);
    }

    pub fn boolean(&mut self, value: bool) {
        self.before_value();
        if value {
            self.buf.extend_from_slice(b"true");
        } else {
            self.buf.extend_from_slice(b"false");
        }
    }

    pub fn null(&mut self) {
        self.before_value();
        self.buf.extend_from_slice(b"null");
    }

    pub fn hex_bytes(&mut self, bytes: &[u8]) {
        self.before_value();
        self.buf.reserve(bytes.len() * 2 + 4);
        self.buf.push(b'"');
        self.buf.push(b'0');
        self.buf.push(b'x');
        let mut index = 0;
        while index < bytes.len() {
            let byte = bytes[index];
            self.buf.push(HEX_LOWER[(byte >> 4) as usize]);
            self.buf.push(HEX_LOWER[(byte & 0x0f) as usize]);
            index += 1;
        }
        self.buf.push(b'"');
    }

    pub fn quantity_u64(&mut self, value: u64) {
        self.before_value();
        let mut digits = [0u8; 16];
        let mut count = 0;
        let mut rest = value;
        loop {
            digits[count] = HEX_LOWER[(rest & 0x0f) as usize];
            count += 1;
            rest = rest >> 4;
            if rest == 0 {
                break;
            }
        }
        self.buf.push(b'"');
        self.buf.push(b'0');
        self.buf.push(b'x');
        while count > 0 {
            count -= 1;
            self.buf.push(digits[count]);
        }
        self.buf.push(b'"');
    }

    pub fn number_u64(&mut self, value: u64) {
        self.before_value();
        let mut digits = [0u8; 20];
        let mut count = 0;
        let mut rest = value;
        loop {
            digits[count] = b'0' + (rest % 10) as u8;
            count += 1;
            rest = rest / 10;
            if rest == 0 {
                break;
            }
        }
        while count > 0 {
            count -= 1;
            self.buf.push(digits[count]);
        }
    }
}
