use evm::Address;
use u256::U256;

pub type Word = [u8; 32];

#[derive(Clone, Copy)]
pub struct Decoder<'a> {
    buf: &'a [u8],
    offset: usize,
}

fn zeroes(data: &[u8]) -> bool {
    let mut index: usize = 0;
    while index < data.len() {
        if data[index] != 0 {
            return false;
        }
        index += 1;
    }
    true
}

pub fn word_as_offset(word: &Word) -> Option<usize> {
    if !zeroes(&word[0..24]) {
        return None;
    }
    let mut value: u64 = 0;
    let mut index: usize = 24;
    while index < 32 {
        value = (value << 8) | (word[index] as u64);
        index += 1;
    }
    Some(value as usize)
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Decoder<'a> {
        Decoder { buf, offset: 0 }
    }

    fn peek_len(&self, len: usize) -> Option<&'a [u8]> {
        let end = match self.offset.checked_add(len) {
            Some(end) => end,
            None => return None,
        };
        if end > self.buf.len() || self.offset > self.buf.len() {
            return None;
        }
        Some(&self.buf[self.offset..end])
    }

    pub fn word(&mut self) -> Option<Word> {
        let slice = self.peek_len(32)?;
        let mut out = [0u8; 32];
        let mut index: usize = 0;
        while index < 32 {
            out[index] = slice[index];
            index += 1;
        }
        self.offset += 32;
        Some(out)
    }

    fn take_offset(&mut self) -> Option<usize> {
        let word = self.word()?;
        word_as_offset(&word)
    }

    fn child(&self, offset: usize) -> Option<Decoder<'a>> {
        if offset > self.buf.len() {
            return None;
        }
        Some(Decoder { buf: &self.buf[offset..], offset: 0 })
    }

    fn indirection(&mut self) -> Option<Decoder<'a>> {
        let offset = self.take_offset()?;
        self.child(offset)
    }

    pub fn nested(&mut self) -> Option<Decoder<'a>> {
        self.indirection()
    }

    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let mut child = self.indirection()?;
        let len = child.take_offset()?;
        child.peek_len(len)
    }

    pub fn string(&mut self) -> Option<&'a [u8]> {
        let data = self.bytes()?;
        if !is_utf8(data) {
            return None;
        }
        Some(data)
    }

    pub fn word_array(&mut self) -> Option<&'a [u8]> {
        let mut child = self.indirection()?;
        let len = child.take_offset()?;
        let body = child.child(child.offset)?;
        let byte_len = len.checked_mul(32)?;
        body.peek_len(byte_len)
    }

    pub fn bytes_array(&mut self) -> Option<Vec<&'a [u8]>> {
        let mut child = self.indirection()?;
        let len = child.take_offset()?;
        let mut body = child.child(child.offset)?;
        let mut out: Vec<&'a [u8]> = Vec::new();
        let mut index: usize = 0;
        while index < len {
            let item = body.bytes()?;
            out.push(item);
            index += 1;
        }
        Some(out)
    }

    pub fn address(&mut self) -> Option<Address> {
        let word = self.word()?;
        word_to_address(&word)
    }

    pub fn boolean(&mut self) -> Option<bool> {
        let word = self.word()?;
        if !zeroes(&word[0..31]) || word[31] > 1 {
            return None;
        }
        Some(word[31] == 1)
    }

    pub fn uint8(&mut self) -> Option<u8> {
        let word = self.word()?;
        if !zeroes(&word[0..31]) {
            return None;
        }
        Some(word[31])
    }

    pub fn enumeration(&mut self, count: u8) -> Option<u8> {
        let value = self.uint8()?;
        if value >= count {
            return None;
        }
        Some(value)
    }

    pub fn uint64(&mut self) -> Option<u64> {
        let word = self.word()?;
        word_to_u64(&word)
    }

    pub fn uint256(&mut self) -> Option<U256> {
        let word = self.word()?;
        Some(U256::from_be_bytes(&word))
    }

    pub fn bytes4(&mut self) -> Option<[u8; 4]> {
        let word = self.word()?;
        if !zeroes(&word[4..32]) {
            return None;
        }
        Some([word[0], word[1], word[2], word[3]])
    }
}

pub fn word_to_address(word: &Word) -> Option<Address> {
    if !zeroes(&word[0..12]) {
        return None;
    }
    let mut out = [0u8; 20];
    let mut index: usize = 0;
    while index < 20 {
        out[index] = word[12 + index];
        index += 1;
    }
    Some(out)
}

pub fn word_to_u64(word: &Word) -> Option<u64> {
    if !zeroes(&word[0..24]) {
        return None;
    }
    let mut value: u64 = 0;
    let mut index: usize = 24;
    while index < 32 {
        value = (value << 8) | (word[index] as u64);
        index += 1;
    }
    Some(value)
}

pub fn word_at(data: &[u8], index: usize) -> Word {
    let mut out = [0u8; 32];
    let mut at: usize = 0;
    while at < 32 {
        out[at] = data[index * 32 + at];
        at += 1;
    }
    out
}

pub fn is_utf8(data: &[u8]) -> bool {
    let len = data.len();
    let mut index: usize = 0;
    while index < len {
        let first = data[index];
        if first < 0x80 {
            index += 1;
            continue;
        }
        let width: usize = if first >= 0xc2 && first <= 0xdf {
            2
        } else if first >= 0xe0 && first <= 0xef {
            3
        } else if first >= 0xf0 && first <= 0xf4 {
            4
        } else {
            return false;
        };
        if index + width > len {
            return false;
        }
        let second = data[index + 1];
        let second_ok = if first == 0xe0 {
            second >= 0xa0 && second <= 0xbf
        } else if first == 0xed {
            second >= 0x80 && second <= 0x9f
        } else if first == 0xf0 {
            second >= 0x90 && second <= 0xbf
        } else if first == 0xf4 {
            second >= 0x80 && second <= 0x8f
        } else {
            second >= 0x80 && second <= 0xbf
        };
        if !second_ok {
            return false;
        }
        let mut at: usize = 2;
        while at < width {
            let next = data[index + at];
            if next < 0x80 || next > 0xbf {
                return false;
            }
            at += 1;
        }
        index += width;
    }
    true
}

pub fn address_word(address: &Address) -> Word {
    let mut out = [0u8; 32];
    let mut index: usize = 0;
    while index < 20 {
        out[12 + index] = address[index];
        index += 1;
    }
    out
}

pub fn u64_word(value: u64) -> Word {
    U256::from_u64(value).to_be_bytes()
}

pub fn bool_word(value: bool) -> Word {
    let mut out = [0u8; 32];
    if value {
        out[31] = 1;
    }
    out
}

pub fn word_vec(word: &Word) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(32);
    out.extend_from_slice(word);
    out
}

pub fn push_word(out: &mut Vec<u8>, word: &Word) {
    out.extend_from_slice(word);
}

pub fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&u64_word(value));
}

pub fn padded_len(len: usize) -> usize {
    ((len + 31) / 32) * 32
}

pub fn push_bytes_tail(out: &mut Vec<u8>, data: &[u8]) {
    push_u64(out, data.len() as u64);
    out.extend_from_slice(data);
    let padding = padded_len(data.len()) - data.len();
    let mut index: usize = 0;
    while index < padding {
        out.push(0u8);
        index += 1;
    }
}

pub fn bytes_tail_len(data: &[u8]) -> usize {
    32 + padded_len(data.len())
}

pub fn encode_bytes(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(64 + padded_len(data.len()));
    push_u64(&mut out, 32);
    push_bytes_tail(&mut out, data);
    out
}

pub fn encode_strings(strings: &[&[u8]]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut offset = 32 * strings.len();
    let mut index: usize = 0;
    while index < strings.len() {
        push_u64(&mut out, offset as u64);
        offset += bytes_tail_len(strings[index]);
        index += 1;
    }
    index = 0;
    while index < strings.len() {
        push_bytes_tail(&mut out, strings[index]);
        index += 1;
    }
    out
}

pub fn encode_word_array(words: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(64 + words.len());
    push_u64(&mut out, 32);
    push_u64(&mut out, (words.len() / 32) as u64);
    out.extend_from_slice(words);
    out
}
