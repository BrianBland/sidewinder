use crate::deps;
use crate::error::Error;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Span {
    pub offset: usize,
    pub len: usize,
}

impl Span {
    pub fn empty() -> Span {
        Span { offset: 0, len: 0 }
    }

    pub fn end(&self) -> usize {
        self.offset + self.len
    }

    pub fn of<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        &raw[self.offset..self.offset + self.len]
    }
}

pub struct FixedItem {
    pub bytes: [u8; 9],
    pub len: usize,
}

impl FixedItem {
    pub fn as_slice(&self) -> &[u8] {
        let all = self.bytes.as_slice();
        &all[0..self.len]
    }
}

fn significant_bytes(value: u64) -> usize {
    8 - ((value.leading_zeros() / 8) as usize)
}

fn fixed_with_prefix(first: u8, value: u64, count: usize) -> FixedItem {
    let mut bytes = [0u8; 9];
    bytes[0] = first;
    let be = value.to_be_bytes();
    let mut i: usize = 0;
    while i < count {
        bytes[1 + i] = be[8 - count + i];
        i += 1;
    }
    FixedItem { bytes: bytes, len: 1 + count }
}

pub fn fixed_list_header(payload_len: usize) -> FixedItem {
    if payload_len < 56 {
        return fixed_with_prefix(0xc0 + (payload_len as u8), 0, 0);
    }
    let wide = payload_len as u64;
    let count = significant_bytes(wide);
    fixed_with_prefix(0xf7 + (count as u8), wide, count)
}

pub fn fixed_u64(value: u64) -> FixedItem {
    if value == 0 {
        return fixed_with_prefix(0x80, 0, 0);
    }
    if value < 0x80 {
        return fixed_with_prefix(value as u8, 0, 0);
    }
    let count = significant_bytes(value);
    fixed_with_prefix(0x80 + (count as u8), value, count)
}

pub struct Reader<'a> {
    input: &'a [u8],
    at: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8], at: usize, end: usize) -> Reader<'a> {
        Reader { input: input, at: at, end: end }
    }

    pub fn position(&self) -> usize {
        self.at
    }

    pub fn is_done(&self) -> bool {
        self.at >= self.end
    }

    pub fn remaining(&self) -> Span {
        Span { offset: self.at, len: self.end - self.at }
    }

    pub fn finish(&self) -> Result<(), Error> {
        if self.at != self.end {
            return Err(Error::UnexpectedField);
        }
        Ok(())
    }

    fn next_item(&mut self) -> Result<deps::Item, Error> {
        if self.at >= self.end {
            return Err(Error::MissingField);
        }
        let item = deps::item_at(self.input, self.at)?;
        let item_end = item.payload_offset + item.payload_len;
        if item_end > self.end {
            return Err(Error::MalformedRlp);
        }
        self.at = item_end;
        Ok(item)
    }

    pub fn list(&mut self) -> Result<Reader<'a>, Error> {
        let item = self.next_item()?;
        if !item.list {
            return Err(Error::ExpectedList);
        }
        Ok(Reader {
            input: self.input,
            at: item.payload_offset,
            end: item.payload_offset + item.payload_len,
        })
    }

    pub fn string(&mut self) -> Result<Span, Error> {
        let item = self.next_item()?;
        if item.list {
            return Err(Error::ExpectedString);
        }
        Ok(Span { offset: item.payload_offset, len: item.payload_len })
    }

    fn integer(&mut self, max_len: usize) -> Result<Span, Error> {
        let span = self.string()?;
        if span.len == 0 {
            return Ok(span);
        }
        if self.input[span.offset] == 0 {
            return Err(Error::NonCanonicalInteger);
        }
        if span.len > max_len {
            return Err(Error::IntegerTooLarge);
        }
        Ok(span)
    }

    pub fn u64(&mut self) -> Result<u64, Error> {
        let span = self.integer(8)?;
        let mut value: u64 = 0;
        let mut i: usize = 0;
        while i < span.len {
            value = (value << 8) | (self.input[span.offset + i] as u64);
            i += 1;
        }
        Ok(value)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        let span = self.integer(1)?;
        if span.len == 0 {
            return Ok(0);
        }
        Ok(self.input[span.offset])
    }

    pub fn u128(&mut self) -> Result<u128, Error> {
        let span = self.integer(16)?;
        let mut value: u128 = 0;
        let mut i: usize = 0;
        while i < span.len {
            value = (value << 8) | (self.input[span.offset + i] as u128);
            i += 1;
        }
        Ok(value)
    }

    pub fn word_bytes(&mut self) -> Result<[u8; 32], Error> {
        let span = self.integer(32)?;
        let mut word = [0u8; 32];
        let shift = 32 - span.len;
        let mut i: usize = 0;
        while i < span.len {
            word[shift + i] = self.input[span.offset + i];
            i += 1;
        }
        Ok(word)
    }

    pub fn word(&mut self) -> Result<deps::U256, Error> {
        let bytes = self.word_bytes()?;
        Ok(deps::word_from_be(&bytes))
    }

    pub fn flag(&mut self) -> Result<bool, Error> {
        let span = self.string()?;
        if span.len == 0 {
            return Ok(false);
        }
        if span.len == 1 && self.input[span.offset] == 1 {
            return Ok(true);
        }
        Err(Error::InvalidBool)
    }

    fn address_at(&self, span: Span) -> [u8; 20] {
        let mut address = [0u8; 20];
        let mut i: usize = 0;
        while i < 20 {
            address[i] = self.input[span.offset + i];
            i += 1;
        }
        address
    }

    pub fn address(&mut self) -> Result<[u8; 20], Error> {
        let span = self.string()?;
        if span.len != 20 {
            return Err(Error::WrongLength);
        }
        Ok(self.address_at(span))
    }

    pub fn optional_address(&mut self) -> Result<Option<[u8; 20]>, Error> {
        let span = self.string()?;
        if span.len == 0 {
            return Ok(None);
        }
        if span.len != 20 {
            return Err(Error::WrongLength);
        }
        Ok(Some(self.address_at(span)))
    }

    pub fn hash(&mut self) -> Result<[u8; 32], Error> {
        let span = self.string()?;
        if span.len != 32 {
            return Err(Error::WrongLength);
        }
        let mut hash = [0u8; 32];
        let mut i: usize = 0;
        while i < 32 {
            hash[i] = self.input[span.offset + i];
            i += 1;
        }
        Ok(hash)
    }
}
