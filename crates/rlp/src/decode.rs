#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    InputTooShort,
    TrailingBytes,
    NonCanonicalSingleByte,
    NonCanonicalLength,
    LeadingZeroLength,
    LengthOverflow,
    ExpectedString,
    ExpectedList,
    LeadingZeroInteger,
    IntegerTooLarge,
    WrongLength,
    InvalidBool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub list: bool,
    pub payload_offset: usize,
    pub payload_len: usize,
}

impl Header {
    pub fn end(&self) -> usize {
        self.payload_offset + self.payload_len
    }
}

pub fn decode_header(input: &[u8], at: usize) -> Result<Header, Error> {
    let total = input.len();
    if at >= total {
        return Err(Error::InputTooShort);
    }
    let first = input[at];
    if first < 0x80 {
        return Ok(Header { list: false, payload_offset: at, payload_len: 1 });
    }
    let after_first = at + 1;
    let available = total - after_first;
    let list = first >= 0xc0;
    let short_base: u8 = if list { 0xc0 } else { 0x80 };
    let kind_offset = first - short_base;
    if kind_offset <= 55 {
        let payload_len = kind_offset as usize;
        if payload_len > available {
            return Err(Error::InputTooShort);
        }
        if !list && payload_len == 1 && input[after_first] < 0x80 {
            return Err(Error::NonCanonicalSingleByte);
        }
        return Ok(Header { list: list, payload_offset: after_first, payload_len: payload_len });
    }
    let length_bytes = (kind_offset - 55) as usize;
    if length_bytes > available {
        return Err(Error::InputTooShort);
    }
    if input[after_first] == 0 {
        return Err(Error::LeadingZeroLength);
    }
    let mut value: u64 = 0;
    let mut i: usize = 0;
    while i < length_bytes {
        value = (value << 8) | (input[after_first + i] as u64);
        i += 1;
    }
    if value < 56 {
        return Err(Error::NonCanonicalLength);
    }
    if value > (usize::MAX as u64) {
        return Err(Error::LengthOverflow);
    }
    let payload_len = value as usize;
    let payload_offset = after_first + length_bytes;
    if payload_len > total - payload_offset {
        return Err(Error::InputTooShort);
    }
    Ok(Header { list: list, payload_offset: payload_offset, payload_len: payload_len })
}

#[derive(Clone, Copy)]
pub struct Rlp<'a> {
    list: bool,
    raw: &'a [u8],
    payload: &'a [u8],
}

pub fn decode_prefix<'a>(input: &'a [u8], at: usize) -> Result<(Rlp<'a>, usize), Error> {
    let header = decode_header(input, at)?;
    let end = header.end();
    let item = Rlp {
        list: header.list,
        raw: &input[at..end],
        payload: &input[header.payload_offset..end],
    };
    Ok((item, end))
}

pub fn decode_exact<'a>(input: &'a [u8]) -> Result<Rlp<'a>, Error> {
    let (item, end) = decode_prefix(input, 0)?;
    if end != input.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(item)
}

impl<'a> Rlp<'a> {
    pub fn is_list(&self) -> bool {
        self.list
    }

    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    pub fn items(&self) -> Result<ListCursor<'a>, Error> {
        if !self.list {
            return Err(Error::ExpectedList);
        }
        Ok(ListCursor { payload: self.payload, at: 0 })
    }

    pub fn item_count(&self) -> Result<usize, Error> {
        let mut cursor = self.items()?;
        let mut count: usize = 0;
        loop {
            match cursor.next() {
                None => {
                    return Ok(count);
                }
                Some(Err(error)) => {
                    return Err(error);
                }
                Some(Ok(_)) => {
                    count += 1;
                }
            }
        }
    }

    pub fn as_bytes(&self) -> Result<&'a [u8], Error> {
        if self.list {
            return Err(Error::ExpectedString);
        }
        Ok(self.payload)
    }

    pub fn as_u64(&self) -> Result<u64, Error> {
        let bytes = self.as_bytes()?;
        let len = bytes.len();
        if len == 0 {
            return Ok(0);
        }
        if bytes[0] == 0 {
            return Err(Error::LeadingZeroInteger);
        }
        if len > 8 {
            return Err(Error::IntegerTooLarge);
        }
        let mut value: u64 = 0;
        let mut i: usize = 0;
        while i < len {
            value = (value << 8) | (bytes[i] as u64);
            i += 1;
        }
        Ok(value)
    }

    pub fn as_u256_bytes(&self) -> Result<[u8; 32], Error> {
        let bytes = self.as_bytes()?;
        let len = bytes.len();
        let mut word = [0u8; 32];
        if len == 0 {
            return Ok(word);
        }
        if bytes[0] == 0 {
            return Err(Error::LeadingZeroInteger);
        }
        if len > 32 {
            return Err(Error::IntegerTooLarge);
        }
        let shift = 32 - len;
        let mut i: usize = 0;
        while i < len {
            word[shift + i] = bytes[i];
            i += 1;
        }
        Ok(word)
    }

    pub fn as_address(&self) -> Result<[u8; 20], Error> {
        let bytes = self.as_bytes()?;
        if bytes.len() != 20 {
            return Err(Error::WrongLength);
        }
        let mut address = [0u8; 20];
        let mut i: usize = 0;
        while i < 20 {
            address[i] = bytes[i];
            i += 1;
        }
        Ok(address)
    }

    pub fn as_hash(&self) -> Result<[u8; 32], Error> {
        let bytes = self.as_bytes()?;
        if bytes.len() != 32 {
            return Err(Error::WrongLength);
        }
        let mut hash = [0u8; 32];
        let mut i: usize = 0;
        while i < 32 {
            hash[i] = bytes[i];
            i += 1;
        }
        Ok(hash)
    }

    pub fn as_bool(&self) -> Result<bool, Error> {
        let bytes = self.as_bytes()?;
        if bytes.len() == 0 {
            return Ok(false);
        }
        if bytes.len() == 1 && bytes[0] == 1 {
            return Ok(true);
        }
        Err(Error::InvalidBool)
    }
}

pub struct ListCursor<'a> {
    payload: &'a [u8],
    at: usize,
}

impl<'a> ListCursor<'a> {
    pub fn is_done(&self) -> bool {
        self.at >= self.payload.len()
    }

    pub fn position(&self) -> usize {
        self.at
    }

    pub fn next(&mut self) -> Option<Result<Rlp<'a>, Error>> {
        if self.at >= self.payload.len() {
            return None;
        }
        match decode_prefix(self.payload, self.at) {
            Ok((item, end)) => {
                self.at = end;
                Some(Ok(item))
            }
            Err(error) => {
                self.at = self.payload.len();
                Some(Err(error))
            }
        }
    }
}
