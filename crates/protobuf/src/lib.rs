#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub const WIRE_VARINT: u8 = 0;
pub const WIRE_FIXED64: u8 = 1;
pub const WIRE_BYTES: u8 = 2;
pub const WIRE_FIXED32: u8 = 5;

pub const MAX_VARINT_BYTES: usize = 10;
pub const MAX_FRAME_LENGTH_BYTES: usize = 9;
pub const MAX_FIELD_NUMBER: u64 = 0x1fff_ffff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    VarintOverflow,
    NonMinimalLength,
    UnsupportedWireType,
    InvalidFieldNumber,
    LengthBeyondInput,
    FrameTooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub const EMPTY: Span = Span { start: 0, end: 0 };

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn of<'a>(&self, input: &'a [u8]) -> &'a [u8] {
        &input[self.start..self.end]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub number: u32,
    pub wire_type: u8,
    pub value: u64,
    pub span: Span,
}

pub fn varint_len(value: u64) -> usize {
    let mut length = 1;
    let mut rest = value >> 7;
    while rest != 0 {
        length += 1;
        rest >>= 7;
    }
    length
}

pub fn put_varint(out: &mut Vec<u8>, value: u64) {
    let mut rest = value;
    while rest >= 0x80 {
        out.push((rest as u8 & 0x7f) | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

pub fn read_varint(input: &[u8], at: usize) -> Result<(u64, usize), Error> {
    let mut value: u64 = 0;
    let mut index = 0;
    while index < MAX_VARINT_BYTES {
        if at + index >= input.len() {
            return Err(Error::Truncated);
        }
        let byte = input[at + index];
        if index == 9 && byte > 1 {
            return Err(Error::VarintOverflow);
        }
        value |= ((byte & 0x7f) as u64) << (7 * index as u32);
        index += 1;
        if byte & 0x80 == 0 {
            return Ok((value, at + index));
        }
    }
    Err(Error::VarintOverflow)
}

pub fn put_tag(out: &mut Vec<u8>, number: u32, wire_type: u8) {
    put_varint(out, ((number as u64) << 3) | wire_type as u64);
}

pub fn put_uint_field(out: &mut Vec<u8>, number: u32, value: u64) {
    put_tag(out, number, WIRE_VARINT);
    put_varint(out, value);
}

pub fn put_bool_field(out: &mut Vec<u8>, number: u32, value: bool) {
    put_tag(out, number, WIRE_VARINT);
    out.push(if value { 1 } else { 0 });
}

pub fn put_bytes_field(out: &mut Vec<u8>, number: u32, value: &[u8]) {
    put_tag(out, number, WIRE_BYTES);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

pub fn bytes_field_len(number: u32, value_len: usize) -> usize {
    varint_len((number as u64) << 3) + varint_len(value_len as u64) + value_len
}

pub fn put_message_header(out: &mut Vec<u8>, number: u32, body_len: usize) {
    put_tag(out, number, WIRE_BYTES);
    put_varint(out, body_len as u64);
}

pub struct Reader<'a> {
    input: &'a [u8],
    at: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8]) -> Reader<'a> {
        Reader { input, at: 0, end: input.len() }
    }

    pub fn within(input: &'a [u8], span: Span) -> Reader<'a> {
        Reader { input: &input[0..span.end], at: span.start, end: span.end }
    }

    pub fn next(&mut self) -> Result<Option<Field>, Error> {
        if self.at >= self.end {
            return Ok(None);
        }
        let (tag, after_tag) = read_varint(self.input, self.at)?;
        let number = tag >> 3;
        if number == 0 || number > MAX_FIELD_NUMBER {
            return Err(Error::InvalidFieldNumber);
        }
        let wire_type = (tag & 7) as u8;
        let mut field = Field { number: number as u32, wire_type, value: 0, span: Span { start: after_tag, end: after_tag } };
        if wire_type == WIRE_VARINT {
            let (value, next) = read_varint(self.input, after_tag)?;
            field.value = value;
            field.span.end = next;
            self.at = next;
        } else if wire_type == WIRE_BYTES {
            let (length, body) = read_varint(self.input, after_tag)?;
            if length > (self.end - body) as u64 {
                return Err(Error::LengthBeyondInput);
            }
            let next = body + length as usize;
            field.span = Span { start: body, end: next };
            self.at = next;
        } else if wire_type == WIRE_FIXED64 || wire_type == WIRE_FIXED32 {
            let width = if wire_type == WIRE_FIXED64 { 8 } else { 4 };
            if self.end - after_tag < width {
                return Err(Error::Truncated);
            }
            let mut value: u64 = 0;
            for index in 0..width {
                value |= (self.input[after_tag + index] as u64) << (8 * index as u32);
            }
            field.value = value;
            field.span.end = after_tag + width;
            self.at = after_tag + width;
        } else {
            return Err(Error::UnsupportedWireType);
        }
        Ok(Some(field))
    }
}

pub fn put_frame(out: &mut Vec<u8>, body: &[u8]) {
    put_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

pub fn read_frame_length(input: &[u8], at: usize) -> Result<Option<(u64, usize)>, Error> {
    let mut value: u64 = 0;
    let mut index = 0;
    while index < MAX_FRAME_LENGTH_BYTES {
        if at + index >= input.len() {
            return Ok(None);
        }
        let byte = input[at + index];
        value |= ((byte & 0x7f) as u64) << (7 * index as u32);
        index += 1;
        if byte & 0x80 == 0 {
            if byte == 0 && index > 1 {
                return Err(Error::NonMinimalLength);
            }
            return Ok(Some((value, at + index)));
        }
    }
    Err(Error::VarintOverflow)
}

pub fn read_frame(input: &[u8], at: usize, max_body_len: usize) -> Result<Option<Span>, Error> {
    let (length, body) = match read_frame_length(input, at)? {
        Some(found) => found,
        None => return Ok(None),
    };
    if length > max_body_len as u64 {
        return Err(Error::FrameTooLarge);
    }
    let length = length as usize;
    if input.len() - body < length {
        return Ok(None);
    }
    Ok(Some(Span { start: body, end: body + length }))
}
