use crate::error::Error;
use json::Kind;
use json::Value;
use json::Writer;

#[derive(Clone)]
pub struct ByteList {
    bytes: Vec<u8>,
    ends: Vec<usize>,
}

pub fn cut<'a>(bytes: &'a [u8], ends: &[usize], out: &mut Vec<&'a [u8]>) {
    let mut start: usize = 0;
    let mut index: usize = 0;
    while index < ends.len() {
        if let Some(part) = bytes.get(start..ends[index]) {
            out.push(part);
        }
        start = ends[index];
        index += 1;
    }
}

impl ByteList {
    pub fn new() -> ByteList {
        ByteList { bytes: Vec::new(), ends: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn get(&self, index: usize) -> Option<&[u8]> {
        let end = *self.ends.get(index)?;
        let start = match index.checked_sub(1) {
            Some(before) => *self.ends.get(before)?,
            None => 0,
        };
        self.bytes.get(start..end)
    }

    pub fn push(&mut self, item: &[u8]) {
        self.bytes.extend_from_slice(item);
        self.ends.push(self.bytes.len());
    }

    pub fn push_data(&mut self, value: Value) -> Result<(), Error> {
        data_into(value, &mut self.bytes)?;
        self.ends.push(self.bytes.len());
        Ok(())
    }

    pub fn collect<'a>(&'a self, out: &mut Vec<&'a [u8]>) {
        cut(self.bytes.as_slice(), self.ends.as_slice(), out);
    }

    pub fn decode(value: Value) -> Result<ByteList, Error> {
        if value.kind() != Kind::Array {
            return Err(Error::ExpectedArray);
        }
        let mut list = ByteList::new();
        let mut cursor = value.iter_array();
        loop {
            match cursor.next() {
                Some(item) => list.push_data(item)?,
                None => break,
            }
        }
        Ok(list)
    }

    pub fn write(&self, writer: &mut Writer) {
        writer.begin_array();
        let mut index: usize = 0;
        while index < self.len() {
            match self.get(index) {
                Some(item) => writer.hex_bytes(item),
                None => {}
            }
            index += 1;
        }
        writer.end_array();
    }
}

pub fn object(value: Value) -> Result<(), Error> {
    if value.kind() != Kind::Object {
        return Err(Error::ExpectedObject);
    }
    Ok(())
}

pub fn params<'a>(value: Value<'a>, minimum: usize, maximum: usize) -> Result<Value<'a>, Error> {
    if value.kind() != Kind::Array {
        return Err(Error::ExpectedArray);
    }
    if value.len() < minimum || value.len() > maximum {
        return Err(Error::WrongParamCount);
    }
    Ok(value)
}

pub fn member<'a>(parent: Value<'a>, key: &[u8]) -> Result<Value<'a>, Error> {
    match parent.get(key) {
        Some(value) => Ok(value),
        None => Err(Error::MissingField),
    }
}

pub fn optional<'a>(parent: Value<'a>, key: &[u8]) -> Option<Value<'a>> {
    match parent.get(key) {
        Some(value) => {
            if value.is_null() {
                None
            } else {
                Some(value)
            }
        }
        None => None,
    }
}

pub fn element<'a>(parent: Value<'a>, position: usize) -> Result<Value<'a>, Error> {
    match parent.index(position) {
        Some(value) => Ok(value),
        None => Err(Error::WrongParamCount),
    }
}

pub fn text<'a>(value: Value<'a>) -> Result<&'a [u8], Error> {
    match value.as_str_raw() {
        Some(raw) => Ok(raw),
        None => Err(Error::ExpectedString),
    }
}

pub fn boolean(value: Value) -> Result<bool, Error> {
    match value.as_bool() {
        Some(flag) => Ok(flag),
        None => Err(Error::ExpectedBool),
    }
}

pub fn fixed<const N: usize>(value: Value) -> Result<[u8; N], Error> {
    let raw = text(value)?;
    if !hex::has_prefix(raw) {
        return Err(Error::BadData);
    }
    match hex::decode_into_array::<N>(raw) {
        Ok(bytes) => Ok(bytes),
        Err(hex::Error::InvalidDigit) => Err(Error::BadData),
        Err(_) => Err(Error::BadDataLength),
    }
}

pub fn data_into(value: Value, out: &mut Vec<u8>) -> Result<(), Error> {
    let raw = text(value)?;
    if !hex::has_prefix(raw) {
        return Err(Error::BadData);
    }
    match hex::decode_into(raw, out) {
        Ok(()) => Ok(()),
        Err(_) => Err(Error::BadData),
    }
}

pub fn quantity(value: Value) -> Result<u64, Error> {
    let raw = text(value)?;
    match hex::decode_quantity_u64(raw) {
        Ok(number) => Ok(number),
        Err(_) => Err(Error::BadQuantity),
    }
}

pub fn quantity_word(value: Value) -> Result<[u8; 32], Error> {
    let raw = text(value)?;
    if !hex::has_prefix(raw) {
        return Err(Error::BadQuantity);
    }
    let digits = &raw[2..];
    if digits.len() == 0 || digits.len() > 64 || (digits.len() > 1 && digits[0] == b'0') {
        return Err(Error::BadQuantity);
    }
    let mut padded = [b'0'; 64];
    let shift = 64 - digits.len();
    let mut index: usize = 0;
    while index < digits.len() {
        padded[shift + index] = digits[index];
        index += 1;
    }
    let mut word = [0u8; 32];
    match hex::decode_to_slice(&padded, &mut word) {
        Ok(()) => Ok(word),
        Err(_) => Err(Error::BadQuantity),
    }
}

pub fn write_quantity_word(writer: &mut Writer, word: &[u8; 32]) {
    let mut digits = [0u8; 64];
    match hex::encode_to_slice(word.as_slice(), &mut digits) {
        Ok(()) => {}
        Err(_) => {}
    }
    let mut first: usize = 0;
    while first < 63 && digits[first] == b'0' {
        first += 1;
    }
    let mut quoted: Vec<u8> = Vec::with_capacity(68);
    quoted.extend_from_slice(b"\"0x");
    if let Some(significant) = digits.get(first..) {
        quoted.extend_from_slice(significant);
    }
    quoted.push(b'"');
    writer.raw(quoted.as_slice());
}

pub fn empty_array(value: Value, otherwise: Error) -> Result<(), Error> {
    if value.kind() != Kind::Array {
        return Err(Error::ExpectedArray);
    }
    if value.len() != 0 {
        return Err(otherwise);
    }
    Ok(())
}
