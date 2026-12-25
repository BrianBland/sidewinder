use json::Document;
use json::Value;
use types::U256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Malformed,
    Remote,
    Unknown,
    Missing(&'static str),
    Invalid(&'static str),
    HeaderHash,
    TransactionsRoot,
    ReceiptsRoot,
    ReceiptCount,
    TransactionType(u64),
}

pub fn parse<'a>(reply: &'a [u8]) -> Result<Document<'a>, Fault> {
    match Document::parse(reply) {
        Ok(document) => Ok(document),
        Err(_) => Err(Fault::Malformed),
    }
}

pub fn result<'a>(document: &'a Document<'a>) -> Result<Value<'a>, Fault> {
    let root = document.root();
    match root.get(b"error") {
        Some(error) => {
            if !error.is_null() {
                return Err(Fault::Remote);
            }
        }
        None => {}
    }
    let found = match root.get(b"result") {
        Some(found) => found,
        None => return Err(Fault::Missing("result")),
    };
    if found.is_null() {
        return Err(Fault::Unknown);
    }
    Ok(found)
}

pub fn optional<'a>(object: &Value<'a>, name: &'static str) -> Option<Value<'a>> {
    match object.get(name.as_bytes()) {
        Some(value) => {
            if value.is_null() {
                return None;
            }
            Some(value)
        }
        None => None,
    }
}

pub fn required<'a>(object: &Value<'a>, name: &'static str) -> Result<Value<'a>, Fault> {
    match optional(object, name) {
        Some(value) => Ok(value),
        None => Err(Fault::Missing(name)),
    }
}

fn prefixed<'a>(value: &Value<'a>, name: &'static str) -> Result<&'a [u8], Fault> {
    let text = match value.as_str_raw() {
        Some(text) => text,
        None => return Err(Fault::Invalid(name)),
    };
    if !hex::has_prefix(text) {
        return Err(Fault::Invalid(name));
    }
    Ok(text)
}

pub fn fixed_of<const N: usize>(value: &Value, name: &'static str) -> Result<[u8; N], Fault> {
    let text = prefixed(value, name)?;
    match hex::decode_into_array::<N>(text) {
        Ok(bytes) => Ok(bytes),
        Err(_) => Err(Fault::Invalid(name)),
    }
}

pub fn fixed<const N: usize>(object: &Value, name: &'static str) -> Result<[u8; N], Fault> {
    fixed_of::<N>(&required(object, name)?, name)
}

pub fn optional_fixed<const N: usize>(object: &Value, name: &'static str) -> Result<Option<[u8; N]>, Fault> {
    match optional(object, name) {
        None => Ok(None),
        Some(value) => Ok(Some(fixed_of::<N>(&value, name)?)),
    }
}

pub fn number_of(value: &Value, name: &'static str) -> Result<u64, Fault> {
    let text = match value.as_str_raw() {
        Some(text) => text,
        None => return Err(Fault::Invalid(name)),
    };
    match hex::decode_quantity_u64(text) {
        Ok(number) => Ok(number),
        Err(_) => Err(Fault::Invalid(name)),
    }
}

pub fn number(object: &Value, name: &'static str) -> Result<u64, Fault> {
    number_of(&required(object, name)?, name)
}

pub fn optional_number(object: &Value, name: &'static str) -> Result<Option<u64>, Fault> {
    match optional(object, name) {
        None => Ok(None),
        Some(value) => Ok(Some(number_of(&value, name)?)),
    }
}

pub fn word(object: &Value, name: &'static str) -> Result<[u8; 32], Fault> {
    let text = hex::strip_prefix(prefixed(&required(object, name)?, name)?);
    if text.len() == 0 || text.len() > 64 {
        return Err(Fault::Invalid(name));
    }
    let mut padded = [b'0'; 64];
    padded[64 - text.len()..].copy_from_slice(text);
    match hex::decode_into_array::<32>(padded.as_slice()) {
        Ok(bytes) => Ok(bytes),
        Err(_) => Err(Fault::Invalid(name)),
    }
}

pub fn uint(object: &Value, name: &'static str) -> Result<U256, Fault> {
    Ok(U256::from_be_bytes(&word(object, name)?))
}

pub fn bytes(object: &Value, name: &'static str, out: &mut Vec<u8>) -> Result<(), Fault> {
    bytes_of(&required(object, name)?, name, out)
}

pub fn bytes_of(value: &Value, name: &'static str, out: &mut Vec<u8>) -> Result<(), Fault> {
    let text = prefixed(value, name)?;
    match hex::decode_into(text, out) {
        Ok(()) => Ok(()),
        Err(_) => Err(Fault::Invalid(name)),
    }
}

pub fn decimal_of(value: &Value, name: &'static str) -> Result<u64, Fault> {
    let text = match value.as_str_raw() {
        Some(text) => text,
        None => return Err(Fault::Invalid(name)),
    };
    if text.len() == 0 {
        return Err(Fault::Invalid(name));
    }
    let mut total: u64 = 0;
    let mut index: usize = 0;
    while index < text.len() {
        let digit = text[index];
        if digit < b'0' || digit > b'9' {
            return Err(Fault::Invalid(name));
        }
        total = match total.checked_mul(10) {
            Some(shifted) => match shifted.checked_add((digit - b'0') as u64) {
                Some(sum) => sum,
                None => return Err(Fault::Invalid(name)),
            },
            None => return Err(Fault::Invalid(name)),
        };
        index += 1;
    }
    Ok(total)
}
