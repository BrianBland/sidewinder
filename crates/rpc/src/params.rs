use json::Kind;
use json::Value;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wrong {
    Method,
    Params,
}

impl From<hex::Error> for Wrong {
    fn from(_error: hex::Error) -> Wrong {
        Wrong::Params
    }
}

pub fn given<'a>(value: Option<Value<'a>>) -> Option<Value<'a>> {
    value.filter(|value| !value.is_null())
}

pub fn maybe<'a, T>(value: Option<Value<'a>>, read: impl Fn(Option<Value<'a>>) -> Result<T, Wrong>) -> Result<Option<T>, Wrong> {
    match given(value) {
        Some(value) => Ok(Some(read(Some(value))?)),
        None => Ok(None),
    }
}

pub fn defaulted<'a, T>(value: Option<Value<'a>>, read: impl Fn(Option<Value<'a>>) -> Result<T, Wrong>, missing: T) -> Result<T, Wrong> {
    Ok(maybe(value, read)?.unwrap_or(missing))
}

fn of_kind<'a>(value: Option<Value<'a>>, kind: Kind) -> Result<Value<'a>, Wrong> {
    value.filter(|value| value.kind() == kind).ok_or(Wrong::Params)
}

pub fn object<'a>(value: Option<Value<'a>>) -> Result<Value<'a>, Wrong> {
    of_kind(value, Kind::Object)
}

pub fn array<'a>(value: Option<Value<'a>>, most: usize) -> Result<Value<'a>, Wrong> {
    of_kind(value, Kind::Array)?;
    value.filter(|value| value.len() <= most).ok_or(Wrong::Params)
}

pub fn list<'a, T>(value: Option<Value<'a>>, most: usize, read: impl Fn(Option<Value<'a>>) -> Result<T, Wrong>) -> Result<Vec<T>, Wrong> {
    let value = array(value, most)?;
    let mut out: Vec<T> = Vec::with_capacity(value.len());
    let mut items = value.iter_array();
    while let Some(item) = items.next() {
        out.push(read(Some(item))?);
    }
    Ok(out)
}

pub fn arguments<'a, const N: usize>(params: Option<Value<'a>>, least: usize) -> Result<[Option<Value<'a>>; N], Wrong> {
    let mut found: [Option<Value<'a>>; N] = [None; N];
    let Some(params) = params else {
        return if least == 0 { Ok(found) } else { Err(Wrong::Params) };
    };
    let params = array(Some(params), N)?;
    if params.len() < least {
        return Err(Wrong::Params);
    }
    let mut items = params.iter_array();
    for place in found.iter_mut() {
        *place = items.next();
    }
    Ok(found)
}

pub fn text<'a>(value: Option<Value<'a>>) -> Result<&'a [u8], Wrong> {
    value.and_then(|value| value.as_str_raw()).ok_or(Wrong::Params)
}

pub fn flag(value: Option<Value>) -> Result<bool, Wrong> {
    value.and_then(|value| value.as_bool()).ok_or(Wrong::Params)
}

fn hex_text<'a>(value: Option<Value<'a>>) -> Result<&'a [u8], Wrong> {
    let text = text(value)?;
    if hex::has_prefix(text) { Ok(text) } else { Err(Wrong::Params) }
}

pub fn fixed<const N: usize>(value: Option<Value>) -> Result<[u8; N], Wrong> {
    Ok(hex::decode_into_array::<N>(hex_text(value)?)?)
}

pub fn data_into(value: Option<Value>, out: &mut Vec<u8>) -> Result<(), Wrong> {
    Ok(hex::decode_into(hex_text(value)?, out)?)
}

pub fn data(value: Option<Value>) -> Result<Vec<u8>, Wrong> {
    let mut out: Vec<u8> = Vec::new();
    data_into(value, &mut out)?;
    Ok(out)
}

pub fn quantity(value: Option<Value>) -> Result<u64, Wrong> {
    Ok(hex::decode_quantity_u64(text(value)?)?)
}

pub fn number(value: Option<Value>) -> Result<u64, Wrong> {
    match value.and_then(|value| value.as_u64()) {
        Some(number) => Ok(number),
        None => quantity(value),
    }
}

pub fn padded(digits: &[u8]) -> Result<[u8; 32], Wrong> {
    let zeros = 64usize.checked_sub(digits.len()).ok_or(Wrong::Params)?;
    let mut all = [b'0'; 64];
    all[zeros..64].copy_from_slice(digits);
    Ok(hex::decode_into_array::<32>(&all)?)
}

pub fn word(value: Option<Value>) -> Result<[u8; 32], Wrong> {
    match hex_text(value)?.get(2..) {
        Some(digits) if !digits.is_empty() => padded(digits),
        _ => Err(Wrong::Params),
    }
}

pub fn quantity_word(value: Option<Value>) -> Result<[u8; 32], Wrong> {
    let text = hex_text(value)?;
    if text.len() > 3 && text.get(2) == Some(&b'0') { Err(Wrong::Params) } else { word(value) }
}
