use beacon::schema::TypeId;
use json::Kind;
use json::Value;

use crate::plan::Field;
use crate::plan::NONE;
use crate::plan::Plan;
use crate::plan::Shape;
use crate::text::decimal;
use crate::text::hex_into;
use crate::text::hex_length;
use crate::text::wide;
use crate::write::bit_count;
use crate::write::bits_fit;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Unknown,
    NotText,
    NotNumber,
    NotHex,
    NotFlag,
    NotList,
    NotObject,
    Missing(&'static str),
    Length,
    Limit,
    Bits,
}

fn with_text<T, F: Fn(&[u8]) -> Result<T, Fault>>(value: &Value, then: F) -> Result<T, Fault> {
    let raw = match value.as_str_raw() {
        Some(raw) => raw,
        None => return Err(Fault::NotText),
    };
    if !value.has_escapes() {
        return then(raw);
    }
    let mut plain: Vec<u8> = Vec::with_capacity(raw.len());
    if !value.unescape_into(&mut plain) {
        return Err(Fault::NotText);
    }
    then(plain.as_slice())
}

fn number(value: &Value, width: usize, out: &mut Vec<u8>) -> Result<(), Fault> {
    let read = with_text(value, |text: &[u8]| match decimal(text) {
        Some(read) => Ok(read),
        None => Err(Fault::NotNumber),
    })?;
    if width < 8 && read >> (8 * width) != 0 {
        return Err(Fault::NotNumber);
    }
    match read.to_le_bytes().get(..width) {
        Some(part) => out.extend_from_slice(part),
        None => return Err(Fault::Unknown),
    }
    Ok(())
}

fn bytes(value: &Value, out: &mut Vec<u8>) -> Result<(), Fault> {
    let good = match value.as_str_raw() {
        Some(raw) if !value.has_escapes() => hex_into(raw, out),
        Some(_) => with_text(value, |text: &[u8]| Ok(text.to_vec())).map(|plain| hex_into(plain.as_slice(), out))?,
        None => return Err(Fault::NotText),
    };
    if good { Ok(()) } else { Err(Fault::NotHex) }
}

fn sized(value: &Value) -> Result<usize, Fault> {
    with_text(value, |text: &[u8]| match hex_length(text) {
        Some(length) => Ok(length),
        None => Err(Fault::NotHex),
    })
}

fn put_offset(out: &mut Vec<u8>, at: usize, offset: usize) -> Result<(), Fault> {
    let slots = out.as_mut_slice();
    if offset > u32::MAX as usize || slots.len() < 4 || at > slots.len() - 4 {
        return Err(Fault::Length);
    }
    let bytes = (offset as u32).to_le_bytes();
    slots[at] = bytes[0];
    slots[at + 1] = bytes[1];
    slots[at + 2] = bytes[2];
    slots[at + 3] = bytes[3];
    Ok(())
}

fn sequence(plan: &Plan, element: TypeId, size: usize, count: usize, limit: u64, value: &Value, out: &mut Vec<u8>) -> Result<(), Fault> {
    if value.kind() != Kind::Array {
        return Err(Fault::NotList);
    }
    let held = value.len();
    if held as u64 > limit {
        return Err(Fault::Limit);
    }
    if count != NONE && held != count {
        return Err(Fault::Length);
    }
    let base = out.len();
    if size == 0 {
        out.resize(base.saturating_add(held.saturating_mul(4)), 0);
    }
    let mut items = value.iter_array();
    let mut slot = base;
    while let Some(item) = items.next() {
        if size == 0 {
            let offset = out.len().saturating_sub(base);
            put_offset(out, slot, offset)?;
            slot = slot.saturating_add(4);
        }
        read(plan, element, &item, out)?;
    }
    Ok(())
}

fn record(plan: &Plan, fields: &[Field], value: &Value, out: &mut Vec<u8>) -> Result<(), Fault> {
    if value.kind() != Kind::Object {
        return Err(Fault::NotObject);
    }
    let base = out.len();
    let mut index: usize = 0;
    while index < fields.len() {
        let field = &fields[index];
        if field.size == 0 {
            out.extend_from_slice(&[0u8; 4]);
        } else {
            match value.get(field.name.as_bytes()) {
                Some(part) => read(plan, field.form, &part, out)?,
                None => return Err(Fault::Missing(field.name)),
            }
        }
        index += 1;
    }
    index = 0;
    while index < fields.len() {
        let field = &fields[index];
        if field.size == 0 {
            let offset = out.len().saturating_sub(base);
            put_offset(out, base.saturating_add(field.at), offset)?;
            match value.get(field.name.as_bytes()) {
                Some(part) => read(plan, field.form, &part, out)?,
                None => return Err(Fault::Missing(field.name)),
            }
        }
        index += 1;
    }
    Ok(())
}

pub fn read(plan: &Plan, id: TypeId, value: &Value, out: &mut Vec<u8>) -> Result<(), Fault> {
    match plan.shape(id) {
        Shape::Unknown => Err(Fault::Unknown),
        Shape::Number(width) => number(value, *width, out),
        Shape::Wide(width) => {
            let width = *width;
            let read = with_text(value, |text: &[u8]| match wide(text, width) {
                Some(read) => Ok(read),
                None => Err(Fault::NotNumber),
            })?;
            match read.get(..width) {
                Some(part) => out.extend_from_slice(part),
                None => return Err(Fault::NotNumber),
            }
            Ok(())
        }
        Shape::Flag => match value.as_bool() {
            Some(flag) => {
                out.push(flag as u8);
                Ok(())
            }
            None => Err(Fault::NotFlag),
        },
        Shape::Bytes(length) => {
            if sized(value)? != *length {
                return Err(Fault::Length);
            }
            bytes(value, out)
        }
        Shape::ByteList(limit) => {
            if sized(value)? as u64 > *limit {
                return Err(Fault::Limit);
            }
            bytes(value, out)
        }
        Shape::Bits(count) => {
            if sized(value)? != count.div_ceil(8) {
                return Err(Fault::Length);
            }
            let start = out.len();
            bytes(value, out)?;
            match out.get(start..) {
                Some(part) if bits_fit(part, *count) => Ok(()),
                _ => Err(Fault::Bits),
            }
        }
        Shape::BitList(limit) => {
            if sized(value)? as u64 > limit / 8 + 1 {
                return Err(Fault::Limit);
            }
            let start = out.len();
            bytes(value, out)?;
            let count = match out.get(start..) {
                Some(part) => bit_count(part),
                None => None,
            };
            match count {
                Some(count) if count <= *limit => Ok(()),
                Some(_) => Err(Fault::Limit),
                None => Err(Fault::Bits),
            }
        }
        Shape::Sequence { element, size, count, limit } => sequence(plan, *element, *size, *count, *limit, value, out),
        Shape::Record { fields, .. } => record(plan, fields.as_slice(), value, out),
    }
}
