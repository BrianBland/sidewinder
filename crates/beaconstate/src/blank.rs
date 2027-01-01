use std::sync::Arc;

use beacon::schema::Kind;
use beacon::schema::Schema;
use beacon::schema::TypeId;

use crate::forms::Forms;
use crate::state::BeaconState;

pub fn fields_of(schema: &Schema, id: TypeId) -> Vec<TypeId> {
    schema.fields_of(id).unwrap_or(&[]).to_vec()
}

pub fn container(schema: &Schema, form: TypeId, parts: &[&[u8]]) -> Option<Vec<u8>> {
    let kinds = fields_of(schema, form);
    if kinds.len() != parts.len() {
        return None;
    }
    let mut head: usize = 0;
    let mut total: usize = 0;
    for (kind, part) in kinds.iter().zip(parts.iter()) {
        match schema.fixed_size(*kind) {
            Some(size) => {
                if size != part.len() {
                    return None;
                }
                head = head.saturating_add(size);
                total = total.saturating_add(size);
            }
            None => {
                head = head.saturating_add(4);
                total = total.saturating_add(4).saturating_add(part.len());
            }
        }
    }
    if total > u32::MAX as usize {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(total);
    let mut next = head;
    for (kind, part) in kinds.iter().zip(parts.iter()) {
        match schema.fixed_size(*kind) {
            Some(_) => out.extend_from_slice(part),
            None => {
                out.extend_from_slice(&(next as u32).to_le_bytes());
                next = next.saturating_add(part.len());
            }
        }
    }
    for (kind, part) in kinds.iter().zip(parts.iter()) {
        if schema.fixed_size(*kind).is_none() {
            out.extend_from_slice(part);
        }
    }
    Some(out)
}

pub fn zero(schema: &Schema, id: TypeId) -> Vec<u8> {
    match schema.kind(id) {
        Kind::Container(fields) | Kind::ProgressiveContainer(fields) => {
            let parts: Vec<Vec<u8>> = fields.iter().map(|field: &TypeId| zero(schema, *field)).collect();
            let parts: Vec<&[u8]> = parts.iter().map(|part: &Vec<u8>| part.as_slice()).collect();
            container(schema, id, parts.as_slice()).unwrap_or_default()
        }
        Kind::Vector(element, count) => {
            let one = zero(schema, *element);
            let mut out: Vec<u8> = Vec::new();
            for _ in 0..*count {
                out.extend_from_slice(one.as_slice());
            }
            out
        }
        _ => match schema.fixed_size(id) {
            Some(size) => vec![0u8; size],
            None => Vec::new(),
        },
    }
}

pub fn blank(forms: &Arc<Forms>, threads: usize) -> Option<BeaconState> {
    BeaconState::decode(forms, zero(&forms.types.schema, forms.state).as_slice(), threads)
}
