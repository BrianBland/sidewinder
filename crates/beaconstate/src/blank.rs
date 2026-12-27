use std::sync::Arc;

use beacon::schema::Kind;
use beacon::schema::Schema;
use beacon::schema::TypeId;

use crate::forms::Forms;
use crate::state::BeaconState;

pub fn fields_of(schema: &Schema, id: TypeId) -> Vec<TypeId> {
    match schema.kind(id) {
        Kind::Container(fields) => fields.clone(),
        Kind::ProgressiveContainer(fields) => fields.clone(),
        _ => Vec::new(),
    }
}

pub fn container(schema: &Schema, id: TypeId, parts: &[Vec<u8>]) -> Option<Vec<u8>> {
    let kinds = fields_of(schema, id);
    if kinds.len() != parts.len() {
        return None;
    }
    let mut head: usize = 0;
    let mut at: usize = 0;
    while at < kinds.len() {
        head = head.saturating_add(match schema.fixed_size(kinds[at]) {
            Some(size) => size,
            None => 4,
        });
        at += 1;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut next = head;
    at = 0;
    while at < kinds.len() {
        if schema.fixed_size(kinds[at]).is_some() {
            out.extend_from_slice(parts[at].as_slice());
        } else {
            out.extend_from_slice(&(next as u32).to_le_bytes());
            next = next.saturating_add(parts[at].len());
        }
        at += 1;
    }
    at = 0;
    while at < kinds.len() {
        if schema.fixed_size(kinds[at]).is_none() {
            out.extend_from_slice(parts[at].as_slice());
        }
        at += 1;
    }
    Some(out)
}

pub fn zero(schema: &Schema, id: TypeId) -> Vec<u8> {
    match schema.kind(id) {
        Kind::Container(fields) | Kind::ProgressiveContainer(fields) => {
            let mut parts: Vec<Vec<u8>> = Vec::new();
            let mut at: usize = 0;
            while at < fields.len() {
                parts.push(zero(schema, fields[at]));
                at += 1;
            }
            container(schema, id, parts.as_slice()).unwrap_or_default()
        }
        Kind::Vector(element, count) => {
            let one = zero(schema, *element);
            let mut out: Vec<u8> = Vec::new();
            let mut at: usize = 0;
            while at < *count {
                out.extend_from_slice(one.as_slice());
                at += 1;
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
    BeaconState::decode(forms, zero(&forms.schema, forms.state).as_slice(), threads)
}
