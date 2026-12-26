use beacon::schema::Kind;
use beacon::schema::Schema;
use beacon::schema::Span;
use beacon::schema::TypeId;
use beaconstate::Fork;
use beaconstate::Forms;
use beaconstate::bytes::number_chunk;
use beaconstate::bytes::root_at;
use beaconstate::bytes::signature_at;
use beaconstate::bytes::u64_at;

use crate::refusal::Refusal;
use crate::refusal::refuse;

pub const BODY_RANDAO: usize = 0;
pub const BODY_ETH1: usize = 1;
pub const BODY_PROPOSER_SLASHINGS: usize = 3;
pub const BODY_ATTESTER_SLASHINGS: usize = 4;
pub const BODY_ATTESTATIONS: usize = 5;
pub const BODY_DEPOSITS: usize = 6;
pub const BODY_EXITS: usize = 7;
pub const BODY_SYNC_AGGREGATE: usize = 8;
pub const FULU_BODY_PAYLOAD: usize = 9;
pub const FULU_BODY_BLS_CHANGES: usize = 10;
pub const FULU_BODY_COMMITMENTS: usize = 11;
pub const FULU_BODY_REQUESTS: usize = 12;
pub const GLOAS_BODY_BLS_CHANGES: usize = 9;
pub const GLOAS_BODY_BID: usize = 10;
pub const GLOAS_BODY_PAYLOAD_ATTESTATIONS: usize = 11;
pub const GLOAS_BODY_REQUESTS: usize = 12;

pub const BID_PARENT_HASH: usize = 0;
pub const BID_PARENT_ROOT: usize = 1;
pub const BID_BLOCK_HASH: usize = 2;
pub const BID_PREV_RANDAO: usize = 3;
pub const BID_FEE_RECIPIENT: usize = 4;
pub const BID_GAS_LIMIT: usize = 5;
pub const BID_BUILDER_INDEX: usize = 6;
pub const BID_SLOT: usize = 7;
pub const BID_VALUE: usize = 8;
pub const BID_COMMITMENTS: usize = 10;
pub const BID_REQUESTS_ROOT: usize = 11;

pub const PAYLOAD_PARENT_HASH: usize = 0;
pub const PAYLOAD_PREV_RANDAO: usize = 5;
pub const PAYLOAD_GAS_LIMIT: usize = 7;
pub const PAYLOAD_TIMESTAMP: usize = 9;
pub const PAYLOAD_EXTRA_DATA: usize = 10;
pub const PAYLOAD_BLOCK_HASH: usize = 12;
pub const PAYLOAD_TRANSACTIONS: usize = 13;
pub const PAYLOAD_WITHDRAWALS: usize = 14;
pub const PAYLOAD_SLOT_NUMBER: usize = 18;

pub struct Body<'a> {
    pub bytes: &'a [u8],
    pub parts: Vec<Span>,
    pub root: [u8; 32],
    pub roots: Vec<[u8; 32]>,
    pub payload_roots: Vec<[u8; 32]>,
}

pub struct Block<'a> {
    pub fork: Fork,
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: [u8; 32],
    pub state_root: [u8; 32],
    pub root: [u8; 32],
    pub body: Body<'a>,
}

pub fn fields_of(schema: &Schema, id: TypeId) -> Vec<TypeId> {
    match schema.kind(id) {
        Kind::Container(fields) => fields.clone(),
        Kind::ProgressiveContainer(fields) => fields.clone(),
        _ => Vec::new(),
    }
}

pub fn element_of(schema: &Schema, id: TypeId) -> Option<TypeId> {
    match schema.kind(id) {
        Kind::List(element, _) => Some(*element),
        Kind::ProgressiveList(element, _) => Some(*element),
        Kind::Vector(element, _) => Some(*element),
        _ => None,
    }
}

pub fn parse_body<'a>(forms: &Forms, bytes: &'a [u8]) -> Result<Body<'a>, Refusal> {
    let schema = &forms.schema;
    let kinds = fields_of(schema, forms.body);
    let parts = match schema.fields(forms.body, bytes) {
        Some(parts) => parts,
        None => return refuse("the block body is not well formed"),
    };
    let mut roots: Vec<[u8; 32]> = Vec::with_capacity(kinds.len() + 1);
    let mut payload_roots: Vec<[u8; 32]> = Vec::new();
    let mut at: usize = 0;
    while at < kinds.len() {
        let part = parts[at].of(bytes);
        let root = if !forms.fork.is_gloas() && at == FULU_BODY_PAYLOAD {
            payload_roots = match schema.field_roots(forms.payload, part) {
                Some(found) => found,
                None => return refuse("the execution payload is not well formed"),
            };
            schema.joined(forms.payload, payload_roots.clone())
        } else {
            schema.root(kinds[at], part)
        };
        match root {
            Some(root) => roots.push(root),
            None => return refuse("the block body is not well formed"),
        }
        at += 1;
    }
    match schema.joined(forms.body, roots.clone()) {
        Some(root) => Ok(Body { bytes: bytes, parts: parts, root: root, roots: roots, payload_roots: payload_roots }),
        None => refuse("the block body is not well formed"),
    }
}

pub fn parse_block<'a>(forms: &Forms, bytes: &'a [u8]) -> Result<Block<'a>, Refusal> {
    let schema = &forms.schema;
    let parts = match schema.fields(forms.block, bytes) {
        Some(parts) => parts,
        None => return refuse("the block is not well formed"),
    };
    let body = parse_body(forms, parts[4].of(bytes))?;
    let slot = u64_at(bytes, 0);
    let proposer_index = u64_at(bytes, 8);
    let parent_root = root_at(bytes, 16);
    let state_root = root_at(bytes, 48);
    let roots = vec![number_chunk(slot), number_chunk(proposer_index), parent_root, state_root, body.root];
    match schema.joined(forms.block, roots) {
        Some(root) => Ok(Block { fork: forms.fork, slot: slot, proposer_index: proposer_index, parent_root: parent_root, state_root: state_root, root: root, body: body }),
        None => refuse("the block is not well formed"),
    }
}

pub fn parse_signed<'a>(forms: &Forms, bytes: &'a [u8]) -> Result<(Block<'a>, [u8; 96]), Refusal> {
    let parts = match forms.schema.fields(forms.signed_block, bytes) {
        Some(parts) => parts,
        None => return refuse("the signed block is not well formed"),
    };
    let block = parse_block(forms, parts[0].of(bytes))?;
    Ok((block, signature_at(parts[1].of(bytes), 0)))
}

pub struct Envelope<'a> {
    pub payload: &'a [u8],
    pub payload_parts: Vec<Span>,
    pub requests: &'a [u8],
    pub requests_root: [u8; 32],
    pub builder_index: u64,
    pub beacon_block_root: [u8; 32],
    pub parent_beacon_block_root: [u8; 32],
    pub slot: u64,
    pub block_hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub root: [u8; 32],
    pub signature: [u8; 96],
}

pub fn parse_envelope<'a>(forms: &Forms, signed: &'a [u8]) -> Result<Envelope<'a>, Refusal> {
    let schema = &forms.schema;
    let (form, signed_form) = match (forms.envelope, forms.signed_envelope) {
        (Some(form), Some(signed_form)) => (form, signed_form),
        _ => return refuse("no envelopes in this fork"),
    };
    let outer = parts(schema, signed_form, signed)?;
    let message = outer[0];
    let fields = parts(schema, form, message)?;
    let roots = match schema.field_roots(form, message) {
        Some(roots) => roots,
        None => return refuse("the envelope is not well formed"),
    };
    if fields.len() < 5 || roots.len() < 5 {
        return refuse("the envelope is not well formed");
    }
    let requests_root = roots[1];
    let root = match schema.joined(form, roots) {
        Some(root) => root,
        None => return refuse("the envelope is not well formed"),
    };
    let payload = fields[0];
    let payload_parts = match schema.fields(forms.payload, payload) {
        Some(found) => found,
        None => return refuse("the execution payload is not well formed"),
    };
    if payload_parts.len() <= PAYLOAD_SLOT_NUMBER {
        return refuse("the execution payload is not of Gloas");
    }
    Ok(Envelope {
        payload: payload,
        requests: fields[1],
        requests_root: requests_root,
        builder_index: u64_at(fields[2], 0),
        beacon_block_root: root_at(fields[3], 0),
        parent_beacon_block_root: root_at(fields[4], 0),
        slot: u64_at(payload_parts[PAYLOAD_SLOT_NUMBER].of(payload), 0),
        block_hash: root_at(payload_parts[PAYLOAD_BLOCK_HASH].of(payload), 0),
        parent_hash: root_at(payload_parts[PAYLOAD_PARENT_HASH].of(payload), 0),
        root: root,
        signature: signature_at(outer[1], 0),
        payload_parts: payload_parts,
    })
}

pub fn items<'a>(schema: &Schema, list: TypeId, bytes: &'a [u8]) -> Result<Vec<&'a [u8]>, Refusal> {
    match schema.items(list, bytes) {
        Some(spans) => {
            let mut out: Vec<&'a [u8]> = Vec::with_capacity(spans.len());
            let mut at: usize = 0;
            while at < spans.len() {
                out.push(spans[at].of(bytes));
                at += 1;
            }
            Ok(out)
        }
        None => refuse("a list is not well formed"),
    }
}

pub fn parts<'a>(schema: &Schema, id: TypeId, bytes: &'a [u8]) -> Result<Vec<&'a [u8]>, Refusal> {
    match schema.fields(id, bytes) {
        Some(spans) => {
            let mut out: Vec<&'a [u8]> = Vec::with_capacity(spans.len());
            let mut at: usize = 0;
            while at < spans.len() {
                out.push(spans[at].of(bytes));
                at += 1;
            }
            Ok(out)
        }
        None => refuse("an object is not well formed"),
    }
}

pub fn checked(schema: &Schema, id: TypeId, bytes: &[u8]) -> Result<[u8; 32], Refusal> {
    match schema.root(id, bytes) {
        Some(root) => Ok(root),
        None => refuse("an object is not well formed"),
    }
}

pub fn bit(bytes: &[u8], at: usize) -> bool {
    match bytes.get(at / 8) {
        Some(byte) => (byte >> (at % 8)) & 1 == 1,
        None => false,
    }
}

pub fn bitlist_len(bytes: &[u8]) -> usize {
    match bytes.last() {
        Some(last) => {
            if *last == 0 {
                return 0;
            }
            (bytes.len() - 1) * 8 + (7 - last.leading_zeros() as usize)
        }
        None => 0,
    }
}
