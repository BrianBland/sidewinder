use beacon::schema::Schema;
use beacon::schema::Span;
use beacon::schema::TypeId;
use beaconstate::Fork;
use beaconstate::Forms;
pub use beaconstate::blank::fields_of;
use beaconstate::bytes::number_chunk;
use beaconstate::bytes::root_at;
use beaconstate::bytes::signature_at;
use beaconstate::bytes::u64_at;

use crate::refusal::Refusal;
use crate::refusal::refuse;
use crate::refusal::there;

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

pub fn parse_body<'a>(forms: &Forms, bytes: &'a [u8]) -> Result<Body<'a>, Refusal> {
    let schema = &forms.types.schema;
    let kinds = fields_of(schema, forms.types.blocks.body);
    let parts = there(schema.fields(forms.types.blocks.body, bytes), "the block body is not well formed")?;
    if parts.len() != kinds.len() {
        return refuse("the block body is not well formed");
    }
    let mut roots: Vec<[u8; 32]> = Vec::with_capacity(kinds.len().saturating_add(1));
    let mut payload_roots: Vec<[u8; 32]> = Vec::new();
    for (at, (kind, span)) in kinds.iter().zip(parts.iter()).enumerate() {
        let part = span.of(bytes);
        let root = if !forms.fork.is_gloas() && at == FULU_BODY_PAYLOAD {
            payload_roots = there(schema.field_roots(forms.types.payload, part), "the execution payload is not well formed")?;
            schema.joined(forms.types.payload, payload_roots.clone())
        } else {
            schema.root(*kind, part)
        };
        roots.push(there(root, "the block body is not well formed")?);
    }
    let root = there(schema.joined(forms.types.blocks.body, roots.clone()), "the block body is not well formed")?;
    Ok(Body { bytes: bytes, parts: parts, root: root, roots: roots, payload_roots: payload_roots })
}

pub fn parse_block<'a>(forms: &Forms, bytes: &'a [u8]) -> Result<Block<'a>, Refusal> {
    let schema = &forms.types.schema;
    let parts = there(schema.fields(forms.types.blocks.block, bytes), "the block is not well formed")?;
    let body = parse_body(forms, there(parts.get(4), "the block is not well formed")?.of(bytes))?;
    let slot = u64_at(bytes, 0);
    let proposer_index = u64_at(bytes, 8);
    let parent_root = root_at(bytes, 16);
    let state_root = root_at(bytes, 48);
    let roots = vec![number_chunk(slot), number_chunk(proposer_index), parent_root, state_root, body.root];
    let root = there(schema.joined(forms.types.blocks.block, roots), "the block is not well formed")?;
    Ok(Block { fork: forms.fork, slot: slot, proposer_index: proposer_index, parent_root: parent_root, state_root: state_root, root: root, body: body })
}

pub fn parse_signed<'a>(forms: &Forms, bytes: &'a [u8]) -> Result<(Block<'a>, [u8; 96]), Refusal> {
    let parts = there(forms.types.schema.fields(forms.types.blocks.signed_block, bytes), "the signed block is not well formed")?;
    match (parts.first(), parts.get(1)) {
        (Some(message), Some(signature)) => Ok((parse_block(forms, message.of(bytes))?, signature_at(signature.of(bytes), 0))),
        _ => refuse("the signed block is not well formed"),
    }
}

pub fn items<'a>(schema: &Schema, list: TypeId, bytes: &'a [u8]) -> Result<Vec<&'a [u8]>, Refusal> {
    let spans = there(schema.items(list, bytes), "a list is not well formed")?;
    Ok(spans.iter().map(|span| span.of(bytes)).collect())
}

pub fn parts<'a>(schema: &Schema, id: TypeId, bytes: &'a [u8]) -> Result<Vec<&'a [u8]>, Refusal> {
    let spans = there(schema.fields(id, bytes), "an object is not well formed")?;
    Ok(spans.iter().map(|span| span.of(bytes)).collect())
}

pub fn field<'a>(parts: &[&'a [u8]], at: usize) -> Result<&'a [u8], Refusal> {
    there(parts.get(at).copied(), "an object lacks a field")
}

pub fn body_part<'a>(body: &Body<'a>, at: usize) -> Result<&'a [u8], Refusal> {
    Ok(there(body.parts.get(at), "the block body lacks a field")?.of(body.bytes))
}

pub fn checked(schema: &Schema, id: TypeId, bytes: &[u8]) -> Result<[u8; 32], Refusal> {
    there(schema.root(id, bytes), "an object is not well formed")
}

pub fn bit(bytes: &[u8], at: usize) -> bool {
    bytes.get(at / 8).is_some_and(|byte| (byte >> (at % 8)) & 1 == 1)
}

pub fn bitlist_len(bytes: &[u8]) -> usize {
    match bytes.last() {
        None | Some(0) => 0,
        Some(last) => bytes.len().saturating_sub(1).saturating_mul(8).saturating_add(7usize.saturating_sub(last.leading_zeros() as usize)),
    }
}
