use beaconstate::bytes::number_chunk;
use beaconstate::Forms;
use statetransition::views;

use crate::wire;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rooted {
    pub root: [u8; 32],
    pub length: usize,
    pub body: [u8; 32],
    pub roots: Vec<[u8; 32]>,
    pub payload_roots: Vec<[u8; 32]>,
}

pub fn rooted(block: &views::Block, signed_length: usize) -> Rooted {
    Rooted { root: block.root, length: signed_length, body: block.body.root, roots: block.body.roots.clone(), payload_roots: block.body.payload_roots.clone() }
}

pub fn reparse<'a>(forms: &Forms, signed: &'a [u8], held: &Rooted) -> Option<(views::Block<'a>, [u8; 96])> {
    if signed.len() != held.length {
        return None;
    }
    let schema = &forms.types.schema;
    let outer = schema.fields(forms.types.blocks.signed_block, signed)?;
    let message = outer.first()?.of(signed);
    let signature = outer.get(1)?.of(signed);
    if signature.len() != 96 {
        return None;
    }
    let parts = schema.fields(forms.types.blocks.block, message)?;
    let body = parts.get(4)?.of(message);
    let body_parts = schema.fields(forms.types.blocks.body, body)?;
    if body_parts.len() != held.roots.len() {
        return None;
    }
    let slot = wire::number(message, 0);
    let proposer_index = wire::number(message, 8);
    let parent_root = wire::root(message, 16);
    let state_root = wire::root(message, 48);
    let fields = vec![number_chunk(slot), number_chunk(proposer_index), parent_root, state_root, held.body];
    if schema.joined(forms.types.blocks.block, fields)? != held.root {
        return None;
    }
    Some((
        views::Block {
            fork: forms.fork,
            slot: slot,
            proposer_index: proposer_index,
            parent_root: parent_root,
            state_root: state_root,
            root: held.root,
            body: views::Body { bytes: body, parts: body_parts, root: held.body, roots: held.roots.clone(), payload_roots: held.payload_roots.clone() },
        },
        wire::signature(signature, 0),
    ))
}
