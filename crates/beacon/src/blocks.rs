use crate::config::Fork;
use crate::hash::array32;
use crate::light::number;
use crate::light::Beacon;
use crate::light::Header;
use crate::light::EXECUTION_DEPTH;
use crate::schema::Span;
use crate::types::Types;
use crate::types::BID_PARENT_HASH;
use crate::types::BODY_BID;
use crate::types::BODY_PAYLOAD;
use crate::types::PAYLOAD_BLOCK_HASH;

pub fn beacon_of_block(types: &Types, block: &[u8]) -> Option<Beacon> {
    let id = types.block?;
    let spans = types.schema.fields(id, block)?;
    let body_root = types.schema.root(types.body?, spans[4].of(block))?;
    let mut plain: Vec<u8> = Vec::with_capacity(112);
    plain.extend_from_slice(&block[0..80]);
    plain.extend_from_slice(body_root.as_slice());
    Some(Beacon {
        slot: number(spans[0].of(block)),
        proposer: number(spans[1].of(block)),
        parent_root: array32(spans[2].of(block)),
        state_root: array32(spans[3].of(block)),
        body_root: body_root,
        root: types.schema.root(types.header, plain.as_slice())?,
    })
}

pub fn body_of<'a>(types: &Types, block: &'a [u8]) -> Option<&'a [u8]> {
    let spans = types.schema.fields(types.block?, block)?;
    Some(spans[4].of(block))
}

pub fn field_of(types: &Types, body: &[u8], field: usize) -> Option<Span> {
    let spans = types.schema.fields(types.body?, body)?;
    if field < spans.len() { Some(spans[field]) } else { None }
}

pub fn light_header(types: &Types, block: &[u8]) -> Option<Header> {
    let beacon = beacon_of_block(types, block)?;
    let body = body_of(types, block)?;
    let mut proof: Vec<[u8; 32]> = Vec::with_capacity(EXECUTION_DEPTH);
    let hash = if types.fork.at_least(Fork::Gloas) {
        types.schema.prove(types.body?, body, [BODY_BID, 0, BID_PARENT_HASH].as_slice(), &mut proof)?
    } else {
        types.schema.prove(types.body?, body, [BODY_PAYLOAD, PAYLOAD_BLOCK_HASH].as_slice(), &mut proof)?
    };
    let mut branch: Vec<[u8; 32]> = Vec::with_capacity(EXECUTION_DEPTH);
    while branch.len() + proof.len() < EXECUTION_DEPTH {
        branch.push([0u8; 32]);
    }
    branch.extend_from_slice(proof.as_slice());
    Some(Header { beacon: beacon, execution_hash: hash, execution_branch: branch, sound: true, empty: false })
}
