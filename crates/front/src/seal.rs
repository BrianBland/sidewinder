use std::sync::Arc;

use engine::EnvelopeVersion;
use payload::Payload;
use payload::Version;
use rpc::Chunk;

use crate::feed::Node;

const LIST_OPENING: &[u8] = b"\"transactions\":[";

pub struct Seal {
    pub hash: [u8; 32],
    pub restart: bool,
    pub transactions: usize,
    skeleton: Vec<u8>,
    block_value: [u8; 32],
    parent_beacon_block_root: [u8; 32],
    text: Arc<Vec<u8>>,
}

impl Seal {
    pub fn new(header: &types::Header, hash: [u8; 32], block_value: [u8; 32], restart: bool, before: usize, added: &[&[u8]]) -> Result<Seal, payload::Error> {
        let mut skeleton: Vec<u8> = Vec::with_capacity(1024);
        payload::encode_payload(Version::V4, header, &hash, &[], &mut skeleton)?;
        let mut length: usize = 0;
        for raw in added.iter() {
            length += 2 * raw.len() + 5;
        }
        let mut text: Vec<u8> = Vec::with_capacity(length);
        let mut position = if restart { 0 } else { before };
        for raw in added.iter() {
            if position > 0 {
                text.push(b',');
            }
            text.push(b'"');
            hex::encode_prefixed(raw, &mut text);
            text.push(b'"');
            position += 1;
        }
        Ok(Seal { hash, restart, transactions: position, skeleton, block_value, parent_beacon_block_root: header.parent_beacon_block_root.unwrap_or([0u8; 32]), text: Arc::new(text) })
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let mut start: usize = 0;
    while start + needle.len() <= haystack.len() {
        if &haystack[start..start + needle.len()] == needle {
            return Some(start);
        }
        start += 1;
    }
    None
}

pub fn render(version: EnvelopeVersion, seals: &[Arc<Node<Seal>>]) -> Option<Vec<Chunk>> {
    let last = seals.last()?.value()?;
    let payload = match Payload::decode(version.payload_version(), last.skeleton.as_slice()) {
        Ok(payload) => payload,
        Err(_) => return None,
    };
    let mut writer = json::Writer::with_capacity(4096);
    engine::write_envelope(
        &mut writer,
        &engine::Envelope {
            version,
            payload,
            block_value: last.block_value,
            should_override_builder: false,
            parent_beacon_block_root: last.parent_beacon_block_root,
            execution_requests: &[],
        },
    );
    let shell = writer.into_bytes();
    let split = find(shell.as_slice(), LIST_OPENING)? + LIST_OPENING.len();
    let mut chunks: Vec<Chunk> = Vec::with_capacity(seals.len() + 2);
    chunks.push(Chunk::Owned(shell[..split].to_vec()));
    for node in seals.iter() {
        chunks.push(Chunk::Shared(node.value()?.text.clone()));
    }
    chunks.push(Chunk::Owned(shell[split..].to_vec()));
    Some(chunks)
}
