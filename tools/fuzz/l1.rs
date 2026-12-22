use crate::l1_vectors;
use fuzz_engine::Digest;
use std::sync::LazyLock;

pub const WORDS: &[&[u8]] = &[
    b"\"result\":",
    b"\"error\":",
    b"\"type\":\"0x3\"",
    b"\"type\":\"0x4\"",
    b"\"yParity\":\"0x1\"",
    b"\"v\":\"0x25\"",
    b"\"accessList\":[",
    b"\"authorizationList\":[",
    b"\"blobVersionedHashes\":[",
    b"\"topics\":[",
    b"\"0x\"",
    b"\"0xffffffffffffffff\"",
    b"\"18446744073709551615\"",
    b"null",
    b"[]",
    b"{}",
];

static BLOCK: LazyLock<l1rpc::Block> = LazyLock::new(|| l1rpc::decode_block(l1_vectors::BLOCK_26683061.as_bytes()).unwrap());

fn block(digest: &mut Digest, reply: &[u8]) {
    match l1rpc::decode_block(reply) {
        Ok(block) => {
            digest.bytes(&block.header.hash);
            digest.word(block.raw_transactions().len() as u64);
            digest.word(block.blobs_sent_to(&chainspec::BASE_MAINNET.batch_inbox_address).len() as u64);
        }
        Err(fault) => digest.text(&fault),
    }
}

pub fn replies(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let Some((kind, reply)) = input.split_first() else { return 0 };
    match kind & 7 {
        0 => match l1rpc::decode_block_id(reply) {
            Ok(id) => digest.bytes(&id.hash),
            Err(fault) => digest.text(&fault),
        },
        1 => block(&mut digest, reply),
        2 => match l1rpc::decode_epoch(reply, &BLOCK, &chainspec::BASE_MAINNET) {
            Ok(epoch) => digest.bytes(&epoch.header.hash),
            Err(fault) => digest.text(&fault),
        },
        3 => match l1rpc::decode_sidecars(reply) {
            Ok(sidecars) => digest.word(sidecars.iter().map(|sidecar| sidecar.index.wrapping_add(sidecar.blob.len() as u64)).sum()),
            Err(fault) => digest.text(&fault),
        },
        4 => digest.text(&l1rpc::decode_genesis_time(reply)),
        5 => digest.text(&l1rpc::decode_seconds_per_slot(reply)),
        _ => match json::Document::parse(reply) {
            Ok(document) => match l1rpc::encode_transaction(&document.root()) {
                Ok(raw) => digest.bytes(&types::tx_hash(&raw)),
                Err(fault) => digest.text(&fault),
            },
            Err(error) => digest.text(&error),
        },
    }
    digest.finish()
}

pub fn reply_seeds() -> Vec<Vec<u8>> {
    let seed = |kind: u8, text: &str| [&[kind], text.as_bytes()].concat();
    let mut seeds = vec![
        seed(0, l1_vectors::BLOCK_26683061),
        seed(1, l1_vectors::BLOCK_26683061),
        seed(2, l1_vectors::RECEIPTS_26683061),
        seed(3, &format!("{{\"data\":[{{\"index\":\"0\",\"kzg_commitment\":\"0x{}\",\"blob\":\"0x{}\"}}]}}", "ab".repeat(48), "00".repeat(64))),
        seed(3, &format!("{{\"data\":[\"0x{}\"]}}", "00".repeat(64))),
        seed(4, "{\"data\":{\"genesis_time\":\"1606824023\"}}"),
        seed(5, "{\"data\":{\"SECONDS_PER_SLOT\":\"12\"}}"),
        seed(1, "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000}}"),
    ];
    seeds.extend(l1_vectors::TRANSACTIONS.iter().map(|(_, text)| seed(6, text)));
    seeds
}
