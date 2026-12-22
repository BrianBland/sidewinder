use crate::block::encode_transaction;
use crate::vectors;
use crate::*;

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

fn swapped(source: &str, from: &str, to: &str) -> Vec<u8> {
    let changed = source.replacen(from, to, 1);
    assert!(changed != source);
    changed.as_bytes().to_vec()
}

#[test]
fn transactions_of_every_type_hash_to_what_the_chain_says() {
    let mut index: usize = 0;
    let mut kinds = [0usize; 5];
    while index < vectors::TRANSACTIONS.len() {
        let (hash, source) = vectors::TRANSACTIONS[index];
        let document = json::Document::parse(source.as_bytes()).unwrap();
        let raw = encode_transaction(&document.root()).unwrap();
        assert!(types::tx_hash(raw.as_slice()) == hex::decode_into_array::<32>(hash.as_bytes()).unwrap());
        let kind = if raw[0] < 5 { raw[0] as usize } else { 0 };
        kinds[kind] += 1;
        index += 1;
    }
    index = 0;
    while index < kinds.len() {
        assert!(kinds[index] > 0);
        index += 1;
    }
}

#[test]
fn a_block_and_its_receipts_are_checked_against_the_header_hash() {
    let config = &chainspec::BASE_MAINNET;
    let block = decode_block(vectors::BLOCK_26683061.as_bytes()).unwrap();
    assert!(block.header.number == 26683061);
    assert!(block.transactions.len() == 3);
    let epoch = decode_epoch(vectors::RECEIPTS_26683061.as_bytes(), &block, config).unwrap();
    assert!(epoch.header == block.header);
    let id = decode_block_id(vectors::BLOCK_26683061.as_bytes()).unwrap();
    assert!(id.hash == block.header.hash && id.parent_hash == block.header.parent_hash && id.timestamp == block.header.timestamp);
}

#[test]
fn altered_replies_are_refused() {
    let source = vectors::BLOCK_26683061;
    let block = decode_block(source.as_bytes()).unwrap();
    let tampered = |from: &str, to: &str| decode_block(swapped(source, from, to).as_slice()).err();
    assert!(tampered("\"gasLimit\":\"0x", "\"gasLimit\":\"0x1") == Some(Fault::HeaderHash));
    assert!(tampered("\"requestsHash\"", "\"requestsHashed\"") == Some(Fault::HeaderHash));
    assert!(tampered("\"value\":\"0x", "\"value\":\"0x1") == Some(Fault::TransactionsRoot));
    assert!(tampered("\"to\":", "\"too\":") == Some(Fault::TransactionsRoot));
    assert!(tampered("\"input\":", "\"inputs\":") == Some(Fault::Missing("input")));
    assert!(tampered("\"type\":\"0x", "\"type\":\"0x7") == Some(Fault::TransactionType(0x72)) || tampered("\"type\":\"0x", "\"type\":\"0x7") == Some(Fault::TransactionType(0x70)));
    let receipts = |from: &str, to: &str| {
        let reply = swapped(vectors::RECEIPTS_26683061, from, to);
        match decode_epoch(reply.as_slice(), &block, &chainspec::BASE_MAINNET) {
            Ok(_) => None,
            Err(fault) => Some(fault),
        }
    };
    assert!(receipts("\"status\":\"0x1\"", "\"status\":\"0x0\"") == Some(Fault::ReceiptsRoot));
    assert!(receipts("\"data\":\"0x", "\"data\":\"0x00") == Some(Fault::ReceiptsRoot));
    assert!(receipts("\"topics\":[\"0x", "\"topics\":[\"0y") == Some(Fault::Invalid("topics")));
}

#[test]
fn a_node_without_the_block_is_told_apart_from_a_bad_reply() {
    assert!(decode_block(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":null}").err() == Some(Fault::Unknown));
    assert!(decode_block(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000}}").err() == Some(Fault::Remote));
    assert!(decode_block(b"{\"jsonrpc\":").err() == Some(Fault::Malformed));
    assert!(decode_block(b"{\"result\":{}}").err() == Some(Fault::Missing("extraData")));
}

fn blob_transaction() -> Vec<u8> {
    let mut index: usize = 0;
    while index < vectors::TRANSACTIONS.len() {
        let document = json::Document::parse(vectors::TRANSACTIONS[index].1.as_bytes()).unwrap();
        let raw = encode_transaction(&document.root()).unwrap();
        if raw[0] == 3 {
            return raw;
        }
        index += 1;
    }
    panic!("no blob transaction");
}

#[test]
fn blob_claims_count_every_blob_before_ours() {
    let mut block = decode_block(vectors::BLOCK_26683061.as_bytes()).unwrap();
    let raw = blob_transaction();
    let tx = types::decode(raw.as_slice()).unwrap();
    let inbox = tx.to.unwrap();
    let each = tx.blob_versioned_hash_count as u64;
    assert!(block.blobs_sent_to(&inbox).len() == 0);
    let mut other = raw.clone();
    let mut at: usize = 0;
    while other[at..at + 20] != inbox {
        at += 1;
    }
    other[at] ^= 1;
    block.transactions.insert(1, other);
    block.transactions.push(raw.clone());
    let claims = block.blobs_sent_to(&inbox);
    assert!(claims.len() as u64 == each);
    assert!(claims[0].index == each);
    assert!(claims[0].versioned_hash == tx.blob_versioned_hash(0).unwrap());
    let target = blobs_target(12, claims.as_slice());
    assert!(target.as_slice().starts_with(b"/eth/v1/beacon/blob_sidecars/12?indices="));
}

fn sidecar_reply(blob: &[u8]) -> Vec<u8> {
    let mut reply: Vec<u8> = Vec::new();
    reply.extend_from_slice(b"{\"data\":[{\"index\":\"4\",\"kzg_commitment\":\"0x");
    hex::encode_into(&[0xc0u8; 48], &mut reply);
    reply.extend_from_slice(b"\",\"blob\":\"0x");
    hex::encode_into(blob, &mut reply);
    reply.extend_from_slice(b"\"}]}");
    reply
}

#[test]
fn sidecars_must_hold_whole_blobs_that_match_the_claims() {
    let sidecars = decode_sidecars(sidecar_reply(vec![1u8; derive::BYTES_PER_BLOB].as_slice()).as_slice()).unwrap();
    assert!(sidecars.len() == 1 && sidecars[0].index == 4 && sidecars[0].commitment == [0xc0u8; 48]);
    assert!(decode_sidecars(sidecar_reply(vec![1u8; derive::BYTES_PER_BLOB - 1].as_slice()).as_slice()).err() == Some(Fault::Invalid("blob")));
    let claim = BlobClaim { index: 4, versioned_hash: [1u8; 32] };
    assert!(missing_blob(&[claim], sidecars.as_slice()) == Some(claim));
    assert!(missing_blob(&[], sidecars.as_slice()).is_none());
}

#[test]
fn slots_follow_from_the_beacon_genesis() {
    let genesis = decode_genesis_time(b"{\"data\":{\"genesis_time\":\"1606824023\",\"genesis_fork_version\":\"0x00000000\"}}").unwrap();
    let seconds = decode_seconds_per_slot(b"{\"data\":{\"SECONDS_PER_SLOT\":\"12\"}}").unwrap();
    assert!(slot_at(genesis, seconds, genesis) == Some(0));
    assert!(slot_at(genesis, seconds, 1681338455) == Some(6209536));
    assert!(slot_at(genesis, seconds, genesis + 13).is_none());
    assert!(slot_at(genesis, seconds, genesis - 12).is_none());
    assert!(decode_seconds_per_slot(b"{\"data\":{\"SECONDS_PER_SLOT\":\"0\"}}").is_err());
    assert!(decode_genesis_time(b"{\"data\":{\"genesis_time\":\"99999999999999999999\"}}").is_err());
}

#[test]
fn requests_are_plain_json_rpc() {
    assert!(text(block_by_number(26683061, true).as_slice()) == "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x19726b5\",true]}");
    assert!(text(block_by_tag(b"finalized", false).as_slice()) == "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"finalized\",false]}");
    let mut expected: Vec<u8> = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockReceipts\",\"params\":[\"0x".to_vec();
    let mut index: usize = 0;
    while index < 32 {
        expected.extend_from_slice(b"ab");
        index += 1;
    }
    expected.extend_from_slice(b"\"]}");
    assert!(receipts_by_hash(&[0xab; 32]) == expected);
}
