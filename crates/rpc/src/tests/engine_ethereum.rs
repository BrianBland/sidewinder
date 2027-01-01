use super::asked_with;
use super::engine_ethereum_vectors::*;
use crate::engine::{decode_ethereum_forkchoice, decode_ethereum_payload, Era, EthereumPayload, Flaw, MOST_BLOB_HASHES};
use crate::engine::{write_blob_and_proofs, write_cells_and_proofs};
use crate::params::{data, list, Wrong};
use http::Scope;
use crate::{BlobsWanted, BlockRequest, Request};
use json::Document;

fn era_of(version: u8) -> Era {
    if version == 5 { Era::Amsterdam } else { Era::Prague }
}

fn decoded(text: &[u8], era: Era) -> Result<EthereumPayload, Wrong> {
    decode_ethereum_payload(Some(Document::parse(text).unwrap().root()), era)
}

fn replaced(text: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = std::str::from_utf8(text).unwrap();
    assert!(text.contains(from), "{}", from);
    text.replacen(from, to, 1).into_bytes()
}

fn member<'a>(text: &'a [u8], name: &str) -> &'a str {
    let text = std::str::from_utf8(text).unwrap();
    let start = text.find(&format!("\"{}\":\"", name)).unwrap() + name.len() + 4;
    &text[start..start + text[start..].find('"').unwrap()]
}

#[test]
fn every_payload_hashes_to_its_own_claim() {
    assert!(SOURCE.len() > 0);
    let mut lists: usize = 0;
    let mut blobs: usize = 0;
    let mut withdrawn: usize = 0;
    for (version, text) in PAYLOADS.iter() {
        let payload = decoded(text, era_of(*version)).unwrap();
        assert_eq!(payload.flaw, None);
        assert!(keccak::keccak256(payload.header.as_slice()) == payload.claimed);
        let header = types::decode_header(payload.header.as_slice()).unwrap();
        assert_eq!((header.number, header.timestamp), (payload.number, payload.timestamp));
        assert!(header.parent_hash == payload.parent_hash);
        let mut parts = rlp::decode_exact(payload.body.as_slice()).unwrap().items().unwrap();
        let mut views: Vec<&[u8]> = Vec::new();
        let mut listed = parts.next().unwrap().unwrap().items().unwrap();
        while let Some(item) = listed.next() {
            let item = item.unwrap();
            views.push(if item.is_list() { item.raw() } else { item.payload() });
        }
        assert!(types::ordered_trie_root(views.as_slice()) == header.transactions_root);
        assert_eq!(parts.next().unwrap().unwrap().item_count().unwrap(), 0);
        let mut withdrawals: Vec<&[u8]> = Vec::new();
        let mut listed = parts.next().unwrap().unwrap().items().unwrap();
        while let Some(item) = listed.next() {
            withdrawals.push(item.unwrap().raw());
        }
        assert!(types::ordered_trie_root(withdrawals.as_slice()) == header.withdrawals_root.unwrap());
        assert!(parts.is_done());
        withdrawn += withdrawals.len();
        blobs += payload.versioned_hashes.len();
        lists += payload.access_list.is_some() as usize;
        assert_eq!(payload.access_list.is_some(), *version == 5);
    }
    assert!(lists >= 3 && blobs >= 2 && withdrawn >= 2);
}

#[test]
fn a_changed_field_breaks_the_hash() {
    for (version, text) in PAYLOADS.iter() {
        let mut names = vec!["stateRoot", "receiptsRoot", "parentHash", "prevRandao", "feeRecipient", "logsBloom", "blockHash"];
        if *version == 5 {
            names.push("blockAccessList");
        }
        for name in names {
            let old = member(text, name).to_string();
            let mut new = old.clone().into_bytes();
            let last = new.len() - 1;
            new[last] = if new[last] == b'0' { b'1' } else { b'0' };
            let changed = replaced(text, &format!("\"{}\":\"{}\"", name, old), &format!("\"{}\":\"{}\"", name, String::from_utf8(new).unwrap()));
            assert_eq!(decoded(changed.as_slice(), era_of(*version)).unwrap().flaw, Some(Flaw::BlockHash), "{}", name);
        }
        let quantities = if *version == 5 { 8 } else { 7 };
        for name in ["blockNumber", "gasLimit", "gasUsed", "timestamp", "baseFeePerGas", "blobGasUsed", "excessBlobGas", "slotNumber"].iter().take(quantities) {
            let old = format!("\"{}\":\"{}\"", name, member(text, name));
            let changed = replaced(text, &old, &format!("\"{}\":\"0x7123\"", name));
            assert_eq!(decoded(changed.as_slice(), era_of(*version)).unwrap().flaw, Some(Flaw::BlockHash), "{}", name);
        }
    }
}

#[test]
fn malformed_payloads_are_refused() {
    let (_, prague) = PAYLOADS[0];
    let (_, amsterdam) = PAYLOADS[3];
    assert!(decoded(amsterdam, Era::Prague).is_err());
    assert!(decoded(prague, Era::Amsterdam).is_err());
    assert!(decoded(replaced(amsterdam, "\"blockAccessList\":", "\"other\":").as_slice(), Era::Amsterdam).is_err());
    assert!(decoded(replaced(amsterdam, "\"slotNumber\":", "\"other\":").as_slice(), Era::Amsterdam).is_err());
    assert!(decoded(replaced(prague, "\"blobGasUsed\":\"0x0\"", "\"blobGasUsed\":null").as_slice(), Era::Prague).is_err());
    let empty = replaced(prague, "\"transactions\":[", "\"transactions\":[\"0x\",");
    assert_eq!(decoded(empty.as_slice(), Era::Prague).unwrap().flaw, Some(Flaw::EmptyTransaction));
}

fn with_requests(requests: &str) -> Result<EthereumPayload, Wrong> {
    let (_, text) = PAYLOADS[0];
    let text = std::str::from_utf8(text).unwrap();
    let start = text.rfind(",[").unwrap() + 1;
    decoded(format!("{}{}]", &text[..start], requests).as_bytes(), Era::Prague)
}

#[test]
fn requests_must_be_sorted_and_carry_data() {
    assert_eq!(with_requests("[\"0x0011\",\"0x0122\"]").unwrap().flaw, Some(Flaw::BlockHash));
    for wrong in ["[\"0x0122\",\"0x0011\"]", "[\"0x0122\",\"0x0133\"]", "[\"0x01\"]", "[\"0x\"]", "null", "[1]"] {
        assert!(with_requests(wrong).is_err(), "{}", wrong);
    }
}

fn forkchoice(rest: &str, era: Era) -> Result<bool, Wrong> {
    let zero = "0x0000000000000000000000000000000000000000000000000000000000000000";
    let text = format!("[{{\"headBlockHash\":\"{0}\",\"safeBlockHash\":\"{0}\",\"finalizedBlockHash\":\"{0}\"}}{1}]", zero, rest);
    let update = decode_ethereum_forkchoice(Some(Document::parse(text.as_bytes()).unwrap().root()), era)?;
    Ok(update.wants_payload)
}

#[test]
fn a_forkchoice_says_whether_a_payload_is_wanted() {
    let columns = ",\"0x00000000000000000000000000000000\"";
    for era in [Era::Prague, Era::Amsterdam] {
        assert_eq!(forkchoice("", era), Ok(false));
        assert_eq!(forkchoice(",null", era), Ok(false));
        assert_eq!(forkchoice(",{}", era), Ok(true));
    }
    assert_eq!(forkchoice(",null,null", Era::Amsterdam), Ok(false));
    assert_eq!(forkchoice(format!(",{{}}{}", columns).as_str(), Era::Amsterdam), Ok(true));
    assert!(forkchoice(",null,\"0x00\"", Era::Amsterdam).is_err());
    assert!(forkchoice(format!(",null{}", columns).as_str(), Era::Prague).is_err());
}

#[test]
fn bodies_and_blobs_are_asked_for_in_bounds() {
    let hash = "\"0x1111111111111111111111111111111111111111111111111111111111111111\"";
    let ask = |method: &str, params: &str| asked_with(Scope::EthereumEngine, method, params);
    let named = ask("engine_getPayloadBodiesByHashV1", &format!("[[{hash},{hash}]]"));
    assert!(matches!(named, Ok(Request::Blocks(BlockRequest::PayloadBodiesByHash { hashes: Some(hashes), lists: false })) if hashes == vec![[0x11; 32]; 2]));
    assert!(ask("engine_getPayloadBodiesByHashV1", "[[\"0x11\"]]").is_err());
    let range = ask("engine_getPayloadBodiesByRangeV2", "[\"0x5\",\"0x20\"]");
    assert!(matches!(range, Ok(Request::Blocks(BlockRequest::PayloadBodiesByRange { start: 5, count: 32, lists: true }))));
    for wrong in ["[\"0x0\",\"0x1\"]", "[\"0x1\",\"0x0\"]"] {
        assert!(ask("engine_getPayloadBodiesByRangeV1", wrong).is_err());
    }
    let many = |count: usize| format!("[[{}]]", vec![hash; count].join(","));
    let most = ask("engine_getBlobsV1", &many(MOST_BLOB_HASHES));
    assert!(matches!(most, Ok(Request::GetBlobs { hashes: Some(hashes), wanted: BlobsWanted::Proof }) if hashes.len() == MOST_BLOB_HASHES));
    let beyond = ask("engine_getBlobsV3", &many(MOST_BLOB_HASHES + 1));
    assert!(matches!(beyond, Ok(Request::GetBlobs { hashes: None, wanted: BlobsWanted::SomeWithCellProofs })));
    assert!(ask("engine_getBlobsV4", &many(1)).is_err());
    let cells = ask("engine_getBlobsV4", &format!("[[{hash}],\"0x05000000000000000000000000000080\"]"));
    const COLUMNS: u128 = 1 << 127 | 5;
    assert!(matches!(cells, Ok(Request::GetBlobs { hashes: Some(_), wanted: BlobsWanted::Cells(COLUMNS) })));
}

#[test]
fn cells_that_are_not_held_are_null() {
    let mut writer = json::Writer::new();
    write_cells_and_proofs(&mut writer, &[Some((&[1], &[2])), None]);
    assert_eq!(writer.as_slice(), b"{\"blob_cells\":[\"0x01\",null],\"proofs\":[\"0x02\",null]}");
    writer.clear();
    write_blob_and_proofs(&mut writer, &[1], &[2; 96]);
    let point = "02".repeat(48);
    assert_eq!(writer.as_slice(), format!("{{\"blob\":\"0x01\",\"proofs\":[\"0x{0}\",\"0x{0}\"]}}", point).as_bytes());
}
