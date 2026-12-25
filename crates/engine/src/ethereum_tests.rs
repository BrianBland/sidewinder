use crate::ethereum_vectors::*;
use crate::{decode_bodies_by_hash, decode_bodies_by_range, decode_ethereum_forkchoice, decode_ethereum_payload, decode_get_blobs, Era, Error, EthereumPayload, Flaw, MOST_BLOB_HASHES};
use json::Document;

fn era_of(version: u8) -> Era {
    if version == 5 { Era::Amsterdam } else { Era::Prague }
}

fn decoded(text: &[u8], era: Era) -> Result<EthereumPayload, Error> {
    decode_ethereum_payload(Document::parse(text).unwrap().root(), era)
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

fn with_requests(requests: &str) -> Result<EthereumPayload, Error> {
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

fn forkchoice(rest: &str, era: Era) -> Result<Option<Option<u64>>, Error> {
    let zero = "0x0000000000000000000000000000000000000000000000000000000000000000";
    let text = format!("[{{\"headBlockHash\":\"{0}\",\"safeBlockHash\":\"{0}\",\"finalizedBlockHash\":\"{0}\"}}{1}]", zero, rest);
    let update = decode_ethereum_forkchoice(Document::parse(text.as_bytes()).unwrap().root(), era)?;
    Ok(update.attributes.map(|attributes| attributes.map(|attributes| attributes.timestamp)))
}

#[test]
fn a_forkchoice_keeps_its_state_when_the_attributes_are_wrong() {
    let zero = "0x0000000000000000000000000000000000000000000000000000000000000000";
    let shared = format!("\"timestamp\":\"0x10\",\"prevRandao\":\"{0}\",\"suggestedFeeRecipient\":\"0x0000000000000000000000000000000000000000\",\"withdrawals\":[],\"parentBeaconBlockRoot\":\"{0}\"", zero);
    let old = format!(",{{{}}}", shared);
    let new = format!(",{{{},\"slotNumber\":\"0x2\",\"targetGasLimit\":\"0x3\"}}", shared);
    let columns = ",\"0x00000000000000000000000000000000\"";
    assert_eq!(forkchoice("", Era::Prague), Ok(None));
    assert_eq!(forkchoice(",null", Era::Prague), Ok(None));
    assert_eq!(forkchoice(old.as_str(), Era::Prague), Ok(Some(Some(16))));
    assert_eq!(forkchoice(new.as_str(), Era::Prague), Ok(Some(None)));
    assert_eq!(forkchoice(old.as_str(), Era::Amsterdam), Ok(Some(None)));
    assert_eq!(forkchoice(format!("{}{}", new, columns).as_str(), Era::Amsterdam), Ok(Some(Some(16))));
    assert_eq!(forkchoice(",null,null", Era::Amsterdam), Ok(None));
    assert!(forkchoice(",null,\"0x00\"", Era::Amsterdam).is_err());
    assert!(forkchoice(format!(",null{}", columns).as_str(), Era::Prague).is_err());
}

#[test]
fn bodies_and_blobs_are_asked_for_in_bounds() {
    let hash = "\"0x1111111111111111111111111111111111111111111111111111111111111111\"";
    let read = |text: &str| decode_bodies_by_hash(Document::parse(text.as_bytes()).unwrap().root());
    assert_eq!(read(format!("[[{},{}]]", hash, hash).as_str()), Ok(Some(vec![[0x11; 32]; 2])));
    assert!(read("[[\"0x11\"]]").is_err());
    let range = |text: &str| decode_bodies_by_range(Document::parse(text.as_bytes()).unwrap().root());
    assert_eq!(range("[\"0x5\",\"0x20\"]"), Ok((5, 32)));
    assert!(range("[\"0x0\",\"0x1\"]").is_err() && range("[\"0x1\",\"0x0\"]").is_err());
    let many = |count: usize| format!("[[{}]]", vec![hash; count].join(","));
    let blobs = |text: &str, custody: bool| decode_get_blobs(Document::parse(text.as_bytes()).unwrap().root(), custody);
    assert_eq!(blobs(many(MOST_BLOB_HASHES).as_str(), false).unwrap().unwrap().len(), MOST_BLOB_HASHES);
    assert_eq!(blobs(many(MOST_BLOB_HASHES + 1).as_str(), false), Ok(None));
    assert!(blobs(many(1).as_str(), true).is_err());
    assert!(blobs(format!("[[{}],\"0x00000000000000000000000000000000\"]", hash).as_str(), true).is_ok());
}
