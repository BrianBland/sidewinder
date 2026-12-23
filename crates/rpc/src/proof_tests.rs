use json::{Document, Value, Writer};

use crate::proof_vectors::{ANSWERS, REFUSALS, SOURCE};
use crate::{decode_request, write_proof, BlockTag, ProofFacts, ProofKey, Request, Scope, SlotFacts, MAX_PROOF_KEYS};

fn asked(body: &[u8]) -> Result<([u8; 20], Vec<ProofKey>, BlockTag), i32> {
    let document = Document::parse(body).unwrap();
    let call = jsonrpc::parse_call(document.root()).unwrap();
    match decode_request(Scope::Public, &call) {
        Ok(Request::Proof { address, keys, tag }) => Ok((address, keys, tag)),
        Ok(_) => Err(0),
        Err(code) => Err(code),
    }
}

fn unhexed(value: Value) -> Vec<u8> {
    hex::decode(hex::strip_prefix(value.as_str_raw().unwrap())).unwrap()
}

fn word(value: Value) -> [u8; 32] {
    let digits = hex::strip_prefix(value.as_str_raw().unwrap());
    let mut padded = vec![b'0'; 64 - digits.len()];
    padded.extend_from_slice(digits);
    let mut out = [0u8; 32];
    hex::decode_to_slice(padded.as_slice(), &mut out).unwrap();
    out
}

fn nodes(value: Value) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut cursor = value.iter_array();
    while let Some(node) = cursor.next() {
        out.push(unhexed(node));
    }
    out
}

#[test]
fn proofs_render_like_geth() {
    assert!(!SOURCE.is_empty());
    let mut full: usize = 0;
    let mut short: usize = 0;
    for (request, response) in ANSWERS {
        let (address, keys, tag) = asked(request.as_bytes()).unwrap();
        assert!(matches!(tag, BlockTag::Latest | BlockTag::Number(_)));
        let document = Document::parse(response.as_bytes()).unwrap();
        let root = document.root();
        let account = nodes(root.get(b"accountProof").unwrap());
        let facts = ProofFacts {
            address,
            nodes: account.as_slice(),
            balance: word(root.get(b"balance").unwrap()),
            nonce: word(root.get(b"nonce").unwrap())[31] as u64,
            code_hash: word(root.get(b"codeHash").unwrap()),
            storage_hash: word(root.get(b"storageHash").unwrap()),
        };
        let told = root.get(b"storageProof").unwrap();
        assert_eq!(told.len(), keys.len());
        let proofs: Vec<Vec<Vec<u8>>> = (0..keys.len()).map(|index| nodes(told.index(index).unwrap().get(b"proof").unwrap())).collect();
        let slots: Vec<SlotFacts> = (0..keys.len())
            .map(|index| SlotFacts { key: keys[index], value: word(told.index(index).unwrap().get(b"value").unwrap()), nodes: proofs[index].as_slice() })
            .collect();
        let mut writer = Writer::new();
        write_proof(&mut writer, &facts, slots.as_slice());
        assert_eq!(std::str::from_utf8(writer.as_slice()).unwrap(), *response);
        full += keys.iter().filter(|key| key.full).count();
        short += keys.iter().filter(|key| !key.full).count();
    }
    assert!(full >= 3 && short >= 6);
}

#[test]
fn proof_requests_that_geth_refuses_are_refused() {
    for (request, code) in REFUSALS {
        assert_eq!(asked(request.as_bytes()).err(), Some(*code));
    }
    let with_keys = |count: usize| {
        let keys = vec!["\"0x1\""; count].join(",");
        format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getProof\",\"params\":[\"0x{}\",[{keys}],\"latest\"]}}", "11".repeat(20))
    };
    assert_eq!(asked(with_keys(MAX_PROOF_KEYS).as_bytes()).unwrap().1.len(), 1024);
    assert_eq!(asked(with_keys(MAX_PROOF_KEYS + 1).as_bytes()).err(), Some(jsonrpc::INVALID_PARAMS));
}
