use json::{Document, Writer};

use crate::eth_vectors::{BLOCKS, CREATES, OP_RECEIPT_FIELDS, RECEIPTS, SOURCE, TRANSACTIONS, TRANSACTION_BLOCK};
use crate::{decode_request, BlockTag, Body, DepositFacts, Placement, ReceiptFacts, Request, Scope};

fn bytes(text: &str) -> Vec<u8> {
    hex::decode(hex::strip_prefix(text.as_bytes())).unwrap()
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    let raw = bytes(text);
    let mut out = [0u8; N];
    out.copy_from_slice(raw.as_slice());
    out
}

fn quantity(text: &str) -> u64 {
    hex::decode_quantity_u64(text.as_bytes()).unwrap()
}

fn same(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left == right
}

fn facts_for(pair: (u64, u64)) -> DepositFacts {
    DepositFacts { nonce: pair.0, receipt_version: if pair.1 == 0 { None } else { Some(pair.1) } }
}

#[test]
fn blocks_render_like_base_reth_node() {
    assert!(SOURCE.len() > 0);
    let mut case: usize = 0;
    while case < BLOCKS.len() {
        let (header_hex, full, expected, raws, senders, deposits) = BLOCKS[case];
        let encoded = bytes(header_hex);
        let header = types::decode_header(encoded.as_slice()).unwrap();
        let hash = keccak::keccak256(encoded.as_slice());
        let mut transactions: Vec<Vec<u8>> = Vec::new();
        let mut index: usize = 0;
        while index < raws.len() {
            transactions.push(bytes(raws[index]));
            index += 1;
        }
        let mut views: Vec<&[u8]> = Vec::new();
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        index = 0;
        while index < transactions.len() {
            views.push(transactions[index].as_slice());
            hashes.push(keccak::keccak256(transactions[index].as_slice()));
            index += 1;
        }
        let size = crate::block_size(encoded.as_slice(), views.as_slice(), header.withdrawals_root.is_some());
        let mut rendered = Writer::new();
        rendered.begin_array();
        index = 0;
        while index < transactions.len() {
            let placement = Placement {
                block_hash: hash,
                block_number: header.number,
                index: index as u64,
                timestamp: header.timestamp,
                base_fee: header.base_fee.unwrap().low_u64(),
            };
            let facts = facts_for(deposits[index]);
            assert!(crate::write_transaction(&mut rendered, views[index], &fixed::<20>(senders[index]), Some(&placement), Some(&facts)));
            index += 1;
        }
        rendered.end_array();
        let mut writer = Writer::new();
        let body = if full { Body::Full(rendered.as_slice()) } else { Body::Hashes(hashes.as_slice()) };
        crate::write_block(&mut writer, &header, &hash, size, body);
        assert!(same(writer.as_slice(), expected.as_bytes()));
        case += 1;
    }
}

#[test]
fn transactions_render_like_base_reth_node() {
    let (block_hash, number, timestamp, base_fee) = TRANSACTION_BLOCK;
    let mut case: usize = 0;
    while case < TRANSACTIONS.len() {
        let (index, raw, sender, deposit, expected) = TRANSACTIONS[case];
        let facts = facts_for(deposit);
        let placement = Placement { block_hash: fixed::<32>(block_hash), block_number: quantity(number), index, timestamp, base_fee };
        let mut writer = Writer::new();
        assert!(crate::write_transaction(&mut writer, bytes(raw).as_slice(), &fixed::<20>(sender), Some(&placement), Some(&facts)));
        assert!(same(writer.as_slice(), expected.as_bytes()));
        case += 1;
    }
}

fn listed(name: &[u8]) -> bool {
    let mut index: usize = 0;
    while index < OP_RECEIPT_FIELDS.len() {
        if same(OP_RECEIPT_FIELDS[index].as_bytes(), name) {
            return true;
        }
        index += 1;
    }
    false
}

#[test]
fn receipts_agree_with_base_reth_node_outside_the_l1_fee_fields() {
    assert!(RECEIPTS.len() == 2);
    let mut case: usize = 0;
    while case < RECEIPTS.len() {
        let (raw_hex, base_fee, expected) = RECEIPTS[case];
        let raw = bytes(raw_hex);
        let tx = types::decode(raw.as_slice()).unwrap();
        let golden = Document::parse(expected.as_bytes()).unwrap();
        let root = golden.root();
        let text = |name: &[u8]| -> &str { core::str::from_utf8(root.get(name).unwrap().as_str_raw().unwrap()).unwrap() };
        let deposit = tx.is_deposit();
        let bloom = fixed::<256>(text(b"logsBloom"));
        let facts = ReceiptFacts {
            type_byte: tx.tx_type.type_byte(),
            success: quantity(text(b"status")) == 1,
            gas_used: quantity(text(b"gasUsed")),
            cumulative_gas_used: quantity(text(b"cumulativeGasUsed")),
            logs: &[],
            first_log_index: 0,
            bloom: &bloom,
            deposit_nonce: if deposit { Some(quantity(text(b"depositNonce"))) } else { None },
            deposit_receipt_version: if deposit { Some(quantity(text(b"depositReceiptVersion"))) } else { None },
            effective_gas_price: crate::effective_gas_price(raw.as_slice(), base_fee).unwrap(),
            from: fixed::<20>(text(b"from")),
            to: tx.to,
            contract_address: None,
            transaction_hash: keccak::keccak256(raw.as_slice()),
        };
        let placement = Placement {
            block_hash: fixed::<32>(text(b"blockHash")),
            block_number: quantity(text(b"blockNumber")),
            index: quantity(text(b"transactionIndex")),
            timestamp: 0,
            base_fee,
        };
        let mut writer = Writer::new();
        crate::write_receipt(&mut writer, &facts, &placement);
        let ours = Document::parse(writer.as_slice()).unwrap();
        let mine = ours.root();
        let mut cursor = mine.iter_object();
        let mut matched: usize = 0;
        loop {
            match cursor.next() {
                Some((key, value)) => {
                    let name = key.as_str_raw().unwrap();
                    assert!(same(root.get(name).unwrap().raw(), value.raw()));
                    matched += 1;
                }
                None => break,
            }
        }
        let mut theirs = root.iter_object();
        loop {
            match theirs.next() {
                Some((key, _)) => {
                    let name = key.as_str_raw().unwrap();
                    assert!(mine.get(name).is_some() || listed(name));
                }
                None => break,
            }
        }
        assert!(matched >= 15);
        case += 1;
    }
}

fn decoded(body: &[u8]) -> Result<Request<'static>, i32> {
    let document = Document::parse(body).unwrap();
    let call = jsonrpc::parse_call(document.root()).unwrap();
    match decode_request(Scope::Public, &call) {
        Ok(Request::BlockByNumber { tag, full }) => Ok(Request::BlockByNumber { tag, full }),
        Ok(Request::BlockByHash { hash, full }) => Ok(Request::BlockByHash { hash, full }),
        Ok(Request::Balance { address, tag }) => Ok(Request::Balance { address, tag }),
        Ok(Request::TransactionCount { address, tag }) => Ok(Request::TransactionCount { address, tag }),
        Ok(Request::StorageAt { address, slot, tag }) => Ok(Request::StorageAt { address, slot, tag }),
        Ok(Request::TransactionReceipt(hash)) => Ok(Request::TransactionReceipt(hash)),
        Ok(Request::GasPrice) => Ok(Request::GasPrice),
        Ok(_) => Err(0),
        Err(code) => Err(code),
    }
}

#[test]
fn eth_requests_decode_tags_and_reject_malformed_params() {
    let latest = decoded(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_getBlockByNumber\",\"params\":[\"latest\",false]}");
    assert!(matches!(latest, Ok(Request::BlockByNumber { tag: BlockTag::Latest, full: false })));
    let numbered = decoded(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x6\",true]}");
    assert!(matches!(numbered, Ok(Request::BlockByNumber { tag: BlockTag::Number(6), full: true })));
    let pending = decoded(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionCount\",\"params\":[\"0x705DcACF3A9f00556C6d432ff501Cedec1A779C0\",\"pending\"]}");
    match pending {
        Ok(Request::TransactionCount { address, tag }) => {
            assert!(address[0] == 0x70 && address[19] == 0xc0);
            assert!(tag == BlockTag::Pending);
        }
        _ => panic!("count"),
    }
    let defaulted = decoded(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBalance\",\"params\":[\"0x705dcacf3a9f00556c6d432ff501cedec1a779c0\"]}");
    assert!(matches!(defaulted, Ok(Request::Balance { tag: BlockTag::Latest, .. })));
    let slot = decoded(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getStorageAt\",\"params\":[\"0x705dcacf3a9f00556c6d432ff501cedec1a779c0\",\"0x10\",{\"blockNumber\":\"0x2\"}]}");
    match slot {
        Ok(Request::StorageAt { slot, tag, .. }) => {
            assert!(slot[31] == 0x10 && slot[30] == 0);
            assert!(tag == BlockTag::Number(2));
        }
        _ => panic!("slot"),
    }
    let bad = [
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x06\",true]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"latest\"]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"latest\",1]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBalance\",\"params\":[\"0x705dcacf3a9f00556c6d432ff501cedec1a779\"]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByHash\",\"params\":[\"0x12\",false]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionReceipt\",\"params\":[]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_gasPrice\",\"params\":[1]}".as_slice(),
    ];
    let mut index: usize = 0;
    while index < bad.len() {
        assert!(matches!(decoded(bad[index]), Err(jsonrpc::INVALID_PARAMS)));
        index += 1;
    }
}

#[test]
fn create_address_matches_the_nonce_derivation() {
    let mut index: usize = 0;
    while index < CREATES.len() {
        let (sender, nonce, expected) = CREATES[index];
        assert!(crate::create_address(&fixed::<20>(sender), nonce) == fixed::<20>(expected));
        index += 1;
    }
    assert!(CREATES.len() == 4);
}

#[test]
fn call_requests_decode_the_call_object_and_reject_overrides() {
    let body = b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_estimateGas\",\"params\":[{\"from\":\"0x705dcacf3a9f00556c6d432ff501cedec1a779c0\",\"input\":\"0x4e83a9d5\",\"maxFeePerGas\":\"0xf4242\",\"maxPriorityFeePerGas\":\"0xf4240\",\"to\":\"0x279bda655b17bfc4b36f62cd52eefa9381d204db\",\"value\":\"0x0\",\"gas\":\"0x5208\"}]}";
    let document = Document::parse(body).unwrap();
    let call = jsonrpc::parse_call(document.root()).unwrap();
    match decode_request(Scope::Public, &call) {
        Ok(Request::EstimateGas { request, tag }) => {
            assert!(tag == BlockTag::Latest);
            assert!(request.from == Some(fixed::<20>("0x705dcacf3a9f00556c6d432ff501cedec1a779c0")));
            assert!(request.to == Some(fixed::<20>("0x279bda655b17bfc4b36f62cd52eefa9381d204db")));
            assert!(request.input == bytes("0x4e83a9d5"));
            assert!(request.gas == Some(21000));
            assert!(request.max_fee_per_gas.unwrap()[29..32] == [0x0f, 0x42, 0x42]);
            assert!(request.gas_price.is_none() && request.value == [0u8; 32]);
        }
        _ => panic!("estimate"),
    }
    let bad = [
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_call\",\"params\":[]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_call\",\"params\":[\"0x12\"]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_call\",\"params\":[{\"data\":\"12\"}]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_call\",\"params\":[{},\"latest\",{\"0x00\":{}}]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_estimateGas\",\"params\":[{\"gas\":\"0x01\"}]}".as_slice(),
    ];
    let mut index: usize = 0;
    while index < bad.len() {
        let document = Document::parse(bad[index]).unwrap();
        let call = jsonrpc::parse_call(document.root()).unwrap();
        assert!(matches!(decode_request(Scope::Public, &call), Err(jsonrpc::INVALID_PARAMS)), "case {}", index);
        index += 1;
    }
}
