use crate::ethereum_vectors::*;
use crate::{BlockTag, Body, Placement, ReceiptFacts, Request, Scope};
use json::{Document, Kind, Value, Writer};

fn bytes(text: &[u8]) -> Vec<u8> {
    hex::decode(hex::strip_prefix(text)).unwrap()
}

fn agree(left: Value, right: Value, path: &str) {
    assert!(left.kind() == right.kind(), "{}", path);
    match left.kind() {
        Kind::Object => {
            assert_eq!(left.len(), right.len(), "{} {}", path, String::from_utf8_lossy(left.raw()));
            let mut members = right.iter_object();
            while let Some((key, value)) = members.next() {
                let name = key.as_str_raw().unwrap();
                let found = left.get(name);
                assert!(found.is_some(), "{} lacks {}", path, String::from_utf8_lossy(name));
                agree(found.unwrap(), value, String::from_utf8_lossy(name).as_ref());
            }
        }
        Kind::Array => {
            assert_eq!(left.len(), right.len(), "{}", path);
            let mut index: usize = 0;
            while index < left.len() {
                agree(left.index(index).unwrap(), right.index(index).unwrap(), path);
                index += 1;
            }
        }
        _ => assert!(left.raw() == right.raw(), "{} {} {}", path, String::from_utf8_lossy(left.raw()), String::from_utf8_lossy(right.raw())),
    }
}

fn agree_text(left: &[u8], right: &[u8]) {
    let (left, right) = (Document::parse(left).unwrap(), Document::parse(right).unwrap());
    agree(left.root(), right.root(), "");
}

struct Parts {
    header: Vec<u8>,
    transactions: Vec<Vec<u8>>,
    withdrawals: Option<Vec<u8>>,
}

fn parts_of(block: &[u8]) -> Parts {
    let mut parts = rlp::decode_exact(block).unwrap().items().unwrap();
    let header = parts.next().unwrap().unwrap().raw().to_vec();
    let mut transactions: Vec<Vec<u8>> = Vec::new();
    let mut listed = parts.next().unwrap().unwrap().items().unwrap();
    while let Some(item) = listed.next() {
        let item = item.unwrap();
        transactions.push(if item.is_list() { item.raw().to_vec() } else { item.payload().to_vec() });
    }
    let _ = parts.next();
    let withdrawals = parts.next().map(|list| list.unwrap().raw().to_vec());
    Parts { header, transactions, withdrawals }
}

fn placement_of(header: &types::Header, hash: [u8; 32], index: usize) -> Placement {
    Placement {
        block_hash: hash,
        block_number: header.number,
        index: index as u64,
        timestamp: header.timestamp,
        timestamp_millis: None,
        base_fee: header.base_fee.map_or(0, |fee| fee.low_u64()),
    }
}

fn address_in(value: Value, name: &[u8]) -> Option<[u8; 20]> {
    value.get(name).and_then(|text| text.as_str_raw()).map(|text| hex::decode_into_array::<20>(text).unwrap())
}

fn quantity_in(value: Value, name: &[u8]) -> u64 {
    hex::decode_quantity_u64(value.get(name).unwrap().as_str_raw().unwrap()).unwrap()
}

#[test]
fn blocks_of_every_fork_render_as_the_specification_does() {
    assert!(SOURCE.len() > 0 && BLOCKS.len() >= 7);
    let mut withdrawn: usize = 0;
    let mut listed: usize = 0;
    for (raw, full, expected) in BLOCKS.iter() {
        let raw = bytes(raw);
        let parts = parts_of(raw.as_slice());
        let header = types::decode_header(parts.header.as_slice()).unwrap();
        let hash = keccak::keccak256(parts.header.as_slice());
        let views: Vec<&[u8]> = parts.transactions.iter().map(|raw| raw.as_slice()).collect();
        let hashes: Vec<[u8; 32]> = views.iter().map(|raw| keccak::keccak256(raw)).collect();
        let theirs = Document::parse(expected).unwrap();
        let mut rendered = Writer::new();
        rendered.begin_array();
        if *full {
            for (index, view) in views.iter().enumerate() {
                let sender = address_in(theirs.root().get(b"transactions").unwrap().index(index).unwrap(), b"from").unwrap();
                assert!(crate::write_transaction(&mut rendered, view, &sender, Some(&placement_of(&header, hash, index)), None));
            }
        }
        rendered.end_array();
        let withdrawals = parts.withdrawals.as_deref();
        let size = crate::block_size(parts.header.as_slice(), views.as_slice(), withdrawals.map_or(0, |list| list.len()));
        assert_eq!(size, raw.len() as u64);
        assert!(crate::encode_block(parts.header.as_slice(), views.as_slice(), withdrawals) == raw);
        let body = if *full { Body::Full(rendered.as_slice()) } else { Body::Hashes(hashes.as_slice()) };
        let mut writer = Writer::new();
        crate::write_block(&mut writer, &header, &hash, size, None, body, withdrawals.unwrap_or(&[]));
        agree_text(writer.as_slice(), expected);
        withdrawn += withdrawals.is_some() as usize;
        listed += header.block_access_list_hash.is_some() as usize;
    }
    assert!(withdrawn >= 3 && listed >= 1);
}

#[test]
fn headers_of_every_fork_render_as_the_specification_does() {
    assert!(HEADERS.len() >= 6);
    for (raw, expected) in HEADERS.iter() {
        let parts = parts_of(bytes(raw).as_slice());
        let header = types::decode_header(parts.header.as_slice()).unwrap();
        let mut writer = Writer::new();
        crate::write_header(&mut writer, &header, &keccak::keccak256(parts.header.as_slice()), None);
        agree_text(writer.as_slice(), expected);
    }
}

#[test]
fn transactions_of_every_type_render_as_the_specification_does() {
    let mut types_seen = [false; 5];
    for (raw, expected) in TRANSACTIONS.iter() {
        let parts = parts_of(bytes(raw).as_slice());
        let header = types::decode_header(parts.header.as_slice()).unwrap();
        let theirs = Document::parse(expected).unwrap();
        let index = quantity_in(theirs.root(), b"transactionIndex") as usize;
        types_seen[quantity_in(theirs.root(), b"type") as usize] = true;
        let sender = address_in(theirs.root(), b"from").unwrap();
        let mut writer = Writer::new();
        assert!(crate::write_transaction(&mut writer, parts.transactions[index].as_slice(), &sender, Some(&placement_of(&header, keccak::keccak256(parts.header.as_slice()), index)), None));
        agree_text(writer.as_slice(), expected);
    }
    assert!(types_seen == [true; 5]);
}

fn logs_in(value: Value) -> Vec<evm::Log> {
    let mut logs: Vec<evm::Log> = Vec::new();
    let mut listed = value.get(b"logs").unwrap().iter_array();
    while let Some(log) = listed.next() {
        let listed_topics = log.get(b"topics").unwrap();
        let mut topics = [[0u8; 32]; 4];
        let mut index: usize = 0;
        while index < listed_topics.len() {
            topics[index] = hex::decode_into_array::<32>(listed_topics.index(index).unwrap().as_str_raw().unwrap()).unwrap();
            index += 1;
        }
        logs.push(evm::Log { address: address_in(log, b"address").unwrap(), topics, topic_count: index, data: bytes(log.get(b"data").unwrap().as_str_raw().unwrap()) });
    }
    logs
}

#[test]
fn receipts_render_as_the_specification_does() {
    let mut blobs: usize = 0;
    let mut created: usize = 0;
    for (raw, expected) in RECEIPTS.iter() {
        let parts = parts_of(bytes(raw).as_slice());
        let header = types::decode_header(parts.header.as_slice()).unwrap();
        let theirs = Document::parse(expected).unwrap();
        let root = theirs.root();
        let index = quantity_in(root, b"transactionIndex") as usize;
        let raw = parts.transactions[index].as_slice();
        let tx = types::decode(raw).unwrap();
        let placement = placement_of(&header, keccak::keccak256(parts.header.as_slice()), index);
        let logs = logs_in(root);
        let first_log_index = if logs.is_empty() { 0 } else { quantity_in(root.get(b"logs").unwrap().index(0).unwrap(), b"logIndex") };
        let sender = address_in(root, b"from").unwrap();
        let has_blobs = tx.tx_type == types::TxType::Eip4844;
        blobs += has_blobs as usize;
        created += tx.is_create() as usize;
        let mut bloom = [0u8; 256];
        for log in logs.iter() {
            types::bloom_add(&mut bloom, log.address.as_slice());
            for topic in log.topics() {
                types::bloom_add(&mut bloom, topic.as_slice());
            }
        }
        let facts = ReceiptFacts {
            type_byte: tx.tx_type.type_byte(),
            success: quantity_in(root, b"status") == 1,
            gas_used: quantity_in(root, b"gasUsed"),
            cumulative_gas_used: quantity_in(root, b"cumulativeGasUsed"),
            logs: logs.as_slice(),
            first_log_index,
            bloom: &bloom,
            deposit_nonce: None,
            deposit_receipt_version: None,
            effective_gas_price: crate::effective_gas_price(raw, placement.base_fee).unwrap(),
            blob_gas_used: if has_blobs { Some(tx.blob_versioned_hash_count as u64 * 131_072) } else { None },
            blob_gas_price: if has_blobs { Some(u256::U256::ONE) } else { None },
            from: sender,
            to: tx.to,
            contract_address: if tx.is_create() { Some(crate::create_address(&sender, tx.nonce)) } else { None },
            transaction_hash: keccak::keccak256(raw),
            op: None,
        };
        let mut writer = Writer::new();
        crate::write_receipt(&mut writer, &facts, &placement);
        agree_text(writer.as_slice(), expected);
    }
    assert!(blobs >= 1 && created >= 1);
}

#[test]
fn access_lists_render_as_the_specification_does() {
    assert!(ACCESS_LISTS.len() == 3);
    for (raw, expected) in ACCESS_LISTS.iter() {
        let raw = bytes(raw);
        let mut writer = Writer::new();
        assert!(crate::write_block_access_list(&mut writer, raw.as_slice()));
        agree_text(writer.as_slice(), expected);
        let mut cut: usize = 0;
        while cut < raw.len() {
            assert!(!crate::write_block_access_list(&mut Writer::new(), &raw[0..cut]));
            cut += 7;
        }
    }
}

fn outcome(scope: Scope, text: &[u8]) -> Result<bool, i32> {
    let document = Document::parse(text).unwrap();
    let call = match jsonrpc::parse_call(document.root()) {
        Ok(call) => call,
        Err(_) => panic!("call"),
    };
    crate::decode_request(scope, &call).map(|request| !matches!(request, Request::ClientVersion))
}

#[test]
fn a_method_is_answered_only_where_it_belongs() {
    let raw = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"debug_getRawHeader\",\"params\":[\"latest\"]}";
    let bodies = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getPayloadBodiesByRangeV2\",\"params\":[\"0x1\",\"0x2\"]}";
    let number = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_blockNumber\",\"params\":[]}";
    assert!(outcome(Scope::Public, raw) == Err(jsonrpc::METHOD_NOT_FOUND));
    assert!(outcome(Scope::Engine, raw) == Err(jsonrpc::METHOD_NOT_FOUND));
    assert!(outcome(Scope::Ethereum, raw) == Ok(true));
    assert!(outcome(Scope::EthereumEngine, raw) == Ok(true));
    assert!(outcome(Scope::Engine, bodies) == Err(jsonrpc::METHOD_NOT_FOUND));
    assert!(outcome(Scope::Ethereum, bodies) == Err(jsonrpc::METHOD_NOT_FOUND));
    assert!(outcome(Scope::EthereumEngine, bodies) == Ok(true));
    for scope in [Scope::Public, Scope::Engine, Scope::Ethereum, Scope::EthereumEngine] {
        assert!(outcome(scope, number) == Ok(true));
    }
    let limits = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"miner_setMaxDASize\",\"params\":[\"0x1f4\",\"0x0\"]}";
    let one_limit = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"miner_setMaxDASize\",\"params\":[\"0x1f4\"]}";
    let waiting = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"txpool_status\",\"params\":[]}";
    for scope in [Scope::Public, Scope::Engine] {
        assert!(outcome(scope, limits) == Ok(true));
        assert!(outcome(scope, one_limit) == Err(jsonrpc::INVALID_PARAMS));
    }
    for scope in [Scope::Ethereum, Scope::EthereumEngine] {
        assert!(outcome(scope, limits) == Err(jsonrpc::METHOD_NOT_FOUND));
    }
    for scope in [Scope::Public, Scope::Engine, Scope::Ethereum, Scope::EthereumEngine] {
        assert!(outcome(scope, waiting) == Ok(true));
    }
    let document = Document::parse(limits).unwrap();
    let call = jsonrpc::parse_call(document.root()).ok().unwrap();
    assert!(matches!(crate::decode_request(Scope::Engine, &call), Ok(Request::SetMaxDaSize { transaction: 500, block: 0 })));
}

#[test]
fn uncle_counts_and_raw_transactions_name_what_was_asked() {
    let hash = [0xabu8; 32];
    let text = "ab".repeat(32);
    let ask = |method: &str, param: &str| {
        let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\",\"params\":[\"{}\"]}}", method, param);
        let document = Document::parse(body.as_bytes()).unwrap();
        let call = match jsonrpc::parse_call(document.root()) {
            Ok(call) => call,
            Err(_) => panic!("call"),
        };
        match crate::decode_request(Scope::Ethereum, &call) {
            Ok(Request::UncleCount(BlockTag::Hash(found))) => (1, found),
            Ok(Request::UncleCount(BlockTag::Number(number))) => (2, [number as u8; 32]),
            Ok(Request::RawTransaction(found)) => (3, found),
            _ => (0, [0; 32]),
        }
    };
    let long = format!("0x{}", text);
    assert!(ask("eth_getUncleCountByBlockHash", &long) == (1, hash));
    assert!(ask("eth_getUncleCountByBlockNumber", "0x7") == (2, [7; 32]));
    assert!(ask("eth_getRawTransactionByHash", &long) == (3, hash));
    assert!(ask("debug_getRawTransaction", &long) == (3, hash));
    assert!(ask("eth_getUncleCountByBlockHash", "0x7") == (0, [0; 32]));
}
