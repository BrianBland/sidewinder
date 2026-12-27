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
        let size = crate::block_size(encoded.as_slice(), views.as_slice(), header.withdrawals_root.is_some() as usize);
        let mut rendered = Writer::new();
        rendered.begin_array();
        index = 0;
        while index < transactions.len() {
            let placement = Placement {
                block_hash: hash,
                block_number: header.number,
                index: index as u64,
                timestamp: header.timestamp,
                timestamp_millis: None,
                base_fee: header.base_fee.unwrap().low_u64(),
            };
            let facts = facts_for(deposits[index]);
            assert!(crate::write_transaction(&mut rendered, views[index], &fixed::<20>(senders[index]), Some(&placement), Some(&facts)));
            index += 1;
        }
        rendered.end_array();
        let mut writer = Writer::new();
        let body = if full { Body::Full(rendered.as_slice()) } else { Body::Hashes(hashes.as_slice()) };
        crate::write_block(&mut writer, &header, &hash, size, None, body, &[]);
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
        let placement = Placement { block_hash: fixed::<32>(block_hash), block_number: quantity(number), index, timestamp, timestamp_millis: None, base_fee };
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
            blob_gas_used: Some(0),
            blob_gas_price: None,
            from: fixed::<20>(text(b"from")),
            to: tx.to,
            contract_address: None,
            transaction_hash: keccak::keccak256(raw.as_slice()),
            op: Some(crate::OpReceiptFacts {
                l1_gas_price: u256::U256::from_u64(1),
                l1_gas_used: 0x640,
                l1_fee: u256::U256::ZERO,
                l1_fee_scalar: None,
                l1_base_fee_scalar: 1,
                l1_blob_base_fee: Some(u256::U256::from_u64(1)),
                l1_blob_base_fee_scalar: Some(1),
                operator_fee_scalar: None,
                operator_fee_constant: None,
                da_footprint_gas_scalar: Some(0),
            }),
        };
        let placement = Placement {
            block_hash: fixed::<32>(text(b"blockHash")),
            block_number: quantity(text(b"blockNumber")),
            index: quantity(text(b"transactionIndex")),
            timestamp: 0,
            timestamp_millis: None,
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
                    assert!(mine.get(name).is_some());
                }
                None => break,
            }
        }
        assert!(matched >= 20);
        case += 1;
    }
    assert!(listed(b"l1Fee"));
}

#[test]
fn op_receipt_facts_match_bedrock_ecotone_isthmus_and_jovian_fields() {
    let raw = bytes(RECEIPTS[0].0);
    let mut bedrock_info = l1fee::L1BlockInfo {
        version: l1fee::L1InfoVersion::Bedrock,
        number: 1,
        time: 1,
        sequence_number: 0,
        base_fee: u256::U256::from_u64(0x3f4804695).to_be_bytes(),
        block_hash: [0u8; 32],
        batcher_hash: [0u8; 32],
        l1_fee_overhead: u256::U256::from_u64(188).to_be_bytes(),
        l1_fee_scalar: u256::U256::from_u64(684_000).to_be_bytes(),
        blob_base_fee: [0u8; 32],
        base_fee_scalar: 0,
        blob_base_fee_scalar: 0,
        operator_fee_scalar: 0,
        operator_fee_constant: 0,
        da_footprint_gas_scalar: 0,
        empty_ecotone_scalars: true,
    };
    let (bg_bed, op_bed) = crate::op_receipt_facts(&bedrock_info, raw.as_slice(), chainspec::Fork::Canyon);
    assert!(bg_bed.is_none());
    assert!(op_bed.l1_fee_scalar == Some(684_000));
    assert!(op_bed.l1_base_fee_scalar == 684_000);
    assert!(op_bed.l1_blob_base_fee.is_none());
    assert!(op_bed.da_footprint_gas_scalar.is_none());

    let mut isthmus_info = bedrock_info;
    isthmus_info.version = l1fee::L1InfoVersion::Isthmus;
    isthmus_info.base_fee_scalar = 0x8dd;
    isthmus_info.blob_base_fee = u256::U256::from_u64(0x2d).to_be_bytes();
    isthmus_info.blob_base_fee_scalar = 0x101c12;
    isthmus_info.operator_fee_scalar = 500;
    isthmus_info.operator_fee_constant = 1234;
    isthmus_info.empty_ecotone_scalars = false;
    let (bg_ist, op_ist) = crate::op_receipt_facts(&isthmus_info, raw.as_slice(), chainspec::Fork::Isthmus);
    assert!(bg_ist.is_none());
    assert!(op_ist.l1_fee_scalar.is_none());
    assert!(op_ist.l1_base_fee_scalar == 0x8dd);
    assert!(op_ist.l1_blob_base_fee == Some(u256::U256::from_u64(0x2d)));
    assert!(op_ist.l1_blob_base_fee_scalar == Some(0x101c12));
    assert!(op_ist.operator_fee_scalar == Some(500));
    assert!(op_ist.operator_fee_constant == Some(1234));
    assert!(op_ist.da_footprint_gas_scalar.is_none());

    let mut jovian_info = isthmus_info;
    jovian_info.version = l1fee::L1InfoVersion::Jovian;
    jovian_info.operator_fee_scalar = 0;
    jovian_info.operator_fee_constant = 0;
    jovian_info.da_footprint_gas_scalar = 0x94;
    let (bg_jov, op_jov) = crate::op_receipt_facts(&jovian_info, raw.as_slice(), chainspec::Fork::Jovian);
    assert!(bg_jov == Some(l1fee::da_footprint(raw.as_slice(), 0x94)));
    assert!(op_jov.da_footprint_gas_scalar == Some(0x94));
    assert!(op_jov.operator_fee_scalar.is_none());
    assert!(op_jov.operator_fee_constant.is_none());

    let bloom = [0u8; 256];
    let placement = Placement { block_hash: [1u8; 32], block_number: 9_200_000, index: 1, timestamp: 0, timestamp_millis: None, base_fee: 1 };
    let facts = ReceiptFacts {
        type_byte: 2,
        success: true,
        gas_used: 21000,
        cumulative_gas_used: 21000,
        logs: &[],
        first_log_index: 0,
        bloom: &bloom,
        deposit_nonce: None,
        deposit_receipt_version: None,
        effective_gas_price: u256::U256::from_u64(3),
        blob_gas_used: bg_bed,
        blob_gas_price: None,
        from: [2u8; 20],
        to: Some([3u8; 20]),
        contract_address: None,
        transaction_hash: [4u8; 32],
        op: Some(op_bed),
    };
    let mut writer = Writer::new();
    crate::write_receipt(&mut writer, &facts, &placement);
    let doc = Document::parse(writer.as_slice()).unwrap();
    let root = doc.root();
    assert!(root.get(b"l1FeeScalar").unwrap().str_equals(b"0.684"));
    assert!(root.get(b"l1BaseFeeScalar").unwrap().str_equals(b"0xa6fe0"));
    assert!(root.get(b"blobGasUsed").is_none());
    assert!(root.get(b"l1BlobBaseFee").is_none());
    bedrock_info.l1_fee_scalar = u256::U256::from_u64(1_000_000).to_be_bytes();
    let (_, op_whole) = crate::op_receipt_facts(&bedrock_info, raw.as_slice(), chainspec::Fork::Canyon);
    let mut writer2 = Writer::new();
    let facts2 = ReceiptFacts { op: Some(op_whole), ..facts };
    crate::write_receipt(&mut writer2, &facts2, &placement);
    let doc2 = Document::parse(writer2.as_slice()).unwrap();
    assert!(doc2.root().get(b"l1FeeScalar").unwrap().str_equals(b"1"));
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

#[test]
fn log_filter_and_bloom_matching_work_for_addresses_and_topics() {
    let addr_a = fixed::<20>("0x1111111111111111111111111111111111111111");
    let addr_b = fixed::<20>("0x2222222222222222222222222222222222222222");
    let topic_0 = fixed::<32>("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let topic_1 = fixed::<32>("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let topic_2 = fixed::<32>("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
    let body = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getLogs\",\"params\":[{\"fromBlock\":\"0x10\",\"toBlock\":\"latest\",\"address\":[\"0x1111111111111111111111111111111111111111\"],\"topics\":[\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",null,[\"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"]]}]}";
    let document = Document::parse(body).unwrap();
    let call = jsonrpc::parse_call(document.root()).unwrap();
    let filter = match decode_request(Scope::Public, &call) {
        Ok(Request::GetLogs(filter)) => filter,
        _ => panic!("expected GetLogs"),
    };
    assert!(filter.from_block == Some(BlockTag::Number(16)));
    assert!(filter.to_block == Some(BlockTag::Latest));
    assert!(filter.block_hash.is_none());
    assert!(filter.addresses.len() == 1 && filter.addresses[0] == addr_a);
    assert!(filter.topics.len() == 3 && filter.topics[1].is_empty() && filter.topics[2].len() == 2);

    let mut bloom = [0u8; 256];
    types::bloom_add(&mut bloom, addr_a.as_slice());
    types::bloom_add(&mut bloom, topic_0.as_slice());
    types::bloom_add(&mut bloom, topic_2.as_slice());
    assert!(crate::BloomProbe::new(&filter).may_match(&bloom));

    let empty_bloom = [0u8; 256];
    assert!(!crate::BloomProbe::new(&filter).may_match(&empty_bloom));

    let matching_log = evm::Log {
        address: addr_a,
        topics: [topic_0, [0x99u8; 32], topic_2, [0u8; 32]],
        topic_count: 3,
        data: vec![1, 2, 3],
    };
    assert!(crate::log_matches_filter(&matching_log, &filter));

    let wrong_addr = evm::Log {
        address: addr_b,
        topics: [topic_0, [0x99u8; 32], topic_2, [0u8; 32]],
        topic_count: 3,
        data: Vec::new(),
    };
    assert!(!crate::log_matches_filter(&wrong_addr, &filter));

    let too_few_topics = evm::Log {
        address: addr_a,
        topics: [topic_0, topic_1, [0u8; 32], [0u8; 32]],
        topic_count: 2,
        data: Vec::new(),
    };
    assert!(!crate::log_matches_filter(&too_few_topics, &filter));

    let bad = [
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getLogs\",\"params\":[{\"blockHash\":\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"fromBlock\":\"0x1\"}]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getLogs\",\"params\":[{\"topics\":[null,null,null,null,null]}]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getLogs\",\"params\":[]}".as_slice(),
    ];
    let mut index: usize = 0;
    while index < bad.len() {
        let document = Document::parse(bad[index]).unwrap();
        let call = jsonrpc::parse_call(document.root()).unwrap();
        assert!(matches!(decode_request(Scope::Public, &call), Err(jsonrpc::INVALID_PARAMS)));
        index += 1;
    }
}

#[test]
fn fee_history_and_block_index_methods_decode_and_validate() {
    let body = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_feeHistory\",\"params\":[\"0x4\",\"latest\",[10,25.5,99.95]]}";
    let document = Document::parse(body).unwrap();
    let call = jsonrpc::parse_call(document.root()).unwrap();
    match decode_request(Scope::Public, &call) {
        Ok(Request::FeeHistory(req)) => {
            assert!(req.block_count == 4);
            assert!(req.newest_block == BlockTag::Latest);
            assert!(req.has_percentiles);
            assert!(req.reward_percentiles == vec![100_000, 255_000, 999_500]);
        }
        _ => panic!("expected FeeHistory"),
    }
    let int_count = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_feeHistory\",\"params\":[5,\"safe\"]}";
    let document = Document::parse(int_count).unwrap();
    let call = jsonrpc::parse_call(document.root()).unwrap();
    match decode_request(Scope::Public, &call) {
        Ok(Request::FeeHistory(req)) => {
            assert!(req.block_count == 5 && req.newest_block == BlockTag::Safe && !req.has_percentiles);
        }
        _ => panic!("expected FeeHistory with int count"),
    }
    let tx_idx = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionByBlockNumberAndIndex\",\"params\":[\"0x10\",\"0x2\"]}";
    let document = Document::parse(tx_idx).unwrap();
    let call = jsonrpc::parse_call(document.root()).unwrap();
    assert!(matches!(decode_request(Scope::Public, &call), Ok(Request::TransactionByBlockNumberAndIndex { tag: BlockTag::Number(16), index: 2 })));

    let tx_cnt = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockTransactionCountByNumber\",\"params\":[\"finalized\"]}";
    let document = Document::parse(tx_cnt).unwrap();
    let call = jsonrpc::parse_call(document.root()).unwrap();
    assert!(matches!(decode_request(Scope::Public, &call), Ok(Request::BlockTransactionCountByNumber(BlockTag::Finalized))));

    let bad = [
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_feeHistory\",\"params\":[\"0x4\",\"latest\",[50,25]]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_feeHistory\",\"params\":[\"0x4\",\"latest\",[100.1]]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_feeHistory\",\"params\":[\"0x4\",\"latest\",[-1]]}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionByBlockNumberAndIndex\",\"params\":[\"latest\"]}".as_slice(),
    ];
    let mut index: usize = 0;
    while index < bad.len() {
        let document = Document::parse(bad[index]).unwrap();
        let call = jsonrpc::parse_call(document.root()).unwrap();
        assert!(matches!(decode_request(Scope::Public, &call), Err(jsonrpc::INVALID_PARAMS)), "fee bad {}", index);
        index += 1;
    }
}

const BASE_TIME_DEPOSIT: &str = "7ef877a0f1f36d17c0dacab838fff1a52ec7045a7626c97330243befd76899810902e6c294deaddeaddeaddeaddeaddeaddeaddeaddead00019442000000000000000000000000000000000000308080830f424080a486bdf3940000000000000000000000000000000000000000000000000000000000000320";

#[test]
fn the_time_deposit_gives_blocks_transactions_and_logs_their_milliseconds() {
    let deposit = bytes(BASE_TIME_DEPOSIT);
    let first: &[u8] = &[0x7e];
    assert_eq!(crate::timestamp_millis(1_797_588_132, &[first, deposit.as_slice()]), Some(1_797_588_132_800));
    assert_eq!(crate::timestamp_millis(1_797_588_132, &[deposit.as_slice()]), None);
    assert_eq!(crate::timestamp_millis(1_797_588_132, &[first, first]), None);
    let placement = Placement { block_hash: [1u8; 32], block_number: 7, index: 1, timestamp: 1_797_588_132, timestamp_millis: Some(1_797_588_132_800), base_fee: 1 };
    let mut writer = Writer::new();
    assert!(crate::write_transaction(&mut writer, deposit.as_slice(), &[0u8; 20], Some(&placement), None));
    let written = Document::parse(writer.as_slice()).unwrap();
    assert!(written.root().get(b"blockTimestampMs").unwrap().raw() == b"\"0x1a2889a23c0\"");
}

fn listed_transaction(entries: &[([u8; 20], Vec<[u8; 32]>)]) -> Vec<u8> {
    let mut out = vec![0x01];
    let whole = rlp::begin_list(&mut out);
    rlp::encode_u64(&mut out, 8453);
    rlp::encode_u64(&mut out, 7);
    rlp::encode_u64(&mut out, 1_000_000_000);
    rlp::encode_u64(&mut out, 100_000);
    rlp::encode_bytes(&mut out, &[0x11; 20]);
    rlp::encode_u64(&mut out, 5);
    rlp::encode_bytes(&mut out, &[0xab, 0xcd]);
    let list = rlp::begin_list(&mut out);
    for (address, keys) in entries {
        let entry = rlp::begin_list(&mut out);
        rlp::encode_bytes(&mut out, address);
        let held = rlp::begin_list(&mut out);
        for key in keys {
            rlp::encode_bytes(&mut out, key);
        }
        rlp::end_list(&mut out, held);
        rlp::end_list(&mut out, entry);
    }
    rlp::end_list(&mut out, list);
    rlp::encode_u64(&mut out, 1);
    rlp::encode_bytes(&mut out, &[0x22; 32]);
    rlp::encode_bytes(&mut out, &[0x33; 32]);
    rlp::end_list(&mut out, whole);
    out
}

#[test]
fn a_transaction_lists_the_addresses_and_keys_of_its_access_list_in_order() {
    let hexed = |bytes: &[u8]| format!("0x{}", bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>());
    let key = |seed: u8| {
        let mut key = [seed; 32];
        (key[0], key[31]) = (0, seed.wrapping_mul(7));
        key
    };
    let cases: Vec<Vec<([u8; 20], Vec<[u8; 32]>)>> = vec![
        vec![],
        vec![([0x01; 20], vec![])],
        vec![([0x02; 20], vec![key(1)])],
        vec![([0x03; 20], vec![key(2), key(3), [0; 32]]), ([0; 20], vec![]), ([0xff; 20], (0..70).map(key).collect())],
    ];
    for entries in cases {
        let raw = listed_transaction(&entries);
        let mut writer = Writer::new();
        assert!(crate::write_transaction(&mut writer, &raw, &[9; 20], None, None));
        let each = |(address, keys): &([u8; 20], Vec<[u8; 32]>)| {
            let keys: Vec<String> = keys.iter().map(|key| format!("\"{}\"", hexed(key))).collect();
            format!("{{\"address\":\"{}\",\"storageKeys\":[{}]}}", hexed(address), keys.join(","))
        };
        let expected = format!("\"accessList\":[{}]", entries.iter().map(each).collect::<Vec<_>>().join(","));
        let text = String::from_utf8(writer.as_slice().to_vec()).unwrap();
        assert!(text.contains(&expected), "{text}\n{expected}");
        assert!(text.contains("\"input\":\"0xabcd\""), "{text}");
    }
}

#[test]
fn a_fee_scalar_is_written_in_millionths_without_trailing_zeros() {
    let mut values = vec![0, 1, 9, 10, 100, 684_000, 999_999, 1_000_000, 1_000_001, 1_500_000, 123_456_789, 10_000_000_000_000_000_000, u64::MAX];
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for round in 0..4000u32 {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        values.push(seed >> (round % 64));
    }
    for value in values {
        let mut writer = Writer::new();
        crate::render::write_l1_fee_scalar(&mut writer, value);
        let fraction = format!("{:06}", value % 1_000_000);
        let fraction = fraction.trim_end_matches('0');
        let expected = if fraction.is_empty() { format!("\"{}\"", value / 1_000_000) } else { format!("\"{}.{}\"", value / 1_000_000, fraction) };
        assert_eq!(String::from_utf8_lossy(writer.as_slice()), expected);
    }
}
