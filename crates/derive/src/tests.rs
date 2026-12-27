use chainspec::ChainConfig;
use chainspec::Fork;
use chainspec::BASE_MAINNET;

use crate::attributes::prepare_payload_attributes;
use crate::attributes::L1Epoch;
use crate::attributes::PayloadAttributes;
use crate::batch::decode_batch;
use crate::batch::Batch;
use crate::batch::SingleBatch;
use crate::blob::decode_blob;
use crate::blob::BYTES_PER_BLOB;
use crate::deposits::derive_deposits;
use crate::frame::parse_frames;
use crate::frame::Frame;
use crate::l1info::L1Header;
use crate::l1info::ETHEREUM_MAINNET_BLOB_SCHEDULE;
use crate::pipeline::CriticalReason;
use crate::pipeline::DerivedAttributes;
use crate::pipeline::L1BlockInput;
use crate::pipeline::Pipeline;
use crate::pipeline::ResetReason;
use crate::pipeline::StepError;
use crate::reader::decompress_channel;
use crate::source::collect_inbox_data;
use crate::source::BlobSidecar;
use crate::source::InboxData;
use crate::source::InboxKind;
use crate::span::decode_span_batch;
use crate::span::SpanBatch;
use crate::sysconfig::config_update_topic;
use crate::sysconfig::SystemConfig;
use crate::validity::check_single_batch;
use crate::validity::l2_block_ref_from_l1_info;
use crate::validity::L1BlockRef;
use crate::validity::L2BlockRef;
use crate::vectors;
use crate::vectors::L1BlockVector;
use crate::vectors::L2ExpectVector;
use crate::vectors::L2ParentVector;

fn hex_digit(character: u8) -> u8 {
    match character {
        b'0'..=b'9' => character - b'0',
        b'a'..=b'f' => character - b'a' + 10,
        _ => panic!("hex digit"),
    }
}

fn unhex(text: &str) -> Vec<u8> {
    unhex_ascii(text.as_bytes())
}

fn unhex_ascii(bytes: &[u8]) -> Vec<u8> {
    assert!(bytes.len() % 2 == 0);
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        out.push(hex_digit(bytes[index]) * 16 + hex_digit(bytes[index + 1]));
        index += 2;
    }
    out
}

fn h32(text: &str) -> [u8; 32] {
    let bytes = unhex(text);
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes.as_slice());
    out
}

fn h20(text: &str) -> [u8; 20] {
    let bytes = unhex(text);
    let mut out = [0u8; 20];
    out.copy_from_slice(bytes.as_slice());
    out
}

fn base85_value(character: u8) -> u32 {
    let alphabet = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
    let mut index = 0;
    while index < alphabet.len() {
        if alphabet[index] == character {
            return index as u32;
        }
        index += 1;
    }
    panic!("base85 digit");
}

fn unbase85(text: &str) -> Vec<u8> {
    unbase85_ascii(text.as_bytes())
}

fn unbase85_parts(parts: &[&[u8]]) -> Vec<u8> {
    let mut joined: Vec<u8> = Vec::new();
    for part in parts {
        joined.extend_from_slice(part);
    }
    unbase85_ascii(joined.as_slice())
}

fn unbase85_ascii(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() / 5 * 4 + 4);
    let mut index = 0;
    while index < bytes.len() {
        let mut group = 0u32;
        let mut present = 0;
        let mut offset = 0;
        while offset < 5 {
            let digit = if index + offset < bytes.len() {
                present += 1;
                base85_value(bytes[index + offset])
            } else {
                84
            };
            group = group * 85 + digit;
            offset += 1;
        }
        let word = group.to_be_bytes();
        out.extend_from_slice(&word[..present - 1]);
        index += 5;
    }
    out
}

fn unhex_list(items: &[&str]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for item in items {
        out.push(unhex(item));
    }
    out
}

fn unhex_list_ascii(items: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for item in items {
        out.push(unhex_ascii(item));
    }
    out
}

fn l1_header(vector: &L1BlockVector) -> L1Header {
    L1Header {
        number: vector.number,
        hash: h32(vector.hash),
        parent_hash: h32(vector.parent_hash),
        timestamp: vector.timestamp,
        base_fee: vector.base_fee,
        excess_blob_gas: if vector.excess_blob_gas == vectors::NO_EXCESS { None } else { Some(vector.excess_blob_gas) },
        mix_hash: h32(vector.mix_hash),
        parent_beacon_block_root: if vector.parent_beacon_block_root.is_empty() { None } else { Some(h32(vector.parent_beacon_block_root)) },
    }
}

struct OwnedLog {
    address: [u8; 20],
    topics: Vec<[u8; 32]>,
    data: Vec<u8>,
}

fn owned_receipts(vector: &L1BlockVector) -> Vec<(bool, Vec<OwnedLog>)> {
    let mut receipts: Vec<(bool, Vec<OwnedLog>)> = Vec::new();
    for (success, count) in vector.receipts {
        let mut logs = Vec::new();
        let mut index = 0;
        while index < *count {
            logs.push(OwnedLog { address: [0u8; 20], topics: Vec::new(), data: Vec::new() });
            index += 1;
        }
        receipts.push((*success, logs));
    }
    for (receipt, position, address, topics, data) in vector.logs {
        let mut words = Vec::new();
        for topic in *topics {
            words.push(h32(topic));
        }
        receipts[*receipt as usize].1[*position as usize] = OwnedLog { address: h20(address), topics: words, data: unhex(data) };
    }
    receipts
}

fn borrowed_logs(owned: &[(bool, Vec<OwnedLog>)]) -> Vec<Vec<types::Log<'_>>> {
    let mut logs: Vec<Vec<types::Log>> = Vec::new();
    for (_, list) in owned {
        let mut borrowed = Vec::new();
        for log in list {
            borrowed.push(types::Log { address: log.address, topics: log.topics.as_slice(), data: log.data.as_slice() });
        }
        logs.push(borrowed);
    }
    logs
}

fn borrowed_receipts<'a>(owned: &[(bool, Vec<OwnedLog>)], logs: &'a [Vec<types::Log<'a>>]) -> Vec<types::Receipt<'a>> {
    let mut receipts = Vec::new();
    let mut index = 0;
    while index < owned.len() {
        receipts.push(types::Receipt {
            type_byte: 2,
            success: owned[index].0,
            cumulative_gas_used: 0,
            logs: logs[index].as_slice(),
            deposit_nonce: None,
            deposit_receipt_version: None,
        });
        index += 1;
    }
    receipts
}

fn l1_epoch(cfg: &ChainConfig, vector: &L1BlockVector) -> L1Epoch {
    let owned = owned_receipts(vector);
    let logs = borrowed_logs(owned.as_slice());
    let receipts = borrowed_receipts(owned.as_slice(), logs.as_slice());
    L1Epoch::from_receipts(cfg, l1_header(vector), receipts.as_slice())
}

fn parent_ref(vector: &L2ParentVector) -> L2BlockRef {
    l2_block_ref_from_l1_info(vector.number, &h32(vector.hash), &h32(vector.parent_hash), vector.timestamp, unhex(vector.l1_info).as_slice()).unwrap()
}

fn parent_system_config(cfg: &ChainConfig, vector: &L2ParentVector) -> SystemConfig {
    SystemConfig::from_l2_block(cfg, unhex(vector.l1_info).as_slice(), vector.timestamp, vector.gas_limit, unhex(vector.extra_data).as_slice()).unwrap()
}

fn check_header_fields(cfg: &ChainConfig, label: &str, attributes: &PayloadAttributes, expect: &L2ExpectVector) {
    assert_eq!(attributes.timestamp, expect.timestamp, "{} timestamp", label);
    assert_eq!(attributes.gas_limit, expect.gas_limit, "{} gas limit", label);
    assert_eq!(attributes.prev_randao, h32(expect.mix_hash), "{} prev randao", label);
    let root = if expect.parent_beacon_block_root.is_empty() { None } else { Some(h32(expect.parent_beacon_block_root)) };
    assert_eq!(attributes.parent_beacon_block_root, root, "{} beacon root", label);
    let extra = unhex(expect.extra_data);
    if cfg.is_active(Fork::Holocene, expect.timestamp) {
        let params = attributes.eip1559_params.unwrap();
        if params == [0u8; 8] {
            let defaults = cfg.base_fee_params(expect.timestamp);
            assert_eq!(&extra[1..5], (defaults.max_change_denominator as u32).to_be_bytes().as_slice(), "{} default denominator", label);
            assert_eq!(&extra[5..9], (defaults.elasticity_multiplier as u32).to_be_bytes().as_slice(), "{} default elasticity", label);
        } else {
            assert_eq!(&extra[1..9], params.as_slice(), "{} eip1559 params", label);
        }
    } else {
        assert_eq!(attributes.eip1559_params, None, "{} eip1559 params", label);
    }
    if cfg.is_active(Fork::Jovian, expect.timestamp) {
        assert_eq!(attributes.min_base_fee.unwrap().to_be_bytes().as_slice(), &extra[9..17], "{} min base fee", label);
    } else {
        assert_eq!(attributes.min_base_fee, None, "{} min base fee", label);
    }
}

struct Start {
    parent: L2BlockRef,
    system_config: SystemConfig,
    chain: Vec<L2BlockRef>,
}

fn start_at(cfg: &ChainConfig, vector: &L2ParentVector) -> Start {
    let parent = parent_ref(vector);
    Start { parent: parent, system_config: parent_system_config(cfg, vector), chain: vec![parent] }
}

fn drive(cfg: &ChainConfig, start: Start, l1_blocks: &[L1BlockVector], inbox: &[Vec<InboxData>], hashes: &[[u8; 32]]) -> Vec<(L2BlockRef, DerivedAttributes)> {
    let mut parent = start.parent;
    let mut system_config = start.system_config;
    let mut chain = start.chain;
    let mut pipeline = Pipeline::new(cfg, ETHEREUM_MAINNET_BLOB_SCHEDULE);
    assert_eq!(parent.l1_origin_hash, h32(l1_blocks[0].hash));
    pipeline.reset(L1BlockInput { epoch: l1_epoch(cfg, &l1_blocks[0]), inbox: inbox[0].clone() }, system_config);
    let mut next_l1 = 1;
    let mut derived: Vec<(L2BlockRef, DerivedAttributes)> = Vec::new();
    let mut steps = 0;
    loop {
        steps += 1;
        assert!(steps < 100_000);
        match pipeline.next_attributes(&parent, &system_config, chain.as_slice()) {
            Ok(step) => {
                let hash = if derived.len() < hashes.len() { hashes[derived.len()] } else { [derived.len() as u8 + 1; 32] };
                let block = L2BlockRef {
                    number: parent.number + 1,
                    hash: hash,
                    parent_hash: parent.hash,
                    timestamp: step.attributes.timestamp,
                    l1_origin_number: step.attributes.l1_origin_number,
                    l1_origin_hash: step.attributes.l1_origin_hash,
                    sequence_number: step.attributes.sequence_number,
                };
                system_config = step.attributes.system_config;
                derived.push((parent, step));
                parent = block;
                chain.push(block);
            }
            Err(StepError::NotEnoughData) => {}
            Err(StepError::Eof) => {
                if next_l1 == l1_blocks.len() {
                    break;
                }
                pipeline.advance_origin(L1BlockInput { epoch: l1_epoch(cfg, &l1_blocks[next_l1]), inbox: inbox[next_l1].clone() }).unwrap();
                next_l1 += 1;
            }
            Err(error) => panic!("pipeline error {:?} after {} blocks", error, derived.len()),
        }
    }
    derived
}

fn inbox_at_last(count: usize, items: &[InboxData]) -> Vec<Vec<InboxData>> {
    let mut out: Vec<Vec<InboxData>> = Vec::new();
    let mut index = 0;
    while index < count {
        out.push(Vec::new());
        index += 1;
    }
    for item in items {
        out[count - 1].push(item.clone());
    }
    out
}

fn derive_channel(cfg: &ChainConfig) -> Vec<(L2BlockRef, DerivedAttributes)> {
    let blobs = channel_blobs();
    let inbox_items = channel_inbox(cfg, blobs.as_slice());
    assert_eq!(inbox_items.len(), blobs.len());
    for item in &inbox_items {
        assert_eq!(item.kind, InboxKind::Blob);
        assert_eq!(item.sender, cfg.genesis_batcher_address);
    }
    let hashes = expected_hashes(vectors::CHANNEL_L2_BLOCKS);
    let inbox = inbox_at_last(vectors::CHANNEL_L1_BLOCKS.len(), inbox_items.as_slice());
    drive(cfg, start_at(cfg, &vectors::CHANNEL_SAFE_HEAD), vectors::CHANNEL_L1_BLOCKS, inbox.as_slice(), hashes.as_slice())
}

fn expected_hashes(expects: &[L2ExpectVector]) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    for expect in expects {
        out.push(h32(expect.hash));
    }
    out
}

fn channel_blobs() -> Vec<([u8; 48], Vec<u8>)> {
    let mut out = Vec::new();
    for (commitment, blob) in vectors::CHANNEL_SIDECARS {
        let mut key = [0u8; 48];
        key.copy_from_slice(unhex(commitment).as_slice());
        let mut data = unbase85_parts(blob);
        data.resize(BYTES_PER_BLOB, 0);
        out.push((key, data));
    }
    out
}

fn channel_inbox(cfg: &ChainConfig, blobs: &[([u8; 48], Vec<u8>)]) -> Vec<InboxData> {
    let mut sidecars = Vec::new();
    for (commitment, blob) in blobs {
        sidecars.push(BlobSidecar { commitment: commitment, blob: blob.as_slice() });
    }
    let raw = unhex_list(vectors::CHANNEL_INBOX_TXS);
    let mut slices: Vec<&[u8]> = Vec::new();
    for tx in &raw {
        slices.push(tx.as_slice());
    }
    collect_inbox_data(slices.as_slice(), &cfg.batch_inbox_address, true, sidecars.as_slice())
}

#[test]
fn mainnet_channel_derives_the_blocks_the_base_node_holds() {
    let cfg = &BASE_MAINNET;
    let derived = derive_channel(cfg);
    assert_eq!(derived.len(), vectors::CHANNEL_L2_BLOCKS.len());
    let mut index = 0;
    while index < derived.len() {
        let expect = &vectors::CHANNEL_L2_BLOCKS[index];
        let (parent, step) = &derived[index];
        let label = format!("block {}", expect.number);
        assert_eq!(parent.number + 1, expect.number);
        check_header_fields(cfg, label.as_str(), &step.attributes, expect);
        assert_eq!(step.attributes.transactions.len(), expect.tx_count as usize, "{} tx count", label);
        let mut slices: Vec<&[u8]> = Vec::new();
        for tx in &step.attributes.transactions {
            slices.push(tx.as_slice());
        }
        assert_eq!(types::ordered_trie_root(slices.as_slice()), h32(expect.transactions_root), "{} transactions root", label);
        index += 1;
    }
}

#[test]
fn restarting_inside_the_mainnet_channel_skips_the_blocks_already_derived() {
    let cfg = &BASE_MAINNET;
    let full = derive_channel(cfg);
    let blobs = channel_blobs();
    let inbox_items = channel_inbox(cfg, blobs.as_slice());
    let hashes = expected_hashes(vectors::CHANNEL_L2_BLOCKS);
    let first_l1 = vectors::CHANNEL_L1_BLOCKS[0].number;
    for skip in [1usize, 2, 3, 4, 5, 6, 37, 169] {
        let mut chain = vec![full[0].0];
        let mut index = 1;
        while index <= skip {
            chain.push(full[index].0);
            index += 1;
        }
        let parent = full[skip].0;
        assert_eq!(parent.hash, hashes[skip - 1]);
        let start = Start { parent: parent, system_config: full[skip - 1].1.attributes.system_config, chain: chain };
        let l1_blocks = &vectors::CHANNEL_L1_BLOCKS[(parent.l1_origin_number - first_l1) as usize..];
        let inbox = inbox_at_last(l1_blocks.len(), inbox_items.as_slice());
        let derived = drive(cfg, start, l1_blocks, inbox.as_slice(), &hashes[skip..]);
        assert_eq!(derived.len(), full.len() - skip, "skip {}", skip);
        let mut position = 0;
        while position < derived.len() {
            assert_eq!(derived[position].0, full[skip + position].0, "skip {} parent {}", skip, position);
            assert_eq!(derived[position].1, full[skip + position].1, "skip {} block {}", skip, position);
            position += 1;
        }
    }
}

#[test]
fn mainnet_blob_data_is_whole_frames_that_reencode_to_the_same_bytes() {
    let blobs = channel_blobs();
    let mut total = 0;
    for (_, blob) in &blobs {
        let data = decode_blob(blob.as_slice()).unwrap();
        let frames = parse_frames(data.as_slice()).unwrap();
        let mut encoded = vec![data[0]];
        for frame in &frames {
            frame.encode_into(&mut encoded);
        }
        assert_eq!(encoded, data);
        total += frames.len();
        let mut cut = data.len() - 1;
        while cut > data.len() - 40 {
            assert!(parse_frames(&data[..cut]).is_err());
            cut -= 1;
        }
        let mut bad_version = blob.clone();
        bad_version[1] ^= 1;
        assert!(decode_blob(bad_version.as_slice()).is_err());
        let mut high_bits = blob.clone();
        high_bits[32] |= 0x80;
        assert!(decode_blob(high_bits.as_slice()).is_err());
        assert!(decode_blob(&blob[..BYTES_PER_BLOB - 1]).is_err());
    }
    assert_eq!(total, blobs.len());
}

#[test]
fn mainnet_blob_with_a_wrong_commitment_is_reported_missing() {
    let cfg = &BASE_MAINNET;
    let mut blobs = channel_blobs();
    blobs[0].0[5] ^= 1;
    let items = channel_inbox(cfg, blobs.as_slice());
    assert_eq!(items.len(), blobs.len());
    let mut missing = 0;
    for item in &items {
        if item.kind == InboxKind::MissingBlob {
            missing += 1;
        }
    }
    assert_eq!(missing, 1);
    let mut pipeline = Pipeline::new(cfg, ETHEREUM_MAINNET_BLOB_SCHEDULE);
    let parent = parent_ref(&vectors::CHANNEL_SAFE_HEAD);
    let system_config = parent_system_config(cfg, &vectors::CHANNEL_SAFE_HEAD);
    let blocks = vectors::CHANNEL_L1_BLOCKS;
    pipeline.reset(L1BlockInput { epoch: l1_epoch(cfg, &blocks[0]), inbox: Vec::new() }, system_config);
    let mut index = 1;
    let mut outcome = StepError::Eof;
    while index < blocks.len() {
        let inbox = if index == blocks.len() - 1 { items.clone() } else { Vec::new() };
        pipeline.advance_origin(L1BlockInput { epoch: l1_epoch(cfg, &blocks[index]), inbox: inbox }).unwrap();
        loop {
            match pipeline.next_attributes(&parent, &system_config, &[parent]) {
                Err(StepError::NotEnoughData) => {}
                Err(error) => {
                    outcome = error;
                    break;
                }
                Ok(_) => panic!("derived from a missing blob"),
            }
        }
        index += 1;
    }
    assert_eq!(outcome, StepError::Reset(crate::pipeline::ResetReason::BlobNotFound));
}

#[test]
fn user_deposits_match_the_deposit_transactions_on_base() {
    let cfg = &BASE_MAINNET;
    assert!(vectors::DEPOSIT_CASES.len() >= 4);
    let mut total = 0;
    for (block, expected) in vectors::DEPOSIT_CASES {
        let hash = h32(block.hash);
        let owned = owned_receipts(block);
        let logs = borrowed_logs(owned.as_slice());
        let receipts = borrowed_receipts(owned.as_slice(), logs.as_slice());
        let derived = derive_deposits(&hash, receipts.as_slice(), &cfg.deposit_contract_address).unwrap();
        assert_eq!(derived, unhex_list(expected), "L1 block {}", block.number);
        let epoch = l1_epoch(cfg, block);
        assert_eq!(epoch.deposits, Ok(unhex_list(expected)));
        total += derived.len();
    }
    assert!(total >= vectors::DEPOSIT_CASES.len());
}

#[test]
fn attributes_match_base_blocks_of_every_era() {
    let cfg = &BASE_MAINNET;
    let mut real = 0;
    for case in vectors::ERA_CASES {
        let parent = parent_ref(&case.parent);
        let system_config = parent_system_config(cfg, &case.parent);
        let epoch = L1Epoch { header: l1_header(&case.l1), deposits: Ok(unhex_list_ascii(&case.deposit_txs[case.deposits.0..case.deposits.1])), config_logs: Vec::new() };
        let attributes = prepare_payload_attributes(cfg, &ETHEREUM_MAINNET_BLOB_SCHEDULE, &parent, &system_config, &epoch).unwrap();
        check_header_fields(cfg, case.label, &attributes, &case.expect);
        let expected = unhex_list_ascii(case.deposit_txs);
        assert_eq!(attributes.transactions.len(), expected.len(), "{} deposit count", case.label);
        let mut index = 0;
        while index < expected.len() {
            assert_eq!(attributes.transactions[index], expected[index], "{} deposit {}", case.label, index);
            index += 1;
        }
        let item = rlp::decode_exact(&expected[0][1..]).unwrap();
        let mut fields = item.items().unwrap();
        let mut calldata: &[u8] = &[];
        let mut field = 0;
        while field < 8 {
            calldata = fields.next().unwrap().unwrap().as_bytes().unwrap();
            field += 1;
        }
        let block = l2_block_ref_from_l1_info(case.expect.number, &h32(case.expect.hash), &parent.hash, case.expect.timestamp, calldata).unwrap();
        assert_eq!(block.l1_origin_number, attributes.l1_origin_number, "{} origin number", case.label);
        assert_eq!(block.l1_origin_hash, attributes.l1_origin_hash, "{} origin hash", case.label);
        assert_eq!(block.sequence_number, attributes.sequence_number, "{} sequence number", case.label);
        assert_eq!(block.number, parent.number + 1, "{} number", case.label);
        if case.real_header {
            real += 1;
        }
    }
    assert!(real >= 20);
}

fn drive_span(cfg: &ChainConfig, sender: [u8; 20], order: &[usize]) -> Vec<(L2BlockRef, DerivedAttributes)> {
    let hashes = expected_hashes(vectors::SPAN_L2_BLOCKS);
    let count = vectors::SPAN_L1_BLOCKS.len();
    let mut inbox = inbox_at_last(count, &[]);
    if order.len() == 2 {
        inbox[count - 2].push(InboxData { sender: sender, kind: InboxKind::Calldata, data: unbase85(vectors::SPAN_INBOX[order[0]]) });
        inbox[count - 1].push(InboxData { sender: sender, kind: InboxKind::Calldata, data: unbase85(vectors::SPAN_INBOX[order[1]]) });
    }
    drive(cfg, start_at(cfg, &vectors::SPAN_PARENT), vectors::SPAN_L1_BLOCKS, inbox.as_slice(), hashes.as_slice())
}

#[test]
fn span_batch_of_real_base_blocks_derives_their_transactions() {
    let cfg = &BASE_MAINNET;
    let derived = drive_span(cfg, cfg.genesis_batcher_address, &[0, 1]);
    assert_eq!(derived.len(), vectors::SPAN_L2_BLOCKS.len());
    let mut kinds: Vec<u8> = Vec::new();
    let mut epochs = 0;
    let mut index = 0;
    while index < derived.len() {
        let expect = &vectors::SPAN_L2_BLOCKS[index];
        let (_, step) = &derived[index];
        let label = format!("block {}", expect.number);
        check_header_fields(cfg, label.as_str(), &step.attributes, expect);
        let hashes = vectors::SPAN_TX_HASHES[index];
        assert_eq!(step.attributes.transactions.len(), hashes.len(), "{} tx count", label);
        let mut position = 0;
        while position < hashes.len() {
            let raw = &step.attributes.transactions[position];
            assert_eq!(types::tx_hash(raw.as_slice()), h32(hashes[position]), "{} tx {}", label, position);
            let kind = if raw[0] >= 0xc0 { 255 } else { raw[0] };
            if kind != 0x7e && !kinds.contains(&kind) {
                kinds.push(kind);
            }
            position += 1;
        }
        if step.attributes.sequence_number == 0 {
            epochs += 1;
        }
        assert_eq!(step.is_last_in_span, index + 1 == derived.len());
        index += 1;
    }
    kinds.sort();
    assert_eq!(kinds.as_slice(), vectors::SPAN_TX_KINDS);
    assert!(epochs >= 1);
}

#[test]
fn holocene_drops_frames_that_arrive_out_of_order() {
    let cfg = &BASE_MAINNET;
    assert_eq!(drive_span(cfg, cfg.genesis_batcher_address, &[1, 0]).len(), 0);
}

#[test]
fn data_from_another_sender_is_ignored() {
    let cfg = &BASE_MAINNET;
    let mut sender = cfg.genesis_batcher_address;
    sender[19] ^= 1;
    assert_eq!(drive_span(cfg, sender, &[0, 1]).len(), 0);
}

#[test]
fn span_batches_are_dropped_once_denim_is_active() {
    let cfg = ChainConfig { denim_timestamp: Some(vectors::SPAN_PARENT.timestamp - 1_000_000), ..BASE_MAINNET };
    let data = span_channel();
    let (raw, _) = decompress_channel(data.as_slice(), 100_000_000, true).unwrap();
    let item = rlp::decode_exact(raw.as_slice()).unwrap();
    let mainnet = decode_batch(item.as_bytes().unwrap(), &BASE_MAINNET).unwrap();
    let span = match mainnet {
        Batch::Span(span) => span,
        Batch::Single(_) => panic!("single batch"),
    };
    assert_eq!(span.batches.len(), vectors::SPAN_L2_BLOCKS.len());
    let parent = parent_ref(&vectors::SPAN_PARENT);
    let mut origins = Vec::new();
    for block in vectors::SPAN_L1_BLOCKS {
        origins.push(l1_epoch(&cfg, block).block_ref());
    }
    let inclusion = origins[origins.len() - 1];
    let (before, _) = crate::validity::check_span_batch_prefix(&BASE_MAINNET, &span, origins.as_slice(), &parent, &inclusion, &[parent]);
    assert_eq!(before, crate::validity::BatchValidity::Accept);
    let mut shifted = parent;
    shifted.timestamp = span.batches[0].timestamp - 1;
    let (after, _) = crate::validity::check_span_batch_prefix(&cfg, &span, origins.as_slice(), &shifted, &inclusion, &[shifted]);
    assert_eq!(after, crate::validity::BatchValidity::Drop(crate::validity::BatchDropReason::SpanBatchPostDenim));
}

fn span_channel() -> Vec<u8> {
    let mut frames: Vec<Frame> = Vec::new();
    for item in vectors::SPAN_INBOX {
        let data = unbase85(item);
        for frame in parse_frames(data.as_slice()).unwrap() {
            frames.push(frame);
        }
    }
    let mut out = Vec::new();
    let mut index = 0;
    while index < frames.len() {
        assert_eq!(frames[index].number as usize, index);
        assert_eq!(frames[index].is_last, index + 1 == frames.len());
        out.extend_from_slice(frames[index].data.as_slice());
        index += 1;
    }
    out
}

#[test]
fn sequencing_window_expiry_generates_empty_batches() {
    let cfg = ChainConfig { seq_window_size: 2, ..BASE_MAINNET };
    let derived = drive_span(&cfg, cfg.genesis_batcher_address, &[]);
    assert!(derived.len() >= 1);
    let first_epoch = vectors::SPAN_L1_BLOCKS[0].number;
    for (parent, step) in &derived {
        assert_eq!(step.batch_transaction_count, 0);
        assert_eq!(step.attributes.transactions.len(), 1);
        assert_eq!(step.attributes.timestamp, parent.timestamp + cfg.block_time);
        let origin = &vectors::SPAN_L1_BLOCKS[(step.attributes.l1_origin_number - first_epoch) as usize];
        assert!(origin.timestamp <= step.attributes.timestamp);
        assert!(step.attributes.l1_origin_number == parent.l1_origin_number || step.attributes.l1_origin_number == parent.l1_origin_number + 1);
    }
    let (_, last) = &derived[derived.len() - 1];
    assert!(last.attributes.l1_origin_number > first_epoch);
}

#[test]
fn reference_span_batch_fixture_decodes_to_the_model_transactions() {
    let raw = unbase85(vectors::SPAN_FIXTURE_RAW);
    let batch = decode_span_batch(raw.as_slice(), 2, 0, vectors::SPAN_FIXTURE_CHAIN_ID).unwrap();
    assert_eq!(batch.parent_check, h20(vectors::SPAN_FIXTURE_PARENT_CHECK));
    assert_eq!(batch.l1_origin_check, h20(vectors::SPAN_FIXTURE_L1_ORIGIN_CHECK));
    assert_eq!(batch.batches.len(), vectors::SPAN_FIXTURE_TX_COUNTS.len());
    let count = batch.batches.len();
    let mut epoch = vectors::SPAN_FIXTURE_L1_ORIGIN_NUM;
    let mut total = 0;
    let mut index = count;
    while index > 0 {
        index -= 1;
        let element = &batch.batches[index];
        assert_eq!(element.epoch_num, epoch);
        assert_eq!(element.timestamp, vectors::SPAN_FIXTURE_REL_TIMESTAMP + 2 * index as u64);
        assert_eq!(element.transactions.len(), vectors::SPAN_FIXTURE_TX_COUNTS[index] as usize);
        for tx in &element.transactions {
            total += tx.len();
            assert!(types::decode(tx.as_slice()).is_ok());
        }
        if vectors::SPAN_FIXTURE_ORIGIN_BITS[index] {
            epoch -= 1;
        }
    }
    assert_eq!(total, vectors::SPAN_FIXTURE_TOTAL_TX_BYTES);
    let mut first: Option<&Vec<u8>> = None;
    let mut last: Option<&Vec<u8>> = None;
    for element in &batch.batches {
        for tx in &element.transactions {
            if first.is_none() {
                first = Some(tx);
            }
            last = Some(tx);
        }
    }
    assert_eq!(first.unwrap().as_slice(), unhex(vectors::SPAN_FIXTURE_FIRST_TX).as_slice());
    assert_eq!(last.unwrap().as_slice(), unhex(vectors::SPAN_FIXTURE_LAST_TX).as_slice());
    let mut cut = 0;
    while cut < raw.len() {
        assert!(decode_span_batch(&raw[..cut], 2, 0, vectors::SPAN_FIXTURE_CHAIN_ID).is_err(), "prefix {}", cut);
        cut += 97;
    }
}

fn optional_u32(value: u64) -> Option<u32> {
    if value == vectors::NONE { None } else { Some(value as u32) }
}

fn optional_u64(value: u64) -> Option<u64> {
    if value == vectors::NONE { None } else { Some(value) }
}

#[test]
fn config_update_logs_get_the_verdict_of_the_reference() {
    assert_eq!(config_update_topic(), h32(vectors::CONFIG_UPDATE_TOPIC));
    let before = SystemConfig {
        batcher_address: [0u8; 20],
        overhead: [0u8; 32],
        scalar: [0u8; 32],
        gas_limit: 0,
        eip1559_denominator: None,
        eip1559_elasticity: None,
        operator_fee_scalar: None,
        operator_fee_constant: None,
        min_base_fee: None,
        da_footprint_gas_scalar: None,
    };
    let mut accepted = 0;
    let mut index = 0;
    for (ecotone, topic_count, version, kind, kind_high, data, ok, batcher, overhead, scalar, numbers) in vectors::CONFIG_LOG_CASES {
        let mut topics = vec![config_update_topic()];
        if *topic_count >= 2 {
            topics.push(numbered_hash(*version));
        }
        if *topic_count >= 3 {
            let mut word = numbered_hash(*kind);
            if *kind_high {
                word[23] = 1;
            }
            topics.push(word);
        }
        if *topic_count >= 4 {
            topics.push(numbered_hash(9));
        }
        let data = unhex(data);
        let mut after = before;
        let result = after.apply_update_log(topics.as_slice(), data.as_slice(), *ecotone);
        assert_eq!(result.is_ok(), *ok, "case {}", index);
        if *ok {
            let expected = SystemConfig {
                batcher_address: h20(batcher),
                overhead: h32(overhead),
                scalar: h32(scalar),
                gas_limit: numbers[0],
                eip1559_denominator: optional_u32(numbers[1]),
                eip1559_elasticity: optional_u32(numbers[2]),
                operator_fee_scalar: optional_u32(numbers[3]),
                operator_fee_constant: optional_u64(numbers[4]),
                min_base_fee: optional_u64(numbers[5]),
                da_footprint_gas_scalar: match optional_u64(numbers[6]) {
                    Some(value) => Some(value as u16),
                    None => None,
                },
            };
            assert_eq!(after, expected, "case {}", index);
            accepted += 1;
        } else {
            assert_eq!(after, before, "case {}", index);
        }
        index += 1;
    }
    assert!(accepted >= 20 && accepted < index);
}

fn numbered_hash(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(value.to_be_bytes().as_slice());
    out
}

fn numbered_l1(numbers: &[u64], at: usize) -> L1BlockRef {
    L1BlockRef { number: numbers[at], hash: numbered_hash(numbers[at + 1]), parent_hash: numbered_hash(numbers[at + 2]), timestamp: numbers[at + 3] }
}

#[test]
fn single_batches_get_the_verdict_of_the_reference() {
    let mut index = 0;
    for (base, edits, txs, verdict) in vectors::BATCH_CHECK_CASES {
        let mut numbers = vectors::BATCH_CHECK_BASES[*base as usize];
        for (position, value) in *edits {
            numbers[*position as usize] = *value;
        }
        let cfg = ChainConfig { seq_window_size: numbers[0], ..BASE_MAINNET };
        let mut l1_blocks = Vec::new();
        let mut slot = 0;
        while slot < numbers[1] as usize {
            l1_blocks.push(numbered_l1(numbers.as_slice(), 2 + slot * 4));
            slot += 1;
        }
        let safe_head = L2BlockRef {
            number: numbers[18],
            hash: numbered_hash(numbers[19]),
            parent_hash: numbered_hash(numbers[20]),
            timestamp: numbers[21],
            l1_origin_number: numbers[22],
            l1_origin_hash: numbered_hash(numbers[23]),
            sequence_number: numbers[24],
        };
        let inclusion = numbered_l1(numbers.as_slice(), 25);
        let batch = SingleBatch {
            parent_hash: numbered_hash(numbers[29]),
            epoch_num: numbers[30],
            epoch_hash: numbered_hash(numbers[31]),
            timestamp: numbers[32],
            transactions: unhex_list(txs),
        };
        let validity = check_single_batch(&cfg, &batch, l1_blocks.as_slice(), &safe_head, &inclusion);
        assert_eq!(format!("{:?}", validity), *verdict, "case {}", index);
        index += 1;
    }
    assert!(index >= 500);
}

fn apply_edits(base: &[u8], edits: &[(u32, u8)], length: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(base);
    for (position, value) in edits {
        data[*position as usize] = *value;
    }
    data.truncate(length as usize);
    data
}

#[test]
fn mutated_frames_parse_like_the_reference() {
    let mut base = unbase85(vectors::SPAN_INBOX[0]);
    base.extend_from_slice(&unbase85(vectors::SPAN_INBOX[1])[1..]);
    let mut accepted = 0;
    let mut index = 0;
    for (edits, length, zeros, tail, ok, count, total) in vectors::FRAME_CASES {
        let mut data = apply_edits(base.as_slice(), edits, *length);
        data.resize(data.len() + *zeros as usize, 0);
        data.extend_from_slice(unhex(tail).as_slice());
        let parsed = parse_frames(data.as_slice());
        assert_eq!(parsed.is_ok(), *ok, "case {}", index);
        if *ok {
            let frames = parsed.unwrap();
            let mut bytes = 0;
            for frame in &frames {
                bytes += frame.data.len();
            }
            assert_eq!(frames.len(), *count as usize, "case {}", index);
            assert_eq!(bytes, *total as usize, "case {}", index);
            accepted += 1;
        }
        index += 1;
    }
    assert!(accepted >= 20 && accepted < index);
}

fn batch_summary(decoded: &Result<Batch, crate::batch::BatchError>) -> (u8, [u64; 4]) {
    match decoded {
        Err(_) => (0, [0, 0, 0, 0]),
        Ok(Batch::Single(batch)) => {
            let mut bytes = 0u64;
            for tx in &batch.transactions {
                bytes += tx.len() as u64;
            }
            (1, [batch.epoch_num, batch.timestamp, batch.transactions.len() as u64, bytes])
        }
        Ok(Batch::Span(batch)) => {
            let mut txs = 0u64;
            let mut bytes = 0u64;
            let mut sum = 0u64;
            for element in &batch.batches {
                txs += element.transactions.len() as u64;
                for tx in &element.transactions {
                    bytes += tx.len() as u64;
                }
                sum = sum.wrapping_add(element.epoch_num).wrapping_add(element.timestamp);
            }
            (2, [batch.batches.len() as u64, txs, bytes, sum])
        }
    }
}

#[test]
fn mutated_span_batches_decode_like_the_reference() {
    let mut base = vec![crate::batch::SPAN_BATCH_TYPE];
    base.extend_from_slice(unbase85(vectors::SPAN_FIXTURE_RAW).as_slice());
    let mut accepted = 0;
    let mut index = 0;
    for (edits, length, kind, numbers) in vectors::SPAN_MUTATION_CASES {
        let data = apply_edits(base.as_slice(), edits, *length);
        let summary = batch_summary(&decode_batch(data.as_slice(), &BASE_MAINNET));
        assert_eq!(summary, (*kind, *numbers), "case {}", index);
        if *kind != 0 {
            accepted += 1;
        }
        index += 1;
    }
    assert!(accepted >= 20 && accepted < index);
}

#[test]
fn single_batch_encodings_decode_like_the_reference() {
    let mut accepted = 0;
    let mut index = 0;
    for (data, kind, numbers) in vectors::BATCH_DECODE_CASES {
        let data = unhex(data);
        let decoded = decode_batch(data.as_slice(), &BASE_MAINNET);
        assert_eq!(batch_summary(&decoded), (*kind, *numbers), "case {}", index);
        if let Ok(Batch::Single(batch)) = &decoded {
            let mut encoded = Vec::new();
            crate::batch::encode_single_batch(batch, &mut encoded);
            assert_eq!(batch_summary(&decode_batch(encoded.as_slice(), &BASE_MAINNET)), (*kind, *numbers), "case {}", index);
            accepted += 1;
        }
        index += 1;
    }
    assert!(accepted >= 3 && accepted < index);
}

#[test]
fn mutated_deposit_logs_decode_like_the_reference() {
    let block_hash = h32(vectors::DEPOSIT_LOG_BLOCK_HASH);
    let event = crate::deposits::deposit_event_topic();
    let mut accepted = 0;
    let mut index = 0;
    for (topics, data, ok, tx) in vectors::DEPOSIT_LOG_CASES {
        let list = if topics.is_empty() { vectors::DEPOSIT_LOG_TOPICS } else { *topics };
        let mut words = Vec::new();
        for topic in list {
            words.push(h32(topic));
        }
        let decoded = crate::deposits::decode_deposit_log(&block_hash, vectors::DEPOSIT_LOG_INDEX, words.as_slice(), unhex(data).as_slice(), &event);
        assert_eq!(decoded.is_ok(), *ok, "case {}", index);
        if *ok {
            assert_eq!(decoded.unwrap(), unhex(tx), "case {}", index);
            accepted += 1;
        }
        index += 1;
    }
    assert!(accepted >= 5 && accepted < index);
}

#[test]
fn a_block_after_denim_says_its_milliseconds_in_its_second_transaction() {
    let number = 71_988_786u64;
    let time = unhex("7ef877a0f1f36d17c0dacab838fff1a52ec7045a7626c97330243befd76899810902e6c294deaddeaddeaddeaddeaddeaddeaddeaddead00019442000000000000000000000000000000000000308080830f424080a486bdf3940000000000000000000000000000000000000000000000000000000000000320");
    let first: &[u8] = &[0x7e];
    let chain = &chainspec::BASE_MAINNET;
    assert!(crate::base_time_holds(chain, number, &[first, &time]));
    assert!(!crate::base_time_holds(chain, number + 1, &[first, &time]));
    assert!(!crate::base_time_holds(chain, number + 5, &[first, &time]));
    assert!(!crate::base_time_holds(chain, number, &[&time, first]));
    assert!(!crate::base_time_holds(chain, number, &[first]));
    let mut late = time.clone();
    *late.last_mut().unwrap() ^= 0x20;
    assert!(!crate::base_time_holds(chain, number, &[first, &late]));
    let start = chain.denim_schedule().unwrap().activation_block_number();
    assert!(!crate::base_time_holds(chain, start, &[first]));
    assert!(crate::base_time_holds(chain, start - 1, &[first]));
    assert!(crate::base_time_holds(chain, chain.genesis_l2_number, &[]));
}

#[test]
fn uvarint_tenth_byte_wraps_mod_u64_and_refuses_eleventh() {
    let tenth_7f = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f];
    assert_eq!(crate::varint::read_uvarint(&tenth_7f, 0), Some((1u64 << 63, 10)));
    let tenth_02 = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    assert_eq!(crate::varint::read_uvarint(&tenth_02, 0), Some((0, 10)));
    let tenth_ff_7f = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
    assert_eq!(crate::varint::read_uvarint(&tenth_ff_7f, 0), Some((u64::MAX, 10)));
    let eleventh = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    assert_eq!(crate::varint::read_uvarint(&eleventh, 0), None);
    assert_eq!(crate::varint::read_uvarint(&[0x80, 0x80], 0), None);
    assert_eq!(crate::varint::read_uvarint(&[0x80, 0x00], 0), None);
    for value in [0u64, 1, 127, 128, 16383, 16384, u32::MAX as u64, u64::MAX] {
        let mut encoded = Vec::new();
        crate::varint::write_uvarint(&mut encoded, value);
        assert_eq!(crate::varint::read_uvarint(encoded.as_slice(), 0), Some((value, encoded.len())));
    }
}

#[test]
fn decode_frame_rejects_offset_past_end_and_prune_rechecks_prior_channel() {
    assert_eq!(crate::frame::decode_frame(&[], 1), Err(crate::frame::FrameError::DataTooShort));
    assert_eq!(crate::frame::decode_frame(&[0; 23], 24), Err(crate::frame::FrameError::DataTooShort));
    let mut queue = vec![
        Frame { id: [2u8; 16], number: 0, data: vec![1], is_last: true },
        Frame { id: [1u8; 16], number: 0, data: vec![2], is_last: false },
        Frame { id: [2u8; 16], number: 0, data: vec![3], is_last: true },
    ];
    crate::frame::prune_frame_queue(&mut queue);
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].id, [2u8; 16]);
    assert_eq!(queue[0].data, vec![1]);
}

#[test]
fn fake_exponential_handles_large_denominator_without_panicking() {
    assert_eq!(crate::l1info::fake_exponential(1, 1, 1u128 << 127), 1);
    assert_eq!(crate::l1info::fake_exponential(1, 0, 1u128 << 127), 1);
    assert_eq!(crate::l1info::fake_exponential(1, 1, 0), 0);
}

#[test]
fn numbers_at_the_end_of_their_range_are_refused_and_never_summed() {
    let cfg = &BASE_MAINNET;
    let start = start_at(cfg, &vectors::SPAN_PARENT);
    let mut last = l1_epoch(cfg, &vectors::SPAN_L1_BLOCKS[0]);
    last.header.number = u64::MAX;
    let mut after = l1_epoch(cfg, &vectors::SPAN_L1_BLOCKS[1]);
    after.header.parent_hash = last.header.hash;
    after.header.number = 0;
    let mut pipeline = Pipeline::new(cfg, ETHEREUM_MAINNET_BLOB_SCHEDULE);
    pipeline.reset(L1BlockInput { epoch: last, inbox: Vec::new() }, start.system_config);
    assert_eq!(pipeline.advance_origin(L1BlockInput { epoch: after, inbox: Vec::new() }), Err(StepError::Reset(ResetReason::ReorgDetected)));
    let mut field = 0;
    while field < 4 {
        let mut parent = start.parent;
        match field {
            0 => parent.number = u64::MAX,
            1 => parent.timestamp = u64::MAX,
            2 => parent.l1_origin_number = u64::MAX,
            _ => parent.sequence_number = u64::MAX,
        }
        assert_eq!(pipeline.next_attributes(&parent, &start.system_config, &[parent]), Err(StepError::Critical(CriticalReason::OutOfRange)));
        assert_eq!(pipeline.next_batch(&parent, &[parent]), Err(StepError::Critical(CriticalReason::OutOfRange)));
        field += 1;
    }
    let empty = Batch::Span(SpanBatch { parent_check: [0; 20], l1_origin_check: [0; 20], batches: Vec::new() });
    assert_eq!(empty.timestamp(), 0);
}
