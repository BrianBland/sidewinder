use chainspec::ChainConfig;
use chainspec::BASE_MAINNET;

use crate::attributes::prepare_payload_attributes;
use crate::attributes::L1Epoch;
use crate::attributes::PayloadAttributes;
use crate::batch::decode_batch;
use crate::batch::BatchError;
use crate::batch::SingleBatch;
use crate::blob::decode_blob;
use crate::blob::BYTES_PER_BLOB;
use crate::config::l2_block_timestamp;
use crate::deposits::derive_deposits;
use crate::frame::parse_frames;
use crate::frame::Frame;
use crate::l1info::L1Header;
use crate::observed::Observed;
use crate::pipeline::CriticalReason;
use crate::pipeline::DerivedAttributes;
use crate::pipeline::L1BlockInput;
use crate::pipeline::Pipeline;
use crate::pipeline::StepError;
use crate::source::collect_inbox_data;
use crate::source::BlobSidecar;
use crate::source::InboxData;
use crate::sysconfig::config_update_topic;
use crate::sysconfig::da_footprint;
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
        excess_blob_gas: vector.excess_blob_gas,
        mix_hash: h32(vector.mix_hash),
        parent_beacon_block_root: h32(vector.parent_beacon_block_root),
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

fn parent_system_config(vector: &L2ParentVector) -> SystemConfig {
    SystemConfig::from_l2_block(unhex(vector.l1_info).as_slice(), vector.gas_limit, unhex(vector.extra_data).as_slice()).unwrap()
}

fn check_header_fields(cfg: &ChainConfig, label: &str, attributes: &PayloadAttributes, expect: &L2ExpectVector) {
    let config = &attributes.system_config;
    assert_eq!(attributes.timestamp, expect.timestamp, "{} timestamp", label);
    assert_eq!(config.gas_limit, expect.gas_limit, "{} gas limit", label);
    assert_eq!(attributes.prev_randao, h32(expect.mix_hash), "{} prev randao", label);
    assert_eq!(attributes.parent_beacon_block_root, h32(expect.parent_beacon_block_root), "{} beacon root", label);
    let extra = chainspec::encode_jovian_extra_data(config.eip1559_denominator, config.eip1559_elasticity, cfg.base_fee_params(expect.timestamp), config.min_base_fee);
    assert_eq!(extra.unwrap().as_slice(), unhex(expect.extra_data), "{} extra data", label);
}

fn held(block: L2BlockRef, config: SystemConfig) -> Observed {
    Observed {
        block: block,
        config: config,
        prev_randao: [0; 32],
        fee_recipient: [0; 20],
        parent_beacon_block_root: [0; 32],
        transactions_root: [0; 32],
        extra_data: Vec::new(),
    }
}

fn channel_start() -> Vec<Observed> {
    vec![held(parent_ref(&vectors::CHANNEL_SAFE_HEAD), parent_system_config(&vectors::CHANNEL_SAFE_HEAD))]
}

fn l1_input(cfg: &ChainConfig, vector: &L1BlockVector, inbox: &[InboxData]) -> L1BlockInput {
    L1BlockInput { epoch: l1_epoch(cfg, vector), inbox: inbox.to_vec() }
}

fn drive(cfg: &ChainConfig, mut chain: Vec<Observed>, l1_blocks: &[L1BlockVector], last_inbox: &[InboxData], hashes: &[[u8; 32]]) -> Vec<(L2BlockRef, DerivedAttributes)> {
    assert_eq!(chain[chain.len() - 1].block.l1_origin_hash, h32(l1_blocks[0].hash));
    let mut pipeline = Pipeline::new(cfg, l1_input(cfg, &l1_blocks[0], &[]), chain[chain.len() - 1].config);
    let mut next_l1 = 1;
    let mut derived: Vec<(L2BlockRef, DerivedAttributes)> = Vec::new();
    let mut steps = 0;
    loop {
        steps += 1;
        assert!(steps < 100_000);
        let parent = chain[chain.len() - 1].block;
        match pipeline.next_attributes(&parent, &chain[chain.len() - 1].config, chain.as_slice()) {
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
                chain.push(held(block, step.attributes.system_config));
                derived.push((parent, step));
            }
            Err(StepError::NotEnoughData) => {}
            Err(StepError::Eof) => {
                if next_l1 == l1_blocks.len() {
                    break;
                }
                let inbox = if next_l1 + 1 == l1_blocks.len() { last_inbox } else { &[] };
                assert!(pipeline.advance_origin(l1_input(cfg, &l1_blocks[next_l1], inbox)));
                next_l1 += 1;
            }
            Err(error) => panic!("pipeline error {:?} after {} blocks", error, derived.len()),
        }
    }
    derived
}

fn whole_inbox(cfg: &ChainConfig) -> Vec<InboxData> {
    let blobs = channel_blobs();
    let items = channel_inbox(cfg, blobs.as_slice()).unwrap();
    assert_eq!(items.len(), blobs.len());
    for item in &items {
        assert_eq!(item.sender, cfg.genesis_batcher_address);
    }
    items
}

fn derive_channel(cfg: &ChainConfig, inbox: &[InboxData]) -> Vec<(L2BlockRef, DerivedAttributes)> {
    let hashes = expected_hashes(vectors::CHANNEL_L2_BLOCKS);
    drive(cfg, channel_start(), vectors::CHANNEL_L1_BLOCKS, inbox, hashes.as_slice())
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

fn channel_inbox(cfg: &ChainConfig, blobs: &[([u8; 48], Vec<u8>)]) -> Option<Vec<InboxData>> {
    let mut sidecars = Vec::new();
    for (commitment, blob) in blobs {
        sidecars.push(BlobSidecar { commitment: commitment, blob: blob.as_slice() });
    }
    let raw = unhex_list(vectors::CHANNEL_INBOX_TXS);
    let mut slices: Vec<&[u8]> = Vec::new();
    for tx in &raw {
        slices.push(tx.as_slice());
    }
    collect_inbox_data(slices.as_slice(), &cfg.batch_inbox_address, sidecars.as_slice())
}

#[test]
fn mainnet_channel_derives_the_blocks_the_base_node_holds() {
    let cfg = &BASE_MAINNET;
    let derived = derive_channel(cfg, whole_inbox(cfg).as_slice());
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
    let inbox = whole_inbox(cfg);
    let full = derive_channel(cfg, inbox.as_slice());
    let hashes = expected_hashes(vectors::CHANNEL_L2_BLOCKS);
    let first_l1 = vectors::CHANNEL_L1_BLOCKS[0].number;
    for skip in [1usize, 2, 3, 4, 5, 6, 37, 169] {
        let mut chain = channel_start();
        let mut index = 1;
        while index <= skip {
            chain.push(held(full[index].0, full[index - 1].1.attributes.system_config));
            index += 1;
        }
        let parent = full[skip].0;
        assert_eq!(parent.hash, hashes[skip - 1]);
        let l1_blocks = &vectors::CHANNEL_L1_BLOCKS[(parent.l1_origin_number - first_l1) as usize..];
        let derived = drive(cfg, chain, l1_blocks, inbox.as_slice(), &hashes[skip..]);
        assert_eq!(derived.as_slice(), &full[skip..], "skip {}", skip);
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
    let mut blobs = channel_blobs();
    blobs[0].0[5] ^= 1;
    assert!(channel_inbox(&BASE_MAINNET, blobs.as_slice()).is_none());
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
fn attributes_match_base_blocks() {
    let cfg = &BASE_MAINNET;
    for case in vectors::ATTRIBUTES_CASES {
        let parent = parent_ref(&case.parent);
        let system_config = parent_system_config(&case.parent);
        let epoch = L1Epoch { header: l1_header(&case.l1), deposits: Ok(unhex_list_ascii(&case.deposit_txs[case.deposits.0..case.deposits.1])), config_logs: Vec::new() };
        let attributes = prepare_payload_attributes(cfg, &parent, &system_config, &epoch).unwrap();
        check_header_fields(cfg, case.label, &attributes, &case.expect);
        assert_eq!(attributes.transactions, unhex_list_ascii(case.deposit_txs), "{} deposits", case.label);
        let first = types::decode(attributes.transactions[0].as_slice()).unwrap();
        let block = l2_block_ref_from_l1_info(case.expect.number, &h32(case.expect.hash), &parent.hash, case.expect.timestamp, first.input()).unwrap();
        assert_eq!(block.l1_origin_number, attributes.l1_origin_number, "{} origin number", case.label);
        assert_eq!(block.l1_origin_hash, attributes.l1_origin_hash, "{} origin hash", case.label);
        assert_eq!(block.sequence_number, attributes.sequence_number, "{} sequence number", case.label);
        assert_eq!(block.number, parent.number + 1, "{} number", case.label);
    }
}

#[test]
fn frames_that_arrive_out_of_order_are_dropped() {
    let cfg = &BASE_MAINNET;
    let mut inbox = whole_inbox(cfg);
    assert!(inbox.len() > 1);
    inbox.reverse();
    assert_eq!(derive_channel(cfg, inbox.as_slice()).len(), 0);
}

#[test]
fn data_from_another_sender_is_ignored() {
    let cfg = &BASE_MAINNET;
    let mut inbox = whole_inbox(cfg);
    for item in &mut inbox {
        item.sender[19] ^= 1;
    }
    assert_eq!(derive_channel(cfg, inbox.as_slice()).len(), 0);
}

#[test]
fn sequencing_window_expiry_generates_empty_batches() {
    let cfg = ChainConfig { seq_window_size: 2, ..BASE_MAINNET };
    let derived = derive_channel(&cfg, &[]);
    let first_epoch = vectors::CHANNEL_L1_BLOCKS[0].number;
    for (parent, step) in &derived {
        let attributes = &step.attributes;
        assert_eq!(step.batch_transaction_count, 0);
        assert_eq!(attributes.timestamp, l2_block_timestamp(&cfg, parent.number + 1));
        let origin = &vectors::CHANNEL_L1_BLOCKS[(attributes.l1_origin_number - first_epoch) as usize];
        assert!(origin.timestamp <= attributes.timestamp);
        assert!(attributes.l1_origin_number == parent.l1_origin_number || attributes.l1_origin_number == parent.l1_origin_number + 1);
    }
    let (_, last) = &derived[derived.len() - 1];
    assert!(last.attributes.l1_origin_number > first_epoch);
}

#[test]
fn config_update_logs_get_the_verdict_of_the_reference() {
    assert_eq!(config_update_topic(), h32(vectors::CONFIG_UPDATE_TOPIC));
    let before = SystemConfig {
        batcher_address: [0u8; 20],
        scalar: [0u8; 32],
        gas_limit: 0,
        eip1559_denominator: 0,
        eip1559_elasticity: 0,
        operator_fee_scalar: 0,
        operator_fee_constant: 0,
        min_base_fee: 0,
        da_footprint_gas_scalar: 0,
    };
    let known = |value: u64| if value == vectors::NONE { 0 } else { value };
    let mut accepted = 0;
    let mut index = 0;
    for (topic_count, version, kind, kind_high, data, ok, batcher, scalar, numbers) in vectors::CONFIG_LOG_CASES {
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
        let mut after = before;
        let result = after.apply_update_log(topics.as_slice(), unhex(data).as_slice());
        assert_eq!(result.is_ok(), *ok, "case {}", index);
        let mut expected = before;
        if *ok {
            expected = SystemConfig {
                batcher_address: h20(batcher),
                scalar: h32(scalar),
                gas_limit: numbers[0],
                eip1559_denominator: known(numbers[1]) as u32,
                eip1559_elasticity: known(numbers[2]) as u32,
                operator_fee_scalar: known(numbers[3]) as u32,
                operator_fee_constant: known(numbers[4]),
                min_base_fee: known(numbers[5]),
                da_footprint_gas_scalar: if numbers[6] == vectors::NONE { 0 } else { da_footprint(numbers[6] as u16) },
            };
            accepted += 1;
        }
        assert_eq!(after, expected, "case {}", index);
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
        let inclusion = numbers[25];
        let batch = SingleBatch {
            parent_hash: numbered_hash(numbers[29]),
            epoch_num: numbers[30],
            epoch_hash: numbered_hash(numbers[31]),
            timestamp: numbers[32],
            transactions: unhex_list(txs),
        };
        let validity = check_single_batch(&cfg, &batch, l1_blocks.as_slice(), &safe_head, inclusion);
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

fn frame_base() -> Vec<u8> {
    let mut id = [0u8; 16];
    let mut index = 0;
    while index < 16 {
        id[index] = index as u8;
        index += 1;
    }
    let data: Vec<u8> = (0..8279u32).map(|at| (at * 31 % 251) as u8).collect();
    let mut base = vec![0u8];
    Frame { id: id, number: 0, data: data[..6000].to_vec(), is_last: false }.encode_into(&mut base);
    Frame { id: id, number: 1, data: data[6000..].to_vec(), is_last: true }.encode_into(&mut base);
    base
}

#[test]
fn mutated_frames_parse_like_the_reference() {
    let base = frame_base();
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

fn batch_summary(decoded: &Result<SingleBatch, BatchError>) -> (u8, [u64; 4]) {
    match decoded {
        Err(_) => (0, [0, 0, 0, 0]),
        Ok(batch) => {
            let bytes: usize = batch.transactions.iter().map(|tx| tx.len()).sum();
            (1, [batch.epoch_num, batch.timestamp, batch.transactions.len() as u64, bytes as u64])
        }
    }
}

#[test]
fn single_batch_encodings_decode_like_the_reference() {
    let mut accepted = 0;
    let mut index = 0;
    for (data, kind, numbers) in vectors::BATCH_DECODE_CASES {
        let data = unhex(data);
        let decoded = decode_batch(data.as_slice());
        assert_eq!(batch_summary(&decoded), (*kind, *numbers), "case {}", index);
        if let Ok(batch) = &decoded {
            let mut encoded = Vec::new();
            crate::batch::encode_single_batch(batch, &mut encoded);
            assert_eq!(batch_summary(&decode_batch(encoded.as_slice())), (*kind, *numbers), "case {}", index);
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
    let schedule = chain.denim_schedule().unwrap();
    let start = schedule.genesis_block_number + schedule.activation_block_offset();
    assert!(!crate::base_time_holds(chain, start, &[first]));
    assert!(crate::base_time_holds(chain, start - 1, &[first]));
    assert!(crate::base_time_holds(chain, chain.genesis_l2_number, &[]));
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
    let start = &channel_start()[0];
    let mut last = l1_input(cfg, &vectors::CHANNEL_L1_BLOCKS[0], &[]);
    last.epoch.header.number = u64::MAX;
    let mut after = l1_input(cfg, &vectors::CHANNEL_L1_BLOCKS[1], &[]);
    after.epoch.header.parent_hash = last.epoch.header.hash;
    after.epoch.header.number = 0;
    let mut pipeline = Pipeline::new(cfg, last, start.config);
    assert!(!pipeline.advance_origin(after));
    let end = u64::MAX;
    for parent in [
        L2BlockRef { number: end, ..start.block },
        L2BlockRef { timestamp: end, ..start.block },
        L2BlockRef { l1_origin_number: end, ..start.block },
        L2BlockRef { sequence_number: end, ..start.block },
    ] {
        assert_eq!(pipeline.next_attributes(&parent, &start.config, &[held(parent, start.config)]), Err(StepError::Critical(CriticalReason::OutOfRange)));
    }
}
