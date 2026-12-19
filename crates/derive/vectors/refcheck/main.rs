use std::io::BufRead;

use alloy_eips::BlockNumHash;
use alloy_primitives::Address;
use alloy_primitives::B256;
use alloy_primitives::Bytes;
use alloy_primitives::Log;
use alloy_primitives::LogData;
use base_common_chains::ChainConfig;
use base_common_genesis::SystemConfig;
use base_common_genesis::SystemConfigLog;
use base_common_genesis::SystemConfigUpdate;
use base_protocol::Batch;
use base_protocol::BlockInfo;
use base_protocol::Deposits;
use base_protocol::Frame;
use base_protocol::L2BlockInfo;
use base_protocol::SingleBatch;

fn hash(token: &str) -> B256 {
    token.parse().unwrap()
}

fn number(token: &str) -> u64 {
    token.parse().unwrap()
}

fn block<'a>(tokens: &mut impl Iterator<Item = &'a str>) -> BlockInfo {
    let number = number(tokens.next().unwrap());
    let hash_value = hash(tokens.next().unwrap());
    let parent_hash = hash(tokens.next().unwrap());
    let timestamp = self::number(tokens.next().unwrap());
    BlockInfo { hash: hash_value, number, parent_hash, timestamp }
}

fn optional(value: Option<u64>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "none".to_string(),
    }
}

fn check_config<'a>(tokens: &mut impl Iterator<Item = &'a str>) {
    let ecotone = number(tokens.next().unwrap()) == 1;
    let count = number(tokens.next().unwrap());
    let mut topics = Vec::new();
    for _ in 0..count {
        topics.push(hash(tokens.next().unwrap()));
    }
    let token = tokens.next().unwrap();
    let data: Bytes = if token == "-" { Bytes::new() } else { token.parse().unwrap() };
    let log = Log { address: Address::ZERO, data: LogData::new_unchecked(topics, data) };
    let mut config = SystemConfig::default();
    match SystemConfigLog::new(log, ecotone).build() {
        Ok(update) => {
            update.apply(&mut config);
            println!(
                "ok {} {} {} {} {} {} {} {} {} {}",
                config.batcher_address,
                B256::from(config.overhead),
                B256::from(config.scalar),
                config.gas_limit,
                optional(config.eip1559_denominator.map(u64::from)),
                optional(config.eip1559_elasticity.map(u64::from)),
                optional(config.operator_fee_scalar.map(u64::from)),
                optional(config.operator_fee_constant),
                optional(config.min_base_fee),
                optional(config.da_footprint_gas_scalar.map(u64::from)),
            );
        }
        Err(_) => println!("err"),
    }
}

fn check_batch<'a>(tokens: &mut impl Iterator<Item = &'a str>) {
    let mut cfg = ChainConfig::mainnet().rollup_config();
    cfg.seq_window_size = number(tokens.next().unwrap());
    let count = number(tokens.next().unwrap());
    let mut l1_blocks = Vec::new();
    for _ in 0..count {
        l1_blocks.push(block(tokens));
    }
    let safe_block = block(tokens);
    let origin_number = number(tokens.next().unwrap());
    let origin_hash = hash(tokens.next().unwrap());
    let seq_num = number(tokens.next().unwrap());
    let safe_head = L2BlockInfo { block_info: safe_block, l1_origin: BlockNumHash { number: origin_number, hash: origin_hash }, seq_num };
    let inclusion = block(tokens);
    let parent_hash = hash(tokens.next().unwrap());
    let epoch_number = number(tokens.next().unwrap());
    let epoch_hash = hash(tokens.next().unwrap());
    let timestamp = number(tokens.next().unwrap());
    let tx_count = number(tokens.next().unwrap());
    let mut transactions = Vec::new();
    for _ in 0..tx_count {
        let token = tokens.next().unwrap();
        let bytes: Bytes = if token == "-" { Bytes::new() } else { token.parse().unwrap() };
        transactions.push(bytes);
    }
    let batch = SingleBatch { parent_hash, epoch_num: epoch_number, epoch_hash, timestamp, transactions };
    println!("{:?}", batch.check_batch(&cfg, &l1_blocks, safe_head, &inclusion));
}

fn bytes(token: &str) -> Bytes {
    if token == "-" { Bytes::new() } else { token.parse().unwrap() }
}

fn check_frames<'a>(tokens: &mut impl Iterator<Item = &'a str>) {
    match Frame::parse_frames(&bytes(tokens.next().unwrap())) {
        Ok(frames) => println!("ok {} {}", frames.len(), frames.iter().map(|frame| frame.data.len()).sum::<usize>()),
        Err(_) => println!("err"),
    }
}

fn check_decode<'a>(tokens: &mut impl Iterator<Item = &'a str>) {
    let cfg = ChainConfig::mainnet().rollup_config();
    let data = bytes(tokens.next().unwrap());
    match Batch::decode(&mut data.as_ref(), &cfg) {
        Ok(Batch::Single(batch)) => println!(
            "single {} {} {} {}",
            batch.epoch_num,
            batch.timestamp,
            batch.transactions.len(),
            batch.transactions.iter().map(|tx| tx.len()).sum::<usize>()
        ),
        Ok(Batch::Span(batch)) => println!(
            "span {} {} {} {}",
            batch.batches.len(),
            batch.batches.iter().map(|element| element.transactions.len()).sum::<usize>(),
            batch.batches.iter().flat_map(|element| element.transactions.iter()).map(|tx| tx.len()).sum::<usize>(),
            batch.batches.iter().fold(0u64, |sum, element| sum.wrapping_add(element.epoch_num).wrapping_add(element.timestamp))
        ),
        Err(_) => println!("err"),
    }
}

fn check_deposit<'a>(tokens: &mut impl Iterator<Item = &'a str>) {
    let block_hash = hash(tokens.next().unwrap());
    let index = number(tokens.next().unwrap()) as usize;
    let count = number(tokens.next().unwrap());
    let mut topics = Vec::new();
    for _ in 0..count {
        topics.push(hash(tokens.next().unwrap()));
    }
    let log = Log { address: Address::ZERO, data: LogData::new_unchecked(topics, bytes(tokens.next().unwrap())) };
    match Deposits::decode(block_hash, index, &log) {
        Ok(tx) => println!("ok {tx}"),
        Err(_) => println!("err"),
    }
}

fn main() {
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let mut tokens = line.split_whitespace();
        match tokens.next().unwrap() {
            "batch" => check_batch(&mut tokens),
            "config" => check_config(&mut tokens),
            "frames" => check_frames(&mut tokens),
            "decode" => check_decode(&mut tokens),
            "deposit" => check_deposit(&mut tokens),
            "topic" => println!("{}", SystemConfigUpdate::TOPIC),
            other => panic!("mode {other}"),
        }
    }
}
