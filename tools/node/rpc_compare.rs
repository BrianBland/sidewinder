use std::io::{Read, Write};

use evm::{Log, StateDiff, B256};
use follow::tail::BlockChanges;
use json::{Document, Value};

use crate::ethereum::{self, Options, Start};
use crate::halt;
use crate::history::Receipt;
use crate::rpc_service::CommittedBlock;
use crate::run::*;

fn bytes_of(value: &Value, name: &[u8]) -> Vec<u8> {
    let field = value.get(name).unwrap_or_else(|| halt::stop(&format!("no {}", String::from_utf8_lossy(name))));
    unhex(&String::from_utf8_lossy(field.as_str_raw().unwrap_or(b"")))
}

fn number_of(value: &Value, name: &[u8]) -> u64 {
    bytes_of(value, name).iter().fold(0, |sum, byte| sum << 8 | *byte as u64)
}

fn word(bytes: &[u8]) -> B256 {
    bytes.try_into().unwrap_or_else(|_| halt::stop("a word of 32 bytes"))
}

fn receipts_of(line: &Value) -> Vec<Receipt> {
    let mut receipts = Vec::new();
    let mut before = 0;
    let listed = line.get(b"receipts").unwrap_or_else(|| halt::stop("no receipts"));
    let mut entries = listed.iter_array();
    while let Some(entry) = entries.next() {
        let cumulative_gas_used = number_of(&entry, b"gas");
        let mut logs = Vec::new();
        let written = entry.get(b"logs").unwrap_or_else(|| halt::stop("no logs"));
        let mut written = written.iter_array();
        while let Some(log) = written.next() {
            let packed = bytes_of(&log, b"topics");
            let mut topics = [[0u8; 32]; 4];
            for (at, topic) in packed.chunks_exact(32).enumerate() {
                topics[at] = word(topic);
            }
            let address = bytes_of(&log, b"address").as_slice().try_into().unwrap_or_else(|_| halt::stop("an address"));
            logs.push(Log { address, topics, topic_count: packed.len() / 32, data: bytes_of(&log, b"data") });
        }
        receipts.push(Receipt {
            type_byte: number_of(&entry, b"type") as u8,
            success: number_of(&entry, b"status") == 1,
            gas_used: cumulative_gas_used - before,
            cumulative_gas_used,
            logs,
            deposit_nonce: None,
            deposit_receipt_version: None,
        });
        before = cumulative_gas_used;
    }
    receipts
}

fn given(path: &str) -> Vec<Vec<u8>> {
    let whole = std::fs::read(path).unwrap_or_else(|error| halt::stop(&format!("{}: {}", path, error)));
    whole.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()).map(|line| line.to_vec()).collect()
}

pub fn main(args: Vec<String>) {
    let [network, datadir, listen, blocks] = args.as_slice() else { halt::stop("rpc_compare takes NETWORK DATADIR LISTEN BLOCKS") };
    let mut lines = given(blocks).into_iter();
    let first = lines.next().unwrap_or_else(|| halt::stop("no blocks"));
    let first = Document::parse(&first).unwrap_or_else(|_| halt::stop("the first line is not JSON"));
    let header = bytes_of(&first.root(), b"header");
    let config = Box::leak(Box::new(ethereum::config_of(network)));
    let known = types::decode_header(&header).unwrap_or_else(|_| halt::stop("the first header"));
    let hash = keccak::keccak256(&header);
    std::fs::create_dir_all(datadir).unwrap_or_else(|error| halt::stop(&format!("{}: {}", datadir, error)));
    let planted = plant(datadir, &[], &hash, known.timestamp, config.chain_id);
    let mut start = Start { config, head: hash, number: 0, time: known.timestamp, hashes: planted.hashes.clone(), planted, header: header.clone() };
    let options = Options { datadir: datadir.clone(), rpc_listen: listen.clone(), pool_mb: 64, arena_mb: 512, memo_mb: 1, value_mb: 1, root_lanes: 1, rpc_workers: 2, rpc_history_gb: 1, state_history_gb: 0, ..Options::default() };
    let mut run = ethereum::open(&options, &start);
    start.number = known.number;
    let rpc = ethereum::serve(&mut run, &mut start, ethereum::rpc_config(&options));
    let mut lsn = run.store.lsn();
    for line in lines {
        let document = Document::parse(&line).unwrap_or_else(|_| halt::stop("a line is not JSON"));
        let line = document.root();
        let header_rlp = bytes_of(&line, b"header");
        let header = node::parse_header(&header_rlp).unwrap_or_else(|| halt::stop("a header"));
        lsn += 1;
        rpc.commit_block(CommittedBlock {
            lsn,
            number: header.number,
            hash: keccak::keccak256(&header_rlp),
            header,
            header_rlp,
            body_rlp: bytes_of(&line, b"body"),
            access_list: Vec::new(),
            receipts: receipts_of(&line),
            senders: None,
            changes: BlockChanges::new(StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() }),
            record: Vec::new(),
            olds: rootd::Olds { version: 0, list: Vec::new() },
            safe: Some(known.number),
            finalized: Some(known.number),
            syncing: None,
        });
    }
    println!("listening\t{}", rpc.port());
    let _ = std::io::stdout().flush();
    let _ = std::io::stdin().read(&mut [0; 1]);
    rpc.shutdown();
}
