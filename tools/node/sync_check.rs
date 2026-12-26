use std::io::Write;
use std::sync::mpsc::channel;
use std::time::Duration;

use chainspec::EthereumConfig;
use evm::B256;
use genesis::{Account, EthereumGenesis};
use lightclient::HeadEvent;
use u256::U256;

use crate::block_speed::{build, header_after, kind_of, name_of, transactions, world, FIRST_TIME};
use crate::chain::{Chain, Choice, Verdict};
use crate::consensus::Sight;
use crate::ethereum::{self as node_of, Event, Options};
use crate::halt;
use crate::peers::{Order, Peers, Settings};
use crate::run::*;
use crate::snap_sync;

const SLOTS: usize = 64;
const TXS: usize = 200;
const SERVER: [u8; 32] = [0x61; 32];
const CLIENT: [u8; 32] = [0x62; 32];

fn number_of(text: &str) -> u64 {
    text.parse().unwrap_or_else(|_| halt::stop(&format!("sync_check: {} is not a number", text)))
}

fn chain_config(first: &[u8]) -> EthereumConfig {
    let mut config = EthereumConfig::mainnet();
    let params = config.blobs_at(FIRST_TIME).expect("blob parameters");
    (config.shanghai, config.cancun, config.prague, config.osaka, config.amsterdam) = (Some(0), Some(0), Some(0), Some(0), Some(0));
    config.blobs = vec![(0, params)];
    if !first.is_empty() {
        config.genesis_hash = keccak::keccak256(first);
        config.genesis_time = types::decode_header(first).map_or(0, |header| header.timestamp);
    }
    config
}

fn wire_config(config: &EthereumConfig, secret: &[u8; 32], port: Option<u16>) -> elnet::Config {
    let mut seed = *secret;
    seed[0] ^= 0x5a;
    let mut wire = elnet::Config::ethereum(secret, &seed, config.chain_id, &config.genesis_hash, config.genesis_time, &config.block_forks, &config.time_forks(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs()));
    wire.bind_ip = [127, 0, 0, 1];
    wire.tcp_port = port.or(Some(0));
    wire.udp_port = None;
    wire.relay = true;
    wire.target_peers = 4;
    wire.max_peers = 8;
    wire
}

fn serve(args: &[String]) {
    let [datadir, heads, port, block_ms, fillers, mbit] = args else { halt::stop("sync_check serve DATADIR HEADS PORT BLOCK_MS FILLERS MBIT") };
    let (fillers, slots) = (number_of(fillers) as usize, number_of(fillers) * 3);
    let options = Options {
        datadir: datadir.clone(),
        pool_mb: 1024,
        arena_mb: 1024,
        value_mb: 64,
        memo_mb: 64,
        root_lanes: 4,
        workers: 4,
        undo_blocks: 256,
        persist_every: 8,
        rpc_listen: String::from("127.0.0.1:0"),
        rpc_history_gb: 1,
        state_history_gb: 1,
        proof_history_gb: 2,
        ..Options::default()
    };
    let first_path = format!("{}/first_header", datadir);
    let first = match std::fs::read(&first_path) {
        Ok(first) => first,
        Err(_) => {
            let mut accounts = world("rewrites", fillers, SLOTS);
            let word = |value: u64| U256::from_u64(value).to_be_bytes();
            accounts.push(Account { address: name_of(3, 0), nonce: 1, balance: U256::ZERO, code: vec![0x00], storage: (0..slots).map(|slot| (word(slot), word(slot + 1))).collect() });
            let mut parent = header_after(0, [0; 32]);
            parent.state_root = genesis::state_root(&accounts);
            let mut first = Vec::new();
            parent.encode(&mut first);
            drop(node_of::from_genesis(datadir, EthereumGenesis { config: chain_config(&first), accounts, header: first.clone() }, ""));
            std::fs::write(&first_path, &first).unwrap_or_else(|error| halt::stop(&format!("{}: {}", first_path, error)));
            first
        }
    };
    let config = chain_config(&first);
    let mut start = node_of::from_genesis(datadir, EthereumGenesis { config: config.clone(), accounts: Vec::new(), header: first.clone() }, "");
    let mut run = node_of::open(&options, &start);
    let rpc = node_of::serve(&mut run, &mut start, node_of::rpc_config(&options));
    run.proof_files = rpc.proof_files();
    run.roots.keep_olds();
    let serving = rpc.serving();
    let (mut before, mut number) = (start.header.clone(), start.number);
    let mut chain = Chain::new(run, start.config, start.header.clone(), options.workers);
    chain.serve(rpc);
    let settings = Settings { directory: String::new(), config: wire_config(&config, &SERVER, Some(number_of(port) as u16)), bootnodes: Vec::new(), known: Vec::new(), serving: Some(serving), pool: None, serve_mbit: number_of(mbit), serve_threads: 1 };
    let peers = Peers::start(settings, Box::new(|_| {})).unwrap_or_else(|reason| halt::stop(&reason));
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(heads).unwrap_or_else(|error| halt::stop(&format!("{}: {}", heads, error)));
    if number == 0 {
        let _ = writeln!(file, "0\t{}\t{}", hex(&keccak::keccak256(&first)), hex(&first));
    }
    println!("SERVE\tstarted\tat={}\tfillers={}\tslots={}", number, fillers, slots);
    let mut kind = kind_of("rewrites");
    kind.count = TXS;
    let (pause, mut told) = (Duration::from_millis(number_of(block_ms)), std::time::Instant::now());
    loop {
        let parent = types::decode_header(&before).expect("a header");
        let all = transactions("rewrites", &kind, fillers, SLOTS, number as usize);
        let payload = build(&mut chain, &parent, &all).unwrap_or_else(|_| halt::stop("sync_check: the block does not fit"));
        let (hash, header) = (payload.hash, payload.header.clone());
        let began = std::time::Instant::now();
        if chain.take(payload) != Ok(Verdict::Valid) || chain.choose(&hash, &[0; 32], &[0; 32]) != Ok(Choice::Valid) {
            halt::stop("sync_check: the block was refused");
        }
        number += 1;
        println!("BLOCK\t{}\t{}", number, began.elapsed().as_micros());
        peers.order(Order::Head { number, hash, time: types::decode_header(&header).map_or(0, |header| header.timestamp) });
        let _ = writeln!(file, "{}\t{}\t{}", number, hex(&hash), hex(&header));
        let _ = file.flush();
        before = header;
        if told.elapsed() > Duration::from_secs(5) {
            told = std::time::Instant::now();
            println!("SERVE\tat={}\t{}", number, crate::metrics::peer_line());
        }
        if halt::asked() {
            println!("SERVE\tstopped\tat={}\t{}", number, crate::metrics::peer_line());
            return;
        }
        std::thread::sleep(pause);
    }
}

fn line_of(line: &str) -> Option<(u64, B256, Vec<u8>)> {
    let mut parts = line.split('\t');
    let number = parts.next()?.parse().ok()?;
    let hash: B256 = unhex(parts.next()?).try_into().ok()?;
    Some((number, hash, unhex(parts.next()?)))
}

fn sync(args: &[String]) {
    let [datadir, heads, port] = args else { halt::stop("sync_check sync DATADIR HEADS PORT") };
    let text = std::fs::read_to_string(heads).unwrap_or_else(|error| halt::stop(&format!("{}: {}", heads, error)));
    let Some((0, _, first)) = text.lines().next().and_then(line_of) else { halt::stop("sync_check: the heads file does not begin with block 0") };
    let config: &'static EthereumConfig = Box::leak(Box::new(chain_config(&first)));
    std::fs::create_dir_all(datadir).unwrap_or_else(|error| halt::stop(&format!("{}: {}", datadir, error)));
    let (events, inbox) = channel::<Event>();
    let path = heads.clone();
    let _ = std::thread::spawn(move || {
        let mut newest = 0;
        loop {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let whole = text.rfind('\n').map_or("", |end| &text[..end]);
            for (number, hash, header) in whole.lines().filter_map(line_of) {
                if number <= newest {
                    continue;
                }
                newest = number;
                let sent = events.send(Event::Sight(Sight::Head(HeadEvent::Payload { hash, header, body: Vec::new(), bal: Vec::new() })));
                let confirmed = events.send(Event::Sight(Sight::Head(HeadEvent::Confirmed(lightclient::Confirmed { hash, slot: number, beacon_root: [0; 32], signers: 512 }))));
                if sent.is_err() || confirmed.is_err() {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let server = secp256k1::public_key(&SERVER).expect("a key");
    let peers = Settings { directory: datadir.clone(), config: wire_config(config, &CLIENT, None), bootnodes: Vec::new(), known: vec![(server, [127, 0, 0, 1], number_of(port) as u16)], serving: None, pool: None, serve_mbit: 1, serve_threads: 1 };
    let settings = snap_sync::Settings { datadir: datadir.clone(), config, workers: 4, pool_mb: 1024, arena_mb: 1024, blocks: 64, history_gb: 1 };
    let began = std::time::Instant::now();
    snap_sync::run(settings, peers, &inbox);
    let anchor = std::fs::read(format!("{}/anchor", datadir)).unwrap_or_else(|error| halt::stop(&format!("sync_check: no anchor after the sync: {}", error)));
    let (number, root) = types::decode_header(&anchor).map(|header| (header.number, header.state_root)).unwrap_or_else(|_| halt::stop("sync_check: the anchor is not a header"));
    let text = std::fs::read_to_string(heads).unwrap_or_default();
    let told = text.lines().filter_map(line_of).find(|(at, _, _)| *at == number);
    let Some((_, hash, header)) = told else { halt::stop("sync_check: the block the sync ended at is not one the first node made") };
    if hash != keccak::keccak256(&anchor) || header != anchor {
        halt::stop("sync_check: the sync ended at another block than the first node made");
    }
    println!("SYNC\tdone\tblock={}\troot=0x{}\tseconds={:.1}\tsame_header_as_the_first_node=true", number, hex(&root), began.elapsed().as_secs_f64());
}

fn greedy(args: &[String]) {
    let [heads, port, seconds, tag] = args else { halt::stop("sync_check greedy HEADS PORT SECONDS TAG") };
    let text = std::fs::read_to_string(heads).unwrap_or_else(|error| halt::stop(&format!("{}: {}", heads, error)));
    let Some((0, _, first)) = text.lines().next().and_then(line_of) else { halt::stop("sync_check: the heads file does not begin with block 0") };
    let config = chain_config(&first);
    let tag = number_of(tag) as u8;
    let mut node = elnet::Node::new(wire_config(&config, &[tag; 32], None)).unwrap_or_else(|error| halt::stop(&format!("sync_check: a node: {:?}", error)));
    let server = secp256k1::public_key(&SERVER).expect("a key");
    let _ = node.add_peer(&server, [127, 0, 0, 1], number_of(port) as u16);
    let huge = keccak::keccak256_20(&name_of(3, 0));
    let (began, mut read_at, mut root) = (std::time::Instant::now(), std::time::Instant::now() - Duration::from_secs(9), [0u8; 32]);
    let (mut id, mut flying, mut state) = (elnet::node::FIRST_RELAYED_ID, 0usize, 0x9e37_79b9_7f4a_7c15u64 ^ u64::from(tag) << 32);
    let (mut asked, mut answers, mut empty, mut bytes, mut drops) = (0u64, 0u64, 0u64, 0u64, 0u64);
    while began.elapsed() < Duration::from_secs(number_of(seconds)) {
        if read_at.elapsed() > Duration::from_millis(500) {
            read_at = std::time::Instant::now();
            let text = std::fs::read_to_string(heads).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            if let Some((_, _, header)) = lines.len().checked_sub(4).and_then(|at| line_of(lines[at])) {
                root = types::decode_header(&header).map_or(root, |header| header.state_root);
            }
        }
        let _ = node.poll(2);
        for event in node.take_events() {
            if let elnet::Event::Dropped { .. } = event {
                drops += 1;
                flying = 0;
            }
        }
        for reply in node.take_replies() {
            flying = flying.saturating_sub(1);
            answers += 1;
            bytes += reply.data.len() as u64;
            empty += u64::from(reply.data.len() < 16);
        }
        let Some(peer) = node.peers().iter().find(|peer| peer.ready).map(|peer| peer.id) else { continue };
        while flying < 4 {
            let mut origin = [0u8; 32];
            for part in origin.chunks_mut(8) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                part.copy_from_slice(&state.to_be_bytes());
            }
            let mut data = Vec::new();
            id += 1;
            let code = if id % 3 == 0 {
                snap::message::encode_get_storage_ranges(&snap::message::GetStorageRanges { request_id: id, root, accounts: &[huge], origin: Some(origin), limit: None, bytes: 2 << 20 }, &mut data);
                snap::message::GET_STORAGE_RANGES
            } else {
                snap::message::encode_get_account_range(&snap::message::GetAccountRange { request_id: id, root, origin, limit: [0xff; 32], bytes: 2 << 20 }, &mut data);
                snap::message::GET_ACCOUNT_RANGE
            };
            if !node.request(peer, true, code, &data) {
                break;
            }
            asked += 1;
            flying += 1;
        }
    }
    println!("GREEDY	tag={}	asked={}	answers={}	empty={}	megabytes={:.1}	dropped={}", tag, asked, answers, empty, bytes as f64 / 1e6, drops);
}

pub fn main(args: Vec<String>) {
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]),
        Some("sync") => sync(&args[1..]),
        Some("greedy") => greedy(&args[1..]),
        _ => halt::stop("sync_check serve|sync|greedy ..."),
    }
}
