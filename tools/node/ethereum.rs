use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chainspec::EthereumConfig;
use engine::{EthereumForkchoice, EthereumPayload, Era, Flaw, Status};
use evm::B256;
use rpc::Request;

use crate::block_fetch::Fate;
use crate::beacon_api::{Beacon, Constants, Shelf};
use crate::beacon_full::{Full, Wish};
use crate::blobs::BlobStore;
use crate::chain::{Blame, Chain, Choice, Payload, Verdict};
use crate::consensus::{self, Consensus, Sight, Trust};
use crate::network::Network;
use crate::pool::{self, ForPeers, PoolSide};
use crate::peers::{self, Found, Peers};
use crate::rpc_service::{self, EngineCalls, InitialBlock, RpcConfig, RpcService, Standing, Told};
use crate::run::*;
use crate::blob_fetch::{self, blob_hashes, BlobFetch};
use crate::{beacon_chain, halt, memory, metrics, snap_sync, tx_gossip};

const IDLE_MS: u64 = 20;
const UNDO_BLOCKS: usize = 1 << 10;
const PERSIST_EVERY: u64 = 32;
const SNAP_BLOCKS: u64 = 1 << 13;

const TELL_EVERY_NS: u64 = 1_000_000_000;
const TRY_AGAIN_NS: u64 = 15_000_000_000;
const ZERO: B256 = [0; 32];
const LED_NS: u64 = 60_000_000_000;

pub enum Event {
    Engine(EngineCalls),
    Sight(Sight),
    Found(Found),
}

pub struct Options {
    pub network: String,
    pub genesis: String,
    pub datadir: String,
    pub pool_mb: usize,
    pub arena_mb: usize,
    pub memory_mb: u64,
    pub value_mb: usize,
    pub sieve_mb: usize,
    pub memo_mb: usize,
    pub root_lanes: usize,
    pub workers: usize,
    pub jit: u16,
    pub jit_mb: usize,
    pub undo_blocks: usize,
    pub state_trie_mb: usize,
    pub persist_every: u64,
    pub rpc_listen: String,
    pub rpc_workers: usize,
    pub rpc_cors: String,
    pub rpc_history_gb: u64,
    pub rpc_history_mb: usize,
    pub rpc_max_response_mb: usize,
    pub state_history_gb: u64,
    pub proof_history_gb: u64,
    pub serve_mbit: u64,
    pub serve_threads: usize,
    pub engine_listen: String,
    pub engine_jwt: String,
    pub metrics_listen: String,
    pub beacon_listen: String,
    pub blob_gb: u64,
    pub all_blobs: bool,
    pub checkpoints: Vec<B256>,
    pub beacon_port: u16,
    pub beacon_peers: usize,
    pub full_consensus: bool,
    pub checkpoint_states: Vec<String>,
    pub chain_port: u16,
    pub chain_peers: usize,
    pub p2p_port: u16,
    pub peers: usize,
    pub txpool: txpool::Limits,
    pub gas_limit: u64,
    pub extra_data: Vec<u8>,
    pub build_workers: usize,
    pub slot_seconds: u64,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            network: String::new(),
            genesis: String::new(),
            datadir: String::new(),
            pool_mb: 4096,
            arena_mb: 16 << 10,
            memory_mb: 0,
            value_mb: 256,
            sieve_mb: 0,
            memo_mb: 256,
            root_lanes: 8,
            workers: std::thread::available_parallelism().map_or(4, |count| count.get()).div_ceil(2),
            jit: 0,
            jit_mb: 256,
            undo_blocks: UNDO_BLOCKS,
            state_trie_mb: 0,
            persist_every: PERSIST_EVERY,
            rpc_listen: String::new(),
            rpc_workers: 4,
            rpc_cors: String::new(),
            rpc_history_gb: 64,
            rpc_history_mb: 512,
            rpc_max_response_mb: 64,
            state_history_gb: 32,
            proof_history_gb: 0,
            serve_mbit: 100,
            serve_threads: 1,
            engine_listen: String::new(),
            engine_jwt: String::new(),
            metrics_listen: String::new(),
            beacon_listen: String::new(),
            blob_gb: 256,
            all_blobs: false,
            checkpoints: Vec::new(),
            beacon_port: 9000,
            beacon_peers: 30,
            full_consensus: false,
            checkpoint_states: Vec::new(),
            chain_port: 9_010,
            chain_peers: 60,
            p2p_port: 30303,
            peers: 0,
            txpool: pool::limits_for(memory::available()),
            gas_limit: 0,
            extra_data: b"sidewinder".to_vec(),
            build_workers: std::thread::available_parallelism().map_or(1, |count| count.get()).div_ceil(4).min(8),
            slot_seconds: 12,
        }
    }
}

fn number<T: std::str::FromStr>(name: &str, text: String) -> T {
    text.parse().unwrap_or_else(|_| halt::stop(&format!("{} does not take {}", name, text)))
}

fn extra_data(text: String) -> Vec<u8> {
    if text.len() > 32 {
        halt::stop("--extra-data takes at most 32 bytes");
    }
    text.into_bytes()
}

impl Options {
    fn has_pool(&self) -> bool {
        !self.rpc_listen.is_empty()
    }

    fn pool(&self) -> pool::Options {
        pool::Options { limits: self.txpool, gas_limit: Some(self.gas_limit).filter(|limit| *limit > 0), extra_data: self.extra_data.clone(), workers: self.build_workers, slot_seconds: self.slot_seconds.max(1) }
    }

    pub fn read(args: Vec<String>) -> Options {
        let mut options = Options::default();
        let mut args = args.into_iter();
        while let Some(name) = args.next() {
            if name == "--all-blobs" {
                options.all_blobs = true;
                continue;
            }
            let mut value = || args.next().unwrap_or_else(|| halt::stop(&format!("{} needs a value", name)));
            match name.as_str() {
                "--network" => options.network = value(),
                "--genesis" => options.genesis = value(),
                "--datadir" => options.datadir = value(),
                "--pool-mb" => options.pool_mb = number(&name, value()),
                "--pool-gb" => options.pool_mb = number::<usize>(&name, value()) << 10,
                "--arena-mb" => options.arena_mb = number(&name, value()),
                "--arena-gb" => options.arena_mb = number::<usize>(&name, value()) << 10,
                "--memory-mb" => options.memory_mb = number(&name, value()),
                "--value-mb" => options.value_mb = number(&name, value()),
                "--sieve-mb" => options.sieve_mb = number(&name, value()),
                "--root-memo-mb" => options.memo_mb = number(&name, value()),
                "--root-lanes" => options.root_lanes = number(&name, value()),
                "--parallel" => options.workers = number(&name, value()),
                "--jit" => options.jit = number(&name, value()),
                "--jit-mb" => options.jit_mb = number(&name, value()),
                "--undo-blocks" => options.undo_blocks = number(&name, value()),
                "--state-trie-mb" => options.state_trie_mb = number(&name, value()),
                "--persist-every" => options.persist_every = number(&name, value()),
                "--rpc-listen" => options.rpc_listen = value(),
                "--rpc-workers" => options.rpc_workers = number(&name, value()),
                "--rpc-cors" => options.rpc_cors = value(),
                "--rpc-history-gb" => options.rpc_history_gb = number(&name, value()),
                "--rpc-history-mb" => options.rpc_history_mb = number(&name, value()),
                "--rpc-max-response-mb" => options.rpc_max_response_mb = number(&name, value()),
                "--state-history-gb" => options.state_history_gb = number(&name, value()),
                "--proof-history-gb" => options.proof_history_gb = number(&name, value()),
                "--serve-mbit" => options.serve_mbit = number(&name, value()),
                "--serve-threads" => options.serve_threads = number(&name, value()),
                "--engine-listen" => options.engine_listen = value(),
                "--engine-jwt" => options.engine_jwt = value(),
                "--metrics-listen" => options.metrics_listen = value(),
                "--beacon-listen" => options.beacon_listen = value(),
                "--blob-gb" => options.blob_gb = number(&name, value()),
                "--checkpoint" => options.checkpoints = value().split(',').map(|text| consensus::root(&name, text)).collect(),
                "--beacon-port" => options.beacon_port = number(&name, value()),
                "--beacon-peers" => options.beacon_peers = number(&name, value()),
                "--consensus" => options.full_consensus = match value().as_str() {
                    "full" => true,
                    "light" => false,
                    _ => halt::stop("--consensus takes light or full"),
                },
                "--checkpoint-state" => options.checkpoint_states.push(value()),
                "--chain-port" => options.chain_port = number(&name, value()),
                "--chain-peers" => options.chain_peers = number(&name, value()),
                "--p2p-port" => options.p2p_port = number(&name, value()),
                "--peers" => options.peers = number(&name, value()),
                "--txpool-mb" => options.txpool.bytes = number::<usize>(&name, value()) << 20,
                "--txpool-blob-mb" => options.txpool.blob_bytes = number::<usize>(&name, value()) << 20,
                "--txpool-count" => options.txpool.count = number(&name, value()),
                "--min-tip" => options.txpool.least_tip = number(&name, value()),
                "--gas-limit" => options.gas_limit = number(&name, value()),
                "--extra-data" => options.extra_data = extra_data(value()),
                "--build-workers" => options.build_workers = number(&name, value()),
                "--slot-seconds" => options.slot_seconds = number(&name, value()),
                other => halt::stop(&format!("unknown argument {}", other)),
            }
        }
        options
    }
}

pub struct Start {
    pub config: &'static EthereumConfig,
    pub planted: Planted,
    pub head: B256,
    pub number: u64,
    pub time: u64,
    pub header: Vec<u8>,
    pub hashes: String,
}

pub fn config_of(network: &str) -> EthereumConfig {
    match network {
        "ethereum" | "mainnet" => EthereumConfig::mainnet(),
        "sepolia" => EthereumConfig::sepolia(),
        "hoodi" => EthereumConfig::hoodi(),
        other => halt::stop(&format!("--network {}: ethereum, sepolia and hoodi are known", other)),
    }
}

fn persist_of(datadir: &str) -> String {
    format!("{}/head", datadir)
}

pub fn from_genesis(datadir: &str, genesis: genesis::EthereumGenesis, network: &str) -> Start {
    let hash = keccak::keccak256(genesis.header.as_slice());
    let time = types::decode_header(&genesis.header).unwrap_or_else(|_| halt::stop("the header of the genesis block")).timestamp;
    let config: &'static EthereumConfig = Box::leak(Box::new(if network.is_empty() { genesis.config } else { config_of(network) }));
    if !network.is_empty() && config.genesis_hash != hash {
        halt::stop(&format!("the genesis file gives 0x{}, not the genesis block of {}", hex(&hash), network));
    }
    let planted = plant(datadir, &genesis.accounts, &hash, time, config.chain_id);
    begin(datadir, config, planted, genesis.header)
}

fn begin(datadir: &str, config: &'static EthereumConfig, planted: Planted, first: Vec<u8>) -> Start {
    let persist = persist_of(datadir);
    match persisted_head(&persist) {
        Some((number, head, time)) => {
            let header = persisted_block(&persist, number, &head).map(|kept| kept.header).unwrap_or_else(|| halt::stop(&format!("the header of block {} 0x{} is missing from {}.head", number, hex(&head), persist)));
            Start { config, planted, head, number, time, header, hashes: format!("{}.hashes", persist) }
        }
        None => {
            let (number, time) = types::decode_header(&first).map(|header| (header.number, header.timestamp)).unwrap_or_else(|_| halt::stop("the header of the first block cannot be decoded"));
            let hashes = planted.hashes.clone();
            Start { config, planted, head: keccak::keccak256(&first), number, time, header: first, hashes }
        }
    }
}

pub fn from_anchor(datadir: &str, network: &str) -> Option<Start> {
    let header = std::fs::read(format!("{}/anchor", datadir)).ok()?;
    let config: &'static EthereumConfig = Box::leak(Box::new(config_of(network)));
    let chain = std::fs::read_to_string(format!("{}/chain_id", datadir)).unwrap_or_default();
    if chain.trim() != config.chain_id.to_string() {
        halt::stop(&format!("{} holds chain {}, not {}", datadir, chain.trim(), network));
    }
    let name = |part: &str| format!("{}/{}", datadir, part);
    let planted = Planted { base: name("base"), overlay: name("live"), roots: name("roots"), hashes: name("hashes") };
    Some(begin(datadir, config, planted, header))
}

fn start_of(options: &Options) -> Start {
    if options.genesis.is_empty() {
        return from_anchor(&options.datadir, &options.network).unwrap_or_else(|| halt::stop(&format!("{} holds no state of {} yet: snap sync puts it there", options.datadir, options.network)));
    }
    let text = std::fs::read(&options.genesis).unwrap_or_else(|error| halt::stop(&format!("--genesis {}: {}", options.genesis, error)));
    let genesis = genesis::decode_ethereum(&text).unwrap_or_else(|error| halt::stop(&format!("--genesis {}: {:?}", options.genesis, error)));
    from_genesis(&options.datadir, genesis, &options.network)
}

pub fn open(options: &Options, start: &Start) -> CoilRun {
    let persist = persist_of(&options.datadir);
    let pace = coil::Pace { bytes_per_second: 0, depth: 0 };
    let mut run = coil_open(&start.planted.base, &start.planted.overlay, &start.planted.roots, &persist, options.pool_mb, options.arena_mb, 0, true, options.sieve_mb, options.value_mb, 0, options.memo_mb, options.root_lanes, pace, options.undo_blocks);
    run.engine = true;
    run.persist_every = options.persist_every.max(1);
    run.parallel = options.workers;
    run.parallel_set = options.workers;
    let head = run.store.head();
    if head.number != start.number || head.hash != start.head {
        halt::stop(&format!("the store is at {} 0x{}, the saved head is {} 0x{}", head.number, hex(&head.hash), start.number, hex(&start.head)));
    }
    if run.roots.block() != start.number {
        halt::stop(&format!("the state trie is at {} and the store at {}", run.roots.block(), start.number));
    }
    let text = std::fs::read_to_string(&start.hashes).unwrap_or_else(|error| halt::stop(&format!("{} cannot be read: {}", start.hashes, error)));
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(number), Some(hash)) = (parts.next().and_then(|word| word.parse::<u64>().ok()), parts.next()) else { continue };
        if number <= start.number {
            run.hashes.insert(number, unhex32(hash));
            run.stamps.insert(number, parts.next().and_then(|word| word.parse().ok()).unwrap_or(0));
        }
    }
    run.hashes.insert(start.number, start.head);
    run.stamps.insert(start.number, start.time);
    run.headers.insert(start.number, start.header.clone());
    if let Some((first, last)) = hashes_missing(&run.hashes, start.number) {
        println!("I\thashes_missing\t{}..{}\ta contract that asks for the hash of one of these blocks stops the node", first, last);
    }
    run.hashes_from = run.hashes.keys().copied().min().unwrap_or(start.number);
    metrics::head(start.number, Some(start.time));
    run
}

pub fn rpc_config(options: &Options) -> RpcConfig {
    let (listen_ip, listen_port) = rpc_service::parse_listen(&options.rpc_listen);
    let beside = |name: &str| format!("{}/{}", options.datadir, name);
    RpcConfig {
        listen_ip,
        listen_port,
        workers: options.rpc_workers.max(1),
        history_blocks: 1 << 12,
        history_bytes: options.rpc_history_mb << 20,
        history_directory: beside("rpc-history"),
        history_disk_bytes: options.rpc_history_gb << 30,
        state_directory: beside("state-history"),
        state_disk_bytes: options.state_history_gb << 30,
        state_flush_blocks: 32,
        proof_directory: beside("proof-history"),
        proof_disk_bytes: options.proof_history_gb << 30,
        max_connections: rpcserver::DEFAULT_MAX_CONNECTIONS,
        sequencer_url: String::new(),
        cors: rpc::Cors::from_origin(options.rpc_cors.as_bytes()).unwrap_or_else(|| halt::stop("--rpc-cors must be one origin or *")),
        max_body_bytes: 5 << 20,
        max_response_bytes: options.rpc_max_response_mb.max(1) << 20,
        max_batch_calls: rpc::PUBLIC_MAX_BATCH_CALLS,
        idle_timeout_secs: 30,
    }
}

pub fn serve(run: &mut CoilRun, start: &mut Start, serving: RpcConfig) -> RpcService {
    let (shelves, back) = open_history(run, &serving.history_directory, start.config.chain_id, serving.history_disk_bytes);
    if let Some((hash, raw, header)) = back {
        (start.number, start.head, start.time, start.header) = (header.number, hash, header.timestamp, raw);
        run.headers.insert(start.number, start.header.clone());
    }
    let initial = InitialBlock { number: start.number, hash: start.head, header: node::parse_header(&start.header), header_rlp: Some(start.header.clone()), hashes: run.hashes.clone() };
    RpcService::start(&mut run.store, run.roots.lookout(), Network::Ethereum(start.config), initial, serving, shelves).unwrap_or_else(|reason| halt::stop(&reason))
}

fn blob_hashes_of(body: &[u8]) -> Option<Vec<B256>> {
    blob_hashes(node::transactions_of(body)?, None)
}

fn standing(verdict: Verdict, hash: B256) -> Standing {
    match verdict {
        Verdict::Valid => Standing { status: Status::Valid, latest: Some(hash), reason: None },
        Verdict::Syncing => Standing { status: Status::Syncing, latest: None, reason: None },
        Verdict::Invalid(Blame { latest, reason }) => Standing { status: Status::Invalid, latest, reason: Some(reason) },
    }
}

pub fn new_payload(chain: &mut Chain, payload: EthereumPayload) -> Result<Told, String> {
    let era = match chain.config().fork_at(payload.timestamp) {
        chainspec::EthereumFork::Amsterdam => Some(Era::Amsterdam),
        chainspec::EthereumFork::Prague | chainspec::EthereumFork::Osaka => Some(Era::Prague),
        _ => None,
    };
    if era != Some(payload.era) {
        return Ok(Told::Error(engine::UNSUPPORTED_FORK));
    }
    let refused = |reason: &str| Ok(Told::Payload(standing(Verdict::Invalid(Blame { latest: None, reason: String::from(reason) }), payload.claimed)));
    match payload.flaw {
        Some(Flaw::BlockHash) => return refused("blockhash mismatch"),
        Some(Flaw::EmptyTransaction) => return refused("empty transaction"),
        None => {}
    }
    if blob_hashes_of(&payload.body).is_some_and(|hashes| hashes != payload.versioned_hashes) {
        return refused("versioned hashes mismatch");
    }
    let hash = payload.claimed;
    let (arrived, known) = (now_ns(), chain.holds(&hash));
    let verdict = chain.take(Payload { number: payload.number, hash, parent: payload.parent_hash, header: payload.header, body: payload.body, list: payload.access_list })?;
    committed(arrived, known, &verdict);
    Ok(Told::Payload(standing(verdict, hash)))
}

fn committed(arrived: u64, known: bool, verdict: &Verdict) {
    if !known && *verdict == Verdict::Valid {
        metrics::RECEIVE_TO_COMMIT.observe(now_ns() - arrived);
    }
}

pub fn forkchoice(chain: &mut Chain, wish: EthereumForkchoice, pool: Option<&PoolSide>) -> Result<Told, String> {
    let state = &wish.state;
    if let (Some(pool), Some(columns)) = (pool, wish.custody) {
        pool.door.set_custody(columns);
    }
    let verdict = match chain.choose(&state.head_block_hash, &state.safe_block_hash, &state.finalized_block_hash)? {
        Choice::Valid => Verdict::Valid,
        Choice::Syncing => Verdict::Syncing,
        Choice::Invalid(blame) => Verdict::Invalid(blame),
        Choice::Apart => return Ok(Told::Error(engine::INVALID_FORKCHOICE_STATE)),
        Choice::TooDeep => return Ok(Told::Error(engine::TOO_DEEP_REORG)),
    };
    let mut payload_id = None;
    if let Some(pool) = pool {
        pool.follows(verdict == Verdict::Valid);
    }
    if verdict == Verdict::Valid {
        if let Some(attributes) = wish.attributes {
            let Some(attributes) = attributes else { return Ok(Told::Error(engine::INVALID_PAYLOAD_ATTRIBUTES)) };
            let is_amsterdam = chain.config().fork_at(attributes.timestamp) == chainspec::EthereumFork::Amsterdam;
            if is_amsterdam != (wish.era == Era::Amsterdam) {
                return Ok(Told::Error(engine::UNSUPPORTED_FORK));
            }
            if chain.time_of(&state.head_block_hash).is_some_and(|time| attributes.timestamp <= time) {
                return Ok(Told::Error(engine::INVALID_PAYLOAD_ATTRIBUTES));
            }
            if let Some(pool) = pool.filter(|_| chain.head().hash == state.head_block_hash) {
                let version = if is_amsterdam { 4 } else { 3 };
                let _ = chain.stand_on_head()?;
                payload_id = Some(pool.order(state.head_block_hash, attributes, version, chain.gas_limit_of(&state.head_block_hash).unwrap_or(0)));
            }
        }
    }
    Ok(Told::Forkchoice(standing(verdict, state.head_block_hash), payload_id))
}

pub fn asked_to_stop() -> Option<u32> {
    sysraw::signal::take(&STOP_SIGNALS).unwrap_or_else(|error| halt::stop(&format!("signal wait {:?}", error)))
}

fn chores(run: &mut CoilRun) -> bool {
    let began = now_ns();
    let mut busy = run.store.sieve_step(run.sieve_step).unwrap_or_else(|error| halt::stop(&format!("sieve {:?}", error))) > 0;
    run.sieve_nanos += now_ns() - began;
    if run.relaid.waiting() > 0 {
        relaid_step(run, RELAID_IDLE_SLOTS).unwrap_or_else(|reason| halt::stop(&reason));
        busy = true;
    }
    if run.warm_at < run.warm_rest.len() {
        run.warm_at += run.store.prewarm_trickle(run.warm_rest.get(run.warm_at..).unwrap_or(&[]), 32).unwrap_or_else(|error| halt::stop(&format!("warming {:?}", error)));
        busy = true;
        if run.warm_at == run.warm_rest.len() {
            run.warm_rest = Vec::new();
            run.warm_at = 0;
        }
    }
    persist_step(run);
    busy
}

pub fn start_jit(threshold: u16, megabytes: usize) {
    if threshold == 0 {
        return;
    }
    match forge::Forge::new(megabytes << 20, threshold) {
        Some(forge) => {
            assert!(FORGE.set(forge).is_ok());
            let _ = std::thread::Builder::new().name(String::from("jit")).spawn(|| FORGE.wait().work()).unwrap_or_else(|error| halt::stop(&format!("jit thread {}", error)));
        }
        None => eprintln!("I\tjit\tunavailable"),
    }
}

fn roots_on_disk(options: &Options, start: &Start) -> u64 {
    let size_of = |name: String| std::fs::metadata(name).map_or(0, |file| file.len());
    let persist = persist_of(&options.datadir);
    size_of(format!("{}.fpages", persist)).max(size_of(format!("{}.fpages1", persist))).max(size_of(format!("{}.frontier", start.planted.roots)))
}

fn plan(options: &Options, roots: u64, serving: Option<&RpcConfig>) -> memory::Plan {
    let wants = memory::Wants {
        pool: (options.pool_mb as u64) << 20,
        checkpoint: coil::checkpoint_bytes(options.pool_mb << 20, 0) as u64,
        arena: (options.arena_mb as u64) << 20,
        roots_on_disk: roots,
        values: (options.value_mb as u64) << 20,
        sieve: (options.sieve_mb as u64) << 20,
        code: CODE_CACHE as u64,
        jit: if options.jit > 0 { (options.jit_mb as u64) << 20 } else { 0 },
        memo: (options.memo_mb as u64) << 20,
        fetches: true,
        rpc: serving.map_or(0, rpc_service::most_memory),
        l1: 0,
        txpool: if options.has_pool() { options.pool().most_memory() } else { 0 },
        peers: if serving.is_some() { elnet::serve::MOST_MEMORY as u64 } else { 0 },
        blocks_ahead: 0,
        blocks_kept: crate::chain::MOST_BYTES_KEPT as u64,
        may_use: options.memory_mb << 20,
    };
    memory::check(&wants).unwrap_or_else(|reason| halt::stop(&reason))
}

fn next_event(inbox: &Receiver<Event>, patience: Duration) -> Option<Event> {
    if patience.is_zero() {
        return match inbox.try_recv() {
            Ok(event) => Some(event),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => None,
        };
    }
    match inbox.recv_timeout(patience) {
        Ok(event) => Some(event),
        Err(RecvTimeoutError::Timeout) => None,
        Err(RecvTimeoutError::Disconnected) => {
            std::thread::sleep(patience);
            None
        }
    }
}

fn constants_of(config: &EthereumConfig) -> Constants {
    let Some((network, name)) = consensus::network_of(config.chain_id) else {
        return Constants {
            name: "private",
            genesis_time: config.genesis_time,
            genesis_validators_root: [0; 32],
            genesis_fork_version: [0; 4],
            seconds_per_slot: 12,
            slots_per_epoch: 32,
            chain_id: config.chain_id,
            deposit_contract: config.deposit_contract,
        };
    };
    Constants {
        name,
        genesis_time: network.genesis_time,
        genesis_validators_root: network.genesis_validators_root,
        genesis_fork_version: network.forks.first().map_or([0; 4], |fork| fork.version),
        seconds_per_slot: network.slot_ms / 1000,
        slots_per_epoch: network.preset.slots_per_epoch,
        chain_id: config.chain_id,
        deposit_contract: config.deposit_contract,
    }
}

fn trusted(options: &mut Options) -> Option<Trust> {
    if !options.genesis.is_empty() || (options.checkpoints.is_empty() && !options.engine_listen.is_empty()) {
        return None;
    }
    let (network, _) = consensus::network_of(config_of(&options.network).chain_id)?;
    let slot = unix_seconds().saturating_sub(network.genesis_time) * 1000 / network.slot_ms;
    let (trust, roots) = Trust::read(&options.datadir, &options.checkpoints, network.preset.slots_per_epoch, slot).unwrap_or_else(|reason| halt::stop(&reason));
    options.checkpoints = roots;
    if options.checkpoints.is_empty() { None } else { Some(trust) }
}

fn start_full(options: &Options, config: &EthereumConfig, events: &Sender<Event>) -> Option<Arc<Full>> {
    let (network, name) = consensus::network_of(config.chain_id).filter(|_| options.full_consensus)?;
    let api = if options.beacon_listen.is_empty() { None } else { Some(rpc_service::parse_listen(&options.beacon_listen)) };
    let wish = Wish { network, name, chain_id: config.chain_id, folder: format!("{}/beacon", options.datadir), sources: options.checkpoint_states.clone(), blocks_from: String::new(), port: options.chain_port, peers: options.chain_peers, api, statics: Vec::new() };
    let events = events.clone();
    Some(Arc::new(Full::start(wish, Some(Box::new(move |sight| drop(events.send(Event::Sight(sight)))))).unwrap_or_else(|reason| halt::stop(&reason))))
}

fn start_consensus(options: &Options, config: &EthereumConfig, trust: Trust, orders: Receiver<blob_fetch::Order>, events: Sender<Event>, full: Option<Arc<Full>>) -> Consensus {
    let Some((network, _)) = consensus::network_of(config.chain_id) else { halt::stop("--checkpoint: the beacon chain of this network is not known") };
    let settings = lightclient::Settings { network, checkpoints: options.checkpoints.clone(), bootnodes: consensus::bootnodes_of(config.chain_id), target_peers: options.beacon_peers, payloads: true, discovery: true };
    Consensus::start(settings, random(), options.beacon_port, orders, trust, Box::new(move |sight| {
        if let Some(full) = &full {
            full.hear(&sight);
        }
        drop(events.send(Event::Sight(sight)));
    }))
    .unwrap_or_else(|reason| halt::stop(&reason))
}

fn peer_settings(options: &Options, config: &EthereumConfig) -> peers::Settings {
    peers::Settings { serve_mbit: options.serve_mbit, serve_threads: options.serve_threads, ..peers::Settings::of(config, &options.datadir, options.p2p_port, options.peers) }
}

fn start_peers(options: &Options, config: &EthereumConfig, events: Sender<Event>, serving: Option<rpc_service::Serving>, pool: Option<&PoolSide>) -> Peers {
    let mut settings = peer_settings(options, config);
    settings.serving = serving;
    settings.pool = pool.map(|pool| Arc::new(ForPeers(pool.door.clone())) as Arc<dyn tx_gossip::Pool>);
    Peers::start(settings, Box::new(move |found| drop(events.send(Event::Found(found))))).unwrap_or_else(|reason| halt::stop(&reason))
}

fn snap_sync_first(options: &Options, inbox: &Receiver<Event>) {
    let config: &'static EthereumConfig = Box::leak(Box::new(config_of(&options.network)));
    let now = unix_seconds();
    if let Some(fork) = config.amsterdam.filter(|fork| now < *fork) {
        halt::stop(&format!("the first sync needs the access lists that blocks of {} have from the Amsterdam fork on, in {} hours", options.network, (fork - now).div_ceil(3600)));
    }
    let settings = snap_sync::Settings {
        datadir: options.datadir.clone(),
        config,
        workers: options.workers,
        pool_mb: options.pool_mb,
        arena_mb: options.arena_mb,
        blocks: SNAP_BLOCKS,
        history_gb: if options.rpc_listen.is_empty() { 0 } else { options.rpc_history_gb },
    };
    snap_sync::run(settings, peer_settings(options, config), inbox);
}

#[derive(Default)]
struct Aim {
    head: Option<B256>,
    safe: Option<B256>,
    finalized: Option<B256>,
    chosen_at: u64,
    quest: Option<B256>,
    quest_ended: u64,
    refused: Option<B256>,
}

struct Runner {
    chain: Chain,
    pool: Option<Arc<PoolSide>>,
    peers: Option<Peers>,
    aim: Aim,
    counts: (usize, usize),
    heard: (u64, u64),
    filled: Option<Sender<(u64, u64)>>,
    full: Option<Sender<beacon_chain::Event>>,
    told_at: u64,
    told: String,
}

impl Runner {
    fn seek(&mut self, head: &B256) {
        let Some(peers) = &self.peers else { return };
        let target = self.chain.gap(head).map_or(*head, |mark| mark.hash);
        if self.aim.quest == Some(target) || now_ns() < self.aim.quest_ended {
            return;
        }
        self.aim.quest = Some(target);
        let (known, lowest) = self.chain.known();
        peers.order(peers::Order::Fetch { target, known, lowest });
    }

    fn pursue(&mut self) -> Result<(), String> {
        let Some(head) = self.aim.head else { return Ok(()) };
        let finalized = self.aim.finalized.filter(|hash| self.chain.holds(hash)).unwrap_or(ZERO);
        let safe = self.aim.safe.filter(|hash| self.chain.holds(hash)).unwrap_or(finalized);
        let before = self.chain.head();
        let choice = self.chain.choose(&head, &safe, &finalized)?;
        if let (Some(pool), Choice::Valid | Choice::Syncing) = (&self.pool, &choice) {
            pool.follows(choice == Choice::Valid);
        }
        match choice {
            Choice::Valid => {
                self.judge(head, forkchoice::Verdict::Valid);
                self.moved(before.number);
            }
            Choice::Syncing => self.seek(&head),
            Choice::Apart => {
                let _ = self.chain.choose(&head, &ZERO, &ZERO)?;
                self.moved(before.number);
            }
            Choice::Invalid(blame) => {
                self.judge(head, forkchoice::Verdict::Invalid(blame.latest));
                if self.aim.refused.replace(head) != Some(head) {
                    halt::say(&format!("E\tconfirmed_block_refused\t0x{}\t{}\tthe validators follow a block that this node finds wrong", hex(&head), blame.reason));
                }
            }
            Choice::TooDeep => {
                if self.aim.refused.replace(head) != Some(head) {
                    halt::say(&format!("E\treorg_too_deep\t0x{}\tthe chain has turned below the blocks that can be undone", hex(&head)));
                }
            }
        }
        Ok(())
    }

    fn judge(&self, hash: B256, verdict: forkchoice::Verdict) {
        if let Some(full) = &self.full {
            let _ = full.send(beacon_chain::Event::Judged(hash, verdict));
        }
    }

    fn moved(&mut self, from: u64) {
        let head = self.chain.head();
        let time = self.chain.time_of(&head.hash).unwrap_or(0);
        if let Some(peers) = &self.peers {
            peers.order(peers::Order::Head { number: head.number, hash: head.hash, time });
        }
        if let Some(filled) = &self.filled {
            let _ = filled.send((from.min(head.number), head.number));
        }
    }

    fn take(&mut self, payload: Payload) -> Result<Verdict, String> {
        let (number, hash) = (payload.number, payload.hash);
        let known = self.chain.holds(&hash);
        let verdict = self.chain.take(payload)?;
        match &verdict {
            Verdict::Valid if !known => {
                let split = self.chain.last;
                println!(
                    "B\t{}\t0x{}\tdecode_us={}\texecute_us={}\troot_us={}\treads_us={}\tcommit_us={}",
                    number,
                    hex(&hash),
                    split.decode / 1000,
                    split.execute / 1000,
                    split.root / 1000,
                    split.reads / 1000,
                    split.commit / 1000
                );
            }
            Verdict::Invalid(blame) => halt::say(&format!("E\tinvalid_block\t{}\t0x{}\t{}", number, hex(&hash), blame.reason)),
            _ => {}
        }
        match &verdict {
            Verdict::Valid => self.judge(hash, forkchoice::Verdict::Valid),
            Verdict::Invalid(blame) => self.judge(hash, forkchoice::Verdict::Invalid(blame.latest)),
            Verdict::Syncing => {}
        }
        Ok(verdict)
    }

    fn is_led(&self) -> bool {
        self.aim.chosen_at != 0 && now_ns() < self.aim.chosen_at + LED_NS
    }

    fn see(&mut self, sight: Sight) -> Result<(), String> {
        match sight {
            Sight::Head(lightclient::HeadEvent::Payload { hash, header, body, bal }) => {
                let Ok(fields) = types::decode_header(&header).map(|header| (header.number, header.parent_hash)) else { return Ok(()) };
                let list = if bal.is_empty() { None } else { Some(bal) };
                self.heard.1 += 1;
                let (arrived, known) = (now_ns(), self.chain.holds(&hash));
                let verdict = self.take(Payload { number: fields.0, hash, parent: fields.1, header, body, list })?;
                committed(arrived, known, &verdict);
                if self.aim.head == Some(hash) {
                    self.pursue()?;
                }
            }
            Sight::Chosen { head, safe, finalized } => {
                let known = |hash: B256| Some(hash).filter(|hash| *hash != ZERO);
                self.aim.chosen_at = now_ns();
                (self.aim.head, self.aim.safe, self.aim.finalized) = (known(head), known(safe), known(finalized));
                self.pursue()?;
            }
            Sight::Head(lightclient::HeadEvent::Confirmed(_) | lightclient::HeadEvent::Revealed(_) | lightclient::HeadEvent::Finalized(_)) if self.is_led() => {}
            Sight::Head(lightclient::HeadEvent::Confirmed(head) | lightclient::HeadEvent::Revealed(head)) => {
                self.aim.head = Some(head.hash);
                self.pursue()?;
            }
            Sight::Head(lightclient::HeadEvent::Finalized(last)) => {
                self.aim.finalized = Some(last.hash);
                self.pursue()?;
            }
            Sight::Contradiction if self.is_led() => {}
            Sight::Contradiction => self.aim = Aim::default(),
            Sight::Peers(count) => self.counts.1 = count,
        }
        Ok(())
    }

    fn find(&mut self, found: Found) -> Result<(), String> {
        match found {
            Found::Blocks(blocks) => {
                let count = blocks.len();
                self.heard.0 += count as u64;
                let mut last = None;
                for block in blocks {
                    let hash = block.hash;
                    if self.take(block)? != Verdict::Valid {
                        if let Some(peers) = &self.peers {
                            peers.order(peers::Order::Forget);
                        }
                        self.end_quest(TRY_AGAIN_NS);
                        break;
                    }
                    last = Some(hash);
                }
                if let Some(peers) = &self.peers {
                    peers.taken(count);
                }
                if let Some(last) = last.filter(|_| self.aim.quest.is_some()) {
                    let before = self.chain.head();
                    let (safe, finalized) = self.chain.proven();
                    let hash_of = |mark: Option<crate::chain::Mark>| mark.map_or(ZERO, |mark| mark.hash);
                    if self.chain.choose(&last, &hash_of(safe), &hash_of(finalized))? == Choice::Valid {
                        self.moved(before.number);
                    }
                }
            }
            Found::End(target, fate) if self.aim.quest == Some(target) => {
                self.end_quest(if fate == Fate::Done { 0 } else { TRY_AGAIN_NS });
                match fate {
                    Fate::TooFar => halt::say("E\ttoo_far_behind\tthe confirmed head is too many blocks away: remove the data directory and sync again"),
                    Fate::Apart => halt::say(&format!("E\tapart\t0x{}\tthe confirmed head does not descend from a block that this node still has", hex(&target))),
                    _ => self.pursue()?,
                }
            }
            Found::End(..) => {}
            Found::Peers(count) => self.counts.0 = count,
        }
        Ok(())
    }

    fn end_quest(&mut self, rest: u64) {
        self.aim.quest = None;
        self.aim.quest_ended = if rest == 0 { 0 } else { now_ns() + rest };
    }

    fn answer(&mut self, calls: EngineCalls) -> Result<(), String> {
        let before = self.chain.head();
        let mut unknown = None;
        let mut failed = None;
        let chain = &mut self.chain;
        let pool = self.pool.as_deref();
        let answer = calls.answer(|request| {
            let told = match request {
                Request::NewEthereumPayload(payload) => new_payload(chain, payload),
                Request::EthereumForkchoice(wish) => {
                    let head = wish.state.head_block_hash;
                    let told = forkchoice(chain, wish, pool);
                    if matches!(&told, Ok(Told::Forkchoice(standing, _)) if standing.status == Status::Syncing) {
                        unknown = Some(head);
                    }
                    told
                }
                _ => Ok(Told::Elsewhere),
            };
            told.unwrap_or_else(|reason| {
                failed = Some(reason);
                Told::Error(jsonrpc::INTERNAL_ERROR)
            })
        });
        self.chain.answer(answer);
        if let Some(reason) = failed {
            return Err(reason);
        }
        if let Some(head) = unknown {
            self.aim.head = Some(head);
            self.seek(&head);
        }
        if self.chain.head() != before {
            self.aim.head = None;
            self.moved(before.number);
        }
        Ok(())
    }

    fn turn(&mut self, inbox: &Receiver<Event>, busy: bool) -> Result<bool, String> {
        let patience = if busy || self.chain.has_work() { Duration::ZERO } else { Duration::from_millis(IDLE_MS) };
        match next_event(inbox, patience) {
            Some(Event::Engine(calls)) => self.answer(calls)?,
            Some(Event::Sight(sight)) => self.see(sight)?,
            Some(Event::Found(found)) => self.find(found)?,
            None if self.chain.has_work() => {
                let _ = self.chain.work()?;
                if !self.chain.has_work() {
                    self.pursue()?;
                }
            }
            None => {
                self.tell();
                return Ok(chores(&mut self.chain.run));
            }
        }
        self.tell();
        Ok(true)
    }

    fn tell(&mut self) {
        let now = now_ns();
        if now < self.told_at + TELL_EVERY_NS {
            return;
        }
        self.told_at = now;
        if let Some(pool) = &self.pool {
            metrics::pool(&pool.door.status(), pool.maker.counts());
        }
        metrics::compiled();
        metrics::fetched(self.heard.0);
        if self.aim.head.is_some() || self.counts.1 > 0 {
            metrics::gossip(self.counts.1, self.heard.1);
        }
        let (head, (safe, finalized)) = (self.chain.head(), self.chain.proven());
        let number = |mark: Option<crate::chain::Mark>| mark.map_or(String::from("-"), |mark| mark.number.to_string());
        let line = format!(
            "T\thead={}\ttime={}\tsafe={}\tfinalized={}\tpeers={}\tbeacon_peers={}\twaiting={}\tsyncing={}",
            head.number,
            self.chain.time_of(&head.hash).unwrap_or(0),
            number(safe),
            number(finalized),
            self.counts.0,
            if self.full.is_some() { crate::beacon_metrics::peers() } else { self.counts.1 as u64 },
            self.chain.waits(),
            u8::from(self.aim.quest.is_some())
        );
        if line != self.told {
            println!("{}", line);
            self.told = line;
        }
    }
}

fn start_filling(fetch: Arc<BlobFetch>) -> Sender<(u64, u64)> {
    let (sender, inbox): (Sender<(u64, u64)>, Receiver<(u64, u64)>) = channel();
    let work = move || {
        while let Ok((from, to)) = inbox.recv() {
            let mut waits = 0;
            while fetch.blocks.newest() < to && waits < 100 {
                std::thread::sleep(Duration::from_millis(20));
                waits += 1;
            }
            for number in from.max(1) - 1..to {
                let _ = fetch.fill(number);
            }
        }
    };
    let _ = std::thread::Builder::new().name(String::from("blobs")).spawn(work).unwrap_or_else(|error| halt::stop(&format!("blob thread {}", error)));
    sender
}

pub fn main(args: Vec<String>) {
    let mut options = Options::read(args);
    sysraw::signal::block(&STOP_SIGNALS).unwrap_or_else(|error| halt::stop(&format!("signal mask {:?}", error)));
    if !options.metrics_listen.is_empty() {
        metrics::serve(&options.metrics_listen).unwrap_or_else(|reason| halt::stop(&reason));
    }
    start_jit(options.jit, options.jit_mb);
    if options.datadir.is_empty() {
        halt::stop("--datadir names the directory of the node");
    }
    std::fs::create_dir_all(&options.datadir).unwrap_or_else(|error| halt::stop(&format!("{}: {}", options.datadir, error)));
    claim(&[&options.datadir]);
    rake_the_heap();
    let (events, inbox): (Sender<Event>, Receiver<Event>) = channel();
    let (orders, asked) = channel();
    let mut asked = trusted(&mut options).map(|trust| (trust, asked));
    let (mut consensus, mut full) = (None, None);
    let serving = if options.rpc_listen.is_empty() { None } else { Some(rpc_config(&options)) };
    if options.genesis.is_empty() && snap_sync::is_needed(&options.datadir) {
        plan(&options, (options.state_trie_mb as u64) << 20, serving.as_ref());
        if asked.is_none() || options.peers == 0 {
            halt::stop(&format!("{} holds no state of {} yet. Snap sync fetches it from peers, and needs --checkpoint to know which chain to follow", options.datadir, options.network));
        }
        full = start_full(&options, &config_of(&options.network), &events);
        consensus = asked.take().map(|(trust, asked)| start_consensus(&options, &config_of(&options.network), trust, asked, events.clone(), full.clone()));
        snap_sync_first(&options, &inbox);
    }
    let mut start = start_of(&options);
    let plan = plan(&options, roots_on_disk(&options, &start), serving.as_ref());
    println!("{}\tcode_pages={}", plan.line, memory::widen_code());
    options.arena_mb = (plan.arena >> 20) as usize;
    granary::allow_idle(plan.idle as usize);
    let mut run = open(&options, &start);
    let mut pool = None;
    let rpc = serving.map(|serving| {
        let ip = serving.listen_ip;
        let mut rpc = serve(&mut run, &mut start, serving);
        run.proof_files = rpc.proof_files();
        if run.proof_files.is_some() {
            run.roots.keep_olds();
        }
        pool = Some(rpc.open_pool(start.config, options.pool(), start.header.clone()).unwrap_or_else(|reason| halt::stop(&reason)));
        println!("I\trpc\tlistening\t{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], rpc.port());
        if !options.engine_listen.is_empty() {
            let (ip, port) = rpc_service::parse_listen(&options.engine_listen);
            let secret = std::fs::read(&options.engine_jwt).unwrap_or_else(|error| halt::stop(&format!("--engine-jwt {}: {}", options.engine_jwt, error)));
            let secret = jwt::parse_secret(&secret).unwrap_or_else(|_| halt::stop("--engine-jwt: the file must hold 32 bytes in hex"));
            let events = events.clone();
            let port = rpc.open_engine(ip, port, secret, Box::new(move |calls| drop(events.send(Event::Engine(calls))))).unwrap_or_else(|reason| halt::stop(&reason));
            println!("I\tengine\tlistening\t{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port);
        }
        rpc
    });
    if rpc.is_none() && !(options.engine_listen.is_empty() && options.beacon_listen.is_empty()) {
        halt::stop("--engine-listen and --beacon-listen need --rpc-listen");
    }
    let mut beacon = None;
    let mut filled = None;
    let mut shelf = None;
    if let (false, Some(rpc)) = (options.beacon_listen.is_empty(), &rpc) {
        let (ip, port) = rpc_service::parse_listen(&options.beacon_listen);
        let constants = constants_of(start.config);
        let store = Arc::new(BlobStore::open(&format!("{}/blobs", options.datadir), options.blob_gb << 30).unwrap_or_else(|reason| halt::stop(&reason)));
        let fetch = Arc::new(BlobFetch {
            blocks: rpc.blocks(),
            store: Some(Arc::clone(&store)),
            orders: Mutex::new(orders),
            clock: blob_fetch::Clock { genesis_time: constants.genesis_time, seconds_per_slot: constants.seconds_per_slot },
            inboxes: if options.all_blobs || consensus::network_of(start.config.chain_id).is_none() { None } else { Some(blob_fetch::inboxes_on(start.config.chain_id)) },
        });
        filled = Some(start_filling(Arc::clone(&fetch)));
        let blobs = Shelf { store: Some(store), library: Box::new(fetch) };
        if options.full_consensus && (full.is_some() || asked.is_some()) && consensus::network_of(start.config.chain_id).is_some() {
            shelf = Some(blobs);
        } else {
            let door = Beacon::start(ip, port, constants, blobs).unwrap_or_else(|reason| halt::stop(&reason));
            println!("I\tbeacon\tlistening\t{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], door.port());
            beacon = Some(door);
        }
    }
    if let Some((trust, asked)) = asked {
        full = start_full(&options, start.config, &events);
        consensus = Some(start_consensus(&options, start.config, trust, asked, events.clone(), full.clone()));
    }
    if let (Some(full), Some(shelf)) = (&full, shelf) {
        let _ = full.shelf.set(shelf);
    }
    let peers = if options.peers == 0 { None } else { Some(start_peers(&options, start.config, events.clone(), rpc.as_ref().map(|rpc| rpc.serving()), pool.as_deref())) };
    let mut chain = Chain::new(run, start.config, start.header.clone(), options.workers);
    if let Some(rpc) = rpc {
        chain.serve(rpc);
    }
    println!("I\tready\t{}\t0x{}", start.number, hex(&start.head));
    let mut runner = Runner { chain, pool, peers, aim: Aim::default(), counts: (0, 0), heard: (0, 0), filled, full: full.as_ref().map(|full| full.events.clone()), told_at: 0, told: String::new() };
    let mut busy = true;
    loop {
        if let Some(signal) = asked_to_stop() {
            println!("I\tstopping\tsignal={}", signal);
            break;
        }
        if halt::asked() {
            break;
        }
        busy = runner.turn(&inbox, busy).unwrap_or_else(|reason| halt::stop(&reason));
    }
    if let Some(beacon) = beacon.as_mut() {
        beacon.stop();
    }
    if let Some(consensus) = consensus.as_mut() {
        consensus.stop();
    }
    if let Some(full) = &full {
        full.stop();
    }
    if let Some(peers) = runner.peers.as_mut() {
        peers.stop();
    }
    let (counts, head) = (runner.chain.counts, runner.chain.head());
    runner.chain.close().unwrap_or_else(|reason| halt::stop(&reason));
    report_engine();
    println!("F\tethereum\thead={}\texecuted={}\trefused={}\tundone={}\tredone={}", head.number, counts.executed, counts.refused, counts.undone, counts.redone);
}
