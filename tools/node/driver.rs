#[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
compile_error!("sidewinder runs on x86-64 Linux only: its store uses io_uring and its JIT emits x86-64 code");

macro_rules! write_line {
    ($out:expr, $($part:tt)*) => {{
        let line = format!("{}\n", format_args!($($part)*));
        $crate::halt::write_line(&mut $out, &line);
    }};
}

macro_rules! println {
    ($($part:tt)*) => { $crate::say::figures(&mut std::io::stdout(), &format!($($part)*)) };
}

macro_rules! eprintln {
    ($($part:tt)*) => { $crate::say::figures(&mut std::io::stderr(), &format!($($part)*)) };
}

macro_rules! news {
    ($($part:tt)*) => { $crate::say::news(&format!($($part)*)) };
}

mod aides;
#[macro_use]
mod beacon_say;
mod beacon_chain;
mod beacon_checks;
mod beacon_exec;
mod beacon_full;
mod beacon_metrics;
mod beacon_net;
mod beacon_node;
mod beacon_serve;
#[cfg(test)]
mod beacon_tests;
mod checkpoint;
mod chain;
mod feeds;
mod fees;
#[cfg(engine_fixtures)]
mod made_chain;
mod consensus;
mod base_pool;
mod engine;
#[cfg(engine_fixtures)]
mod engine_fixtures;
mod ethereum;
mod ground;
mod guide;
mod halt;
mod archive;
mod past;
mod peers;
mod pool;
mod history;
mod keeper;
mod l1;
mod l1_net;
#[cfg(engine_fixtures)]
mod l1_feed;
mod machine;
mod memory;
mod metrics;
mod network;
mod rpc_service;
mod serve;
mod tx_gossip;
#[cfg(engine_fixtures)]
mod sync_check;
#[cfg(engine_fixtures)]
mod tx_check;
#[cfg(engine_fixtures)]
mod serve_check;
mod snap_sync;
mod recent;
mod run;
mod saver;
mod say;
#[cfg(any(test, engine_fixtures))]
mod recorded;
#[cfg(any(test, engine_fixtures))]
use recorded::{ReplayDrill, run_replay_chain};
mod options;
mod blob_fetch;
mod stride;
mod tracing;
mod worker;

#[cfg(not(feature = "rattle"))]
#[global_allocator]
static HEAP: granary::Heap = granary::Heap;

use coil::Leaves as _;
use keyed::HashMap;

use elnet::{Config, Event, Node};
use evm::{AccountInfo, Address};
use evm::B256;
#[cfg(any(test, engine_fixtures))]
use evm::KECCAK_EMPTY;
use executor::Senders;
use node::Failure;
use node::Overlay;
use node::BlockReport;
use node::ExecHeader;
use u256::U256;

use guide::{Guide, Shelf, View};
use halt::OrStop;
use run::*;

#[cfg(engine_fixtures)]
fn picks_by_arrival(name: &str) -> bool {
    match name {
        "tip" => false,
        "insertion" => true,
        other => halt::stop(&format!("unknown order {}, there is tip and insertion", other)),
    }
}

fn natives_for(config: &chainspec::ChainConfig, timestamp: u64) -> Natives {
    forge::Compiled { inner: native::BaseNatives::for_chain(config, timestamp), engine: FORGE.get().and_then(forge::Forge::engine) }
}

pub const FAR_GOSSIP: u64 = 4096;

const INDEPENDENT: usize = 3;
const PUBLIC_PATIENCE_MS: u64 = 30_000;

const MESSAGE_PASSER: Address = [0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16];

const STRIDE_SPARES: usize = 1 << 16;
const STRIDE_GRAIN: usize = 1024;

type Book = keyed::HashMap<([u8; 4], u16), (clnet::PeerId, u64)>;

fn book_load(path: &str) -> Book {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines().filter_map(known_peer).map(|(place, peer, score)| (place, (peer, score / 2))).collect()
}

fn book_ranked(book: &Book) -> Vec<(([u8; 4], u16), clnet::PeerId, u64)> {
    let mut ranked: Vec<(([u8; 4], u16), clnet::PeerId, u64)> = book.iter().map(|(key, value)| (*key, value.0, value.1)).collect();
    ranked.sort_by(|left, right| right.2.cmp(&left.2).then(left.0.cmp(&right.0)));
    ranked.truncate(32);
    ranked
}

fn book_save(path: &str, book: &Book) {
    let mut text = String::new();
    for ((ip, port), peer, score) in book_ranked(book) {
        if score > 0 {
            text.push_str(&format!("{}.{}.{}.{} {} {} {}\n", ip[0], ip[1], ip[2], ip[3], port, hex(&peer.0), score));
        }
    }
    let _ = write_atomic(path, text.as_bytes());
}

fn known_peer(line: &str) -> Option<(([u8; 4], u16), clnet::PeerId, u64)> {
    let mut fields = line.split(' ');
    let (address, port, raw, score) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?);
    if fields.next().is_some() {
        return None;
    }
    let peer = clnet::PeerId(bytes_of(raw)?.try_into().ok()?);
    Some(((address.parse::<std::net::Ipv4Addr>().ok()?.octets(), port.parse().ok()?), peer, score.parse().ok()?))
}

#[derive(Clone)]
struct Item {
    number: u64,
    hash: B256,
    parent_hash: B256,
    header: Vec<u8>,
    body: std::sync::Arc<Vec<u8>>,
    transaction_count: usize,
    received_ms: u64,
    slot_ms: u64,
    vouched: bool,
    supplier: u64,
    signers: Option<std::sync::Arc<node::Signers>>,
}

impl Item {
    fn senders(&self) -> Option<Vec<Address>> {
        self.signers.as_ref()?.ready()
    }
}

fn failure_label(failure: Failure) -> String {
    match failure {
        Failure::Body => "body undecodable".to_string(),
        Failure::Execution(error) => format!("execution error tx {} {:?}", error.transaction_index, error.error),
    }
}

struct GenesisStart {
    chain: &'static chainspec::ChainConfig,
    header: Vec<u8>,
    hash: B256,
    timestamp: u64,
    files: Planted,
}

fn genesis_start(text: &[u8], datadir: &str, block_time: u64) -> GenesisStart {
    let genesis = genesis::decode(text).or_stop("genesis json");
    let header = genesis.encoded_header();
    let hash = keccak::keccak256(header.as_slice());
    let files = plant(datadir, &genesis.accounts, &hash, genesis.timestamp, genesis.config.chain_id);
    let chain = match chainspec::chain_config_by_id(genesis.config.chain_id) {
        Some(known) => {
            assert_eq!(hash, known.genesis_l2_hash, "the genesis file does not hash to this chain's genesis block");
            known
        }
        None => {
            let mut config = genesis.config;
            config.block_time = block_time;
            Box::leak(Box::new(config))
        }
    };
    GenesisStart { chain, header, hash, timestamp: genesis.timestamp, files }
}

enum Derived {
    Block(Item),
    Refused(String),
}

fn derived_block(run: &mut CoilRun, chain: &chainspec::ChainConfig, parent: &derive::Step, attributes: &derive::PayloadAttributes) -> Result<Derived, String> {
    let header = node::parse_header(parent.header.as_slice()).ok_or("parent header undecodable")?;
    let natives = natives_for(chain, attributes.timestamp);
    let parent_header = engine::parent_of(&parent.hash, &header);
    let config = &attributes.system_config;
    let params = u64::from(config.eip1559_denominator) << 32 | u64::from(config.eip1559_elasticity);
    let (eip1559_denominator, eip1559_elasticity) = engine::fee_params(chain, attributes.timestamp, Some(params.to_be_bytes()));
    let transactions: Vec<&[u8]> = attributes.transactions.iter().map(|raw| raw.as_slice()).collect();
    let wanted = builder::PayloadAttributes {
        timestamp: attributes.timestamp,
        prev_randao: attributes.prev_randao,
        fee_recipient: chain.sequencer_fee_vault,
        gas_limit: config.gas_limit,
        eip1559_denominator,
        eip1559_elasticity,
        min_base_fee: config.min_base_fee,
        parent_beacon_block_root: Some(attributes.parent_beacon_block_root),
        sequencer_transactions: transactions.as_slice(),
    };
    let witness = std::cell::Cell::new(None);
    let state = Overlay::new(follow::CoilBacking::watched(&mut run.store, run.recent.hashes(), &witness));
    let site = builder::Site { config: chain, parent: &parent_header, attributes: &wanted, data: builder::DataLimits::default() };
    let outcome = builder::derive(&site, state, &natives);
    if let Some(error) = witness.take() {
        return Err(format!("derived block read {:?}", error));
    }
    let (block, state) = match outcome {
        Ok(built) => (built.block, built.state),
        Err(builder::BuildError::SequencerTransaction { index, error }) => return Ok(Derived::Refused(format!("transaction {} {:?}", index, error))),
        Err(error) => return Err(format!("derived block {:?}", error)),
    };
    let mut sealed = block.header;
    let prior = run.roots.root();
    let sealing = seal_roots(run, &state, sealed.number);
    roots_revert(run, &state, sealed.number - 1, &prior);
    (sealed.state_root, sealed.withdrawals_root) = (sealing.root, sealing.withdrawals);
    let mut raw = Vec::new();
    sealed.header().encode(&mut raw);
    Ok(Derived::Block(Item {
        number: sealed.number,
        hash: keccak::keccak256(raw.as_slice()),
        parent_hash: parent.hash,
        header: raw,
        body: std::sync::Arc::new(engine::block_body(transactions.as_slice())),
        transaction_count: transactions.len(),
        received_ms: 0,
        slot_ms: 0,
        vouched: true,
        supplier: 0,
        signers: None,
    }))
}

struct Sealing {
    root: B256,
    withdrawals: B256,
    rooted: u64,
    changes: coil::ChangeSet,
}

fn seal_roots(run: &mut CoilRun, state: &evm::StateDiff, number: u64) -> Sealing {
    let mut changes = coil::ChangeSet::new();
    follow::changes_from_diff(state, &mut changes);
    let root = run.roots.apply(&mut run.store, &mut changes, number).or_stop("state root of a payload");
    let withdrawals = passer_root(run);
    Sealing { root, withdrawals, rooted: now_ns(), changes }
}

fn passer_root(run: &mut CoilRun) -> B256 {
    run.roots.warm_storage(&mut run.store, &keccak::keccak256(&MESSAGE_PASSER)).or_stop("storage root of the message passer")
}

fn coil_block(run: &mut CoilRun, chain: &chainspec::ChainConfig, header: &ExecHeader, block: &Item, senders: Senders) -> Result<(BlockReport, evm::StateDiff), Refused> {
    let _reading = run.store.read_undisturbed();
    let (report, diff, matched) = coil_check(run, chain, header, &block.hash, node::Body::Encoded(&block.body), senders)?;
    run.keep(block.number, &block.header, Some(Body::new(&block.body, report.receipts.iter().map(|receipt| (receipt.deposit_nonce, receipt.deposit_receipt_version)))));
    coil_store(run, header, &block.hash, matched, &[]);
    Ok((report, diff))
}

fn coil_check(run: &mut CoilRun, chain: &chainspec::ChainConfig, header: &ExecHeader, hash: &B256, body: node::Body, senders: Senders) -> Result<(BlockReport, evm::StateDiff, Matched), Refused> {
    begin_execution(run);
    let (began, workers, natives) = (now_ns(), run.parallel, natives_for(chain, header.timestamp));
    let executed = with_source(run, |crew, source| {
        let source = std::cell::RefCell::new(source);
        let result = follow::execute_parallel(chain, crew, &source, &natives, header, body, senders, workers);
        (result, source.into_inner())
    });
    let (report, diff, _) = executed.map_err(|failure| wrong(failure_label(failure)))?;
    if !report.verified() {
        return Err(wrong(format!("MISMATCH gas={}/{} receipts={} bloom={} blob_gas={} computed_receipts_root=0x{}", report.gas_used, header.gas_used, report.receipts_ok, report.bloom_ok, report.blob_gas_ok, hex(&report.computed_receipts_root))));
    }
    run.phase.execute = now_ns() - began;
    let changes = settle_root(run, chain, header, &diff, header.number - 1)?;
    let info = coil::BlockInfo { number: header.number, hash: *hash, parent_hash: header.parent_hash };
    Ok((report, diff, Matched { info, changes, prebuilt: false }))
}

fn settle_root(run: &mut CoilRun, chain: &chainspec::ChainConfig, header: &ExecHeader, diff: &evm::StateDiff, parent: u64) -> Result<coil::ChangeSet, Refused> {
    let began = now_ns();
    run.roots.ready();
    let mut changes = coil::ChangeSet::new();
    follow::changes_from_diff(diff, &mut changes);
    let prior = run.roots.root();
    let root = run.roots.apply(&mut run.store, &mut changes, header.number).or_stop("state root");
    if let Err(refused) = prove_root(run, chain, header, &root) {
        roots_revert(run, diff, parent, &prior);
        return Err(refused);
    }
    run.phase.root = now_ns() - began;
    Ok(changes)
}

fn prove_root(run: &mut CoilRun, chain: &chainspec::ChainConfig, header: &ExecHeader, root: &B256) -> Result<(), Refused> {
    if *root != header.state_root {
        return Err(wrong(format!("STATE ROOT MISMATCH computed 0x{} header 0x{}", hex(root), hex(&header.state_root))));
    }
    let claimed = header.withdrawals_root.filter(|_| chain.is_active(chainspec::Fork::Isthmus, header.timestamp));
    if claimed.is_some_and(|claimed| passer_root(run) != claimed) {
        return Err(wrong(String::from("the header's withdrawals root is not the message passer's storage root")));
    }
    Ok(())
}

fn rewind_shown(run: &mut CoilRun, raw: &[u8], rpc: Option<&rpc_service::RpcService>, (safe, finalized): (Option<u64>, Option<u64>)) -> Result<Anchor, String> {
    let header = node::parse_header(raw).ok_or("the header of the block to go back to cannot be read")?;
    let first_lsn = run.store.lsn() + 1;
    let mut undone = rpc.map(|_| follow::tail::UndoneChanges::new());
    rewind_to(run, raw, undone.as_mut())?;
    let head = Anchor { number: header.number, hash: run.store.head().hash, time: header.timestamp };
    if let (Some(svc), Some(undone)) = (rpc, undone) {
        let version = run.roots.take_olds().version;
        svc.rewind(rpc_service::Rewind { first_lsn, last_lsn: run.store.lsn(), hash: head.hash, header, header_rlp: Vec::new(), undone, version, hashes: run.recent.hashes().clone(), safe, finalized });
    }
    Ok(head)
}

const SYNCED_WITHIN: u64 = 50;
const HALTED: i32 = 3;

fn fitting(chain: &chainspec::ChainConfig, head: &Anchor, above: Option<&ExecHeader>, block: &Item) -> Result<ExecHeader, String> {
    let header = node::parse_header(&block.header).filter(|header| header.number == head.number + 1 && header.parent_hash == head.hash).ok_or("header undecodable")?;
    let fault = match above {
        Some(above) => node::header_fault(chain, above, &block.header),
        None => (head.time > header.timestamp).then_some(node::HeaderFault::Timestamp),
    };
    if let Some(fault) = fault {
        return Err(format!("header fault {:?}", fault));
    }
    let timely = node::transactions_of(&block.body).is_some_and(|transactions| derive::base_time_holds(chain, header.number, &transactions));
    if timely { Ok(header) } else { Err(String::from("wrong time deposit")) }
}

fn main() {
    halt::install();
    let mut words = std::env::args().skip(1);
    let command = words.next().unwrap_or_default();
    let words: Vec<String> = words.collect();
    if !matches!(command.as_str(), "run" | "check") {
        say::speak_in_lines();
    }
    match command.as_str() {
        "run" => start(options::read(words)),
        "check" => check(options::read(words)),
        "consensus" => beacon_node::main(words),
        "enode" => peers::print_enode(words),
        #[cfg(engine_fixtures)]
        "engine_fixtures" => engine_fixtures::main(words),
        #[cfg(engine_fixtures)]
        "sync_check" => sync_check::main(words),
        #[cfg(engine_fixtures)]
        "tx_check" => tx_check::main(words),
        #[cfg(engine_fixtures)]
        "serve_check" => serve_check::main(words),
        #[cfg(engine_fixtures)]
        "l1_feed" => l1_feed::main(words),
        "" | "--help" | "-h" => options::explain(),
        other => halt::stop(&format!("there is no command {}: see --help", other)),
    }
}

fn start(node: options::Node) {
    match node {
        options::Node::Base(base) => base_main(base),
        options::Node::Ethereum(options) => ethereum::main(options),
        #[cfg(engine_fixtures)]
        options::Node::Replay(base, recording) => play_recording(base, recording),
    }
}

fn check(node: options::Node) {
    let (home, needs, plan) = match node {
        options::Node::Base(mut base) => (base.shared.home.clone(), base_first_needs(&base), base_fit(&mut base)),
        options::Node::Ethereum(mut options) => (options.shared.home.clone(), ethereum::first_needs(&options), ethereum::fit(&mut options)),
        #[cfg(engine_fixtures)]
        options::Node::Replay(..) => halt::stop("a recording needs no check"),
    };
    if !machine::show(&home, needs, plan) {
        std::process::exit(1);
    }
}

type OpenHistory = Option<(std::sync::Arc<archive::Archive>, archive::Shelves)>;

struct BaseOrigin {
    config: Config,
    chain: &'static chainspec::ChainConfig,
    files: Planted,
    persist: String,
    genesis_header: Option<Vec<u8>>,
}

impl BaseOrigin {
    fn aim(&mut self, anchor: Anchor) {
        (self.config.head_number, self.config.head_hash, self.config.head_timestamp) = (anchor.number, anchor.hash, anchor.time);
    }

    fn restore_history(&mut self, run: &mut CoilRun, config: Option<&rpc_service::RpcConfig>) -> OpenHistory {
        let config = config?;
        let opened = open_history(run, &config.history_directory, self.chain.chain_id, config.history_disk_bytes);
        let head = run.store.head();
        if head.number != self.config.head_number {
            self.config.head_timestamp = run.recent.time(head.number).or_stop("the time of the newest block in the history");
        }
        (self.config.head_number, self.config.head_hash) = (head.number, head.hash);
        opened
    }
}

const FIRST_BASE_SYNC_GB: u64 = 20;
const FOLLOWER_UNDO_BLOCKS: usize = 1 << 14;

fn base_first_needs(base: &options::Base) -> Option<u64> {
    let kept = base.snapshot.is_some() || base.shared.genesis.is_some() || std::fs::exists(beside(&base.shared.home, "hashes")).unwrap_or(false);
    (!kept).then_some(FIRST_BASE_SYNC_GB)
}

fn base_tries(base: &options::Base) -> (String, String) {
    match &base.snapshot {
        Some(snapshot) => (snapshot.persist.clone(), snapshot.roots.clone()),
        None => (beside(&base.shared.home, "head"), beside(&base.shared.home, "roots")),
    }
}

fn base_main(mut base: options::Base) {
    let mut directories = vec![base.shared.home.as_str()];
    if let Some(snapshot) = &base.snapshot {
        directories.extend([directory_of(&snapshot.overlay), directory_of(&snapshot.persist)]);
    }
    machine::prepare(&directories, base_first_needs(&base));
    let plan = base_fit(&mut base).unwrap_or_else(|reason| halt::stop(&reason));
    start_process(&base.shared);
    memory::settle(&plan);
    let origin = base_origin(&base);
    match base.goal {
        options::Goal::Sequence(address) => sequence_base(&base, origin, address),
        options::Goal::Until(last) => sync_base(&base, origin, None, None, last),
        options::Goal::Follow => {
            base.shared.knobs.undo_blocks.get_or_insert(FOLLOWER_UNDO_BLOCKS);
            let access = open_l1(&base, origin.chain);
            let gossip = Gossip::open(&base, origin.chain);
            sync_base(&base, origin, Some(gossip), access, u64::MAX);
        }
    }
}

#[cfg(engine_fixtures)]
fn play_recording(mut base: options::Base, mut recording: options::Recording) {
    machine::prepare(&[&base.shared.home], None);
    let _ = base_fit(&mut base).unwrap_or_else(|reason| halt::stop(&reason));
    start_process(&base.shared);
    recording.drill.undo_blocks = base.shared.knobs.undo_blocks;
    let service = base_service(&base, &base.shared.sizes);
    run_replay_chain(&recording.chain, &base.shared.home, recording.count, base.shared.sizes.jobs, service, &recording.drill);
    report_engine();
}

fn base_origin(base: &options::Base) -> BaseOrigin {
    let mut config = Config::base_mainnet(&random(), &random());
    config.udp_port = Some(0);
    let mut origin = match &base.snapshot {
        Some(snapshot) => {
            claim_chain(&base.shared.home, base.network.chain().chain_id);
            base_snapshot(snapshot, base.network.chain(), config)
        }
        None => base_genesis(base, config),
    };
    if let Some((saved, _)) = Anchor::saved(&origin.persist) {
        origin.aim(saved);
        origin.files.hashes = format!("{}.hashes", origin.persist);
    } else if base.snapshot.is_some() {
        origin.aim(Anchor::last_of(&origin.files.hashes));
    }
    origin
}

fn aim_at_chain(config: &mut Config, chain: &chainspec::ChainConfig, hash: B256, timestamp: u64) {
    (config.head_hash, config.head_timestamp) = (hash, timestamp);
    (config.genesis_hash, config.genesis_timestamp) = (hash, timestamp);
    config.network_id = chain.chain_id;
    config.time_forks = chain.time_forks_after(timestamp);
}

fn base_genesis(base: &options::Base, mut config: Config) -> BaseOrigin {
    let text = match &base.shared.genesis {
        Some(path) => std::fs::read(path).or_stop(path),
        None => base.network.genesis().unwrap_or_else(|reason| halt::stop(&reason)),
    };
    let start = genesis_start(&text, &base.shared.home, base.tuning.block_time);
    aim_at_chain(&mut config, start.chain, start.hash, start.timestamp);
    BaseOrigin { config, chain: start.chain, files: start.files, persist: base_tries(base).0, genesis_header: Some(start.header) }
}

fn base_snapshot(snapshot: &options::Snapshot, chain: &'static chainspec::ChainConfig, mut config: Config) -> BaseOrigin {
    aim_at_chain(&mut config, chain, chain.genesis_l2_hash, chain.genesis_l2_time);
    let files = Planted { base: snapshot.coil.clone(), overlay: snapshot.overlay.clone(), roots: snapshot.roots.clone(), hashes: format!("{}.hashes", snapshot.coil) };
    BaseOrigin { config, chain, files, persist: snapshot.persist.clone(), genesis_header: None }
}

fn l1_directory(base: &options::Base) -> Option<String> {
    let directory = beside(&base.shared.home, "l1");
    let asked = !(base.shared.checkpoints.is_empty() && base.l1_peers.is_empty() && base.l1_beacon_peers.is_empty());
    let wanted = match base.goal {
        options::Goal::Follow => asked || std::fs::exists(&directory).unwrap_or(false),
        options::Goal::Until(_) | options::Goal::Sequence(_) if asked => halt::stop("--checkpoint and --l1-peer are for a node that follows the chain, not with --until or --engine-listen"),
        options::Goal::Until(_) | options::Goal::Sequence(_) => false,
    };
    wanted.then_some(directory)
}

fn open_l1(base: &options::Base, chain: &chainspec::ChainConfig) -> Option<std::sync::Arc<l1_net::Net>> {
    let settings = l1_net::Settings { directory: l1_directory(base)?, checkpoints: base.shared.checkpoints.clone(), fixed: base.l1_peers.clone(), fixed_beacon: base.l1_beacon_peers.clone() };
    Some(std::sync::Arc::new(l1_net::Net::start(chain, &settings).unwrap_or_else(|reason| halt::stop(&reason))))
}

const FETCH_AHEAD: u64 = 16384;
const RECOVERY_THREADS: usize = 2;

fn base_service(base: &options::Base, sizes: &memory::Sizes) -> Option<rpc_service::RpcConfig> {
    match base.goal {
        options::Goal::Sequence(_) => Some(rpc_service::RpcConfig::of(&base.shared, sizes, None)),
        options::Goal::Follow | options::Goal::Until(_) => base.shared.rpc.map(|listen| rpc_service::RpcConfig::of(&base.shared, sizes, Some(listen))),
    }
}

fn base_fit(base: &mut options::Base) -> Result<memory::Plan, String> {
    let (persist, roots) = base_tries(base);
    let roots_on_disk = memory::roots_on_disk(&persist, &roots);
    let state_pages = memory::pages_on_disk(match &base.snapshot {
        Some(snapshot) => [snapshot.coil.clone(), snapshot.overlay.clone()],
        None => ["base", "live"].map(|name| beside(&base.shared.home, name)),
    });
    let l1 = l1_directory(base).map_or(0, |_| l1_net::MOST_MEMORY);
    let (sizes, plan) = base.shared.asked.fit(memory::Kind::Base, |sizes| {
        let rpc = base_service(base, sizes).map_or(0, |config| rpc_service::most_memory(&config));
        let usual = memory::Wants { roots_on_disk, state_pages, rpc, l1, ..memory::Wants::of(sizes, base.shared.knobs.checkpoint_pages) };
        match base.goal {
            options::Goal::Sequence(_) => memory::Wants { fetches: false, ..usual },
            options::Goal::Follow | options::Goal::Until(_) => usual,
        }
    })?;
    base.shared.sizes = sizes;
    Ok(plan)
}

fn open_base(base: &options::Base, origin: &BaseOrigin) -> CoilRun {
    let anchor = Anchor { number: origin.config.head_number, hash: origin.config.head_hash, time: origin.config.head_timestamp };
    let mut run = coil_open(&origin.files, &origin.persist, anchor, &base.shared);
    match base.goal {
        options::Goal::Sequence(_) => {}
        options::Goal::Follow | options::Goal::Until(_) => run.scrub_from(random()),
    }
    run
}

fn start_base_rpc(run: &mut CoilRun, origin: &BaseOrigin, serving: rpc_service::RpcConfig, shelves: OpenHistory, saved: Option<&Kept>) -> rpc_service::RpcService {
    let genesis = origin.genesis_header.clone().filter(|_| origin.config.head_number == 0);
    let header_rlp = saved.map(|saved| saved.header.clone()).or(genesis);
    let initial = rpc_service::InitialBlock {
        number: origin.config.head_number,
        hash: origin.config.head_hash,
        header_rlp,
        body: saved.and_then(|saved| saved.body.clone()),
        hashes: run.recent.hashes().clone(),
    };
    rpc_service::RpcService::start(&mut run.store, run.roots.lookout(), network::Network::Base(origin.chain), initial, serving, shelves).or_stop("--rpc-listen")
}

fn sequence_header(origin: &BaseOrigin, archive: Option<&archive::Archive>) -> Kept {
    let (number, hash) = (origin.config.head_number, origin.config.head_hash);
    if let Some(header) = archive.and_then(|archive| archive.header_of(number, &hash)) {
        return Kept { header, body: None };
    }
    if let Some(saved) = Kept::saved(&origin.persist, &hash) {
        return saved;
    }
    let header = match &origin.genesis_header {
        Some(header) if number == 0 => Some(header.clone()),
        Some(_) | None => std::fs::read(format!("{}.header", origin.files.hashes)).ok(),
    };
    let header = header.filter(|header| keccak::keccak256(header) == hash).unwrap_or_else(|| {
        halt::stop(&format!("engine head header for block {} 0x{} is not on disk", number, hex(&hash)))
    });
    Kept { header, body: None }
}

fn sequence_server(base: &options::Base, engine: options::Address) -> http::Server {
    let shared = &base.shared;
    let secret = engine_secret(shared);
    let mut server = http::Server::new(16, usize::MAX);
    if let Some((ip, port)) = shared.rpc {
        let service = http::Service::Rpc(rpc_service::cors_of(shared));
        let limits = http::Limits { max_body_bytes: shared.knobs.rpc_max_body_mb.max(1) << 20, ..http::PUBLIC_LIMITS };
        let port = server.listen(ip, port, http::Policy { service, patience_millis: PUBLIC_PATIENCE_MS, ..http::Policy::public(limits) }).or_stop("--rpc-listen");
        news!("I\trpc\tlistening\t{}", place(ip, port));
    }
    let (ip, port) = engine;
    let port = server.listen(ip, port, http::Policy::engine(secret, http::DEFAULT_LIMITS)).or_stop("--engine-listen");
    news!("I\tengine\tlistening\t{}", place(ip, port));
    server
}

fn sequence_settings(base: &options::Base) -> engine::Settings {
    let tuning = &base.tuning;
    engine::Settings { workers: tuning.engine_workers.unwrap_or(base.shared.sizes.jobs), pool_count: base.shared.knobs.txpool_count, by_arrival: tuning.picks_by_arrival }
}

fn sequence_base(base: &options::Base, mut origin: BaseOrigin, address: options::Address) {
    let mut run = open_base(base, &origin);
    let config = rpc_service::RpcConfig::of(&base.shared, &base.shared.sizes, None);
    let shelves = origin.restore_history(&mut run, Some(&config));
    let saved = sequence_header(&origin, shelves.as_ref().map(|(archive, _)| &**archive));
    let service = start_base_rpc(&mut run, &origin, config, shelves, Some(&saved));
    let head = node::parse_header(&saved.header).or_stop("engine head header");
    if head.state_root != run.roots.root() || head.number != origin.config.head_number {
        halt::stop("engine head header does not match the store");
    }
    run.keep(origin.config.head_number, &saved.header, saved.body);
    let server = sequence_server(base, address);
    let parked = std::sync::Arc::clone(&run.parked);
    let (ends, mut inbox, outbox) = front::link(std::sync::Arc::new(move || parked.nudge())).or_stop("front link");
    let recoverers = std::thread::available_parallelism().map(|count| (count.get() / 2).clamp(1, 32)).unwrap_or(1);
    let pool_law = std::sync::Arc::new(std::sync::Mutex::new(engine::law_after(origin.chain, &head)));
    let desk = front::Front::new(ends, engine::Recoverer::new(std::sync::Arc::clone(&pool_law)), recoverers);
    let attending = std::thread::Builder::new().name("front".to_string()).spawn(move || engine::attend(server, desk)).or_stop("front thread");
    let mut serving = engine::Engine::new(&mut run, origin.chain, sequence_settings(base), service, (origin.config.head_hash, head), outbox, pool_law);
    drive_engine(&mut serving, &mut inbox, base.tuning.duration_ms);
    serving.close();
    let _ = attending.join();
    run.close();
    println!("F	engine	done");
}

fn drive_engine(engine: &mut engine::Engine<'_>, inbox: &mut front::Inbox, duration_ms: u64) {
    #[cfg(engine_fixtures)]
    if let Some(count) = std::env::var("SW_POOL_FILL").ok().and_then(|text| text.parse::<usize>().ok()) {
        engine.fill_pool(count);
    }
    let began = now_ns();
    while (now_ns() - began) / 1_000_000 < duration_ms && !stop_asked() {
        inbox.wait(engine.poll_timeout());
        while let Some(job) = inbox.next() {
            if let Some(job) = job.value() {
                engine.take(job);
            }
        }
        engine.turn();
    }
}

#[derive(Default)]
struct Totals {
    fetched: u64,
    blocks: u64,
    transactions: u64,
    gas: u64,
    exec_nanos: u64,
    strides: u64,
    strided: u64,
}

struct Gossip {
    reactor: clnet::reactor::Reactor,
    book: Book,
    path: String,
    connections: HashMap<u64, (([u8; 4], u16), clnet::PeerId)>,
    agents: HashMap<u64, String>,
    clock_doubted_at: Option<u64>,
    saved_at: u64,
    received: u64,
    unusable: u64,
}

impl Gossip {
    fn open(base: &options::Base, chain: &chainspec::ChainConfig) -> Self {
        let mut config = if chain.chain_id == elnet::networks::BASE_SEPOLIA_CHAIN_ID {
            clnet::Config::base_sepolia()
        } else {
            clnet::Config::base_mainnet()
        };
        if chain.chain_id != config.chain_id {
            config = clnet::Config::new(chain.chain_id, chain.unsafe_block_signer.unwrap_or_default(), Vec::new());
        }
        if let Some(signer) = base.tuning.unsafe_signer {
            config.unsafe_signer = signer;
        }
        let mut cl = clnet::Node::new(config, &random()).or_stop("consensus peers");
        for peer in &base.tuning.cl_peers {
            cl.swarm.add_static_peer(None, peer.ip().octets(), peer.port());
        }
        let path = beside(&base.shared.home, "clbook");
        let book = book_load(&path);
        let ranked = book_ranked(&book);
        for ((ip, port), peer, _) in &ranked {
            cl.swarm.add_static_peer(Some(*peer), *ip, *port);
        }
        println!("I	cl_book	loaded={}", ranked.len());
        let reactor = clnet::reactor::Reactor::new(cl, ([0, 0, 0, 0], 0), None).or_stop("consensus sockets");
        Self { reactor, book, path, connections: HashMap::default(), agents: HashMap::default(), clock_doubted_at: None, saved_at: 0, received: 0, unusable: 0 }
    }

    fn event(&mut self, event: clnet::Event) -> Option<clnet::Block> {
        match event {
            clnet::Event::Peer(clnet::swarm::Event::PeerClosed { conn, reason, established, received_bytes }) => {
                let agent = self.agents.remove(&conn).unwrap_or_default();
                if established {
                    println!("I	cl_closed	{}	{:?}	received={}	agent={}", conn, reason, received_bytes, agent);
                }
                self.connections.remove(&conn);
            }
            clnet::Event::Peer(clnet::swarm::Event::PeerConnected { conn, peer, ip, port, outbound: true }) => {
                self.connections.insert(conn, ((ip, port), peer));
            }
            clnet::Event::Peer(clnet::swarm::Event::PeerIdentified { conn, agent, gossip }) => {
                self.agents.insert(conn, format!("{}{}", String::from_utf8_lossy(&agent), if gossip { "" } else { " nogossip" }));
            }
            clnet::Event::Block(block) => {
                self.received += 1;
                self.note_clock(&block);
                if let Some((key, peer)) = self.connections.get(&block.conn) {
                    let entry = self.book.entry(*key).or_insert((*peer, 0));
                    entry.0 = *peer;
                    entry.1 += 1;
                }
                return Some(block);
            }
            clnet::Event::Peer(clnet::swarm::Event::PeerConnected { outbound: false, .. }) | clnet::Event::Rejected { .. } | clnet::Event::Ignored { .. } => {}
        }
        None
    }

    fn note_clock(&mut self, block: &clnet::Block) {
        let now = now_ns();
        if block.timely || self.clock_doubted_at.is_some_and(|at| now - at <= 60_000_000_000) {
            return;
        }
        self.clock_doubted_at = Some(now);
        let apart = block.timestamp as i128 - block.received_wall_ms as i128 / 1000;
        news!("E	clock	signed block {} is {} s {} this machine's clock: the clock is wrong, or a peer replays old blocks", block.number, apart.unsigned_abs(), if apart < 0 { "behind" } else { "ahead of" });
    }

    fn report(&mut self, now: u64) {
        let node = &self.reactor.node().swarm;
        let stats = node.stats();
        metrics::gossip(node.established_count(), self.received);
        if !self.path.is_empty() && now.saturating_sub(self.saved_at) >= 60_000_000_000 {
            self.saved_at = now;
            self.save();
        }
        println!("C	gossip={}	cl_established={}	cl_conns={}	messages={}	fresh={}	accepted={}	closed={}	dials={}	dial_fail={}", self.received, node.established_count(), node.connection_count(), stats.messages, stats.fresh_messages, stats.accepted, stats.closed_established, stats.dials, stats.dial_failures);
    }

    fn save(&self) {
        book_save(&self.path, &self.book);
    }
}

struct SyncNode {
    halted: Option<String>,
    chain: &'static chainspec::ChainConfig,
    run: CoilRun,
    net: Node,
    gossip: Option<Gossip>,
    rpc: Option<rpc_service::RpcService>,
    keeper: keeper::Keeper,
    guide: Guide,
    pending: Shelf,
    queue: usize,
    duration_ms: u64,
    first_word_s: u64,
    start: u64,
    head: Anchor,
    above: Option<ExecHeader>,
    first: Option<Anchor>,
    end: u64,
    last: u64,
    retry_through: u64,
    far: Option<(u64, B256)>,
    statuses: u64,
    first_ready_at: Option<u64>,
    started: u64,
    last_report: u64,
    reported: (u64, u64),
    poll_failed_at: u64,
    totals: Totals,
}

fn sync_base(base: &options::Base, mut origin: BaseOrigin, gossip: Option<Gossip>, access: Option<std::sync::Arc<l1_net::Net>>, end: u64) {
    let tuning = &base.tuning;
    let mut run = open_base(base, &origin);
    let config = base_service(base, &base.shared.sizes);
    let shelves = origin.restore_history(&mut run, config.as_ref());
    let rpc = config.map(|config| start_base_rpc(&mut run, &origin, config, shelves, None));
    let head = Anchor { number: origin.config.head_number, hash: origin.config.head_hash, time: origin.config.head_timestamp };
    let started = now_ns();
    let chain = origin.chain;
    let queue = memory::queue(base.shared.sizes.memory) as usize;
    origin.config.most_held = queue;
    let net = base_peers(origin.config, base);
    let keeper = keeper::Keeper::new(chain, access);
    let milestones = milestones(chain, head.number + 1, tuning.milestones.clone());
    let guide = Guide::new(milestones, gossip.is_some(), base.shared.knobs.undo_blocks.unwrap_or(0) as u64, tuning.first_word_s, head.number, started);
    run.store.keep_spares(STRIDE_SPARES);
    run.store.share_strides(run.parallel, STRIDE_GRAIN);
    let node = SyncNode {
        halted: None, chain, run, net, gossip, rpc, keeper, guide, queue,
        pending: Shelf::new(node::Recovery::new(RECOVERY_THREADS)),
        duration_ms: tuning.duration_ms, first_word_s: tuning.first_word_s,
        start: head.number, head, above: None, first: None, end, last: 0,
        retry_through: 0, far: None,
        statuses: 0, first_ready_at: None, started,
        last_report: started, reported: (0, 0), poll_failed_at: 0, totals: Totals::default(),
    };
    node.listen();
}

fn base_peers(config: Config, base: &options::Base) -> Node {
    let mut net = Node::new(config).or_stop("Base peers");
    if base.shared.genesis.is_none() {
        for text in base.network.bootnodes() {
            net.add_bootnode(discv5::Contact::from_enode_by::<keyops::Native>(text.as_bytes()).or_stop("bootnode"));
        }
    }
    for (key, address, port) in &base.peers {
        net.add_peer(key, *address, *port);
    }
    net
}

fn milestones(chain: &chainspec::ChainConfig, from: u64, mut given: Vec<(u64, B256)>) -> Vec<(u64, B256)> {
    if given.is_empty() {
        given = std::iter::successors(chainspec::milestone_from(chain, from), |(number, _)| chainspec::milestone_from(chain, *number + 1)).collect();
    } else {
        given.sort();
    }
    println!("I	milestones	{}	last	{}", given.len(), given.last().map_or(0, |(number, _)| *number));
    given
}

impl SyncNode {
    fn listen(mut self) {
        loop {
            self.receive();
            self.choose_chain(now_ns());
            self.apply_pending();
            let now = now_ns();
            self.report(now);
            if self.finished(now) || stop_asked() {
                break;
            }
        }
        self.shutdown();
    }

    fn next(&self) -> u64 {
        self.head.number + 1
    }

    fn highest(&self) -> u64 {
        self.net.peer_latest().max(self.far.map_or(0, |(number, _)| number))
    }

    fn receive(&mut self) {
        let timeout = self.wait_time();
        self.run.save_step();
        if let Err(error) = self.net.poll(timeout) {
            poll_failed(&mut self.poll_failed_at, error);
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if let Some(gossip) = self.gossip.as_mut() {
            gossip.reactor.run_once(0);
            let events = gossip.reactor.take_events();
            let blocks: Vec<clnet::Block> = events.into_iter().filter_map(|event| gossip.event(event)).collect();
            for block in blocks {
                self.receive_gossip(block);
            }
        }
        for event in self.net.take_events() {
            match event {
                Event::Status { verdict: Ok(()), .. } => self.statuses += 1,
                Event::Ready { .. } => {
                    self.first_ready_at.get_or_insert_with(now_ns);
                }
                Event::Discovered { .. } | Event::Hello { .. } | Event::Status { .. } | Event::Dropped { .. } => {}
            }
        }
        let ahead = if self.pending.fetched_bytes() > self.queue { 0 } else { FETCH_AHEAD };
        self.net.set_emit_ceiling(self.next().saturating_add(ahead));
        self.pending.shed(self.queue, self.next().max(self.guide.last()));
        for block in self.net.take_blocks() {
            self.receive_block(block);
        }
    }

    fn wait_time(&mut self) -> i32 {
        if !self.pending.is_empty() || self.run.idle() {
            return 0;
        }
        if self.keeper.building() {
            return 1;
        }
        if self.gossip.is_some() { 5 } else { 20 }
    }

    fn receive_block(&mut self, block: elnet::Block) {
        self.totals.fetched += 1;
        let item = Item {
            number: block.number, hash: block.hash, parent_hash: block.parent, header: block.header,
            body: std::sync::Arc::new(block.body), transaction_count: block.transaction_count,
            received_ms: 0, slot_ms: 0, vouched: self.guide.vouched(), supplier: block.supplier, signers: None,
        };
        if let Some(item) = self.guide.keep(item) {
            self.pending.put(item);
        }
    }

    fn receive_gossip(&mut self, gossip: clnet::Block) {
        if gossip.number <= self.head.number {
            if gossip.number > self.guide.signed() {
                match self.keeper.ours(&self.run, gossip.number) {
                    Some(hash) if hash == gossip.hash => self.guide.executed(gossip.number, true),
                    Some(_) => {
                        self.weigh(gossip.number, gossip.hash, true);
                    }
                    None => {}
                }
            }
            return;
        }
        let Some(block) = follow::block_from_envelope(payload::Version::V4, &gossip.envelope) else {
            if let Some(gossip) = self.gossip.as_mut() {
                gossip.unusable += 1;
            }
            println!("I	gossip_unusable	{}", gossip.number);
            return;
        };
        if block.number >= self.next().saturating_add(FAR_GOSSIP) {
            self.far = Some((block.number, block.hash));
            return;
        }
        self.pending.put(Item {
            number: block.number, hash: block.hash, parent_hash: block.parent_hash, header: block.header,
            body: std::sync::Arc::new(block.body), transaction_count: gossip.transaction_count,
            received_ms: gossip.received_wall_ms,
            slot_ms: gossip.timestamp.saturating_mul(1000) + gossip.millis_part.unwrap_or(0) as u64,
            vouched: true, supplier: 0, signers: None,
        });
    }

    fn weigh(&mut self, head: u64, rival: B256, signed: bool) -> bool {
        let reach = self.keeper.reach(&self.run);
        self.guide.weigh(&mut self.net, reach, head, (rival, signed), now_ns())
    }

    fn rewind(&mut self, raw: &[u8]) {
        let header = node::parse_header(raw).or_stop("the header of the block to go back to");
        self.keeper.recall(&mut self.run, header.number);
        self.keeper.rewound(header.number);
        self.head = rewind_shown(&mut self.run, raw, self.rpc.as_ref(), self.keeper.proven()).or_stop("follow chain");
        self.guide.rewound(header.number);
        self.first = None;
        self.above = Some(header);
    }

    fn join(&mut self, span: guide::Span, now: u64) {
        let signed = match span.purpose {
            guide::Purpose::Older => {
                if !self.keeper.prepend(&span.items) {
                    println!("I	ancestors_apart	{}..{}", span.first, span.last);
                }
                return;
            }
            guide::Purpose::Rival { signed } => signed,
        };
        let reach = self.keeper.reach(&self.run);
        let shared = span.items.iter().rfind(|item| item.number >= reach.lowest && self.keeper.ours(&self.run, item.number) == Some(item.hash));
        let stop = shared.and_then(|item| self.run.store.landing(item.number));
        let Some(at) = stop.and_then(|stop| span.items.iter().position(|item| item.number == stop.number)) else {
            return self.guide.widen(&mut self.net, reach, &span, signed, now);
        };
        let shared = &span.items[at];
        news!("R	rival	from	{}	to	{}	0x{}	replaced	{}", span.last, shared.number, hex(&shared.hash), span.items.len() - at - 1);
        self.rewind(&shared.header);
        for item in span.items.into_iter().skip(at + 1) {
            self.pending.put(Item { vouched: true, ..item });
        }
    }

    fn follow_l1(&mut self, now: u64) {
        let marks = self.keeper.proven();
        self.keeper.listen();
        if let Some((build, step)) = self.keeper.due(&self.head.hash) {
            self.build_safe(&build, step);
        }
        let proven = self.keeper.proven();
        if proven != marks {
            metrics::proven(proven);
            if let Some(svc) = self.rpc.as_ref() {
                svc.update_meta(proven.0, proven.1, self.sync_state());
            }
        }
        if self.guide.idle() && self.pending.is_empty() && self.net.fate() == elnet::blocks::Fate::Done && self.keeper.is_near(self.next(), self.highest()) {
            if let Some(older) = self.keeper.look_back(&self.head) {
                self.guide.gather(&mut self.net, guide::Purpose::Older, older, now);
            }
        }
    }

    fn build_safe(&mut self, build: &derive::Build, step: derive::Step) {
        if step.hash != self.head.hash {
            let landing = self.run.store.landing(step.number).or_stop("follow chain");
            let stop = self.keeper.known(landing.number).or_stop("header of a safe block").clone();
            self.rewind(&stop.header);
            if stop.number < step.number {
                self.retry_through = step.number;
                return;
            }
        }
        let running = self.rpc.as_ref().map(rpc_service::RpcService::block_running);
        let derived = derived_block(&mut self.run, self.chain, &step, &build.attributes);
        drop(running);
        match derived.or_stop("follow chain") {
            Derived::Block(item) => {
                self.keeper.built(item.number);
                self.pending.clear(item.number);
                self.pending.put(item);
            }
            Derived::Refused(reason) => {
                news!("R	l1	refused	{}	{}", step.number + 1, reason);
                self.keeper.refused();
            }
        }
    }

    fn sync_state(&self) -> Option<rpc_service::SyncState> {
        let (starting, current, highest) = (self.start, self.head.number, self.highest());
        (highest > current + SYNCED_WITHIN).then_some(rpc_service::SyncState { starting, current, highest })
    }

    fn peers_settled(&self, now: u64) -> bool {
        self.first_ready_at.is_some_and(|at| self.statuses >= 3 || now - at > self.first_word_s.min(3) * 1_000_000_000)
    }

    fn choose_chain(&mut self, now: u64) {
        if let Some(span) = self.guide.gathered(now) {
            self.join(span, now);
        }
        if !self.peers_settled(now) && self.pending.is_empty() {
            return;
        }
        self.follow_l1(now);
        let next = self.next();
        let view = View {
            now, next, parent: self.head.hash,
            lead: self.pending.lead(next).or(self.far.filter(|(number, _)| *number >= next).map(|(number, hash)| (number + 1, hash))),
            held: !self.pending.at(next).is_empty(), tip: self.net.peer_latest(),
            estimate: self.tip_estimate(), limit: self.end, reach: self.keeper.reach(&self.run),
        };
        if let Some(doubtful) = self.guide.step(&mut self.net, &view) {
            self.pending.clear(doubtful);
            self.far = self.far.filter(|(number, _)| *number + 1 != doubtful);
        }
        self.update_target(now);
        if self.guide.out_of_reach() {
            self.halt(format!("the signed chain left ours more blocks ago than can be undone, we are at {} 0x{}: start again from an older snapshot", self.head.number, hex(&self.head.hash)));
        } else if self.gossip.is_none() && self.guide.hopeless(now) {
            self.halt(format!("no peer has given an acceptable block {}", next));
        }
    }

    fn tip_estimate(&self) -> u64 {
        self.first
            .filter(|first| self.gossip.is_some() && self.head.time >= first.time.saturating_add(60))
            .map_or(0, |first| {
                let wall = clnet::reactor::clock().wall_ms / 1000;
                let past = wall.saturating_sub(self.head.time + 2);
                self.head.number.saturating_add(past.saturating_mul(self.head.number - first.number) / (self.head.time - first.time))
            })
    }

    fn update_target(&mut self, now: u64) {
        let target = self.guide.last();
        if target == 0 {
            return;
        }
        let tip = self.net.peer_latest();
        let reach = if self.guide.by_milestones() { target.max(tip).max(self.last) } else { target }.min(self.end);
        if self.last == 0 {
            println!("I	backfill	{}..{}	peer_tip	{}	t_ms	{}", self.next(), reach, tip, (now - self.started) / 1_000_000);
        }
        self.last = reach;
    }

    fn apply_pending(&mut self) {
        let began = now_ns();
        while self.halted.is_none() && !self.guide.weighing() && self.head.number < self.end && now_ns() - began < 30_000_000 {
            if self.pending.len() >= stride::LEAST_BLOCKS && self.rpc.as_ref().is_some_and(rpc_service::RpcService::lags) {
                return std::thread::sleep(std::time::Duration::from_millis(1));
            }
            if !self.apply_stride() && !self.apply_one() {
                return;
            }
        }
    }

    fn apply_stride(&mut self) -> bool {
        if self.head.number < self.retry_through || self.pending.len() < stride::LEAST_BLOCKS {
            return false;
        }
        let inputs = stride::candidates(&self.pending, self.chain, self.head, self.above.as_ref(), self.end);
        if inputs.len() < stride::LEAST_BLOCKS {
            return false;
        }
        let last = self.head.number + inputs.len() as u64;
        let began = now_ns();
        let room = (self.queue + inputs.iter().map(|input| input.block.body.len()).sum::<usize>()).saturating_sub(self.pending.fetched_bytes());
        self.net.set_emit_ceiling(last.saturating_add(1 + if room == 0 { 0 } else { FETCH_AHEAD }));
        let running = self.rpc.as_ref().map(rpc_service::RpcService::block_running);
        let (result, network) = execute_stride(&mut self.run, &mut self.net, self.chain, &inputs, room);
        drop(running);
        self.totals.exec_nanos += now_ns() - began;
        let done = match result {
            Ok(checked) => {
                self.totals.strides += 1;
                self.totals.strided += checked.len() as u64;
                self.accept_stride(checked);
                true
            }
            Err(Refused(reason)) => {
                println!("I	stride_retry	{}..{}	{}", self.next(), last, reason);
                self.retry_through = last;
                false
            }
        };
        if let Some((blocks, failed)) = network {
            for block in blocks {
                self.receive_block(block);
            }
            if let Some(error) = failed {
                poll_failed(&mut self.poll_failed_at, error);
            }
        }
        done
    }

    fn accept_stride(&mut self, checked: Vec<stride::Checked>) {
        let mut committed = Vec::with_capacity(checked.len());
        for stride::Checked { header, elapsed, senders, changes, receipts, .. } in checked {
            let block = self.pending.take_next(header.number, &self.head.hash).ok().flatten().or_stop("a committed block left the shelf");
            self.accept(&block, &header, senders.len(), elapsed);
            if self.rpc.is_some() {
                let receipts = chain::receipts_of(receipts);
                committed.push(committed_block(block, header, receipts, Some(senders), changes));
            }
        }
        self.commit_rpc(committed);
    }

    fn accept(&mut self, block: &Item, header: &ExecHeader, transactions: usize, spent: u64) {
        if cfg!(engine_fixtures) {
            println!("E	{}	{}	{}	{:.3}	ok", header.number, transactions, header.gas_used, spent as f64 / 1e6);
        }
        if block.received_ms != 0 {
            let wall = clnet::reactor::clock().wall_ms;
            let received = wall.saturating_sub(block.received_ms);
            metrics::RECEIVE_TO_COMMIT.observe(received.saturating_mul(1_000_000));
            println!("G	{}	{}	{:.3}	receive_to_commit_ms	{}	slot_to_commit_ms	{}", block.number, block.transaction_count, spent as f64 / 1e6, received, wall.saturating_sub(block.slot_ms));
        }
        self.guide.executed(block.number, block.vouched);
        self.keeper.executed(block);
        self.advance_head(block.hash, header.clone(), transactions);
    }

    fn advance_head(&mut self, hash: B256, header: ExecHeader, transactions: usize) {
        self.totals.blocks += 1;
        self.totals.transactions += transactions as u64;
        self.totals.gas += header.gas_used;
        self.head = Anchor { number: header.number, hash, time: header.timestamp };
        self.first.get_or_insert(self.head);
        self.above = Some(header);
    }

    fn begin_fork(&mut self, candidates: Vec<Item>) {
        let trusted = self.guide.agreed();
        let rival = candidates.iter().find(|item| item.vouched || trusted).map(|item| (item.parent_hash, item.vouched));
        println!("I	apart	{}	candidates	{}", self.next(), candidates.len());
        match rival {
            Some((rival, signed)) if self.weigh(self.head.number, rival, signed) => {
                for item in candidates {
                    self.pending.put(item);
                }
            }
            Some(_) if self.gossip.is_some() => self.guide.rest(&mut self.net, now_ns(), 2),
            Some(_) => self.halt(format!("{} does not extend {} 0x{}", self.next(), self.head.number, hex(&self.head.hash))),
            None => {
                for item in &candidates {
                    self.guide.refuse(item.number, item.hash, self.net.range_of_supplier(item.supplier), now_ns());
                    self.net.ban(item.supplier);
                }
                self.pending.clear_unvouched();
                self.guide.rest(&mut self.net, now_ns(), 0);
            }
        }
    }

    fn apply_one(&mut self) -> bool {
        let block = match self.pending.take_next(self.next(), &self.head.hash) {
            Ok(Some(block)) => block,
            Ok(None) => return false,
            Err(candidates) => {
                self.begin_fork(candidates);
                return false;
            }
        };
        match fitting(self.chain, &self.head, self.above.as_ref(), &block) {
            Ok(header) => self.execute_one(block, header),
            Err(reason) => {
                self.refuse(&block, &reason);
                false
            }
        }
    }

    fn execute_one(&mut self, block: Item, header: ExecHeader) -> bool {
        let senders = block.senders();
        let began = now_ns();
        let running = self.rpc.as_ref().map(rpc_service::RpcService::block_running);
        let checked = coil_block(&mut self.run, self.chain, &header, &block, Senders::of(senders.as_deref()));
        drop(running);
        let (report, diff) = match checked {
            Ok(done) => done,
            Err(Refused(reason)) => {
                self.refuse(&block, &reason);
                return false;
            }
        };
        let spent = now_ns() - began;
        self.totals.exec_nanos += spent;
        self.accept(&block, &header, report.transactions, spent);
        let receipts = chain::receipts_of(report.receipts);
        self.commit_rpc(vec![committed_block(block, header, receipts, senders, follow::tail::BlockChanges::new(diff))]);
        true
    }

    fn commit_rpc(&mut self, blocks: Vec<rpc_service::CommittedBlock>) {
        let syncing = self.sync_state();
        let Some(svc) = self.rpc.as_ref() else { return };
        let (safe, finalized) = self.keeper.proven();
        svc.commit(blocks, rpc_service::Commit {
            lsn: self.run.store.lsn(),
            record: if svc.keeps_state() { self.run.store.last_record().to_vec() } else { Vec::new() },
            olds: self.run.roots.take_olds(),
            safe, finalized, syncing,
        });
    }

    fn refuse(&mut self, block: &Item, reason: &str) {
        let now = now_ns();
        let range = self.net.range_of_supplier(block.supplier);
        let ranges = self.guide.refuse(block.number, block.hash, range, now);
        news!("E\t{}\t{}\t0\t0.000\tREFUSED 0x{} {}\tfrom\t{:?}\tranges\t{}\tvouched\t{}", block.number, block.transaction_count, hex(&block.hash), reason, range, ranges, block.vouched as u8);
        if block.vouched || (self.gossip.is_none() && ranges >= INDEPENDENT) {
            self.halt(format!("{} {}", block.number, reason));
            return;
        }
        self.net.ban(block.supplier);
        self.pending.clear_unvouched();
        self.guide.rest(&mut self.net, now, 0);
    }

    fn halt(&mut self, reason: String) {
        self.halted.get_or_insert(reason);
    }

    fn finished(&self, now: u64) -> bool {
        self.halted.is_some() || self.head.number >= self.end || (now - self.started) / 1_000_000 >= self.duration_ms
    }

    fn report(&mut self, now: u64) {
        if now - self.last_report < 5_000_000_000 {
            return;
        }
        let seconds = (now - self.last_report) as f64 / 1e9;
        self.last_report = now;
        let (stats, totals, tip) = (self.net.stats(), &self.totals, self.net.peer_latest());
        metrics::downloads(&stats, totals.fetched, tip);
        let (blocks, gas) = std::mem::replace(&mut self.reported, (totals.blocks, totals.gas));
        say::status(|| format!("block {} of {}, {:.1} blocks/s, {:.0} Mgas/s, {} peers{}, {} s behind the clock, {} MB",
            say::grouped(self.head.number), say::grouped(tip.max(self.head.number)),
            (totals.blocks - blocks) as f64 / seconds, (totals.gas - gas) as f64 / 1e6 / seconds, stats.ready,
            self.gossip.as_ref().map_or(String::new(), |gossip| format!(" and {} for new blocks", gossip.reactor.node().swarm.established_count())),
            unix_seconds().saturating_sub(self.head.time), metrics::resident_bytes().unwrap_or(0) >> 20));
        println!("P	t_ms={}	peers={}	peer_latest={}	fetched={}	queued={}	verified={}	head={}	hash=0x{}	exec_s={:.1}	mgas={:.1}	resident_mb={}",
            (now - self.started) / 1_000_000, stats.ready, tip, totals.fetched,
            self.pending.len(), totals.blocks, self.head.number, hex(&self.head.hash),
            totals.exec_nanos as f64 / 1e9, totals.gas as f64 / 1e6, metrics::resident_bytes().unwrap_or(0) >> 20);
        report_engine();
        if let Some(gossip) = self.gossip.as_mut() {
            gossip.report(now);
        }
    }

    fn shutdown(mut self) {
        let totals = &self.totals;
        if totals.strides != 0 {
            println!("F\tstrides\tcount={} blocks={}", totals.strides, totals.strided);
        }
        news!("F\thead\t{}\t0x{}", self.head.number, hex(&self.head.hash));
        println!("F\ttotals\tfetched={} blocks={} transactions={} gas={} exec_ms={} wall_ms={}", totals.fetched, totals.blocks, totals.transactions, totals.gas, totals.exec_nanos / 1_000_000, (now_ns() - self.started) / 1_000_000);
        self.run.close();
        report_engine();
        if let Some(gossip) = self.gossip {
            gossip.save();
        }
        if let Some(svc) = self.rpc {
            svc.shutdown();
        }
        self.net.shutdown();
        if let Some(reason) = self.halted {
            news!("F\thalted\t{}", halt::explain(&reason));
            std::process::exit(HALTED);
        }
        println!("F	halted	-");
    }
}

fn committed_block(block: Item, header: ExecHeader, receipts: Vec<history::Receipt>, senders: Option<Vec<Address>>, changes: follow::tail::BlockChanges) -> rpc_service::CommittedBlock {
    rpc_service::CommittedBlock {
        hash: block.hash, header,
        header_rlp: block.header, body_rlp: std::sync::Arc::unwrap_or_clone(block.body),
        access_list: Vec::new(), receipts, senders, changes,
    }
}

type Downloads = (Vec<elnet::Block>, Option<sys::Errno>);

fn execute_stride(run: &mut CoilRun, net: &mut Node, chain: &chainspec::ChainConfig, inputs: &[aides::Input], room: usize) -> (Result<Vec<stride::Checked>, Refused>, Option<Downloads>) {
    let finished = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let seen = &finished;
        let network = std::thread::Builder::new().name(String::from("net")).spawn_scoped(scope, move || net.attend(seen, room));
        let result = stride::execute(run, chain, inputs);
        finished.store(true, std::sync::atomic::Ordering::Release);
        let downloads = network.ok().map(|thread| thread.join().or_stop("network thread"));
        (result, downloads)
    })
}
