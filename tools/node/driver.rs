#[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
compile_error!("sidewinder runs on x86-64 Linux only: its store uses io_uring and its JIT emits x86-64 code");

macro_rules! println {
    ($($part:tt)*) => {{
        let _ = std::io::Write::write_fmt(&mut $crate::halt::Console.lock(), format_args!("{}\n", format_args!($($part)*)));
    }};
}

macro_rules! eprintln {
    ($($part:tt)*) => {{
        let _ = std::io::Write::write_fmt(&mut std::io::stderr().lock(), format_args!("{}\n", format_args!($($part)*)));
    }};
}

mod aides;
mod block_fetch;
#[macro_use]
mod beacon_say;
mod beacon_api;
mod beacon_chain;
mod beacon_checks;
mod beacon_blobs;
mod beacon_door;
mod beacon_events;
mod beacon_exec;
mod beacon_full;
mod beacon_http;
mod beacon_metrics;
mod beacon_net;
mod beacon_node;
mod beacon_pool;
mod beacon_replay;
mod beacon_routes;
mod beacon_serve;
mod beacon_spec;
mod beacon_states;
#[cfg(test)]
mod beacon_tests;
mod beacon_view;
mod checkpoint;
mod fetch;
mod blobs;
mod chain;
mod fees;
mod berth;
#[cfg(engine_fixtures)]
mod block_speed;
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
#[cfg(engine_fixtures)]
mod rpc_compare;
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
mod run;
mod blob_fetch;
mod stride;
mod tracing;

#[cfg(not(feature = "rattle"))]
#[global_allocator]
static HEAP: granary::Heap = granary::Heap;

use keyed::HashMap;
use std::io::Read;
use std::io::Write;
use std::net::TcpStream;

use elnet::node::parse_enode;
use elnet::{Config, Event, Node};
use ethwire::message::Status;
use evm::AccountInfo;
use evm::Address;
use evm::B256;
use evm::KECCAK_EMPTY;
use executor::Senders;
use node::Backing;
use node::Failure;
use node::Overlay;
use node::BlockReport;
use node::ExecHeader;
use u256::U256;

use guide::{Guide, Shelf, Stop, View};
use halt::OrStop;
use run::*;

fn plan_order(name: &str) -> builder::PlanOrder {
    match name {
        "tip" => builder::PlanOrder::TipDescending,
        "insertion" => builder::PlanOrder::Insertion,
        other => halt::stop(&format!("unknown order {}, there is tip and insertion", other)),
    }
}

fn natives_for(config: &chainspec::ChainConfig, timestamp: u64) -> Natives {
    forge::Compiled { inner: native::BaseNatives::for_chain(config, timestamp), engine: FORGE.get().and_then(forge::Forge::engine) }
}

pub const FAR_GOSSIP: u64 = 4096;

const INDEPENDENT: usize = 3;
const PUBLIC_PATIENCE_MS: u64 = 30_000;
const ENGINE_WORKERS: usize = 4;

const STRIDE_SPARES: usize = 1 << 16;
const STRIDE_GRAIN: usize = 1024;

type Book = keyed::HashMap<([u8; 4], u16), (multiaddr::PeerId, u64)>;

fn book_load(path: &str) -> Book {
    let mut book = Book::default();
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return book,
    };
    for line in text.lines() {
        if let Some((place, peer, score)) = known_peer(line) {
            book.insert(place, (peer, score / 2));
        }
    }
    book
}

fn book_ranked(book: &Book) -> Vec<(([u8; 4], u16), multiaddr::PeerId, u64)> {
    let mut ranked: Vec<(([u8; 4], u16), multiaddr::PeerId, u64)> = book.iter().map(|(key, value)| (*key, value.0, value.1)).collect();
    ranked.sort_by(|left, right| right.2.cmp(&left.2).then(left.0.cmp(&right.0)));
    ranked.truncate(32);
    ranked
}

fn book_save(path: &str, book: &Book) {
    let mut text = String::new();
    for ((ip, port), peer, score) in book_ranked(book) {
        if score > 0 {
            text.push_str(&format!("{}.{}.{}.{} {} {} {}\n", ip[0], ip[1], ip[2], ip[3], port, hex(peer.as_bytes()), score));
        }
    }
    let staging = format!("{}.tmp", path);
    if std::fs::write(&staging, text).is_ok() {
        let _ = std::fs::rename(&staging, path);
    }
}

static KEEPALIVE_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn known_peer(line: &str) -> Option<(([u8; 4], u16), multiaddr::PeerId, u64)> {
    let mut fields = line.split(' ');
    let (address, port, raw, score) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?);
    if fields.next().is_some() {
        return None;
    }
    let peer = multiaddr::PeerId::from_multihash(&bytes_of(raw)?).ok()?;
    Some(((address.parse::<std::net::Ipv4Addr>().ok()?.octets(), port.parse().ok()?), peer, score.parse().ok()?))
}

fn start_keepalive(path: String, period_ms: u64, toggle_s: u64) {
    use std::os::unix::fs::{FileExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new().read(true).custom_flags(0x4000).open(&path).or_stop("keepalive open");
    let pages = file.metadata().or_stop("keepalive size").len() / 4096;
    std::thread::spawn(move || {
        let mut raw = vec![0u8; 8192];
        let offset = raw.as_ptr().align_offset(4096);
        let mut state = now_ns() | 1;
        let began = now_ns();
        let mut last = 2u64;
        loop {
            let phase = if toggle_s == 0 { 0 } else { ((now_ns() - began) / 1_000_000_000 / toggle_s) % 2 };
            if phase != last {
                KEEPALIVE_ON.store(phase == 0, std::sync::atomic::Ordering::Relaxed);
                eprintln!("I\tkeepalive\ton={}", phase == 0);
                last = phase;
            }
            if phase == 0 && pages > 0 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let _ = file.read_at(&mut raw[offset..offset + 4096], (state % pages) * 4096);
            }
            std::thread::sleep(std::time::Duration::from_millis(period_ms));
        }
    });
}

struct Rpc {
    address: String,
    stream: Option<TcpStream>,
    tag: String,
    codes: HashMap<B256, Vec<u8>>,
    calls: u64,
    nanos: u64,
}

impl Rpc {
    fn exchange(&mut self, body: &str) -> Option<String> {
        if self.stream.is_none() {
            let stream = TcpStream::connect(self.address.as_str()).ok()?;
            stream.set_nodelay(true).ok()?;
            self.stream = Some(stream);
        }
        let stream = self.stream.as_mut()?;
        let request = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            self.address,
            body.len(),
            body
        );
        stream.write_all(request.as_bytes()).ok()?;
        let mut data: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 65536];
        let mut head_end: Option<usize> = None;
        let mut length = 0usize;
        loop {
            if let Some(end) = head_end {
                if data.len() >= end + length {
                    return String::from_utf8(data[end..end + length].to_vec()).ok();
                }
            }
            let got = stream.read(&mut chunk).ok()?;
            if got == 0 {
                return None;
            }
            data.extend_from_slice(&chunk[0..got]);
            if head_end.is_none() {
                if let Some(at) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&data[0..at]).to_ascii_lowercase();
                    let line = head.split("\r\n").find(|line| line.starts_with("content-length:"))?;
                    length = line["content-length:".len()..].trim().parse().ok()?;
                    head_end = Some(at + 4);
                }
            }
        }
    }

    fn call(&mut self, method: &str, params: &str) -> String {
        let started = now_ns();
        let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\",\"params\":[{}]}}", method, params);
        let mut attempt = 0;
        loop {
            match self.exchange(&body) {
                Some(text) => {
                    self.calls += 1;
                    self.nanos += now_ns() - started;
                    if text.contains("\"error\"") {
                        panic!("rpc {} {} failed: {}", method, params, text);
                    }
                    return text;
                }
                None => {
                    self.stream = None;
                    attempt += 1;
                    if attempt > 5 {
                        panic!("rpc {} unreachable", method);
                    }
                }
            }
        }
    }

    fn text_field(text: &str, name: &str) -> String {
        let marker = format!("\"{}\":\"", name);
        let at = text.find(&marker).or_stop("field") + marker.len();
        let end = text[at..].find('"').or_stop("field end") + at;
        text[at..end].to_string()
    }

    fn result(&mut self, method: &str, params: &str) -> String {
        let text = self.call(method, params);
        Rpc::text_field(&text, "result")
    }
}

impl Backing for Rpc {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        let params = format!("\"0x{}\",\"{}\"", hex(address), self.tag);
        let balance = U256::from_be_bytes(&unhex32(&self.result("eth_getBalance", &params)));
        let nonce_word = unhex32(&self.result("eth_getTransactionCount", &params));
        let mut nonce_bytes = [0u8; 8];
        nonce_bytes.copy_from_slice(&nonce_word[24..32]);
        let nonce = u64::from_be_bytes(nonce_bytes);
        let code = unhex(&self.result("eth_getCode", &params));
        if code.is_empty() && nonce == 0 && balance.is_zero() {
            return None;
        }
        let code_hash = if code.is_empty() { KECCAK_EMPTY } else { keccak::keccak256(&code) };
        if !code.is_empty() {
            self.codes.insert(code_hash, code);
        }
        Some(AccountInfo { balance, nonce, code_hash })
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        let params = format!("\"0x{}\",\"0x{}\",\"{}\"", hex(address), hex(&slot.to_be_bytes()), self.tag);
        U256::from_be_bytes(&unhex32(&self.result("eth_getStorageAt", &params)))
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        match self.codes.get(code_hash) {
            Some(code) => code.clone(),
            None => panic!("code {} was never loaded through an account", hex(code_hash)),
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        let text = self.call("eth_getBlockByNumber", &format!("\"0x{:x}\",false", number));
        unhex32(&Rpc::text_field(&text, "hash"))
    }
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
}

fn sender_key(hash: &B256) -> u64 {
    u64::from_le_bytes([hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7]])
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
    base: String,
    overlay: String,
    roots: String,
    hashes: String,
}

fn genesis_start(path: &str, datadir: &str, block_time: u64) -> GenesisStart {
    let text = std::fs::read(path).or_stop("genesis file");
    let genesis = genesis::decode(text.as_slice()).or_stop("genesis json");
    let header = genesis.encoded_header();
    let hash = keccak::keccak256(header.as_slice());
    let Planted { base, overlay, roots, hashes } = plant(datadir, &genesis.accounts, &hash, genesis.timestamp, genesis.config.chain_id);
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
    GenesisStart { chain, header, hash, timestamp: genesis.timestamp, base, overlay, roots, hashes }
}

fn warm_ahead(run: &mut CoilRun, pending: &Shelf, recovery: &mut node::Recovery, next_number: u64) {
    if let Some(jobs) = run.warm_jobs.as_ref() {
        let mut ahead = next_number + 1;
        while ahead <= next_number + run.lookahead {
            if ahead > run.warm_sent {
                let found = match pending.at(ahead).first() {
                    Some(item) => match node::parse_header(item.header.as_slice()) {
                        Some(parsed) => Some((parsed, item.body.clone(), sender_key(&item.hash))),
                        None => None,
                    },
                    _ => None,
                };
                match found {
                    Some((parsed, body, key)) => {
                        let _ = jobs.send(WarmJob { number: ahead, header: parsed, body, senders: recovery.peek(key) });
                        run.warm_sent = ahead;
                    }
                    None => break,
                }
            }
            ahead += 1;
        }
    }
}

fn start_warmers(run: &mut CoilRun, chain: &'static chainspec::ChainConfig, threads: usize, workers: usize) {
    let (jobs, inbox) = std::sync::mpsc::channel::<WarmJob>();
    let inbox = std::sync::Arc::new(std::sync::Mutex::new(inbox));
    let mut spawned = 0usize;
    while spawned < threads {
        let inbox = std::sync::Arc::clone(&inbox);
        let parked = std::sync::Arc::clone(&run.parked);
        let head = std::sync::Arc::clone(&run.warm_head);
        let _ = std::thread::spawn(move || loop {
            let job = match inbox.lock().unwrap().recv() {
                Ok(job) => job,
                Err(_) => return,
            };
            if head.load(std::sync::atomic::Ordering::Acquire) >= job.number {
                continue;
            }
            let transactions = match node::transactions_of(job.body.as_slice()) {
                Some(transactions) => transactions,
                None => continue,
            };
            let Some(senders) = job.senders.or_else(|| executor::recover_senders(transactions.as_slice()).into_iter().collect()) else { continue };
            let input = node::block_input(&job.header, transactions.as_slice(), Senders::Known(senders.as_slice()));
            let natives = natives_for(chain, job.header.timestamp);
            let lanes = sched::SharedNatives { natives: &natives };
            let mut warm = sched::Warm::new(&parked, &head, job.number, transactions.as_slice(), senders.as_slice());
            for hasty in [true, false] {
                warm = warm.hasty(hasty);
                let _ = sched::execute_block(chain, &warm, &natives, &lanes, &input, workers);
            }
        });
        spawned += 1;
    }
    run.warm_jobs = Some(jobs);
}

fn miss_count(backing: &follow::CoilBacking) -> u64 {
    backing.misses[0] + backing.misses[1] + backing.misses[2] + backing.misses[3] + backing.misses[4]
}

fn miss_profiled<'a, N: evm::NativeSet>(profile: &mut MissProfile, chain: &chainspec::ChainConfig, state: Overlay<follow::CoilBacking<'a>>, natives: &N, header: &ExecHeader, body: node::Body, senders: Senders) -> Result<(BlockReport, evm::StateDiff, Overlay<follow::CoilBacking<'a>>), Failure> {
    let transactions = match body.transactions() {
        Some(transactions) => transactions,
        None => return Err(Failure::Body),
    };
    let input = node::block_input(header, &transactions, senders);
    let l1_info = executor::l1_info_from_first_transaction(&transactions);
    let mut block = match executor::BlockExecutor::new(chain, state, natives, &input, l1_info) {
        Ok(block) => block,
        Err(error) => return Err(Failure::Execution(executor::BlockError { transaction_index: 0, error })),
    };
    let mut per_tx: Vec<u64> = Vec::with_capacity(transactions.len());
    let tracing = profile.trace.is_some();
    if tracing {
        block.base_mut().backing_mut().trace = Some(Vec::new());
    }
    let mut index = 0usize;
    while index < transactions.len() {
        let before = miss_count(block.base().backing());
        let known = input.senders.get(index);
        if let Err(error) = block.execute(transactions[index], known.as_ref()) {
            return Err(Failure::Execution(executor::BlockError { transaction_index: index, error }));
        }
        per_tx.push(miss_count(block.base().backing()) - before);
        if let Some(out) = profile.trace.as_mut() {
            let reads = block.base_mut().backing_mut().trace.replace(Vec::new()).unwrap_or_default();
            let (from, to, data) = match types::decode(transactions[index]) {
                Ok(tx) => (known.unwrap_or(tx.from), tx.to, tx.input().to_vec()),
                Err(_) => ([0u8; 20], None, Vec::new()),
            };
            let mut line = format!("X\t{}\t{}\t{}\t{}\t{}\t", header.number, index, hex(&from), to.map(|to| hex(&to)).unwrap_or_default(), hex(data.as_slice()));
            for (missed, address, slot) in reads.iter() {
                line.push_str(if *missed { "m" } else { "h" });
                line.push_str(&hex(address));
                if let Some(slot) = slot {
                    line.push(':');
                    line.push_str(&hex(&slot.to_be_bytes()));
                }
                line.push(',');
            }
            line.push('\n');
            let _ = out.write_all(line.as_bytes());
        }
        index += 1;
    }
    let (output, state) = block.finish();
    let sum: u64 = per_tx.iter().sum();
    let max: u64 = per_tx.iter().copied().max().unwrap_or(0);
    profile.blocks += 1;
    profile.total += sum;
    profile.worst += max;
    if sum >= 20 {
        profile.heavy_blocks += 1;
        profile.single_tx_share += max * 100 / sum;
    }
    println!("M\t{}\ttxs={}\tmisses={}\tworst_tx={}", header.number, transactions.len(), sum, max);
    let report = node::report_of(header, transactions.len(), &output);
    Ok((report, output.state, state))
}

fn coil_serial(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, body: node::Body, senders: Senders) -> Result<(BlockReport, evm::StateDiff), Stop> {
        let unread = std::cell::Cell::new(None);
        let backing = follow::CoilBacking::watched(&mut run.store, &run.hashes, &unread);
        let cache = std::mem::replace(&mut run.codes, node::CodeCache::new(0));
        let executed = if run.miss_profile {
            miss_profiled(&mut run.profile, chain, Overlay::with_cache(backing, cache), natives, header, body, senders)
        } else {
            node::execute(chain, Overlay::with_cache(backing, cache), natives, header, body, senders)
        };
        let (report, diff, mut overlay) = match executed {
            Ok(done) => done,
            Err(failure) => {
                run.codes = node::CodeCache::new(CODE_CACHE);
                return Err(match unread.get() {
                    Some(error) => Stop::Node(format!("store read failed {:?}", error)),
                    None => wrong(failure_label(failure)),
                });
            }
        };
        run.codes = overlay.take_cache();
        let backing = overlay.backing_mut();
        if let Some(error) = backing.failure {
            return Err(Stop::Node(format!("store read failed {:?}", error)));
        }
        run.account_reads += backing.account_reads;
        run.storage_reads += backing.storage_reads;
        run.code_reads += backing.code_reads;
        let mut kind = 0usize;
        while kind < 6 {
            run.miss_kinds[kind] += backing.misses[kind];
            kind += 1;
        }
        Ok((report, diff))
}

fn diff_lines(diff: &evm::StateDiff) -> Vec<String> {
    let mut out = Vec::new();
    for account in diff.accounts.iter() {
        out.push(format!("account\t0x{}\tnonce={}\tbalance=0x{}\tcode=0x{}\twiped={}", hex(&account.address), account.info.nonce, hex(&account.info.balance.to_be_bytes()), hex(&account.info.code_hash), account.storage_wiped as u8));
        for (slot, word) in account.storage.iter() {
            out.push(format!("slot\t0x{}\t0x{}\t0x{}", hex(&account.address), hex(&slot.to_be_bytes()), hex(&word.to_be_bytes())));
        }
    }
    for address in diff.destroyed.iter() {
        out.push(format!("destroyed\t0x{}", hex(address)));
    }
    out.sort();
    out
}

fn coil_unwind(run: &mut CoilRun, hash: &B256, want: &B256) -> Result<(), String> {
    let head = run.store.head();
    if head.hash != *hash || head.number == 0 {
        run.roots_dirty = true;
        return Err(format!("coil head 0x{} expected 0x{}", hex(&head.hash), hex(hash)));
    }
    let target = head.number - 1;
    let mut changes = coil::ChangeSet::new();
    run.store.undo_changes(1, &mut changes).map_err(|error| format!("coil undo {:?}", error))?;
    match run.roots.apply(&mut run.store, &mut changes, target) {
        Ok(root) if root == *want => {}
        Ok(root) => {
            run.roots_dirty = true;
            return Err(format!("rootd unwind to {} gave 0x{} want 0x{}", target, hex(&root), hex(want)));
        }
        Err(error) => {
            run.roots_dirty = true;
            return Err(format!("rootd unwind {:?}", error));
        }
    }
    if run.last_persist > target || run.saved_whole > target || run.persist_block > target {
        coil_persist(run, false);
        run.last_persist = target;
    }
    let info = match run.store.unwind() {
        Ok(info) => info,
        Err(error) => {
            run.roots_dirty = true;
            return Err(format!("coil unwind {:?}", error));
        }
    };
    if info.hash != *hash {
        run.roots_dirty = true;
        return Err(format!("coil unwound 0x{} expected 0x{}", hex(&info.hash), hex(hash)));
    }
    run.hashes.remove(&info.number);
    run.stamps.remove(&info.number);
    run.headers.remove(&info.number);
    run.last_persist = run.last_persist.min(target);
    Ok(())
}

enum Derived {
    Block(Item),
    Refused(String),
}

fn derived_block(run: &mut CoilRun, chain: &chainspec::ChainConfig, parent: &safehead::Step, attributes: &derive::PayloadAttributes, workers: usize) -> Result<Derived, String> {
    let header = node::parse_header(parent.header.as_slice()).ok_or("parent header undecodable")?;
    let natives = natives_for(chain, attributes.timestamp);
    let parent_header = builder::ParentHeader {
        hash: parent.hash,
        number: header.number,
        timestamp: header.timestamp,
        gas_limit: header.gas_limit,
        gas_used: header.gas_used,
        base_fee: Some(header.base_fee.low_u64()),
        blob_gas_used: header.blob_gas_used,
        extra_data: header.extra_data.as_slice(),
    };
    let word = |bytes: &[u8]| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let defaults = chain.base_fee_params(attributes.timestamp);
    let (denominator, elasticity) = match attributes.eip1559_params {
        Some(params) if params != [0u8; 8] => (word(&params[0..4]), word(&params[4..8])),
        _ => (defaults.max_change_denominator as u32, defaults.elasticity_multiplier as u32),
    };
    let transactions: Vec<&[u8]> = attributes.transactions.iter().map(|raw| raw.as_slice()).collect();
    let wanted = builder::PayloadAttributes {
        timestamp: attributes.timestamp,
        prev_randao: attributes.prev_randao,
        fee_recipient: attributes.suggested_fee_recipient,
        gas_limit: attributes.gas_limit,
        eip1559_denominator: denominator,
        eip1559_elasticity: elasticity,
        min_base_fee: attributes.min_base_fee.unwrap_or(0),
        parent_beacon_block_root: attributes.parent_beacon_block_root,
        sequencer_transactions: transactions.as_slice(),
        no_tx_pool: true,
    };
    let settings = builder::BuildSettings { order: builder::PlanOrder::Insertion, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None, max_da_tx_size: None, max_da_block_size: None };
    let (outcome, _) = shadow_run(run, chain, &natives, &builder::NoClock, &parent_header, &wanted, &mut builder::Pool::new(), &settings, workers, 100, ShadowMode::Speculate, &ShadowStash::new(), 0, 0)?;
    let built = match outcome {
        builder::Outcome::Sealed(built) => built,
        builder::Outcome::Failed(builder::BuildError::SequencerTransaction { index, error }) => return Ok(Derived::Refused(format!("transaction {} {:?}", index, error))),
        builder::Outcome::Failed(builder::BuildError::SequencerVetoed { index, reason }) => return Ok(Derived::Refused(format!("transaction {} {}", index, reason.name()))),
        builder::Outcome::Failed(error) => return Err(format!("derived block {:?}", error)),
        builder::Outcome::Vetoed { reason, .. } => return Err(format!("derived block vetoed {}", reason.name())),
    };
    let mut sealed = built.header;
    (sealed.state_root, sealed.withdrawals_root, _) = seal_roots(run, &built.state, sealed.number)?;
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
    }))
}

struct ShadowClock {
    origin: std::time::Instant,
}

impl builder::Clock for ShadowClock {
    fn nanos(&self) -> u64 {
        self.origin.elapsed().as_nanos() as u64
    }
}

const MESSAGE_PASSER: [u8; 20] = [0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16];

fn shadow_pool(bodies: &[(&[u8], Option<Vec<Address>>)]) -> Result<(builder::Pool, usize), String> {
    let mut pool = builder::Pool::new();
    let mut candidates: usize = 0;
    for (body, senders) in bodies.iter() {
        let list = match node::transactions_of(body) {
            Some(list) => list,
            None => return Err("shadow body undecodable".to_string()),
        };
        let mut index: usize = 0;
        while index < list.len() {
            let raw = list[index];
            if !raw.is_empty() && raw[0] != types::DEPOSIT_TX_TYPE {
                let inserted = match senders {
                    Some(known) if index < known.len() => pool.insert_recovered(raw, &known[index], 0),
                    _ => pool.insert(raw, 0),
                };
                if inserted.is_ok() {
                    candidates += 1;
                }
            }
            index += 1;
        }
    }
    Ok((pool, candidates))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShadowMode {
    Speculate,
    Record,
    Replay,
    Keep,
    Reuse,
    Extend,
}

struct ShadowStash {
    entries: std::cell::RefCell<HashMap<B256, executor::Speculation>>,
    hits: std::cell::Cell<u32>,
    unstamped: std::cell::Cell<u32>,
}

impl ShadowStash {
    fn new() -> ShadowStash {
        ShadowStash { entries: std::cell::RefCell::new(HashMap::default()), hits: std::cell::Cell::new(0), unstamped: std::cell::Cell::new(0) }
    }

    fn known(&self, context: &executor::BlockContext, hashes: &[B256], take: bool) -> Vec<Option<executor::Speculation>> {
        let mut entries = self.entries.borrow_mut();
        let mut hits: u32 = 0;
        let mut unstamped: u32 = 0;
        let known: Vec<Option<executor::Speculation>> = hashes
            .iter()
            .map(|hash| {
                let found = if take { entries.remove(hash) } else { entries.get(hash).cloned() };
                match found {
                    Some(speculation) if speculation.stamp.admits(context) => {
                        hits += 1;
                        Some(speculation)
                    }
                    Some(_) => {
                        unstamped += 1;
                        None
                    }
                    None => None,
                }
            })
            .collect();
        self.hits.set(hits);
        self.unstamped.set(unstamped);
        known
    }
}

struct IdleGate {
    sequencer: std::cell::Cell<usize>,
}

impl builder::CommitGate for IdleGate {
    fn begin(&self) {}

    fn veto(&self) -> Option<builder::RejectReason> {
        match self.sequencer.get() {
            0 => Some(builder::RejectReason::BlockGasLimit),
            left => {
                self.sequencer.set(left - 1);
                None
            }
        }
    }
}

struct Keeping<'a, P> {
    inner: P,
    stash: &'a ShadowStash,
}

impl<'a, D: evm::Database, N: evm::NativeSet, P: builder::Speculator<D, N>> builder::Speculator<D, N> for Keeping<'a, P> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        self.inner.budget(gas_remaining)
    }

    fn speculate(&self, executor: &mut executor::BlockExecutor<'_, D, N>, transactions: &[&[u8]], senders: &[Address], stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        let hashes: Vec<B256> = transactions.iter().map(|raw| keccak::keccak256(raw)).collect();
        let known = self.stash.known(executor.context(), hashes.as_slice(), false);
        let speculations = self.inner.speculate_known(executor, transactions, senders, known, stats);
        let mut entries = self.stash.entries.borrow_mut();
        entries.clear();
        for (hash, speculation) in hashes.iter().zip(speculations.iter()) {
            if let Some(speculation) = speculation {
                entries.insert(*hash, speculation.clone());
            }
        }
        speculations
    }
}

struct Reusing<'a, P> {
    inner: P,
    stash: &'a ShadowStash,
}

impl<'a, D: evm::Database, N: evm::NativeSet, P: builder::Speculator<D, N>> builder::Speculator<D, N> for Reusing<'a, P> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        self.inner.budget(gas_remaining)
    }

    fn speculate(&self, executor: &mut executor::BlockExecutor<'_, D, N>, transactions: &[&[u8]], senders: &[Address], stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        let hashes: Vec<B256> = transactions.iter().map(|raw| keccak::keccak256(raw)).collect();
        let known = self.stash.known(executor.context(), hashes.as_slice(), true);
        self.stash.entries.borrow_mut().clear();
        self.inner.speculate_known(executor, transactions, senders, known, stats)
    }
}

struct Recording<'a, P> {
    inner: P,
    stash: &'a ShadowStash,
}

impl<'a, D: evm::Database, N: evm::NativeSet, P: builder::Speculator<D, N>> builder::Speculator<D, N> for Recording<'a, P> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        self.inner.budget(gas_remaining)
    }

    fn speculate(&self, executor: &mut executor::BlockExecutor<'_, D, N>, transactions: &[&[u8]], senders: &[Address], stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        let speculations = self.inner.speculate(executor, transactions, senders, stats);
        let mut entries = self.stash.entries.borrow_mut();
        entries.clear();
        for (raw, speculation) in transactions.iter().zip(speculations.into_iter()) {
            if let Some(speculation) = speculation {
                entries.insert(keccak::keccak256(raw), speculation);
            }
        }
        Vec::new()
    }
}

struct Replay<'a> {
    stash: &'a ShadowStash,
    budget_percent: u64,
    late_percent: u8,
}

impl<'a, D: evm::Database, N: evm::NativeSet> builder::Speculator<D, N> for Replay<'a> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        gas_remaining.saturating_mul(self.budget_percent) / 100
    }

    fn speculate(&self, _executor: &mut executor::BlockExecutor<'_, D, N>, transactions: &[&[u8]], _senders: &[Address], _stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        let mut entries = self.stash.entries.borrow_mut();
        transactions
            .iter()
            .map(|raw| {
                let hash = keccak::keccak256(raw);
                let speculation = entries.remove(&hash);
                if hash[31] % 100 < self.late_percent { None } else { speculation }
            })
            .collect()
    }
}

fn shadow_run<C: builder::Clock, S: builder::Source>(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, clock: &C, parent: &builder::ParentHeader, attributes: &builder::PayloadAttributes, pool: &mut S, settings: &builder::BuildSettings, workers: usize, budget_percent: u64, mode: ShadowMode, stash: &ShadowStash, late_percent: u8, budget_ns: u64) -> Result<(builder::Outcome, builder::BuildStats), String> {
    if workers > 0 {
        run.parked.wake();
        run.parked.clear();
        let source = std::cell::RefCell::new(follow::CoilSource::new(&mut run.store, &run.hashes));
        let (outcome, stats) = {
            let settled = run.crew.base().settled(&source);
            let speculator = follow::CrewSpeculator { crew: &run.crew, source: &source, natives: natives.clone(), workers, budget_percent, budget_ns };
            let db = sched::ReaderDb::new(&settled);
            let result = match mode {
                ShadowMode::Speculate => builder::build_with(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &speculator),
                ShadowMode::Record => builder::build_with(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &Recording { inner: speculator, stash }),
                ShadowMode::Replay => builder::build_with(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &Replay { stash, budget_percent, late_percent }),
                ShadowMode::Keep => builder::build_with(chain, db, natives, &IdleGate { sequencer: std::cell::Cell::new(attributes.sequencer_transactions.len()) }, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &Keeping { inner: speculator, stash }),
                ShadowMode::Reuse => builder::build_with(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &Reusing { inner: speculator, stash }),
                ShadowMode::Extend => builder::build_with(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &Keeping { inner: speculator, stash }),
            };
            (result.outcome, result.stats)
        };
        let mut source = source.into_inner();
        source.finish();
        if let Some(error) = source.failure {
            return Err(format!("shadow store read {:?}", error));
        }
        return Ok((outcome, stats));
    }
    let result = {
        let backing = follow::CoilBacking::new(&mut run.store, &run.hashes);
        let cache = std::mem::replace(&mut run.codes, node::CodeCache::new(0));
        builder::build(chain, Overlay::with_cache(backing, cache), natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings)
    };
    match result.db {
        Some(mut overlay) => {
            run.codes = overlay.take_cache();
            if let Some(error) = overlay.backing_mut().failure {
                return Err(format!("shadow store read {:?}", error));
            }
        }
        None => run.codes = node::CodeCache::new(CODE_CACHE),
    }
    Ok((result.outcome, result.stats))
}

fn seal_roots(run: &mut CoilRun, state: &evm::StateDiff, number: u64) -> Result<(B256, B256, u64), String> {
    let (state_root, withdrawals_root, rooted, prior, _) = seal_roots_applied(run, state, number)?;
    roots_revert(run, state, number - 1, &prior)?;
    Ok((state_root, withdrawals_root, rooted))
}

fn seal_roots_applied(run: &mut CoilRun, state: &evm::StateDiff, number: u64) -> Result<(B256, B256, u64, B256, coil::ChangeSet), String> {
    let mut changes = coil::ChangeSet::new();
    follow::changes_from_diff(state, &mut changes);
    let prior = run.roots.root();
    let applied = run.roots.apply(&mut run.store, &mut changes, number);
    let withdrawals = match applied {
        Ok(_) => run.roots.warm_storage(&mut run.store, &keccak::keccak256(&MESSAGE_PASSER)),
        Err(_) => Ok([0u8; 32]),
    };
    let rooted = now_ns();
    let sealed = match (applied, withdrawals) {
        (Ok(state_root), Ok(withdrawals_root)) => Ok((state_root, withdrawals_root, rooted, prior, changes)),
        (Err(error), _) => Err(format!("seal rootd {:?}", error)),
        (_, Err(error)) => Err(format!("seal withdrawals root {:?}", error)),
    };
    if sealed.is_err() {
        roots_revert(run, state, number - 1, &prior)?;
    }
    sealed
}

fn shadow_build(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, parent: &ExecHeader, header: &ExecHeader, hash: &B256, bodies: &[(&[u8], Option<Vec<Address>>)], order: builder::PlanOrder, warm: bool, workers: usize, budget_percent: u64, prespeculate: bool, warm_root: u8, gas_limit: u64, late_percent: u8) -> Result<String, String> {
    let own = match node::transactions_of(bodies[0].0) {
        Some(list) => list,
        None => return Err("shadow body undecodable".to_string()),
    };
    let mut sequencer: usize = 0;
    while sequencer < own.len() && !own[sequencer].is_empty() && own[sequencer][0] == types::DEPOSIT_TX_TYPE {
        sequencer += 1;
    }
    let params = match chainspec::decode_jovian_extra_data(header.extra_data.as_slice()) {
        Ok(params) => params,
        Err(_) => return Ok(format!("B\t{}\tskip:extra_data", header.number)),
    };
    let parent_header = builder::ParentHeader {
        hash: header.parent_hash,
        number: parent.number,
        timestamp: parent.timestamp,
        gas_limit: parent.gas_limit,
        gas_used: parent.gas_used,
        base_fee: Some(parent.base_fee.low_u64()),
        blob_gas_used: parent.blob_gas_used,
        extra_data: parent.extra_data.as_slice(),
    };
    let attributes = builder::PayloadAttributes {
        timestamp: header.timestamp,
        prev_randao: header.prevrandao,
        fee_recipient: header.coinbase,
        gas_limit: if gas_limit > 0 { gas_limit } else { header.gas_limit },
        eip1559_denominator: params.denominator,
        eip1559_elasticity: params.elasticity,
        min_base_fee: match params.min_base_fee {
            Some(fee) => fee,
            None => 0,
        },
        parent_beacon_block_root: header.parent_beacon_block_root,
        sequencer_transactions: &own[0..sequencer],
        no_tx_pool: false,
    };
    let settings = builder::BuildSettings { order, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None, max_da_tx_size: None, max_da_block_size: None };
    let mut warm_nanos: u64 = 0;
    let stash = ShadowStash::new();
    if warm {
        let warm_started = now_ns();
        let (mut pool, _) = shadow_pool(bodies)?;
        let (outcome, _) = shadow_run(run, chain, natives, &builder::NoClock, &parent_header, &attributes, &mut pool, &settings, workers, budget_percent, if prespeculate { ShadowMode::Record } else { ShadowMode::Speculate }, &stash, late_percent, 0)?;
        if warm_root == 2 {
            if let builder::Outcome::Sealed(built) = outcome {
                let mut touches: Vec<([u8; 32], Option<[u8; 32]>)> = Vec::new();
                for account in built.state.accounts.iter() {
                    let key = keccak::keccak256(&account.address);
                    touches.push((key, None));
                    for (slot, _) in account.storage.iter() {
                        touches.push((key, Some(keccak::keccak256(&slot.to_be_bytes()))));
                    }
                }
                run.roots.hint(&mut run.store, touches.as_slice());
                loop {
                    match run.store.prefetch_poll(true) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(error) => return Err(format!("shadow prefetch {:?}", error)),
                    }
                }
            }
        } else if warm_root == 1 {
            if let builder::Outcome::Sealed(built) = outcome {
                let mut changes = coil::ChangeSet::new();
                follow::changes_from_diff(&built.state, &mut changes);
                let prior = run.roots.root();
                if let Err(error) = run.roots.apply(&mut run.store, &mut changes, header.number) {
                    return Err(format!("shadow warm rootd {:?}", error));
                }
                roots_revert(run, &built.state, header.number - 1, &prior)?;
            }
        }
        warm_nanos = now_ns() - warm_started;
    }
    let ingest_started = now_ns();
    let (mut pool, candidates) = shadow_pool(bodies)?;
    let ingest = now_ns() - ingest_started;
    let clock = ShadowClock { origin: std::time::Instant::now() };
    let misses_before = run.store.stats().page_misses;
    let started = now_ns();
    let (outcome, stats) = shadow_run(run, chain, natives, &clock, &parent_header, &attributes, &mut pool, &settings, workers, budget_percent, if prespeculate { ShadowMode::Replay } else { ShadowMode::Speculate }, &stash, late_percent, 0)?;
    let built_at = now_ns();
    let built = match outcome {
        builder::Outcome::Sealed(built) => built,
        builder::Outcome::Vetoed { candidate: _, reason } => return Ok(format!("B\t{}\tvetoed:{}", header.number, reason.name())),
        builder::Outcome::Failed(error) => return Ok(format!("B\t{}\tfailed:{:?}", header.number, error).replace(' ', "")),
    };
    let misses = run.store.stats().page_misses - misses_before;
    let root_started = now_ns();
    let (state_root, withdrawals_root, rooted) = seal_roots(run, &built.state, header.number)?;
    let built_count = built.transaction_count();
    let complete = built.included.len() + sequencer == own.len() && order == builder::PlanOrder::Insertion;
    let mut sealed = built.header;
    sealed.state_root = state_root;
    sealed.withdrawals_root = withdrawals_root;
    let status = if sealed.hash() == *hash {
        "same"
    } else if complete && header.withdrawals_root.is_some() && header.withdrawals_root != Some(withdrawals_root) {
        "withdrawals"
    } else if state_root == header.state_root {
        "state"
    } else {
        "differ"
    };
    let build_nanos = built_at - started;
    let root_nanos = rooted - root_started;
    Ok(format!(
        "B\t{}\t{}\twarm\t{:.3}\tcandidates\t{}\ttxs\t{}\tactual_txs\t{}\tgas\t{}\tactual_gas\t{}\tconsidered\t{}\trejected\t{}\tmisses\t{}\tingest\t{:.3}\tpre\t{:.3}\tplan\t{:.3}\texec\t{:.3}\tseal\t{:.3}\tseal_finish\t{:.3}\tseal_txroot\t{:.3}\troot\t{:.3}\ttotal\t{:.3}\tpriority\t{}\tspeculate\t{:.3}\tplanned\t{}\texecutions\t{}\taborts\t{}\tcommitted\t{}\tstale\t{}",
        header.number,
        status,
        warm_nanos as f64 / 1e6,
        candidates,
        built_count,
        own.len(),
        sealed.gas_used,
        header.gas_used,
        stats.considered,
        stats.rejected_total(),
        misses,
        ingest as f64 / 1e6,
        stats.stages.pre as f64 / 1e6,
        stats.stages.plan as f64 / 1e6,
        stats.stages.exec as f64 / 1e6,
        stats.stages.seal as f64 / 1e6,
        stats.stages.seal_finish as f64 / 1e6,
        stats.stages.seal_transactions_root as f64 / 1e6,
        root_nanos as f64 / 1e6,
        (build_nanos + root_nanos) as f64 / 1e6,
        stats.fees.priority.low_u128(),
        stats.stages.speculate as f64 / 1e6,
        stats.speculation.planned,
        stats.speculation.executions,
        stats.speculation.aborts,
        stats.speculation.committed,
        stats.speculation.stale
    ))
}

const PREWARM_MIN_TXS: usize = 4;

fn prewarm_block(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, body: node::Body, senders: &[Address]) -> Result<(), String> {
    let began = now_ns();
    let transactions = match body.transactions() {
        Some(transactions) => transactions,
        None => return Ok(()),
    };
    if transactions.len() != senders.len() || transactions.len() < PREWARM_MIN_TXS {
        return Ok(());
    }
    let warming = follow::prewarm_store(&mut run.store, chain, &run.mirror, &run.hashes, natives, header, &transactions, senders, run.prewarm, run.prewarm_rounds).map_err(|error| format!("prewarm {:?}", error))?;
    run.prewarm_stats[0] += 1;
    run.prewarm_stats[1] += warming.runs;
    run.prewarm_stats[2] += warming.misses;
    run.prewarm_stats[3] += warming.slots;
    run.prewarm_stats[4] += warming.codes;
    run.prewarm_stats[5] += now_ns() - began;
    run.prewarm_stats[6] += warming.chained;
    run.prewarm_stats[7] += warming.rounds;
    run.prewarm_stats[8] += warming.fetched;
    Ok(())
}

fn coil_execute(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, body: node::Body, senders: Senders, layer: Option<&stride::Layer>) -> Result<(BlockReport, evm::StateDiff), Stop> {
    begin_execution(run, header);
    let (report, diff) = {
        if layer.is_none() && run.parallel == 0 && run.prewarm > 0 {
            if let Senders::Known(senders) = senders {
                prewarm_block(run, chain, natives, header, body, senders)?;
            }
        }
        if layer.is_none() && run.parallel == 0 && run.probe_rounds > 0 && !matches!(senders, Senders::Unknown) {
            let probe_began = now_ns();
            let mut round = 0u32;
            while round < run.probe_rounds {
                let cache = std::mem::replace(&mut run.codes, node::CodeCache::new(0));
                let backing = follow::ProbeBacking::new(&mut run.store, &run.hashes);
                let (_, overlay) = node::probe_block(chain, Overlay::with_cache(backing, cache), natives, header, body, senders);
                let mut misses = 0u64;
                if let Some(mut overlay) = overlay {
                    let failed = overlay.backing_mut().failed;
                    misses = overlay.backing_mut().misses;
                    if !failed {
                        run.codes = overlay.take_cache();
                    }
                }
                if run.codes.budget() == 0 {
                    run.codes = node::CodeCache::new(CODE_CACHE);
                }
                run.probe_misses += misses;
                round += 1;
                run.probe_passes += 1;
                if misses == 0 {
                    break;
                }
                loop {
                    match run.store.prefetch_poll(true) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(error) => return Err(Stop::Node(format!("prefetch {:?}", error))),
                    }
                }
            }
            run.probe_nanos += now_ns() - probe_began;
        }
        run.exec_settle_mark = run.store.stats().settle_nanos;
        if run.parallel > 0 {
            let began = now_ns();
            run.warm_head.store(header.number, std::sync::atomic::Ordering::Release);
            run.parked.wake();
            run.parked.clear();
            let parked_before = run.parked.stats().park_nanos;
            let ahead_before = run.parked.ahead_stats();
            let parallel = run.parallel;
            let probes = run.probe_rounds;
            let result = with_source(run, |crew, source| match layer {
                Some(layer) => {
                    let source = std::cell::RefCell::new(stride::Reads { base: source, layer });
                    let result = follow::execute_parallel(chain, crew, &source, natives, header, body, senders, parallel, probes);
                    (result, source.into_inner().base)
                }
                None => {
                    let source = std::cell::RefCell::new(source);
                    let result = follow::execute_parallel(chain, crew, &source, natives, header, body, senders, parallel, probes);
                    (result, source.into_inner())
                }
            })?;
            let (report, diff, stats) = match result {
                Ok(done) => done,
                Err(failure) => return Err(wrong(failure_label(failure))),
            };
            report_parallel(run, stats, header.number, 1, began, parked_before, ahead_before);
            (report, diff)
        } else if let Some(layer) = layer {
            stride::serial(run, chain, natives, header, body, senders, layer)?
        } else {
            coil_serial(run, chain, natives, header, body, senders)?
        }
    };
    Ok((report, diff))
}

fn coil_block(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, hash: &B256, body: node::Body, senders: Senders, want_changes: bool) -> Result<(BlockReport, Option<follow::tail::BlockChanges>), Stop> {
    let _reading = run.store.read_undisturbed();
    let (report, checked) = coil_check(run, chain, natives, header, hash, body, senders)?;
    let (diff, matched) = match checked {
        Some(checked) => checked,
        None => return Ok((report, None)),
    };
    let corrected = coil_store(run, header, hash, matched, &[])?;
    let changes = if want_changes { Some(follow::tail::BlockChanges::new(corrected.unwrap_or(diff))) } else { None };
    Ok((report, changes))
}

fn coil_check(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, hash: &B256, body: node::Body, senders: Senders) -> Result<(BlockReport, Option<(evm::StateDiff, Matched)>), Stop> {
    let entered = now_ns();
    let (report, diff) = coil_execute(run, chain, natives, header, body, senders, None)?;
    if !report.verified() {
        metrics::WRONG_BLOCKS.add(1);
        return Ok((report, None));
    }
    let matched = coil_match(run, chain, natives, header, hash, body, senders, &aides::Diff::Ready(&diff), run.parallel > 0, entered, None, &[])?;
    Ok((report, Some((diff, matched))))
}

enum Rooted {
    Places { prior: B256, root: B256, places: keyed::HashMap<B256, B256> },
    Changes { prior: B256, root: B256, changes: coil::ChangeSet },
}

fn coil_commit(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, hash: &B256, body: node::Body, senders: Senders, diff: &aides::Diff, parallel_used: bool, entered: u64, sealed: Option<Rooted>, earlier: &[stride::Checked]) -> Result<Option<evm::StateDiff>, Stop> {
    let matched = coil_match(run, chain, natives, header, hash, body, senders, diff, parallel_used, entered, sealed, earlier)?;
    coil_store(run, header, hash, matched, earlier)
}

fn coil_match(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, hash: &B256, body: node::Body, senders: Senders, diff: &aides::Diff, parallel_used: bool, entered: u64, sealed: Option<Rooted>, earlier: &[stride::Checked]) -> Result<Matched, Stop> {
    let prebuilt = sealed.is_some();
    if !prebuilt {
        run.roots.ready();
    }
    let sealed = match sealed {
        Some(Rooted::Changes { prior, root, changes }) => {
            run.changes = changes;
            Some((prior, root, None))
        }
        other => {
            follow::changes_from_diff(diff.get(), &mut run.changes);
            match other {
                Some(Rooted::Places { prior, root, places }) => Some((prior, root, Some(places))),
                _ => None,
            }
        }
    };
    if let Some(file) = run.capture.as_mut() {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&header.number.to_le_bytes());
        out.extend_from_slice(hash.as_slice());
        out.extend_from_slice(header.parent_hash.as_slice());
        out.extend_from_slice(header.state_root.as_slice());
        run.changes.encode(&mut out).ok_or_else(|| Stop::Node("invalid capture changes".to_string()))?;
        let framed = (out.len() as u64).to_le_bytes();
        if file.write_all(&framed).and_then(|_| file.write_all(&out)).is_err() {
            return Err(Stop::Node("capture write".to_string()));
        }
    }
    let settled = run.store.stats().settle_nanos;
    run.exec_settle_nanos += settled - run.exec_settle_mark;
    let began = now_ns();
    run.phase[0] = began - entered;
    run.phase[4] = settled - run.exec_settle_mark;
    let first = earlier.first().map_or(header, |block| &block.header);
    let info = coil::BlockInfo { number: header.number, hash: *hash, parent_hash: first.parent_hash };
    let sealed = match sealed {
        Some((prior, root, places)) if places.as_ref().is_none_or(|places| follow::adopt_storage_roots(&mut run.changes, places)) => Some((prior, root)),
        Some((prior, _, _)) => {
            roots_revert(run, diff.get(), first.number - 1, &prior)?;
            None
        }
        None => None,
    };
    if !earlier.is_empty() && !prebuilt {
        prefetch_commit(run)?;
    }
    let (prior, mut applied) = match sealed {
        Some((prior, root)) => (prior, Ok(root)),
        None => {
            let prior = run.roots.root();
            let asked = run.store.stats().page_misses;
            let applied = run.roots.apply(&mut run.store, &mut run.changes, header.number);
            run.root_reads = run.store.stats().page_misses - asked;
            (prior, applied)
        }
    };
    let mut corrected: Option<evm::StateDiff> = None;
    if let Ok(root) = applied {
        if root != header.state_root {
            roots_revert(run, diff.get(), first.number - 1, &prior)?;
            if parallel_used {
                let (serial_report, serial_diff) = coil_serial(run, chain, natives, header, body, senders)?;
                let parallel_lines = diff_lines(diff.get());
                let serial_lines = diff_lines(&serial_diff);
                for line in serial_lines.iter().filter(|line| !parallel_lines.contains(line)) {
                    println!("D\t{}\tserial\t{}", header.number, line);
                }
                for line in parallel_lines.iter().filter(|line| !serial_lines.contains(line)) {
                    println!("D\t{}\tparallel\t{}", header.number, line);
                }
                run.divergences += 1;
                metrics::DIVERGENCES.add(1);
                if !serial_report.verified() {
                    return Err(wrong(format!("serial retry after parallel root 0x{} failed verification", hex(&root))));
                }
                follow::changes_from_diff(&serial_diff, &mut run.changes);
                applied = run.roots.apply(&mut run.store, &mut run.changes, header.number);
                if let Ok(again) = applied {
                    if again != header.state_root {
                        roots_revert(run, &serial_diff, first.number - 1, &prior)?;
                    } else {
                        corrected = Some(serial_diff);
                    }
                }
            }
        }
    }
    let mut wrong_withdrawals = false;
    if let (Ok(root), Some(claimed)) = (&applied, header.withdrawals_root) {
        if *root == header.state_root && chain.is_active(chainspec::Fork::Isthmus, header.timestamp) {
            match run.roots.warm_storage(&mut run.store, &keccak::keccak256(&MESSAGE_PASSER)) {
                Ok(found) => wrong_withdrawals = found != claimed,
                Err(error) => applied = Err(error),
            }
        }
    }
    if wrong_withdrawals {
        roots_revert(run, corrected.as_ref().unwrap_or(diff.get()), first.number - 1, &prior)?;
        return Err(wrong("the header's withdrawals root is not the message passer's storage root".to_string()));
    }
    let nanos = now_ns() - began;
    run.commit_nanos += nanos;
    match applied {
        Err(error) => {
            run.roots_dirty = true;
            Err(Stop::Node(format!("commit {:?}", follow::CommitError::Root(error))))
        }
        Ok(root) if root != header.state_root => Err(wrong(format!("STATE ROOT MISMATCH computed 0x{} header 0x{}", hex(&root), hex(&header.state_root)))),
        Ok(_) => {
            run.root_nanos += nanos;
            run.root_settle_nanos += run.store.stats().settle_nanos - settled;
            run.phase[1] = nanos;
            let lanes = run.roots.stats().settle_nanos;
            run.phase[5] = run.store.stats().settle_nanos - settled + lanes - run.lane_settle;
            run.lane_settle = lanes;
            Ok(Matched { info, changes: std::mem::replace(&mut run.changes, coil::ChangeSet::new()), corrected, prebuilt })
        }
    }
}

fn stray_block(run: &mut CoilRun, chain: &'static chainspec::ChainConfig, keeper: &keeper::Keeper, real: &Item, workers: usize) -> Result<Option<Item>, String> {
    let (Some(step), Some(header), Some(list)) = (keeper.head(), node::parse_header(&real.header), node::transactions_of(&real.body)) else { return Ok(None) };
    let transactions: Vec<Vec<u8>> = list.iter().filter(|raw| raw.first() == Some(&types::DEPOSIT_TX_TYPE)).map(|raw| raw.to_vec()).collect();
    let params = chainspec::decode_jovian_extra_data(header.extra_data.as_slice()).map_err(|_| "extra data")?;
    let mut fees = [0u8; 8];
    fees[..4].copy_from_slice(&params.denominator.to_be_bytes());
    fees[4..].copy_from_slice(&params.elasticity.to_be_bytes());
    let attributes = derive::PayloadAttributes {
        timestamp: header.timestamp,
        timestamp_millis_part: 0,
        prev_randao: header.prevrandao,
        suggested_fee_recipient: header.coinbase,
        parent_beacon_block_root: header.parent_beacon_block_root,
        withdrawals: true,
        transactions,
        no_tx_pool: true,
        gas_limit: header.gas_limit,
        eip1559_params: Some(fees),
        min_base_fee: params.min_base_fee,
        l1_origin_number: 0,
        l1_origin_hash: [0; 32],
        sequence_number: 0,
        system_config: derive::SystemConfig::genesis(chain),
    };
    match derived_block(run, chain, step, &attributes, workers)? {
        Derived::Block(item) if item.hash != real.hash => Ok(Some(item)),
        _ => Ok(None),
    }
}

fn rewind_served(run: &mut CoilRun, keeper: &mut keeper::Keeper, number: u64, hash: &B256, header: &ExecHeader, rpc: Option<&rpc_service::RpcService>) -> Result<(), String> {
    keeper.recall(run, number);
    let first_lsn = run.store.lsn() + 1;
    let mut undone = rpc.map(|_| follow::tail::UndoneChanges::new());
    rewind_to(run, number, hash, &header.state_root, undone.as_mut())?;
    keeper.rewound(number);
    if let (Some(svc), Some(undone)) = (rpc, undone) {
        let (safe, finalized) = keeper.proven();
        let version = run.roots.take_olds().version;
        svc.rewind(rpc_service::Rewind { first_lsn, last_lsn: run.store.lsn(), number, hash: *hash, header: header.clone(), header_rlp: Vec::new(), undone, version, hashes: run.hashes.clone(), safe, finalized });
    }
    Ok(())
}

const SYNCED_WITHIN: u64 = 50;

fn sync_state(starting: u64, current: u64, peers: u64) -> Option<rpc_service::SyncState> {
    if peers > current + SYNCED_WITHIN { Some(rpc_service::SyncState { starting, current, highest: peers }) } else { None }
}

fn mind(run: &mut CoilRun, chain: &'static chainspec::ChainConfig, keeper: &mut keeper::Keeper, net: &mut Node, pending: &mut Shelf, recovery: &mut node::Recovery, parent: &mut B256, previous: &mut Option<ExecHeader>, next_number: &mut u64, idle: bool, workers: usize, rpc: Option<&rpc_service::RpcService>, anchor_number: u64, far_tip: u64) -> Result<(), String> {
    let marks = keeper.proven();
    keeper.listen();
    if let Some(switch) = keeper.arrived(net, run) {
        rewind_served(run, keeper, switch.target, &switch.hash, &switch.header, rpc)?;
        (*parent, *next_number, *previous) = (switch.hash, switch.target + 1, Some(switch.header));
        for item in switch.items {
            pending.put(Item { vouched: true, ..item }, recovery);
        }
    }
    if let Some((build, step)) = keeper.due(parent) {
        let header = node::parse_header(step.header.as_slice()).ok_or("safe header undecodable")?;
        if step.hash != *parent {
            rewind_served(run, keeper, step.number, &step.hash, &header, rpc)?;
            (*parent, *next_number, *previous) = (step.hash, step.number + 1, Some(header));
        }
        if let Some(svc) = rpc {
            svc.block_running(true);
        }
        let derived = derived_block(run, chain, &step, &build.attributes, workers);
        if let Some(svc) = rpc {
            svc.block_running(false);
        }
        match derived? {
            Derived::Block(item) => {
                keeper.built(item.number);
                pending.clear(item.number, recovery);
                pending.put(item, recovery);
            }
            Derived::Refused(reason) => {
                println!("R\tl1\trefused\t{}\t{}", step.number + 1, reason);
                keeper.refused();
            }
        }
    }
    if keeper.proven() != marks {
        metrics::proven(keeper.proven());
    }
    if let Some(svc) = rpc.filter(|_| keeper.proven() != marks) {
        let (safe, finalized) = keeper.proven();
        svc.update_meta(safe, finalized, sync_state(anchor_number, next_number.saturating_sub(1), net.peer_latest().max(far_tip)));
    }
    if idle && net.is_done() && keeper.is_near(*next_number, net.peer_latest().max(far_tip)) {
        keeper.look_back(net, run, *next_number - 1, *parent);
    }
    Ok(())
}

fn rlp_encode_header(header: &ExecHeader, transactions_root: &B256) -> Vec<u8> {
    let mut out = Vec::with_capacity(600);
    let mark = rlp::begin_list(&mut out);
    rlp::encode_bytes(&mut out, header.parent_hash.as_slice());
    rlp::encode_bytes(&mut out, &[0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47]);
    rlp::encode_bytes(&mut out, header.coinbase.as_slice());
    rlp::encode_bytes(&mut out, header.state_root.as_slice());
    rlp::encode_bytes(&mut out, transactions_root.as_slice());
    rlp::encode_bytes(&mut out, header.receipts_root.as_slice());
    rlp::encode_bytes(&mut out, header.logs_bloom.as_slice());
    rlp::encode_u64(&mut out, 0);
    rlp::encode_u64(&mut out, header.number);
    rlp::encode_u64(&mut out, header.gas_limit);
    rlp::encode_u64(&mut out, header.gas_used);
    rlp::encode_u64(&mut out, header.timestamp);
    rlp::encode_bytes(&mut out, header.extra_data.as_slice());
    rlp::encode_bytes(&mut out, header.prevrandao.as_slice());
    rlp::encode_bytes(&mut out, &[0u8; 8]);
    rlp::encode_be_trimmed(&mut out, header.base_fee.to_be_bytes().as_slice());
    if let Some(root) = header.withdrawals_root {
        rlp::encode_bytes(&mut out, root.as_slice());
        rlp::encode_u64(&mut out, header.blob_gas_used.unwrap_or(0));
        rlp::encode_u64(&mut out, 0);
        rlp::encode_bytes(&mut out, header.parent_beacon_block_root.unwrap_or([0u8; 32]).as_slice());
    }
    rlp::end_list(&mut out, mark);
    out
}

fn rlp_encode_body(transactions: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let outer = rlp::begin_list(&mut out);
    let txs = rlp::begin_list(&mut out);
    for raw in transactions {
        if !raw.is_empty() && raw[0] >= 0xc0 {
            out.extend_from_slice(raw.as_slice());
        } else {
            rlp::encode_bytes(&mut out, raw.as_slice());
        }
    }
    rlp::end_list(&mut out, txs);
    let ommers = rlp::begin_list(&mut out);
    rlp::end_list(&mut out, ommers);
    let withdrawals = rlp::begin_list(&mut out);
    rlp::end_list(&mut out, withdrawals);
    rlp::end_list(&mut out, outer);
    out
}

#[derive(Default)]
struct ReplayDrill {
    skip: usize,
    stride: usize,
    wait_ms: u64,
    linger_ms: u64,
    pace_ms: u64,
    rewind_every: usize,
    rewind_depth: usize,
    state_file: String,
    headers_file: String,
    undo_blocks: usize,
    safe_lag: u64,
}

fn run_replay_chain(path: &str, datadir: &str, limit: usize, parallel: usize, serving: Option<rpc_service::RpcConfig>, drill: &ReplayDrill) {
    use std::io::BufRead;
    let chain = chainspec::chain_config_by_id(8453).or_stop("base chain");
    let file = std::fs::File::open(path).or_stop("replay chain file");
    let reader = std::io::BufReader::new(file);
    struct ReplayBlock {
        number: u64,
        timestamp: u64,
        gas_limit: u64,
        base_fee: U256,
        coinbase: Address,
        prevrandao: B256,
        parent_hash: B256,
        parent_beacon: Option<B256>,
        txs: Vec<Vec<u8>>,
        senders: Vec<Address>,
    }
    let mut codes: Vec<(B256, Vec<u8>)> = Vec::new();
    let mut blocks: Vec<ReplayBlock> = Vec::new();
    let mut init_accounts: HashMap<Address, Option<coil::AccountValue>> = HashMap::default();
    let mut init_slots: HashMap<(Address, [u8; 32]), U256> = HashMap::default();
    let mut init_hashes: HashMap<u64, B256> = HashMap::default();
    let mut used_codes: keyed::HashSet<usize> = keyed::HashSet::default();
    let mut loading_done = false;
    for line in reader.lines() {
        let line = line.or_stop("line");
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.is_empty() {
            continue;
        }
        match fields[0] {
            "code" => {
                let bytes = unhex(fields[1]);
                let hash = keccak::keccak256(bytes.as_slice());
                codes.push((hash, bytes));
            }
            "block" => {
                if limit > 0 && blocks.len() >= limit {
                    loading_done = true;
                    break;
                }
                let coinbase_bytes = unhex(fields[5]);
                let mut coinbase = [0u8; 20];
                coinbase.copy_from_slice(&coinbase_bytes);
                let parent_beacon = if fields[8] == "-" { None } else { Some(unhex32(fields[8])) };
                blocks.push(ReplayBlock {
                    number: fields[1].parse().or_stop("number"),
                    timestamp: fields[2].parse().or_stop("timestamp"),
                    gas_limit: fields[3].parse().or_stop("gas_limit"),
                    base_fee: U256::from_be_bytes(&unhex32(fields[4])),
                    coinbase,
                    prevrandao: unhex32(fields[6]),
                    parent_hash: unhex32(fields[7]),
                    parent_beacon,
                    txs: Vec::new(),
                    senders: Vec::new(),
                });
            }
            "tx" => {
                if let Some(block) = blocks.last_mut() {
                    block.txs.push(unhex(fields[1]));
                }
            }
            "absent" => {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(&unhex(fields[1]));
                init_accounts.entry(addr).or_insert(None);
            }
            "account" => {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(&unhex(fields[1]));
                if !init_accounts.contains_key(&addr) {
                    let code_hash = match fields[4].strip_prefix('@') {
                        Some(index) => {
                            let idx: usize = index.parse().or_stop("code index");
                            used_codes.insert(idx);
                            codes[idx].0
                        }
                        None => KECCAK_EMPTY,
                    };
                    init_accounts.insert(addr, Some(coil::AccountValue {
                        balance: U256::from_be_bytes(&unhex32(fields[2])),
                        nonce: fields[3].parse().or_stop("nonce"),
                        code_hash,
                        storage_root: coil::EMPTY_STORAGE_ROOT,
                    }));
                }
            }
            "storage" => {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(&unhex(fields[1]));
                let slot = unhex32(fields[2]);
                init_slots.entry((addr, slot)).or_insert_with(|| U256::from_be_bytes(&unhex32(fields[3])));
            }
            "blockhash" => {
                let num: u64 = fields[1].parse().or_stop("blockhash num");
                init_hashes.entry(num).or_insert_with(|| unhex32(fields[2]));
            }
            _ => {}
        }
    }
    let _ = loading_done;
    assert!(!blocks.is_empty(), "empty replay chain");
    for block in blocks.iter_mut() {
        let views: Vec<&[u8]> = block.txs.iter().map(|raw| raw.as_slice()).collect();
        block.senders = executor::recover_senders(views.as_slice()).into_iter().map(|s| s.unwrap_or([0u8; 20])).collect();
    }
    assert!(!datadir.is_empty(), "--replay-chain needs --datadir");
    let dir = format!("{}/replay-chain", datadir);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).or_stop("replay datadir");
    let store_prefix = format!("{}/coil", dir);
    let mut cfg = coil::Config::new();
    cfg.pool_pages = 1 << 16;
    cfg.checkpoint_background = true;
    cfg.checkpoint_blocks = 64;
    cfg.backing = sysraw::PageBacking::Transparent;
    if drill.undo_blocks > 0 {
        cfg.undo_blocks = drill.undo_blocks;
    }
    let mut store = coil::Store::create(store_prefix.as_bytes(), cfg).or_stop("replay store");
    let mut changes = coil::ChangeSet::new();
    for idx in used_codes.iter() {
        let (hash, bytes) = &codes[*idx];
        changes.add_code(hash, bytes.as_slice());
    }
    for (addr, acct) in init_accounts.iter() {
        if let Some(value) = acct {
            changes.set_account(addr, value);
        }
    }
    for ((addr, slot), value) in init_slots.iter() {
        if !value.is_zero() && matches!(init_accounts.get(addr), Some(Some(_))) {
            changes.set_slot(addr, slot, *value);
        }
    }
    let anchor_number = blocks[0].number - 1;
    let anchor_hash = blocks[0].parent_hash;
    let mut root_cfg = rootd::Config::new();
    root_cfg.arena_bytes = 256 << 20;
    root_cfg.backing = sysraw::PageBacking::Transparent;
    let mut roots = rootd::RootState::empty(root_cfg).or_stop("replay roots");
    let init_root = roots.apply(&mut store, &mut changes, anchor_number).or_stop("init root");
    store.commit(&coil::BlockInfo { number: anchor_number, hash: anchor_hash, parent_hash: [0u8; 32] }, &mut changes).or_stop("init commit");
    store.checkpoint().or_stop("init checkpoint");
    init_hashes.insert(anchor_number, anchor_hash);
    let mut check = if drill.stride > 0 {
        assert!((2..=coil::MAX_STRIDE as usize).contains(&drill.stride) && drill.rewind_every == 0 && serving.is_none());
        let anchor = coil::BlockInfo { number: anchor_number, hash: anchor_hash, parent_hash: [0; 32] };
        Some(stride::Replay::new(&dir, cfg, anchor, &mut changes, &mut roots, &init_hashes, parallel))
    } else {
        None
    };
    let mut recorded = Vec::new();
    let lagging = |number: u64, times: u64| (drill.safe_lag > 0).then(|| number.saturating_sub(times * drill.safe_lag).max(anchor_number));

    let start_serving = |store: &mut coil::Store, roots: &mut rootd::RootState, serving: rpc_service::RpcConfig, initial: rpc_service::InitialBlock| {
        let shelves = archive::open_history(&serving.history_directory, chain.chain_id, serving.history_disk_bytes, store, &initial.hashes);
        let svc = rpc_service::RpcService::start(store, roots.lookout(), network::Network::Base(chain), initial, serving, shelves).or_stop("replay rpc");
        if svc.proof_files().is_some() {
            roots.keep_olds();
        }
        println!("I\trpc\tport\t{}", svc.port());
        if drill.wait_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(drill.wait_ms));
        }
        svc
    };
    let mut serving = serving;
    let mut rpc_svc = if let Some(serving) = serving.take_if(|_| drill.skip == 0) {
        let init_header = ExecHeader {
            parent_hash: [0u8; 32],
            coinbase: blocks[0].coinbase,
            state_root: init_root,
            receipts_root: [0u8; 32],
            logs_bloom: [0u8; 256],
            number: anchor_number,
            gas_limit: blocks[0].gas_limit,
            gas_used: 0,
            timestamp: blocks[0].timestamp.saturating_sub(1),
            prevrandao: blocks[0].prevrandao,
            base_fee: blocks[0].base_fee,
            blob_gas_used: Some(0),
            parent_beacon_block_root: blocks[0].parent_beacon,
            extra_data: Vec::new(),
            withdrawals_root: Some(coil::EMPTY_STORAGE_ROOT),
        };
        let init_rlp = rlp_encode_header(&init_header, &coil::EMPTY_STORAGE_ROOT);
        let initial = rpc_service::InitialBlock { number: anchor_number, hash: anchor_hash, header: Some(init_header), header_rlp: Some(init_rlp), hashes: init_hashes.clone() };
        Some(start_serving(&mut store, &mut roots, serving, initial))
    } else {
        None
    };

    let parked = std::sync::Arc::new(sched::Parked::new());
    let crew = sched::Crew::new(std::sync::Arc::clone(&parked));
    let mut code_cache = node::CodeCache::new(128 << 20);
    let mut hashes = init_hashes;
    let mut total_exec_ns = 0u64;
    let mut total_root_ns = 0u64;
    let mut total_commit_ns = 0u64;
    let mut total_publish_ns = 0u64;
    let mut total_gas = 0u64;
    let mut total_txs = 0u64;
    let mut mixed_receipts = 0u64;
    let mut real_headers: HashMap<u64, Vec<u8>> = HashMap::default();
    if !drill.headers_file.is_empty() {
        for line in std::fs::read_to_string(&drill.headers_file).or_stop("replay headers").lines() {
            let (number, header) = line.split_once(' ').or_stop("number and header");
            real_headers.insert(number.parse().or_stop("header number"), unhex(header));
        }
    }
    let transactions_roots: Vec<B256> = blocks.iter().map(|block| types::ordered_trie_root(&block.txs.iter().map(|raw| raw.as_slice()).collect::<Vec<&[u8]>>())).collect();
    let wall_began = now_ns();
    let mut heads: Vec<(B256, ExecHeader)> = Vec::new();
    let mut at = 0usize;
    let mut until_rewind = drill.rewind_every;
    while at < blocks.len() {
        if drill.rewind_every > 0 && until_rewind == 0 && at > drill.rewind_depth {
            until_rewind = drill.rewind_every + drill.rewind_depth;
            let target = at - drill.rewind_depth - 1;
            let first_lsn = store.lsn() + 1;
            store.undo_changes(drill.rewind_depth, &mut changes).or_stop("replay undo");
            let mut undone = follow::tail::UndoneChanges::new();
            undone.add(&changes);
            roots.apply(&mut store, &mut changes, blocks[target].number).or_stop("replay undo root");
            for _ in 0..drill.rewind_depth {
                store.unwind().or_stop("replay unwind");
            }
            hashes.retain(|number, _| *number <= blocks[target].number);
            heads.truncate(target + 1);
            let (hash, header) = &heads[target];
            if let Some(svc) = rpc_svc.as_ref() {
                let version = roots.take_olds().version;
                svc.rewind(rpc_service::Rewind { first_lsn, last_lsn: store.lsn(), number: blocks[target].number, hash: *hash, header: header.clone(), header_rlp: Vec::new(), undone, version, hashes: hashes.clone(), safe: None, finalized: None });
            }
            at = target + 1;
        }
        until_rewind = until_rewind.saturating_sub(1);
        if drill.pace_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(drill.pace_ms));
        }
        let block = &blocks[at];
        at += 1;
        let natives = natives_for(chain, block.timestamp);
        let body_rlp = rlp_encode_body(block.txs.as_slice());
        let tx_views: Vec<&[u8]> = block.txs.iter().map(|raw| raw.as_slice()).collect();
        let exec_header = ExecHeader {
            parent_hash: block.parent_hash,
            coinbase: block.coinbase,
            state_root: [0u8; 32],
            receipts_root: [0u8; 32],
            logs_bloom: [0u8; 256],
            number: block.number,
            gas_limit: block.gas_limit,
            gas_used: 0,
            timestamp: block.timestamp,
            prevrandao: block.prevrandao,
            base_fee: block.base_fee,
            blob_gas_used: Some(0),
            parent_beacon_block_root: block.parent_beacon,
            extra_data: Vec::new(),
            withdrawals_root: Some(coil::EMPTY_STORAGE_ROOT),
        };
        if let Some(svc) = rpc_svc.as_ref() {
            svc.block_running(true);
        }
        let t0 = now_ns();
        let (output_gas, output_receipts_root, output_bloom, output_blob_gas, receipts, diff) = if parallel > 0 && check.is_none() {
            parked.wake();
            parked.clear();
            let source = std::cell::RefCell::new(follow::CoilSource::new(&mut store, &hashes));
            let (report, diff, _) = follow::execute_parallel(chain, &crew, &source, &natives, &exec_header, node::Body::Encoded(body_rlp.as_slice()), Senders::Known(block.senders.as_slice()), parallel, 0).or_stop("parallel exec");
            source.into_inner().finish();
            let receipts: Vec<history::Receipt> = report.receipts.into_iter().map(history::receipt_from_summary).collect();
            (report.gas_used, report.computed_receipts_root, [0u8; 256], Some(0), receipts, diff)
        } else {
            let input = node::block_input(&exec_header, tx_views.as_slice(), Senders::Known(block.senders.as_slice()));
            let cache = std::mem::replace(&mut code_cache, node::CodeCache::new(0));
            let overlay = Overlay::with_cache(follow::CoilBacking::new(&mut store, &hashes), cache);
            let (output, mut overlay) = executor::execute_block(chain, overlay, &natives, &input).or_stop("serial exec");
            code_cache = overlay.take_cache();
            let receipts: Vec<history::Receipt> = output.receipts.iter().map(history::receipt_from_executed).collect();
            (output.gas_used, output.receipts_root, output.logs_bloom, output.blob_gas_used, receipts, output.state)
        };
        let t1 = now_ns();
        follow::changes_from_diff(&diff, &mut changes);
        let state_root = roots.apply(&mut store, &mut changes, block.number).or_stop("replay root");
        let t2 = now_ns();
        let mut final_header = exec_header;
        final_header.gas_used = output_gas;
        final_header.receipts_root = output_receipts_root;
        final_header.logs_bloom = output_bloom;
        final_header.blob_gas_used = output_blob_gas;
        final_header.state_root = state_root;
        let header_rlp = match real_headers.get(&block.number) {
            Some(header) => header.clone(),
            None => rlp_encode_header(&final_header, &transactions_roots[at - 1]),
        };
        let block_hash = blocks.get(at).map_or_else(|| keccak::keccak256(header_rlp.as_slice()), |next| next.parent_hash);
        store.commit(&coil::BlockInfo { number: block.number, hash: block_hash, parent_hash: block.parent_hash }, &mut changes).or_stop("replay commit");
        hashes.insert(block.number, block_hash);
        if let Some(check) = check.as_mut() {
            check.record(&diff);
            final_header.withdrawals_root = Some(store.account(&MESSAGE_PASSER).unwrap().map_or(coil::EMPTY_STORAGE_ROOT, |value| value.storage_root));
            recorded.push((block_hash, final_header.clone(), body_rlp.clone(), block.senders.clone()));
        }
        if drill.rewind_every > 0 {
            heads.push((block_hash, final_header.clone()));
        }
        let t3 = now_ns();
        metrics::committed(&final_header, [t1 - t0, t2 - t1, t3 - t2], false, &store.stats());
        if let Some(svc) = rpc_svc.as_ref() {
            svc.block_running(false);
            svc.commit_block(rpc_service::CommittedBlock {
                lsn: store.lsn(),
                number: block.number,
                hash: block_hash,
                header: final_header,
                header_rlp,
                body_rlp,
                access_list: Vec::new(),
                receipts,
                senders: Some(block.senders.clone()),
                changes: follow::tail::BlockChanges::new(diff),
                record: if svc.keeps_state() { store.last_record().to_vec() } else { Vec::new() },
                olds: roots.take_olds(),
                safe: lagging(block.number, 1),
                finalized: lagging(block.number, 2),
                syncing: None,
            });
        }
        let t4 = now_ns();
        total_exec_ns += t1 - t0;
        total_root_ns += t2 - t1;
        total_commit_ns += t3 - t2;
        total_publish_ns += t4 - t3;
        if let Some(serving) = serving.take_if(|_| at == drill.skip) {
            let initial = rpc_service::InitialBlock { number: block.number, hash: block_hash, header: None, header_rlp: None, hashes: hashes.clone() };
            rpc_svc = Some(start_serving(&mut store, &mut roots, serving, initial));
        }
        total_gas += output_gas;
        total_txs += block.txs.len() as u64;
        mixed_receipts = mixed_receipts.rotate_left(7) ^ u64::from_le_bytes(output_receipts_root[0..8].try_into().unwrap());
    }
    let wall_ns = now_ns() - wall_began;
    println!(
        "F\treplay\tblocks={}\ttxs={}\tgas={}\twall_ms={:.1}\texec_ms={:.1}\troot_ms={:.1}\tcommit_ms={:.1}\tpub_ms={:.2}\tblocks_per_s={:.1}\tmgas_per_s={:.1}\treceipts={:016x}",
        blocks.len(),
        total_txs,
        total_gas,
        wall_ns as f64 / 1e6,
        total_exec_ns as f64 / 1e6,
        total_root_ns as f64 / 1e6,
        total_commit_ns as f64 / 1e6,
        total_publish_ns as f64 / 1e6,
        blocks.len() as f64 * 1e9 / wall_ns as f64,
        total_gas as f64 * 1e3 / wall_ns as f64,
        mixed_receipts
    );
    if let Some(mut check) = check {
        check.check(chain, &recorded, drill.stride);
        check.compare(&mut store, recorded.len());
    }
    if !drill.state_file.is_empty() {
        let mut out = String::new();
        for address in init_accounts.keys() {
            let value = store.account(address).or_stop("replay account");
            let (balance, nonce, code_hash) = value.map_or((U256::ZERO, 0, KECCAK_EMPTY), |value| (value.balance, value.nonce, value.code_hash));
            out.push_str(&format!("account 0x{} 0x{} {} 0x{}\n", hex(address), hex(&balance.to_be_bytes()), nonce, hex(&code_hash)));
        }
        for (address, slot) in init_slots.keys() {
            let value = store.storage(address, slot).or_stop("replay slot");
            out.push_str(&format!("slot 0x{} 0x{} 0x{}\n", hex(address), hex(slot), hex(&value.to_be_bytes())));
        }
        std::fs::write(&drill.state_file, out).or_stop("replay state file");
        println!("I\treplay\tstate_written");
    }
    if drill.linger_ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(drill.linger_ms));
    }
    if let Some(svc) = rpc_svc {
        svc.shutdown();
    }
}

fn time_holds(chain: &chainspec::ChainConfig, number: u64, body: &[u8]) -> bool {
    node::transactions_of(body).is_some_and(|transactions| derive::base_time_holds(chain, number, &transactions))
}

fn refuse(block: &Item, reason: &str, follow: bool, guide: &mut Guide, net: &mut Node, pending: &mut Shelf, recovery: &mut node::Recovery, halted: &mut Option<String>) {
    let now = now_ns();
    recovery.forget(sender_key(&block.hash));
    let range = net.range_of_supplier(block.supplier);
    let ranges = guide.refuse(block.number, block.hash, range, now);
    println!("E\t{}\t{}\t0\t0.000\tREFUSED 0x{} {}\tfrom\t{:?}\tranges\t{}\tvouched\t{}", block.number, block.transaction_count, hex(&block.hash), reason, range, ranges, block.vouched as u8);
    if block.vouched || (!follow && ranges >= INDEPENDENT) {
        *halted = Some(format!("{} {}", block.number, reason));
        return;
    }
    net.ban(block.supplier);
    pending.clear_unvouched(recovery);
    guide.rest(net, now, 0);
}

fn main() {
    halt::install();
    if std::env::args().nth(1).as_deref() == Some("ethereum") {
        return ethereum::main(std::env::args().skip(2).collect());
    }
    if std::env::args().nth(1).as_deref() == Some("consensus") {
        return beacon_node::main(std::env::args().skip(2).collect());
    }
    #[cfg(engine_fixtures)]
    if std::env::args().nth(1).as_deref() == Some("engine_fixtures") {
        return engine_fixtures::main(std::env::args().skip(2).collect());
    }
    #[cfg(engine_fixtures)]
    if std::env::args().nth(1).as_deref() == Some("block_speed") {
        return block_speed::main(std::env::args().skip(2).collect());
    }
    #[cfg(engine_fixtures)]
    if std::env::args().nth(1).as_deref() == Some("sync_check") {
        return sync_check::main(std::env::args().skip(2).collect());
    }
    #[cfg(engine_fixtures)]
    if std::env::args().nth(1).as_deref() == Some("tx_check") {
        return tx_check::main(std::env::args().skip(2).collect());
    }
    #[cfg(engine_fixtures)]
    if std::env::args().nth(1).as_deref() == Some("serve_check") {
        return serve_check::main(std::env::args().skip(2).collect());
    }
    #[cfg(engine_fixtures)]
    if std::env::args().nth(1).as_deref() == Some("l1_feed") {
        return l1_feed::main(std::env::args().skip(2).collect());
    }
    #[cfg(engine_fixtures)]
    if std::env::args().nth(1).as_deref() == Some("rpc_compare") {
        return rpc_compare::main(std::env::args().skip(2).collect());
    }
    let wide = memory::widen_code();
    let mut secret = [0u8; 32];
    let mut seed = [0u8; 32];
    sys::file::fill_random(&mut secret).or_stop("random");
    sys::file::fill_random(&mut seed).or_stop("random");
    let mut config = Config::base_mainnet(&secret, &seed);
    config.udp_port = Some(0);
    let mut rpc_address = String::new();
    let mut tag = "latest".to_string();
    let mut count: u64 = 2000;
    let mut until: u64 = 0;
    let mut stride = 8192u64;
    let mut stride_slots = 1usize << 18;
    let mut stride_beside = true;
    let mut stride_apart = true;
    let mut bootnodes: Vec<String> = Vec::new();
    let mut peers: Vec<String> = Vec::new();
    let mut duration_ms: u64 = 600_000;
    let mut quiet = false;
    let mut coil_snapshot = String::new();
    let mut coil_overlay = String::new();
    let mut coil_roots = String::new();
    let mut coil_hashes = String::new();
    let mut pool_mb: usize = 4096;
    let mut recover_threads: usize = 2;
    let mut arena_mb: usize = 48 << 10;
    let mut memory_mb: u64 = 0;
    let mut memo_mb: usize = 768;
    let mut root_lanes: usize = 8;
    let mut root_hints: u64 = 1;
    let mut scouts: u64 = 1;
    let mut outriders: Option<usize> = None;
    let mut capture = String::new();
    let mut persist = String::new();
    let mut persist_every: u64 = 512;
    let mut persist_apart: u64 = PERSIST_NANOS;
    let mut persist_pace_mb_s: u64 = 0;
    let mut persist_pace_alternate = false;
    let mut follow = false;
    let mut l1_url = String::new();
    let mut l1_beacon = String::new();
    let mut l1_net = l1_net::Settings { directory: String::new(), checkpoints: Vec::new(), fixed: Vec::new(), peers: 12, beacon_peers: 24, p2p_port: 0, beacon_port: 0 };
    let mut l1_only = false;
    let mut l1_doubt: u64 = 0;
    let mut stray_every: u64 = 0;
    let mut rewind_crash: u32 = 0;
    let mut undo_blocks: usize = 0;
    let mut first_word_s: u64 = 20;
    let mut cl_peers: Vec<String> = Vec::new();
    let mut cl_book_path = String::new();
    let mut own_milestones: Vec<(u64, B256)> = Vec::new();
    let mut unsafe_signer = String::new();
    let mut probe_rounds: u32 = 0;
    let mut prewarm: usize = 8;
    let mut prewarm_rounds: u32 = 3;
    let mut checkpoint_pace_mb_s: u64 = 0;
    let mut checkpoint_depth: usize = 0;
    let mut lookahead: u64 = 0;
    let mut warm_workers: usize = 4;
    let mut parallel: usize = 0;
    let mut miss_profile = false;
    let mut miss_trace = String::new();
    let mut sync_checkpoints = false;
    let mut keepalive_ms: u64 = 0;
    let mut sieve_mb: usize = 0;
    let mut value_mb: usize = 256;
    let mut jit: u16 = 0;
    let mut jit_mb: usize = 512;
    let mut sieve_step: u64 = 4096;
    let mut scrub_pages: u64 = 0;
    let mut scrub_alternate: u64 = 0;
    let mut fetch_ahead: u64 = 16384;
    let mut shadow_pool: i64 = -1;
    let mut shadow_order = builder::PlanOrder::Insertion;
    let mut shadow_warm = false;
    let mut shadow_parallel: usize = 0;
    let mut shadow_budget: u64 = 200;
    let mut shadow_prespeculate = false;
    let mut shadow_warm_root: u8 = 0;
    let mut shadow_gas_limit: u64 = 0;
    let mut shadow_late: u8 = 0;
    let mut engine_listen = String::new();
    let mut rpc_listen = String::new();
    let mut metrics_listen = String::new();
    let mut rpc_workers: usize = 4;
    let mut rpc_history: usize = 65_536;
    let mut rpc_sequencer = String::new();
    let mut rpc_cors = String::new();
    let mut rpc_max_body_mb: usize = 5;
    let mut rpc_max_response_mb: usize = 16;
    let mut rpc_max_batch: usize = rpc::PUBLIC_MAX_BATCH_CALLS;
    let mut rpc_history_mb: usize = 1024;
    let mut rpc_history_gb: u64 = 64;
    let mut state_history_gb: u64 = 32;
    let mut state_flush_blocks: u64 = 512;
    let mut proof_history_gb: u64 = 0;
    let mut rpc_idle_timeout: u64 = 30;
    let mut replay_chain_path = String::new();
    let mut drill = ReplayDrill::default();
    let mut genesis_path = String::new();
    let mut datadir = String::new();
    let mut block_time: u64 = 2;
    let mut engine_jwt = String::new();
    let mut engine_parent = String::new();
    let mut engine_warm = true;
    let mut engine_workers: Option<usize> = None;
    let mut engine_order = builder::PlanOrder::TipDescending;
    let mut engine_budget: u64 = 1000;
    let mut engine_inclusion = builder::Inclusion::Covered;
    let mut engine_reseal_ms: u64 = 0;
    let mut engine_reseal_txs: u64 = 1;
    let mut engine_reseal_budget_us: u64 = 3000;
    let mut pool_count: usize = base_pool::USUAL_COUNT;
    let mut pool_bytes: usize = base_pool::USUAL_BYTES;
    let mut pool_least_tip: u128 = 0;
    let mut pool_lifetime: u64 = base_pool::USUAL_LIFETIME;
    let mut scrub_cap: u64 = 64;
    let mut scrub_window_ms: u64 = 60;
    let mut sieve_toggle_s: u64 = 0;
    let mut parallel_toggle_s: u64 = 0;
    let mut patience: u32 = 0;
    let mut slice_us: u64 = 0;
    let mut parallel_alternate: usize = 0;
    let mut patience_waits: u32 = 0;
    let mut slice_alternate = false;
    let mut patience_toggle_s: u64 = 0;
    let mut patience_alternate = false;
    let mut runahead = false;
    let mut runahead_alternate = false;
    let mut block_lines = false;
    let mut checkpoint_pages: usize = 0;
    let mut keepalive_toggle_s: u64 = 0;
    let mut graceful = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().or_stop("missing value");
        match arg.as_str() {
            "--rpc" => rpc_address = value(),
            "--state-tag" => tag = value(),
            "--anchor-number" => config.head_number = value().parse().or_stop("anchor number"),
            "--anchor-hash" => config.head_hash = unhex32(&value()),
            "--anchor-timestamp" => config.head_timestamp = value().parse().or_stop("anchor timestamp"),
            "--count" => count = value().parse().or_stop("count"),
            "--stride" => stride = value().parse().or_stop("stride"),
            "--stride-slots" => stride_slots = value().parse().or_stop("stride slots"),
            "--stride-beside" => stride_beside = value() != "0",
            "--stride-apart" => stride_apart = value() != "0",
            "--until" => until = value().parse().or_stop("until"),
            "--bootnode" => bootnodes.push(value()),
            "--peer" => peers.push(value()),
            "--duration-ms" => duration_ms = value().parse().or_stop("duration"),
            "--quiet" => quiet = true,
            "--graceful" => graceful = true,
            "--coil" => coil_snapshot = value(),
            "--overlay" => coil_overlay = value(),
            "--roots" => coil_roots = value(),
            "--hashes" => coil_hashes = value(),
            "--pool-gb" => pool_mb = value().parse::<usize>().or_stop("pool gb") << 10,
            "--pool-mb" => pool_mb = value().parse().or_stop("pool mb"),
            "--memory-mb" => memory_mb = value().parse().or_stop("memory mb"),
            "--recover-threads" => recover_threads = value().parse().or_stop("recover threads"),
            "--arena-gb" => arena_mb = value().parse::<usize>().or_stop("arena gb") << 10,
            "--arena-mb" => arena_mb = value().parse().or_stop("arena mb"),
            "--root-memo-mb" => memo_mb = value().parse().or_stop("root memo mb"),
            "--root-lanes" => root_lanes = value().parse().or_stop("root lanes"),
            "--root-hints" => root_hints = value().parse().or_stop("root hints"),
            "--scouts" => scouts = value().parse().or_stop("scouts"),
            "--outriders" => outriders = Some(value().parse().or_stop("outriders")),
            "--capture-changes" => capture = value(),
            "--persist" => persist = value(),
            "--follow" => follow = true,
            "--l1" => l1_url = value(),
            "--l1-beacon" => l1_beacon = value(),
            "--l1-checkpoint" => l1_net.checkpoints = value().split(',').map(|text| consensus::root("--l1-checkpoint", text)).collect(),
            "--l1-dir" => l1_net.directory = value(),
            "--l1-peer" => l1_net.fixed.push(l1_net::fixed_peer(&value())),
            "--l1-p2p-port" => l1_net.p2p_port = value().parse().or_stop("l1 p2p port"),
            "--l1-beacon-port" => l1_net.beacon_port = value().parse().or_stop("l1 beacon port"),
            "--l1-only" => l1_only = value() == "1",
            "--l1-doubt" => l1_doubt = value().parse().or_stop("l1 doubt"),
            "--rewind-crash" => rewind_crash = value().parse().or_stop("rewind crash"),
            "--stray-every" => stray_every = value().parse().or_stop("stray every"),
            "--undo-blocks" => undo_blocks = value().parse().or_stop("undo blocks"),
            "--first-word-s" => first_word_s = value().parse().or_stop("first word s"),
            "--cl-peer" => cl_peers.push(value()),
            "--cl-book" => cl_book_path = value(),
            "--milestone" => {
                let text = value();
                let (number, hash) = text.split_once(':').or_stop("--milestone takes NUMBER:HASH");
                own_milestones.push((number.parse().or_stop("milestone number"), unhex32(hash)));
            }
            "--unsafe-signer" => unsafe_signer = value(),
            "--probe-rounds" => probe_rounds = value().parse().or_stop("probe rounds"),
            "--prewarm" => prewarm = value().parse().or_stop("prewarm"),
            "--prewarm-rounds" => prewarm_rounds = value().parse().or_stop("prewarm rounds"),
            "--checkpoint-pace-mb-s" => checkpoint_pace_mb_s = value().parse().or_stop("checkpoint pace"),
            "--checkpoint-depth" => checkpoint_depth = value().parse().or_stop("checkpoint depth"),
            "--parallel" => parallel = value().parse().or_stop("parallel"),
            "--lookahead" => lookahead = value().parse().or_stop("lookahead"),
            "--patience" => patience = value().parse().or_stop("patience"),
            "--patience-toggle-s" => patience_toggle_s = value().parse().or_stop("patience toggle"),
            "--patience-alternate" => patience_alternate = value() == "1",
            "--runahead" => runahead = value() == "1",
            "--runahead-alternate" => runahead_alternate = value() == "1",
            "--block-lines" => block_lines = value() == "1",
            "--patience-waits" => patience_waits = value().parse().or_stop("patience waits"),
            "--parallel-alternate" => parallel_alternate = value().parse().or_stop("parallel alternate"),
            "--slice-us" => slice_us = value().parse().or_stop("slice us"),
            "--slice-alternate" => slice_alternate = value() == "1",
            "--warm-workers" => warm_workers = value().parse().or_stop("warm workers"),
            "--miss-profile" => miss_profile = true,
            "--miss-trace" => miss_trace = value(),
            "--sync-checkpoints" => sync_checkpoints = true,
            "--keepalive-ms" => keepalive_ms = value().parse().or_stop("keepalive ms"),
            "--jit" => jit = value().parse().or_stop("jit"),
            "--jit-mb" => jit_mb = value().parse().or_stop("jit mb"),
            "--value-mb" => value_mb = value().parse().or_stop("value mb"),
            "--sieve-mb" => sieve_mb = value().parse().or_stop("sieve mb"),
            "--sieve-step" => sieve_step = value().parse().or_stop("sieve step"),
            "--scrub-pages" => scrub_pages = value().parse().or_stop("scrub pages"),
            "--scrub-alternate" => scrub_alternate = value().parse().or_stop("scrub alternate"),
            "--fetch-ahead" => fetch_ahead = value().parse().or_stop("fetch ahead"),
            "--shadow-pool" => shadow_pool = value().parse().or_stop("shadow pool"),
            "--shadow-warm" => shadow_warm = value() == "1",
            "--shadow-parallel" => shadow_parallel = value().parse().or_stop("shadow parallel"),
            "--shadow-budget" => shadow_budget = value().parse().or_stop("shadow budget"),
            "--shadow-prespeculate" => shadow_prespeculate = value() == "1",
            "--shadow-warm-root" => shadow_warm_root = value().parse().or_stop("shadow warm root"),
            "--shadow-gas-limit" => shadow_gas_limit = value().parse().or_stop("shadow gas limit"),
            "--shadow-late" => shadow_late = value().parse().or_stop("shadow late"),
            "--engine-listen" => engine_listen = value(),
            "--rpc-listen" => rpc_listen = value(),
            "--metrics-listen" => metrics_listen = value(),
            "--rpc-workers" => rpc_workers = value().parse().or_stop("rpc workers"),
            "--rpc-history" => rpc_history = value().parse().or_stop("rpc history"),
            "--rpc-history-mb" => rpc_history_mb = value().parse().or_stop("rpc history mb"),
            "--state-flush-blocks" => state_flush_blocks = value().parse().or_stop("state flush blocks"),
            "--state-history-gb" => state_history_gb = value().parse().or_stop("state history gb"),
            "--proof-history-gb" => proof_history_gb = value().parse().or_stop("proof history gb"),
            "--rpc-history-gb" => rpc_history_gb = value().parse().or_stop("rpc history gb"),
            "--rpc-sequencer" => rpc_sequencer = value(),
            "--rpc-cors" => rpc_cors = value(),
            "--rpc-max-body-mb" => rpc_max_body_mb = value().parse().or_stop("rpc max body mb"),
            "--rpc-max-response-mb" => rpc_max_response_mb = value().parse().or_stop("rpc max response mb"),
            "--rpc-max-batch" => rpc_max_batch = value().parse().or_stop("rpc max batch"),
            "--rpc-idle-timeout" => rpc_idle_timeout = value().parse().or_stop("rpc idle timeout"),
            "--replay-chain" => replay_chain_path = value(),
            "--replay-wait-ms" => drill.wait_ms = value().parse().or_stop("replay wait ms"),
            "--replay-skip" => drill.skip = value().parse().or_stop("replay skip"),
            "--replay-linger-ms" => drill.linger_ms = value().parse().or_stop("replay linger ms"),
            "--replay-pace-ms" => drill.pace_ms = value().parse().or_stop("replay pace ms"),
            "--replay-rewind-every" => drill.rewind_every = value().parse().or_stop("replay rewind every"),
            "--replay-rewind-depth" => drill.rewind_depth = value().parse().or_stop("replay rewind depth"),
            "--replay-headers" => drill.headers_file = value(),
            "--replay-stride" => drill.stride = value().parse().or_stop("replay stride"),
            "--replay-state" => drill.state_file = value(),
            "--replay-safe-lag" => drill.safe_lag = value().parse().or_stop("replay safe lag"),
            "--genesis" => genesis_path = value(),
            "--datadir" => datadir = value(),
            "--block-time" => block_time = value().parse().or_stop("block time"),
            "--engine-jwt" => engine_jwt = value(),
            "--engine-parent" => engine_parent = value(),
            "--engine-warm" => engine_warm = value() == "1",
            "--engine-workers" => engine_workers = Some(value().parse().or_stop("engine workers")),
            "--engine-order" => engine_order = plan_order(&value()),
            "--engine-budget" => engine_budget = value().parse().or_stop("engine budget"),
            "--engine-inclusion" => {
                engine_inclusion = match value().as_str() {
                    "covered" => builder::Inclusion::Covered,
                    "exact" => builder::Inclusion::Exact,
                    other => halt::stop(&format!("unknown engine inclusion {}", other)),
                }
            }
            "--engine-reseal-ms" => engine_reseal_ms = value().parse().or_stop("engine reseal ms"),
            "--engine-reseal-txs" => engine_reseal_txs = value().parse().or_stop("engine reseal txs"),
            "--engine-reseal-budget-us" => engine_reseal_budget_us = value().parse().or_stop("engine reseal budget"),
            "--shadow-order" => shadow_order = plan_order(&value()),
            "--txpool-count" => pool_count = value().parse().or_stop("txpool count"),
            "--txpool-mb" => pool_bytes = value().parse::<usize>().or_stop("txpool mb") << 20,
            "--min-tip" => pool_least_tip = value().parse().or_stop("min tip"),
            "--txpool-hours" => pool_lifetime = value().parse::<u64>().or_stop("txpool hours").saturating_mul(3600),
            "--scrub-extent-cap" => scrub_cap = value().parse().or_stop("scrub extent cap"),
            "--scrub-window-ms" => scrub_window_ms = value().parse().or_stop("scrub window ms"),
            "--sieve-toggle-s" => sieve_toggle_s = value().parse().or_stop("sieve toggle"),
            "--parallel-toggle-s" => parallel_toggle_s = value().parse().or_stop("parallel toggle"),
            "--checkpoint-pages" => checkpoint_pages = value().parse().or_stop("checkpoint pages"),
            "--keepalive-toggle-s" => keepalive_toggle_s = value().parse().or_stop("keepalive toggle"),
            "--persist-pace-mb-s" => persist_pace_mb_s = value().parse().or_stop("persist pace"),
            "--persist-pace-alternate" => persist_pace_alternate = value() == "1",
            "--persist-every" => persist_every = value().parse().or_stop("persist every"),
            "--persist-seconds" => persist_apart = value().parse::<u64>().or_stop("persist seconds") * 1_000_000_000,
            other => halt::stop(&format!("unknown argument {}", other)),
        }
    }
    if graceful {
        sysraw::signal::block(&STOP_SIGNALS).or_stop("signal mask");
    }
    let stop_signal = || if graceful { sysraw::signal::take(&STOP_SIGNALS).or_stop("signal wait") } else { None };
    let mut stopped: Option<u32> = None;
    assert!((1..=stride::MOST).contains(&stride), "--stride must be in 1..={}", stride::MOST);
    if follow && undo_blocks == 0 {
        undo_blocks = 1 << 14;
    }
    let engine_mode = !engine_listen.is_empty();
    let serving = if rpc_listen.is_empty() || engine_mode {
        None
    } else {
        let (listen_ip, listen_port) = rpc_service::parse_listen(&rpc_listen);
        let home = if !datadir.is_empty() { Some(datadir.as_str()) } else if persist.is_empty() { None } else { Some(directory_of(&persist)) };
        Some(rpc_service::RpcConfig {
            listen_ip,
            listen_port,
            workers: rpc_workers,
            history_blocks: rpc_history,
            history_bytes: rpc_history_mb << 20,
            history_directory: beside(home, "rpc-history"),
            history_disk_bytes: rpc_history_gb << 30,
            state_directory: beside(home, "state-history"),
            state_disk_bytes: state_history_gb << 30,
            state_flush_blocks: state_flush_blocks.max(1),
            proof_directory: beside(home, "proof-history"),
            proof_disk_bytes: proof_history_gb << 30,
            max_connections: rpcserver::DEFAULT_MAX_CONNECTIONS,
            sequencer_url: rpc_sequencer,
            cors: rpc::Cors::from_origin(rpc_cors.as_bytes()).or_stop("--rpc-cors must be one origin or *"),
            max_body_bytes: rpc_max_body_mb.max(1) << 20,
            max_response_bytes: rpc_max_response_mb.max(1) << 20,
            max_batch_calls: rpc_max_batch,
            idle_timeout_secs: rpc_idle_timeout,
        })
    };
    if !metrics_listen.is_empty() {
        metrics::serve(&metrics_listen).or_stop("metrics");
    }
    if jit > 0 {
        match forge::Forge::new(jit_mb << 20, jit) {
            Some(forge) => {
                assert!(FORGE.set(forge).is_ok());
                let _ = std::thread::Builder::new().name("jit".to_string()).spawn(|| FORGE.wait().work()).or_stop("jit thread");
            }
            None => eprintln!("I\tjit\tunavailable"),
        }
    }
    if !replay_chain_path.is_empty() {
        assert!(!datadir.is_empty(), "--replay-chain needs --datadir");
        std::fs::create_dir_all(&datadir).or_stop("datadir");
        claim(&[&datadir]);
        drill.undo_blocks = undo_blocks;
        run_replay_chain(&replay_chain_path, &datadir, count as usize, parallel, serving, &drill);
        report_engine();
        return;
    }
    let mut claimed: Vec<&str> = Vec::new();
    if !genesis_path.is_empty() {
        assert!(!datadir.is_empty(), "--genesis needs --datadir");
        std::fs::create_dir_all(&datadir).or_stop("datadir");
        claimed.push(&datadir);
    }
    for prefix in [&coil_overlay, &persist] {
        if !prefix.is_empty() {
            claimed.push(directory_of(prefix));
        }
    }
    claim(&claimed);
    rake_the_heap();
    let started_from = if genesis_path.is_empty() {
        None
    } else {
        let start = genesis_start(&genesis_path, &datadir, block_time);
        coil_snapshot = start.base.clone();
        coil_overlay = start.overlay.clone();
        coil_roots = start.roots.clone();
        coil_hashes = start.hashes.clone();
        engine_parent = hex(start.header.as_slice());
        config.head_number = 0;
        config.head_hash = start.hash;
        config.head_timestamp = start.timestamp;
        config.network_id = start.chain.chain_id;
        config.genesis_hash = start.hash;
        config.genesis_timestamp = start.timestamp;
        config.time_forks = start.chain.time_forks_after(start.timestamp);
        if persist.is_empty() {
            persist = format!("{}/head", datadir);
        }
        if let Some((number, hash, timestamp)) = persisted_head(&persist) {
            config.head_number = number;
            config.head_hash = hash;
            config.head_timestamp = timestamp;
            coil_hashes = format!("{}.hashes", persist);
        }
        Some(start)
    };
    if genesis_path.is_empty() && !persist.is_empty() && !coil_snapshot.is_empty() {
        if let Some((number, hash, timestamp)) = persisted_head(&persist) {
            if number != config.head_number {
                println!("I\tanchor\tgiven\t{}\tsaved\t{}\tgoing on from the saved one", config.head_number, number);
            }
            config.head_number = number;
            config.head_hash = hash;
            config.head_timestamp = timestamp;
            coil_hashes = format!("{}.hashes", persist);
        }
    }
    let mut anchor_number = config.head_number;
    let mut anchor_hash = config.head_hash;
    if until != 0 {
        count = until.saturating_sub(anchor_number);
    }
    let chain = match &started_from {
        Some(start) => start.chain,
        None => chainspec::chain_config_by_id(8453).or_stop("chain"),
    };
    let l1_access = match l1_url.as_str() {
        "" => None,
        "network" => Some(l1::Access::Network(std::sync::Arc::new(l1_net::Net::start(chain, &l1_net).unwrap_or_else(|reason| halt::stop(&format!("--l1 network: {}", reason)))))),
        _ => Some(l1::Access::Node { execution: l1_url, beacon: l1_beacon }),
    };
    let sepolia = chain.chain_id == elnet::node::BASE_SEPOLIA_CHAIN_ID;
    if sepolia {
        let identity = Config::base_sepolia(&secret, &seed);
        config.network_id = identity.network_id;
        config.genesis_hash = identity.genesis_hash;
        config.genesis_timestamp = identity.genesis_timestamp;
        config.time_forks = identity.time_forks;
    }
    let rpc = Rpc { address: rpc_address, stream: None, tag, codes: HashMap::default(), calls: 0, nanos: 0 };
    let mut state = Some(Overlay::new(rpc));
    state.as_mut().unwrap().set_block_hash(anchor_number, &anchor_hash);
    let engine_home = if !datadir.is_empty() { Some(datadir.as_str()) } else if persist.is_empty() { None } else { Some(directory_of(&persist)) };
    let mut coil_run = if coil_snapshot.is_empty() {
        None
    } else {
        let size_of = |name: String| std::fs::metadata(name).map_or(0, |file| file.len());
        let engine_rpc = if engine_mode && engine_home.is_some() {
            archive::most_memory(rpc_history_gb << 30) + past::most_memory(state_history_gb << 30)
        } else {
            0
        };
        let wants = memory::Wants {
            pool: (pool_mb as u64) << 20,
            checkpoint: coil::checkpoint_bytes(pool_mb << 20, checkpoint_pages) as u64,
            arena: (arena_mb as u64) << 20,
            roots_on_disk: size_of(format!("{}.fpages", persist)).max(size_of(format!("{}.fpages1", persist))).max(size_of(format!("{}.frontier", coil_roots))),
            values: (value_mb as u64) << 20,
            sieve: (sieve_mb as u64) << 20,
            code: CODE_CACHE as u64,
            jit: if jit > 0 { (jit_mb as u64) << 20 } else { 0 },
            memo: (memo_mb as u64) << 20,
            fetches: !engine_mode,
            txpool: 0,
            peers: 0,
            rpc: if !engine_mode { serving.as_ref().map_or(0, rpc_service::most_memory) } else { engine_rpc },
            l1: if matches!(l1_access, Some(l1::Access::Network(_))) { l1_net::MOST_MEMORY } else { 0 },
            blocks_ahead: if parallel > 0 { lookahead } else { 0 },
            blocks_kept: 0,
            may_use: memory_mb << 20,
        };
        let plan = memory::check(&wants).unwrap_or_else(|reason| halt::stop(&reason));
        println!("{}\tcode_pages={}", plan.line, wide);
        let arena_mb = (plan.arena >> 20) as usize;
        granary::allow_idle(plan.idle as usize);
        let mut run = coil_open(&coil_snapshot, &coil_overlay, &coil_roots, &persist, pool_mb, arena_mb, probe_rounds, !sync_checkpoints, sieve_mb, value_mb, checkpoint_pages, memo_mb, root_lanes, coil::Pace { bytes_per_second: checkpoint_pace_mb_s << 20, depth: checkpoint_depth }, undo_blocks);
        if keepalive_ms > 0 {
            start_keepalive(format!("{}.pages", coil_snapshot), keepalive_ms, keepalive_toggle_s);
        }
        run.persist_every = persist_every;
        run.persist_apart = persist_apart;
        run.persist_rate = persist_pace_mb_s << 20;
        run.persist_alternate = persist_pace_alternate;
        run.sieve_step = sieve_step;
        if scrub_pages > 0 {
            run.scrubber = Some(follow::Scrubber::new());
            run.scrub_pages = scrub_pages;
            run.scrub_alternate = scrub_alternate;
            run.scrub_cap = scrub_cap;
            run.scrub_window_ns = scrub_window_ms * 1_000_000;
            if !run.persist.is_empty() {
                let saved = std::fs::read(format!("{}.scrub", run.persist)).unwrap_or_default();
                if saved.len() == 40 {
                    let mut next = [0u8; 32];
                    next.copy_from_slice(&saved[0..32]);
                    run.store.set_scrub_cursor(next, u64::from_le_bytes(saved[32..40].try_into().unwrap()));
                    println!("I	scrub_resumed	next=0x{}	passes={}", hex(&next[0..8]), run.store.scrub_cursor().1);
                }
            }
        }
        run.root_hints = root_hints;
        run.scouts = scouts;
        run.outriders = outriders.unwrap_or(parallel.div_ceil(2));
        run.window_slots = stride_slots.max(1);
        run.prewarm = prewarm;
        run.prewarm_rounds = prewarm_rounds;
        if prewarm > 0 {
            precompiles::memo::enable();
        }
        run.sieve_toggle_s = sieve_toggle_s;
        run.parallel = parallel;
        run.overlap = stride_beside && parallel > 0;
        run.split_caches = stride_apart && parallel > 0;
        run.parallel_set = parallel;
        run.parallel_alternate = parallel_alternate;
        run.parallel_toggle_s = parallel_toggle_s;
        run.parked.set_patience(patience);
        run.parked.set_waits(patience_waits);
        run.patience = patience;
        run.patience_toggle_s = patience_toggle_s;
        run.patience_alternate = patience_alternate;
        run.runahead = runahead;
        run.runahead_alternate = runahead_alternate;
        run.block_lines = block_lines;
        run.slice_nanos = slice_us * 1000;
        run.slice_alternate = slice_alternate;
        run.patience_on = patience > 0 && patience_toggle_s == 0;
        run.lookahead = lookahead;
        if !capture.is_empty() {
            run.capture = Some(std::fs::File::create(&capture).or_stop("capture file"));
        }
        if parallel > 0 && lookahead > 0 {
            start_warmers(&mut run, chain, lookahead as usize, warm_workers);
        }
        run.miss_profile = miss_profile || !miss_trace.is_empty();
        if !miss_trace.is_empty() {
            run.profile.trace = Some(std::io::BufWriter::new(std::fs::File::create(&miss_trace).or_stop("miss trace file")));
        }
        if run.store.head().number != anchor_number {
            halt::stop(&format!("coil head {} is not the anchor {}", run.store.head().number, anchor_number));
        }
        if run.store.head().hash != anchor_hash {
            halt::stop(&format!("coil head 0x{} is not the anchor 0x{}", hex(&run.store.head().hash), hex(&anchor_hash)));
        }
        if run.roots.block() != anchor_number {
            halt::stop(&format!("rootd snapshot {} is not at the anchor {}", run.roots.block(), anchor_number));
        }
        for line in std::fs::read_to_string(&coil_hashes).or_stop("hashes file").lines() {
            let mut parts = line.split_whitespace();
            let number: u64 = parts.next().or_stop("number").parse().or_stop("number");
            if number > anchor_number {
                continue;
            }
            run.hashes.insert(number, unhex32(parts.next().or_stop("hash")));
            if let Some(stamp) = parts.next() {
                run.stamps.insert(number, stamp.parse().or_stop("timestamp"));
            }
        }
        run.stamps.insert(anchor_number, config.head_timestamp);
        metrics::head(anchor_number, Some(config.head_timestamp));
        run.hashes.insert(anchor_number, anchor_hash);
        if let Some((first, last)) = hashes_missing(&run.hashes, anchor_number) {
            println!("I\thashes_missing\t{}..{}\ta contract that asks for the hash of one of these blocks stops the node", first, last);
        }
        run.hashes_from = run.hashes.keys().copied().min().unwrap_or(anchor_number);
        run.rewind_crash = rewind_crash;
        Some(run)
    };
    let history = if engine_mode { Some((beside(engine_home, "rpc-history"), rpc_history_gb << 30)) } else { serving.as_ref().map(|serving| (serving.history_directory.clone(), serving.history_disk_bytes)) };
    let mut shelves = None;
    if let (Some(run), Some((directory, budget))) = (coil_run.as_mut(), history) {
        let (opened, back) = open_history(run, &directory, chain.chain_id, budget);
        shelves = opened;
        if let Some((hash, _, header)) = back {
            (anchor_number, anchor_hash) = (header.number, hash);
            (config.head_number, config.head_hash, config.head_timestamp) = (header.number, hash, header.timestamp);
        }
    }
    if engine_mode {
        let run = coil_run.as_mut().or_stop("engine mode needs --coil");
        run.engine = true;
        let state_dir = beside(engine_home, "state-history");
        let past_opened = if state_dir.is_empty() || state_history_gb == 0 {
            None
        } else {
            let (head, lull) = (run.store.head(), run.store.lull());
            match past::Past::open(&past::STATE, &state_dir, chain.chain_id, state_history_gb << 30, state_flush_blocks.max(1), head, lull, past::from_log(&mut run.store)) {
                Ok(opened) => Some(opened),
                Err(reason) => {
                    halt::say(&format!("E\tstate_history\t{} cannot be used, state is kept for the head block only: {}", state_dir, reason));
                    None
                }
            }
        };
        let (archive, shelves) = shelves.take().map_or((None, None), |(archive, shelves)| (Some(archive), Some(shelves)));
        let (past, keeper) = past_opened.map_or((None, None), |(past, keeper)| (Some(past), Some(keeper)));
        let from_archive = archive.as_ref().and_then(|archive| archive.header_of(anchor_number, &anchor_hash));
        let saved = if persist.is_empty() { None } else { persisted_block(&persist, anchor_number, &anchor_hash) };
        let (saved, saved_body) = saved.map_or((None, None), |saved| (Some(saved.header), saved.body));
        let raw = from_archive
            .clone()
            .or(saved)
            .or_else(|| if engine_parent.is_empty() { None } else { Some(unhex(&engine_parent)).filter(|bytes| keccak::keccak256(bytes.as_slice()) == anchor_hash) })
            .unwrap_or_else(|| halt::stop(&format!("engine head header for block {} 0x{} is not on disk", anchor_number, hex(&anchor_hash))));
        let head = node::parse_header(&raw).unwrap_or_else(|| halt::stop("engine head header cannot be decoded"));
        run.headers.insert(anchor_number, raw.clone());
        let mut scribes: Vec<std::thread::JoinHandle<()>> = Vec::new();
        if let (Some(archive), Some(shelves)) = (archive.clone(), shelves) {
            scribes.push(
                std::thread::Builder::new()
                    .name(String::from("rpc-history"))
                    .spawn(move || {
                        let failed = std::sync::Arc::clone(&archive);
                        halt::survive(Box::new(move |reason| {
                            halt::say(&format!("E\trpc_history\t{}: no more blocks are written until the next start", reason));
                            failed.abandon();
                        }));
                        archive.run(shelves);
                    })
                    .or_stop("rpc-history thread"),
            );
        }
        if let (Some(past), Some(keeper)) = (past.clone(), keeper) {
            scribes.push(
                std::thread::Builder::new()
                    .name(String::from("state-history"))
                    .spawn(move || {
                        let failed = std::sync::Arc::clone(&past);
                        halt::survive(Box::new(move |reason| {
                            halt::say(&format!("E\tstate_history\t{}: older state is given up until the next start", reason));
                            failed.abandon();
                        }));
                        past.run(keeper);
                    })
                    .or_stop("state-history thread"),
            );
        }
        let secret = std::fs::read(&engine_jwt).unwrap_or_else(|error| halt::stop(&format!("--engine-jwt {}: {}", engine_jwt, error)));
        let secret = jwt::parse_secret(&secret).unwrap_or_else(|_| halt::stop("--engine-jwt: the file must hold 32 bytes in hex"));
        let mut server = rpcserver::Server::new(16);
        if !rpc_listen.is_empty() {
            let (ip, port) = rpc_service::parse_listen(&rpc_listen);
            let mut policy = rpc::Policy::public(http::Limits { max_body_bytes: rpc_max_body_mb.max(1) << 20, ..rpc::PUBLIC_LIMITS });
            policy.cors = rpc::Cors::from_origin(rpc_cors.as_bytes()).or_stop("--rpc-cors must be one origin or *");
            let public = server.listen(ip, port, policy).unwrap_or_else(|errno| halt::stop(&format!("--rpc-listen {}: errno {}", rpc_listen, errno.0)));
            server.set_patience(public, PUBLIC_PATIENCE_MS);
            println!("I\trpc\tlistening\t{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], server.port(public).unwrap_or(port));
        }
        let (ip, port) = rpc_service::parse_listen(&engine_listen);
        let private = server.listen(ip, port, rpc::Policy::engine(Some(secret), http::DEFAULT_LIMITS)).unwrap_or_else(|errno| halt::stop(&format!("--engine-listen {}: errno {}", engine_listen, errno.0)));
        println!("I\tengine\tlistening\t{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], server.port(private).unwrap_or(port));
        let engine_workers = engine_workers.unwrap_or(if parallel > 0 { parallel } else { ENGINE_WORKERS });
        let settings = engine::Settings { workers: engine_workers, budget_percent: engine_budget, order: engine_order, inclusion: engine_inclusion, reseal_ms: engine_reseal_ms, reseal_txs: engine_reseal_txs, reseal_budget_us: engine_reseal_budget_us, pool: base_pool::limits(pool_count, pool_bytes, pool_least_tip, pool_lifetime) };
        let storage = engine::Storage { archive: archive.clone(), head_on_disk: from_archive.is_some(), head_body: saved_body.unwrap_or_default(), past: past.clone(), history_blocks: rpc_history, history_bytes: rpc_history_mb << 20 };
        let parked = std::sync::Arc::clone(&run.parked);
        let (ends, mut inbox, outbox) = front::link(std::sync::Arc::new(move || parked.nudge())).or_stop("front link");
        let recoverers = std::thread::available_parallelism().map(|count| (count.get() / 2).clamp(1, 32)).unwrap_or(1);
        let pool_law = std::sync::Arc::new(std::sync::Mutex::new(engine::law_after(chain, &head)));
        let desk = front::Front::new(ends, engine::Recoverer::new(std::sync::Arc::clone(&pool_law)), recoverers);
        let attending = std::thread::Builder::new().name("front".to_string()).spawn(move || engine::attend(server, desk)).or_stop("front thread");
        let mut serving = engine::Engine::new(run, chain, settings, storage, head, anchor_hash, raw.clone(), outbox, inbox.asked(), pool_law);
        #[cfg(engine_fixtures)]
        if let Some(count) = std::env::var("SW_POOL_FILL").ok().and_then(|text| text.parse::<usize>().ok()) {
            serving.fill_pool(count);
        }
        let began = now_ns();
        while now_ns() - began < duration_ms.saturating_mul(1_000_000) && !serving.unsound() && !halt::asked() {
            if let Some(signal) = stop_signal() {
                println!("I\tstopping\tsignal={}", signal);
                break;
            }
            inbox.wait(if engine_warm { serving.poll_timeout() } else { 2 });
            let mut ready = 0;
            while let Some(job) = inbox.next() {
                if let Some(job) = job.value() {
                    serving.take(job);
                    ready += 1;
                }
                if serving.unsound() {
                    break;
                }
            }
            serving.flush();
            if serving.unsound() {
                break;
            }
            serving.background();
            if engine_warm {
                if let Err(error) = serving.idle(ready) {
                    println!("E\twarm_error\t{}", error);
                }
            }
            serving.flush();
        }
        let lost = serving.unsound();
        if lost {
            println!("E\tstate_lost");
        } else if let Err(error) = serving.unseal() {
            println!("E\tunseal_error\t{}", error);
        }
        drop(serving);
        if let Some(archive) = archive.as_ref() {
            archive.close();
        }
        if let Some(past) = past.as_ref() {
            past.close();
        }
        for scribe in scribes {
            let _ = scribe.join();
        }
        let _ = attending.join();
        if lost {
            std::process::exit(1);
        }
        if let Some(run) = coil_run.as_mut() {
            if let Err(reason) = relaid_settle(run) {
                halt::stop(&reason);
            }
            coil_persist(run, false);
            coil_finish(run);
        }
        println!("F\tengine\tdone");
        return;
    }
    let rpc_svc = serving.map(|serving| {
        let run = coil_run.as_mut().or_stop("--rpc-listen needs --coil or --genesis");
        let header_rlp = started_from.as_ref().filter(|_| anchor_number == 0).map(|start| start.header.clone());
        let initial = rpc_service::InitialBlock {
            number: anchor_number,
            hash: anchor_hash,
            header: header_rlp.as_deref().and_then(node::parse_header),
            header_rlp,
            hashes: run.hashes.clone(),
        };
        let ip = serving.listen_ip;
        let svc = rpc_service::RpcService::start(&mut run.store, run.roots.lookout(), network::Network::Base(chain), initial, serving, shelves.take()).unwrap_or_else(|reason| halt::stop(&reason));
        run.proof_files = svc.proof_files();
        if run.proof_files.is_some() {
            run.roots.keep_olds();
        }
        println!("I\trpc\tlistening\t{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], svc.port());
        svc
    });
    if let Some(run) = coil_run.as_mut() {
        run.keeps_bodies = rpc_svc.is_none() && !persist.is_empty();
    }
    let queue = memory::queue(memory_mb << 20) as usize;
    config.sched.buffer_bytes = queue;
    let mut net = Node::new(config).or_stop("node");
    for text in &bootnodes {
        if let Some(contact) = discv5::Contact::from_enode(text.as_bytes()) {
            net.add_bootnode(contact);
        }
    }
    for text in &peers {
        if let Some((key, address, port)) = parse_enode(text.as_bytes()) {
            net.add_peer(&key, address, port);
        }
    }
    let out = halt::Console;
    let started = now_ns();
    let mut tip: u64 = 0;
    let mut statuses = 0u64;
    let mut settled = false;
    let mut ready = 0u64;
    let mut first_ready_at: Option<u64> = None;
    let end = if until != 0 { until } else if follow { u64::MAX } else { anchor_number.saturating_add(count) };
    let mut last: u64 = 0;
    let mut pending = Shelf::new();
    let mut cl_book: Book = if cl_book_path.is_empty() { Book::default() } else { book_load(&cl_book_path) };
    let mut cl_conn_peer: keyed::HashMap<u64, (([u8; 4], u16), multiaddr::PeerId)> = keyed::HashMap::default();
    let mut cl_book_saved_at: u64 = 0;
    let mut keeper = keeper::Keeper::new(chain, l1_access.map(|access| keeper::Source { access, only: l1_only, doubt_every: l1_doubt }));
    let mut reactor = if follow && !keeper.only_l1() {
        let mut seed = [0u8; 32];
        sys::file::fill_random(&mut seed).or_stop("random");
        let mut gossip = if sepolia { clnet::Config::base_sepolia() } else { clnet::Config::base_mainnet() };
        if chain.chain_id != gossip.chain_id {
            gossip.chain_id = chain.chain_id;
            gossip.bootnodes = Vec::new();
            gossip.discovery = false;
            gossip.unsafe_signer = chain.unsafe_block_signer.unwrap_or_default();
        }
        if !unsafe_signer.is_empty() {
            gossip.unsafe_signer = hex::decode_into_array(hex::strip_prefix(unsafe_signer.as_bytes())).or_stop("--unsafe-signer takes an address");
        }
        let mut cl = clnet::Node::new(gossip, &seed).or_stop("clnet node");
        for peer in cl_peers.iter() {
            let (host, port) = peer.rsplit_once(':').or_stop("cl peer ip:port");
            let octets: Vec<u8> = host.split('.').map(|part| part.parse().or_stop("cl peer ip")).collect();
            cl.add_static_peer(None, [octets[0], octets[1], octets[2], octets[3]], port.parse().or_stop("cl peer port"));
        }
        let ranked = book_ranked(&cl_book);
        for ((ip, port), peer, _) in ranked.iter() {
            cl.add_static_peer(Some(*peer), *ip, *port);
        }
        if !cl_book_path.is_empty() {
            println!("I\tcl_book\tloaded={}", ranked.len());
        }
        Some(clnet::reactor::Reactor::new(cl, ([0, 0, 0, 0], 0), None).or_stop("clnet sockets"))
    } else {
        None
    };
    let milestones: Vec<(u64, B256)> = if own_milestones.is_empty() {
        std::iter::successors(chainspec::milestone_from(chain, anchor_number + 1), |(number, _)| chainspec::milestone_from(chain, number + 1)).collect()
    } else {
        own_milestones.sort();
        own_milestones
    };
    println!("I\tmilestones\t{}\tlast\t{}", milestones.len(), milestones.last().map_or(0, |(number, _)| *number));
    let milestone_tip = milestones.last().map_or(0, |(number, _)| *number);
    if genesis_path.is_empty() || rpc_svc.is_some() || shadow_pool >= 0 || stray_every != 0 || !capture.is_empty() || block_lines || !miss_trace.is_empty() || miss_profile {
        stride = 1;
    }
    if let Some(run) = coil_run.as_mut().filter(|_| stride > 1) {
        run.store.keep_spares(STRIDE_SPARES);
        run.store.share_strides(run.parallel, STRIDE_GRAIN);
    }
    let mut retry_through = 0;
    let mut strides = 0u64;
    let mut strided = 0u64;
    let mut guide = Guide::new(milestones, reactor.is_some(), undo_blocks as u64, first_word_s, anchor_number, started);
    let mut first_stamp: Option<(u64, u64)> = None;
    let mut cl_agents: keyed::HashMap<u64, String> = keyed::HashMap::default();
    let mut head_stamp: (u64, u64) = (0, 0);
    let mut gossip_received = 0u64;
    let mut far: Option<(u64, B256)> = None;
    let mut gossip_unusable = 0u64;
    let mut gossip_executed = 0u64;
    let mut gossip_lags: Vec<u64> = Vec::new();
    let mut slot_lags: Vec<u64> = Vec::new();
    let mut fetched = 0u64;
    let mut fetch_done_at: Option<u64> = None;
    let mut backfill_started_at = 0u64;
    let mut parent = anchor_hash;
    let mut previous: Option<ExecHeader> = None;
    let mut next_number = anchor_number + 1;
    let mut executed = 0u64;
    let mut verified = 0u64;
    let mut transactions = 0u64;
    let mut gas = 0u64;
    let mut exec_nanos = 0u64;
    let mut recover_wait_nanos = 0u64;
    let mut recovery = node::Recovery::new(recover_threads);
    let mut clock_doubted_at: Option<u64> = None;
    let mut contradicted: Option<(u64, B256)> = None;
    let mut halted: Option<String> = None;
    let mut poll_failed_at = 0u64;
    let mut arrived: Vec<elnet::Block> = Vec::new();
    let mut last_report = started;
    loop {
        let mut sieved = 0usize;
        let mut trickling = false;
        if pending.is_empty() {
            if let Some(run) = coil_run.as_mut() {
                let sieve_began = now_ns();
                sieved = run.store.sieve_step(run.sieve_step).or_stop("sieve step");
                run.sieve_nanos += now_ns() - sieve_began;
                if run.relaid.waiting() > 0 {
                    if let Err(reason) = relaid_step(run, RELAID_IDLE_SLOTS) {
                        halt::stop(&reason);
                    }
                    sieved += 1;
                }
                if sieved == 0 && run.warm_at >= run.warm_rest.len() {
                    let (pages, cap) = (run.scrub_pages, run.scrub_cap);
                    let window = now_ns().saturating_sub(run.committed_at) < run.scrub_window_ns && scrub_on(run, run.store.head().number);
                    if let Some(scrubber) = run.scrubber.as_mut() {
                        if window && !scrubber.busy(4) {
                            scrubber.step(&mut run.store, pages, cap).or_stop("scrub step");
                            sieved = 1;
                        }
                        let findings = scrubber.findings();
                        if !findings.is_empty() {
                            if let Some(reason) = scrub_confirm(run, findings) {
                                halt::stop(&reason);
                            }
                        }
                    }
                }
                if run.warm_at < run.warm_rest.len() {
                    let used = run.store.prewarm_trickle(run.warm_rest.get(run.warm_at..).unwrap_or(&[]), 32).or_stop("coil prewarm trickle");
                    run.warm_at += used;
                    trickling = true;
                    if run.warm_at == run.warm_rest.len() {
                        eprintln!("I\twarm_trickle\tpages={}\tms={}", run.warm_rest.len(), (now_ns() - run.warm_began) / 1_000_000);
                        run.warm_rest = Vec::new();
                        run.warm_at = 0;
                    }
                }
            }
        }
        if let Some(run) = coil_run.as_mut() {
            persist_step(run);
        }
        net.poll(if pending.is_empty() && sieved == 0 { if trickling || keeper.building() { 1 } else if reactor.is_some() { 5 } else { 20 } } else { 0 }).unwrap_or_else(|error| {
            poll_failed(&mut poll_failed_at, error);
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        if let Some(reactor) = reactor.as_mut() {
            reactor.run_once(0);
            for event in reactor.take_events() {
                if let clnet::Event::PeerClosed { conn, reason, established: true, received_bytes } = &event {
                    let agent = cl_agents.remove(conn).unwrap_or_default();
                    let _ = writeln!(out.lock(), "I\tcl_closed\t{}\t{:?}\treceived={}\tagent={}", conn, reason, received_bytes, agent);
                }
                if let clnet::Event::PeerConnected { conn, peer, ip, port, outbound: true } = &event {
                    cl_conn_peer.insert(*conn, ((*ip, *port), *peer));
                }
                if let clnet::Event::PeerClosed { conn, .. } = &event {
                    cl_conn_peer.remove(conn);
                }
                if let clnet::Event::PeerIdentified { conn, agent, gossip } = &event {
                    cl_agents.insert(*conn, format!("{}{}", String::from_utf8_lossy(agent), if *gossip { "" } else { " nogossip" }));
                }
                if let clnet::Event::Block(gossip) = event {
                    gossip_received += 1;
                    if !gossip.timely && clock_doubted_at.is_none_or(|at| now_ns() - at > 60_000_000_000) {
                        clock_doubted_at = Some(now_ns());
                        let apart = gossip.timestamp as i128 - gossip.received_wall_ms as i128 / 1000;
                        let _ = writeln!(out.lock(), "E\tclock\tsigned block {} is {} s {} this machine's clock: the clock is wrong, or a peer replays old blocks", gossip.number, apart.unsigned_abs(), if apart < 0 { "behind" } else { "ahead of" });
                    }
                    if let Some((key, peer)) = cl_conn_peer.get(&gossip.conn) {
                        let entry = cl_book.entry(*key).or_insert((*peer, 0));
                        entry.0 = *peer;
                        entry.1 += 1;
                    }
                    if gossip.number < next_number {
                        if gossip.number > guide.signed() {
                            match coil_run.as_ref().and_then(|run| keeper.ours(run, gossip.number)) {
                                Some(ours) if ours == gossip.hash => guide.executed(gossip.number, true),
                                Some(_) => contradicted = Some((gossip.number, gossip.hash)),
                                None => {}
                            }
                        }
                        continue;
                    }
                    if let Some(block) = follow::block_from_envelope(gossip.version, gossip.envelope.as_slice()) {
                        if block.number >= next_number + FAR_GOSSIP {
                            far = Some((block.number, block.parent_hash));
                            continue;
                        }
                        let slot_ms = gossip.timestamp.saturating_mul(1000) + gossip.millis_part.map(|part| part as u64).unwrap_or(0);
                        let item = Item {
                            number: block.number,
                            hash: block.hash,
                            parent_hash: block.parent_hash,
                            header: block.header,
                            body: std::sync::Arc::new(block.body),
                            transaction_count: gossip.transaction_count,
                            received_ms: gossip.received_wall_ms,
                            slot_ms,
                            vouched: true,
                            supplier: 0,
                        };
                        pending.put(item, &mut recovery);
                    } else {
                        gossip_unusable += 1;
                        let _ = writeln!(out.lock(), "I\tgossip_unusable\t{}", gossip.number);
                    }
                }
            }
        }
        let now = now_ns();
        let mut lock = out.lock();
        for event in net.take_events() {
            match event {
                Event::Status { status, verdict, .. } => {
                    if let (Status::WithBlockRange(range), Ok(())) = (&status, &verdict) {
                        statuses += 1;
                    }
                }
                Event::Ready { .. } => {
                    ready += 1;
                    if first_ready_at.is_none() {
                        first_ready_at = Some(now);
                    }
                }
                _ => {}
            }
        }
        tip = net.peer_latest();
        if !settled && first_ready_at.is_some_and(|at| statuses >= 3 || now - at > first_word_s.min(3) * 1_000_000_000) {
            settled = true;
        }
        net.set_emit_ceiling(next_number + if pending.fetched_bytes() > queue { 0 } else { fetch_ahead });
        pending.shed(queue, next_number.max(guide.last()), &mut recovery);
        for block in std::mem::replace(&mut arrived, Vec::new()).into_iter().chain(net.take_blocks()) {
            fetched += 1;
            let parent_hash = match node::parse_header(block.header.as_slice()) {
                Some(header) => header.parent_hash,
                None => [0u8; 32],
            };
            let item = Item {
                number: block.number,
                hash: block.hash,
                parent_hash,
                header: block.header,
                body: std::sync::Arc::new(block.body),
                transaction_count: block.transaction_count,
                received_ms: 0,
                slot_ms: 0,
                vouched: guide.vouched(),
                supplier: block.supplier,
            };
            if keeper.takes(item.number) {
                keeper.take(item);
                continue;
            }
            pending.put(item, &mut recovery);
        }
        if follow && (settled || !pending.is_empty()) {
            if let Some(run) = coil_run.as_mut() {
                let idle = !guide.busy() && pending.is_empty() && next_number > last;
                if let Err(reason) = mind(run, chain, &mut keeper, &mut net, &mut pending, &mut recovery, &mut parent, &mut previous, &mut next_number, idle, parallel, rpc_svc.as_ref(), anchor_number, far.map_or(0, |(number, _)| number)) {
                    halt::stop(&reason);
                }
                if head_stamp.0 >= next_number {
                    first_stamp = None;
                    head_stamp = (next_number - 1, previous.as_ref().map_or(0, |header| header.timestamp));
                    guide.rewound(next_number - 1);
                }
            }
        }
        if let (Some((number, hash)), Some(run), false) = (contradicted.take(), coil_run.as_ref(), keeper.weighing()) {
            if number < next_number && keeper.weigh(&mut net, run, number, hash, true) {
                guide.reset();
            }
        }
        if !keeper.weighing() && (settled || !pending.is_empty()) {
            let estimate = match first_stamp {
                Some((number, timestamp)) if follow && head_stamp.1 >= timestamp + 60 => {
                    let wall = clnet::reactor::clock().wall_ms / 1000;
                    let past = wall.saturating_sub(head_stamp.1 + 2);
                    head_stamp.0.saturating_add(past.saturating_mul(head_stamp.0 - number) / (head_stamp.1 - timestamp))
                }
                _ => 0,
            };
            let limit = if keeper.only_l1() && last != 0 { last } else { end };
            let view = View { now, next: next_number, parent, lead: pending.lead(next_number).or(far.filter(|(number, _)| *number > next_number)), held: !pending.at(next_number).is_empty(), tip, estimate, limit };
            let rival = guide.step(&mut net, &view);
            if let Some(number) = guide.take_doubtful() {
                pending.clear(number, &mut recovery);
                far = far.filter(|(at, _)| *at != number);
            }
            if guide.busy() {
                keeper.drop_older();
                let reach = if guide.by_milestones() { guide.last().max(tip).max(last) } else { guide.last() }.min(end);
                if guide.last() != 0 && reach != last {
                    if last == 0 {
                        backfill_started_at = now;
                        let _ = writeln!(lock, "I\tbackfill\t{}..{}\tpeer_tip\t{}\tready_peers\t{}\tt_ms\t{}", next_number, reach, tip, ready, (now - started) / 1_000_000);
                    }
                    last = reach;
                }
            }
            if let (Some((rival, signed)), Some(run)) = (rival, coil_run.as_ref()) {
                if !keeper.weigh(&mut net, run, next_number - 1, rival, signed) {
                    guide.rest(&mut net, now, 5);
                }
            }
            if keeper.out_of_reach() {
                halted = Some(format!("the signed chain left ours more blocks ago than can be undone, we are at {} 0x{}: start again from an older snapshot", next_number - 1, hex(&parent)));
            }
            if !follow && guide.hopeless(now) {
                halted = Some(format!("no peer has given an acceptable block {}", next_number));
            }
        }
        if last != 0 && fetch_done_at.is_none() && fetched >= last - anchor_number {
            fetch_done_at = Some(now);
            let _ = writeln!(lock, "I\tfetched\t{}\tms\t{}", fetched, (now - backfill_started_at) / 1_000_000);
        }
        let slice_started = now_ns();
        while halted.is_none() && next_number <= end && !keeper.weighing() && now_ns() - slice_started < 30_000_000 {
            if shadow_pool > 0 && coil_run.is_some() && last != 0 {
                let mut need = next_number + shadow_pool as u64;
                if need > last {
                    need = last;
                }
                let mut ahead = next_number;
                while ahead <= need && !pending.at(ahead).is_empty() {
                    ahead += 1;
                }
                if ahead <= need {
                    break;
                }
            }
            if stray_every != 0 && next_number / 4 % (stray_every / 4) == 0 && keeper.strays < next_number {
                if let (Some(run), Some(real)) = (coil_run.as_mut(), pending.at(next_number).first().cloned()) {
                    match stray_block(run, chain, &keeper, &real, parallel) {
                        Ok(Some(stray)) => {
                            pending.clear(next_number, &mut recovery);
                            pending.put(stray, &mut recovery);
                        }
                        Ok(None) => {}
                        Err(reason) => {
                            halted = Some(reason);
                            break;
                        }
                    }
                    keeper.strays = next_number;
                }
            }
            if stride > 1 && next_number > retry_through {
                let trusted = milestone_tip.max(far.map_or(0, |(number, _)| number));
                let distance = FAR_GOSSIP.max(undo_blocks as u64);
                let limit = end.min(trusted.saturating_sub(distance)).min(next_number.saturating_add(stride - 1));
                if limit > next_number {
                    let run = coil_run.as_mut().unwrap();
                    let inputs = stride::candidates(&pending, chain, parent, previous.as_ref(), next_number, limit);
                    if inputs.len() > 1 {
                        let last = next_number + inputs.len() as u64 - 1;
                        let began = now_ns();
                        let mut prepare = |run: &mut CoilRun, _: usize, number: u64, hash: &B256| {
                            let key = sender_key(hash);
                            let began = now_ns();
                            let senders = if run.parallel > 0 { recovery.take_ready(key) } else { recovery.take(key) };
                            recover_wait_nanos += now_ns() - began;
                            senders
                        };
                        let mut committed = |run: &mut CoilRun| {
                            strides += 1;
                            if let Some(svc) = rpc_svc.as_ref().filter(|svc| svc.keeps_state()) {
                                let olds = run.roots.take_olds();
                                svc.commit_stride(run.store.head().number, run.store.head().hash, run.store.last_record(), olds);
                            }
                            !halt::asked()
                        };
                        let taken: usize = inputs.iter().map(|input| input.body.len()).sum();
                        let room = (queue + taken).saturating_sub(pending.fetched_bytes());
                        net.set_emit_ceiling(last + 1 + if room == 0 { 0 } else { fetch_ahead });
                        let finished = std::sync::atomic::AtomicBool::new(false);
                        let (checked, stop) = std::thread::scope(|scope| {
                            let (net, seen) = (&mut net, &finished);
                            let line = std::thread::Builder::new().name("net".to_string()).spawn_scoped(scope, move || net.attend(seen, room));
                            let result = stride::execute(run, chain, &inputs, &mut prepare, &mut committed);
                            finished.store(true, std::sync::atomic::Ordering::Release);
                            if let Ok(line) = line {
                                let (blocks, failed) = line.join().or_stop("network thread");
                                arrived = blocks;
                                if let Some(error) = failed {
                                    poll_failed(&mut poll_failed_at, error);
                                }
                            }
                            result
                        });
                        exec_nanos += now_ns() - began;
                        strided += checked.len() as u64;
                        for result in checked {
                            let header = result.header;
                            let number = header.number;
                            if !quiet {
                                let _ = writeln!(lock, "E\t{}\t{}\t{}\t{:.3}\tok", number, result.transactions, header.gas_used, result.elapsed as f64 / 1e6);
                            }
                            executed += 1;
                            verified += 1;
                            transactions += result.transactions as u64;
                            gas += header.gas_used;
                            guide.executed(number, true);
                            if follow {
                                keeper.executed(&pending.at(number)[0]);
                            }
                            pending.clear(number, &mut recovery);
                            head_stamp = (number, header.timestamp);
                            first_stamp.get_or_insert(head_stamp);
                            parent = result.hash;
                            previous = Some(header);
                            next_number += 1;
                        }
                        match stop {
                            None => continue,
                            Some(Stop::Block(reason)) => {
                                let _ = writeln!(lock, "I\tstride_retry\t{}..{}\t{}", next_number, last, reason);
                                retry_through = last;
                            }
                            Some(Stop::Node(reason)) => halt::stop(&format!("stride {}..{} {}", next_number, last, reason)),
                        }
                    }
                }
            }
            let block = match pending.take_next(next_number, &parent, &mut recovery) {
                Ok(Some(block)) => block,
                Ok(None) => break,
                Err(candidates) => {
                    let trusted = guide.agreed() || stray_every != 0;
                    let rival = candidates.iter().find(|item| item.vouched || trusted).map(|item| (item.parent_hash, item.vouched));
                    let _ = writeln!(lock, "I\tapart\t{}\tcandidates\t{}", next_number, candidates.len());
                    match (rival, coil_run.as_ref()) {
                        (Some((rival, signed)), Some(run)) if keeper.weigh(&mut net, run, next_number - 1, rival, signed) => {
                            guide.reset();
                            for item in candidates {
                                pending.put(item, &mut recovery);
                            }
                        }
                        (Some(_), _) if !follow => halted = Some(format!("{} does not extend {} 0x{}", next_number, next_number - 1, hex(&parent))),
                        (Some(_), _) => guide.rest(&mut net, now, 2),
                        (None, _) => {
                            for item in candidates.iter() {
                                guide.refuse(next_number, item.hash, net.range_of_supplier(item.supplier), now);
                                net.ban(item.supplier);
                            }
                            pending.clear_unvouched(&mut recovery);
                            guide.rest(&mut net, now, 0);
                        }
                    }
                    break;
                }
            };
            let header = match node::parse_header(block.header.as_slice()) {
                Some(header) if header.parent_hash == parent => header,
                _ => {
                    halted = Some(format!("{} header undecodable", block.number));
                    break;
                }
            };
            let fault = match previous.as_ref() {
                Some(above) => node::header_fault(chain, above, block.header.as_slice()),
                None if head_stamp.1 > header.timestamp => Some(node::HeaderFault::Timestamp),
                None => None,
            };
            if let Some(fault) = fault {
                refuse(&block, &format!("header fault {:?}", fault), follow, &mut guide, &mut net, &mut pending, &mut recovery, &mut halted);
                break;
            }
            if !time_holds(chain, header.number, block.body.as_slice()) {
                refuse(&block, "wrong time deposit", follow, &mut guide, &mut net, &mut pending, &mut recovery, &mut halted);
                break;
            }
            let natives = natives_for(chain, header.timestamp);
            let waited = now_ns();
            if let Some(run) = coil_run.as_mut() {
                warm_ahead(run, &pending, &mut recovery, next_number);
            }
            let parallel_now = match coil_run.as_ref() {
                Some(run) => run.parallel > 0,
                None => false,
            };
            if shadow_pool >= 0 {
                if let (Some(run), Some(prior)) = (coil_run.as_mut(), previous.as_ref()) {
                    let mut bodies: Vec<(&[u8], Option<Vec<Address>>)> = vec![(block.body.as_slice(), recovery.peek(sender_key(&block.hash)))];
                    let mut ahead = block.number + 1;
                    while ahead <= block.number + shadow_pool as u64 {
                        match pending.at(ahead).first() {
                            Some(item) => bodies.push((item.body.as_slice(), recovery.peek(sender_key(&item.hash)))),
                            _ => break,
                        }
                        ahead += 1;
                    }
                    if bodies.len() as i64 == shadow_pool + 1 {
                        match shadow_build(run, chain, &natives, prior, &header, &block.hash, bodies.as_slice(), shadow_order, shadow_warm, shadow_parallel, shadow_budget, shadow_warm && shadow_prespeculate && shadow_parallel > 0, shadow_warm_root, shadow_gas_limit, shadow_late) {
                            Ok(line) => writeln!(lock, "{}", line).unwrap(),
                            Err(reason) => {
                                halted = Some(format!("{} {}", block.number, reason));
                                break;
                            }
                        }
                    }
                }
            }
            let senders = if parallel_now { recovery.take_ready(sender_key(&block.hash)) } else { recovery.take(sender_key(&block.hash)) };
            let began = now_ns();
            recover_wait_nanos += began - waited;
            if let Some(svc) = rpc_svc.as_ref() {
                svc.block_running(true);
            }
            if let Some(run) = coil_run.as_mut() {
                let body = run.keeps_bodies.then(|| std::sync::Arc::clone(&block.body));
                keep_block(run, block.number, &block.header, body);
            }
            let committed = coil_run.as_mut().map(|run| coil_block(run, chain, &natives, &header, &block.hash, node::Body::Encoded(block.body.as_slice()), Senders::of(senders.as_deref()), rpc_svc.is_some()));
            if let Some(svc) = rpc_svc.as_ref() {
                svc.block_running(false);
            }
            let outcome = match committed {
                Some(result) => match result {
                    Ok((report, changes)) => Ok((report, state.take().unwrap(), changes)),
                    Err(Stop::Block(reason)) => {
                        refuse(&block, &reason, follow, &mut guide, &mut net, &mut pending, &mut recovery, &mut halted);
                        break;
                    }
                    Err(Stop::Node(reason)) => {
                        halt::stop(&format!("block {} {}", block.number, reason));
                    }
                },
                None => match node::process_block(chain, state.take().unwrap(), &natives, &header, &block.hash, node::Body::Encoded(block.body.as_slice()), Senders::of(senders.as_deref())) {
                    Ok((report, next_state)) => Ok((report, next_state, None)),
                    Err(failure) => Err(failure),
                },
            };
            let spent = now_ns() - began;
            match outcome {
                Ok((report, next_state, changes)) => {
                    state = Some(next_state);
                    executed += 1;
                    exec_nanos += spent;
                    transactions += report.transactions as u64;
                    gas += report.gas_used;
                    let status = if report.verified() {
                        "ok".to_string()
                    } else {
                        format!(
                            "MISMATCH gas={}/{} receipts={} bloom={} blob_gas={} computed_receipts_root=0x{}",
                            report.gas_used,
                            header.gas_used,
                            report.receipts_ok,
                            report.bloom_ok,
                            report.blob_gas_ok,
                            hex(&report.computed_receipts_root)
                        )
                    };
                    if !quiet || !report.verified() {
                        let _ = writeln!(lock, "E\t{}\t{}\t{}\t{:.3}\t{}", report.number, report.transactions, report.gas_used, spent as f64 / 1e6, status);
                    }
                    if !report.verified() && block.vouched {
                        for (index, receipt) in report.receipts.iter().enumerate() {
                            let _ = writeln!(lock, "T\t{}\t{}\t{}\t{}\t{}", index, receipt.type_byte, receipt.success, receipt.cumulative_gas_used, receipt.log_count);
                        }
                        let _ = writeln!(lock, "W\tbody\t{}", hex(block.body.as_slice()));
                    }
                    if report.verified() {
                        verified += 1;
                        parent = block.hash;
                        previous = Some(header.clone());
                        next_number += 1;
                        guide.executed(block.number, block.vouched);
                        if follow {
                            keeper.executed(&block);
                        }
                        if let (Some(svc), Some(run), Some(changes)) = (rpc_svc.as_ref(), coil_run.as_mut(), changes) {
                            let receipts: Vec<history::Receipt> = report.receipts.into_iter().map(history::receipt_from_summary).collect();
                            let (safe, finalized) = keeper.proven();
                            svc.commit_block(rpc_service::CommittedBlock {
                                lsn: run.store.lsn(),
                                number: block.number,
                                hash: block.hash,
                                header: header.clone(),
                                header_rlp: block.header,
                                body_rlp: std::sync::Arc::unwrap_or_clone(block.body),
                                access_list: Vec::new(),
                                receipts,
                                senders,
                                changes,
                                record: if svc.keeps_state() { run.store.last_record().to_vec() } else { Vec::new() },
                                olds: run.roots.take_olds(),
                                safe,
                                finalized,
                                syncing: sync_state(anchor_number, block.number, net.peer_latest().max(far.map_or(0, |(number, _)| number))),
                            });
                        }
                        head_stamp = (block.number, header.timestamp);
                        if first_stamp.is_none() {
                            first_stamp = Some(head_stamp);
                        }
                        if block.received_ms == 0 {
                            if let Some(run) = coil_run.as_mut().filter(|run| run.block_lines) {
                                let _ = writeln!(lock, "{}", block_line(run, block.number, block.transaction_count as u64));
                            }
                        }
                        if block.received_ms != 0 {
                            let wall = clnet::reactor::clock().wall_ms;
                            gossip_executed += 1;
                            gossip_lags.push(wall.saturating_sub(block.received_ms));
                            metrics::RECEIVE_TO_COMMIT.observe(wall.saturating_sub(block.received_ms).saturating_mul(1_000_000));
                            slot_lags.push(wall.saturating_sub(block.slot_ms));
                            let (sieve_tag, workers_tag, patience_tag) = match coil_run.as_ref() {
                                Some(run) => (run.sieve_on as u8, run.parallel, if run.patience_on { run.patience } else { 0 }),
                                None => (0, 0, 0),
                            };
                            let _ = writeln!(lock, "G	{}	{}	{:.3}	receive_to_commit_ms	{}	slot_to_commit_ms	{}	ka	{}	sv	{}	pw	{}	pt	{}", block.number, block.transaction_count, spent as f64 / 1e6, wall.saturating_sub(block.received_ms), wall.saturating_sub(block.slot_ms), KEEPALIVE_ON.load(std::sync::atomic::Ordering::Relaxed) as u8, sieve_tag, workers_tag, patience_tag);
                            if let Some(run) = coil_run.as_mut() {
                                let _ = writeln!(lock, "{}", block_line(run, block.number, block.transaction_count as u64));
                            }
                        }
                    } else {
                        refuse(&block, "verification mismatch", follow, &mut guide, &mut net, &mut pending, &mut recovery, &mut halted);
                        break;
                    }
                }
                Err(failure) => {
                    let label = match failure {
                        Failure::Body => "body undecodable".to_string(),
                        Failure::Execution(error) => format!("execution error tx {} {:?}", error.transaction_index, error.error),
                    };
                    let _ = writeln!(lock, "E\t{}\t{}\t0\t{:.3}\tERROR {}", block.number, block.transaction_count, spent as f64 / 1e6, label);
                    halted = Some(format!("{} {}", block.number, label));
                }
            }
        }
        let now = now_ns();
        if now - last_report >= 5_000_000_000 {
            last_report = now;
            let stats = net.stats();
            metrics::downloads(&stats, fetched, net.peer_latest());
            writeln!(
                lock,
                "P\tt_ms={}\tpeers={}\tpeer_latest={}\tfetched={}\tqueued={}\tverified={}\thead={}\thash=0x{}\texec_s={:.1}\tmgas={:.1}\tresident_mb={}",
                (now - started) / 1_000_000,
                stats.ready,
                net.peer_latest(),
                fetched,
                pending.len(),
                verified,
                next_number - 1,
                hex(&parent),
                exec_nanos as f64 / 1e9,
                gas as f64 / 1e6,
                metrics::resident_bytes().unwrap_or(0) >> 20
            )
            .unwrap();
            if let Some(run) = coil_run.as_ref() {
                let (scrub_steps, scrub) = match run.scrubber.as_ref() {
                    Some(scrubber) => (scrubber.steps, scrubber.totals),
                    None => (0, coil::scrub::ScrubStep::default()),
                };
                report_engine();
                let _ = writeln!(lock, "V\trelaid={}\tslots={}\tverify_ms={:.1}\tsegments={}\tscrub_steps={}\tscrub_pages={}\tscrub_accounts={}\tscrub_slots={}\tscrub_big={}\tscrub_unstable={}\tscrub_orphans={}\tscrub_next=0x{}\tscrub_passes={}\tpage_reads={}\tpage_rereads={}\trelaid_passed={}", run.relaid.accounts, run.relaid.slots, run.relaid_nanos as f64 / 1e6, run.relaid_segments, scrub_steps, scrub.pages, scrub.storage_accounts, scrub.slots, scrub.big_done, scrub.unstable, scrub.orphans, hex(&run.store.scrub_cursor().0[0..4]), run.store.scrub_passes(), run.store.stats().page_reads, run.store.stats().page_rereads, run.relaid.passed);
            }
            if let Some(reactor) = reactor.as_ref() {
                let node = reactor.node();
                let cl = node.stats();
                metrics::gossip(node.established_count(), gossip_received);
                let mesh: Vec<String> = (0..node.topic_count()).map(|index| node.mesh_size(node.topic(index)).to_string()).collect();
                if !cl_book_path.is_empty() && now.saturating_sub(cl_book_saved_at) >= 60_000_000_000 {
                    cl_book_saved_at = now;
                    book_save(&cl_book_path, &cl_book);
                }
                let _ = writeln!(lock, "C	gossip={}	cl_established={}	cl_conns={}	mesh={}	messages={}	fresh={}	accepted={}	closed={}	dials={}	dial_fail={}", gossip_received, node.established_count(), node.connection_count(), mesh.join("/"), cl.messages, cl.fresh_messages, cl.accepted, cl.closed_established, cl.dials, cl.dial_failures);
            }
        }
        drop(lock);
        if halted.is_some() {
            break;
        }
        let nothing_new = last == 0 && settled && tip != 0 && tip < next_number;
        if next_number > end || (!follow && (nothing_new || last != 0 && next_number > last)) {
            break;
        }
        if (now - started) / 1_000_000 >= duration_ms || halt::asked() {
            break;
        }
        stopped = stop_signal();
        if stopped.is_some() {
            break;
        }
    }
    if let Some(signal) = stopped {
        println!("I\tstopping\tsignal={}", signal);
    }
    if halt::asked() {
        println!("I\tasked_to_stop\thead\t{}", next_number - 1);
    }
    if let Some(run) = coil_run.as_mut() {
        if let Err(reason) = relaid_settle(run) {
            halt::stop(&reason);
        }
        coil_persist(run, false);
    }
    let finished = now_ns();
    if strides != 0 {
        println!("F\tstrides\tcount={} blocks={} beside_wait_ms={}", strides, strided, coil_run.as_ref().map_or(0, |run| run.beside_nanos / 1_000_000));
    }
    let mut overlay = state.take();
    println!("F\tanchor\t{}\t0x{}", anchor_number, hex(&anchor_hash));
    println!("F\ttarget\t{}", last);
    println!("F\thead\t{}\t0x{}", next_number - 1, hex(&parent));
    println!("F\tfetched\t{}", fetched);
    if follow {
        gossip_lags.sort();
        slot_lags.sort();
        let pick = |list: &Vec<u64>, q: usize| if list.is_empty() { 0 } else { list[(list.len() - 1) * q / 100] };
        println!("F\tgossip\treceived={} unusable={} executed={} receive_to_commit_ms p50={} p90={} p99={} slot_to_commit_ms p50={} p90={} p99={}", gossip_received, gossip_unusable, gossip_executed, pick(&gossip_lags, 50), pick(&gossip_lags, 90), pick(&gossip_lags, 99), pick(&slot_lags, 50), pick(&slot_lags, 90), pick(&slot_lags, 99));
    }
    println!("F\texecuted\t{}", executed);
    println!("F\tverified_gas_receipts_bloom\t{}", verified);
    println!("F\ttransactions\t{}", transactions);
    println!("F\tgas\t{}", gas);
    println!("F\twall_ms\t{}", (finished - started) / 1_000_000);
    let (user, system, minor, major) = process_usage();
    println!("F\tcpu_ms\tuser={} sys={} minflt={} majflt={}", user, system, minor, major);
    println!("F\texec_ms\t{}", exec_nanos / 1_000_000);
    println!("F\trecovery\tthreads={} hits={} misses={} late={} wait_ms={}", recover_threads, recovery.hits, recovery.misses, recovery.late, recover_wait_nanos / 1_000_000);
    if exec_nanos > 0 {
        println!("F\texec_blocks_per_s\t{:.1}", executed as f64 * 1e9 / exec_nanos as f64);
        println!("F\texec_mgas_per_s\t{:.1}", gas as f64 * 1e3 / exec_nanos as f64);
    }
    if backfill_started_at > 0 {
        let sync_nanos = (finished - backfill_started_at).max(1);
        println!("F\tsync_blocks_per_s\t{:.1}", verified as f64 * 1e9 / sync_nanos as f64);
        println!("F\tsync_mgas_per_s\t{:.1}", gas as f64 * 1e3 / sync_nanos as f64);
    }
    if let Some(run) = coil_run.as_mut() {
        coil_finish(run);
    }
    if let Some(overlay) = overlay.as_mut() {
        println!("F\tbacking_reads\taccounts={} storage={} code={}", overlay.backing_account_reads, overlay.backing_storage_reads, overlay.backing_code_reads);
        println!("F\ttracked_accounts\t{}", overlay.tracked_accounts());
        let rpc = overlay.backing_mut();
        println!("F\tbacking_rpc\tcalls={} ms={}", rpc.calls, rpc.nanos / 1_000_000);
    }
    report_engine();
    match &halted {
        Some(reason) => println!("F\thalted\t{}", halt::explain(reason)),
        None => println!("F\thalted\t-"),
    }
    if !cl_book_path.is_empty() {
        book_save(&cl_book_path, &cl_book);
    }
    if let Some(svc) = rpc_svc {
        svc.shutdown();
    }
    net.shutdown();
    if halted.is_some() {
        std::process::exit(1);
    }
}
