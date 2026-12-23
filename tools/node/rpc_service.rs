use std::collections::{BTreeMap, VecDeque};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use evm::{AccountInfo, Address, B256};
use follow::tail::{BlockChanges, Fault, Layer, Tail, TailReader, UndoneChanges, View};
use json::Writer;
use keyed::HashMap;
use node::ExecHeader;
use rpc::{BlockTag, Call, Chunk, Desk, Reply, Request, Scope, Submitted, SubscriptionKind};
use u256::U256;

use crate::history::{self, Entry, Found, History, Marks, Receipt, Refusal, LIMIT_EXCEEDED, NOT_FOUND, SERVER_ERROR};

const CLIENT_VERSION: &[u8] = b"sidewinder";
const SUGGESTED_TIP: u64 = 1_000_000;
const MOST_LOG_BLOCKS: u64 = 10_000;
const MOST_LOGS: usize = 10_000;
const MOST_CALL_GAS: u64 = 50_000_000;
const MOST_QUEUED: usize = 1024;
const MOST_FORWARDS: usize = 64;
const MOST_BEHIND: usize = 2048;
const MOST_BYTES_BEHIND: usize = 256 << 20;
const MOST_MEMORY: usize = 256 << 20;
const MOST_CALL_BYTES: usize = 128 << 20;
const MOST_LOST_WORKERS: usize = 8;
const STOP_LIMIT: Duration = Duration::from_secs(2);
const LOST_ANSWER: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}";
const FORWARDERS: usize = 2;
const CONNECT_LIMIT: Duration = Duration::from_secs(5);
const FORWARD_LIMIT: Duration = Duration::from_secs(12);
const FORWARD_LIMITS: http::Limits = http::Limits { max_head_bytes: 16 * 1024, max_headers: 64, max_body_bytes: 64 * 1024 };
const WORKER_CODE_CACHE_BYTES: usize = 64 << 20;
const HASHES_KEPT: usize = 1100;
const HASHES_SEEN: u64 = 256;
const FRESH_VIEWS: usize = 8;
const UPDATER_NICE: i32 = 5;
const SERVING_NICE: i32 = 10;
const LONGEST_WAIT: Duration = Duration::from_millis(5);
const TURN: Duration = Duration::from_micros(500);
const GLANCE: Duration = Duration::from_micros(200);
const FILTER_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_FILTERS: usize = 1024;
const MAX_FEED_EVENTS: usize = 4096;
const MAX_REMOVED_FEED_BYTES: usize = 64 << 20;
const MAX_SUBS_PER_CLIENT: usize = 128;
const MAX_TOTAL_SUBS: usize = 4096;

#[derive(Clone, Copy)]
pub struct SyncState {
    pub starting: u64,
    pub current: u64,
    pub highest: u64,
}

pub struct CommittedBlock {
    pub lsn: u64,
    pub number: u64,
    pub hash: B256,
    pub header: ExecHeader,
    pub header_rlp: Vec<u8>,
    pub body_rlp: Vec<u8>,
    pub receipts: Vec<Receipt>,
    pub senders: Option<Vec<Address>>,
    pub changes: BlockChanges,
    pub safe: Option<u64>,
    pub finalized: Option<u64>,
    pub syncing: Option<SyncState>,
}

impl CommittedBlock {
    fn bytes(&self) -> usize {
        let logs: usize = self.receipts.iter().flat_map(|receipt| receipt.logs.iter()).map(|log| log.data.len() + size_of::<evm::Log>()).sum();
        self.header_rlp.len() + self.body_rlp.len() + self.receipts.len() * size_of::<Receipt>() + logs + self.changes.bytes()
    }
}

pub struct Rewind {
    pub first_lsn: u64,
    pub last_lsn: u64,
    pub number: u64,
    pub hash: B256,
    pub header: ExecHeader,
    pub undone: UndoneChanges,
    pub hashes: HashMap<u64, B256>,
    pub safe: Option<u64>,
    pub finalized: Option<u64>,
}

enum Update {
    Block(Box<CommittedBlock>, usize),
    Skipped(u64, B256),
    Rewind(Box<Rewind>),
    Meta { safe: Option<u64>, finalized: Option<u64>, syncing: Option<SyncState> },
    Checkpoint(coil::CheckpointEvent),
    Shutdown,
}

pub struct InitialBlock {
    pub number: u64,
    pub hash: B256,
    pub header: Option<ExecHeader>,
    pub header_rlp: Option<Vec<u8>>,
    pub hashes: HashMap<u64, B256>,
}

#[derive(Clone)]
pub struct RpcConfig {
    pub listen_ip: [u8; 4],
    pub listen_port: u16,
    pub workers: usize,
    pub history_blocks: usize,
    pub history_bytes: usize,
    pub max_connections: usize,
    pub sequencer_url: String,
    pub cors: rpc::Cors,
    pub max_body_bytes: usize,
    pub max_response_bytes: usize,
    pub max_batch_calls: usize,
    pub idle_timeout_secs: u64,
}

fn serving_memory(config: &RpcConfig) -> usize {
    MOST_MEMORY.max(config.max_response_bytes.saturating_mul(4))
}

pub fn most_memory(config: &RpcConfig) -> u64 {
    let threads = config.workers.max(1) + if config.sequencer_url.is_empty() { 0 } else { FORWARDERS };
    let per_thread = WORKER_CODE_CACHE_BYTES + MOST_CALL_BYTES + config.max_response_bytes;
    let whole = config.history_bytes as u64 + serving_memory(config) as u64 + MOST_BYTES_BEHIND as u64;
    whole.saturating_add((threads as u64).saturating_mul(per_thread as u64))
}

fn read<T: ?Sized>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write<T: ?Sized>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn hold<T: ?Sized>(lock: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn refuse<T>(code: i32, message: &str) -> Result<T, Refusal> {
    Err(Refusal { code, message: String::from(message) })
}

fn random_hex_id() -> Vec<u8> {
    static FALLBACK: AtomicU64 = AtomicU64::new(1);
    let mut raw = [0u8; 16];
    if sys::file::fill_random(&mut raw).is_err() {
        let a = FALLBACK.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let b = sys::time::monotonic_nanos().to_be_bytes();
        raw[0..8].copy_from_slice(&a);
        raw[8..16].copy_from_slice(&b);
    }
    let mut digits = [0u8; 32];
    let _ = hex::encode_to_slice(&raw, &mut digits);
    let mut out = Vec::with_capacity(34);
    out.extend_from_slice(b"0x");
    out.extend_from_slice(&digits);
    out
}

#[derive(Clone)]
enum ChainEvent {
    Added(Arc<Entry>),
    Removed(Arc<Entry>),
}

enum FilterKind {
    Blocks,
    Logs(rpc::LogFilter),
}

struct FilterEntry {
    kind: FilterKind,
    cursor: u64,
    last_poll: Instant,
}

enum FilterPoll {
    Blocks(Vec<ChainEvent>),
    Logs { filter: rpc::LogFilter, events: Vec<ChainEvent> },
}

struct FilterStore {
    events: VecDeque<(u64, ChainEvent)>,
    next_seq: u64,
    removed_bytes: usize,
    filters: HashMap<Vec<u8>, FilterEntry>,
}

impl FilterStore {
    fn new() -> FilterStore {
        FilterStore { events: VecDeque::new(), next_seq: 0, removed_bytes: 0, filters: HashMap::default() }
    }

    fn push_event(&mut self, event: ChainEvent) {
        if let ChainEvent::Removed(ref entry) = event {
            self.removed_bytes = self.removed_bytes.saturating_add(entry.bytes_weight());
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.events.push_back((seq, event));
        while self.events.len() > MAX_FEED_EVENTS || self.removed_bytes > MAX_REMOVED_FEED_BYTES {
            match self.events.pop_front() {
                Some((_, ChainEvent::Removed(entry))) => {
                    self.removed_bytes = self.removed_bytes.saturating_sub(entry.bytes_weight());
                }
                Some(_) => {}
                None => break,
            }
        }
    }

    fn sweep(&mut self, now: Instant) {
        self.filters.retain(|_, entry| now.saturating_duration_since(entry.last_poll) < FILTER_TIMEOUT);
    }

    fn install(&mut self, kind: FilterKind, now: Instant) -> Result<Vec<u8>, Refusal> {
        self.sweep(now);
        if self.filters.len() >= MAX_FILTERS {
            return refuse(LIMIT_EXCEEDED, "too many filters");
        }
        let id = random_hex_id();
        self.filters.insert(id.clone(), FilterEntry { kind, cursor: self.next_seq, last_poll: now });
        Ok(id)
    }

    fn uninstall(&mut self, id: &[u8], now: Instant) -> bool {
        self.sweep(now);
        self.filters.remove(id).is_some()
    }

    fn take_changes(&mut self, id: &[u8], now: Instant) -> Result<FilterPoll, Refusal> {
        self.sweep(now);
        let Some(entry) = self.filters.get_mut(id) else {
            return refuse(SERVER_ERROR, "filter not found");
        };
        entry.last_poll = now;
        let from = entry.cursor;
        entry.cursor = self.next_seq;
        let events: Vec<ChainEvent> = self.events.iter().filter(|(seq, _)| *seq >= from).map(|(_, ev)| ev.clone()).collect();
        match &entry.kind {
            FilterKind::Blocks => Ok(FilterPoll::Blocks(events)),
            FilterKind::Logs(filter) => Ok(FilterPoll::Logs { filter: filter.clone(), events }),
        }
    }

    fn logs_criteria(&mut self, id: &[u8], now: Instant) -> Result<rpc::LogFilter, Refusal> {
        self.sweep(now);
        let Some(entry) = self.filters.get_mut(id) else {
            return refuse(SERVER_ERROR, "filter not found");
        };
        entry.last_poll = now;
        match &entry.kind {
            FilterKind::Logs(filter) => Ok(filter.clone()),
            FilterKind::Blocks => refuse(SERVER_ERROR, "filter not found"),
        }
    }
}

struct SubFeed {
    events: Mutex<VecDeque<ChainEvent>>,
    active: AtomicUsize,
}

impl SubFeed {
    fn new() -> Arc<SubFeed> {
        Arc::new(SubFeed { events: Mutex::new(VecDeque::new()), active: AtomicUsize::new(0) })
    }

    fn push(&self, event: ChainEvent) -> bool {
        if self.active.load(Ordering::Acquire) == 0 {
            return false;
        }
        let mut queue = hold(&self.events);
        while queue.len() >= MAX_FEED_EVENTS {
            let _ = queue.pop_front();
        }
        queue.push_back(event);
        true
    }
}

struct Sequencer {
    address: String,
    path: String,
}

impl Sequencer {
    fn parse(url: &str) -> Result<Sequencer, String> {
        let rest = url.strip_prefix("http://").ok_or_else(|| format!("--rpc-sequencer {}: only http:// URLs are supported", url))?;
        let (host, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        if host.is_empty() || rest.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
            return Err(format!("--rpc-sequencer {}: not a valid URL", url));
        }
        let address = if host.contains(':') { host.to_string() } else { format!("{}:80", host) };
        Ok(Sequencer { address, path: path.to_string() })
    }

    fn forward(&self, raw: &[u8], deadline: Instant) -> Result<B256, Refusal> {
        match self.exchange(raw, deadline) {
            Ok(Ok(hash)) => Ok(hash),
            Ok(Err(refusal)) => Err(refusal),
            Err(reason) => Err(Refusal { code: SERVER_ERROR, message: format!("sequencer {}", reason) }),
        }
    }

    fn exchange(&self, raw: &[u8], deadline: Instant) -> Result<Result<B256, Refusal>, String> {
        use std::io::{Read, Write};
        use std::net::{TcpStream, ToSocketAddrs};
        let left = || Some(deadline.saturating_duration_since(Instant::now())).filter(|left| !left.is_zero()).ok_or_else(|| String::from("timed out"));
        let mut body = Writer::new();
        jsonrpc::begin_request(&mut body, 1, b"eth_sendRawTransaction");
        body.begin_array();
        body.hex_bytes(raw);
        body.end_array();
        jsonrpc::end_request(&mut body);
        let mut request = Vec::new();
        let headers: [(&[u8], &[u8]); 2] = [(b"Content-Type", b"application/json"), (b"Connection", b"close")];
        http::write_request(&mut request, b"POST", self.path.as_bytes(), self.address.as_bytes(), &headers, body.as_slice());
        let address = self.address.to_socket_addrs().ok().and_then(|mut found| found.next()).ok_or_else(|| String::from("address not found"))?;
        let mut stream = TcpStream::connect_timeout(&address, left()?.min(CONNECT_LIMIT)).map_err(|_| String::from("not reachable"))?;
        let mut rest = request.as_slice();
        while !rest.is_empty() {
            let _ = stream.set_write_timeout(Some(left()?));
            let sent = stream.write(rest).map_err(|_| String::from("connection failed"))?;
            rest = &rest[sent..];
        }
        let mut data = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let _ = stream.set_read_timeout(Some(left()?));
            let got = stream.read(&mut chunk).map_err(|_| String::from("did not answer"))?;
            if got == 0 {
                return Err(String::from("closed the connection early"));
            }
            data.extend_from_slice(&chunk[..got]);
            let Some(response) = http::parse_response(data.as_slice(), &FORWARD_LIMITS).map_err(|_| String::from("sent a malformed response"))? else { continue };
            let answer = response.body.of(data.as_slice());
            let document = json::Document::parse_with_max_depth(answer, 64).map_err(|_| format!("answered with HTTP status {}", response.status))?;
            let parsed = jsonrpc::parse_response(document.root()).ok_or_else(|| format!("answered with HTTP status {}", response.status))?;
            return match parsed.outcome {
                jsonrpc::Outcome::Result(value) => {
                    let text = value.raw().strip_prefix(b"\"0x").and_then(|text| text.strip_suffix(b"\"")).unwrap_or_default();
                    let hash = hex::decode_into_array::<32>(text).map_err(|_| String::from("did not answer with a transaction hash"))?;
                    Ok(Ok(hash))
                }
                jsonrpc::Outcome::Error { code, message } => {
                    let mut text = Vec::new();
                    if !message.unescape_into(&mut text) {
                        text = b"transaction refused".to_vec();
                    }
                    Ok(Err(Refusal { code: i32::try_from(code).unwrap_or(SERVER_ERROR), message: String::from_utf8_lossy(text.as_slice()).into_owned() }))
                }
            };
        }
    }
}

pub fn parse_listen(spec: &str) -> ([u8; 4], u16) {
    let trimmed = spec.trim();
    if let Ok(port) = trimmed.parse::<u16>() {
        return ([127, 0, 0, 1], port);
    }
    let (host, port_text) = trimmed.rsplit_once(':').expect("rpc-listen must be [ADDR]:PORT");
    let port: u16 = port_text.parse().expect("rpc-listen port");
    if host.is_empty() || host == "localhost" {
        return ([127, 0, 0, 1], port);
    }
    let parts: Vec<u8> = host.split('.').map(|part| part.parse().expect("rpc-listen ipv4")).collect();
    assert_eq!(parts.len(), 4, "rpc-listen must be IPv4");
    ([parts[0], parts[1], parts[2], parts[3]], port)
}

struct Hashes {
    first: u64,
    list: Vec<B256>,
}

#[derive(Clone)]
struct Published {
    number: u64,
    hash: B256,
    header: Option<Arc<ExecHeader>>,
    safe: Option<u64>,
    finalized: Option<u64>,
    syncing: Option<SyncState>,
    state: View,
    hashes: Arc<Hashes>,
}

struct Shared {
    chain: &'static chainspec::ChainConfig,
    reader: TailReader,
    published: RwLock<Arc<Published>>,
    history: RwLock<History>,
    filters: Mutex<FilterStore>,
    sequencer: Option<Sequencer>,
    most_bytes: usize,
    block_running: AtomicBool,
}

impl Shared {
    fn published(&self) -> Arc<Published> {
        Arc::clone(&read(&self.published))
    }

    fn checkpoint(&self) -> Arc<coil::CheckpointState> {
        Arc::clone(read(&self.published).state.checkpoint())
    }

    fn account(&self, view: &Published, address: &Address) -> Result<Option<AccountInfo>, Fault> {
        self.reader.account(&view.state, address, &|| self.checkpoint())
    }

    fn slot(&self, view: &Published, address: &Address, slot: &[u8; 32]) -> Result<U256, Fault> {
        self.reader.slot(&view.state, address, slot, &|| self.checkpoint())
    }
}

struct Backing<'a> {
    shared: &'a Shared,
    view: &'a Published,
    fault: Option<Fault>,
}

impl<'a> Backing<'a> {
    fn keep<T>(&mut self, found: Result<T, Fault>, otherwise: T) -> T {
        found.unwrap_or_else(|fault| {
            self.fault = self.fault.or(Some(fault));
            otherwise
        })
    }
}

impl<'a> node::Backing for Backing<'a> {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        let found = self.shared.account(self.view, address);
        self.keep(found, None)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        let found = self.shared.slot(self.view, address, &slot.to_be_bytes());
        self.keep(found, U256::ZERO)
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        let found = self.shared.reader.code(&self.view.state, code_hash);
        self.keep(found, Vec::new())
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        let hashes = &self.view.hashes;
        number.checked_sub(hashes.first).and_then(|at| hashes.list.get(at as usize)).copied().unwrap_or([0u8; 32])
    }
}

fn rejection(error: executor::TxError) -> &'static [u8] {
    match error {
        executor::TxError::InsufficientFunds => b"insufficient funds for gas * price + value",
        executor::TxError::IntrinsicGasAboveLimit => b"intrinsic gas too low",
        executor::TxError::InitcodeTooLarge => b"max initcode size exceeded",
        executor::TxError::NonceOverflow => b"nonce has max value",
        _ => b"call rejected",
    }
}

enum Answer {
    Plain(Reply<'static>),
    Data(Vec<u8>),
    Text(Vec<u8>),
    Reverted(Vec<u8>),
    Json(Vec<u8>),
    Refused(Refusal),
}

impl Answer {
    fn reply(&self) -> Reply<'_> {
        match self {
            Answer::Plain(reply) => *reply,
            Answer::Data(bytes) => Reply::Data(bytes.as_slice()),
            Answer::Text(bytes) => Reply::Text(bytes.as_slice()),
            Answer::Reverted(bytes) => Reply::Reverted(bytes.as_slice()),
            Answer::Json(bytes) => Reply::Json(bytes.as_slice()),
            Answer::Refused(refusal) => Reply::Error { code: refusal.code, message: refusal.message.as_bytes() },
        }
    }
}

enum Trouble {
    Fault(Fault),
    Refusal(Refusal),
}

impl From<Fault> for Trouble {
    fn from(fault: Fault) -> Trouble {
        Trouble::Fault(fault)
    }
}

impl From<Refusal> for Trouble {
    fn from(refusal: Refusal) -> Trouble {
        Trouble::Refusal(refusal)
    }
}

struct Worker {
    shared: Arc<Shared>,
    codes: node::CodeCache,
    turn_ends: Option<Instant>,
}

impl Worker {
    fn new(shared: Arc<Shared>) -> Worker {
        Worker { shared, codes: node::CodeCache::new(WORKER_CODE_CACHE_BYTES), turn_ends: None }
    }

    fn give_way(&mut self) {
        let running = || self.shared.block_running.load(Ordering::Relaxed);
        if !running() {
            return;
        }
        let began = Instant::now();
        if self.turn_ends.is_some_and(|ends| began < ends) {
            return;
        }
        while running() && began.elapsed() < LONGEST_WAIT {
            std::thread::sleep(GLANCE);
        }
        self.turn_ends = Some(Instant::now() + TURN);
    }

    fn state_at(&self, view: &Published, tag: BlockTag) -> Result<(), Refusal> {
        let number = match tag {
            BlockTag::Latest | BlockTag::Pending => Some(view.number),
            BlockTag::Number(number) => Some(number),
            BlockTag::Hash(hash) if hash == view.hash => Some(view.number),
            BlockTag::Hash(hash) => Some(0).filter(|_| read(&self.shared.history).knows(&hash)),
            BlockTag::Earliest => Some(0),
            BlockTag::Safe => view.safe,
            BlockTag::Finalized => view.finalized,
        };
        match number {
            Some(number) if number == view.number => {}
            Some(number) if number > view.number => return refuse(NOT_FOUND, "block not found"),
            Some(_) => return refuse(SERVER_ERROR, "state is only kept for the head block"),
            None => return refuse(NOT_FOUND, "block not found"),
        }
        if !view.state.is_whole() {
            return refuse(SERVER_ERROR, "state is catching up, try again");
        }
        Ok(())
    }

    fn simulate(&mut self, view: &Published, call: &rpc::CallRequest, tag: BlockTag, estimate: bool) -> Result<Answer, Trouble> {
        self.state_at(view, tag)?;
        let Some(head) = view.header.as_ref() else { return Ok(refuse(SERVER_ERROR, "the head block is not loaded yet")?) };
        let basefee = head.base_fee;
        let gas_price = match (call.gas_price, call.max_fee_per_gas) {
            (Some(price), _) => U256::from_be_bytes(&price),
            (None, Some(cap)) => {
                let cap = U256::from_be_bytes(&cap);
                let tip = call.max_priority_fee_per_gas.map(|tip| U256::from_be_bytes(&tip)).unwrap_or(U256::ZERO);
                let offered = basefee.add(tip);
                if cap.lt(offered) { cap } else { offered }
            }
            (None, None) => U256::ZERO,
        };
        let simulation = executor::Simulation {
            from: call.from.unwrap_or([0u8; 20]),
            to: call.to,
            value: U256::from_be_bytes(&call.value),
            input: call.input.clone(),
            gas_price,
        };
        let block = evm::BlockEnv {
            number: head.number,
            coinbase: head.coinbase,
            timestamp: head.timestamp,
            gas_limit: head.gas_limit,
            basefee,
            prevrandao: head.prevrandao,
            blob_basefee: U256::ONE,
        };
        let natives = native::BaseNatives::for_chain(self.shared.chain, head.timestamp);
        let cache = std::mem::replace(&mut self.codes, node::CodeCache::new(0));
        let overlay = node::Overlay::with_cache(Backing { shared: &self.shared, view, fault: None }, cache);
        let mut simulator = match executor::Simulator::new(self.shared.chain, overlay, &natives, block) {
            Ok(simulator) => simulator.without_memo(),
            Err(_) => return Ok(refuse(SERVER_ERROR, "unsupported fork")?),
        };
        let most = simulator.gas_cap().min(MOST_CALL_GAS);
        let gas = call.gas.map_or(most, |gas| gas.min(most));
        let answer = if estimate {
            match simulator.estimate(&simulation, Some(gas)) {
                Ok(executor::Estimate::Gas(gas)) => Answer::Plain(Reply::Quantity(gas)),
                Ok(executor::Estimate::Revert(output)) => Answer::Reverted(output),
                Ok(executor::Estimate::Halt { limit, .. }) => Answer::Refused(Refusal { code: SERVER_ERROR, message: format!("gas required exceeds allowance ({})", limit) }),
                Err(error) => Answer::Plain(Reply::Error { code: SERVER_ERROR, message: rejection(error) }),
            }
        } else {
            match simulator.run(&simulation, gas) {
                Ok(executor::Simulated::Success { output, .. }) => Answer::Data(output),
                Ok(executor::Simulated::Revert { output, .. }) => Answer::Reverted(output),
                Ok(executor::Simulated::Halt { reason: evm::HaltReason::OutOfGas }) => Answer::Plain(Reply::Error { code: SERVER_ERROR, message: b"out of gas" }),
                Ok(executor::Simulated::Halt { reason }) => Answer::Refused(Refusal { code: SERVER_ERROR, message: format!("execution halted: {:?}", reason) }),
                Err(error) => Answer::Plain(Reply::Error { code: SERVER_ERROR, message: rejection(error) }),
            }
        };
        let mut overlay = simulator.into_db();
        let fault = overlay.backing_mut().fault;
        let cache = overlay.take_cache();
        match fault {
            Some(fault) => Err(Trouble::Fault(fault)),
            None => {
                self.codes = cache;
                Ok(answer)
            }
        }
    }

    fn account(&self, view: &Published, address: &Address, tag: BlockTag) -> Result<Option<AccountInfo>, Trouble> {
        self.state_at(view, tag)?;
        Ok(self.shared.account(view, address)?)
    }

    fn forward(&self, raw: &[u8], deadline: Instant) -> Result<Answer, Trouble> {
        let Some(sequencer) = self.shared.sequencer.as_ref() else { return Ok(refuse(SERVER_ERROR, "no sequencer is configured")?) };
        match types::decode(raw) {
            Ok(tx) if !tx.is_deposit() => Ok(Answer::Plain(Reply::TransactionHash(sequencer.forward(raw, deadline)?))),
            _ => Ok(refuse(SERVER_ERROR, "invalid transaction")?),
        }
    }

    fn answer(&mut self, request: &Request, deadline: Instant) -> Answer {
        for _ in 0..FRESH_VIEWS {
            let view = self.shared.published();
            match self.attempt(&view, request, deadline) {
                Ok(answer) => return answer,
                Err(Trouble::Refusal(refusal)) => return Answer::Refused(refusal),
                Err(Trouble::Fault(Fault::Stale)) => continue,
                Err(Trouble::Fault(Fault::Failed)) => return Answer::Plain(Reply::Error { code: SERVER_ERROR, message: b"state read failed" }),
            }
        }
        Answer::Plain(Reply::Error { code: SERVER_ERROR, message: b"state is moving, try again" })
    }

    fn attempt(&mut self, view: &Published, request: &Request, deadline: Instant) -> Result<Answer, Trouble> {
        let marks = Marks { head: view.number, safe: view.safe, finalized: view.finalized };
        let gathered = read(&self.shared.history).gather(request, &marks, MOST_LOG_BLOCKS);
        if let Some(gathered) = gathered {
            return Ok(match history::render(self.shared.chain, request, gathered?, MOST_LOGS, self.shared.most_bytes)? {
                Found::Nothing => Answer::Plain(Reply::Null),
                Found::Count(count) => Answer::Plain(Reply::Quantity(count)),
                Found::Json(json) => Answer::Json(json),
            });
        }
        Ok(match request {
            Request::ClientVersion => Answer::Plain(Reply::ClientVersion(CLIENT_VERSION)),
            Request::ChainId => Answer::Plain(Reply::ChainId(self.shared.chain.chain_id)),
            Request::NetVersion => Answer::Json(format!("\"{}\"", self.shared.chain.chain_id).into_bytes()),
            Request::BlockNumber => Answer::Plain(Reply::BlockNumber(view.number)),
            Request::MaxPriorityFeePerGas => Answer::Plain(Reply::Quantity(SUGGESTED_TIP)),
            Request::GasPrice => match view.header.as_ref() {
                Some(head) => Answer::Plain(Reply::Word(head.base_fee.add(U256::from_u64(SUGGESTED_TIP)).to_be_bytes())),
                None => refuse(SERVER_ERROR, "the head block is not loaded yet")?,
            },
            Request::Syncing => match view.syncing {
                None => Answer::Plain(Reply::Flag(false)),
                Some(state) => {
                    let mut out = Writer::new();
                    out.begin_object();
                    for (key, value) in [(&b"startingBlock"[..], state.starting), (b"currentBlock", state.current), (b"highestBlock", state.highest)] {
                        out.key(key);
                        out.quantity_u64(value);
                    }
                    out.end_object();
                    Answer::Json(out.into_bytes())
                }
            },
            Request::Balance { address, tag } => Answer::Plain(Reply::Word(self.account(view, address, *tag)?.map_or([0u8; 32], |info| info.balance.to_be_bytes()))),
            Request::TransactionCount { address, tag } => Answer::Plain(Reply::Quantity(self.account(view, address, *tag)?.map_or(0, |info| info.nonce))),
            Request::Code { address, tag } => match self.account(view, address, *tag)? {
                Some(info) => Answer::Data(self.shared.reader.code(&view.state, &info.code_hash)?),
                None => Answer::Data(Vec::new()),
            },
            Request::StorageAt { address, slot, tag } => {
                self.state_at(view, *tag)?;
                Answer::Data(self.shared.slot(view, address, slot)?.to_be_bytes().to_vec())
            }
            Request::Call { request, tag } => self.simulate(view, request, *tag, false)?,
            Request::EstimateGas { request, tag } => self.simulate(view, request, *tag, true)?,
            Request::SendRawTransaction(raw) => self.forward(raw.as_slice(), deadline)?,
            Request::NewFilter(filter) => Answer::Text(hold(&self.shared.filters).install(FilterKind::Logs(filter.clone()), Instant::now())?),
            Request::NewBlockFilter => Answer::Text(hold(&self.shared.filters).install(FilterKind::Blocks, Instant::now())?),
            Request::UninstallFilter(id) => Answer::Plain(Reply::Flag(hold(&self.shared.filters).uninstall(id.as_slice(), Instant::now()))),
            Request::GetFilterChanges(id) => {
                let poll = hold(&self.shared.filters).take_changes(id.as_slice(), Instant::now())?;
                let mut out = Writer::new();
                out.begin_array();
                match poll {
                    FilterPoll::Blocks(events) => {
                        for event in events {
                            if let ChainEvent::Added(entry) = event {
                                out.hex_bytes(entry.hash().as_slice());
                                if out.as_slice().len() > self.shared.most_bytes {
                                    return Ok(refuse(LIMIT_EXCEEDED, "response too large")?);
                                }
                            }
                        }
                    }
                    FilterPoll::Logs { filter, events } => {
                        let probe = rpc::BloomProbe::new(&filter);
                        let mut emitted: usize = 0;
                        for event in events {
                            let (entry, removed) = match event {
                                ChainEvent::Added(entry) => (entry, false),
                                ChainEvent::Removed(entry) => (entry, true),
                            };
                            let number = entry.number();
                            if matches!(filter.from_block, Some(BlockTag::Number(from)) if number < from) {
                                continue;
                            }
                            if matches!(filter.to_block, Some(BlockTag::Number(to)) if number > to) {
                                continue;
                            }
                            entry.write_matching_logs(&filter, &probe, removed, &mut emitted, MOST_LOGS, self.shared.most_bytes, &mut out)?;
                        }
                    }
                }
                out.end_array();
                Answer::Json(out.into_bytes())
            }
            Request::GetFilterLogs(id) => {
                let filter = hold(&self.shared.filters).logs_criteria(id.as_slice(), Instant::now())?;
                let query = Request::GetLogs(filter);
                let gathered = read(&self.shared.history).gather(&query, &marks, MOST_LOG_BLOCKS).expect("getLogs");
                match history::render(self.shared.chain, &query, gathered?, MOST_LOGS, self.shared.most_bytes)? {
                    Found::Json(json) => Answer::Json(json),
                    _ => Answer::Json(b"[]".to_vec()),
                }
            }
            Request::Subscribe(_) | Request::Unsubscribe(_) => refuse(SERVER_ERROR, "notifications not supported")?,
            _ => Answer::Plain(Reply::Error { code: jsonrpc::METHOD_NOT_FOUND, message: jsonrpc::message_for(jsonrpc::METHOD_NOT_FOUND) }),
        })
    }

    fn work(&mut self, item: WorkItem) -> Vec<u8> {
        let deadline = item.arrived + FORWARD_LIMIT;
        let most = self.shared.most_bytes;
        let mut replies: Vec<Vec<u8>> = Vec::with_capacity(item.calls.len());
        let mut total: usize = 0;
        for call in item.calls {
            let reply = match call {
                Call::Settled(bytes) => bytes,
                Call::Open { id, silent, request } => {
                    if !matches!(request, Request::SendRawTransaction(_)) {
                        self.give_way();
                    }
                    let too_large = Reply::Error { code: LIMIT_EXCEEDED, message: b"response too large" };
                    let reply = if total > most { Vec::new() } else { rpc::render_reply(id.as_slice(), silent, &self.answer(&request, deadline).reply()) };
                    total = total.saturating_add(reply.len());
                    if total > most { rpc::render_reply(id.as_slice(), silent, &too_large) } else { reply }
                }
            };
            replies.push(reply);
        }
        let mut out = Vec::new();
        rpc::join_replies(item.batch, replies.as_slice(), &mut out);
        out
    }
}

struct WorkItem {
    client: u64,
    batch: bool,
    calls: Vec<Call>,
    arrived: Instant,
}

struct WorkQueue {
    items: Mutex<VecDeque<WorkItem>>,
    wake: Condvar,
    stopped: AtomicBool,
    most: usize,
}

impl WorkQueue {
    fn new(most: usize) -> Arc<WorkQueue> {
        Arc::new(WorkQueue { items: Mutex::new(VecDeque::new()), wake: Condvar::new(), stopped: AtomicBool::new(false), most })
    }

    fn offer(&self, item: WorkItem) -> Result<(), WorkItem> {
        let mut items = hold(&self.items);
        if items.len() >= self.most {
            return Err(item);
        }
        items.push_back(item);
        drop(items);
        self.wake.notify_one();
        Ok(())
    }

    fn next(&self) -> Option<WorkItem> {
        let mut items = hold(&self.items);
        loop {
            if self.stopped.load(Ordering::Acquire) {
                return None;
            }
            if let Some(item) = items.pop_front() {
                return Some(item);
            }
            items = self.wake.wait(items).unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    fn stop(&self) {
        let items = hold(&self.items);
        self.stopped.store(true, Ordering::Release);
        drop(items);
        self.wake.notify_all();
    }
}

struct CompletedQueue {
    items: Mutex<VecDeque<(u64, Vec<u8>)>>,
    bell: front::Bell,
}

enum SubKind {
    NewHeads,
    Logs { filter: rpc::LogFilter, probe: rpc::BloomProbe },
}

struct Subscription {
    id: Vec<u8>,
    client: u64,
    kind: SubKind,
    ready: bool,
}

struct RpcDesk {
    queue: Arc<WorkQueue>,
    forwards: Option<Arc<WorkQueue>>,
    completed: Arc<CompletedQueue>,
    sub_feed: Arc<SubFeed>,
    subscriptions: Vec<Subscription>,
    pushes: VecDeque<(u64, Vec<Chunk>)>,
    max_batch_calls: usize,
}

fn sub_notification_prefix(id: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(78 + id.len());
    out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"method\":\"eth_subscription\",\"params\":{\"subscription\":\"");
    out.extend_from_slice(id);
    out.extend_from_slice(b"\",\"result\":");
    out
}

impl RpcDesk {
    fn sync_sub_count(&self) {
        let count = self.subscriptions.len();
        self.sub_feed.active.store(count, Ordering::Release);
        crate::metrics::rpc_ws_subscriptions(count);
    }

    fn drain_events(&mut self) {
        let events: Vec<ChainEvent> = {
            let mut queue = hold(&self.sub_feed.events);
            if queue.is_empty() {
                return;
            }
            queue.drain(..).collect()
        };
        if self.subscriptions.is_empty() {
            return;
        }
        for event in events {
            match event {
                ChainEvent::Added(entry) => {
                    let mut header_arc: Option<Arc<Vec<u8>>> = None;
                    for sub in self.subscriptions.iter() {
                        if !sub.ready {
                            continue;
                        }
                        match &sub.kind {
                            SubKind::NewHeads => {
                                let rendered = header_arc.get_or_insert_with(|| {
                                    let mut w = Writer::new();
                                    entry.render_header(&mut w);
                                    Arc::new(w.into_bytes())
                                });
                                let chunks = vec![
                                    Chunk::Owned(sub_notification_prefix(sub.id.as_slice())),
                                    Chunk::Shared(Arc::clone(rendered)),
                                    Chunk::Owned(b"}}".to_vec()),
                                ];
                                self.pushes.push_back((sub.client, chunks));
                            }
                            SubKind::Logs { filter, probe } => {
                                for log_json in entry.matching_logs(filter, probe, false) {
                                    let mut msg = sub_notification_prefix(sub.id.as_slice());
                                    msg.extend_from_slice(log_json.as_slice());
                                    msg.extend_from_slice(b"}}");
                                    self.pushes.push_back((sub.client, vec![Chunk::Owned(msg)]));
                                }
                            }
                        }
                    }
                }
                ChainEvent::Removed(entry) => {
                    for sub in self.subscriptions.iter() {
                        if !sub.ready {
                            continue;
                        }
                        if let SubKind::Logs { filter, probe } = &sub.kind {
                            for log_json in entry.matching_logs(filter, probe, true) {
                                let mut msg = sub_notification_prefix(sub.id.as_slice());
                                msg.extend_from_slice(log_json.as_slice());
                                msg.extend_from_slice(b"}}");
                                self.pushes.push_back((sub.client, vec![Chunk::Owned(msg)]));
                            }
                        }
                    }
                }
            }
        }
    }

    fn subscribe(&mut self, client: u64, kind: SubscriptionKind, ready: bool) -> Result<Vec<u8>, (i32, &'static [u8])> {
        let sub_kind = match kind {
            SubscriptionKind::NewHeads => SubKind::NewHeads,
            SubscriptionKind::Logs(filter) => {
                let probe = rpc::BloomProbe::new(&filter);
                SubKind::Logs { filter, probe }
            }
            SubscriptionKind::Unsupported => return Err((jsonrpc::INVALID_PARAMS, b"unsupported subscription type")),
        };
        if self.subscriptions.len() >= MAX_TOTAL_SUBS {
            return Err((LIMIT_EXCEEDED, b"too many subscriptions"));
        }
        let client_count = self.subscriptions.iter().filter(|sub| sub.client == client).count();
        if client_count >= MAX_SUBS_PER_CLIENT {
            return Err((LIMIT_EXCEEDED, b"too many subscriptions"));
        }
        let id = random_hex_id();
        self.subscriptions.push(Subscription { id: id.clone(), client, kind: sub_kind, ready });
        self.sync_sub_count();
        Ok(id)
    }

    fn unsubscribe(&mut self, client: u64, id: &[u8]) -> bool {
        let before = self.subscriptions.len();
        self.subscriptions.retain(|sub| !(sub.client == client && sub.id.as_slice() == id));
        let removed = self.subscriptions.len() < before;
        if removed {
            self.sync_sub_count();
        }
        removed
    }

    fn activate_client(&mut self, client: u64) {
        for sub in self.subscriptions.iter_mut() {
            if sub.client == client {
                sub.ready = true;
            }
        }
    }
}

fn settled(batch: bool, calls: Vec<Call>) -> Submitted {
    let busy = Reply::Error { code: LIMIT_EXCEEDED, message: b"server busy" };
    let replies: Vec<Vec<u8>> = calls
        .into_iter()
        .map(|call| match call {
            Call::Settled(bytes) => bytes,
            Call::Open { id, silent, .. } => rpc::render_reply(id.as_slice(), silent, &busy),
        })
        .collect();
    let mut out = Vec::new();
    rpc::join_replies(batch, replies.as_slice(), &mut out);
    Submitted::Now(vec![Chunk::Owned(out)])
}

impl Desk for RpcDesk {
    fn submit(&mut self, client: u64, scope: Scope, body: &[u8]) -> Submitted {
        self.submit_transport(client, scope, false, body)
    }

    fn submit_transport(&mut self, client: u64, scope: Scope, websocket: bool, body: &[u8]) -> Submitted {
        let mut decoded = rpc::decode_body_with_limit(scope, body, self.max_batch_calls);
        let touches_subs = decoded.calls.iter().any(|call| matches!(call, Call::Open { request: Request::Subscribe(_) | Request::Unsubscribe(_), .. }));
        if touches_subs {
            self.drain_events();
            let has_async = decoded.calls.iter().any(|call| matches!(call, Call::Open { request, .. } if !matches!(request, Request::Subscribe(_) | Request::Unsubscribe(_))));
            for call in decoded.calls.iter_mut() {
                let replacement = match call {
                    Call::Open { id, silent, request } => match request {
                        Request::Subscribe(kind) => {
                            let reply = if !websocket {
                                rpc::render_reply(id.as_slice(), *silent, &Reply::Error { code: SERVER_ERROR, message: b"notifications not supported" })
                            } else {
                                match self.subscribe(client, kind.clone(), !has_async) {
                                    Ok(sub_id) => rpc::render_reply(id.as_slice(), *silent, &Reply::Text(sub_id.as_slice())),
                                    Err((code, message)) => rpc::render_reply(id.as_slice(), *silent, &Reply::Error { code, message }),
                                }
                            };
                            Some(Call::Settled(reply))
                        }
                        Request::Unsubscribe(sub_id) => {
                            let reply = if !websocket {
                                rpc::render_reply(id.as_slice(), *silent, &Reply::Error { code: SERVER_ERROR, message: b"notifications not supported" })
                            } else {
                                let removed = self.unsubscribe(client, sub_id.as_slice());
                                rpc::render_reply(id.as_slice(), *silent, &Reply::Flag(removed))
                            };
                            Some(Call::Settled(reply))
                        }
                        _ => None,
                    },
                    Call::Settled(_) => None,
                };
                if let Some(done) = replacement {
                    *call = done;
                }
            }
        }
        if decoded.calls.iter().all(|call| matches!(call, Call::Settled(_))) {
            return settled(decoded.batch, decoded.calls);
        }
        let sends = decoded.calls.iter().any(|call| matches!(call, Call::Open { request: Request::SendRawTransaction(_), .. }));
        let queue = self.forwards.as_ref().filter(|_| sends).unwrap_or(&self.queue);
        match queue.offer(WorkItem { client, batch: decoded.batch, calls: decoded.calls, arrived: Instant::now() }) {
            Ok(()) => Submitted::Later,
            Err(item) => {
                self.activate_client(client);
                settled(item.batch, item.calls)
            }
        }
    }

    fn settle(&mut self) -> Option<(u64, Vec<Chunk>)> {
        let (client, body) = hold(&self.completed.items).pop_front()?;
        self.activate_client(client);
        Some((client, vec![Chunk::Owned(body)]))
    }

    fn push(&mut self) -> Option<(u64, Vec<Chunk>)> {
        self.pushes.pop_front()
    }

    fn work(&mut self) -> bool {
        self.completed.bell.quiet();
        self.drain_events();
        !hold(&self.completed.items).is_empty() || !self.pushes.is_empty()
    }

    fn bell(&self) -> Option<i32> {
        Some(self.completed.bell.fd())
    }

    fn closed(&mut self, client: u64) {
        let before = self.subscriptions.len();
        self.subscriptions.retain(|sub| sub.client != client);
        if self.subscriptions.len() != before {
            self.sync_sub_count();
        }
        self.pushes.retain(|(c, _)| *c != client);
    }

    fn slow_reader_dropped(&mut self, client: u64) {
        crate::metrics::rpc_ws_slow_drop();
        self.pushes.retain(|(c, _)| *c != client);
    }
}

#[derive(Clone)]
struct Crew {
    shared: Arc<Shared>,
    queue: Arc<WorkQueue>,
    completed: Arc<CompletedQueue>,
    failing: Arc<Failing>,
}

struct Failing {
    stopping: Arc<AtomicBool>,
    lost_workers: AtomicUsize,
}

impl Failing {
    fn give_up(&self, reason: &str) {
        crate::halt::say(&format!("E\trpc_stopped\t{}: the node goes on without it", reason));
        self.stopping.store(true, Ordering::Release);
    }
}

thread_local! {
    static SERVED: Cell<u64> = const { Cell::new(0) };
}

fn replace_worker(crew: Crew, reason: &str) {
    let client = SERVED.with(|served| served.get());
    hold(&crew.completed.items).push_back((client, LOST_ANSWER.to_vec()));
    crew.completed.bell.ring();
    let failing = Arc::clone(&crew.failing);
    if failing.lost_workers.fetch_add(1, Ordering::AcqRel) + 1 >= MOST_LOST_WORKERS {
        return failing.give_up(reason);
    }
    crate::halt::say(&format!("E\trpc_worker\t{}: the request is dropped", reason));
    if let Err(error) = spawn(String::from("rpc-worker-new"), move || run_worker(crew)) {
        failing.give_up(&error);
    }
}

fn run_worker(crew: Crew) {
    let _ = sysraw::thread::set_nice(0, SERVING_NICE);
    let successor = crew.clone();
    crate::halt::survive(Box::new(move |reason| replace_worker(successor, reason)));
    let mut worker = Worker::new(crew.shared);
    while let Some(item) = crew.queue.next() {
        let client = item.client;
        SERVED.with(|served| served.set(client));
        let body = worker.work(item);
        hold(&crew.completed.items).push_back((client, body));
        crew.completed.bell.ring();
    }
}

struct Updater {
    shared: Arc<Shared>,
    tail: Tail,
    hashes: BTreeMap<u64, B256>,
    behind: Arc<Behind>,
    sub_feed: Arc<SubFeed>,
    completed: Arc<CompletedQueue>,
}

#[derive(Default)]
struct Behind {
    blocks: AtomicUsize,
    bytes: AtomicUsize,
}

fn seen_hashes(hashes: &BTreeMap<u64, B256>, head: u64) -> Arc<Hashes> {
    let mut list: Vec<B256> = Vec::with_capacity(HASHES_SEEN as usize);
    let mut first = head + 1;
    while let Some(hash) = first.checked_sub(1).filter(|_| list.len() < HASHES_SEEN as usize).and_then(|below| hashes.get(&below)) {
        list.push(*hash);
        first -= 1;
    }
    list.reverse();
    Arc::new(Hashes { first, list })
}

impl Updater {
    fn change(&self, edit: impl FnOnce(&mut Published)) {
        let mut next = (*self.shared.published()).clone();
        next.state = self.tail.view();
        edit(&mut next);
        let next = Arc::new(next);
        let old = std::mem::replace(&mut *write(&self.shared.published), next);
        drop(old);
    }

    fn publish_event(&self, event: ChainEvent) {
        hold(&self.shared.filters).push_event(event.clone());
        if self.sub_feed.push(event) {
            self.completed.bell.ring();
        }
    }

    fn block(&mut self, block: CommittedBlock) {
        let views = node::transactions_of(block.body_rlp.as_slice()).unwrap_or_default();
        let mut tx_hashes = vec![[0u8; 32]; views.len()];
        keccak::keccak256_many(views.as_slice(), tx_hashes.as_mut_slice());
        let transactions: Vec<Vec<u8>> = views.into_iter().map(|raw| raw.to_vec()).collect();
        self.tail.push(block.lsn, Layer::of_block(block.lsn, block.changes));
        self.hashes.insert(block.number, block.hash);
        while self.hashes.len() > HASHES_KEPT {
            self.hashes.pop_first();
        }
        let hashes = seen_hashes(&self.hashes, block.number);
        let (removed, added) = write(&self.shared.history).insert(block.number, block.hash, block.header_rlp, transactions, tx_hashes, block.receipts, block.senders);
        self.change(|next| {
            (next.number, next.hash, next.header) = (block.number, block.hash, Some(Arc::new(block.header)));
            (next.safe, next.finalized, next.syncing) = (block.safe, block.finalized, block.syncing);
            next.hashes = hashes;
        });
        for old in removed {
            self.publish_event(ChainEvent::Removed(old));
        }
        if let Some(entry) = added {
            self.publish_event(ChainEvent::Added(entry));
        }
    }

    fn rewind(&mut self, rewind: Rewind) {
        self.tail.push(rewind.first_lsn, Layer::of_rewind(rewind.last_lsn, rewind.undone));
        self.hashes = rewind.hashes.into_iter().filter(|(number, _)| *number <= rewind.number).collect();
        self.hashes.insert(rewind.number, rewind.hash);
        let hashes = seen_hashes(&self.hashes, rewind.number);
        self.change(|next| {
            (next.number, next.hash, next.header) = (rewind.number, rewind.hash, Some(Arc::new(rewind.header)));
            (next.safe, next.finalized) = (rewind.safe, rewind.finalized);
            next.hashes = hashes;
        });
        let removed = write(&self.shared.history).truncate_from(rewind.number + 1);
        for old in removed {
            self.publish_event(ChainEvent::Removed(old));
        }
    }

    fn run(mut self, updates: Receiver<Update>, stopping: Arc<AtomicBool>) {
        let _ = sysraw::thread::set_nice(0, UPDATER_NICE);
        while let Ok(update) = updates.recv() {
            if stopping.load(Ordering::Acquire) {
                return;
            }
            match update {
                Update::Block(block, bytes) => {
                    self.block(*block);
                    self.behind.blocks.fetch_sub(1, Ordering::AcqRel);
                    self.behind.bytes.fetch_sub(bytes, Ordering::AcqRel);
                }
                Update::Skipped(number, hash) => {
                    self.hashes.insert(number, hash);
                }
                Update::Rewind(rewind) => self.rewind(*rewind),
                Update::Meta { safe, finalized, syncing } => self.change(|next| (next.safe, next.finalized, next.syncing) = (safe, finalized, syncing)),
                Update::Checkpoint(coil::CheckpointEvent::Starting(state)) => {
                    if self.shared.reader.advance_code(state.code_len) {
                        self.tail.rebase(state);
                        self.change(|_| {});
                    }
                }
                Update::Checkpoint(coil::CheckpointEvent::Finished { lsn }) => {
                    self.tail.settle(lsn);
                    self.change(|_| {});
                }
                Update::Shutdown => return,
            }
        }
    }
}

pub struct RpcService {
    shared: Arc<Shared>,
    updates: Sender<Update>,
    behind: Arc<Behind>,
    port: u16,
    queues: Vec<Arc<WorkQueue>>,
    stopping: Arc<AtomicBool>,
    completed: Arc<CompletedQueue>,
    threads: Vec<JoinHandle<()>>,
}

fn spawn(name: String, body: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>, String> {
    std::thread::Builder::new().name(name).spawn(body).map_err(|error| format!("rpc thread {}", error))
}

impl RpcService {
    pub fn start(store: &mut coil::Store, chain: &'static chainspec::ChainConfig, initial: InitialBlock, config: RpcConfig) -> Result<RpcService, String> {
        let sequencer = if config.sequencer_url.is_empty() { None } else { Some(Sequencer::parse(config.sequencer_url.as_str())?) };
        store.checkpoint().map_err(|error| format!("rpc checkpoint {:?}", error))?;
        let (snapshot, checkpoint) = store.snapshot().map_err(|error| format!("rpc snapshot {:?}", error))?;
        let tail = Tail::new(checkpoint);
        let mut history = History::new(config.history_blocks.max(1), config.history_bytes);
        if let Some(header) = initial.header_rlp {
            history.insert(initial.number, initial.hash, header, Vec::new(), Vec::new(), Vec::new(), None);
        }
        let mut hashes: BTreeMap<u64, B256> = initial.hashes.into_iter().collect();
        hashes.insert(initial.number, initial.hash);
        let published = Published {
            number: initial.number,
            hash: initial.hash,
            header: initial.header.map(Arc::new),
            safe: None,
            finalized: None,
            syncing: None,
            state: tail.view(),
            hashes: seen_hashes(&hashes, initial.number),
        };
        let forwards = sequencer.is_some();
        let shared = Arc::new(Shared {
            chain,
            reader: TailReader::new(snapshot),
            published: RwLock::new(Arc::new(published)),
            history: RwLock::new(history),
            filters: Mutex::new(FilterStore::new()),
            sequencer,
            most_bytes: config.max_response_bytes,
            block_running: AtomicBool::new(false),
        });

        let mut server = rpcserver::Server::new(config.max_connections);
        server.set_memory_limit(serving_memory(&config));
        let mut policy = rpc::Policy::public(http::Limits { max_body_bytes: config.max_body_bytes, ..rpc::PUBLIC_LIMITS });
        policy.cors = config.cors;
        let endpoint = server.listen(config.listen_ip, config.listen_port, policy).map_err(|errno| format!("--rpc-listen Io({})", errno.0))?;
        server.set_patience(endpoint, config.idle_timeout_secs.saturating_mul(1000));
        let port = server.port(endpoint).unwrap_or(config.listen_port);

        let bell = front::Bell::new().map_err(|errno| format!("rpc bell Io({})", errno.0))?;
        let completed = Arc::new(CompletedQueue { items: Mutex::new(VecDeque::new()), bell });
        let sub_feed = SubFeed::new();
        let stopping = Arc::new(AtomicBool::new(false));
        let failing = Arc::new(Failing { stopping: Arc::clone(&stopping), lost_workers: AtomicUsize::new(0) });
        let behind = Arc::new(Behind::default());
        let (updates, inbox) = mpsc::channel::<Update>();
        let mut threads: Vec<JoinHandle<()>> = Vec::new();

        let updater = Updater {
            shared: Arc::clone(&shared),
            tail,
            hashes,
            behind: Arc::clone(&behind),
            sub_feed: Arc::clone(&sub_feed),
            completed: Arc::clone(&completed),
        };
        let (updater_stopping, updater_failing) = (Arc::clone(&stopping), Arc::clone(&failing));
        threads.push(spawn(String::from("rpc-updater"), move || {
            crate::halt::survive(Box::new(move |reason| updater_failing.give_up(reason)));
            updater.run(inbox, updater_stopping)
        })?);

        let queue = WorkQueue::new(MOST_QUEUED);
        for index in 0..config.workers.max(1) {
            let crew = Crew { shared: Arc::clone(&shared), queue: Arc::clone(&queue), completed: Arc::clone(&completed), failing: Arc::clone(&failing) };
            threads.push(spawn(format!("rpc-worker-{}", index), move || run_worker(crew))?);
        }
        let mut queues = vec![Arc::clone(&queue)];
        let forwards = if forwards { Some(WorkQueue::new(MOST_FORWARDS)) } else { None };
        if let Some(forwards) = &forwards {
            queues.push(Arc::clone(forwards));
            for index in 0..FORWARDERS {
                let crew = Crew { shared: Arc::clone(&shared), queue: Arc::clone(forwards), completed: Arc::clone(&completed), failing: Arc::clone(&failing) };
                spawn(format!("rpc-forward-{}", index), move || run_worker(crew))?;
            }
        }

        let mut desk = RpcDesk {
            queue,
            forwards,
            completed: Arc::clone(&completed),
            sub_feed,
            subscriptions: Vec::new(),
            pushes: VecDeque::new(),
            max_batch_calls: config.max_batch_calls.max(1),
        };
        let io_stopping = Arc::clone(&stopping);
        threads.push(spawn(String::from("rpc-io"), move || {
            let _ = sysraw::thread::set_nice(0, SERVING_NICE);
            crate::halt::survive(Box::new(move |reason| failing.give_up(reason)));
            while !io_stopping.load(Ordering::Acquire) {
                let _ = server.poll_desk(&mut desk, 200);
            }
            server.shutdown();
        })?);

        let (hook, hook_stopping) = (updates.clone(), Arc::clone(&stopping));
        store.set_checkpoint_hook(Some(Arc::new(move |event| {
            if !hook_stopping.load(Ordering::Acquire) {
                let _ = hook.send(Update::Checkpoint(event));
            }
        })));
        Ok(RpcService { shared, updates, behind, port, queues, stopping, completed, threads })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn block_running(&self, running: bool) {
        self.shared.block_running.store(running, Ordering::Relaxed);
    }

    pub fn commit_block(&self, block: CommittedBlock) {
        let bytes = block.bytes();
        let behind = &self.behind;
        if behind.blocks.load(Ordering::Acquire) >= MOST_BEHIND || behind.bytes.load(Ordering::Acquire).saturating_add(bytes) > MOST_BYTES_BEHIND {
            return self.send(Update::Skipped(block.number, block.hash));
        }
        behind.blocks.fetch_add(1, Ordering::AcqRel);
        behind.bytes.fetch_add(bytes, Ordering::AcqRel);
        self.send(Update::Block(Box::new(block), bytes));
    }

    fn send(&self, update: Update) {
        if !self.stopping.load(Ordering::Acquire) {
            let _ = self.updates.send(update);
        }
    }

    pub fn rewind(&self, rewind: Rewind) {
        self.send(Update::Rewind(Box::new(rewind)));
    }

    pub fn update_meta(&self, safe: Option<u64>, finalized: Option<u64>, syncing: Option<SyncState>) {
        self.send(Update::Meta { safe, finalized, syncing });
    }

    pub fn shutdown(self) {
        self.stopping.store(true, Ordering::Release);
        let _ = self.updates.send(Update::Shutdown);
        self.completed.bell.ring();
        for queue in self.queues.iter() {
            queue.stop();
        }
        let began = Instant::now();
        for thread in self.threads.iter() {
            while !thread.is_finished() && began.elapsed() < STOP_LIMIT {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
