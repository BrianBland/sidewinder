use std::collections::{BTreeMap, VecDeque};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use annals::Chart;
use evm::{AccountInfo, Address, B256};
use follow::tail::{BlockChanges, Fault, Layer, Tail, TailReader, UndoneChanges, View};
use follow::{Route, Then};
use json::Writer;
use keyed::{HashMap, HashSet};
use node::ExecHeader;
use rootd::{Lookout, Olds};
use rpc::{BlockTag, Call, Chunk, Desk, ProofKey, Reply, Request, Scope, Submitted, SubscriptionKind};
use u256::U256;

use crate::archive::{self, Archive, Shelves};
use crate::berth::{Berth, Berths};
use crate::past::{self, Keeper, Kind, Past};
use crate::history::{self, Beyond, Chronicle, Entry, Found, History, Inserted, Marks, Pages, Receipt, Refusal, LIMIT_EXCEEDED, NOT_FOUND, SERVER_ERROR};
use crate::network::Network;
use crate::pool::{self, Move, PoolSide, Touched};
use crate::tracing::Traces;

const CLIENT_VERSION: &[u8] = b"sidewinder";
const CLIENT: engine::ClientVersion<'static> = engine::ClientVersion { code: b"SW", name: b"sidewinder", version: b"0", commit: [0u8; 4] };
const SUGGESTED_TIP: u64 = 1_000_000;
const MOST_LOG_BLOCKS: u64 = 10_000;
const MOST_LOGS: usize = 10_000;
pub const MOST_CALL_GAS: u64 = 50_000_000;
const MOST_QUEUED: usize = 1024;
const MOST_FORWARDS: usize = 64;
const MOST_BEHIND: usize = 2048;
const MOST_BYTES_BEHIND: usize = 256 << 20;
const MOST_MEMORY: usize = 256 << 20;
const MOST_CALL_BYTES: usize = 128 << 20;
const ENGINE_CONNECTIONS: usize = 32;
const ENGINE_READERS: usize = 2;
const ENGINE_MEMORY: usize = 512 << 20;
const ENGINE_BODY: usize = 128 << 20;
const MOST_LOST_WORKERS: usize = 8;
const STOP_LIMIT: Duration = Duration::from_secs(2);
const HISTORY_STOP_LIMIT: Duration = Duration::from_secs(20);
const LOST_ANSWER: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}";
const FORWARDERS: usize = 2;
const CONNECT_LIMIT: Duration = Duration::from_secs(5);
const FORWARD_LIMIT: Duration = Duration::from_secs(12);
const FORWARD_LIMITS: http::Limits = http::Limits { max_head_bytes: 16 * 1024, max_headers: 64, max_body_bytes: 64 * 1024 };
const WORKER_CODE_CACHE_BYTES: usize = 64 << 20;
const HASHES_KEPT: usize = 1100;
const HASHES_SEEN: u64 = 257;
const FRESH_VIEWS: usize = 8;
const PROOF_PATIENCE: Duration = Duration::from_secs(2);
const PROOF_RESTS: u32 = 200;
const PROOF_PAUSE: Duration = Duration::from_micros(300);
const UPDATER_NICE: i32 = 5;
const SERVING_NICE: i32 = 10;
pub const LONGEST_WAIT: Duration = Duration::from_millis(5);
pub const TURN: Duration = Duration::from_micros(500);
pub const GLANCE: Duration = Duration::from_micros(200);
const FILTER_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_FILTERS: usize = 1024;
const MAX_FEED_EVENTS: usize = 4096;
const MAX_FEED_BYTES: usize = 128 << 20;
const MAX_SUBS_PER_CLIENT: usize = 32;
const MAX_TOTAL_SUBS: usize = 1024;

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
    pub access_list: Vec<u8>,
    pub receipts: Vec<Receipt>,
    pub senders: Option<Vec<Address>>,
    pub changes: BlockChanges,
    pub record: Vec<u8>,
    pub olds: Olds,
    pub safe: Option<u64>,
    pub finalized: Option<u64>,
    pub syncing: Option<SyncState>,
}

fn olds_bytes(olds: &Olds) -> usize {
    olds.list.len() * size_of::<rootd::Old>()
}

impl CommittedBlock {
    fn bytes(&self) -> usize {
        let logs: usize = self.receipts.iter().flat_map(|receipt| receipt.logs.iter()).map(|log| log.data.len() + size_of::<evm::Log>()).sum();
        self.header_rlp.len() + self.body_rlp.len() + self.access_list.len() + self.receipts.len() * size_of::<Receipt>() + logs + self.changes.bytes() + self.record.len() + olds_bytes(&self.olds)
    }
}

pub struct Rewind {
    pub first_lsn: u64,
    pub last_lsn: u64,
    pub number: u64,
    pub hash: B256,
    pub header: ExecHeader,
    pub header_rlp: Vec<u8>,
    pub undone: UndoneChanges,
    pub version: u64,
    pub hashes: HashMap<u64, B256>,
    pub safe: Option<u64>,
    pub finalized: Option<u64>,
}

enum Update {
    Block(Box<CommittedBlock>, usize),
    Skipped(u64, B256),
    Stride(u64, B256, Vec<u8>, Olds, usize),
    Rewind(Box<Rewind>),
    Meta { safe: Option<u64>, finalized: Option<u64>, syncing: Option<SyncState> },
    Checkpoint(coil::CheckpointEvent),
    Answer(EngineAnswer),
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
    pub history_directory: String,
    pub history_disk_bytes: u64,
    pub state_directory: String,
    pub state_disk_bytes: u64,
    pub state_flush_blocks: u64,
    pub proof_directory: String,
    pub proof_disk_bytes: u64,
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

fn kept_for_proofs(config: &RpcConfig) -> u64 {
    if config.state_disk_bytes == 0 { 0 } else { config.proof_disk_bytes }
}

pub fn most_memory(config: &RpcConfig) -> u64 {
    let threads = config.workers.max(1) + if config.sequencer_url.is_empty() { 0 } else { FORWARDERS };
    let per_thread = WORKER_CODE_CACHE_BYTES + MOST_CALL_BYTES + config.max_response_bytes;
    let whole = config.history_bytes as u64 + serving_memory(config) as u64 + MOST_BYTES_BEHIND as u64 + archive::most_memory(config.history_disk_bytes) + past::most_memory(config.state_disk_bytes) + past::most_memory(kept_for_proofs(config));
    whole.saturating_add((threads as u64).saturating_mul(per_thread as u64)).saturating_add(crate::tracing::most_memory(config.workers, config.max_response_bytes))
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

pub fn refuse<T>(code: i32, message: &str) -> Result<T, Refusal> {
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

fn event_weight(event: &ChainEvent) -> usize {
    match event {
        ChainEvent::Added(entry) | ChainEvent::Removed(entry) => entry.bytes_weight(),
    }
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
    oldest_seq: u64,
    held_bytes: usize,
    max_events: usize,
    max_bytes: usize,
    filters: HashMap<Vec<u8>, FilterEntry>,
}

impl FilterStore {
    fn new() -> FilterStore {
        FilterStore::with_limits(MAX_FEED_EVENTS, MAX_FEED_BYTES)
    }

    fn with_limits(max_events: usize, max_bytes: usize) -> FilterStore {
        FilterStore {
            events: VecDeque::new(),
            next_seq: 1,
            oldest_seq: 1,
            held_bytes: 0,
            max_events,
            max_bytes,
            filters: HashMap::default(),
        }
    }

    fn clear_ring(&mut self) {
        self.events.clear();
        self.held_bytes = 0;
        self.oldest_seq = self.next_seq;
    }

    fn sweep(&mut self, now: Instant) {
        self.filters.retain(|_, entry| now.saturating_duration_since(entry.last_poll) < FILTER_TIMEOUT);
        if self.filters.is_empty() {
            self.clear_ring();
        }
    }

    fn push_event(&mut self, event: ChainEvent, now: Instant) {
        self.sweep(now);
        let seq = self.next_seq;
        self.next_seq += 1;
        if self.filters.is_empty() {
            self.oldest_seq = self.next_seq;
            return;
        }
        let weight = event_weight(&event);
        self.held_bytes = self.held_bytes.saturating_add(weight);
        self.events.push_back((seq, event));
        while self.events.len() > self.max_events || self.held_bytes > self.max_bytes {
            match self.events.pop_front() {
                Some((evicted_seq, evicted)) => {
                    self.held_bytes = self.held_bytes.saturating_sub(event_weight(&evicted));
                    self.oldest_seq = evicted_seq + 1;
                }
                None => break,
            }
        }
    }

    fn install(&mut self, kind: FilterKind, now: Instant) -> Result<Vec<u8>, Refusal> {
        self.sweep(now);
        if self.filters.len() >= MAX_FILTERS {
            return refuse(LIMIT_EXCEEDED, "too many filters");
        }
        if self.filters.is_empty() {
            self.oldest_seq = self.next_seq;
        }
        let id = random_hex_id();
        self.filters.insert(id.clone(), FilterEntry { kind, cursor: self.next_seq, last_poll: now });
        Ok(id)
    }

    fn uninstall(&mut self, id: &[u8], now: Instant) -> bool {
        self.sweep(now);
        let removed = self.filters.remove(id).is_some();
        if self.filters.is_empty() {
            self.clear_ring();
        }
        removed
    }

    fn peek_changes(&mut self, id: &[u8], now: Instant) -> Result<(u64, FilterPoll), Refusal> {
        self.sweep(now);
        let Some(entry) = self.filters.get_mut(id) else {
            return refuse(SERVER_ERROR, "filter not found");
        };
        if entry.cursor < self.oldest_seq {
            self.filters.remove(id);
            if self.filters.is_empty() {
                self.clear_ring();
            }
            return refuse(SERVER_ERROR, "filter not found");
        }
        entry.last_poll = now;
        let from = entry.cursor;
        let to = self.next_seq;
        let events: Vec<ChainEvent> = self.events.iter().filter(|(seq, _)| *seq >= from).map(|(_, ev)| ev.clone()).collect();
        match &entry.kind {
            FilterKind::Blocks => Ok((to, FilterPoll::Blocks(events))),
            FilterKind::Logs(filter) => Ok((to, FilterPoll::Logs { filter: filter.clone(), events })),
        }
    }

    fn commit_changes(&mut self, id: &[u8], new_cursor: u64, now: Instant) {
        if let Some(entry) = self.filters.get_mut(id) {
            if new_cursor > entry.cursor {
                entry.cursor = new_cursor;
            }
            entry.last_poll = now;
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

fn render_filter_changes(poll: FilterPoll, most_logs: usize, most_bytes: usize) -> Result<Vec<u8>, Refusal> {
    let mut out = Writer::new();
    out.begin_array();
    match poll {
        FilterPoll::Blocks(events) => {
            for event in events {
                if let ChainEvent::Added(entry) = event {
                    out.hex_bytes(entry.hash().as_slice());
                    if out.as_slice().len() > most_bytes {
                        return refuse(LIMIT_EXCEEDED, "response too large");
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
                entry.write_matching_logs(&filter, &probe, removed, &mut emitted, most_logs, most_bytes, &mut out)?;
            }
        }
    }
    out.end_array();
    Ok(out.into_bytes())
}

struct SubFeedState {
    events: VecDeque<(u64, ChainEvent)>,
    next_seq: u64,
    held_bytes: usize,
    overflowed: bool,
}

struct SubFeed {
    state: Mutex<SubFeedState>,
    active: AtomicUsize,
    max_events: usize,
    max_bytes: usize,
}

impl SubFeed {
    fn new() -> Arc<SubFeed> {
        SubFeed::with_limits(MAX_FEED_EVENTS, MAX_FEED_BYTES)
    }

    fn with_limits(max_events: usize, max_bytes: usize) -> Arc<SubFeed> {
        Arc::new(SubFeed {
            state: Mutex::new(SubFeedState {
                events: VecDeque::new(),
                next_seq: 1,
                held_bytes: 0,
                overflowed: false,
            }),
            active: AtomicUsize::new(0),
            max_events,
            max_bytes,
        })
    }

    fn next_seq(&self) -> u64 {
        hold(&self.state).next_seq
    }

    fn push(&self, event: ChainEvent) -> bool {
        if self.active.load(Ordering::Acquire) == 0 {
            return false;
        }
        let mut state = hold(&self.state);
        let seq = state.next_seq;
        state.next_seq += 1;
        let weight = event_weight(&event);
        if state.events.len() >= self.max_events || state.held_bytes.saturating_add(weight) > self.max_bytes {
            state.events.clear();
            state.held_bytes = 0;
            state.overflowed = true;
            return true;
        }
        state.held_bytes = state.held_bytes.saturating_add(weight);
        state.events.push_back((seq, event));
        true
    }

    fn drain_into(&self, target: &mut VecDeque<(u64, ChainEvent)>, target_bytes: &mut usize) -> bool {
        let mut state = hold(&self.state);
        let mut overflowed = std::mem::replace(&mut state.overflowed, false);
        if overflowed {
            state.events.clear();
            state.held_bytes = 0;
            target.clear();
            *target_bytes = 0;
            return true;
        }
        for (seq, event) in state.events.drain(..) {
            let weight = event_weight(&event);
            if target.len() >= self.max_events || target_bytes.saturating_add(weight) > self.max_bytes {
                overflowed = true;
                break;
            }
            *target_bytes = target_bytes.saturating_add(weight);
            target.push_back((seq, event));
        }
        state.held_bytes = 0;
        if overflowed {
            target.clear();
            *target_bytes = 0;
        }
        overflowed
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

pub struct Hashes {
    pub first: u64,
    pub list: Vec<B256>,
}

#[derive(Clone)]
pub struct Published {
    pub number: u64,
    pub hash: B256,
    pub header: Option<Arc<ExecHeader>>,
    safe: Option<u64>,
    finalized: Option<u64>,
    syncing: Option<SyncState>,
    pub state: View,
    chart: Option<Arc<Chart>>,
    references: Option<Arc<Chart>>,
    version: u64,
    pub hashes: Arc<Hashes>,
}

pub struct Shared {
    pub network: Network,
    pub reader: TailReader,
    pub lookout: Lookout,
    published: RwLock<Arc<Published>>,
    history: RwLock<History>,
    archive: Option<Arc<Archive>>,
    past: Option<Arc<Past>>,
    proofs: Option<Arc<Past>>,
    filters: Mutex<FilterStore>,
    sequencer: Option<Sequencer>,
    pub most_bytes: usize,
    pub block_running: AtomicBool,
    pub berths: Berths,
    pub traces: Traces,
    pool: OnceLock<Arc<PoolSide>>,
}

impl Shared {
    pub fn damaged(&self) -> Fault {
        for past in self.past.iter().chain(self.proofs.iter()) {
            past.ring(false);
        }
        Fault::Failed
    }

    pub fn published(&self) -> Arc<Published> {
        Arc::clone(&read(&self.published))
    }

    pub fn chronicle(&self, view: &Published) -> Chronicle<'_> {
        let marks = Marks { head: view.number, safe: view.safe, finalized: view.finalized };
        Chronicle { history: &self.history, disk: self.archive.as_ref().and_then(|archive| archive.disk()), marks }
    }

    pub fn checkpoint(&self) -> Arc<coil::CheckpointState> {
        Arc::clone(read(&self.published).state.checkpoint())
    }

    pub fn account(&self, view: &Published, address: &Address) -> Result<Option<AccountInfo>, Fault> {
        self.reader.account(&view.state, address, &|| self.checkpoint())
    }

    pub fn slot(&self, view: &Published, address: &Address, slot: &[u8; 32]) -> Result<U256, Fault> {
        self.reader.slot(&view.state, address, slot, &|| self.checkpoint())
    }
}

#[derive(Clone)]
pub struct Moment {
    pub number: u64,
    pub hash: B256,
    chart: Arc<Chart>,
}

pub struct Backing<'a> {
    shared: &'a Shared,
    view: &'a Published,
    moment: Option<Moment>,
    pub header: Option<&'a ExecHeader>,
    renewed: Option<Arc<Published>>,
    scratch: Vec<u8>,
    pub fault: Option<Fault>,
}

impl<'a> Backing<'a> {
    pub fn new(shared: &'a Shared, view: &'a Published, moment: Option<Moment>) -> Backing<'a> {
        Backing { shared, view, moment, header: None, renewed: None, scratch: Vec::new(), fault: None }
    }

    fn keep<T>(&mut self, found: Result<T, Fault>, otherwise: T) -> T {
        found.unwrap_or_else(|fault| {
            self.fault = self.fault.or(Some(fault));
            otherwise
        })
    }

    fn renew(&mut self) -> bool {
        let next = self.shared.published();
        let current = self.renewed.as_deref().unwrap_or(self.view);
        let (Some(moment), Some(chart)) = (self.moment.as_mut(), next.chart.as_ref()) else { return false };
        if next.state.head() <= current.state.head() || !next.state.is_whole() || !chart.has(moment.number) || chart.hash_of(moment.number) != Ok(Some(moment.hash)) {
            return false;
        }
        moment.chart = Arc::clone(chart);
        self.renewed = Some(next);
        true
    }

    fn read<T>(&mut self, trie: &B256, path: impl Fn() -> B256, old: impl Fn(&[u8]) -> Option<T>, now: impl Fn(&Shared, &Published) -> Result<T, Fault>) -> Result<T, Fault> {
        loop {
            if let Some(moment) = &self.moment {
                if let Some(value) = moment.chart.find(trie, &path(), moment.number, &mut self.scratch).map_err(|_| self.shared.damaged())? {
                    return old(&value).ok_or(Fault::Failed);
                }
            }
            match now(self.shared, self.renewed.as_deref().unwrap_or(self.view)) {
                Err(Fault::Stale) if self.renew() => {}
                found => return found,
            }
        }
    }

    pub fn account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Fault> {
        if self.moment.is_none() {
            return self.shared.account(self.view, address);
        }
        self.read(&annals::ACCOUNTS, || keccak::keccak256_20(address), past::account_in, |shared, view| shared.account(view, address))
    }

    pub fn slot(&mut self, address: &Address, slot: &[u8; 32]) -> Result<U256, Fault> {
        if self.moment.is_none() {
            return self.shared.slot(self.view, address, slot);
        }
        self.read(&keccak::keccak256_20(address), || keccak::keccak256_32(slot), past::word_in, |shared, view| shared.slot(view, address, slot))
    }

    fn earlier_hash(&self, moment: &Moment, number: u64) -> Result<B256, Fault> {
        if self.header.is_some_and(|header| header.number == number + 1) {
            return Ok(self.header.map_or([0; 32], |header| header.parent_hash));
        }
        if let Some(hash) = moment.chart.hash_of(number).map_err(|_| self.shared.damaged())? {
            return Ok(hash);
        }
        match self.shared.chronicle(self.view).hash_of(number) {
            Ok(Some(hash)) => Ok(hash),
            Ok(None) => Err(Fault::Unknown),
            Err(_) => Err(Fault::Failed),
        }
    }
}

impl<'a> node::Backing for Backing<'a> {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        let found = Backing::account(self, address);
        self.keep(found, None)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        let found = self.slot(address, &slot.to_be_bytes());
        self.keep(found, U256::ZERO)
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        let found = self.shared.reader.code(&self.view.state, code_hash);
        self.keep(found, Vec::new())
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        let hashes = &self.view.hashes;
        let seen = number.checked_sub(hashes.first).and_then(|at| hashes.list.get(at as usize)).copied();
        match (seen, &self.moment) {
            (None, Some(moment)) => {
                let found = self.earlier_hash(moment, number);
                self.keep(found, [0; 32])
            }
            (seen, _) => seen.unwrap_or([0u8; 32]),
        }
    }
}

fn refused(code: i32) -> Answer {
    Answer::Plain(Reply::Error { code, message: engine::message_for(code) })
}

pub fn rejection(error: executor::TxError) -> &'static [u8] {
    match error {
        executor::TxError::InsufficientFunds => b"insufficient funds for gas * price + value",
        executor::TxError::IntrinsicGasAboveLimit => b"intrinsic gas too low",
        executor::TxError::InitcodeTooLarge => b"max initcode size exceeded",
        executor::TxError::NonceOverflow => b"nonce has max value",
        _ => b"call rejected",
    }
}

pub enum Answer {
    Plain(Reply<'static>),
    Data(Vec<u8>),
    Text(Vec<u8>),
    Reverted(Vec<u8>),
    Json(Vec<u8>),
    Shared(Arc<Vec<u8>>),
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
            Answer::Shared(bytes) => Reply::Json(bytes.as_slice()),
            Answer::Refused(refusal) => Reply::Error { code: refusal.code, message: refusal.message.as_bytes() },
        }
    }
}

pub enum Trouble {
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

pub struct Scene {
    pub blob_price: U256,
    pub slot_number: u64,
}

pub struct Worker {
    pub shared: Arc<Shared>,
    codes: node::CodeCache,
    turn_ends: Option<Instant>,
    pub berth: Berth,
    route: Option<(B256, Address, Route)>,
    pub heir: Option<Heir>,
}

impl Worker {
    pub fn new(shared: Arc<Shared>) -> Worker {
        Worker { shared, codes: node::CodeCache::new(WORKER_CODE_CACHE_BYTES), turn_ends: None, berth: Berth::new(), route: None, heir: None }
    }

    fn rest(&self, left: &Cell<u32>) {
        while left.get() > 0 && self.shared.block_running.load(Ordering::Relaxed) {
            left.set(left.get() - 1);
            std::thread::sleep(GLANCE);
        }
    }

    pub fn give_way(&mut self) {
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

    pub fn moment(&self, view: &Published, tag: BlockTag) -> Result<Option<Moment>, Trouble> {
        let now = match tag {
            BlockTag::Latest | BlockTag::Pending => true,
            BlockTag::Number(number) => number == view.number,
            BlockTag::Hash(hash) => hash == view.hash,
            _ => false,
        };
        let number = if now { Some(view.number) } else { self.shared.chronicle(view).number(tag)? };
        let Some(number) = number.filter(|number| *number <= view.number) else { return Ok(refuse(NOT_FOUND, "block not found")?) };
        if !view.state.is_whole() {
            return Ok(refuse(SERVER_ERROR, "state is catching up, try again")?);
        }
        if number == view.number {
            return Ok(None);
        }
        let Some(chart) = view.chart.as_ref() else { return Ok(refuse(SERVER_ERROR, "state is only kept for the head block")?) };
        if !chart.has(number) {
            return Ok(history::pruned()?);
        }
        match chart.hash_of(number) {
            Ok(Some(hash)) => match tag {
                BlockTag::Hash(asked) if asked != hash => Ok(refuse(NOT_FOUND, "block not found")?),
                _ => Ok(Some(Moment { number, hash, chart: Arc::clone(chart) })),
            },
            _ => Err(Trouble::Fault(self.shared.damaged())),
        }
    }

    pub fn header_at(&self, view: &Published, moment: Option<&Moment>) -> Result<Arc<ExecHeader>, Trouble> {
        let Some(moment) = moment else {
            return match view.header.as_ref() {
                Some(header) => Ok(Arc::clone(header)),
                None => Ok(refuse(SERVER_ERROR, "the head block is not loaded yet")?),
            };
        };
        match self.shared.chronicle(view).header_of(moment.number)? {
            Some((hash, header)) if hash == moment.hash => Ok(Arc::new(header)),
            Some(_) => Err(Trouble::Fault(Fault::Stale)),
            None => Ok(history::pruned()?),
        }
    }

    pub fn scene_at(&self, view: &Published, moment: Option<&Moment>) -> Result<Scene, Trouble> {
        if !self.shared.network.is_ethereum() {
            return Ok(Scene { blob_price: U256::ONE, slot_number: 0 });
        }
        let number = moment.map_or(view.number, |moment| moment.number);
        let Some(scene) = self.shared.chronicle(view).with_header(number, |header| Scene {
            blob_price: self.shared.network.blob_fees(header).map_or(U256::ONE, |fees| fees.price),
            slot_number: header.slot_number.unwrap_or(0),
        })?
        else {
            return Ok(history::pruned()?);
        };
        Ok(scene)
    }

    fn simulate(&mut self, view: &Published, call: &rpc::CallRequest, tag: BlockTag, estimate: bool) -> Result<Answer, Trouble> {
        let moment = self.moment(view, tag)?;
        let head = self.header_at(view, moment.as_ref())?;
        let scene = self.scene_at(view, moment.as_ref())?;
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
            blob_basefee: scene.blob_price,
            slot_number: scene.slot_number,
        };
        let natives = match self.shared.network {
            Network::Base(chain) => native::BaseNatives::for_chain(chain, head.timestamp),
            Network::Ethereum(_) => native::BaseNatives::new(chainspec::Fork::Bedrock, None),
        };
        let cache = std::mem::replace(&mut self.codes, node::CodeCache::new(0));
        let overlay = node::Overlay::with_cache(Backing { header: Some(&head), ..Backing::new(&self.shared, view, moment) }, cache);
        let simulator = match self.shared.network {
            Network::Base(chain) => executor::Simulator::new(chain, overlay, &natives, block),
            Network::Ethereum(config) => match ethereum::Rules::at(config, head.timestamp) {
                Ok(rules) => Ok(executor::Simulator::over(executor::BlockContext::ethereum(config.chain_id, rules.spec, block), overlay, &natives)),
                Err(_) => Err(executor::TxError::UnsupportedFork),
            },
        };
        let mut simulator = match simulator {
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
        let moment = self.moment(view, tag)?;
        Ok(Backing::new(&self.shared, view, moment).account(address)?)
    }

    fn prove(&mut self, view: &Published, address: &Address, keys: &[ProofKey], tag: BlockTag) -> Result<Answer, Trouble> {
        let moment = self.moment(view, tag)?;
        let references = match (&moment, &view.references) {
            (None, _) => None,
            (Some(_), None) => return Ok(refuse(SERVER_ERROR, "proofs exist for the head block only")?),
            (Some(moment), Some(references)) if references.has(moment.number) => match references.hash_of(moment.number) {
                Ok(Some(hash)) if hash == moment.hash => Some(references),
                Ok(_) => return Err(Trouble::Fault(Fault::Stale)),
                Err(_) => return Err(Trouble::Fault(self.shared.damaged())),
            },
            _ => return Ok(history::pruned()?),
        };
        let head = self.header_at(view, moment.as_ref())?;
        let slots: Vec<[u8; 32]> = keys.iter().map(|key| key.slot).collect();
        self.shared.berths.look();
        self.berth.shift(&self.shared.berths);
        let shared = &self.shared;
        let rests = Cell::new(PROOF_RESTS);
        let known = self.route.take();
        let (latest, rest) = (|| shared.checkpoint(), || self.rest(&rests));
        let proof = match (&moment, references) {
            (Some(moment), Some(references)) => {
                let then = Then { number: moment.number, state: &moment.chart, references, version: view.version };
                let mut route = known.filter(|(hash, about, _)| *hash == moment.hash && about == address).map_or_else(Route::new, |(_, _, route)| route);
                let proof = shared.reader.prove_older(&view.state, &shared.lookout, &then, &mut route, &head.state_root, address, slots.as_slice(), &latest, &rest);
                if proof.is_err() {
                    self.route = Some((moment.hash, *address, route));
                }
                proof?
            }
            _ => shared.reader.prove(&view.state, &shared.lookout, &head.state_root, address, slots.as_slice(), &latest, &rest)?,
        };
        let (balance, nonce, code_hash, storage_hash) = proof.account.map_or(([0; 32], 0, [0; 32], [0; 32]), |account| (account.balance.to_be_bytes(), account.nonce, account.code_hash, account.storage_root));
        let facts = rpc::ProofFacts { address: *address, nodes: proof.nodes.as_slice(), balance, nonce, code_hash, storage_hash };
        let slots: Vec<rpc::SlotFacts> = keys.iter().zip(proof.slots.iter()).map(|(key, slot)| rpc::SlotFacts { key: *key, value: slot.value.to_be_bytes(), nodes: slot.nodes.as_slice() }).collect();
        let mut out = Writer::new();
        rpc::write_proof(&mut out, &facts, slots.as_slice());
        Ok(Answer::Json(out.into_bytes()))
    }

    fn forward(&self, raw: &[u8], deadline: Instant) -> Result<Answer, Trouble> {
        if let Some(pool) = self.shared.pool.get() {
            let hash = pool.submit(&self.shared, raw.to_vec()).map_err(|refusal| Refusal { code: SERVER_ERROR, message: String::from(refusal.text()) })?;
            return Ok(Answer::Plain(Reply::TransactionHash(hash)));
        }
        let Some(sequencer) = self.shared.sequencer.as_ref() else { return Ok(refuse(SERVER_ERROR, "no sequencer is configured")?) };
        match types::decode(raw) {
            Ok(tx) if !tx.is_deposit() => Ok(Answer::Plain(Reply::TransactionHash(sequencer.forward(raw, deadline)?))),
            _ => Ok(refuse(SERVER_ERROR, "invalid transaction")?),
        }
    }

    fn answer(&mut self, request: &Request, deadline: Instant) -> Answer {
        let answer = self.persevere(request, deadline);
        self.route = None;
        answer
    }

    fn persevere(&mut self, request: &Request, deadline: Instant) -> Answer {
        let began = Instant::now();
        let mut stale = 0;
        while stale < FRESH_VIEWS {
            let view = self.shared.published();
            match self.attempt(&view, request, deadline) {
                Ok(answer) => return answer,
                Err(Trouble::Refusal(refusal)) => return Answer::Refused(refusal),
                Err(Trouble::Fault(Fault::Stale)) => stale += 1,
                Err(Trouble::Fault(Fault::Moved)) if began.elapsed() < PROOF_PATIENCE => std::thread::sleep(PROOF_PAUSE),
                Err(Trouble::Fault(Fault::Moved)) => break,
                Err(Trouble::Fault(Fault::Unknown)) => return Answer::Refused(Refusal { code: history::PRUNED, message: String::from("pruned history unavailable") }),
                Err(Trouble::Fault(Fault::TooMany)) => return Answer::Plain(Reply::Error { code: LIMIT_EXCEEDED, message: b"the proof needs too many leaves of a trie whose nodes are not kept" }),
                Err(Trouble::Fault(Fault::Damaged)) => {
                    self.shared.damaged();
                    return Answer::Plain(Reply::Error { code: SERVER_ERROR, message: b"state read failed" });
                }
                Err(Trouble::Fault(Fault::Failed)) => return Answer::Plain(Reply::Error { code: SERVER_ERROR, message: b"state read failed" }),
            }
        }
        Answer::Plain(Reply::Error { code: SERVER_ERROR, message: b"state is moving, try again" })
    }

    fn waiting(&self, request: &Request) -> Option<Answer> {
        let (Request::TransactionByHash(hash) | Request::RawTransaction(hash)) = request else { return None };
        let tx = self.shared.pool.get()?.door.get(hash)?;
        if matches!(request, Request::RawTransaction(_)) {
            return Some(Answer::Data(tx.raw.clone()));
        }
        let mut out = Writer::new();
        pool::write_waiting(&mut out, &tx);
        Some(Answer::Json(out.into_bytes()))
    }

    fn ask_pool(&self, request: &Request) -> Option<Result<Answer, Refusal>> {
        let pool = self.shared.pool.get()?;
        let most = self.shared.most_bytes;
        let bounded = |text: Option<Vec<u8>>| match text {
            Some(text) => Ok(Answer::Json(text)),
            None => refuse(LIMIT_EXCEEDED, "response too large"),
        };
        Some(match request {
            Request::GetPayload { version, id } => Ok(pool.payload(*version, id).map_or_else(refused, Answer::Shared)),
            Request::GetBlobs { wanted, version } => Ok(match pool.blobs(wanted, *version) {
                Ok(Some(text)) => Answer::Json(text),
                Ok(None) => Answer::Plain(Reply::Null),
                Err(code) => refused(code),
            }),
            Request::TransactionCount { address, tag: BlockTag::Pending } => Ok(Answer::Plain(Reply::Quantity(pool.door.next_nonce(address)?))),
            Request::PoolStatus => Ok(Answer::Json(pool::status(&pool.door))),
            Request::PoolContent => bounded(pool::content(&pool.door, None, most)),
            Request::PoolContentFrom(address) => bounded(pool::content(&pool.door, Some(address), most)),
            Request::PoolInspect => bounded(pool::inspect(&pool.door, most)),
            _ => return None,
        })
    }

    fn recall(&mut self, view: &Published, request: &Request) -> Option<Result<Found, Refusal>> {
        let shared = Arc::clone(&self.shared);
        let chronicle = shared.chronicle(view);
        let gathered = match chronicle.gather(request, MOST_LOG_BLOCKS)? {
            Ok(gathered) => gathered,
            Err(refusal) => return Some(Err(refusal)),
        };
        let mut pages = Pages { disk: chronicle.disk, rest: &mut || self.give_way() };
        Some(history::render(&shared.network, request, gathered, MOST_LOGS, shared.most_bytes, &mut pages))
    }

    fn attempt(&mut self, view: &Published, request: &Request, deadline: Instant) -> Result<Answer, Trouble> {
        if let Some(answer) = self.ask_pool(request) {
            return Ok(answer?);
        }
        if let Some(found) = self.recall(view, request) {
            return Ok(match found? {
                Found::Nothing => self.waiting(request).unwrap_or(Answer::Plain(Reply::Null)),
                Found::Count(count) => Answer::Plain(Reply::Quantity(count)),
                Found::Json(json) => Answer::Json(json),
            });
        }
        Ok(match request {
            Request::ClientVersion => Answer::Plain(Reply::ClientVersion(CLIENT_VERSION)),
            Request::ChainId => Answer::Plain(Reply::ChainId(self.shared.network.chain_id())),
            Request::NetVersion => Answer::Json(format!("\"{}\"", self.shared.network.chain_id()).into_bytes()),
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
                let moment = self.moment(view, *tag)?;
                Answer::Data(Backing::new(&self.shared, view, moment).slot(address, slot)?.to_be_bytes().to_vec())
            }
            Request::Proof { address, keys, tag } => self.prove(view, address, keys.as_slice(), *tag)?,
            Request::Call { request, tag } => self.simulate(view, request, *tag, false)?,
            Request::EstimateGas { request, tag } => self.simulate(view, request, *tag, true)?,
            Request::Trace(request) => crate::tracing::answer(self, view, request)?,
            Request::SendRawTransaction(raw) => self.forward(raw.as_slice(), deadline)?,
            Request::NewFilter(filter) => Answer::Text(hold(&self.shared.filters).install(FilterKind::Logs(filter.clone()), Instant::now())?),
            Request::NewBlockFilter => Answer::Text(hold(&self.shared.filters).install(FilterKind::Blocks, Instant::now())?),
            Request::UninstallFilter(id) => Answer::Plain(Reply::Flag(hold(&self.shared.filters).uninstall(id.as_slice(), Instant::now()))),
            Request::GetFilterChanges(id) => {
                let now = Instant::now();
                let (new_cursor, poll) = hold(&self.shared.filters).peek_changes(id.as_slice(), now)?;
                let rendered = render_filter_changes(poll, MOST_LOGS, self.shared.most_bytes)?;
                hold(&self.shared.filters).commit_changes(id.as_slice(), new_cursor, Instant::now());
                Answer::Json(rendered)
            }
            Request::GetFilterLogs(id) => {
                let filter = hold(&self.shared.filters).logs_criteria(id.as_slice(), Instant::now())?;
                let query = Request::GetLogs(filter);
                match self.recall(view, &query).expect("getLogs")? {
                    Found::Json(json) => Answer::Json(json),
                    _ => Answer::Json(b"[]".to_vec()),
                }
            }
            Request::Subscribe(_) | Request::Unsubscribe(_) => refuse(SERVER_ERROR, "notifications not supported")?,
            Request::GetClientVersion(_) => Answer::Plain(Reply::ClientVersions(CLIENT)),
            Request::GetPayload { .. } => refused(engine::UNKNOWN_PAYLOAD),
            Request::GetBlobs { wanted: engine::BlobsWanted { hashes: None, .. }, .. } | Request::PayloadBodiesByHash { hashes: None, .. } => refused(engine::TOO_LARGE_REQUEST),
            Request::PayloadBodiesByRange { count, .. } if *count > engine::MOST_BODIES as u64 => refused(engine::TOO_LARGE_REQUEST),
            Request::GetBlobs { version: 1, .. } => refused(engine::UNSUPPORTED_FORK),
            Request::GetBlobs { .. } => Answer::Plain(Reply::Null),
            Request::PayloadBodiesByHash { hashes: Some(hashes), lists } => {
                let shared = Arc::clone(&self.shared);
                let chronicle = shared.chronicle(view);
                let found = hashes.iter().map(|hash| chronicle.body_of(hash)).collect::<Result<Vec<_>, Refusal>>()?;
                Answer::Json(history::render_bodies(found.as_slice(), *lists, shared.most_bytes, &mut Pages { disk: chronicle.disk, rest: &mut || self.give_way() })?)
            }
            Request::PayloadBodiesByRange { start, count, lists } => {
                let shared = Arc::clone(&self.shared);
                let chronicle = shared.chronicle(view);
                let found = chronicle.bodies(*start, *count)?;
                Answer::Json(history::render_bodies(found.as_slice(), *lists, shared.most_bytes, &mut Pages { disk: chronicle.disk, rest: &mut || self.give_way() })?)
            }
            _ => Answer::Plain(Reply::Error { code: jsonrpc::METHOD_NOT_FOUND, message: jsonrpc::message_for(jsonrpc::METHOD_NOT_FOUND) }),
        })
    }

    fn work(&mut self, item: WorkItem) -> Vec<Chunk> {
        let deadline = item.arrived + FORWARD_LIMIT;
        let most = self.shared.most_bytes;
        if let ([Call::Open { id, silent: false, request: request @ (Request::GetPayload { .. } | Request::GetBlobs { .. } | Request::Trace(_)) }], false) = (item.calls.as_slice(), item.batch) {
            if matches!(request, Request::Trace(_)) {
                self.give_way();
            }
            return match self.answer(request, deadline) {
                Answer::Json(text) => around(id, Chunk::Owned(text)),
                Answer::Shared(text) => around(id, Chunk::Shared(text)),
                answer => vec![Chunk::Owned(rpc::render_reply(id.as_slice(), false, &answer.reply()))],
            };
        }
        let mut replies: Vec<Vec<u8>> = Vec::with_capacity(item.calls.len());
        let mut total: usize = 0;
        for call in item.calls {
            let reply = match call {
                Call::Settled(bytes) => bytes,
                Call::Open { id, silent, request } => {
                    if !matches!(request, Request::SendRawTransaction(_) | Request::GetPayload { .. } | Request::GetBlobs { .. }) {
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
        vec![Chunk::Owned(out)]
    }
}

fn around(id: &[u8], text: Chunk) -> Vec<Chunk> {
    let mut frame = Writer::new();
    jsonrpc::begin_result(&mut frame, id);
    let front = frame.as_slice().len();
    frame.raw(b"");
    jsonrpc::end_result(&mut frame);
    let mut front_and_back = frame.into_bytes();
    let back = front_and_back.split_off(front);
    vec![Chunk::Owned(front_and_back), text, Chunk::Owned(back)]
}

struct WorkItem {
    client: u64,
    batch: bool,
    calls: Vec<Call>,
    arrived: Instant,
}

#[derive(Clone)]
pub struct Blocks {
    shared: Arc<Shared>,
}

impl Blocks {
    pub fn newest(&self) -> u64 {
        self.shared.published().number
    }

    pub fn is_final(&self, number: u64) -> bool {
        self.shared.published().finalized.is_some_and(|last| number <= last)
    }

    pub fn entry(&self, number: u64, depth: ledger::Depth) -> Option<Arc<Entry>> {
        self.shared.chronicle(&self.shared.published()).entry_at(number, depth)
    }
}

#[derive(Clone)]
pub struct Serving {
    shared: Arc<Shared>,
}

pub struct Sight {
    pub number: u64,
    pub hash: B256,
    pub state_root: Option<B256>,
    pub time: u64,
    pub view: View,
    pub state: Option<Arc<Chart>>,
    pub references: Option<Arc<Chart>>,
    pub version: u64,
}

impl Serving {
    pub fn sight(&self) -> Sight {
        let view = self.shared.published();
        Sight {
            number: view.number,
            hash: view.hash,
            state_root: view.header.as_ref().map(|header| header.state_root),
            time: view.header.as_ref().map_or(0, |header| header.timestamp),
            view: view.state.clone(),
            state: view.chart.clone(),
            references: view.references.clone(),
            version: view.version,
        }
    }

    pub fn blocks(&self) -> Chronicle<'_> {
        self.shared.chronicle(&self.shared.published())
    }

    pub fn reader(&self) -> &TailReader {
        &self.shared.reader
    }

    pub fn lookout(&self) -> &Lookout {
        &self.shared.lookout
    }

    pub fn checkpoint(&self) -> Arc<coil::CheckpointState> {
        self.shared.checkpoint()
    }

    pub fn block_runs(&self) -> bool {
        self.shared.block_running.load(Ordering::Relaxed)
    }
}

pub struct EngineCalls {
    client: u64,
    batch: bool,
    calls: Vec<Call>,
    completed: Arc<CompletedQueue>,
}

pub type Door = Box<dyn Fn(EngineCalls) + Send>;

pub struct Standing {
    pub status: engine::Status,
    pub latest: Option<B256>,
    pub reason: Option<String>,
}

impl Standing {
    fn view(&self) -> engine::PayloadStatus<'_> {
        engine::PayloadStatus { status: self.status, latest_valid_hash: self.latest, validation_error: self.reason.as_ref().map(|reason| reason.as_bytes()) }
    }
}

pub enum Told {
    Payload(Standing),
    Forkchoice(Standing, Option<[u8; 8]>),
    Error(i32),
    Elsewhere,
}

fn is_for_the_chain(call: &Call) -> bool {
    matches!(call, Call::Open { request: Request::NewEthereumPayload(_) | Request::EthereumForkchoice(_), .. })
}

pub struct EngineAnswer {
    client: u64,
    text: Vec<u8>,
    completed: Arc<CompletedQueue>,
}

impl EngineAnswer {
    fn give(self) {
        hold(&self.completed.items).push_back((self.client, vec![Chunk::Owned(self.text)]));
        self.completed.bell.ring();
    }
}

impl EngineCalls {
    pub fn answer(self, mut decide: impl FnMut(Request) -> Told) -> EngineAnswer {
        let mut replies: Vec<Vec<u8>> = Vec::with_capacity(self.calls.len());
        for call in self.calls {
            replies.push(match call {
                Call::Settled(bytes) => bytes,
                Call::Open { id, silent, request } => {
                    let told = decide(request);
                    let reply = match &told {
                        Told::Payload(standing) => Reply::PayloadStatus(standing.view()),
                        Told::Forkchoice(standing, payload_id) => Reply::ForkchoiceUpdated { status: standing.view(), payload_id: *payload_id },
                        Told::Error(code) => Reply::Error { code: *code, message: engine::message_for(*code) },
                        Told::Elsewhere => Reply::Error { code: LIMIT_EXCEEDED, message: b"ask for this in a call of its own" },
                    };
                    rpc::render_reply(id.as_slice(), silent, &reply)
                }
            });
        }
        let mut text = Vec::new();
        rpc::join_replies(self.batch, replies.as_slice(), &mut text);
        EngineAnswer { client: self.client, text, completed: self.completed }
    }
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
    items: Mutex<VecDeque<(u64, Vec<Chunk>)>>,
    bell: front::Bell,
}

enum SubKind {
    NewHeads,
    Logs { filter: rpc::LogFilter, probe: rpc::BloomProbe },
}

struct Subscription {
    serial: u64,
    first_seq: u64,
    id: Vec<u8>,
    client: u64,
    kind: SubKind,
    ready: bool,
}

struct CurrentEvent {
    seq: u64,
    event: ChainEvent,
    header_json: Option<Arc<Vec<u8>>>,
    log_locs: Vec<(u32, u32)>,
    logs_cache: Vec<Option<Arc<Vec<u8>>>>,
    last_sub_serial: u64,
    cur_sub_serial: u64,
    next_log_index: usize,
}

impl CurrentEvent {
    fn new(seq: u64, event: ChainEvent) -> CurrentEvent {
        CurrentEvent {
            seq,
            event,
            header_json: None,
            log_locs: Vec::new(),
            logs_cache: Vec::new(),
            last_sub_serial: 0,
            cur_sub_serial: 0,
            next_log_index: 0,
        }
    }

    fn ensure_logs_ready(&mut self, entry: &Entry) {
        if self.log_locs.is_empty() {
            self.log_locs = entry.log_locations();
            if !self.log_locs.is_empty() {
                self.logs_cache = vec![None; self.log_locs.len()];
            }
        }
    }

    #[cfg(test)]
    fn cache_bytes(&self) -> usize {
        let header = self.header_json.as_ref().map_or(0, |b| b.len());
        let locs = self.log_locs.len() * size_of::<(u32, u32)>();
        let slots = self.logs_cache.len() * size_of::<Option<Arc<Vec<u8>>>>();
        let rendered: usize = self.logs_cache.iter().filter_map(|item| item.as_ref()).map(|b| b.len()).sum();
        header + locs + slots + rendered
    }
}

struct RpcDesk {
    door: Option<Door>,
    queue: Arc<WorkQueue>,
    forwards: Option<Arc<WorkQueue>>,
    completed: Arc<CompletedQueue>,
    sub_feed: Arc<SubFeed>,
    subscriptions: Vec<Subscription>,
    next_serial: u64,
    pending_events: VecDeque<(u64, ChainEvent)>,
    pending_event_bytes: usize,
    current: Option<CurrentEvent>,
    clients_to_drop: VecDeque<u64>,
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

    fn clear_delivery(&mut self) {
        self.current = None;
        self.pending_events.clear();
        self.pending_event_bytes = 0;
    }

    fn pull_sub_events(&mut self) {
        if self.subscriptions.is_empty() {
            let _ = self.sub_feed.drain_into(&mut self.pending_events, &mut self.pending_event_bytes);
            self.clear_delivery();
            return;
        }
        let overflowed = self.sub_feed.drain_into(&mut self.pending_events, &mut self.pending_event_bytes);
        if overflowed {
            self.clear_delivery();
            for sub in self.subscriptions.iter() {
                if !self.clients_to_drop.contains(&sub.client) {
                    self.clients_to_drop.push_back(sub.client);
                }
            }
            self.subscriptions.clear();
            self.sync_sub_count();
        }
    }

    fn next_delivery(&mut self) -> Option<(u64, Vec<Chunk>)> {
        loop {
            if self.subscriptions.is_empty() {
                self.clear_delivery();
                return None;
            }
            if self.current.is_none() {
                let Some((seq, event)) = self.pending_events.pop_front() else {
                    return None;
                };
                self.pending_event_bytes = self.pending_event_bytes.saturating_sub(event_weight(&event));
                self.current = Some(CurrentEvent::new(seq, event));
            }
            let current = self.current.as_mut().unwrap();
            let next_pos = self.subscriptions.iter().position(|sub| sub.serial > current.last_sub_serial);
            let Some(pos) = next_pos else {
                self.current = None;
                continue;
            };
            let sub = &self.subscriptions[pos];
            if sub.serial != current.cur_sub_serial {
                current.cur_sub_serial = sub.serial;
                current.next_log_index = 0;
            }
            if !sub.ready || current.seq < sub.first_seq {
                current.last_sub_serial = sub.serial;
                current.cur_sub_serial = 0;
                current.next_log_index = 0;
                continue;
            }
            match (&current.event, &sub.kind) {
                (ChainEvent::Added(entry), SubKind::NewHeads) => {
                    let rendered = current.header_json.get_or_insert_with(|| {
                        let mut w = Writer::new();
                        entry.render_header(&mut w);
                        Arc::new(w.into_bytes())
                    });
                    let chunks = vec![
                        Chunk::Owned(sub_notification_prefix(sub.id.as_slice())),
                        Chunk::Shared(Arc::clone(rendered)),
                        Chunk::Owned(b"}}".to_vec()),
                    ];
                    let client = sub.client;
                    current.last_sub_serial = sub.serial;
                    current.cur_sub_serial = 0;
                    current.next_log_index = 0;
                    return Some((client, chunks));
                }
                (ChainEvent::Removed(_), SubKind::NewHeads) => {
                    current.last_sub_serial = sub.serial;
                    current.cur_sub_serial = 0;
                    current.next_log_index = 0;
                }
                (ChainEvent::Added(entry) | ChainEvent::Removed(entry), SubKind::Logs { filter, probe }) => {
                    let entry = Arc::clone(entry);
                    let removed = matches!(current.event, ChainEvent::Removed(_));
                    if current.next_log_index == 0 && !entry.bloom_may_match(probe) {
                        current.last_sub_serial = sub.serial;
                        current.cur_sub_serial = 0;
                        current.next_log_index = 0;
                        continue;
                    }
                    current.ensure_logs_ready(entry.as_ref());
                    let mut found: Option<usize> = None;
                    let mut idx = current.next_log_index;
                    while idx < current.log_locs.len() {
                        let (tx_idx, log_in_tx) = current.log_locs[idx];
                        if entry.log_matches_at(tx_idx as usize, log_in_tx as usize, filter) {
                            found = Some(idx);
                            break;
                        }
                        idx += 1;
                    }
                    match found {
                        Some(log_idx) => {
                            let (tx_idx, log_in_tx) = current.log_locs[log_idx];
                            let cached = current.logs_cache[log_idx].get_or_insert_with(|| {
                                Arc::new(entry.render_log_at(tx_idx as usize, log_in_tx as usize, log_idx as u64, removed))
                            });
                            let chunks = vec![
                                Chunk::Owned(sub_notification_prefix(sub.id.as_slice())),
                                Chunk::Shared(Arc::clone(cached)),
                                Chunk::Owned(b"}}".to_vec()),
                            ];
                            let client = sub.client;
                            if log_idx + 1 >= current.log_locs.len() {
                                current.last_sub_serial = sub.serial;
                                current.cur_sub_serial = 0;
                                current.next_log_index = 0;
                            } else {
                                current.next_log_index = log_idx + 1;
                            }
                            return Some((client, chunks));
                        }
                        None => {
                            current.last_sub_serial = sub.serial;
                            current.cur_sub_serial = 0;
                            current.next_log_index = 0;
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
        let serial = self.next_serial;
        self.next_serial += 1;
        let first_seq = if ready { self.sub_feed.next_seq() } else { u64::MAX };
        self.subscriptions.push(Subscription { serial, first_seq, id: id.clone(), client, kind: sub_kind, ready });
        self.sync_sub_count();
        Ok(id)
    }

    fn unsubscribe(&mut self, client: u64, id: &[u8]) -> bool {
        let before = self.subscriptions.len();
        self.subscriptions.retain(|sub| !(sub.client == client && sub.id.as_slice() == id));
        let removed = self.subscriptions.len() < before;
        if removed {
            self.sync_sub_count();
            if self.subscriptions.is_empty() {
                self.clear_delivery();
            }
        }
        removed
    }

    fn remove_client_subs(&mut self, client: u64) {
        let before = self.subscriptions.len();
        self.subscriptions.retain(|sub| sub.client != client);
        if self.subscriptions.len() != before {
            self.sync_sub_count();
            if self.subscriptions.is_empty() {
                self.clear_delivery();
            }
        }
        self.clients_to_drop.retain(|c| *c != client);
    }

    fn activate_client(&mut self, client: u64) {
        let seq = self.sub_feed.next_seq();
        for sub in self.subscriptions.iter_mut() {
            if sub.client == client && !sub.ready {
                sub.first_seq = seq;
                sub.ready = true;
            }
        }
    }

    #[cfg(test)]
    fn desk_held_bytes(&self) -> usize {
        self.current.as_ref().map_or(0, |cur| cur.cache_bytes())
            + self.pending_events.len() * size_of::<(u64, ChainEvent)>()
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
            self.pull_sub_events();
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
        if let Some(door) = self.door.as_ref().filter(|_| decoded.calls.iter().any(is_for_the_chain)) {
            door(EngineCalls { client, batch: decoded.batch, calls: decoded.calls, completed: Arc::clone(&self.completed) });
            return Submitted::Later;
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
        Some((client, body))
    }

    fn push(&mut self) -> Option<(u64, Vec<Chunk>)> {
        self.next_delivery()
    }

    fn drop_slow_client(&mut self) -> Option<u64> {
        self.clients_to_drop.pop_front()
    }

    fn has_subscriptions(&self, client: u64) -> bool {
        self.subscriptions.iter().any(|sub| sub.client == client)
    }

    fn work(&mut self) -> bool {
        self.completed.bell.quiet();
        self.pull_sub_events();
        !hold(&self.completed.items).is_empty()
            || !self.clients_to_drop.is_empty()
            || (!self.subscriptions.is_empty() && (self.current.is_some() || !self.pending_events.is_empty()))
    }

    fn bell(&self) -> Option<i32> {
        Some(self.completed.bell.fd())
    }

    fn closed(&mut self, client: u64) {
        self.remove_client_subs(client);
    }

    fn slow_reader_dropped(&mut self, client: u64) {
        crate::metrics::rpc_ws_slow_drop();
        self.remove_client_subs(client);
    }
}

#[derive(Clone)]
pub struct Heir {
    crew: Crew,
    client: u64,
}

impl Heir {
    pub fn follow(&self) {
        let heir = self.clone();
        SERVED.with(|served| served.set(heir.client));
        crate::halt::survive(Box::new(move |reason| replace_worker(heir.crew, reason)));
    }
}

#[derive(Clone)]
struct Crew {
    nice: i32,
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
    hold(&crew.completed.items).push_back((client, vec![Chunk::Owned(LOST_ANSWER.to_vec())]));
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
    let _ = sysraw::thread::set_nice(0, crew.nice);
    let successor = crew.clone();
    crate::halt::survive(Box::new(move |reason| replace_worker(successor, reason)));
    let mut worker = Worker::new(Arc::clone(&crew.shared));
    while let Some(item) = crew.queue.next() {
        let client = item.client;
        SERVED.with(|served| served.set(client));
        worker.heir = Some(Heir { crew: crew.clone(), client });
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
    skipped: bool,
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
        next.chart = self.shared.past.as_ref().map(|past| past.chart());
        next.references = self.shared.proofs.as_ref().map(|proofs| proofs.chart());
        edit(&mut next);
        let next = Arc::new(next);
        let old = std::mem::replace(&mut *write(&self.shared.published), next);
        drop(old);
    }

    fn publish_event(&self, event: ChainEvent) {
        hold(&self.shared.filters).push_event(event.clone(), Instant::now());
        if self.sub_feed.push(event) {
            self.completed.bell.ring();
        }
    }

    fn block(&mut self, block: CommittedBlock) {
        let views = node::transactions_of(block.body_rlp.as_slice()).unwrap_or_default();
        let mut tx_hashes = vec![[0u8; 32]; views.len()];
        keccak::keccak256_many(views.as_slice(), tx_hashes.as_mut_slice());
        let transactions = types::Bundle::gather(views);
        let beyond = Beyond { withdrawals: history::withdrawals_of(block.body_rlp.as_slice()), access_list: block.access_list };
        let step = self.shared.pool.get().map(|_| (block.header_rlp.clone(), if std::mem::replace(&mut self.skipped, false) { Touched::All } else { Touched::These(block.changes.touched()) }, tx_hashes.clone()));
        self.tail.push(block.lsn, Layer::of_block(block.lsn, block.changes));
        if let Some(past) = &self.shared.past {
            past.add(follow::state_step(&block.record), block.number, &block.hash);
        }
        if let Some(proofs) = &self.shared.proofs {
            proofs.add(follow::reference_step(&block.record, &block.olds.list), block.number, &block.hash);
        }
        self.hashes.insert(block.number, block.hash);
        while self.hashes.len() > HASHES_KEPT {
            self.hashes.pop_first();
        }
        let hashes = seen_hashes(&self.hashes, block.number);
        let Inserted { removed, added, ticket } = write(&self.shared.history).insert(block.number, block.hash, block.header_rlp, transactions, tx_hashes, block.receipts, block.senders, beyond);
        if let Some(archive) = &self.shared.archive {
            match &added {
                Some(entry) => archive.keep(ticket, Arc::clone(entry)),
                None => archive.miss(ticket, block.number),
            }
        }
        self.change(|next| {
            (next.number, next.hash, next.header) = (block.number, block.hash, Some(Arc::new(block.header)));
            (next.safe, next.finalized, next.syncing) = (block.safe, block.finalized, block.syncing);
            next.version = block.olds.version;
            next.hashes = hashes;
        });
        if let (Some((header, touched, included)), Some(pool)) = (step, self.shared.pool.get()) {
            pool.stand(&self.shared, self.shared.published(), header.clone());
            pool.moved(Move { header, height: block.number, finalized: block.finalized, included, touched, returned: removed.iter().map(|entry| entry.raw_transactions().clone()).collect() });
        }
        for old in removed {
            self.publish_event(ChainEvent::Removed(old));
        }
        if let Some(entry) = added {
            self.publish_event(ChainEvent::Added(entry));
        }
    }

    fn rewind(&mut self, rewind: Rewind) {
        let keys: HashSet<B256> = if self.shared.pool.get().is_some() { rewind.undone.touched().into_iter().collect() } else { HashSet::default() };
        self.tail.push(rewind.first_lsn, Layer::of_rewind(rewind.last_lsn, rewind.undone));
        for past in self.shared.past.iter().chain(self.shared.proofs.iter()) {
            past.rewind(rewind.number, &rewind.hash);
        }
        self.hashes = rewind.hashes.into_iter().filter(|(number, _)| *number <= rewind.number).collect();
        self.hashes.insert(rewind.number, rewind.hash);
        let hashes = seen_hashes(&self.hashes, rewind.number);
        self.change(|next| {
            (next.number, next.hash, next.header) = (rewind.number, rewind.hash, Some(Arc::new(rewind.header)));
            (next.safe, next.finalized) = (rewind.safe, rewind.finalized);
            next.version = rewind.version;
            next.hashes = hashes;
        });
        let removed = write(&self.shared.history).truncate_from(rewind.number + 1);
        if let Some(pool) = self.shared.pool.get() {
            let touched = if self.skipped { Touched::All } else { Touched::Keys(keys) };
            pool.stand(&self.shared, self.shared.published(), rewind.header_rlp.clone());
            pool.moved(Move { header: rewind.header_rlp, height: rewind.number, finalized: rewind.finalized, included: Vec::new(), touched, returned: removed.iter().map(|entry| entry.raw_transactions().clone()).collect() });
        }
        for old in removed {
            self.publish_event(ChainEvent::Removed(old));
        }
    }

    fn run(mut self, updates: Receiver<Update>, stopping: Arc<AtomicBool>) {
        let _ = sysraw::thread::set_nice(0, UPDATER_NICE);
        while let Ok(update) = updates.recv() {
            if stopping.load(Ordering::Acquire) && self.shared.archive.is_none() && self.shared.past.is_none() {
                return;
            }
            match update {
                Update::Block(block, bytes) => {
                    self.block(*block);
                    self.behind.blocks.fetch_sub(1, Ordering::AcqRel);
                    self.behind.bytes.fetch_sub(bytes, Ordering::AcqRel);
                }
                Update::Skipped(number, hash) => {
                    self.skipped = true;
                    self.hashes.insert(number, hash);
                    for past in self.shared.past.iter().chain(self.shared.proofs.iter()) {
                        past.restart(number, &hash);
                    }
                    if let Some(archive) = &self.shared.archive {
                        archive.miss(write(&self.shared.history).skip(), number);
                    }
                }
                Update::Stride(number, hash, record, olds, bytes) => {
                    if let Some(past) = &self.shared.past {
                        past.add(follow::state_step(&record), number, &hash);
                    }
                    if let Some(proofs) = &self.shared.proofs {
                        proofs.add(follow::reference_step(&record, &olds.list), number, &hash);
                    }
                    self.behind.bytes.fetch_sub(bytes, Ordering::AcqRel);
                }
                Update::Rewind(rewind) => self.rewind(*rewind),
                Update::Meta { safe, finalized, syncing } => self.change(|next| (next.safe, next.finalized, next.syncing) = (safe, finalized, syncing)),
                Update::Answer(answer) => answer.give(),
                Update::Checkpoint(coil::CheckpointEvent::Starting(state)) => {
                    if self.shared.reader.advance_code(state.code_len) {
                        self.tail.rebase(state);
                        self.change(|_| {});
                    }
                }
                Update::Checkpoint(coil::CheckpointEvent::Finished { lsn }) => {
                    self.tail.settle(lsn);
                    self.shared.lookout.refresh();
                    self.change(|_| {});
                }
                Update::Shutdown => break,
            }
        }
        if let Some(archive) = &self.shared.archive {
            archive.close();
        }
        for past in self.shared.past.iter().chain(self.shared.proofs.iter()) {
            past.close();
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
    scribes: Vec<JoinHandle<()>>,
}

fn spawn(name: String, body: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>, String> {
    std::thread::Builder::new().name(name).spawn(body).map_err(|error| format!("rpc thread {}", error))
}

fn keep(kind: &'static Kind, thread: &str, past: Arc<Past>, keeper: Keeper) -> Result<JoinHandle<()>, String> {
    spawn(String::from(thread), move || {
        let failed = Arc::clone(&past);
        crate::halt::survive(Box::new(move |reason| {
            crate::halt::say(&format!("E\t{}\t{}: older {} given up until the next start", kind.name, reason, kind.what));
            failed.abandon();
        }));
        past.run(keeper);
    })
}

impl RpcService {
    pub fn start(store: &mut coil::Store, lookout: Lookout, network: Network, initial: InitialBlock, config: RpcConfig, shelves: Option<(Arc<Archive>, Shelves)>) -> Result<RpcService, String> {
        let sequencer = if config.sequencer_url.is_empty() { None } else { Some(Sequencer::parse(config.sequencer_url.as_str())?) };
        store.checkpoint().map_err(|error| format!("rpc checkpoint {:?}", error))?;
        let (snapshot, checkpoint) = store.snapshot().map_err(|error| format!("rpc snapshot {:?}", error))?;
        let tail = Tail::new(checkpoint);
        let mut history = History::new(config.history_blocks.max(1), config.history_bytes);
        let mut head = initial.header;
        let past = if config.state_directory.is_empty() || config.state_disk_bytes == 0 {
            None
        } else {
            let (head, lull) = (store.head(), store.lull());
            match Past::open(&past::STATE, &config.state_directory, network.chain_id(), config.state_disk_bytes, config.state_flush_blocks, head, lull, past::from_log(store)) {
                Ok(opened) => Some(opened),
                Err(reason) => {
                    crate::halt::say(&format!("E\tstate_history\t{} cannot be used, state is kept for the head block only: {}", config.state_directory, reason));
                    None
                }
            }
        };
        let (past, keeper) = past.map_or((None, None), |(past, keeper)| (Some(past), Some(keeper)));
        let proofs = if past.is_none() || config.proof_directory.is_empty() || config.proof_disk_bytes == 0 {
            None
        } else {
            match Past::open(&past::PROOFS, &config.proof_directory, network.chain_id(), config.proof_disk_bytes, config.state_flush_blocks, store.head(), store.lull(), || None) {
                Ok(opened) => Some(opened),
                Err(reason) => {
                    crate::halt::say(&format!("E\tproof_history\t{} cannot be used, proofs exist for the head block only: {}", config.proof_directory, reason));
                    None
                }
            }
        };
        let (proofs, proof_keeper) = proofs.map_or((None, None), |(proofs, keeper)| (Some(proofs), Some(keeper)));
        let mut stored = None;
        if let Some((archive, _)) = &shelves {
            history.above_disk(Arc::clone(&archive.settled), initial.number);
            stored = archive.header_of(initial.number, &initial.hash);
            head = head.or(stored.as_ref().and_then(|header| node::parse_header(header.as_slice())));
        }
        if let Some(header) = initial.header_rlp.filter(|_| stored.is_none()) {
            let Inserted { added, ticket, .. } = history.insert(initial.number, initial.hash, header, types::Bundle::default(), Vec::new(), Vec::new(), None, Beyond::default());
            if let (Some((archive, _)), Some(entry)) = (&shelves, added) {
                archive.keep(ticket, entry);
            }
        }
        let mut hashes: BTreeMap<u64, B256> = initial.hashes.into_iter().collect();
        hashes.insert(initial.number, initial.hash);
        let published = Published {
            number: initial.number,
            hash: initial.hash,
            header: head.map(Arc::new),
            safe: None,
            finalized: None,
            syncing: None,
            state: tail.view(),
            chart: past.as_ref().map(|past| past.chart()),
            references: proofs.as_ref().map(|proofs| proofs.chart()),
            version: lookout.version(),
            hashes: seen_hashes(&hashes, initial.number),
        };
        let forwards = sequencer.is_some();
        let (archive, shelves) = shelves.map_or((None, None), |(archive, shelves)| (Some(archive), Some(shelves)));
        let shared = Arc::new(Shared {
            network,
            reader: TailReader::new(snapshot),
            lookout,
            published: RwLock::new(Arc::new(published)),
            history: RwLock::new(history),
            archive: archive.clone(),
            past: past.clone(),
            proofs: proofs.clone(),
            filters: Mutex::new(FilterStore::new()),
            sequencer,
            most_bytes: config.max_response_bytes,
            block_running: AtomicBool::new(false),
            berths: Berths::beside_this_thread(),
            traces: Traces::new(config.workers),
            pool: OnceLock::new(),
        });

        let mut server = rpcserver::Server::new(config.max_connections);
        server.set_memory_limit(serving_memory(&config));
        let mut policy = rpc::Policy::public(http::Limits { max_body_bytes: config.max_body_bytes, ..rpc::PUBLIC_LIMITS });
        policy.max_response_bytes = config.max_response_bytes;
        policy.cors = config.cors;
        if network.is_ethereum() {
            policy.scope = Scope::Ethereum;
        }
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
            skipped: false,
        };
        let (updater_stopping, updater_failing) = (Arc::clone(&stopping), Arc::clone(&failing));
        threads.push(spawn(String::from("rpc-updater"), move || {
            crate::halt::survive(Box::new(move |reason| updater_failing.give_up(reason)));
            updater.run(inbox, updater_stopping)
        })?);

        let mut scribes = Vec::new();
        if let (Some(archive), Some(shelves)) = (archive, shelves) {
            scribes.push(spawn(String::from("rpc-history"), move || {
                let failed = Arc::clone(&archive);
                crate::halt::survive(Box::new(move |reason| {
                    crate::halt::say(&format!("E\trpc_history\t{}: no more blocks are written until the next start", reason));
                    failed.abandon();
                }));
                archive.run(shelves);
            })?);
        }

        if let (Some(past), Some(keeper)) = (past, keeper) {
            scribes.push(keep(&past::STATE, "state-history", past, keeper)?);
        }
        if let (Some(proofs), Some(keeper)) = (proofs, proof_keeper) {
            scribes.push(keep(&past::PROOFS, "proof-history", proofs, keeper)?);
        }

        let queue = WorkQueue::new(MOST_QUEUED);
        for index in 0..config.workers.max(1) {
            let crew = Crew { shared: Arc::clone(&shared), queue: Arc::clone(&queue), completed: Arc::clone(&completed), failing: Arc::clone(&failing), nice: SERVING_NICE };
            threads.push(spawn(format!("rpc-worker-{}", index), move || run_worker(crew))?);
        }
        let mut queues = vec![Arc::clone(&queue)];
        let forwards = if forwards { Some(WorkQueue::new(MOST_FORWARDS)) } else { None };
        if let Some(forwards) = &forwards {
            queues.push(Arc::clone(forwards));
            for index in 0..FORWARDERS {
                let crew = Crew { shared: Arc::clone(&shared), queue: Arc::clone(forwards), completed: Arc::clone(&completed), failing: Arc::clone(&failing), nice: SERVING_NICE };
                spawn(format!("rpc-forward-{}", index), move || run_worker(crew))?;
            }
        }

        let mut desk = RpcDesk {
            door: None,
            queue,
            forwards,
            completed: Arc::clone(&completed),
            sub_feed,
            subscriptions: Vec::new(),
            next_serial: 1,
            pending_events: VecDeque::new(),
            pending_event_bytes: 0,
            current: None,
            clients_to_drop: VecDeque::new(),
            max_batch_calls: config.max_batch_calls.max(1),
        };
        let (io_shared, io_stopping) = (Arc::clone(&shared), Arc::clone(&stopping));
        threads.push(spawn(String::from("rpc-io"), move || {
            let _ = sysraw::thread::set_nice(0, SERVING_NICE);
            crate::halt::survive(Box::new(move |reason| failing.give_up(reason)));
            let mut berth = Berth::new();
            while !io_stopping.load(Ordering::Acquire) {
                berth.shift(&io_shared.berths);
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
        Ok(RpcService { shared, updates, behind, port, queues, stopping, completed, threads, scribes })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn open_engine(&mut self, ip: [u8; 4], port: u16, secret: [u8; 32], door: Door) -> Result<u16, String> {
        let mut server = rpcserver::Server::new(ENGINE_CONNECTIONS);
        server.set_memory_limit(ENGINE_MEMORY);
        let mut policy = rpc::Policy::engine(Some(secret), http::Limits { max_body_bytes: ENGINE_BODY, ..http::DEFAULT_LIMITS });
        policy.scope = Scope::EthereumEngine;
        let endpoint = server.listen(ip, port, policy).map_err(|errno| format!("--engine-port Io({})", errno.0))?;
        let port = server.port(endpoint).unwrap_or(port);
        let bell = front::Bell::new().map_err(|errno| format!("engine bell Io({})", errno.0))?;
        let completed = Arc::new(CompletedQueue { items: Mutex::new(VecDeque::new()), bell });
        let failing = Arc::new(Failing { stopping: Arc::clone(&self.stopping), lost_workers: AtomicUsize::new(0) });
        let queue = WorkQueue::new(MOST_QUEUED);
        self.queues.push(Arc::clone(&queue));
        for index in 0..ENGINE_READERS {
            let crew = Crew { shared: Arc::clone(&self.shared), queue: Arc::clone(&queue), completed: Arc::clone(&completed), failing: Arc::clone(&failing), nice: 0 };
            self.threads.push(spawn(format!("engine-reads-{}", index), move || run_worker(crew))?);
        }
        let mut desk = RpcDesk {
            door: Some(door),
            queue,
            forwards: None,
            completed,
            sub_feed: SubFeed::new(),
            subscriptions: Vec::new(),
            next_serial: 1,
            pending_events: VecDeque::new(),
            pending_event_bytes: 0,
            current: None,
            clients_to_drop: VecDeque::new(),
            max_batch_calls: rpc::MAX_BATCH_CALLS,
        };
        let stopping = Arc::clone(&self.stopping);
        self.threads.push(spawn(String::from("engine-io"), move || {
            crate::halt::survive(Box::new(move |reason| failing.give_up(reason)));
            while !stopping.load(Ordering::Acquire) {
                let _ = server.poll_desk(&mut desk, 200);
            }
            server.shutdown();
        })?);
        Ok(port)
    }

    pub fn open_pool(&mut self, config: &'static chainspec::EthereumConfig, options: pool::Options, header: Vec<u8>) -> Result<Arc<PoolSide>, String> {
        let side = PoolSide::start(&self.shared, config, options, header)?;
        self.shared.pool.set(Arc::clone(&side)).map_err(|_| String::from("the pool is open already"))?;
        Ok(side)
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

    pub fn blocks(&self) -> Blocks {
        Blocks { shared: Arc::clone(&self.shared) }
    }

    pub fn number_by_hash(&self, hash: &B256) -> Option<u64> {
        self.shared.chronicle(&self.shared.published()).number_by_hash(hash)
    }

    pub fn hash_at(&self, number: u64) -> Option<B256> {
        self.shared.chronicle(&self.shared.published()).hash_of(number).ok()?
    }

    pub fn header_bytes(&self, number: u64, hash: &B256) -> Option<Vec<u8>> {
        self.shared.chronicle(&self.shared.published()).header_bytes(number, hash)
    }

    pub fn keeps_state(&self) -> bool {
        self.shared.past.is_some()
    }

    pub fn serving(&self) -> Serving {
        Serving { shared: Arc::clone(&self.shared) }
    }

    pub fn proof_files(&self) -> Option<Arc<Past>> {
        self.shared.proofs.clone()
    }

    pub fn commit_stride(&self, number: u64, hash: B256, record: &[u8], olds: Olds) {
        let bytes = record.len() + olds_bytes(&olds);
        if self.behind.bytes.fetch_add(bytes, Ordering::AcqRel) + bytes > MOST_BYTES_BEHIND {
            self.behind.bytes.fetch_sub(bytes, Ordering::AcqRel);
            return self.send(Update::Stride(number, hash, Vec::new(), Olds { list: Vec::new(), ..olds }, 0));
        }
        self.send(Update::Stride(number, hash, record.to_vec(), olds, bytes));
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

    pub fn answer_when_shown(&self, answer: EngineAnswer) {
        self.send(Update::Answer(answer));
    }

    pub fn shutdown(self) {
        self.stopping.store(true, Ordering::Release);
        let _ = self.updates.send(Update::Shutdown);
        if let Some(pool) = self.shared.pool.get() {
            pool.close();
        }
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
        for scribe in self.scribes {
            while !scribe.is_finished() && began.elapsed() < HISTORY_STOP_LIMIT {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn test_entry(number: u64, log_count: usize, log_data_len: usize) -> Arc<Entry> {
        let mut logs: Vec<evm::Log> = Vec::with_capacity(log_count);
        for i in 0..log_count {
            let mut topic0 = [0u8; 32];
            topic0[0] = 0x11;
            topic0[24..32].copy_from_slice(&(i as u64).to_be_bytes());
            logs.push(evm::Log {
                address: [0xaa; 20],
                topics: [topic0, [0u8; 32], [0u8; 32], [0u8; 32]],
                topic_count: 1,
                data: vec![0xcd; log_data_len],
            });
        }
        let bloom = executor::bloom_of(logs.as_slice());
        let mut header = Vec::with_capacity(600);
        let mark = rlp::begin_list(&mut header);
        rlp::encode_bytes(&mut header, &[0u8; 32]);
        rlp::encode_bytes(&mut header, &[0u8; 32]);
        rlp::encode_bytes(&mut header, &[0u8; 20]);
        rlp::encode_bytes(&mut header, &[0u8; 32]);
        rlp::encode_bytes(&mut header, if log_count == 0 { coil::EMPTY_STORAGE_ROOT.as_slice() } else { &[1u8; 32] });
        rlp::encode_bytes(&mut header, &[0u8; 32]);
        rlp::encode_bytes(&mut header, &bloom);
        rlp::encode_u64(&mut header, 0);
        rlp::encode_u64(&mut header, number);
        rlp::encode_u64(&mut header, 30_000_000);
        rlp::encode_u64(&mut header, 100_000);
        rlp::encode_u64(&mut header, 1_740_000_000 + number);
        rlp::encode_bytes(&mut header, &[]);
        rlp::encode_bytes(&mut header, &[0u8; 32]);
        rlp::encode_bytes(&mut header, &[0u8; 8]);
        rlp::encode_u64(&mut header, 1);
        rlp::end_list(&mut header, mark);
        let hash = keccak::keccak256(header.as_slice());
        let mut history = History::new(8, 256 << 20);
        let (txs, tx_hashes, receipts) = if log_count == 0 {
            (types::Bundle::default(), Vec::new(), Vec::new())
        } else {
            (
                types::Bundle::gather([[0x02u8, 0xc0].as_slice()]),
                vec![[0x33; 32]],
                vec![Receipt {
                    type_byte: 2,
                    success: true,
                    gas_used: 100_000,
                    cumulative_gas_used: 100_000,
                    logs,
                    deposit_nonce: None,
                    deposit_receipt_version: None,
                }],
            )
        };
        let added = history.insert(number, hash, header, txs, tx_hashes, receipts, None, Beyond::default()).added;
        added.expect("test entry")
    }

    fn test_desk(sub_feed: Arc<SubFeed>) -> RpcDesk {
        let bell = front::Bell::new().expect("bell");
        RpcDesk {
            door: None,
            queue: WorkQueue::new(16),
            forwards: None,
            completed: Arc::new(CompletedQueue { items: Mutex::new(VecDeque::new()), bell }),
            sub_feed,
            subscriptions: Vec::new(),
            next_serial: 1,
            pending_events: VecDeque::new(),
            pending_event_bytes: 0,
            current: None,
            clients_to_drop: VecDeque::new(),
            max_batch_calls: 100,
        }
    }

    fn all_logs_kind() -> SubscriptionKind {
        SubscriptionKind::Logs(rpc::LogFilter {
            block_hash: None,
            from_block: None,
            to_block: None,
            addresses: Vec::new(),
            topics: Vec::new(),
        })
    }

    #[test]
    fn lazy_delivery_32_all_log_subs_over_4000_logs_stays_under_few_mb() {
        let sub_feed = SubFeed::new();
        let mut desk = test_desk(Arc::clone(&sub_feed));
        let mut sub_ids: Vec<Vec<u8>> = Vec::new();
        for _ in 0..32 {
            sub_ids.push(desk.subscribe(1, all_logs_kind(), true).unwrap());
        }
        assert!(desk.subscribe(1, all_logs_kind(), true).is_err());

        let entry = test_entry(1, 4000, 64);
        assert!(sub_feed.push(ChainEvent::Added(entry)));
        assert!(desk.work());

        let mut delivered: usize = 0;
        let mut peak_bytes: usize = 0;
        let mut first_log_ptr: Option<*const Vec<u8>> = None;
        let mut second_sub_shared = false;
        let mut unsubbed_midway = false;
        while let Some((client, chunks)) = desk.push() {
            assert_eq!(client, 1);
            assert_eq!(chunks.len(), 3);
            if delivered == 0 {
                if let Chunk::Shared(arc) = &chunks[1] {
                    first_log_ptr = Some(Arc::as_ptr(arc));
                }
            } else if delivered == 4000 {
                if let Chunk::Shared(arc) = &chunks[1] {
                    second_sub_shared = Some(Arc::as_ptr(arc)) == first_log_ptr;
                }
            }
            delivered += 1;
            let bytes = desk.desk_held_bytes();
            if bytes > peak_bytes {
                peak_bytes = bytes;
            }
            if delivered == 6000 && !unsubbed_midway {
                assert!(desk.unsubscribe(1, sub_ids[1].as_slice()));
                unsubbed_midway = true;
            }
        }
        assert!(second_sub_shared);
        assert_eq!(delivered, 6000 + 30 * 4000);
        assert!(peak_bytes < 4 * 1024 * 1024, "peak desk bytes {} exceeded 4 MB", peak_bytes);
        assert_eq!(desk.desk_held_bytes(), 0);
        assert!(!desk.work());
    }

    #[test]
    fn total_subscription_cap_is_1024() {
        let sub_feed = SubFeed::new();
        let mut desk = test_desk(sub_feed);
        for client in 1u64..=32 {
            for _ in 0..32 {
                assert!(desk.subscribe(client, SubscriptionKind::NewHeads, true).is_ok());
            }
        }
        assert_eq!(desk.subscriptions.len(), 1024);
        assert!(desk.subscribe(33, SubscriptionKind::NewHeads, true).is_err());
    }

    #[test]
    fn filter_store_skips_when_empty_clears_on_last_and_caps_all_events() {
        let now = Instant::now();
        let mut store = FilterStore::new();
        for n in 1..=5 {
            store.push_event(ChainEvent::Added(test_entry(n, 2, 32)), now);
        }
        assert!(store.events.is_empty());
        assert_eq!(store.held_bytes, 0);

        let id = store.install(FilterKind::Blocks, now).unwrap();
        for n in 6..=8 {
            store.push_event(ChainEvent::Added(test_entry(n, 2, 32)), now);
        }
        assert_eq!(store.events.len(), 3);
        assert!(store.held_bytes > 0);
        assert!(store.uninstall(id.as_slice(), now));
        assert!(store.events.is_empty());
        assert_eq!(store.held_bytes, 0);

        let sample = test_entry(10, 100, 1024);
        let single_weight = sample.bytes_weight();
        let mut bounded = FilterStore::with_limits(4096, single_weight * 2);
        let _keep = bounded.install(FilterKind::Blocks, now).unwrap();
        for n in 10..15 {
            bounded.push_event(ChainEvent::Added(test_entry(n, 100, 1024)), now);
        }
        assert!(bounded.held_bytes <= single_weight * 2);
        assert!(bounded.events.len() <= 2);
    }

    #[test]
    fn filter_overtaken_by_ring_returns_not_found_and_removes_filter() {
        let now = Instant::now();
        let mut store = FilterStore::with_limits(4, MAX_FEED_BYTES);
        let id = store.install(FilterKind::Blocks, now).unwrap();
        for n in 1..=6 {
            store.push_event(ChainEvent::Added(test_entry(n, 0, 0)), now);
        }
        let err = store.peek_changes(id.as_slice(), now).err().expect("overtaken filter must error");
        assert_eq!(err.code, SERVER_ERROR);
        assert_eq!(err.message, "filter not found");
        assert!(store.filters.is_empty());
        assert!(store.events.is_empty());
    }

    #[test]
    fn filter_cursor_does_not_move_when_answer_is_refused_for_size() {
        let now = Instant::now();
        let mut store = FilterStore::new();
        let filter = rpc::LogFilter {
            block_hash: None,
            from_block: None,
            to_block: None,
            addresses: Vec::new(),
            topics: Vec::new(),
        };
        let id = store.install(FilterKind::Logs(filter), now).unwrap();
        store.push_event(ChainEvent::Added(test_entry(1, 10, 64)), now);

        let (_, poll) = store.peek_changes(id.as_slice(), now).unwrap();
        let err = render_filter_changes(poll, MOST_LOGS, 128).err().expect("small byte limit must refuse");
        assert_eq!(err.code, LIMIT_EXCEEDED);

        let (new_cursor, poll_again) = store.peek_changes(id.as_slice(), now).unwrap();
        let ok = render_filter_changes(poll_again, MOST_LOGS, 1024 * 1024).unwrap();
        let doc = json::Document::parse(ok.as_slice()).unwrap();
        assert_eq!(doc.root().len(), 10);
        store.commit_changes(id.as_slice(), new_cursor, now);

        let (_, empty_poll) = store.peek_changes(id.as_slice(), now).unwrap();
        let empty = render_filter_changes(empty_poll, MOST_LOGS, 1024 * 1024).unwrap();
        assert_eq!(empty.as_slice(), b"[]");
    }

    #[test]
    fn sub_feed_overflow_drops_all_subscribed_clients() {
        let sub_feed = SubFeed::with_limits(4, MAX_FEED_BYTES);
        let mut desk = test_desk(Arc::clone(&sub_feed));
        let _ = desk.subscribe(10, SubscriptionKind::NewHeads, true).unwrap();
        let _ = desk.subscribe(20, SubscriptionKind::NewHeads, true).unwrap();
        for n in 1..=6 {
            assert!(sub_feed.push(ChainEvent::Added(test_entry(n, 0, 0))));
        }
        assert!(desk.work());
        let mut dropped = Vec::new();
        while let Some(client) = desk.drop_slow_client() {
            dropped.push(client);
            desk.slow_reader_dropped(client);
        }
        assert_eq!(dropped, vec![10, 20]);
        assert!(desk.subscriptions.is_empty());
        assert!(!desk.work());
    }
}
