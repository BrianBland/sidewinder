use std::collections::{BTreeMap, VecDeque};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use annals::Chart;
use evm::{AccountInfo, Address, B256};
use executor::BlockContext;
use follow::tail::{BlockChanges, Fault, Layer, Tail, TailReader, UndoneChanges, View};
use follow::{Route, Then, Window};
use json::Writer;
use keyed::{HashMap, HashSet};
use node::ExecHeader;
use rootd::{Lookout, Olds};
use http::{Chunk, Desk, Policy, Push, Scope, Submitted, Transport};
use rpc::{Answer, BlockRequest, BlockTag, BlobsWanted, Call, Calls, PoolRequest, ProofKey, Refusal, Request, LIMIT_EXCEEDED, METHOD_NOT_FOUND, NOT_FOUND, PRUNED, SERVER_ERROR};
use u256::U256;

use crate::archive::{self, Archive, Pressing, Shelves};
use crate::past::{self, Past};
use crate::feeds::{self, ChainEvent, Feed, Interest, Subscribers};
use crate::history::{self, Beyond, Chronicle, Entry, History, Inserted, Marks, Reader, Receipt};
use crate::halt::OrStop;
use crate::memory::Sizes;
use crate::network::Network;
use crate::options;
use crate::pool::{self, Move, PoolSide, Touched};
use crate::recent::Body;
use crate::worker::{next, spawn};
use crate::run::{beside, place};
use crate::tracing::Traces;

const SUGGESTED_TIP: u64 = 1_000_000;
const MOST_CALL_GAS: u64 = 50_000_000;
const MOST_QUEUED: usize = 1024;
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

#[derive(Clone, Copy)]
pub struct SyncState {
    pub starting: u64,
    pub current: u64,
    pub highest: u64,
}

pub struct CommittedBlock {
    pub hash: B256,
    pub header: ExecHeader,
    pub header_rlp: Vec<u8>,
    pub body_rlp: Vec<u8>,
    pub access_list: Vec<u8>,
    pub receipts: Vec<Receipt>,
    pub senders: Option<Vec<Address>>,
    pub changes: BlockChanges,
}

pub struct Commit {
    pub lsn: u64,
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
        self.header_rlp.len() + self.body_rlp.len() + self.access_list.len() + self.receipts.len() * size_of::<Receipt>() + logs + self.changes.bytes()
    }
}

pub struct Rewind {
    pub first_lsn: u64,
    pub last_lsn: u64,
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
    Blocks(Vec<CommittedBlock>, Box<Commit>, usize),
    Skipped(u64, B256),
    Rewind(Box<Rewind>),
    Meta { safe: Option<u64>, finalized: Option<u64>, syncing: Option<SyncState> },
    Checkpoint(coil::CheckpointEvent),
    Answer(EngineAnswer),
    Shutdown,
}

pub struct InitialBlock {
    pub number: u64,
    pub hash: B256,
    pub header_rlp: Option<Vec<u8>>,
    pub body: Option<Body>,
    pub hashes: HashMap<u64, B256>,
}

#[derive(Clone)]
pub struct RpcConfig {
    pub listen: Option<options::Address>,
    pub workers: usize,
    pub history_blocks: usize,
    pub history_bytes: usize,
    pub history_directory: String,
    pub history_disk_bytes: u64,
    pub state_directory: String,
    pub state_disk_bytes: u64,
    pub cors: http::Cors,
    pub max_body_bytes: usize,
    pub max_response_bytes: usize,
    pub max_batch_calls: usize,
    pub idle_timeout_secs: u64,
}

impl RpcConfig {
    pub fn of(shared: &options::Shared, sizes: &Sizes, listen: Option<options::Address>) -> RpcConfig {
        let (home, knobs) = (&shared.home, &shared.knobs);
        RpcConfig {
            listen,
            workers: sizes.rpc_workers,
            history_blocks: knobs.rpc_history,
            history_bytes: sizes.rpc_history_mb << 20,
            history_directory: beside(home, "rpc-history"),
            history_disk_bytes: sizes.rpc_history_gb << 30,
            state_directory: beside(home, "state-history"),
            state_disk_bytes: sizes.state_history_gb << 30,
            cors: cors_of(shared),
            max_body_bytes: knobs.rpc_max_body_mb.max(1) << 20,
            max_response_bytes: knobs.rpc_max_response_mb.max(1) << 20,
            max_batch_calls: knobs.rpc_max_batch,
            idle_timeout_secs: knobs.rpc_idle_timeout,
        }
    }
}

pub fn cors_of(shared: &options::Shared) -> http::Cors {
    http::Cors::from_origin(shared.rpc_cors.as_bytes()).or_stop("--rpc-cors must be one origin or *")
}

fn serving_memory(config: &RpcConfig) -> usize {
    MOST_MEMORY.max(config.max_response_bytes.saturating_mul(4))
}

pub fn most_memory(config: &RpcConfig) -> u64 {
    let threads = config.workers.max(1);
    let per_thread = WORKER_CODE_CACHE_BYTES + MOST_CALL_BYTES + config.max_response_bytes;
    let whole = config.history_bytes as u64 + serving_memory(config) as u64 + MOST_BYTES_BEHIND as u64 + archive::most_memory(config.history_disk_bytes) + past::most_memory(config.state_disk_bytes);
    whole.saturating_add((threads as u64).saturating_mul(per_thread as u64)).saturating_add(crate::tracing::most_memory(config.workers, config.max_response_bytes))
}

fn read<T: ?Sized>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write<T: ?Sized>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn hold<T: ?Sized>(lock: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn refuse<T>(code: i32, message: &str) -> Result<T, Refusal> {
    Err(Refusal::new(code, message))
}

pub fn random_hex_id() -> Vec<u8> {
    static FALLBACK: AtomicU64 = AtomicU64::new(1);
    let mut raw = [0u8; 16];
    if sys::file::fill_random(&mut raw).is_err() {
        let a = FALLBACK.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let b = sys::time::monotonic_nanos().to_be_bytes();
        raw.iter_mut().zip(a.into_iter().chain(b)).for_each(|(place, byte)| *place = byte);
    }
    let mut digits = [0u8; 32];
    let _ = hex::encode_to_slice(&raw, &mut digits);
    let mut out = Vec::with_capacity(34);
    out.extend_from_slice(b"0x");
    out.extend_from_slice(&digits);
    out
}

fn listen_of(spec: &str) -> Option<([u8; 4], u16)> {
    let (host, port) = spec.trim().rsplit_once(':').unwrap_or(("", spec.trim()));
    let port: u16 = port.parse().ok()?;
    if host.is_empty() || host == "localhost" {
        return Some(([127, 0, 0, 1], port));
    }
    Some((host.parse::<std::net::Ipv4Addr>().ok()?.octets(), port))
}

pub fn parse_listen(spec: &str) -> ([u8; 4], u16) {
    listen_of(spec).unwrap_or_else(|| crate::halt::stop(&format!("{} is no address to listen on: PORT or IPV4:PORT is", spec)))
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
    pub chart: Option<Arc<Chart>>,
    pub references: Option<Arc<Window>>,
    pub version: u64,
    pub hashes: Arc<Hashes>,
}

impl Published {
    pub fn time(&self) -> u64 {
        self.header.as_ref().map_or(0, |header| header.timestamp)
    }
}

pub struct Shared {
    pub network: Network,
    pub reader: TailReader,
    pub lookout: Lookout,
    published: RwLock<Arc<Published>>,
    history: RwLock<History>,
    archive: Option<Arc<Archive>>,
    past: Option<Arc<Past>>,
    feed: Arc<Mutex<Feed>>,
    pub most_bytes: usize,
    pub block_running: AtomicBool,
    pub traces: Traces,
    pool: OnceLock<Arc<PoolSide>>,
}

#[must_use]
pub struct BlockRunning(Arc<Shared>);

impl Drop for BlockRunning {
    fn drop(&mut self) {
        self.0.block_running.store(false, Ordering::Relaxed);
    }
}

impl Shared {
    fn unread(&self, error: annals::Error) -> Fault {
        match error {
            annals::Error::Gone => Fault::Stale,
            annals::Error::Damaged | annals::Error::Io(_) => self.damaged(),
        }
    }

    pub fn damaged(&self) -> Fault {
        if let Some(past) = &self.past {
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

    pub fn blocks(&self) -> Chronicle<'_> {
        self.chronicle(&self.published())
    }

    pub fn runs_block(&self) -> bool {
        self.block_running.load(Ordering::Relaxed)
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
    pub fault: Option<Fault>,
}

impl<'a> Backing<'a> {
    pub fn new(shared: &'a Shared, view: &'a Published, moment: Option<Moment>) -> Backing<'a> {
        Backing { shared, view, moment, header: None, renewed: None, fault: None }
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
                match moment.chart.find(trie, &path(), moment.number) {
                    Ok(Some(value)) => return old(&value).ok_or(Fault::Failed),
                    Ok(None) => {}
                    Err(annals::Error::Gone) if self.renew() => continue,
                    Err(error) => return Err(self.shared.unread(error)),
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
        if let Some(hash) = moment.chart.hash_of(number).map_err(|error| self.shared.unread(error))? {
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

pub fn rejection(error: executor::TxError) -> &'static str {
    match error {
        executor::TxError::InsufficientFunds => "insufficient funds for gas * price + value",
        executor::TxError::IntrinsicGasAboveLimit => "intrinsic gas too low",
        executor::TxError::InitcodeTooLarge => "max initcode size exceeded",
        executor::TxError::NonceOverflow => "nonce has max value",
        _ => "call rejected",
    }
}

fn failed(message: &str) -> Answer {
    Answer::Refused(Refusal::new(SERVER_ERROR, message))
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
    pub context: BlockContext,
    pub header: Arc<ExecHeader>,
    pub moment: Option<Moment>,
}

enum Wanted {
    Output,
    Gas,
}

pub fn simulation_of(call: &rpc::CallRequest, basefee: U256) -> executor::Simulation {
    let word = |held: Option<[u8; 32]>| held.map(|word| U256::from_be_bytes(&word));
    let gas_price = match (word(call.gas_price), word(call.max_fee_per_gas)) {
        (Some(price), _) => price,
        (None, Some(cap)) => {
            let offered = basefee.add(word(call.max_priority_fee_per_gas).unwrap_or(U256::ZERO));
            if cap.lt(offered) { cap } else { offered }
        }
        (None, None) => U256::ZERO,
    };
    executor::Simulation { from: call.from.unwrap_or([0u8; 20]), to: call.to, value: U256::from_be_bytes(&call.value), input: call.input.clone(), gas_price }
}

pub fn gas_for(call: &rpc::CallRequest, context: &BlockContext) -> u64 {
    let most = executor::most_call_gas(context).min(MOST_CALL_GAS);
    call.gas.map_or(most, |gas| gas.min(most))
}

pub struct Worker {
    pub shared: Arc<Shared>,
    codes: node::CodeCache,
    turn_ends: Option<Instant>,
    route: Option<(B256, Address, Route)>,
}

impl Worker {
    pub fn new(shared: Arc<Shared>) -> Worker {
        Worker { shared, codes: node::CodeCache::new(WORKER_CODE_CACHE_BYTES), turn_ends: None, route: None }
    }

    fn rest(&self, left: &Cell<u32>) {
        while left.get() > 0 && self.shared.runs_block() {
            left.set(left.get() - 1);
            std::thread::sleep(GLANCE);
        }
    }

    pub fn give_way(&mut self) {
        if !self.shared.runs_block() {
            return;
        }
        let began = Instant::now();
        if self.turn_ends.is_some_and(|ends| began < ends) {
            return;
        }
        while self.shared.runs_block() && began.elapsed() < LONGEST_WAIT {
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

    pub fn scene(&self, view: &Published, tag: BlockTag) -> Result<Scene, Trouble> {
        let moment = self.moment(view, tag)?;
        let header = self.header_at(view, moment.as_ref())?;
        let context = match self.shared.network {
            Network::Base(chain) => executor::block_context(chain, &node::block_input(&header, &[], executor::Senders::Unknown), None).ok(),
            Network::Ethereum(config) => {
                let beyond = self.shared.chronicle(view).with_header(header.number, |header| {
                    (self.shared.network.blob_fees(header).map_or(U256::ONE, |fees| fees.price), header.slot_number.unwrap_or(0))
                })?;
                let Some((blob_basefee, slot_number)) = beyond else { return Ok(history::pruned()?) };
                let block = evm::BlockEnv {
                    number: header.number,
                    coinbase: header.coinbase,
                    timestamp: header.timestamp,
                    gas_limit: header.gas_limit,
                    basefee: header.base_fee,
                    prevrandao: header.prevrandao,
                    blob_basefee,
                    slot_number,
                };
                ethereum::Rules::at(config, header.timestamp).ok().map(|rules| BlockContext::ethereum(config.chain_id, rules.spec, block))
            }
        };
        match context {
            Some(context) => Ok(Scene { context, header, moment }),
            None => refuse(SERVER_ERROR, "unsupported fork").map_err(Trouble::from),
        }
    }

    fn simulate(&mut self, view: &Published, call: &rpc::CallRequest, tag: BlockTag, wanted: Wanted) -> Result<Answer, Trouble> {
        let Scene { context, header, moment } = self.scene(view, tag)?;
        let (simulation, gas) = (simulation_of(call, header.base_fee), gas_for(call, &context));
        let natives = self.shared.network.natives(header.timestamp);
        let cache = std::mem::replace(&mut self.codes, node::CodeCache::new(0));
        let overlay = node::Overlay::with_cache(Backing { header: Some(&header), ..Backing::new(&self.shared, view, moment) }, cache);
        let mut simulator = executor::Simulator::over(context, overlay, &natives).without_memo();
        let answer = match wanted {
            Wanted::Gas => match simulator.estimate(&simulation, Some(gas)) {
                Ok(executor::Estimate::Gas(gas)) => Answer::Quantity(gas),
                Ok(executor::Estimate::Revert(output)) => Answer::Reverted(output),
                Ok(executor::Estimate::Halt { limit, .. }) => failed(&format!("gas required exceeds allowance ({})", limit)),
                Err(error) => failed(rejection(error)),
            },
            Wanted::Output => match simulator.run(&simulation, gas) {
                Ok(executor::Simulated::Success { output, .. }) => Answer::Data(output),
                Ok(executor::Simulated::Revert { output, .. }) => Answer::Reverted(output),
                Ok(executor::Simulated::Halt { reason: evm::HaltReason::OutOfGas }) => failed("out of gas"),
                Ok(executor::Simulated::Halt { reason }) => failed(&format!("execution halted: {:?}", reason)),
                Err(error) => failed(rejection(error)),
            },
        };
        let mut overlay = simulator.into_db();
        if let Some(fault) = overlay.backing_mut().fault {
            return Err(Trouble::Fault(fault));
        }
        self.codes = overlay.take_cache();
        Ok(answer)
    }

    fn account(&self, view: &Published, address: &Address, tag: BlockTag) -> Result<Option<AccountInfo>, Trouble> {
        let moment = self.moment(view, tag)?;
        Ok(Backing::new(&self.shared, view, moment).account(address)?)
    }

    fn prove(&mut self, view: &Published, address: &Address, keys: &[ProofKey], tag: BlockTag) -> Result<Answer, Trouble> {
        let moment = self.moment(view, tag)?;
        let then = match (&moment, &view.references) {
            (None, _) => None,
            (Some(moment), Some(references)) if references.covers(moment.number) => Some(Then { number: moment.number, state: &moment.chart, references, version: view.version }),
            (Some(_), _) => return Ok(history::pruned()?),
        };
        let head = self.header_at(view, moment.as_ref())?;
        let slots: Vec<[u8; 32]> = keys.iter().map(|key| keccak::keccak256_32(&key.slot)).collect();
        let shared = &self.shared;
        let rests = Cell::new(PROOF_RESTS);
        let known = self.route.take();
        let (latest, rest) = (|| shared.checkpoint(), || self.rest(&rests));
        let mut route = known.filter(|(hash, about, _)| *hash == head.state_root && about == address).map_or_else(Route::new, |(_, _, route)| route);
        let proof = shared.reader.prove(&view.state, &shared.lookout, then.as_ref(), &mut route, &head.state_root, &keccak::keccak256_20(address), slots.as_slice(), &latest, &rest);
        if proof.is_err() {
            self.route = Some((head.state_root, *address, route));
        }
        let proof = proof?;
        let (balance, nonce, code_hash, storage_hash) = proof.account.map_or(([0; 32], 0, [0; 32], [0; 32]), |account| (account.balance.to_be_bytes(), account.nonce, account.code_hash, account.storage_root));
        let facts = rpc::ProofFacts { address: *address, nodes: proof.nodes.as_slice(), balance, nonce, code_hash, storage_hash };
        let slots: Vec<rpc::SlotFacts> = keys.iter().zip(proof.slots.iter()).map(|(key, slot)| rpc::SlotFacts { key: *key, value: slot.value.to_be_bytes(), nodes: slot.nodes.as_slice() }).collect();
        let mut out = Writer::new();
        rpc::write_proof(&mut out, &facts, slots.as_slice());
        Ok(Answer::Json(out.into_bytes()))
    }

    fn submit(&self, raw: &[u8]) -> Result<Answer, Trouble> {
        if let Some(pool) = self.shared.pool.get() {
            let hash = pool.submit(&self.shared, raw.to_vec()).map_err(|refusal| Refusal::new(SERVER_ERROR, refusal.text()))?;
            return Ok(Answer::Data(hash.to_vec()));
        }
        Ok(refuse(SERVER_ERROR, "this node keeps no pool of transactions")?)
    }

    pub fn answer(&mut self, request: &Request) -> Answer {
        let answer = self.persevere(request);
        self.route = None;
        answer
    }

    fn persevere(&mut self, request: &Request) -> Answer {
        let began = Instant::now();
        let mut stale = 0;
        while stale < FRESH_VIEWS {
            let view = self.shared.published();
            match self.attempt(&view, request) {
                Ok(answer) => return answer,
                Err(Trouble::Refusal(refusal)) => return Answer::Refused(refusal),
                Err(Trouble::Fault(Fault::Stale)) => stale += 1,
                Err(Trouble::Fault(Fault::Moved)) if began.elapsed() < PROOF_PATIENCE => std::thread::sleep(PROOF_PAUSE),
                Err(Trouble::Fault(Fault::Moved)) => break,
                Err(Trouble::Fault(Fault::Unknown)) => return Answer::Refused(Refusal::of(PRUNED)),
                Err(Trouble::Fault(Fault::TooMany)) => return Answer::Refused(Refusal::new(LIMIT_EXCEEDED, "the proof needs too many leaves of a trie whose nodes are not kept")),
                Err(Trouble::Fault(Fault::Damaged)) => {
                    self.shared.damaged();
                    return failed("state read failed");
                }
                Err(Trouble::Fault(Fault::Failed)) => return failed("state read failed"),
            }
        }
        failed("state is moving, try again")
    }

    fn waiting(&self, asked: &BlockRequest) -> Option<Answer> {
        let pool = self.shared.pool.get()?;
        pool::waiting(asked, |hash| pool.door.get(hash))
    }

    fn ask_pool(&self, asked: &PoolRequest) -> Answer {
        let Some(pool) = self.shared.pool.get() else { return Answer::Refused(Refusal::of(METHOD_NOT_FOUND)) };
        let (door, status) = (&pool.door, pool.door.status());
        pool::answer(asked, status.pending, status.queued, |sender| sender.map_or_else(|| door.all(), |sender| door.of(sender)), self.shared.most_bytes)
    }

    fn read_blocks<T>(&mut self, view: &Published, read: impl FnOnce(&mut Reader) -> Result<T, Refusal>) -> Result<T, Refusal> {
        let shared = Arc::clone(&self.shared);
        read(&mut Reader { blocks: shared.chronicle(view), network: &shared.network, most_bytes: shared.most_bytes, rest: &mut || self.give_way() })
    }

    fn nonce(&self, view: &Published, address: &Address, tag: BlockTag) -> Result<u64, Trouble> {
        let waiting = self.shared.pool.get().filter(|_| tag == BlockTag::Pending).and_then(|pool| pool.door.next_nonce(address));
        match waiting {
            Some(nonce) => Ok(nonce),
            None => Ok(self.account(view, address, tag)?.map_or(0, |info| info.nonce)),
        }
    }

    fn attempt(&mut self, view: &Published, request: &Request) -> Result<Answer, Trouble> {
        let now = Instant::now();
        let shared = &self.shared;
        Ok(match request {
            Request::Blocks(asked) => match self.read_blocks(view, |reader| reader.answer(asked))? {
                Answer::Null => self.waiting(asked).unwrap_or(Answer::Null),
                answer => answer,
            },
            Request::Pool(asked) => self.ask_pool(asked),
            Request::ChainId => Answer::Quantity(shared.network.chain_id()),
            Request::NetVersion => Answer::Text(shared.network.chain_id().to_string().into_bytes()),
            Request::BlockNumber => Answer::Quantity(view.number),
            Request::MaxPriorityFeePerGas => Answer::Quantity(SUGGESTED_TIP),
            Request::GasPrice => match view.header.as_ref() {
                Some(head) => Answer::Word(head.base_fee.add(U256::from_u64(SUGGESTED_TIP)).to_be_bytes()),
                None => refuse(SERVER_ERROR, "the head block is not loaded yet")?,
            },
            Request::Syncing => match view.syncing {
                None => Answer::Flag(false),
                Some(state) => {
                    let mut out = Writer::new();
                    out.begin_object();
                    out.quantity_field(b"startingBlock", state.starting);
                    out.quantity_field(b"currentBlock", state.current);
                    out.quantity_field(b"highestBlock", state.highest);
                    out.end_object();
                    Answer::Json(out.into_bytes())
                }
            },
            Request::Balance { address, tag } => Answer::Word(self.account(view, address, *tag)?.map_or([0u8; 32], |info| info.balance.to_be_bytes())),
            Request::TransactionCount { address, tag } => Answer::Quantity(self.nonce(view, address, *tag)?),
            Request::Code { address, tag } => match self.account(view, address, *tag)? {
                Some(info) => Answer::Data(shared.reader.code(&view.state, &info.code_hash)?),
                None => Answer::Data(Vec::new()),
            },
            Request::StorageAt { address, slot, tag } => {
                let moment = self.moment(view, *tag)?;
                Answer::Data(Backing::new(shared, view, moment).slot(address, slot)?.to_be_bytes().to_vec())
            }
            Request::Proof { address, keys, tag } => self.prove(view, address, keys.as_slice(), *tag)?,
            Request::Call { request, tag } => self.simulate(view, request, *tag, Wanted::Output)?,
            Request::EstimateGas { request, tag } => self.simulate(view, request, *tag, Wanted::Gas)?,
            Request::Trace(request) => crate::tracing::answer(self, view, request)?,
            Request::SendRawTransaction(raw) => self.submit(raw.as_slice())?,
            Request::NewFilter(filter) => Answer::Text(hold(&shared.feed).install(Interest::Logs(filter.clone()), now)?),
            Request::NewBlockFilter => Answer::Text(hold(&shared.feed).install(Interest::Blocks, now)?),
            Request::UninstallFilter(id) => Answer::Flag(hold(&shared.feed).uninstall(id.as_slice(), now)),
            Request::GetFilterChanges(id) => {
                let (interest, events, next) = hold(&shared.feed).changes(id.as_slice(), now)?;
                let answer = feeds::render_changes(&interest, events.as_slice(), shared.most_bytes)?;
                hold(&shared.feed).told(id.as_slice(), next);
                answer
            }
            Request::GetFilterLogs(id) => {
                let filter = hold(&shared.feed).criteria(id.as_slice(), now)?;
                self.read_blocks(view, |reader| reader.logs(&filter))?
            }
            Request::Subscribe(_) | Request::Unsubscribe(_) => no_notifications(),
            Request::GetPayload { .. } | Request::GetEthereumPayload => Answer::Refused(Refusal::of(rpc::UNKNOWN_PAYLOAD)),
            Request::GetBlobs { hashes, wanted } => match shared.pool.get() {
                Some(pool) => pool.blobs(hashes.as_deref(), *wanted)?.map_or(Answer::Null, Answer::Json),
                None if hashes.is_none() => Answer::Refused(Refusal::of(rpc::TOO_LARGE_REQUEST)),
                None if *wanted == BlobsWanted::Proof => Answer::Refused(Refusal::of(rpc::UNSUPPORTED_FORK)),
                None => Answer::Null,
            },
            Request::ForkchoiceUpdated(_) | Request::NewPayload(_) | Request::NewEthereumPayload(_) | Request::EthereumForkchoice(_) | Request::SetMaxDaSize { .. } => Answer::Refused(Refusal::of(METHOD_NOT_FOUND)),
        })
    }

    fn work(&mut self, item: WorkItem) -> Vec<Chunk> {
        let bounds_itself = !item.calls.batch && item.calls.calls.iter().any(|call| matches!(call, Call::Open { request: Request::GetBlobs { .. } | Request::Trace(_), .. }));
        let most = if bounds_itself { usize::MAX } else { self.shared.most_bytes };
        item.calls.answered(most, |request| {
            if !matches!(request, Request::SendRawTransaction(_) | Request::GetBlobs { .. }) {
                self.give_way();
            }
            self.answer(&request)
        })
    }
}

fn no_notifications() -> Answer {
    failed("notifications not supported")
}

struct WorkItem {
    client: u64,
    calls: Calls,
}

pub struct EngineCalls {
    client: u64,
    calls: Calls,
    completed: Arc<CompletedQueue>,
}

pub type Door = Box<dyn Fn(EngineCalls) + Send>;

fn is_for_the_chain(request: &Request) -> bool {
    matches!(request, Request::NewEthereumPayload(_) | Request::EthereumForkchoice(_))
}

pub struct EngineAnswer {
    client: u64,
    chunks: Vec<Chunk>,
    completed: Arc<CompletedQueue>,
}

impl EngineAnswer {
    fn give(self) {
        self.completed.give(self.client, self.chunks);
    }
}

impl EngineCalls {
    pub fn answer(self, decide: impl FnMut(Request) -> Answer) -> EngineAnswer {
        EngineAnswer { client: self.client, chunks: self.calls.answered(usize::MAX, decide), completed: self.completed }
    }
}

struct CompletedQueue {
    items: Mutex<VecDeque<(u64, Vec<Chunk>)>>,
    bell: front::Bell,
}

impl CompletedQueue {
    fn new(name: &str) -> Result<Arc<CompletedQueue>, String> {
        let bell = front::Bell::new().map_err(|errno| format!("{} bell Io({})", name, errno.0))?;
        Ok(Arc::new(CompletedQueue { items: Mutex::new(VecDeque::new()), bell }))
    }

    fn give(&self, client: u64, chunks: Vec<Chunk>) {
        hold(&self.items).push_back((client, chunks));
        self.bell.ring();
    }
}

struct RpcDesk {
    door: Option<Door>,
    queue: SyncSender<WorkItem>,
    completed: Arc<CompletedQueue>,
    subscribers: Subscribers,
    max_batch_calls: usize,
}

impl RpcDesk {
    fn new(crew: &Crew, queue: SyncSender<WorkItem>, door: Option<Door>, max_batch_calls: usize) -> RpcDesk {
        RpcDesk { door, queue, completed: Arc::clone(&crew.completed), subscribers: Subscribers::new(&crew.shared.feed), max_batch_calls }
    }

    fn answer_now(&mut self, client: u64, calls: Calls) -> Submitted {
        let busy = |_| Answer::Refused(Refusal::new(LIMIT_EXCEEDED, "server busy"));
        self.subscribers.begin(client);
        Submitted::Now(calls.answered(usize::MAX, busy))
    }

    fn settle_subscriptions(&mut self, client: u64, transport: Transport, call: Call) -> Call {
        let (id, answer) = match call {
            Call::Open { id, request: Request::Subscribe(_) | Request::Unsubscribe(_) } if transport == Transport::Http => (id, no_notifications()),
            Call::Open { id, request: Request::Subscribe(kind) } => (id, self.subscribers.subscribe(client, kind).into()),
            Call::Open { id, request: Request::Unsubscribe(name) } => (id, Answer::Flag(self.subscribers.unsubscribe(client, &name))),
            other => return other,
        };
        Call::Settled(rpc::answer(id.as_deref(), answer))
    }
}

impl Desk for RpcDesk {
    fn submit(&mut self, client: u64, scope: Scope, transport: Transport, body: &[u8]) -> Submitted {
        let Calls { batch, calls } = rpc::decode_body(scope, body, self.max_batch_calls);
        let calls: Vec<Call> = calls.into_iter().map(|call| self.settle_subscriptions(client, transport, call)).collect();
        let asks = |wanted: fn(&Request) -> bool| calls.iter().any(|call| matches!(call, Call::Open { request, .. } if wanted(request)));
        let (open, for_the_chain) = (asks(|_| true), asks(is_for_the_chain));
        let calls = Calls { batch, calls };
        if !open {
            return self.answer_now(client, calls);
        }
        if let Some(door) = self.door.as_ref().filter(|_| for_the_chain) {
            door(EngineCalls { client, calls, completed: Arc::clone(&self.completed) });
            return Submitted::Later;
        }
        match self.queue.try_send(WorkItem { client, calls }) {
            Ok(()) => Submitted::Later,
            Err(TrySendError::Full(item) | TrySendError::Disconnected(item)) => self.answer_now(client, item.calls),
        }
    }

    fn settle(&mut self) -> Option<(u64, Vec<Chunk>)> {
        let (client, body) = hold(&self.completed.items).pop_front()?;
        self.subscribers.begin(client);
        Some((client, body))
    }

    fn push(&mut self) -> Option<(u64, Push)> {
        if let Some(client) = self.subscribers.lost() {
            self.subscribers.leave(client);
            return Some((client, Push::Drop));
        }
        self.subscribers.next().map(|(client, body)| (client, Push::Text(body)))
    }

    fn has_subscriptions(&self, client: u64) -> bool {
        self.subscribers.has(client)
    }

    fn work(&mut self) -> bool {
        self.completed.bell.quiet();
        self.subscribers.waiting() || !hold(&self.completed.items).is_empty()
    }

    fn bell(&self) -> Option<i32> {
        Some(self.completed.bell.fd())
    }

    fn closed(&mut self, client: u64) {
        self.subscribers.leave(client);
    }

    fn slow_reader_dropped(&mut self, client: u64) {
        crate::metrics::rpc_ws_slow_drop();
        self.closed(client);
    }
}

#[derive(Clone)]
struct Crew {
    nice: i32,
    shared: Arc<Shared>,
    queue: Arc<Mutex<Receiver<WorkItem>>>,
    completed: Arc<CompletedQueue>,
    stopping: Arc<AtomicBool>,
    lost_workers: Arc<AtomicUsize>,
}

impl Crew {
    fn attend(self, names: [&str; 2], workers: usize, mut server: http::Server, mut desk: RpcDesk) -> Result<Vec<JoinHandle<()>>, String> {
        let [worker, io] = names;
        let mut threads = Vec::with_capacity(workers + 1);
        for index in 0..workers {
            let crew = self.clone();
            threads.push(spawn(&format!("{}-{}", worker, index), move || run_worker(crew))?);
        }
        threads.push(spawn(io, move || {
            let _ = sysraw::thread::set_nice(0, self.nice);
            let lost = Arc::clone(&self.stopping);
            crate::halt::survive(Box::new(move |reason| give_up(&lost, reason)));
            while !self.stopping.load(Ordering::Acquire) {
                let _ = server.poll(&mut desk, 200);
            }
            server.shutdown();
        })?);
        Ok(threads)
    }
}

fn give_up(stopping: &AtomicBool, reason: &str) {
    crate::say::alarm(&format!("E\trpc_stopped\t{}: the node goes on without it", reason));
    stopping.store(true, Ordering::Release);
}

thread_local! {
    static SERVED: Cell<u64> = const { Cell::new(0) };
}

fn replace_worker(crew: Crew, reason: &str) {
    let client = SERVED.with(|served| served.get());
    crew.completed.give(client, vec![Chunk::Owned(LOST_ANSWER.to_vec())]);
    let stopping = Arc::clone(&crew.stopping);
    if crew.lost_workers.fetch_add(1, Ordering::AcqRel) + 1 >= MOST_LOST_WORKERS {
        return give_up(&stopping, reason);
    }
    crate::say::alarm(&format!("E\trpc_worker\t{}: the request is dropped", reason));
    if let Err(error) = spawn("rpc-worker-new", move || run_worker(crew)) {
        give_up(&stopping, &error);
    }
}

fn run_worker(crew: Crew) {
    let _ = sysraw::thread::set_nice(0, crew.nice);
    let successor = crew.clone();
    crate::halt::survive(Box::new(move |reason| replace_worker(successor, reason)));
    let mut worker = Worker::new(Arc::clone(&crew.shared));
    while let Some(item) = next(&crew.queue).filter(|_| !crew.stopping.load(Ordering::Acquire)) {
        let client = item.client;
        SERVED.with(|served| served.set(client));
        let body = worker.work(item);
        crew.completed.give(client, body);
    }
}

struct Updater {
    shared: Arc<Shared>,
    tail: Tail,
    hashes: BTreeMap<u64, B256>,
    behind: Arc<Behind>,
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
        edit(&mut next);
        let next = Arc::new(next);
        let old = std::mem::replace(&mut *write(&self.shared.published), next);
        drop(old);
    }

    fn publish_event(&self, event: ChainEvent) {
        let mut feed = hold(&self.shared.feed);
        feed.push(event, Instant::now());
        if feed.is_read() {
            self.completed.bell.ring();
        }
    }

    fn blocks(&mut self, blocks: Vec<CommittedBlock>, commit: Commit) {
        let (Some(first), Some(last)) = (blocks.first(), blocks.last()) else { crate::halt::stop("a commit without blocks") };
        let (base, parent) = (first.header.number.saturating_sub(1), first.header.parent_hash);
        let (number, hash, header, header_rlp) = (last.header.number, last.hash, Arc::new(last.header.clone()), last.header_rlp.clone());
        let (mut changes, mut added, mut removed, mut included) = (Vec::with_capacity(blocks.len()), Vec::with_capacity(blocks.len()), Vec::new(), Vec::new());
        for block in blocks {
            changes.push(block.changes);
            self.hashes.insert(block.header.number, block.hash);
            let views = node::transactions_of(block.body_rlp.as_slice()).unwrap_or_default();
            let mut tx_hashes = vec![[0u8; 32]; views.len()];
            keccak::keccak256_many(views.as_slice(), tx_hashes.as_mut_slice());
            included.extend_from_slice(&tx_hashes);
            let transactions = types::Bundle::gather(views);
            let beyond = Beyond { withdrawals: history::withdrawals_of(block.body_rlp.as_slice()), access_list: block.access_list, deposits: Vec::new() };
            let inserted = write(&self.shared.history).insert(block.header.number, block.hash, block.header_rlp, transactions, tx_hashes, Some(block.receipts), block.senders, beyond);
            if let Some(archive) = &self.shared.archive {
                match &inserted.added {
                    Some(entry) => archive.keep(inserted.ticket, Arc::clone(entry)),
                    None => archive.miss(inserted.ticket, block.header.number),
                }
            }
            removed.extend(inserted.removed);
            added.extend(inserted.added);
        }
        let touched = if std::mem::replace(&mut self.skipped, false) { Touched::All } else { Touched::These(changes.iter().flat_map(BlockChanges::touched).collect()) };
        self.tail.push(commit.lsn, Layer::of_blocks(commit.lsn, changes));
        if let Some(past) = &self.shared.past {
            past.add(follow::state_step(&commit.record), number, &hash);
        }
        while self.hashes.len() > HASHES_KEPT {
            self.hashes.pop_first();
        }
        let hashes = seen_hashes(&self.hashes, number);
        self.change(|next| {
            (next.number, next.hash, next.header) = (number, hash, Some(header));
            (next.safe, next.finalized, next.syncing) = (commit.safe, commit.finalized, commit.syncing);
            next.version = commit.olds.version;
            next.references = next.references.take().map(|window| Arc::new(window.with((base, &parent), number, hash, commit.olds.list)));
            next.hashes = hashes;
        });
        if let Some(pool) = self.shared.pool.get() {
            pool.moved(Move { header: header_rlp, height: number, finalized: commit.finalized, included, touched, returned: removed.iter().map(|entry| entry.raw_transactions().clone()).collect() });
        }
        for old in removed {
            self.publish_event(ChainEvent::Removed(old));
        }
        for entry in added {
            self.publish_event(ChainEvent::Added(entry));
        }
    }

    fn rewind(&mut self, rewind: Rewind) {
        let number = rewind.header.number;
        let keys: HashSet<B256> = if self.shared.pool.get().is_some() { rewind.undone.touched().into_iter().collect() } else { HashSet::default() };
        self.tail.push(rewind.first_lsn, Layer::of_rewind(rewind.last_lsn, rewind.undone));
        if let Some(past) = &self.shared.past {
            past.rewind(number, &rewind.hash);
        }
        self.hashes = rewind.hashes.into_iter().filter(|(held, _)| *held <= number).collect();
        self.hashes.insert(number, rewind.hash);
        let hashes = seen_hashes(&self.hashes, number);
        self.change(|next| {
            (next.number, next.hash, next.header) = (number, rewind.hash, Some(Arc::new(rewind.header)));
            (next.safe, next.finalized) = (rewind.safe, rewind.finalized);
            next.version = rewind.version;
            next.references = next.references.take().map(|window| Arc::new(window.rewound(number, &rewind.hash)));
            next.hashes = hashes;
        });
        let removed = write(&self.shared.history).truncate_from(number + 1);
        if let Some(pool) = self.shared.pool.get() {
            let touched = if self.skipped { Touched::All } else { Touched::Keys(keys) };
            pool.moved(Move { header: rewind.header_rlp, height: number, finalized: rewind.finalized, included: Vec::new(), touched, returned: removed.iter().map(|entry| entry.raw_transactions().clone()).collect() });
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
                Update::Blocks(blocks, commit, bytes) => {
                    let count = blocks.len();
                    self.blocks(blocks, *commit);
                    self.behind.blocks.fetch_sub(count, Ordering::AcqRel);
                    self.behind.bytes.fetch_sub(bytes, Ordering::AcqRel);
                }
                Update::Skipped(number, hash) => {
                    self.skipped = true;
                    self.hashes.insert(number, hash);
                    if let Some(past) = &self.shared.past {
                        past.restart(number, &hash);
                    }
                    if let Some(archive) = &self.shared.archive {
                        archive.miss(write(&self.shared.history).skip(), number);
                    }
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
                Update::Checkpoint(coil::CheckpointEvent::Finished { .. }) => {
                    self.shared.lookout.refresh();
                    self.change(|_| {});
                }
                Update::Shutdown => break,
            }
        }
        if let Some(archive) = &self.shared.archive {
            archive.close();
        }
        if let Some(past) = &self.shared.past {
            past.close();
        }
    }
}

pub struct RpcService {
    shared: Arc<Shared>,
    updates: Sender<Update>,
    behind: Arc<Behind>,
    stopping: Arc<AtomicBool>,
    completed: Arc<CompletedQueue>,
    threads: Vec<JoinHandle<()>>,
    scribes: Vec<JoinHandle<()>>,
}

fn spawn_scribe<T: Send + Sync + 'static>(name: &'static str, lost: &'static str, held: Arc<T>, abandon: fn(&T), run: impl FnOnce(&T) + Send + 'static) -> Result<JoinHandle<()>, String> {
    spawn(name, move || {
        let failed = Arc::clone(&held);
        crate::halt::survive(Box::new(move |reason| {
            crate::say::alarm(&format!("E\t{}\t{}: {}", name, reason, lost));
            abandon(&failed);
        }));
        run(&held);
    })
}

impl RpcService {
    pub fn start(store: &mut coil::Store, lookout: Lookout, network: Network, initial: InitialBlock, config: RpcConfig, shelves: Option<(Arc<Archive>, Shelves)>) -> Result<RpcService, String> {
        store.checkpoint().map_err(|error| format!("rpc checkpoint {:?}", error))?;
        let (snapshot, checkpoint) = store.snapshot().map_err(|error| format!("rpc snapshot {:?}", error))?;
        let tail = Tail::new(checkpoint);
        let mut history = History::new(config.history_blocks.max(1), config.history_bytes);
        let mut head = initial.header_rlp.as_deref().and_then(node::parse_header);
        let past = if config.state_directory.is_empty() || config.state_disk_bytes == 0 {
            None
        } else {
            let (head, lull) = (store.head(), store.lull());
            match Past::open(&config.state_directory, network.chain_id(), config.state_disk_bytes, head, lull, past::from_log(store)) {
                Ok(opened) => Some(opened),
                Err(reason) => {
                    crate::say::alarm(&format!("E\tstate_history\t{} cannot be used, state is kept for the head block only: {}", config.state_directory, reason));
                    None
                }
            }
        };
        let (past, keeper) = past.map_or((None, None), |(past, keeper)| (Some(past), Some(keeper)));
        let mut stored = None;
        if let Some((archive, _)) = &shelves {
            history.above_disk(Arc::clone(&archive.settled), initial.number);
            stored = archive.header_of(initial.number, &initial.hash);
            head = head.or(stored.as_ref().and_then(|header| node::parse_header(header.as_slice())));
        }
        if let Some(header) = initial.header_rlp.filter(|_| stored.is_none()) {
            let receipts = (initial.number == 0).then(Vec::new);
            let (raw, deposits) = initial.body.map_or_else(Default::default, |body| (body.raw, body.deposits));
            let raws = node::transactions_of(&raw).unwrap_or_default();
            let mut tx_hashes = vec![[0u8; 32]; raws.len()];
            keccak::keccak256_many(raws.as_slice(), tx_hashes.as_mut_slice());
            let beyond = Beyond { withdrawals: history::withdrawals_of(&raw), access_list: Vec::new(), deposits };
            let Inserted { added, ticket, .. } = history.insert(initial.number, initial.hash, header, types::Bundle::gather(raws.iter().copied()), tx_hashes, receipts, None, beyond);
            if let (Some((archive, _)), Some(entry)) = (&shelves, added.filter(|entry| entry.is_whole())) {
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
            references: if network.is_ethereum() && past.is_some() { Some(Arc::default()) } else { None },
            version: lookout.version(),
            hashes: seen_hashes(&hashes, initial.number),
        };
        let (archive, shelves) = shelves.map_or((None, None), |(archive, shelves)| (Some(archive), Some(shelves)));
        let shared = Arc::new(Shared {
            network,
            reader: TailReader::new(snapshot),
            lookout,
            published: RwLock::new(Arc::new(published)),
            history: RwLock::new(history),
            archive: archive.clone(),
            past: past.clone(),
            feed: Arc::new(Mutex::new(Feed::new())),
            most_bytes: config.max_response_bytes,
            block_running: AtomicBool::new(false),
            traces: Traces::default(),
            pool: OnceLock::new(),
        });

        let mut server = http::Server::new(http::DEFAULT_MAX_CONNECTIONS, serving_memory(&config));
        let policy = Policy {
            scope: if network.is_ethereum() { Scope::Ethereum } else { Scope::Public },
            service: http::Service::Rpc(config.cors),
            limits: http::Limits { max_body_bytes: config.max_body_bytes, ..http::PUBLIC_LIMITS },
            max_response_bytes: config.max_response_bytes,
            patience_millis: config.idle_timeout_secs.saturating_mul(1000),
        };
        if let Some((ip, wanted)) = config.listen {
            let port = server.listen(ip, wanted, policy).map_err(|errno| format!("--rpc-listen Io({})", errno.0))?;
            news!("I\trpc\tlistening\t{}", place(ip, port));
        }

        let completed = CompletedQueue::new("rpc")?;
        let stopping = Arc::new(AtomicBool::new(false));
        let behind = Arc::new(Behind::default());
        let (updates, inbox) = mpsc::channel::<Update>();
        let updater = Updater {
            shared: Arc::clone(&shared),
            tail,
            hashes,
            behind: Arc::clone(&behind),
            completed: Arc::clone(&completed),
            skipped: false,
        };
        let (updater_stopping, lost) = (Arc::clone(&stopping), Arc::clone(&stopping));
        let updating = spawn("rpc-updater", move || {
            crate::halt::survive(Box::new(move |reason| give_up(&lost, reason)));
            updater.run(inbox, updater_stopping)
        })?;

        let mut scribes = Vec::new();
        let pressings: Vec<Pressing> = archive.iter().map(Archive::pressing).chain(past.iter().map(Past::pressing)).collect();
        scribes.push(spawn("history-press", move || {
            crate::halt::survive(Box::new(|reason| crate::say::alarm(&format!("E\thistory\t{}: nothing is made smaller until the next start", reason))));
            archive::run_presses(pressings);
        })?);
        if let (Some(archive), Some(shelves)) = (archive, shelves) {
            scribes.push(spawn_scribe("rpc_history", "no more blocks are written until the next start", archive, Archive::abandon, |archive| archive.run(shelves))?);
        }
        if let (Some(past), Some(keeper)) = (past, keeper) {
            scribes.push(spawn_scribe("state_history", "older state given up until the next start", past, Past::abandon, |past| past.run(keeper))?);
        }

        let (queue, line) = mpsc::sync_channel(MOST_QUEUED);
        let crew = Crew { shared: Arc::clone(&shared), queue: Arc::new(Mutex::new(line)), completed: Arc::clone(&completed), stopping: Arc::clone(&stopping), lost_workers: Arc::default(), nice: SERVING_NICE };
        let desk = RpcDesk::new(&crew, queue, None, config.max_batch_calls.max(1));
        let mut threads = vec![updating];
        threads.extend(crew.attend(["rpc-worker", "rpc-io"], config.workers.max(1), server, desk)?);

        let (hook, hook_stopping) = (updates.clone(), Arc::clone(&stopping));
        store.set_checkpoint_hook(Some(Arc::new(move |event| {
            if !hook_stopping.load(Ordering::Acquire) {
                let _ = hook.send(Update::Checkpoint(event));
            }
        })));
        Ok(RpcService { shared, updates, behind, stopping, completed, threads, scribes })
    }

    pub fn open_engine(&mut self, ip: [u8; 4], port: u16, secret: [u8; 32], door: Door) -> Result<u16, String> {
        let mut server = http::Server::new(ENGINE_CONNECTIONS, ENGINE_MEMORY);
        let policy = Policy { scope: Scope::EthereumEngine, ..Policy::engine(secret, http::Limits { max_body_bytes: ENGINE_BODY, ..http::DEFAULT_LIMITS }) };
        let port = server.listen(ip, port, policy).map_err(|errno| format!("--engine-port Io({})", errno.0))?;
        let (queue, line) = mpsc::sync_channel(MOST_QUEUED);
        let crew = Crew { shared: Arc::clone(&self.shared), queue: Arc::new(Mutex::new(line)), completed: CompletedQueue::new("engine")?, stopping: Arc::clone(&self.stopping), lost_workers: Arc::default(), nice: 0 };
        let desk = RpcDesk::new(&crew, queue, Some(door), rpc::MAX_BATCH_CALLS);
        self.threads.extend(crew.attend(["engine-reads", "engine-io"], ENGINE_READERS, server, desk)?);
        Ok(port)
    }

    pub fn open_pool(&mut self, config: &'static chainspec::EthereumConfig, limits: txpool::Limits, header: Vec<u8>) -> Result<Arc<PoolSide>, String> {
        let side = PoolSide::start(&self.shared, config, limits, header)?;
        self.shared.pool.set(Arc::clone(&side)).map_err(|_| String::from("the pool is open already"))?;
        Ok(side)
    }

    pub fn block_running(&self) -> BlockRunning {
        self.shared.block_running.store(true, Ordering::Relaxed);
        BlockRunning(Arc::clone(&self.shared))
    }

    pub fn lags(&self) -> bool {
        let queued = self.behind.bytes.load(Ordering::Acquire);
        self.shared.archive.as_ref().is_some_and(|archive| archive.lags(queued)) || self.shared.past.as_ref().is_some_and(|past| past.lags(queued))
    }

    pub fn commit(&self, blocks: Vec<CommittedBlock>, commit: Commit) {
        let bytes = commit.record.len() + olds_bytes(&commit.olds) + blocks.iter().map(CommittedBlock::bytes).sum::<usize>();
        let behind = &self.behind;
        if behind.blocks.load(Ordering::Acquire) >= MOST_BEHIND || behind.bytes.load(Ordering::Acquire).saturating_add(bytes) > MOST_BYTES_BEHIND {
            return blocks.iter().for_each(|block| self.send(Update::Skipped(block.header.number, block.hash)));
        }
        behind.blocks.fetch_add(blocks.len(), Ordering::AcqRel);
        behind.bytes.fetch_add(bytes, Ordering::AcqRel);
        self.send(Update::Blocks(blocks, Box::new(commit), bytes));
    }

    pub fn worker(&self) -> Worker {
        Worker::new(Arc::clone(&self.shared))
    }

    pub fn number_by_hash(&self, hash: &B256) -> Option<u64> {
        self.shared.blocks().number_by_hash(hash)
    }

    pub fn hash_at(&self, number: u64) -> Option<B256> {
        self.shared.blocks().hash_of(number).ok()?
    }

    pub fn header_bytes(&self, number: u64, hash: &B256) -> Option<Vec<u8>> {
        self.shared.blocks().header_bytes(number, hash)
    }

    pub fn keeps_state(&self) -> bool {
        self.shared.past.is_some()
    }

    pub fn serving(&self) -> Arc<Shared> {
        Arc::clone(&self.shared)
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
                vec![keccak::keccak256(&[0x02u8, 0xc0])],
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
        let added = history.insert(number, hash, header, txs, tx_hashes, Some(receipts), None, Beyond::default()).added;
        added.expect("test entry")
    }
}
