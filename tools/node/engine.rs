use std::collections::VecDeque;

use keyed::HashMap;

use engine::EnvelopeVersion;
use engine::PayloadStatus;
use engine::Status;
use evm::Address;
use evm::B256;
use node::ExecHeader;
use payload::Payload;
use payload::Version;
use rpc::Handler;
use rpc::Reply;
use rpc::Request;

use builder::Cumulative;

use crate::CoilRun;

const CLIENT: &[u8] = b"sidewinder";
const CANYON_DENOMINATOR: u32 = 250;
const CANYON_ELASTICITY: u32 = 6;
const SERVER_ERROR: i32 = -32000;
const STATE_LOST: &[u8] = b"state root store failed";

enum Answer {
    Gas(u64),
    Output(Vec<u8>),
    Reverted(Vec<u8>),
    Failed(String),
    Rejected(executor::TxError),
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

fn run_simulation<B: node::Backing>(chain: &chainspec::ChainConfig, overlay: node::Overlay<B>, natives: &crate::Natives, block: evm::BlockEnv, simulation: &executor::Simulation, call_gas: Option<u64>, estimate: bool) -> Result<(Answer, node::Overlay<B>), Reply<'static>> {
    let mut simulator = match executor::Simulator::new(chain, overlay, natives, block) {
        Ok(simulator) => simulator,
        Err(_) => return Err(Reply::Error { code: SERVER_ERROR, message: b"unsupported fork" }),
    };
    let answer = if estimate {
        match simulator.estimate(simulation, call_gas) {
            Ok(executor::Estimate::Gas(gas)) => Answer::Gas(gas),
            Ok(executor::Estimate::Revert(output)) => Answer::Reverted(output),
            Ok(executor::Estimate::Halt { reason: _, limit }) => Answer::Failed(format!("gas required exceeds allowance ({})", limit)),
            Err(error) => Answer::Rejected(error),
        }
    } else {
        let cap = simulator.gas_cap();
        let gas = match call_gas {
            Some(gas) if gas < cap => gas,
            _ => cap,
        };
        match simulator.run(simulation, gas) {
            Ok(executor::Simulated::Success { gas_used: _, refund: _, output }) => Answer::Output(output),
            Ok(executor::Simulated::Revert { gas_used: _, output }) => Answer::Reverted(output),
            Ok(executor::Simulated::Halt { reason: evm::HaltReason::OutOfGas }) => Answer::Failed(String::from("out of gas")),
            Ok(executor::Simulated::Halt { reason }) => Answer::Failed(format!("execution halted: {:?}", reason)),
            Err(error) => Answer::Rejected(error),
        }
    };
    Ok((answer, simulator.into_db()))
}
const REORG_DEPTH: usize = 64;
const IDLE_BUDGET_NS: u64 = 4_000_000;
const SUGGESTED_TIP: u64 = 1_000_000;
const MOST_LOG_BLOCKS: u64 = 1_000;
const MOST_LOGS: usize = 10_000;
const WARM_INTERVAL_NS: u64 = 10_000_000;
const HOLD_AFTER_CLOSE_NS: u64 = 20_000_000;
const SPIN_READS_NS: u64 = 300_000;
const HALT_GRACE_NS: u64 = 200_000_000;
const HOLD_AFTER_IMPORT_NS: u64 = 1_000_000;
const FORKCHOICE_WAIT_NS: u64 = 2_000_000;

struct Built {
    receipts: Vec<crate::history::Receipt>,
    header: builder::BuiltHeader,
    body: Option<(Vec<u8>, Vec<(usize, usize)>)>,
    block_value: [u8; 32],
    parent_beacon_block_root: [u8; 32],
    hash: B256,
    state: Option<Cumulative>,
    ssz: Vec<u8>,
    rendered: Vec<u8>,
    rendered_hash: Option<B256>,
    continuation: Option<builder::Continuation>,
    reseals: u32,
    count: usize,
    publisher: Option<front::Publisher>,
}

fn cut<'b>(bytes: &'b [u8], spans: &[(usize, usize)]) -> Result<Vec<&'b [u8]>, String> {
    let parts: Option<Vec<&[u8]>> = spans.iter().map(|(at, len)| bytes.get(*at..*at + *len)).collect();
    parts.ok_or_else(|| "a transaction reaches past the body".to_string())
}

impl Built {
    fn render(&mut self) -> Result<(), String> {
        if self.rendered_hash == Some(self.hash) {
            return Ok(());
        }
        let (bytes, spans) = match (&self.body, &self.continuation) {
            (Some((bytes, spans)), _) => (bytes, spans),
            (None, Some(continuation)) => (&continuation.transaction_bytes, &continuation.transaction_spans),
            (None, None) => return Err("payload has no body".to_string()),
        };
        let transactions = cut(bytes, spans)?;
        self.ssz.clear();
        if let Err(error) = payload::encode_payload(Version::V4, &self.header.header(), &self.hash, transactions.as_slice(), &mut self.ssz) {
            return Err(format!("encode payload {:?}", error));
        }
        self.rendered = render_envelope(self.ssz.as_slice(), self.block_value, self.parent_beacon_block_root);
        self.rendered_hash = Some(self.hash);
        Ok(())
    }

    fn freeze(&mut self, mut continuation: builder::Continuation) {
        let mut spans = std::mem::take(&mut continuation.transaction_spans);
        let mut bytes = std::mem::take(&mut continuation.transaction_bytes);
        spans.truncate(self.count);
        bytes.truncate(spans.last().map(|(at, len)| at + len).unwrap_or(0));
        self.body = Some((bytes, spans));
        self.continuation = None;
    }

    fn holds(&self, payload: &Payload) -> bool {
        let (bytes, spans) = match (&self.body, &self.continuation) {
            (Some((bytes, spans)), _) => (bytes, spans),
            (None, Some(continuation)) => (&continuation.transaction_bytes, &continuation.transaction_spans),
            (None, None) => return false,
        };
        spans.len() == payload.transaction_count() && spans.iter().enumerate().all(|(index, (at, len))| payload.transaction(index).is_some_and(|raw| bytes.get(*at..*at + *len) == Some(raw)))
    }

    fn track(&self) -> Option<std::sync::Arc<front::Track>> {
        self.publisher.as_ref().map(|publisher| publisher.track().clone())
    }
}

fn closed(track: &Option<std::sync::Arc<front::Track>>) -> bool {
    match track {
        Some(track) => track.closed().is_some(),
        None => false,
    }
}

#[derive(Clone)]
enum Stop {
    Never,
    Closed(std::sync::Arc<front::Track>),
    Asked(std::sync::Arc<front::Asked>),
}

impl Stop {
    fn armed(&self) -> bool {
        !matches!(self, Stop::Never)
    }

    fn now(&self) -> bool {
        match self {
            Stop::Never => false,
            Stop::Closed(track) => track.closed().is_some(),
            Stop::Asked(asked) => asked.waiting(),
        }
    }
}

fn pause(since: u64) {
    if crate::now_ns() - since < SPIN_READS_NS {
        for _ in 0..64 {
            std::hint::spin_loop();
        }
    } else {
        std::thread::sleep(std::time::Duration::from_micros(20));
    }
}

struct Watched<'a> {
    inner: follow::CoilSource<'a>,
    stop: Stop,
    parked: std::sync::Arc<sched::Parked>,
    cancelled: bool,
    waiting_since: u64,
}

impl<'a> Watched<'a> {
    fn new(inner: follow::CoilSource<'a>, stop: &Stop, parked: &std::sync::Arc<sched::Parked>) -> Watched<'a> {
        Watched { inner, stop: stop.clone(), parked: parked.clone(), cancelled: false, waiting_since: 0 }
    }
}

impl<'a> sched::Source for Watched<'a> {
    fn account(&mut self, address: &Address) -> sched::Fetch<Option<Option<evm::AccountInfo>>> {
        self.inner.account(address)
    }

    fn storage(&mut self, address: &Address, slot: &u256::U256) -> sched::Fetch<Option<u256::U256>> {
        self.inner.storage(address, slot)
    }

    fn code(&mut self, code_hash: &B256) -> sched::Fetch<Option<Vec<u8>>> {
        self.inner.code(code_hash)
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.inner.block_hash(number)
    }

    fn progress(&mut self, wait: bool) -> bool {
        if !self.stop.armed() {
            return self.inner.progress(wait);
        }
        if !self.cancelled && self.stop.now() {
            self.cancelled = true;
            self.parked.set_cutoff(1);
            self.parked.wake();
        }
        let landed = self.inner.progress(false);
        if landed || !wait {
            self.waiting_since = 0;
            return landed;
        }
        if self.waiting_since == 0 {
            self.waiting_since = crate::now_ns();
        }
        pause(self.waiting_since);
        false
    }

    fn landed(&mut self, tokens: &mut Vec<u64>) -> bool {
        self.inner.landed(tokens)
    }

    fn heeds_writes(&self) -> bool {
        self.inner.heeds_writes()
    }

    fn written(&mut self, touches: &mut Vec<follow::Touch>) {
        self.inner.written(touches);
    }

    fn chores(&mut self) -> bool {
        self.inner.chores()
    }

    fn lend(&mut self) -> Option<std::sync::Arc<dyn sched::Lens>> {
        self.inner.lend()
    }

    fn starving(&mut self) -> bool {
        self.inner.starving()
    }

    fn recall(&mut self) {
        self.inner.recall();
    }
}

struct SettledBacking<'a, S> {
    settled: &'a sched::Settled<'a, S>,
    source: &'a std::cell::RefCell<S>,
    stop: Stop,
    failed: bool,
    abandoned: bool,
}

impl<'a, S: sched::Source> SettledBacking<'a, S> {
    fn arrives<T>(&mut self, fetch: impl Fn(&mut S) -> sched::Fetch<T>) -> bool {
        if !self.stop.armed() {
            return true;
        }
        loop {
            if self.abandoned {
                return false;
            }
            let mut source = self.source.borrow_mut();
            if let sched::Fetch::Ready(_) = fetch(&mut *source) {
                return true;
            }
            let _ = source.progress(true);
            self.abandoned = self.stop.now();
        }
    }

    fn missed(&mut self) {
        if !self.abandoned {
            self.failed = true;
        }
    }
}

impl<'a, S: sched::Source> node::Backing for SettledBacking<'a, S> {
    fn account(&mut self, address: &Address) -> Option<evm::AccountInfo> {
        let found = if self.arrives(|source| source.account(address)) { sched::StateReader::account(self.settled, address) } else { None };
        found.unwrap_or_else(|| {
            self.missed();
            None
        })
    }

    fn storage(&mut self, address: &Address, slot: &u256::U256) -> u256::U256 {
        let found = if self.arrives(|source| source.storage(address, slot)) { sched::StateReader::storage(self.settled, address, slot) } else { None };
        found.unwrap_or_else(|| {
            self.missed();
            u256::U256::ZERO
        })
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        let found = if self.arrives(|source| source.code(code_hash)) { sched::StateReader::code(self.settled, code_hash) } else { None };
        found.unwrap_or_else(|| {
            self.missed();
            Vec::new()
        })
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match sched::StateReader::block_hash(self.settled, number) {
            Some(hash) => hash,
            None => {
                self.missed();
                [0u8; 32]
            }
        }
    }
}

struct ResealSpeculator<'a, S> {
    crew: &'a sched::Crew<sched::Parked, sched::OwnedNatives<crate::Natives>>,
    source: &'a std::cell::RefCell<S>,
    natives: crate::Natives,
    workers: usize,
    budget_percent: u64,
    budget_ns: u64,
    overlay: &'a [executor::AccountWrite],
}

impl<'a, D: evm::Database, M: evm::NativeSet, S: sched::Source> builder::Speculator<D, M> for ResealSpeculator<'a, S> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        gas_remaining.saturating_mul(self.budget_percent) / 100
    }

    fn speculate(&self, executor: &mut executor::BlockExecutor<'_, D, M>, transactions: &[&[u8]], senders: &[Address], stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        let bodies: std::sync::Arc<Vec<Vec<u8>>> = std::sync::Arc::new(transactions.iter().map(|body| body.to_vec()).collect());
        let mut server = sched::Server { parked: self.crew.base(), source: self.source };
        let deadline = if self.budget_ns == 0 { 0 } else { crate::now_ns() + self.budget_ns };
        self.crew.base().set_cutoff(deadline);
        let (speculations, report) = self.crew.speculate(executor.context(), sched::OwnedNatives { natives: self.natives.clone() }, self.overlay, &[], &bodies, Some(senders), Vec::new(), deadline, self.workers, &mut server, None);
        self.crew.base().set_cutoff(0);
        stats.workers = report.workers;
        stats.executions = report.executions;
        stats.aborts = report.aborts;
        stats.suspensions = report.suspensions;
        stats.tainted = report.tainted;
        speculations
    }
}

struct Preemptible<P> {
    inner: P,
    stop: Stop,
}

impl<D: evm::Database, M: evm::NativeSet, P: builder::Speculator<D, M>> builder::Speculator<D, M> for Preemptible<P> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        self.inner.budget(gas_remaining)
    }

    fn speculate(&self, executor: &mut executor::BlockExecutor<'_, D, M>, transactions: &[&[u8]], senders: &[Address], stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        if self.stop.now() {
            return transactions.iter().map(|_| None).collect();
        }
        self.inner.speculate(executor, transactions, senders, stats)
    }
}

fn touches_of(speculation: &executor::Speculation) -> Vec<follow::Touch> {
    let mut touches: Vec<follow::Touch> = Vec::new();
    follow::root_touches(speculation, &mut touches);
    touches
}

struct RootsWarm<'a, 'b, P> {
    inner: Preemptible<P>,
    source: &'a std::cell::RefCell<Watched<'b>>,
    roots: &'a rootd::RootState,
    warmth: std::cell::RefCell<&'a mut follow::Warmth>,
    budget_ns: u64,
    cold: std::cell::Cell<usize>,
}

impl<'a, 'b, D: evm::Database, M: evm::NativeSet, P: builder::Speculator<D, M>> builder::Speculator<D, M> for RootsWarm<'a, 'b, P> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        builder::Speculator::<D, M>::budget(&self.inner.inner, gas_remaining)
    }

    fn speculate(&self, executor: &mut executor::BlockExecutor<'_, D, M>, transactions: &[&[u8]], senders: &[Address], stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        let speculations = self.inner.speculate(executor, transactions, senders, stats);
        let touches: Vec<Option<Vec<follow::Touch>>> = speculations.iter().map(|speculation| speculation.as_ref().map(touches_of)).collect();
        let ready = touches.iter().flatten().count();
        let since = crate::now_ns();
        let warm: Vec<bool> = loop {
            if self.inner.stop.now() {
                return transactions.iter().map(|_| None).collect();
            }
            let mut source = self.source.borrow_mut();
            let warm: Vec<bool> = touches
                .iter()
                .map(|touches| match touches {
                    Some(touches) => source.inner.warm_roots(self.roots, &mut self.warmth.borrow_mut(), touches.as_slice()),
                    None => false,
                })
                .collect();
            if ready == 0 || warm.contains(&true) || crate::now_ns() - since > self.budget_ns {
                break warm;
            }
            let _ = sched::Source::progress(&mut *source, false);
            drop(source);
            pause(since);
        };
        self.cold.set(ready - warm.iter().filter(|warm| **warm).count());
        speculations.into_iter().zip(warm).map(|(speculation, warm)| if warm { speculation } else { None }).collect()
    }
}

struct Detached;

impl node::Backing for Detached {
    fn account(&mut self, _address: &Address) -> Option<evm::AccountInfo> {
        None
    }

    fn storage(&mut self, _address: &Address, _slot: &u256::U256) -> u256::U256 {
        u256::U256::ZERO
    }

    fn code(&mut self, _code_hash: &B256) -> Vec<u8> {
        Vec::new()
    }

    fn block_hash(&mut self, _number: u64) -> B256 {
        [0u8; 32]
    }
}

fn render_envelope(ssz: &[u8], block_value: [u8; 32], parent_beacon_block_root: [u8; 32]) -> Vec<u8> {
    match Payload::decode(Version::V4, ssz) {
        Ok(payload) => {
            let mut writer = json::Writer::new();
            engine::write_envelope(&mut writer, &engine::Envelope { version: EnvelopeVersion::V4, payload, block_value, should_override_builder: false, parent_beacon_block_root, execution_requests: &[] });
            writer.into_bytes()
        }
        Err(_) => Vec::new(),
    }
}

enum Resealed {
    Done,
    Rebuild,
    Closed(&'static str),
}

fn seal_of(header: &builder::BuiltHeader, hash: B256, block_value: [u8; 32], restart: bool, before: usize, bytes: &[u8], spans: &[(usize, usize)]) -> Result<front::Seal, String> {
    let added = cut(bytes, spans)?;
    match front::Seal::new(&header.header(), hash, block_value, restart, before, added.as_slice()) {
        Ok(seal) => Ok(seal),
        Err(error) => Err(format!("encode payload {:?}", error)),
    }
}

fn admission(raw: &[u8], sender: Option<Address>, law: &txpool::Law) -> front::Admission {
    match txpool::vet_rollup(raw.to_vec(), sender, law) {
        Ok(tx) => {
            let target = types::decode(raw).ok().and_then(|tx| tx.to);
            let mut keys = [[0u8; 32]; 2];
            keccak::keccak256_many(&[tx.sender.as_slice(), target.unwrap_or_default().as_slice()], &mut keys);
            Ok(front::Admitted { tx: std::sync::Arc::new(tx), sender_key: keys[0], target_key: target.map(|_| keys[1]) })
        }
        Err(refusal) => Err(refusal.text().to_string()),
    }
}

pub struct Recoverer {
    law: std::sync::Arc<std::sync::Mutex<txpool::Law>>,
}

impl Recoverer {
    pub fn new(law: std::sync::Arc<std::sync::Mutex<txpool::Law>>) -> Recoverer {
        Recoverer { law }
    }
}

impl front::Intake for Recoverer {
    fn admit(&self, raws: &[&[u8]], _hashes: &[B256], known: &[Option<Address>]) -> Vec<front::Admission> {
        let law = *self.law.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let unknown: Vec<&[u8]> = raws.iter().zip(known.iter()).filter(|(_, sender)| sender.is_none()).map(|(raw, _)| *raw).collect();
        let mut recovered = executor::recover_senders(unknown.as_slice()).into_iter();
        raws.iter().zip(known.iter()).map(|(raw, sender)| admission(raw, sender.or_else(|| recovered.next().flatten()), &law)).collect()
    }
}

pub fn law_after(chain: &chainspec::ChainConfig, head: &ExecHeader) -> txpool::Law {
    let timestamp = match chain.denim_schedule() {
        Some(schedule) => schedule.timestamp_parts_for_block(head.number + 1).0,
        None => head.timestamp + chain.block_time,
    };
    let fields = chainspec::HeaderFields {
        timestamp: head.timestamp,
        gas_limit: head.gas_limit,
        gas_used: head.gas_used,
        base_fee_per_gas: Some(head.base_fee.low_u64()),
        blob_gas_used: head.blob_gas_used,
        extra_data: head.extra_data.as_slice(),
    };
    let base_fee = chain.next_base_fee(&fields, timestamp).unwrap_or(head.base_fee.low_u64());
    crate::base_pool::law_for(chain, timestamp, head.gas_limit, base_fee)
}

pub fn attend(mut server: rpcserver::Server, mut desk: front::Front<Recoverer>) {
    let mut halted_at = 0u64;
    loop {
        let timeout = desk.timeout_millis();
        if let Err(error) = server.poll_desk(&mut desk, timeout) {
            eprintln!("front poll {:?}", error);
            break;
        }
        if desk.halted() {
            let now = crate::now_ns();
            if halted_at == 0 {
                halted_at = now;
            }
            if now - halted_at > HALT_GRACE_NS {
                break;
            }
        }
    }
    server.shutdown();
}

struct Sealed {
    id: [u8; 8],
    hash: B256,
    number: u64,
    prior: B256,
    root: B256,
    places: keyed::HashMap<B256, B256>,
}

impl Sealed {
    fn note(&mut self, changes: &coil::ChangeSet) {
        for change in changes.accounts.iter() {
            if let Some(value) = &change.value {
                self.places.insert(change.key, value.storage_root);
            }
        }
    }
}

enum Checked {
    Built(Cumulative, Sealed),
    Executed(crate::Matched),
}

struct Landing {
    block: Block,
    checked: Checked,
    tx_hashes: Vec<B256>,
    receipts: Vec<crate::history::Receipt>,
    started: u64,
    admitted: u64,
    chosen: bool,
    recover_nanos: u64,
}

struct Open {
    id: [u8; 8],
    attributes: engine::PayloadAttributes,
    retry: builder::Retry,
}

struct Block {
    header: ExecHeader,
    header_rlp: Vec<u8>,
    hash: B256,
    transactions: types::Bundle,
}

pub struct Settings {
    pub workers: usize,
    pub budget_percent: u64,
    pub order: builder::PlanOrder,
    pub inclusion: builder::Inclusion,
    pub reseal_ms: u64,
    pub reseal_txs: u64,
    pub reseal_budget_us: u64,
    pub pool: txpool::Limits,
}

pub struct Storage {
    pub archive: Option<std::sync::Arc<crate::archive::Archive>>,
    pub head_on_disk: bool,
    pub head_body: Vec<u8>,
    pub past: Option<std::sync::Arc<crate::past::Past>>,
    pub history_blocks: usize,
    pub history_bytes: usize,
}

struct Moment {
    number: u64,
    hash: B256,
    chart: std::sync::Arc<annals::Chart>,
}

struct PastBacking<'a> {
    store: &'a mut coil::Store,
    hashes: &'a HashMap<u64, B256>,
    history: &'a std::sync::RwLock<crate::history::History>,
    disk: Option<&'a ledger::Ledger>,
    marks: crate::history::Marks,
    moment: &'a Moment,
    header: &'a ExecHeader,
    scratch: Vec<u8>,
    failure: Option<i32>,
}

impl<'a> node::Backing for PastBacking<'a> {
    fn account(&mut self, address: &Address) -> Option<evm::AccountInfo> {
        let key = keccak::keccak256_20(address);
        match self.moment.chart.find(&annals::ACCOUNTS, &key, self.moment.number, &mut self.scratch) {
            Ok(Some(bytes)) => match crate::past::account_in(&bytes) {
                Some(info) => return info,
                None => {
                    self.failure = Some(SERVER_ERROR);
                    return None;
                }
            },
            Ok(None) => {}
            Err(_) => {
                self.failure = Some(SERVER_ERROR);
                return None;
            }
        }
        match self.store.account(address) {
            Ok(Some(value)) => Some(evm::AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash }),
            Ok(None) => None,
            Err(_) => {
                self.failure = Some(SERVER_ERROR);
                None
            }
        }
    }

    fn storage(&mut self, address: &Address, slot: &u256::U256) -> u256::U256 {
        let key = slot.to_be_bytes();
        let trie = keccak::keccak256_20(address);
        let path = keccak::keccak256_32(&key);
        match self.moment.chart.find(&trie, &path, self.moment.number, &mut self.scratch) {
            Ok(Some(bytes)) => match crate::past::word_in(&bytes) {
                Some(word) => return word,
                None => {
                    self.failure = Some(SERVER_ERROR);
                    return u256::U256::ZERO;
                }
            },
            Ok(None) => {}
            Err(_) => {
                self.failure = Some(SERVER_ERROR);
                return u256::U256::ZERO;
            }
        }
        match self.store.storage(address, &key) {
            Ok(value) => value,
            Err(_) => {
                self.failure = Some(SERVER_ERROR);
                u256::U256::ZERO
            }
        }
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        if *code_hash == evm::KECCAK_EMPTY {
            return Vec::new();
        }
        let mut out = Vec::new();
        match self.store.code(code_hash, &mut out) {
            Ok(true) => out,
            _ => {
                self.failure = Some(SERVER_ERROR);
                Vec::new()
            }
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        if self.header.number == number + 1 {
            return self.header.parent_hash;
        }
        match self.moment.chart.hash_of(number) {
            Ok(Some(hash)) => return hash,
            Ok(None) => {}
            Err(_) => {
                self.failure = Some(SERVER_ERROR);
                return [0u8; 32];
            }
        }
        if let Some(hash) = self.hashes.get(&number) {
            return *hash;
        }
        let marks = crate::history::Marks { head: self.marks.head, safe: self.marks.safe, finalized: self.marks.finalized };
        let chronicle = crate::history::Chronicle { history: self.history, disk: self.disk, marks };
        match chronicle.hash_of(number) {
            Ok(Some(hash)) => hash,
            Ok(None) => {
                self.failure = Some(crate::history::PRUNED);
                [0u8; 32]
            }
            Err(_) => {
                self.failure = Some(SERVER_ERROR);
                [0u8; 32]
            }
        }
    }
}

pub struct Engine<'r> {
    run: &'r mut CoilRun,
    chain: &'static chainspec::ChainConfig,
    settings: Settings,
    head: ExecHeader,
    head_hash: B256,
    payloads: HashMap<[u8; 8], Built>,
    pool: crate::base_pool::Rollup,
    warmed: u64,
    system: Vec<u8>,
    error: Vec<u8>,
    stash: crate::ShadowStash,
    sealed: Option<Sealed>,
    landing: Option<Landing>,
    canon: VecDeque<Block>,
    base: (B256, ExecHeader),
    side: HashMap<B256, Block>,
    guessed: Vec<Vec<u8>>,
    open: Option<Open>,
    history: std::sync::RwLock<crate::history::History>,
    archive: Option<std::sync::Arc<crate::archive::Archive>>,
    past: Option<std::sync::Arc<crate::past::Past>>,
    deferred: Option<([u8; 8], engine::PayloadAttributes, Option<front::Publisher>)>,
    outbox: front::Outbox,
    asked: std::sync::Arc<front::Asked>,
    warmth: follow::Warmth,
    hold_until: u64,
    interrupted: &'static str,
    retreat_nanos: u64,
    layer: Option<node::Overlay<Detached>>,
    warm_started: u64,
    roll: Option<std::sync::Arc<executor::Roll>>,
}

fn roll_over(transactions: &types::Bundle, gas_used: u64) -> executor::Roll {
    let roll = executor::Roll::new(transactions.clone(), gas_used);
    let threads = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1).min(roll.slices());
    std::thread::scope(|scope| {
        for _ in 1..threads {
            let _ = std::thread::Builder::new().spawn_scoped(scope, || roll.work());
        }
        roll.work();
    });
    roll
}

pub fn block_body(transactions: &[&[u8]]) -> Vec<u8> {
    let mut list: Vec<u8> = Vec::new();
    for raw in transactions.iter() {
        if raw.first().is_some_and(|first| *first >= 0xc0) {
            list.extend_from_slice(raw);
        } else {
            rlp::encode_bytes(&mut list, raw);
        }
    }
    let mut payload: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut payload, list.len());
    payload.extend_from_slice(&list);
    payload.push(0xc0);
    payload.push(0xc0);
    let mut body: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut body, payload.len());
    body.extend_from_slice(&payload);
    body
}

fn decode_block(submitted: &engine::NewPayloadRequest, payload: &Payload, header: &types::Header) -> Result<Block, String> {
    let mut raw: Vec<u8> = Vec::new();
    header.encode(&mut raw);
    let parsed = match node::parse_header(raw.as_slice()) {
        Some(parsed) => parsed,
        None => return Err("header parse".to_string()),
    };
    let transactions = types::Bundle::new(submitted.ssz.clone(), payload.transaction_ranges());
    Ok(Block { header: parsed, header_rlp: raw, hash: payload.block_hash(), transactions })
}

fn sequencer_list(attributes: &engine::PayloadAttributes) -> Result<Vec<&[u8]>, String> {
    let mut sequencer: Vec<&[u8]> = Vec::new();
    if let Some(list) = &attributes.transactions {
        let mut index: usize = 0;
        while index < list.len() {
            match list.get(index) {
                Some(raw) => sequencer.push(raw),
                None => return Err("attributes transaction".to_string()),
            }
            index += 1;
        }
    }
    Ok(sequencer)
}

fn slot_attributes<'a>(head: &ExecHeader, attributes: &engine::PayloadAttributes, sequencer: &'a [&'a [u8]]) -> builder::PayloadAttributes<'a> {
    let (denominator, elasticity) = match attributes.eip1559_params {
        Some(params) if params != [0u8; 8] => (u32::from_be_bytes([params[0], params[1], params[2], params[3]]), u32::from_be_bytes([params[4], params[5], params[6], params[7]])),
        _ => (CANYON_DENOMINATOR, CANYON_ELASTICITY),
    };
    builder::PayloadAttributes {
        timestamp: attributes.timestamp,
        prev_randao: attributes.prev_randao,
        fee_recipient: attributes.suggested_fee_recipient,
        gas_limit: attributes.gas_limit.unwrap_or(head.gas_limit),
        eip1559_denominator: denominator,
        eip1559_elasticity: elasticity,
        min_base_fee: attributes.min_base_fee.unwrap_or(0),
        parent_beacon_block_root: attributes.parent_beacon_block_root,
        sequencer_transactions: sequencer,
        no_tx_pool: attributes.no_tx_pool.unwrap_or(false),
    }
}

fn status<'a>(status: Status, latest_valid_hash: Option<[u8; 32]>, validation_error: Option<&'a [u8]>) -> PayloadStatus<'a> {
    PayloadStatus { status, latest_valid_hash, validation_error }
}

struct Budget {
    workers: usize,
    percent: u64,
    nanos: u64,
}

fn covered_run(run: &mut CoilRun, warmth: &mut follow::Warmth, chain: &'static chainspec::ChainConfig, budget: Budget, stash: &crate::ShadowStash, natives: &crate::Natives, clock: &crate::ShadowClock, parent: &builder::ParentHeader, attributes: &builder::PayloadAttributes, pool: &mut txpool::Pool, settings: &builder::BuildSettings) -> Result<(builder::Outcome, builder::BuildStats, usize), String> {
    let _reading = run.store.read_undisturbed();
    run.parked.wake();
    run.parked.clear();
    let source = std::cell::RefCell::new(Watched::new(follow::CoilSource::new(&mut run.store, &run.hashes), &Stop::Never, &run.parked));
    let (outcome, stats, cold) = {
        let settled = run.crew.base().settled(&source);
        let crew = follow::CrewSpeculator { crew: &run.crew, source: &source, natives: natives.clone(), workers: budget.workers, budget_percent: budget.percent, budget_ns: budget.nanos };
        let speculator = RootsWarm {
            inner: Preemptible { inner: crate::Keeping { inner: crew, stash }, stop: Stop::Never },
            source: &source,
            roots: &run.roots,
            warmth: std::cell::RefCell::new(warmth),
            budget_ns: 0,
            cold: std::cell::Cell::new(0),
        };
        let db = sched::ReaderDb::new(&settled);
        let result = builder::build_inclusion(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &speculator, builder::Inclusion::Covered);
        (result.outcome, result.stats, speculator.cold.get())
    };
    let mut source = source.into_inner().inner;
    source.finish();
    if let Some(error) = source.failure {
        return Err(format!("covered build store read {:?}", error));
    }
    Ok((outcome, stats, cold))
}

fn warm_run(run: &mut CoilRun, chain: &'static chainspec::ChainConfig, budget: Budget, stash: &crate::ShadowStash, natives: &crate::Natives, clock: &crate::ShadowClock, parent: &builder::ParentHeader, attributes: &builder::PayloadAttributes, pool: &mut txpool::Pool, settings: &builder::BuildSettings, stop: &Stop) -> Result<builder::BuildStats, String> {
    run.parked.wake();
    run.parked.clear();
    let source = std::cell::RefCell::new(Watched::new(follow::CoilSource::new(&mut run.store, &run.hashes), stop, &run.parked));
    let stats = {
        let settled = run.crew.base().settled(&source);
        let crew = follow::CrewSpeculator { crew: &run.crew, source: &source, natives: natives.clone(), workers: budget.workers, budget_percent: budget.percent, budget_ns: budget.nanos };
        let speculator = Preemptible { inner: crate::Keeping { inner: crew, stash }, stop: stop.clone() };
        let db = node::Overlay::new(SettledBacking { settled: &settled, source: &source, stop: stop.clone(), failed: false, abandoned: false });
        let gate = crate::IdleGate { sequencer: std::cell::Cell::new(attributes.sequencer_transactions.len()) };
        builder::build_with(chain, db, natives, &gate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &speculator).stats
    };
    let mut source = source.into_inner().inner;
    source.finish();
    match source.failure {
        Some(error) => Err(format!("warm store read {:?}", error)),
        None => Ok(stats),
    }
}

impl<'r> Engine<'r> {
    pub fn new(run: &'r mut CoilRun, chain: &'static chainspec::ChainConfig, settings: Settings, storage: Storage, head: ExecHeader, head_hash: B256, head_rlp: Vec<u8>, outbox: front::Outbox, asked: std::sync::Arc<front::Asked>, law: std::sync::Arc<std::sync::Mutex<txpool::Law>>) -> Engine<'r> {
        run.parked.set_ahead(run.runahead);
        run.parked.set_scouts(run.scouts > 0);
        let base = (head_hash, head.clone());
        let mut history = crate::history::History::new(storage.history_blocks.max(1), storage.history_bytes);
        if let Some(archive) = &storage.archive {
            history.above_disk(std::sync::Arc::clone(&archive.settled), head.number);
        }
        if !storage.head_on_disk {
            let raws = node::transactions_of(&storage.head_body).unwrap_or_default();
            let mut tx_hashes = vec![[0u8; 32]; raws.len()];
            keccak::keccak256_many(raws.as_slice(), tx_hashes.as_mut_slice());
            let beyond = crate::history::Beyond { withdrawals: crate::history::withdrawals_of(&storage.head_body), access_list: Vec::new() };
            let inserted = history.insert(head.number, head_hash, head_rlp, types::Bundle::gather(raws.iter().copied()), tx_hashes, Vec::new(), None, beyond);
            if let (Some(archive), Some(entry)) = (&storage.archive, inserted.added) {
                if entry.is_whole() {
                    archive.keep(inserted.ticket, entry);
                }
            }
        }
        let pool = crate::base_pool::Rollup::new(law, settings.pool, chain.fork_at(head.timestamp));
        Engine {
            run,
            chain,
            settings,
            head,
            head_hash,
            payloads: HashMap::default(),
            pool,
            warmed: 0,
            system: Vec::new(),
            error: Vec::new(),
            stash: crate::ShadowStash::new(),
            sealed: None,
            canon: VecDeque::new(),
            base,
            side: HashMap::default(),
            guessed: Vec::new(),
            open: None,
            history: std::sync::RwLock::new(history),
            archive: storage.archive,
            past: storage.past,
            deferred: None,
            landing: None,
            outbox,
            asked,
            warmth: follow::Warmth::new(),
            hold_until: 0,
            interrupted: "",
            retreat_nanos: 0,
            layer: None,
            warm_started: 0,
            roll: None,
        }
    }

    pub fn unseal(&mut self) -> Result<(), String> {
        self.land()?;
        let sealed = match self.sealed.take() {
            Some(sealed) => sealed,
            None => return Ok(()),
        };
        match self.payloads.get(&sealed.id).and_then(|built| built.state.as_ref()) {
            Some(state) => crate::roots_revert(self.run, state.diff(), sealed.number - 1, &sealed.prior),
            None => Err("sealed payload lost its state".to_string()),
        }
    }

    fn inclusion(&self) -> builder::Inclusion {
        if self.settings.workers == 0 {
            builder::Inclusion::Exact
        } else {
            self.settings.inclusion
        }
    }

    fn build(&mut self, attributes: &engine::PayloadAttributes, cause: &str, publisher: Option<front::Publisher>, restart: bool) -> Result<([u8; 8], bool), String> {
        let started = crate::now_ns();
        self.unseal()?;
        self.harvest()?;
        let arrivals = self.pool.arrivals;
        self.pool.session = None;
        let sequencer = sequencer_list(attributes)?;
        let filled = !attributes.no_tx_pool.unwrap_or(false);
        let covered = self.inclusion() == builder::Inclusion::Covered && filled;
        let parent = builder::ParentHeader {
            hash: self.head_hash,
            number: self.head.number,
            timestamp: self.head.timestamp,
            gas_limit: self.head.gas_limit,
            gas_used: self.head.gas_used,
            base_fee: Some(self.head.base_fee.low_u64()),
            blob_gas_used: self.head.blob_gas_used,
            extra_data: self.head.extra_data.as_slice(),
        };
        let build_attributes = slot_attributes(&self.head, attributes, sequencer.as_slice());
        let (da_tx, da_block) = self.pool.da();
        let build_settings = builder::BuildSettings { order: self.settings.order, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None, max_da_tx_size: da_tx, max_da_block_size: da_block };
        self.stash.hits.set(0);
        self.stash.unstamped.set(0);
        let clock = crate::ShadowClock { origin: std::time::Instant::now() };
        let natives = crate::natives_for(self.chain, attributes.timestamp);
        let mut cold = 0;
        let (outcome, stats) = if covered {
            let budget = Budget { workers: self.settings.workers, percent: self.settings.budget_percent, nanos: self.settings.reseal_budget_us * 1000 };
            let (outcome, stats, skipped) = covered_run(self.run, &mut self.warmth, self.chain, budget, &self.stash, &natives, &clock, &parent, &build_attributes, &mut self.pool.pool, &build_settings)?;
            cold = skipped;
            (outcome, stats)
        } else {
            crate::shadow_run(self.run, self.chain, &natives, &clock, &parent, &build_attributes, &mut self.pool.pool, &build_settings, self.settings.workers, self.settings.budget_percent, if build_attributes.no_tx_pool { crate::ShadowMode::Reuse } else { crate::ShadowMode::Extend }, &self.stash, 0, 0)?
        };
        let mut built = match outcome {
            builder::Outcome::Sealed(built) => built,
            builder::Outcome::Vetoed { candidate: _, reason } => return Err(format!("vetoed {}", reason.name())),
            builder::Outcome::Failed(error) => return Err(format!("build failed {:?}", error)),
        };
        let executed = crate::now_ns();
        let (state_root, withdrawals_root, rooted, prior, changes) = crate::seal_roots_applied(self.run, &built.state, self.head.number + 1)?;
        let mut sealed = built.header;
        let receipts: Vec<crate::history::Receipt> = built.receipts.iter().map(crate::history::receipt_from_executed).collect();
        let pooled = self.pool.pool.len();
        let holding = self.pool.waiting();
        let deferred = self.pool.pool.deferred() + holding;
        self.pool.doubted.extend(stats.doubted.iter().copied());
        sealed.state_root = state_root;
        sealed.withdrawals_root = withdrawals_root;
        built.header = sealed;
        let hash = sealed.hash();
        let count = built.transaction_count();
        let continuation = if build_attributes.no_tx_pool { None } else { Some(builder::Continuation::start(&mut built, stats.fees)) };
        built.receipts.clear();
        let body = if continuation.is_none() { Some((std::mem::take(&mut built.transaction_bytes), std::mem::take(&mut built.transaction_spans))) } else { None };
        let state = Some(Cumulative::new(built.state));
        let id = engine::payload_id(&self.head_hash, attributes, 3);
        let parent_beacon_block_root = attributes.parent_beacon_block_root.unwrap_or([0u8; 32]);
        let block_value = stats.fees.priority.to_be_bytes();
        self.layer = None;
        let open = continuation.is_some();
        let mut publisher = publisher;
        let mut handed = true;
        if let Some(publisher) = publisher.as_mut() {
            let (bytes, spans) = match (&body, &continuation) {
                (Some((bytes, spans)), _) => (bytes, spans.as_slice()),
                (None, Some(continuation)) => (&continuation.transaction_bytes, continuation.transaction_spans.as_slice()),
                (None, None) => return Err("payload has no body".to_string()),
            };
            let seal = seal_of(&sealed, hash, block_value, restart, 0, bytes, spans)?;
            handed = publisher.publish(seal);
        }
        crate::metrics::PAYLOADS_BUILT.add(1);
        self.payloads.insert(id, Built { receipts, header: sealed, body, block_value, parent_beacon_block_root, hash, state, ssz: Vec::new(), rendered: Vec::new(), rendered_hash: None, continuation, reseals: 0, count, publisher });
        let mut seal = Sealed { id, hash, number: sealed.number, prior, root: state_root, places: keyed::HashMap::default() };
        seal.note(&changes);
        self.sealed = Some(seal);
        let now = crate::now_ns();
        let attempt = builder::Attempt { arrivals, deferred, unfinished: holding > 0 || stats.speculation.unfinished > 0, reads: self.run.store.reads_completed(), progressed: true };
        self.open = if open { Some(Open { id, attributes: attributes.clone(), retry: builder::Retry::after_first(now, &attempt) }) } else { None };
        self.pool.session = if open { Some(id) } else { None };
        println!(
            "E\tbuild\t{}\t0x{}\tcause\t{}\tpool\t{}\ttxs\t{}\tgas\t{}\texec\t{:.3}\troot\t{:.3}\ttotal\t{:.3}\treused\t{}\tplanned\t{}\tcommitted\t{}\tstale\t{}\tunstamped\t{}\tdeferred\t{}\theld\t{}\tcold\t{}",
            sealed.number,
            crate::hex(&hash),
            cause,
            pooled,
            count,
            sealed.gas_used,
            (executed - started) as f64 / 1e6,
            (rooted - executed) as f64 / 1e6,
            (now - started) as f64 / 1e6,
            self.stash.hits.get(),
            stats.speculation.planned,
            stats.speculation.committed,
            stats.speculation.stale,
            self.stash.unstamped.get(),
            stats.deferred,
            holding,
            cold
        );
        Ok((id, handed))
    }

    fn import(&mut self, block: Block) -> Result<(), String> {
        self.admit(block, None)?;
        self.land()
    }

    fn admit(&mut self, block: Block, roll: Option<std::sync::Arc<executor::Roll>>) -> Result<(), String> {
        let started = crate::now_ns();
        if let Some(fault) = node::header_fault(self.chain, &self.head, &block.header_rlp) {
            return Err(format!("header fault {:?}", fault));
        }
        let leading: Vec<&[u8]> = block.transactions.iter().take(2).collect();
        if !derive::base_time_holds(self.chain, block.header.number, &leading) {
            return Err("wrong time deposit".to_string());
        }
        let matched = match &self.sealed {
            Some(sealed) => sealed.hash == block.hash,
            None => false,
        };
        if !matched {
            self.unseal()?;
        }
        let mut reused: Option<Cumulative> = None;
        let mut receipts: Vec<crate::history::Receipt> = Vec::new();
        for built in self.payloads.values_mut() {
            if built.hash == block.hash {
                reused = built.state.take();
                receipts = std::mem::take(&mut built.receipts);
            }
        }
        let landing = match (reused, self.sealed.take()) {
            (Some(state), Some(sealed)) => {
                if let Some(roll) = &roll {
                    roll.dismiss();
                }
                Landing { block, checked: Checked::Built(state, sealed), tx_hashes: Vec::new(), receipts, started, admitted: 0, chosen: false, recover_nanos: 0 }
            }
            (_, sealed) => {
                self.sealed = sealed;
                self.unseal()?;
                self.execute(block, started, roll)?
            }
        };
        self.head = landing.block.header.clone();
        self.head_hash = landing.block.hash;
        self.open = None;
        self.landing = Some(Landing { admitted: crate::now_ns(), ..landing });
        Ok(())
    }

    fn execute(&mut self, block: Block, started: u64, roll: Option<std::sync::Arc<executor::Roll>>) -> Result<Landing, String> {
        let natives = crate::natives_for(self.chain, block.header.timestamp);
        let roll = match roll {
            Some(roll) => roll,
            None => std::sync::Arc::new(roll_over(&block.transactions, block.header.gas_used)),
        };
        let raws: Vec<&[u8]> = block.transactions.iter().collect();
        let _reading = self.run.store.read_undisturbed();
        let (report, checked) = crate::coil_check(self.run, self.chain, &natives, &block.header, &block.hash, node::Body::Listed(raws.as_slice()), executor::Senders::Arriving(&roll)).map_err(crate::Stop::reason)?;
        let matched = match checked {
            Some((_, matched)) => matched,
            None => return Err("block did not verify".to_string()),
        };
        let receipts = report.receipts.into_iter().map(crate::history::receipt_from_summary).collect();
        let tx_hashes = (0..roll.len()).map(|index| roll.hash(index)).collect();
        Ok(Landing { block, checked: Checked::Executed(matched), tx_hashes, receipts, started, admitted: 0, chosen: false, recover_nanos: roll.waited() })
    }

    fn land(&mut self) -> Result<(), String> {
        let Landing { block, checked, mut tx_hashes, receipts, started, admitted, recover_nanos, .. } = match self.landing.take() {
            Some(landing) => landing,
            None => return Ok(()),
        };
        let landing = crate::now_ns();
        self.run.headers.insert(block.header.number, block.header_rlp.clone());
        let mut touched: Vec<(Address, txpool::Account)> = Vec::new();
        let (mode, stored) = match checked {
            Checked::Built(state, sealed) => {
                let diff = state.diff();
                for account in diff.accounts.iter() {
                    if self.pool.pool.sender_of(&account.address).is_some() {
                        touched.push((account.address, crate::base_pool::account_from(&account.info)));
                    }
                }
                for address in diff.destroyed.iter() {
                    if self.pool.pool.sender_of(address).is_some() {
                        touched.push((*address, crate::base_pool::account_of(None)));
                    }
                }
                let natives = crate::natives_for(self.chain, block.header.timestamp);
                let sealed = Some(crate::Rooted::Places { prior: sealed.prior, root: sealed.root, places: sealed.places });
                ("sealed", crate::coil_commit(self.run, self.chain, &natives, &block.header, &block.hash, node::Body::Listed(&[]), executor::Senders::Unknown, &crate::aides::Diff::Ready(&state.diff()), false, landing, sealed, &[]))
            }
            Checked::Executed(matched) => {
                for change in matched.changes.accounts.iter() {
                    if change.plain && self.pool.pool.sender_of(&change.address).is_some() {
                        touched.push((change.address, crate::base_pool::account_of(change.value.as_ref())));
                    }
                }
                ("executed", crate::coil_store(self.run, &block.header, &block.hash, matched, &[]))
            }
        };
        if let Err(error) = stored {
            self.run.headers.remove(&block.header.number);
            self.run.roots_dirty = true;
            return Err(error.reason());
        }
        let committed = crate::now_ns();
        let number = block.header.number;
        if let Some(past) = &self.past {
            past.add(follow::state_step(self.run.store.last_record()), number, &block.hash);
        }
        let keep_from = number.saturating_sub(REORG_DEPTH as u64 + 4);
        let saved = self.run.saved_whole;
        let persisting = self.run.persist_block;
        self.run.headers.retain(|at, _| *at >= keep_from || *at == saved || *at == persisting);
        let guess = if self.guessed.is_empty() {
            "none"
        } else if block.transactions.len() >= self.guessed.len() && self.guessed.iter().zip(block.transactions.iter()).all(|(guessed, real)| guessed.as_slice() == real) {
            "exact"
        } else {
            "differs"
        };
        self.guessed.clear();
        if tx_hashes.len() != block.transactions.len() {
            let raws: Vec<&[u8]> = block.transactions.iter().collect();
            tx_hashes = vec![[0u8; 32]; raws.len()];
            keccak::keccak256_many(raws.as_slice(), tx_hashes.as_mut_slice());
        }
        self.system.clear();
        if let Some(first) = block.transactions.iter().next() {
            self.system.extend_from_slice(first);
        }
        let pool_started = crate::now_ns();
        self.pool.system(self.system.as_slice(), self.chain.fork_at(block.header.timestamp));
        self.pool.landed(&mut self.run.store, law_after(self.chain, &block.header), number, tx_hashes.as_slice(), touched);
        let pool_nanos = crate::now_ns() - pool_started;
        let inserted = self.history.get_mut().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(number, block.hash, block.header_rlp.clone(), block.transactions.clone(), tx_hashes, receipts, None, crate::history::Beyond::default());
        if let Some(archive) = &self.archive {
            match inserted.added {
                Some(entry) => archive.keep(inserted.ticket, entry),
                None => archive.miss(inserted.ticket, number),
            }
        }
        self.forget_payloads();
        self.gauge();
        crate::metrics::compiled();
        let total = admitted - started + crate::now_ns() - landing;
        crate::metrics::RECEIVE_TO_COMMIT.observe(total);
        println!(
            "E\timport\t{}\t0x{}\t{}\ttxs\t{}\tgas\t{}\ttotal\t{:.3}\trecover\t{:.3}\texec\t{:.3}\troot\t{:.3}\tcommit\t{:.3}\tguess\t{}\twindow\t{}\tphases\t{:.3}/{:.3}/{:.3}/{:.3}\texecs\t{}\taborts\t{}\tled\t{}\twork\t{:.3}\tanswer\t{:.3}\tstore\t{:.3}\tbooks\t{:.3}\tpool\t{:.3}",
            number,
            crate::hex(&block.hash),
            mode,
            block.transactions.len(),
            block.header.gas_used,
            total as f64 / 1e6,
            recover_nanos as f64 / 1e6,
            self.run.phase[0] as f64 / 1e6,
            self.run.phase[1] as f64 / 1e6,
            self.run.phase[2] as f64 / 1e6,
            guess,
            self.canon.len(),
            self.run.par_phases[0] as f64 / 1e6,
            self.run.par_phases[1] as f64 / 1e6,
            self.run.par_phases[2] as f64 / 1e6,
            self.run.par_phases[3] as f64 / 1e6,
            self.run.block_work[1],
            self.run.block_work[2],
            self.run.block_work[5],
            self.run.block_work[6] as f64 / 1e6,
            (admitted - started) as f64 / 1e6,
            (committed - landing) as f64 / 1e6,
            (crate::now_ns() - committed) as f64 / 1e6,
            pool_nanos as f64 / 1e6
        );
        self.canon.push_back(block);
        if let Some(oldest) = if self.canon.len() > REORG_DEPTH { self.canon.pop_front() } else { None } {
            self.base = (oldest.hash, oldest.header);
            let floor = self.base.1.number;
            self.side.retain(|_, side| side.header.number > floor);
        }
        Ok(())
    }

    fn forget_payloads(&mut self) {
        self.outbox.clear();
        self.payloads.clear();
        self.open = None;
        self.layer = None;
        self.hold_until = crate::now_ns() + HOLD_AFTER_IMPORT_NS;
        self.warmth.clear();
        self.stash.entries.borrow_mut().clear();
    }

    fn canonical(&self, hash: &B256) -> bool {
        self.base.0 == *hash || self.canon.iter().any(|block| block.hash == *hash)
    }

    fn known_canonical(&self, number: u64, hash: &B256) -> bool {
        if number > self.head.number {
            return false;
        }
        if self.run.hashes.get(&number) == Some(hash) {
            return true;
        }
        self.disk().and_then(|disk| disk.by_number(number).ok().flatten()).is_some_and(|place| place.hash == *hash)
    }

    fn disk(&self) -> Option<&ledger::Ledger> {
        self.archive.as_deref().and_then(crate::archive::Archive::disk)
    }

    fn marks(&self) -> crate::history::Marks {
        crate::history::Marks { head: self.head.number, safe: Some(self.head.number), finalized: Some(self.head.number) }
    }

    fn chronicle(&self) -> crate::history::Chronicle<'_> {
        crate::history::Chronicle { history: &self.history, disk: self.disk(), marks: self.marks() }
    }

    fn unwind_head(&mut self) -> Result<(), String> {
        self.unseal()?;
        let block = match self.canon.pop_back() {
            Some(block) => block,
            None => return Err("reorg below the tracked window".to_string()),
        };
        let (parent_hash, parent) = match self.canon.back() {
            Some(parent) => (parent.hash, parent.header.clone()),
            None => (self.base.0, self.base.1.clone()),
        };
        if let Err(error) = crate::coil_unwind(self.run, &block.hash, &parent.state_root) {
            self.canon.push_back(block);
            return Err(error);
        }
        if let Some(past) = &self.past {
            past.rewind(parent.number, &parent_hash);
        }
        self.system = match self.canon.back() {
            Some(parent) => parent.transactions.iter().next().unwrap_or_default().to_vec(),
            None => Vec::new(),
        };
        self.history.get_mut().unwrap_or_else(|poisoned| poisoned.into_inner()).truncate_from(block.header.number);
        crate::metrics::head(parent.number, Some(parent.timestamp));
        self.head = parent;
        self.head_hash = parent_hash;
        self.forget_payloads();
        println!("E\tunwind\t{}\t0x{}", block.header.number, crate::hex(&block.hash));
        self.pool.system(self.system.as_slice(), self.chain.fork_at(self.head.timestamp));
        self.pool.unwound(&mut self.run.store, law_after(self.chain, &self.head), self.head.number, &block.transactions);
        self.gauge();
        self.side.insert(block.hash, block);
        Ok(())
    }

    fn reorg(&mut self, target: &B256) -> Result<bool, String> {
        let mut path: Vec<B256> = Vec::new();
        let mut cursor = *target;
        while !self.canonical(&cursor) {
            match self.side.get(&cursor) {
                Some(block) => {
                    path.push(cursor);
                    cursor = block.header.parent_hash;
                }
                None => return Ok(false),
            }
            if path.len() > REORG_DEPTH {
                return Ok(false);
            }
        }
        while self.head_hash != cursor {
            self.unwind_head()?;
        }
        while let Some(hash) = path.pop() {
            match self.side.remove(&hash) {
                Some(block) => self.import(block)?,
                None => return Err("side block vanished".to_string()),
            }
        }
        Ok(true)
    }

    fn number_of(&self, hash: &B256) -> Option<u64> {
        if *hash == self.base.0 {
            return Some(self.base.1.number);
        }
        self.canon.iter().find(|block| block.hash == *hash).map(|block| block.header.number)
    }

    fn note_proven(&self, safe: &B256, finalized: &B256) {
        if let (Some(safe), Some(finalized)) = (self.number_of(safe), self.number_of(finalized)) {
            crate::metrics::proven((Some(safe), Some(finalized)));
        }
    }

    fn settle(&mut self, safe: &B256, finalized: &B256) -> bool {
        if self.side.contains_key(safe) || self.side.contains_key(finalized) {
            return false;
        }
        if let Some(position) = self.canon.iter().position(|block| block.hash == *finalized) {
            let kept = self.canon.split_off(position + 1);
            if let Some(last) = std::mem::replace(&mut self.canon, kept).pop_back() {
                self.base = (last.hash, last.header);
            }
            let floor = self.base.1.number;
            self.side.retain(|_, side| side.header.number > floor);
        }
        true
    }

    fn guessed_deposits(&self, number: u64, timestamp: u64) -> Vec<Vec<u8>> {
        let mut deposits: Vec<Vec<u8>> = Vec::with_capacity(2);
        let next = match types::decode(self.system.as_slice()) {
            Ok(tx) => match l1fee::parse_l1_info(tx.input()) {
                Ok(info) if info.version != l1fee::L1InfoVersion::Bedrock && tx.input().len() >= 20 => {
                    let mut calldata = tx.input().to_vec();
                    let sequence_number = info.sequence_number.wrapping_add(1);
                    calldata.iter_mut().skip(12).zip(sequence_number.to_be_bytes()).for_each(|(place, byte)| *place = byte);
                    Some(derive::l1_info_deposit_tx(self.chain, calldata.as_slice(), &info.block_hash, sequence_number, timestamp))
                }
                _ => None,
            },
            Err(_) => None,
        };
        deposits.push(next.unwrap_or_else(|| self.system.clone()));
        if self.chain.is_active(chainspec::Fork::Denim, timestamp) {
            if let Some(schedule) = self.chain.denim_schedule() {
                if let Some(tx) = derive::base_time_deposit_tx(self.chain, number, schedule.timestamp_parts_for_block(number).1) {
                    deposits.push(tx);
                }
            }
        }
        deposits
    }

    fn next_timestamp(&self) -> u64 {
        match self.chain.denim_schedule() {
            Some(schedule) => schedule.timestamp_parts_for_block(self.head.number + 1).0,
            None => self.head.timestamp + self.chain.block_time,
        }
    }

    fn extend(&mut self, id: &[u8; 8], cause: &str) -> Result<(), String> {
        let (attributes, since) = match &self.open {
            Some(open) if open.id == *id && !open.retry.idle(self.pool.arrivals) => (open.attributes.clone(), open.retry.seen()),
            _ => return Ok(()),
        };
        let outcome = self.reseal(id, &attributes, since, cause);
        match outcome {
            Ok(Resealed::Done) => Ok(()),
            Ok(Resealed::Closed(stage)) => {
                self.shut(stage);
                Ok(())
            }
            Ok(Resealed::Rebuild) => self.rebuild(id, &attributes, cause),
            Err(error) => {
                self.payloads.remove(id);
                self.open = None;
                Err(error)
            }
        }
    }

    fn shut(&mut self, stage: &'static str) {
        self.open = None;
        self.layer = None;
        self.interrupted = stage;
        self.hold_until = crate::now_ns() + HOLD_AFTER_CLOSE_NS;
    }

    fn rebuild(&mut self, id: &[u8; 8], attributes: &engine::PayloadAttributes, cause: &str) -> Result<(), String> {
        self.unseal()?;
        let mut old = self.payloads.remove(id);
        let publisher = old.as_mut().and_then(|built| built.publisher.take());
        let tracked = publisher.is_some();
        match self.build(attributes, cause, publisher, true) {
            Ok((_, true)) => Ok(()),
            Ok((_, false)) => {
                self.unseal()?;
                if let Some(old) = old {
                    self.payloads.insert(*id, old);
                }
                self.shut("rebuild");
                Ok(())
            }
            Err(error) => {
                if let (true, Some(old)) = (tracked, old) {
                    self.payloads.insert(*id, old);
                }
                self.open = None;
                Err(error)
            }
        }
    }

    fn restore(&mut self, id: &[u8; 8], state: Cumulative, continuation: builder::Continuation) {
        if let Some(built) = self.payloads.get_mut(id) {
            built.state = Some(state);
            built.continuation = Some(continuation);
        }
    }

    fn abandon(&mut self, id: &[u8; 8], state: Cumulative, continuation: builder::Continuation) {
        if let Some(built) = self.payloads.get_mut(id) {
            built.state = Some(state);
            built.freeze(continuation);
        }
    }

    fn apply_buckets(&mut self, state: &mut Cumulative, number: u64, prior: &B256) -> Result<(B256, B256, u64, coil::ChangeSet), String> {
        let depth = self.run.roots.account_trie().depth;
        let mut changes = follow::reseal_changes(state, depth);
        let root = match self.run.roots.apply(&mut self.run.store, &mut changes, number) {
            Ok(root) => root,
            Err(error) => return Err(format!("reseal rootd {:?}", error)),
        };
        if self.run.roots.account_trie().depth != depth {
            crate::roots_revert(self.run, state.diff(), number - 1, prior)?;
            let (root, withdrawals, rooted, _, changes) = crate::seal_roots_applied(self.run, state.diff(), number)?;
            println!("E\treseal_whole\t{}\tdepth\t{}\t{}", number, depth, self.run.roots.account_trie().depth);
            return Ok((root, withdrawals, rooted, changes));
        }
        let withdrawals = match self.run.roots.warm_storage(&mut self.run.store, &keccak::keccak256(&crate::MESSAGE_PASSER)) {
            Ok(withdrawals) => withdrawals,
            Err(error) => return Err(format!("reseal withdrawals root {:?}", error)),
        };
        Ok((root, withdrawals, crate::now_ns(), changes))
    }

    fn root_work(&self) -> (u64, u64) {
        let stats = self.run.roots.stats();
        (self.run.store.reads_completed(), stats.fills + stats.whole_recomputes)
    }

    fn harvest(&mut self) -> Result<(), String> {
        if let Err(error) = self.run.store.prefetch_poll(false) {
            return Err(format!("prefetch {:?}", error));
        }
        self.usher();
        Ok(())
    }

    fn usher(&mut self) -> usize {
        if self.pool.waiting() == 0 {
            return 0;
        }
        let now = crate::now_ns();
        let before = self.pool.arrivals;
        let outbox = &mut self.outbox;
        let entered = self.pool.usher(&mut self.run.store, now, |asker, hash, refusal| {
            if let Some((client, part)) = asker {
                outbox.verdict(client, part, *hash, refusal.map(txpool::Refusal::text));
            }
        });
        if entered > 0 {
            if let Some(open) = self.open.as_mut() {
                open.retry.arrived(now, before);
            }
            self.gauge();
        }
        entered
    }

    fn gauge(&self) {
        crate::metrics::rollup_pool(&self.pool);
    }

    pub fn flush(&mut self) {
        self.outbox.flush();
    }

    fn retreat(&mut self, state: &mut Cumulative, number: u64, prior: &B256, want: &B256) -> Result<bool, String> {
        let depth = self.run.roots.account_trie().depth;
        let (mut changes, dropped) = match follow::retreat_changes(state, depth, &mut self.run.store) {
            Ok(retreat) => retreat,
            Err(error) => return Err(format!("retreat read {:?}", error)),
        };
        match self.run.roots.apply(&mut self.run.store, &mut changes, number) {
            Ok(root) if root == *want => return Ok(true),
            Ok(_) => {}
            Err(error) => return Err(format!("retreat rootd {:?}", error)),
        }
        let all = follow::diff_with(state.diff(), dropped.as_slice());
        crate::roots_revert(self.run, &all, number - 1, prior)?;
        self.sealed = None;
        Ok(false)
    }

    fn reseal(&mut self, id: &[u8; 8], attributes: &engine::PayloadAttributes, since: u64, cause: &str) -> Result<Resealed, String> {
        let started = crate::now_ns();
        let arrivals = self.pool.arrivals;
        let prior = match &self.sealed {
            Some(sealed) if sealed.id == *id && self.pool.session == Some(*id) => sealed.prior,
            _ => return Ok(Resealed::Rebuild),
        };
        let track = self.payloads.get(id).and_then(|built| built.track());
        if closed(&track) {
            return Ok(Resealed::Closed("before"));
        }
        let (mut continuation, mut state) = match self.payloads.get_mut(id) {
            Some(built) if built.continuation.is_some() && built.state.as_ref().map(|state| state.simple()).unwrap_or(false) => match (built.continuation.take(), built.state.take()) {
                (Some(continuation), Some(state)) => (continuation, state),
                _ => return Ok(Resealed::Rebuild),
            },
            _ => return Ok(Resealed::Rebuild),
        };
        let inclusion = self.inclusion();
        let holding = self.pool.waiting();
        let fresh = arrivals.saturating_sub(since) as usize;
        let landed = self.run.store.reads_completed();
        if fresh == 0 && holding > 0 && self.pool.pool.deferred() == 0 {
            self.restore(id, state, continuation);
            if let Some(open) = self.open.as_mut() {
                open.retry.after(crate::now_ns(), &builder::Attempt { arrivals, deferred: holding, unfinished: true, reads: landed, progressed: false });
            }
            return Ok(Resealed::Done);
        }
        let sequencer = sequencer_list(attributes)?;
        let parent = builder::ParentHeader {
            hash: self.head_hash,
            number: self.head.number,
            timestamp: self.head.timestamp,
            gas_limit: self.head.gas_limit,
            gas_used: self.head.gas_used,
            base_fee: Some(self.head.base_fee.low_u64()),
            blob_gas_used: self.head.blob_gas_used,
            extra_data: self.head.extra_data.as_slice(),
        };
        let build_attributes = slot_attributes(&self.head, attributes, sequencer.as_slice());
        let (da_tx, da_block) = self.pool.da();
        let settings = builder::BuildSettings { order: self.settings.order, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None, max_da_tx_size: da_tx, max_da_block_size: da_block };
        let layer = match self.layer.take() {
            Some(layer) => layer,
            None => {
                let mut layer = node::Overlay::new(Detached);
                layer.apply(state.diff());
                layer
            }
        };
        let natives = crate::natives_for(self.chain, attributes.timestamp);
        let clock = crate::ShadowClock { origin: std::time::Instant::now() };
        let workers = self.settings.workers;
        let stop = match &track {
            Some(track) => Stop::Closed(track.clone()),
            None => Stop::Never,
        };
        let mut cold = 0;
        let (outcome, stats, layer, failure) = if workers > 0 {
            let budget_ns = if inclusion == builder::Inclusion::Covered { self.settings.reseal_budget_us * 1000 } else { 0 };
            let overlay = state.writes();
            let run = &mut *self.run;
            run.parked.wake();
            run.parked.clear();
            let source = std::cell::RefCell::new(Watched::new(follow::CoilSource::new(&mut run.store, &run.hashes), &stop, &run.parked));
            let (outcome, stats, layer, failed) = {
                let settled = run.crew.base().settled(&source);
                let speculator = ResealSpeculator { crew: &run.crew, source: &source, natives: natives.clone(), workers, budget_percent: self.settings.budget_percent, budget_ns, overlay };
                let (db, _) = layer.rebind(SettledBacking { settled: &settled, source: &source, stop: stop.clone(), failed: false, abandoned: false });
                let result = if inclusion == builder::Inclusion::Covered {
                    let speculator = RootsWarm {
                        inner: Preemptible { inner: speculator, stop: stop.clone() },
                        source: &source,
                        roots: &run.roots,
                        warmth: std::cell::RefCell::new(&mut self.warmth),
                        budget_ns,
                        cold: std::cell::Cell::new(0),
                    };
                    let result = builder::extend_with(self.chain, db, &natives, &clock, &parent, &build_attributes, &mut continuation, &mut self.pool.pool, &settings, &speculator, inclusion);
                    cold = speculator.cold.get();
                    result
                } else {
                    builder::extend_with(self.chain, db, &natives, &clock, &parent, &build_attributes, &mut continuation, &mut self.pool.pool, &settings, &speculator, inclusion)
                };
                match result.db {
                    Some(db) => {
                        let failed = db.backing().failed;
                        (result.outcome, result.stats, Some(db.rebind(Detached).0), failed)
                    }
                    None => (result.outcome, result.stats, None, false),
                }
            };
            let mut source = source.into_inner().inner;
            source.finish();
            let failure = match source.failure {
                Some(error) => Some(format!("reseal store read {:?}", error)),
                None if failed => Some("reseal read missed".to_string()),
                None => None,
            };
            (outcome, stats, layer, failure)
        } else {
            let (db, _) = layer.rebind(follow::CoilBacking::new(&mut self.run.store, &self.run.hashes));
            let result = builder::extend(self.chain, db, &natives, &clock, &parent, &build_attributes, &mut continuation, &mut self.pool.pool, &settings);
            match result.db {
                Some(mut db) => {
                    let failure = db.backing_mut().failure.take().map(|error| format!("reseal store read {:?}", error));
                    (result.outcome, result.stats, Some(db.rebind(Detached).0), failure)
                }
                None => (result.outcome, result.stats, None, None),
            }
        };
        let number = self.head.number + 1;
        if let Some(error) = failure {
            let reverted = crate::roots_revert(self.run, state.diff(), number - 1, &prior);
            self.sealed = None;
            return match reverted {
                Ok(()) => Err(error),
                Err(again) => Err(format!("{}; revert {}", error, again)),
            };
        }
        if closed(&track) {
            self.abandon(id, state, continuation);
            return Ok(Resealed::Closed("executing"));
        }
        let (delta, appended, mut layer) = match (outcome, layer) {
            (builder::Extension::Extended { state: delta, appended }, Some(layer)) if delta.simple() => (delta, appended, layer),
            _ => {
                self.restore(id, state, continuation);
                return Ok(Resealed::Rebuild);
            }
        };
        let executed = crate::now_ns();
        let mut changes: Option<coil::ChangeSet> = None;
        let mut root_work = (0, 0);
        let mut roots = match self.payloads.get(id) {
            Some(built) => (built.header.state_root, built.header.withdrawals_root, executed),
            None => return Err("reseal lost its payload".to_string()),
        };
        if appended > 0 || !delta.accounts.is_empty() || !delta.code.is_empty() {
            layer.apply(&delta);
            state.absorb(delta);
            let before = self.root_work();
            match self.apply_buckets(&mut state, number, &prior) {
                Ok((state_root, withdrawals_root, rooted, delta_changes)) => {
                    roots = (state_root, withdrawals_root, rooted);
                    changes = Some(delta_changes);
                    let after = self.root_work();
                    root_work = (after.0 - before.0, after.1 - before.1);
                }
                Err(error) => {
                    let reverted = crate::roots_revert(self.run, state.diff(), number - 1, &prior);
                    self.sealed = None;
                    return match reverted {
                        Ok(()) => Err(error),
                        Err(again) => Err(format!("{}; revert {}", error, again)),
                    };
                }
            }
        }
        let (state_root, withdrawals_root, rooted) = roots;
        let mut header = continuation.header;
        header.state_root = state_root;
        header.withdrawals_root = withdrawals_root;
        let hash = header.hash();
        let count = continuation.transaction_count();
        let block_value = continuation.fees.priority.to_be_bytes();
        let deferred = self.pool.pool.deferred() + holding;
        self.pool.doubted.extend(stats.doubted.iter().copied());
        let built = match self.payloads.get_mut(id) {
            Some(built) => built,
            None => return Err("reseal lost its payload".to_string()),
        };
        let handed = match built.publisher.as_mut() {
            Some(publisher) if hash != built.hash => {
                publisher.publish(seal_of(&header, hash, block_value, false, built.count, &continuation.transaction_bytes, continuation.transaction_spans.get(built.count..).unwrap_or(&[]))?)
            }
            _ => true,
        };
        if !handed {
            let want = built.header.state_root;
            let began = crate::now_ns();
            let stage = match self.retreat(&mut state, number, &prior, &want) {
                Ok(true) => "rooted",
                Ok(false) => "rooted_reverted",
                Err(error) => {
                    self.sealed = None;
                    self.run.roots_dirty = true;
                    return Err(error);
                }
            };
            self.retreat_nanos = crate::now_ns() - began;
            self.abandon(id, state, continuation);
            return Ok(Resealed::Closed(stage));
        }
        let built = match self.payloads.get_mut(id) {
            Some(built) => built,
            None => return Err("reseal lost its payload".to_string()),
        };
        let receipts = continuation.receipts();
        let known = built.receipts.len();
        built.receipts.extend(receipts.iter().skip(known).map(crate::history::receipt_from_executed));
        built.count = count;
        built.header = header;
        built.block_value = block_value;
        built.hash = hash;
        built.state = Some(state);
        built.continuation = Some(continuation);
        built.reseals += 1;
        let reseals = built.reseals;
        if let Some(sealed) = self.sealed.as_mut() {
            sealed.hash = hash;
            sealed.root = state_root;
            if let Some(changes) = &changes {
                sealed.note(changes);
            }
        }
        let finished = crate::now_ns();
        if let Some(open) = self.open.as_mut() {
            open.retry.after(finished, &builder::Attempt { arrivals, deferred, unfinished: holding > 0 || stats.speculation.unfinished > 0, reads: landed, progressed: appended > 0 });
        }
        self.layer = Some(layer);
        println!(
            "E\treseal\t{}\t0x{}\tcause\t{}\tfresh\t{}\tappended\t{}\tdeferred\t{}\ttxs\t{}\tnonces\t{:.3}\tspeculate\t{:.3}\texec\t{:.3}\troot\t{:.3}\ttotal\t{:.3}\treseals\t{}\tplanned\t{}\tcommitted\t{}\tstale\t{}\theld\t{}\tcold\t{}\treads\t{}\tfills\t{}",
            number,
            crate::hex(&hash),
            cause,
            fresh,
            appended,
            deferred,
            count,
            stats.stages.plan as f64 / 1e6,
            stats.stages.speculate as f64 / 1e6,
            (executed - started) as f64 / 1e6,
            (rooted - executed) as f64 / 1e6,
            (finished - started) as f64 / 1e6,
            reseals,
            stats.speculation.planned,
            stats.speculation.committed,
            stats.speculation.stale,
            holding,
            cold,
            root_work.0,
            root_work.1
        );
        Ok(Resealed::Done)
    }

    fn due_in(&self, now: u64) -> Option<u64> {
        let open = self.open.as_ref()?;
        open.retry.due_in(now, self.pool.arrivals, self.run.store.reads_completed(), self.settings.reseal_txs, self.settings.reseal_ms * 1_000_000)
    }

    fn reading(&self) -> bool {
        self.open.as_ref().map(|open| open.retry.eager()).unwrap_or(false) && self.run.store.reads_inflight() > 0
    }

    pub fn poll_timeout(&self) -> i32 {
        if self.reading() || self.pool.waiting() > 0 {
            return 0;
        }
        if self.landing.is_some() {
            return 1;
        }
        match self.due_in(crate::now_ns()) {
            Some(wait) => wait.div_ceil(1_000_000).min(2) as i32,
            None => 2,
        }
    }

    pub fn idle(&mut self, ready: usize) -> Result<(), String> {
        if self.landing.is_some() {
            return Ok(());
        }
        let now = crate::now_ns();
        if self.reading() {
            self.harvest()?;
        }
        if let Some(open) = &self.open {
            let id = open.id;
            match self.due_in(now) {
                Some(0) => {
                    if let Err(error) = self.extend(&id, "extend") {
                        self.open = None;
                        return Err(error);
                    }
                }
                Some(_) if self.reading() => std::thread::sleep(std::time::Duration::from_micros(20)),
                Some(_) => {}
                None => {
                    if let Some(built) = self.payloads.get_mut(&id) {
                        if built.publisher.is_none() {
                            built.render()?;
                        }
                    }
                }
            }
            return Ok(());
        }
        if now < self.hold_until {
            return Ok(());
        }
        if ready > 0 && now.saturating_sub(self.warm_started) < WARM_INTERVAL_NS {
            return Ok(());
        }
        if self.pool.pool.len() == 0 || self.warmed == self.pool.arrivals || self.system.is_empty() {
            return Ok(());
        }
        self.warm_started = now;
        let params = match chainspec::decode_jovian_extra_data(self.head.extra_data.as_slice()) {
            Ok(params) => params,
            Err(_) => return Ok(()),
        };
        let deposits = self.guessed_deposits(self.head.number + 1, self.next_timestamp());
        let system: Vec<&[u8]> = deposits.iter().map(|raw| raw.as_slice()).collect();
        self.guessed = deposits.clone();
        let attributes = builder::PayloadAttributes {
            timestamp: self.next_timestamp(),
            prev_randao: self.head.prevrandao,
            fee_recipient: self.head.coinbase,
            gas_limit: self.head.gas_limit,
            eip1559_denominator: params.denominator,
            eip1559_elasticity: params.elasticity,
            min_base_fee: params.min_base_fee.unwrap_or(0),
            parent_beacon_block_root: self.head.parent_beacon_block_root,
            sequencer_transactions: &system,
            no_tx_pool: false,
        };
        let arrivals = self.pool.arrivals;
        let (covered, executions) = self.warm(&attributes)?;
        if covered || executions == 0 {
            self.warmed = arrivals;
        }
        Ok(())
    }

    fn warm(&mut self, attributes: &builder::PayloadAttributes) -> Result<(bool, u32), String> {
        let started = crate::now_ns();
        self.pool.session = None;
        let (da_tx, da_block) = self.pool.da();
        let parent = builder::ParentHeader {
            hash: self.head_hash,
            number: self.head.number,
            timestamp: self.head.timestamp,
            gas_limit: self.head.gas_limit,
            gas_used: self.head.gas_used,
            base_fee: Some(self.head.base_fee.low_u64()),
            blob_gas_used: self.head.blob_gas_used,
            extra_data: self.head.extra_data.as_slice(),
        };
        let settings = builder::BuildSettings { order: self.settings.order, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None, max_da_tx_size: da_tx, max_da_block_size: da_block };
        let natives = crate::natives_for(self.chain, attributes.timestamp);
        let clock = crate::ShadowClock { origin: std::time::Instant::now() };
        let stop = if self.settings.workers > 0 { Stop::Asked(self.asked.clone()) } else { Stop::Never };
        let warm_stats = if self.settings.workers > 0 {
            let budget = Budget { workers: self.settings.workers, percent: self.settings.budget_percent, nanos: IDLE_BUDGET_NS };
            warm_run(self.run, self.chain, budget, &self.stash, &natives, &clock, &parent, attributes, &mut self.pool.pool, &settings, &stop)?
        } else {
            crate::shadow_run(self.run, self.chain, &natives, &clock, &parent, attributes, &mut self.pool.pool, &settings, 0, self.settings.budget_percent, crate::ShadowMode::Keep, &self.stash, 0, IDLE_BUDGET_NS)?.1
        };
        self.pool.pool.rewind();
        let kept = self.stash.hits.get();
        let speculated = crate::now_ns();
        let mut touches: Vec<([u8; 32], Option<[u8; 32]>)> = Vec::new();
        let covered = {
            let entries = self.stash.entries.borrow();
            for speculation in entries.values() {
                follow::root_touches(speculation, &mut touches);
            }
            entries.len()
        };
        touches.sort_unstable();
        touches.dedup();
        self.warmth.warm(&mut self.run.store, &self.run.roots, touches.as_slice());
        let hinted = crate::now_ns();
        while !stop.now() && !self.warmth.warm(&mut self.run.store, &self.run.roots, touches.as_slice()) {
            self.harvest()?;
            pause(hinted);
        }
        let drained = crate::now_ns();
        let stopped = stop.now();
        println!(
            "E\twarm\t{}\tpool\t{}\tkept\t{}\texecuted\t{}\ttouches\t{}\tspeculate\t{:.3}\thint\t{:.3}\tdrain\t{:.3}\ttotal\t{:.3}\tstopped\t{}",
            self.head.number + 1,
            self.pool.pool.len(),
            kept,
            warm_stats.speculation.executions,
            touches.len(),
            (speculated - started) as f64 / 1e6,
            (hinted - speculated) as f64 / 1e6,
            (drained - hinted) as f64 / 1e6,
            (drained - started) as f64 / 1e6,
            stopped
        );
        let whole = covered >= self.pool.pool.len();
        Ok((whole, warm_stats.speculation.executions.max(stopped as u32)))
    }

    fn moment(&self, tag: rpc::BlockTag) -> Result<Option<Moment>, (i32, String)> {
        let now = match tag {
            rpc::BlockTag::Latest | rpc::BlockTag::Pending => true,
            rpc::BlockTag::Number(number) => number == self.head.number,
            rpc::BlockTag::Hash(hash) => hash == self.head_hash,
            _ => false,
        };
        if now {
            return Ok(None);
        }
        let number = self.chronicle().number(tag).map_err(|refusal| (refusal.code, refusal.message))?;
        let Some(number) = number.filter(|number| *number <= self.head.number) else {
            return Err((crate::history::NOT_FOUND, String::from("block not found")));
        };
        if number == self.head.number {
            return Ok(None);
        }
        let Some(past) = self.past.as_ref() else {
            return Err((SERVER_ERROR, String::from("state is only kept for the head block")));
        };
        let chart = past.chart();
        if !chart.has(number) {
            return Err((crate::history::PRUNED, String::from("pruned history unavailable")));
        }
        match chart.hash_of(number) {
            Ok(Some(hash)) => match tag {
                rpc::BlockTag::Hash(asked) if asked != hash => Err((crate::history::NOT_FOUND, String::from("block not found"))),
                _ => Ok(Some(Moment { number, hash, chart })),
            },
            _ => Err((SERVER_ERROR, String::from("state read failed"))),
        }
    }

    fn fail<'a>(&'a mut self, error: (i32, String)) -> Reply<'a> {
        self.error = error.1.into_bytes();
        Reply::Error { code: error.0, message: self.error.as_slice() }
    }

    fn recall<'a>(&'a mut self, request: &Request) -> Reply<'a> {
        let disk = self.disk();
        let marks = self.marks();
        let gathered = match (crate::history::Chronicle { history: &self.history, disk, marks }).gather(request, MOST_LOG_BLOCKS) {
            Some(gathered) => gathered,
            None => return Reply::Error { code: jsonrpc::METHOD_NOT_FOUND, message: jsonrpc::message_for(jsonrpc::METHOD_NOT_FOUND) },
        };
        match gathered.and_then(|gathered| crate::history::render(&crate::network::Network::Base(self.chain), request, gathered, MOST_LOGS, rpc::DEFAULT_MAX_RESPONSE_BYTES, &mut crate::history::Pages { disk, rest: &mut || {} })) {
            Ok(crate::history::Found::Nothing) => Reply::Null,
            Ok(crate::history::Found::Count(count)) => Reply::Quantity(count),
            Ok(crate::history::Found::Json(json)) => {
                self.error = json;
                Reply::Json(self.error.as_slice())
            }
            Err(refusal) => {
                self.error = refusal.message.into_bytes();
                Reply::Error { code: refusal.code, message: self.error.as_slice() }
            }
        }
    }

    fn account_at(&mut self, address: &[u8; 20], moment: Option<&Moment>) -> Result<Option<coil::AccountValue>, Reply<'static>> {
        if let Some(moment) = moment {
            let key = keccak::keccak256_20(address);
            let mut scratch = Vec::new();
            match moment.chart.find(&annals::ACCOUNTS, &key, moment.number, &mut scratch) {
                Ok(Some(bytes)) => match crate::past::account_in(&bytes) {
                    Some(Some(info)) => return Ok(Some(coil::AccountValue { nonce: info.nonce, balance: info.balance, code_hash: info.code_hash, storage_root: coil::EMPTY_STORAGE_ROOT })),
                    Some(None) => return Ok(None),
                    None => return Err(Reply::Error { code: SERVER_ERROR, message: b"state read failed" }),
                },
                Ok(None) => {}
                Err(_) => return Err(Reply::Error { code: SERVER_ERROR, message: b"state read failed" }),
            }
        }
        match self.run.store.account(address) {
            Ok(value) => Ok(value),
            Err(_) => Err(Reply::Error { code: SERVER_ERROR, message: b"state read failed" }),
        }
    }

    fn storage_at(&mut self, address: &[u8; 20], slot: &[u8; 32], moment: Option<&Moment>) -> Result<u256::U256, Reply<'static>> {
        if let Some(moment) = moment {
            let trie = keccak::keccak256_20(address);
            let path = keccak::keccak256_32(slot);
            let mut scratch = Vec::new();
            match moment.chart.find(&trie, &path, moment.number, &mut scratch) {
                Ok(Some(bytes)) => match crate::past::word_in(&bytes) {
                    Some(word) => return Ok(word),
                    None => return Err(Reply::Error { code: SERVER_ERROR, message: b"state read failed" }),
                },
                Ok(None) => {}
                Err(_) => return Err(Reply::Error { code: SERVER_ERROR, message: b"state read failed" }),
            }
        }
        match self.run.store.storage(address, slot) {
            Ok(value) => Ok(value),
            Err(_) => Err(Reply::Error { code: SERVER_ERROR, message: b"state read failed" }),
        }
    }

    fn pending_nonce(&self, address: &[u8; 20], floor: u64) -> u64 {
        self.pool.pool.next_nonce(address).map_or(floor, |next| next.max(floor))
    }

    fn simulate<'a>(&'a mut self, call: &rpc::CallRequest, tag: rpc::BlockTag, estimate: bool) -> Reply<'a> {
        let moment = match self.moment(tag) {
            Ok(moment) => moment,
            Err(error) => return self.fail(error),
        };
        let past_header = match &moment {
            None => None,
            Some(moment) => match self.chronicle().header_of(moment.number) {
                Ok(Some((hash, header))) if hash == moment.hash => Some(header),
                Ok(Some(_)) => return Reply::Error { code: SERVER_ERROR, message: b"state read failed" },
                Ok(None) => return Reply::Error { code: crate::history::PRUNED, message: b"pruned history unavailable" },
                Err(refusal) => return self.fail((refusal.code, refusal.message)),
            },
        };
        let head = past_header.as_ref().unwrap_or(&self.head);
        let basefee = head.base_fee;
        let gas_price = match (call.gas_price, call.max_fee_per_gas) {
            (Some(price), _) => u256::U256::from_be_bytes(&price),
            (None, Some(cap)) => {
                let cap = u256::U256::from_be_bytes(&cap);
                let tip = call.max_priority_fee_per_gas.map(|tip| u256::U256::from_be_bytes(&tip)).unwrap_or(u256::U256::ZERO);
                let offered = basefee.add(tip);
                if cap.lt(offered) { cap } else { offered }
            }
            (None, None) => u256::U256::ZERO,
        };
        let simulation = executor::Simulation {
            from: call.from.unwrap_or([0u8; 20]),
            to: call.to,
            value: u256::U256::from_be_bytes(&call.value),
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
            blob_basefee: u256::U256::ONE,
            slot_number: 0,
        };
        let natives = crate::natives_for(self.chain, head.timestamp);
        let cache = std::mem::replace(&mut self.run.codes, node::CodeCache::new(0));
        let (answer, failure) = match (&moment, &past_header) {
            (Some(moment), Some(header)) => {
                let disk = self.archive.as_deref().and_then(crate::archive::Archive::disk);
                let marks = crate::history::Marks { head: self.head.number, safe: Some(self.head.number), finalized: Some(self.head.number) };
                let backing = PastBacking { store: &mut self.run.store, hashes: &self.run.hashes, history: &self.history, disk, marks, moment, header, scratch: Vec::new(), failure: None };
                let overlay = node::Overlay::with_cache(backing, cache);
                match run_simulation(self.chain, overlay, &natives, block, &simulation, call.gas, estimate) {
                    Ok((answer, mut overlay)) => {
                        self.run.codes = overlay.take_cache();
                        (answer, overlay.backing_mut().failure.take())
                    }
                    Err(reply) => return reply,
                }
            }
            _ => {
                let overlay = node::Overlay::with_cache(follow::CoilBacking::new(&mut self.run.store, &self.run.hashes), cache);
                match run_simulation(self.chain, overlay, &natives, block, &simulation, call.gas, estimate) {
                    Ok((answer, mut overlay)) => {
                        self.run.codes = overlay.take_cache();
                        (answer, overlay.backing_mut().failure.take().map(|_| SERVER_ERROR))
                    }
                    Err(reply) => return reply,
                }
            }
        };
        if let Some(code) = failure {
            return if code == crate::history::PRUNED {
                Reply::Error { code, message: b"pruned history unavailable" }
            } else {
                Reply::Error { code: SERVER_ERROR, message: b"state read failed" }
            };
        }
        match answer {
            Answer::Gas(gas) => Reply::Quantity(gas),
            Answer::Output(output) => {
                self.error = output;
                Reply::Data(self.error.as_slice())
            }
            Answer::Reverted(output) => {
                self.error = output;
                Reply::Reverted(self.error.as_slice())
            }
            Answer::Failed(message) => {
                self.error = message.into_bytes();
                Reply::Error { code: SERVER_ERROR, message: self.error.as_slice() }
            }
            Answer::Rejected(error) => Reply::Error { code: SERVER_ERROR, message: rejection(error) },
        }
    }

    fn query<'a>(&'a mut self, request: &Request) -> Reply<'a> {
        match request {
            Request::Call { request, tag } => self.simulate(request, *tag, false),
            Request::EstimateGas { request, tag } => self.simulate(request, *tag, true),
            Request::Balance { address, tag } => {
                let moment = match self.moment(*tag) {
                    Ok(moment) => moment,
                    Err(error) => return self.fail(error),
                };
                match self.account_at(address, moment.as_ref()) {
                    Ok(value) => Reply::Word(value.map(|account| account.balance.to_be_bytes()).unwrap_or([0u8; 32])),
                    Err(reply) => reply,
                }
            }
            Request::TransactionCount { address, tag } => {
                let moment = match self.moment(*tag) {
                    Ok(moment) => moment,
                    Err(error) => return self.fail(error),
                };
                let nonce = match self.account_at(address, moment.as_ref()) {
                    Ok(value) => value.map(|account| account.nonce).unwrap_or(0),
                    Err(reply) => return reply,
                };
                let count = if *tag == rpc::BlockTag::Pending { self.pending_nonce(address, nonce) } else { nonce };
                Reply::Word(u256::U256::from_u64(count).to_be_bytes())
            }
            Request::Code { address, tag } => {
                let moment = match self.moment(*tag) {
                    Ok(moment) => moment,
                    Err(error) => return self.fail(error),
                };
                let code_hash = match self.account_at(address, moment.as_ref()) {
                    Ok(Some(account)) => account.code_hash,
                    Ok(None) => return Reply::Data(&[]),
                    Err(reply) => return reply,
                };
                self.error.clear();
                if code_hash != evm::KECCAK_EMPTY {
                    match self.run.store.code(&code_hash, &mut self.error) {
                        Ok(true) => {}
                        _ => return Reply::Error { code: SERVER_ERROR, message: b"code read failed" },
                    }
                }
                Reply::Data(self.error.as_slice())
            }
            Request::StorageAt { address, slot, tag } => {
                let moment = match self.moment(*tag) {
                    Ok(moment) => moment,
                    Err(error) => return self.fail(error),
                };
                match self.storage_at(address, slot, moment.as_ref()) {
                    Ok(value) => Reply::Word(value.to_be_bytes()),
                    Err(reply) => reply,
                }
            }
            Request::GasPrice => Reply::Word(self.head.base_fee.add(u256::U256::from_u64(SUGGESTED_TIP)).to_be_bytes()),
            Request::MaxPriorityFeePerGas => Reply::Word(u256::U256::from_u64(SUGGESTED_TIP).to_be_bytes()),
            Request::Syncing => Reply::Flag(false),
            Request::NetVersion => {
                self.error = self.chain.chain_id.to_string().into_bytes();
                Reply::Text(self.error.as_slice())
            }
            _ => self.recall(request),
        }
    }

    fn ingest(&mut self, raw: &[u8]) -> Result<B256, &'static str> {
        let law = *self.pool.pool.law();
        let tx = txpool::vet_rollup(raw.to_vec(), None, &law).map_err(txpool::Refusal::text)?;
        let hash = tx.hash;
        let before = self.pool.arrivals;
        self.pool.offer_now(&mut self.run.store, std::sync::Arc::new(tx)).map_err(txpool::Refusal::text)?;
        self.arrived(crate::now_ns(), before);
        Ok(hash)
    }

    fn arrived(&mut self, now: u64, before: u64) {
        if let Some(open) = self.open.as_mut() {
            open.retry.arrived(now, before);
        }
        crate::metrics::pooled(self.pool.pool.len());
    }

    fn accept(&mut self, admitted: &front::Admitted, client: u64, part: usize) {
        let now = crate::now_ns();
        let before = self.pool.arrivals;
        let hash = admitted.tx.hash;
        let offer = self.pool.offer(&mut self.run.store, admitted.tx.clone(), Some((client, part)), now);
        if !matches!(offer, crate::base_pool::Offer::Refused(_)) {
            for key in std::iter::once(admitted.sender_key).chain(admitted.target_key) {
                self.warmth.warm(&mut self.run.store, &self.run.roots, &[(key, None)]);
            }
        }
        match offer {
            crate::base_pool::Offer::Taken => {
                self.arrived(now, before);
                self.outbox.verdict(client, part, hash, None);
            }
            crate::base_pool::Offer::Refused(refusal) => self.outbox.verdict(client, part, hash, Some(refusal.text())),
            crate::base_pool::Offer::Waits => {}
        }
    }

    fn landed(&mut self) -> bool {
        match self.land() {
            Ok(()) => true,
            Err(error) => {
                println!("E\timport_error\t{}\t{}", self.head.number, error);
                false
            }
        }
    }

    fn finish_deferred(&mut self) {
        if !self.landed() {
            return;
        }
        let (id, attributes, publisher) = match self.deferred.take() {
            Some(deferred) => deferred,
            None => return,
        };
        match self.build(&attributes, "fcu", publisher, false) {
            Ok((built, _)) => {
                if built != id {
                    println!("E	build_error	{}	payload id drifted", self.head.number + 1);
                }
            }
            Err(error) => println!("E	build_error	{}	{}", self.head.number + 1, error),
        }
    }

    pub fn take(&mut self, job: &front::Job) {
        match job {
            front::Job::Transaction { admitted, client, part } => self.accept(admitted, *client, *part),
            front::Job::Call { client, part, id, silent, request, roll } => {
                self.roll.clone_from(roll);
                let body = rpc::render_reply(id.as_slice(), *silent, &self.handle(request));
                self.roll = None;
                if let Some(roll) = roll {
                    roll.dismiss();
                }
                self.outbox.answer(*client, *part, body);
            }
            front::Job::Served { id, track, count, transactions, arrived, claimed, rendered } => {
                self.landed();
                let now = crate::now_ns();
                let current = self.payloads.get(id).and_then(Built::track).map(|open| std::sync::Arc::ptr_eq(&open, track)).unwrap_or(false);
                let (unsealed, deferred) = match &self.open {
                    Some(open) if current && open.id == *id => (self.pool.arrivals - open.retry.seen(), open.retry.deferred()),
                    _ => (0, 0),
                };
                if current && self.open.as_ref().map(|open| open.id == *id).unwrap_or(false) {
                    self.shut("");
                }
                let hash = self.payloads.get(id).map(|built| built.hash).unwrap_or([0u8; 32]);
                println!(
                    "E\tget\t{}\t0x{}\ttxs\t{}\treseals\t{}\tunsealed\t{}\tdeferred\t{}\tinterrupted\t{}\tclaim\t{:.3}\trender\t{:.3}\tlag\t{:.3}\tretreat\t{:.3}",
                    self.head.number + 1,
                    crate::hex(&hash),
                    transactions,
                    count - 1,
                    unsealed,
                    deferred,
                    if self.interrupted.is_empty() { "no" } else { self.interrupted },
                    (claimed - arrived) as f64 / 1e6,
                    (rendered - claimed) as f64 / 1e6,
                    now.saturating_sub(*rendered) as f64 / 1e6,
                    self.retreat_nanos as f64 / 1e6
                );
                self.interrupted = "";
                self.retreat_nanos = 0;
            }
        }
    }

    #[cfg(engine_fixtures)]
    pub fn fill_pool(&mut self, count: usize) {
        let entered = self.pool.fill(count);
        println!("E\tpool_filled\t{}\twaiting\t{}", entered, self.pool.pool.len());
    }

    pub fn unsound(&self) -> bool {
        self.run.roots_dirty
    }

    fn forkchoice_may_follow(&self) -> bool {
        let waited = |landing: &Landing| landing.chosen || crate::now_ns() - landing.admitted >= FORKCHOICE_WAIT_NS;
        self.deferred.is_none() && !self.landing.as_ref().is_none_or(waited)
    }

    fn chooses_landing(&self, update: &engine::ForkchoiceUpdatedRequest) -> bool {
        let builds_openly = update.attributes.is_some() && self.inclusion() == builder::Inclusion::Covered;
        self.landing.is_some() && self.deferred.is_none() && update.state.head_block_hash == self.head_hash && !builds_openly
    }

    pub fn background(&mut self) {
        if self.pool.waiting() > 0 {
            match self.harvest() {
                Ok(()) => {}
                Err(error) => println!("E\tpool_error\t{}", error),
            }
            if self.pool.waiting() > 0 && self.run.store.reads_inflight() > 0 {
                std::thread::sleep(std::time::Duration::from_micros(20));
            }
        }
        if self.forkchoice_may_follow() {
            return;
        }
        self.finish_deferred();
        crate::persist_step(self.run);
        if self.open.is_none() && self.run.relaid.waiting() > 0 {
            if let Err(reason) = crate::relaid_step(self.run, crate::RELAID_IDLE_SLOTS) {
                println!("E\trelaid\t{}", reason);
            }
        }
    }
}

impl<'r> Handler for Engine<'r> {
    fn handle<'a>(&'a mut self, request: &Request) -> Reply<'a> {
        match request {
            Request::SendRawTransaction(_) | Request::ChainId | Request::BlockNumber | Request::ClientVersion => {}
            Request::ForkchoiceUpdated(update) if self.chooses_landing(update) => self.landing.iter_mut().for_each(|landing| landing.chosen = true),
            _ => self.finish_deferred(),
        }
        if self.unsound() {
            return Reply::Error { code: SERVER_ERROR, message: STATE_LOST };
        }
        match request {
            Request::ClientVersion => Reply::ClientVersion(CLIENT),
            Request::ChainId => Reply::ChainId(self.chain.chain_id),
            Request::BlockNumber => Reply::BlockNumber(self.head.number),
            Request::ExchangeCapabilities { offered: _ } => Reply::Capabilities,
            Request::GetClientVersion(_) => Reply::ClientVersions(engine::ClientVersion { code: b"SW", name: CLIENT, version: b"0", commit: [0u8; 4] }),
            Request::ForkchoiceUpdated(update) => {
                if update.state.head_block_hash != self.head_hash {
                    match self.reorg(&update.state.head_block_hash) {
                        Ok(true) => {}
                        Ok(false) => return Reply::ForkchoiceUpdated { status: status(Status::Syncing, None, None), payload_id: None },
                        Err(error) => {
                            println!("E\treorg_error\t0x{}\t{}", crate::hex(&update.state.head_block_hash), error);
                            self.error = error.into_bytes();
                            return Reply::ForkchoiceUpdated { status: status(Status::Invalid, Some(self.head_hash), Some(self.error.as_slice())), payload_id: None };
                        }
                    }
                }
                self.note_proven(&update.state.safe_block_hash, &update.state.finalized_block_hash);
                if !self.settle(&update.state.safe_block_hash, &update.state.finalized_block_hash) {
                    return Reply::Error { code: engine::INVALID_FORKCHOICE_STATE, message: engine::message_for(engine::INVALID_FORKCHOICE_STATE) };
                }
                match &update.attributes {
                    None => Reply::ForkchoiceUpdated { status: status(Status::Valid, Some(self.head_hash), None), payload_id: None },
                    Some(attributes) => {
                        let follows = match self.chain.denim_schedule() {
                            Some(schedule) if schedule.is_subsecond_active_at_block(self.head.number + 1) => attributes.timestamp >= self.head.timestamp && schedule.validate_header_timestamp(self.head.number + 1, attributes.timestamp).is_ok(),
                            _ => attributes.timestamp > self.head.timestamp,
                        };
                        if !follows {
                            self.error = b"payload timestamp must follow the head".to_vec();
                            return Reply::Error { code: engine::INVALID_PAYLOAD_ATTRIBUTES, message: self.error.as_slice() };
                        }
                        let forks = engine::AttributeForks {
                            canyon: self.chain.is_active(chainspec::Fork::Canyon, attributes.timestamp),
                            ecotone: self.chain.is_active(chainspec::Fork::Ecotone, attributes.timestamp),
                            holocene: self.chain.is_active(chainspec::Fork::Holocene, attributes.timestamp),
                            jovian: self.chain.is_active(chainspec::Fork::Jovian, attributes.timestamp),
                        };
                        if let Err(message) = engine::check_attributes(attributes, forks) {
                            self.error = message.to_vec();
                            return Reply::Error { code: engine::INVALID_PAYLOAD_ATTRIBUTES, message: self.error.as_slice() };
                        }
                        if let Err(error) = sequencer_list(attributes) {
                            self.error = error.into_bytes();
                            return Reply::Error { code: engine::INVALID_PAYLOAD_ATTRIBUTES, message: self.error.as_slice() };
                        }
                        let id = engine::payload_id(&self.head_hash, attributes, 3);
                        let publisher = if self.inclusion() == builder::Inclusion::Covered { Some(self.outbox.open(id)) } else { None };
                        self.deferred = Some((id, attributes.clone(), publisher));
                        Reply::ForkchoiceUpdated { status: status(Status::Valid, Some(self.head_hash), None), payload_id: Some(id) }
                    }
                }
            }
            Request::GetPayload { version, id } => {
                let arrived = crate::now_ns();
                if let Some(track) = self.payloads.get(id).and_then(|built| built.track()) {
                    let _ = track.close();
                }
                let (unsealed, deferred) = match &self.open {
                    Some(open) if open.id == *id => (self.pool.arrivals - open.retry.seen(), open.retry.deferred()),
                    _ => (0, 0),
                };

                let executed = self.inclusion() == builder::Inclusion::Exact && (unsealed > 0 || deferred > 0);
                if executed {
                    if let Err(error) = self.extend(id, "get") {
                        println!("E\textend_error\t{}\t{}", self.head.number + 1, error);
                    }
                }
                if self.open.as_ref().map(|open| open.id == *id).unwrap_or(false) {
                    self.shut("");
                }
                let resealed = crate::now_ns();
                let number = self.head.number + 1;
                match self.payloads.get_mut(id) {
                    None => Reply::Error { code: engine::UNKNOWN_PAYLOAD, message: engine::message_for(engine::UNKNOWN_PAYLOAD) },
                    Some(built) => {
                        if version.payload_version() != Version::V4 {
                            return Reply::Error { code: engine::UNSUPPORTED_FORK, message: engine::message_for(engine::UNSUPPORTED_FORK) };
                        }
                        let fresh = built.rendered_hash != Some(built.hash);
                        if let Err(error) = built.render() {
                            println!("E\trender_error\t{}\t{}", number, error);
                            return Reply::Error { code: jsonrpc::INTERNAL_ERROR, message: jsonrpc::message_for(jsonrpc::INTERNAL_ERROR) };
                        }
                        let rendered = crate::now_ns();
                        println!(
                            "E\tget\t{}\t0x{}\ttxs\t{}\treseals\t{}\tunsealed\t{}\tdeferred\t{}\texecuted\t{}\trendered\t{}\treseal\t{:.3}\trender\t{:.3}",
                            number,
                            crate::hex(&built.hash),
                            built.count,
                            built.reseals,
                            unsealed,
                            deferred,
                            executed as u8,
                            fresh as u8,
                            (resealed - arrived) as f64 / 1e6,
                            (rendered - resealed) as f64 / 1e6
                        );
                        if *version == EnvelopeVersion::V4 && !built.rendered.is_empty() {
                            return Reply::Json(built.rendered.as_slice());
                        }
                        match Payload::decode(Version::V4, built.ssz.as_slice()) {
                            Ok(payload) => Reply::Payload(engine::Envelope {
                                version: *version,
                                payload,
                                block_value: built.block_value,
                                should_override_builder: false,
                                parent_beacon_block_root: built.parent_beacon_block_root,
                                execution_requests: &[],
                            }),
                            Err(_) => Reply::Error { code: jsonrpc::INTERNAL_ERROR, message: jsonrpc::message_for(jsonrpc::INTERNAL_ERROR) },
                        }
                    }
                }
            }
            Request::SendRawTransaction(raw) => match self.ingest(raw.as_slice()) {
                Ok(hash) => Reply::TransactionHash(hash),
                Err(error) => Reply::Error { code: SERVER_ERROR, message: error.as_bytes() },
            },
            Request::TransactionByHash(hash) | Request::RawTransaction(hash) if self.pool.pool.holds(hash) => {
                let raw = matches!(request, Request::RawTransaction(_));
                self.error = match self.pool.pool.get(hash) {
                    Some(seen) if raw => seen.tx.raw.clone(),
                    Some(seen) => {
                        let mut out = json::Writer::new();
                        crate::pool::write_waiting(&mut out, &seen.tx);
                        out.into_bytes()
                    }
                    None => Vec::new(),
                };
                if raw {
                    Reply::Data(self.error.as_slice())
                } else {
                    Reply::Json(self.error.as_slice())
                }
            }
            Request::SetMaxDaSize { transaction, block } => {
                self.pool.set_da(*transaction, *block);
                println!("E\tda_limits\ttx\t{}\tblock\t{}", transaction, block);
                Reply::Flag(true)
            }
            Request::PoolStatus => {
                let counts = self.pool.pool.counts();
                self.error = crate::pool::status_of(counts.pending as u64, counts.queued as u64);
                Reply::Json(self.error.as_slice())
            }
            Request::PoolContent | Request::PoolContentFrom(_) | Request::PoolInspect => {
                let rendered = match request {
                    Request::PoolContentFrom(address) => crate::pool::content_of(self.pool.listed(Some(address)), false, rpc::DEFAULT_MAX_RESPONSE_BYTES),
                    Request::PoolInspect => crate::pool::inspect_of(self.pool.listed(None), rpc::DEFAULT_MAX_RESPONSE_BYTES),
                    _ => crate::pool::content_of(self.pool.listed(None), true, rpc::DEFAULT_MAX_RESPONSE_BYTES),
                };
                match rendered {
                    Some(text) => {
                        self.error = text;
                        Reply::Json(self.error.as_slice())
                    }
                    None => Reply::Error { code: crate::history::LIMIT_EXCEEDED, message: b"response too large" },
                }
            }
            Request::BlockByNumber { .. }
            | Request::BlockByHash { .. }
            | Request::Balance { .. }
            | Request::TransactionCount { .. }
            | Request::Code { .. }
            | Request::StorageAt { .. }
            | Request::Proof { .. }
            | Request::TransactionReceipt(_)
            | Request::TransactionByHash(_)
            | Request::BlockTransactionCountByNumber(_)
            | Request::BlockTransactionCountByHash(_)
            | Request::TransactionByBlockNumberAndIndex { .. }
            | Request::TransactionByBlockHashAndIndex { .. }
            | Request::BlockReceipts(_)
            | Request::GetLogs(_)
            | Request::FeeHistory(_)
            | Request::GasPrice
            | Request::MaxPriorityFeePerGas
            | Request::Syncing
            | Request::NetVersion
            | Request::Call { .. }
            | Request::EstimateGas { .. } => self.query(request),
            Request::Subscribe(_) | Request::Unsubscribe(_) => Reply::Error { code: SERVER_ERROR, message: b"notifications not supported" },
            Request::NewFilter(_)
            | Request::NewBlockFilter
            | Request::GetFilterChanges(_)
            | Request::GetFilterLogs(_)
            | Request::UninstallFilter(_)
            | Request::BaseFee
            | Request::BlobBaseFee
            | Request::HeaderByNumber(_)
            | Request::HeaderByHash(_)
            | Request::BlockAccessList(_)
            | Request::UncleCount(_)
            | Request::RawHeader(_)
            | Request::RawBlock(_)
            | Request::RawTransaction(_)
            | Request::RawReceipts(_)
            | Request::RawBlockAccessList(_)
            | Request::NewEthereumPayload(_)
            | Request::EthereumForkchoice(_)
            | Request::PayloadBodiesByHash { .. }
            | Request::PayloadBodiesByRange { .. }
            | Request::GetBlobs { .. }
            | Request::Trace(_) => Reply::Error { code: jsonrpc::METHOD_NOT_FOUND, message: jsonrpc::message_for(jsonrpc::METHOD_NOT_FOUND) },
            Request::NewPayload(submitted) => {
                let arrived = crate::now_ns();
                let roll = self.roll.take();
                let payload = match submitted.payload() {
                    Ok(payload) => payload,
                    Err(_) => return Reply::PayloadStatus(status(Status::Invalid, None, Some(b"undecodable payload"))),
                };
                let hash = payload.block_hash();
                let known = self.payloads.values().find(|built| built.hash == hash && built.holds(&payload)).map(|built| built.header.transactions_root);
                let transactions_root = known.unwrap_or_else(|| match &roll {
                    Some(roll) => payload.transactions_root_over(roll.leaves().as_slice()),
                    None => payload.transactions_root(),
                });
                let header = match payload.to_header_with_transactions_root(Some(submitted.parent_beacon_block_root), transactions_root) {
                    Ok(header) if header.hash() == hash => header,
                    _ => return Reply::PayloadStatus(status(Status::Invalid, None, Some(b"block hash mismatch"))),
                };
                if self.canonical(&hash) || self.known_canonical(header.number, &hash) {
                    return Reply::PayloadStatus(status(Status::Valid, Some(hash), None));
                }
                if payload.parent_hash() != self.head_hash && self.side.contains_key(&hash) {
                    return Reply::PayloadStatus(status(Status::Accepted, None, None));
                }
                self.side.remove(&hash);
                let block = match decode_block(submitted, &payload, &header) {
                    Ok(block) => block,
                    Err(error) => {
                        self.error = error.into_bytes();
                        return Reply::PayloadStatus(status(Status::Invalid, None, Some(self.error.as_slice())));
                    }
                };
                println!("E\tpayload\t{}\tdecode\t{:.3}", block.header.number, (crate::now_ns() - arrived) as f64 / 1e6);
                let parent = block.header.parent_hash;
                if parent != self.head_hash {
                    if self.canonical(&parent) || self.side.contains_key(&parent) {
                        println!("E\tside\t{}\t0x{}", block.header.number, crate::hex(&hash));
                        self.side.insert(hash, block);
                        return Reply::PayloadStatus(status(Status::Accepted, None, None));
                    }
                    return Reply::PayloadStatus(status(Status::Syncing, None, None));
                }
                match self.admit(block, roll) {
                    Ok(()) => Reply::PayloadStatus(status(Status::Valid, Some(hash), None)),
                    Err(error) => {
                        println!("E\timport_error\t{}\t{}", payload.block_number(), error);
                        if self.unsound() {
                            return Reply::Error { code: SERVER_ERROR, message: STATE_LOST };
                        }
                        self.error = error.into_bytes();
                        Reply::PayloadStatus(status(Status::Invalid, Some(parent), Some(self.error.as_slice())))
                    }
                }
            }
        }
    }
}
