use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use ethereum::EthBlock;
use evm::{AccountInfo, Address, B256};
use executor::{BlockContext, Senders, Simulation, TxError};
use follow::tail::Fault;
use json::{Document, Writer};
use ledger::Depth;
use node::ExecHeader;
use rpc::{BlockTag, CallRequest, Reply, TraceFilter, TraceRequest};
use sched::StateReader;
use tracer::{Bench, Chain, Job, Ledger, Location, Piece, Plan, Pulse, Tracer};
use u256::U256;

use crate::history::{Entry, Gathered, Held, Pages, Refusal, LIMIT_EXCEEDED, NOT_FOUND, SERVER_ERROR};
use crate::network::Network;
use crate::rpc_service::{refuse, rejection, Answer, Backing, Heir, Moment, Published, Shared, Trouble, Worker, GLANCE, LONGEST_WAIT, MOST_CALL_GAS, TURN};

const ONE_LIMIT: Duration = Duration::from_secs(5);
const BLOCK_LIMIT: Duration = Duration::from_secs(60);
const MOST_KEPT: usize = 8;
const MOST_KEPT_BYTES: usize = 64 << 20;
const MOST_FILTERED: u64 = 100;
const MOST_CODE_BYTES: u64 = 8 << 20;

pub fn most_memory(workers: usize, most_bytes: usize) -> u64 {
    (workers.max(1) as u64).saturating_mul(MOST_CODE_BYTES.saturating_add(most_bytes as u64)).saturating_add(MOST_KEPT_BYTES as u64)
}

pub struct Traces {
    kept: Mutex<VecDeque<(B256, Arc<Ledger>)>>,
    helpers: AtomicUsize,
}

struct Helpers<'t> {
    from: &'t Traces,
    count: usize,
}

impl Drop for Helpers<'_> {
    fn drop(&mut self) {
        self.from.helpers.fetch_add(self.count, Ordering::AcqRel);
    }
}

impl Traces {
    pub fn new(workers: usize) -> Traces {
        Traces { kept: Mutex::new(VecDeque::new()), helpers: AtomicUsize::new(workers.max(1)) }
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<(B256, Arc<Ledger>)>> {
        self.kept.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn find(&self, hash: &B256) -> Option<Arc<Ledger>> {
        self.lock().iter().find(|(held, _)| held == hash).map(|(_, ledger)| Arc::clone(ledger))
    }

    fn keep(&self, hash: &B256, ledger: Arc<Ledger>) {
        if ledger.size() > MOST_KEPT_BYTES {
            return;
        }
        let mut kept = self.lock();
        kept.retain(|(held, _)| held != hash);
        kept.push_back((*hash, ledger));
        while kept.len() > MOST_KEPT || kept.iter().map(|(_, ledger)| ledger.size()).sum::<usize>() > MOST_KEPT_BYTES {
            kept.pop_front();
        }
    }

    fn helpers(&self, wanted: usize) -> Helpers<'_> {
        let mut count = 0;
        let _ = self.helpers.fetch_update(Ordering::AcqRel, Ordering::Acquire, |free| {
            count = free.min(wanted);
            Some(free - count)
        });
        Helpers { from: self, count }
    }
}

struct Clock<'c> {
    running: &'c AtomicBool,
    began: Instant,
    limit: Duration,
    turn_ends: AtomicU64,
}

impl<'c> Clock<'c> {
    fn new(shared: &'c Shared, limit: Duration) -> Clock<'c> {
        Clock { running: &shared.block_running, began: Instant::now(), limit, turn_ends: AtomicU64::new(0) }
    }
}

impl Pulse for Clock<'_> {
    fn beat(&self) -> bool {
        let since = self.began.elapsed();
        if since >= self.limit {
            return false;
        }
        if self.running.load(Ordering::Relaxed) && since.as_nanos() as u64 >= self.turn_ends.load(Ordering::Relaxed) {
            while self.running.load(Ordering::Relaxed) && self.began.elapsed() < since + LONGEST_WAIT {
                std::thread::sleep(GLANCE);
            }
            self.turn_ends.store((self.began.elapsed() + TURN).as_nanos() as u64, Ordering::Relaxed);
        }
        true
    }
}

struct Window<'w> {
    backing: RefCell<Backing<'w>>,
    fault: &'w Mutex<Option<Fault>>,
}

impl Window<'_> {
    fn note<T>(&self, found: Result<T, Fault>) -> Option<T> {
        match found {
            Ok(value) => Some(value),
            Err(fault) => {
                let mut held = self.fault.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                *held = held.or(Some(fault));
                None
            }
        }
    }
}

impl StateReader for Window<'_> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        let found = self.backing.borrow_mut().account(address);
        self.note(found)
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        let found = self.backing.borrow_mut().slot(address, &slot.to_be_bytes());
        self.note(found)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        let mut backing = self.backing.borrow_mut();
        let code = node::Backing::code(&mut *backing, code_hash);
        match backing.fault.take() {
            Some(fault) => self.note(Err(fault)),
            None => Some(code),
        }
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        let mut backing = self.backing.borrow_mut();
        let hash = node::Backing::block_hash(&mut *backing, number);
        match backing.fault.take() {
            Some(fault) => self.note(Err(fault)),
            None => Some(hash),
        }
    }
}

struct Windows<'w> {
    shared: &'w Shared,
    view: &'w Published,
    moment: &'w Option<Moment>,
    header: &'w ExecHeader,
    fault: Mutex<Option<Fault>>,
    heir: Option<Heir>,
    owner: ThreadId,
}

impl<'w> Windows<'w> {
    fn window(&'w self) -> Window<'w> {
        if std::thread::current().id() != self.owner {
            if let Some(heir) = &self.heir {
                heir.follow();
            }
        }
        let mut backing = Backing::new(self.shared, self.view, self.moment.clone());
        backing.header = Some(self.header);
        Window { backing: RefCell::new(backing), fault: &self.fault }
    }

    fn trouble(&self, trouble: tracer::Trouble) -> Trouble {
        match trouble {
            tracer::Trouble::Missing => {
                let held = self.fault.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                Trouble::Fault(held.unwrap_or(Fault::Failed))
            }
            tracer::Trouble::Late => said(SERVER_ERROR, "execution timeout"),
            tracer::Trouble::TooLarge => said(LIMIT_EXCEEDED, "response too large"),
            tracer::Trouble::BadFrame => said(SERVER_ERROR, "tracing failed: invalid call frame"),
            tracer::Trouble::Refused(error) => said(SERVER_ERROR, &format!("tracing failed: {}", String::from_utf8_lossy(rejection(error)))),
        }
    }
}

impl<'w> tracer::Readers for &'w Windows<'w> {
    type Reader = Window<'w>;

    fn reader(&self) -> Option<Window<'w>> {
        Some(self.window())
    }
}

fn said(code: i32, message: &str) -> Trouble {
    Trouble::Refusal(Refusal { code, message: String::from(message) })
}

struct Subject {
    raw: Vec<u8>,
    hash: B256,
    header: ExecHeader,
    senders: Vec<Address>,
    first_logs: Vec<u64>,
    list: Option<Vec<u8>>,
    moment: Option<Moment>,
}

struct Settings {
    tracer: Tracer,
    limit: Duration,
    before: Option<usize>,
}

fn duration(text: &[u8]) -> Option<Duration> {
    let of_number = |byte: &u8| byte.is_ascii_digit() || *byte == b'.';
    let mut whole = 0f64;
    let mut left = text;
    if text.is_empty() || text.len() > 32 {
        return None;
    }
    while !left.is_empty() {
        let (number, rest) = left.split_at_checked(left.iter().position(|byte| !of_number(byte))?)?;
        let (unit, rest) = rest.split_at_checked(rest.iter().position(of_number).unwrap_or(rest.len()))?;
        let number: f64 = std::str::from_utf8(number).ok()?.parse().ok()?;
        left = rest;
        whole += number
            * match unit {
                b"h" => 3600.0,
                b"m" => 60.0,
                b"s" => 1.0,
                b"ms" => 1e-3,
                b"us" | b"\xc2\xb5s" | b"\xce\xbcs" => 1e-6,
                b"ns" => 1e-9,
                _ => return None,
            };
    }
    Some(Duration::from_secs_f64(whole.min(BLOCK_LIMIT.as_secs_f64())))
}

fn settings(options: &[u8], limit: Duration) -> Result<Settings, Trouble> {
    let document = Document::parse(options).map_err(|_| said(SERVER_ERROR, "trace options cannot be read"))?;
    let root = document.root();
    let tracer = Tracer::parse(Some(&root)).map_err(|text| said(SERVER_ERROR, &String::from_utf8_lossy(&text)))?;
    let mut settings = Settings { tracer, limit, before: None };
    if root.kind() != json::Kind::Object {
        return Ok(settings);
    }
    if let Some(asked) = root.get(b"timeout").filter(|asked| !asked.is_null()) {
        settings.limit = asked.as_str_raw().and_then(duration).ok_or_else(|| said(SERVER_ERROR, "timeout must be a duration such as 10s"))?;
    }
    for name in [&b"stateOverrides"[..], b"blockOverrides"] {
        if root.get(name).is_some_and(|held| !held.is_null() && held.len() > 0) {
            return Err(said(SERVER_ERROR, "state and block overrides are not supported"));
        }
    }
    if let Some(asked) = root.get(b"txIndex").filter(|asked| !asked.is_null()) {
        let index = asked.as_str_raw().and_then(|raw| hex::decode_quantity_u64(raw).ok()).ok_or_else(|| said(SERVER_ERROR, "txIndex must be a quantity"))?;
        settings.before = Some(usize::try_from(index).unwrap_or(usize::MAX));
    }
    Ok(settings)
}

fn families(kinds: &[u8]) -> Result<Tracer, Trouble> {
    let document = Document::parse(kinds).map_err(|_| said(SERVER_ERROR, "trace types cannot be read"))?;
    let families = Tracer::families(&document.root()).map_err(|text| said(SERVER_ERROR, &String::from_utf8_lossy(&text)))?;
    Ok(Tracer::Parity(families))
}

fn natives_of(network: &Network, time: u64) -> native::BaseNatives {
    match network {
        Network::Base(chain) => native::BaseNatives::for_chain(chain, time),
        Network::Ethereum(_) => native::BaseNatives::new(chainspec::Fork::Bedrock, None),
    }
}

fn parent_of(worker: &Worker, view: &Published, header: &ExecHeader) -> Result<Option<Moment>, Trouble> {
    if header.number == 0 {
        return Err(said(SERVER_ERROR, "genesis is not traceable"));
    }
    let moment = worker.moment(view, BlockTag::Number(header.number - 1))?;
    if moment.as_ref().map_or(view.hash, |moment| moment.hash) != header.parent_hash {
        return Err(said(NOT_FOUND, "the parent block is not in this chain"));
    }
    Ok(moment)
}

fn subject_of(worker: &mut Worker, view: &Published, held: &Held) -> Result<Subject, Trouble> {
    let shared = Arc::clone(&worker.shared);
    let chronicle = shared.chronicle(view);
    let mut pages = Pages { disk: chronicle.disk, rest: &mut || worker.give_way() };
    let entry: Arc<Entry> = pages.fetch(held, Depth::Whole)?;
    let header = node::parse_header(entry.raw_header()).ok_or(Trouble::Fault(Fault::Failed))?;
    let list = if shared.network.has_access_lists(header.timestamp) { pages.access_list(held)? } else { None };
    let moment = parent_of(worker, view, &header)?;
    Ok(Subject { raw: entry.encoded_block(), hash: entry.hash(), header, senders: entry.senders().to_vec(), first_logs: entry.first_logs(), list, moment })
}

fn subject_from(worker: &Worker, view: &Published, raw: &[u8]) -> Result<Subject, Trouble> {
    let malformed = || said(SERVER_ERROR, "could not decode block");
    let block = EthBlock::decode(raw).map_err(|_| malformed())?;
    let mut header_raw = Vec::new();
    block.header.encode(&mut header_raw);
    let header = node::parse_header(header_raw.as_slice()).ok_or_else(malformed)?;
    let moment = parent_of(worker, view, &header)?;
    Ok(Subject { raw: raw.to_vec(), hash: keccak::keccak256(header_raw.as_slice()), header, senders: Vec::new(), first_logs: Vec::new(), list: None, moment })
}

fn block_at(worker: &mut Worker, view: &Published, tag: BlockTag) -> Result<Option<Subject>, Trouble> {
    if tag == BlockTag::Pending {
        return Err(said(SERVER_ERROR, "tracing on top of pending is not supported"));
    }
    let shared = Arc::clone(&worker.shared);
    match shared.chronicle(view).gather(&rpc::Request::BlockReceipts(tag), 1) {
        Some(found) => match found? {
            Gathered::Block(held) => subject_of(worker, view, &held).map(Some),
            _ => Ok(None),
        },
        None => Ok(None),
    }
}

fn transaction_at(worker: &mut Worker, view: &Published, hash: &B256) -> Result<Option<(Subject, usize)>, Trouble> {
    let shared = Arc::clone(&worker.shared);
    match shared.chronicle(view).gather(&rpc::Request::TransactionReceipt(*hash), 1) {
        Some(found) => match found? {
            Gathered::Transaction(held, index) => Ok(Some((subject_of(worker, view, &held)?, index))),
            _ => Ok(None),
        },
        None => Ok(None),
    }
}

type Work<'w, 's> = Job<'s, &'w Windows<'w>, native::BaseNatives, Clock<'s>>;

struct Desk<'d> {
    shared: &'d Shared,
    view: &'d Published,
    heir: Option<Heir>,
    limit: Duration,
    workers: usize,
}

impl Desk<'_> {
    fn over<T>(&self, subject: &Subject, work: impl FnOnce(&Plan, &Work) -> Result<T, tracer::Trouble>) -> Result<T, Trouble> {
        let block = EthBlock::decode(subject.raw.as_slice()).map_err(|_| said(SERVER_ERROR, "could not decode block"))?;
        let windows = Windows {
            shared: self.shared,
            view: self.view,
            moment: &subject.moment,
            header: &subject.header,
            fault: Mutex::new(None),
            heir: self.heir.clone(),
            owner: std::thread::current().id(),
        };
        let natives = natives_of(&self.shared.network, subject.header.timestamp);
        let clock = Clock::new(self.shared, self.limit);
        let job = Job { readers: &&windows, natives: &natives, pulse: &clock, most_bytes: self.shared.most_bytes, workers: self.workers };
        let hash = Some(subject.hash);
        let senders = subject.senders.as_slice();
        let done = match self.shared.network {
            Network::Base(config) => {
                let input = node::block_input(&subject.header, block.transactions.as_slice(), Senders::Unknown);
                Plan::new(Chain::Base { config, input: &input }, hash, senders).and_then(|plan| work(&plan, &job))
            }
            Network::Ethereum(config) => {
                let Ok(rules) = ethereum::Rules::at(config, subject.header.timestamp) else { return Err(said(SERVER_ERROR, "unsupported fork")) };
                Plan::new(Chain::Ethereum { rules: &rules, block: &block }, hash, senders).and_then(|plan| work(&plan, &job))
            }
        };
        done.map_err(|trouble| windows.trouble(trouble))
    }

    fn held(&self, subject: &Subject, before: usize) -> Option<Arc<Ledger>> {
        if let Some(ledger) = self.shared.traces.find(&subject.hash).filter(|ledger| ledger.covers(before)) {
            return Some(ledger);
        }
        let count = subject.first_logs.len().checked_sub(1)?;
        let list = bal::Bal::parse(subject.list.as_ref()?.as_slice(), count, subject.header.gas_limit).ok()?;
        let ledger = Arc::new(Ledger::of_list(&list, subject.first_logs.clone(), count));
        self.shared.traces.keep(&subject.hash, Arc::clone(&ledger));
        Some(ledger)
    }

    fn ledger(&self, subject: &Subject, plan: &Plan, job: &Work, before: usize) -> Result<Arc<Ledger>, tracer::Trouble> {
        if let Some(ledger) = self.held(subject, before) {
            return Ok(ledger);
        }
        let until = if self.shared.traces.find(&subject.hash).is_some() { plan.units.len() } else { before };
        let ledger = Arc::new(tracer::build(plan, job, until)?);
        self.shared.traces.keep(&subject.hash, Arc::clone(&ledger));
        Ok(ledger)
    }

    fn whole(&self, subject: &Subject, tracer: &Tracer) -> Result<(Vec<Piece>, Vec<B256>), Trouble> {
        self.over(subject, |plan, job| {
            let last = plan.units.len().saturating_sub(1);
            let held = self.held(subject, last);
            let (pieces, built) = tracer::trace_all(plan, job, held.as_deref(), tracer)?;
            if let Some(built) = built {
                self.shared.traces.keep(&subject.hash, Arc::new(built));
            }
            Ok((pieces, plan.units.iter().map(|unit| unit.hash).collect()))
        })
    }

    fn one(&self, subject: &Subject, at: usize, tracer: &Tracer) -> Result<Vec<u8>, Trouble> {
        self.over(subject, |plan, job| {
            let ledger = self.ledger(subject, plan, job, at)?;
            let mut location = plan.location(at);
            if matches!(tracer, Tracer::Parity(_)) {
                location.block = None;
            }
            tracer::trace_one(plan, job, &ledger, at, tracer, &location)
        })
    }

    fn frames(&self, subject: &Subject, filter: &TraceFilter) -> Result<Vec<Piece>, Trouble> {
        self.over(subject, |plan, job| {
            let last = plan.units.len().saturating_sub(1);
            let held = self.held(subject, last);
            let (pieces, built) = tracer::frames_of_all(plan, job, held.as_deref(), filter.from.as_slice(), filter.to.as_slice(), filter.both)?;
            if let Some(built) = built {
                self.shared.traces.keep(&subject.hash, Arc::new(built));
            }
            Ok(pieces)
        })
    }

    fn frames_of(&self, subject: &Subject, at: usize, path: Option<&[u64]>) -> Result<Vec<u8>, Trouble> {
        self.over(subject, |plan, job| {
            let ledger = self.ledger(subject, plan, job, at)?;
            tracer::frames_of_one(plan, job, &ledger, at, path)
        })
    }
}

fn joined(pieces: &[Piece]) -> Vec<u8> {
    let size: usize = pieces.iter().map(|piece| piece.text.len() + 1).sum();
    let mut out = Vec::with_capacity(size + 2);
    out.push(b'[');
    for piece in pieces.iter().filter(|piece| !piece.text.is_empty()) {
        if out.len() > 1 {
            out.push(b',');
        }
        out.extend_from_slice(piece.text.as_slice());
    }
    out.push(b']');
    out
}

fn with_hashes(pieces: &[Piece], hashes: &[B256]) -> Vec<u8> {
    let size: usize = pieces.iter().map(|piece| piece.text.len() + 96).sum();
    let mut out = Writer::with_capacity(size + 2);
    out.begin_array();
    for (piece, hash) in pieces.iter().zip(hashes.iter()) {
        out.begin_object();
        out.key(b"txHash");
        out.hex_bytes(hash);
        out.key(b"result");
        out.raw(piece.text.as_slice());
        out.end_object();
    }
    out.end_array();
    out.into_bytes()
}

fn fits(shared: &Shared, text: Vec<u8>) -> Result<Answer, Trouble> {
    if text.len() > shared.most_bytes { Err(said(LIMIT_EXCEEDED, "response too large")) } else { Ok(Answer::Json(text)) }
}

fn everything() -> TraceFilter {
    TraceFilter { from_block: None, to_block: None, from: Vec::new(), to: Vec::new(), both: true, after: 0, count: None }
}

struct Scene {
    context: BlockContext,
    header: ExecHeader,
    moment: Option<Moment>,
}

fn scene_after(worker: &Worker, view: &Published, tag: BlockTag) -> Result<Scene, Trouble> {
    let moment = worker.moment(view, tag)?;
    let header = ExecHeader::clone(worker.header_at(view, moment.as_ref())?.as_ref());
    let context = match worker.shared.network {
        Network::Base(chain) => executor::block_context(chain, &node::block_input(&header, &[], Senders::Unknown), None).ok(),
        Network::Ethereum(config) => {
            let extra = worker.scene_at(view, moment.as_ref())?;
            let block = evm::BlockEnv {
                number: header.number,
                coinbase: header.coinbase,
                timestamp: header.timestamp,
                gas_limit: header.gas_limit,
                basefee: header.base_fee,
                prevrandao: header.prevrandao,
                blob_basefee: extra.blob_price,
                slot_number: extra.slot_number,
            };
            ethereum::Rules::at(config, header.timestamp).ok().map(|rules| BlockContext::ethereum(config.chain_id, rules.spec, block))
        }
    };
    match context {
        Some(context) => Ok(Scene { context, header, moment }),
        None => Err(said(SERVER_ERROR, "unsupported fork")),
    }
}

fn simulation_of(call: &CallRequest, basefee: U256) -> Simulation {
    let word = |held: Option<[u8; 32]>| held.map(|word| U256::from_be_bytes(&word));
    let gas_price = match (word(call.gas_price), word(call.max_fee_per_gas)) {
        (Some(price), _) => price,
        (None, Some(cap)) => {
            let offered = basefee.add(word(call.max_priority_fee_per_gas).unwrap_or(U256::ZERO));
            if cap.lt(offered) { cap } else { offered }
        }
        (None, None) => U256::ZERO,
    };
    Simulation { from: call.from.unwrap_or([0u8; 20]), to: call.to, value: U256::from_be_bytes(&call.value), input: call.input.clone(), gas_price }
}

fn list_from(list: &rpc::AccessList) -> Vec<(Address, Vec<U256>)> {
    list.iter().map(|(address, keys)| (*address, keys.iter().map(U256::from_be_bytes).collect())).collect()
}

fn gas_for(call: &CallRequest, context: &BlockContext) -> u64 {
    let most = executor::most_call_gas(context).min(MOST_CALL_GAS);
    call.gas.map_or(most, |gas| gas.min(most))
}

const NOWHERE: Location = Location { block: None, transaction: None };

fn refused_call(windows: &Windows, trouble: tracer::Trouble) -> Trouble {
    match trouble {
        tracer::Trouble::Refused(error) => said(SERVER_ERROR, &String::from_utf8_lossy(rejection(error))),
        trouble => windows.trouble(trouble),
    }
}

fn windows_over<'w>(worker: &Worker, view: &'w Published, shared: &'w Shared, scene: &'w Scene) -> Windows<'w> {
    Windows { shared, view, moment: &scene.moment, header: &scene.header, fault: Mutex::new(None), heir: worker.heir.clone(), owner: std::thread::current().id() }
}

fn trace_calls(worker: &Worker, view: &Published, calls: &[(CallRequest, rpc::AccessList, Tracer)], tag: BlockTag, limit: Duration) -> Result<Vec<Vec<u8>>, Trouble> {
    let shared = Arc::clone(&worker.shared);
    let scene = scene_after(worker, view, tag)?;
    let windows = windows_over(worker, view, &shared, &scene);
    let natives = natives_of(&shared.network, scene.header.timestamp);
    let clock = Clock::new(&shared, limit);
    let window = windows.window();
    let mut versions = tracer::Versions::new();
    let mut texts = Vec::with_capacity(calls.len());
    let mut size = 0;
    for (index, (request, list, tracer)) in calls.iter().enumerate() {
        let mut bench = Bench::new(&scene.context, &natives, &clock, shared.most_bytes);
        let simulation = simulation_of(request, scene.header.base_fee);
        let list = list_from(list);
        let call = tracer::Call { call: &simulation, gas_limit: gas_for(request, &scene.context), list: list.as_slice() };
        let past = versions.at(index as u32, &window);
        let (ran, text) = bench.trace_call(&past, &call, tracer, &NOWHERE).map_err(|trouble| refused_call(&windows, trouble))?;
        versions.record(index as u32, ran.writes.as_slice(), ran.codes.as_slice());
        size += text.len();
        if size + versions.size() > shared.most_bytes.saturating_add(MOST_KEPT_BYTES) {
            return Err(said(LIMIT_EXCEEDED, "response too large"));
        }
        texts.push(text);
    }
    Ok(texts)
}

fn trace_call_inside(desk: &Desk, subject: &Subject, request: &CallRequest, list: &rpc::AccessList, settings: &Settings, before: usize) -> Result<Vec<u8>, Trouble> {
    let simulation = simulation_of(request, subject.header.base_fee);
    let list = list_from(list);
    let count = subject.first_logs.len().saturating_sub(1);
    if before >= count {
        return Err(said(SERVER_ERROR, &format!("transaction index {} out of range for block {}", before, subject.header.number)));
    }
    desk.over(subject, |plan, job| {
        let ledger = desk.ledger(subject, plan, job, before)?;
        let base = tracer::Readers::reader(job.readers).ok_or(tracer::Trouble::Missing)?;
        let past = ledger.versions.at(before as u32 + 1, &base);
        let mut bench = Bench::new(&plan.context, job.natives, job.pulse, job.most_bytes);
        let call = tracer::Call { call: &simulation, gas_limit: gas_for(request, &plan.context), list: list.as_slice() };
        bench.trace_call(&past, &call, &settings.tracer, &NOWHERE).map(|(_, text)| text)
    })
}

fn list_accesses(worker: &Worker, view: &Published, request: &CallRequest, list: &rpc::AccessList, tag: BlockTag) -> Result<Vec<u8>, Trouble> {
    let shared = Arc::clone(&worker.shared);
    let scene = scene_after(worker, view, tag)?;
    let windows = windows_over(worker, view, &shared, &scene);
    let natives = natives_of(&shared.network, scene.header.timestamp);
    let clock = Clock::new(&shared, ONE_LIMIT);
    let window = windows.window();
    let simulation = simulation_of(request, scene.header.base_fee);
    let given = list_from(list);
    let listed = tracer::list_accesses(&scene.context, &window, &natives, &clock, &simulation, gas_for(request, &scene.context), given.as_slice()).map_err(|trouble| refused_call(&windows, trouble))?;
    let mut out = Writer::new();
    tracer::write_list(&mut out, &listed);
    Ok(out.into_bytes())
}

struct Sieve<'f> {
    filter: &'f TraceFilter,
    first: u64,
    count: usize,
    next: AtomicUsize,
    stopped: AtomicBool,
    held: AtomicUsize,
    most: usize,
}

impl Sieve<'_> {
    fn next(&self) -> Option<usize> {
        if self.stopped.load(Ordering::Relaxed) || self.held.load(Ordering::Relaxed) > self.most {
            return None;
        }
        Some(self.next.fetch_add(1, Ordering::Relaxed)).filter(|at| *at < self.count)
    }

    fn hold(&self, pieces: &[Piece]) {
        self.held.fetch_add(pieces.iter().map(|piece| piece.text.len()).sum(), Ordering::Relaxed);
    }

    fn reached(&self) -> usize {
        self.next.load(Ordering::Relaxed).min(self.count)
    }
}

type Sifted = Result<Vec<(usize, Vec<Piece>)>, Trouble>;

fn sift(worker: &mut Worker, view: &Published, sieve: &Sieve, clock: &Clock) -> Sifted {
    let mut done = Vec::new();
    while let Some(at) = sieve.next() {
        let left = clock.limit.saturating_sub(clock.began.elapsed());
        let found = block_at(worker, view, BlockTag::Number(sieve.first + at as u64)).and_then(|subject| {
            let subject = subject.ok_or_else(|| said(NOT_FOUND, "block not found"))?;
            let shared = Arc::clone(&worker.shared);
            Desk { shared: &shared, view, heir: worker.heir.clone(), limit: left, workers: 1 }.frames(&subject, sieve.filter)
        });
        match found {
            Ok(pieces) => {
                sieve.hold(&pieces);
                done.push((at, pieces));
            }
            Err(trouble) => {
                sieve.stopped.store(true, Ordering::Relaxed);
                return Err(trouble);
            }
        }
    }
    Ok(done)
}

struct Taken {
    out: Vec<u8>,
    skip: u64,
    left: u64,
}

impl Taken {
    fn take(&mut self, piece: &Piece) {
        let held = piece.ends.len() as u64;
        let skipped = self.skip.min(held);
        let taken = (held - skipped).min(self.left);
        self.skip -= skipped;
        self.left -= taken;
        if taken == 0 {
            return;
        }
        let end_of = |count: u64| (count as usize).checked_sub(1).and_then(|at| piece.ends.get(at)).copied();
        let Some(text) = end_of(skipped + taken).and_then(|to| piece.text.get(end_of(skipped).map_or(0, |end| end + 1)..to)) else { return };
        if self.out.len() > 1 {
            self.out.push(b',');
        }
        self.out.extend_from_slice(text);
    }
}

fn filtered(worker: &mut Worker, view: &Published, filter: &TraceFilter) -> Result<Answer, Trouble> {
    let shared = Arc::clone(&worker.shared);
    let bound = |tag: Option<BlockTag>| -> Result<u64, Trouble> { shared.chronicle(view).number(tag.unwrap_or(BlockTag::Latest))?.ok_or_else(|| said(NOT_FOUND, "block not found")) };
    let (first, last) = (bound(filter.from_block)?, bound(filter.to_block)?);
    if first > last {
        return Err(said(jsonrpc::INVALID_PARAMS, "fromBlock is greater than toBlock"));
    }
    if last > view.number {
        return Err(said(jsonrpc::INVALID_PARAMS, "block range extends beyond current head block"));
    }
    if last - first >= MOST_FILTERED {
        return Err(said(LIMIT_EXCEEDED, &format!("block range exceeds limit of {} blocks", MOST_FILTERED)));
    }
    let clock = Clock::new(&shared, BLOCK_LIMIT);
    let whole = (last - first) as usize + 1;
    let helpers = shared.traces.helpers(whole - 1);
    let mut taken = Taken { out: vec![b'['], skip: filter.after, left: filter.count.unwrap_or(u64::MAX) };
    let mut done = 0;
    while done < whole && taken.left > 0 {
        let count = (whole - done).min(4 * (helpers.count + 1));
        let sieve = Sieve { filter, first: first + done as u64, count, next: AtomicUsize::new(0), stopped: AtomicBool::new(false), held: AtomicUsize::new(0), most: shared.most_bytes / 2 };
        let mut parts: Vec<Sifted> = Vec::with_capacity(helpers.count + 1);
        let heir = worker.heir.clone();
        std::thread::scope(|scope| {
            let mut running = Vec::with_capacity(helpers.count);
            for _ in 1..count.min(helpers.count + 1) {
                let work = || {
                    if let Some(heir) = &heir {
                        heir.follow();
                    }
                    let mut helper = Worker::new(Arc::clone(&shared));
                    helper.heir = heir.clone();
                    sift(&mut helper, view, &sieve, &clock)
                };
                running.extend(std::thread::Builder::new().spawn_scoped(scope, work));
            }
            parts.push(sift(worker, view, &sieve, &clock));
            for one in running {
                parts.push(one.join().unwrap_or(Err(Trouble::Fault(Fault::Failed))));
            }
        });
        let mut blocks: Vec<Vec<Piece>> = Vec::new();
        blocks.resize_with(sieve.reached(), Vec::new);
        for part in parts {
            for (at, pieces) in part? {
                if let Some(place) = blocks.get_mut(at) {
                    *place = pieces;
                }
            }
        }
        for piece in blocks.iter().flat_map(|pieces| pieces.iter()) {
            taken.take(piece);
        }
        if taken.out.len() > shared.most_bytes {
            return Err(said(LIMIT_EXCEEDED, "response too large"));
        }
        done += sieve.reached();
    }
    taken.out.push(b']');
    fits(&shared, taken.out)
}

pub fn answer(worker: &mut Worker, view: &Published, request: &TraceRequest) -> Result<Answer, Trouble> {
    let shared = Arc::clone(&worker.shared);
    shared.berths.look();
    worker.berth.shift(&shared.berths);
    let heir = worker.heir.clone();
    let desk = |limit: Duration, workers: usize| Desk { shared: &shared, view, heir: heir.clone(), limit, workers };
    let nothing = || Ok(Answer::Plain(Reply::Null));
    let no_block = || said(NOT_FOUND, "block not found");
    let no_transaction = || said(SERVER_ERROR, "transaction not found");
    let traced = |subject: &Subject, tracer: &Tracer, limit: Duration| {
        let helpers = shared.traces.helpers(subject.first_logs.len().max(2) - 1);
        desk(limit, helpers.count + 1).whole(subject, tracer)
    };
    match request {
        TraceRequest::Transaction { hash, options } => {
            let settings = settings(options, ONE_LIMIT)?;
            let (subject, at) = transaction_at(worker, view, hash)?.ok_or_else(no_transaction)?;
            fits(&shared, desk(settings.limit, 1).one(&subject, at, &settings.tracer)?)
        }
        TraceRequest::Block { tag, options } => {
            let settings = settings(options, BLOCK_LIMIT)?;
            let subject = block_at(worker, view, *tag)?.ok_or_else(no_block)?;
            let (pieces, hashes) = traced(&subject, &settings.tracer, settings.limit)?;
            fits(&shared, with_hashes(pieces.as_slice(), hashes.as_slice()))
        }
        TraceRequest::RawBlock { raw, options } => {
            let settings = settings(options, BLOCK_LIMIT)?;
            let subject = subject_from(worker, view, raw)?;
            let (pieces, hashes) = traced(&subject, &settings.tracer, settings.limit)?;
            fits(&shared, with_hashes(pieces.as_slice(), hashes.as_slice()))
        }
        TraceRequest::Call { request, list, tag, options } => {
            if *tag == BlockTag::Pending {
                return Err(said(SERVER_ERROR, "tracing on top of pending is not supported"));
            }
            let settings = settings(options, ONE_LIMIT)?;
            if let Some(before) = settings.before {
                let subject = block_at(worker, view, *tag)?.ok_or_else(no_block)?;
                return fits(&shared, trace_call_inside(&desk(settings.limit, 1), &subject, request, list, &settings, before)?);
            }
            let calls = [(request.clone(), list.clone(), settings.tracer)];
            let mut texts = trace_calls(worker, view, &calls, *tag, settings.limit)?;
            fits(&shared, texts.pop().unwrap_or_default())
        }
        TraceRequest::FramesOfBlock(tag) => {
            let Some(subject) = block_at(worker, view, *tag)? else { return nothing() };
            let helpers = shared.traces.helpers(subject.first_logs.len().max(2) - 1);
            fits(&shared, joined(desk(BLOCK_LIMIT, helpers.count + 1).frames(&subject, &everything())?.as_slice()))
        }
        TraceRequest::FramesOfTransaction { hash, path } => {
            let Some((subject, at)) = transaction_at(worker, view, hash)? else { return nothing() };
            let text = desk(ONE_LIMIT, 1).frames_of(&subject, at, path.as_deref())?;
            match path {
                None => fits(&shared, [&b"["[..], text.as_slice(), b"]"].concat()),
                Some(_) if text.is_empty() => nothing(),
                Some(_) => fits(&shared, text),
            }
        }
        TraceRequest::ParityCalls { calls, tag, many } => {
            let mut wanted = Vec::with_capacity(calls.len());
            for (request, list, kinds) in calls.iter() {
                wanted.push((request.clone(), list.clone(), families(kinds)?));
            }
            let mut texts = trace_calls(worker, view, wanted.as_slice(), *tag, if *many { BLOCK_LIMIT } else { ONE_LIMIT })?;
            if !many {
                return fits(&shared, texts.pop().unwrap_or_default());
            }
            let pieces: Vec<Piece> = texts.into_iter().map(|text| Piece { text, ends: Vec::new() }).collect();
            fits(&shared, joined(pieces.as_slice()))
        }
        TraceRequest::ReplayTransaction { hash, kinds } => {
            let tracer = families(kinds)?;
            let (subject, at) = transaction_at(worker, view, hash)?.ok_or_else(no_transaction)?;
            fits(&shared, desk(ONE_LIMIT, 1).one(&subject, at, &tracer)?)
        }
        TraceRequest::ReplayBlock { tag, kinds } => {
            let tracer = families(kinds)?;
            let Some(subject) = block_at(worker, view, *tag)? else { return nothing() };
            let (pieces, _) = traced(&subject, &tracer, BLOCK_LIMIT)?;
            fits(&shared, joined(pieces.as_slice()))
        }
        TraceRequest::Filter(filter) => filtered(worker, view, filter),
        TraceRequest::AccessList { request, list, tag } => fits(&shared, list_accesses(worker, view, request, list, *tag)?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_as_others_write_them() {
        assert_eq!(duration(b"5s"), Some(Duration::from_secs(5)));
        assert_eq!(duration(b"1m1.5s"), Some(BLOCK_LIMIT));
        assert_eq!(duration(b"1.5s300ms"), Some(Duration::from_millis(1800)));
        for bad in [&b""[..], b"5", b"s", b"5 s", b"-5s", b"1.2.3s", b"5d"] {
            assert_eq!(duration(bad), None);
        }
    }

    #[test]
    fn skipping_and_counting_cut_between_frames() {
        let pieces = [
            Piece { text: b"{1},{2}".to_vec(), ends: vec![3, 7] },
            Piece::default(),
            Piece { text: b"{3},{4},{5}".to_vec(), ends: vec![3, 7, 11] },
        ];
        let cut = |skip, left| {
            let mut taken = Taken { out: vec![b'['], skip, left };
            pieces.iter().for_each(|piece| taken.take(piece));
            String::from_utf8(taken.out).unwrap()
        };
        assert_eq!(cut(0, u64::MAX), "[{1},{2},{3},{4},{5}");
        assert_eq!(cut(1, 3), "[{2},{3},{4}");
        assert_eq!(cut(3, 1), "[{4}");
        assert_eq!(cut(2, 2), "[{3},{4}");
        assert_eq!(cut(5, 9), "[");
        assert_eq!(cut(0, 0), "[");
        assert_eq!(joined(&pieces), b"[{1},{2},{3},{4},{5}]");
    }

    #[test]
    fn options_are_refused_with_reasons() {
        let of = |text: &str| match settings(text.as_bytes(), ONE_LIMIT) {
            Ok(settings) => Ok((settings.limit, settings.before)),
            Err(Trouble::Refusal(refusal)) => Err(refusal.message),
            Err(_) => Err(String::new()),
        };
        assert_eq!(of("null"), Ok((ONE_LIMIT, None)));
        assert_eq!(of("{\"timeout\":\"20s\",\"txIndex\":\"0x3\",\"stateOverrides\":{}}"), Ok((Duration::from_secs(20), Some(3))));
        assert_eq!(of("{\"tracer\":\"{result: function(){}}\"}"), Err("JavaScript tracers are not supported".to_string()));
        assert_eq!(of("{\"tracer\":\"nope\"}"), Err("tracer not found: nope".to_string()));
        assert_eq!(of("{\"timeout\":5}"), Err("timeout must be a duration such as 10s".to_string()));
        assert_eq!(of("{\"blockOverrides\":{\"number\":\"0x1\"}}"), Err("state and block overrides are not supported".to_string()));
    }

    #[test]
    fn a_range_of_blocks_is_traced_in_parts_when_their_text_is_long() {
        let filter = TraceFilter { from_block: None, to_block: None, from: Vec::new(), to: Vec::new(), both: true, after: 0, count: None };
        let sieve = |stopped: bool| Sieve { filter: &filter, first: 7, count: 4, next: AtomicUsize::new(0), stopped: AtomicBool::new(stopped), held: AtomicUsize::new(0), most: 100 };
        let long = |bytes: usize| [Piece { text: vec![b'1'; bytes], ends: vec![bytes] }];
        let one = sieve(false);
        assert_eq!((one.next(), one.next()), (Some(0), Some(1)));
        one.hold(&long(60));
        assert_eq!(one.next(), Some(2));
        one.hold(&long(41));
        assert_eq!((one.next(), one.next(), one.reached()), (None, None, 3));
        let short = sieve(false);
        assert_eq!(std::iter::from_fn(|| short.next().inspect(|_| short.hold(&long(1)))).collect::<Vec<usize>>(), [0, 1, 2, 3]);
        assert_eq!((short.next(), short.reached()), (None, 4));
        assert_eq!(sieve(true).next(), None);
    }
}
