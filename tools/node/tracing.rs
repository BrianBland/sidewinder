use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ethereum::EthBlock;
use evm::{AccountInfo, Address, B256};
use executor::Senders;
use follow::tail::Fault;
use json::{Document, Writer};
use ledger::Depth;
use node::ExecHeader;
use rpc::{Answer, BlockTag, CallRequest, Refusal, TraceRequest, LIMIT_EXCEEDED, NOT_FOUND, SERVER_ERROR};
use sched::StateReader;
use tracer::{Bench, Chain, Job, Ledger, Plan, Pulse, Task, Tracer};
use u256::U256;

use crate::history::Held;
use crate::network::Network;
use crate::rpc_service::{gas_for, rejection, simulation_of, Backing, Moment, Published, Scene, Shared, Trouble, Worker, GLANCE, LONGEST_WAIT, TURN};

const ONE_LIMIT: Duration = Duration::from_secs(5);
const BLOCK_LIMIT: Duration = Duration::from_secs(60);
const MOST_KEPT: usize = 8;
const MOST_KEPT_BYTES: usize = 64 << 20;
const MOST_CODE_BYTES: u64 = 8 << 20;

pub fn most_memory(workers: usize, most_bytes: usize) -> u64 {
    (workers.max(1) as u64).saturating_mul(MOST_CODE_BYTES.saturating_add(most_bytes as u64)).saturating_add(MOST_KEPT_BYTES as u64)
}

#[derive(Default)]
pub struct Traces {
    kept: Mutex<VecDeque<(B256, Arc<Ledger>)>>,
}

impl Traces {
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
    fault: Cell<Option<Fault>>,
}

impl Window<'_> {
    fn note<T>(&self, found: Result<T, Fault>) -> Option<T> {
        match found {
            Ok(value) => Some(value),
            Err(fault) => {
                self.fault.set(self.fault.get().or(Some(fault)));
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

impl<'w> Window<'w> {
    fn new(shared: &'w Shared, view: &'w Published, moment: &Option<Moment>, header: &'w ExecHeader) -> Window<'w> {
        let mut backing = Backing::new(shared, view, moment.clone());
        backing.header = Some(header);
        Window { backing: RefCell::new(backing), fault: Cell::new(None) }
    }

    fn trouble(&self, trouble: tracer::Trouble) -> Trouble {
        match trouble {
            tracer::Trouble::Missing => Trouble::Fault(self.fault.get().unwrap_or(Fault::Failed)),
            tracer::Trouble::Late => said(SERVER_ERROR, "execution timeout"),
            tracer::Trouble::TooLarge => said(LIMIT_EXCEEDED, "response too large"),
            tracer::Trouble::BadFrame => said(SERVER_ERROR, "tracing failed: invalid call frame"),
            tracer::Trouble::Refused(error) => said(SERVER_ERROR, &format!("tracing failed: {}", rejection(error))),
        }
    }
}

fn said(code: i32, message: &str) -> Trouble {
    Trouble::Refusal(Refusal::new(code, message))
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
    worker.give_way();
    let entry = chronicle.fetch(held, Depth::Whole)?;
    let header = node::parse_header(entry.raw_header()).ok_or(Trouble::Fault(Fault::Failed))?;
    let list = if shared.network.has_access_lists(header.timestamp) { chronicle.access_list(held)? } else { None };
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
    match shared.chronicle(view).find_whole(tag)? {
        Some(held) => subject_of(worker, view, &held).map(Some),
        None => Ok(None),
    }
}

fn transaction_at(worker: &mut Worker, view: &Published, hash: &B256) -> Result<Option<(Subject, usize)>, Trouble> {
    let shared = Arc::clone(&worker.shared);
    match shared.chronicle(view).whole_transaction(hash)? {
        Some((held, index)) => Ok(Some((subject_of(worker, view, &held)?, index))),
        None => Ok(None),
    }
}

type Work<'w, 's> = Job<'s, Window<'w>, native::BaseNatives, Clock<'s>>;

struct Desk<'d> {
    shared: &'d Shared,
    view: &'d Published,
    limit: Duration,
}

impl Desk<'_> {
    fn over<T>(&self, subject: &Subject, work: impl FnOnce(&Plan, &Work) -> Result<T, tracer::Trouble>) -> Result<T, Trouble> {
        let block = EthBlock::decode(subject.raw.as_slice()).map_err(|_| said(SERVER_ERROR, "could not decode block"))?;
        let window = Window::new(self.shared, self.view, &subject.moment, &subject.header);
        let natives = self.shared.network.natives(subject.header.timestamp);
        let clock = Clock::new(self.shared, self.limit);
        let job = Job { reader: &window, natives: &natives, pulse: &clock, most_bytes: self.shared.most_bytes };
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
        done.map_err(|trouble| window.trouble(trouble))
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
        let ledger = Arc::new(job.build(plan, until)?);
        self.shared.traces.keep(&subject.hash, Arc::clone(&ledger));
        Ok(ledger)
    }

    fn whole(&self, subject: &Subject, tracer: &Tracer) -> Result<(Vec<Vec<u8>>, Vec<B256>), Trouble> {
        self.over(subject, |plan, job| {
            let (texts, ledger) = job.trace_all(plan, tracer)?;
            self.shared.traces.keep(&subject.hash, Arc::new(ledger));
            Ok((texts, plan.units.iter().map(|unit| unit.hash).collect()))
        })
    }

    fn one(&self, subject: &Subject, at: usize, tracer: &Tracer) -> Result<Vec<u8>, Trouble> {
        self.over(subject, |plan, job| job.trace_one(plan, &*self.ledger(subject, plan, job, at)?, at, tracer))
    }
}

fn with_hashes(texts: &[Vec<u8>], hashes: &[B256]) -> Vec<u8> {
    let size: usize = texts.iter().map(|text| text.len() + 96).sum();
    let mut out = Writer::with_capacity(size + 2);
    out.begin_array();
    for (text, hash) in texts.iter().zip(hashes.iter()) {
        out.begin_object();
        out.key(b"txHash");
        out.hex_bytes(hash);
        out.key(b"result");
        out.raw(text.as_slice());
        out.end_object();
    }
    out.end_array();
    out.into_bytes()
}

fn fits(shared: &Shared, text: Vec<u8>) -> Result<Answer, Trouble> {
    if text.len() > shared.most_bytes { Err(said(LIMIT_EXCEEDED, "response too large")) } else { Ok(Answer::Json(text)) }
}

fn list_from(list: &rpc::AccessList) -> Vec<(Address, Vec<U256>)> {
    list.iter().map(|(address, keys)| (*address, keys.iter().map(U256::from_be_bytes).collect())).collect()
}

fn refused_call(window: &Window, trouble: tracer::Trouble) -> Trouble {
    match trouble {
        tracer::Trouble::Refused(error) => said(SERVER_ERROR, rejection(error)),
        trouble => window.trouble(trouble),
    }
}

fn trace_call(desk: &Desk, scene: &Scene, request: &CallRequest, list: &rpc::AccessList, tracer: &Tracer) -> Result<Vec<u8>, Trouble> {
    let window = Window::new(desk.shared, desk.view, &scene.moment, &scene.header);
    let natives = desk.shared.network.natives(scene.header.timestamp);
    let clock = Clock::new(desk.shared, desk.limit);
    let mut bench = Bench::new(&scene.context, &natives, &clock, desk.shared.most_bytes);
    let simulation = simulation_of(request, scene.header.base_fee);
    let list = list_from(list);
    let call = tracer::Call { call: &simulation, gas_limit: gas_for(request, &scene.context), list: list.as_slice() };
    bench.trace(&window, &Task::Call(&call), tracer).map(|(_, text)| text).map_err(|trouble| refused_call(&window, trouble))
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
        let past = ledger.versions.at(before as u32 + 1, job.reader);
        let mut bench = Bench::new(&plan.context, job.natives, job.pulse, job.most_bytes);
        let call = tracer::Call { call: &simulation, gas_limit: gas_for(request, &plan.context), list: list.as_slice() };
        bench.trace(&past, &Task::Call(&call), &settings.tracer).map(|(_, text)| text)
    })
}

fn list_accesses(worker: &Worker, view: &Published, request: &CallRequest, list: &rpc::AccessList, tag: BlockTag) -> Result<Vec<u8>, Trouble> {
    let shared = Arc::clone(&worker.shared);
    let scene = worker.scene(view, tag)?;
    let window = Window::new(&shared, view, &scene.moment, &scene.header);
    let natives = shared.network.natives(scene.header.timestamp);
    let clock = Clock::new(&shared, ONE_LIMIT);
    let simulation = simulation_of(request, scene.header.base_fee);
    let given = list_from(list);
    let listed = tracer::list_accesses(&scene.context, &window, &natives, &clock, &simulation, gas_for(request, &scene.context), given.as_slice()).map_err(|trouble| refused_call(&window, trouble))?;
    let mut out = Writer::new();
    tracer::write_list(&mut out, &listed);
    Ok(out.into_bytes())
}

pub fn answer(worker: &mut Worker, view: &Published, request: &TraceRequest) -> Result<Answer, Trouble> {
    let shared = Arc::clone(&worker.shared);
    let desk = |limit: Duration| Desk { shared: &shared, view, limit };
    let no_block = || said(NOT_FOUND, "block not found");
    let no_transaction = || said(SERVER_ERROR, "transaction not found");
    match request {
        TraceRequest::Transaction { hash, options } => {
            let settings = settings(options, ONE_LIMIT)?;
            let (subject, at) = transaction_at(worker, view, hash)?.ok_or_else(no_transaction)?;
            fits(&shared, desk(settings.limit).one(&subject, at, &settings.tracer)?)
        }
        TraceRequest::Block { tag, options } => {
            let settings = settings(options, BLOCK_LIMIT)?;
            let subject = block_at(worker, view, *tag)?.ok_or_else(no_block)?;
            let (texts, hashes) = desk(settings.limit).whole(&subject, &settings.tracer)?;
            fits(&shared, with_hashes(texts.as_slice(), hashes.as_slice()))
        }
        TraceRequest::RawBlock { raw, options } => {
            let settings = settings(options, BLOCK_LIMIT)?;
            let subject = subject_from(worker, view, raw)?;
            let (texts, hashes) = desk(settings.limit).whole(&subject, &settings.tracer)?;
            fits(&shared, with_hashes(texts.as_slice(), hashes.as_slice()))
        }
        TraceRequest::Call { request, list, tag, options } => {
            if *tag == BlockTag::Pending {
                return Err(said(SERVER_ERROR, "tracing on top of pending is not supported"));
            }
            let settings = settings(options, ONE_LIMIT)?;
            if let Some(before) = settings.before {
                let subject = block_at(worker, view, *tag)?.ok_or_else(no_block)?;
                return fits(&shared, trace_call_inside(&desk(settings.limit), &subject, request, list, &settings, before)?);
            }
            fits(&shared, trace_call(&desk(settings.limit), &worker.scene(view, *tag)?, request, list, &settings.tracer)?)
        }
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
}
