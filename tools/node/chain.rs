use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use chainspec::EthereumConfig;
use ::ethereum::{BlockError, EthBlock, EthOutput, Rules};
use evm::{Address, B256};
use executor::{Roll, Senders};
use follow::tail::{BlockChanges, UndoneChanges};
use keyed::{HashMap, HashSet};
use node::ExecHeader;

use crate::guide::Stop;
use crate::history::{self, Receipt};
use crate::rpc_service::{CommittedBlock, EngineAnswer, Rewind, RpcService, SyncState};
use crate::run::*;
use crate::{berth, hex, metrics};

const BLOCKS_KEPT: u64 = 96;
const MOST_BLOCKS_KEPT: u64 = 1_024;
pub const MOST_BYTES_KEPT: usize = 128 << 20;
const HEADERS_KEPT: u64 = 1_100;
const MOST_WAITING: usize = 512;
const MOST_WAITING_BYTES: usize = 256 << 20;
const MOST_BAD: usize = 4_096;
const SIGNERS: usize = 6;

pub struct Payload {
    pub number: u64,
    pub hash: B256,
    pub parent: B256,
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub list: Option<Vec<u8>>,
}

impl Payload {
    fn bytes(&self) -> usize {
        self.header.len() + self.body.len() + self.list.as_ref().map_or(0, Vec::len)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Blame {
    pub latest: Option<B256>,
    pub reason: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Verdict {
    Valid,
    Invalid(Blame),
    Syncing,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Choice {
    Valid,
    Invalid(Blame),
    Syncing,
    Apart,
    TooDeep,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mark {
    pub number: u64,
    pub hash: B256,
}

struct Executed {
    receipts: Vec<Receipt>,
    senders: Option<Vec<Address>>,
    changes: BlockChanges,
}

struct Known {
    payload: Payload,
    executed: Option<Executed>,
}

impl Known {
    fn bytes(&self) -> usize {
        let more = self.executed.as_ref().map_or(0, |executed| {
            let logs: usize = executed.receipts.iter().map(|receipt| size_of::<Receipt>() + receipt.logs.iter().map(|log| size_of::<evm::Log>() + log.data.len()).sum::<usize>()).sum();
            logs + executed.changes.bytes()
        });
        self.payload.bytes() + more
    }
}

struct Fresh {
    hash: B256,
    lsn: u64,
    record: Vec<u8>,
    olds: rootd::Olds,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Split {
    pub decode: u64,
    pub execute: u64,
    pub root: u64,
    pub reads: u64,
    pub commit: u64,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Counts {
    pub executed: u64,
    pub refused: u64,
    pub undone: u64,
    pub redone: u64,
}

enum Fault {
    Block { reason: String, unreadable: bool },
    OtherList,
    Node(String),
}

struct Outcome {
    receipts: Vec<Receipt>,
    senders: Option<Vec<Address>>,
    changes: BlockChanges,
    writes: coil::ChangeSet,
    gas: u64,
    split: Split,
}

pub struct Chain {
    pub run: CoilRun,
    pub counts: Counts,
    pub last: Split,
    config: &'static EthereumConfig,
    natives: Natives,
    workers: usize,
    blocks: HashMap<B256, Known>,
    headers: HashMap<B256, (u64, Vec<u8>)>,
    waiting: VecDeque<B256>,
    waiting_bytes: usize,
    ready: Vec<B256>,
    bad: HashMap<B256, Blame>,
    bad_order: VecDeque<B256>,
    shown: Mark,
    shown_lsn: u64,
    fresh: VecDeque<Fresh>,
    drift: UndoneChanges,
    drifted: bool,
    safe: Option<Mark>,
    finalized: Option<Mark>,
    rpc: Option<RpcService>,
    keeps_records: bool,
    pub syncing: Option<SyncState>,
}

fn verdict_of(error: BlockError) -> Fault {
    if !error.is_verdict() {
        return Fault::Node(format!("{:?}", error));
    }
    let unreadable = matches!(error, BlockError::Encoding | BlockError::List(bal::BalError::Encoding));
    Fault::Block { reason: format!("{:?}", error), unreadable }
}

fn state_root_of(header: &[u8]) -> Option<B256> {
    types::decode_header(header).ok().map(|header| header.state_root)
}

fn raw_block(payload: &Payload) -> Option<Vec<u8>> {
    let body = rlp::decode_exact(&payload.body).ok().filter(|body| body.is_list())?.payload();
    let mut raw = Vec::with_capacity(payload.header.len() + body.len() + 9);
    let whole = rlp::begin_list(&mut raw);
    raw.extend_from_slice(&payload.header);
    raw.extend_from_slice(body);
    rlp::end_list(&mut raw, whole);
    Some(raw)
}

impl Chain {
    pub fn new(run: CoilRun, config: &'static EthereumConfig, header: Vec<u8>, workers: usize) -> Chain {
        let head = run.store.head();
        let shown = Mark { number: head.number, hash: head.hash };
        let shown_lsn = run.store.lsn();
        let mut headers = HashMap::default();
        headers.insert(head.hash, (head.number, header));
        Chain {
            run,
            counts: Counts::default(),
            last: Split::default(),
            config,
            natives: forge::Compiled { inner: native::BaseNatives::new(chainspec::Fork::Bedrock, None), engine: FORGE.get().and_then(forge::Forge::engine) },
            workers: workers.max(1),
            blocks: HashMap::default(),
            headers,
            waiting: VecDeque::new(),
            waiting_bytes: 0,
            ready: Vec::new(),
            bad: HashMap::default(),
            bad_order: VecDeque::new(),
            shown,
            shown_lsn,
            fresh: VecDeque::new(),
            drift: UndoneChanges::new(),
            drifted: false,
            safe: None,
            finalized: None,
            rpc: None,
            keeps_records: false,
            syncing: None,
        }
    }

    pub fn serve(&mut self, rpc: RpcService) {
        self.keeps_records = rpc.keeps_state();
        self.rpc = Some(rpc);
        self.shown_lsn = self.run.store.lsn();
    }

    pub fn rpc(&mut self) -> Option<&mut RpcService> {
        self.rpc.as_mut()
    }

    pub fn head(&self) -> Mark {
        self.shown
    }

    pub fn proven(&self) -> (Option<Mark>, Option<Mark>) {
        (self.safe, self.finalized)
    }

    pub fn config(&self) -> &'static EthereumConfig {
        self.config
    }

    pub fn waits(&self) -> usize {
        self.waiting.len()
    }

    fn is_stored(&self, number: u64, hash: &B256) -> bool {
        number <= self.run.store.head().number && self.run.hashes.get(&number) == Some(hash)
    }

    fn number_of(&self, hash: &B256) -> Option<u64> {
        if let Some(known) = self.blocks.get(hash) {
            return Some(known.payload.number);
        }
        if let Some((number, _)) = self.headers.get(hash) {
            return Some(*number);
        }
        self.run.hashes.iter().find(|(_, found)| *found == hash).map(|(number, _)| *number)
    }

    fn header_of(&self, hash: &B256) -> Option<Vec<u8>> {
        if let Some(known) = self.blocks.get(hash) {
            return Some(known.payload.header.clone());
        }
        if let Some((_, header)) = self.headers.get(hash) {
            return Some(header.clone());
        }
        self.rpc.as_ref()?.header_bytes(self.number_of(hash)?, hash)
    }

    pub fn time_of(&self, hash: &B256) -> Option<u64> {
        types::decode_header(&self.header_of(hash)?).ok().map(|header| header.timestamp)
    }

    pub fn gas_limit_of(&self, hash: &B256) -> Option<u64> {
        types::decode_header(&self.header_of(hash)?).ok().map(|header| header.gas_limit)
    }

    fn is_valid(&self, hash: &B256) -> bool {
        match self.blocks.get(hash) {
            Some(known) => known.executed.is_some(),
            None => self.number_of(hash).is_some_and(|number| self.is_stored(number, hash)),
        }
    }

    fn ancestor_at(&self, hash: &B256, number: u64) -> Option<B256> {
        let mut at = *hash;
        loop {
            let here = self.number_of(&at)?;
            if here <= number {
                return Some(at).filter(|_| here == number);
            }
            if self.is_stored(here, &at) {
                return self.run.hashes.get(&number).copied();
            }
            at = self.blocks.get(&at)?.payload.parent;
        }
    }

    fn common(&self, left: &B256, right: &B256) -> Option<Mark> {
        let mut number = self.number_of(left)?.min(self.number_of(right)?);
        loop {
            let hash = self.ancestor_at(left, number)?;
            if self.ancestor_at(right, number)? == hash {
                return Some(Mark { number, hash });
            }
            number = number.checked_sub(1)?;
        }
    }

    fn blame_of(&self, hash: &B256) -> Option<Blame> {
        let mut at = *hash;
        loop {
            if let Some(blame) = self.bad.get(&at) {
                return Some(blame.clone());
            }
            at = self.blocks.get(&at).filter(|known| known.executed.is_none())?.payload.parent;
        }
    }

    pub fn gap(&self, hash: &B256) -> Option<Mark> {
        let mut at = *hash;
        let mut number = self.blocks.get(&at)?.payload.number;
        while let Some(known) = self.blocks.get(&at) {
            if known.executed.is_some() {
                return None;
            }
            at = known.payload.parent;
            number = number.checked_sub(1)?;
        }
        if self.is_valid(&at) { None } else { Some(Mark { number, hash: at }) }
    }

    pub fn holds(&self, hash: &B256) -> bool {
        self.is_valid(hash)
    }

    pub fn known(&self) -> (HashSet<B256>, u64) {
        let mut hashes: HashSet<B256> = self.blocks.iter().map(|(hash, _)| *hash).collect();
        let mut lowest = self.run.store.head().number;
        for (number, hash) in self.run.hashes.iter().filter(|(number, _)| **number <= self.run.store.head().number) {
            hashes.insert(*hash);
            lowest = lowest.min(*number);
        }
        (hashes, lowest)
    }

    fn condemn(&mut self, hash: B256, blame: Blame) {
        if self.bad.insert(hash, blame).is_none() {
            self.bad_order.push_back(hash);
        }
        while self.bad_order.len() > MOST_BAD {
            if let Some(oldest) = self.bad_order.pop_front() {
                self.bad.remove(&oldest);
            }
        }
        self.counts.refused += 1;
        metrics::WRONG_BLOCKS.add(1);
    }

    fn unshelve(&mut self, hash: &B256) -> Option<Payload> {
        let known = self.blocks.get(hash)?;
        if known.executed.is_some() {
            return None;
        }
        self.waiting_bytes -= known.payload.bytes();
        self.waiting.retain(|waiting| waiting != hash);
        self.blocks.remove(hash).map(|known| known.payload)
    }

    fn shelve(&mut self, payload: Payload) {
        if self.blocks.contains_key(&payload.hash) {
            return;
        }
        self.waiting_bytes += payload.bytes();
        self.waiting.push_back(payload.hash);
        self.blocks.insert(payload.hash, Known { payload, executed: None });
        while self.waiting.len() > MOST_WAITING || (self.waiting_bytes > MOST_WAITING_BYTES && self.waiting.len() > 1) {
            let Some(oldest) = self.waiting.front().copied() else { return };
            let _ = self.unshelve(&oldest);
        }
    }

    pub fn take(&mut self, payload: Payload) -> Result<Verdict, String> {
        let hash = payload.hash;
        if self.is_valid(&hash) {
            return Ok(Verdict::Valid);
        }
        if let Some(blame) = self.blame_of(&hash).or_else(|| self.blame_of(&payload.parent)) {
            if !self.bad.contains_key(&hash) {
                self.condemn(hash, blame.clone());
            }
            return Ok(Verdict::Invalid(blame));
        }
        if payload.list.is_none() && types::decode_header(&payload.header).is_ok_and(|header| header.block_access_list_hash.is_some()) {
            return Ok(Verdict::Syncing);
        }
        if !self.is_valid(&payload.parent) {
            self.shelve(payload);
            return Ok(Verdict::Syncing);
        }
        let _ = self.unshelve(&hash);
        self.judge(payload)
    }

    pub fn work(&mut self) -> Result<Option<(Mark, Verdict)>, String> {
        let Some(hash) = self.ready.pop() else { return Ok(None) };
        let Some(payload) = self.unshelve(&hash) else { return Ok(None) };
        let mark = Mark { number: payload.number, hash };
        Ok(Some((mark, self.judge(payload)?)))
    }

    pub fn has_work(&self) -> bool {
        !self.ready.is_empty()
    }

    fn block_running(&self, running: bool) {
        if let Some(rpc) = &self.rpc {
            rpc.block_running(running);
        }
    }

    fn judge(&mut self, payload: Payload) -> Result<Verdict, String> {
        if let Some(rpc) = &self.rpc {
            rpc.block_running(true);
        }
        let verdict = self.judged(payload);
        if let Some(rpc) = &self.rpc {
            rpc.block_running(false);
        }
        verdict
    }

    fn judged(&mut self, payload: Payload) -> Result<Verdict, String> {
        let (hash, number, parent) = (payload.hash, payload.number, payload.parent);
        let began = now_ns();
        self.block_running(true);
        let outcome = self.execute(&payload);
        self.block_running(false);
        match outcome {
            Ok(None) => {
                self.shelve(payload);
                Ok(Verdict::Syncing)
            }
            Ok(Some((outcome, header))) => {
                let Outcome { receipts, senders, changes, writes, gas, mut split } = outcome;
                let committing = now_ns();
                let info = coil::BlockInfo { number, hash, parent_hash: parent };
                self.store(&header, &payload.header, info, writes)?;
                split.commit = now_ns() - committing;
                self.last = split;
                self.counts.executed += 1;
                let ms = |nanos: u64| nanos as f64 / 1e6;
                println!(
                    "E\t{}\t{}\t{}\t{:.3}\tok\tdecode\t{:.3}\treads\t{:.3}\texec\t{:.3}\troot\t{:.3}\tcommit\t{:.3}",
                    number,
                    receipts.len(),
                    gas,
                    ms(now_ns() - began),
                    ms(split.decode),
                    ms(split.reads),
                    ms(split.execute),
                    ms(split.root),
                    ms(split.commit)
                );
                self.blocks.insert(hash, Known { payload, executed: Some(Executed { receipts, senders, changes }) });
                self.ready.extend(self.waiting.iter().filter(|waiting| self.blocks.get(*waiting).is_some_and(|known| known.payload.parent == hash)));
                self.tidy();
                Ok(Verdict::Valid)
            }
            Err(Fault::Block { reason, unreadable }) => {
                println!("E\t{}\t0\t0\t{:.3}\tREFUSED 0x{} {}", number, (now_ns() - began) as f64 / 1e6, hex(&hash), reason);
                let blame = Blame { latest: Some(parent).filter(|_| !unreadable), reason };
                self.condemn(hash, blame.clone());
                Ok(Verdict::Invalid(blame))
            }
            Err(Fault::OtherList) => {
                println!("I\tother_list\t{}\t0x{}\tthe access list that came with the block is not the one it names", number, hex(&hash));
                Ok(Verdict::Syncing)
            }
            Err(Fault::Node(reason)) => Err(format!("block {} 0x{} {}", number, hex(&hash), reason)),
        }
    }

    fn execute(&mut self, payload: &Payload) -> Result<Option<(Outcome, ExecHeader)>, Fault> {
        let began = now_ns();
        let config = self.config;
        let Some(parent_bytes) = self.header_of(&payload.parent) else { return Ok(None) };
        let parent = types::decode_header(&parent_bytes).map_err(|_| Fault::Node(String::from("the header of the parent cannot be decoded")))?;
        let unreadable = || verdict_of(BlockError::Encoding);
        let raw = raw_block(payload).ok_or_else(unreadable)?;
        let block = EthBlock::decode(&raw).map_err(verdict_of)?;
        let header = node::parse_header(&payload.header).ok_or_else(unreadable)?;
        let rules = ::ethereum::check_header(config, &parent, &payload.parent, &block.header).map_err(verdict_of)?;
        ::ethereum::check_body(&rules, &block).map_err(verdict_of)?;
        let list = match (&payload.list, rules.has_list()) {
            (Some(list), true) => Some(::ethereum::read_list(&block, list).map_err(|error| if matches!(error, BlockError::ListHash) { Fault::OtherList } else { verdict_of(error) })?),
            (None, true) => return Err(Fault::OtherList),
            (_, false) => None,
        };
        let decoded = now_ns();
        if !self.go_to(&payload.parent).map_err(Fault::Node)? {
            return Ok(None);
        }
        begin_execution(&mut self.run, &header);
        let mut outcome = match list {
            Some(list) => self.execute_listed(&rules, &block, &list, &header)?,
            None => self.execute_crewed(&rules, &block, &header)?,
        };
        outcome.gas = header.gas_used;
        outcome.split.decode = decoded - began;
        Ok(Some((outcome, header)))
    }

    fn execute_listed(&mut self, rules: &Rules, block: &EthBlock, list: &bal::Bal, header: &ExecHeader) -> Result<Outcome, Fault> {
        let run = &mut self.run;
        let _reading = run.store.read_undisturbed();
        let (natives, workers, number) = (&self.natives, self.workers, header.number);
        let roll = Roll::new(types::Bundle::gather(block.transactions.iter().copied()), header.gas_used);
        let idle = match run.idle_roots.take() {
            Some(idle) => idle,
            None => rootd::RootState::empty(rootd::Config { arena_bytes: 1 << 20, memo_bytes: 0, root_lanes: 0, ..rootd::Config::new() }).map_err(|error| Fault::Node(format!("idle roots {:?}", error)))?,
        };
        let mut roots = std::mem::replace(&mut run.roots, idle);
        roots.ready();
        let prior = roots.root();
        let parked = Arc::clone(&run.parked);
        let helper = Arc::new(follow::Beside::new());
        run.beside = Some(Arc::clone(&helper));
        let far = run.quarters.as_ref().map(berth::Quarters::far);
        run.warm_head.store(number, Ordering::Release);
        run.parked.wake();
        run.parked.clear();
        let waited = run.par_wait_nanos;
        let began = now_ns();
        let (executed, spent, served, rooted) = std::thread::scope(|scope| {
            let (lent, theirs, signing) = (&mut roots, &*helper, &roll);
            let job = scope.spawn(move || {
                far.iter().for_each(berth::Far::go);
                let done = theirs.work_out_list(lent, list, number, &|| parked.nudge());
                (done, now_ns())
            });
            for _ in 0..SIGNERS.min(workers).min(roll.slices()) {
                let _ = scope.spawn(move || signing.work());
            }
            let _ = helper.lend(&mut run.store);
            let executed = with_source(run, |crew, source| {
                let source = RefCell::new(source);
                ::ethereum::foretell(crew.base(), &source, list);
                let lanes = sched::SharedNatives { natives };
                let done = ::ethereum::execute_block_served(rules, crew.base(), &source, natives, &lanes, block, list, Senders::Arriving(&roll), workers);
                (done, source.into_inner())
            });
            let spent = now_ns() - began;
            run.beside = None;
            let served = helper.attend(&mut run.store);
            (executed, spent, served, job.join().expect("state root beside execution"))
        });
        run.idle_roots = Some(std::mem::replace(&mut run.roots, roots));
        let (rooted, rooted_at) = rooted;
        let (root, writes, changes) = match served.map_err(rootd::Error::Store).and(rooted) {
            Ok(done) => done,
            Err(error) => {
                run.roots_dirty = true;
                return Err(Fault::Node(format!("state root beside execution {:?}", error)));
            }
        };
        let judged = match executed {
            Err(stop) => Err(Fault::Node(stop.reason())),
            Ok(Err(error)) => Err(verdict_of(error)),
            Ok(Ok(_)) if root != header.state_root => Err(Fault::Block { reason: format!("StateRoot computed 0x{} header 0x{}", hex(&root), hex(&header.state_root)), unreadable: false }),
            Ok(Ok(output)) => Ok(output),
        };
        let output = match judged {
            Ok(output) => output,
            Err(fault) => {
                roots_revert(run, &changes.diff(), number - 1, &prior).map_err(Fault::Node)?;
                return Err(fault);
            }
        };
        let senders = (0..roll.len()).map(|index| roll.sender(index)).collect();
        let split = Split { execute: spent, root: rooted_at.saturating_sub(began), reads: run.par_wait_nanos - waited, ..Split::default() };
        (run.phase[0], run.phase[1]) = (split.execute, split.root.saturating_sub(split.execute));
        Ok(Outcome { receipts: receipts_of(&output), senders, changes, writes, gas: 0, split })
    }

    fn execute_crewed(&mut self, rules: &Rules, block: &EthBlock, header: &ExecHeader) -> Result<Outcome, Fault> {
        let run = &mut self.run;
        let reading = run.store.read_undisturbed();
        let (natives, workers, number) = (&self.natives, self.workers, header.number);
        let began = now_ns();
        let senders = recover(&block.transactions, workers).ok_or_else(|| Fault::Block { reason: String::from("a signature is wrong"), unreadable: false })?;
        run.warm_head.store(number, Ordering::Release);
        run.parked.wake();
        run.parked.clear();
        let (waited, parked_before, ahead_before) = (run.par_wait_nanos, run.parked.stats().park_nanos, run.parked.ahead_stats());
        let executed = with_source(run, |crew, source| {
            let source = RefCell::new(source);
            let lanes = sched::OwnedNatives { natives: natives.clone() };
            let done = ::ethereum::execute_block_crewed(rules, crew, &source, natives, &lanes, block, Senders::Known(&senders), workers);
            (done, source.into_inner())
        });
        let (output, report) = executed.map_err(|stop| Fault::Node(stop.reason()))?.map_err(verdict_of)?;
        report_parallel(run, report, number, 1, began, parked_before, ahead_before);
        let spent = now_ns() - began;
        drop(reading);
        let receipts = receipts_of(&output);
        let changes = BlockChanges::new(output.state.ok_or_else(|| Fault::Node(String::from("a block without changes")))?);
        let mut writes = coil::ChangeSet::new();
        changes.write_into(&mut writes);
        run.roots.ready();
        let prior = run.roots.root();
        let root = run.roots.apply(&mut run.store, &mut writes, number).map_err(|error| {
            run.roots_dirty = true;
            Fault::Node(format!("state root {:?}", error))
        })?;
        if root != header.state_root {
            roots_revert(run, &changes.diff(), number - 1, &prior).map_err(Fault::Node)?;
            return Err(Fault::Block { reason: format!("StateRoot computed 0x{} header 0x{}", hex(&root), hex(&header.state_root)), unreadable: false });
        }
        let split = Split { execute: spent, root: now_ns() - began - spent, reads: run.par_wait_nanos - waited, ..Split::default() };
        (run.phase[0], run.phase[1]) = (split.execute, split.root);
        Ok(Outcome { receipts, senders: Some(senders), changes, writes, gas: 0, split })
    }

    fn store(&mut self, header: &ExecHeader, raw: &[u8], info: coil::BlockInfo, writes: coil::ChangeSet) -> Result<(), String> {
        let (number, hash) = (info.number, info.hash);
        let run = &mut self.run;
        run.headers.insert(number, raw.to_vec());
        let matched = Matched { info, changes: writes, corrected: None, prebuilt: false };
        coil_store(run, header, &hash, matched, &[]).map_err(Stop::reason)?;
        let olds = run.roots.take_olds();
        if self.drifted {
            self.drift.add(&run.changes);
        } else if self.rpc.is_some() {
            let record = if self.keeps_records { run.store.last_record().to_vec() } else { Vec::new() };
            self.fresh.push_back(Fresh { hash, lsn: run.store.lsn(), record, olds });
        } else {
            self.fresh.push_back(Fresh { hash, lsn: run.store.lsn(), record: Vec::new(), olds });
        }
        let lowest = number.saturating_sub(HEADERS_KEPT);
        self.headers.insert(hash, (number, raw.to_vec()));
        self.headers.retain(|_, (number, _)| *number >= lowest);
        let saved = run.saved_whole;
        run.headers.retain(|number, _| *number >= saved.min(lowest));
        Ok(())
    }

    fn go_to(&mut self, target: &B256) -> Result<bool, String> {
        let mut ahead: Vec<B256> = Vec::new();
        let mut at = *target;
        let base = loop {
            let Some(number) = self.number_of(&at) else { return Ok(false) };
            if self.is_stored(number, &at) {
                break Mark { number, hash: at };
            }
            match self.blocks.get(&at) {
                Some(known) if known.executed.is_some() => {
                    ahead.push(at);
                    at = known.payload.parent;
                }
                _ => return Ok(false),
            }
        };
        if base.number < self.run.store.head().number && !self.rewind(&base)? {
            return Ok(false);
        }
        for hash in ahead.iter().rev() {
            self.redo(hash)?;
        }
        Ok(true)
    }

    fn rewind(&mut self, base: &Mark) -> Result<bool, String> {
        let head = self.run.store.head().number;
        if head - base.number > self.run.store.unwindable_blocks() as u64 {
            return Ok(false);
        }
        let Some(root) = self.header_of(&base.hash).and_then(|header| state_root_of(&header)) else { return Ok(false) };
        println!("I\tundo\t{}..{}\tto\t0x{}", base.number + 1, head, hex(&base.hash));
        rewind_to(&mut self.run, base.number, &base.hash, &root, Some(&mut self.drift))?;
        let _ = self.run.roots.take_olds();
        self.run.headers.retain(|number, _| *number <= base.number);
        self.drifted = true;
        self.fresh.clear();
        self.counts.undone += head - base.number;
        Ok(true)
    }

    fn redo(&mut self, hash: &B256) -> Result<(), String> {
        let known = self.blocks.get(hash).ok_or("a block to repeat is lost")?;
        let executed = known.executed.as_ref().ok_or("a block to repeat was never executed")?;
        let (raw, parent) = (known.payload.header.clone(), known.payload.parent);
        let header = node::parse_header(&raw).ok_or("the header of a block to repeat")?;
        let mut writes = coil::ChangeSet::new();
        executed.changes.write_into(&mut writes);
        let run = &mut self.run;
        begin_execution(run, &header);
        run.roots.ready();
        let root = run.roots.apply(&mut run.store, &mut writes, header.number);
        if root != Ok(header.state_root) {
            run.roots_dirty = true;
            return Err(format!("block {} 0x{} repeated gives another state root: {:?}", header.number, hex(hash), root.map(|root| hex(&root))));
        }
        println!("I\tredo\t{}\t0x{}", header.number, hex(hash));
        self.counts.redone += 1;
        self.store(&header, &raw, coil::BlockInfo { number: header.number, hash: *hash, parent_hash: parent }, writes)
    }

    fn knows_the_first(&self) -> bool {
        self.run.hashes.contains_key(&0) || self.headers.values().any(|(number, _)| *number == 0) || self.rpc.as_ref().is_some_and(|rpc| rpc.hash_at(1).is_some())
    }

    fn mark(&self, head: &B256, hash: &B256, before: Option<Mark>) -> Result<Option<Mark>, Choice> {
        if *hash == [0; 32] {
            return Ok(None);
        }
        let never_marked = before.is_none();
        let before = before.filter(|before| before.hash == *hash);
        let known = before.map(|before| before.number).or_else(|| self.number_of(hash)).or_else(|| self.rpc.as_ref()?.number_by_hash(hash));
        let Some(number) = known else {
            return if never_marked && !self.knows_the_first() { Ok(None) } else { Err(Choice::Apart) };
        };
        let belongs = match self.ancestor_at(head, number) {
            Some(found) => found == *hash,
            None => {
                let shares = self.common(&self.shown.hash, head).is_none_or(|base| base.number >= number);
                shares && (before.is_some() || self.rpc.as_ref().and_then(|rpc| rpc.hash_at(number)) == Some(*hash))
            }
        };
        if belongs { Ok(Some(Mark { number, hash: *hash })) } else { Err(Choice::Apart) }
    }

    pub fn choose(&mut self, head: &B256, safe: &B256, finalized: &B256) -> Result<Choice, String> {
        if let Some(blame) = self.blame_of(head) {
            return Ok(Choice::Invalid(blame));
        }
        if !self.is_valid(head) {
            let final_below = self.finalized.zip(self.rpc.as_ref().and_then(|rpc| rpc.number_by_hash(head))).is_some_and(|(mark, number)| number < mark.number);
            return Ok(if final_below { Choice::Valid } else { Choice::Syncing });
        }
        if self.finalized.is_some_and(|mark| self.number_of(head).is_some_and(|number| number < mark.number) && self.ancestor_at(&mark.hash, self.number_of(head).unwrap_or(0)) == Some(*head)) {
            return Ok(Choice::Valid);
        }
        let marks = (self.mark(head, safe, self.safe), self.mark(head, finalized, self.finalized));
        let (safe, finalized) = match marks {
            (Ok(safe), Ok(finalized)) => (safe, finalized),
            _ => return Ok(Choice::Apart),
        };
        if !self.show(head)? {
            return Ok(Choice::TooDeep);
        }
        if (safe, finalized) != (self.safe, self.finalized) || self.syncing.is_some() {
            (self.safe, self.finalized) = (safe, finalized);
            self.tell_marks();
        }
        self.tidy();
        Ok(Choice::Valid)
    }

    pub fn answer(&self, answer: EngineAnswer) {
        if let Some(rpc) = &self.rpc {
            rpc.answer_when_shown(answer);
        }
    }

    pub fn tell_marks(&self) {
        let numbers = (self.safe.map(|mark| mark.number), self.finalized.map(|mark| mark.number));
        metrics::proven(numbers);
        if let Some(rpc) = &self.rpc {
            rpc.update_meta(numbers.0, numbers.1, self.syncing);
        }
    }

    fn show(&mut self, target: &B256) -> Result<bool, String> {
        if self.shown.hash == *target {
            return Ok(true);
        }
        if self.drifted || !self.fresh.iter().any(|fresh| fresh.hash == *target) {
            let Some(base) = self.common(&self.shown.hash, target) else { return Ok(false) };
            if !self.go_to(&base.hash)? {
                return Ok(false);
            }
            if self.run.store.head().number != base.number && !self.rewind(&base)? {
                return Ok(false);
            }
            self.show_undone(base)?;
            if !self.go_to(target)? {
                return Err(format!("the way to the head 0x{} is lost", hex(target)));
            }
        }
        while self.shown.hash != *target {
            let Some(fresh) = self.fresh.pop_front() else { return Err(format!("the head 0x{} is not in the store", hex(target))) };
            self.show_block(fresh)?;
        }
        metrics::head(self.shown.number, self.run.stamps.get(&self.shown.number).copied());
        Ok(true)
    }

    pub fn stand_on_head(&mut self) -> Result<bool, String> {
        let shown = self.shown;
        if !self.drifted && self.run.store.head().hash == shown.hash {
            return Ok(true);
        }
        if !self.go_to(&shown.hash)? || (self.run.store.head().number != shown.number && !self.rewind(&shown)?) {
            return Ok(false);
        }
        self.show_undone(shown)?;
        Ok(true)
    }

    fn show_undone(&mut self, base: Mark) -> Result<(), String> {
        let undone = std::mem::replace(&mut self.drift, UndoneChanges::new());
        let last_lsn = self.run.store.lsn();
        if std::mem::replace(&mut self.drifted, false) {
            let raw = self.header_of(&base.hash).ok_or("the header of the common block is lost")?;
            let header = node::parse_header(&raw).ok_or("the header of the common block")?;
            let version = self.run.roots.take_olds().version;
            if let Some(rpc) = &self.rpc {
                rpc.rewind(Rewind {
                    first_lsn: self.shown_lsn + 1,
                    last_lsn,
                    number: base.number,
                    hash: base.hash,
                    header,
                    header_rlp: raw,
                    undone,
                    version,
                    hashes: self.run.hashes.clone(),
                    safe: self.safe.map(|mark| mark.number),
                    finalized: self.finalized.map(|mark| mark.number),
                });
            }
            self.shown_lsn = last_lsn;
        }
        self.shown = base;
        Ok(())
    }

    fn show_block(&mut self, fresh: Fresh) -> Result<(), String> {
        let known = self.blocks.get(&fresh.hash).ok_or("a block to show is lost")?;
        let executed = known.executed.as_ref().ok_or("a block to show was never executed")?;
        let payload = &known.payload;
        self.shown = Mark { number: payload.number, hash: fresh.hash };
        self.shown_lsn = fresh.lsn;
        if let Some(rpc) = &self.rpc {
            rpc.commit_block(CommittedBlock {
                lsn: fresh.lsn,
                number: payload.number,
                hash: fresh.hash,
                header: node::parse_header(&payload.header).ok_or("the header of a block to show")?,
                header_rlp: payload.header.clone(),
                body_rlp: payload.body.clone(),
                access_list: payload.list.clone().unwrap_or_default(),
                receipts: executed.receipts.clone(),
                senders: executed.senders.clone(),
                changes: executed.changes.clone(),
                record: fresh.record,
                olds: fresh.olds,
                safe: self.safe.map(|mark| mark.number),
                finalized: self.finalized.map(|mark| mark.number),
                syncing: self.syncing,
            });
        }
        Ok(())
    }

    fn tidy(&mut self) {
        let head = self.shown.number.min(self.run.store.head().number);
        let mut kept: Vec<(u64, B256)> = self.blocks.iter().map(|(hash, known)| (known.payload.number, *hash)).filter(|(number, _)| *number < head.saturating_sub(BLOCKS_KEPT)).collect();
        kept.sort_unstable_by(|left, right| right.cmp(left));
        let mut bytes = 0;
        let mut old: Vec<B256> = Vec::new();
        for (number, hash) in kept {
            bytes += self.blocks.get(&hash).map_or(0, Known::bytes);
            if bytes > MOST_BYTES_KEPT || number < head.saturating_sub(MOST_BLOCKS_KEPT) {
                old.push(hash);
            }
        }
        for hash in old {
            if self.unshelve(&hash).is_none() {
                self.blocks.remove(&hash);
            }
        }
    }

    pub fn body_of(&self, hash: &B256) -> Option<(&[u8], &[u8], Option<&[u8]>)> {
        self.blocks.get(hash).map(|known| (known.payload.header.as_slice(), known.payload.body.as_slice(), known.payload.list.as_deref()))
    }

    pub fn close(mut self) -> Result<(), String> {
        let shown = self.shown;
        if self.run.store.head().hash != shown.hash {
            let _ = self.go_to(&shown.hash)?;
            if self.run.store.head().number > shown.number {
                let _ = self.rewind(&shown)?;
            }
        }
        if let Some(rpc) = self.rpc.take() {
            rpc.shutdown();
        }
        relaid_settle(&mut self.run)?;
        coil_persist(&mut self.run, false);
        coil_finish(&mut self.run);
        Ok(())
    }
}

fn receipts_of(output: &EthOutput) -> Vec<Receipt> {
    output.receipts.iter().map(history::receipt_from_executed).collect()
}

pub fn recover(transactions: &[&[u8]], workers: usize) -> Option<Vec<Address>> {
    let share = transactions.len().div_ceil(workers.max(1)).max(16);
    let parts: Vec<Vec<Option<Address>>> = std::thread::scope(|scope| {
        let jobs: Vec<_> = transactions.chunks(share).skip(1).map(|part| scope.spawn(move || executor::recover_senders(part))).collect();
        let mut parts = vec![transactions.chunks(share).next().map_or(Vec::new(), executor::recover_senders)];
        parts.extend(jobs.into_iter().map(|job| job.join().unwrap_or_default()));
        parts
    });
    let senders: Vec<Address> = parts.into_iter().flatten().collect::<Option<Vec<Address>>>()?;
    Some(senders).filter(|senders| senders.len() == transactions.len())
}
