use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use coil::Leaves;
use keyed::HashMap;

use builder::Cumulative;
use evm::Address;
use evm::B256;
use executor::Roll;
use node::ExecHeader;
use payload::Payload;
use rpc::engine::{self, PayloadStatus, Status};
use rpc::{Answer, PoolRequest, Refusal, Request};

use crate::halt::{self, OrStop};
use crate::rpc_service::{Commit, CommittedBlock, RpcService, Worker};
use crate::CoilRun;

const REORG_DEPTH: usize = 64;
const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);
const GLANCE: std::time::Duration = std::time::Duration::from_micros(20);
const HALT_GRACE_NS: u64 = 200_000_000;
const SPECULATION_NANOS: u64 = 3_000_000;

struct Shown<'a, S> {
    settled: Option<&'a sched::Settled<'a, S>>,
    missed: bool,
}

type Layer = node::Overlay<Shown<'static, follow::CoilSource<'static>>>;

impl<'a, S> Shown<'a, S> {
    fn nothing() -> Shown<'a, S> {
        Shown { settled: None, missed: false }
    }

    fn read<T>(&mut self, nothing: T, read: impl FnOnce(&sched::Settled<'a, S>) -> Option<T>) -> T {
        let found = self.settled.and_then(read);
        self.missed |= found.is_none();
        found.unwrap_or(nothing)
    }
}

impl<S: sched::Source> node::Backing for Shown<'_, S> {
    fn account(&mut self, address: &Address) -> Option<evm::AccountInfo> {
        self.read(None, |settled| sched::StateReader::account(settled, address))
    }

    fn storage(&mut self, address: &Address, slot: &u256::U256) -> u256::U256 {
        self.read(u256::U256::ZERO, |settled| sched::StateReader::storage(settled, address, slot))
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        self.read(Vec::new(), |settled| sched::StateReader::code(settled, code_hash))
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        self.read([0u8; 32], |settled| sched::StateReader::block_hash(settled, number))
    }
}

fn seal_of(block: &builder::Block, hash: B256, restart: bool, before: usize) -> Result<front::Seal, String> {
    let added: Vec<&[u8]> = block.body.transactions().skip(before).collect();
    front::Seal::new(&block.header.header(), hash, block.priority_fees.to_be_bytes(), restart, before, added.as_slice()).map_err(|error| format!("encode payload {:?}", error))
}

fn admission(raw: &[u8], sender: Option<Address>, law: &txpool::Law) -> front::Admission {
    match txpool::vet_rollup(raw.to_vec(), sender, law) {
        Ok(tx) => {
            let target = types::decode(raw).ok().and_then(|tx| tx.to);
            let mut keys = [[0u8; 32]; 2];
            keccak::keccak256_many(&[tx.sender.as_slice(), target.unwrap_or_default().as_slice()], &mut keys);
            Ok(front::Admitted { tx: Arc::new(tx), sender_key: keys[0], target_key: target.map(|_| keys[1]) })
        }
        Err(refusal) => Err(refusal.text().to_string()),
    }
}

pub struct Recoverer {
    law: Arc<Mutex<txpool::Law>>,
}

impl Recoverer {
    pub fn new(law: Arc<Mutex<txpool::Law>>) -> Recoverer {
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

pub fn attend(mut server: http::Server, mut desk: front::Front<Recoverer>) {
    let mut halted_at = 0u64;
    loop {
        let timeout = desk.timeout_millis();
        if let Err(error) = server.poll(&mut desk, timeout) {
            crate::say::alarm(&format!("E\tfront_poll\t{:?}", error));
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

#[derive(Clone)]
struct Head {
    hash: B256,
    header: ExecHeader,
}

struct Block {
    head: Head,
    header_rlp: Vec<u8>,
    transactions: types::Bundle,
}

struct Open {
    attributes: engine::PayloadAttributes,
    retry: builder::Retry,
    layer: Layer,
}

struct Built {
    hash: B256,
    prior: B256,
    state: Cumulative,
    places: HashMap<B256, B256>,
    count: usize,
    reseals: u32,
    block: Option<builder::Block>,
    publisher: front::Publisher,
    open: Option<Open>,
}

impl Built {
    fn note(&mut self, changes: &coil::ChangeSet) {
        for change in changes.accounts.iter() {
            if let Some(value) = &change.value {
                self.places.insert(change.key, value.storage_root);
            }
        }
    }
}

fn receipts_in(block: Option<builder::Block>, count: usize) -> Vec<crate::history::Receipt> {
    let mut receipts = block.map(|mut block| std::mem::take(&mut block.progress.receipts)).filter(|receipts| receipts.len() >= count).or_stop("the receipts of a payload");
    receipts.truncate(count);
    crate::chain::receipts_of(receipts)
}

enum Grown {
    Kept,
    Lost,
    Whole(engine::PayloadAttributes),
}

struct Site<'a> {
    parent: builder::ParentHeader<'a>,
    attributes: builder::PayloadAttributes<'a>,
    no_tx_pool: bool,
    natives: crate::Natives,
}

struct Filled {
    delta: evm::StateDiff,
    block: builder::Block,
    layer: Layer,
    stats: builder::BuildStats,
    cold: usize,
}

enum Checked {
    Built(Built),
    Executed { diff: evm::StateDiff, matched: crate::Matched, receipts: Vec<crate::history::Receipt>, recover_nanos: u64 },
}

struct Landing {
    block: Block,
    checked: Checked,
    spent: u64,
}

enum Next {
    Land(Landing),
    Build(engine::PayloadAttributes, front::Publisher),
}

pub struct Settings {
    pub workers: usize,
    pub pool_count: usize,
    pub by_arrival: bool,
}

pub struct Engine<'r> {
    run: &'r mut CoilRun,
    chain: &'static chainspec::ChainConfig,
    settings: Settings,
    base: Head,
    canon: VecDeque<Block>,
    side: HashMap<B256, Block>,
    built: Option<Built>,
    next: Option<Next>,
    pool: crate::base_pool::Rollup,
    warmth: follow::Warmth,
    outbox: front::Outbox,
    service: RpcService,
    reader: Worker,
}

pub fn block_body(transactions: &[&[u8]]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    let whole = rlp::begin_list(&mut body);
    let list = rlp::begin_list(&mut body);
    for raw in transactions.iter() {
        if raw.first().is_some_and(|first| *first >= 0xc0) {
            body.extend_from_slice(raw);
        } else {
            rlp::encode_bytes(&mut body, raw);
        }
    }
    rlp::end_list(&mut body, list);
    body.extend_from_slice(&[0xc0, 0xc0]);
    rlp::end_list(&mut body, whole);
    body
}

fn pooled(hash: B256, refusal: Option<txpool::Refusal>) -> Answer {
    match refusal {
        None => Answer::Data(hash.to_vec()),
        Some(refusal) => Answer::Refused(Refusal::new(rpc::SERVER_ERROR, refusal.text())),
    }
}

pub fn parent_of<'a>(hash: &B256, header: &'a ExecHeader) -> builder::ParentHeader<'a> {
    builder::ParentHeader {
        hash: *hash,
        number: header.number,
        timestamp: header.timestamp,
        gas_limit: header.gas_limit,
        gas_used: header.gas_used,
        base_fee: Some(header.base_fee.low_u64()),
        blob_gas_used: header.blob_gas_used,
        extra_data: header.extra_data.as_slice(),
    }
}

pub fn fee_params(chain: &chainspec::ChainConfig, timestamp: u64, given: Option<[u8; 8]>) -> (u32, u32) {
    match given.map(u64::from_be_bytes) {
        Some(0) | None => {
            let usual = chain.base_fee_params(timestamp);
            (usual.max_change_denominator as u32, usual.elasticity_multiplier as u32)
        }
        Some(both) => ((both >> 32) as u32, both as u32),
    }
}

fn decode_block(submitted: &engine::NewPayloadRequest, payload: &Payload, roll: Option<&Arc<Roll>>) -> Result<Block, &'static str> {
    let transactions_root = match roll {
        Some(roll) => payload.transactions_root_over(roll.leaves().as_slice()),
        None => payload.transactions_root(),
    };
    let hash = payload.block_hash();
    let header = payload.to_header_with_transactions_root(Some(submitted.parent_beacon_block_root), transactions_root).ok().filter(|header| header.hash() == hash).ok_or("block hash mismatch")?;
    let mut header_rlp: Vec<u8> = Vec::new();
    header.encode(&mut header_rlp);
    let header = node::parse_header(header_rlp.as_slice()).ok_or("header parse")?;
    Ok(Block { head: Head { hash, header }, header_rlp, transactions: types::Bundle::new(submitted.ssz.clone(), payload.transaction_ranges()) })
}

fn status(status: Status, latest_valid_hash: Option<[u8; 32]>, validation_error: Option<&str>) -> PayloadStatus {
    PayloadStatus { status, latest_valid_hash, validation_error: validation_error.map(String::from) }
}

fn millis(nanos: u64) -> f64 {
    nanos as f64 / 1e6
}

impl<'r> Engine<'r> {
    pub fn new(run: &'r mut CoilRun, chain: &'static chainspec::ChainConfig, settings: Settings, service: RpcService, base: (B256, ExecHeader), outbox: front::Outbox, law: Arc<Mutex<txpool::Law>>) -> Engine<'r> {
        let (hash, header) = base;
        service.update_meta(Some(header.number), Some(header.number), None);
        let reader = service.worker();
        let limit = txpool::Limits { by_arrival: settings.by_arrival, ..crate::base_pool::limits(settings.pool_count, crate::base_pool::USUAL_BYTES, 0, crate::base_pool::USUAL_LIFETIME) };
        let pool = crate::base_pool::Rollup::new(law, limit, chain.fork_at(header.timestamp));
        Engine {
            run,
            chain,
            settings,
            base: Head { hash, header },
            canon: VecDeque::new(),
            side: HashMap::default(),
            built: None,
            next: None,
            pool,
            warmth: follow::Warmth::new(),
            outbox,
            service,
            reader,
        }
    }

    pub fn close(mut self) {
        self.unseal();
        self.service.shutdown();
    }

    fn head(&self) -> &Head {
        self.canon.back().map_or(&self.base, |block| &block.head)
    }

    fn revert(&mut self, built: &Built) {
        let number = self.head().header.number;
        crate::roots_revert(self.run, built.state.diff(), number, &built.prior);
    }

    fn unseal(&mut self) {
        if let Some(built) = self.built.take() {
            self.revert(&built);
        }
    }

    fn site<'a>(&self, head: &'a Head, attributes: &engine::PayloadAttributes, sequencer: &'a [&'a [u8]]) -> Site<'a> {
        let (eip1559_denominator, eip1559_elasticity) = fee_params(self.chain, attributes.timestamp, attributes.eip1559_params);
        Site {
            parent: parent_of(&head.hash, &head.header),
            attributes: builder::PayloadAttributes {
                timestamp: attributes.timestamp,
                prev_randao: attributes.prev_randao,
                fee_recipient: attributes.suggested_fee_recipient,
                gas_limit: attributes.gas_limit.unwrap_or(head.header.gas_limit),
                eip1559_denominator,
                eip1559_elasticity,
                min_base_fee: attributes.min_base_fee.unwrap_or(0),
                parent_beacon_block_root: attributes.parent_beacon_block_root,
                sequencer_transactions: sequencer,
            },
            no_tx_pool: attributes.no_tx_pool,
            natives: crate::natives_for(self.chain, attributes.timestamp),
        }
    }

    fn fill(&mut self, site: &Site, track: &front::Track, layer: Layer, earlier: &[executor::AccountWrite], grown: Option<builder::Block>) -> Result<Filled, String> {
        let run = &mut *self.run;
        let _reading = run.store.read_undisturbed();
        run.parked.wake();
        run.parked.clear();
        let parked = Arc::clone(&run.parked);
        let stop_when_claimed = || {
            if track.closed().is_some() {
                parked.limit(Some(0));
                parked.wake();
            }
        };
        let source = RefCell::new(follow::CoilSource::new(&mut run.store, run.recent.hashes()).watched(&stop_when_claimed));
        let filled = {
            let settled = run.crew.base().settled(&source);
            let staff = follow::Staff { crew: &run.crew, source: &source, natives: site.natives.clone(), workers: self.settings.workers, budget_ns: Some(SPECULATION_NANOS) };
            let (roots, warmth) = (&run.roots, &mut self.warmth);
            let mut cold = 0;
            let mut speculate = |proposal: &builder::Proposal| {
                let speculations = staff.guess(proposal, (if earlier.is_empty() { proposal.writes } else { earlier }, proposal.codes));
                let mut source = source.borrow_mut();
                let mut rooted = |speculation: &executor::Speculation| {
                    let mut touches: Vec<follow::Touch> = Vec::new();
                    follow::root_touches(speculation, &mut touches);
                    let warm = source.warm_roots(roots, warmth, &touches);
                    cold += usize::from(!warm);
                    warm
                };
                speculations.into_iter().map(|speculation| speculation.filter(&mut rooted)).collect()
            };
            let (db, _) = layer.rebind(Shown { settled: Some(&settled), missed: false });
            let place = builder::Site { config: self.chain, parent: &site.parent, attributes: &site.attributes, data: self.pool.data };
            let pool = &mut self.pool.pool;
            let result = match grown {
                Some(block) => builder::extend(&place, db, &site.natives, block, pool, &mut speculate),
                None if site.no_tx_pool => builder::derive(&place, db, &site.natives),
                None => builder::build(&place, db, &site.natives, pool, &mut speculate),
            };
            match result {
                Err(error) => Err(format!("build failed {:?}", error)),
                Ok(built) if built.db.backing().missed => Err("a read of the build had no answer".to_string()),
                Ok(builder::Built { db, block, state, stats }) => Ok(Filled { delta: state, block, layer: db.rebind(Shown::nothing()).0, stats, cold }),
            }
        };
        crate::finish_reads(source.into_inner());
        filled
    }

    fn begin(&mut self, attributes: engine::PayloadAttributes, publisher: front::Publisher) -> Result<(), String> {
        self.unseal();
        self.harvest()?;
        let nothing = evm::StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() };
        let built = Built { hash: [0u8; 32], prior: self.run.roots.root(), state: Cumulative::new(nothing), places: HashMap::default(), count: 0, reseals: 0, block: None, publisher, open: None };
        let attempt = builder::Attempt { arrivals: self.pool.arrivals, deferred: 0, unfinished: false, reads: 0, progressed: true };
        let retry = builder::Retry::after_first(crate::now_ns(), &attempt);
        self.press(built, Open { attributes, retry, layer: Layer::new(Shown::nothing()) })
    }

    fn press(&mut self, mut built: Built, open: Open) -> Result<(), String> {
        match self.grow(&mut built, open) {
            Ok(Grown::Kept) => {
                self.built = Some(built);
                Ok(())
            }
            Ok(Grown::Lost) => {
                self.revert(&built);
                Ok(())
            }
            Ok(Grown::Whole(attributes)) => {
                self.revert(&built);
                self.begin(attributes, built.publisher)
            }
            Err(error) => {
                self.revert(&built);
                Err(error)
            }
        }
    }

    fn grow(&mut self, built: &mut Built, open: Open) -> Result<Grown, String> {
        let Open { attributes, mut retry, layer } = open;
        if built.block.is_some() && built.publisher.track().closed().is_some() {
            return Ok(Grown::Kept);
        }
        if !built.state.simple() {
            return Ok(Grown::Whole(attributes));
        }
        let started = crate::now_ns();
        let (arrivals, reads) = (self.pool.arrivals, self.run.store.reads_completed());
        let fresh = arrivals - retry.seen();
        let head = self.head().clone();
        let number = head.header.number + 1;
        let sequencer = attributes.transactions.iter().collect::<Vec<_>>();
        let site = self.site(&head, &attributes, &sequencer);
        let grown = built.block.take();
        let whole = grown.is_none();
        let Filled { delta, mut block, mut layer, stats, cold } = self.fill(&site, built.publisher.track(), layer, built.state.writes(), grown)?;
        if built.publisher.track().closed().is_some() {
            built.block = Some(block);
            return Ok(if whole { Grown::Lost } else { Grown::Kept });
        }
        if !whole && !delta.simple() {
            return Ok(Grown::Whole(attributes));
        }
        let executed = crate::now_ns();
        let mut rooted = executed;
        let count = block.body.count();
        let appended = if whole { count } else { count - built.count };
        if whole || appended > 0 {
            layer.apply(&delta);
            let before = self.run.roots.root();
            let roots = if whole {
                built.state = Cumulative::new(delta);
                crate::seal_roots(self.run, built.state.diff(), number)
            } else {
                built.state.absorb(delta);
                self.reroot(&mut built.state, number, &built.prior)
            };
            rooted = roots.rooted;
            (block.header.state_root, block.header.withdrawals_root) = (roots.root, roots.withdrawals);
            let hash = block.header.hash();
            if !built.publisher.publish(seal_of(&block, hash, whole, built.count)?) {
                built.block = Some(block);
                return Ok(if whole { Grown::Lost } else { self.retreat(built, number, &before) });
            }
            built.hash = hash;
            built.note(&roots.changes);
            built.reseals += u32::from(!whole);
            built.count = count;
        }
        let deferred = self.pool.pool.deferred();
        self.pool.doubted.extend(stats.doubted.iter().copied());
        let finished = crate::now_ns();
        println!(
            "E\t{}\t{}\t0x{}\tpool\t{}\tfresh\t{}\tappended\t{}\ttxs\t{}\tgas\t{}\texec\t{:.3}\troot\t{:.3}\ttotal\t{:.3}\tplanned\t{}\tcommitted\t{}\tstale\t{}\tdeferred\t{}\theld\t{}\tcold\t{}",
            if whole { "build" } else { "reseal" },
            number,
            crate::hex(&built.hash),
            self.pool.pool.len(),
            fresh,
            appended,
            count,
            block.header.gas_used,
            millis(executed - started),
            millis(rooted - executed),
            millis(finished - started),
            stats.planned,
            stats.committed,
            stats.stale,
            deferred,
            self.pool.waiting(),
            cold
        );
        crate::metrics::PAYLOADS_BUILT.add(u64::from(whole));
        built.block = Some(block);
        retry.after(finished, &builder::Attempt { arrivals, deferred, unfinished: stats.unfinished > 0, reads, progressed: whole || appended > 0 });
        built.open = if site.no_tx_pool { None } else { Some(Open { attributes, retry, layer }) };
        Ok(Grown::Kept)
    }

    fn retreat(&mut self, built: &mut Built, number: u64, want: &B256) -> Grown {
        let began = crate::now_ns();
        let depth = self.run.roots.account_trie().depth;
        let mut changes = follow::retreat_changes(&mut built.state, depth, &mut self.run.store).or_stop("retreat read");
        let root = self.run.roots.apply(&mut self.run.store, &mut changes, number).or_stop("retreat rootd");
        if root != *want {
            halt::stop(&format!("payload {} taken back to seal 0x{} gives another state root: 0x{}", number, crate::hex(&built.hash), crate::hex(&root)));
        }
        built.note(&changes);
        println!("E\tretreat\t{}\t0x{}\ttotal\t{:.3}", number, crate::hex(&built.hash), millis(crate::now_ns() - began));
        Grown::Kept
    }

    fn reroot(&mut self, state: &mut Cumulative, number: u64, prior: &B256) -> crate::Sealing {
        let depth = self.run.roots.account_trie().depth;
        let mut changes = follow::reseal_changes(state, depth);
        let root = self.run.roots.apply(&mut self.run.store, &mut changes, number).or_stop("reseal rootd");
        if self.run.roots.account_trie().depth != depth {
            crate::roots_revert(self.run, state.diff(), number - 1, prior);
            println!("E\treseal_whole\t{}\tdepth\t{}\t{}", number, depth, self.run.roots.account_trie().depth);
            return crate::seal_roots(self.run, state.diff(), number);
        }
        crate::Sealing { root, withdrawals: crate::passer_root(self.run), rooted: crate::now_ns(), changes }
    }

    fn admit(&mut self, block: Block, roll: Option<&Arc<Roll>>) -> Result<Landing, String> {
        let started = crate::now_ns();
        if let Some(fault) = node::header_fault(self.chain, &self.head().header, &block.header_rlp) {
            return Err(format!("header fault {:?}", fault));
        }
        let leading: Vec<&[u8]> = block.transactions.iter().take(2).collect();
        if !derive::base_time_holds(self.chain, block.head.header.number, &leading) {
            return Err("wrong time deposit".to_string());
        }
        let checked = match self.built.take() {
            Some(built) if built.hash == block.head.hash => Checked::Built(built),
            other => {
                self.built = other;
                self.unseal();
                self.execute(&block, roll)?
            }
        };
        Ok(Landing { block, checked, spent: crate::now_ns() - started })
    }

    fn execute(&mut self, block: &Block, roll: Option<&Arc<Roll>>) -> Result<Checked, String> {
        let roll = match roll {
            Some(roll) => Arc::clone(roll),
            None => {
                let roll = Arc::new(Roll::new(block.transactions.clone(), block.head.header.gas_used));
                roll.work();
                roll
            }
        };
        let raws: Vec<&[u8]> = block.transactions.iter().collect();
        let _reading = self.run.store.read_undisturbed();
        let (report, diff, matched) = crate::coil_check(self.run, self.chain, &block.head.header, &block.head.hash, node::Body::Listed(raws.as_slice()), executor::Senders::Arriving(&roll)).map_err(|refused| refused.0)?;
        let receipts = crate::chain::receipts_of(report.receipts);
        Ok(Checked::Executed { diff, matched, receipts, recover_nanos: roll.waited() })
    }

    fn land(&mut self, landing: Landing) {
        let began = crate::now_ns();
        let Landing { block, checked, spent } = landing;
        let Head { hash, header } = &block.head;
        let raws: Vec<&[u8]> = block.transactions.iter().collect();
        let body = Arc::new(block_body(raws.as_slice()));
        let (mode, diff, matched, receipts, recover_nanos) = match checked {
            Checked::Built(built) => {
                let matched = self.adopt(&block, &built);
                ("sealed", built.state.into_diff(), matched, receipts_in(built.block, built.count), 0)
            }
            Checked::Executed { diff, matched, receipts, recover_nanos } => ("executed", diff, matched, receipts, recover_nanos),
        };
        self.run.keep(header.number, &block.header_rlp, Some(crate::Body::new(&body, receipts.iter().map(|receipt| (receipt.deposit_nonce, receipt.deposit_receipt_version)))));
        crate::coil_store(self.run, header, hash, matched, &[]);
        let mut tx_hashes = vec![[0u8; 32]; raws.len()];
        keccak::keccak256_many(raws.as_slice(), tx_hashes.as_mut_slice());
        let touched = self.touched(&diff);
        self.pool.system(raws.first().copied().unwrap_or_default(), self.chain.fork_at(header.timestamp));
        self.pool.landed(&mut self.run.store, law_after(self.chain, header), header.number, tx_hashes.as_slice(), touched);
        let committed = CommittedBlock {
            hash: *hash,
            header: header.clone(),
            header_rlp: block.header_rlp.clone(),
            body_rlp: Arc::unwrap_or_clone(body),
            access_list: Vec::new(),
            receipts,
            senders: None,
            changes: follow::tail::BlockChanges::new(diff),
        };
        self.service.commit(vec![committed], Commit {
            lsn: self.run.store.lsn(),
            record: if self.service.keeps_state() { self.run.store.last_record().to_vec() } else { Vec::new() },
            olds: self.run.roots.take_olds(),
            safe: Some(header.number),
            finalized: Some(header.number),
            syncing: None,
        });
        self.forget_payloads();
        crate::metrics::compiled();
        crate::say::status(|| format!("block {}, {} transactions, {:.1} Mgas in it, {} transactions wait", crate::say::grouped(header.number), raws.len(), header.gas_used as f64 / 1e6, self.pool.pool.len()));
        let total = spent + crate::now_ns() - began;
        crate::metrics::RECEIVE_TO_COMMIT.observe(total);
        println!(
            "E\timport\t{}\t0x{}\t{}\ttxs\t{}\tgas\t{}\ttotal\t{:.3}\trecover\t{:.3}\texec\t{:.3}\troot\t{:.3}\tcommit\t{:.3}",
            header.number,
            crate::hex(hash),
            mode,
            raws.len(),
            header.gas_used,
            millis(total),
            millis(recover_nanos),
            millis(self.run.phase.execute),
            millis(self.run.phase.root),
            millis(self.run.phase.commit)
        );
        self.canon.push_back(block);
        if self.canon.len() > REORG_DEPTH {
            self.rebase(0);
        }
    }

    fn rebase(&mut self, position: usize) {
        if let Some(last) = self.canon.drain(..=position).next_back() {
            self.base = last.head;
        }
        let floor = self.base.header.number;
        self.side.retain(|_, side| side.head.header.number > floor);
    }

    fn touched(&self, diff: &evm::StateDiff) -> Vec<(Address, txpool::Account)> {
        let pool = &self.pool.pool;
        let changed = diff.accounts.iter().map(|account| (account.address, crate::base_pool::account_from(&account.info)));
        let destroyed = diff.destroyed.iter().map(|address| (*address, crate::base_pool::account_of(None)));
        changed.chain(destroyed).filter(|(address, _)| pool.sender_of(address).is_some()).collect()
    }

    fn adopt(&mut self, block: &Block, built: &Built) -> crate::Matched {
        let Head { hash, header } = &block.head;
        let mut changes = coil::ChangeSet::new();
        follow::changes_from_diff(built.state.diff(), &mut changes);
        if !follow::adopt_storage_roots(&mut changes, &built.places) {
            self.revert(built);
            let root = self.run.roots.apply(&mut self.run.store, &mut changes, header.number).or_stop("state root");
            if root != header.state_root {
                halt::stop(&format!("payload {} 0x{} repeated gives another state root: 0x{}", header.number, crate::hex(hash), crate::hex(&root)));
            }
        }
        let info = coil::BlockInfo { number: header.number, hash: *hash, parent_hash: header.parent_hash };
        crate::Matched { info, changes, prebuilt: true }
    }

    fn forget_payloads(&mut self) {
        self.outbox.clear();
        self.warmth.clear();
        crate::metrics::rollup_pool(&self.pool);
    }

    fn number_of(&self, hash: &B256) -> Option<u64> {
        let blocks = self.canon.iter().map(|block| &block.head);
        blocks.chain(std::iter::once(&self.base)).find(|head| head.hash == *hash).map(|head| head.header.number)
    }

    fn known_canonical(&self, number: u64, hash: &B256) -> bool {
        self.number_of(hash).is_some() || (number <= self.head().header.number && (self.run.recent.hash(number) == Some(*hash) || self.service.hash_at(number) == Some(*hash)))
    }

    fn unwind_head(&mut self) -> Result<(), String> {
        self.unseal();
        let block = self.canon.pop_back().ok_or("reorg below the tracked window")?;
        let parent = self.head().clone();
        let settled = Some(parent.header.number);
        let raw = self.run.recent.header(parent.header.number).map(<[u8]>::to_vec).ok_or("the header of the parent is not kept");
        if let Err(error) = raw.map_err(String::from).and_then(|raw| crate::rewind_shown(self.run, &raw, Some(&self.service), (settled, settled))) {
            self.canon.push_back(block);
            return Err(error);
        }
        println!("E\tunwind\t{}\t0x{}", block.head.header.number, crate::hex(&block.head.hash));
        let system = self.canon.back().and_then(|parent| parent.transactions.iter().next()).unwrap_or_default();
        self.pool.system(system, self.chain.fork_at(parent.header.timestamp));
        self.pool.unwound(&mut self.run.store, law_after(self.chain, &parent.header), parent.header.number, &block.transactions);
        self.forget_payloads();
        self.side.insert(block.head.hash, block);
        Ok(())
    }

    fn reorg(&mut self, target: &B256) -> Result<bool, String> {
        let mut path: Vec<B256> = Vec::new();
        let mut cursor = *target;
        while self.number_of(&cursor).is_none() {
            match self.side.get(&cursor) {
                Some(block) if path.len() < REORG_DEPTH => {
                    path.push(cursor);
                    cursor = block.head.header.parent_hash;
                }
                Some(_) | None => return Ok(false),
            }
        }
        while self.head().hash != cursor {
            self.unwind_head()?;
        }
        while let Some(hash) = path.pop() {
            let block = self.side.remove(&hash).ok_or("side block vanished")?;
            let landing = self.admit(block, None)?;
            self.land(landing);
        }
        Ok(true)
    }

    fn settle(&mut self, safe: &B256, finalized: &B256) -> bool {
        if let (Some(safe), Some(finalized)) = (self.number_of(safe), self.number_of(finalized)) {
            crate::metrics::proven((Some(safe), Some(finalized)));
        }
        if self.side.contains_key(safe) || self.side.contains_key(finalized) {
            return false;
        }
        if let Some(position) = self.canon.iter().position(|block| block.head.hash == *finalized) {
            self.rebase(position);
        }
        true
    }

    fn harvest(&mut self) -> Result<(), String> {
        self.run.store.prefetch_poll(false).map_err(|error| format!("prefetch {:?}", error))?;
        if self.pool.waiting() == 0 {
            return Ok(());
        }
        let outbox = &mut self.outbox;
        let entered = self.pool.usher(&mut self.run.store, crate::now_ns(), |asker, hash, refusal| {
            if let Some((client, part)) = asker {
                outbox.queue(client, part, pooled(*hash, refusal));
            }
        });
        if entered > 0 {
            crate::metrics::rollup_pool(&self.pool);
        }
        Ok(())
    }

    fn open(&self) -> Option<&Open> {
        self.built.as_ref().and_then(|built| built.open.as_ref())
    }

    fn due_in(&self) -> Option<u64> {
        self.open()?.retry.due_in(crate::now_ns(), self.pool.arrivals, self.run.store.reads_completed(), 1, 0)
    }

    fn awaits_reads(&self) -> bool {
        self.pool.waiting() > 0 || (self.open().is_some_and(|open| open.retry.eager()) && self.run.store.reads_inflight() > 0)
    }

    pub fn poll_timeout(&self) -> i32 {
        if self.awaits_reads() {
            return 0;
        }
        self.due_in().map_or(2, |wait| wait.div_ceil(1_000_000).min(2) as i32)
    }

    pub fn turn(&mut self) {
        if let Err(error) = self.step() {
            news!("E\tpayload\t{}", error);
        }
        self.outbox.flush();
    }

    fn step(&mut self) -> Result<(), String> {
        self.harvest()?;
        if self.due_in() == Some(0) {
            if let Some(mut built) = self.built.take() {
                match built.open.take() {
                    Some(open) => return self.press(built, open),
                    None => self.built = Some(built),
                }
            }
        }
        match self.open() {
            Some(_) => self.run.save_step(),
            None => {
                let _ = self.run.idle();
            }
        }
        if self.awaits_reads() {
            std::thread::sleep(GLANCE);
        }
        Ok(())
    }

    fn ask(&mut self, request: &Request) -> Answer {
        let deadline = std::time::Instant::now() + ANSWER_WITHIN;
        while self.reader.shared.published().hash != self.head().hash {
            if std::time::Instant::now() > deadline {
                return Answer::Refused(Refusal::new(rpc::SERVER_ERROR, "state is moving, try again"));
            }
            std::thread::sleep(GLANCE);
        }
        self.reader.answer(request)
    }

    fn accept(&mut self, admitted: &front::Admitted, client: u64, part: usize) {
        let hash = admitted.tx.hash;
        let offer = self.pool.offer(&mut self.run.store, admitted.tx.clone(), Some((client, part)), crate::now_ns());
        match offer {
            crate::base_pool::Offer::Refused(refusal) => return self.outbox.queue(client, part, pooled(hash, Some(refusal))),
            crate::base_pool::Offer::Taken => self.outbox.queue(client, part, pooled(hash, None)),
            crate::base_pool::Offer::Waits => {}
        }
        for key in std::iter::once(admitted.sender_key).chain(admitted.target_key) {
            self.warmth.warm(&mut self.run.store, &self.run.roots, &[(key, None)]);
        }
        crate::metrics::pooled(self.pool.pool.len());
    }

    pub fn take(&mut self, job: &front::Job) {
        match job {
            front::Job::Transaction { admitted, client, part } => self.accept(admitted, *client, *part),
            front::Job::Call { client, part, request, roll } => {
                let answer = self.handle(request, roll.as_ref());
                if let Some(roll) = roll {
                    roll.dismiss();
                }
                self.outbox.answer(*client, *part, answer);
                self.follow_up();
            }
            front::Job::Served { track, count, transactions, hash, arrived, claimed, rendered } => {
                let now = crate::now_ns();
                let ours = self.built.as_mut().filter(|built| Arc::ptr_eq(built.publisher.track(), track));
                let open = ours.and_then(|built| built.open.take());
                println!(
                    "E\tget\t{}\t0x{}\ttxs\t{}\treseals\t{}\tunsealed\t{}\tdeferred\t{}\tclaim\t{:.3}\trender\t{:.3}\tlag\t{:.3}",
                    self.head().header.number + 1,
                    crate::hex(hash),
                    transactions,
                    count - 1,
                    open.as_ref().map_or(0, |open| self.pool.arrivals - open.retry.seen()),
                    open.as_ref().map_or(0, |open| open.retry.deferred()),
                    millis(claimed - arrived),
                    millis(rendered - claimed),
                    millis(now.saturating_sub(*rendered))
                );
            }
        }
    }

    fn follow_up(&mut self) {
        match self.next.take() {
            Some(Next::Land(landing)) => self.land(landing),
            Some(Next::Build(attributes, publisher)) => {
                if let Err(error) = self.begin(attributes, publisher) {
                    news!("E\tbuild_error\t{}\t{}", self.head().header.number + 1, error);
                }
            }
            None => {}
        }
    }

    #[cfg(engine_fixtures)]
    pub fn fill_pool(&mut self, count: usize) {
        let entered = self.pool.fill(count);
        news!("E\tpool_filled\t{}\twaiting\t{}", entered, self.pool.pool.len());
    }

    fn check_attributes(&self, attributes: &engine::PayloadAttributes) -> Result<(), &'static str> {
        let head = &self.head().header;
        let follows = match self.chain.denim_schedule() {
            Some(schedule) if schedule.is_subsecond_active_at_block(head.number + 1) => attributes.timestamp >= head.timestamp && schedule.validate_header_timestamp(head.number + 1, attributes.timestamp).is_ok(),
            Some(_) | None => attributes.timestamp > head.timestamp,
        };
        if !follows {
            return Err("payload timestamp must follow the head");
        }
        let active = |fork| self.chain.is_active(fork, attributes.timestamp);
        let forks = engine::AttributeForks { canyon: active(chainspec::Fork::Canyon), ecotone: active(chainspec::Fork::Ecotone), holocene: active(chainspec::Fork::Holocene), jovian: active(chainspec::Fork::Jovian) };
        engine::check_attributes(attributes, forks)
    }

    fn forkchoice(&mut self, update: &engine::ForkchoiceUpdatedRequest) -> Answer {
        let target = update.state.head_block_hash;
        if target != self.head().hash {
            match self.reorg(&target) {
                Ok(true) => {}
                Ok(false) => return Answer::Forkchoice(status(Status::Syncing, None, None), None),
                Err(error) => {
                    news!("E\treorg_error\t0x{}\t{}", crate::hex(&target), error);
                    return Answer::Forkchoice(status(Status::Invalid, Some(self.head().hash), Some(&error)), None);
                }
            }
        }
        if !self.settle(&update.state.safe_block_hash, &update.state.finalized_block_hash) {
            return Answer::Refused(Refusal::of(rpc::INVALID_FORKCHOICE_STATE));
        }
        let mut payload_id = None;
        if let Some(attributes) = &update.attributes {
            if let Err(message) = self.check_attributes(attributes) {
                return Answer::Refused(Refusal::new(rpc::INVALID_PAYLOAD_ATTRIBUTES, message));
            }
            let id = engine::payload_id(&target, attributes, 3);
            self.next = Some(Next::Build(attributes.clone(), self.outbox.open(id)));
            payload_id = Some(id);
        }
        Answer::Forkchoice(status(Status::Valid, Some(target), None), payload_id)
    }

    fn new_payload(&mut self, submitted: &engine::NewPayloadRequest, roll: Option<&Arc<Roll>>) -> PayloadStatus {
        let arrived = crate::now_ns();
        let payload = match submitted.payload() {
            Ok(payload) => payload,
            Err(_) => return status(Status::Invalid, None, Some("undecodable payload")),
        };
        let hash = payload.block_hash();
        let block = match decode_block(submitted, &payload, roll) {
            Ok(block) => block,
            Err(error) => return status(Status::Invalid, None, Some(error)),
        };
        let (number, parent) = (block.head.header.number, block.head.header.parent_hash);
        if self.known_canonical(number, &hash) {
            return status(Status::Valid, Some(hash), None);
        }
        println!("E\tpayload\t{}\tdecode\t{:.3}", number, millis(crate::now_ns() - arrived));
        if parent != self.head().hash {
            if self.number_of(&parent).is_none() && !self.side.contains_key(&parent) {
                return status(Status::Syncing, None, None);
            }
            println!("E\tside\t{}\t0x{}", number, crate::hex(&hash));
            self.side.insert(hash, block);
            return status(Status::Accepted, None, None);
        }
        self.side.remove(&hash);
        match self.admit(block, roll) {
            Ok(landing) => {
                self.next = Some(Next::Land(landing));
                status(Status::Valid, Some(hash), None)
            }
            Err(error) => {
                news!("E\timport_error\t{}\t{}", number, error);
                status(Status::Invalid, Some(parent), Some(&error))
            }
        }
    }

    fn waiting_transactions(&self, request: &PoolRequest) -> Answer {
        let counts = self.pool.pool.counts();
        crate::pool::answer(request, counts.pending as u64, counts.queued as u64, |sender| self.pool.listed(sender), http::DEFAULT_MAX_RESPONSE_BYTES)
    }

    fn handle(&mut self, request: &Request, roll: Option<&Arc<Roll>>) -> Answer {
        match request {
            Request::ForkchoiceUpdated(update) => self.forkchoice(update),
            Request::NewPayload(submitted) => Answer::Payload(self.new_payload(submitted, roll)),
            Request::GetPayload { .. } => Answer::Refused(Refusal::of(rpc::UNKNOWN_PAYLOAD)),
            Request::Blocks(asked) => match crate::pool::waiting(asked, |hash| self.pool.pool.get(hash).map(|seen| seen.tx.clone())) {
                Some(answer) => answer,
                None => self.ask(request),
            },
            Request::TransactionCount { address, tag: rpc::BlockTag::Pending } => match self.pool.pool.next_nonce(address) {
                Some(next) => Answer::Quantity(next),
                None => self.ask(request),
            },
            Request::SetMaxDaSize { transaction, block } => {
                self.pool.set_da(*transaction, *block);
                println!("E\tda_limits\ttx\t{}\tblock\t{}", transaction, block);
                Answer::Flag(true)
            }
            Request::Pool(asked) => self.waiting_transactions(asked),
            _ => self.ask(request),
        }
    }
}
