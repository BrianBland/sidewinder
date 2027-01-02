use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::time::Duration;

use chainspec::EthereumConfig;
use rpc::engine::{EthereumForkchoice, EthereumPayload, Era, Flaw, PayloadStatus, Status};
use rpc::{Answer, Refusal};
use evm::B256;
use rpc::Request;

use elnet::blocks::Fate;
use crate::beacon_exec::Tell;
use crate::beacon_node::{Asked, Ready};
use crate::chain::{Blame, Chain, Choice, Payload, Verdict};
use crate::consensus::Sight;
use crate::{machine, say};
use crate::memory::{Kind, Sizes};
use crate::network::{EthereumNetwork, Network};
use crate::options::Shared;
use crate::pool::PoolSide;
use crate::peers::{self, Found, Peers};
use crate::rpc_service::{self, EngineCalls, InitialBlock, RpcConfig, RpcService};
use crate::run::*;
use crate::blob_fetch::blob_hashes;
use crate::halt::OrStop;
use crate::{beacon_chain, halt, memory, metrics, snap_sync, tx_gossip};

const IDLE_MS: u64 = 20;
const BEACON_PEERS: usize = 30;
const CHAIN_PORT_AFTER: u16 = 10;
const SNAP_BLOCKS: u64 = 1 << 13;

const TELL_EVERY_NS: u64 = 1_000_000_000;
const TRY_AGAIN_NS: u64 = 15_000_000_000;
const ZERO: B256 = [0; 32];

pub enum Event {
    Engine(EngineCalls),
    Sight(Sight),
    Found(Found),
}

pub struct Options {
    pub shared: Shared,
    pub network: EthereumNetwork,
    pub beacon_port: u16,
    pub checkpoint_state: Option<String>,
    pub p2p_port: u16,
    pub serve_mbit: u64,
    pub serve_threads: usize,
    pub peers: usize,
    pub chain_peers: usize,
    pub least_tip: u128,
}

impl Options {
    pub fn usual(network: EthereumNetwork) -> Options {
        Options {
            shared: Shared::of(Kind::Ethereum),
            network,
            beacon_port: 9000,
            checkpoint_state: None,
            p2p_port: 30303,
            serve_mbit: 100,
            serve_threads: 1,
            peers: 50,
            chain_peers: 60,
            least_tip: txpool::Limits::usual().least_tip,
        }
    }

    fn pool(&self) -> txpool::Limits {
        let sizes = &self.shared.sizes;
        txpool::Limits { count: self.shared.knobs.txpool_count, least_tip: self.least_tip, bytes: sizes.txpool_mb << 20, blob_bytes: sizes.txpool_blob_mb << 20, ..txpool::Limits::usual() }
    }
}

pub struct Start {
    pub config: &'static EthereumConfig,
    pub planted: Planted,
    pub anchor: Anchor,
    pub header: Vec<u8>,
}

fn persist_of(datadir: &str) -> String {
    format!("{}/head", datadir)
}

pub fn from_genesis(datadir: &str, genesis: genesis::EthereumGenesis) -> Start {
    let hash = keccak::keccak256(genesis.header.as_slice());
    let time = types::decode_header(&genesis.header).unwrap_or_else(|_| halt::stop("the header of the genesis block")).timestamp;
    let config: &'static EthereumConfig = Box::leak(Box::new(genesis.config));
    let planted = plant(datadir, &genesis.accounts, &hash, time, config.chain_id);
    begin(datadir, config, planted, genesis.header)
}

fn begin(datadir: &str, config: &'static EthereumConfig, mut planted: Planted, first: Vec<u8>) -> Start {
    let persist = persist_of(datadir);
    if let Some((anchor, kept)) = Anchor::saved(&persist) {
        planted.hashes = format!("{}.hashes", persist);
        return Start { config, planted, anchor, header: kept.header };
    }
    let header = types::decode_header(&first).unwrap_or_else(|_| halt::stop("the header of the first block cannot be decoded"));
    Start { config, planted, anchor: Anchor { number: header.number, hash: keccak::keccak256(&first), time: header.timestamp }, header: first }
}

fn from_anchor(datadir: &str, network: EthereumNetwork) -> Option<Start> {
    let header = std::fs::read(format!("{}/anchor", datadir)).ok()?;
    let config: &'static EthereumConfig = Box::leak(Box::new(network.config()));
    claim_chain(datadir, config.chain_id);
    let name = |part: &str| format!("{}/{}", datadir, part);
    let planted = Planted { base: name("base"), overlay: name("live"), roots: name("roots"), hashes: name("hashes") };
    Some(begin(datadir, config, planted, header))
}

fn start_of(options: &Options) -> Start {
    let home = &options.shared.home;
    let Some(path) = &options.shared.genesis else {
        return from_anchor(home, options.network).unwrap_or_else(|| halt::stop(&format!("{} holds no state of {}: snap sync did not put it there", home, options.network.name())));
    };
    let text = std::fs::read(path).unwrap_or_else(|error| halt::stop(&format!("--genesis {}: {}", path, error)));
    from_genesis(home, genesis::decode_ethereum(&text).unwrap_or_else(|error| halt::stop(&format!("--genesis {}: {:?}", path, error))))
}

pub fn open(options: &Options, start: &Start) -> CoilRun {
    let mut run = coil_open(&start.planted, &persist_of(&options.shared.home), start.anchor, &options.shared);
    run.keep(start.anchor.number, &start.header, None);
    run
}

pub fn rpc_config(shared: &Shared, sizes: &Sizes) -> RpcConfig {
    RpcConfig::of(shared, sizes, Some(shared.rpc.unwrap_or(([127, 0, 0, 1], 0))))
}

pub fn serve(run: &mut CoilRun, start: &mut Start, serving: RpcConfig) -> RpcService {
    let shelves = open_history(run, &serving.history_directory, start.config.chain_id, serving.history_disk_bytes);
    let head = run.store.head();
    if head.number != start.anchor.number {
        let time = run.recent.time(head.number).or_stop("the time of the newest block in the history");
        start.anchor = Anchor { number: head.number, hash: head.hash, time };
        start.header = run.recent.header(head.number).or_stop("the header of the newest block in the history").to_vec();
    }
    let initial = InitialBlock { number: head.number, hash: head.hash, header_rlp: Some(start.header.clone()), body: None, hashes: run.recent.hashes().clone() };
    RpcService::start(&mut run.store, run.roots.lookout(), Network::Ethereum(start.config), initial, serving, shelves).unwrap_or_else(|reason| halt::stop(&reason))
}

fn blob_hashes_of(body: &[u8]) -> Option<Vec<B256>> {
    blob_hashes(node::transactions_of(body)?, None)
}

fn standing(verdict: Verdict, hash: B256) -> PayloadStatus {
    match verdict {
        Verdict::Valid => PayloadStatus { status: Status::Valid, latest_valid_hash: Some(hash), validation_error: None },
        Verdict::Syncing => PayloadStatus { status: Status::Syncing, latest_valid_hash: None, validation_error: None },
        Verdict::Invalid(Blame { latest, reason }) => PayloadStatus { status: Status::Invalid, latest_valid_hash: latest, validation_error: Some(reason) },
    }
}

pub fn new_payload(chain: &mut Chain, payload: EthereumPayload) -> Result<Answer, String> {
    let era = match chain.config().fork_at(payload.timestamp) {
        chainspec::EthereumFork::Amsterdam => Some(Era::Amsterdam),
        chainspec::EthereumFork::Prague | chainspec::EthereumFork::Osaka => Some(Era::Prague),
        _ => None,
    };
    if era != Some(payload.era) {
        return Ok(Answer::Refused(Refusal::of(rpc::UNSUPPORTED_FORK)));
    }
    let refused = |reason: &str| Ok(Answer::Payload(standing(Verdict::Invalid(Blame { latest: None, reason: String::from(reason) }), payload.claimed)));
    match payload.flaw {
        Some(Flaw::BlockHash) => return refused("blockhash mismatch"),
        Some(Flaw::EmptyTransaction) => return refused("empty transaction"),
        None => {}
    }
    if blob_hashes_of(&payload.body).is_some_and(|hashes| hashes != payload.versioned_hashes) {
        return refused("versioned hashes mismatch");
    }
    let hash = payload.claimed;
    let (arrived, known) = (now_ns(), chain.holds(&hash));
    let verdict = chain.take(Payload { number: payload.number, hash, parent: payload.parent_hash, header: payload.header, body: payload.body, list: payload.access_list })?;
    committed(arrived, known, &verdict);
    Ok(Answer::Payload(standing(verdict, hash)))
}

fn committed(arrived: u64, known: bool, verdict: &Verdict) {
    if !known && *verdict == Verdict::Valid {
        metrics::RECEIVE_TO_COMMIT.observe(now_ns() - arrived);
    }
}

pub fn forkchoice(chain: &mut Chain, wish: EthereumForkchoice, pool: Option<&PoolSide>) -> Result<Answer, String> {
    let state = &wish.state;
    let verdict = match chain.choose(&state.head_block_hash, &state.safe_block_hash, &state.finalized_block_hash)? {
        Choice::Valid => Verdict::Valid,
        Choice::Syncing => Verdict::Syncing,
        Choice::Invalid(blame) => Verdict::Invalid(blame),
        Choice::Apart => return Ok(Answer::Refused(Refusal::of(rpc::INVALID_FORKCHOICE_STATE))),
        Choice::TooDeep => return Ok(Answer::Refused(Refusal::of(rpc::TOO_DEEP_REORG))),
    };
    if let Some(pool) = pool {
        pool.follows(verdict == Verdict::Valid);
    }
    if wish.wants_payload && verdict == Verdict::Valid {
        return Ok(Answer::Refused(Refusal::new(rpc::INVALID_PAYLOAD_ATTRIBUTES, "this node does not build Ethereum blocks")));
    }
    Ok(Answer::Forkchoice(standing(verdict, state.head_block_hash), None))
}

fn tops(options: &Options, state_pages: u64) -> u64 {
    let home = &options.shared.home;
    if must_sync(options) {
        return options.network.tops_after_the_first_sync();
    }
    memory::tops(&persist_of(home), &format!("{}/roots", home), state_pages)
}

fn state_pages(options: &Options) -> u64 {
    if must_sync(options) {
        return options.network.pages_after_the_first_sync();
    }
    memory::pages_on_disk(["base", "live"].map(|name| beside(&options.shared.home, name)))
}

pub fn fit(options: &mut Options) -> Result<memory::Plan, String> {
    let state_pages = state_pages(options);
    let tops = tops(options, state_pages);
    let (sizes, plan) = options.shared.asked.fit(Kind::Ethereum, |sizes| memory::Wants {
        tops,
        state_pages,
        rpc: rpc_service::most_memory(&rpc_config(&options.shared, sizes)).saturating_add(follow::MOST_WINDOW_BYTES as u64),
        peers: elnet::serve::MOST_MEMORY as u64,
        blocks_kept: crate::chain::MOST_BYTES_KEPT as u64,
        ..memory::Wants::of(sizes, 0)
    })?;
    options.shared.sizes = sizes;
    Ok(plan)
}

fn must_sync(options: &Options) -> bool {
    options.shared.genesis.is_none() && snap_sync::is_needed(&options.shared.home)
}

pub fn first_needs(options: &Options) -> Option<u64> {
    must_sync(options).then(|| options.network.first_sync_gb())
}

fn next_event(inbox: &Receiver<Event>, patience: Duration) -> Option<Event> {
    if patience.is_zero() {
        return match inbox.try_recv() {
            Ok(event) => Some(event),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => None,
        };
    }
    match inbox.recv_timeout(patience) {
        Ok(event) => Some(event),
        Err(RecvTimeoutError::Timeout) => None,
        Err(RecvTimeoutError::Disconnected) => {
            std::thread::sleep(patience);
            None
        }
    }
}

fn consensus_of(options: &Options) -> Option<Ready> {
    let shared = &options.shared;
    if shared.genesis.is_some() || (shared.checkpoints.is_empty() && shared.engine.is_some()) {
        return None;
    }
    let (port, chain_port) = (options.beacon_port, options.beacon_port.saturating_add(CHAIN_PORT_AFTER));
    let ready = Asked { network: options.network, home: shared.home.clone(), folder: beside(&shared.home, "beacon"), checkpoints: shared.checkpoints.clone(), state: options.checkpoint_state.clone(), port, peers: BEACON_PEERS, chain_port, chain_peers: options.chain_peers }.ready();
    if !ready.knows_a_root() {
        halt::stop("--checkpoint is needed: the root of a finalized beacon block that you trust, at most four days old. Or give the node a consensus client with --engine-listen");
    }
    Some(ready)
}

fn sights(events: &Sender<Event>) -> Tell {
    let events = events.clone();
    Arc::new(move |sight| drop(events.send(Event::Sight(sight))))
}

fn peer_settings(options: &Options, config: &EthereumConfig) -> peers::Settings {
    peers::Settings { serve_mbit: options.serve_mbit, serve_threads: options.serve_threads, ..peers::Settings::of(config, &options.shared.home, options.p2p_port, options.peers) }
}

fn start_peers(options: &Options, config: &EthereumConfig, events: Sender<Event>, serving: Arc<rpc_service::Shared>, pool: &PoolSide) -> Peers {
    let mut settings = peer_settings(options, config);
    settings.serving = Some(serving);
    settings.pool = Some(Arc::new(pool.door.clone()) as Arc<dyn tx_gossip::Pool>);
    Peers::start(settings, Box::new(move |found| drop(events.send(Event::Found(found))))).unwrap_or_else(|reason| halt::stop(&reason))
}

fn snap_sync_first(options: &Options, inbox: &Receiver<Event>) {
    let config: &'static EthereumConfig = Box::leak(Box::new(options.network.config()));
    let now = unix_seconds();
    if let Some(fork) = config.amsterdam.filter(|fork| now < *fork) {
        halt::stop(&format!("the first sync needs the access lists that blocks of {} have from the Amsterdam fork on, in {} hours", options.network.name(), (fork - now).div_ceil(3600)));
    }
    let sizes = &options.shared.sizes;
    let settings = snap_sync::Settings {
        datadir: options.shared.home.clone(),
        config,
        workers: sizes.jobs,
        pool_mb: sizes.filters_mb + sizes.pool_mb,
        arena_mb: sizes.arena_mb,
        blocks: SNAP_BLOCKS,
        history_gb: sizes.rpc_history_gb,
    };
    snap_sync::run(settings, peer_settings(options, config), inbox);
}

#[derive(Default)]
struct Aim {
    head: Option<B256>,
    safe: Option<B256>,
    finalized: Option<B256>,
    quest: Option<B256>,
    quest_ended: u64,
    refused: Option<B256>,
}

struct Runner {
    chain: Chain,
    pool: Arc<PoolSide>,
    peers: Option<Peers>,
    aim: Aim,
    counts: (usize, usize),
    heard: (u64, u64),
    full: Option<Sender<beacon_chain::Event>>,
    told_at: u64,
    told: String,
}

impl Runner {
    fn order(&self, order: peers::Order) {
        if let Some(peers) = &self.peers {
            peers.order(order);
        }
    }

    fn seek(&mut self, head: &B256) {
        let Some(peers) = &self.peers else { return };
        let target = self.chain.gap(head).map_or(*head, |mark| mark.hash);
        if self.aim.quest == Some(target) || now_ns() < self.aim.quest_ended {
            return;
        }
        self.aim.quest = Some(target);
        let (known, lowest) = self.chain.known();
        peers.order(peers::Order::Fetch { target, known, lowest });
    }

    fn pursue(&mut self) -> Result<(), String> {
        let Some(head) = self.aim.head else { return Ok(()) };
        let finalized = self.aim.finalized.filter(|hash| self.chain.holds(hash)).unwrap_or(ZERO);
        let safe = self.aim.safe.filter(|hash| self.chain.holds(hash)).unwrap_or(finalized);
        let choice = self.chain.choose(&head, &safe, &finalized)?;
        if let Choice::Valid | Choice::Syncing = &choice {
            self.pool.follows(choice == Choice::Valid);
        }
        match choice {
            Choice::Valid => {
                self.judge(head, forkchoice::Verdict::Valid);
                self.moved();
            }
            Choice::Syncing => self.seek(&head),
            Choice::Apart => {
                let _ = self.chain.choose(&head, &ZERO, &ZERO)?;
                self.moved();
            }
            Choice::Invalid(blame) => {
                self.judge(head, forkchoice::Verdict::Invalid(blame.latest));
                if self.aim.refused.replace(head) != Some(head) {
                    crate::say::alarm(&format!("E\tconfirmed_block_refused\t0x{}\t{}\tthe validators follow a block that this node finds wrong", hex(&head), blame.reason));
                }
            }
            Choice::TooDeep => {
                if self.aim.refused.replace(head) != Some(head) {
                    crate::say::alarm(&format!("E\treorg_too_deep\t0x{}\tthe chain has turned below the blocks that can be undone", hex(&head)));
                }
            }
        }
        Ok(())
    }

    fn judge(&self, hash: B256, verdict: forkchoice::Verdict) {
        if let Some(full) = &self.full {
            let _ = full.send(beacon_chain::Event::Judged(hash, verdict));
        }
    }

    fn moved(&mut self) {
        let head = self.chain.head();
        let time = self.chain.time_of(&head.hash).unwrap_or(0);
        self.order(peers::Order::Head { number: head.number, hash: head.hash, time });
    }

    fn take(&mut self, payload: Payload) -> Result<Verdict, String> {
        let (number, hash) = (payload.number, payload.hash);
        let known = self.chain.holds(&hash);
        let verdict = self.chain.take(payload)?;
        match &verdict {
            Verdict::Valid if !known => {
                let split = self.chain.run.phase;
                println!(
                    "B\t{}\t0x{}\tdecode_us={}\texecute_us={}\troot_us={}\treads_us={}\tcommit_us={}",
                    number,
                    hex(&hash),
                    split.decode / 1000,
                    split.execute / 1000,
                    split.root / 1000,
                    split.reads / 1000,
                    split.commit / 1000
                );
            }
            Verdict::Invalid(blame) => crate::say::alarm(&format!("E\tinvalid_block\t{}\t0x{}\t{}", number, hex(&hash), blame.reason)),
            _ => {}
        }
        match &verdict {
            Verdict::Valid => self.judge(hash, forkchoice::Verdict::Valid),
            Verdict::Invalid(blame) => self.judge(hash, forkchoice::Verdict::Invalid(blame.latest)),
            Verdict::Syncing => {}
        }
        Ok(verdict)
    }

    fn see(&mut self, sight: Sight) -> Result<(), String> {
        match sight {
            Sight::Payload { hash, header, body, list } => {
                let Ok(fields) = types::decode_header(&header).map(|header| (header.number, header.parent_hash)) else { return Ok(()) };
                let list = if list.is_empty() { None } else { Some(list) };
                self.heard.1 += 1;
                let (arrived, known) = (now_ns(), self.chain.holds(&hash));
                let verdict = self.take(Payload { number: fields.0, hash, parent: fields.1, header, body, list })?;
                committed(arrived, known, &verdict);
                if self.aim.head == Some(hash) {
                    self.pursue()?;
                }
            }
            Sight::Chosen { head, safe, finalized } => {
                let known = |hash: B256| Some(hash).filter(|hash| *hash != ZERO);
                (self.aim.head, self.aim.safe, self.aim.finalized) = (known(head), known(safe), known(finalized));
                self.pursue()?;
            }
            Sight::Head(_) | Sight::Contradiction => {}
            Sight::Peers(count) => self.counts.1 = count,
        }
        Ok(())
    }

    fn find(&mut self, found: Found) -> Result<(), String> {
        match found {
            Found::Blocks(blocks) => {
                let count = blocks.len();
                self.heard.0 += count as u64;
                let mut last = None;
                for block in blocks {
                    let hash = block.hash;
                    if self.take(block)? != Verdict::Valid {
                        self.order(peers::Order::Forget);
                        self.end_quest(TRY_AGAIN_NS);
                        break;
                    }
                    last = Some(hash);
                }
                if let Some(peers) = &self.peers {
                    peers.taken(count);
                }
                if let Some(last) = last.filter(|_| self.aim.quest.is_some()) {
                    let (safe, finalized) = self.chain.proven();
                    let hash_of = |mark: Option<crate::chain::Mark>| mark.map_or(ZERO, |mark| mark.hash);
                    if self.chain.choose(&last, &hash_of(safe), &hash_of(finalized))? == Choice::Valid {
                        self.moved();
                    }
                }
            }
            Found::End(target, fate) if self.aim.quest == Some(target) => {
                self.end_quest(if fate == Fate::Done { 0 } else { TRY_AGAIN_NS });
                match fate {
                    Fate::TooFar => crate::say::alarm("E\ttoo_far_behind\tthe confirmed head is too many blocks away: remove the data directory and sync again"),
                    Fate::Apart(_) => crate::say::alarm(&format!("E\tapart\t0x{}\tthe confirmed head does not descend from a block that this node still has", hex(&target))),
                    _ => self.pursue()?,
                }
            }
            Found::End(..) => {}
            Found::Peers(count) => self.counts.0 = count,
        }
        Ok(())
    }

    fn end_quest(&mut self, rest: u64) {
        self.aim.quest = None;
        self.aim.quest_ended = if rest == 0 { 0 } else { now_ns() + rest };
    }

    fn answer(&mut self, calls: EngineCalls) -> Result<(), String> {
        let before = self.chain.head();
        let mut unknown = None;
        let mut failed = None;
        let chain = &mut self.chain;
        let pool = &self.pool;
        let answer = calls.answer(|request| {
            let told = match request {
                Request::NewEthereumPayload(payload) => new_payload(chain, payload),
                Request::EthereumForkchoice(wish) => {
                    let head = wish.state.head_block_hash;
                    let told = forkchoice(chain, wish, Some(pool));
                    if matches!(&told, Ok(Answer::Forkchoice(standing, _)) if standing.status == Status::Syncing) {
                        unknown = Some(head);
                    }
                    told
                }
                _ => Ok(Answer::Refused(Refusal::new(rpc::LIMIT_EXCEEDED, "ask for this in a call of its own"))),
            };
            told.unwrap_or_else(|reason| {
                failed = Some(reason);
                Answer::Refused(Refusal::of(rpc::INTERNAL_ERROR))
            })
        });
        self.chain.answer(answer);
        if let Some(reason) = failed {
            return Err(reason);
        }
        if let Some(head) = unknown {
            self.aim.head = Some(head);
            self.seek(&head);
        }
        if self.chain.head() != before {
            self.aim.head = None;
            self.moved();
        }
        Ok(())
    }

    fn turn(&mut self, inbox: &Receiver<Event>, busy: bool) -> Result<bool, String> {
        let patience = if busy || self.chain.has_work() { Duration::ZERO } else { Duration::from_millis(IDLE_MS) };
        match next_event(inbox, patience) {
            Some(Event::Engine(calls)) => self.answer(calls)?,
            Some(Event::Sight(sight)) => self.see(sight)?,
            Some(Event::Found(found)) => self.find(found)?,
            None if self.chain.has_work() => {
                let _ = self.chain.work()?;
                if !self.chain.has_work() {
                    self.pursue()?;
                }
            }
            None => {
                self.tell();
                return Ok(self.chain.run.idle());
            }
        }
        self.tell();
        Ok(true)
    }

    fn tell(&mut self) {
        let now = now_ns();
        if now < self.told_at + TELL_EVERY_NS {
            return;
        }
        self.told_at = now;
        metrics::pool(&self.pool.door.status());
        metrics::compiled();
        metrics::fetched(self.heard.0);
        if self.aim.head.is_some() || self.counts.1 > 0 {
            metrics::gossip(self.counts.1, self.heard.1);
        }
        let (head, (safe, finalized)) = (self.chain.head(), self.chain.proven());
        let number = |mark: Option<crate::chain::Mark>| mark.map_or(String::from("-"), |mark| mark.number.to_string());
        let line = format!(
            "T\thead={}\ttime={}\tsafe={}\tfinalized={}\tpeers={}\tbeacon_peers={}\twaiting={}\tsyncing={}",
            head.number,
            self.chain.time_of(&head.hash).unwrap_or(0),
            number(safe),
            number(finalized),
            self.counts.0,
            if self.full.is_some() { crate::beacon_metrics::peers() } else { self.counts.1 as u64 },
            self.chain.waits(),
            u8::from(self.aim.quest.is_some())
        );
        say::status(|| {
            let (time, waits) = (self.chain.time_of(&head.hash).unwrap_or(0), if self.aim.quest.is_some() { ", catching up" } else { "" });
            format!("block {}, {} s old, final {}, {} peers{}, {} MB", say::grouped(head.number), unix_seconds().saturating_sub(time), number(finalized), self.counts.0, waits, metrics::resident_bytes().unwrap_or(0) >> 20)
        });
        if line != self.told {
            println!("{}", line);
            self.told = line;
        }
    }
}

pub fn main(mut options: Options) {
    let home = options.shared.home.clone();
    let must_sync = must_sync(&options);
    machine::prepare(&[&home], first_needs(&options));
    if must_sync {
        claim_chain(&home, options.network.config().chain_id);
    }
    let mut plan = fit(&mut options).unwrap_or_else(|reason| halt::stop(&reason));
    start_process(&options.shared);
    let (events, inbox): (Sender<Event>, Receiver<Event>) = channel();
    let mut ready = consensus_of(&options);
    let mut beacon = None;
    if must_sync {
        let Some(ready) = ready.take() else { halt::stop("--checkpoint is needed for the first sync: a consensus client can take over after it") };
        beacon = Some(ready.start(Some(sights(&events))));
        snap_sync_first(&options, &inbox);
        plan = fit(&mut options).unwrap_or_else(|reason| halt::stop(&reason));
    }
    memory::settle(&plan);
    let mut start = start_of(&options);
    let mut run = open(&options, &start);
    let mut rpc = serve(&mut run, &mut start, rpc_config(&options.shared, &options.shared.sizes));
    if rpc.keeps_state() {
        run.roots.keep_olds();
    }
    let pool = rpc.open_pool(start.config, options.pool(), start.header.clone()).unwrap_or_else(|reason| halt::stop(&reason));
    if let Some((ip, port)) = options.shared.engine {
        let events = events.clone();
        let port = rpc.open_engine(ip, port, engine_secret(&options.shared), Box::new(move |calls| drop(events.send(Event::Engine(calls))))).unwrap_or_else(|reason| halt::stop(&reason));
        news!("I\tengine\tlistening\t{}", place(ip, port));
    }
    if let Some(ready) = ready {
        beacon = Some(ready.start(Some(sights(&events))));
    }
    let peers = if options.peers == 0 { None } else { Some(start_peers(&options, start.config, events.clone(), rpc.serving(), &pool)) };
    let mut chain = Chain::new(run, start.config, start.header.clone(), options.shared.sizes.jobs);
    chain.serve(rpc);
    news!("I\tready\t{}\t0x{}", start.anchor.number, hex(&start.anchor.hash));
    let mut runner = Runner { chain, pool, peers, aim: Aim::default(), counts: (0, 0), heard: (0, 0), full: beacon.as_ref().map(|beacon| beacon.full.ear.events.clone()), told_at: 0, told: String::new() };
    let mut busy = true;
    loop {
        if stop_asked() {
            break;
        }
        busy = runner.turn(&inbox, busy).unwrap_or_else(|reason| halt::stop(&reason));
    }
    if let Some(beacon) = beacon {
        beacon.stop();
    }
    if let Some(peers) = runner.peers.as_mut() {
        peers.stop();
    }
    let (counts, head) = (runner.chain.counts, runner.chain.head());
    runner.chain.close().unwrap_or_else(|reason| halt::stop(&reason));
    report_engine();
    news!("F\tethereum\thead={}\texecuted={}\trefused={}\tundone={}\tredone={}", head.number, counts.executed, counts.refused, counts.undone, counts.redone);
}
