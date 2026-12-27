use std::collections::VecDeque;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};

use chainspec::EthereumConfig;
use lightclient::HeadEvent;
use elnet::node::FIRST_RELAYED_ID;
use elnet::tail::Tail;
use elnet::Node;
use evm::B256;
use import::{Hand, Shared};
use keyed::HashMap;
use rootd::RootState;
use snap::sync::{Engine, Fault, Pivot, Ticket, LANE_MAIN};
use snap::work::{Done, Job, Worker};

use crate::archive;
use crate::consensus::Sight;
use crate::ethereum::Event;
use crate::halt;
use crate::peers::Known;
use crate::run::*;

const BEHIND_THE_HEAD: u64 = 2;
const HEADS_KEPT: usize = 64;
const PIVOT_EVERY_MS: u64 = 2_000;
const TELL_EVERY_MS: u64 = 5_000;
const TIMEOUT_MS: u64 = 20_000;
const STORE_THREADS: usize = 4;
const HASHES_NEEDED: u64 = 256;
const WINDOW_PAGES: usize = 64;
const CHUNK_PAGES: u64 = 256;

pub struct Settings {
    pub datadir: String,
    pub config: &'static EthereumConfig,
    pub workers: usize,
    pub pool_mb: usize,
    pub arena_mb: usize,
    pub blocks: u64,
    pub history_gb: u64,
}

fn now_ms() -> u64 {
    now_ns() / 1_000_000
}

fn stop_if_asked() {
    if let Some(signal) = crate::ethereum::asked_to_stop() {
        println!("I\tstopping\tsignal={}", signal);
        println!("I\tsnap_sync\tstopped, the next start goes on from what is on the disk");
        let _ = std::io::stdout().flush();
        std::process::exit(0);
    }
}

#[derive(Default)]
struct Heads {
    numbers: HashMap<B256, u64>,
    confirmed: VecDeque<Pivot>,
}

impl Heads {
    fn see(&mut self, event: Event) {
        match event {
            Event::Sight(Sight::Head(HeadEvent::Payload { hash, header, .. })) => {
                if let Ok(fields) = types::decode_header(&header) {
                    if self.numbers.len() >= 4 * HEADS_KEPT {
                        self.numbers.clear();
                    }
                    let _ = self.numbers.insert(hash, fields.number);
                }
            }
            Event::Sight(Sight::Head(HeadEvent::Confirmed(head) | HeadEvent::Revealed(head))) => {
                let Some(number) = self.numbers.get(&head.hash).copied() else { return };
                self.confirmed.retain(|known| known.number < number);
                self.confirmed.push_back(Pivot { number, hash: head.hash });
                if self.confirmed.len() > HEADS_KEPT {
                    let _ = self.confirmed.pop_front();
                }
            }
            Event::Sight(Sight::Contradiction) => halt::stop("the light client's sources contradict each other: start again with a checkpoint that you trust"),
            _ => {}
        }
    }

    fn hear(&mut self, inbox: &Receiver<Event>) {
        while let Ok(event) = inbox.try_recv() {
            self.see(event);
        }
    }

    fn pivot(&self) -> Option<Pivot> {
        let newest = self.confirmed.back()?.number;
        self.confirmed.iter().rev().find(|head| head.number + BEHIND_THE_HEAD <= newest).copied()
    }
}

struct Row {
    number: u64,
    hash: B256,
    time: u64,
    at: u64,
    header: usize,
    body: usize,
    receipts: usize,
}

struct Recent {
    path: String,
    file: BufWriter<std::fs::File>,
    len: u64,
    rows: Vec<Row>,
}

impl Recent {
    fn create(path: String) -> Recent {
        let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path).unwrap_or_else(|error| halt::stop(&format!("{}: {}", path, error)));
        Recent { path, file: BufWriter::with_capacity(1 << 20, file), len: 0, rows: Vec::new() }
    }

    fn keep(&mut self, block: elnet::tail::Block) {
        let Ok(time) = types::decode_header(&block.header).map(|header| header.timestamp) else { return };
        for part in [&block.header, &block.body, &block.receipts] {
            self.file.write_all(part).unwrap_or_else(|error| halt::stop(&format!("{}: {}", self.path, error)));
        }
        self.rows.push(Row { number: block.number, hash: block.hash, time, at: self.len, header: block.header.len(), body: block.body.len(), receipts: block.receipts.len() });
        self.len += (block.header.len() + block.body.len() + block.receipts.len()) as u64;
    }

    fn sorted(&mut self) {
        self.rows.sort_unstable_by_key(|row| row.number);
        self.file.flush().unwrap_or_else(|error| halt::stop(&format!("{}: {}", self.path, error)));
    }

    fn read(&mut self, at: usize) -> std::io::Result<[Vec<u8>; 3]> {
        let row = self.rows.get(at).ok_or(std::io::ErrorKind::NotFound)?;
        let file = self.file.get_mut();
        let _ = file.seek(SeekFrom::Start(row.at))?;
        let mut parts = [vec![0; row.header], vec![0; row.body], vec![0; row.receipts]];
        for part in parts.iter_mut() {
            file.read_exact(part)?;
        }
        Ok(parts)
    }
}

struct Session<'s> {
    settings: &'s Settings,
    node: Node,
    known: Known,
    heads: Heads,
    inbox: &'s Receiver<Event>,
    tail: Tail,
    recent: Recent,
    told_at: u64,
}

impl Session<'_> {
    fn poll(&mut self, patience: i32) -> Vec<elnet::Event> {
        stop_if_asked();
        self.heads.hear(self.inbox);
        if self.node.poll(patience).is_err() {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        self.known.see(&self.node, now_ns() / 1_000_000);
        let events = self.node.take_events();
        for event in events.iter() {
            match event {
                elnet::Event::Ready { peer } => {
                    if let Some(info) = self.node.peers().iter().find(|info| info.id == *peer) {
                        self.tail.peer_ready(*peer, info.version);
                    }
                }
                elnet::Event::Dropped { peer, .. } => self.tail.peer_gone(*peer),
                _ => {}
            }
        }
        events
    }

    fn is_for_the_tail(&mut self, reply: &elnet::Reply) -> bool {
        let owned = !reply.snap && snap::message::request_id_of(&reply.data).is_ok_and(|id| self.tail.owns(id));
        if owned {
            self.tail.reply(reply.peer, reply.code, &reply.data);
        }
        owned
    }

    fn step_tail(&mut self, now: u64) {
        self.tail.poll(now);
        for ask in self.tail.take_asks() {
            if !self.node.request(ask.peer, false, ask.code, &ask.payload) {
                self.tail.peer_gone(ask.peer);
            }
        }
        for dropped in self.tail.take_drops() {
            if dropped.lied {
                println!("I\tsnap_sync\tpeer {} banned\t{:?}", dropped.peer, dropped.fault);
            }
            self.node.drop_peer(dropped.peer, dropped.lied);
        }
        for block in self.tail.take_blocks() {
            self.recent.keep(block);
        }
    }

    fn is_time_to_tell(&mut self, now: u64) -> bool {
        let due = now >= self.told_at + TELL_EVERY_MS;
        if due {
            self.told_at = now;
        }
        due
    }

    fn first(&mut self) -> Pivot {
        loop {
            let _ = self.poll(20);
            let _ = self.node.take_replies();
            let ready = self.node.peers().iter().filter(|peer| peer.ready && peer.snap != 0).count();
            if let Some(pivot) = self.heads.pivot().filter(|_| ready > 0) {
                return pivot;
            }
            if self.is_time_to_tell(now_ms()) {
                println!("Y\tlooking for peers and a confirmed head\tpeers={}\tconfirmed={}", ready, self.heads.confirmed.back().map_or(0, |head| head.number));
            }
        }
    }

    fn ranges(&mut self, shared: &Shared, mut engine: Engine) -> Pivot {
        let rules = engine.rules();
        let (jobs, taken) = channel::<Job>();
        let taken = Arc::new(Mutex::new(taken));
        let (finished, dones) = channel::<Done>();
        let (stored, acks) = channel::<Result<u64, import::Error>>();
        for peer in self.node.peers().iter().filter(|peer| peer.ready && peer.snap != 0) {
            engine.peer_ready(peer.id, peer.snap, peer.version);
        }
        std::thread::scope(|scope| {
            for _ in 0..self.settings.workers.max(1) {
                let (taken, finished) = (Arc::clone(&taken), finished.clone());
                let _ = scope.spawn(move || {
                    let mut worker = Worker::new(rules);
                    loop {
                        let job = taken.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).recv();
                        let Ok(job) = job else { return };
                        if finished.send(job.run(&mut worker)).is_err() {
                            return;
                        }
                    }
                });
            }
            let mut lanes: Vec<Sender<Ticket>> = Vec::new();
            for _ in 0..STORE_THREADS {
                let (lane, tickets) = channel::<Ticket>();
                lanes.push(lane);
                let stored = stored.clone();
                let _ = scope.spawn(move || {
                    let mut hand = Hand::new(shared, WINDOW_PAGES, CHUNK_PAGES);
                    while let Ok(ticket) = tickets.recv() {
                        let told = hand.apply(ticket.lane, ticket.order).map(|_| ticket.id);
                        let failed = told.is_err();
                        if stored.send(told).is_err() || failed {
                            return;
                        }
                    }
                    if let Err(error) = hand.close() {
                        let _ = stored.send(Err(error));
                    }
                });
            }
            self.fetch(shared, &mut engine, &jobs, &dones, &lanes, &acks);
            drop((jobs, lanes));
        });
        if let Some(error) = acks.try_iter().find_map(Result::err) {
            halt::stop(&format!("snap sync: the store {:?}", error));
        }
        let Some((last, _)) = engine.head() else { halt::stop("snap sync ended without a head") };
        last
    }

    fn fetch(&mut self, shared: &Shared, engine: &mut Engine, jobs: &Sender<Job>, dones: &Receiver<Done>, lanes: &[Sender<Ticket>], acks: &Receiver<Result<u64, import::Error>>) {
        let (mut waiting, mut stored, mut proving): (VecDeque<Ticket>, usize, usize) = (VecDeque::new(), 0, 0);
        let mut turned_at = now_ms();
        loop {
            for event in self.poll(if stored + proving > 0 { 1 } else { 10 }) {
                match event {
                    elnet::Event::Ready { peer } => {
                        if let Some(info) = self.node.peers().iter().find(|info| info.id == peer && info.snap != 0) {
                            engine.peer_ready(peer, info.snap, info.version);
                        }
                    }
                    elnet::Event::Dropped { peer, .. } => engine.peer_gone(peer),
                    _ => {}
                }
            }
            let now = now_ms();
            for reply in self.node.take_replies() {
                if self.is_for_the_tail(&reply) {
                    continue;
                }
                if let Some(job) = engine.reply(reply.peer, reply.snap, reply.code, reply.data, now) {
                    proving += 1;
                    jobs.send(job).unwrap_or_else(|_| halt::stop("snap sync: the workers are gone"));
                }
            }
            for done in dones.try_iter() {
                proving -= 1;
                engine.done(done, now);
            }
            for ack in acks.try_iter() {
                stored -= 1;
                engine.stored(ack.unwrap_or_else(|error| halt::stop(&format!("snap sync: the store {:?}", error))));
            }
            if now >= turned_at + PIVOT_EVERY_MS {
                turned_at = now;
                if let Some(plan) = engine.plan() {
                    self.tail.anchor(plan.first.number, plan.first.hash);
                    if let Some(pivot) = self.heads.pivot() {
                        engine.pivot(pivot);
                    }
                }
            }
            self.step_tail(now);
            engine.poll(now);
            for send in engine.take_sends() {
                if !self.node.request(send.peer, send.snap, send.code, &send.payload) {
                    engine.peer_gone(send.peer);
                }
            }
            for dropped in engine.take_drops() {
                if dropped.lied {
                    println!("I\tsnap_sync\tpeer {} banned\t{:?}", dropped.peer, dropped.why);
                }
                self.node.drop_peer(dropped.peer, dropped.lied);
            }
            waiting.extend(engine.take_orders());
            while let Some(ticket) = waiting.pop_front() {
                if ticket.lane != LANE_MAIN {
                    stored += 1;
                    let lane = (ticket.lane % lanes.len() as u64) as usize;
                    if !lanes.get(lane).is_some_and(|lane| lane.send(ticket).is_ok()) {
                        halt::stop("snap sync: a store thread is gone");
                    }
                    continue;
                }
                if stored > 0 {
                    waiting.push_front(ticket);
                    break;
                }
                let id = ticket.id;
                shared.main(ticket.order).unwrap_or_else(|error| halt::stop(&format!("snap sync: the store {:?}", error)));
                engine.stored(id);
            }
            if let Some(fault) = engine.fault() {
                self.give_up(shared, fault);
            }
            if engine.finished() && waiting.is_empty() && stored == 0 {
                return;
            }
            if self.is_time_to_tell(now) {
                let stats = engine.stats;
                let accounts = engine.plan().map_or(0, |plan| plan.accounts).max(1);
                println!(
                    "Y\tstate={}%\taccounts={}\tslots={}\tcodes={}\tblocks={}\tup_to={}\tpeers={}",
                    (stats.accounts * 100 / accounts).min(100),
                    stats.accounts,
                    stats.slots,
                    stats.codes,
                    self.recent.rows.len(),
                    engine.head().map_or(0, |head| head.0.number),
                    engine.peers()
                );
            }
        }
    }

    fn give_up(&self, shared: &Shared, fault: Fault) -> ! {
        let reason = match fault {
            Fault::Fork { number } => format!("block {} left the chain after its state was used", number),
            Fault::NoList { number } => format!("block {} has no access list: snap sync works from Amsterdam on", number),
            other => format!("{:?}", other),
        };
        shared.remove_working_files();
        halt::stop(&format!("snap sync cannot go on: {}. The next start begins again", reason))
    }

    fn last_blocks(&mut self, last: &Pivot) {
        self.tail.anchor(last.number, last.hash);
        while !self.tail.done() {
            let _ = self.poll(5);
            for reply in self.node.take_replies() {
                let _ = self.is_for_the_tail(&reply);
            }
            let now = now_ms();
            self.step_tail(now);
            if let Some(fault) = self.tail.fault() {
                halt::stop(&format!("the last blocks before {}: {:?}", last.number, fault));
            }
            if self.is_time_to_tell(now) {
                println!("Y\tblocks={}\tof={}\tup_to={}\tpeers={}", self.recent.rows.len(), self.settings.blocks, last.number, self.node.peers().iter().filter(|peer| peer.ready).count());
            }
        }
        self.recent.sorted();
    }
}

fn receipts_of(raw: &[u8]) -> Option<Vec<ledger::Receipt>> {
    let list = rlp::decode_exact(raw).ok()?;
    let mut cursor = ethwire::message::ReceiptCursor::over(&list, 69).ok()?;
    let (mut out, mut before) = (Vec::new(), 0);
    while let Some(receipt) = cursor.next() {
        let receipt = receipt.ok()?;
        let mut logs = Vec::new();
        let mut items = receipt.logs.items().ok()?;
        while let Some(log) = items.next() {
            let mut parts = log.ok()?.items().ok()?;
            let address = parts.next()?.ok()?.as_bytes().ok()?.try_into().ok()?;
            let (mut topics, mut topic_count) = ([[0u8; 32]; 4], 0);
            let mut named = parts.next()?.ok()?.items().ok()?;
            while let Some(topic) = named.next() {
                *topics.get_mut(topic_count)? = topic.ok()?.as_hash().ok()?;
                topic_count += 1;
            }
            logs.push(evm::Log { address, topics, topic_count, data: parts.next()?.ok()?.as_bytes().ok()?.to_vec() });
        }
        out.push(ledger::Receipt {
            type_byte: receipt.tx_type,
            success: receipt.succeeded(),
            gas_used: receipt.cumulative_gas_used.checked_sub(before)?,
            cumulative_gas_used: receipt.cumulative_gas_used,
            logs,
            deposit_nonce: None,
            deposit_receipt_version: None,
        });
        before = receipt.cumulative_gas_used;
    }
    Some(out)
}

fn keep_history(settings: &Settings, recent: &mut Recent) {
    let count = recent.rows.len();
    let blocks = (0..count).map(|at| {
        let [header, body, receipts] = recent.read(at).ok()?;
        let receipts = receipts_of(&receipts)?;
        recent.rows.get(at).map(|row| archive::Past { number: row.number, hash: row.hash, header, body, receipts })
    });
    match archive::fill(&format!("{}/rpc-history", settings.datadir), settings.config.chain_id, settings.history_gb << 30, blocks) {
        Ok(kept) => println!("I\tsnap_sync\tkept\tblocks={}", kept),
        Err(reason) => halt::say(&format!("E\trpc_history\tthe blocks before the first one are missing: {}", reason)),
    }
}

fn prove(settings: &Settings, shared: &Shared, last: &Pivot) {
    let base = format!("{}/base", settings.datadir);
    let fault = |what: &str, error: String| -> ! { halt::stop(&format!("snap sync: {}: {}", what, error)) };
    let mut config = coil::Config::new();
    config.pool_pages = settings.pool_mb << 8;
    config.backing = sysraw::PageBacking::Transparent;
    let mut store = coil::Store::open(base.as_bytes(), config).unwrap_or_else(|error| fault("the store cannot be opened", format!("{:?}", error)));
    let mut config = rootd::Config::new();
    config.arena_bytes = settings.arena_mb << 20;
    config.backing = sysraw::PageBacking::Transparent;
    let first = shared.first().unwrap_or_else(|error| fault("the plan", format!("{:?}", error)));
    println!("Y\tproving the state\tfrom={}\tup_to={}", store.head().number, last.number);
    let mut roots = if store.head().number == first.number {
        let mut roots = RootState::empty(config).unwrap_or_else(|error| fault("the state trie", format!("{:?}", error)));
        let _ = shared.plant(&mut store, &mut roots).unwrap_or_else(|error| fault("the state trie", format!("{:?}", error)));
        roots
    } else {
        config.eager_storage = false;
        let number = store.head().number;
        RootState::build(&mut store, config, number).unwrap_or_else(|error| fault("the state trie", format!("{:?}", error)))
    };
    let root = shared.replay(&mut store, &mut roots, last).unwrap_or_else(|error| match error {
        import::Error::Root(found) => fault("the state is not the one of the header", format!("root 0x{}", hex(&found))),
        other => fault("the access lists", format!("{:?}", other)),
    });
    store.checkpoint().unwrap_or_else(|error| fault("the store cannot be saved", format!("{:?}", error)));
    roots.save(format!("{}/roots", settings.datadir).as_bytes()).unwrap_or_else(|error| fault("the state trie cannot be saved", format!("{:?}", error)));
    println!("I\tsnap_sync\tproved\t{}\t0x{}\troot=0x{}", last.number, hex(&last.hash), hex(&root));
}

fn settle(settings: &Settings, recent: &mut Recent, last: &Pivot) {
    let name = |part: &str| format!("{}/{}", settings.datadir, part);
    let write = |path: String, bytes: &[u8]| write_atomic(&path, bytes).unwrap_or_else(|error| halt::stop(&format!("{}: {}", path, error)));
    let lowest = (last.number + 1).saturating_sub(HASHES_NEEDED);
    let lines: String = recent.rows.iter().filter(|row| row.number >= lowest).map(|row| format!("{} {} {}\n", row.number, hex(&row.hash), row.time)).collect();
    let at = recent.rows.iter().position(|row| row.hash == last.hash).unwrap_or_else(|| halt::stop("the header of the last block is missing"));
    let [header, ..] = recent.read(at).unwrap_or_else(|error| halt::stop(&format!("{}: {}", recent.path, error)));
    write(name("chain_id"), format!("{}\n", settings.config.chain_id).as_bytes());
    write(name("hashes"), lines.as_bytes());
    write(name("anchor"), &header);
}

pub fn is_needed(datadir: &str) -> bool {
    !std::path::Path::new(&format!("{}/anchor", datadir)).exists()
}

pub fn run(settings: Settings, peers: crate::peers::Settings, inbox: &Receiver<Event>) {
    let base = format!("{}/base", settings.datadir);
    let mut peers = peers;
    peers.config.require_snap = true;
    let mut node = Node::new(peers.config).unwrap_or_else(|error| halt::stop(&format!("--p2p-port: {:?}", error)));
    let known = Known::offered(&peers.directory, &mut node);
    for contact in peers.bootnodes {
        node.add_bootnode(contact);
    }
    for (key, ip, port) in peers.known {
        let _ = node.add_peer(&key, ip, port);
    }
    let tail = Tail::new(settings.blocks.max(HASHES_NEEDED), FIRST_RELAYED_ID + (1 << 60), TIMEOUT_MS);
    let mut session = Session { settings: &settings, node, known, heads: Heads::default(), inbox, tail, recent: Recent::create(format!("{}.blocks", base)), told_at: 0 };
    let mut config = snap::sync::Config::new();
    config.first_id = FIRST_RELAYED_ID;
    config.timeout_ms = TIMEOUT_MS;
    let opened = Shared::open(base.as_bytes()).unwrap_or_else(|error| halt::stop(&format!("snap sync: {}.sync: {:?}", base, error)));
    let (shared, last) = match opened {
        Some((shared, _)) if shared.finished().is_ok_and(|finished| finished) => {
            let last = shared.newest_header().ok().flatten().unwrap_or_else(|| halt::stop("snap sync: the headers are missing"));
            (shared, last)
        }
        opened => {
            let (shared, engine) = match opened {
                Some((shared, resume)) => {
                    println!("I\tsnap_sync\tgoing_on\tfirst={}\tparts={}", resume.plan.first.number, resume.sealed.len());
                    (shared, Engine::resumed(config, resume))
                }
                None => {
                    let first = session.first();
                    println!("I\tsnap_sync\tfirst\t{}\t0x{}", first.number, hex(&first.hash));
                    let shared = Shared::create(base.as_bytes()).unwrap_or_else(|error| halt::stop(&format!("snap sync: {}: {:?}", base, error)));
                    (shared, Engine::new(config, first))
                }
            };
            let last = session.ranges(&shared, engine);
            let _ = shared.finish().unwrap_or_else(|error| halt::stop(&format!("snap sync: the store {:?}", error)));
            (shared, last)
        }
    };
    session.last_blocks(&last);
    session.node.shutdown();
    let mut recent = session.recent;
    prove(&settings, &shared, &last);
    if settings.history_gb > 0 {
        keep_history(&settings, &mut recent);
    }
    settle(&settings, &mut recent, &last);
    let _ = std::fs::remove_file(&recent.path);
    shared.remove_working_files();
    println!("I\tsnap_sync\tdone\t{}", last.number);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(number: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let whole = rlp::begin_list(&mut out);
        for part in [32usize, 32, 20, 32, 32, 32, 256] {
            rlp::encode_bytes(&mut out, &vec![0; part]);
        }
        for value in [0, number, 30_000_000, 42_000, 1_800_000_000 + 12 * number] {
            rlp::encode_u64(&mut out, value);
        }
        for part in [0usize, 32, 8] {
            rlp::encode_bytes(&mut out, &vec![0; part]);
        }
        rlp::encode_u64(&mut out, 7);
        rlp::end_list(&mut out, whole);
        out
    }

    fn receipts(cumulative: &[u64]) -> Vec<u8> {
        let mut out = Vec::new();
        let whole = rlp::begin_list(&mut out);
        for (at, gas) in cumulative.iter().enumerate() {
            let one = rlp::begin_list(&mut out);
            rlp::encode_u64(&mut out, 2);
            rlp::encode_u64(&mut out, at as u64 % 2);
            rlp::encode_u64(&mut out, *gas);
            let logs = rlp::begin_list(&mut out);
            let log = rlp::begin_list(&mut out);
            rlp::encode_bytes(&mut out, &[at as u8 + 1; 20]);
            let topics = rlp::begin_list(&mut out);
            for topic in 0..=at {
                rlp::encode_bytes(&mut out, &[topic as u8 + 1; 32]);
            }
            rlp::end_list(&mut out, topics);
            rlp::encode_bytes(&mut out, &[9; 5]);
            rlp::end_list(&mut out, log);
            rlp::end_list(&mut out, logs);
            rlp::end_list(&mut out, one);
        }
        rlp::end_list(&mut out, whole);
        out
    }

    fn body(nonces: &[u64]) -> Vec<u8> {
        let mut out = Vec::new();
        let whole = rlp::begin_list(&mut out);
        let transactions = rlp::begin_list(&mut out);
        for nonce in nonces {
            let write = |signature: Option<([u8; 64], u8)>| {
                let mut raw = vec![2];
                let fields = rlp::begin_list(&mut raw);
                for value in [1, *nonce, 1, 9, 21_000] {
                    rlp::encode_u64(&mut raw, value);
                }
                rlp::encode_bytes(&mut raw, &[3; 20]);
                rlp::encode_u64(&mut raw, 5);
                rlp::encode_bytes(&mut raw, &[]);
                let accesses = rlp::begin_list(&mut raw);
                rlp::end_list(&mut raw, accesses);
                if let Some((parts, parity)) = signature {
                    rlp::encode_u64(&mut raw, u64::from(parity));
                    for part in parts.chunks(32) {
                        rlp::encode_bytes(&mut raw, &part[part.iter().position(|byte| *byte != 0).unwrap_or(32)..]);
                    }
                }
                rlp::end_list(&mut raw, fields);
                raw
            };
            let signature = secp256k1::sign_recoverable(&[7; 32], &keccak::keccak256(&write(None))).unwrap();
            rlp::encode_bytes(&mut out, &write(Some(signature)));
        }
        rlp::end_list(&mut out, transactions);
        for _ in 0..2 {
            let empty = rlp::begin_list(&mut out);
            rlp::end_list(&mut out, empty);
        }
        rlp::end_list(&mut out, whole);
        out
    }

    fn payload(number: u64) -> Event {
        Event::Sight(Sight::Head(HeadEvent::Payload { hash: [number as u8; 32], header: header(number), body: Vec::new(), bal: Vec::new() }))
    }

    fn confirmed(number: u64) -> Event {
        Event::Sight(Sight::Head(HeadEvent::Confirmed(lightclient::Confirmed { hash: [number as u8; 32], slot: 1_000 + number, beacon_root: [0; 32], signers: 512 })))
    }

    #[test]
    fn a_pivot_is_a_confirmed_block_two_behind_the_newest() {
        let mut heads = Heads::default();
        heads.see(payload(20));
        assert_eq!(heads.pivot(), None);
        heads.see(confirmed(20));
        heads.see(confirmed(21));
        assert_eq!(heads.pivot(), None);
        for number in 21..=24 {
            heads.see(payload(number));
        }
        heads.see(confirmed(21));
        assert_eq!(heads.pivot(), None);
        heads.see(confirmed(23));
        assert_eq!(heads.pivot(), Some(Pivot { number: 21, hash: [21; 32] }));
        heads.see(confirmed(24));
        assert_eq!(heads.pivot(), Some(Pivot { number: 21, hash: [21; 32] }));
    }

    #[test]
    fn a_block_confirmed_again_at_a_height_takes_the_place_of_the_later_ones() {
        let mut heads = Heads::default();
        for number in 30..=33 {
            heads.see(payload(number));
            heads.see(confirmed(number));
        }
        heads.see(Event::Sight(Sight::Head(HeadEvent::Payload { hash: [99; 32], header: header(31), body: Vec::new(), bal: Vec::new() })));
        heads.see(Event::Sight(Sight::Head(HeadEvent::Confirmed(lightclient::Confirmed { hash: [99; 32], slot: 1_040, beacon_root: [0; 32], signers: 512 }))));
        assert_eq!(heads.confirmed.iter().map(|head| (head.number, head.hash[0])).collect::<Vec<_>>(), [(30, 30), (31, 99)]);
        assert_eq!(heads.pivot(), None);
    }

    #[test]
    fn receipts_of_the_network_get_the_gas_of_each_transaction() {
        let read = receipts_of(&receipts(&[21_000, 63_000, 90_000])).unwrap();
        assert_eq!(read.iter().map(|receipt| (receipt.gas_used, receipt.cumulative_gas_used, receipt.success, receipt.type_byte)).collect::<Vec<_>>(), [(21_000, 21_000, false, 2), (42_000, 63_000, true, 2), (27_000, 90_000, false, 2)]);
        let log = &read[2].logs[0];
        assert_eq!((log.address, log.topic_count, log.topics[2], log.topics[3], log.data.as_slice()), ([3; 20], 3, [3; 32], [0; 32], [9u8; 5].as_slice()));
        assert!(receipts_of(&receipts(&[63_000, 21_000])).is_none());
        assert!(receipts_of(&receipts(&[1, 2, 3, 4, 5])).is_none());
        assert!(receipts_of(&receipts(&[21_000])[1..]).is_none());
    }

    #[test]
    fn the_last_blocks_are_in_the_history_of_the_node_that_starts_after() {
        let directory = format!("{}/sw-snap-sync-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let config: &'static EthereumConfig = Box::leak(Box::new(EthereumConfig::hoodi()));
        let settings = Settings { datadir: directory.clone(), config, workers: 1, pool_mb: 0, arena_mb: 0, blocks: 4, history_gb: 1 };
        let mut recent = Recent::create(format!("{}/blocks", directory));
        let hash = |number: u64| keccak::keccak256(&header(number));
        for number in [503u64, 501, 502, 500] {
            recent.keep(elnet::tail::Block { number, hash: hash(number), header: header(number), body: body(&[number, number + 1]), receipts: receipts(&[21_000, 42_000]) });
        }
        recent.sorted();
        keep_history(&settings, &mut recent);
        settle(&settings, &mut recent, &Pivot { number: 503, hash: hash(503) });
        let known = (500..=503).map(|number| (number, hash(number))).collect();
        let (archive, _shelves) = archive::Archive::open(&format!("{}/rpc-history", directory), config.chain_id, 1 << 30, coil::Lull::new(), 503, &known).unwrap();
        let sender: evm::Address = keccak::keccak256(&secp256k1::public_key(&[7; 32]).unwrap())[12..].try_into().unwrap();
        for number in 500..=503u64 {
            let place = archive.disk().unwrap().by_number(number).unwrap().unwrap();
            assert_eq!(place.hash, hash(number));
            let block = archive.disk().unwrap().read(&place, ledger::Depth::Whole).unwrap();
            assert_eq!((block.header.as_slice(), block.senders.as_slice()), (header(number).as_slice(), [sender; 2].as_slice()));
            assert_eq!(block.receipts.iter().map(|receipt| receipt.gas_used).collect::<Vec<_>>(), [21_000, 21_000]);
        }
        assert!(archive.disk().unwrap().by_number(504).unwrap().is_none());
        assert_eq!(std::fs::read(format!("{}/anchor", directory)).unwrap(), header(503));
        let hashes = std::fs::read_to_string(format!("{}/hashes", directory)).unwrap();
        assert_eq!(hashes.lines().map(|line| line.split(' ').next().unwrap()).collect::<Vec<_>>(), ["500", "501", "502", "503"]);
        assert_eq!(hashes.lines().last().unwrap(), format!("503 {} {}", hex(&hash(503)), 1_800_000_000u64 + 12 * 503));
        assert!(!is_needed(&directory));
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
