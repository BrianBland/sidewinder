use std::collections::{BTreeMap, VecDeque};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chainspec::{ChainConfig, EthereumConfig};
use derive::{L1Epoch, L1Header};
use elnet::tail::{Block as Raw, Tail};
use ethwire::message as wire;
use evm::B256;
use l1rpc::BlockId;
use lightclient::HeadEvent;

use crate::blob_fetch::{Lack, Order};
use crate::consensus::{self, Consensus, Sight, Trust};
use crate::l1::{too_old_for_blobs, Found, Origin};
use crate::peers;
use crate::run::{now_ns, random, unix_seconds};

pub const MOST_MEMORY: u64 = 384 << 20;
const WINDOW: u64 = 32;
const HELD_BYTES: usize = 32 << 20;
const KEPT_BELOW_TIP: u64 = 128;
const BLOCKS_KEPT_BEHIND: u64 = 2;
const LINKS_KEPT_BEHIND: u64 = 4096;
const HEADERS_AT_ONCE: u64 = 512;
const HEADERS_AT_FIRST: u64 = 8;
const TIMEOUT_MS: u64 = 5_000;
const AGAIN_MS: u64 = 250;
const POLL_MS: i32 = 10;
const PATIENCE: Duration = Duration::from_secs(20);
const BLOB_PATIENCE: Duration = Duration::from_secs(30);
const IDS_IN_A_WINDOW: u64 = 1 << 20;
const FRESH_SECONDS: u64 = 300;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Link {
    hash: B256,
    parent: B256,
    time: u64,
    beacon_parent: Option<B256>,
}

#[derive(Default)]
struct Line {
    base: u64,
    links: VecDeque<Link>,
}

impl Line {
    fn tip(&self) -> Option<u64> {
        (self.base + self.links.len() as u64).checked_sub(1).filter(|_| !self.links.is_empty())
    }

    fn at(&self, number: u64) -> Option<&Link> {
        self.links.get(usize::try_from(number.checked_sub(self.base)?).ok()?)
    }

    fn holds(&self, number: u64, hash: &B256) -> bool {
        self.at(number).is_some_and(|link| link.hash == *hash)
    }

    fn number_of(&self, hash: &B256) -> Option<u64> {
        self.links.iter().rposition(|link| link.hash == *hash).map(|at| self.base + at as u64)
    }

    fn turn(&mut self, first: u64, links: impl Iterator<Item = Link>) {
        if first <= self.base || first > self.base + self.links.len() as u64 {
            self.links.clear();
            self.base = first;
        }
        self.links.truncate((first - self.base) as usize);
        self.links.extend(links);
    }

    fn deepen(&mut self, link: Link) {
        self.links.push_front(link);
        self.base -= 1;
    }

    fn id(&self, number: u64) -> Option<BlockId> {
        self.at(number).map(|link| BlockId { number, hash: link.hash, parent_hash: link.parent, timestamp: link.time })
    }
}

#[derive(Default)]
struct Board {
    line: Line,
    blocks: BTreeMap<u64, Arc<Raw>>,
    wanted: Option<u64>,
    lowest: Option<u64>,
    waiters: Vec<u64>,
    finalized: Option<B256>,
    execution_peers: usize,
    consensus_peers: usize,
    broken: Option<String>,
}

impl Board {
    fn floor(&self) -> Option<u64> {
        let unseen = self.finalized.is_some_and(|hash| self.line.number_of(&hash).is_none());
        let above = self.line.tip()?.saturating_sub(if unseen { LINKS_KEPT_BEHIND } else { KEPT_BELOW_TIP });
        Some(self.lowest.map_or(above, |lowest| lowest.min(above)))
    }

    fn want(&mut self, number: u64) {
        self.lowest = Some(self.lowest.map_or(number, |lowest| lowest.min(number)));
    }

    fn block(&self, number: u64) -> Option<&Arc<Raw>> {
        self.blocks.get(&number).filter(|block| self.line.holds(number, &block.hash))
    }

    fn gap(&self) -> Option<(u64, u64, B256)> {
        let (wanted, tip) = (self.wanted?, self.line.tip()?);
        let end = tip.min(wanted.saturating_add(WINDOW - 1));
        let first = (wanted.max(self.line.base)..=end).find(|number| self.block(*number).is_none())?;
        let last = (first..=end).take_while(|number| self.block(*number).is_none()).last()?;
        self.line.at(last).map(|link| (first, last, link.hash))
    }

    fn keep(&mut self, block: Raw) {
        if self.line.holds(block.number, &block.hash) {
            self.blocks.insert(block.number, Arc::new(block));
        }
        let from = self.wanted.unwrap_or(0).saturating_sub(BLOCKS_KEPT_BEHIND);
        let line = &self.line;
        self.blocks.retain(|number, block| *number >= from && line.holds(*number, &block.hash));
        self.trim(from.saturating_sub(LINKS_KEPT_BEHIND));
    }

    fn ended_at(&self, now: u64) -> Result<(), String> {
        let fresh = self.line.links.back().is_some_and(|tip| tip.time + FRESH_SECONDS >= now);
        if fresh { Ok(()) } else { Err(self.complaint("the newest block known of L1 is old")) }
    }

    fn complaint(&self, what: &str) -> String {
        format!("{}\tpeers={}\tbeacon_peers={}", what, self.execution_peers, self.consensus_peers)
    }

    fn trim(&mut self, floor: u64) {
        let floor = self.waiters.iter().fold(floor, |floor, number| floor.min(*number));
        let excess = floor.min(self.line.tip().unwrap_or(0).saturating_sub(KEPT_BELOW_TIP)).saturating_sub(self.line.base);
        if excess > 0 {
            self.line.links.drain(..excess as usize);
            self.line.base += excess;
            self.lowest = Some(self.line.base);
        }
    }
}

#[derive(Default)]
struct Shared {
    board: Mutex<Board>,
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Board> {
        self.board.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn fail(&self, reason: &str) {
        self.lock().broken.get_or_insert_with(|| String::from(reason));
        self.changed.notify_all();
    }

    fn wait<T>(&self, number: u64, look: impl Fn(&Board) -> Option<T>) -> Result<Option<T>, String> {
        let began = Instant::now();
        let mut board = self.lock();
        board.want(number);
        board.waiters.push(number);
        let answer = loop {
            if let Some(reason) = &board.broken {
                break Err(reason.clone());
            }
            if board.line.tip().is_some_and(|tip| number > tip) {
                break board.ended_at(unix_seconds()).map(|()| None);
            }
            if let Some(found) = look(&board) {
                break Ok(Some(found));
            }
            let Some(left) = PATIENCE.checked_sub(began.elapsed()) else {
                break Err(board.complaint(if board.line.links.is_empty() { "no block of L1 is confirmed yet" } else { "L1's network has not sent what was asked for" }));
            };
            board = self.changed.wait_timeout(board, left).map_or_else(|poisoned| poisoned.into_inner().0, |(board, _)| board);
        };
        if let Some(at) = board.waiters.iter().position(|waiting| *waiting == number) {
            board.waiters.swap_remove(at);
        }
        answer
    }
}

struct Walk {
    target: B256,
    cursor: B256,
    found: Vec<(u64, Link)>,
}

#[derive(Default)]
struct Walker {
    up: Option<Walk>,
    spare: Vec<(u64, Link)>,
}

#[derive(PartialEq, Eq, Debug)]
struct Lie;

impl Walker {
    fn aim(&mut self, line: &Line, target: B256) {
        if self.up.as_ref().is_some_and(|walk| walk.target == target) {
            return;
        }
        let left = self.up.take().map(|walk| walk.found).unwrap_or_default();
        if left.len() > self.spare.len() {
            self.spare = left;
        }
        if line.number_of(&target).is_none() {
            self.up = Some(Walk { target, cursor: target, found: Vec::new() });
        } else {
            self.spare.clear();
        }
    }

    fn next(&self, board: &Board) -> Option<(B256, u64)> {
        if let Some(walk) = &self.up {
            let most = if board.line.links.is_empty() { 1 } else if walk.found.is_empty() { HEADERS_AT_FIRST } else { HEADERS_AT_ONCE };
            return Some((walk.cursor, most));
        }
        let left = board.line.base.checked_sub(board.floor()?).filter(|left| *left > 0)?;
        Some((board.line.links.front()?.parent, left.min(HEADERS_AT_ONCE)))
    }

    fn take(&mut self, board: &mut Board, number: u64, link: Link) -> Result<bool, Lie> {
        let Some((cursor, _)) = self.next(board) else { return Ok(false) };
        if link.hash != cursor {
            return Err(Lie);
        }
        let Some(walk) = &mut self.up else {
            if number + 1 != board.line.base {
                return Err(Lie);
            }
            board.line.deepen(link);
            return Ok(true);
        };
        if walk.found.last().is_some_and(|(above, _)| number + 1 != *above) {
            return Err(Lie);
        }
        walk.found.push((number, link));
        let below = self.spare.first().and_then(|(top, _)| usize::try_from((top + 1).checked_sub(number)?).ok());
        let met = below.filter(|at| self.spare.get(*at).is_some_and(|(_, known)| known.hash == link.parent));
        if let Some(at) = met {
            walk.found.extend(self.spare.drain(..).skip(at));
        }
        let (number, link) = *walk.found.last().unwrap_or(&(number, link));
        walk.cursor = link.parent;
        let joined = number.checked_sub(1).is_some_and(|below| board.line.holds(below, &link.parent));
        if joined || board.line.links.is_empty() || number <= board.line.base {
            let found = std::mem::take(&mut walk.found);
            self.up = None;
            self.spare.clear();
            board.line.turn(number, found.into_iter().rev().map(|(_, link)| link));
        }
        Ok(self.up.is_some() && met.is_none())
    }
}

fn link_of(raw: &[u8]) -> Option<(u64, Link)> {
    let header = types::decode_header(raw).ok()?;
    Some((header.number, Link { hash: keccak::keccak256(raw), parent: header.parent_hash, time: header.timestamp, beacon_parent: header.parent_beacon_block_root }))
}

struct Asked {
    peer: u64,
    id: u64,
    start: B256,
    until: u64,
}

struct Window {
    tail: Tail,
    last: u64,
    hash: B256,
}

struct Courier {
    node: elnet::Node,
    known: peers::Known,
    shared: Arc<Shared>,
    sights: Receiver<Sight>,
    walker: Walker,
    aim: Option<B256>,
    asked: Option<Asked>,
    turn: usize,
    again_at: u64,
    window: Option<Window>,
    next_id: u64,
    told: u64,
}

impl Courier {
    fn hear_heads(&mut self) {
        loop {
            match self.sights.try_recv() {
                Ok(Sight::Head(HeadEvent::Confirmed(head))) => self.aim = Some(head.hash),
                Ok(Sight::Head(HeadEvent::Finalized(last))) => self.shared.lock().finalized = Some(last.hash),
                Ok(Sight::Head(HeadEvent::Revealed(_) | HeadEvent::Payload { .. })) => {}
                Ok(Sight::Peers(count)) => self.shared.lock().consensus_peers = count,
                Ok(Sight::Contradiction) => self.shared.fail("the light client has stopped: what it was told contradicts itself. Start again with a checkpoint that you trust"),
                Err(TryRecvError::Disconnected) => return self.shared.fail("the light client has stopped"),
                Err(TryRecvError::Empty) => return,
            }
        }
    }

    fn headers(&mut self, start: &B256, data: &[u8]) -> Result<bool, Lie> {
        let mut items = wire::decode_receipts(data, wire::ETH69).map_err(|_| Lie)?.blocks;
        let mut board = self.shared.lock();
        if self.walker.next(&board).is_none_or(|(cursor, _)| cursor != *start) {
            return Ok(true);
        }
        let (mut taken, mut lied) = (false, false);
        while let Some(item) = items.next() {
            let read = item.ok().and_then(|item| link_of(item.raw())).ok_or(Lie);
            let step = read.and_then(|(number, link)| self.walker.take(&mut board, number, link));
            taken |= step.is_ok();
            lied = step.is_err();
            if step != Ok(true) {
                break;
            }
        }
        if let (true, Some(tip)) = (taken, board.line.tip().and_then(|tip| board.line.id(tip))) {
            if tip.number != self.told {
                self.told = tip.number;
                self.node.set_head(tip.number, tip.hash, tip.timestamp);
            }
            self.shared.changed.notify_all();
        }
        if lied { Err(Lie) } else { Ok(taken) }
    }

    fn hear_peers(&mut self, now: u64) {
        for event in self.node.take_events() {
            match (event, &mut self.window) {
                (elnet::Event::Ready { peer }, Some(window)) => {
                    if let Some(info) = self.node.peers().iter().find(|info| info.id == peer) {
                        window.tail.peer_ready(peer, info.version);
                    }
                }
                (elnet::Event::Dropped { peer, .. }, window) => {
                    if self.asked.as_ref().is_some_and(|asked| asked.peer == peer) {
                        self.asked = None;
                    }
                    if let Some(window) = window {
                        window.tail.peer_gone(peer);
                    }
                }
                _ => {}
            }
        }
        for reply in self.node.take_replies() {
            if reply.snap {
                continue;
            }
            let ours = self.asked.take_if(|asked| reply.code == wire::BLOCK_HEADERS && asked.peer == reply.peer && snap::message::request_id_of(&reply.data) == Ok(asked.id));
            let Some(ours) = ours else {
                if let Some(window) = &mut self.window {
                    window.tail.reply(reply.peer, reply.code, &reply.data);
                }
                continue;
            };
            match self.headers(&ours.start, &reply.data) {
                Ok(true) => self.again_at = now,
                Ok(false) => self.again_at = now + AGAIN_MS,
                Err(Lie) => self.node.drop_peer(reply.peer, true),
            }
        }
    }

    fn ready(&mut self) -> Vec<(u64, u64)> {
        let ready: Vec<(u64, u64)> = self.node.peers().iter().filter(|peer| peer.ready).map(|peer| (peer.id, peer.version)).collect();
        self.shared.lock().execution_peers = ready.len();
        ready
    }

    fn walk(&mut self, now: u64, ready: &[(u64, u64)]) {
        if let Some(late) = self.asked.take_if(|asked| now >= asked.until) {
            self.node.drop_peer(late.peer, false);
        }
        let next = {
            let board = self.shared.lock();
            if let Some(aim) = self.aim {
                self.walker.aim(&board.line, aim);
            }
            self.walker.next(&board)
        };
        let (Some((start, limit)), None, false) = (next, &self.asked, ready.is_empty() || now < self.again_at) else { return };
        self.turn = self.turn.wrapping_add(1);
        self.next_id += 1;
        let (peer, id) = (ready[self.turn % ready.len()].0, self.next_id);
        let mut payload = Vec::new();
        wire::encode_get_block_headers(&wire::GetBlockHeaders { request_id: id, start: wire::BlockId::Hash(start), limit, skip: 0, reverse: true }, &mut payload);
        if self.node.request(peer, false, wire::GET_BLOCK_HEADERS, &payload) {
            self.asked = Some(Asked { peer, id, start, until: now + TIMEOUT_MS });
        }
    }

    fn fetch(&mut self, now: u64, ready: &[(u64, u64)]) {
        let come = self.window.as_mut().map(|window| window.tail.take_blocks()).unwrap_or_default();
        let gap = {
            let mut board = self.shared.lock();
            if !come.is_empty() {
                come.into_iter().for_each(|block| board.keep(block));
                self.shared.changed.notify_all();
            }
            let stale = |window: &Window| window.tail.done() || window.tail.fault().is_some() || !board.line.holds(window.last, &window.hash) || board.wanted.is_none_or(|wanted| wanted > window.last);
            if self.window.as_ref().is_some_and(stale) {
                self.window = None;
            }
            if self.window.is_some() { None } else { board.gap() }
        };
        if let Some((first, last, hash)) = gap {
            self.next_id += IDS_IN_A_WINDOW;
            let mut tail = Tail::new(last - first + 1, self.next_id, TIMEOUT_MS);
            self.next_id += IDS_IN_A_WINDOW;
            tail.set_held(HELD_BYTES);
            tail.set_batches(8, 4);
            tail.anchor(last, hash);
            for (peer, version) in ready {
                tail.peer_ready(*peer, *version);
            }
            self.window = Some(Window { tail, last, hash });
        }
        let Some(window) = &mut self.window else { return };
        window.tail.poll(now);
        for ask in window.tail.take_asks() {
            if !self.node.request(ask.peer, false, ask.code, &ask.payload) {
                window.tail.peer_gone(ask.peer);
            }
        }
        for dropped in window.tail.take_drops() {
            self.node.drop_peer(dropped.peer, dropped.lied);
        }
    }

    fn run(mut self) {
        loop {
            self.hear_heads();
            if self.node.poll(POLL_MS).is_err() {
                std::thread::sleep(Duration::from_millis(POLL_MS as u64));
            }
            let now = now_ns() / 1_000_000;
            self.hear_peers(now);
            let ready = self.ready();
            self.walk(now, &ready);
            self.fetch(now, &ready);
            self.known.see(&self.node, now);
        }
    }
}

impl Drop for Courier {
    fn drop(&mut self) {
        self.shared.fail("the reader of L1's network has stopped");
    }
}

pub struct Settings {
    pub directory: String,
    pub checkpoints: Vec<B256>,
    pub peers: usize,
    pub beacon_peers: usize,
    pub p2p_port: u16,
    pub beacon_port: u16,
}

pub struct Net {
    shared: Arc<Shared>,
    orders: Sender<Order>,
    genesis_time: u64,
    seconds_per_slot: u64,
    _consensus: Consensus,
}

pub fn l1_of(chain: &ChainConfig) -> Option<EthereumConfig> {
    [EthereumConfig::mainnet(), EthereumConfig::sepolia(), EthereumConfig::hoodi()].into_iter().find(|config| config.chain_id == chain.l1_chain_id)
}

impl Net {
    pub fn start(chain: &ChainConfig, asked: &Settings) -> Result<Net, String> {
        let config = l1_of(chain).ok_or("the L1 of this chain has no public network that is known here")?;
        std::fs::create_dir_all(&asked.directory).map_err(|error| format!("{}: {}", asked.directory, error))?;
        let (network, _) = consensus::network_of(config.chain_id).ok_or("the beacon chain of this L1 is not known")?;
        let (genesis_time, seconds_per_slot) = (network.genesis_time, network.slot_ms / 1000);
        let (trust, checkpoints) = Trust::read(&asked.directory, &asked.checkpoints, network.preset.slots_per_epoch, network.slot_at(unix_seconds() * 1000))?;
        if checkpoints.is_empty() {
            return Err(String::from("reading L1 from its network needs a checkpoint: the root of a finalized beacon block that you trust"));
        }
        let wires = peers::Settings::of(&config, &asked.directory, asked.p2p_port, asked.peers);
        let mut node = elnet::Node::new(wires.config).map_err(|error| format!("the port for L1's peers: {:?}", error))?;
        let known = peers::Known::offered(&wires.directory, &mut node);
        wires.bootnodes.into_iter().for_each(|contact| node.add_bootnode(contact));
        let (orders, desk) = channel();
        let (tell, sights) = channel();
        let light = lightclient::Settings { network, checkpoints, bootnodes: consensus::bootnodes_of(config.chain_id), target_peers: asked.beacon_peers, payloads: false, discovery: true };
        let consensus = Consensus::start(light, random(), asked.beacon_port, desk, trust, Box::new(move |sight| drop(tell.send(sight))))?;
        let shared = Arc::new(Shared::default());
        let courier = Courier {
            node,
            known,
            shared: Arc::clone(&shared),
            sights,
            walker: Walker::default(),
            aim: None,
            asked: None,
            turn: 0,
            again_at: 0,
            window: None,
            next_id: elnet::node::FIRST_RELAYED_ID,
            told: 0,
        };
        let _ = std::thread::Builder::new().name(String::from("l1-net")).spawn(move || courier.run()).map_err(|error| format!("l1-net thread {}", error))?;
        Ok(Net { shared, orders, genesis_time, seconds_per_slot, _consensus: consensus })
    }

    fn blobs(&self, number: u64, time: u64, versioned: Vec<B256>) -> Result<Option<Vec<Vec<u8>>>, String> {
        let Some(beacon_root) = self.shared.lock().line.at(number + 1).and_then(|next| next.beacon_parent) else { return Ok(None) };
        let slot = l1rpc::slot_at(self.genesis_time, self.seconds_per_slot, time).ok_or_else(|| format!("L1 block {} is on no slot", number))?;
        let (reply, answer) = sync_channel(1);
        self.orders.send(Order { slot, beacon_root, versioned, reply }).map_err(|_| String::from("the light client has stopped"))?;
        match answer.recv_timeout(BLOB_PATIENCE) {
            Ok(Ok(blobs)) => Ok(Some(blobs)),
            Ok(Err(Lack::Unknown)) => Err(format!("the beacon block of slot {} does not carry the blobs of L1 block {}", slot, number)),
            Ok(Err(Lack::Late(reason))) => Err(format!("blobs of L1 block {}: {}", number, reason)),
            Err(_) => Err(format!("blobs of L1 block {}: no answer", number)),
        }
    }
}

impl Origin for Net {
    fn finalized(&self) -> Result<Option<BlockId>, String> {
        let board = self.shared.lock();
        Ok(board.finalized.and_then(|hash| board.line.number_of(&hash)).and_then(|number| board.line.id(number)))
    }

    fn numbered(&self, number: u64) -> Result<Option<BlockId>, String> {
        self.shared.wait(number, |board| board.line.id(number))
    }

    fn block(&self, cfg: &ChainConfig, number: u64) -> Result<Found, String> {
        self.shared.lock().wanted = Some(number);
        let Some(raw) = self.shared.wait(number, |board| board.block(number).map(Arc::clone))? else { return Ok(None) };
        let unreadable = || format!("L1 block {} cannot be read", number);
        let block = block_of(&raw).ok_or_else(unreadable)?;
        let epoch = epoch_of(cfg, block.header, &raw.receipts).ok_or_else(unreadable)?;
        let versioned: Vec<B256> = block.blobs_sent_to(&cfg.batch_inbox_address).iter().map(|claim| claim.versioned_hash).collect();
        let blobs = if versioned.is_empty() { Ok(Some(Vec::new())) } else { self.blobs(number, block.header.timestamp, versioned) };
        let blobs = blobs.map_err(|reason| if too_old_for_blobs(&block) { format!("nobody keeps the blobs of L1 block {} any more", number) } else { reason })?;
        Ok(blobs.map(|blobs| (block, epoch, blobs)))
    }
}

pub fn block_of(raw: &Raw) -> Option<l1rpc::Block> {
    let header = types::decode_header(&raw.header).ok()?;
    let body = rlp::decode_exact(&raw.body).ok()?;
    let mut items = wire::decode_block_body(&body).ok()?.transactions;
    let mut transactions = Vec::new();
    while let Some(envelope) = items.next() {
        transactions.push(envelope.ok()?.to_vec());
    }
    Some(l1rpc::Block {
        header: L1Header {
            number: header.number,
            hash: raw.hash,
            parent_hash: header.parent_hash,
            timestamp: header.timestamp,
            base_fee: header.base_fee.filter(|fee| fee.fits_u64())?.low_u64(),
            excess_blob_gas: header.excess_blob_gas,
            mix_hash: header.mix_hash,
            parent_beacon_block_root: header.parent_beacon_block_root,
        },
        receipts_root: header.receipts_root,
        logs_bloom: header.logs_bloom,
        transactions,
    })
}

struct RawLog<'a> {
    address: [u8; 20],
    topics: Vec<B256>,
    data: &'a [u8],
}

pub fn epoch_of(chain: &ChainConfig, header: L1Header, raw: &[u8]) -> Option<L1Epoch> {
    let list = rlp::decode_exact(raw).ok()?;
    let mut cursor = wire::ReceiptCursor::over(&list, wire::ETH69).ok()?;
    let mut read = Vec::new();
    while let Some(receipt) = cursor.next() {
        let receipt = receipt.ok()?;
        let mut logs = Vec::new();
        let mut items = receipt.logs.items().ok()?;
        while let Some(log) = items.next() {
            let mut parts = log.ok()?.items().ok()?;
            let address = parts.next()?.ok()?.as_bytes().ok()?.try_into().ok()?;
            let mut named = parts.next()?.ok()?.items().ok()?;
            let mut topics = Vec::new();
            while let Some(topic) = named.next() {
                topics.push(topic.ok()?.as_hash().ok()?);
            }
            logs.push(RawLog { address, topics, data: parts.next()?.ok()?.as_bytes().ok()? });
        }
        read.push((receipt.tx_type, receipt.succeeded(), receipt.cumulative_gas_used, logs));
    }
    let logs: Vec<Vec<types::Log>> = read.iter().map(|(.., logs)| logs.iter().map(|log| types::Log { address: log.address, topics: &log.topics, data: log.data }).collect()).collect();
    let receipts: Vec<types::Receipt> = read
        .iter()
        .zip(&logs)
        .map(|((type_byte, success, gas, _), logs)| types::Receipt { type_byte: *type_byte, success: *success, cumulative_gas_used: *gas, logs, deposit_nonce: None, deposit_receipt_version: None })
        .collect();
    Some(L1Epoch::from_receipts(chain, header, &receipts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(number: u64, fork: u8) -> B256 {
        let mut hash = [fork; 32];
        hash[..8].copy_from_slice(&number.to_be_bytes());
        hash
    }

    fn link(number: u64, fork: u8, split: u64) -> Link {
        let of = |number: u64| name(number, if number > split { fork } else { 0 });
        Link { hash: of(number), parent: of(number - 1), time: 12 * number, beacon_parent: None }
    }

    fn line(numbers: std::ops::RangeInclusive<u64>) -> Board {
        let line = Line { base: *numbers.start(), links: numbers.map(|number| link(number, 0, 0)).collect() };
        Board { line, ..Board::default() }
    }

    fn walk(board: &mut Board, head: u64, fork: u8, split: u64) -> Vec<u64> {
        let (mut walker, mut limits) = (Walker::default(), Vec::new());
        walker.aim(&board.line, link(head, fork, split).hash);
        while let Some((cursor, limit)) = walker.next(board) {
            let start = u64::from_be_bytes(cursor[..8].try_into().expect("eight bytes"));
            limits.push(limit);
            for number in (0..limit).map(|below| start - below) {
                if walker.take(board, number, link(number, fork, split)) != Ok(true) {
                    break;
                }
            }
        }
        limits
    }

    fn check(board: &Board, numbers: std::ops::RangeInclusive<u64>, fork: u8, split: u64) {
        let (base, tip) = (board.line.base, board.line.tip());
        assert_eq!((base, tip), (*numbers.start(), Some(*numbers.end())));
        for number in numbers {
            assert_eq!(board.line.at(number), Some(&link(number, fork, split)));
        }
    }

    fn raw(number: u64, fork: u8) -> Raw {
        Raw { number, hash: name(number, fork), header: Vec::new(), body: Vec::new(), receipts: Vec::new() }
    }

    #[test]
    fn the_first_confirmed_head_is_followed_down_to_what_is_wanted() {
        let mut board = Board::default();
        assert_eq!(walk(&mut board, 5_000, 0, 0), [1, KEPT_BELOW_TIP]);
        check(&board, 5_000 - KEPT_BELOW_TIP..=5_000, 0, 0);
        board.want(4_000);
        assert_eq!(walk(&mut board, 5_000, 0, 0), [HEADERS_AT_ONCE, 1_000 - KEPT_BELOW_TIP - HEADERS_AT_ONCE]);
        check(&board, 4_000..=5_000, 0, 0);
    }

    #[test]
    fn the_line_reaches_down_to_the_final_block_however_far_that_is() {
        let mut board = Board { finalized: Some(name(9_700, 0)), ..Board::default() };
        assert_eq!(walk(&mut board, 10_000, 0, 0), [1, HEADERS_AT_ONCE]);
        check(&board, 9_700..=10_000, 0, 0);
    }

    #[test]
    fn a_new_head_is_joined_to_the_line_wherever_it_leaves_it() {
        for (head, split, asked) in [(5_001, 5_000, vec![8]), (5_008, 5_000, vec![8]), (5_030, 5_000, vec![8, 512]), (5_000, 4_997, vec![8]), (4_990, 4_960, vec![8, 512])] {
            let mut board = line(4_000..=5_000);
            assert_eq!(walk(&mut board, head, 1, split), asked);
            check(&board, 4_000..=head, 1, split);
        }
    }

    #[test]
    fn a_line_that_shares_nothing_with_the_new_head_is_replaced() {
        let mut board = line(4_900..=5_000);
        walk(&mut board, 5_010, 1, 4_800);
        check(&board, 5_010 - KEPT_BELOW_TIP..=5_010, 1, 4_800);
        let mut board = line(4_872..=5_000);
        walk(&mut board, 9_000, 0, 0);
        check(&board, 4_872..=9_000, 0, 0);
    }

    #[test]
    fn headers_that_do_not_follow_from_each_other_are_lies() {
        let mut board = line(4_000..=5_000);
        let mut walker = Walker::default();
        walker.aim(&board.line, name(5_003, 0));
        assert_eq!(walker.take(&mut board, 5_003, link(5_003, 1, 0)), Err(Lie));
        assert_eq!(walker.take(&mut board, 5_003, link(5_003, 0, 0)), Ok(true));
        assert_eq!(walker.take(&mut board, 5_001, link(5_002, 0, 0)), Err(Lie));
        check(&board, 4_000..=5_000, 0, 0);
        board.want(3_990);
        let mut walker = Walker::default();
        assert_eq!(walker.next(&board), Some((name(3_999, 0), 10)));
        assert_eq!(walker.take(&mut board, 3_998, link(3_999, 0, 0)), Err(Lie));
    }

    #[test]
    fn a_long_way_down_is_kept_when_the_head_moves_on() {
        let (mut board, mut walker, mut asked) = (line(1..=1_000), Walker::default(), 0);
        let mut head = 60_000;
        while board.line.tip() != Some(head) {
            head += (asked % 3 == 2) as u64;
            walker.aim(&board.line, name(head, 0));
            let (cursor, limit) = walker.next(&board).expect("on the way");
            let start = u64::from_be_bytes(cursor[..8].try_into().expect("eight bytes"));
            for number in (0..limit).map(|below| start - below) {
                if !walker.take(&mut board, number, link(number, 0, 0)).expect("no lie") {
                    break;
                }
            }
            asked += 1;
            assert!(asked < 400);
        }
        check(&board, 1..=head, 0, 0);
        assert!(head > 60_050 && walker.spare.is_empty());
    }

    #[test]
    fn an_old_tip_is_not_taken_for_the_end_of_l1() {
        let mut board = line(4_000..=5_000);
        assert_eq!(board.ended_at(12 * 5_000 + FRESH_SECONDS), Ok(()));
        assert!(board.ended_at(12 * 5_000 + FRESH_SECONDS + 1).is_err());
        board.line.links.clear();
        assert!(board.ended_at(0).is_err());
    }

    #[test]
    fn who_waits_for_a_block_far_below_does_not_lose_the_way_to_it() {
        let shared = Arc::new(Shared::default());
        *shared.lock() = line(6_000..=20_000);
        shared.lock().wanted = Some(19_000);
        let waiting = {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || shared.wait(5_990, |board| board.line.id(5_990)))
        };
        while shared.lock().waiters.is_empty() {
            std::thread::yield_now();
        }
        let mut walker = Walker::default();
        for number in (5_990..6_000).rev() {
            let mut board = shared.lock();
            assert_eq!(walker.take(&mut board, number, link(number, 0, 0)), Ok(true));
            board.keep(raw(19_000, 0));
        }
        shared.changed.notify_all();
        assert_eq!(waiting.join().unwrap().unwrap().unwrap().number, 5_990);
        shared.lock().keep(raw(19_001, 0));
        assert_eq!(shared.lock().line.base, 19_000 - BLOCKS_KEPT_BEHIND - LINKS_KEPT_BEHIND);
        shared.fail("over");
        assert_eq!(shared.wait(5_990, |board| board.line.id(5_990)), Err(String::from("over")));
        assert!(shared.lock().waiters.is_empty());
    }

    #[test]
    fn a_head_on_the_line_moves_nothing() {
        let mut board = line(4_000..=5_000);
        assert!(walk(&mut board, 4_999, 0, 0).is_empty());
        check(&board, 4_000..=5_000, 0, 0);
    }

    #[test]
    fn whatever_heads_and_answers_come_the_line_is_a_chain_that_ends_in_the_last_head() {
        for seed in 1..=200u64 {
            let mut state = seed;
            let mut dice = move |sides: usize| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state % sides as u64) as usize
            };
            let mut tree = vec![(1_000, Link { hash: name(1_000, 0), parent: name(999, 0), time: 0, beacon_parent: None })];
            for at in 1..1_500 {
                let back = if dice(20) == 0 { dice(at.min(300)) } else { 0 };
                let (number, parent) = tree[at - 1 - back];
                tree.push((number + 1, Link { hash: name(at as u64, 1), parent: parent.hash, time: 0, beacon_parent: None }));
            }
            let find = |hash: &B256| tree.iter().find(|(_, link)| link.hash == *hash);
            let (mut board, mut walker) = (Board::default(), Walker::default());
            for _ in 0..12 {
                let (height, head) = tree[200 + dice(1_300)];
                walker.aim(&board.line, head.hash);
                let mut left = if dice(3) == 0 { dice(6) } else { usize::MAX };
                while let Some((cursor, limit)) = walker.next(&board).filter(|_| left > 0) {
                    left -= 1;
                    let Some(found) = find(&cursor) else { break };
                    let other = tree[dice(tree.len())].1;
                    if dice(6) == 0 && other.hash != cursor {
                        assert_eq!(walker.take(&mut board, found.0, other), Err(Lie));
                        continue;
                    }
                    let mut next = Some(found);
                    for _ in 0..dice(limit as usize + 1) {
                        let Some((number, link)) = next else { break };
                        if !walker.take(&mut board, *number, *link).expect("no lie") {
                            break;
                        }
                        next = find(&link.parent);
                    }
                }
                assert!(left == 0 || board.line.holds(height, &head.hash));
                for (at, link) in board.line.links.iter().enumerate() {
                    let below = at.checked_sub(1).map(|below| board.line.links[below].hash);
                    assert_eq!(find(&link.hash).map(|(number, _)| *number), Some(board.line.base + at as u64));
                    assert!(below.is_none_or(|below| below == link.parent));
                }
            }
        }
    }

    #[test]
    fn blocks_are_asked_for_in_windows_and_only_kept_on_the_line() {
        let mut board = line(4_000..=5_000);
        assert_eq!(board.gap(), None);
        board.wanted = Some(4_100);
        assert_eq!(board.gap(), Some((4_100, 4_100 + WINDOW - 1, name(4_100 + WINDOW - 1, 0))));
        (4_100..4_104).for_each(|number| board.keep(raw(number, 0)));
        board.keep(raw(4_110, 0));
        board.keep(raw(4_120, 1));
        assert!(board.block(4_120).is_none());
        assert_eq!(board.gap(), Some((4_104, 4_109, name(4_109, 0))));
        board.wanted = Some(5_000);
        assert_eq!(board.gap(), Some((5_000, 5_000, name(5_000, 0))));
        board.keep(raw(5_000, 0));
        assert_eq!((board.gap(), board.blocks.len()), (None, 1));
        walk(&mut board, 5_001, 1, 4_999);
        assert!(board.block(5_000).is_none());
        assert_eq!(board.gap(), Some((5_000, 5_001, name(5_001, 1))));
    }

    #[test]
    fn links_far_behind_are_let_go() {
        let mut board = line(1_000..=9_000);
        board.want(1_000);
        board.wanted = Some(8_000);
        board.keep(raw(8_000, 0));
        let base = 8_000 - BLOCKS_KEPT_BEHIND - LINKS_KEPT_BEHIND;
        check(&board, base..=9_000, 0, 0);
        assert_eq!(board.floor(), Some(base));
        assert_eq!(Walker::default().next(&board), None);
    }
}
