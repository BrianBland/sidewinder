use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

use chainspec::EthereumConfig;
use elnet::{Config, Event, Node};
use evm::B256;
use keyed::HashSet;

use crate::block_fetch::{BlockFetch, Fate, Heard, Seen};
use crate::chain::Payload;
use crate::halt;
use crate::rpc_service::Serving;
use crate::run::{hex, now_ns, random, unhex32, unix_seconds, write_atomic};
use crate::serve::{Crew, Sizes};
use crate::tx_gossip::{Gossip, Pool};

const MOST_ON_THE_WAY: usize = 64;
const POLL_MS: i32 = 20;
const MOST_KNOWN: usize = 128;
const KNOWN_EVERY_MS: u64 = 60_000;
const DIALS_AT_FIRST: usize = 64;
const RETRY_MS: u64 = 31_000;

pub enum Order {
    Fetch { target: B256, known: HashSet<B256>, lowest: u64 },
    Forget,
    Head { number: u64, hash: B256, time: u64 },
}

pub enum Found {
    Blocks(Vec<Payload>),
    End(B256, Fate),
    Peers(usize),
}

pub struct Peers {
    orders: Sender<Order>,
    stopping: Arc<AtomicBool>,
    on_the_way: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

pub struct Settings {
    pub directory: String,
    pub config: Config,
    pub bootnodes: Vec<discv5::Contact>,
    pub known: Vec<([u8; 64], [u8; 4], u16)>,
    pub serving: Option<Serving>,
    pub pool: Option<Arc<dyn Pool>>,
    pub serve_mbit: u64,
    pub serve_threads: usize,
}

fn kept_secret(datadir: &str) -> B256 {
    let path = format!("{}/p2p-secret", datadir);
    if let Ok(text) = std::fs::read_to_string(&path) {
        if text.trim().len() == 64 && text.trim().bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return unhex32(text.trim());
        }
    }
    let secret = random();
    write_atomic(&path, format!("{}\n", hex(&secret)).as_bytes()).unwrap_or_else(|error| halt::stop(&format!("{}: {}", path, error)));
    secret
}

impl Settings {
    pub fn of(config: &EthereumConfig, directory: &str, port: u16, peers: usize) -> Settings {
        let mut settings = Config::ethereum(&kept_secret(directory), &random(), config.chain_id, &config.genesis_hash, config.genesis_time, &config.block_forks, &config.time_forks(), unix_seconds());
        settings.udp_port = Some(port);
        settings.tcp_port = Some(port);
        settings.relay = true;
        settings.target_peers = peers;
        settings.max_peers = peers + DIALS_AT_FIRST;
        settings.max_dials = DIALS_AT_FIRST;
        settings.retry_ms = RETRY_MS;
        let known: &[&[u8]] = match config.chain_id {
            1 => &elnet::networks::MAINNET_BOOTNODES,
            11_155_111 => &elnet::networks::SEPOLIA_BOOTNODES,
            560_048 => &elnet::networks::HOODI_BOOTNODES,
            _ => &[],
        };
        let bootnodes = known.iter().filter_map(|text| discv5::Contact::from_enode(text)).collect();
        Settings { directory: directory.to_string(), config: settings, bootnodes, known: Vec::new(), serving: None, pool: None, serve_mbit: 100, serve_threads: 1 }
    }
}

type Place = ([u8; 64], [u8; 4], u16);

pub struct Known {
    path: String,
    places: Vec<Place>,
    due: u64,
}

fn line_of((key, [a, b, c, d], port): &Place) -> String {
    format!("enode://{}@{}.{}.{}.{}:{}\n", hex(key), a, b, c, d, port)
}

fn places_in(text: &str) -> Vec<Place> {
    text.lines().filter_map(|line| elnet::node::parse_enode(line.trim().as_bytes())).take(MOST_KNOWN).collect()
}

fn newest_first(here: Vec<Place>, before: &[Place]) -> Vec<Place> {
    let gone: Vec<Place> = before.iter().filter(|old| here.iter().all(|new| new.0 != old.0)).copied().collect();
    here.into_iter().chain(gone).take(MOST_KNOWN).collect()
}

impl Known {
    pub fn offered(directory: &str, node: &mut Node) -> Known {
        let path = format!("{}/peers", directory);
        let places = std::fs::read_to_string(&path).map(|text| places_in(&text)).unwrap_or_default();
        for (key, ip, port) in &places {
            node.offer(key, *ip, *port);
        }
        Known { path, places, due: now_ns() / 1_000_000 + KNOWN_EVERY_MS }
    }

    pub fn see(&mut self, node: &Node, now: u64) {
        if now < self.due {
            return;
        }
        self.due = now + KNOWN_EVERY_MS;
        let here = node.peers().iter().filter(|peer| peer.ready && peer.outbound).map(|peer| (peer.public_key, peer.ip, peer.port)).collect();
        let places = newest_first(here, &self.places);
        if places != self.places {
            self.places = places;
            let text: String = self.places.iter().map(line_of).collect();
            if let Err(error) = write_atomic(&self.path, text.as_bytes()) {
                halt::say(&format!("E\tpeers\t{}: {}", self.path, error));
            }
        }
    }
}

struct Line {
    node: Node,
    known: Known,
    tell: Box<dyn Fn(Found) + Send>,
    on_the_way: Arc<AtomicUsize>,
    quest: Option<(B256, BlockFetch)>,
    next_id: u64,
    ready: usize,
    serving: Option<Serving>,
    crew: Option<Crew>,
    gossip: Option<Gossip>,
    mates: keyed::HashMap<u64, Mate>,
    held_at: u64,
    told_at: u64,
}

struct Mate {
    client: String,
    version: u64,
    offered: u64,
    since: Option<u64>,
}

const HELD_EVERY_MS: u64 = 600_000;
const TOLD_EVERY_MS: u64 = 1_000;

fn client_of(id: &[u8]) -> String {
    let text: String = id.iter().take(48).map(|byte| if byte.is_ascii_alphanumeric() || b"/.-_".contains(byte) { *byte as char } else { '_' }).collect();
    let mut parts = text.split('/');
    match (parts.next(), parts.next()) {
        (Some(name), Some(version)) => format!("{}/{}", name, version),
        _ => text,
    }
}

fn reason_of(reason: &elnet::DropReason) -> &'static str {
    match reason {
        elnet::DropReason::Remote(_) | elnet::DropReason::Closed => "peer_left",
        elnet::DropReason::Timeout => "timeout",
        elnet::DropReason::Flood => "flood",
        elnet::DropReason::Stalled => "stalled",
        elnet::DropReason::Useless | elnet::DropReason::Apart => "useless",
        elnet::DropReason::Shutdown => "shutdown",
        elnet::DropReason::WrongNetwork | elnet::DropReason::WrongGenesis | elnet::DropReason::BadStatus => "other_chain",
        _ => "fault",
    }
}

impl Line {
    fn obey(&mut self, order: Order) {
        match order {
            Order::Fetch { target, known, lowest } => {
                if let Some((_, old)) = self.quest.take() {
                    self.next_id = old.next_id();
                }
                self.quest = Some((target, BlockFetch::new(target, known, lowest, self.next_id)));
            }
            Order::Forget => {
                if let Some((_, old)) = self.quest.take() {
                    self.next_id = old.next_id();
                }
            }
            Order::Head { number, hash, time } => {
                self.node.set_head(number, hash, time);
                if let Some(serving) = &self.serving {
                    self.node.set_range(serving.blocks().earliest().unwrap_or(number).min(number));
                }
            }
        }
    }

    fn serve(&mut self) {
        for ask in self.node.take_asks() {
            if self.gossip.as_mut().is_some_and(|gossip| gossip.takes(&mut self.node, &ask)) {
                continue;
            }
            match &self.crew {
                Some(crew) if ask.ticket != 0 => crew.give(ask),
                _ if ask.ticket != 0 => {
                    let mut packed = Vec::new();
                    elnet::serve::pack_literal(crate::serve::nothing(ask.snap, ask.code, ask.version, &ask.data).as_slice(), &mut packed);
                    let _ = self.node.answer(ask.peer, ask.ticket, ask.snap, ask.code + 1, packed.as_slice(), elnet::Cost { reads: 0, micros: 0 });
                }
                _ => {}
            }
        }
        if let Some(gossip) = &self.gossip {
            crate::metrics::gossiped(&gossip.tally, &gossip.counts(), gossip.waiting());
        }
        let Some(crew) = &self.crew else { return };
        for done in crew.take() {
            if let (true, Some(kind)) = (done.empty, done.kind) {
                crate::metrics::nothing_held(kind);
            }
            let _ = self.node.answer(done.peer, done.ticket, done.snap, done.code, done.packed.as_slice(), done.cost);
        }
        crate::metrics::served(&self.node.served());
    }

    fn hear(&mut self) {
        let now = now_ns() / 1_000_000;
        for event in self.node.take_events() {
            match &event {
                Event::Hello { peer, client_id, version, .. } => {
                    let _ = self.mates.insert(*peer, Mate { client: client_of(client_id), version: *version, offered: self.node.peers().iter().find(|known| known.id == *peer).map_or(0, |known| known.offered), since: None });
                }
                Event::Ready { peer } => {
                    if let Some(mate) = self.mates.get_mut(peer) {
                        mate.since = Some(now);
                    }
                }
                Event::Dropped { peer, reason, .. } => {
                    if let Some(Mate { client, version, offered, since: Some(since) }) = self.mates.remove(peer) {
                        crate::metrics::peer_left(reason_of(reason));
                        println!("I\tpeer\tleft\t{}\teth={}of{}\theld_s={}\t{}\t{:?}", client, version, offered, (now - since) / 1000, reason_of(reason), reason);
                    }
                }
                _ => {}
            }
            if let (Event::Dropped { peer, .. }, Some((_, quest))) = (event, &mut self.quest) {
                quest.lost(peer);
            }
        }
        if now >= self.told_at + TOLD_EVERY_MS {
            self.told_at = now;
            crate::metrics::line(&self.node.stats());
        }
        if now >= self.held_at + HELD_EVERY_MS {
            self.held_at = now;
            let held: Vec<String> = self.mates.values().filter_map(|mate| mate.since.map(|since| format!("{}:{}of{}:{}", mate.client, mate.version, mate.offered, (now - since) / 1000))).collect();
            if !held.is_empty() {
                println!("I\tpeers\theld\t{}", held.join(","));
            }
        }
        for reply in self.node.take_replies() {
            if !reply.snap && (reply.code == ethwire::message::POOLED_TRANSACTIONS || reply.code == ethwire::message::CELLS) {
                if let Some(gossip) = &mut self.gossip {
                    gossip.reply(&mut self.node, reply.peer, reply.code, &reply.data);
                }
                continue;
            }
            let Some((_, quest)) = &mut self.quest else { continue };
            if !reply.snap && quest.hear(reply.peer, reply.code, &reply.data) == Heard::Lie {
                quest.lost(reply.peer);
                self.node.drop_peer(reply.peer, true);
            }
        }
    }

    fn step(&mut self) {
        let now = now_ns() / 1_000_000;
        let seen: Vec<Seen> = self.node.peers().iter().filter(|peer| peer.ready).map(|peer| Seen { id: peer.id, version: peer.version }).collect();
        if seen.len() != self.ready {
            self.ready = seen.len();
            (self.tell)(Found::Peers(self.ready));
        }
        if let Some(gossip) = &mut self.gossip {
            let ready: Vec<(u64, u64)> = seen.iter().map(|peer| (peer.id, peer.version)).collect();
            gossip.step(&mut self.node, &ready, now);
        }
        let Some((target, quest)) = &mut self.quest else { return };
        for peer in quest.late(now) {
            quest.lost(peer);
            self.node.drop_peer(peer, false);
        }
        for ask in quest.asks(&seen, now) {
            if !self.node.request(ask.peer, false, ask.code, &ask.data) {
                quest.lost(ask.peer);
            }
        }
        let room = MOST_ON_THE_WAY.saturating_sub(self.on_the_way.load(Ordering::Acquire));
        let blocks = quest.take(room);
        if !blocks.is_empty() {
            let _ = self.on_the_way.fetch_add(blocks.len(), Ordering::AcqRel);
            (self.tell)(Found::Blocks(blocks));
        }
        if quest.fate() != Fate::Going {
            let (target, fate) = (*target, quest.fate());
            self.next_id = quest.next_id();
            self.quest = None;
            (self.tell)(Found::End(target, fate));
        }
    }
}

impl Peers {
    pub fn start(mut settings: Settings, tell: Box<dyn Fn(Found) + Send>) -> Result<Peers, String> {
        if settings.serving.is_some() {
            let limits = elnet::Limits::of(settings.serve_mbit.max(1), settings.serve_threads.max(1) as u64);
            settings.config.serve = Some(limits.shared_by(settings.config.max_peers));
        }
        settings.config.pool = settings.pool.is_some();
        let seed = u64::from_le_bytes(settings.config.seed[..8].try_into().unwrap_or([0; 8]));
        let mut node = Node::new(settings.config).map_err(|error| format!("--p2p-port: {:?}", error))?;
        println!("I\tp2p\tlistening\t{}\t{}", hex(node.public_key()), node.tcp_port());
        let known = Known::offered(&settings.directory, &mut node);
        let crew = match &settings.serving {
            Some(serving) => {
                let head = serving.sight();
                node.set_head(head.number, head.hash, head.time);
                node.set_range(serving.blocks().earliest().unwrap_or(head.number).min(head.number));
                Some(Crew::start(serving.clone(), settings.serve_threads, Sizes::usual(), node.waker())?)
            }
            None => None,
        };
        for contact in settings.bootnodes {
            node.add_bootnode(contact);
        }
        for (key, ip, port) in settings.known {
            let _ = node.add_peer(&key, ip, port);
        }
        let (orders, inbox): (Sender<Order>, Receiver<Order>) = channel();
        let (stopping, on_the_way) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
        let told = Arc::clone(&stopping);
        let mut line = Line { node, known, tell, on_the_way: Arc::clone(&on_the_way), quest: None, next_id: elnet::node::FIRST_RELAYED_ID, ready: 0, serving: settings.serving, crew, gossip: settings.pool.map(|pool| Gossip::new(pool, seed)), mates: keyed::HashMap::default(), held_at: now_ns() / 1_000_000, told_at: 0 };
        let thread = std::thread::Builder::new()
            .name(String::from("peers"))
            .spawn(move || {
                while !told.load(Ordering::Acquire) {
                    while let Ok(order) = inbox.try_recv() {
                        line.obey(order);
                    }
                    if line.node.poll(POLL_MS).is_err() {
                        std::thread::sleep(std::time::Duration::from_millis(POLL_MS as u64));
                    }
                    line.hear();
                    line.serve();
                    line.step();
                    line.known.see(&line.node, now_ns() / 1_000_000);
                }
                if let Some(crew) = &mut line.crew {
                    crew.stop();
                }
            })
            .map_err(|error| format!("peers thread {}", error))?;
        Ok(Peers { orders, stopping, on_the_way, thread: Some(thread) })
    }

    pub fn order(&self, order: Order) {
        let _ = self.orders.send(order);
    }

    pub fn taken(&self, blocks: usize) {
        let _ = self.on_the_way.fetch_sub(blocks, Ordering::AcqRel);
    }

    pub fn stop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_that_are_here_come_first_and_the_list_survives_its_file() {
        let keys: Vec<[u8; 64]> = elnet::networks::MAINNET_BOOTNODES.iter().filter_map(|text| discv5::Contact::from_enode(text)).map(|contact| contact.public_key).collect();
        let [a, b, c, ..] = keys.as_slice() else { panic!("three bootnodes") };
        let (a, b, c) = ((*a, [10, 0, 0, 1], 30_303), (*b, [10, 0, 0, 2], 30_304), (*c, [10, 0, 0, 3], 1));
        let moved = (b.0, [10, 9, 9, 9], 7);
        let second = newest_first(vec![c, moved], &[a, b]);
        assert_eq!(second, [c, moved, a]);
        let text: String = second.iter().map(line_of).collect();
        assert_eq!(places_in(&format!("not a peer\n{}", text)), second);
        let place = |of: u8| ([of; 64], [10, 0, 0, of], 30_303 + of as u16);
        let many = newest_first((0..100).map(place).collect(), &(50..200).map(place).collect::<Vec<_>>());
        assert_eq!((many.len(), many[99], many[100]), (MOST_KNOWN, place(99), place(100)));
    }
}
