use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, TryRecvError};
use std::sync::Arc;

use keyed::HashMap;
use evm::B256;

use crate::halt::{self, OrStop};
use crate::run::{beside, bytes_of, hex, now_ns, random, write_atomic};
use crate::worker::Worker;
use crate::{metrics, options};

const TICK_MS: i32 = 20;
const MOST_WORDS: usize = 256;
pub const VERDICT_NS: u64 = 1_000_000;
const REPORT_EVERY_NS: u64 = 5_000_000_000;

pub enum Word {
    Heard(clnet::Block),
    Signed(B256),
    Refused(B256),
}

pub struct Gossip {
    words: Receiver<Word>,
    bell: Arc<front::Bell>,
    peers: Arc<AtomicUsize>,
    worker: Worker,
}

impl Gossip {
    pub fn start(base: &options::Base, chain: &chainspec::ChainConfig) -> Self {
        let (sender, words) = sync_channel(MOST_WORDS);
        let bell = Arc::new(front::Bell::new().or_stop("gossip bell"));
        let peers = Arc::new(AtomicUsize::new(0));
        let mut ear = Ear::open(base, chain);
        let (told, count) = (Arc::clone(&bell), Arc::clone(&peers));
        let worker = Worker::start("gossip", move |stopping| {
            while !stopping.load(Ordering::Acquire) {
                ear.listen(|word| {
                    if sender.send(word).is_ok() {
                        told.ring();
                    }
                });
                count.store(ear.reactor.node().swarm.established_count(), Ordering::Relaxed);
            }
            ear.save();
        });
        Self { words, bell, peers, worker: worker.or_stop("gossip thread") }
    }

    pub fn watched(&self) -> Vec<[u8; sys::net::POLLFD_SIZE]> {
        vec![sys::net::pollfd(self.bell.fd(), sys::numbers::POLLIN)]
    }

    pub fn next(&mut self, within_ns: u64) -> Option<Word> {
        let until = now_ns() + within_ns;
        self.bell.quiet();
        loop {
            match self.words.try_recv() {
                Ok(word) => return Some(word),
                Err(TryRecvError::Disconnected) => halt::stop("the gossip thread ended"),
                Err(TryRecvError::Empty) if now_ns() >= until => return None,
                Err(TryRecvError::Empty) => std::hint::spin_loop(),
            }
        }
    }

    pub fn peers(&self) -> usize {
        self.peers.load(Ordering::Relaxed)
    }

    pub fn stop(self) {
        let Self { words, mut worker, .. } = self;
        drop(words);
        worker.stop();
    }
}

struct Ear {
    reactor: clnet::reactor::Reactor,
    book: Book,
    path: String,
    connections: HashMap<u64, (Place, clnet::PeerId)>,
    agents: HashMap<u64, String>,
    clock_doubted_at: Option<u64>,
    reported_at: u64,
    saved_at: u64,
    received: u64,
}

impl Ear {
    fn open(base: &options::Base, chain: &chainspec::ChainConfig) -> Self {
        let signer = base.tuning.unsafe_signer.or(chain.unsafe_block_signer).or_stop("no signer of this chain's blocks is known: --unsafe-signer names it");
        let mut config = match chain.chain_id {
            elnet::networks::BASE_SEPOLIA_CHAIN_ID => clnet::Config::base_sepolia(),
            payload::BASE_MAINNET_CHAIN_ID => clnet::Config::base_mainnet(),
            other => clnet::Config::new(other, signer, Vec::new()),
        };
        config.unsafe_signer = signer;
        let mut cl = clnet::Node::new(config, &random()).or_stop("consensus peers");
        for peer in &base.tuning.cl_peers {
            cl.swarm.add_static_peer(None, peer.ip().octets(), peer.port());
        }
        let path = beside(&base.shared.home, "clbook");
        let book = book_load(&path);
        let ranked = book_ranked(&book);
        for ((ip, port), peer, _) in &ranked {
            cl.swarm.add_static_peer(Some(*peer), *ip, *port);
        }
        println!("I	cl_book	loaded={}", ranked.len());
        let reactor = clnet::reactor::Reactor::new(cl, ([0, 0, 0, 0], 0), None).or_stop("consensus sockets");
        Self { reactor, book, path, connections: HashMap::default(), agents: HashMap::default(), clock_doubted_at: None, reported_at: now_ns(), saved_at: 0, received: 0 }
    }

    fn listen(&mut self, mut tell: impl FnMut(Word)) {
        self.reactor.run_once(TICK_MS);
        while let Some(doubtful) = self.reactor.node_mut().next_heard() {
            let hash = doubtful.block.hash;
            tell(Word::Heard(doubtful.block.clone()));
            let signed = self.reactor.node().check_signer(&doubtful.block);
            tell(if signed.is_ok() { Word::Signed(hash) } else { Word::Refused(hash) });
            self.reactor.node_mut().judge(&doubtful, signed);
        }
        for event in self.reactor.take_events() {
            self.event(event);
        }
        let now = now_ns();
        if now - self.reported_at >= REPORT_EVERY_NS {
            self.reported_at = now;
            self.report(now);
        }
    }

    fn event(&mut self, event: clnet::Event) {
        match event {
            clnet::Event::Peer(clnet::swarm::Event::PeerClosed { conn, reason, established, received_bytes }) => {
                if let (true, Some(agent)) = (established, self.agents.remove(&conn)) {
                    println!("I	cl_closed	{}	{:?}	received={}	agent={}", conn, reason, received_bytes, agent);
                }
                self.connections.remove(&conn);
            }
            clnet::Event::Peer(clnet::swarm::Event::PeerConnected { conn, peer, ip, port, outbound }) => {
                self.agents.insert(conn, String::new());
                if outbound {
                    self.connections.insert(conn, ((ip, port), peer));
                }
            }
            clnet::Event::Peer(clnet::swarm::Event::PeerIdentified { conn, agent, gossip }) => {
                self.agents.insert(conn, format!("{}{}", String::from_utf8_lossy(&agent), if gossip { "" } else { " nogossip" }));
            }
            clnet::Event::Block(block) => {
                self.received += 1;
                self.note_clock(&block);
                if let Some((key, peer)) = self.connections.get(&block.conn) {
                    let entry = self.book.entry(*key).or_insert((*peer, 0));
                    entry.0 = *peer;
                    entry.1 += 1;
                }
            }
            clnet::Event::Rejected { .. } | clnet::Event::Ignored { .. } => {}
        }
    }

    fn note_clock(&mut self, block: &clnet::Block) {
        let now = now_ns();
        if block.timely || self.clock_doubted_at.is_some_and(|at| now - at <= 60_000_000_000) {
            return;
        }
        self.clock_doubted_at = Some(now);
        let apart = block.timestamp as i128 - block.received_wall_ms as i128 / 1000;
        news!("E	clock	signed block {} is {} s {} this machine's clock: the clock is wrong, or a peer replays old blocks", block.number, apart.unsigned_abs(), if apart < 0 { "behind" } else { "ahead of" });
    }

    fn report(&mut self, now: u64) {
        let node = &self.reactor.node().swarm;
        let stats = node.stats();
        metrics::gossip(node.established_count(), self.received);
        if !self.path.is_empty() && now.saturating_sub(self.saved_at) >= 60_000_000_000 {
            self.saved_at = now;
            self.save();
        }
        println!("C	gossip={}	cl_established={}	cl_conns={}	messages={}	fresh={}	accepted={}	closed={}	dials={}	dial_fail={}", self.received, node.established_count(), node.connection_count(), stats.messages, stats.fresh_messages, stats.accepted, stats.closed_established, stats.dials, stats.dial_failures);
    }

    fn save(&self) {
        book_save(&self.path, &self.book);
    }
}

type Place = ([u8; 4], u16);
type Book = HashMap<Place, (clnet::PeerId, u64)>;

fn book_load(path: &str) -> Book {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines().filter_map(known_peer).map(|(place, peer, score)| (place, (peer, score / 2))).collect()
}

fn book_ranked(book: &Book) -> Vec<(Place, clnet::PeerId, u64)> {
    let mut ranked: Vec<(Place, clnet::PeerId, u64)> = book.iter().map(|(key, value)| (*key, value.0, value.1)).collect();
    ranked.sort_by(|left, right| right.2.cmp(&left.2).then(left.0.cmp(&right.0)));
    ranked.truncate(32);
    ranked
}

fn book_save(path: &str, book: &Book) {
    let mut text = String::new();
    for ((ip, port), peer, score) in book_ranked(book) {
        if score > 0 {
            text.push_str(&format!("{}.{}.{}.{} {} {} {}\n", ip[0], ip[1], ip[2], ip[3], port, hex(&peer.0), score));
        }
    }
    let _ = write_atomic(path, text.as_bytes());
}

fn known_peer(line: &str) -> Option<(Place, clnet::PeerId, u64)> {
    let mut fields = line.split(' ');
    let (address, port, raw, score) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?);
    if fields.next().is_some() {
        return None;
    }
    let peer = clnet::PeerId(bytes_of(raw)?.try_into().ok()?);
    Some(((address.parse::<std::net::Ipv4Addr>().ok()?.octets(), port.parse().ok()?), peer, score.parse().ok()?))
}
