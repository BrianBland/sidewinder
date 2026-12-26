use crate::connection::ConnEvent;
use crate::record::Chain;
use crate::swarm;
use crate::swarm::Limits;
use crate::swarm::Machine;
use crate::swarm::Swarm;
use discv5::Datagram;
use discv5::Endpoint;
use discv5::Enr;
use gossipsub::PublishError;
use gossipsub::Validation;
use multiaddr::PeerId;
use payload::Envelope;
use payload::Version;

pub use crate::swarm::summarize;
pub use crate::swarm::Action;
pub use crate::swarm::CloseReason;
pub use crate::swarm::Now;
pub use crate::swarm::RpcSummary;
pub use crate::swarm::Stats;
pub use crate::swarm::AGENT;

const MAX_BLOCKS_PER_HEIGHT: usize = 5;
const MAX_HEIGHTS: usize = 256;
pub const BASE_SEPOLIA_CHAIN_ID: u64 = 84532;
pub const BASE_SEPOLIA_UNSAFE_BLOCK_SIGNER: [u8; 20] = [
    0xb8, 0x30, 0xb9, 0x9c, 0x95, 0xea, 0x32, 0x30, 0x00, 0x39, 0x62, 0x4c, 0xb5, 0x67, 0xd3, 0x24, 0xd4, 0xb1, 0xd8, 0x3c,
];

#[derive(Clone)]
pub struct Config {
    pub chain_id: u64,
    pub unsafe_signer: [u8; 20],
    pub versions: Vec<Version>,
    pub bootnodes: Vec<Enr>,
    pub discovery: bool,
    pub target_peers: usize,
    pub max_peers: usize,
    pub max_dials: usize,
    pub dial_timeout_ms: u64,
    pub handshake_timeout_ms: u64,
    pub redial_backoff_ms: u64,
    pub full_redial_ms: u64,
    pub full_backoff_cap_ms: u64,
    pub dial_interval_ms: u64,
    pub full_high_water: usize,
    pub full_low_water: usize,
    pub max_backoff_ms: u64,
    pub stable_connection_ms: u64,
    pub lookup_interval_ms: u64,
    pub idle_lookup_interval_ms: u64,
    pub max_block_age_seconds: u64,
    pub max_block_future_seconds: u64,
    pub gossip: gossipsub::Config,
    pub trace_rpc: bool,
    pub relay: bool,
    pub advertise_tcp_port: Option<u16>,
}

impl Config {
    pub fn base_mainnet() -> Config {
        let mut versions: Vec<Version> = Vec::new();
        versions.push(Version::V4);
        Config {
            chain_id: payload::BASE_MAINNET_CHAIN_ID,
            unsafe_signer: payload::BASE_MAINNET_UNSAFE_BLOCK_SIGNER,
            versions: versions,
            bootnodes: crate::bootnodes::parse(&crate::bootnodes::BASE_MAINNET),
            discovery: true,
            target_peers: 30,
            max_peers: 40,
            max_dials: 8,
            dial_timeout_ms: 8_000,
            handshake_timeout_ms: 15_000,
            redial_backoff_ms: 120_000,
            full_redial_ms: 45_000,
            full_backoff_cap_ms: 900_000,
            dial_interval_ms: 1_000,
            full_high_water: 12,
            full_low_water: 8,
            max_backoff_ms: 3_600_000,
            stable_connection_ms: 30_000,
            lookup_interval_ms: 2_000,
            idle_lookup_interval_ms: 60_000,
            max_block_age_seconds: 60,
            max_block_future_seconds: 5,
            gossip: gossipsub::Config::OP_STACK,
            trace_rpc: false,
            relay: true,
            advertise_tcp_port: None,
        }
    }

    pub fn base_sepolia() -> Config {
        let mut config = Config::base_mainnet();
        config.chain_id = BASE_SEPOLIA_CHAIN_ID;
        config.unsafe_signer = BASE_SEPOLIA_UNSAFE_BLOCK_SIGNER;
        config.bootnodes = crate::bootnodes::parse(&crate::bootnodes::BASE_SEPOLIA);
        config
    }

    pub fn limits(&self) -> Limits {
        Limits {
            chain: Chain::OpStack(self.chain_id),
            bootnodes: self.bootnodes.clone(),
            discovery: self.discovery,
            target_peers: self.target_peers,
            max_peers: self.max_peers,
            max_dials: self.max_dials,
            dial_timeout_ms: self.dial_timeout_ms,
            handshake_timeout_ms: self.handshake_timeout_ms,
            redial_backoff_ms: self.redial_backoff_ms,
            full_redial_ms: self.full_redial_ms,
            full_backoff_cap_ms: self.full_backoff_cap_ms,
            dial_interval_ms: self.dial_interval_ms,
            full_high_water: self.full_high_water,
            full_low_water: self.full_low_water,
            max_backoff_ms: self.max_backoff_ms,
            stable_connection_ms: self.stable_connection_ms,
            lonely_lookup_interval_ms: self.lookup_interval_ms,
            lookup_interval_ms: self.lookup_interval_ms,
            max_lookups: 3,
            idle_lookup_interval_ms: self.idle_lookup_interval_ms,
            gossip: self.gossip,
            trace_rpc: self.trace_rpc,
            advertise_tcp_port: self.advertise_tcp_port,
            served: &[],
            most_gossip_backlog: crate::connection::MAX_BACKLOG_BYTES,
            heavy_first: false,
            least_per_sync_net: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgnoreReason {
    TooOld,
    TooNew,
    Repeated,
    TooManyAtHeight,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub conn: u64,
    pub version: Version,
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
    pub millis_part: Option<u16>,
    pub transaction_count: usize,
    pub gas_used: u64,
    pub received_wall_ms: u64,
    pub timely: bool,
    pub envelope: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    PeerConnected { conn: u64, peer: PeerId, ip: [u8; 4], port: u16, outbound: bool },
    PeerGossipReady { conn: u64, legacy: bool },
    PeerIdentified { conn: u64, agent: Vec<u8>, gossip: bool },
    PeerClosed { conn: u64, reason: CloseReason, established: bool, received_bytes: u64 },
    Block(Block),
    Rejected { conn: u64, error: payload::Error },
    Ignored { conn: u64, reason: IgnoreReason },
    RpcTrace { conn: u64, inbound: bool, summary: RpcSummary },
    ExternalAddress { ip: [u8; 4], udp_port: u16, advertised: bool },
}

struct Height {
    number: u64,
    hashes: Vec<[u8; 32]>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Accept(Block),
    Keep(Block),
    Reject(payload::Error),
    Ignore(IgnoreReason),
}

pub struct Node {
    config: Config,
    swarm: Swarm,
    topics: Vec<Vec<u8>>,
    heights: Vec<Height>,
    newest_signed: u64,
    events: Vec<Event>,
}

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

pub fn base_time_millis_part(envelope: &Envelope) -> Option<u16> {
    let raw = match envelope.payload.transaction(1) {
        Some(raw) => raw,
        None => return None,
    };
    let transaction = match types::decode(raw) {
        Ok(transaction) => transaction,
        Err(_) => return None,
    };
    if !transaction.is_deposit() {
        return None;
    }
    match chainspec::decode_base_time_calldata(transaction.input()) {
        Ok(millis) => Some(millis),
        Err(_) => None,
    }
}

impl Node {
    pub fn new(config: Config, seed: &[u8; 32]) -> Option<Node> {
        let mut swarm = Swarm::new(config.limits(), seed)?;
        let mut topics: Vec<Vec<u8>> = Vec::new();
        let mut index: usize = 0;
        while index < config.versions.len() {
            let mut name: Vec<u8> = Vec::new();
            payload::topic(config.versions[index], config.chain_id, &mut name);
            swarm.subscribe(name.as_slice(), 0);
            topics.push(name);
            index += 1;
        }
        Some(Node { config: config, swarm: swarm, topics: topics, heights: Vec::new(), newest_signed: 0, events: Vec::new() })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn local_peer(&self) -> PeerId {
        self.swarm.local_peer()
    }

    pub fn local_record(&self) -> &Enr {
        self.swarm.local_record()
    }

    pub fn stats(&self) -> Stats {
        self.swarm.stats
    }

    pub fn topic(&self, index: usize) -> &[u8] {
        self.topics[index].as_slice()
    }

    pub fn topic_count(&self) -> usize {
        self.topics.len()
    }

    pub fn mesh_size(&self, topic: &[u8]) -> usize {
        self.swarm.mesh_size(topic)
    }

    pub fn connection_count(&self) -> usize {
        self.swarm.connection_count()
    }

    pub fn established_count(&self) -> usize {
        self.swarm.established_count()
    }

    pub fn candidate_count(&self) -> usize {
        self.swarm.candidate_count()
    }

    pub fn discovery_table_len(&self) -> usize {
        self.swarm.discovery_table_len()
    }

    pub fn add_record(&mut self, enr: &Enr) -> bool {
        self.swarm.add_record(enr)
    }

    pub fn add_static_peer(&mut self, peer: Option<PeerId>, ip: [u8; 4], port: u16) {
        self.swarm.add_static_peer(peer, ip, port);
    }

    fn collect(&mut self) {
        let fresh = self.swarm.take_events();
        let mut index: usize = 0;
        while index < fresh.len() {
            self.events.push(match &fresh[index] {
                swarm::Event::PeerConnected { conn, peer, ip, port, outbound } => {
                    Event::PeerConnected { conn: *conn, peer: *peer, ip: *ip, port: *port, outbound: *outbound }
                }
                swarm::Event::PeerGossipReady { conn, legacy } => Event::PeerGossipReady { conn: *conn, legacy: *legacy },
                swarm::Event::PeerIdentified { conn, agent, gossip } => {
                    Event::PeerIdentified { conn: *conn, agent: agent.clone(), gossip: *gossip }
                }
                swarm::Event::PeerClosed { conn, reason, established, received_bytes } => {
                    Event::PeerClosed { conn: *conn, reason: *reason, established: *established, received_bytes: *received_bytes }
                }
                swarm::Event::RpcTrace { conn, inbound, summary } => {
                    Event::RpcTrace { conn: *conn, inbound: *inbound, summary: *summary }
                }
                swarm::Event::ExternalAddress { ip, udp_port, advertised } => {
                    Event::ExternalAddress { ip: *ip, udp_port: *udp_port, advertised: *advertised }
                }
            });
            index += 1;
        }
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        self.collect();
        core::mem::replace(&mut self.events, Vec::new())
    }

    fn on_rpc(&mut self, conn: u64, body: &[u8], now: Now) {
        let rpc = match self.swarm.read_rpc(conn, body, now) {
            Some(rpc) => rpc,
            None => return,
        };
        let mut index: usize = 0;
        while index < rpc.events.len() {
            match rpc.events[index] {
                gossipsub::Event::Message { peer, index: position, id } => {
                    self.swarm.stats.fresh_messages += 1;
                    let message = rpc.view.messages[position];
                    let topic: &[u8] = match message.topic {
                        Some(span) => span.of(body),
                        None => &[],
                    };
                    let data = message.data.of(body);
                    let verdict = self.validate(peer, topic, rpc.valid[position], rpc.plains[position].as_slice(), now);
                    self.collect();
                    let outcome = match verdict {
                        Verdict::Accept(block) => {
                            self.swarm.stats.accepted += 1;
                            self.events.push(Event::Block(block));
                            if self.config.relay { Validation::Accept } else { Validation::Ignore }
                        }
                        Verdict::Keep(block) => {
                            self.swarm.stats.untimely += 1;
                            self.events.push(Event::Block(block));
                            Validation::Ignore
                        }
                        Verdict::Reject(error) => {
                            self.swarm.stats.rejected += 1;
                            self.events.push(Event::Rejected { conn: peer, error: error });
                            Validation::Reject
                        }
                        Verdict::Ignore(reason) => {
                            self.swarm.stats.ignored += 1;
                            self.events.push(Event::Ignored { conn: peer, reason: reason });
                            Validation::Ignore
                        }
                    };
                    self.swarm.report(&id, topic, data, outcome, now);
                }
                _ => {}
            }
            index += 1;
        }
        self.swarm.apply_penalties(rpc.events.as_slice(), now);
    }

    fn heard(&self, number: u64, hash: &[u8; 32]) -> Option<IgnoreReason> {
        let mut index: usize = 0;
        while index < self.heights.len() {
            if self.heights[index].number == number {
                let hashes = &self.heights[index].hashes;
                let mut at: usize = 0;
                while at < hashes.len() {
                    if hashes[at] == *hash {
                        return Some(IgnoreReason::Repeated);
                    }
                    at += 1;
                }
                return if hashes.len() >= MAX_BLOCKS_PER_HEIGHT { Some(IgnoreReason::TooManyAtHeight) } else { None };
            }
            index += 1;
        }
        None
    }

    fn remember(&mut self, number: u64, hash: [u8; 32]) {
        let mut index: usize = 0;
        while index < self.heights.len() {
            if self.heights[index].number == number {
                self.heights[index].hashes.push(hash);
                return;
            }
            index += 1;
        }
        if self.heights.len() >= MAX_HEIGHTS {
            self.heights.remove(0);
        }
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        hashes.push(hash);
        self.heights.push(Height { number: number, hashes: hashes });
    }

    pub(crate) fn validate(&mut self, conn: u64, topic: &[u8], decompressed: bool, plain: &[u8], now: Now) -> Verdict {
        let mut version: Option<Version> = None;
        let mut index: usize = 0;
        while index < self.topics.len() {
            if same_bytes(self.topics[index].as_slice(), topic) {
                version = Some(self.config.versions[index]);
            }
            index += 1;
        }
        let version = match version {
            Some(version) => version,
            None => return Verdict::Reject(payload::Error::EnvelopeTooShort),
        };
        if !decompressed {
            return Verdict::Reject(payload::Error::DecompressedTooLarge);
        }
        let envelope = match Envelope::decode(version, plain) {
            Ok(envelope) => envelope,
            Err(error) => return Verdict::Reject(error),
        };
        let timestamp = envelope.payload.timestamp();
        let wall_seconds = now.wall_ms / 1000;
        let number = envelope.payload.block_number();
        let hash = envelope.payload.block_hash();
        match self.heard(number, &hash) {
            Some(reason) => return Verdict::Ignore(reason),
            None => {}
        }
        let too_old = timestamp.saturating_add(self.config.max_block_age_seconds) < wall_seconds;
        let too_new = timestamp > wall_seconds.saturating_add(self.config.max_block_future_seconds);
        if (too_old || too_new) && timestamp <= self.newest_signed {
            return Verdict::Ignore(if too_old { IgnoreReason::TooOld } else { IgnoreReason::TooNew });
        }
        let da_footprint_active = match chainspec::chain_config_by_id(self.config.chain_id) {
            Some(chain) => chain.is_feature_active(chainspec::Feature::DaFootprint, timestamp),
            None => true,
        };
        match envelope.validate(self.config.chain_id, &self.config.unsafe_signer, da_footprint_active) {
            Ok(()) => {}
            Err(error) => return Verdict::Reject(error),
        }
        let mut copy: Vec<u8> = Vec::with_capacity(plain.len());
        copy.extend_from_slice(plain);
        self.remember(number, hash);
        if timestamp > self.newest_signed {
            self.newest_signed = timestamp;
        }
        let timely = !too_old && !too_new;
        let block = Block {
            conn: conn,
            version: version,
            number: number,
            hash: hash,
            parent_hash: envelope.payload.parent_hash(),
            timestamp: timestamp,
            millis_part: base_time_millis_part(&envelope),
            transaction_count: envelope.payload.transaction_count(),
            gas_used: envelope.payload.gas_used(),
            received_wall_ms: now.wall_ms,
            timely: timely,
            envelope: copy,
        };
        if timely { Verdict::Accept(block) } else { Verdict::Keep(block) }
    }

    pub fn publish(&mut self, topic: &[u8], compressed: &[u8], now: Now) -> Result<usize, PublishError> {
        let mut plain: Vec<u8> = Vec::new();
        let (id, _) = gossipsub::op_stack::message_id(topic, compressed, &mut plain);
        self.swarm.publish(topic, compressed, &id, now)
    }

    pub fn set_advertised(&mut self, ip: [u8; 4], udp_port: u16, tcp_port: u16) -> bool {
        self.swarm.set_advertised(ip, udp_port, tcp_port)
    }

    pub fn tick(&mut self, now: Now) {
        self.swarm.tick(now);
    }

    pub fn handle_datagram(&mut self, from: Endpoint, bytes: &[u8], now: Now) {
        self.swarm.handle_datagram(from, bytes, now);
    }

    pub fn accept(&mut self, ip: [u8; 4], port: u16, now: Now) -> Option<u64> {
        self.swarm.accept(ip, port, now)
    }

    pub fn take_actions(&mut self) -> Vec<Action> {
        self.swarm.take_actions()
    }

    pub fn handle_stream(&mut self, conn: u64, bytes: &[u8], now: Now) {
        let events = self.swarm.receive(conn, bytes);
        let mut index: usize = 0;
        while index < events.len() {
            match &events[index] {
                ConnEvent::Rpc { body } => self.on_rpc(conn, body.as_slice(), now),
                other => self.swarm.on_connection(conn, other, now),
            }
            index += 1;
        }
        self.swarm.route_gossip();
    }
}

impl Machine for Node {
    fn swarm(&mut self) -> &mut Swarm {
        &mut self.swarm
    }

    fn step(&mut self, now: Now) {
        self.tick(now);
    }

    fn on_stream(&mut self, conn: u64, bytes: &[u8], now: Now) {
        self.handle_stream(conn, bytes, now);
    }
}
