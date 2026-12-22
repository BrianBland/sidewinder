use crate::connection::ConnEvent;
use crate::connection::Connection;
use crate::connection::Failure;
use crate::connection::Keys;
use crate::record;
use discv5::entropy::Entropy;
use discv5::Contact;
use discv5::Datagram;
use discv5::Discv5;
use discv5::Endpoint;
use discv5::Enr;
use gossipsub::MessageId;
use gossipsub::PeerKind;
use gossipsub::PublishError;
use gossipsub::Router;
use gossipsub::Validation;
use multiaddr::PeerId;
use payload::Envelope;
use payload::Version;

pub const AGENT: &[u8] = b"sidewinder/0.0.0";
const MAX_CANDIDATES: usize = 4096;
const MAX_CANDIDATES_PER_RANGE: usize = 64;
const MAX_PEERS_PER_RANGE: usize = 4;
const TICK_INTERVAL_MS: u64 = 50;
const MAX_BLOCKS_PER_HEIGHT: usize = 5;
const MAX_HEIGHTS: usize = 256;
const MAX_SESSIONS: usize = 1024;
const MAX_ADDRESS_PROBES: u32 = 4;
pub const BASE_SEPOLIA_CHAIN_ID: u64 = 84532;
pub const BASE_SEPOLIA_UNSAFE_BLOCK_SIGNER: [u8; 20] = [
    0xb8, 0x30, 0xb9, 0x9c, 0x95, 0xea, 0x32, 0x30, 0x00, 0x39, 0x62, 0x4c, 0xb5, 0x67, 0xd3, 0x24, 0xd4, 0xb1, 0xd8, 0x3c,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    pub mono_ms: u64,
    pub wall_ms: u64,
}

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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Dial { conn: u64, ip: [u8; 4], port: u16 },
    Close { conn: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    DialFailed,
    DialTimeout,
    HandshakeTimeout,
    Protocol(Failure),
    RemoteClosed,
    Duplicate,
    SelfDial,
    Penalized,
    MalformedRpc,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpcSummary {
    pub subscriptions: usize,
    pub unsubscriptions: usize,
    pub messages: usize,
    pub ihave_ids: usize,
    pub iwant_ids: usize,
    pub grafts: usize,
    pub prunes: usize,
    pub prune_backoff_seconds: u64,
}

pub fn summarize(view: &gossipsub::RpcView) -> RpcSummary {
    let mut subscriptions: usize = 0;
    let mut index: usize = 0;
    while index < view.subscriptions.len() {
        if view.subscriptions[index].subscribe {
            subscriptions += 1;
        }
        index += 1;
    }
    let mut backoff: u64 = 0;
    index = 0;
    while index < view.prune.len() {
        match view.prune[index].backoff_seconds {
            Some(seconds) => {
                if seconds > backoff {
                    backoff = seconds;
                }
            }
            None => {}
        }
        index += 1;
    }
    RpcSummary {
        subscriptions: subscriptions,
        unsubscriptions: view.subscriptions.len() - subscriptions,
        messages: view.messages.len(),
        ihave_ids: view.ihave_ids.len(),
        iwant_ids: view.iwant_ids.len(),
        grafts: view.graft.len(),
        prunes: view.prune.len(),
        prune_backoff_seconds: backoff,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    pub datagrams_in: u64,
    pub datagrams_out: u64,
    pub records_seen: u64,
    pub candidates: u64,
    pub lookups: u64,
    pub dials: u64,
    pub dial_failures: u64,
    pub handshake_failures: u64,
    pub established: u64,
    pub closed_established: u64,
    pub rpcs: u64,
    pub messages: u64,
    pub fresh_messages: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub ignored: u64,
    pub untimely: u64,
    pub frames_out: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PeerState {
    Dialing,
    Handshaking,
    Established,
}

struct Peer {
    conn: u64,
    state: PeerState,
    connection: Option<Connection>,
    candidate: Option<usize>,
    ip: [u8; 4],
    port: u16,
    outbound: bool,
    started_ms: u64,
    peer: Option<PeerId>,
    received_bytes: u64,
}

struct Candidate {
    node_id: [u8; 32],
    peer: Option<PeerId>,
    ip: [u8; 4],
    port: u16,
    record: Option<Enr>,
    next_dial_ms: u64,
    failures: u32,
    full: u32,
    active: bool,
    queried: bool,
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
    identity_secret: [u8; 32],
    noise_static: [u8; 32],
    local_peer: PeerId,
    entropy: Entropy,
    discovery: Discv5,
    router: Router,
    topics: Vec<Vec<u8>>,
    heights: Vec<Height>,
    newest_signed: u64,
    peers: Vec<Peer>,
    candidates: Vec<Candidate>,
    next_conn: u64,
    actions: Vec<Action>,
    events: Vec<Event>,
    datagrams: Vec<Datagram>,
    stats: Stats,
    started: bool,
    last_tick_ms: u64,
    next_heartbeat_ms: u64,
    next_lookup_ms: u64,
    active_lookups: usize,
    sessions: Vec<[u8; 32]>,
    session_set: keyed::HashSet<[u8; 32]>,
    candidate_ids: keyed::HashMap<[u8; 32], usize>,
    unqueried: Vec<usize>,
    probes: u32,
    external: Option<([u8; 4], u16)>,
    record_seq: u64,
    budget: DialBudget,
    full_paused: bool,
}

pub(crate) fn full_backoff_ms(config: &Config, node_id: &[u8; 32], attempt: u32) -> u64 {
    let mut backoff = config.full_redial_ms;
    let mut doubling: u32 = 1;
    while doubling < attempt && backoff < config.full_backoff_cap_ms {
        backoff = backoff.saturating_mul(2);
        doubling += 1;
    }
    if backoff > config.full_backoff_cap_ms {
        backoff = config.full_backoff_cap_ms;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut index: usize = 0;
    while index < 32 {
        hash = (hash ^ node_id[index] as u64).wrapping_mul(0x0000_0100_0000_01b3);
        index += 1;
    }
    let attempt_bytes = attempt.to_le_bytes();
    index = 0;
    while index < 4 {
        hash = (hash ^ attempt_bytes[index] as u64).wrapping_mul(0x0000_0100_0000_01b3);
        index += 1;
    }
    let spread = backoff / 4 + 1;
    backoff - hash % spread
}

pub(crate) struct DialBudget {
    credit: u64,
    credit_ms: u64,
}

impl DialBudget {
    pub(crate) fn new() -> DialBudget {
        DialBudget { credit: u64::MAX, credit_ms: 0 }
    }

    pub(crate) fn take(&mut self, now_ms: u64, interval_ms: u64, burst: u64) -> bool {
        if interval_ms == 0 {
            return true;
        }
        if self.credit == u64::MAX {
            self.credit = burst;
            self.credit_ms = now_ms;
        }
        if now_ms > self.credit_ms {
            let earned = (now_ms - self.credit_ms) / interval_ms;
            self.credit = self.credit.saturating_add(earned);
            self.credit_ms += earned * interval_ms;
        }
        if self.credit >= burst {
            self.credit = burst;
            self.credit_ms = now_ms;
        }
        if self.credit == 0 {
            return false;
        }
        self.credit -= 1;
        true
    }
}

pub(crate) fn full_dialing_paused(paused: bool, established: usize, high: usize, low: usize) -> bool {
    if established >= high {
        return true;
    }
    if established < low {
        return false;
    }
    paused
}

fn same_range(left: [u8; 4], right: [u8; 4]) -> bool {
    left[0] == right[0] && left[1] == right[1]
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

fn observed_multiaddr(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut components: Vec<multiaddr::Component> = Vec::new();
    components.push(multiaddr::Component::Ip4(ip));
    components.push(multiaddr::Component::Tcp(port));
    let address = multiaddr::Multiaddr { components: components };
    let mut out: Vec<u8> = Vec::new();
    address.encode(&mut out);
    out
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
        let mut entropy = Entropy::new(seed);
        let (identity_secret, public) = entropy.secret_key();
        let mut noise_static = [0u8; 32];
        entropy.fill(noise_static.as_mut_slice());
        let mut discovery_seed = [0u8; 32];
        entropy.fill(discovery_seed.as_mut_slice());
        let router_seed = entropy.next_u64();
        let compressed = match secp256k1::compress_pubkey(&public) {
            Some(compressed) => compressed,
            None => return None,
        };
        let local_peer = PeerId::from_secp256k1(&compressed);
        let local_record = match record::sign_local(&identity_secret, 1, config.chain_id, None) {
            Ok(local_record) => local_record,
            Err(_) => return None,
        };
        let discovery = match Discv5::new(&identity_secret, local_record, discv5::Config::new(discv5::DISCV5), &discovery_seed) {
            Some(discovery) => discovery,
            None => return None,
        };
        let mut router = Router::new(config.gossip, router_seed);
        let mut topics: Vec<Vec<u8>> = Vec::new();
        let mut index: usize = 0;
        while index < config.versions.len() {
            let mut name: Vec<u8> = Vec::new();
            payload::topic(config.versions[index], config.chain_id, &mut name);
            router.subscribe(name.as_slice(), 0);
            topics.push(name);
            index += 1;
        }
        Some(Node {
            config: config,
            identity_secret: identity_secret,
            noise_static: noise_static,
            local_peer: local_peer,
            entropy: entropy,
            discovery: discovery,
            router: router,
            topics: topics,
            peers: Vec::new(),
            candidates: Vec::new(),
            heights: Vec::new(),
            newest_signed: 0,
            next_conn: 1,
            budget: DialBudget::new(),
            full_paused: false,
            actions: Vec::new(),
            events: Vec::new(),
            datagrams: Vec::new(),
            stats: Stats {
                datagrams_in: 0,
                datagrams_out: 0,
                records_seen: 0,
                candidates: 0,
                lookups: 0,
                dials: 0,
                dial_failures: 0,
                handshake_failures: 0,
                established: 0,
                closed_established: 0,
                rpcs: 0,
                messages: 0,
                fresh_messages: 0,
                accepted: 0,
                rejected: 0,
                ignored: 0,
                untimely: 0,
                frames_out: 0,
            },
            started: false,
            last_tick_ms: 0,
            next_heartbeat_ms: 0,
            next_lookup_ms: 0,
            active_lookups: 0,
            sessions: Vec::new(),
            session_set: keyed::HashSet::default(),
            candidate_ids: keyed::HashMap::default(),
            unqueried: Vec::new(),
            probes: 0,
            external: None,
            record_seq: 1,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn local_peer(&self) -> PeerId {
        self.local_peer
    }

    pub fn local_record(&self) -> &Enr {
        self.discovery.local_record()
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn topic(&self, index: usize) -> &[u8] {
        self.topics[index].as_slice()
    }

    pub fn topic_count(&self) -> usize {
        self.topics.len()
    }

    pub fn mesh_size(&self, topic: &[u8]) -> usize {
        self.router.mesh_peers(topic).len()
    }

    pub fn connection_count(&self) -> usize {
        self.peers.len()
    }

    pub fn established_count(&self) -> usize {
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].state == PeerState::Established {
                count += 1;
            }
            index += 1;
        }
        count
    }

    pub fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    pub fn discovery_table_len(&self) -> usize {
        self.discovery.table().len()
    }

    pub fn take_actions(&mut self) -> Vec<Action> {
        core::mem::replace(&mut self.actions, Vec::new())
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        core::mem::replace(&mut self.events, Vec::new())
    }

    pub fn take_datagrams(&mut self) -> Vec<Datagram> {
        let mut fresh = self.discovery.take_datagrams();
        self.datagrams.append(&mut fresh);
        self.stats.datagrams_out += self.datagrams.len() as u64;
        core::mem::replace(&mut self.datagrams, Vec::new())
    }

    pub fn take_stream_output(&mut self, conn: u64) -> Vec<u8> {
        match self.peer_index(conn) {
            Some(index) => match &mut self.peers[index].connection {
                Some(connection) => connection.take_output(),
                None => Vec::new(),
            },
            None => Vec::new(),
        }
    }

    pub fn set_advertised(&mut self, ip: [u8; 4], udp_port: u16, tcp_port: u16) -> bool {
        let seq = self.record_seq + 1;
        match record::sign_local(&self.identity_secret, seq, self.config.chain_id, Some((ip, udp_port, tcp_port))) {
            Ok(local_record) => {
                if self.discovery.set_local_record(local_record) {
                    self.record_seq = seq;
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        }
    }

    fn peer_index(&self, conn: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].conn == conn {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn candidate_index(&self, node_id: &[u8; 32]) -> Option<usize> {
        self.candidate_ids.get(node_id).copied()
    }

    fn place_for(&self, ip: [u8; 4]) -> Option<usize> {
        let mut near: usize = 0;
        let mut worn: Option<usize> = None;
        let mut worn_near: Option<usize> = None;
        let mut index: usize = 0;
        while index < self.candidates.len() {
            let other = &self.candidates[index];
            if other.record.is_some() {
                let same = same_range(other.ip, ip);
                if same {
                    near += 1;
                }
                if !other.active && other.failures > 0 {
                    let worse = match worn {
                        Some(best) => other.failures > self.candidates[best].failures,
                        None => true,
                    };
                    if worse {
                        worn = Some(index);
                    }
                    if same {
                        worn_near = Some(index);
                    }
                }
            }
            index += 1;
        }
        if near >= MAX_CANDIDATES_PER_RANGE {
            worn_near
        } else if self.candidates.len() < MAX_CANDIDATES {
            Some(self.candidates.len())
        } else {
            worn
        }
    }

    fn peers_near(&self, ip: [u8; 4]) -> usize {
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < self.peers.len() {
            if same_range(self.peers[index].ip, ip) {
                count += 1;
            }
            index += 1;
        }
        count
    }

    fn inbound_count(&self) -> usize {
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < self.peers.len() {
            if !self.peers[index].outbound {
                count += 1;
            }
            index += 1;
        }
        count
    }

    pub fn add_record(&mut self, enr: &Enr) -> bool {
        self.stats.records_seen += 1;
        let found = match record::dialable(enr, self.config.chain_id) {
            Some(found) => found,
            None => return false,
        };
        if found.peer == self.local_peer {
            return false;
        }
        match self.candidate_index(&found.node_id) {
            Some(index) => {
                let newer = match &self.candidates[index].record {
                    Some(existing) => enr.seq() > existing.seq(),
                    None => true,
                };
                if newer && !self.candidates[index].active {
                    self.candidates[index].ip = found.ip;
                    self.candidates[index].port = found.port;
                    self.candidates[index].record = Some(enr.clone());
                }
                false
            }
            None => {
                let place = match self.place_for(found.ip) {
                    Some(place) => place,
                    None => return false,
                };
                self.candidate_ids.insert(found.node_id, place);
                self.unqueried.push(place);
                let candidate = Candidate {
                    node_id: found.node_id,
                    peer: Some(found.peer),
                    ip: found.ip,
                    port: found.port,
                    record: Some(enr.clone()),
                    next_dial_ms: 0,
                    failures: 0,
                    full: 0,
                    active: false,
                    queried: false,
                };
                if place < self.candidates.len() {
                    self.candidate_ids.remove(&self.candidates[place].node_id);
                    self.candidates[place] = candidate;
                } else {
                    self.candidates.push(candidate);
                }
                self.stats.candidates += 1;
                true
            }
        }
    }

    pub fn add_static_peer(&mut self, peer: Option<PeerId>, ip: [u8; 4], port: u16) {
        let mut node_id = [0u8; 32];
        self.entropy.fill(node_id.as_mut_slice());
        self.candidate_ids.insert(node_id, self.candidates.len());
        self.candidates.push(Candidate {
            node_id: node_id,
            peer: peer,
            ip: ip,
            port: port,
            record: None,
            next_dial_ms: 0,
            failures: 0,
            full: 0,
            active: false,
            queried: true,
        });
        self.stats.candidates += 1;
    }

    pub fn handle_datagram(&mut self, from: Endpoint, bytes: &[u8], now: Now) {
        self.stats.datagrams_in += 1;
        self.discovery.handle_datagram(from, bytes, now.mono_ms);
        self.drain_discovery(now);
    }

    fn drain_discovery(&mut self, now: Now) {
        let events = self.discovery.take_events();
        let mut index: usize = 0;
        while index < events.len() {
            match &events[index] {
                discv5::Event::SessionEstablished { node_id, endpoint: _ } => {
                    if !self.has_session(node_id) {
                        if self.sessions.len() >= MAX_SESSIONS {
                            let evicted = self.sessions.swap_remove(0);
                            self.session_set.remove(&evicted);
                        }
                        self.sessions.push(*node_id);
                        self.session_set.insert(*node_id);
                    }
                    if self.external.is_none() && self.probes < MAX_ADDRESS_PROBES {
                        let contact = match self.discovery.table().get(node_id) {
                            Some(enr) => Contact::from_enr(enr),
                            None => None,
                        };
                        match contact {
                            Some(contact) => {
                                self.probes += 1;
                                self.discovery.ping(&contact, now.mono_ms);
                            }
                            None => {}
                        }
                    }
                }
                discv5::Event::Pong { request_id: _, node_id: _, enr_seq: _, ip, port } => match ip {
                    discv5::Ip::V4(address) => {
                        if self.external.is_none() {
                            self.external = Some((*address, *port));
                            let advertised = match self.config.advertise_tcp_port {
                                Some(tcp_port) => self.set_advertised(*address, *port, tcp_port),
                                None => false,
                            };
                            self.events.push(Event::ExternalAddress { ip: *address, udp_port: *port, advertised: advertised });
                        }
                    }
                    discv5::Ip::V6(_) => {}
                },
                discv5::Event::Nodes { request_id: _, node_id: _, records } => {
                    let mut item: usize = 0;
                    while item < records.len() {
                        self.add_record(&records[item]);
                        item += 1;
                    }
                }
                discv5::Event::LookupFinished { lookup_id: _, closest } => {
                    if self.active_lookups > 0 {
                        self.active_lookups -= 1;
                    }
                    let mut item: usize = 0;
                    while item < closest.len() {
                        self.add_record(&closest[item]);
                        item += 1;
                    }
                    self.harvest_table();
                }
                _ => {}
            }
            index += 1;
        }
        self.query_candidates(now);
    }

    fn has_session(&self, node_id: &[u8; 32]) -> bool {
        self.session_set.contains(node_id)
    }

    fn harvest_table(&mut self) {
        let local = *self.discovery.local_id();
        let known = self.discovery.table().closest(&local, discv5::table::BUCKET_SIZE * discv5::table::BUCKET_COUNT);
        let mut index: usize = 0;
        while index < known.len() {
            self.add_record(&known[index]);
            index += 1;
        }
    }

    fn query_candidates(&mut self, now: Now) {
        if !self.config.discovery {
            return;
        }
        let mut sent: usize = 0;
        let mut keep: usize = 0;
        let mut index: usize = 0;
        while index < self.unqueried.len() {
            let candidate = self.unqueried[index];
            index += 1;
            if self.candidates[candidate].queried {
                continue;
            }
            let ready = sent < 4 && (self.active_lookups == 0 || self.has_session(&self.candidates[candidate].node_id));
            if !ready {
                self.unqueried[keep] = candidate;
                keep += 1;
                continue;
            }
            self.candidates[candidate].queried = true;
            let contact = match &self.candidates[candidate].record {
                Some(enr) => Contact::from_enr(enr),
                None => None,
            };
            if let Some(contact) = contact {
                self.discovery.find_node(&contact, &[256, 255, 254], now.mono_ms);
                sent += 1;
            }
        }
        self.unqueried.truncate(keep);
    }

    fn start(&mut self, now: Now) {
        self.started = true;
        self.next_heartbeat_ms = now.mono_ms + self.config.gossip.heartbeat_ms;
        let bootnodes = self.config.bootnodes.clone();
        let mut index: usize = 0;
        while index < bootnodes.len() {
            self.add_record(&bootnodes[index]);
            if self.config.discovery {
                self.discovery.add_node(bootnodes[index].clone(), now.mono_ms);
            }
            index += 1;
        }
        if self.config.discovery {
            let local = *self.discovery.local_id();
            self.discovery.start_lookup(&local, now.mono_ms);
            self.active_lookups += 1;
            self.stats.lookups += 1;
            self.next_lookup_ms = now.mono_ms + self.config.lookup_interval_ms;
        }
    }

    pub fn tick(&mut self, now: Now) {
        if !self.started {
            self.start(now);
        } else if now.mono_ms.saturating_sub(self.last_tick_ms) < TICK_INTERVAL_MS {
            return;
        }
        self.last_tick_ms = now.mono_ms;
        if now.mono_ms >= self.next_heartbeat_ms {
            self.next_heartbeat_ms = now.mono_ms + self.config.gossip.heartbeat_ms;
            let mut events: Vec<gossipsub::Event> = Vec::new();
            self.router.heartbeat(now.mono_ms, &mut events);
            self.apply_penalties(events.as_slice(), now);
            self.route_gossip();
        }
        self.expire(now);
        if self.config.discovery {
            self.discovery.tick(now.mono_ms);
            if now.mono_ms >= self.next_lookup_ms && self.active_lookups < 3 {
                let wanted = self.established_count() < self.config.target_peers;
                let interval = if wanted { self.config.lookup_interval_ms } else { self.config.idle_lookup_interval_ms };
                self.next_lookup_ms = now.mono_ms + interval;
                let target = self.discovery.random_node_id();
                self.discovery.start_lookup(&target, now.mono_ms);
                self.active_lookups += 1;
                self.stats.lookups += 1;
            }
            self.drain_discovery(now);
        }
        self.dial(now);
    }

    fn expire(&mut self, now: Now) {
        let mut index: usize = 0;
        while index < self.peers.len() {
            let age = now.mono_ms.saturating_sub(self.peers[index].started_ms);
            let conn = self.peers[index].conn;
            let state = self.peers[index].state;
            if state == PeerState::Dialing && age >= self.config.dial_timeout_ms {
                self.close(conn, CloseReason::DialTimeout, now);
            } else if state == PeerState::Handshaking && age >= self.config.handshake_timeout_ms {
                self.close(conn, CloseReason::HandshakeTimeout, now);
            } else {
                index += 1;
            }
        }
    }

    fn dial(&mut self, now: Now) {
        let mut dialing: usize = 0;
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].state != PeerState::Established {
                dialing += 1;
            }
            index += 1;
        }
        self.full_paused = full_dialing_paused(
            self.full_paused,
            self.established_count(),
            self.config.full_high_water,
            self.config.full_low_water,
        );
        let burst = self.config.max_dials as u64;
        index = 0;
        while index < self.candidates.len() {
            let dialed = self.peers.len() - self.inbound_count();
            let enough = self.peers.len() >= self.config.target_peers && dialed >= self.config.target_peers / 2;
            if dialing >= self.config.max_dials || enough || self.peers.len() >= self.config.max_peers {
                return;
            }
            let eligible = !self.candidates[index].active
                && self.candidates[index].next_dial_ms <= now.mono_ms
                && !(self.full_paused && self.candidates[index].full > 0)
                && (self.candidates[index].record.is_none() || self.peers_near(self.candidates[index].ip) < MAX_PEERS_PER_RANGE);
            if eligible {
                if !self.budget.take(now.mono_ms, self.config.dial_interval_ms, burst) {
                    return;
                }
                let conn = self.next_conn;
                self.next_conn += 1;
                self.candidates[index].active = true;
                let ip = self.candidates[index].ip;
                let port = self.candidates[index].port;
                self.peers.push(Peer {
                    conn: conn,
                    state: PeerState::Dialing,
                    connection: None,
                    candidate: Some(index),
                    ip: ip,
                    port: port,
                    outbound: true,
                    started_ms: now.mono_ms,
                    peer: None,
                    received_bytes: 0,
                });
                self.actions.push(Action::Dial { conn: conn, ip: ip, port: port });
                self.stats.dials += 1;
                dialing += 1;
            }
            index += 1;
        }
    }

    fn connection_keys(&mut self) -> Keys {
        let mut ephemeral = [0u8; 32];
        self.entropy.fill(ephemeral.as_mut_slice());
        Keys { identity_secret: self.identity_secret, noise_static: self.noise_static, noise_ephemeral: ephemeral }
    }

    pub fn dial_succeeded(&mut self, conn: u64, now: Now) {
        let index = match self.peer_index(conn) {
            Some(index) => index,
            None => return,
        };
        if self.peers[index].state != PeerState::Dialing {
            return;
        }
        let expected = match self.peers[index].candidate {
            Some(candidate) => self.candidates[candidate].peer,
            None => None,
        };
        let observed = observed_multiaddr(self.peers[index].ip, self.peers[index].port);
        let keys = self.connection_keys();
        self.peers[index].connection = Some(Connection::new(true, keys, expected, observed.as_slice(), AGENT));
        self.peers[index].state = PeerState::Handshaking;
        self.peers[index].started_ms = now.mono_ms;
    }

    pub fn dial_failed(&mut self, conn: u64, now: Now) {
        self.close(conn, CloseReason::DialFailed, now);
    }

    pub fn accept(&mut self, ip: [u8; 4], port: u16, now: Now) -> Option<u64> {
        let most = self.config.max_peers - self.config.target_peers / 2;
        if self.peers.len() >= self.config.max_peers || self.inbound_count() >= most || self.peers_near(ip) >= MAX_PEERS_PER_RANGE {
            return None;
        }
        let conn = self.next_conn;
        self.next_conn += 1;
        let observed = observed_multiaddr(ip, port);
        let keys = self.connection_keys();
        self.peers.push(Peer {
            conn: conn,
            state: PeerState::Handshaking,
            connection: Some(Connection::new(false, keys, None, observed.as_slice(), AGENT)),
            candidate: None,
            ip: ip,
            port: port,
            outbound: false,
            started_ms: now.mono_ms,
            peer: None,
            received_bytes: 0,
        });
        Some(conn)
    }

    pub fn connection_closed(&mut self, conn: u64, now: Now) {
        self.close(conn, CloseReason::RemoteClosed, now);
    }

    fn close(&mut self, conn: u64, reason: CloseReason, now: Now) {
        let index = match self.peer_index(conn) {
            Some(index) => index,
            None => return,
        };
        let peer = self.peers.swap_remove(index);
        let established = peer.state == PeerState::Established;
        if established {
            self.router.remove_peer(conn);
            self.stats.closed_established += 1;
        } else if peer.state == PeerState::Dialing {
            self.stats.dial_failures += 1;
        } else {
            self.stats.handshake_failures += 1;
        }
        match peer.candidate {
            Some(candidate) => {
                let entry = &mut self.candidates[candidate];
                entry.active = false;
                let peer_full = established
                    && reason == CloseReason::Protocol(Failure::RemoteGoAway)
                    && now.mono_ms.saturating_sub(peer.started_ms) < self.config.stable_connection_ms;
                if peer_full {
                    if entry.full < 16 {
                        entry.full += 1;
                    }
                    let backoff = full_backoff_ms(&self.config, &entry.node_id, entry.full);
                    entry.next_dial_ms = now.mono_ms.saturating_add(backoff);
                } else if reason != CloseReason::Duplicate {
                    if established && now.mono_ms.saturating_sub(peer.started_ms) >= self.config.stable_connection_ms {
                        entry.failures = 0;
                        entry.full = 0;
                    }
                    if entry.failures < 16 {
                        entry.failures += 1;
                    }
                    let mut backoff = self.config.redial_backoff_ms;
                    let mut doubling: u32 = 1;
                    while doubling < entry.failures && backoff < self.config.max_backoff_ms {
                        backoff = backoff.saturating_mul(2);
                        doubling += 1;
                    }
                    if backoff > self.config.max_backoff_ms {
                        backoff = self.config.max_backoff_ms;
                    }
                    entry.next_dial_ms = now.mono_ms.saturating_add(backoff);
                } else {
                    entry.next_dial_ms = now.mono_ms.saturating_add(self.config.max_backoff_ms);
                }
            }
            None => {}
        }
        self.actions.push(Action::Close { conn: conn });
        self.events.push(Event::PeerClosed { conn: conn, reason: reason, established: established, received_bytes: peer.received_bytes });
    }

    pub fn handle_stream(&mut self, conn: u64, bytes: &[u8], now: Now) {
        let index = match self.peer_index(conn) {
            Some(index) => index,
            None => return,
        };
        self.peers[index].received_bytes += bytes.len() as u64;
        let events = match &mut self.peers[index].connection {
            Some(connection) => {
                connection.receive(bytes);
                connection.take_events()
            }
            None => return,
        };
        let mut item: usize = 0;
        while item < events.len() {
            match &events[item] {
                ConnEvent::Established { peer } => self.on_established(conn, *peer, now),
                ConnEvent::GossipReady { legacy } => {
                    self.events.push(Event::PeerGossipReady { conn: conn, legacy: *legacy });
                }
                ConnEvent::Identified { agent, protocols: _, gossip } => {
                    self.events.push(Event::PeerIdentified { conn: conn, agent: agent.clone(), gossip: *gossip });
                }
                ConnEvent::Rpc { body } => self.on_rpc(conn, body.as_slice(), now),
                ConnEvent::Failed { reason } => self.close(conn, CloseReason::Protocol(*reason), now),
            }
            item += 1;
        }
        self.route_gossip();
    }

    fn on_established(&mut self, conn: u64, peer: PeerId, now: Now) {
        let index = match self.peer_index(conn) {
            Some(index) => index,
            None => return,
        };
        if peer == self.local_peer {
            self.close(conn, CloseReason::SelfDial, now);
            return;
        }
        let mut other: usize = 0;
        while other < self.peers.len() {
            if other != index && self.peers[other].state == PeerState::Established && self.peers[other].peer == Some(peer) {
                self.close(conn, CloseReason::Duplicate, now);
                return;
            }
            other += 1;
        }
        self.peers[index].state = PeerState::Established;
        self.peers[index].peer = Some(peer);
        self.peers[index].started_ms = now.mono_ms;
        self.stats.established += 1;
        let outbound = self.peers[index].outbound;
        self.router.add_peer(conn, PeerKind::Gossipsub, outbound);
        self.events.push(Event::PeerConnected {
            conn: conn,
            peer: peer,
            ip: self.peers[index].ip,
            port: self.peers[index].port,
            outbound: outbound,
        });
    }

    fn route_gossip(&mut self) {
        let mut frames: Vec<gossipsub::Outbound> = Vec::new();
        self.router.take_outbound(&mut frames);
        let mut index: usize = 0;
        while index < frames.len() {
            match self.peer_index(frames[index].peer) {
                Some(found) => match &mut self.peers[found].connection {
                    Some(connection) => {
                        connection.send_rpc(frames[index].frame.as_slice());
                        self.stats.frames_out += 1;
                        if self.config.trace_rpc {
                            let frame = frames[index].frame.as_slice();
                            match protobuf::read_frame(frame, 0, frame.len()) {
                                Ok(Some(span)) => match gossipsub::decode_rpc(span.of(frame)) {
                                    Ok(view) => self.events.push(Event::RpcTrace {
                                        conn: frames[index].peer,
                                        inbound: false,
                                        summary: summarize(&view),
                                    }),
                                    Err(_) => {}
                                },
                                _ => {}
                            }
                        }
                    }
                    None => {}
                },
                None => {}
            }
            index += 1;
        }
    }

    fn apply_penalties(&mut self, events: &[gossipsub::Event], now: Now) {
        let mut index: usize = 0;
        while index < events.len() {
            match events[index] {
                gossipsub::Event::Penalty { peer, reason: _, total } => {
                    if total >= self.config.gossip.penalty_threshold {
                        self.close(peer, CloseReason::Penalized, now);
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }

    fn on_rpc(&mut self, conn: u64, body: &[u8], now: Now) {
        match self.peer_index(conn) {
            Some(index) => {
                if self.peers[index].state != PeerState::Established {
                    return;
                }
            }
            None => return,
        }
        self.stats.rpcs += 1;
        let view = match gossipsub::decode_rpc(body) {
            Ok(view) => view,
            Err(_) => {
                self.close(conn, CloseReason::MalformedRpc, now);
                return;
            }
        };
        if self.config.trace_rpc {
            self.events.push(Event::RpcTrace { conn: conn, inbound: true, summary: summarize(&view) });
        }
        let mut ids: Vec<MessageId> = Vec::with_capacity(view.messages.len());
        let mut plains: Vec<Vec<u8>> = Vec::with_capacity(view.messages.len());
        let mut valid: Vec<bool> = Vec::with_capacity(view.messages.len());
        let mut index: usize = 0;
        while index < view.messages.len() {
            let message = view.messages[index];
            let topic: &[u8] = match message.topic {
                Some(span) => span.of(body),
                None => &[],
            };
            let mut plain: Vec<u8> = Vec::new();
            let (id, decompressed) = gossipsub::op_stack::message_id(topic, message.data.of(body), &mut plain);
            ids.push(id);
            plains.push(plain);
            valid.push(decompressed);
            self.stats.messages += 1;
            index += 1;
        }
        let mut events: Vec<gossipsub::Event> = Vec::new();
        if !self.router.handle_rpc(conn, body, &view, ids.as_slice(), now.mono_ms, &mut events) {
            return;
        }
        index = 0;
        while index < events.len() {
            match events[index] {
                gossipsub::Event::Message { peer, index: position, id } => {
                    self.stats.fresh_messages += 1;
                    let message = view.messages[position];
                    let topic: &[u8] = match message.topic {
                        Some(span) => span.of(body),
                        None => &[],
                    };
                    let data = message.data.of(body);
                    let verdict = self.validate(peer, topic, valid[position], plains[position].as_slice(), now);
                    let mut reported: Vec<gossipsub::Event> = Vec::new();
                    match verdict {
                        Verdict::Accept(block) => {
                            self.stats.accepted += 1;
                            let outcome = if self.config.relay { Validation::Accept } else { Validation::Ignore };
                            self.router.report_validation(&id, topic, data, outcome, now.mono_ms, &mut reported);
                            self.events.push(Event::Block(block));
                        }
                        Verdict::Keep(block) => {
                            self.stats.untimely += 1;
                            self.router.report_validation(&id, topic, data, Validation::Ignore, now.mono_ms, &mut reported);
                            self.events.push(Event::Block(block));
                        }
                        Verdict::Reject(error) => {
                            self.stats.rejected += 1;
                            self.router.report_validation(&id, topic, data, Validation::Reject, now.mono_ms, &mut reported);
                            self.events.push(Event::Rejected { conn: peer, error: error });
                        }
                        Verdict::Ignore(reason) => {
                            self.stats.ignored += 1;
                            self.router.report_validation(&id, topic, data, Validation::Ignore, now.mono_ms, &mut reported);
                            self.events.push(Event::Ignored { conn: peer, reason: reason });
                        }
                    }
                    self.apply_penalties(reported.as_slice(), now);
                }
                _ => {}
            }
            index += 1;
        }
        self.apply_penalties(events.as_slice(), now);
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
        let result = self.router.publish(topic, compressed, &id, now.mono_ms);
        self.route_gossip();
        result
    }
}
