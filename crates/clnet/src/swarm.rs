use crate::connection::ConnEvent;
use crate::connection::Connection;
use crate::connection::Failure;
use crate::connection::Keys;
use crate::record;
use crate::record::Chain;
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

pub const AGENT: &[u8] = b"sidewinder/0.0.0";
const MAX_CANDIDATES: usize = 4096;
const MAX_CANDIDATES_PER_RANGE: usize = 64;
const MAX_PEERS_PER_RANGE: usize = 4;
const TICK_INTERVAL_MS: u64 = 50;
const MAX_SESSIONS: usize = 1024;
const MAX_ADDRESS_PROBES: u32 = 4;
const HEAVY_WEIGHT: u64 = 64;
const MOST_DROPPED_FRAMES: u32 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    pub mono_ms: u64,
    pub wall_ms: u64,
}

#[derive(Clone)]
pub struct Limits {
    pub chain: Chain,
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
    pub lonely_lookup_interval_ms: u64,
    pub lookup_interval_ms: u64,
    pub max_lookups: usize,
    pub idle_lookup_interval_ms: u64,
    pub gossip: gossipsub::Config,
    pub trace_rpc: bool,
    pub advertise_tcp_port: Option<u16>,
    pub served: &'static [&'static [u8]],
    pub most_gossip_backlog: usize,
    pub heavy_first: bool,
    pub least_per_sync_net: usize,
}

impl Limits {
    pub fn lookup_pause_ms(&self, peers: usize) -> u64 {
        if peers * 2 < self.target_peers {
            self.lonely_lookup_interval_ms
        } else if peers < self.target_peers {
            self.lookup_interval_ms
        } else {
            self.idle_lookup_interval_ms
        }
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
    Unwanted,
    Refused,
    Stalled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    PeerConnected { conn: u64, peer: PeerId, ip: [u8; 4], port: u16, outbound: bool },
    PeerGossipReady { conn: u64, legacy: bool },
    PeerIdentified { conn: u64, agent: Vec<u8>, gossip: bool },
    PeerClosed { conn: u64, reason: CloseReason, established: bool, received_bytes: u64 },
    RpcTrace { conn: u64, inbound: bool, summary: RpcSummary },
    ExternalAddress { ip: [u8; 4], udp_port: u16, advertised: bool },
}

pub struct Rpc {
    pub view: gossipsub::RpcView,
    pub plains: Vec<Vec<u8>>,
    pub valid: Vec<bool>,
    pub events: Vec<gossipsub::Event>,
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
    pub penalties: [u64; 6],
    pub broken_promises: u64,
}

pub struct Seen {
    pub peer: PeerId,
    pub ip: [u8; 4],
    pub port: u16,
    pub outbound: bool,
    pub established: bool,
    pub record: Option<Enr>,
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
    dropped_frames: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Round {
    Any,
    Heavy,
    SyncNets(u8),
    Sought,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Newcomer {
    pub candidate: usize,
    pub node_id: [u8; 32],
    pub custody: u64,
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
    weight: u64,
    sync_nets: u8,
    att_nets: u64,
    columns: u128,
}

pub trait Machine {
    fn swarm(&mut self) -> &mut Swarm;
    fn step(&mut self, now: Now);
    fn on_stream(&mut self, conn: u64, bytes: &[u8], now: Now);
}

pub struct Swarm {
    limits: Limits,
    identity_secret: [u8; 32],
    noise_static: [u8; 32],
    local_peer: PeerId,
    entropy: Entropy,
    discovery: Discv5,
    router: Router,
    peers: Vec<Peer>,
    candidates: Vec<Candidate>,
    next_conn: u64,
    actions: Vec<Action>,
    events: Vec<Event>,
    datagrams: Vec<Datagram>,
    pub stats: Stats,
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
    advertised: Option<([u8; 4], u16, u16)>,
    budget: DialBudget,
    full_paused: bool,
    topic_limits: Vec<(Vec<u8>, usize)>,
    newcomers: Vec<usize>,
    sought_att_nets: u64,
    sought_columns: u128,
    most_sought: usize,
}

pub(crate) fn full_backoff_ms(limits: &Limits, node_id: &[u8; 32], attempt: u32) -> u64 {
    let mut backoff = limits.full_redial_ms;
    let mut doubling: u32 = 1;
    while doubling < attempt && backoff < limits.full_backoff_cap_ms {
        backoff = backoff.saturating_mul(2);
        doubling += 1;
    }
    if backoff > limits.full_backoff_cap_ms {
        backoff = limits.full_backoff_cap_ms;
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

fn observed_multiaddr(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut components: Vec<multiaddr::Component> = Vec::new();
    components.push(multiaddr::Component::Ip4(ip));
    components.push(multiaddr::Component::Tcp(port));
    let address = multiaddr::Multiaddr { components: components };
    let mut out: Vec<u8> = Vec::new();
    address.encode(&mut out);
    out
}

impl Swarm {
    pub fn new(limits: Limits, seed: &[u8; 32]) -> Option<Swarm> {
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
        let local_record = match record::sign_local(&identity_secret, 1, &limits.chain, None) {
            Ok(local_record) => local_record,
            Err(_) => return None,
        };
        let discovery = match Discv5::new(&identity_secret, local_record, discv5::Config::new(discv5::DISCV5), &discovery_seed) {
            Some(discovery) => discovery,
            None => return None,
        };
        let router = Router::new(limits.gossip, router_seed);
        Some(Swarm {
            limits: limits,
            identity_secret: identity_secret,
            noise_static: noise_static,
            local_peer: local_peer,
            entropy: entropy,
            discovery: discovery,
            router: router,
            peers: Vec::new(),
            candidates: Vec::new(),
            next_conn: 1,
            budget: DialBudget::new(),
            full_paused: false,
            topic_limits: Vec::new(),
            newcomers: Vec::new(),
            sought_att_nets: 0,
            sought_columns: 0,
            most_sought: 0,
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
                penalties: [0; 6],
                broken_promises: 0,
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
            advertised: None,
        })
    }

    pub fn local_peer(&self) -> PeerId {
        self.local_peer
    }

    pub fn seen(&self) -> Vec<Seen> {
        let mut out: Vec<Seen> = Vec::with_capacity(self.peers.len());
        let mut index: usize = 0;
        while index < self.peers.len() {
            let held = &self.peers[index];
            if let Some(peer) = held.peer {
                let record = match held.candidate {
                    Some(candidate) => self.candidates[candidate].record.clone(),
                    None => None,
                };
                out.push(Seen { peer: peer, ip: held.ip, port: held.port, outbound: held.outbound, established: held.state == PeerState::Established, record: record });
            }
            index += 1;
        }
        out
    }

    pub fn local_record(&self) -> &Enr {
        self.discovery.local_record()
    }

    pub fn stats(&self) -> Stats {
        let mut stats = self.stats;
        stats.broken_promises = self.router.broken_promises();
        stats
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
        self.sign_record(Some((ip, udp_port, tcp_port)))
    }

    fn sign_record(&mut self, address: Option<([u8; 4], u16, u16)>) -> bool {
        let seq = self.record_seq + 1;
        match record::sign_local(&self.identity_secret, seq, &self.limits.chain, address) {
            Ok(local_record) => {
                if self.discovery.set_local_record(local_record) {
                    self.record_seq = seq;
                    self.advertised = address;
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        }
    }

    pub fn record_of(&self, conn: u64) -> Option<&Enr> {
        let index = match self.peer_index(conn) {
            Some(index) => index,
            None => return None,
        };
        match self.peers[index].candidate {
            Some(candidate) => self.candidates[candidate].record.as_ref(),
            None => None,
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
        let found = match record::dialable_on(enr, &self.limits.chain) {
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
                    if self.candidates[index].weight != record::weight(enr) {
                        self.newcomers.push(index);
                    }
                    self.candidates[index].weight = record::weight(enr);
                    self.candidates[index].sync_nets = record::sync_nets(enr);
                    self.candidates[index].att_nets = record::att_nets(enr);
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
                self.newcomers.push(place);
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
                    weight: record::weight(enr),
                    sync_nets: record::sync_nets(enr),
                    att_nets: record::att_nets(enr),
                    columns: 0,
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
            weight: 0,
            sync_nets: 0,
            att_nets: 0,
            columns: 0,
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
                            let advertised = match self.limits.advertise_tcp_port {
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
        if !self.limits.discovery {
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
        self.next_heartbeat_ms = now.mono_ms + self.limits.gossip.heartbeat_ms;
        let bootnodes = self.limits.bootnodes.clone();
        let mut index: usize = 0;
        while index < bootnodes.len() {
            self.add_record(&bootnodes[index]);
            if self.limits.discovery {
                self.discovery.add_node(bootnodes[index].clone(), now.mono_ms);
            }
            index += 1;
        }
        if self.limits.discovery {
            let local = *self.discovery.local_id();
            self.discovery.start_lookup(&local, now.mono_ms);
            self.active_lookups += 1;
            self.stats.lookups += 1;
            self.next_lookup_ms = now.mono_ms + self.limits.lookup_pause_ms(0);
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
            self.next_heartbeat_ms = now.mono_ms + self.limits.gossip.heartbeat_ms;
            let mut events: Vec<gossipsub::Event> = Vec::new();
            self.router.heartbeat(now.mono_ms, &mut events);
            self.apply_penalties(events.as_slice(), now);
            self.route_gossip();
        }
        self.expire(now);
        if self.limits.discovery {
            self.discovery.tick(now.mono_ms);
            if now.mono_ms >= self.next_lookup_ms && self.active_lookups < self.limits.max_lookups {
                self.next_lookup_ms = now.mono_ms + self.limits.lookup_pause_ms(self.established_count());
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
            if state == PeerState::Dialing && age >= self.limits.dial_timeout_ms {
                self.close(conn, CloseReason::DialTimeout, now);
            } else if state == PeerState::Handshaking && age >= self.limits.handshake_timeout_ms {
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
            self.limits.full_high_water,
            self.limits.full_low_water,
        );
        let thin = self.thin_sync_nets();
        if thin != 0 {
            dialing = self.dial_round(dialing, Round::SyncNets(thin), now);
        }
        if self.sought_att_nets != 0 || self.sought_columns != 0 {
            dialing = self.dial_round(dialing, Round::Sought, now);
        }
        if self.limits.heavy_first {
            dialing = self.dial_round(dialing, Round::Heavy, now);
        }
        self.dial_round(dialing, Round::Any, now);
    }

    pub fn take_newcomers(&mut self) -> Vec<Newcomer> {
        let mut fresh: Vec<Newcomer> = Vec::with_capacity(self.newcomers.len());
        let mut index: usize = 0;
        while index < self.newcomers.len() {
            let candidate = self.newcomers[index];
            if candidate < self.candidates.len() && self.candidates[candidate].record.is_some() {
                fresh.push(Newcomer { candidate: candidate, node_id: self.candidates[candidate].node_id, custody: self.candidates[candidate].weight });
            }
            index += 1;
        }
        self.newcomers.clear();
        fresh
    }

    pub fn set_columns(&mut self, newcomer: &Newcomer, columns: u128) {
        if newcomer.candidate < self.candidates.len() && self.candidates[newcomer.candidate].node_id == newcomer.node_id {
            self.candidates[newcomer.candidate].columns = columns;
        }
    }

    pub fn seek(&mut self, att_nets: u64, columns: u128, most: usize) {
        self.sought_att_nets = att_nets;
        self.sought_columns = columns;
        self.most_sought = most;
    }

    pub fn carriers(&self, att_nets: u64, columns: u128) -> usize {
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < self.candidates.len() {
            let candidate = &self.candidates[index];
            if candidate.record.is_some() && (candidate.att_nets & att_nets != 0 || candidate.columns & columns != 0) {
                count += 1;
            }
            index += 1;
        }
        count
    }

    pub fn carried_by(&self, conn: u64) -> (u64, u128) {
        match self.peer_index(conn) {
            Some(index) => match self.peers[index].candidate {
                Some(candidate) => (self.candidates[candidate].att_nets, self.candidates[candidate].columns),
                None => (0, 0),
            },
            None => (0, 0),
        }
    }

    pub fn thin_sync_nets(&self) -> u8 {
        let mut carriers = [0usize; 4];
        for peer in self.peers.iter() {
            let nets = match peer.candidate {
                Some(index) if peer.state == PeerState::Established => self.candidates[index].sync_nets,
                _ => 0,
            };
            for net in 0..4 {
                carriers[net] += (nets >> net & 1) as usize;
            }
        }
        let mut thin: u8 = 0;
        for net in 0..4 {
            if carriers[net] < self.limits.least_per_sync_net {
                thin |= 1 << net;
            }
        }
        thin
    }

    fn dial_round(&mut self, before: usize, round: Round, now: Now) -> usize {
        let mut dialing = before;
        let burst = self.limits.max_dials as u64;
        let (least, sync_nets) = match round {
            Round::Heavy => (HEAVY_WEIGHT, 0),
            Round::SyncNets(thin) => (0, thin),
            _ => (0, 0),
        };
        let sought = round == Round::Sought;
        let mut index: usize = 0;
        while index < self.candidates.len() {
            let dialed = self.peers.len() - self.inbound_count();
            let enough = sync_nets == 0 && !sought && self.peers.len() >= self.limits.target_peers && dialed >= self.limits.target_peers / 2;
            if dialing >= self.limits.max_dials || enough || self.peers.len() >= self.limits.max_peers || (sought && self.peers.len() >= self.most_sought) {
                return dialing;
            }
            let eligible = !self.candidates[index].active
                && self.candidates[index].weight >= least
                && (!sought || self.candidates[index].att_nets & self.sought_att_nets != 0 || self.candidates[index].columns & self.sought_columns != 0)
                && (sync_nets == 0 || self.candidates[index].sync_nets & sync_nets != 0)
                && self.candidates[index].next_dial_ms <= now.mono_ms
                && !(self.full_paused && self.candidates[index].full > 0)
                && (self.candidates[index].record.is_none() || self.peers_near(self.candidates[index].ip) < MAX_PEERS_PER_RANGE);
            if eligible {
                if !self.budget.take(now.mono_ms, self.limits.dial_interval_ms, burst) {
                    return dialing;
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
                    dropped_frames: 0,
                });
                self.actions.push(Action::Dial { conn: conn, ip: ip, port: port });
                self.stats.dials += 1;
                dialing += 1;
            }
            index += 1;
        }
        dialing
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
        let mut connection = Connection::serving(true, keys, expected, observed.as_slice(), AGENT, self.limits.served);
        if self.limits.gossip.max_idontwant != 0 {
            connection.offer_refusals();
        }
        self.peers[index].connection = Some(connection);
        self.peers[index].state = PeerState::Handshaking;
        self.peers[index].started_ms = now.mono_ms;
    }

    pub fn dial_failed(&mut self, conn: u64, now: Now) {
        self.close(conn, CloseReason::DialFailed, now);
    }

    pub fn accept(&mut self, ip: [u8; 4], port: u16, now: Now) -> Option<u64> {
        let most = self.limits.max_peers - self.limits.target_peers / 2;
        if self.peers.len() >= self.limits.max_peers || self.inbound_count() >= most || self.peers_near(ip) >= MAX_PEERS_PER_RANGE {
            return None;
        }
        let conn = self.next_conn;
        self.next_conn += 1;
        let observed = observed_multiaddr(ip, port);
        let keys = self.connection_keys();
        let mut connection = Connection::serving(false, keys, None, observed.as_slice(), AGENT, self.limits.served);
        if self.limits.gossip.max_idontwant != 0 {
            connection.offer_refusals();
        }
        self.peers.push(Peer {
            conn: conn,
            state: PeerState::Handshaking,
            connection: Some(connection),
            candidate: None,
            ip: ip,
            port: port,
            outbound: false,
            started_ms: now.mono_ms,
            peer: None,
            received_bytes: 0,
            dropped_frames: 0,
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
                    && now.mono_ms.saturating_sub(peer.started_ms) < self.limits.stable_connection_ms;
                if peer_full {
                    if entry.full < 16 {
                        entry.full += 1;
                    }
                    let backoff = full_backoff_ms(&self.limits, &entry.node_id, entry.full);
                    entry.next_dial_ms = now.mono_ms.saturating_add(backoff);
                } else if reason != CloseReason::Duplicate && reason != CloseReason::Refused {
                    if established && now.mono_ms.saturating_sub(peer.started_ms) >= self.limits.stable_connection_ms {
                        entry.failures = 0;
                        entry.full = 0;
                    }
                    if entry.failures < 16 {
                        entry.failures += 1;
                    }
                    let mut backoff = self.limits.redial_backoff_ms;
                    let mut doubling: u32 = 1;
                    while doubling < entry.failures && backoff < self.limits.max_backoff_ms {
                        backoff = backoff.saturating_mul(2);
                        doubling += 1;
                    }
                    if backoff > self.limits.max_backoff_ms {
                        backoff = self.limits.max_backoff_ms;
                    }
                    entry.next_dial_ms = now.mono_ms.saturating_add(backoff);
                } else {
                    entry.next_dial_ms = now.mono_ms.saturating_add(self.limits.max_backoff_ms);
                }
            }
            None => {}
        }
        self.actions.push(Action::Close { conn: conn });
        self.events.push(Event::PeerClosed { conn: conn, reason: reason, established: established, received_bytes: peer.received_bytes });
    }

    pub fn receive(&mut self, conn: u64, bytes: &[u8]) -> Vec<ConnEvent> {
        let index = match self.peer_index(conn) {
            Some(index) => index,
            None => return Vec::new(),
        };
        self.peers[index].received_bytes += bytes.len() as u64;
        match &mut self.peers[index].connection {
            Some(connection) => {
                connection.receive(bytes);
                connection.take_events()
            }
            None => Vec::new(),
        }
    }

    pub fn on_connection(&mut self, conn: u64, event: &ConnEvent, now: Now) {
        match event {
            ConnEvent::Established { peer } => self.on_established(conn, *peer, now),
            ConnEvent::GossipReady { legacy } => {
                let hears = match self.connection(conn) {
                    Some(connection) => connection.hears_refusals(),
                    None => false,
                };
                if hears {
                    self.router.set_refuses(conn);
                }
                self.events.push(Event::PeerGossipReady { conn: conn, legacy: *legacy });
            }
            ConnEvent::Identified { agent, protocols: _, gossip } => {
                self.events.push(Event::PeerIdentified { conn: conn, agent: agent.clone(), gossip: *gossip });
            }
            ConnEvent::Failed { reason } => self.close(conn, CloseReason::Protocol(*reason), now),
            _ => {}
        }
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

    pub fn route_gossip(&mut self) {
        let mut frames: Vec<gossipsub::Outbound> = Vec::new();
        self.router.take_outbound(&mut frames);
        let most = self.limits.most_gossip_backlog;
        let mut index: usize = 0;
        while index < frames.len() {
            match self.peer_index(frames[index].peer) {
                Some(found) => match &mut self.peers[found].connection {
                    Some(connection) => {
                        if connection.gossip_backlog() > most {
                            self.peers[found].dropped_frames += 1;
                            index += 1;
                            continue;
                        }
                        connection.send_rpc(frames[index].frame.as_slice());
                        self.stats.frames_out += 1;
                        if self.limits.trace_rpc {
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

    pub fn apply_penalties(&mut self, events: &[gossipsub::Event], now: Now) {
        let mut index: usize = 0;
        while index < events.len() {
            match events[index] {
                gossipsub::Event::Penalty { peer, reason, total } => {
                    let slot: usize = match reason {
                        gossipsub::PenaltyReason::InvalidMessage => 0,
                        gossipsub::PenaltyReason::RejectedMessage => 1,
                        gossipsub::PenaltyReason::GraftDuringBackoff => 2,
                        gossipsub::PenaltyReason::BrokenPromise => 3,
                        gossipsub::PenaltyReason::ControlFlood => 4,
                        gossipsub::PenaltyReason::MessageFlood => 5,
                    };
                    self.stats.penalties[slot] += 1;
                    if total >= self.limits.gossip.penalty_threshold {
                        self.close(peer, CloseReason::Penalized, now);
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }

    pub fn read_rpc(&mut self, conn: u64, body: &[u8], now: Now) -> Option<Rpc> {
        match self.peer_index(conn) {
            Some(index) => {
                if self.peers[index].state != PeerState::Established {
                    return None;
                }
            }
            None => return None,
        }
        self.stats.rpcs += 1;
        let view = match gossipsub::decode_rpc(body) {
            Ok(view) => view,
            Err(_) => {
                self.close(conn, CloseReason::MalformedRpc, now);
                return None;
            }
        };
        if self.limits.trace_rpc {
            self.events.push(Event::RpcTrace { conn: conn, inbound: true, summary: summarize(&view) });
        }
        let mut view = view;
        let mut events: Vec<gossipsub::Event> = Vec::new();
        let admitted = self.router.admit_messages(conn, view.messages.len(), &mut events);
        view.messages.truncate(admitted);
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
            let (id, decompressed) = if self.topic_limits.is_empty() {
                gossipsub::op_stack::message_id(topic, message.data.of(body), &mut plain)
            } else {
                match self.limit_of(topic) {
                    Some(most) => gossipsub::op_stack::message_id_within(topic, message.data.of(body), most, &mut plain),
                    None => (MessageId::truncated(&[0u8; 20]), false),
                }
            };
            ids.push(id);
            plains.push(plain);
            valid.push(decompressed);
            self.stats.messages += 1;
            index += 1;
        }
        if !self.router.handle_rpc(conn, body, &view, ids.as_slice(), now.mono_ms, &mut events) {
            return None;
        }
        Some(Rpc { view: view, plains: plains, valid: valid, events: events })
    }

    pub fn report(&mut self, id: &MessageId, topic: &[u8], data: &[u8], outcome: Validation, now: Now) {
        let mut reported: Vec<gossipsub::Event> = Vec::new();
        self.router.report_validation(id, topic, data, outcome, now.mono_ms, &mut reported);
        self.apply_penalties(reported.as_slice(), now);
    }

    pub fn report_late_reject(&mut self, conn: u64, now: Now) {
        let mut reported: Vec<gossipsub::Event> = Vec::new();
        self.router.report_late_reject(conn, &mut reported);
        self.apply_penalties(reported.as_slice(), now);
    }

    pub fn subscribe(&mut self, topic: &[u8], now_ms: u64) {
        self.router.subscribe(topic, now_ms);
    }

    pub fn unsubscribe(&mut self, topic: &[u8], now_ms: u64) {
        self.router.unsubscribe(topic, now_ms);
        let mut index: usize = 0;
        while index < self.topic_limits.len() {
            if self.topic_limits[index].0.as_slice() == topic {
                self.topic_limits.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }

    pub fn limit_topic(&mut self, topic: &[u8], most: usize) {
        if self.limit_of(topic).is_none() {
            let mut name: Vec<u8> = Vec::with_capacity(topic.len());
            name.extend_from_slice(topic);
            self.topic_limits.push((name, most));
        }
    }

    fn limit_of(&self, topic: &[u8]) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.topic_limits.len() {
            if self.topic_limits[index].0.as_slice() == topic {
                return Some(self.topic_limits[index].1);
            }
            index += 1;
        }
        None
    }

    pub fn topic_peers(&self, topic: &[u8]) -> usize {
        self.router.topic_peers(topic)
    }

    pub fn peer_has_topic(&self, conn: u64, topic: &[u8]) -> bool {
        self.router.peer_has_topic(conn, topic)
    }

    pub fn in_any_mesh(&self, conn: u64) -> bool {
        self.router.in_any_mesh(conn)
    }

    pub fn penalty_of(&self, conn: u64) -> u32 {
        self.router.peer_penalty(conn).unwrap_or(0)
    }

    pub fn held_messages(&self) -> usize {
        self.router.held_count()
    }

    pub fn drop_stalled(&mut self, now: Now) {
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].dropped_frames > MOST_DROPPED_FRAMES {
                let conn = self.peers[index].conn;
                self.close(conn, CloseReason::Stalled, now);
            } else {
                index += 1;
            }
        }
    }

    pub fn publish(&mut self, topic: &[u8], compressed: &[u8], id: &MessageId, now: Now) -> Result<usize, PublishError> {
        let result = self.router.publish(topic, compressed, id, now.mono_ms);
        self.route_gossip();
        result
    }

    pub fn connection(&mut self, conn: u64) -> Option<&mut Connection> {
        let index = self.peer_index(conn)?;
        match &mut self.peers[index].connection {
            Some(connection) => Some(connection),
            None => None,
        }
    }

    pub fn weight(&self, conn: u64) -> u64 {
        match self.peer_index(conn) {
            Some(index) => match self.peers[index].candidate {
                Some(candidate) => self.candidates[candidate].weight,
                None => 0,
            },
            None => 0,
        }
    }

    pub fn node_id(&self, conn: u64) -> Option<[u8; 32]> {
        let candidate = self.peers[self.peer_index(conn)?].candidate?;
        if self.candidates[candidate].record.is_some() { Some(self.candidates[candidate].node_id) } else { None }
    }

    pub fn dismiss(&mut self, conn: u64, now: Now) {
        self.close(conn, CloseReason::Unwanted, now);
    }

    pub fn refuse(&mut self, conn: u64, now: Now) {
        self.close(conn, CloseReason::Refused, now);
    }

    pub fn set_chain(&mut self, chain: Chain) -> bool {
        self.limits.chain = chain;
        self.sign_record(self.advertised)
    }
}
