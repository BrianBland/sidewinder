use std::collections::VecDeque;

use beacon::config::Fork;
use beacon::config::Network;
use beacon::hash::same_bytes;
use beacon::light;
use beaconwire::asks::Ask;
use beaconwire::asks::Asks;
use beaconwire::friends;
use beaconwire::friends::Friends;
use beaconwire::topics::Topics;
use beaconwire::topics::SLOTS_AHEAD;
use beaconwire::wire;
use beaconwire::wire::Asked;
use beaconwire::wire::AskedKind;
use beaconwire::wire::Chunk;
use beaconwire::wire::Metadata;
use beaconwire::wire::Reading;
use beaconwire::wire::Status;
use beaconwire::wire::WireFault;
use clnet::connection::ConnEvent;
use clnet::record::BeaconChain;
use clnet::record::Chain;
use clnet::swarm;
use clnet::swarm::Limits;
use clnet::swarm::Machine;
use clnet::swarm::Now;
use clnet::swarm::Swarm;
use discv5::Enr;
use gossipsub::MessageId;
use gossipsub::Validation;

use crate::kinds;
use crate::kinds::Kind;
use crate::kinds::KINDS;
use crate::quota::Bucket;
use crate::subnets;

pub static SERVED: [&[u8]; 13] = [
    wire::STATUS_V2,
    wire::STATUS_V1,
    wire::GOODBYE,
    wire::PING,
    wire::METADATA_V3,
    wire::METADATA_V2,
    wire::METADATA_V1,
    wire::BLOCKS_BY_RANGE,
    wire::BLOCKS_BY_ROOT,
    wire::COLUMNS_BY_RANGE,
    wire::COLUMNS_BY_ROOT,
    wire::ENVELOPES_BY_RANGE,
    wire::ENVELOPES_BY_ROOT,
];
const SERVED_DATA: usize = 7;
const ASKED: [AskedKind; 6] = [
    AskedKind::BlocksByRange,
    AskedKind::BlocksByRoot,
    AskedKind::ColumnsByRange,
    AskedKind::ColumnsByRoot,
    AskedKind::EnvelopesByRange,
    AskedKind::EnvelopesByRoot,
];

pub const GOODBYE_SHUTDOWN: u64 = 1;
pub const GOODBYE_IRRELEVANT: u64 = 2;
pub const GOODBYE_FAULT: u64 = 3;
pub const GOODBYE_FULL: u64 = 129;
pub const MOST_CONCURRENT: u8 = 2;
pub const QUOTA_BLOCKS: u64 = 128;
pub const QUOTA_COLUMNS_SERVED: u64 = 4_096;
pub const QUOTA_COLUMNS_ASKED: u64 = 2_048;
const FAMILIES: usize = 3;
const MOST_SERVINGS: usize = 256;
const SERVE_BACKLOG_BYTES: usize = 524_288;
const ASK_MS: u64 = 10_000;
const DATA_QUIET_MS: u64 = 15_000;
const STATUS_MS: u64 = 300_000;
const PARTING_MS: u64 = 1_500;
const PING_MS: u64 = 45_000;
const TEND_MS: u64 = 1_000;
const PRUNE_MS: u64 = 10_000;
const SETTLE_MS: u64 = 30_000;
const LATE_MS: u64 = 60_000;
const MAX_STRIKES: u32 = 3;
const MAX_INBOUND_PER_WINDOW: u32 = 256;
const INBOUND_WINDOW_MS: u64 = 10_000;
const LEAST_PER_SUBNET: usize = 2;
const CLOCK_SLACK_MS: u64 = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    pub head_root: [u8; 32],
    pub head_slot: u64,
    pub finalized_root: [u8; 32],
    pub finalized_epoch: u64,
    pub earliest_slot: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub most_held: usize,
    pub most_held_bytes: usize,
    pub verdict_ms: u64,
    pub question_ms: u64,
    pub stall_ms: u64,
    pub most_gossip_backlog: usize,
}

impl Bounds {
    pub const USUAL: Bounds = Bounds { most_held: 16_384, most_held_bytes: 67_108_864, verdict_ms: 6_000, question_ms: 10_000, stall_ms: 30_000, most_gossip_backlog: 16_777_216 };
}

#[derive(Clone)]
pub struct Settings {
    pub network: Network,
    pub bootnodes: Vec<Enr>,
    pub target_peers: usize,
    pub discovery: bool,
    pub custody_groups: u64,
    pub standing: Standing,
    pub bounds: Bounds,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Complete,
    Refused(u8),
    Broken,
    TimedOut,
    OverBudget,
    Cancelled,
    NoPeer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    Arrival { ticket: u64, conn: u64, kind: Kind, fork: Fork, bytes: Vec<u8> },
    Answered { id: u64, conn: u64, chunks: Vec<Chunk>, outcome: Outcome },
    Question { ticket: u64, conn: u64, asked: Asked },
    More { ticket: u64 },
    Dropped { ticket: u64 },
    Status { conn: u64, status: Status },
    Custody { conn: u64, groups: u64, columns: u128 },
    Gone { conn: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Chunks { chunks: Vec<Vec<u8>>, last: bool },
    Unavailable,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    Connected { conn: u64, outbound: bool },
    Identified { conn: u64, agent: Vec<u8> },
    Closed { conn: u64, reason: swarm::CloseReason, agent: Vec<u8>, lasted_ms: u64 },
    Goodbye { conn: u64, code: u64, agent: Vec<u8> },
    BadPeer { conn: u64, what: &'static str },
    Parted { conn: u64, code: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tally {
    pub arrivals: [u64; KINDS],
    pub size_rejects: [u64; KINDS],
    pub unheld: u64,
    pub late_verdicts: u64,
    pub late_rejects: u64,
    pub questions: [u64; 6],
    pub bad_questions: u64,
    pub crowded_questions: u64,
    pub chunks_out: u64,
    pub bytes_out: u64,
    pub asks: u64,
    pub asks_failed: u64,
    pub requests_in: u64,
    pub published: u64,
    pub pruned: u64,
}

pub struct Peer {
    pub attnets: u64,
    pub seq: u64,
    pub outbound: bool,
    pub met_ms: u64,
    pinged_ms: u64,
    serving: [u8; 6],
    asking: [u8; 6],
    served: [Bucket; FAMILIES],
    asked: [Bucket; FAMILIES],
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Purpose {
    Status,
    Metadata,
    Ping,
    Goodbye,
    Data(u64),
}

struct Wanted {
    serial: u64,
    id: u64,
    conn: u64,
    kind: AskedKind,
    most_chunks: u64,
    chunks: Vec<Chunk>,
}

struct Serving {
    ticket: u64,
    conn: u64,
    stream: u32,
    kind: AskedKind,
    left: u64,
    sent: u64,
    queue: VecDeque<Vec<u8>>,
    last: bool,
    waiting: bool,
    asked_ms: u64,
    moved_ms: u64,
}

struct Held {
    id: MessageId,
    conn: u64,
    digest: [u8; 4],
    kind: Kind,
    data: Vec<u8>,
    bytes: usize,
}

struct Parting {
    conn: u64,
    until_ms: u64,
    refused: bool,
}

pub struct BeaconNet {
    network: Network,
    swarm: Swarm,
    node_id: [u8; 32],
    friends: Friends<Peer>,
    asks: Asks<Purpose>,
    topics: Topics<Kind>,
    wanted: Vec<Wanted>,
    next_wanted: u64,
    listening: bool,
    servings: Vec<Serving>,
    held: keyed::HashMap<u64, Held>,
    held_order: VecDeque<(u64, u64)>,
    expired: VecDeque<(u64, u64, u64)>,
    held_bytes: usize,
    parting: Vec<Parting>,
    outs: Vec<Out>,
    notes: Vec<Note>,
    standing: Standing,
    bounds: Bounds,
    custody: u64,
    columns: Vec<u64>,
    attestation_nets: [u64; subnets::SUBNETS_PER_NODE],
    seq: u64,
    digest: [u8; 4],
    followed: Option<u64>,
    target_peers: usize,
    max_peers: usize,
    next_ticket: u64,
    next_tend_ms: u64,
    next_prune_ms: u64,
    turn: usize,
    stopped: bool,
    pub tally: Tally,
}

pub fn gossip_settings(bounds: &Bounds) -> gossipsub::Config {
    let mut gossip = gossipsub::Config::OP_STACK;
    gossip.heartbeat_ms = 700;
    gossip.history_length = 6;
    gossip.seen_ttl_ms = 768_000;
    gossip.max_seen = 262_144;
    gossip.max_peer_topics = 512;
    gossip.max_pending_validation = bounds.most_held;
    gossip.max_transmit_bytes = snappy::max_compressed_len(wire::MAX_PAYLOAD_BYTES) + 1024;
    gossip.reject_penalty = 4;
    gossip.idontwant_bytes = 1_000;
    gossip.max_idontwant = 1_024;
    gossip.max_messages_per_heartbeat = 4_096;
    gossip.max_promise_penalty = 1;
    gossip.max_ihave_messages = 64;
    gossip
}

fn kind_index(kind: AskedKind) -> usize {
    match kind {
        AskedKind::BlocksByRange => 0,
        AskedKind::BlocksByRoot => 1,
        AskedKind::ColumnsByRange => 2,
        AskedKind::ColumnsByRoot => 3,
        AskedKind::EnvelopesByRange => 4,
        AskedKind::EnvelopesByRoot => 5,
    }
}

fn family(kind: AskedKind) -> usize {
    kind_index(kind) / 2
}

fn most_chunk_bytes(network: &Network, kind: AskedKind) -> usize {
    match kind {
        AskedKind::ColumnsByRange | AskedKind::ColumnsByRoot => Kind::Column(0).most_bytes(network),
        _ => wire::MAX_PAYLOAD_BYTES,
    }
}

fn clamped(asked: Asked) -> Asked {
    let most = wire::MAX_REQUEST_BLOCKS as u64;
    match asked {
        Asked::BlocksByRange { start, count } => Asked::BlocksByRange { start: start, count: if count > most { most } else { count } },
        Asked::ColumnsByRange { start, count, columns } => Asked::ColumnsByRange { start: start, count: if count > most { most } else { count }, columns: columns },
        Asked::EnvelopesByRange { start, count } => Asked::EnvelopesByRange { start: start, count: if count > most { most } else { count } },
        other => other,
    }
}

fn wanted_columns(asked: &Asked) -> u128 {
    match asked {
        Asked::ColumnsByRange { columns, .. } => subnets::column_bits(columns.as_slice()),
        Asked::ColumnsByRoot { wanted } => {
            let mut bits: u128 = 0;
            let mut index: usize = 0;
            while index < wanted.len() {
                bits |= subnets::column_bits(wanted[index].1.as_slice());
                index += 1;
            }
            bits
        }
        _ => 0,
    }
}

impl BeaconNet {
    pub fn new(settings: Settings, seed: &[u8; 32], now: Now) -> Option<BeaconNet> {
        let network = settings.network;
        let epoch = network.epoch_of(network.slot_at(now.wall_ms));
        let custody = if settings.custody_groups < subnets::CUSTODY_REQUIREMENT { subnets::CUSTODY_REQUIREMENT } else { settings.custody_groups };
        let max_peers = settings.target_peers + settings.target_peers / 4 + 2;
        let limits = Limits {
            chain: Chain::Beacon(BeaconChain {
                fork_id: network.fork_id_at(epoch).encode(),
                next_digest: network.next_digest_at(epoch),
                custody: custody,
                attnets: [0; 8],
            }),
            bootnodes: settings.bootnodes,
            discovery: settings.discovery,
            target_peers: settings.target_peers,
            max_peers: max_peers,
            max_dials: 16,
            dial_timeout_ms: 5_000,
            handshake_timeout_ms: 10_000,
            redial_backoff_ms: 120_000,
            full_redial_ms: 60_000,
            full_backoff_cap_ms: 900_000,
            dial_interval_ms: 250,
            full_high_water: 12,
            full_low_water: 8,
            max_backoff_ms: 3_600_000,
            stable_connection_ms: 30_000,
            lonely_lookup_interval_ms: 100,
            lookup_interval_ms: 500,
            max_lookups: 40,
            idle_lookup_interval_ms: 60_000,
            gossip: gossip_settings(&settings.bounds),
            trace_rpc: false,
            advertise_tcp_port: None,
            served: &SERVED,
            most_gossip_backlog: settings.bounds.most_gossip_backlog,
            heavy_first: true,
            least_per_sync_net: 0,
        };
        let swarm = Swarm::new(limits, seed)?;
        let node_id = friends::node_id_of(&swarm.local_peer())?;
        let mut net = BeaconNet {
            digest: network.digest_at(epoch),
            network: network,
            swarm: swarm,
            node_id: node_id,
            friends: Friends::new(MAX_STRIKES, MAX_INBOUND_PER_WINDOW, INBOUND_WINDOW_MS),
            asks: Asks::new(),
            topics: Topics::new(),
            wanted: Vec::new(),
            next_wanted: 1,
            listening: true,
            servings: Vec::new(),
            held: keyed::HashMap::default(),
            held_order: VecDeque::new(),
            expired: VecDeque::new(),
            held_bytes: 0,
            parting: Vec::new(),
            outs: Vec::new(),
            notes: Vec::new(),
            standing: settings.standing,
            bounds: settings.bounds,
            custody: custody,
            columns: subnets::sampled_columns(&node_id, custody),
            attestation_nets: subnets::subscribed_subnets(&node_id, epoch),
            seq: 1,
            followed: None,
            target_peers: settings.target_peers,
            max_peers: max_peers,
            next_ticket: 1,
            next_tend_ms: 0,
            next_prune_ms: now.mono_ms + SETTLE_MS,
            turn: 0,
            stopped: false,
            tally: Tally {
                arrivals: [0; KINDS],
                size_rejects: [0; KINDS],
                unheld: 0,
                late_verdicts: 0,
                late_rejects: 0,
                questions: [0; 6],
                bad_questions: 0,
                crowded_questions: 0,
                chunks_out: 0,
                bytes_out: 0,
                asks: 0,
                asks_failed: 0,
                requests_in: 0,
                published: 0,
                pruned: 0,
            },
        };
        net.sign(epoch);
        net.follow_forks(now);
        Some(net)
    }

    pub fn node_id(&self) -> &[u8; 32] {
        &self.node_id
    }

    pub fn digest(&self) -> [u8; 4] {
        self.digest
    }

    pub fn custody_groups(&self) -> u64 {
        self.custody
    }

    pub fn sampled(&self) -> &[u64] {
        self.columns.as_slice()
    }

    pub fn attestation_nets(&self) -> [u64; subnets::SUBNETS_PER_NODE] {
        self.attestation_nets
    }

    pub fn friend_count(&self) -> usize {
        self.friends.list.len()
    }

    pub fn friends(&self) -> &Friends<Peer> {
        &self.friends
    }

    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    pub fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    pub fn serving_count(&self) -> usize {
        self.servings.len()
    }

    pub fn topic_names(&self) -> Vec<Vec<u8>> {
        let mut names: Vec<Vec<u8>> = Vec::with_capacity(self.topics.list.len());
        let mut index: usize = 0;
        while index < self.topics.list.len() {
            names.push(self.topics.list[index].name.clone());
            index += 1;
        }
        names
    }

    pub fn set_gossip(&mut self, on: bool, now: Now) {
        if self.listening == on {
            return;
        }
        self.listening = on;
        self.followed = None;
        if !on {
            while !self.topics.list.is_empty() {
                self.topics.leave(&mut self.swarm, 0, now.mono_ms);
            }
        }
    }

    pub fn gossips(&self) -> bool {
        self.listening
    }

    pub fn net_stats(&self) -> swarm::Stats {
        self.swarm.stats()
    }

    pub fn mesh_size(&self, kind: Kind) -> usize {
        self.swarm.mesh_size(wire::topic(self.digest, kind.name().as_slice()).as_slice())
    }

    pub fn topic_peers(&self, kind: Kind) -> usize {
        self.swarm.topic_peers(wire::topic(self.digest, kind.name().as_slice()).as_slice())
    }

    pub fn take_outs(&mut self) -> Vec<Out> {
        core::mem::take(&mut self.outs)
    }

    pub fn take_notes(&mut self) -> Vec<Note> {
        core::mem::take(&mut self.notes)
    }

    pub fn seen(&self) -> Vec<swarm::Seen> {
        self.swarm.seen()
    }

    pub fn local_peer(&self) -> multiaddr::PeerId {
        self.swarm.local_peer()
    }

    pub fn local_record(&self) -> &discv5::Enr {
        self.swarm.local_record()
    }

    pub fn metadata(&self) -> Metadata {
        Metadata { seq: self.seq, attnets: subnets::subnet_bits(self.attestation_nets.as_slice()), syncnets: 0, custody: self.custody }
    }

    pub fn local_status(&self) -> Status {
        Status {
            digest: self.digest,
            finalized_root: self.standing.finalized_root,
            finalized_epoch: self.standing.finalized_epoch,
            head_root: self.standing.head_root,
            head_slot: self.standing.head_slot,
            earliest_slot: self.standing.earliest_slot,
        }
    }

    pub fn set_status(&mut self, standing: Standing) {
        self.standing = standing;
    }

    pub fn set_groups(&mut self, groups: u64, now: Now) {
        let wanted = if groups < subnets::CUSTODY_REQUIREMENT { subnets::CUSTODY_REQUIREMENT } else if groups > 128 { 128 } else { groups };
        if wanted == self.custody {
            return;
        }
        self.custody = wanted;
        self.columns = subnets::sampled_columns(&self.node_id, wanted);
        let kept = subnets::column_bits(self.columns.as_slice());
        let mut index: usize = 0;
        while index < self.topics.list.len() {
            match self.topics.list[index].kind {
                Kind::Column(column) if kept >> column & 1 == 0 => {
                    self.topics.leave(&mut self.swarm, index, now.mono_ms);
                }
                _ => index += 1,
            }
        }
        self.seq += 1;
        self.followed = None;
        self.follow_forks(now);
        self.sign(self.network.epoch_of(self.slot(now)));
    }

    fn sign(&mut self, epoch: u64) {
        let bits = subnets::subnet_bits(self.attestation_nets.as_slice());
        self.swarm.set_chain(Chain::Beacon(BeaconChain {
            fork_id: self.network.fork_id_at(epoch).encode(),
            next_digest: self.network.next_digest_at(epoch),
            custody: self.custody,
            attnets: bits.to_le_bytes(),
        }));
    }

    fn slot(&self, now: Now) -> u64 {
        self.network.slot_at(now.wall_ms.saturating_add(CLOCK_SLACK_MS))
    }

    fn join_all(&mut self, epoch: u64, now: Now) {
        if !self.listening {
            return;
        }
        let digest = self.network.digest_at(epoch);
        let fork = self.network.fork_at(epoch);
        let mut wanted = kinds::common(fork);
        let mut index: usize = 0;
        while index < self.attestation_nets.len() {
            wanted.push(Kind::Attestation(self.attestation_nets[index] as u8));
            index += 1;
        }
        if fork.at_least(Fork::Fulu) {
            index = 0;
            while index < self.columns.len() {
                wanted.push(Kind::Column(self.columns[index] as u8));
                index += 1;
            }
        }
        index = 0;
        while index < wanted.len() {
            let kind = wanted[index];
            if self.topics.join(&mut self.swarm, digest, fork, kind.name().as_slice(), kind, now.mono_ms) {
                let name = wire::topic(digest, kind.name().as_slice());
                self.swarm.limit_topic(name.as_slice(), kind.most_bytes(&self.network));
            }
            index += 1;
        }
    }

    fn follow_forks(&mut self, now: Now) {
        let slot = self.slot(now);
        if self.followed == Some(slot) {
            return;
        }
        self.followed = Some(slot);
        let epoch = self.network.epoch_of(slot);
        let mut changed = false;
        let nets = subnets::subscribed_subnets(&self.node_id, epoch);
        if nets != self.attestation_nets {
            self.attestation_nets = nets;
            let mut index: usize = 0;
            while index < self.topics.list.len() {
                match self.topics.list[index].kind {
                    Kind::Attestation(net) if net as u64 != nets[0] && net as u64 != nets[1] => {
                        self.topics.leave(&mut self.swarm, index, now.mono_ms);
                    }
                    _ => index += 1,
                }
            }
            self.seq += 1;
            changed = true;
        }
        self.join_all(epoch, now);
        let ahead = self.network.epoch_of(slot + SLOTS_AHEAD);
        if ahead != epoch {
            self.join_all(ahead, now);
        }
        let digest = self.network.digest_at(epoch);
        if !same_bytes(digest.as_slice(), self.digest.as_slice()) {
            self.digest = digest;
            changed = true;
        }
        if changed {
            self.sign(epoch);
        }
        self.topics.retire(&mut self.swarm, &self.network, epoch, now.mono_ms);
    }

    fn open(&mut self, conn: u64, purpose: Purpose, protocols: &[&'static [u8]], bodies: Vec<Vec<u8>>, reading: Reading, now: Now) -> bool {
        let opened = self.asks.open(&mut self.swarm, conn, purpose, protocols, bodies, reading, now);
        self.tally.asks += opened as u64;
        opened
    }

    fn open_one(&mut self, conn: u64, purpose: Purpose, protocol: &'static [u8], plain: &[u8], most: usize, now: Now) -> bool {
        let mut bodies: Vec<Vec<u8>> = Vec::with_capacity(1);
        bodies.push(wire::request(plain));
        self.open(conn, purpose, &[protocol], bodies, Reading::new(false, most), now)
    }

    fn send_status(&mut self, conn: u64, now: Now) {
        let status = self.local_status();
        let mut bodies: Vec<Vec<u8>> = Vec::with_capacity(2);
        bodies.push(wire::request(status.encode(true).as_slice()));
        bodies.push(wire::request(status.encode(false).as_slice()));
        self.open(conn, Purpose::Status, &[wire::STATUS_V2, wire::STATUS_V1], bodies, Reading::new(false, wire::STATUS_BYTES), now);
    }

    fn ask_metadata(&mut self, conn: u64, now: Now) {
        self.open_one(conn, Purpose::Metadata, wire::METADATA_V3, &[], 64, now);
    }

    pub fn part(&mut self, conn: u64, code: u64, now: Now) {
        if self.friends.index(conn).is_none() {
            return;
        }
        let mut index: usize = 0;
        while index < self.parting.len() {
            if self.parting[index].conn == conn {
                return;
            }
            index += 1;
        }
        let said = self.open_one(conn, Purpose::Goodbye, wire::GOODBYE, code.to_le_bytes().as_slice(), 8, now);
        self.notes.push(Note::Parted { conn: conn, code: code });
        let refused = code != GOODBYE_FULL && code != GOODBYE_SHUTDOWN;
        if said {
            self.parting.push(Parting { conn: conn, until_ms: now.mono_ms + PARTING_MS, refused: refused });
        } else {
            self.close(conn, refused, now);
        }
    }

    fn close(&mut self, conn: u64, refused: bool, now: Now) {
        if refused {
            self.swarm.refuse(conn, now);
        } else {
            self.swarm.dismiss(conn, now);
        }
    }

    fn finish_parting(&mut self, conn: u64, now: Now) {
        let mut index: usize = 0;
        while index < self.parting.len() {
            if self.parting[index].conn == conn {
                let gone = self.parting.swap_remove(index);
                self.close(conn, gone.refused, now);
                return;
            }
            index += 1;
        }
    }

    pub fn farewell(&mut self, now: Now) {
        self.stopped = true;
        let mut index: usize = 0;
        while index < self.friends.list.len() {
            let conn = self.friends.list[index].conn;
            self.part(conn, GOODBYE_SHUTDOWN, now);
            index += 1;
        }
    }

    pub fn blame(&mut self, conn: u64, what: &'static str, now: Now) {
        let index = match self.friends.index(conn) {
            Some(index) => index,
            None => return,
        };
        let last = self.friends.strike(index);
        self.notes.push(Note::BadPeer { conn: conn, what: what });
        if last {
            self.part(conn, GOODBYE_FAULT, now);
        }
    }

    fn drain_swarm(&mut self, now: Now) {
        let events = self.swarm.take_events();
        let mut index: usize = 0;
        while index < events.len() {
            match &events[index] {
                swarm::Event::PeerConnected { conn, peer, ip, port: _, outbound } => {
                    let custody = self.swarm.weight(*conn);
                    let more = Peer {
                        attnets: self.swarm.carried_by(*conn).0,
                        seq: 0,
                        outbound: *outbound,
                        met_ms: now.mono_ms,
                        pinged_ms: now.mono_ms,
                        serving: [0; 6],
                        asking: [0; 6],
                        served: [Bucket::full(QUOTA_BLOCKS, now.mono_ms), Bucket::full(QUOTA_COLUMNS_SERVED, now.mono_ms), Bucket::full(QUOTA_BLOCKS, now.mono_ms)],
                        asked: [Bucket::full(QUOTA_BLOCKS, now.mono_ms), Bucket::full(QUOTA_COLUMNS_ASKED, now.mono_ms), Bucket::full(QUOTA_BLOCKS, now.mono_ms)],
                    };
                    self.friends.meet(*conn, *ip, peer, now, more);
                    self.learn_custody(*conn, custody);
                    self.notes.push(Note::Connected { conn: *conn, outbound: *outbound });
                    if self.stopped {
                        self.part(*conn, GOODBYE_SHUTDOWN, now);
                    } else if *outbound {
                        self.send_status(*conn, now);
                    }
                }
                swarm::Event::PeerClosed { conn, reason, established, received_bytes: _ } => {
                    if *established {
                        self.lose(*conn, *reason, now);
                    }
                }
                swarm::Event::PeerIdentified { conn, agent, gossip: _ } => {
                    if let Some(at) = self.friends.index(*conn) {
                        self.friends.list[at].agent = agent.clone();
                        self.notes.push(Note::Identified { conn: *conn, agent: agent.clone() });
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }

    fn lose(&mut self, conn: u64, reason: swarm::CloseReason, now: Now) {
        let lost = self.asks.lose(conn);
        let mut index: usize = 0;
        while index < lost.len() {
            self.tally.asks_failed += 1;
            if let Purpose::Data(serial) = lost[index].purpose {
                self.finish_data(serial, Outcome::Broken);
            }
            index += 1;
        }
        index = 0;
        while index < self.servings.len() {
            if self.servings[index].conn == conn {
                let gone = self.servings.swap_remove(index);
                self.outs.push(Out::Dropped { ticket: gone.ticket });
            } else {
                index += 1;
            }
        }
        index = 0;
        while index < self.parting.len() {
            if self.parting[index].conn == conn {
                self.parting.swap_remove(index);
            } else {
                index += 1;
            }
        }
        if let Some(friend) = self.friends.lose(conn) {
            self.notes.push(Note::Closed { conn: conn, reason: reason, agent: friend.agent, lasted_ms: now.mono_ms.saturating_sub(friend.more.met_ms) });
            self.outs.push(Out::Gone { conn: conn });
        }
    }

    fn learn_custody(&mut self, conn: u64, custody: u64) {
        if self.friends.learn_custody(conn, custody) {
            if let Some(at) = self.friends.index(conn) {
                let columns = subnets::column_bits(self.friends.list[at].columns.as_slice());
                self.outs.push(Out::Custody { conn: conn, groups: custody, columns: columns });
            }
        }
    }

    fn reply(&mut self, conn: u64, stream: u32, bytes: &[u8]) {
        if let Some(connection) = self.swarm.connection(conn) {
            connection.answer(stream, bytes);
        }
    }

    fn on_request(&mut self, conn: u64, stream: u32, protocol: usize, body: &[u8], now: Now) {
        let index = match self.friends.index(conn) {
            Some(index) => index,
            None => return,
        };
        self.tally.requests_in += 1;
        if !self.friends.admit(index, now) {
            self.notes.push(Note::BadPeer { conn: conn, what: "request flood" });
            self.swarm.refuse(conn, now);
            return;
        }
        if protocol >= SERVED_DATA && protocol < SERVED.len() {
            self.on_question(conn, index, stream, ASKED[protocol - SERVED_DATA], body, now);
            return;
        }
        let answer = if protocol == wire::SERVED_STATUS_V2 || protocol == wire::SERVED_STATUS_V1 {
            let given = match wire::read_request(body, wire::STATUS_BYTES) {
                Ok(plain) => Status::decode(plain.as_slice()),
                Err(_) => None,
            };
            match given {
                Some(status) => {
                    let ours = wire::answer(wire::SUCCESS, self.local_status().encode(protocol == wire::SERVED_STATUS_V2).as_slice());
                    self.reply(conn, stream, ours.as_slice());
                    self.on_status(conn, status, now);
                    return;
                }
                None => {
                    self.blame(conn, "status", now);
                    wire::answer(wire::INVALID_REQUEST, b"status")
                }
            }
        } else if protocol == wire::SERVED_PING {
            if let Ok(plain) = wire::read_request(body, 8) {
                if plain.len() == 8 {
                    self.on_seq(conn, light::number(plain.as_slice()), now);
                }
            }
            wire::answer(wire::SUCCESS, self.seq.to_le_bytes().as_slice())
        } else if protocol == wire::SERVED_GOODBYE {
            if let Ok(plain) = wire::read_request(body, 8) {
                if plain.len() == 8 {
                    let code = light::number(plain.as_slice());
                    self.notes.push(Note::Goodbye { conn: conn, code: code, agent: self.friends.list[index].agent.clone() });
                    self.close(conn, code != GOODBYE_SHUTDOWN && code != GOODBYE_FULL, now);
                    return;
                }
            }
            wire::answer(wire::INVALID_REQUEST, b"goodbye")
        } else if protocol == wire::SERVED_METADATA_V3 {
            wire::answer(wire::SUCCESS, self.metadata().encode(3).as_slice())
        } else if protocol == wire::SERVED_METADATA_V2 {
            wire::answer(wire::SUCCESS, self.metadata().encode(2).as_slice())
        } else {
            wire::answer(wire::SUCCESS, self.metadata().encode(1).as_slice())
        };
        self.reply(conn, stream, answer.as_slice());
    }

    fn on_question(&mut self, conn: u64, index: usize, stream: u32, kind: AskedKind, body: &[u8], now: Now) {
        let at = kind_index(kind);
        self.tally.questions[at] += 1;
        let asked = match wire::read_request(body, kind.most_request_bytes()) {
            Ok(plain) => Asked::decode(kind, plain.as_slice()),
            Err(_) => None,
        };
        let asked = match asked {
            Some(asked) => clamped(asked),
            None => {
                self.tally.bad_questions += 1;
                self.reply(conn, stream, wire::answer(wire::INVALID_REQUEST, b"request").as_slice());
                self.blame(conn, "request", now);
                return;
            }
        };
        if self.friends.list[index].status.is_none() || self.friends.list[index].more.serving[at] >= MOST_CONCURRENT || self.servings.len() >= MOST_SERVINGS {
            self.tally.crowded_questions += 1;
            if let Some(connection) = self.swarm.connection(conn) {
                connection.refuse_request(stream);
            }
            return;
        }
        self.friends.list[index].more.serving[at] += 1;
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        self.servings.push(Serving {
            ticket: ticket,
            conn: conn,
            stream: stream,
            kind: kind,
            left: asked.most_chunks(),
            sent: 0,
            queue: VecDeque::new(),
            last: false,
            waiting: true,
            asked_ms: now.mono_ms,
            moved_ms: now.mono_ms,
        });
        self.outs.push(Out::Question { ticket: ticket, conn: conn, asked: asked });
    }

    fn serving_index(&self, ticket: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.servings.len() {
            if self.servings[index].ticket == ticket {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn end_serving(&mut self, index: usize, last_words: Option<Vec<u8>>) -> Serving {
        let gone = self.servings.swap_remove(index);
        if let Some(connection) = self.swarm.connection(gone.conn) {
            match last_words {
                Some(words) => connection.answer(gone.stream, words.as_slice()),
                None => connection.answer_end(gone.stream),
            }
        }
        if let Some(at) = self.friends.index(gone.conn) {
            let open = &mut self.friends.list[at].more.serving[kind_index(gone.kind)];
            *open = open.saturating_sub(1);
        }
        gone
    }

    pub fn answer(&mut self, ticket: u64, reply: Reply, now: Now) {
        let index = match self.serving_index(ticket) {
            Some(index) => index,
            None => return,
        };
        match reply {
            Reply::Chunks { chunks, last } => {
                let serving = &mut self.servings[index];
                let mut chunks = chunks;
                let mut at: usize = 0;
                while at < chunks.len() {
                    serving.queue.push_back(core::mem::take(&mut chunks[at]));
                    at += 1;
                }
                serving.last = last;
                serving.waiting = false;
                serving.asked_ms = now.mono_ms;
                serving.moved_ms = now.mono_ms;
            }
            Reply::Unavailable => {
                self.end_serving(index, Some(wire::answer(wire::UNAVAILABLE, b"unavailable")));
            }
            Reply::Failed => {
                self.end_serving(index, Some(wire::answer(wire::SERVER_ERROR, b"failed")));
            }
        }
        self.serve(now);
    }

    fn serve(&mut self, now: Now) {
        let mut index: usize = 0;
        while index < self.servings.len() {
            let conn = self.servings[index].conn;
            let stream = self.servings[index].stream;
            let lane = family(self.servings[index].kind);
            let capacity = if lane == 1 { QUOTA_COLUMNS_SERVED } else { QUOTA_BLOCKS };
            let friend = self.friends.index(conn);
            let mut open = friend.is_some();
            while open && !self.servings[index].queue.is_empty() && self.servings[index].left > 0 {
                let backlog = match self.swarm.connection(conn) {
                    Some(connection) => connection.answer_backlog(stream),
                    None => None,
                };
                match backlog {
                    None => open = false,
                    Some(waiting) => {
                        if waiting > SERVE_BACKLOG_BYTES {
                            break;
                        }
                        let allowed = match friend {
                            Some(at) => self.friends.list[at].more.served[lane].take(capacity, 1, now.mono_ms),
                            None => false,
                        };
                        if !allowed {
                            break;
                        }
                        if let Some(chunk) = self.servings[index].queue.pop_front() {
                            if let Some(connection) = self.swarm.connection(conn) {
                                open = connection.answer_part(stream, &[wire::SUCCESS]) && connection.answer_part(stream, chunk.as_slice());
                            }
                            self.servings[index].moved_ms = now.mono_ms;
                            self.servings[index].left -= 1;
                            self.servings[index].sent += 1;
                            self.tally.chunks_out += 1;
                            self.tally.bytes_out += chunk.len() as u64;
                        }
                    }
                }
            }
            if open {
                open = match self.swarm.connection(conn) {
                    Some(connection) => connection.answer_backlog(stream).is_some(),
                    None => false,
                };
            }
            if open && !self.servings[index].waiting && now.mono_ms.saturating_sub(self.servings[index].moved_ms) > self.bounds.stall_ms {
                if let Some(connection) = self.swarm.connection(conn) {
                    connection.refuse_request(stream);
                }
                open = false;
            }
            if !open {
                let gone = self.end_serving(index, None);
                self.outs.push(Out::Dropped { ticket: gone.ticket });
                continue;
            }
            let serving = &mut self.servings[index];
            let drained = serving.queue.is_empty() || serving.left == 0;
            if drained && (serving.last || serving.left == 0) {
                let finished = serving.last;
                let gone = self.end_serving(index, None);
                if !finished {
                    self.outs.push(Out::Dropped { ticket: gone.ticket });
                }
                continue;
            }
            if drained && !serving.waiting {
                serving.waiting = true;
                serving.asked_ms = now.mono_ms;
                serving.moved_ms = now.mono_ms;
                self.outs.push(Out::More { ticket: serving.ticket });
            } else if serving.waiting && now.mono_ms.saturating_sub(serving.asked_ms) > self.bounds.question_ms {
                let gone = self.end_serving(index, Some(wire::answer(wire::SERVER_ERROR, b"late")));
                self.outs.push(Out::Dropped { ticket: gone.ticket });
                continue;
            }
            index += 1;
        }
    }

    fn on_status(&mut self, conn: u64, status: Status, now: Now) {
        let index = match self.friends.index(conn) {
            Some(index) => index,
            None => return,
        };
        self.friends.list[index].status = Some(status);
        self.friends.list[index].status_ms = now.mono_ms;
        if !same_bytes(status.digest.as_slice(), self.digest.as_slice()) {
            self.part(conn, GOODBYE_IRRELEVANT, now);
            return;
        }
        self.outs.push(Out::Status { conn: conn, status: status });
        if !self.friends.list[index].metadata_asked {
            self.friends.list[index].metadata_asked = true;
            self.ask_metadata(conn, now);
        }
    }

    fn wanted_index(&self, serial: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.wanted.len() {
            if self.wanted[index].serial == serial {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn finish_data(&mut self, serial: u64, outcome: Outcome) {
        let index = match self.wanted_index(serial) {
            Some(index) => index,
            None => return,
        };
        let done = self.wanted.swap_remove(index);
        if let Some(at) = self.friends.index(done.conn) {
            let open = &mut self.friends.list[at].more.asking[kind_index(done.kind)];
            *open = open.saturating_sub(1);
        }
        self.outs.push(Out::Answered { id: done.id, conn: done.conn, chunks: done.chunks, outcome: outcome });
    }

    fn drop_ask(&mut self, conn: u64, stream: u32) -> Option<Ask<Purpose>> {
        if let Some(connection) = self.swarm.connection(conn) {
            connection.cancel(stream);
        }
        self.asks.close(conn, stream)
    }

    fn on_answer(&mut self, conn: u64, stream: u32, bytes: &[u8], now: Now) {
        let mut chunks: Vec<Chunk> = Vec::new();
        let (purpose, read) = match self.asks.feed(conn, stream, bytes, &mut chunks) {
            Some(fed) => fed,
            None => return,
        };
        if !chunks.is_empty() {
            if let Some(at) = self.asks.index(conn, stream) {
                self.asks.list[at].started_ms = now.mono_ms;
            }
        }
        let mut verdict: Option<Outcome> = None;
        let mut item: usize = 0;
        while item < chunks.len() && verdict.is_none() {
            let chunk = core::mem::replace(&mut chunks[item], Chunk { code: 0, digest: [0; 4], plain: Vec::new() });
            item += 1;
            if chunk.code != wire::SUCCESS {
                verdict = Some(Outcome::Refused(chunk.code));
                continue;
            }
            match &purpose {
                Purpose::Status => match Status::decode(chunk.plain.as_slice()) {
                    Some(status) => self.on_status(conn, status, now),
                    None => self.blame(conn, "status", now),
                },
                Purpose::Metadata => match Metadata::decode(chunk.plain.as_slice()) {
                    Some(metadata) => {
                        if let Some(at) = self.friends.index(conn) {
                            self.friends.list[at].more.attnets = metadata.attnets;
                            self.friends.list[at].more.seq = metadata.seq;
                        }
                        if chunk.plain.len() == wire::METADATA_BYTES {
                            self.learn_custody(conn, metadata.custody);
                        }
                    }
                    None => self.blame(conn, "metadata", now),
                },
                Purpose::Goodbye => {}
                Purpose::Ping => {
                    if chunk.plain.len() == 8 {
                        self.on_seq(conn, light::number(chunk.plain.as_slice()), now);
                    }
                }
                Purpose::Data(serial) => {
                    if let Some(at) = self.wanted_index(*serial) {
                        if self.wanted[at].chunks.len() as u64 >= self.wanted[at].most_chunks {
                            self.wanted[at].chunks.clear();
                            self.blame(conn, "more than asked", now);
                            verdict = Some(Outcome::Broken);
                        } else {
                            self.wanted[at].chunks.push(chunk);
                        }
                    }
                }
            }
        }
        if verdict.is_none() {
            verdict = match read {
                Ok(()) => None,
                Err(WireFault::Budget) => Some(Outcome::OverBudget),
                Err(_) => {
                    if let Purpose::Data(serial) = &purpose {
                        if let Some(at) = self.wanted_index(*serial) {
                            self.wanted[at].chunks.clear();
                        }
                    }
                    self.blame(conn, "response", now);
                    Some(Outcome::Broken)
                }
            };
        }
        if let Some(outcome) = verdict {
            if let Some(ask) = self.drop_ask(conn, stream) {
                self.after_ask(&ask, outcome, now);
            }
        }
    }

    fn finish_ask(&mut self, conn: u64, stream: u32, clean: bool, now: Now) {
        if let Some(ask) = self.asks.close(conn, stream) {
            let fine = clean && ask.reading.is_clean();
            self.after_ask(&ask, if fine { Outcome::Complete } else { Outcome::Broken }, now);
        }
    }

    fn after_ask(&mut self, ask: &Ask<Purpose>, outcome: Outcome, now: Now) {
        let fine = outcome == Outcome::Complete;
        if !fine {
            self.tally.asks_failed += 1;
        }
        match &ask.purpose {
            Purpose::Status => {
                let unknown = match self.friends.index(ask.conn) {
                    Some(at) => self.friends.list[at].status.is_none(),
                    None => false,
                };
                if unknown && (!fine || ask.answers == 0) {
                    self.swarm.dismiss(ask.conn, now);
                }
            }
            Purpose::Goodbye => self.finish_parting(ask.conn, now),
            Purpose::Data(serial) => self.finish_data(*serial, outcome),
            Purpose::Metadata | Purpose::Ping => {}
        }
    }

    fn on_seq(&mut self, conn: u64, theirs: u64, now: Now) {
        if let Some(index) = self.friends.index(conn) {
            if theirs > self.friends.list[index].more.seq && self.friends.list[index].status.is_some() {
                self.friends.list[index].more.seq = theirs;
                self.ask_metadata(conn, now);
            }
        }
    }

    fn choose(&mut self, asked: &Asked, preferred: &[u64], avoid: &[u64], now: Now) -> Option<u64> {
        let kind = asked.kind();
        let at = kind_index(kind);
        let lane = family(kind);
        let capacity = if lane == 1 { QUOTA_COLUMNS_ASKED } else { QUOTA_BLOCKS };
        let cost = if asked.most_chunks() > capacity { capacity } else { asked.most_chunks() };
        let columns = wanted_columns(asked);
        let count = if preferred.is_empty() { self.friends.list.len() } else { preferred.len() };
        let mut tried: usize = 0;
        while tried < count {
            let index = if preferred.is_empty() {
                self.turn = self.turn.wrapping_add(1);
                Some(self.turn % count)
            } else {
                self.friends.index(preferred[tried])
            };
            tried += 1;
            let index = match index {
                Some(index) => index,
                None => continue,
            };
            let friend = &mut self.friends.list[index];
            let held = subnets::column_bits(friend.columns.as_slice());
            let covers = columns & !held == 0 || (!preferred.is_empty() && friend.custody == 0);
            if friend.status.is_none() || friend.more.asking[at] >= MOST_CONCURRENT || !covers || avoid.contains(&friend.conn) {
                continue;
            }
            if !friend.more.asked[lane].take(capacity, cost, now.mono_ms) {
                continue;
            }
            return Some(friend.conn);
        }
        None
    }

    pub fn ask(&mut self, id: u64, asked: Asked, preferred: &[u64], avoid: &[u64], budget: usize, now: Now) -> Option<u64> {
        let kind = asked.kind();
        let mut conn: u64 = 0;
        let mut opened = false;
        let serial = self.next_wanted;
        self.next_wanted += 1;
        if !self.stopped && asked.most_chunks() > 0 {
            if let Some(chosen) = self.choose(&asked, preferred, avoid, now) {
                conn = chosen;
                let mut bodies: Vec<Vec<u8>> = Vec::with_capacity(1);
                bodies.push(wire::request(asked.encode().as_slice()));
                let reading = Reading::within(true, most_chunk_bytes(&self.network, kind), budget);
                opened = self.open(chosen, Purpose::Data(serial), &[kind.protocol()], bodies, reading, now);
            }
        }
        if !opened {
            self.outs.push(Out::Answered { id: id, conn: conn, chunks: Vec::new(), outcome: Outcome::NoPeer });
            return None;
        }
        if let Some(at) = self.friends.index(conn) {
            self.friends.list[at].more.asking[kind_index(kind)] += 1;
        }
        self.wanted.push(Wanted { serial: serial, id: id, conn: conn, kind: kind, most_chunks: asked.most_chunks(), chunks: Vec::new() });
        Some(conn)
    }

    pub fn ask_status(&mut self, older_than_ms: u64, now: Now) {
        let mut index: usize = 0;
        while index < self.friends.list.len() {
            let friend = &mut self.friends.list[index];
            if friend.status.is_some() && now.mono_ms.saturating_sub(friend.status_ms) > older_than_ms {
                friend.status_ms = now.mono_ms;
                let conn = friend.conn;
                self.send_status(conn, now);
            }
            index += 1;
        }
    }

    pub fn cancel(&mut self, id: u64, now: Now) {
        let mut serials: Vec<u64> = Vec::new();
        let mut index: usize = 0;
        while index < self.wanted.len() {
            if self.wanted[index].id == id {
                serials.push(self.wanted[index].serial);
            }
            index += 1;
        }
        let mut each: usize = 0;
        while each < serials.len() {
            index = 0;
            while index < self.asks.list.len() {
                if self.asks.list[index].purpose == Purpose::Data(serials[each]) {
                    let conn = self.asks.list[index].conn;
                    let stream = self.asks.list[index].stream;
                    if let Some(ask) = self.drop_ask(conn, stream) {
                        self.after_ask(&ask, Outcome::Cancelled, now);
                    }
                    break;
                }
                index += 1;
            }
            each += 1;
        }
    }

    pub fn publish(&mut self, kind: Kind, plain: &[u8], now: Now) -> usize {
        let topic = wire::topic(self.digest, kind.name().as_slice());
        let mut data: Vec<u8> = Vec::new();
        if plain.len() > kind.most_bytes(&self.network) || snappy::compress(plain, &mut data).is_err() {
            return 0;
        }
        let mut scratch: Vec<u8> = Vec::new();
        let (id, _) = gossipsub::op_stack::message_id_within(topic.as_slice(), data.as_slice(), plain.len(), &mut scratch);
        self.tally.published += 1;
        self.swarm.publish(topic.as_slice(), data.as_slice(), &id, now).unwrap_or(0)
    }

    pub fn verdict(&mut self, ticket: u64, outcome: Validation, now: Now) {
        let held = match self.held.remove(&ticket) {
            Some(held) => held,
            None => {
                self.late(ticket, outcome, now);
                return;
            }
        };
        self.held_bytes -= held.bytes;
        let topic = wire::topic(held.digest, held.kind.name().as_slice());
        self.swarm.report(&held.id, topic.as_slice(), held.data.as_slice(), outcome, now);
    }

    fn late(&mut self, ticket: u64, outcome: Validation, now: Now) {
        let mut low: usize = 0;
        let mut high: usize = self.expired.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if self.expired[middle].0 < ticket {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low >= self.expired.len() || self.expired[low].0 != ticket {
            return;
        }
        let conn = self.expired[low].1;
        self.expired.remove(low);
        if outcome == Validation::Reject {
            self.tally.late_rejects += 1;
            self.swarm.report_late_reject(conn, now);
        }
    }

    pub fn flush(&mut self) {
        self.swarm.route_gossip();
    }

    fn on_rpc(&mut self, conn: u64, body: &[u8], now: Now) {
        let mut rpc = match self.swarm.read_rpc(conn, body, now) {
            Some(rpc) => rpc,
            None => return,
        };
        let mut index: usize = 0;
        while index < rpc.events.len() {
            if let gossipsub::Event::Message { peer, index: position, id } = rpc.events[index] {
                self.swarm.stats.fresh_messages += 1;
                let message = rpc.view.messages[position];
                let topic: &[u8] = match message.topic {
                    Some(span) => span.of(body),
                    None => &[],
                };
                let data = message.data.of(body);
                let size = rpc.plains[position].len();
                let mut place: Option<(Kind, Fork, [u8; 4])> = None;
                let settled = match self.topics.index(topic) {
                    None => Some(Validation::Ignore),
                    Some(at) => {
                        let kind = self.topics.list[at].kind;
                        place = Some((kind, self.topics.list[at].fork, self.topics.list[at].digest));
                        if !rpc.valid[position] || size < kind.least_bytes() {
                            self.tally.size_rejects[kind.index()] += 1;
                            Some(Validation::Reject)
                        } else if self.held.len() >= self.bounds.most_held || self.held_bytes + size + data.len() > self.bounds.most_held_bytes {
                            self.tally.unheld += 1;
                            Some(Validation::Ignore)
                        } else {
                            None
                        }
                    }
                };
                match (settled, place) {
                    (None, Some((kind, fork, digest))) => {
                        let ticket = self.next_ticket;
                        self.next_ticket += 1;
                        let mut kept: Vec<u8> = Vec::with_capacity(data.len());
                        kept.extend_from_slice(data);
                        let bytes = size + data.len();
                        self.held.insert(ticket, Held { id: id, conn: peer, digest: digest, kind: kind, data: kept, bytes: bytes });
                        self.held_order.push_back((ticket, now.mono_ms + self.bounds.verdict_ms));
                        self.held_bytes += bytes;
                        self.tally.arrivals[kind.index()] += 1;
                        self.outs.push(Out::Arrival { ticket: ticket, conn: peer, kind: kind, fork: fork, bytes: core::mem::take(&mut rpc.plains[position]) });
                    }
                    (Some(outcome), _) => self.swarm.report(&id, topic, data, outcome, now),
                    (None, None) => {}
                }
            }
            index += 1;
        }
        self.swarm.apply_penalties(rpc.events.as_slice(), now);
    }

    fn expire(&mut self, now: Now) {
        while let Some((ticket, until)) = self.held_order.front().copied() {
            if until > now.mono_ms {
                break;
            }
            self.held_order.pop_front();
            let conn = match self.held.get(&ticket) {
                Some(held) => held.conn,
                None => continue,
            };
            self.tally.late_verdicts += 1;
            self.verdict(ticket, Validation::Ignore, now);
            if self.expired.len() >= self.bounds.most_held {
                self.expired.pop_front();
            }
            self.expired.push_back((ticket, conn, now.mono_ms + LATE_MS));
        }
        while self.expired.front().is_some_and(|first| first.2 <= now.mono_ms) {
            self.expired.pop_front();
        }
        let mut index: usize = 0;
        while index < self.asks.list.len() {
            let limit = match self.asks.list[index].purpose {
                Purpose::Data(_) => DATA_QUIET_MS,
                Purpose::Goodbye => PARTING_MS,
                _ => ASK_MS,
            };
            if now.mono_ms.saturating_sub(self.asks.list[index].started_ms) > limit {
                let conn = self.asks.list[index].conn;
                let stream = self.asks.list[index].stream;
                if let Some(ask) = self.drop_ask(conn, stream) {
                    self.after_ask(&ask, Outcome::TimedOut, now);
                }
            } else {
                index += 1;
            }
        }
        index = 0;
        while index < self.parting.len() {
            if self.parting[index].until_ms <= now.mono_ms {
                let gone = self.parting.swap_remove(index);
                self.close(gone.conn, gone.refused, now);
            } else {
                index += 1;
            }
        }
        index = 0;
        while index < self.friends.list.len() {
            let conn = self.friends.list[index].conn;
            let quiet = now.mono_ms.saturating_sub(self.friends.list[index].status_ms);
            if self.friends.list[index].status.is_some() && quiet > STATUS_MS {
                self.friends.list[index].status_ms = now.mono_ms;
                self.send_status(conn, now);
            } else if self.friends.list[index].status.is_none() && quiet > 2 * ASK_MS {
                self.friends.list[index].status_ms = now.mono_ms;
                self.swarm.dismiss(conn, now);
            } else if self.friends.list[index].status.is_some() && now.mono_ms.saturating_sub(self.friends.list[index].more.pinged_ms) > PING_MS {
                self.friends.list[index].more.pinged_ms = now.mono_ms;
                let seq = self.seq;
                self.open_one(conn, Purpose::Ping, wire::PING, seq.to_le_bytes().as_slice(), 8, now);
            }
            index += 1;
        }
    }

    fn worth(&self, index: usize) -> i64 {
        let friend = &self.friends.list[index];
        let ours = subnets::subnet_bits(self.attestation_nets.as_slice());
        let sampled = subnets::column_bits(self.columns.as_slice());
        let held = subnets::column_bits(friend.columns.as_slice());
        let shared = (held & sampled).count_ones() as i64;
        let mut worth = 4 * (friend.more.attnets & ours).count_ones() as i64 + if shared > 8 { 8 } else { shared };
        if self.swarm.in_any_mesh(friend.conn) {
            worth += 3;
        }
        let mut busy: u8 = 0;
        let mut at: usize = 0;
        while at < 6 {
            busy += friend.more.asking[at] + friend.more.serving[at];
            at += 1;
        }
        if busy > 0 {
            worth += 2;
        }
        worth - 2 * friend.strikes as i64 - self.swarm.penalty_of(friend.conn) as i64
    }

    fn tend(&mut self, now: Now) {
        if now.mono_ms < self.next_tend_ms {
            return;
        }
        self.next_tend_ms = now.mono_ms + TEND_MS;
        let fresh = self.swarm.take_newcomers();
        let mut index: usize = 0;
        while index < fresh.len() {
            let groups = if fresh[index].custody == 0 { subnets::CUSTODY_REQUIREMENT } else { fresh[index].custody };
            let columns = subnets::column_bits(subnets::custody_columns(&fresh[index].node_id, groups).as_slice());
            self.swarm.set_columns(&fresh[index], columns);
            index += 1;
        }
        let mut thin_nets: u64 = 0;
        let mut thin_columns: u128 = 0;
        index = 0;
        while index < self.topics.list.len() {
            let topic = &self.topics.list[index];
            index += 1;
            if !same_bytes(topic.digest.as_slice(), self.digest.as_slice()) {
                continue;
            }
            match topic.kind {
                Kind::Attestation(net) => {
                    if self.swarm.topic_peers(topic.name.as_slice()) < LEAST_PER_SUBNET {
                        thin_nets |= 1u64 << net;
                    }
                }
                Kind::Column(column) => {
                    if self.swarm.topic_peers(topic.name.as_slice()) < LEAST_PER_SUBNET {
                        thin_columns |= 1u128 << column;
                    }
                }
                _ => {}
            }
        }
        self.swarm.seek(thin_nets, thin_columns, self.max_peers);
        self.swarm.drop_stalled(now);
        if self.friends.list.len() > self.target_peers && now.mono_ms >= self.next_prune_ms && !self.stopped {
            let mut least: Option<(i64, u64)> = None;
            index = 0;
            while index < self.friends.list.len() {
                if now.mono_ms.saturating_sub(self.friends.list[index].more.met_ms) >= SETTLE_MS {
                    let worth = self.worth(index);
                    if least.is_none_or(|(best, _)| worth < best) {
                        least = Some((worth, self.friends.list[index].conn));
                    }
                }
                index += 1;
            }
            if let Some((_, conn)) = least {
                self.next_prune_ms = now.mono_ms + PRUNE_MS;
                self.tally.pruned += 1;
                self.part(conn, GOODBYE_FULL, now);
            }
        }
    }
}

impl Machine for BeaconNet {
    type Keys = keyops::Native;

    fn swarm(&mut self) -> &mut Swarm {
        &mut self.swarm
    }

    fn step(&mut self, now: Now) {
        self.swarm.tick(now);
        self.drain_swarm(now);
        self.follow_forks(now);
        self.expire(now);
        self.serve(now);
        self.tend(now);
        self.drain_swarm(now);
        self.swarm.route_gossip();
    }

    fn on_stream(&mut self, conn: u64, bytes: &[u8], now: Now) {
        let events = self.swarm.receive(conn, bytes);
        let mut index: usize = 0;
        while index < events.len() {
            match &events[index] {
                ConnEvent::Rpc { body } => self.on_rpc(conn, body.as_slice(), now),
                ConnEvent::Request { stream, protocol, body } => self.on_request(conn, *stream, *protocol, body.as_slice(), now),
                ConnEvent::Answer { stream, bytes } => self.on_answer(conn, *stream, bytes.as_slice(), now),
                ConnEvent::AnswerEnd { stream, clean } => self.finish_ask(conn, *stream, *clean, now),
                other => {
                    self.swarm.on_connection(conn, other, now);
                    self.drain_swarm(now);
                }
            }
            index += 1;
        }
        self.swarm.route_gossip();
    }
}
