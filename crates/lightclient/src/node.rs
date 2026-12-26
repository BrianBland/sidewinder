use beacon::blocks;
use beacon::columns;
use beacon::columns::Assembled;
use beacon::columns::Assembler;
use beacon::columns::ColumnFault;
use beacon::config::Fork;
use beacon::config::Network;
use beacon::custody;
use beacon::execution;
use beacon::follow::Confirmed;
use beacon::follow::Contradiction;
use beacon::follow::Follower;
use beacon::follow::Need;
use beacon::follow::Notice;
use beacon::follow::Refusal;
use beacon::hash::same_bytes;
use beacon::light;
use beacon::light::Header;
use beacon::light::Update;
use beacon::rules;
use beacon::rules::Fault;
use beacon::roll;
use beacon::roll::Roll;
use beacon::roll::Single;
use beacon::roll::Singles;
use beacon::types::Types;
use beacon::types::BODY_PAYLOAD;
use beacon::types::BODY_REQUESTS;
use beacon::types::BODY_SYNC_AGGREGATE;
use beacon::types::COLUMNS;
use beacon::votes;
use beacon::votes::Votes;
use clnet::connection::ConnEvent;
use clnet::record::BeaconChain;
use clnet::record::Chain;
use clnet::swarm;
use clnet::swarm::Limits;
use clnet::swarm::Machine;
use clnet::swarm::Now;
use clnet::swarm::Swarm;
use discv5::Enr;
use gossipsub::Validation;
use multiaddr::PeerId;

use crate::blobs::BlobFault;
use crate::blobs::Helper;
use crate::blobs::Fetched;
use crate::blobs::Job;
use crate::blobs::JobReport;
use crate::blobs::Parts;
use crate::blobs::JOB_MS;
use crate::service::HeadEvent;
use crate::wire;
use crate::wire::Chunk;
use crate::wire::Reading;
use crate::wire::Status;

const CLOCK_SLACK_MS: u64 = 500;
const ASK_MS: u64 = 10_000;
const COLUMNS_MS: u64 = 5_000;
const STATUS_MS: u64 = 300_000;
const SYNC_RETRY_MS: u64 = 1_000;
const CALM_RETRY_MS: u64 = 60_000;
const POLL_MS: u64 = 6_000;
const GOODBYE_SHUTDOWN: u64 = 1;
const GOODBYE_FULL: u64 = 129;
const BOOTSTRAP_PATIENCE_MS: u64 = 120_000;
const QUIET_SLOTS: u64 = 2;
const MAX_LIGHT_BYTES: usize = 1 << 18;
const MAX_BLOCK_BYTES: usize = 10 << 20;
const MAX_KNOWN_BLOCKS: usize = 16;
const MAX_BLOCKS_PER_SLOT: usize = 4;
const MAX_EARLY: usize = 2_048;
const LEAST_PER_SYNC_NET: usize = 5;
const MAX_MISSES: u32 = 3;
const MAX_INBOUND_PER_WINDOW: u32 = 30;
const INBOUND_WINDOW_MS: u64 = 10_000;
const MAX_STRIKES: u32 = 3;
const DISPUTE_RANGES: usize = 3;
const MIN_FRESH_EPOCHS: u64 = 1_024;

const TOPIC_BLOCK: &[u8] = b"beacon_block";
const TOPIC_PAYLOAD: &[u8] = b"execution_payload";
const TOPIC_FINALITY: &[u8] = b"light_client_finality_update";
const TOPIC_OPTIMISTIC: &[u8] = b"light_client_optimistic_update";
const TOPIC_VOTES: &[u8] = b"sync_committee_contribution_and_proof";
const TOPICS_SINGLE: [&[u8]; 4] = [b"sync_committee_0", b"sync_committee_1", b"sync_committee_2", b"sync_committee_3"];

#[derive(Clone)]
pub struct Settings {
    pub network: Network,
    pub checkpoints: Vec<[u8; 32]>,
    pub bootnodes: Vec<Enr>,
    pub target_peers: usize,
    pub payloads: bool,
    pub discovery: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    Connected { conn: u64, custody: u64 },
    Closed { conn: u64, reason: swarm::CloseReason },
    Following { slot: u64 },
    StaleCheckpoint { slot: u64, epochs: u64 },
    Contradiction(Contradiction),
    Disputed { agree: usize, disagree: usize },
    Settled { agree: usize, disagree: usize },
    BadPeer { conn: u64, what: &'static str, fault: Option<Fault> },
    Goodbye { conn: u64, code: u64, agent: Vec<u8> },
    NoBootstrap { root: [u8; 32] },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TopicKind {
    Block,
    Payload,
    Finality,
    Optimistic,
    Votes,
    Single,
}

struct Topic {
    name: Vec<u8>,
    fork: Fork,
    kind: TopicKind,
    digest: [u8; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Purpose {
    Status,
    Metadata,
    Bootstrap([u8; 32]),
    Updates(u64),
    Finality,
    Optimistic,
    Block([u8; 32]),
    Columns(u64, [u8; 32]),
    Goodbye,
}

struct Ask {
    conn: u64,
    stream: u32,
    purpose: Purpose,
    reading: Reading,
    started_ms: u64,
    answers: u64,
}

struct Friend {
    conn: u64,
    ip: [u8; 4],
    status: Option<Status>,
    status_ms: u64,
    metadata_asked: bool,
    custody: u64,
    node_id: Option<[u8; 32]>,
    columns: Vec<u64>,
    refuses_light: bool,
    agent: Vec<u8>,
    strikes: u32,
    speed_ms: u64,
    window_ms: u64,
    window_count: u32,
}

struct KnownBlock {
    root: [u8; 32],
    slot: u64,
    header: Header,
    offered: Option<[u8; 32]>,
    commitments: Vec<u8>,
    votes: Votes,
    singles: Option<Singles>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tally {
    pub finality_updates: u64,
    pub optimistic_updates: u64,
    pub blocks: u64,
    pub payloads: u64,
    pub bad_payloads: u64,
    pub block_heads: u64,
    pub polled_heads: u64,
    pub vote_heads: u64,
    pub single_heads: u64,
    pub false_votes: u64,
    pub requests_in: u64,
    pub asks: u64,
    pub asks_failed: u64,
    pub light_refused: u64,
    pub light_unanswered: u64,
}

pub struct LightClient {
    network: Network,
    pub(crate) follower: Follower,
    swarm: Swarm,
    forms: Vec<Types>,
    assembler: Option<Assembler>,
    outside: bool,
    parts: Vec<Parts>,
    friends: Vec<Friend>,
    asks: Vec<Ask>,
    topics: Vec<Topic>,
    known: Vec<KnownBlock>,
    seen_payloads: Vec<(u64, [u8; 32])>,
    roll: Option<Roll>,
    early: Vec<(u64, Single)>,
    misses: u32,
    revealed: Option<[u8; 32]>,
    heads: Vec<HeadEvent>,
    notes: Vec<Note>,
    jobs: Vec<Job>,
    next_job: u64,
    payloads: bool,
    digest: [u8; 4],
    following: bool,
    disputed: bool,
    warned: bool,
    stopped: bool,
    next_sync_ms: u64,
    bootstrap_asked_ms: u64,
    starts_an_epoch: Option<[u8; 32]>,
    next_poll_ms: u64,
    turn: usize,
    pub tally: Tally,
}

pub fn gossip_settings() -> gossipsub::Config {
    let mut gossip = gossipsub::Config::OP_STACK;
    gossip.heartbeat_ms = 700;
    gossip.history_length = 6;
    gossip.seen_ttl_ms = 768_000;
    gossip.max_peer_topics = 512;
    gossip
}

fn chain_of(network: &Network, epoch: u64) -> Chain {
    Chain::Beacon(BeaconChain {
        fork_id: network.fork_id_at(epoch).encode(),
        next_digest: network.next_digest_at(epoch),
        custody: 0,
    })
}

fn node_id_of(peer: &PeerId) -> Option<[u8; 32]> {
    let key = peer.secp256k1_key()?;
    let point = secp256k1::decompress_pubkey(&key)?;
    Some(keccak::keccak256(point.as_slice()))
}

fn is_lie(fault: Fault) -> bool {
    match fault {
        Fault::Undecodable | Fault::TooFewSigners | Fault::Header => true,
        Fault::FinalityBranch | Fault::CommitteeBranch | Fault::Signature => true,
        _ => false,
    }
}

impl LightClient {
    pub fn new(settings: Settings, seed: &[u8; 32], now: Now) -> Option<LightClient> {
        if settings.checkpoints.is_empty() {
            return None;
        }
        let network = settings.network;
        let epoch = network.epoch_of(network.slot_at(now.wall_ms));
        let limits = Limits {
            chain: chain_of(&network, epoch),
            bootnodes: settings.bootnodes,
            discovery: settings.discovery,
            target_peers: settings.target_peers,
            max_peers: settings.target_peers + settings.target_peers / 2 + 1,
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
            gossip: gossip_settings(),
            trace_rpc: false,
            advertise_tcp_port: None,
            served: &wire::SERVED,
            heavy_first: true,
            least_per_sync_net: LEAST_PER_SYNC_NET,
        };
        let swarm = Swarm::new(limits, seed)?;
        let follower = Follower::new(network.clone(), settings.checkpoints.as_slice());
        let mut forms: Vec<Types> = Vec::new();
        let forks = [Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu, Fork::Gloas];
        let mut index: usize = 0;
        while index < forks.len() {
            forms.push(Types::new(network.preset, forks[index]));
            index += 1;
        }
        let mut client = LightClient {
            digest: network.digest_at(epoch),
            network: network,
            follower: follower,
            swarm: swarm,
            forms: forms,
            assembler: None,
            outside: false,
            parts: Vec::new(),
            friends: Vec::new(),
            asks: Vec::new(),
            topics: Vec::new(),
            known: Vec::new(),
            seen_payloads: Vec::new(),
            roll: None,
            early: Vec::new(),
            misses: 0,
            revealed: None,
            heads: Vec::new(),
            notes: Vec::new(),
            jobs: Vec::new(),
            next_job: 0,
            payloads: settings.payloads,
            following: false,
            disputed: false,
            warned: false,
            stopped: false,
            next_sync_ms: 0,
            bootstrap_asked_ms: 0,
            starts_an_epoch: None,
            next_poll_ms: 0,
            turn: 0,
            tally: Tally {
                finality_updates: 0,
                optimistic_updates: 0,
                blocks: 0,
                payloads: 0,
                bad_payloads: 0,
                block_heads: 0,
                polled_heads: 0,
                vote_heads: 0,
                single_heads: 0,
                false_votes: 0,
                requests_in: 0,
                asks: 0,
                asks_failed: 0,
                light_refused: 0,
                light_unanswered: 0,
            },
        };
        client.follow_topics(epoch, now);
        Some(client)
    }

    pub fn follower(&self) -> &Follower {
        &self.follower
    }

    pub fn friend_count(&self) -> usize {
        self.friends.len()
    }

    pub fn heavy_count(&self) -> usize {
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < self.friends.len() {
            if self.friends[index].columns.len() >= columns::NEEDED {
                count += 1;
            }
            index += 1;
        }
        count
    }

    pub fn friend_records(&self) -> Vec<Enr> {
        let mut records: Vec<Enr> = Vec::new();
        for heavy in [true, false] {
            let mut index: usize = 0;
            while index < self.friends.len() {
                if (self.friends[index].columns.len() >= columns::NEEDED) == heavy {
                    match self.swarm.record_of(self.friends[index].conn) {
                        Some(record) => records.push(record.clone()),
                        None => {}
                    }
                }
                index += 1;
            }
        }
        records
    }

    pub fn net_stats(&self) -> swarm::Stats {
        self.swarm.stats
    }

    pub fn is_disputed(&self) -> bool {
        self.disputed
    }

    pub fn take_heads(&mut self) -> Vec<HeadEvent> {
        core::mem::replace(&mut self.heads, Vec::new())
    }

    pub fn take_notes(&mut self) -> Vec<Note> {
        core::mem::replace(&mut self.notes, Vec::new())
    }

    fn slot(&self, now: Now) -> u64 {
        self.network.slot_at(now.wall_ms)
    }

    fn latest_slot(&self, now: Now) -> u64 {
        self.network.slot_at(now.wall_ms.saturating_add(CLOCK_SLACK_MS))
    }

    fn form(&self, fork: Fork) -> &Types {
        let rank = fork.rank() as usize;
        &self.forms[if rank == 0 { 0 } else { rank - 1 }]
    }

    fn follow_topics(&mut self, epoch: u64, now: Now) {
        let digest = self.network.digest_at(epoch);
        let fork = self.network.fork_at(epoch);
        let names: [(&[u8], TopicKind); 9] = [
            (TOPIC_FINALITY, TopicKind::Finality),
            (TOPIC_OPTIMISTIC, TopicKind::Optimistic),
            (TOPIC_BLOCK, TopicKind::Block),
            (TOPIC_VOTES, TopicKind::Votes),
            (TOPICS_SINGLE[0], TopicKind::Single),
            (TOPICS_SINGLE[1], TopicKind::Single),
            (TOPICS_SINGLE[2], TopicKind::Single),
            (TOPICS_SINGLE[3], TopicKind::Single),
            (TOPIC_PAYLOAD, TopicKind::Payload),
        ];
        let mut index: usize = 0;
        while index < names.len() {
            let (name, kind) = names[index];
            index += 1;
            if kind == TopicKind::Payload && (!self.payloads || !fork.at_least(Fork::Gloas)) {
                continue;
            }
            let full = wire::topic(digest, name);
            if self.topic_of(full.as_slice()).is_none() {
                self.swarm.subscribe(full.as_slice(), now.mono_ms);
                self.topics.push(Topic { name: full, fork: fork, kind: kind, digest: digest });
            }
        }
    }

    fn topic_of(&self, name: &[u8]) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.topics.len() {
            if same_bytes(self.topics[index].name.as_slice(), name) {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn follow_forks(&mut self, now: Now) {
        let slot = self.slot(now);
        let epoch = self.network.epoch_of(slot);
        self.follow_topics(self.network.epoch_of(slot + 8), now);
        let digest = self.network.digest_at(epoch);
        if !same_bytes(digest.as_slice(), self.digest.as_slice()) {
            self.digest = digest;
            self.swarm.set_chain(chain_of(&self.network, epoch));
        }
        if epoch < 2 {
            return;
        }
        let old = self.network.digest_at(epoch - 2);
        let mut index: usize = 0;
        while index < self.topics.len() {
            let topic = &self.topics[index];
            let current = same_bytes(topic.digest.as_slice(), digest.as_slice());
            let next = same_bytes(topic.digest.as_slice(), self.network.digest_at(epoch + 1).as_slice());
            if current || next || same_bytes(topic.digest.as_slice(), old.as_slice()) {
                index += 1;
            } else {
                let gone = self.topics.swap_remove(index);
                self.swarm.unsubscribe(gone.name.as_slice(), now.mono_ms);
            }
        }
    }

    fn friend_index(&self, conn: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.friends.len() {
            if self.friends[index].conn == conn {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn local_status(&self, now: Now) -> Status {
        let mut status = Status {
            digest: self.digest,
            finalized_root: [0u8; 32],
            finalized_epoch: 0,
            head_root: [0u8; 32],
            head_slot: 0,
            earliest_slot: self.slot(now),
        };
        if let Some(last) = self.follower.finalized() {
            status.finalized_root = last.beacon_root;
            status.finalized_epoch = last.slot.div_ceil(self.network.preset.slots_per_epoch);
            status.head_root = last.beacon_root;
            status.head_slot = last.slot;
        }
        if let Some(head) = self.follower.head() {
            status.head_root = head.beacon_root;
            status.head_slot = head.slot;
        }
        status
    }

    fn ask(
        &mut self,
        conn: u64,
        purpose: Purpose,
        protocols: &[&'static [u8]],
        bodies: Vec<Vec<u8>>,
        reading: Reading,
        now: Now,
    ) -> bool {
        let stream = match self.swarm.connection(conn) {
            Some(connection) => connection.ask(protocols, bodies),
            None => None,
        };
        match stream {
            Some(stream) => {
                self.tally.asks += 1;
                self.asks.push(Ask {
                    conn: conn,
                    stream: stream,
                    purpose: purpose,
                    reading: reading,
                    started_ms: now.mono_ms,
                    answers: 0,
                });
                true
            }
            None => false,
        }
    }

    fn ask_one(&mut self, conn: u64, purpose: Purpose, protocol: &'static [u8], plain: &[u8], context: bool, most: usize, now: Now) -> bool {
        let mut bodies: Vec<Vec<u8>> = Vec::with_capacity(1);
        bodies.push(wire::request(plain));
        self.ask(conn, purpose, &[protocol], bodies, Reading::new(context, most), now)
    }

    fn send_status(&mut self, conn: u64, now: Now) {
        let status = self.local_status(now);
        let mut bodies: Vec<Vec<u8>> = Vec::with_capacity(2);
        bodies.push(wire::request(status.encode(true).as_slice()));
        bodies.push(wire::request(status.encode(false).as_slice()));
        self.ask(conn, Purpose::Status, &[wire::STATUS_V2, wire::STATUS_V1], bodies, Reading::new(false, 92), now);
    }

    fn say_goodbye(&mut self, conn: u64, reason: u64, now: Now) {
        self.ask_one(conn, Purpose::Goodbye, wire::GOODBYE, reason.to_le_bytes().as_slice(), false, 8, now);
    }

    pub fn farewell(&mut self) {
        self.stopped = true;
        let now = clnet::reactor::clock();
        let mut index: usize = 0;
        while index < self.friends.len() {
            let conn = self.friends[index].conn;
            self.say_goodbye(conn, 1, now);
            index += 1;
        }
    }

    fn blame(&mut self, conn: u64, what: &'static str, now: Now) {
        self.blame_for(conn, what, None, now);
    }

    fn blame_for(&mut self, conn: u64, what: &'static str, fault: Option<Fault>, now: Now) {
        let index = match self.friend_index(conn) {
            Some(index) => index,
            None => return,
        };
        self.friends[index].strikes += 1;
        self.notes.push(Note::BadPeer { conn: conn, what: what, fault: fault });
        if self.friends[index].strikes >= MAX_STRIKES {
            self.say_goodbye(conn, 3, now);
            self.swarm.refuse(conn, now);
        }
    }

    fn drain_swarm(&mut self, now: Now) {
        let events = self.swarm.take_events();
        let mut index: usize = 0;
        while index < events.len() {
            match &events[index] {
                swarm::Event::PeerConnected { conn, peer, ip, port: _, outbound } => {
                    let node_id = node_id_of(peer);
                    let custody = self.swarm.weight(*conn);
                    self.friends.push(Friend {
                        conn: *conn,
                        ip: *ip,
                        status: None,
                        status_ms: now.mono_ms,
                        metadata_asked: false,
                        custody: 0,
                        node_id: node_id,
                        columns: Vec::new(),
                        refuses_light: false,
                        agent: Vec::new(),
                        strikes: 0,
                        speed_ms: 1_000,
                        window_ms: now.mono_ms,
                        window_count: 0,
                    });
                    self.learn_custody(*conn, custody);
                    if *outbound {
                        self.send_status(*conn, now);
                    }
                    self.notes.push(Note::Connected { conn: *conn, custody: custody });
                }
                swarm::Event::PeerClosed { conn, reason, established, received_bytes: _ } => {
                    if *established {
                        self.lose(*conn);
                        self.notes.push(Note::Closed { conn: *conn, reason: *reason });
                    }
                }
                swarm::Event::PeerIdentified { conn, agent, gossip: _ } => {
                    if let Some(at) = self.friend_index(*conn) {
                        self.friends[at].agent = agent.clone();
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }

    fn lose(&mut self, conn: u64) {
        if let Some(index) = self.friend_index(conn) {
            self.friends.swap_remove(index);
        }
        let mut index: usize = 0;
        while index < self.asks.len() {
            if self.asks[index].conn == conn {
                self.asks.swap_remove(index);
                self.tally.asks_failed += 1;
            } else {
                index += 1;
            }
        }
        index = 0;
        while index < self.jobs.len() {
            self.jobs[index].fail_helper(conn);
            index += 1;
        }
    }

    fn learn_custody(&mut self, conn: u64, custody: u64) {
        let index = match self.friend_index(conn) {
            Some(index) => index,
            None => return,
        };
        let friend = &mut self.friends[index];
        if friend.custody == custody || custody > custody::GROUPS {
            return;
        }
        friend.custody = custody;
        let mut held: Vec<u64> = Vec::new();
        if let Some(node_id) = &friend.node_id {
            let groups = custody::groups(node_id, custody);
            let mut at: usize = 0;
            while at < groups.len() {
                held.extend_from_slice(custody::columns_of_group(groups[at]).as_slice());
                at += 1;
            }
        }
        friend.columns = held;
    }

    fn on_request(&mut self, conn: u64, stream: u32, protocol: usize, body: &[u8], now: Now) {
        let index = match self.friend_index(conn) {
            Some(index) => index,
            None => return,
        };
        self.tally.requests_in += 1;
        let friend = &mut self.friends[index];
        if now.mono_ms.saturating_sub(friend.window_ms) > INBOUND_WINDOW_MS {
            friend.window_ms = now.mono_ms;
            friend.window_count = 0;
        }
        friend.window_count += 1;
        if friend.window_count > MAX_INBOUND_PER_WINDOW {
            self.swarm.dismiss(conn, now);
            return;
        }
        let mut reply = wire::answer(wire::UNAVAILABLE, b"no blocks here");
        if protocol == wire::SERVED_STATUS_V2 || protocol == wire::SERVED_STATUS_V1 {
            let given = match wire::read_request(body, 92) {
                Ok(plain) => Status::decode(plain.as_slice()),
                Err(_) => None,
            };
            reply = match given {
                Some(status) => {
                    self.on_status(conn, status, now);
                    wire::answer(wire::SUCCESS, self.local_status(now).encode(protocol == wire::SERVED_STATUS_V2).as_slice())
                }
                None => wire::answer(wire::INVALID_REQUEST, b"status"),
            };
        } else if protocol == wire::SERVED_PING {
            reply = wire::answer(wire::SUCCESS, 1u64.to_le_bytes().as_slice());
        } else if protocol == wire::SERVED_GOODBYE {
            if let Ok(plain) = wire::read_request(body, 8) {
                let code = light::number(plain.as_slice());
                self.notes.push(Note::Goodbye { conn: conn, code: code, agent: self.friends[index].agent.clone() });
                if code != GOODBYE_SHUTDOWN && code != GOODBYE_FULL {
                    self.swarm.refuse(conn, now);
                    return;
                }
            }
            reply = wire::answer(wire::SUCCESS, 1u64.to_le_bytes().as_slice());
        } else if protocol == wire::SERVED_METADATA_V3 {
            reply = wire::answer(wire::SUCCESS, wire::metadata(3).as_slice());
        } else if protocol == wire::SERVED_METADATA_V2 {
            reply = wire::answer(wire::SUCCESS, wire::metadata(2).as_slice());
        } else if protocol == wire::SERVED_METADATA_V1 {
            reply = wire::answer(wire::SUCCESS, wire::metadata(1).as_slice());
        }
        if let Some(connection) = self.swarm.connection(conn) {
            connection.answer(stream, reply.as_slice());
        }
    }

    fn on_status(&mut self, conn: u64, status: Status, now: Now) {
        let index = match self.friend_index(conn) {
            Some(index) => index,
            None => return,
        };
        self.friends[index].status = Some(status);
        self.friends[index].status_ms = now.mono_ms;
        if !same_bytes(status.digest.as_slice(), self.digest.as_slice()) {
            self.say_goodbye(conn, 2, now);
            self.swarm.refuse(conn, now);
            return;
        }
        if !self.friends[index].metadata_asked {
            self.friends[index].metadata_asked = true;
            self.ask_one(conn, Purpose::Metadata, wire::METADATA_V3, &[], false, 64, now);
        }
        self.count_votes();
    }

    fn count_votes(&mut self) {
        let mut ranges: Vec<([u8; 2], bool)> = Vec::new();
        let mut index: usize = 0;
        while index < self.friends.len() {
            let friend = &self.friends[index];
            if let Some(status) = &friend.status {
                if let Some(same) = self.follower.agrees(status.finalized_epoch, &status.finalized_root) {
                    let range = [friend.ip[0], friend.ip[1]];
                    let mut known = false;
                    let mut at: usize = 0;
                    while at < ranges.len() {
                        known = known || (ranges[at].0[0] == range[0] && ranges[at].0[1] == range[1] && ranges[at].1 == same);
                        at += 1;
                    }
                    if !known {
                        ranges.push((range, same));
                    }
                }
            }
            index += 1;
        }
        let mut agree: usize = 0;
        let mut disagree: usize = 0;
        index = 0;
        while index < ranges.len() {
            if ranges[index].1 {
                agree += 1;
            } else {
                disagree += 1;
            }
            index += 1;
        }
        let disputed = disagree >= DISPUTE_RANGES && disagree > agree;
        if disputed && !self.disputed {
            self.notes.push(Note::Disputed { agree: agree, disagree: disagree });
        } else if !disputed && self.disputed {
            self.notes.push(Note::Settled { agree: agree, disagree: disagree });
            if let Some(last) = self.follower.finalized() {
                self.heads.push(HeadEvent::Finalized(last));
            }
            if let Some(head) = self.follower.head() {
                self.heads.push(HeadEvent::Confirmed(head));
            }
        }
        self.disputed = disputed;
    }

    fn on_answer(&mut self, conn: u64, stream: u32, bytes: &[u8], now: Now) {
        let mut index: usize = 0;
        while index < self.asks.len() && !(self.asks[index].conn == conn && self.asks[index].stream == stream) {
            index += 1;
        }
        if index == self.asks.len() {
            return;
        }
        let mut chunks: Vec<Chunk> = Vec::new();
        let read = self.asks[index].reading.feed(bytes, &mut chunks);
        let purpose = self.asks[index].purpose.clone();
        self.asks[index].answers += chunks.len() as u64;
        let mut item: usize = 0;
        while item < chunks.len() {
            self.on_chunk(conn, &purpose, &chunks[item], now);
            item += 1;
        }
        if read.is_err() {
            if let Some(connection) = self.swarm.connection(conn) {
                connection.cancel(stream);
            }
            self.finish_ask(conn, stream, false, now);
            self.blame(conn, "response", now);
        }
    }

    fn finish_ask(&mut self, conn: u64, stream: u32, clean: bool, now: Now) {
        let mut index: usize = 0;
        while index < self.asks.len() {
            if self.asks[index].conn == conn && self.asks[index].stream == stream {
                let ask = self.asks.swap_remove(index);
                let fine = clean && ask.reading.is_clean() && ask.answers > 0;
                if !fine {
                    self.tally.asks_failed += 1;
                }
                self.after_ask(&ask, fine, now);
                return;
            }
            index += 1;
        }
    }

    fn after_ask(&mut self, ask: &Ask, fine: bool, now: Now) {
        let took = now.mono_ms.saturating_sub(ask.started_ms);
        let friend = self.friend_index(ask.conn);
        match &ask.purpose {
            Purpose::Status => {
                if !fine && friend.is_some_and(|at| self.friends[at].status.is_none()) {
                    self.swarm.dismiss(ask.conn, now);
                }
            }
            Purpose::Bootstrap(_) | Purpose::Updates(_) | Purpose::Finality | Purpose::Optimistic => {
                if !fine {
                    self.tally.light_unanswered += 1;
                    if let Some(at) = friend {
                        self.friends[at].refuses_light = true;
                    }
                }
            }
            Purpose::Columns(id, root) => {
                if let Some(at) = self.job_index(*id) {
                    let job = &mut self.jobs[at];
                    if same_bytes(job.root.as_slice(), root.as_slice()) {
                        let mut left = false;
                        let mut at: usize = 0;
                        while at < job.waiting.len() {
                            left = left || job.waiting[at].conn == ask.conn;
                            at += 1;
                        }
                        if left {
                            job.refused += 1;
                            job.fail_helper(ask.conn);
                        }
                    }
                }
                if let Some(at) = friend {
                    self.friends[at].speed_ms = if fine { (self.friends[at].speed_ms + took) / 2 } else { 10_000 };
                }
            }
            _ => {}
        }
    }

    fn fork_of(&self, digest: [u8; 4]) -> Option<Fork> {
        self.network.fork_of_digest(digest)
    }

    fn on_chunk(&mut self, conn: u64, purpose: &Purpose, chunk: &Chunk, now: Now) {
        if chunk.code != wire::SUCCESS {
            if let Some(index) = self.friend_index(conn) {
                match purpose {
                    Purpose::Bootstrap(_) | Purpose::Updates(_) | Purpose::Finality | Purpose::Optimistic => {
                        self.friends[index].refuses_light = true;
                        self.tally.light_refused += 1;
                    }
                    _ => {}
                }
            }
            return;
        }
        match purpose {
            Purpose::Status => match Status::decode(chunk.plain.as_slice()) {
                Some(status) => self.on_status(conn, status, now),
                None => self.blame(conn, "status", now),
            },
            Purpose::Metadata => {
                if let Some(custody) = wire::custody_in(chunk.plain.as_slice()) {
                    self.learn_custody(conn, custody);
                }
            }
            Purpose::Goodbye => {}
            _ => match self.fork_of(chunk.digest) {
                Some(fork) => self.on_data(conn, purpose, fork, chunk.plain.as_slice(), now),
                None => self.blame(conn, "fork digest", now),
            },
        }
    }

    fn on_data(&mut self, conn: u64, purpose: &Purpose, fork: Fork, plain: &[u8], now: Now) {
        if !fork.at_least(Fork::Altair) {
            self.blame(conn, "fork", now);
            return;
        }
        match purpose {
            Purpose::Bootstrap(root) => match light::bootstrap_of(&self.network, self.form(fork), plain) {
                Some(bootstrap) => {
                    if !same_bytes(bootstrap.header.beacon.root.as_slice(), root.as_slice()) {
                        self.blame(conn, "bootstrap of another block", now);
                    } else if self.follower.need(self.slot(now)) == Need::Bootstrap(*root) {
                        match self.follower.on_bootstrap(&bootstrap) {
                            Ok(_) => {
                                self.warn_if_stale(bootstrap.header.beacon.slot, now);
                                self.next_sync_ms = now.mono_ms;
                                self.bootstrap_asked_ms = 0;
                            }
                            Err(Refusal::Fault(fault)) => self.blame_for(conn, "bootstrap", Some(fault), now),
                            Err(_) => {}
                        }
                    }
                }
                None => self.blame(conn, "bootstrap", now),
            },
            Purpose::Updates(_) => match light::update_of(&self.network, self.form(fork), plain) {
                Some(update) => {
                    self.take_update(conn, &update, now);
                }
                None => self.blame(conn, "update", now),
            },
            Purpose::Finality => match light::finality_update_of(&self.network, self.form(fork), plain) {
                Some(update) => {
                    if self.take_update(conn, &update, now) == Validation::Accept {
                        self.tally.polled_heads += 1;
                    }
                }
                None => self.blame(conn, "finality update", now),
            },
            Purpose::Optimistic => match light::optimistic_update_of(&self.network, self.form(fork), plain) {
                Some(update) => {
                    if self.take_update(conn, &update, now) == Validation::Accept {
                        self.tally.polled_heads += 1;
                    }
                }
                None => self.blame(conn, "optimistic update", now),
            },
            Purpose::Block(root) => {
                let known = self.read_block(fork, plain);
                match known {
                    Some((known, _)) if same_bytes(known.root.as_slice(), root.as_slice()) => {
                        self.place_checkpoint(&known, now);
                        let mut at: usize = 0;
                        while at < self.jobs.len() {
                            let job = &mut self.jobs[at];
                            if same_bytes(job.root.as_slice(), root.as_slice()) && job.commitments.is_none() {
                                if known.slot > job.slot {
                                    job.look_in(known.header.beacon.parent_root);
                                } else {
                                    job.commitments = Some(known.commitments.clone());
                                }
                            }
                            at += 1;
                        }
                    }
                    _ => self.blame(conn, "block", now),
                }
            }
            Purpose::Columns(id, root) => self.on_column(conn, *id, root, fork, plain, now),
            _ => {}
        }
    }

    fn place_checkpoint(&mut self, block: &KnownBlock, now: Now) {
        if self.follower.need(self.slot(now)) != Need::Bootstrap(block.root) {
            return;
        }
        if block.slot % self.network.preset.slots_per_epoch == 0 {
            self.starts_an_epoch = Some(block.root);
        } else if self.follower.step_back(&block.root, &block.header.beacon.parent_root) {
            self.bootstrap_asked_ms = 0;
            self.next_sync_ms = now.mono_ms;
            let mut index: usize = 0;
            while index < self.friends.len() {
                self.friends[index].refuses_light = false;
                index += 1;
            }
        }
    }

    fn warn_if_stale(&mut self, slot: u64, now: Now) {
        let age = self.network.epoch_of(self.slot(now)).saturating_sub(self.network.epoch_of(slot));
        if age > MIN_FRESH_EPOCHS && !self.warned {
            self.warned = true;
            self.notes.push(Note::StaleCheckpoint { slot: slot, epochs: age });
        }
    }

    fn take_update(&mut self, conn: u64, update: &Update, now: Now) -> Validation {
        self.take_update_by(conn, update, self.latest_slot(now), now)
    }

    fn take_update_by(&mut self, conn: u64, update: &Update, slot: u64, now: Now) -> Validation {
        if self.follower.is_stale(update) {
            return Validation::Ignore;
        }
        match self.follower.on_update(update, slot) {
            Ok(notices) => {
                self.announce(notices.as_slice(), now);
                Validation::Accept
            }
            Err(Refusal::Halted) => {
                self.report_halt();
                Validation::Ignore
            }
            Err(Refusal::Fault(fault)) => {
                if is_lie(fault) {
                    self.blame_for(conn, "signature or proof", Some(fault), now);
                    Validation::Reject
                } else {
                    Validation::Ignore
                }
            }
            Err(_) => Validation::Ignore,
        }
    }

    fn report_halt(&mut self) {
        if let Some(contradiction) = self.follower.halted() {
            if !self.stopped {
                self.stopped = true;
                self.notes.push(Note::Contradiction(contradiction));
            }
        }
    }

    fn announce(&mut self, notices: &[Notice], now: Now) {
        if !self.following && self.follower.is_ready(self.slot(now)) {
            self.following = true;
            self.notes.push(Note::Following { slot: self.slot(now) });
        }
        self.count_votes();
        let mut index: usize = 0;
        while index < notices.len() {
            if !self.disputed {
                self.heads.push(match notices[index] {
                    Notice::Head(head) => HeadEvent::Confirmed(head),
                    Notice::Final(last) => HeadEvent::Finalized(last),
                });
            }
            index += 1;
        }
    }

    fn read_block(&self, fork: Fork, plain: &[u8]) -> Option<(KnownBlock, Vec<u8>)> {
        if !fork.at_least(Fork::Electra) {
            return None;
        }
        let types = self.form(fork);
        let spans = types.schema.fields(types.signed_block?, plain)?;
        let block = spans[0].of(plain);
        let header = blocks::light_header(types, block)?;
        if self.network.fork_of_slot(header.beacon.slot) != fork {
            return None;
        }
        let body = blocks::body_of(types, block)?;
        let commitments = columns::commitments_of(types, body)?;
        let offered = columns::offered_hash(types, body);
        let mut copy: Vec<u8> = Vec::with_capacity(block.len());
        copy.extend_from_slice(block);
        let (root, slot) = (header.beacon.root, header.beacon.slot);
        Some((KnownBlock { root: root, slot: slot, header: header, offered: offered, commitments: commitments, votes: Votes::new(), singles: None }, copy))
    }

    fn known_block(&self, root: &[u8; 32]) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.known.len() {
            if same_bytes(self.known[index].root.as_slice(), root.as_slice()) {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn on_gossip_block(&mut self, conn: u64, fork: Fork, plain: &[u8], now: Now) -> Validation {
        let present = self.latest_slot(now);
        if plain.len() < 108 {
            return Validation::Reject;
        }
        let slot = light::number(&plain[100..108]);
        if slot > present || slot + QUIET_SLOTS < present {
            return Validation::Ignore;
        }
        let mut same_slot: usize = 0;
        let mut index: usize = 0;
        while index < self.known.len() {
            if self.known[index].slot == slot {
                same_slot += 1;
            }
            index += 1;
        }
        if same_slot >= MAX_BLOCKS_PER_SLOT {
            return Validation::Ignore;
        }
        let (known, block) = match self.read_block(fork, plain) {
            Some(found) => found,
            None => return Validation::Reject,
        };
        if self.known_block(&known.root).is_some() {
            return Validation::Ignore;
        }
        self.tally.blocks += 1;
        let parent = self.known_block(&known.header.beacon.parent_root);
        let body = match blocks::body_of(self.form(fork), block.as_slice()) {
            Some(body) => body,
            None => return Validation::Reject,
        };
        if let Some(parent) = parent {
            if let Some(update) = self.update_from(fork, parent, body, slot) {
                if self.take_update(conn, &update, now) == Validation::Accept {
                    self.tally.block_heads += 1;
                }
            }
        }
        if self.payloads && !fork.at_least(Fork::Gloas) {
            let types = self.form(fork);
            let payload = blocks::field_of(types, body, BODY_PAYLOAD);
            let requests = blocks::field_of(types, body, BODY_REQUESTS);
            if let (Some(payload), Some(requests)) = (payload, requests) {
                let read = execution::read(types, payload.of(body), requests.of(body), &known.header.beacon.parent_root);
                self.on_execution(slot, read);
            }
        }
        if self.known.len() >= MAX_KNOWN_BLOCKS {
            self.known.remove(0);
        }
        let root = known.root;
        self.known.push(known);
        self.count_early(&root, now);
        Validation::Ignore
    }

    fn on_vote(&mut self, conn: u64, plain: &[u8], now: Now) -> Validation {
        let vote = match votes::vote_of(&self.network, plain) {
            Some(vote) => vote,
            None => return Validation::Reject,
        };
        let present = self.latest_slot(now);
        if vote.slot > present || vote.slot + 1 < present {
            return Validation::Ignore;
        }
        let at = match self.known_block(&vote.root) {
            Some(at) => at,
            None => return Validation::Ignore,
        };
        let block = &self.known[at];
        let settled = match self.follower.head() {
            Some(head) => block.slot <= head.slot,
            None => false,
        };
        if settled || vote.slot < block.slot || !block.votes.improves(&vote) {
            return Validation::Ignore;
        }
        match self.follower.vote_holds(&vote) {
            Some(true) => {}
            Some(false) => {
                self.blame(conn, "a vote that nobody signed", now);
                return Validation::Reject;
            }
            None => return Validation::Ignore,
        }
        let block = &mut self.known[at];
        let next_slot = vote.slot + 1;
        block.votes.take(vote);
        if rules::is_strong(block.votes.signers(), self.network.preset.committee_size as u64) {
            if let Some(update) = block.votes.update(&self.network, &block.header) {
                if self.take_update_by(conn, &update, next_slot, now) == Validation::Accept {
                    self.tally.vote_heads += 1;
                    let strangers = self.known[at].singles.as_ref().map_or(0, |singles| singles.strangers());
                    self.misses += (strangers > 0) as u32;
                    if self.misses >= MAX_MISSES {
                        self.misses = 0;
                        self.roll = None;
                    }
                }
            }
        }
        Validation::Ignore
    }

    fn on_single(&mut self, conn: u64, plain: &[u8], now: Now) -> Validation {
        let single = match roll::single_of(plain) {
            Some(single) => single,
            None => return Validation::Reject,
        };
        let present = self.latest_slot(now);
        if single.slot > present || single.slot + 1 < present {
            return Validation::Ignore;
        }
        match self.known_block(&single.root) {
            Some(at) => self.count_single(conn, at, &single, now),
            None => {
                if self.early.len() < MAX_EARLY {
                    self.early.push((conn, single));
                }
                Validation::Ignore
            }
        }
    }

    fn count_early(&mut self, root: &[u8; 32], now: Now) {
        let present = self.latest_slot(now);
        let mut waiting = core::mem::replace(&mut self.early, Vec::new());
        waiting.retain(|(_, single)| single.slot + 1 >= present);
        for (conn, single) in waiting {
            match self.known_block(&single.root) {
                Some(at) if same_bytes(single.root.as_slice(), root.as_slice()) => {
                    self.count_single(conn, at, &single, now);
                }
                _ => self.early.push((conn, single)),
            }
        }
    }

    fn count_single(&mut self, conn: u64, at: usize, single: &Single, now: Now) -> Validation {
        let settled = match self.follower.head() {
            Some(head) => self.known[at].slot <= head.slot,
            None => false,
        };
        let seated = match self.follower.seated_at(single.slot + 1) {
            Some(seated) => seated,
            None => return Validation::Ignore,
        };
        let newest = self.known.iter().map(|block| block.slot).max().unwrap_or(0);
        let is_of = self.roll.as_ref().is_some_and(|roll| roll.is_of(seated));
        if !is_of {
            self.roll = Some(Roll::new(seated));
        }
        let (roll, block) = match &mut self.roll {
            Some(roll) => (roll, &mut self.known[at]),
            None => return Validation::Ignore,
        };
        let named = roll.member(single.validator);
        if single.slot < block.slot || (settled && named.is_some()) || (named.is_none() && block.slot < newest) {
            return Validation::Ignore;
        }
        let point = match roll::point_of(&single.signature) {
            Some(point) => point,
            None => {
                self.tally.false_votes += 1;
                self.blame(conn, "a vote that is no signature", now);
                return Validation::Reject;
            }
        };
        let older = match &block.singles {
            Some(held) if held.slot() > single.slot => return Validation::Ignore,
            Some(held) => held.slot() < single.slot,
            None => true,
        };
        if older {
            block.singles = Some(Singles::new(&self.network, single.slot, &block.root));
        }
        let singles = match &mut block.singles {
            Some(singles) => singles,
            None => return Validation::Ignore,
        };
        let member = match named {
            Some(member) => member,
            None => match roll.name(singles, single.validator, &point) {
                Some(member) => member,
                None => {
                    singles.pass_over();
                    return Validation::Ignore;
                }
            },
        };
        if settled {
            return Validation::Ignore;
        }
        let mut liars: Vec<u64> = Vec::new();
        if !singles.take(roll, member, point, conn) {
            liars.push(conn);
        }
        let size = self.network.preset.committee_size as u64;
        let mut found: Option<Update> = None;
        if rules::is_strong(singles.signers(), size) {
            liars.append(&mut singles.weed(roll));
            if rules::is_strong(singles.signers(), size) {
                found = Some(singles.update(roll, &block.header));
            }
        }
        for liar in liars.iter() {
            self.tally.false_votes += 1;
            self.blame(*liar, "a vote that nobody signed", now);
        }
        if let Some(update) = found {
            if self.take_update_by(conn, &update, single.slot + 1, now) == Validation::Accept {
                self.tally.single_heads += 1;
                self.misses = 0;
            }
        }
        if liars.contains(&conn) { Validation::Reject } else { Validation::Ignore }
    }

    fn reveal(&mut self) {
        let head = match self.follower.head() {
            Some(head) => head,
            None => return,
        };
        let offered = match self.known_block(&head.beacon_root) {
            Some(at) => self.known[at].offered,
            None => return,
        };
        if offered.is_none() || offered == self.revealed || self.disputed || self.follower.halted().is_some() {
            return;
        }
        if let Some(hash) = offered {
            if self.seen_payloads.iter().any(|seen| same_bytes(seen.1.as_slice(), hash.as_slice())) {
                self.revealed = offered;
                self.heads.push(HeadEvent::Revealed(Confirmed { hash: hash, ..head }));
            }
        }
    }

    fn update_from(&self, fork: Fork, parent: usize, body: &[u8], slot: u64) -> Option<Update> {
        let types = self.form(fork);
        let place = blocks::field_of(types, body, BODY_SYNC_AGGREGATE)?;
        let aggregate = place.of(body);
        let split = aggregate.len() - 96;
        let mut bits: Vec<u8> = Vec::with_capacity(split);
        bits.extend_from_slice(&aggregate[..split]);
        let mut signature = [0u8; 96];
        let mut index: usize = 0;
        while index < 96 {
            signature[index] = aggregate[split + index];
            index += 1;
        }
        Some(Update {
            attested: self.known[parent].header.clone(),
            committee: None,
            committee_branch: Vec::new(),
            finalized: None,
            finality_branch: Vec::new(),
            sound: true,
            bits: bits,
            signature: signature,
            signature_slot: slot,
        })
    }

    pub(crate) fn on_execution(&mut self, slot: u64, read: Option<execution::Execution>) {
        let found = match read {
            Some(found) => found,
            None => {
                self.tally.bad_payloads += 1;
                return;
            }
        };
        let mut same_slot: usize = 0;
        let mut index: usize = 0;
        while index < self.seen_payloads.len() {
            if same_bytes(self.seen_payloads[index].1.as_slice(), found.hash.as_slice()) {
                return;
            }
            if self.seen_payloads[index].0 == slot {
                same_slot += 1;
            }
            index += 1;
        }
        if same_slot >= MAX_BLOCKS_PER_SLOT {
            return;
        }
        if self.seen_payloads.len() >= 64 {
            self.seen_payloads.remove(0);
        }
        self.seen_payloads.push((slot, found.hash));
        self.tally.payloads += 1;
        self.heads.push(HeadEvent::Payload { hash: found.hash, header: found.header, body: found.body, bal: found.access_list });
    }

    fn on_gossip_payload(&mut self, fork: Fork, plain: &[u8], now: Now) -> Validation {
        let read = self.read_envelope(fork, plain);
        let (slot, read) = match read {
            Some(found) => found,
            None => return Validation::Reject,
        };
        let present = self.latest_slot(now);
        if slot > present || slot + QUIET_SLOTS < present {
            return Validation::Ignore;
        }
        self.on_execution(slot, read);
        Validation::Ignore
    }

    fn read_envelope(&self, fork: Fork, plain: &[u8]) -> Option<(u64, Option<execution::Execution>)> {
        let types = self.form(fork);
        let spans = types.schema.fields(types.signed_envelope?, plain)?;
        let envelope = spans[0].of(plain);
        let parts = types.schema.fields(types.envelope?, envelope)?;
        let payload = parts[0].of(envelope);
        let parent = beacon::hash::array32(parts[4].of(envelope));
        let fields = types.schema.fields(types.payload, payload)?;
        let slot = light::number(fields[18].of(payload));
        Some((slot, execution::read(types, payload, parts[1].of(envelope), &parent)))
    }

    fn on_rpc(&mut self, conn: u64, body: &[u8], now: Now) {
        let rpc = match self.swarm.read_rpc(conn, body, now) {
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
                let outcome = if rpc.valid[position] {
                    self.on_message(peer, topic, rpc.plains[position].as_slice(), now)
                } else {
                    Validation::Reject
                };
                self.swarm.report(&id, topic, message.data.of(body), outcome, now);
            }
            index += 1;
        }
        self.swarm.apply_penalties(rpc.events.as_slice(), now);
    }

    pub(crate) fn on_message(&mut self, conn: u64, topic: &[u8], plain: &[u8], now: Now) -> Validation {
        let index = match self.topic_of(topic) {
            Some(index) => index,
            None => return Validation::Ignore,
        };
        let fork = self.topics[index].fork;
        match self.topics[index].kind {
            TopicKind::Block => self.on_gossip_block(conn, fork, plain, now),
            TopicKind::Payload => self.on_gossip_payload(fork, plain, now),
            TopicKind::Votes => self.on_vote(conn, plain, now),
            TopicKind::Single => self.on_single(conn, plain, now),
            TopicKind::Finality => {
                self.tally.finality_updates += 1;
                match light::finality_update_of(&self.network, self.form(fork), plain) {
                    Some(update) => self.take_update(conn, &update, now),
                    None => Validation::Reject,
                }
            }
            TopicKind::Optimistic => {
                self.tally.optimistic_updates += 1;
                match light::optimistic_update_of(&self.network, self.form(fork), plain) {
                    Some(update) => self.take_update(conn, &update, now),
                    None => Validation::Reject,
                }
            }
        }
    }

    fn expire(&mut self, now: Now) {
        let mut index: usize = 0;
        while index < self.asks.len() {
            let limit = match self.asks[index].purpose {
                Purpose::Columns(..) => COLUMNS_MS,
                _ => ASK_MS,
            };
            if now.mono_ms.saturating_sub(self.asks[index].started_ms) > limit {
                let conn = self.asks[index].conn;
                let stream = self.asks[index].stream;
                if let Some(connection) = self.swarm.connection(conn) {
                    connection.cancel(stream);
                }
                self.finish_ask(conn, stream, false, now);
            } else {
                index += 1;
            }
        }
        index = 0;
        while index < self.friends.len() {
            let conn = self.friends[index].conn;
            let quiet = now.mono_ms.saturating_sub(self.friends[index].status_ms);
            if self.friends[index].status.is_some() && quiet > STATUS_MS {
                self.friends[index].status_ms = now.mono_ms;
                self.friends[index].refuses_light = false;
                self.send_status(conn, now);
            } else if self.friends[index].status.is_none() && quiet > 2 * ASK_MS {
                self.friends[index].status_ms = now.mono_ms;
                self.swarm.dismiss(conn, now);
            }
            index += 1;
        }
    }

    fn asking(&self, purpose: &Purpose) -> usize {
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < self.asks.len() {
            if self.asks[index].purpose == *purpose {
                count += 1;
            }
            index += 1;
        }
        count
    }

    fn light_friend(&mut self) -> Option<u64> {
        self.any_friend(true)
    }

    fn any_friend(&mut self, for_light: bool) -> Option<u64> {
        let mut tried: usize = 0;
        while tried < self.friends.len() {
            self.turn = self.turn.wrapping_add(1);
            let friend = &self.friends[self.turn % self.friends.len()];
            if friend.status.is_some() && !(for_light && friend.refuses_light) {
                return Some(friend.conn);
            }
            tried += 1;
        }
        None
    }

    fn seek_light(&mut self, now: Now) {
        if self.stopped {
            return;
        }
        let slot = self.slot(now);
        if now.mono_ms >= self.next_sync_ms {
            let need = self.follower.need(slot);
            let ready = self.follower.is_ready(slot);
            self.next_sync_ms = now.mono_ms + if ready { CALM_RETRY_MS } else { SYNC_RETRY_MS };
            match need {
                Need::Bootstrap(root) => {
                    if self.bootstrap_asked_ms == 0 {
                        self.bootstrap_asked_ms = now.mono_ms;
                    } else if now.mono_ms.saturating_sub(self.bootstrap_asked_ms) > BOOTSTRAP_PATIENCE_MS {
                        self.bootstrap_asked_ms = now.mono_ms;
                        self.notes.push(Note::NoBootstrap { root: root });
                    }
                    if self.starts_an_epoch != Some(root) && self.asking(&Purpose::Block(root)) == 0 {
                        if let Some(conn) = self.any_friend(false) {
                            self.ask_one(conn, Purpose::Block(root), wire::BLOCKS_BY_ROOT, root.as_slice(), true, MAX_BLOCK_BYTES, now);
                        }
                    }
                    if self.asking(&Purpose::Bootstrap(root)) < 2 {
                        if let Some(conn) = self.light_friend() {
                            self.ask_one(conn, Purpose::Bootstrap(root), wire::BOOTSTRAP, root.as_slice(), true, MAX_LIGHT_BYTES, now);
                        }
                    }
                }
                Need::Updates { from, count } => {
                    if self.asking(&Purpose::Updates(from)) < 2 {
                        if let Some(conn) = self.light_friend() {
                            let mut plain: Vec<u8> = Vec::with_capacity(16);
                            plain.extend_from_slice(from.to_le_bytes().as_slice());
                            plain.extend_from_slice(count.to_le_bytes().as_slice());
                            self.ask_one(conn, Purpose::Updates(from), wire::UPDATES_BY_RANGE, plain.as_slice(), true, MAX_LIGHT_BYTES, now);
                        }
                    }
                }
                Need::Nothing => {}
            }
        }
        let behind = match self.follower.head() {
            Some(head) => head.slot + QUIET_SLOTS < slot,
            None => true,
        };
        if self.follower.is_ready(slot) && behind && now.mono_ms >= self.next_poll_ms {
            self.next_poll_ms = now.mono_ms + POLL_MS;
            if let Some(conn) = self.light_friend() {
                if self.follower.finalized().is_none() || self.turn % 4 == 0 {
                    self.ask_one(conn, Purpose::Finality, wire::FINALITY_UPDATE, &[], true, MAX_LIGHT_BYTES, now);
                } else {
                    self.ask_one(conn, Purpose::Optimistic, wire::OPTIMISTIC_UPDATE, &[], true, MAX_LIGHT_BYTES, now);
                }
            }
        }
    }

    pub fn want_blobs(&mut self, slot: u64, root: [u8; 32], versioned: &[[u8; 32]], now: Now) -> u64 {
        let id = self.next_job;
        self.next_job += 1;
        let mut job = Job::new(id, slot, root, versioned, now.mono_ms);
        while job.commitments.is_none() {
            match self.known_block(&job.root) {
                Some(index) if self.known[index].slot > slot => job.look_in(self.known[index].header.beacon.parent_root),
                Some(index) => job.commitments = Some(self.known[index].commitments.clone()),
                None => break,
            }
        }
        self.jobs.push(job);
        self.step_jobs(now);
        id
    }

    pub fn take_blobs(&mut self, now: Now) -> Option<Fetched> {
        let mut index: usize = 0;
        while index < self.jobs.len() {
            if self.jobs[index].result.is_some() {
                let mut job = self.jobs.remove(index);
                let report = job.report(now.mono_ms);
                return Some(Fetched { id: job.id, result: job.result.take()?, report: report });
            }
            index += 1;
        }
        None
    }

    fn job_index(&self, id: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.jobs.len() {
            if self.jobs[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn on_column(&mut self, conn: u64, id: u64, root: &[u8; 32], fork: Fork, plain: &[u8], now: Now) {
        let place = match self.job_index(id) {
            Some(place) => place,
            None => return,
        };
        if !same_bytes(self.jobs[place].root.as_slice(), root.as_slice()) || self.jobs[place].result.is_some() {
            return;
        }
        let mut job = self.jobs.remove(place);
        let verdict = match columns::read(&self.network, self.form(fork), plain) {
            Ok(column) => {
                if !same_bytes(column.block_root.as_slice(), root.as_slice()) || column.slot != job.slot {
                    Err(ColumnFault::OtherBlock)
                } else {
                    Ok(column)
                }
            }
            Err(fault) => Err(fault),
        };
        let mut lied = false;
        match verdict {
            Ok(column) => {
                if job.commitments.is_none() && !column.commitments.is_empty() {
                    job.commitments = Some(column.commitments.clone());
                }
                lied = !job.accept(column, conn);
            }
            Err(_) => {
                lied = true;
                job.refused += 1;
                job.fail_helper(conn);
            }
        }
        self.jobs.insert(place, job);
        if lied {
            self.blame(conn, "column", now);
        }
    }

    fn step_jobs(&mut self, now: Now) {
        let mut index: usize = 0;
        while index < self.jobs.len() {
            if self.jobs[index].result.is_none() {
                let mut job = self.jobs.remove(index);
                self.advance_job(&mut job, now);
                if index > 0 && job.waits_its_turn() {
                    job.started_ms = now.mono_ms;
                }
                self.jobs.insert(index, job);
            }
            index += 1;
        }
    }

    pub fn hand_out_parts(&mut self) {
        self.outside = true;
    }

    pub fn take_parts(&mut self) -> Option<Parts> {
        if self.parts.is_empty() {
            None
        } else {
            Some(self.parts.remove(0))
        }
    }

    pub fn give_back(&mut self, id: u64, outcome: Assembled, now: Now) {
        if let Some(place) = self.job_index(id) {
            let mut job = self.jobs.remove(place);
            if job.joining && job.result.is_none() {
                job.joining = false;
                self.joined(&mut job, outcome, now);
            }
            self.jobs.insert(place, job);
        }
    }

    fn join_columns(&mut self, job: &mut Job, rows: Vec<usize>, now: Now) {
        let parts = match job.parts(rows) {
            Some(parts) => parts,
            None => return,
        };
        if self.outside {
            job.joining = true;
            self.parts.push(parts);
            return;
        }
        if self.assembler.is_none() {
            self.assembler = Some(Assembler::new());
        }
        let outcome = match &self.assembler {
            Some(assembler) => parts.join(assembler),
            None => Assembled::Unusable,
        };
        self.joined(job, outcome, now);
    }

    fn joined(&mut self, job: &mut Job, outcome: Assembled, now: Now) {
        match outcome {
            Assembled::Blobs(blobs) => job.result = Some(Ok(blobs)),
            Assembled::Bad(liars) => self.punish(job, liars.as_slice(), now),
            Assembled::Unusable => job.result = Some(Err(BlobFault::Stopped)),
        }
    }

    fn punish(&mut self, job: &mut Job, liars: &[usize], now: Now) {
        let mut index: usize = 0;
        while index < liars.len() {
            if let Some(conn) = job.drop_column(liars[index]) {
                job.liars += 1;
                job.fail_helper(conn);
                self.expose(conn, now);
            }
            index += 1;
        }
        if liars.is_empty() {
            job.held.clear();
        }
    }

    fn advance_job(&mut self, job: &mut Job, now: Now) {
        if now.mono_ms.saturating_sub(job.started_ms) > JOB_MS {
            job.result = Some(Err(BlobFault::Timeout { held: job.held.len() }));
            return;
        }
        if job.joining {
            return;
        }
        let mut rows: Option<Vec<usize>> = None;
        if let Some(commitments) = &job.commitments {
            if commitments.is_empty() {
                job.result = Some(Err(BlobFault::NoBlobs));
                return;
            }
            rows = columns::rows_of(commitments.as_slice(), job.versioned.as_slice());
            if rows.is_none() {
                job.result = Some(Err(BlobFault::UnknownHash));
                return;
            }
        } else if self.network.fork_of_slot(job.slot).at_least(Fork::Gloas) {
            self.seek_block(job, now);
        }
        if job.held.len() >= columns::NEEDED {
            if let Some(rows) = rows {
                self.join_columns(job, rows, now);
            }
            return;
        }
        let mut helpers: Vec<Helper> = Vec::with_capacity(self.friends.len());
        let mut index: usize = 0;
        while index < self.friends.len() {
            let friend = &self.friends[index];
            if friend.status.is_some() && !friend.columns.is_empty() {
                helpers.push(Helper {
                    conn: friend.conn,
                    columns: friend.columns.clone(),
                    busy: self.columns_asked(friend.conn),
                    speed_ms: friend.speed_ms,
                });
            }
            index += 1;
        }
        let plan = job.assign(helpers.as_slice(), now.mono_ms);
        index = 0;
        while index < plan.len() {
            let (conn, wanted) = &plan[index];
            let plain = wire::columns_request(&job.root, wanted.as_slice());
            let most = 1024 + self.network.most_blobs() as usize * 2144;
            if !self.ask_one(*conn, Purpose::Columns(job.id, job.root), wire::COLUMNS_BY_ROOT, plain.as_slice(), true, most, now) {
                job.fail_helper(*conn);
            }
            index += 1;
        }
        if plan.is_empty() && job.waiting.is_empty() && now.mono_ms.saturating_sub(job.started_ms) > JOB_MS / 2 {
            job.failed.clear();
        }
    }

    fn expose(&mut self, conn: u64, now: Now) {
        if let Some(index) = self.friend_index(conn) {
            self.friends[index].strikes = MAX_STRIKES;
        }
        self.blame(conn, "cell proof", now);
    }

    fn columns_asked(&self, conn: u64) -> usize {
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < self.asks.len() {
            if self.asks[index].conn == conn {
                if let Purpose::Columns(..) = self.asks[index].purpose {
                    count += 1;
                }
            }
            index += 1;
        }
        count
    }

    fn seek_block(&mut self, job: &mut Job, now: Now) {
        if now.mono_ms.saturating_sub(job.block_asked_ms) < 1_500 && job.block_asked_ms != 0 {
            return;
        }
        if let Some(conn) = self.any_friend(false) {
            job.block_asked_ms = now.mono_ms;
            self.ask_one(conn, Purpose::Block(job.root), wire::BLOCKS_BY_ROOT, job.root.as_slice(), true, MAX_BLOCK_BYTES, now);
        }
    }
}

impl Machine for LightClient {
    fn swarm(&mut self) -> &mut Swarm {
        &mut self.swarm
    }

    fn step(&mut self, now: Now) {
        self.swarm.tick(now);
        self.drain_swarm(now);
        self.follow_forks(now);
        self.expire(now);
        self.seek_light(now);
        self.step_jobs(now);
        self.drain_swarm(now);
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
        self.reveal();
        self.swarm.route_gossip();
        self.step_jobs(now);
    }
}
