use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use crate::ballot::Ballot;
use crate::ballot::Outcome;
use crate::chain::Fault;
use crate::conn;
use crate::conn::Conn;
use crate::conn::ConnEvent;
use crate::conn::ConnFault;
use crate::conn::Local;
use crate::sched::Block;
use crate::sched::Command;
use crate::sched::SchedConfig;
use crate::sched::SchedStats;
use crate::sched::Scheduler;
use crate::serve;
use crate::serve::Ask;
use crate::serve::Backlog;
use crate::serve::Cost;
use crate::serve::Desk;
use crate::serve::Limits;
use crate::serve::Seat;
use crate::serve::Served;
use crate::serve::Verdict;
use crate::spine::Spine;
use crate::store;
use crate::store::Store;
use crate::networks;
use discv5::entropy::Entropy;
use discv5::Contact;
use discv5::Discv5;
use discv5::Endpoint;
use discv5::Enr;
use discv5::Ip;
use ethwire::forkid;
use ethwire::message;
use ethwire::message::Status;
use ethwire::ForkId;
use rlpx::p2p;
use sys::numbers::*;

const ATTEND_MS: i32 = 2;
const READ_CHUNK_BYTES: usize = 65536;
const MAX_READ_PER_POLL: usize = 4 * 1024 * 1024;
const MOST_INPUT: usize = 192 * 1024 * 1024;
const MAX_BACKOFF_STEPS: u32 = 16;
const FIXED_BACKOFF_STEPS: u32 = 3;
const SOCKET_RETRY_MS: u64 = 1000;
const USELESS_MS: u64 = 600_000;
const APART_MS: u64 = 2_000;
const MAX_BANS: usize = 4096;
const MAX_SUPPLIERS: usize = 1024;
const MAX_CANDIDATES: usize = 4096;
const MAX_CANDIDATES_PER_RANGE: usize = 64;
const MAX_CRAWL_SEEN: usize = 16384;
const MAX_CRAWL_QUEUE: usize = 4096;
const SETTLED_DIALS: usize = 16;
const MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
const RANGE_UPDATE_MS: u64 = 120_000;
const MOST_HEARD: usize = 4096;
const FIRST_WALK_ID: u64 = 1 << 48;
const CRAWL_INTERVAL_MS: u64 = 100;
const CRAWL_QUERIES_PER_ROUND: usize = 8;
const CRAWL_DISTANCES: [u16; 4] = [256, 255, 254, 253];
pub const FIRST_RELAYED_ID: u64 = 1 << 62;
const POOL_MEGABITS: u64 = 20;

pub struct Reply {
    pub peer: u64,
    pub snap: bool,
    pub code: u64,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DropReason {
    Remote(u8),
    Conn(ConnFault),
    ConnectFailed(i32),
    Closed,
    Timeout,
    Fault(Fault),
    Useless,
    WrongNetwork,
    WrongGenesis,
    BadStatus,
    Banned,
    Apart,
    Shutdown,
    Flood,
    Stalled,
}

pub enum Event {
    Discovered { public_key: [u8; 64], ip: [u8; 4], port: u16, fork_id: Option<ForkId> },
    Hello { peer: u64, ip: [u8; 4], port: u16, client_id: Vec<u8>, version: u64 },
    Status { peer: u64, status: Status, ours: ForkId, sent: Option<ForkId>, verdict: Result<(), forkid::Reject> },
    Ready { peer: u64 },
    Dropped { peer: u64, ip: [u8; 4], port: u16, reason: DropReason, ready: bool },
}

#[derive(Clone, Copy)]
pub struct PeerInfo {
    pub id: u64,
    pub public_key: [u8; 64],
    pub ip: [u8; 4],
    pub port: u16,
    pub outbound: bool,
    pub ready: bool,
    pub version: u64,
    pub offered: u64,
    pub snap: u64,
    pub earliest: u64,
    pub latest: u64,
    pub latest_hash: [u8; 32],
    pub fork_id: Option<ForkId>,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Clone, Copy)]
pub struct Stats {
    pub peers: usize,
    pub ready: usize,
    pub candidates: usize,
    pub dials: u64,
    pub dial_failures: u64,
    pub handshakes: u64,
    pub discovered: u64,
    pub discv4_records: u64,
    pub discv4_discovered: u64,
    pub table: usize,
    pub sessions: usize,
    pub datagrams_in: u64,
    pub datagrams_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub bans: usize,
}

pub struct Config {
    pub secret: [u8; 32],
    pub seed: [u8; 32],
    pub bind_ip: [u8; 4],
    pub udp_port: Option<u16>,
    pub tcp_port: Option<u16>,
    pub identity: discv5::ProtocolIdentity,
    pub network_id: u64,
    pub genesis_hash: [u8; 32],
    pub genesis_timestamp: u64,
    pub block_forks: Vec<u64>,
    pub time_forks: Vec<u64>,
    pub snap_versions: Vec<u64>,
    pub require_snap: bool,
    pub relay: bool,
    pub advertise_fork: bool,
    pub discv4: bool,
    pub fork_head: Option<(u64, u64)>,
    pub head_number: u64,
    pub head_hash: [u8; 32],
    pub head_timestamp: u64,
    pub adopt_peer_fork_id: bool,
    pub versions: Vec<u64>,
    pub client_id: Vec<u8>,
    pub target_peers: usize,
    pub max_peers: usize,
    pub max_peers_per_range: usize,
    pub lookouts: usize,
    pub ban_ms: u64,
    pub max_dials: usize,
    pub dial_timeout_ms: u64,
    pub handshake_timeout_ms: u64,
    pub status_wait_ms: u64,
    pub ping_interval_ms: u64,
    pub lookup_interval_ms: u64,
    pub retry_ms: u64,
    pub sched: SchedConfig,
    pub serve: Option<Limits>,
    pub pool: bool,
    pub earliest: u64,
    pub most_input: usize,
}

impl Config {
    pub fn ethereum(secret: &[u8; 32], seed: &[u8; 32], chain_id: u64, genesis_hash: &[u8; 32], genesis_timestamp: u64, block_forks: &[u64], time_forks: &[u64], now: u64) -> Config {
        let mut config = Config::base_mainnet(secret, seed);
        config.identity = discv5::DISCV5;
        config.network_id = chain_id;
        config.genesis_hash = *genesis_hash;
        config.genesis_timestamp = genesis_timestamp;
        config.block_forks = Vec::new();
        config.block_forks.extend_from_slice(block_forks);
        config.time_forks = Vec::new();
        config.time_forks.extend_from_slice(time_forks);
        config.head_number = 0;
        config.head_hash = *genesis_hash;
        config.head_timestamp = genesis_timestamp;
        config.fork_head = Some((u64::MAX, now));
        config.adopt_peer_fork_id = false;
        config.advertise_fork = true;
        config.discv4 = true;
        config.versions = Vec::new();
        config.versions.push(message::ETH69);
        config.versions.push(message::ETH70);
        config.versions.push(message::ETH71);
        config.snap_versions = Vec::new();
        config.snap_versions.push(snap::message::SNAP1);
        config.snap_versions.push(snap::message::SNAP2);
        config.client_id = Vec::new();
        config.client_id.extend_from_slice(b"sidewinder");
        config
    }

    pub fn mainnet(secret: &[u8; 32], seed: &[u8; 32], now: u64) -> Config {
        Config::ethereum(secret, seed, networks::MAINNET_CHAIN_ID, &networks::MAINNET_GENESIS_HASH, networks::MAINNET_GENESIS_TIMESTAMP, &networks::MAINNET_BLOCK_FORKS, &networks::MAINNET_TIME_FORKS, now)
    }

    pub fn sepolia(secret: &[u8; 32], seed: &[u8; 32], now: u64) -> Config {
        Config::ethereum(secret, seed, networks::SEPOLIA_CHAIN_ID, &networks::SEPOLIA_GENESIS_HASH, networks::SEPOLIA_GENESIS_TIMESTAMP, &networks::SEPOLIA_BLOCK_FORKS, &networks::SEPOLIA_TIME_FORKS, now)
    }

    pub fn hoodi(secret: &[u8; 32], seed: &[u8; 32], now: u64) -> Config {
        Config::ethereum(secret, seed, networks::HOODI_CHAIN_ID, &networks::HOODI_GENESIS_HASH, networks::HOODI_GENESIS_TIMESTAMP, &networks::HOODI_BLOCK_FORKS, &networks::HOODI_TIME_FORKS, now)
    }

    pub fn base_mainnet(secret: &[u8; 32], seed: &[u8; 32]) -> Config {
        let mut time_forks: Vec<u64> = Vec::new();
        time_forks.extend_from_slice(&forkid::BASE_MAINNET_TIME_FORKS);
        let mut versions: Vec<u64> = Vec::new();
        versions.push(message::ETH68);
        versions.push(message::ETH69);
        let mut client_id: Vec<u8> = Vec::new();
        client_id.extend_from_slice(b"sidewinder/elnet");
        Config {
            secret: *secret,
            seed: *seed,
            bind_ip: [0, 0, 0, 0],
            udp_port: None,
            tcp_port: None,
            identity: discv5::BASE_V0,
            network_id: forkid::BASE_MAINNET_CHAIN_ID,
            genesis_hash: forkid::BASE_MAINNET_GENESIS_HASH,
            genesis_timestamp: forkid::BASE_MAINNET_GENESIS_TIMESTAMP,
            block_forks: Vec::new(),
            time_forks: time_forks,
            snap_versions: Vec::new(),
            require_snap: false,
            relay: false,
            advertise_fork: false,
            discv4: false,
            fork_head: None,
            head_number: 0,
            head_hash: forkid::BASE_MAINNET_GENESIS_HASH,
            head_timestamp: forkid::BASE_MAINNET_GENESIS_TIMESTAMP,
            adopt_peer_fork_id: true,
            versions: versions,
            client_id: client_id,
            target_peers: 16,
            max_peers: 25,
            max_peers_per_range: 4,
            lookouts: 4,
            ban_ms: 3_600_000,
            max_dials: 16,
            dial_timeout_ms: 4000,
            handshake_timeout_ms: 10000,
            status_wait_ms: 1500,
            ping_interval_ms: 15000,
            lookup_interval_ms: 1000,
            retry_ms: 20000,
            sched: SchedConfig::new(),
            serve: None,
            pool: false,
            earliest: 0,
            most_input: MOST_INPUT,
        }
    }

    pub fn base_sepolia(secret: &[u8; 32], seed: &[u8; 32]) -> Config {
        let mut config = Config::base_mainnet(secret, seed);
        let mut time_forks: Vec<u64> = Vec::new();
        time_forks.extend_from_slice(&BASE_SEPOLIA_TIME_FORKS);
        config.network_id = BASE_SEPOLIA_CHAIN_ID;
        config.genesis_hash = BASE_SEPOLIA_GENESIS_HASH;
        config.genesis_timestamp = BASE_SEPOLIA_GENESIS_TIMESTAMP;
        config.time_forks = time_forks;
        config.head_hash = BASE_SEPOLIA_GENESIS_HASH;
        config.head_timestamp = BASE_SEPOLIA_GENESIS_TIMESTAMP;
        config
    }
}

pub const BASE_SEPOLIA_CHAIN_ID: u64 = 84532;
pub const BASE_SEPOLIA_GENESIS_HASH: [u8; 32] = [
    0x0d, 0xcc, 0x9e, 0x08, 0x9e, 0x30, 0xb9, 0x0d, 0xdf, 0xc5, 0x5b, 0xe9, 0xa3, 0x7d, 0xd1, 0x5b, 0xc5, 0x51, 0xae, 0xee, 0x99, 0x9d,
    0x2e, 0x2b, 0x51, 0x41, 0x4c, 0x54, 0xea, 0xf9, 0x34, 0xe4,
];
pub const BASE_SEPOLIA_GENESIS_TIMESTAMP: u64 = 1_695_768_288;
pub const BASE_SEPOLIA_TIME_FORKS: [u64; 11] = [
    1_699_981_200,
    1_708_534_800,
    1_716_998_400,
    1_723_478_400,
    1_732_633_200,
    1_744_905_600,
    1_763_568_001,
    1_776_708_000,
    1_781_805_600,
    1_790_186_400,
    1_792_605_600,
];

struct Peer {
    conn: Conn,
    status_sent: Option<ForkId>,
    remote: Option<Status>,
    ready: bool,
    hello_at: Option<u64>,
    last_ping: u64,
    dead: Option<DropReason>,
    candidate: Option<usize>,
    seat: Seat,
    wrote_at: u64,
    range_sent: (u64, u64),
    range_at: u64,
}

struct Candidate {
    public_key: [u8; 64],
    ip: [u8; 4],
    port: u16,
    next_try: u64,
    attempts: u32,
    active: bool,
    fixed: bool,
    proven: bool,
    tried: u64,
}

struct Ban {
    public_key: [u8; 64],
    ip: [u8; 4],
    until: u64,
    wide: bool,
}

struct Supplier {
    id: u64,
    public_key: [u8; 64],
    ip: [u8; 4],
}

pub struct Node {
    config: Config,
    public_key: [u8; 64],
    entropy: Entropy,
    udp_fd: Option<i32>,
    tcp_fd: Option<i32>,
    udp_port: u16,
    tcp_port: u16,
    discovery: Option<Discv5>,
    bootnodes: Vec<Contact>,
    last_bootstrap: u64,
    last_lookup: u64,
    lookup_active: bool,
    v4: Option<discv4::Engine>,
    v4_bootstrap: u64,
    v4_lookup: u64,
    crawl_seen: Vec<[u8; 32]>,
    crawl_queue: Vec<Enr>,
    last_crawl: u64,
    peers: Vec<Peer>,
    candidates: Vec<Candidate>,
    next_peer_id: u64,
    scheduler: Option<Scheduler>,
    spine: Option<Spine>,
    ballot: Option<Ballot>,
    next_request_id: u64,
    next_walk_id: u64,
    certain: bool,
    dissenters: Vec<u64>,
    bans: Vec<Ban>,
    suppliers: Vec<Supplier>,
    socket_wait: u64,
    ceiling: u64,
    store: Store,
    events: Vec<Event>,
    replies: Vec<Reply>,
    stats: Stats,
    closed_bytes_in: u64,
    closed_bytes_out: u64,
    read_buffer: Vec<u8>,
    asks: Vec<Ask>,
    desk: Desk,
    wake_fd: Option<i32>,
}

fn now_ms() -> u64 {
    sys::time::monotonic_nanos() / 1_000_000
}

fn close_fd(fd: i32) {
    match sys::file::close(fd) {
        Ok(()) => {}
        Err(_) => {}
    }
}

fn address_ip(address: &[u8]) -> [u8; 4] {
    [address[SOCKADDR_IN_ADDRESS], address[SOCKADDR_IN_ADDRESS + 1], address[SOCKADDR_IN_ADDRESS + 2], address[SOCKADDR_IN_ADDRESS + 3]]
}

fn bound_port(fd: i32) -> u16 {
    let mut address = [0u8; SOCKADDR_IN_SIZE];
    match sys::net::getsockname(fd, address.as_mut_slice()) {
        Ok(_) => match sys::net::sockaddr_port(address.as_slice()) {
            Some(port) => port,
            None => 0,
        },
        Err(_) => 0,
    }
}

fn open_socket(kind: i64, ip: [u8; 4], port: u16) -> Result<i32, sys::Errno> {
    let fd = sys::net::socket(AF_INET, kind | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)?;
    let address = sys::net::sockaddr_in(ip, port);
    let prepared = match sys::net::setsockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1) {
        Ok(()) => sys::net::bind(fd, address.as_slice()),
        Err(errno) => Err(errno),
    };
    match prepared {
        Ok(()) => Ok(fd),
        Err(errno) => {
            close_fd(fd);
            Err(errno)
        }
    }
}

pub fn enr_fork_id(record: &Enr) -> Option<ForkId> {
    let value = match record.get(b"opel") {
        Some(value) => value,
        None => match record.get(b"eth") {
            Some(value) => value,
            None => return None,
        },
    };
    let outer = match rlp::decode_exact(value) {
        Ok(item) => item,
        Err(_) => return None,
    };
    let mut entries = match outer.items() {
        Ok(entries) => entries,
        Err(_) => return None,
    };
    let entry = match entries.next() {
        Some(Ok(entry)) => entry,
        _ => return None,
    };
    let mut fields = match entry.items() {
        Ok(fields) => fields,
        Err(_) => return None,
    };
    let hash_bytes = match fields.next() {
        Some(Ok(item)) => match item.as_bytes() {
            Ok(bytes) => bytes,
            Err(_) => return None,
        },
        _ => return None,
    };
    if hash_bytes.len() != 4 {
        return None;
    }
    let next = match fields.next() {
        Some(Ok(item)) => match item.as_u64() {
            Ok(next) => next,
            Err(_) => return None,
        },
        _ => return None,
    };
    Some(ForkId { hash: [hash_bytes[0], hash_bytes[1], hash_bytes[2], hash_bytes[3]], next: next })
}

pub fn parse_enode(text: &[u8]) -> Option<([u8; 64], [u8; 4], u16)> {
    let mut end: usize = 0;
    while end < text.len() && text[end] != b'?' {
        end += 1;
    }
    let contact = match Contact::from_enode(&text[0..end]) {
        Some(contact) => contact,
        None => return None,
    };
    match contact.endpoint.ip {
        Ip::V4(ip) => Some((contact.public_key, ip, contact.endpoint.port)),
        Ip::V6(_) => None,
    }
}

impl Node {
    pub fn new(config: Config) -> Result<Node, sys::Errno> {
        let public_key = match secp256k1::public_key(&config.secret) {
            Some(key) => key,
            None => return Err(sys::Errno(EINVAL)),
        };
        let mut entropy = Entropy::new(&config.seed);
        let mut record_raw: Vec<u8> = Vec::new();
        let mut udp_fd: Option<i32> = None;
        let mut udp_port: u16 = 0;
        let mut discovery: Option<Discv5> = None;
        match config.udp_port {
            Some(port) => {
                let fd = open_socket(SOCK_DGRAM, config.bind_ip, port)?;
                udp_port = bound_port(fd);
                udp_fd = Some(fd);
                let mut fork_entry: Vec<u8> = Vec::new();
                if config.advertise_fork {
                    let schedule = forkid::Schedule {
                        genesis_hash: config.genesis_hash,
                        genesis_timestamp: config.genesis_timestamp,
                        block_forks: config.block_forks.as_slice(),
                        time_forks: config.time_forks.as_slice(),
                    };
                    let (number, timestamp) = match config.fork_head {
                        Some(head) => head,
                        None => (config.head_number, config.head_timestamp),
                    };
                    let ours = forkid::fork_id(&schedule, number, timestamp);
                    let outer = rlp::begin_list(&mut fork_entry);
                    let inner = rlp::begin_list(&mut fork_entry);
                    rlp::encode_bytes(&mut fork_entry, &ours.hash);
                    rlp::encode_u64(&mut fork_entry, ours.next);
                    rlp::end_list(&mut fork_entry, inner);
                    rlp::end_list(&mut fork_entry, outer);
                }
                let fork_pair: [(&[u8], &[u8]); 1] = [(b"eth".as_slice(), fork_entry.as_slice())];
                let entries: &[(&[u8], &[u8])] = if config.advertise_fork { &fork_pair } else { &[] };
                let record = match Enr::sign(&config.secret, 1, entries) {
                    Ok(record) => record,
                    Err(_) => return Err(sys::Errno(EINVAL)),
                };
                let mut seed = [0u8; 32];
                entropy.fill(seed.as_mut_slice());
                record_raw.extend_from_slice(record.raw());
                discovery = Discv5::new(&config.secret, record, discv5::Config::new(config.identity), &seed);
            }
            None => {}
        }
        let mut tcp_fd: Option<i32> = None;
        let mut tcp_port: u16 = 0;
        match config.tcp_port {
            Some(port) => {
                let fd = open_socket(SOCK_STREAM, config.bind_ip, port)?;
                match sys::net::listen(fd, 64) {
                    Ok(()) => {}
                    Err(errno) => {
                        close_fd(fd);
                        return Err(errno);
                    }
                }
                tcp_port = bound_port(fd);
                tcp_fd = Some(fd);
            }
            None => {}
        }
        let mut v4: Option<discv4::Engine> = None;
        if config.discv4 && udp_fd.is_some() {
            let mut timing = discv4::Config::standard();
            timing.unix_ms_at_zero = (sys::time::realtime_nanos() / 1_000_000).saturating_sub(now_ms());
            match discv4::Engine::new(config.secret, discv4::Endpoint::v4(config.bind_ip, udp_port, tcp_port), timing) {
                Some(mut engine) => {
                    engine.set_record(record_raw.as_slice(), 1);
                    v4 = Some(engine);
                }
                None => {}
            }
        }
        let desk = Desk::new(
            match &config.serve {
                Some(limits) => *limits,
                None => Limits::of(if config.pool { POOL_MEGABITS } else { 0 }, 1),
            },
            now_ms(),
        );
        let wake_fd = if config.serve.is_some() || config.pool {
            match sys::file::eventfd2(0, EFD_CLOEXEC | EFD_NONBLOCK) {
                Ok(fd) => Some(fd),
                Err(errno) => return Err(errno),
            }
        } else {
            None
        };
        let mut read_buffer: Vec<u8> = Vec::with_capacity(READ_CHUNK_BYTES);
        let mut filled: usize = 0;
        while filled < READ_CHUNK_BYTES {
            read_buffer.push(0);
            filled += 1;
        }
        Ok(Node {
            config: config,
            public_key: public_key,
            entropy: entropy,
            udp_fd: udp_fd,
            tcp_fd: tcp_fd,
            udp_port: udp_port,
            tcp_port: tcp_port,
            discovery: discovery,
            bootnodes: Vec::new(),
            last_bootstrap: 0,
            last_lookup: 0,
            lookup_active: false,
            v4: v4,
            v4_bootstrap: 0,
            v4_lookup: 0,
            crawl_seen: Vec::new(),
            crawl_queue: Vec::new(),
            last_crawl: 0,
            peers: Vec::new(),
            candidates: Vec::new(),
            next_peer_id: 1,
            scheduler: None,
            spine: None,
            ballot: None,
            next_request_id: 1,
            next_walk_id: FIRST_WALK_ID,
            certain: true,
            dissenters: Vec::new(),
            bans: Vec::new(),
            suppliers: Vec::new(),
            socket_wait: 0,
            ceiling: u64::MAX,
            store: Store::new(),
            events: Vec::new(),
            replies: Vec::new(),
            stats: Stats {
                peers: 0,
                ready: 0,
                candidates: 0,
                dials: 0,
                dial_failures: 0,
                handshakes: 0,
                discovered: 0,
                discv4_records: 0,
                discv4_discovered: 0,
                table: 0,
                sessions: 0,
                datagrams_in: 0,
                datagrams_out: 0,
                bytes_in: 0,
                bytes_out: 0,
                bans: 0,
            },
            closed_bytes_in: 0,
            closed_bytes_out: 0,
            read_buffer: read_buffer,
            asks: Vec::new(),
            desk: desk,
            wake_fd: wake_fd,
        })
    }

    pub fn public_key(&self) -> &[u8; 64] {
        &self.public_key
    }

    pub fn tcp_port(&self) -> u16 {
        self.tcp_port
    }

    pub fn udp_port(&self) -> u16 {
        self.udp_port
    }

    pub fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    pub fn local_fork_id(&self) -> ForkId {
        let schedule = forkid::Schedule {
            genesis_hash: self.config.genesis_hash,
            genesis_timestamp: self.config.genesis_timestamp,
            block_forks: self.config.block_forks.as_slice(),
            time_forks: self.config.time_forks.as_slice(),
        };
        let (number, timestamp) = self.fork_head();
        forkid::fork_id(&schedule, number, timestamp)
    }

    fn fork_head(&self) -> (u64, u64) {
        match self.config.fork_head {
            Some(head) => head,
            None => (self.config.head_number, self.config.head_timestamp),
        }
    }

    pub fn add_bootnode(&mut self, contact: Contact) {
        self.bootnodes.push(contact);
    }

    pub fn add_peer(&mut self, public_key: &[u8; 64], ip: [u8; 4], port: u16) -> bool {
        self.add_candidate(public_key, ip, port, true)
    }

    pub(crate) fn banned(&self, public_key: &[u8; 64], ip: [u8; 4], now: u64) -> bool {
        let mut index: usize = 0;
        while index < self.bans.len() {
            let ban = &self.bans[index];
            if ban.until > now && (ban.public_key == *public_key || (ban.wide && ban.ip == ip && ip[0] != 127)) {
                return true;
            }
            index += 1;
        }
        false
    }

    fn room_for(&self, ip: [u8; 4]) -> Option<usize> {
        let mut same_range: usize = 0;
        let mut worst: Option<usize> = None;
        let mut worst_in_range: Option<usize> = None;
        let mut index: usize = 0;
        while index < self.candidates.len() {
            let candidate = &self.candidates[index];
            let near = range_of(candidate.ip) == range_of(ip);
            if near {
                same_range += 1;
            }
            if !candidate.fixed && !candidate.active && candidate.attempts > 0 {
                if self.worse(index, worst) {
                    worst = Some(index);
                }
                if near && self.worse(index, worst_in_range) {
                    worst_in_range = Some(index);
                }
            }
            index += 1;
        }
        if same_range >= MAX_CANDIDATES_PER_RANGE {
            return worst_in_range;
        }
        if self.candidates.len() < MAX_CANDIDATES {
            return Some(self.candidates.len());
        }
        worst
    }

    fn worse(&self, index: usize, than: Option<usize>) -> bool {
        match than {
            Some(other) => self.candidates[index].attempts > self.candidates[other].attempts,
            None => true,
        }
    }

    fn add_candidate(&mut self, public_key: &[u8; 64], ip: [u8; 4], port: u16, fixed: bool) -> bool {
        if *public_key == self.public_key || port == 0 {
            return false;
        }
        let mut index: usize = 0;
        while index < self.candidates.len() {
            if self.candidates[index].public_key == *public_key {
                return false;
            }
            index += 1;
        }
        let candidate = Candidate { public_key: *public_key, ip: ip, port: port, next_try: 0, attempts: 0, active: false, fixed: fixed, proven: false, tried: 0 };
        if fixed {
            self.candidates.push(candidate);
            return true;
        }
        if self.banned(public_key, ip, now_ms()) {
            return false;
        }
        match self.room_for(ip) {
            Some(slot) => {
                if slot == self.candidates.len() {
                    self.candidates.push(candidate);
                } else {
                    self.candidates[slot] = candidate;
                }
                true
            }
            None => false,
        }
    }

    pub fn offer(&mut self, public_key: &[u8; 64], ip: [u8; 4], port: u16) -> bool {
        self.add_candidate(public_key, ip, port, false)
    }

    pub fn range_of_supplier(&self, peer: u64) -> Option<[u8; 2]> {
        let mut index: usize = 0;
        while index < self.suppliers.len() {
            if self.suppliers[index].id == peer {
                return Some(range_of(self.suppliers[index].ip));
            }
            index += 1;
        }
        None
    }

    pub fn ban(&mut self, peer: u64) -> bool {
        let now = now_ms();
        let mut index: usize = 0;
        while index < self.suppliers.len() && self.suppliers[index].id != peer {
            index += 1;
        }
        if index == self.suppliers.len() {
            return false;
        }
        let public_key = self.suppliers[index].public_key;
        let ip = self.suppliers[index].ip;
        if self.bans.len() >= MAX_BANS {
            self.bans.remove(0);
        }
        self.bans.push(Ban { public_key: public_key, ip: ip, until: now + self.config.ban_ms, wide: true });
        index = 0;
        while index < self.candidates.len() {
            if self.candidates[index].public_key == public_key {
                self.candidates[index].next_try = now + self.config.ban_ms;
            }
            index += 1;
        }
        match self.peer_index(peer) {
            Some(position) => {
                if self.peers[position].dead.is_none() {
                    self.peers[position].conn.send_disconnect(p2p::DISCONNECT_PROTOCOL_BREACH);
                    self.peers[position].dead = Some(DropReason::Banned);
                }
            }
            None => {}
        }
        true
    }

    fn shun(&mut self, index: usize, wide: bool) {
        let public_key = self.peers[index].conn.remote_key;
        let ip = self.peers[index].conn.ip;
        self.keep_away(&public_key, ip, wide);
    }

    pub(crate) fn keep_away(&mut self, public_key: &[u8; 64], ip: [u8; 4], wide: bool) {
        let now = now_ms();
        let public_key = *public_key;
        if self.bans.len() >= MAX_BANS {
            self.bans.remove(0);
        }
        self.bans.push(Ban { public_key: public_key, ip: ip, until: now + self.config.ban_ms, wide: wide });
        let mut at: usize = 0;
        while at < self.candidates.len() {
            if self.candidates[at].public_key == public_key || (wide && self.candidates[at].ip == ip && ip[0] != 127) {
                self.candidates[at].next_try = now + self.config.ban_ms;
            }
            at += 1;
        }
    }

    fn remember_supplier(&mut self, index: usize) {
        if self.suppliers.len() >= MAX_SUPPLIERS {
            self.suppliers.remove(0);
        }
        let conn = &self.peers[index].conn;
        self.suppliers.push(Supplier { id: conn.id, public_key: conn.remote_key, ip: conn.ip });
    }

    pub fn set_anchor_certain(&mut self, certain: bool) {
        self.certain = certain;
    }

    fn hear_dissent(&mut self, anchor: Option<[u8; 32]>) {
        self.dissenters = match (&self.ballot, anchor) {
            (Some(ballot), Some(anchor)) => ballot.against(&anchor),
            _ => Vec::new(),
        };
    }

    fn dissents(&self, peer: u64) -> bool {
        let mut index: usize = 0;
        while index < self.dissenters.len() {
            if self.dissenters[index] == peer {
                return true;
            }
            index += 1;
        }
        false
    }

    pub fn start_walk(&mut self, first: u64, last: u64, anchor: [u8; 32]) {
        self.hear_dissent(Some(anchor));
        if !self.walks(first, last, &anchor) {
            self.abandon();
            self.walk_ahead(first, last, anchor);
        }
    }

    pub fn walks(&self, first: u64, last: u64, anchor: &[u8; 32]) -> bool {
        match &self.spine {
            Some(spine) => spine.covers(first, last, anchor),
            None => false,
        }
    }

    pub fn walk_ahead(&mut self, first: u64, last: u64, anchor: [u8; 32]) {
        self.drop_walk();
        let mut spine = Spine::new(first, last, anchor, self.next_walk_id, self.config.sched);
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].ready && self.peers[index].dead.is_none() && !self.dissents(self.peers[index].conn.id) {
                let (earliest, latest) = remote_range(&self.peers[index].remote);
                spine.add_peer(self.peers[index].conn.id, earliest, latest);
            }
            index += 1;
        }
        self.spine = Some(spine);
    }

    fn drop_walk(&mut self) {
        match &self.spine {
            Some(spine) => self.next_walk_id = spine.next_id(),
            None => {}
        }
        self.spine = None;
    }

    pub fn walk_left(&self) -> Option<usize> {
        match &self.spine {
            Some(spine) => Some(spine.left()),
            None => None,
        }
    }

    pub fn walked_parent(&self) -> Option<[u8; 32]> {
        match &self.spine {
            Some(spine) => {
                if spine.is_done() {
                    Some(spine.floor_parent())
                } else {
                    None
                }
            }
            None => None,
        }
    }

    pub fn start_walked(&mut self, parent: [u8; 32], first: u64, last: u64) -> bool {
        let marks = match (&self.spine, self.walked_parent()) {
            (Some(spine), Some(found)) => {
                if found != parent {
                    return false;
                }
                spine.marks()
            }
            _ => return false,
        };
        self.start(Scheduler::marked(parent, first, last, marks, self.config.sched), 0);
        true
    }

    pub fn start_vote(&mut self, number: u64) {
        self.abandon();
        self.ballot = Some(Ballot::new(number, now_ms(), self.next_request_id));
        self.canvass();
    }

    fn canvass(&mut self) {
        let mut commands: Vec<Command> = Vec::new();
        match &mut self.ballot {
            Some(ballot) => {
                let mut index: usize = 0;
                while index < self.peers.len() {
                    if self.peers[index].ready && self.peers[index].dead.is_none() {
                        ballot.ask(self.peers[index].conn.id, range_of(self.peers[index].conn.ip), &mut commands);
                    }
                    index += 1;
                }
                self.next_request_id = ballot.next_id();
            }
            None => return,
        }
        self.apply(commands);
    }

    fn count_votes(&mut self, now: u64) {
        let silent = match &mut self.ballot {
            Some(ballot) => {
                if !ballot.closed(now) {
                    return;
                }
                ballot.take_silent()
            }
            None => return,
        };
        let number = match &self.ballot {
            Some(ballot) => ballot.number(),
            None => return,
        };
        let mut index: usize = 0;
        while index < silent.len() {
            match self.peer_index(silent[index]) {
                Some(position) => {
                    let (_, latest) = remote_range(&self.peers[position].remote);
                    if latest != 0xffff_ffff_ffff_ffff && latest >= number && self.peers[position].dead.is_none() {
                        self.peers[position].conn.send_disconnect(p2p::DISCONNECT_USELESS_PEER);
                        self.peers[position].dead = Some(DropReason::Useless);
                    }
                }
                None => {}
            }
            index += 1;
        }
    }

    pub fn vote_open(&self) -> bool {
        match &self.ballot {
            Some(ballot) => !ballot.closed(now_ms()),
            None => false,
        }
    }

    pub fn vote(&self) -> Option<Outcome> {
        match &self.ballot {
            Some(ballot) => {
                if ballot.closed(now_ms()) {
                    ballot.outcome()
                } else {
                    None
                }
            }
            None => None,
        }
    }

    pub fn abandon(&mut self) {
        match &self.scheduler {
            Some(scheduler) => self.next_request_id = scheduler.next_id(),
            None => {}
        }
        self.drop_walk();
        self.scheduler = None;
        self.ballot = None;
    }

    pub fn start_backfill(&mut self, first: u64, last: u64, anchor: Option<[u8; 32]>) {
        self.start_backfill_known(first, last, anchor, 0);
    }

    pub fn start_backfill_known(&mut self, first: u64, last: u64, anchor: Option<[u8; 32]>, known_latest: u64) {
        self.hear_dissent(anchor);
        self.start(Scheduler::new(first, last, anchor, self.config.sched), known_latest);
    }

    pub fn start_onward(&mut self, parent: [u8; 32], first: u64, last: u64) {
        self.dissenters = Vec::new();
        self.start(Scheduler::onward(parent, first, last, self.config.sched), 0);
    }

    fn start(&mut self, mut scheduler: Scheduler, known_latest: u64) {
        self.abandon();
        scheduler.number_requests_from(self.next_request_id);
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].ready && self.peers[index].dead.is_none() && !self.dissents(self.peers[index].conn.id) {
                let (earliest, advertised) = remote_range(&self.peers[index].remote);
                let latest = if known_latest > advertised && advertised != 0xffff_ffff_ffff_ffff { known_latest } else { advertised };
                scheduler.add_peer_raised(self.peers[index].conn.id, earliest, advertised, latest);
            }
            index += 1;
        }
        scheduler.set_ceiling(self.ceiling);
        self.scheduler = Some(scheduler);
    }

    pub fn set_emit_ceiling(&mut self, number: u64) {
        self.ceiling = number;
        if let Some(scheduler) = self.scheduler.as_mut() {
            scheduler.set_ceiling(number);
        }
    }

    pub fn peer_latest(&self) -> u64 {
        let mut ranges: Vec<([u8; 2], u64)> = Vec::new();
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].ready && self.peers[index].dead.is_none() {
                let (_, latest) = remote_range(&self.peers[index].remote);
                if latest != 0xffff_ffff_ffff_ffff {
                    let range = range_of(self.peers[index].conn.ip);
                    let mut at: usize = 0;
                    while at < ranges.len() && ranges[at].0 != range {
                        at += 1;
                    }
                    if at == ranges.len() {
                        ranges.push((range, latest));
                    } else if latest > ranges[at].1 {
                        ranges[at].1 = latest;
                    }
                }
            }
            index += 1;
        }
        tip_of(ranges.as_slice())
    }

    pub fn is_done(&self) -> bool {
        match &self.scheduler {
            Some(scheduler) => scheduler.is_done(),
            None => true,
        }
    }

    pub fn take_blocks(&mut self) -> Vec<Block> {
        match &mut self.scheduler {
            Some(scheduler) => scheduler.take_blocks(),
            None => Vec::new(),
        }
    }

    pub fn attend(&mut self, done: &AtomicBool, room: usize) -> (Vec<Block>, Option<sys::Errno>) {
        let mut taken: Vec<Block> = Vec::new();
        let mut bytes: usize = 0;
        let mut failed: Option<sys::Errno> = None;
        while !done.load(Ordering::Acquire) {
            if let Err(errno) = self.poll(ATTEND_MS) {
                failed = Some(errno);
                std::thread::sleep(std::time::Duration::from_millis(ATTEND_MS as u64));
            }
            for block in self.take_blocks() {
                bytes += block.header.len() + block.body.len();
                taken.push(block);
            }
            if bytes >= room {
                self.set_emit_ceiling(0);
            }
        }
        (taken, failed)
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        core::mem::replace(&mut self.events, Vec::new())
    }

    pub fn sched_stats(&self) -> Option<SchedStats> {
        match &self.scheduler {
            Some(scheduler) => Some(scheduler.stats()),
            None => None,
        }
    }

    pub fn verified_headers(&self) -> usize {
        match &self.scheduler {
            Some(scheduler) => scheduler.verified_headers(),
            None => 0,
        }
    }

    pub fn stats(&self) -> Stats {
        let mut stats = self.stats;
        stats.peers = self.peers.len();
        stats.candidates = self.candidates.len();
        stats.bans = self.bans.len();
        stats.bytes_in = self.closed_bytes_in;
        stats.bytes_out = self.closed_bytes_out;
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].ready {
                stats.ready += 1;
            }
            stats.bytes_in += self.peers[index].conn.bytes_in;
            stats.bytes_out += self.peers[index].conn.bytes_out;
            index += 1;
        }
        match &self.discovery {
            Some(discovery) => {
                stats.table = discovery.table().len();
                stats.sessions = discovery.session_count();
            }
            None => {}
        }
        stats
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        let mut out: Vec<PeerInfo> = Vec::with_capacity(self.peers.len());
        let mut index: usize = 0;
        while index < self.peers.len() {
            let peer = &self.peers[index];
            let (earliest, latest) = remote_range(&peer.remote);
            let fork_id = match &peer.remote {
                Some(Status::WithBlockRange(status)) => Some(status.fork_id),
                Some(Status::WithTotalDifficulty(status)) => Some(status.fork_id),
                None => None,
            };
            out.push(PeerInfo {
                id: peer.conn.id,
                public_key: peer.conn.remote_key,
                ip: peer.conn.ip,
                port: peer.conn.port,
                outbound: peer.conn.outbound,
                ready: peer.ready,
                version: peer.conn.eth_version,
                offered: peer.conn.eth_offered,
                snap: peer.conn.snap_version,
                earliest: earliest,
                latest: latest,
                latest_hash: match &peer.remote {
                    Some(Status::WithBlockRange(status)) => status.latest_hash,
                    Some(Status::WithTotalDifficulty(status)) => status.head_hash,
                    None => [0u8; 32],
                },
                fork_id: fork_id,
                bytes_in: peer.conn.bytes_in,
                bytes_out: peer.conn.bytes_out,
            });
            index += 1;
        }
        out
    }

    pub fn shutdown(&mut self) {
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].dead.is_none() {
                self.peers[index].conn.send_disconnect(p2p::DISCONNECT_CLIENT_QUITTING);
                self.peers[index].dead = Some(DropReason::Shutdown);
            }
            index += 1;
        }
        self.flush(now_ms());
        self.sweep(now_ms());
        match self.udp_fd {
            Some(fd) => close_fd(fd),
            None => {}
        }
        match self.tcp_fd {
            Some(fd) => close_fd(fd),
            None => {}
        }
        match self.wake_fd {
            Some(fd) => close_fd(fd),
            None => {}
        }
        self.wake_fd = None;
        self.udp_fd = None;
        self.tcp_fd = None;
        self.discovery = None;
    }

    fn consider(&mut self, record: &Enr) -> bool {
        self.consider_at(record, None)
    }

    fn consider_at(&mut self, record: &Enr, seen_at: Option<([u8; 4], u16)>) -> bool {
        let ip = match (record.ip4(), seen_at) {
            (Some(ip), _) => ip,
            (None, Some((ip, _))) => ip,
            (None, None) => return false,
        };
        let port = match (record.tcp4(), seen_at) {
            (Some(port), _) => port,
            (None, Some((_, port))) => port,
            (None, None) => return false,
        };
        if port == 0 {
            return false;
        }
        let key = *record.public_key();
        if self.config.advertise_fork {
            match enr_fork_id(record) {
                Some(theirs) => {
                    if theirs.hash != self.local_fork_id().hash {
                        return false;
                    }
                }
                None => return false,
            }
        }
        if self.add_candidate(&key, ip, port, false) {
            self.stats.discovered += 1;
            self.events.push(Event::Discovered { public_key: key, ip: ip, port: port, fork_id: enr_fork_id(record) });
            return true;
        }
        false
    }

    fn drive_discovery(&mut self, now: u64) {
        let fd = match self.udp_fd {
            Some(fd) => fd,
            None => return,
        };
        let mut found: Vec<Enr> = Vec::new();
        let wanted = self.seated_count() < self.config.target_peers;
        let mut v4_out: Vec<discv4::Datagram> = Vec::new();
        let mut v4_events: Vec<discv4::Event> = Vec::new();
        match &mut self.discovery {
            Some(discovery) => {
                let mut address = [0u8; SOCKADDR_IN_SIZE];
                loop {
                    let received = sys::net::recvfrom(fd, self.read_buffer.as_mut_slice(), MSG_DONTWAIT, address.as_mut_slice());
                    let count = match received {
                        Ok((count, _)) => count,
                        Err(_) => break,
                    };
                    self.stats.datagrams_in += 1;
                    let port = match sys::net::sockaddr_port(address.as_slice()) {
                        Some(port) => port,
                        None => 0,
                    };
                    let from = Endpoint::v4(address_ip(address.as_slice()), port);
                    let taken = match &mut self.v4 {
                        Some(v4) => v4.handle(&address_ip(address.as_slice()), port, &self.read_buffer.as_slice()[0..count], now, &mut v4_out, &mut v4_events).is_ok(),
                        None => false,
                    };
                    if !taken {
                        discovery.handle_datagram(from, &self.read_buffer.as_slice()[0..count], now);
                    }
                }
                discovery.tick(now);
                if wanted && discovery.table().len() == 0 && now.saturating_sub(self.last_bootstrap) >= 2000 {
                    self.last_bootstrap = now;
                    let mut index: usize = 0;
                    while index < self.bootnodes.len() {
                        discovery.find_node(&self.bootnodes[index], &[0], now);
                        index += 1;
                    }
                }
                if wanted
                    && !self.lookup_active
                    && discovery.table().len() > 0
                    && now.saturating_sub(self.last_lookup) >= self.config.lookup_interval_ms
                {
                    let target = discovery.random_node_id();
                    discovery.start_lookup(&target, now);
                    self.lookup_active = true;
                    self.last_lookup = now;
                }
                if wanted && now.saturating_sub(self.last_crawl) >= CRAWL_INTERVAL_MS {
                    self.last_crawl = now;
                    let mut issued: usize = 0;
                    while issued < CRAWL_QUERIES_PER_ROUND && self.crawl_queue.len() > 0 {
                        let record = self.crawl_queue.remove(0);
                        match Contact::from_enr(&record) {
                            Some(contact) => {
                                discovery.find_node(&contact, &CRAWL_DISTANCES, now);
                            }
                            None => {}
                        }
                        issued += 1;
                    }
                }
                let events = discovery.take_events();
                let mut index: usize = 0;
                while index < events.len() {
                    match &events[index] {
                        discv5::Event::Nodes { records, .. } => {
                            let mut item: usize = 0;
                            while item < records.len() {
                                found.push(records[item].clone());
                                item += 1;
                            }
                        }
                        discv5::Event::LookupFinished { closest, .. } => {
                            self.lookup_active = false;
                            let mut item: usize = 0;
                            while item < closest.len() {
                                found.push(closest[item].clone());
                                item += 1;
                            }
                        }
                        _ => {}
                    }
                    index += 1;
                }
                index = 0;
                while index < found.len() {
                    discovery.add_node(found[index].clone(), now);
                    let id = *found[index].node_id();
                    let mut known = id == *discovery.local_id();
                    let mut position: usize = 0;
                    while !known && position < self.crawl_seen.len() {
                        known = self.crawl_seen[position] == id;
                        position += 1;
                    }
                    if !known && self.crawl_queue.len() < MAX_CRAWL_QUEUE {
                        if self.crawl_seen.len() >= MAX_CRAWL_SEEN {
                            self.crawl_seen.drain(0..MAX_CRAWL_SEEN / 2);
                        }
                        self.crawl_seen.push(id);
                        self.crawl_queue.push(found[index].clone());
                    }
                    index += 1;
                }
                let datagrams = discovery.take_datagrams();
                index = 0;
                while index < datagrams.len() {
                    match datagrams[index].to.ip {
                        Ip::V4(ip) => {
                            let to = sys::net::sockaddr_in(ip, datagrams[index].to.port);
                            match sys::net::sendto(fd, datagrams[index].bytes.as_slice(), MSG_DONTWAIT | MSG_NOSIGNAL, to.as_slice()) {
                                Ok(_) => self.stats.datagrams_out += 1,
                                Err(_) => {}
                            }
                        }
                        Ip::V6(_) => {}
                    }
                    index += 1;
                }
            }
            None => {}
        }
        let mut index: usize = 0;
        while index < found.len() {
            self.consider(&found[index]);
            index += 1;
        }
        let mut met: Vec<(Enr, [u8; 4], u16)> = Vec::new();
        match &mut self.v4 {
            Some(v4) => {
                v4.poll(now, &mut v4_out, &mut v4_events);
                if wanted && v4.table().len() == 0 && now.saturating_sub(self.v4_bootstrap) >= 2000 {
                    self.v4_bootstrap = now;
                    index = 0;
                    while index < self.bootnodes.len() {
                        match self.bootnodes[index].endpoint.ip {
                            Ip::V4(ip) => {
                                let port = self.bootnodes[index].endpoint.port;
                                v4.ping(&discv4::Node { endpoint: discv4::Endpoint::v4(ip, port, port), key: self.bootnodes[index].public_key }, now, &mut v4_out);
                            }
                            Ip::V6(_) => {}
                        }
                        index += 1;
                    }
                }
                if wanted && !v4.lookup_active() && v4.table().len() > 0 && now.saturating_sub(self.v4_lookup) >= self.config.lookup_interval_ms {
                    self.v4_lookup = now;
                    let mut target = [0u8; 64];
                    self.entropy.fill(target.as_mut_slice());
                    v4.start_lookup(target, now, &mut v4_out, &mut v4_events);
                }
                index = 0;
                while index < v4_events.len() {
                    match &v4_events[index] {
                        discv4::Event::Bonded(node) => {
                            v4.request_record(&node.id(), now, &mut v4_out);
                        }
                        discv4::Event::Record { id, raw } => match (Enr::decode(raw.as_slice()), v4.table().get(id)) {
                            (Ok(record), Some(entry)) => {
                                if entry.node.endpoint.ip_len == 4 {
                                    let ip = [entry.node.endpoint.ip[0], entry.node.endpoint.ip[1], entry.node.endpoint.ip[2], entry.node.endpoint.ip[3]];
                                    met.push((record, ip, entry.node.endpoint.tcp));
                                }
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                    index += 1;
                }
                index = 0;
                while index < v4_out.len() {
                    if v4_out[index].to.ip_len == 4 {
                        let ip = [v4_out[index].to.ip[0], v4_out[index].to.ip[1], v4_out[index].to.ip[2], v4_out[index].to.ip[3]];
                        let to = sys::net::sockaddr_in(ip, v4_out[index].to.udp);
                        match sys::net::sendto(fd, v4_out[index].bytes.as_slice(), MSG_DONTWAIT | MSG_NOSIGNAL, to.as_slice()) {
                            Ok(_) => self.stats.datagrams_out += 1,
                            Err(_) => {}
                        }
                    }
                    index += 1;
                }
            }
            None => {}
        }
        index = 0;
        while index < met.len() {
            self.stats.discv4_records += 1;
            if self.consider_at(&met[index].0, Some((met[index].1, met[index].2))) {
                self.stats.discv4_discovered += 1;
            }
            index += 1;
        }
    }

    fn ready_count(&self) -> usize {
        let mut total: usize = 0;
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].ready && self.peers[index].dead.is_none() {
                total += 1;
            }
            index += 1;
        }
        total
    }

    fn needed_from(&self) -> Option<u64> {
        match (&self.scheduler, &self.spine) {
            (Some(scheduler), _) if !scheduler.is_done() => Some(scheduler.next_number()),
            (_, Some(spine)) => Some(spine.first()),
            _ => None,
        }
    }

    fn spectators(&self) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::new();
        let number = match self.needed_from() {
            Some(number) => number,
            None => return out,
        };
        let mut index: usize = 0;
        while index < self.peers.len() {
            let (earliest, latest) = remote_range(&self.peers[index].remote);
            if self.peers[index].ready && self.peers[index].dead.is_none() && (number < earliest || latest < number) {
                out.push(index);
            }
            index += 1;
        }
        out
    }

    fn seated_count(&self) -> usize {
        self.ready_count() - self.spectators().len()
    }

    fn make_room(&mut self) {
        if self.peers.len() < self.config.max_peers || self.seated_count() >= self.config.target_peers {
            return;
        }
        let spectators = self.spectators();
        if spectators.len() > self.config.lookouts {
            let index = spectators[spectators.len() - 1];
            self.peers[index].conn.send_disconnect(p2p::DISCONNECT_USELESS_PEER);
            self.peers[index].dead = Some(DropReason::Useless);
        }
    }

    fn dials_at_once(&self) -> usize {
        if self.config.max_dials > SETTLED_DIALS && self.seated_count() >= self.config.target_peers / 2 { SETTLED_DIALS } else { self.config.max_dials }
    }

    fn pending_count(&self) -> usize {
        self.peers.len() - self.ready_count()
    }

    fn push_peer(&mut self, fd: i32, outbound: bool, key: [u8; 64], ip: [u8; 4], port: u16, candidate: Option<usize>, now: u64) {
        let id = self.next_peer_id;
        self.next_peer_id += 1;
        let conn = Conn::new(id, fd, outbound, key, ip, port, now, &mut self.entropy);
        self.peers.push(Peer {
            conn: conn,
            status_sent: None,
            remote: None,
            ready: false,
            hello_at: None,
            last_ping: now,
            dead: None,
            candidate: candidate,
            seat: Seat::new(&self.desk.limits, now),
            wrote_at: now,
            range_sent: (0, 0),
            range_at: now,
        });
    }

    fn crowded(&self, ip: [u8; 4]) -> bool {
        let mut same: usize = 0;
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].dead.is_none() && range_of(self.peers[index].conn.ip) == range_of(ip) {
                same += 1;
            }
            index += 1;
        }
        same >= self.config.max_peers_per_range
    }

    fn may_dial(&self, index: usize, alone: bool, now: u64) -> bool {
        let candidate = &self.candidates[index];
        if candidate.active || (!candidate.fixed && self.crowded(candidate.ip)) {
            return false;
        }
        now >= candidate.next_try
            || (alone && candidate.proven && now >= candidate.tried + self.config.retry_ms && !self.banned(&candidate.public_key, candidate.ip, now))
    }

    fn dial(&mut self, now: u64) {
        if now < self.socket_wait {
            return;
        }
        if self.seated_count() >= self.config.target_peers {
            return;
        }
        let (mut pending, most) = (self.pending_count(), self.dials_at_once());
        let alone = self.ready_count() == 0;
        let mut index: usize = 0;
        while index < self.candidates.len() {
            if self.peers.len() >= self.config.max_peers || pending >= most {
                return;
            }
            if self.may_dial(index, alone, now) {
                let most = if self.candidates[index].fixed { FIXED_BACKOFF_STEPS } else { MAX_BACKOFF_STEPS };
                if self.candidates[index].attempts < most {
                    self.candidates[index].attempts += 1;
                }
                self.candidates[index].next_try = now + self.config.retry_ms * self.candidates[index].attempts as u64;
                self.candidates[index].tried = now;
                self.stats.dials += 1;
                match sys::net::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) {
                    Ok(fd) => {
                        match sys::net::setsockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1) {
                            Ok(()) => {}
                            Err(_) => {}
                        }
                        let address = sys::net::sockaddr_in(self.candidates[index].ip, self.candidates[index].port);
                        let started = match sys::net::connect(fd, address.as_slice()) {
                            Ok(()) => true,
                            Err(errno) => errno.0 == EINPROGRESS,
                        };
                        if started {
                            self.candidates[index].active = true;
                            let key = self.candidates[index].public_key;
                            let ip = self.candidates[index].ip;
                            let port = self.candidates[index].port;
                            self.push_peer(fd, true, key, ip, port, Some(index), now);
                            pending += 1;
                        } else {
                            self.stats.dial_failures += 1;
                            close_fd(fd);
                        }
                    }
                    Err(_) => {
                        self.stats.dial_failures += 1;
                        self.candidates[index].attempts -= 1;
                        self.candidates[index].next_try = now;
                        self.socket_wait = now + SOCKET_RETRY_MS;
                        return;
                    }
                }
            }
            index += 1;
        }
    }

    fn accept(&mut self, now: u64) {
        let fd = match self.tcp_fd {
            Some(fd) => fd,
            None => return,
        };
        loop {
            let mut address = [0u8; SOCKADDR_IN_SIZE];
            let accepted = match sys::net::accept4(fd, address.as_mut_slice(), SOCK_NONBLOCK | SOCK_CLOEXEC) {
                Ok((accepted, _)) => accepted,
                Err(_) => return,
            };
            if self.peers.len() >= self.config.max_peers || self.banned(&[0u8; 64], address_ip(address.as_slice()), now) {
                close_fd(accepted);
                continue;
            }
            match sys::net::setsockopt_i32(accepted, IPPROTO_TCP, TCP_NODELAY, 1) {
                Ok(()) => {}
                Err(_) => {}
            }
            let port = match sys::net::sockaddr_port(address.as_slice()) {
                Some(port) => port,
                None => 0,
            };
            self.push_peer(accepted, false, [0u8; 64], address_ip(address.as_slice()), port, None, now);
        }
    }

    fn send_status(&mut self, index: usize, fork_id: ForkId) {
        let mut payload: Vec<u8> = Vec::new();
        let version = self.peers[index].conn.eth_version;
        if version >= message::ETH69 {
            let status = message::Status69 {
                version: version,
                network_id: self.config.network_id,
                genesis_hash: self.config.genesis_hash,
                fork_id: fork_id,
                earliest_block: match self.store.range() {
                    Some((earliest, _)) => earliest,
                    None => if self.config.serve.is_some() { self.config.earliest } else { self.config.head_number },
                },
                latest_block: self.config.head_number,
                latest_hash: self.config.head_hash,
            };
            message::encode_status69(&status, &mut payload);
        } else {
            let status = message::Status68 {
                version: version,
                network_id: self.config.network_id,
                total_difficulty: [0u8; 32],
                head_hash: self.config.head_hash,
                genesis_hash: self.config.genesis_hash,
                fork_id: fork_id,
            };
            message::encode_status68(&status, &mut payload);
        }
        self.peers[index].conn.send_eth(message::STATUS, payload.as_slice());
        self.peers[index].status_sent = Some(fork_id);
        self.peers[index].range_sent = (self.config.earliest, self.config.head_number);
    }

    fn become_ready(&mut self, index: usize) {
        if self.peers[index].ready || self.peers[index].status_sent.is_none() || self.peers[index].remote.is_none() {
            return;
        }
        self.peers[index].ready = true;
        self.stats.handshakes += 1;
        match self.peers[index].candidate {
            Some(candidate) => {
                self.candidates[candidate].attempts = 0;
                self.candidates[candidate].proven = true;
            }
            None => {}
        }
        self.remember_supplier(index);
        let id = self.peers[index].conn.id;
        let (earliest, latest) = remote_range(&self.peers[index].remote);
        match &mut self.scheduler {
            Some(scheduler) => scheduler.add_peer(id, earliest, latest),
            None => {}
        }
        match &mut self.spine {
            Some(spine) => spine.add_peer(id, earliest, latest),
            None => {}
        }
        self.events.push(Event::Ready { peer: id });
    }

    fn on_status(&mut self, index: usize, data: &[u8]) {
        let status = match message::decode_status(data) {
            Ok(status) => status,
            Err(_) => {
                self.peers[index].dead = Some(DropReason::BadStatus);
                return;
            }
        };
        let (network_id, genesis_hash, remote_fork) = match &status {
            Status::WithBlockRange(status) => (status.network_id, status.genesis_hash, status.fork_id),
            Status::WithTotalDifficulty(status) => (status.network_id, status.genesis_hash, status.fork_id),
        };
        if network_id != self.config.network_id {
            self.peers[index].dead = Some(DropReason::WrongNetwork);
            return;
        }
        if genesis_hash != self.config.genesis_hash {
            self.peers[index].dead = Some(DropReason::WrongGenesis);
            return;
        }
        let ours = self.local_fork_id();
        let verdict = {
            let schedule = forkid::Schedule {
                genesis_hash: self.config.genesis_hash,
                genesis_timestamp: self.config.genesis_timestamp,
                block_forks: self.config.block_forks.as_slice(),
                time_forks: self.config.time_forks.as_slice(),
            };
            let (number, timestamp) = self.fork_head();
            forkid::validate(&schedule, number, timestamp, &remote_fork)
        };
        let rejected = verdict.is_err() && !self.config.adopt_peer_fork_id;
        if !rejected && self.peers[index].status_sent.is_none() {
            let chosen = if self.config.adopt_peer_fork_id { remote_fork } else { ours };
            self.send_status(index, chosen);
        }
        self.peers[index].remote = Some(status);
        self.events.push(Event::Status {
            peer: self.peers[index].conn.id,
            status: status,
            ours: ours,
            sent: self.peers[index].status_sent,
            verdict: verdict,
        });
        if rejected {
            self.peers[index].conn.send_disconnect(p2p::DISCONNECT_SUBPROTOCOL);
            self.peers[index].dead = Some(DropReason::BadStatus);
            return;
        }
        self.become_ready(index);
    }

    fn on_eth(&mut self, index: usize, code: u64, data: &[u8], now: u64) {
        if code == message::STATUS {
            if self.peers[index].remote.is_none() {
                self.on_status(index, data);
            }
            return;
        }
        if self.peers[index].remote.is_none() {
            self.peers[index].dead = Some(DropReason::BadStatus);
            return;
        }
        let version = self.peers[index].conn.eth_version;
        if self.config.serve.is_some() && serve::kind_of(false, code).is_some() {
            self.ask(index, false, code, data, now);
            return;
        }
        if self.config.pool && (code == message::NEW_POOLED_TRANSACTION_HASHES || code == message::TRANSACTIONS) {
            self.hear(index, code, data, now);
            return;
        }
        if self.config.pool && (code == message::GET_POOLED_TRANSACTIONS || (code == message::GET_CELLS && version >= message::ETH72)) {
            self.ask(index, false, code, data, now);
            return;
        }
        if code == message::POOLED_TRANSACTIONS || (code == message::CELLS && version >= message::ETH72) {
            self.relayed(index, false, code, data);
            return;
        }
        let mut reply: Vec<u8> = Vec::new();
        if code == message::GET_BLOCK_HEADERS {
            match message::decode_get_block_headers(data) {
                Ok(request) => {
                    self.store.headers(&request, &mut reply);
                    self.peers[index].conn.send_eth(message::BLOCK_HEADERS, reply.as_slice());
                }
                Err(_) => {}
            }
        } else if code == message::GET_BLOCK_BODIES {
            match message::decode_hash_request(data) {
                Ok(request) => {
                    self.store.bodies(&request, &mut reply);
                    self.peers[index].conn.send_eth(message::BLOCK_BODIES, reply.as_slice());
                }
                Err(_) => {}
            }
        } else if code == message::GET_RECEIPTS && version >= message::ETH70 {
            match message::decode_get_receipts70(data) {
                Ok(request) => {
                    message::encode_receipts70(request.request_id, false, &[], &mut reply);
                    self.peers[index].conn.send_eth(message::RECEIPTS, reply.as_slice());
                }
                Err(_) => {}
            }
        } else if code == message::GET_BLOCK_ACCESS_LISTS && version >= message::ETH71 {
            match message::decode_hash_request(data) {
                Ok(request) => {
                    store::empty_response(request.request_id, &mut reply);
                    self.peers[index].conn.send_eth(message::BLOCK_ACCESS_LISTS, reply.as_slice());
                }
                Err(_) => {}
            }
        } else if code == message::RECEIPTS || (code == message::BLOCK_ACCESS_LISTS && version >= message::ETH71) {
            self.relayed(index, false, code, data);
        } else if code == message::GET_RECEIPTS {
            match message::decode_hash_request(data) {
                Ok(request) => {
                    self.store.receipts(&request, version, &mut reply);
                    self.peers[index].conn.send_eth(message::RECEIPTS, reply.as_slice());
                }
                Err(_) => {}
            }
        } else if code == message::GET_POOLED_TRANSACTIONS {
            match message::decode_hash_request(data) {
                Ok(request) => {
                    store::empty_response(request.request_id, &mut reply);
                    self.peers[index].conn.send_eth(message::POOLED_TRANSACTIONS, reply.as_slice());
                }
                Err(_) => {}
            }
        } else if code == message::BLOCK_RANGE_UPDATE && version >= message::ETH69 {
            match message::decode_block_range_update(data) {
                Ok(update) => {
                    let id = self.peers[index].conn.id;
                    match &mut self.peers[index].remote {
                        Some(Status::WithBlockRange(status)) => {
                            status.earliest_block = update.earliest_block;
                            status.latest_block = update.latest_block;
                            status.latest_hash = update.latest_hash;
                        }
                        _ => {}
                    }
                    match &mut self.scheduler {
                        Some(scheduler) => scheduler.update_range(id, update.earliest_block, update.latest_block),
                        None => {}
                    }
                    match &mut self.spine {
                        Some(spine) => spine.update_range(id, update.earliest_block, update.latest_block),
                        None => {}
                    }
                }
                Err(_) => {}
            }
        } else if code == message::BLOCK_HEADERS || code == message::BLOCK_BODIES {
            if self.relayed(index, false, code, data) {
                return;
            }
            let id = self.peers[index].conn.id;
            let mut commands: Vec<Command> = Vec::new();
            let mut taken = match &mut self.spine {
                Some(spine) => spine.on_response(id, code, data, now, &mut commands),
                None => false,
            };
            if !taken {
                taken = match &mut self.ballot {
                    Some(ballot) => ballot.on_response(id, code, data),
                    None => false,
                };
            }
            if !taken {
                match &mut self.scheduler {
                    Some(scheduler) => scheduler.on_response(id, code, data, now, &mut commands),
                    None => {}
                }
            }
            self.apply(commands);
        }
    }

    fn relayed(&mut self, index: usize, snap: bool, code: u64, data: &[u8]) -> bool {
        if !self.config.relay {
            return false;
        }
        let id = match rlp::decode_exact(data) {
            Ok(outer) => match outer.items() {
                Ok(mut fields) => match fields.next() {
                    Some(Ok(item)) => match item.as_u64() {
                        Ok(id) => id,
                        Err(_) => return false,
                    },
                    _ => return false,
                },
                Err(_) => return false,
            },
            Err(_) => return false,
        };
        if id < FIRST_RELAYED_ID {
            return false;
        }
        let mut copy: Vec<u8> = Vec::with_capacity(data.len());
        copy.extend_from_slice(data);
        self.replies.push(Reply { peer: self.peers[index].conn.id, snap: snap, code: code, data: copy });
        true
    }

    fn on_snap(&mut self, index: usize, code: u64, data: &[u8], now: u64) {
        if self.peers[index].remote.is_none() {
            self.peers[index].dead = Some(DropReason::BadStatus);
            return;
        }
        if self.config.serve.is_some() && serve::kind_of(true, code).is_some() {
            self.ask(index, true, code, data, now);
            return;
        }
        let asks = code == snap::message::GET_ACCOUNT_RANGE
            || code == snap::message::GET_STORAGE_RANGES
            || code == snap::message::GET_BYTE_CODES
            || code == snap::message::GET_TRIE_NODES
            || code == snap::message::GET_BLOCK_ACCESS_LISTS;
        if asks {
            match snap::message::request_id_of(data) {
                Ok(id) => {
                    let mut reply: Vec<u8> = Vec::new();
                    snap::message::encode_empty_reply(code + 1, id, &mut reply);
                    self.peers[index].conn.send_snap(code + 1, reply.as_slice());
                }
                Err(_) => {}
            }
            return;
        }
        self.relayed(index, true, code, data);
    }

    fn send_nothing(&mut self, index: usize, snap: bool, code: u64, version: u64, id: u64) {
        let mut reply: Vec<u8> = Vec::new();
        let answer = serve::empty_reply(snap, code, version, id, &mut reply);
        if snap {
            self.peers[index].conn.send_snap(answer, reply.as_slice());
        } else {
            self.peers[index].conn.send_eth(answer, reply.as_slice());
        }
    }

    fn ask(&mut self, index: usize, snap: bool, code: u64, data: &[u8], now: u64) {
        let kind = match serve::kind_of(snap, code) {
            Some(kind) => kind,
            None => return,
        };
        let version = if snap { self.peers[index].conn.snap_version } else { self.peers[index].conn.eth_version };
        let gone = (snap && code == snap::message::GET_BLOCK_ACCESS_LISTS && version < snap::message::SNAP2)
            || (!snap && code == message::GET_BLOCK_ACCESS_LISTS && version < message::ETH71)
            || (!snap && code == message::GET_CELLS && version < message::ETH72);
        if gone {
            return;
        }
        let id = match serve::request_id(snap, code, version, data) {
            Some(id) => id,
            None => {
                self.desk.served.asked[kind] += 1;
                self.peers[index].conn.send_disconnect(p2p::DISCONNECT_PROTOCOL_BREACH);
                self.peers[index].dead = Some(DropReason::Flood);
                self.shun(index, false);
                return;
            }
        };
        if kind == serve::TRIE_NODES {
            self.desk.served.asked[kind] += 1;
            self.desk.served.answered[kind] += 1;
            self.send_nothing(index, snap, code, version, id);
            return;
        }
        let backlog = self.backlog(index);
        let alone = self.desk.served.held == 0;
        match self.desk.admit(&mut self.peers[index].seat, kind, data.len(), backlog, alone, now) {
            Verdict::Take(ticket) => {
                let mut copy: Vec<u8> = Vec::with_capacity(data.len());
                copy.extend_from_slice(data);
                self.asks.push(Ask { peer: self.peers[index].conn.id, ticket: ticket, snap: snap, code: code, version: version, data: copy });
            }
            Verdict::Hold => {
                let mut copy: Vec<u8> = Vec::with_capacity(data.len());
                copy.extend_from_slice(data);
                let ask = Ask { peer: self.peers[index].conn.id, ticket: 0, snap: snap, code: code, version: version, data: copy };
                self.desk.hold(&mut self.peers[index].seat, ask);
            }
            Verdict::Refuse => self.send_nothing(index, snap, code, version, id),
            Verdict::Flood => {
                self.peers[index].conn.send_disconnect(p2p::DISCONNECT_USELESS_PEER);
                self.peers[index].dead = Some(DropReason::Flood);
                self.shun(index, true);
            }
        }
    }

    fn backlog(&self, index: usize) -> Backlog {
        let mut all: usize = 0;
        let mut at: usize = 0;
        while at < self.peers.len() {
            all += self.peers[at].conn.output_room();
            at += 1;
        }
        Backlog { own: self.peers[index].conn.pending_output().len(), all: all }
    }

    fn release(&mut self, now: u64) {
        if self.desk.served.held == 0 {
            return;
        }
        let count = self.peers.len();
        let first = now as usize % count.max(1);
        let mut turn: usize = 0;
        while turn < count {
            let index = (first + turn) % count;
            turn += 1;
            if self.peers[index].dead.is_some() {
                continue;
            }
            loop {
                let alone = self.desk.served.held == self.peers[index].seat.held.len() as u64;
                let backlog = self.backlog(index);
                match self.desk.release(&mut self.peers[index].seat, backlog, alone, now) {
                    Some(ask) => self.asks.push(ask),
                    None => break,
                }
            }
        }
    }

    fn hear(&mut self, index: usize, code: u64, data: &[u8], now: u64) {
        if self.asks.len() >= MOST_HEARD || !self.desk.hears(&mut self.peers[index].seat, data.len(), now) {
            return;
        }
        let mut copy: Vec<u8> = Vec::with_capacity(data.len());
        copy.extend_from_slice(data);
        self.asks.push(Ask { peer: self.peers[index].conn.id, ticket: 0, snap: false, code: code, version: self.peers[index].conn.eth_version, data: copy });
    }

    pub fn take_asks(&mut self) -> Vec<Ask> {
        core::mem::replace(&mut self.asks, Vec::new())
    }

    pub fn answer(&mut self, peer: u64, ticket: u64, snap: bool, code: u64, packed: &[u8], cost: Cost) -> bool {
        let index = match self.peer_index(peer) {
            Some(index) => index,
            None => {
                self.desk.orphan(cost);
                return false;
            }
        };
        if !self.desk.settle(&mut self.peers[index].seat, ticket, packed.len(), cost) || self.peers[index].dead.is_some() {
            return false;
        }
        self.peers[index].conn.send_packed(snap, code, packed)
    }

    pub fn served(&self) -> Served {
        self.desk.served
    }

    pub fn waker(&self) -> Option<i32> {
        self.wake_fd
    }

    pub fn set_range(&mut self, earliest: u64) {
        self.config.earliest = earliest;
    }

    pub fn take_replies(&mut self) -> Vec<Reply> {
        core::mem::replace(&mut self.replies, Vec::new())
    }

    pub fn request(&mut self, peer: u64, snap: bool, code: u64, payload: &[u8]) -> bool {
        match self.peer_index(peer) {
            Some(index) => {
                if self.peers[index].dead.is_some() || !self.peers[index].ready {
                    return false;
                }
                if snap { self.peers[index].conn.send_snap(code, payload) } else { self.peers[index].conn.send_eth(code, payload) }
            }
            None => false,
        }
    }

    pub fn drop_peer(&mut self, peer: u64, lied: bool) {
        if lied {
            self.ban(peer);
        }
        match self.peer_index(peer) {
            Some(index) => {
                if self.peers[index].dead.is_none() || lied {
                    self.peers[index].conn.send_disconnect(if lied { p2p::DISCONNECT_PROTOCOL_BREACH } else { p2p::DISCONNECT_USELESS_PEER });
                    self.peers[index].dead = Some(if lied { DropReason::Banned } else { DropReason::Useless });
                }
            }
            None => {}
        }
    }

    pub fn set_head(&mut self, number: u64, hash: [u8; 32], timestamp: u64) {
        self.config.head_number = number;
        self.config.head_hash = hash;
        self.config.head_timestamp = timestamp;
    }

    fn peer_index(&self, id: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].conn.id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn apply(&mut self, commands: Vec<Command>) {
        let mut index: usize = 0;
        while index < commands.len() {
            match &commands[index] {
                Command::Send { peer, message, payload } => match self.peer_index(*peer) {
                    Some(position) => {
                        self.peers[position].conn.send_eth(*message, payload.as_slice());
                    }
                    None => {}
                },
                Command::Drop { peer, fault: Some(Fault::HeaderLink) } | Command::Drop { peer, fault: Some(Fault::AnchorMismatch) } => {
                    let fault = match &commands[index] {
                        Command::Drop { fault: Some(fault), .. } => *fault,
                        _ => Fault::HeaderLink,
                    };
                    let reason = if self.certain { DropReason::Fault(fault) } else { DropReason::Apart };
                    if self.certain {
                        self.ban(*peer);
                    }
                    match self.peer_index(*peer) {
                        Some(position) => {
                            if self.peers[position].dead.is_none() {
                                self.peers[position].conn.send_disconnect(p2p::DISCONNECT_USELESS_PEER);
                                self.peers[position].dead = Some(reason);
                            }
                            if self.peers[position].dead == Some(DropReason::Banned) {
                                self.peers[position].dead = Some(reason);
                            }
                        }
                        None => {}
                    }
                }
                Command::Drop { peer, fault } => match self.peer_index(*peer) {
                    Some(position) => {
                        if self.peers[position].dead.is_none() {
                            let (reason, code) = match fault {
                                Some(fault) => (DropReason::Fault(*fault), p2p::DISCONNECT_PROTOCOL_BREACH),
                                None if !self.certain => (DropReason::Apart, p2p::DISCONNECT_USELESS_PEER),
                                None => (DropReason::Useless, p2p::DISCONNECT_USELESS_PEER),
                            };
                            self.peers[position].conn.send_disconnect(code);
                            self.peers[position].dead = Some(reason);
                        }
                    }
                    None => {}
                },
            }
            index += 1;
        }
    }

    fn service(&mut self, index: usize, readable: bool, writable: bool, failed: bool, now: u64) {
        if self.peers[index].dead.is_some() {
            return;
        }
        let fd = self.peers[index].conn.fd;
        if self.peers[index].conn.state == conn::STATE_CONNECTING {
            if !(writable || failed) {
                return;
            }
            let error = match sys::net::getsockopt_i32(fd, SOL_SOCKET, SO_ERROR) {
                Ok(error) => error,
                Err(errno) => errno.0,
            };
            if error != 0 {
                self.stats.dial_failures += 1;
                self.peers[index].dead = Some(DropReason::ConnectFailed(error));
                return;
            }
            let local = Local {
                secret: &self.config.secret,
                public_key: &self.public_key,
                client_id: self.config.client_id.as_slice(),
                listen_port: self.tcp_port,
                versions: self.config.versions.as_slice(),
                snap_versions: self.config.snap_versions.as_slice(),
            };
            match self.peers[index].conn.start(&local) {
                Ok(()) => {}
                Err(fault) => self.peers[index].dead = Some(DropReason::Conn(fault)),
            }
            return;
        }
        if !(readable || failed) {
            return;
        }
        if self.stalled(index, now) && !failed {
            return;
        }
        let mut closed = false;
        let mut total: usize = 0;
        while total < MAX_READ_PER_POLL {
            match sys::net::recv(fd, self.read_buffer.as_mut_slice(), MSG_DONTWAIT) {
                Ok(count) => {
                    if count == 0 {
                        closed = true;
                        break;
                    }
                    self.peers[index].conn.feed(&self.read_buffer.as_slice()[0..count]);
                    total += count;
                }
                Err(errno) => {
                    if errno.0 != EAGAIN && errno.0 != EINTR {
                        closed = true;
                    }
                    break;
                }
            }
        }
        let mut events: Vec<ConnEvent> = Vec::new();
        {
            let local = Local {
                secret: &self.config.secret,
                public_key: &self.public_key,
                client_id: self.config.client_id.as_slice(),
                listen_port: self.tcp_port,
                versions: self.config.versions.as_slice(),
                snap_versions: self.config.snap_versions.as_slice(),
            };
            self.peers[index].conn.advance(&local, &mut events);
        }
        let mut position: usize = 0;
        while position < events.len() {
            if self.peers[index].dead.is_some() {
                break;
            }
            match &events[position] {
                ConnEvent::Hello { version } => {
                    self.peers[index].hello_at = Some(now);
                    let mut client_id: Vec<u8> = Vec::new();
                    client_id.extend_from_slice(self.peers[index].conn.client_id.as_slice());
                    self.events.push(Event::Hello {
                        peer: self.peers[index].conn.id,
                        ip: self.peers[index].conn.ip,
                        port: self.peers[index].conn.port,
                        client_id: client_id,
                        version: *version,
                    });
                    if self.banned(&self.peers[index].conn.remote_key, self.peers[index].conn.ip, now) {
                        self.peers[index].conn.send_disconnect(p2p::DISCONNECT_USELESS_PEER);
                        self.peers[index].dead = Some(DropReason::Banned);
                    } else if self.config.require_snap && self.peers[index].conn.snap_version == 0 {
                        self.peers[index].conn.send_disconnect(p2p::DISCONNECT_USELESS_PEER);
                        self.peers[index].dead = Some(DropReason::Useless);
                    } else if !self.peers[index].conn.outbound || !self.config.adopt_peer_fork_id {
                        let ours = self.local_fork_id();
                        self.send_status(index, ours);
                    }
                }
                ConnEvent::Eth { code, data } => self.on_eth(index, *code, data.as_slice(), now),
                ConnEvent::Snap { code, data } => self.on_snap(index, *code, data.as_slice(), now),
                ConnEvent::Disconnected { reason } => self.peers[index].dead = Some(DropReason::Remote(*reason)),
                ConnEvent::Failed { fault } => {
                    self.peers[index].dead = Some(DropReason::Conn(*fault));
                    if let (ConnFault::Frame(_), Some(_)) = (fault, self.peers[index].hello_at) {
                        self.shun(index, false);
                    }
                }
            }
            position += 1;
        }
        if closed && self.peers[index].dead.is_none() {
            self.peers[index].dead = Some(DropReason::Closed);
        }
    }

    fn stalled(&self, index: usize, now: u64) -> bool {
        match &self.config.serve {
            Some(limits) => self.peers[index].conn.has_output() && now.saturating_sub(self.peers[index].wrote_at) > limits.stall_ms,
            None => false,
        }
    }

    fn tell_range(&mut self, index: usize, now: u64) {
        let range = (self.config.earliest, self.config.head_number);
        let peer = &self.peers[index];
        if self.config.serve.is_none() || !peer.ready || peer.conn.eth_version < message::ETH69 || peer.range_sent == range || now.saturating_sub(peer.range_at) < RANGE_UPDATE_MS {
            return;
        }
        let update = message::BlockRangeUpdate { earliest_block: range.0, latest_block: range.1, latest_hash: self.config.head_hash };
        let mut payload: Vec<u8> = Vec::new();
        message::encode_block_range_update(&update, &mut payload);
        self.peers[index].conn.send_eth(message::BLOCK_RANGE_UPDATE, payload.as_slice());
        self.peers[index].range_sent = range;
        self.peers[index].range_at = now;
    }

    fn timers(&mut self, now: u64) {
        self.make_room();
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].dead.is_none() {
                let age = now.saturating_sub(self.peers[index].conn.opened_at);
                let state = self.peers[index].conn.state;
                if state == conn::STATE_CONNECTING && age >= self.config.dial_timeout_ms {
                    self.stats.dial_failures += 1;
                    self.peers[index].dead = Some(DropReason::Timeout);
                } else if !self.peers[index].ready && age >= self.config.handshake_timeout_ms {
                    self.peers[index].dead = Some(DropReason::Timeout);
                } else if state == conn::STATE_ACTIVE {
                    match self.peers[index].hello_at {
                        Some(at) => {
                            if self.peers[index].status_sent.is_none() && now.saturating_sub(at) >= self.config.status_wait_ms {
                                let ours = self.local_fork_id();
                                self.send_status(index, ours);
                                self.become_ready(index);
                            }
                        }
                        None => {}
                    }
                    if now.saturating_sub(self.peers[index].last_ping) >= self.config.ping_interval_ms {
                        self.peers[index].last_ping = now;
                        self.peers[index].conn.send_ping();
                    }
                    self.tell_range(index, now);
                }
            }
            index += 1;
        }
    }

    pub(crate) fn flush(&mut self, now: u64) {
        let mut index: usize = 0;
        while index < self.peers.len() {
            let fd = self.peers[index].conn.fd;
            if !self.peers[index].conn.has_output() {
                self.peers[index].wrote_at = now;
            } else {
                match &self.config.serve {
                    Some(limits) => {
                        if now.saturating_sub(self.peers[index].wrote_at) > limits.stall_drop_ms && self.peers[index].dead.is_none() && self.peers[index].conn.state != conn::STATE_CONNECTING {
                            self.desk.served.stalled += 1;
                            self.peers[index].dead = Some(DropReason::Stalled);
                        }
                    }
                    None => {}
                }
            }
            if self.peers[index].conn.pending_output().len() > MAX_OUTPUT_BYTES && self.peers[index].dead.is_none() {
                self.peers[index].dead = Some(DropReason::Useless);
            }
            while self.peers[index].conn.has_output() && self.peers[index].conn.state != conn::STATE_CONNECTING {
                match sys::net::send(fd, self.peers[index].conn.pending_output(), MSG_DONTWAIT | MSG_NOSIGNAL) {
                    Ok(count) => {
                        if count == 0 {
                            break;
                        }
                        self.peers[index].wrote_at = now;
                        self.peers[index].conn.wrote(count);
                    }
                    Err(errno) => {
                        if errno.0 != EAGAIN && errno.0 != EINTR && self.peers[index].dead.is_none() {
                            self.peers[index].dead = Some(DropReason::Closed);
                        }
                        break;
                    }
                }
            }
            index += 1;
        }
    }

    fn sweep(&mut self, now: u64) {
        let mut index: usize = 0;
        while index < self.peers.len() {
            let reason = match self.peers[index].dead {
                Some(reason) => reason,
                None => {
                    index += 1;
                    continue;
                }
            };
            let peer = self.peers.remove(index);
            self.desk.leave(&peer.seat);
            close_fd(peer.conn.fd);
            self.closed_bytes_in += peer.conn.bytes_in;
            self.closed_bytes_out += peer.conn.bytes_out;
            match &mut self.scheduler {
                Some(scheduler) => scheduler.remove_peer(peer.conn.id),
                None => {}
            }
            match &mut self.spine {
                Some(spine) => spine.remove_peer(peer.conn.id),
                None => {}
            }
            match peer.candidate {
                Some(candidate) => {
                    self.candidates[candidate].active = false;
                    self.candidates[candidate].tried = now;
                    match reason {
                        DropReason::Banned => {}
                        DropReason::Apart => {
                            self.candidates[candidate].next_try = now + APART_MS;
                        }
                        DropReason::Fault(_) | DropReason::WrongGenesis | DropReason::WrongNetwork => {
                            self.candidates[candidate].proven = false;
                            self.candidates[candidate].next_try = now + USELESS_MS;
                        }
                        DropReason::Useless => {
                            self.candidates[candidate].next_try = now + if self.candidates[candidate].fixed { self.config.retry_ms } else { USELESS_MS };
                        }
                        _ => {
                            if peer.ready && !self.banned(&self.candidates[candidate].public_key, self.candidates[candidate].ip, now) {
                                self.candidates[candidate].next_try = now + self.config.retry_ms;
                            }
                        }
                    }
                }
                None => {}
            }
            self.events.push(Event::Dropped { peer: peer.conn.id, ip: peer.conn.ip, port: peer.conn.port, reason: reason, ready: peer.ready });
        }
    }

    fn input_room(&self) -> usize {
        let mut total: usize = 0;
        let mut index: usize = 0;
        while index < self.peers.len() {
            total += self.peers[index].conn.input_room();
            index += 1;
        }
        total
    }

    fn bound_input(&mut self) {
        if self.input_room() <= self.config.most_input {
            return;
        }
        let mut index: usize = 0;
        while index < self.peers.len() {
            self.peers[index].conn.give_back_input();
            index += 1;
        }
        if self.input_room() <= self.config.most_input {
            return;
        }
        let mut largest: usize = 0;
        index = 1;
        while index < self.peers.len() {
            if self.peers[index].conn.input_room() > self.peers[largest].conn.input_room() {
                largest = index;
            }
            index += 1;
        }
        if self.peers[largest].dead.is_none() {
            self.peers[largest].dead = Some(DropReason::Flood);
        }
    }

    pub fn poll(&mut self, timeout_ms: i32) -> Result<(), sys::Errno> {
        let mut entries: Vec<[u8; sys::net::POLLFD_SIZE]> = Vec::with_capacity(self.peers.len() + 2);
        let mut fixed: usize = 0;
        match self.udp_fd {
            Some(fd) => {
                entries.push(sys::net::pollfd(fd, POLLIN));
                fixed += 1;
            }
            None => {}
        }
        match self.tcp_fd {
            Some(fd) => {
                entries.push(sys::net::pollfd(fd, POLLIN));
                fixed += 1;
            }
            None => {}
        }
        match self.wake_fd {
            Some(fd) => {
                entries.push(sys::net::pollfd(fd, POLLIN));
                fixed += 1;
            }
            None => {}
        }
        let polled = self.peers.len();
        let before = now_ms();
        let mut index: usize = 0;
        while index < polled {
            let conn = &self.peers[index].conn;
            let events = if conn.state == conn::STATE_CONNECTING {
                POLLOUT
            } else if self.stalled(index, before) {
                POLLOUT
            } else if conn.has_output() {
                POLLIN | POLLOUT
            } else {
                POLLIN
            };
            entries.push(sys::net::pollfd(conn.fd, events));
            index += 1;
        }
        match sys::net::poll(entries.as_mut_slice(), timeout_ms) {
            Ok(_) => {}
            Err(errno) => {
                if errno.0 != EINTR {
                    return Err(errno);
                }
            }
        }
        let now = now_ms();
        match self.wake_fd {
            Some(fd) => {
                if sys::net::pollfd_revents(&entries[fixed - 1]) & POLLIN != 0 {
                    let mut count = [0u8; 8];
                    let _ = sys::file::read(fd, &mut count);
                }
            }
            None => {}
        }
        self.drive_discovery(now);
        index = 0;
        while index < polled {
            let revents = sys::net::pollfd_revents(&entries[fixed + index]);
            let readable = revents & POLLIN != 0;
            let writable = revents & POLLOUT != 0;
            let failed = revents & (POLLERR | POLLHUP | POLLNVAL) != 0;
            self.service(index, readable, writable, failed, now);
            index += 1;
        }
        self.bound_input();
        self.accept(now);
        self.timers(now);
        let mut commands: Vec<Command> = Vec::new();
        match &mut self.scheduler {
            Some(scheduler) => scheduler.poll(now, &mut commands),
            None => {}
        }
        match &mut self.spine {
            Some(spine) => spine.poll(now, &mut commands),
            None => {}
        }
        self.apply(commands);
        self.canvass();
        self.count_votes(now);
        self.release(now);
        self.flush(now);
        self.sweep(now);
        self.dial(now);
        Ok(())
    }
}

pub fn range_of(ip: [u8; 4]) -> [u8; 2] {
    [ip[0], ip[1]]
}

fn tip_of(ranges: &[([u8; 2], u64)]) -> u64 {
    let mut latest: Vec<u64> = Vec::with_capacity(ranges.len());
    let mut index: usize = 0;
    while index < ranges.len() {
        let mut slot: usize = 0;
        while slot < latest.len() && latest[slot] >= ranges[index].1 {
            slot += 1;
        }
        latest.insert(slot, ranges[index].1);
        index += 1;
    }
    if latest.len() == 0 {
        return 0;
    }
    let doubted = 1 + latest.len() / 8;
    if doubted < latest.len() { latest[doubted] } else { latest[latest.len() - 1] }
}

fn remote_range(remote: &Option<Status>) -> (u64, u64) {
    match remote {
        Some(Status::WithBlockRange(status)) => (status.earliest_block, status.latest_block),
        _ => (0, 0xffff_ffff_ffff_ffff),
    }
}
