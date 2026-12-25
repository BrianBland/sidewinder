use crate::lookup::Lookup;
use crate::lookup::Progress;
use crate::lookup::ALPHA;
use crate::packet;
use crate::packet::Endpoint;
use crate::packet::Error;
use crate::packet::Message;
use crate::packet::Node;
use crate::table::Insert;
use crate::table::Table;
use crate::table::BUCKET_SIZE;

#[derive(Clone, Copy)]
pub struct Config {
    pub bond_expiration_ms: u64,
    pub request_timeout_ms: u64,
    pub packet_lifetime_ms: u64,
    pub ping_back_grace_ms: u64,
    pub retry_failed_after_ms: u64,
    pub revalidate_after_ms: u64,
    pub max_peers: usize,
    pub unix_ms_at_zero: u64,
}

impl Config {
    pub fn standard() -> Config {
        Config {
            bond_expiration_ms: 24 * 60 * 60 * 1000,
            request_timeout_ms: 1000,
            packet_lifetime_ms: 20 * 1000,
            ping_back_grace_ms: 500,
            retry_failed_after_ms: 60 * 1000,
            revalidate_after_ms: 10 * 60 * 1000,
            max_peers: 4096,
            unix_ms_at_zero: 0,
        }
    }
}

pub struct Datagram {
    pub to: Endpoint,
    pub bytes: Vec<u8>,
}

pub enum Event {
    Bonded(Node),
    Evicted([u8; 32]),
    Record { id: [u8; 32], raw: Vec<u8> },
    LookupFinished,
}

#[derive(Clone, Copy)]
struct Peer {
    id: [u8; 32],
    node: Node,
    has_pong: bool,
    last_pong: u64,
    has_answered_ping: bool,
    last_answered_ping: u64,
    ping_pending: bool,
    ping_hash: [u8; 32],
    ping_sent: u64,
    find_pending: bool,
    find_sent: u64,
    neighbors_seen: usize,
    record_pending: bool,
    record_hash: [u8; 32],
    record_sent: u64,
    failed: bool,
    failed_at: u64,
}

pub struct Engine {
    secret: [u8; 32],
    key: [u8; 64],
    id: [u8; 32],
    endpoint: Endpoint,
    record: Vec<u8>,
    record_sequence: Option<u64>,
    config: Config,
    table: Table,
    peers: Vec<Peer>,
    lookup: Option<Lookup>,
    lookup_reported: bool,
    scratch: Vec<u8>,
}

impl Engine {
    pub fn new(secret: [u8; 32], endpoint: Endpoint, config: Config) -> Option<Engine> {
        let key = match secp256k1::public_key(&secret) {
            Some(key) => key,
            None => return None,
        };
        let id = keccak::keccak256_64(&key);
        Some(Engine {
            secret: secret,
            key: key,
            id: id,
            endpoint: endpoint,
            record: Vec::new(),
            record_sequence: None,
            config: config,
            table: Table::new(id),
            peers: Vec::new(),
            lookup: None,
            lookup_reported: true,
            scratch: Vec::with_capacity(packet::MAX_PACKET_BYTES),
        })
    }

    pub fn local_node(&self) -> Node {
        Node { endpoint: self.endpoint, key: self.key }
    }

    pub fn local_id(&self) -> [u8; 32] {
        self.id
    }

    pub fn table(&self) -> &Table {
        &self.table
    }

    pub fn set_record(&mut self, raw: &[u8], sequence: u64) {
        self.record.clear();
        self.record.extend_from_slice(raw);
        self.record_sequence = Some(sequence);
    }

    fn peer_index(&self, id: &[u8; 32]) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].id == *id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn ensure_peer(&mut self, node: &Node) -> usize {
        let id = node.id();
        match self.peer_index(&id) {
            Some(index) => index,
            None => {
                self.peers.push(Peer {
                    id: id,
                    node: *node,
                    has_pong: false,
                    last_pong: 0,
                    has_answered_ping: false,
                    last_answered_ping: 0,
                    ping_pending: false,
                    ping_hash: [0u8; 32],
                    ping_sent: 0,
                    find_pending: false,
                    find_sent: 0,
                    neighbors_seen: 0,
                    record_pending: false,
                    record_hash: [0u8; 32],
                    record_sent: 0,
                    failed: false,
                    failed_at: 0,
                });
                self.peers.len() - 1
            }
        }
    }

    fn unix_seconds(&self, now: u64) -> u64 {
        (self.config.unix_ms_at_zero + now) / 1000
    }

    fn expiration(&self, now: u64) -> u64 {
        self.unix_seconds(now + self.config.packet_lifetime_ms)
    }

    fn bonded(&self, peer: &Peer, now: u64) -> bool {
        peer.has_pong && now < peer.last_pong + self.config.bond_expiration_ms
    }

    fn can_query(&self, peer: &Peer, now: u64) -> bool {
        if !self.bonded(peer, now) {
            return false;
        }
        let proven = peer.has_answered_ping && now < peer.last_answered_ping + self.config.bond_expiration_ms;
        proven || now >= peer.last_pong + self.config.ping_back_grace_ms
    }

    pub fn is_bonded(&self, id: &[u8; 32], now: u64) -> bool {
        match self.peer_index(id) {
            Some(index) => {
                let peer = self.peers[index];
                self.bonded(&peer, now)
            }
            None => false,
        }
    }

    fn emit(&self, to: &Endpoint, out: &mut Vec<Datagram>) {
        let mut bytes = Vec::with_capacity(self.scratch.len());
        bytes.extend_from_slice(self.scratch.as_slice());
        out.push(Datagram { to: *to, bytes: bytes });
    }

    fn send_ping(&mut self, index: usize, now: u64, out: &mut Vec<Datagram>) {
        let to = self.peers[index].node.endpoint;
        let expiration = self.expiration(now);
        match packet::encode_ping(&self.secret, &self.endpoint, &to, expiration, self.record_sequence, &mut self.scratch) {
            Ok(hash) => {
                self.peers[index].ping_pending = true;
                self.peers[index].ping_hash = hash;
                self.peers[index].ping_sent = now;
                self.emit(&to, out);
            }
            Err(_) => {}
        }
    }

    pub fn ping(&mut self, node: &Node, now: u64, out: &mut Vec<Datagram>) {
        if node.key == self.key {
            return;
        }
        let index = self.ensure_peer(node);
        if !self.peers[index].ping_pending {
            self.send_ping(index, now, out);
        }
    }

    pub fn request_record(&mut self, id: &[u8; 32], now: u64, out: &mut Vec<Datagram>) -> bool {
        let index = match self.peer_index(id) {
            Some(index) => index,
            None => return false,
        };
        let peer = self.peers[index];
        if !self.can_query(&peer, now) || peer.record_pending {
            return false;
        }
        let expiration = self.expiration(now);
        match packet::encode_enr_request(&self.secret, expiration, &mut self.scratch) {
            Ok(hash) => {
                self.peers[index].record_pending = true;
                self.peers[index].record_hash = hash;
                self.peers[index].record_sent = now;
                self.emit(&peer.node.endpoint, out);
                true
            }
            Err(_) => false,
        }
    }

    pub fn start_lookup(&mut self, target_key: [u8; 64], now: u64, out: &mut Vec<Datagram>, events: &mut Vec<Event>) {
        let target = keccak::keccak256_64(&target_key);
        let mut seeds: Vec<Node> = Vec::new();
        self.table.closest(&target, BUCKET_SIZE, &mut seeds);
        self.lookup = Some(Lookup::new(target_key, seeds.as_slice()));
        self.lookup_reported = false;
        self.drive_lookup(now, out, events);
    }

    pub fn lookup_active(&self) -> bool {
        !self.lookup_reported
    }

    pub fn lookup_closest(&self, out: &mut Vec<Node>) {
        match &self.lookup {
            Some(lookup) => lookup.closest_answered(out),
            None => out.clear(),
        }
    }

    fn drive_lookup(&mut self, now: u64, out: &mut Vec<Datagram>, events: &mut Vec<Event>) {
        if self.lookup_reported {
            return;
        }
        let mut lookup = match self.lookup.take() {
            Some(lookup) => lookup,
            None => return,
        };
        lookup.expire(now, self.config.request_timeout_ms);
        let target_key = lookup.target_key();
        let mut position: usize = 0;
        while position < lookup.len() && lookup.in_flight() < ALPHA {
            let candidate = lookup.candidate(position);
            if candidate.progress == Progress::Fresh {
                if candidate.node.key == self.key {
                    lookup.mark_failed(&candidate.id);
                } else {
                    let index = self.ensure_peer(&candidate.node);
                    let peer = self.peers[index];
                    if peer.failed && !peer.ping_pending && now < peer.failed_at + self.config.retry_failed_after_ms {
                        lookup.mark_failed(&candidate.id);
                    } else if self.can_query(&peer, now) {
                        if !peer.find_pending {
                            let expiration = self.expiration(now);
                            match packet::encode_find_node(&self.secret, &target_key, expiration, &mut self.scratch) {
                                Ok(_) => {
                                    self.peers[index].find_pending = true;
                                    self.peers[index].find_sent = now;
                                    self.peers[index].neighbors_seen = 0;
                                    self.emit(&peer.node.endpoint, out);
                                    lookup.begin_query(position, now);
                                }
                                Err(_) => lookup.mark_failed(&candidate.id),
                            }
                        }
                    } else if !self.bonded(&peer, now) && !peer.ping_pending {
                        self.send_ping(index, now, out);
                    }
                }
            }
            position += 1;
        }
        if lookup.is_finished() {
            self.lookup_reported = true;
            events.push(Event::LookupFinished);
        }
        self.lookup = Some(lookup);
    }

    fn note_bonded(&mut self, index: usize, now: u64, out: &mut Vec<Datagram>) {
        let node = self.peers[index].node;
        match self.table.insert(node, now) {
            Insert::BucketFull { least_recently_seen } => {
                let stale = self.ensure_peer(&least_recently_seen);
                if !self.peers[stale].ping_pending {
                    self.send_ping(stale, now, out);
                }
            }
            _ => {}
        }
    }

    pub fn handle(
        &mut self,
        from_ip: &[u8],
        from_port: u16,
        datagram: &[u8],
        now: u64,
        out: &mut Vec<Datagram>,
        events: &mut Vec<Event>,
    ) -> Result<(), Error> {
        let received = packet::decode(datagram)?;
        if received.sender == self.key {
            return Ok(());
        }
        let now_seconds = self.unix_seconds(now);
        let sender_id = keccak::keccak256_64(&received.sender);
        match received.message {
            Message::Ping { version: _, from, to: _, expiration, enr_sequence: _ } => {
                if expiration < now_seconds {
                    return Ok(());
                }
                let observed = match Endpoint::from_ip_slice(from_ip, from_port, from.tcp) {
                    Some(endpoint) => endpoint,
                    None => return Err(Error::InvalidAddress),
                };
                let node = Node { endpoint: observed, key: received.sender };
                let index = self.ensure_peer(&node);
                self.peers[index].node = node;
                let lifetime = self.expiration(now);
                match packet::encode_pong(&self.secret, &observed, &received.hash, lifetime, self.record_sequence, &mut self.scratch) {
                    Ok(_) => {
                        self.emit(&observed, out);
                        self.peers[index].has_answered_ping = true;
                        self.peers[index].last_answered_ping = now;
                    }
                    Err(_) => {}
                }
                let peer = self.peers[index];
                if self.bonded(&peer, now) {
                    self.note_bonded(index, now, out);
                } else if !peer.ping_pending {
                    self.send_ping(index, now, out);
                }
            }
            Message::Pong { to: _, ping_hash, expiration, enr_sequence: _ } => {
                if expiration < now_seconds {
                    return Ok(());
                }
                let index = match self.peer_index(&sender_id) {
                    Some(index) => index,
                    None => return Ok(()),
                };
                let peer = self.peers[index];
                if !peer.ping_pending || peer.ping_hash != ping_hash || now >= peer.ping_sent + self.config.request_timeout_ms {
                    return Ok(());
                }
                let was_bonded = self.bonded(&peer, now);
                self.peers[index].ping_pending = false;
                self.peers[index].has_pong = true;
                self.peers[index].last_pong = now;
                self.peers[index].failed = false;
                self.note_bonded(index, now, out);
                if !was_bonded {
                    events.push(Event::Bonded(peer.node));
                }
            }
            Message::FindNode { target, expiration } => {
                if expiration < now_seconds {
                    return Ok(());
                }
                let index = match self.peer_index(&sender_id) {
                    Some(index) => index,
                    None => return Ok(()),
                };
                let peer = self.peers[index];
                if !self.bonded(&peer, now) {
                    return Ok(());
                }
                let target_id = keccak::keccak256_64(&target);
                let mut closest: Vec<Node> = Vec::new();
                self.table.closest(&target_id, BUCKET_SIZE, &mut closest);
                let lifetime = self.expiration(now);
                let mut start: usize = 0;
                loop {
                    let mut end = start + packet::MAX_NEIGHBORS_PER_PACKET;
                    if end > closest.len() {
                        end = closest.len();
                    }
                    match packet::encode_neighbors(&self.secret, &closest.as_slice()[start..end], lifetime, &mut self.scratch) {
                        Ok(_) => self.emit(&peer.node.endpoint, out),
                        Err(_) => {}
                    }
                    start = end;
                    if start >= closest.len() {
                        break;
                    }
                }
            }
            Message::Neighbors { nodes, expiration } => {
                if expiration < now_seconds {
                    return Ok(());
                }
                let index = match self.peer_index(&sender_id) {
                    Some(index) => index,
                    None => return Ok(()),
                };
                let peer = self.peers[index];
                if !peer.find_pending || now >= peer.find_sent + self.config.request_timeout_ms {
                    return Ok(());
                }
                let mut cursor = nodes;
                let mut seen = peer.neighbors_seen;
                let mut offered: Vec<Node> = Vec::with_capacity(BUCKET_SIZE);
                loop {
                    let node = match cursor.next() {
                        Some(Ok(node)) => node,
                        _ => break,
                    };
                    if seen >= BUCKET_SIZE {
                        break;
                    }
                    seen += 1;
                    if node.key != self.key && node.endpoint.udp != 0 {
                        offered.push(node);
                    }
                }
                match self.lookup.take() {
                    Some(mut active) => {
                        let mut position: usize = 0;
                        while position < offered.len() {
                            active.offer(&offered[position]);
                            position += 1;
                        }
                        active.mark_answered(&sender_id);
                        self.lookup = Some(active);
                    }
                    None => {}
                }
                self.peers[index].neighbors_seen = seen;
                if seen >= BUCKET_SIZE {
                    self.peers[index].find_pending = false;
                }
                self.drive_lookup(now, out, events);
            }
            Message::EnrRequest { expiration } => {
                if expiration < now_seconds || self.record.len() == 0 {
                    return Ok(());
                }
                let index = match self.peer_index(&sender_id) {
                    Some(index) => index,
                    None => return Ok(()),
                };
                let peer = self.peers[index];
                if !self.bonded(&peer, now) {
                    return Ok(());
                }
                match packet::encode_enr_response(&self.secret, &received.hash, self.record.as_slice(), &mut self.scratch) {
                    Ok(_) => self.emit(&peer.node.endpoint, out),
                    Err(_) => {}
                }
            }
            Message::EnrResponse { request_hash, record } => {
                let index = match self.peer_index(&sender_id) {
                    Some(index) => index,
                    None => return Ok(()),
                };
                let peer = self.peers[index];
                if !peer.record_pending || peer.record_hash != request_hash || now >= peer.record_sent + self.config.request_timeout_ms {
                    return Ok(());
                }
                self.peers[index].record_pending = false;
                let decoded = match enr::Record::decode(record) {
                    Ok(decoded) => decoded,
                    Err(_) => return Ok(()),
                };
                match decoded.node_id() {
                    Ok(id) => {
                        if id == sender_id {
                            let mut raw = Vec::with_capacity(record.len());
                            raw.extend_from_slice(record);
                            events.push(Event::Record { id: id, raw: raw });
                        }
                    }
                    Err(_) => {}
                }
            }
        }
        Ok(())
    }

    pub fn poll(&mut self, now: u64, out: &mut Vec<Datagram>, events: &mut Vec<Event>) {
        let timeout = self.config.request_timeout_ms;
        let mut index: usize = 0;
        while index < self.peers.len() {
            let peer = self.peers[index];
            if peer.ping_pending && now >= peer.ping_sent + timeout {
                self.peers[index].ping_pending = false;
                self.peers[index].failed = true;
                self.peers[index].failed_at = now;
                self.peers[index].has_pong = false;
                if self.table.remove(&peer.id) {
                    events.push(Event::Evicted(peer.id));
                }
            }
            if peer.find_pending && now >= peer.find_sent + timeout {
                self.peers[index].find_pending = false;
            }
            if peer.record_pending && now >= peer.record_sent + timeout {
                self.peers[index].record_pending = false;
            }
            index += 1;
        }
        self.drive_lookup(now, out, events);
        if now >= self.config.revalidate_after_ms {
            match self.table.least_recently_seen(now - self.config.revalidate_after_ms) {
                Some(node) => {
                    let stale = self.ensure_peer(&node);
                    if !self.peers[stale].ping_pending {
                        self.send_ping(stale, now, out);
                    }
                }
                None => {}
            }
        }
        if self.peers.len() > self.config.max_peers {
            let mut kept: usize = 0;
            let mut scan: usize = 0;
            while scan < self.peers.len() {
                let peer = self.peers[scan];
                let busy = peer.ping_pending || peer.find_pending || peer.record_pending;
                if busy || self.bonded(&peer, now) {
                    self.peers[kept] = peer;
                    kept += 1;
                }
                scan += 1;
            }
            self.peers.truncate(kept);
        }
    }
}
