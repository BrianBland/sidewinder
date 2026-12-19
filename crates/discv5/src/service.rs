use crate::contact::Contact;
use crate::endpoint::Endpoint;
use crate::endpoint::Ip;
use crate::enr::Enr;
use crate::entropy::Entropy;
use crate::handshake;
use crate::lookup::Lookup;
use crate::lookup::LOOKUP_RESULT_SIZE;
use crate::message;
use crate::message::Message;
use crate::message::RequestId;
use crate::packet;
use crate::packet::Packet;
use crate::packet::PacketKind;
use crate::packet::ProtocolIdentity;
use crate::table::RoutingTable;
use crate::util::log_distance;
use aesgcm::Aes128Gcm;

pub const NODES_RESPONSE_LIMIT: usize = 16;
pub const NODES_RECORD_BUDGET_BYTES: usize = 1100;
pub const MAX_TALK_BYTES: usize = 1100;
const UNAUTHENTICATED_FILLER_BYTES: usize = 44;
const MAX_COLLECTED_RECORDS: usize = 64;
const PINGS_PER_TICK: usize = 3;

#[derive(Clone, Copy)]
pub struct Config {
    pub identity: ProtocolIdentity,
    pub request_timeout_ms: u64,
    pub challenge_timeout_ms: u64,
    pub ping_interval_ms: u64,
    pub max_sessions: usize,
    pub max_challenges: usize,
    pub max_nodes_responses: u64,
}

impl Config {
    pub fn new(identity: ProtocolIdentity) -> Config {
        Config {
            identity: identity,
            request_timeout_ms: 1000,
            challenge_timeout_ms: 1000,
            ping_interval_ms: 30_000,
            max_sessions: 1024,
            max_challenges: 256,
            max_nodes_responses: 5,
        }
    }
}

pub struct Datagram {
    pub to: Endpoint,
    pub bytes: Vec<u8>,
}

pub enum Event {
    SessionEstablished { node_id: [u8; 32], endpoint: Endpoint },
    Pong { request_id: u64, node_id: [u8; 32], enr_seq: u64, ip: Ip, port: u16 },
    Nodes { request_id: u64, node_id: [u8; 32], records: Vec<Enr> },
    TalkRequest { node_id: [u8; 32], endpoint: Endpoint, request_id: RequestId, protocol: Vec<u8>, payload: Vec<u8> },
    TalkResponse { request_id: u64, node_id: [u8; 32], payload: Vec<u8> },
    RequestFailed { request_id: u64, node_id: [u8; 32] },
    LookupFinished { lookup_id: u64, closest: Vec<Enr> },
}

struct Session {
    node_id: [u8; 32],
    endpoint: Endpoint,
    read: Aes128Gcm,
    write: Aes128Gcm,
    counter: u32,
    last_used: u64,
}

struct Challenge {
    node_id: [u8; 32],
    endpoint: Endpoint,
    data: Vec<u8>,
    record: Option<Enr>,
    sent_at: u64,
}

enum RequestBody {
    Ping,
    FindNode { distances: Vec<u16> },
    Talk { protocol: Vec<u8>, payload: Vec<u8> },
}

struct Request {
    id: u64,
    contact: Contact,
    body: RequestBody,
    nonce: [u8; 12],
    sent_at: u64,
    handshake_done: bool,
    lookup: Option<u64>,
    internal: bool,
    received: Vec<Enr>,
    responses_seen: u64,
    responses_total: u64,
}

struct ActiveLookup {
    id: u64,
    lookup: Lookup,
    records: Vec<Enr>,
}

pub struct Discv5 {
    config: Config,
    secret: [u8; 32],
    local_id: [u8; 32],
    local_record: Enr,
    entropy: Entropy,
    table: RoutingTable,
    sessions: Vec<Session>,
    challenges: Vec<Challenge>,
    requests: Vec<Request>,
    lookups: Vec<ActiveLookup>,
    outgoing: Vec<Datagram>,
    events: Vec<Event>,
}

fn request_plaintext(id: u64, body: &RequestBody, local_seq: u64) -> Vec<u8> {
    let request_id = RequestId::from_u64(id);
    let mut out: Vec<u8> = Vec::new();
    match body {
        RequestBody::Ping => {
            Message::Ping { id: request_id, enr_seq: local_seq }.encode(&mut out);
        }
        RequestBody::FindNode { distances } => {
            Message::FindNode { id: request_id, distances: distances.clone() }.encode(&mut out);
        }
        RequestBody::Talk { protocol, payload } => {
            Message::TalkRequest { id: request_id, protocol: protocol.clone(), payload: payload.clone() }
                .encode(&mut out);
        }
    }
    out
}

pub fn lookup_distances(peer: &[u8; 32], target: &[u8; 32]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::with_capacity(3);
    let center = log_distance(peer, target);
    if center == 0 {
        out.push(0);
        out.push(1);
        return out;
    }
    out.push(center);
    if center < message::MAX_DISTANCE {
        out.push(center + 1);
    }
    if center > 1 {
        out.push(center - 1);
    }
    out
}

fn contains_distance(distances: &Vec<u16>, distance: u16) -> bool {
    let mut index: usize = 0;
    while index < distances.len() {
        if distances[index] == distance {
            return true;
        }
        index += 1;
    }
    false
}

fn contains_distance_before(distances: &Vec<u16>, position: usize) -> bool {
    let mut index: usize = 0;
    while index < position {
        if distances[index] == distances[position] {
            return true;
        }
        index += 1;
    }
    false
}

impl Discv5 {
    pub fn new(secret: &[u8; 32], local_record: Enr, config: Config, seed: &[u8; 32]) -> Option<Discv5> {
        let public = match secp256k1::public_key(secret) {
            Some(point) => point,
            None => return None,
        };
        if public != *local_record.public_key() {
            return None;
        }
        let local_id = *local_record.node_id();
        Some(Discv5 {
            config: config,
            secret: *secret,
            local_id: local_id,
            local_record: local_record,
            entropy: Entropy::new(seed),
            table: RoutingTable::new(&local_id),
            sessions: Vec::new(),
            challenges: Vec::new(),
            requests: Vec::new(),
            lookups: Vec::new(),
            outgoing: Vec::new(),
            events: Vec::new(),
        })
    }

    pub fn local_id(&self) -> &[u8; 32] {
        &self.local_id
    }

    pub fn local_record(&self) -> &Enr {
        &self.local_record
    }

    pub fn set_local_record(&mut self, record: Enr) -> bool {
        if record.node_id() != &self.local_id || record.seq() < self.local_record.seq() {
            return false;
        }
        self.local_record = record;
        true
    }

    pub fn table(&self) -> &RoutingTable {
        &self.table
    }

    pub fn reseed(&mut self, material: &[u8]) {
        self.entropy.reseed(material);
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn pending_request_count(&self) -> usize {
        self.requests.len()
    }

    pub fn take_datagrams(&mut self) -> Vec<Datagram> {
        core::mem::replace(&mut self.outgoing, Vec::new())
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        core::mem::replace(&mut self.events, Vec::new())
    }

    pub fn add_node(&mut self, record: Enr, now: u64) -> bool {
        match record.udp_endpoint() {
            Some(_) => {}
            None => return false,
        }
        self.table.insert(record, now, false) != crate::table::InsertOutcome::Rejected
    }

    pub fn ping(&mut self, contact: &Contact, now: u64) -> u64 {
        self.send_request(contact.clone(), RequestBody::Ping, None, false, now)
    }

    pub fn find_node(&mut self, contact: &Contact, distances: &[u16], now: u64) -> u64 {
        let mut owned: Vec<u16> = Vec::with_capacity(distances.len());
        owned.extend_from_slice(distances);
        self.send_request(contact.clone(), RequestBody::FindNode { distances: owned }, None, false, now)
    }

    pub fn talk_request(&mut self, contact: &Contact, protocol: &[u8], payload: &[u8], now: u64) -> Option<u64> {
        if protocol.len() + payload.len() > MAX_TALK_BYTES {
            return None;
        }
        let mut owned_protocol: Vec<u8> = Vec::with_capacity(protocol.len());
        owned_protocol.extend_from_slice(protocol);
        let mut owned_payload: Vec<u8> = Vec::with_capacity(payload.len());
        owned_payload.extend_from_slice(payload);
        let body = RequestBody::Talk { protocol: owned_protocol, payload: owned_payload };
        Some(self.send_request(contact.clone(), body, None, false, now))
    }

    pub fn talk_respond(
        &mut self,
        node_id: &[u8; 32],
        endpoint: Endpoint,
        request_id: RequestId,
        payload: &[u8],
        now: u64,
    ) -> bool {
        if payload.len() > MAX_TALK_BYTES {
            return false;
        }
        let mut owned: Vec<u8> = Vec::with_capacity(payload.len());
        owned.extend_from_slice(payload);
        let mut plaintext: Vec<u8> = Vec::new();
        Message::TalkResponse { id: request_id, payload: owned }.encode(&mut plaintext);
        self.send_in_session(node_id, endpoint, plaintext.as_slice(), now)
    }

    pub fn start_lookup(&mut self, target: &[u8; 32], now: u64) -> u64 {
        let id = self.entropy.next_u64();
        let seeds = self.table.closest(target, LOOKUP_RESULT_SIZE);
        let mut lookup = Lookup::new(target, &self.local_id);
        let mut index: usize = 0;
        while index < seeds.len() {
            lookup.add_candidate(seeds[index].node_id());
            index += 1;
        }
        self.lookups.push(ActiveLookup { id: id, lookup: lookup, records: seeds });
        self.drive_lookups(now);
        id
    }

    pub fn random_node_id(&mut self) -> [u8; 32] {
        let mut id = [0u8; 32];
        self.entropy.fill(id.as_mut_slice());
        id
    }

    fn session_index(&self, node_id: &[u8; 32], endpoint: &Endpoint) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.sessions.len() {
            if self.sessions[index].node_id == *node_id && self.sessions[index].endpoint == *endpoint {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn random_iv(&mut self) -> [u8; 16] {
        let mut iv = [0u8; 16];
        self.entropy.fill(iv.as_mut_slice());
        iv
    }

    fn session_nonce(&mut self, index: usize) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        self.entropy.fill(nonce.as_mut_slice());
        let counter = self.sessions[index].counter;
        self.sessions[index].counter = counter.wrapping_add(1);
        let prefix = counter.to_be_bytes();
        let mut position: usize = 0;
        while position < 4 {
            nonce[position] = prefix[position];
            position += 1;
        }
        nonce
    }

    fn send_in_session(&mut self, node_id: &[u8; 32], endpoint: Endpoint, plaintext: &[u8], now: u64) -> bool {
        match self.send_in_session_with_nonce(node_id, endpoint, plaintext, now) {
            Some(_) => true,
            None => false,
        }
    }

    fn send_in_session_with_nonce(
        &mut self,
        node_id: &[u8; 32],
        endpoint: Endpoint,
        plaintext: &[u8],
        now: u64,
    ) -> Option<[u8; 12]> {
        let index = match self.session_index(node_id, &endpoint) {
            Some(found) => found,
            None => return None,
        };
        let nonce = self.session_nonce(index);
        let iv = self.random_iv();
        self.sessions[index].last_used = now;
        let bytes = packet::encode_message(
            &self.config.identity,
            &self.local_id,
            node_id,
            &iv,
            &nonce,
            &self.sessions[index].write,
            plaintext,
        );
        if bytes.len() > packet::MAX_PACKET_BYTES {
            return None;
        }
        self.outgoing.push(Datagram { to: endpoint, bytes: bytes });
        Some(nonce)
    }

    fn send_request(
        &mut self,
        contact: Contact,
        body: RequestBody,
        lookup: Option<u64>,
        internal: bool,
        now: u64,
    ) -> u64 {
        let id = self.entropy.next_u64();
        let plaintext = request_plaintext(id, &body, self.local_record.seq());
        let nonce = match self.send_in_session_with_nonce(&contact.node_id, contact.endpoint, plaintext.as_slice(), now)
        {
            Some(used) => used,
            None => {
                let mut fresh = [0u8; 12];
                self.entropy.fill(fresh.as_mut_slice());
                let mut filler = [0u8; UNAUTHENTICATED_FILLER_BYTES];
                self.entropy.fill(filler.as_mut_slice());
                let iv = self.random_iv();
                let bytes = packet::encode_unauthenticated(
                    &self.config.identity,
                    &self.local_id,
                    &contact.node_id,
                    &iv,
                    &fresh,
                    filler.as_slice(),
                );
                self.outgoing.push(Datagram { to: contact.endpoint, bytes: bytes });
                fresh
            }
        };
        self.requests.push(Request {
            id: id,
            contact: contact,
            body: body,
            nonce: nonce,
            sent_at: now,
            handshake_done: false,
            lookup: lookup,
            internal: internal,
            received: Vec::new(),
            responses_seen: 0,
            responses_total: 0,
        });
        id
    }

    fn store_session(&mut self, node_id: &[u8; 32], endpoint: Endpoint, read: &[u8; 16], write: &[u8; 16], now: u64) {
        let session = Session {
            node_id: *node_id,
            endpoint: endpoint,
            read: Aes128Gcm::new(read),
            write: Aes128Gcm::new(write),
            counter: 0,
            last_used: now,
        };
        match self.session_index(node_id, &endpoint) {
            Some(index) => {
                self.sessions[index] = session;
            }
            None => {
                if self.sessions.len() >= self.config.max_sessions && self.sessions.len() > 0 {
                    let mut oldest: usize = 0;
                    let mut index: usize = 1;
                    while index < self.sessions.len() {
                        if self.sessions[index].last_used < self.sessions[oldest].last_used {
                            oldest = index;
                        }
                        index += 1;
                    }
                    self.sessions.swap_remove(oldest);
                }
                self.sessions.push(session);
            }
        }
        self.events.push(Event::SessionEstablished { node_id: *node_id, endpoint: endpoint });
    }

    pub fn handle_datagram(&mut self, from: Endpoint, datagram: &[u8], now: u64) {
        let decoded = match packet::decode(&self.local_id, &self.config.identity, datagram) {
            Ok(value) => value,
            Err(_) => return,
        };
        match decoded.kind {
            PacketKind::Message { src_id } => self.handle_message_packet(from, &src_id, &decoded, now),
            PacketKind::WhoAreYou { id_nonce: _, enr_seq } => self.handle_whoareyou(from, &decoded, enr_seq, now),
            PacketKind::Handshake { src_id, signature, ephemeral_pubkey } => {
                self.handle_handshake(from, &src_id, &signature, &ephemeral_pubkey, &decoded, now)
            }
        }
    }

    fn handle_message_packet(&mut self, from: Endpoint, src_id: &[u8; 32], decoded: &Packet, now: u64) {
        if *src_id == self.local_id {
            return;
        }
        match self.session_index(src_id, &from) {
            Some(index) => {
                let mut plaintext: Vec<u8> = Vec::new();
                let opened = self.sessions[index].read.open(
                    &decoded.nonce,
                    decoded.authenticated(),
                    decoded.message(),
                    &mut plaintext,
                );
                if opened.is_ok() {
                    self.sessions[index].last_used = now;
                    self.process_message(src_id, from, plaintext.as_slice(), now);
                    return;
                }
            }
            None => {}
        }
        self.send_challenge(src_id, from, &decoded.nonce, now);
    }

    fn send_challenge(&mut self, node_id: &[u8; 32], endpoint: Endpoint, request_nonce: &[u8; 12], now: u64) {
        let mut index: usize = 0;
        while index < self.challenges.len() {
            if self.challenges[index].node_id == *node_id && self.challenges[index].endpoint == endpoint {
                return;
            }
            index += 1;
        }
        let record = match self.table.get(node_id) {
            Some(known) => Some(known.clone()),
            None => None,
        };
        let enr_seq = match &record {
            Some(known) => known.seq(),
            None => 0,
        };
        let mut id_nonce = [0u8; 16];
        self.entropy.fill(id_nonce.as_mut_slice());
        let iv = self.random_iv();
        let (bytes, data) =
            packet::encode_whoareyou(&self.config.identity, node_id, &iv, request_nonce, &id_nonce, enr_seq);
        if self.challenges.len() >= self.config.max_challenges && self.challenges.len() > 0 {
            self.challenges.remove(0);
        }
        self.challenges.push(Challenge {
            node_id: *node_id,
            endpoint: endpoint,
            data: data,
            record: record,
            sent_at: now,
        });
        self.outgoing.push(Datagram { to: endpoint, bytes: bytes });
    }

    fn handle_whoareyou(&mut self, from: Endpoint, decoded: &Packet, enr_seq: u64, now: u64) {
        let mut found: Option<usize> = None;
        let mut index: usize = 0;
        while index < self.requests.len() {
            if self.requests[index].nonce == decoded.nonce && self.requests[index].contact.endpoint == from {
                found = Some(index);
                break;
            }
            index += 1;
        }
        let request_index = match found {
            Some(value) => value,
            None => return,
        };
        if self.requests[request_index].handshake_done {
            return;
        }
        let remote_id = self.requests[request_index].contact.node_id;
        let remote_key = self.requests[request_index].contact.public_key;
        let (ephemeral_secret, _) = self.entropy.secret_key();
        let initiation = match handshake::initiate(
            &self.secret,
            &self.local_id,
            &remote_key,
            &remote_id,
            decoded.authenticated(),
            &ephemeral_secret,
        ) {
            Some(value) => value,
            None => return,
        };
        let local_seq = self.local_record.seq();
        let mut record: Vec<u8> = Vec::new();
        if enr_seq == 0 || enr_seq != local_seq {
            record.extend_from_slice(self.local_record.raw());
        }
        self.store_session(&remote_id, from, &initiation.keys.recipient_key, &initiation.keys.initiator_key, now);
        let session = match self.session_index(&remote_id, &from) {
            Some(value) => value,
            None => return,
        };
        let nonce = self.session_nonce(session);
        let iv = self.random_iv();
        let plaintext = request_plaintext(self.requests[request_index].id, &self.requests[request_index].body, local_seq);
        let bytes = packet::encode_handshake(
            &self.config.identity,
            &self.local_id,
            &remote_id,
            &iv,
            &nonce,
            &initiation.signature,
            &initiation.ephemeral_pubkey,
            record.as_slice(),
            &self.sessions[session].write,
            plaintext.as_slice(),
        );
        self.requests[request_index].nonce = nonce;
        self.requests[request_index].handshake_done = true;
        self.requests[request_index].sent_at = now;
        self.outgoing.push(Datagram { to: from, bytes: bytes });
        let mut other: usize = 0;
        while other < self.requests.len() {
            let stranded = other != request_index
                && !self.requests[other].handshake_done
                && self.requests[other].contact.node_id == remote_id
                && self.requests[other].contact.endpoint == from;
            if stranded {
                let resent = request_plaintext(self.requests[other].id, &self.requests[other].body, local_seq);
                match self.send_in_session_with_nonce(&remote_id, from, resent.as_slice(), now) {
                    Some(fresh) => {
                        self.requests[other].nonce = fresh;
                        self.requests[other].handshake_done = true;
                        self.requests[other].sent_at = now;
                    }
                    None => {}
                }
            }
            other += 1;
        }
        let needs_record = match &self.requests[request_index].contact.record {
            Some(_) => false,
            None => true,
        };
        if needs_record {
            let contact = self.requests[request_index].contact.clone();
            let mut distances: Vec<u16> = Vec::with_capacity(1);
            distances.push(0);
            self.send_request(contact, RequestBody::FindNode { distances: distances }, None, true, now);
        }
    }

    fn handle_handshake(
        &mut self,
        from: Endpoint,
        src_id: &[u8; 32],
        signature: &[u8; 64],
        ephemeral_pubkey: &[u8; 33],
        decoded: &Packet,
        now: u64,
    ) {
        let mut found: Option<usize> = None;
        let mut index: usize = 0;
        while index < self.challenges.len() {
            if self.challenges[index].node_id == *src_id && self.challenges[index].endpoint == from {
                found = Some(index);
                break;
            }
            index += 1;
        }
        let challenge = match found {
            Some(value) => self.challenges.remove(value),
            None => return,
        };
        let mut attached: Option<Enr> = None;
        if decoded.record().len() > 0 {
            match Enr::decode(decoded.record()) {
                Ok(record) => {
                    if record.node_id() != src_id {
                        return;
                    }
                    attached = Some(record);
                }
                Err(_) => return,
            }
        }
        let remote_key = match (&attached, &challenge.record) {
            (Some(record), _) => *record.public_key(),
            (None, Some(record)) => *record.public_key(),
            (None, None) => return,
        };
        let keys = match handshake::accept(
            &self.secret,
            &self.local_id,
            &remote_key,
            src_id,
            challenge.data.as_slice(),
            signature,
            ephemeral_pubkey,
        ) {
            Some(value) => value,
            None => return,
        };
        let read = Aes128Gcm::new(&keys.initiator_key);
        let mut plaintext: Vec<u8> = Vec::new();
        if read.open(&decoded.nonce, decoded.authenticated(), decoded.message(), &mut plaintext).is_err() {
            return;
        }
        self.store_session(src_id, from, &keys.initiator_key, &keys.recipient_key, now);
        match attached {
            Some(record) => {
                if record.udp_endpoint() == Some(from) {
                    self.table.insert(record, now, true);
                }
            }
            None => {
                self.table.mark_seen(src_id, now);
            }
        }
        self.process_message(src_id, from, plaintext.as_slice(), now);
    }

    fn refresh_record_if_stale(&mut self, node_id: &[u8; 32], endpoint: Endpoint, advertised_seq: u64, now: u64) {
        let contact = match self.table.get(node_id) {
            Some(known) => {
                if known.seq() >= advertised_seq {
                    return;
                }
                Contact::from_enr_at(known, endpoint)
            }
            None => return,
        };
        let mut index: usize = 0;
        while index < self.requests.len() {
            if self.requests[index].internal && self.requests[index].contact.node_id == *node_id {
                match &self.requests[index].body {
                    RequestBody::FindNode { .. } => return,
                    _ => {}
                }
            }
            index += 1;
        }
        let mut distances: Vec<u16> = Vec::with_capacity(1);
        distances.push(0);
        self.send_request(contact, RequestBody::FindNode { distances: distances }, None, true, now);
    }

    fn respond_nodes(&mut self, node_id: &[u8; 32], endpoint: Endpoint, id: RequestId, distances: &Vec<u16>, now: u64) {
        let mut records: Vec<Enr> = Vec::new();
        if contains_distance(distances, 0) {
            records.push(self.local_record.clone());
        }
        let mut index: usize = 0;
        while index < distances.len() && records.len() < NODES_RESPONSE_LIMIT {
            let repeated = contains_distance_before(distances, index);
            if distances[index] != 0 && !repeated {
                self.table.at_distance(distances[index], NODES_RESPONSE_LIMIT, &mut records);
            }
            index += 1;
        }
        let mut groups: Vec<(usize, usize)> = Vec::new();
        let mut start: usize = 0;
        let mut used: usize = 0;
        index = 0;
        while index < records.len() {
            let size = records[index].raw().len();
            if index > start && used + size > NODES_RECORD_BUDGET_BYTES {
                groups.push((start, index));
                start = index;
                used = 0;
            }
            used += size;
            index += 1;
        }
        groups.push((start, records.len()));
        let total = groups.len() as u64;
        let mut group: usize = 0;
        while group < groups.len() {
            let (first, last) = groups[group];
            let mut raws: Vec<&[u8]> = Vec::with_capacity(last - first);
            let mut position = first;
            while position < last {
                raws.push(records[position].raw());
                position += 1;
            }
            let mut plaintext: Vec<u8> = Vec::new();
            message::encode_nodes_raw(&id, total, raws.as_slice(), &mut plaintext);
            self.send_in_session(node_id, endpoint, plaintext.as_slice(), now);
            group += 1;
        }
    }

    fn request_index(&self, node_id: &[u8; 32], endpoint: &Endpoint, id: &RequestId) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.requests.len() {
            let request = &self.requests[index];
            if request.contact.node_id == *node_id
                && request.contact.endpoint == *endpoint
                && RequestId::from_u64(request.id) == *id
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn note_alive(&mut self, contact: &Contact, now: u64) {
        match &contact.record {
            Some(record) => {
                self.table.insert(record.clone(), now, true);
            }
            None => {
                self.table.mark_seen(&contact.node_id, now);
            }
        }
    }

    fn process_message(&mut self, src_id: &[u8; 32], from: Endpoint, plaintext: &[u8], now: u64) {
        let decoded = match Message::decode(plaintext) {
            Ok(value) => value,
            Err(_) => return,
        };
        match decoded {
            Message::Ping { id, enr_seq } => {
                let mut reply: Vec<u8> = Vec::new();
                Message::Pong { id: id, enr_seq: self.local_record.seq(), ip: from.ip, port: from.port }
                    .encode(&mut reply);
                self.send_in_session(src_id, from, reply.as_slice(), now);
                self.refresh_record_if_stale(src_id, from, enr_seq, now);
            }
            Message::FindNode { id, distances } => {
                self.respond_nodes(src_id, from, id, &distances, now);
            }
            Message::TalkRequest { id, protocol, payload } => {
                self.events.push(Event::TalkRequest {
                    node_id: *src_id,
                    endpoint: from,
                    request_id: id,
                    protocol: protocol,
                    payload: payload,
                });
            }
            Message::Pong { id, enr_seq, ip, port } => {
                let index = match self.request_index(src_id, &from, &id) {
                    Some(value) => value,
                    None => return,
                };
                match &self.requests[index].body {
                    RequestBody::Ping => {}
                    _ => return,
                }
                let request = self.requests.swap_remove(index);
                self.note_alive(&request.contact, now);
                if !request.internal {
                    self.events.push(Event::Pong {
                        request_id: request.id,
                        node_id: *src_id,
                        enr_seq: enr_seq,
                        ip: ip,
                        port: port,
                    });
                }
                self.refresh_record_if_stale(src_id, from, enr_seq, now);
            }
            Message::Nodes { id, total, records } => {
                let index = match self.request_index(src_id, &from, &id) {
                    Some(value) => value,
                    None => return,
                };
                let finished = {
                    let limit = self.config.max_nodes_responses;
                    let request = &mut self.requests[index];
                    let distances = match &request.body {
                        RequestBody::FindNode { distances } => distances,
                        _ => return,
                    };
                    if request.responses_seen == 0 {
                        let mut expected = total;
                        if expected == 0 {
                            expected = 1;
                        }
                        if expected > limit {
                            expected = limit;
                        }
                        request.responses_total = expected;
                    }
                    request.responses_seen += 1;
                    let mut position: usize = 0;
                    let mut accepted: Vec<Enr> = Vec::new();
                    while position < records.len() {
                        let distance = log_distance(src_id, records[position].node_id());
                        if contains_distance(distances, distance) && *records[position].node_id() != self.local_id {
                            accepted.push(records[position].clone());
                        }
                        position += 1;
                    }
                    position = 0;
                    while position < accepted.len() && request.received.len() < MAX_COLLECTED_RECORDS {
                        request.received.push(accepted[position].clone());
                        position += 1;
                    }
                    request.responses_seen >= request.responses_total
                };
                if finished {
                    let request = self.requests.swap_remove(index);
                    self.complete_find_node(request, now);
                }
            }
            Message::TalkResponse { id, payload } => {
                let index = match self.request_index(src_id, &from, &id) {
                    Some(value) => value,
                    None => return,
                };
                match &self.requests[index].body {
                    RequestBody::Talk { .. } => {}
                    _ => return,
                }
                let request = self.requests.swap_remove(index);
                self.note_alive(&request.contact, now);
                self.events.push(Event::TalkResponse { request_id: request.id, node_id: *src_id, payload: payload });
            }
        }
    }

    fn complete_find_node(&mut self, request: Request, now: u64) {
        self.note_alive(&request.contact, now);
        let mut index: usize = 0;
        while index < request.received.len() {
            if *request.received[index].node_id() == request.contact.node_id {
                self.table.insert(request.received[index].clone(), now, true);
            }
            index += 1;
        }
        match request.lookup {
            Some(lookup_id) => {
                let mut position: usize = 0;
                while position < self.lookups.len() {
                    if self.lookups[position].id == lookup_id {
                        let active = &mut self.lookups[position];
                        let mut ids: Vec<[u8; 32]> = Vec::with_capacity(request.received.len());
                        let mut item: usize = 0;
                        while item < request.received.len() {
                            let record = &request.received[item];
                            match record.udp_endpoint() {
                                Some(_) => {
                                    ids.push(*record.node_id());
                                    active.records.push(record.clone());
                                }
                                None => {}
                            }
                            item += 1;
                        }
                        active.lookup.on_success(&request.contact.node_id, ids.as_slice());
                    }
                    position += 1;
                }
                self.drive_lookups(now);
            }
            None => {
                if !request.internal {
                    self.events.push(Event::Nodes {
                        request_id: request.id,
                        node_id: request.contact.node_id,
                        records: request.received,
                    });
                }
            }
        }
    }

    fn fail_request(&mut self, request: Request, now: u64) {
        self.table.mark_failed(&request.contact.node_id, now);
        match request.lookup {
            Some(lookup_id) => {
                let mut position: usize = 0;
                while position < self.lookups.len() {
                    if self.lookups[position].id == lookup_id {
                        self.lookups[position].lookup.on_failure(&request.contact.node_id);
                    }
                    position += 1;
                }
            }
            None => {
                if !request.internal {
                    self.events.push(Event::RequestFailed { request_id: request.id, node_id: request.contact.node_id });
                }
            }
        }
    }

    fn lookup_record(active: &ActiveLookup, node_id: &[u8; 32]) -> Option<Enr> {
        let mut index: usize = active.records.len();
        let mut best: Option<usize> = None;
        while index > 0 {
            index -= 1;
            if active.records[index].node_id() == node_id {
                let better = match best {
                    Some(current) => active.records[index].seq() > active.records[current].seq(),
                    None => true,
                };
                if better {
                    best = Some(index);
                }
            }
        }
        match best {
            Some(found) => Some(active.records[found].clone()),
            None => None,
        }
    }

    fn drive_lookups(&mut self, now: u64) {
        let mut position: usize = 0;
        while position < self.lookups.len() {
            loop {
                let peer = match self.lookups[position].lookup.next_query() {
                    Some(value) => value,
                    None => break,
                };
                let contact = match Discv5::lookup_record(&self.lookups[position], &peer) {
                    Some(record) => Contact::from_enr(&record),
                    None => None,
                };
                match contact {
                    Some(value) => {
                        let distances = lookup_distances(&peer, self.lookups[position].lookup.target());
                        let lookup_id = self.lookups[position].id;
                        self.send_request(value, RequestBody::FindNode { distances: distances }, Some(lookup_id), true, now);
                    }
                    None => {
                        self.lookups[position].lookup.on_failure(&peer);
                    }
                }
            }
            if self.lookups[position].lookup.is_finished() {
                let active = self.lookups.remove(position);
                let ids = active.lookup.closest();
                let mut closest: Vec<Enr> = Vec::with_capacity(ids.len());
                let mut index: usize = 0;
                while index < ids.len() {
                    match Discv5::lookup_record(&active, &ids[index]) {
                        Some(record) => closest.push(record),
                        None => {}
                    }
                    index += 1;
                }
                self.events.push(Event::LookupFinished { lookup_id: active.id, closest: closest });
            } else {
                position += 1;
            }
        }
    }

    pub fn tick(&mut self, now: u64) {
        let mut index: usize = 0;
        while index < self.requests.len() {
            if now.saturating_sub(self.requests[index].sent_at) >= self.config.request_timeout_ms {
                let request = self.requests.remove(index);
                let partial = match &request.body {
                    RequestBody::FindNode { .. } => request.responses_seen > 0,
                    _ => false,
                };
                if partial {
                    self.complete_find_node(request, now);
                } else {
                    self.fail_request(request, now);
                }
            } else {
                index += 1;
            }
        }
        index = 0;
        while index < self.challenges.len() {
            if now.saturating_sub(self.challenges[index].sent_at) >= self.config.challenge_timeout_ms {
                self.challenges.remove(index);
            } else {
                index += 1;
            }
        }
        let mut pings: usize = 0;
        while pings < PINGS_PER_TICK {
            let record = match self.table.next_ping(now, self.config.ping_interval_ms) {
                Some(value) => value,
                None => break,
            };
            match Contact::from_enr(&record) {
                Some(contact) => {
                    self.send_request(contact, RequestBody::Ping, None, true, now);
                }
                None => {}
            }
            pings += 1;
        }
        self.drive_lookups(now);
    }
}
