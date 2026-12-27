use crate::engine::{Config, Datagram, Engine, Event};
use crate::packet::{self, Endpoint, Error, Message, Node};
use crate::table::{is_closer, log_distance, Insert, Table, BUCKET_SIZE};
use crate::vectors::{
    DISTANCES, EIP8_PACKETS, EIP8_SENDER, GENERATED, REJECTED, REJECTED_SENDER, TABLE_CLOSEST, TABLE_KEYS, TABLE_LOCAL_KEY,
    TABLE_PLACEMENT,
};

const START: u64 = 1_700_000_000_000;

fn hex_digit(digit: u8) -> u8 {
    if digit >= b'0' && digit <= b'9' {
        digit - b'0'
    } else if digit >= b'a' && digit <= b'f' {
        digit - b'a' + 10
    } else {
        panic!("vector holds a character that is not a lowercase hex digit");
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    assert!(digits.len() % 2 == 0);
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    let mut index = 0;
    while index < digits.len() {
        bytes.push(hex_digit(digits[index]) * 16 + hex_digit(digits[index + 1]));
        index += 2;
    }
    bytes
}

fn unhex32(text: &str) -> [u8; 32] {
    let mut fixed = [0u8; 32];
    fixed.copy_from_slice(unhex(text).as_slice());
    fixed
}

fn unhex64(text: &str) -> [u8; 64] {
    let mut fixed = [0u8; 64];
    fixed.copy_from_slice(unhex(text).as_slice());
    fixed
}

fn push_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    let digits = b"0123456789abcdef";
    let mut index = 0;
    while index < bytes.len() {
        out.push(digits[(bytes[index] >> 4) as usize]);
        out.push(digits[(bytes[index] & 15) as usize]);
        index += 1;
    }
}

fn push_decimal(out: &mut Vec<u8>, value: u64) {
    let mut digits = [0u8; 20];
    let mut count = 0;
    let mut rest = value;
    loop {
        digits[count] = b'0' + (rest % 10) as u8;
        count += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

fn push_endpoint(out: &mut Vec<u8>, endpoint: &Endpoint) {
    push_hex(out, endpoint.ip_bytes());
    out.push(b'/');
    push_decimal(out, endpoint.udp as u64);
    out.push(b'/');
    push_decimal(out, endpoint.tcp as u64);
}

fn push_sequence(out: &mut Vec<u8>, sequence: Option<u64>) {
    match sequence {
        Some(value) => push_decimal(out, value),
        None => out.push(b'-'),
    }
}

fn describe(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    match *message {
        Message::Ping { version, from, to, expiration, enr_sequence } => {
            out.extend_from_slice(b"ping ");
            push_decimal(&mut out, version);
            out.push(b' ');
            push_endpoint(&mut out, &from);
            out.push(b' ');
            push_endpoint(&mut out, &to);
            out.push(b' ');
            push_decimal(&mut out, expiration);
            out.push(b' ');
            push_sequence(&mut out, enr_sequence);
        }
        Message::Pong { to, ping_hash, expiration, enr_sequence } => {
            out.extend_from_slice(b"pong ");
            push_endpoint(&mut out, &to);
            out.push(b' ');
            push_hex(&mut out, &ping_hash);
            out.push(b' ');
            push_decimal(&mut out, expiration);
            out.push(b' ');
            push_sequence(&mut out, enr_sequence);
        }
        Message::FindNode { target, expiration } => {
            out.extend_from_slice(b"findnode ");
            push_hex(&mut out, &target);
            out.push(b' ');
            push_decimal(&mut out, expiration);
        }
        Message::Neighbors { nodes, expiration } => {
            out.extend_from_slice(b"neighbors ");
            push_decimal(&mut out, expiration);
            out.push(b' ');
            let listed = collect(&Message::Neighbors { nodes: nodes, expiration: expiration });
            push_decimal(&mut out, listed.len() as u64);
            let mut index = 0;
            while index < listed.len() {
                out.push(b' ');
                push_endpoint(&mut out, &listed[index].endpoint);
                out.push(b'/');
                push_hex(&mut out, &listed[index].key);
                index += 1;
            }
        }
        Message::EnrRequest { expiration } => {
            out.extend_from_slice(b"enrrequest ");
            push_decimal(&mut out, expiration);
        }
        Message::EnrResponse { request_hash, record } => {
            out.extend_from_slice(b"enrresponse ");
            push_hex(&mut out, &request_hash);
            out.push(b' ');
            push_hex(&mut out, record);
        }
    }
    out
}

fn collect(message: &Message) -> Vec<Node> {
    let mut listed = Vec::new();
    match *message {
        Message::Neighbors { nodes, expiration: _ } => {
            let mut cursor = nodes;
            loop {
                match cursor.next() {
                    Some(Ok(node)) => listed.push(node),
                    Some(Err(_)) => panic!("neighbors entry failed after validation"),
                    None => break,
                }
            }
        }
        _ => {}
    }
    listed
}

fn reencode(secret: &[u8; 32], message: &Message, out: &mut Vec<u8>) -> [u8; 32] {
    let sealed = match *message {
        Message::Ping { version: _, from, to, expiration, enr_sequence } => {
            packet::encode_ping(secret, &from, &to, expiration, enr_sequence, out)
        }
        Message::Pong { to, ping_hash, expiration, enr_sequence } => {
            packet::encode_pong(secret, &to, &ping_hash, expiration, enr_sequence, out)
        }
        Message::FindNode { target, expiration } => packet::encode_find_node(secret, &target, expiration, out),
        Message::Neighbors { nodes: _, expiration } => {
            packet::encode_neighbors(secret, collect(message).as_slice(), expiration, out)
        }
        Message::EnrRequest { expiration } => packet::encode_enr_request(secret, expiration, out),
        Message::EnrResponse { request_hash, record } => packet::encode_enr_response(secret, &request_hash, record, out),
    };
    sealed.unwrap()
}

fn error_name(error: Error) -> &'static str {
    match error {
        Error::TooShort => "TooShort",
        Error::TooLarge => "TooLarge",
        Error::HashMismatch => "HashMismatch",
        Error::InvalidSignature => "InvalidSignature",
        Error::UnknownType(_) => "UnknownType",
        Error::Rlp(_) => "Rlp",
        Error::MissingField => "MissingField",
        Error::InvalidAddress => "InvalidAddress",
        Error::InvalidPort => "InvalidPort",
        Error::InvalidKey => "InvalidKey",
        Error::InvalidSecret => "InvalidSecret",
    }
}

#[test]
fn eip8_discovery_packets_are_accepted_with_forward_compatible_extras() {
    let sender = unhex64(EIP8_SENDER);
    let mut index = 0;
    while index < EIP8_PACKETS.len() {
        let (_, expected, raw) = EIP8_PACKETS[index];
        let datagram = unhex(raw);
        let decoded = packet::decode(datagram.as_slice()).unwrap();
        assert!(decoded.sender == sender);
        assert!(decoded.hash.as_slice() == &datagram.as_slice()[0..32]);
        assert!(describe(&decoded.message).as_slice() == expected.as_bytes());
        index += 1;
    }
}

#[test]
fn packets_match_the_python_oracle_in_both_directions() {
    let mut index = 0;
    while index < GENERATED.len() {
        let (secret, sender, expected, raw) = GENERATED[index];
        let datagram = unhex(raw);
        let decoded = packet::decode(datagram.as_slice()).unwrap();
        assert!(decoded.sender == unhex64(sender));
        assert!(describe(&decoded.message).as_slice() == expected.as_bytes());
        let mut encoded = Vec::new();
        let hash = reencode(&unhex32(secret), &decoded.message, &mut encoded);
        assert!(encoded == datagram);
        assert!(hash == decoded.hash);
        index += 1;
    }
}

#[test]
fn malformed_packets_are_rejected_with_the_expected_reason() {
    let sender = unhex64(REJECTED_SENDER);
    let mut index = 0;
    while index < REJECTED.len() {
        let (expected, raw) = REJECTED[index];
        let datagram = unhex(raw);
        match packet::decode(datagram.as_slice()) {
            Ok(decoded) => {
                assert!(expected == "Accepted");
                assert!(decoded.sender == sender);
            }
            Err(error) => assert!(error_name(error) == expected),
        }
        index += 1;
    }
}

#[test]
fn every_truncation_and_bit_flip_of_a_packet_is_rejected_or_changes_the_sender() {
    let (_, sender, _, raw) = GENERATED[0];
    let datagram = unhex(raw);
    let mut length = 0;
    while length < datagram.len() {
        assert!(packet::decode(&datagram.as_slice()[0..length]).is_err());
        length += 1;
    }
    let mut position = 0;
    while position < datagram.len() {
        let mut mutated = datagram.clone();
        mutated[position] ^= 0x10;
        assert!(packet::decode(mutated.as_slice()).is_err());
        let hash = keccak::keccak256(&mutated.as_slice()[32..]);
        mutated.as_mut_slice()[0..32].copy_from_slice(&hash);
        if position >= 32 {
            match packet::decode(mutated.as_slice()) {
                Ok(decoded) => assert!(decoded.sender != unhex64(sender)),
                Err(_) => {}
            }
        }
        position += 1;
    }
}

#[test]
fn oversized_neighbors_are_refused_by_the_encoder() {
    let endpoint = Endpoint::v6([9u8; 16], 30303, 30303);
    let mut nodes = Vec::new();
    let mut index = 0;
    while index < 16 {
        nodes.push(Node { endpoint: endpoint, key: [index as u8; 64] });
        index += 1;
    }
    let mut out = Vec::new();
    assert!(packet::encode_neighbors(&[3u8; 32], nodes.as_slice(), 1, &mut out) == Err(Error::TooLarge));
    assert!(packet::encode_neighbors(&[3u8; 32], &nodes.as_slice()[0..packet::MAX_NEIGHBORS_PER_PACKET], 1, &mut out).is_ok());
    assert!(out.len() <= packet::MAX_PACKET_BYTES);
    assert!(packet::encode_enr_request(&[0u8; 32], 1, &mut out) == Err(Error::InvalidSecret));
}

#[test]
fn log_distance_matches_the_python_oracle() {
    let mut index = 0;
    while index < DISTANCES.len() {
        let (left, right, expected) = DISTANCES[index];
        assert!(log_distance(&unhex32(left), &unhex32(right)) == expected);
        assert!(log_distance(&unhex32(right), &unhex32(left)) == expected);
        index += 1;
    }
}

fn table_node(index: usize) -> Node {
    Node { endpoint: Endpoint::v4([10, 1, (index >> 8) as u8, index as u8], 30303, 30303), key: unhex64(TABLE_KEYS[index]) }
}

#[test]
fn table_placement_and_closest_match_the_python_model() {
    let local = keccak::keccak256_64(&unhex64(TABLE_LOCAL_KEY));
    let mut table = Table::new(local);
    let mut stored = 0;
    let mut index = 0;
    while index < TABLE_KEYS.len() {
        let (bucket, accepted) = TABLE_PLACEMENT[index];
        let node = table_node(index);
        assert!(table.bucket_index(&node.id()) == Some(bucket));
        let outcome = table.insert(node, 100 + index as u64);
        if accepted {
            assert!(outcome == Insert::Added);
            stored += 1;
        } else {
            match outcome {
                Insert::BucketFull { least_recently_seen } => {
                    assert!(table.bucket_index(&least_recently_seen.id()) == Some(bucket));
                    assert!(table.bucket_len(bucket) == BUCKET_SIZE);
                }
                _ => panic!("a full bucket accepted another node"),
            }
        }
        assert!(table.len() == stored);
        index += 1;
    }
    let mut query = 0;
    while query < TABLE_CLOSEST.len() {
        let (target, limit, expected) = TABLE_CLOSEST[query];
        let mut found = Vec::new();
        table.closest(&unhex32(target), limit, &mut found);
        assert!(found.len() == expected.len());
        let mut position = 0;
        while position < expected.len() {
            assert!(found[position] == table_node(expected[position]));
            position += 1;
        }
        query += 1;
    }
}

#[test]
fn table_refresh_moves_a_node_behind_its_bucket_peers_and_removal_frees_a_slot() {
    let local = keccak::keccak256_64(&unhex64(TABLE_LOCAL_KEY));
    let mut table = Table::new(local);
    let mut crowded: Vec<usize> = Vec::new();
    let mut index = 0;
    while index < TABLE_KEYS.len() {
        if TABLE_PLACEMENT[index].0 == 255 {
            crowded.push(index);
        }
        index += 1;
    }
    assert!(crowded.len() > BUCKET_SIZE);
    index = 0;
    while index < BUCKET_SIZE {
        assert!(table.insert(table_node(crowded[index]), 10 + index as u64) == Insert::Added);
        index += 1;
    }
    let newcomer = table_node(crowded[BUCKET_SIZE]);
    assert!(table.insert(newcomer, 50) == Insert::BucketFull { least_recently_seen: table_node(crowded[0]) });
    assert!(table.insert(table_node(crowded[0]), 60) == Insert::Refreshed);
    assert!(table.insert(newcomer, 70) == Insert::BucketFull { least_recently_seen: table_node(crowded[1]) });
    assert!(table.least_recently_seen(12) == Some(table_node(crowded[1])));
    assert!(table.least_recently_seen(11).is_none());
    assert!(table.remove(&table_node(crowded[1]).id()));
    assert!(!table.remove(&table_node(crowded[1]).id()));
    assert!(table.insert(newcomer, 80) == Insert::Added);
    assert!(table.len() == BUCKET_SIZE);
    assert!(table.get(&newcomer.id()).unwrap().last_seen == 80);
    assert!(table.insert(Node { endpoint: newcomer.endpoint, key: unhex64(TABLE_LOCAL_KEY) }, 90) == Insert::IsLocal);
}

struct Network {
    engines: Vec<Engine>,
    endpoints: Vec<Endpoint>,
    queue: Vec<(usize, Datagram)>,
    events: Vec<Vec<Event>>,
    now: u64,
    delivered: usize,
}

fn secret_of(index: usize) -> [u8; 32] {
    keccak::keccak256(&[0x51u8, (index >> 8) as u8, index as u8, 0x77])
}

impl Network {
    fn new(count: usize) -> Network {
        let mut network =
            Network { engines: Vec::new(), endpoints: Vec::new(), queue: Vec::new(), events: Vec::new(), now: START, delivered: 0 };
        let mut index = 0;
        while index < count {
            let endpoint = Endpoint::v4([10, 0, (index >> 8) as u8, index as u8], 30303, 30303);
            network.engines.push(Engine::new(secret_of(index), endpoint, Config::standard()).unwrap());
            network.endpoints.push(endpoint);
            network.events.push(Vec::new());
            index += 1;
        }
        network
    }

    fn node(&self, index: usize) -> Node {
        self.engines[index].local_node()
    }

    fn enqueue(&mut self, from: usize, out: Vec<Datagram>) {
        let mut out = out;
        while out.len() > 0 {
            let datagram = out.remove(0);
            self.queue.push((from, datagram));
        }
    }

    fn ping(&mut self, from: usize, to: usize) {
        let mut out = Vec::new();
        let target = self.node(to);
        self.engines[from].ping(&target, self.now, &mut out);
        self.enqueue(from, out);
    }

    fn lookup(&mut self, from: usize, target: [u8; 64]) {
        let mut out = Vec::new();
        self.engines[from].start_lookup(target, self.now, &mut out, &mut self.events[from]);
        self.enqueue(from, out);
    }

    fn step(&mut self) {
        let mut pending = Vec::new();
        core::mem::swap(&mut pending, &mut self.queue);
        while pending.len() > 0 {
            let (from, datagram) = pending.remove(0);
            let mut destination = 0;
            while destination < self.endpoints.len() {
                if self.endpoints[destination].same_udp_address(&datagram.to) {
                    let mut out = Vec::new();
                    let source = self.endpoints[from];
                    let handled = self.engines[destination].handle(
                        source.ip_bytes(),
                        source.udp,
                        datagram.bytes.as_slice(),
                        self.now,
                        &mut out,
                        &mut self.events[destination],
                    );
                    assert!(handled.is_ok());
                    self.delivered += 1;
                    self.enqueue(destination, out);
                }
                destination += 1;
            }
        }
        let mut index = 0;
        while index < self.engines.len() {
            let mut out = Vec::new();
            self.engines[index].poll(self.now, &mut out, &mut self.events[index]);
            self.enqueue(index, out);
            index += 1;
        }
        self.now += 10;
    }

    fn settle(&mut self) {
        let mut rounds = 0;
        while rounds < 400 {
            self.step();
            rounds += 1;
        }
    }

    fn count_bonded_events(&self, index: usize) -> usize {
        let mut count = 0;
        let mut at = 0;
        while at < self.events[index].len() {
            match self.events[index][at] {
                Event::Bonded(_) => count += 1,
                _ => {}
            }
            at += 1;
        }
        count
    }
}

#[test]
fn a_ping_exchange_bonds_both_sides_and_fills_both_tables() {
    let mut network = Network::new(2);
    network.ping(0, 1);
    assert!(network.queue.len() == 1);
    assert!(!network.engines[0].is_bonded(&network.engines[1].local_id(), network.now));
    network.settle();
    let now = network.now;
    assert!(network.engines[0].is_bonded(&network.engines[1].local_id(), now));
    assert!(network.engines[1].is_bonded(&network.engines[0].local_id(), now));
    assert!(network.engines[0].table().len() == 1);
    assert!(network.engines[1].table().len() == 1);
    assert!(network.count_bonded_events(0) == 1);
    assert!(network.count_bonded_events(1) == 1);
    assert!(network.delivered == 4);
    let day = Config::standard().bond_expiration_ms;
    assert!(!network.engines[0].is_bonded(&network.engines[1].local_id(), now + day));
}

#[test]
fn bonded_peers_beyond_the_limit_are_forgotten_unless_the_table_holds_them() {
    let mut network = Network::new(80);
    let mut limited = Config::standard();
    limited.max_peers = 4;
    network.engines[0] = Engine::new(secret_of(0), network.endpoints[0], limited).unwrap();
    let mut index = 1;
    while index < 80 {
        network.ping(index, 0);
        index += 1;
    }
    network.settle();
    let now = network.now;
    assert!(network.count_bonded_events(0) == 79);
    let seated = network.engines[0].table().len();
    assert!(seated > 4 && seated < 79);
    assert!(network.engines[0].peer_count() == seated);
    let mut held = 0;
    let mut index = 1;
    while index < 80 {
        let id = network.engines[index].local_id();
        if network.engines[0].table().get(&id).is_some() {
            assert!(network.engines[0].is_bonded(&id, now));
            held += 1;
        } else {
            assert!(!network.engines[0].is_bonded(&id, now));
        }
        index += 1;
    }
    assert!(held == seated);
}

#[test]
fn forged_expired_and_late_pongs_do_not_bond() {
    let mut network = Network::new(2);
    let victim = network.node(1);
    let mut out = Vec::new();
    let mut events = Vec::new();
    network.engines[0].ping(&victim, START, &mut out);
    let ping_hash = packet::decode(out[0].bytes.as_slice()).unwrap().hash;
    let home = network.endpoints[0];
    let from = network.endpoints[1];
    let mut forged = Vec::new();
    packet::encode_pong(&secret_of(1), &home, &[7u8; 32], START / 1000 + 20, None, &mut forged).unwrap();
    assert!(network.engines[0].handle(from.ip_bytes(), from.udp, forged.as_slice(), START + 1, &mut out, &mut events).is_ok());
    assert!(!network.engines[0].is_bonded(&victim.id(), START + 1));
    packet::encode_pong(&secret_of(1), &home, &ping_hash, START / 1000 - 1, None, &mut forged).unwrap();
    assert!(network.engines[0].handle(from.ip_bytes(), from.udp, forged.as_slice(), START + 2, &mut out, &mut events).is_ok());
    assert!(!network.engines[0].is_bonded(&victim.id(), START + 2));
    packet::encode_pong(&secret_of(1), &home, &ping_hash, START / 1000 + 20, None, &mut forged).unwrap();
    let late = START + Config::standard().request_timeout_ms;
    assert!(network.engines[0].handle(from.ip_bytes(), from.udp, forged.as_slice(), late, &mut out, &mut events).is_ok());
    assert!(!network.engines[0].is_bonded(&victim.id(), late));
    packet::encode_pong(&secret_of(0), &home, &ping_hash, START / 1000 + 20, None, &mut forged).unwrap();
    assert!(network.engines[0].handle(from.ip_bytes(), from.udp, forged.as_slice(), START + 3, &mut out, &mut events).is_ok());
    assert!(!network.engines[0].is_bonded(&victim.id(), START + 3));
    assert!(events.len() == 0);
    assert!(out.len() == 1);
    assert!(network.engines[0].handle(from.ip_bytes(), from.udp, forged.as_slice(), START + 4, &mut out, &mut events).is_ok());
    packet::encode_pong(&secret_of(1), &home, &ping_hash, START / 1000 + 20, None, &mut forged).unwrap();
    assert!(network.engines[0].handle(from.ip_bytes(), from.udp, forged.as_slice(), START + 5, &mut out, &mut events).is_ok());
    assert!(network.engines[0].is_bonded(&victim.id(), START + 5));
    assert!(events.len() == 1);
}

#[test]
fn queries_without_an_endpoint_proof_get_no_answer_and_expired_pings_get_no_pong() {
    let mut network = Network::new(3);
    network.ping(0, 1);
    network.settle();
    let stranger = network.endpoints[2];
    let mut datagram = Vec::new();
    let mut out = Vec::new();
    let mut events = Vec::new();
    let now = network.now;
    packet::encode_find_node(&secret_of(2), &[5u8; 64], now / 1000 + 20, &mut datagram).unwrap();
    assert!(network.engines[0].handle(stranger.ip_bytes(), stranger.udp, datagram.as_slice(), now, &mut out, &mut events).is_ok());
    packet::encode_enr_request(&secret_of(2), now / 1000 + 20, &mut datagram).unwrap();
    assert!(network.engines[0].handle(stranger.ip_bytes(), stranger.udp, datagram.as_slice(), now, &mut out, &mut events).is_ok());
    packet::encode_ping(&secret_of(2), &stranger, &network.endpoints[0], now / 1000 - 1, None, &mut datagram).unwrap();
    assert!(network.engines[0].handle(stranger.ip_bytes(), stranger.udp, datagram.as_slice(), now, &mut out, &mut events).is_ok());
    assert!(out.len() == 0);
    let friend = network.endpoints[1];
    packet::encode_find_node(&secret_of(1), &[5u8; 64], now / 1000 + 20, &mut datagram).unwrap();
    assert!(network.engines[0].handle(friend.ip_bytes(), friend.udp, datagram.as_slice(), now, &mut out, &mut events).is_ok());
    assert!(out.len() == 1);
    let answer = packet::decode(out[0].bytes.as_slice()).unwrap();
    let listed = collect(&answer.message);
    assert!(listed.len() == 1);
    assert!(listed[0] == network.node(1));
    packet::encode_ping(&secret_of(2), &stranger, &network.endpoints[0], now / 1000, Some(9), &mut datagram).unwrap();
    out.clear();
    assert!(network.engines[0].handle(stranger.ip_bytes(), stranger.udp, datagram.as_slice(), now, &mut out, &mut events).is_ok());
    assert!(out.len() == 2);
    let pong = packet::decode(out[0].bytes.as_slice()).unwrap();
    match pong.message {
        Message::Pong { to, ping_hash, expiration, enr_sequence } => {
            assert!(to == stranger);
            assert!(ping_hash.as_slice() == &datagram.as_slice()[0..32]);
            assert!(expiration == now / 1000 + 20);
            assert!(enr_sequence.is_none());
        }
        _ => panic!("the first reply to a ping was not a pong"),
    }
}

#[test]
fn an_unanswered_ping_evicts_the_node_from_the_table() {
    let mut network = Network::new(2);
    network.ping(0, 1);
    network.settle();
    assert!(network.engines[0].table().len() == 1);
    let later = network.now + Config::standard().revalidate_after_ms;
    let mut out = Vec::new();
    let mut events = Vec::new();
    network.engines[0].poll(later, &mut out, &mut events);
    assert!(out.len() == 1);
    assert!(out[0].to == network.endpoints[1]);
    network.engines[0].poll(later + Config::standard().request_timeout_ms, &mut out, &mut events);
    assert!(network.engines[0].table().len() == 0);
    assert!(!network.engines[0].is_bonded(&network.engines[1].local_id(), later + 2000));
    assert!(events.len() == 1);
    match events[0] {
        Event::Evicted(id) => assert!(id == network.engines[1].local_id()),
        _ => panic!("expected an eviction"),
    }
}

#[test]
fn records_are_served_to_bonded_peers_and_verified_on_receipt() {
    let mut network = Network::new(2);
    let mut record = Vec::new();
    let udp = [0x82u8, 0x76, 0x5f];
    enr::sign_record(&secret_of(1), 42, &[enr::Pair { key: b"udp", encoded_value: &udp }], &mut record).unwrap();
    network.engines[1].set_record(record.as_slice(), 42);
    network.ping(0, 1);
    network.settle();
    let mut out = Vec::new();
    let peer = network.engines[1].local_id();
    assert!(network.engines[0].request_record(&peer, network.now, &mut out));
    assert!(!network.engines[0].request_record(&peer, network.now, &mut out));
    assert!(!network.engines[0].request_record(&[1u8; 32], network.now, &mut out));
    network.enqueue(0, out);
    network.settle();
    let mut found = 0;
    let mut at = 0;
    while at < network.events[0].len() {
        match &network.events[0][at] {
            Event::Record { id, raw } => {
                assert!(*id == peer);
                assert!(raw.as_slice() == record.as_slice());
                found += 1;
            }
            _ => {}
        }
        at += 1;
    }
    assert!(found == 1);
}

#[test]
fn iterative_lookup_converges_on_the_globally_closest_nodes() {
    let count = 48;
    let mut network = Network::new(count);
    let mut index = 1;
    while index < count {
        network.ping(index, 0);
        index += 1;
    }
    network.settle();
    index = 0;
    while index < count {
        let own = network.node(index).key;
        network.lookup(index, own);
        network.settle();
        assert!(!network.engines[index].lookup_active());
        index += 1;
    }
    let seeker = 7;
    let target_key = secp256k1::public_key(&secret_of(4242)).unwrap();
    let target = keccak::keccak256_64(&target_key);
    network.lookup(seeker, target_key);
    assert!(network.engines[seeker].lookup_active());
    network.settle();
    assert!(!network.engines[seeker].lookup_active());
    let mut found = Vec::new();
    network.engines[seeker].lookup_closest(&mut found);
    assert!(found.len() == BUCKET_SIZE);
    let mut ranked: Vec<[u8; 32]> = Vec::new();
    index = 0;
    while index < count {
        if index != seeker {
            let id = network.engines[index].local_id();
            let mut slot = ranked.len();
            while slot > 0 && is_closer(&target, &id, &ranked[slot - 1]) {
                slot -= 1;
            }
            ranked.insert(slot, id);
        }
        index += 1;
    }
    let mut position = 0;
    while position < BUCKET_SIZE {
        assert!(found[position].id() == ranked[position]);
        position += 1;
    }
}

#[test]
fn an_engine_told_the_time_of_day_sends_and_judges_expiries_by_it() {
    let mut timing = Config::standard();
    timing.unix_ms_at_zero = 1_800_000_000_000;
    let endpoint = Endpoint::v4([10, 0, 0, 1], 30303, 30303);
    let mut told = Engine::new(secret_of(1), endpoint, timing).unwrap();
    let untold = Engine::new(secret_of(2), endpoint, Config::standard()).unwrap();
    let mut out = Vec::new();
    told.ping(&untold.local_node(), 5_000, &mut out);
    match packet::decode(out[0].bytes.as_slice()).unwrap().message {
        Message::Ping { expiration, .. } => assert_eq!(expiration, 1_800_000_025),
        _ => panic!(),
    }
    let mut events = Vec::new();
    for (expiration, answers) in [(1_800_000_004u64, 0usize), (1_800_000_005, 1)] {
        let mut ping = Vec::new();
        packet::encode_ping(&secret_of(2), &endpoint, &endpoint, expiration, None, &mut ping).unwrap();
        let mut out = Vec::new();
        told.handle(&[10, 0, 0, 2], 30303, ping.as_slice(), 5_000, &mut out, &mut events).unwrap();
        assert_eq!(out.len(), answers);
    }
}
