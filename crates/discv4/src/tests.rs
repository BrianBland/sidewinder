use crate::crawler::{Crawler, Datagram, Found, AGAIN_MS, MOST_PEERS, TIMEOUT_MS};
use crate::packet::{self, Endpoint, Message, Node, Outgoing};
use crate::vectors::{EIP8_PACKETS, EIP8_SENDER, GENERATED, REJECTED, REJECTED_SENDER};
use keyops::Native;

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

fn number(text: &str) -> u64 {
    text.parse().unwrap()
}

fn endpoint_in(text: &str) -> Option<Endpoint> {
    let fields: Vec<&str> = text.split('/').collect();
    Some(Endpoint { ip: unhex(fields[0]).try_into().ok()?, udp: fields[1].parse().unwrap(), tcp: fields[2].parse().unwrap() })
}

fn nodes_in(fields: &[&str]) -> Vec<Option<Node>> {
    fields.iter().map(|text| Some(Node { endpoint: endpoint_in(text)?, key: unhex64(text.split('/').nth(3).unwrap()) })).collect()
}

fn is_described(message: &Message, expected: &str) -> bool {
    let fields: Vec<&str> = expected.split(' ').collect();
    match message {
        Message::Ping { tcp, expiration } => fields[0] == "ping" && fields[2].ends_with(&format!("/{tcp}")) && number(fields[4]) == *expiration,
        Message::Pong { ping_hash, expiration } => fields[0] == "pong" && unhex32(fields[2]) == *ping_hash && number(fields[3]) == *expiration,
        Message::FindNode { target, expiration } => fields[0] == "findnode" && unhex64(fields[1]) == *target && number(fields[2]) == *expiration,
        Message::Neighbors { nodes, expiration } => {
            let listed: Vec<Node> = nodes_in(&fields[3..]).into_iter().flatten().collect();
            fields[0] == "neighbors" && number(fields[1]) == *expiration && *nodes == listed
        }
        Message::EnrRequest { expiration } => fields[0] == "enrrequest" && number(fields[1]) == *expiration,
        Message::EnrResponse { request_hash, record } => fields[0] == "enrresponse" && unhex32(fields[1]) == *request_hash && unhex(fields[2]) == *record,
    }
}

fn encoded_again(secret: &[u8; 32], expected: &str) -> Option<Vec<u8>> {
    let fields: Vec<&str> = expected.split(' ').collect();
    let encode = |message: Outgoing, expiration: &str, sequence: &str| {
        let sequence = sequence.parse().ok()?;
        Some(packet::encode_by::<Native>(secret, &message, number(expiration), sequence).unwrap().1)
    };
    match fields[0] {
        "ping" => encode(Outgoing::Ping { from: endpoint_in(fields[2])?, to: endpoint_in(fields[3])? }, fields[4], fields[5]),
        "pong" => encode(Outgoing::Pong { to: endpoint_in(fields[1])?, ping_hash: unhex32(fields[2]) }, fields[3], fields[4]),
        "findnode" => encode(Outgoing::FindNode { target: unhex64(fields[1]) }, fields[2], "0"),
        "neighbors" => encode(Outgoing::Neighbors { nodes: &nodes_in(&fields[3..]).into_iter().collect::<Option<Vec<Node>>>()? }, fields[1], "0"),
        "enrrequest" => encode(Outgoing::EnrRequest, fields[1], "0"),
        _ => encode(Outgoing::EnrResponse { request_hash: unhex32(fields[1]), record: &unhex(fields[2]) }, "0", "0"),
    }
}

#[test]
fn eip8_discovery_packets_are_accepted_with_forward_compatible_extras() {
    let sender = unhex64(EIP8_SENDER);
    let mut index = 0;
    while index < EIP8_PACKETS.len() {
        let (_, expected, raw) = EIP8_PACKETS[index];
        let datagram = unhex(raw);
        let decoded = packet::decode_by::<Native>(datagram.as_slice()).unwrap();
        assert!(decoded.sender == sender);
        assert!(decoded.hash.as_slice() == &datagram.as_slice()[0..32]);
        assert!(is_described(&decoded.message, expected));
        index += 1;
    }
}

#[test]
fn packets_match_the_python_oracle_in_both_directions() {
    let mut kinds = std::collections::BTreeSet::new();
    let mut index = 0;
    while index < GENERATED.len() {
        let (secret, sender, expected, raw) = GENERATED[index];
        let datagram = unhex(raw);
        let decoded = packet::decode_by::<Native>(datagram.as_slice()).unwrap();
        assert!(decoded.sender == unhex64(sender));
        assert!(is_described(&decoded.message, expected));
        if let Some(encoded) = encoded_again(&unhex32(secret), expected) {
            assert!(encoded == datagram);
            kinds.insert(expected.split(' ').next());
        }
        index += 1;
    }
    assert_eq!(kinds.len(), 5);
}

#[test]
fn a_ping_is_the_oracles_ping_with_our_sequence_after_it() {
    let fields_of = |datagram: &[u8]| rlp::decode_prefix(&datagram[97..], 1).unwrap().0.payload().to_vec();
    let pings = GENERATED.iter().filter(|row| row.2.starts_with("ping") && row.2.ends_with(" -"));
    let mut compared = 0;
    for (secret, _, expected, raw) in pings {
        let Some(encoded) = encoded_again(&unhex32(secret), &expected.replace(" -", " 5")) else { continue };
        assert_eq!(fields_of(&encoded), [fields_of(&unhex(raw)).as_slice(), &[5]].concat());
        compared += 1;
    }
    assert_eq!(compared, 1);
}

#[test]
fn malformed_packets_are_rejected() {
    let sender = unhex64(REJECTED_SENDER);
    let mut index = 0;
    while index < REJECTED.len() {
        let (expected, raw) = REJECTED[index];
        let datagram = unhex(raw);
        match packet::decode_by::<Native>(datagram.as_slice()) {
            Some(decoded) => assert!(expected == "Accepted" && decoded.sender == sender),
            None => assert!(expected != "Accepted"),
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
        assert!(packet::decode_by::<Native>(&datagram.as_slice()[0..length]).is_none());
        length += 1;
    }
    let mut position = 0;
    while position < datagram.len() {
        let mut mutated = datagram.clone();
        mutated[position] ^= 0x10;
        assert!(packet::decode_by::<Native>(mutated.as_slice()).is_none());
        let hash = keccak::keccak256(&mutated.as_slice()[32..]);
        mutated.as_mut_slice()[0..32].copy_from_slice(&hash);
        if position >= 32 {
            match packet::decode_by::<Native>(mutated.as_slice()) {
                Some(decoded) => assert!(decoded.sender != unhex64(sender)),
                None => {}
            }
        }
        position += 1;
    }
}

#[test]
fn oversized_neighbors_are_refused_by_the_encoder() {
    let nodes: Vec<Node> = (0..16).map(|index| Node { endpoint: endpoint_of(9), key: [index; 64] }).collect();
    assert!(packet::encode_by::<Native>(&[3; 32], &Outgoing::Neighbors { nodes: &nodes }, 1, 1).is_none());
    let (_, bytes) = packet::encode_by::<Native>(&[3; 32], &Outgoing::Neighbors { nodes: &nodes[..packet::MAX_NEIGHBORS_PER_PACKET] }, 1, 1).unwrap();
    assert!(bytes.len() <= packet::MAX_PACKET_BYTES);
    assert!(packet::encode_by::<Native>(&[0; 32], &Outgoing::EnrRequest, 1, 1).is_none());
}

fn sent_by(secret: usize, message: Outgoing, expiration: u64) -> Vec<u8> {
    packet::encode_by::<Native>(&secret_of(secret), &message, expiration, 9).unwrap().1
}

fn ping(from: usize, to: usize) -> Outgoing<'static> {
    Outgoing::Ping { from: endpoint_of(from), to: endpoint_of(to) }
}

fn secret_of(index: usize) -> [u8; 32] {
    keccak::keccak256(&[0x51u8, (index >> 8) as u8, index as u8, 0x77])
}

fn endpoint_of(index: usize) -> Endpoint {
    Endpoint { ip: [10, 0, (index >> 8) as u8, index as u8], udp: 30303, tcp: 30303 }
}

fn node_of(index: usize) -> Node {
    Node { endpoint: endpoint_of(index), key: secp256k1::public_key(&secret_of(index)).unwrap() }
}

fn record_of(index: usize) -> enr::Enr {
    enr::Enr::sign_by::<Native>(&secret_of(index), 42, &[(b"udp".as_slice(), [0x82u8, 0x76, 0x5f].as_slice())]).unwrap()
}

fn crawler(index: usize) -> Crawler {
    Crawler::new_by::<Native>(secret_of(index), endpoint_of(index), record_of(index), 0).unwrap()
}

struct Network {
    crawlers: Vec<Crawler>,
    found: Vec<Vec<Found>>,
    now: u64,
    delivered: usize,
}

impl Network {
    fn new(count: usize) -> Network {
        Network { crawlers: (0..count).map(crawler).collect(), found: (0..count).map(|_| Vec::new()).collect(), now: START, delivered: 0 }
    }

    fn step(&mut self, wanted: Option<&[u8; 64]>) {
        for from in 0..self.crawlers.len() {
            self.crawlers[from].poll_by::<Native>(wanted, self.now);
            for datagram in self.crawlers[from].take_datagrams() {
                if let Some(to) = (0..self.crawlers.len()).find(|index| endpoint_of(*index).ip == datagram.to.ip) {
                    let source = endpoint_of(from);
                    assert!(self.crawlers[to].handle_by::<Native>((source.ip, source.udp), &datagram.bytes, self.now));
                    self.delivered += 1;
                }
            }
            let found = self.crawlers[from].take_found();
            self.found[from].extend(found);
        }
        self.now += 10;
    }

    fn settle(&mut self, wanted: Option<&[u8; 64]>) {
        for _ in 0..400 {
            self.step(wanted);
        }
    }

    fn hand(&mut self, to: usize, from: usize, datagram: &[u8], now: u64) -> Vec<Datagram> {
        let source = endpoint_of(from);
        assert!(self.crawlers[to].handle_by::<Native>((source.ip, source.udp), datagram, now));
        self.crawlers[to].take_datagrams()
    }
}

#[test]
fn a_ping_exchange_proves_both_endpoints_for_a_day() {
    let mut network = Network::new(2);
    network.crawlers[0].add(&node_of(1));
    network.settle(None);
    let now = network.now;
    assert_eq!((network.crawlers[0].proved(now), network.crawlers[1].proved(now)), (1, 1));
    assert_eq!(network.delivered, 4);
    assert_eq!(network.crawlers[0].proved(now + 86_400_000), 0);
}

#[test]
fn a_node_is_found_at_the_tcp_port_its_own_ping_names() {
    let mut network = Network::new(2);
    let told = Node { endpoint: Endpoint { tcp: 9, ..endpoint_of(1) }, ..node_of(1) };
    network.crawlers[0].add(&told);
    network.settle(Some(&[7; 64]));
    assert_eq!(network.found[0][0].node, node_of(1));
}

#[test]
fn a_crawl_from_one_node_finds_the_records_of_all() {
    let count = 24;
    let mut network = Network::new(count);
    for index in 1..count {
        network.crawlers[index].add(&node_of(0));
    }
    network.settle(None);
    for target in 0..8u8 {
        network.settle(Some(&[target; 64]));
        network.now += AGAIN_MS;
    }
    let known: Vec<(Node, enr::Enr)> = (0..count).map(|index| (node_of(index), record_of(index))).collect();
    for (index, found) in network.found.iter().enumerate() {
        for one in found {
            let other = (0..count).find(|other| known[*other].0 == one.node).unwrap();
            assert_ne!(other, index);
            assert_eq!(one.record.raw(), known[other].1.raw());
        }
    }
    let met: std::collections::BTreeSet<[u8; 32]> = network.found[7].iter().map(|found| found.node.id()).collect();
    assert_eq!(met.len(), count - 1);
}

#[test]
fn forged_expired_and_late_pongs_prove_nothing() {
    let mut network = Network::new(1);
    network.crawlers[0].add(&node_of(1));
    network.crawlers[0].poll_by::<Native>(None, START);
    let sent = network.crawlers[0].take_datagrams();
    let ping_hash = packet::decode_by::<Native>(&sent[0].bytes).unwrap().hash;
    let good = START / 1000 + 20;
    let pong = |secret: usize, hash: &[u8; 32], expiration: u64| sent_by(secret, Outgoing::Pong { to: endpoint_of(0), ping_hash: *hash }, expiration);
    for (from, datagram, at) in [
        (1, pong(1, &[7; 32], good), START + 1),
        (1, pong(1, &ping_hash, START / 1000 - 1), START + 2),
        (1, pong(1, &ping_hash, good), START + TIMEOUT_MS),
        (2, pong(2, &ping_hash, good), START + 3),
    ] {
        assert!(network.hand(0, from, &datagram, at).is_empty());
        assert_eq!(network.crawlers[0].proved(at), 0);
    }
    network.hand(0, 1, &pong(1, &ping_hash, good), START + 5);
    assert_eq!(network.crawlers[0].proved(START + 5), 1);
}

#[test]
fn queries_without_an_endpoint_proof_get_no_answer_and_expired_pings_get_no_pong() {
    let mut network = Network::new(2);
    network.crawlers[0].add(&node_of(1));
    network.settle(None);
    let now = network.now;
    let good = now / 1000 + 20;
    let find = |secret| sent_by(secret, Outgoing::FindNode { target: [5; 64] }, good);
    let ask = |secret| sent_by(secret, Outgoing::EnrRequest, good);
    for datagram in [find(2), ask(2), sent_by(2, ping(2, 0), now / 1000 - 1)] {
        assert!(network.hand(0, 2, &datagram, now).is_empty());
    }
    let answers = network.hand(0, 1, &find(1), now);
    assert_eq!(answers.len(), 1);
    let Message::Neighbors { nodes, .. } = packet::decode_by::<Native>(&answers[0].bytes).unwrap().message else { panic!() };
    assert_eq!(nodes, [node_of(1)]);
    assert_eq!(network.hand(0, 1, &ask(1), now).len(), 1);
    let ping = sent_by(2, ping(2, 0), now / 1000);
    let answers = network.hand(0, 2, &ping, now);
    assert_eq!((answers.len(), answers[0].to), (1, endpoint_of(2)));
    match packet::decode_by::<Native>(&answers[0].bytes).unwrap().message {
        Message::Pong { ping_hash, expiration } => assert_eq!((ping_hash.as_slice(), expiration), (&ping[..32], good)),
        _ => panic!("the reply to a ping was not a pong"),
    }
}

#[test]
fn a_peer_that_moves_must_prove_its_new_address() {
    let mut network = Network::new(2);
    network.crawlers[0].add(&node_of(1));
    network.settle(None);
    let now = network.now;
    let ping = sent_by(1, ping(5, 0), now / 1000 + 20);
    assert_eq!(network.hand(0, 5, &ping, now)[0].to, endpoint_of(5));
    assert_eq!(network.crawlers[0].proved(now), 0);
}

#[test]
fn an_unanswered_ping_ends_the_proof_and_the_node_can_be_added_again() {
    let mut network = Network::new(2);
    network.crawlers[0].add(&node_of(1));
    network.settle(Some(&[3; 64]));
    let later = network.now + AGAIN_MS;
    network.crawlers[0].poll_by::<Native>(None, later);
    let sent = network.crawlers[0].take_datagrams();
    assert_eq!((sent.len(), sent[0].to), (1, endpoint_of(1)));
    network.crawlers[0].poll_by::<Native>(None, later + TIMEOUT_MS);
    assert_eq!(network.crawlers[0].proved(later + TIMEOUT_MS), 0);
    assert!(network.crawlers[0].take_datagrams().is_empty());
    network.crawlers[0].add(&node_of(1));
    network.crawlers[0].poll_by::<Native>(None, later + TIMEOUT_MS);
    assert_eq!(network.crawlers[0].take_datagrams().len(), 1);
}

#[test]
fn strangers_fill_half_the_list_and_offered_nodes_take_the_place_of_dead_and_finished_ones() {
    let mut one = crawler(0);
    let mut key = [0u8; 64];
    for index in 0..MOST_PEERS + 9 {
        key[..8].copy_from_slice(&(index as u64).to_be_bytes());
        one.add(&Node { endpoint: endpoint_of(1), key });
    }
    assert_eq!(one.len(), MOST_PEERS);
    one.poll_by::<Native>(None, START);
    assert_eq!(one.take_datagrams().len(), 32);
    one.poll_by::<Native>(None, START + TIMEOUT_MS);
    one.add(&node_of(3));
    assert_eq!(one.len(), MOST_PEERS);
    let mut other = crawler(0);
    for index in 0..MOST_PEERS / 2 + 5 {
        assert!(other.handle_by::<Native>(([10, 0, 0, 1], 30303), &sent_by(index + 10, ping(1, 0), START / 1000), START));
    }
    assert_eq!((other.len(), other.take_datagrams().len()), (MOST_PEERS / 2, MOST_PEERS / 2 + 5));
}

#[test]
fn a_crawler_told_the_time_of_day_sends_and_judges_expiries_by_it() {
    let mut told = Crawler::new_by::<Native>(secret_of(1), endpoint_of(1), record_of(1), 1_800_000_000_000).unwrap();
    told.add(&node_of(2));
    told.poll_by::<Native>(None, 5_000);
    match packet::decode_by::<Native>(&told.take_datagrams()[0].bytes).unwrap().message {
        Message::Ping { expiration, .. } => assert_eq!(expiration, 1_800_000_025),
        _ => panic!(),
    }
    for (expiration, answers) in [(1_800_000_004u64, 0usize), (1_800_000_005, 1)] {
        assert!(told.handle_by::<Native>(([10, 0, 0, 2], 30303), &sent_by(2, ping(2, 1), expiration), 5_000));
        assert_eq!(told.take_datagrams().len(), answers);
    }
}
