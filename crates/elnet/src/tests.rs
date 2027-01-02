use crate::blocks::{Block, Fate, Floor, Target};
use crate::chain::{self, Fault};
use crate::dials::{Dials, Origin, Place, Reach};
use crate::node::{DropReason, Event, Node, Reply, FIRST_RELAYED_ID};
use crate::serve::{self, Cost, Limits};
use crate::vectors::BLOCKS;
use crate::Config;
use ethwire::message;

const DEADLINE_MS: u64 = 30_000;

#[derive(Clone)]
struct Stored {
    number: u64,
    hash: [u8; 32],
    header: Vec<u8>,
    body: Vec<u8>,
}

struct Server {
    node: Node,
    blocks: Vec<Stored>,
    mute: bool,
}

fn unhex(text: &[u8]) -> Vec<u8> {
    hex::decode(text).unwrap()
}

fn hash_of(text: &str) -> [u8; 32] {
    let bytes = unhex(text.as_bytes());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(bytes.as_slice());
    hash
}

fn honest() -> Vec<Stored> {
    BLOCKS.iter().map(|block| Stored { number: block.number, hash: hash_of(block.hash), header: unhex(block.header), body: unhex(block.body) }).collect()
}

fn invented(from: usize) -> Vec<Stored> {
    let mut blocks = honest();
    for index in from..blocks.len() {
        if index > from {
            let parent = blocks[index - 1].hash;
            blocks[index].header[4..36].copy_from_slice(&parent);
        }
        blocks[index].header[100] ^= 0x01;
        blocks[index].hash = keccak::keccak256(blocks[index].header.as_slice());
    }
    blocks
}

fn first_number() -> u64 {
    BLOCKS[0].number
}

fn last_number() -> u64 {
    BLOCKS[BLOCKS.len() - 1].number
}

fn last_hash() -> [u8; 32] {
    hash_of(BLOCKS[BLOCKS.len() - 1].hash)
}

fn everything() -> (Target, Floor) {
    (Target { hash: last_hash(), number: Some(last_number()) }, Floor::Count(BLOCKS.len() as u64))
}

fn config(tag: u8) -> Config {
    let mut config = Config::base_mainnet(&[tag; 32], &[tag ^ 0x5a; 32]);
    config.bind_ip = [127, 0, 0, 1];
    config.tcp_port = Some(0);
    config.status_wait_ms = 400;
    config
}

fn server_config(tag: u8, ip: [u8; 4]) -> Config {
    let mut config = config(tag);
    config.bind_ip = ip;
    config.serve = Some(Limits::of(1_000, 1));
    config.earliest = first_number();
    config.head_number = last_number();
    config.head_hash = last_hash();
    config.head_timestamp = types::decode_header(unhex(BLOCKS[BLOCKS.len() - 1].header).as_slice()).unwrap().timestamp;
    config
}

fn holding(node: Node, blocks: Vec<Stored>) -> Server {
    Server { node, blocks, mute: false }
}

fn server_at(tag: u8, range: u8, blocks: Vec<Stored>) -> Server {
    holding(Node::new(server_config(tag, [127, range, 0, 1])).unwrap(), blocks)
}

impl Server {
    fn answer(&self, ask: &serve::Ask) -> Vec<u8> {
        let mut out = Vec::new();
        let mut items: Vec<&[u8]> = Vec::new();
        match ask.kind {
            serve::Kind::Headers => {
                let request = message::decode_get_block_headers(&ask.data).unwrap();
                let first = self.blocks.iter().position(|block| match request.start {
                    message::BlockId::Hash(hash) => block.hash == hash,
                    message::BlockId::Number(number) => block.number == number,
                });
                if let Some(first) = first {
                    items.extend(self.blocks[..=first].iter().rev().take(request.limit as usize).map(|block| block.header.as_slice()));
                }
                message::encode_response(request.request_id, &items, &mut out);
            }
            serve::Kind::Bodies => {
                let mut request = message::decode_hash_request(&ask.data).unwrap();
                while let Some(Ok(hash)) = request.hashes.next() {
                    items.extend(self.blocks.iter().filter(|block| block.hash == hash).map(|block| block.body.as_slice()));
                }
                message::encode_response(request.request_id, &items, &mut out);
            }
            _ => {
                let id = serve::request_id(ask.kind, ask.version, &ask.data).unwrap();
                serve::empty_reply(ask.kind, ask.version, id, &mut out);
            }
        }
        out
    }

    fn step(&mut self) {
        self.node.poll(0).unwrap();
        let _ = self.node.take_events();
        for ask in self.node.take_asks() {
            if !self.mute {
                let mut packed = Vec::new();
                serve::pack_literal(&self.answer(&ask), &mut packed);
                self.node.answer(ask.peer, ask.ticket, &packed, Cost { reads: 0, micros: 0 });
            }
        }
    }
}

fn connect(client: &mut Node, server: &Server) {
    let ip = server.node.peers().first().map_or([127, 0, 0, 1], |peer| peer.ip);
    assert!(client.add_peer(server.node.public_key(), ip, server.node.tcp_port()));
}

fn connect_at(client: &mut Node, server: &Server, ip: [u8; 4]) {
    assert!(client.add_peer(server.node.public_key(), ip, server.node.tcp_port()));
}

fn now() -> u64 {
    sys::time::monotonic_nanos() / 1_000_000
}

#[derive(Default)]
struct Seen {
    ready: usize,
    faults: Vec<Fault>,
    reasons: Vec<DropReason>,
    versions: Vec<u64>,
    blocks: Vec<Block>,
}

fn seen() -> Seen {
    Seen::default()
}

fn step(client: &mut Node, servers: &mut Vec<Server>, seen: &mut Seen) {
    for server in servers.iter_mut() {
        server.step();
    }
    client.poll(1).unwrap();
    for event in client.take_events() {
        match event {
            Event::Ready { .. } => seen.ready += 1,
            Event::Hello { version, .. } => seen.versions.push(version),
            Event::Dropped { reason, .. } => {
                seen.reasons.push(reason);
                if let DropReason::Fault(fault) = reason {
                    seen.faults.push(fault);
                }
            }
            Event::Status { .. } | Event::Discovered { .. } => {}
        }
    }
    seen.blocks.extend(client.take_blocks());
}

fn run_until(client: &mut Node, servers: &mut Vec<Server>, seen: &mut Seen, met: impl Fn(&Node, &Seen) -> bool) {
    let start = now();
    while !met(client, seen) {
        assert!(now() - start < DEADLINE_MS);
        step(client, servers, seen);
    }
}

fn run_for(client: &mut Node, servers: &mut Vec<Server>, seen: &mut Seen, millis: u64) {
    let start = now();
    while now() - start < millis {
        step(client, servers, seen);
    }
}

fn run_until_done(client: &mut Node, servers: &mut Vec<Server>, seen: &mut Seen) {
    run_until(client, servers, seen, |client, _| client.fate() == Fate::Done);
}

fn run_until_ready(client: &mut Node, servers: &mut Vec<Server>, seen: &mut Seen, ready: usize) {
    run_until(client, servers, seen, |_, seen| seen.ready >= ready);
}

fn assert_blocks_match(blocks: &[Block]) {
    assert_eq!(blocks.len(), BLOCKS.len());
    for (block, made) in blocks.iter().zip(honest()) {
        assert!(block.number == made.number && block.hash == made.hash && block.header == made.header && block.body == made.body);
    }
}

#[test]
fn vectors_pass_validation_against_rpc_hashes() {
    let mut parent: Option<[u8; 32]> = None;
    for (block, vector) in honest().iter().zip(BLOCKS) {
        let info = chain::read_header(&block.header).unwrap();
        assert!(info.hash == block.hash && info.number == block.number && parent.is_none_or(|parent| parent == info.parent));
        parent = Some(info.hash);
        let body = chain::read_body(&rlp::decode_exact(&block.body).unwrap()).unwrap();
        assert!(body.transactions == info.roots.transactions && body.ommers == info.roots.ommers);
        let receipts = unhex(vector.receipts);
        let encodings = chain::encode_receipts(&rlp::decode_exact(&receipts).unwrap()).unwrap();
        assert!(encodings.root == info.roots.receipts && encodings.compact == receipts);
    }
}

#[test]
fn old_deposit_receipts_carry_a_nonce_the_root_leaves_out() {
    let receipt = types::Receipt { type_byte: 0x7e, success: true, cumulative_gas_used: 46913, logs: &[], deposit_nonce: Some(5), deposit_receipt_version: None };
    let mut leaf: Vec<u8> = Vec::new();
    receipt.encode_for_root(&mut leaf);
    let root = types::ordered_trie_root(&[leaf.as_slice()]);
    let wire = |trailing: &[u64]| {
        let mut list: Vec<u8> = Vec::new();
        let block = rlp::begin_list(&mut list);
        let fields = rlp::begin_list(&mut list);
        rlp::encode_u64(&mut list, 0x7e);
        rlp::encode_u64(&mut list, 1);
        rlp::encode_u64(&mut list, 46913);
        let logs = rlp::begin_list(&mut list);
        rlp::end_list(&mut list, logs);
        let mut index: usize = 0;
        while index < trailing.len() {
            rlp::encode_u64(&mut list, trailing[index]);
            index += 1;
        }
        rlp::end_list(&mut list, fields);
        rlp::end_list(&mut list, block);
        list
    };
    let root_of = |bytes: &[u8]| chain::encode_receipts(&rlp::decode_exact(bytes).unwrap()).unwrap();
    let noted = root_of(wire(&[5]).as_slice());
    assert!(noted.compact == wire(&[5]) && noted.root == root);
    assert!(root_of(wire(&[]).as_slice()).root == root);
    assert!(root_of(wire(&[5, 1]).as_slice()).root != root);
}

#[test]
fn a_thread_that_attends_the_node_brings_blocks_until_they_fill_the_room() {
    let mut servers = vec![server_at(41, 0, honest())];
    let mut client = Node::new(config(42)).unwrap();
    connect(&mut client, &servers[0]);
    let (target, floor) = everything();
    client.start_fetch(target, floor);
    let mut attend_for = |client: &mut Node, millis: u64, room: usize| {
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let line = scope.spawn(|| client.attend(&done, room));
            let start = now();
            while now() - start < millis {
                servers[0].step();
                std::thread::yield_now();
            }
            done.store(true, std::sync::atomic::Ordering::Release);
            let (blocks, failed) = line.join().unwrap();
            assert!(failed.is_none());
            blocks
        })
    };
    let mut blocks = attend_for(&mut client, 500, 0);
    assert!(blocks.is_empty());
    client.set_emit_ceiling(u64::MAX);
    let start = now();
    while blocks.len() < BLOCKS.len() {
        assert!(now() - start < DEADLINE_MS);
        blocks.extend(attend_for(&mut client, 20, usize::MAX));
    }
    assert!(client.fate() == Fate::Done);
    assert_blocks_match(&blocks);
}

#[test]
fn a_fetch_over_loopback_adopts_the_fork_id_of_the_peer() {
    let mut servers = vec![server_at(1, 0, honest())];
    let mut client = Node::new(config(2)).unwrap();
    connect(&mut client, &servers[0]);
    let (target, floor) = everything();
    client.start_fetch(target, floor);
    let mut seen = seen();
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(seen.versions == [message::ETH69] && seen.reasons.is_empty());
    let theirs = client.peers()[0].status.unwrap();
    assert!(theirs.fork_id != config(2).fork_id() && theirs.earliest_block == first_number() && theirs.latest_block == last_number());
    assert_eq!(servers[0].node.peers()[0].status.unwrap().fork_id, theirs.fork_id);
}

#[test]
fn an_ethereum_node_turns_a_peer_of_another_fork_away() {
    let mut servers = vec![holding(Node::new(ethereum_config(5, true)).unwrap(), Vec::new())];
    let mut settings = ethereum_config(6, true);
    settings.time_forks[0] += 1;
    let mut client = Node::new(settings).unwrap();
    connect(&mut client, &servers[0]);
    let mut seen = seen();
    run_until(&mut client, &mut servers, &mut seen, |_, seen| !seen.reasons.is_empty());
    assert!(seen.reasons[0] == DropReason::BadStatus && seen.ready == 0);
}

#[test]
fn tampered_peers_are_dropped_and_the_range_completes() {
    let mut bad_body = honest();
    let middle = bad_body[4].body.len() / 2;
    bad_body[4].body[middle] ^= 0x01;
    let mut bad_header = honest();
    let last = bad_header[9].header.len() - 1;
    bad_header[9].header[last] ^= 0x01;
    let mut servers = vec![server_at(7, 1, bad_body), server_at(9, 2, bad_header), server_at(10, 3, honest())];
    let mut client = Node::new(config(11)).unwrap();
    let (target, floor) = everything();
    client.start_fetch(target, floor);
    let mut seen = seen();
    connect_at(&mut client, &servers[1], [127, 2, 0, 1]);
    run_until(&mut client, &mut servers, &mut seen, |_, seen| seen.faults.len() == 1);
    assert_eq!(seen.faults[0], Fault::Header);
    connect_at(&mut client, &servers[0], [127, 1, 0, 1]);
    run_until(&mut client, &mut servers, &mut seen, |_, seen| seen.faults.len() == 2);
    assert!(seen.faults[1] == Fault::Body || seen.faults[1] == Fault::Malformed);
    assert!(client.fate() == Fate::Going && seen.blocks.len() <= 4);
    connect_at(&mut client, &servers[2], [127, 3, 0, 1]);
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert_eq!(seen.faults.len(), 2);
    assert_eq!(client.range_of_supplier(seen.blocks[0].supplier), Some([127, 1]));
}

#[test]
fn a_range_completes_with_silent_and_incomplete_peers() {
    let gaps: Vec<Stored> = honest().into_iter().enumerate().filter(|(index, _)| index % 3 != 1).map(|(_, block)| block).collect();
    let mut servers = vec![server_at(15, 1, honest()), server_at(14, 2, gaps), server_at(16, 3, honest())];
    servers[0].mute = true;
    let mut client = Node::new(config(17)).unwrap();
    for (server, range) in servers.iter().zip(1..) {
        connect_at(&mut client, server, [127, range, 0, 1]);
    }
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 3);
    for _ in 0..3 {
        let (target, floor) = everything();
        client.start_fetch(target, floor);
        seen.blocks.clear();
        run_until_done(&mut client, &mut servers, &mut seen);
        assert!(seen.blocks.iter().zip(honest()).all(|(block, made)| block.hash == made.hash));
    }
    assert_eq!(client.stats().lost, 0);
}

#[test]
fn the_fork_id_of_base_sepolia_matches_that_of_a_live_peer() {
    let mut settings = Config::base_sepolia(&[5u8; 32], &[6u8; 32]);
    settings.head_number = 73_630_523;
    settings.head_timestamp = 1_797_647_000;
    let found = settings.fork_id();
    assert!(found.hash == [0xc6, 0x75, 0x7f, 0x44] && found.next == 0);
    settings.head_timestamp = 1_792_605_599;
    let before = settings.fork_id();
    assert!(before.hash != found.hash && before.next == 1_792_605_600);
}

#[test]
fn blocks_stop_at_the_ceiling_and_go_on_when_it_is_raised() {
    let mut servers = vec![server_at(9, 0, honest())];
    let mut client = Node::new(config(10)).unwrap();
    client.set_emit_ceiling(first_number() + 1);
    connect(&mut client, &servers[0]);
    let (target, floor) = everything();
    client.start_fetch(target, floor);
    let mut seen = seen();
    run_until(&mut client, &mut servers, &mut seen, |_, seen| seen.blocks.len() == 2);
    run_for(&mut client, &mut servers, &mut seen, 100);
    assert!(seen.blocks.len() == 2 && seen.blocks[1].number == first_number() + 1 && client.fate() == Fate::Going);
    client.set_emit_ceiling(u64::MAX);
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
}

#[test]
fn a_banned_supplier_is_dropped_and_not_dialed_again() {
    let blocks = invented(0);
    let top = blocks[blocks.len() - 1].clone();
    let mut servers = vec![server_at(25, 1, blocks)];
    let mut client = Node::new(config(26)).unwrap();
    connect_at(&mut client, &servers[0], [127, 1, 0, 1]);
    client.start_fetch(Target { hash: top.hash, number: Some(top.number) }, Floor::Count(3));
    let mut seen = seen();
    run_until_done(&mut client, &mut servers, &mut seen);
    assert!(client.ban(seen.blocks[0].supplier) && !client.ban(987_654));
    run_for(&mut client, &mut servers, &mut seen, 100);
    assert!(seen.reasons == [DropReason::Banned] && client.stats().dials == 1 && client.stats().bans == 1);
}

fn place(tag: u8, ip: [u8; 4]) -> Place {
    Place { key: [tag; 64], ip, port: 30303 }
}

#[test]
fn a_node_without_peers_calls_back_one_it_sent_away_but_none_it_banned() {
    let mut dials = Dials::new([0; 64]);
    let one = place(1, [10, 1, 0, 1]);
    assert!(dials.add(one, Origin::Found, 0) && !dials.add(one, Origin::Given, 0) && !dials.add(place(0, [1; 4]), Origin::Given, 0));
    assert!(dials.is_due(0, false, 0));
    dials.begin(0, 0);
    dials.hold(0);
    assert!(!dials.is_due(0, true, 1 << 40));
    dials.meet(Some(0), 77, one);
    assert!(dials.who(77).is_some_and(|place| place.ip == one.ip) && dials.who(78).is_none());
    dials.let_go(0, DropReason::Useless, true, 1_000);
    assert!(!dials.is_due(0, false, 500_000) && !dials.is_due(0, true, 20_999) && dials.is_due(0, true, 21_000) && dials.is_due(0, false, 601_000));
    dials.ban(&one.key, one.ip, Reach::Key, 1_000);
    assert!(!dials.is_due(0, true, 3_600_999) && dials.is_due(0, false, 3_601_000));
}

#[test]
fn a_peer_that_does_not_answer_is_dialed_less_often_and_a_given_one_never_seldom() {
    let mut dials = Dials::new([0; 64]);
    dials.add(place(1, [10, 1, 0, 1]), Origin::Found, 0);
    dials.add(place(2, [10, 2, 0, 1]), Origin::Given, 0);
    for index in 0..2 {
        for _ in 0..40 {
            dials.begin(index, 0);
            dials.hold(index);
            dials.let_go(index, DropReason::ConnectFailed(111), false, 5);
        }
    }
    assert!(!dials.is_due(0, true, 319_999) && dials.is_due(0, true, 320_000));
    assert!(!dials.is_due(1, true, 59_999) && dials.is_due(1, true, 60_000));
}

#[test]
fn an_address_never_tried_is_dialed_before_one_that_did_not_answer_and_none_in_a_crowded_range() {
    let mut dials = Dials::new([0; 64]);
    for number in 1..=3 {
        dials.add(place(number, [10, number, 0, 1]), Origin::Found, 0);
    }
    for index in 0..2 {
        dials.begin(index, 0);
    }
    let next = |dials: &Dials, crowded: &[[u8; 2]], now| dials.next(crowded, false, now).map(|(index, place)| (index, place.ip[1]));
    assert_eq!(next(&dials, &[], 20_000), Some((2, 3)));
    assert_eq!(next(&dials, &[[10, 3]], 20_000), Some((0, 1)));
    dials.begin(2, 20_000);
    assert_eq!(next(&dials, &[], 20_000), Some((0, 1)));
    assert_eq!(next(&dials, &[], 19_999), None);
}

#[test]
fn a_fault_keeps_the_key_away_and_a_lie_the_address_too() {
    let mut dials = Dials::new([0; 64]);
    dials.ban(&[1; 64], [10, 0, 0, 1], Reach::Key, 0);
    dials.ban(&[2; 64], [10, 0, 0, 2], Reach::Address, 0);
    dials.ban(&[4; 64], [127, 0, 0, 1], Reach::Address, 0);
    assert!(dials.is_banned(&[1; 64], [10, 0, 0, 9], 5) && !dials.is_banned(&[3; 64], [10, 0, 0, 1], 5));
    assert!(dials.is_banned(&[2; 64], [10, 0, 0, 9], 5) && dials.is_banned(&[3; 64], [10, 0, 0, 2], 5));
    assert!(!dials.is_banned(&[3; 64], [127, 0, 0, 1], 5) && !dials.is_banned(&[1; 64], [10, 0, 0, 1], 3_600_000));
    assert!(!dials.add(place(1, [10, 9, 0, 1]), Origin::Found, 5) && dials.add(place(1, [10, 9, 0, 1]), Origin::Given, 5));
}

#[test]
fn a_flood_of_records_leaves_room_for_other_ranges() {
    let mut client = Node::new(config(50)).unwrap();
    for count in 0..20_000u32 {
        let mut key = [7u8; 64];
        key[0..4].copy_from_slice(&count.to_be_bytes());
        let ip = if count >= 10_000 { [(count >> 8) as u8 | 1, count as u8, 3, 4] } else { [66, 66, (count >> 8) as u8, count as u8] };
        client.offer(&key, ip, 30303);
        if count == 9_999 {
            assert_eq!(client.stats().candidates, 64);
        }
    }
    assert!(client.stats().candidates <= 4096);
    assert!(client.add_peer(&[8u8; 64], [127, 0, 0, 1], 9));
}

#[test]
fn one_turn_starts_no_more_dials_than_the_limit() {
    let server = Node::new(config(0x41)).unwrap();
    for (most, dials) in [(25, 25), (200, 64)] {
        let mut node = Node::new(Config { max_peers: most, ..config(0x52) }).unwrap();
        for tag in 1..100u8 {
            assert!(node.add_peer(&[tag; 64], [127, 0, 0, 1], server.tcp_port()));
        }
        node.poll(0).unwrap();
        assert_eq!((node.stats().dials, node.peers().len()), (dials, dials as usize));
    }
}

#[test]
fn one_boastful_range_does_not_set_the_tip() {
    let mut servers = Vec::new();
    for host in 1..3u8 {
        let mut boastful = server_config(28 + host, [127, 2, 0, host]);
        boastful.head_number = u64::MAX - 1;
        servers.push(holding(Node::new(boastful).unwrap(), Vec::new()));
    }
    servers.push(server_at(31, 1, honest()));
    let mut client = Node::new(config(32)).unwrap();
    connect_at(&mut client, &servers[0], [127, 2, 0, 1]);
    connect_at(&mut client, &servers[1], [127, 2, 0, 2]);
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 2);
    assert_eq!(client.peer_latest(), u64::MAX - 1);
    connect_at(&mut client, &servers[2], [127, 1, 0, 1]);
    run_until_ready(&mut client, &mut servers, &mut seen, 3);
    assert_eq!(client.peer_latest(), last_number());
    client.start_vote(last_number() + 1000);
    run_until(&mut client, &mut servers, &mut seen, |client, _| client.stats().ready == 1);
    assert!(client.vote().is_none() && !client.vote_open());
    assert_eq!(client.peer_latest(), last_number());
}

#[test]
fn a_vote_counts_address_ranges_and_not_peers() {
    let mut servers = Vec::new();
    let mut client = Node::new(config(40)).unwrap();
    for index in 0..5u8 {
        let (ip, blocks) = if index < 3 { ([127, 9, 0, index + 1], invented(5)) } else { ([127, index, 0, 1], honest()) };
        servers.push(holding(Node::new(server_config(41 + index, ip)).unwrap(), blocks));
        connect_at(&mut client, &servers[index as usize], ip);
    }
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 5);
    client.start_vote(last_number());
    assert!(client.vote_open());
    run_until(&mut client, &mut servers, &mut seen, |client, _| !client.vote_open());
    let outcome = client.vote().unwrap();
    assert!(outcome.hash == last_hash() && outcome.ranges == 2 && outcome.voters == 3);
    let (target, floor) = everything();
    client.start_fetch(target, floor);
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(client.stats().ready == 5 && client.stats().lost == 0);
}

#[test]
fn peers_without_the_blocks_we_need_make_room_for_one_that_has_them() {
    let mut servers = Vec::new();
    for tag in 71..76u8 {
        let mut settings = server_config(tag, [127, tag, 0, 1]);
        settings.earliest = last_number();
        servers.push(holding(Node::new(settings).unwrap(), honest().split_off(BLOCKS.len() - 1)));
    }
    servers.push(server_at(76, 76, honest()));
    let mut settings = config(77);
    settings.target_peers = 1;
    settings.max_peers = 5;
    let mut client = Node::new(settings).unwrap();
    for (server, tag) in servers.iter().zip(71..) {
        connect_at(&mut client, server, [127, tag, 0, 1]);
    }
    let floor = Floor::Known { hashes: [chain::read_header(&honest()[0].header).unwrap().parent].into_iter().collect(), lowest: first_number() };
    client.start_fetch(everything().0, floor);
    let mut seen = seen();
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(seen.faults.is_empty() && seen.reasons.contains(&DropReason::Useless));
}

fn ethereum_config(tag: u8, sepolia: bool) -> Config {
    let (secret, seed) = ([tag; 32], [tag ^ 0x5a; 32]);
    let mut config = if sepolia { Config::sepolia(&secret, &seed, 1_800_000_000) } else { Config::hoodi(&secret, &seed, 1_800_000_000) };
    config.bind_ip = [127, 0, 0, 1];
    config.tcp_port = Some(0);
    config.status_wait_ms = 400;
    config
}

fn relayed(client: &mut Node, servers: &mut Vec<Server>, seen: &mut Seen) -> Reply {
    let start = now();
    loop {
        assert!(now() - start < DEADLINE_MS);
        step(client, servers, seen);
        if let Some(reply) = client.take_replies().pop() {
            return reply;
        }
    }
}

#[test]
fn eth_and_snap_share_a_connection_and_relayed_answers_come_back() {
    let mut settings = ethereum_config(0x31, false);
    settings.serve = Some(Limits::of(1_000, 1));
    let mut servers = vec![holding(Node::new(settings).unwrap(), honest())];
    let mut settings = ethereum_config(0x32, false);
    settings.relay = true;
    settings.snap = crate::config::Snap::Required;
    let mut client = Node::new(settings).unwrap();
    connect(&mut client, &servers[0]);
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 1);
    let peer = client.peers()[0];
    assert_eq!((peer.version, peer.snap), (71, 2));

    let first = FIRST_RELAYED_ID + 5;
    let mut payload: Vec<u8> = Vec::new();
    snap::message::encode_get_account_range(&snap::message::GetAccountRange { request_id: first, root: [1u8; 32], origin: [0u8; 32], limit: [0xffu8; 32], bytes: 1000 }, &mut payload);
    assert!(client.request(peer.id, true, snap::message::GET_ACCOUNT_RANGE, &payload));
    let reply = relayed(&mut client, &mut servers, &mut seen);
    assert!(reply.snap && reply.peer == peer.id && reply.code == snap::message::ACCOUNT_RANGE);
    assert_eq!(snap::message::request_id_of(&reply.data).unwrap(), first);

    let headers = |id: u64| {
        let mut payload: Vec<u8> = Vec::new();
        message::encode_get_block_headers(&message::GetBlockHeaders { request_id: id, start: message::BlockId::Hash(last_hash()), limit: 2, skip: 0, reverse: true }, &mut payload);
        payload
    };
    assert!(client.request(peer.id, false, message::GET_BLOCK_HEADERS, &headers(first + 1)));
    let reply = relayed(&mut client, &mut servers, &mut seen);
    let mut response = message::decode_response(&reply.data).unwrap();
    assert!(!reply.snap && reply.code == message::BLOCK_HEADERS && response.request_id == first + 1);
    assert_eq!(response.items.count().unwrap(), 2);
    assert_eq!(keccak::keccak256(response.items.next().unwrap().unwrap().raw()), last_hash());

    assert!(client.request(peer.id, false, message::GET_BLOCK_HEADERS, &headers(77)));
    run_for(&mut client, &mut servers, &mut seen, 200);
    assert!(client.take_replies().is_empty() && !client.request(peer.id + 1000, true, snap::message::GET_ACCOUNT_RANGE, &payload));
}

#[test]
fn a_node_met_over_discv4_is_dialed_only_when_its_eth_record_names_our_fork() {
    let mut same = ethereum_config(0x41, false);
    same.udp_port = Some(0);
    let mut other = ethereum_config(0x42, true);
    other.udp_port = Some(0);
    let same = Node::new(same).unwrap();
    let other = Node::new(other).unwrap();
    let mut config = ethereum_config(0x43, false);
    config.udp_port = Some(0);
    let mut client = Node::new(config).unwrap();
    client.add_bootnode(discv5::Contact::new_by::<keyops::Native>(same.public_key(), discv5::Endpoint { ip: [127, 0, 0, 1], port: same.udp_port() }).unwrap());
    client.add_bootnode(discv5::Contact::new_by::<keyops::Native>(other.public_key(), discv5::Endpoint { ip: [127, 0, 0, 1], port: other.udp_port() }).unwrap());
    let key = *same.public_key();
    let mut servers = vec![holding(same, Vec::new()), holding(other, Vec::new())];
    let mut seen = seen();
    let start = now();
    while client.stats().discv4_records < 2 {
        assert!(now() - start < DEADLINE_MS);
        step(&mut client, &mut servers, &mut seen);
    }
    assert_eq!(client.stats().discv4_discovered, 1);
    assert_eq!(client.stats().discovered, 1);
    run_until_ready(&mut client, &mut servers, &mut seen, 1);
    let peers = client.peers();
    let dialed: Vec<&crate::node::PeerInfo> = peers.iter().filter(|peer| peer.ready && peer.outbound).collect();
    assert_eq!(dialed.len(), 1);
    assert_eq!(dialed[0].port, servers[0].node.tcp_port());
    assert!(*servers[0].node.public_key() == key);
    assert_eq!(servers[1].node.peers().iter().filter(|peer| peer.ready).count(), 0);
    assert_eq!(client.stats().discv4_discovered, 1);
}

#[test]
fn what_is_sent_over_discv4_expires_after_the_present_on_the_real_clock() {
    let fd = sys::net::socket(sys::numbers::SOCK_DGRAM | sys::numbers::SOCK_NONBLOCK).unwrap();
    sys::net::bind(fd, discv5::Endpoint { ip: [127, 0, 0, 1], port: 0 }).unwrap();
    let at = sys::net::getsockname(fd).unwrap();
    let mut config = ethereum_config(0x44, false);
    config.udp_port = Some(0);
    let mut client = Node::new(config).unwrap();
    let key = secp256k1::public_key(&[0x45; 32]).unwrap();
    client.add_bootnode(discv5::Contact::new_by::<keyops::Native>(&key, at).unwrap());
    let unix = sys::time::realtime_nanos() / 1_000_000_000;
    let start = now();
    let mut buffer = [0u8; 2048];
    loop {
        assert!(now() - start < DEADLINE_MS);
        client.poll(5).unwrap();
        let count = match sys::net::recvfrom(fd, buffer.as_mut_slice(), sys::numbers::MSG_DONTWAIT) {
            Ok((count, _)) => count,
            Err(_) => continue,
        };
        match discv4::packet::decode_by::<keyops::Native>(&buffer[0..count]) {
            Some(discv4::packet::Packet { message: discv4::packet::Message::Ping { expiration, .. }, .. }) => {
                assert!(expiration > unix && expiration <= unix + 60);
                break;
            }
            _ => {}
        }
    }
    sys::file::close(fd).unwrap();
}

#[test]
fn both_sides_share_the_best_version_of_eth_and_snap_after_it() {
    let shared = |versions: &[u64], snap: crate::config::Snap, theirs: &[(&[u8], u64)]| {
        let offered: Vec<rlpx::p2p::Capability> = theirs.iter().map(|(name, version)| rlpx::p2p::Capability { name, version: *version }).collect();
        let mut hello = Vec::new();
        rlpx::p2p::encode_hello(b"peer", &offered, 0, &[1; 64], &mut hello);
        let local = crate::conn::Local { secret: &[1; 32], public_key: &[1; 64], client_id: b"us", versions, snap, listen_port: 0 };
        let (eth, snap) = crate::conn::shared_with(&local, rlpx::p2p::decode_hello(&hello).unwrap().capabilities);
        (eth.map(|eth| (eth.version, eth.offset)), snap.map(|snap| (snap.version, snap.offset)))
    };
    let all: [(&[u8], u64); 7] = [(b"snap", 2), (b"eth", 72), (b"eth", 70), (b"les", 4), (b"eth", 71), (b"eth", 69), (b"snap", 1)];
    let offered = crate::config::Snap::Offered;
    assert_eq!(shared(&[69, 70, 71], offered, &all), (Some((71, 16)), Some((2, 36))));
    assert_eq!(shared(&[70, 69], offered, &all), (Some((70, 16)), Some((2, 34))));
    assert_eq!(shared(&[69, 70, 71], crate::config::Snap::Without, &all), (Some((71, 16)), None));
    assert_eq!(shared(&[69, 70, 71], offered, &[(b"eth", 68), (b"et", 69), (b"ethh", 69), (b"snap", 1)]), (None, None));
    assert_eq!(shared(&[69], offered, &[]), (None, None));
}

#[test]
fn a_message_for_another_network_ends_the_wait() {
    let mut node = Node::new(config(77)).unwrap();
    let (near, far) = std::os::unix::net::UnixStream::pair().unwrap();
    let beside = [sys::net::pollfd(std::os::fd::AsRawFd::as_raw_fd(&near), sys::numbers::POLLIN)];
    node.poll_beside(0, &beside).unwrap();
    std::io::Write::write_all(&mut &far, b"block").unwrap();
    let began = now();
    node.poll_beside(DEADLINE_MS as i32, &beside).unwrap();
    assert!(now() - began < DEADLINE_MS / 2);
}
