use crate::chain;
use crate::chain::Fault;
use crate::node::Config;
use crate::node::DropReason;
use crate::node::Event;
use crate::node::Node;
use crate::sched::{Block, Command, SchedConfig, SchedStats, Scheduler};
use crate::spine::Spine;
use crate::store::{Store, StoredBlock};
use crate::vectors::BLOCKS;
use ethwire::message;

const DEADLINE_MS: u64 = 30_000;

fn unhex(text: &[u8]) -> Vec<u8> {
    hex::decode(text).unwrap()
}

fn hash_of(text: &str) -> [u8; 32] {
    let bytes = unhex(text.as_bytes());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(bytes.as_slice());
    hash
}

fn stored(index: usize) -> StoredBlock {
    StoredBlock {
        number: BLOCKS[index].number,
        hash: hash_of(BLOCKS[index].hash),
        header: unhex(BLOCKS[index].header),
        body: unhex(BLOCKS[index].body),
        receipts: unhex(BLOCKS[index].receipts),
    }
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

fn config(tag: u8) -> Config {
    let secret = [tag; 32];
    let seed = [tag ^ 0x5a; 32];
    let mut config = Config::base_mainnet(&secret, &seed);
    config.bind_ip = [127, 0, 0, 1];
    config.tcp_port = Some(0);
    config.status_wait_ms = 400;
    config.sched.request_timeout_ms = 300;
    config.sched.backoff_ms = 20;
    config
}

fn server_config(tag: u8) -> Config {
    let mut config = config(tag);
    let info = chain::parse_header(unhex(BLOCKS[BLOCKS.len() - 1].header).as_slice()).unwrap();
    config.head_number = info.number;
    config.head_hash = info.hash;
    config.head_timestamp = info.timestamp;
    config
}

fn server(tag: u8) -> Node {
    let mut node = Node::new(server_config(tag)).unwrap();
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        node.store_mut().insert(stored(index));
        index += 1;
    }
    node
}

fn connect(client: &mut Node, server: &Node) {
    let key = *server.public_key();
    assert!(client.add_peer(&key, [127, 0, 0, 1], server.tcp_port()));
}

fn now() -> u64 {
    sys::time::monotonic_nanos() / 1_000_000
}

struct Seen {
    ready: usize,
    faults: Vec<Fault>,
    reasons: Vec<DropReason>,
    statuses: Vec<(ethwire::ForkId, ethwire::ForkId, Option<ethwire::ForkId>)>,
    versions: Vec<u64>,
    blocks: Vec<Block>,
}

fn seen() -> Seen {
    Seen { ready: 0, faults: Vec::new(), reasons: Vec::new(), statuses: Vec::new(), versions: Vec::new(), blocks: Vec::new() }
}

fn step(client: &mut Node, servers: &mut Vec<Node>, seen: &mut Seen) {
    let mut index: usize = 0;
    while index < servers.len() {
        servers[index].poll(0).unwrap();
        servers[index].take_events();
        index += 1;
    }
    client.poll(1).unwrap();
    let events = client.take_events();
    index = 0;
    while index < events.len() {
        match &events[index] {
            Event::Ready { .. } => seen.ready += 1,
            Event::Hello { version, .. } => seen.versions.push(*version),
            Event::Status { status, ours, sent, .. } => {
                let theirs = match status {
                    message::Status::WithBlockRange(status) => status.fork_id,
                    message::Status::WithTotalDifficulty(status) => status.fork_id,
                };
                seen.statuses.push((theirs, *ours, *sent));
            }
            Event::Dropped { reason, .. } => {
                seen.reasons.push(*reason);
                match reason {
                    DropReason::Fault(fault) => seen.faults.push(*fault),
                    _ => {}
                }
            }
            _ => {}
        }
        index += 1;
    }
    let mut blocks = client.take_blocks();
    while blocks.len() > 0 {
        seen.blocks.push(blocks.remove(0));
    }
}

fn run_until_done(client: &mut Node, servers: &mut Vec<Node>, seen: &mut Seen) {
    let start = now();
    while !client.is_done() {
        assert!(now() - start < DEADLINE_MS);
        step(client, servers, seen);
    }
}

fn run_until_ready(client: &mut Node, servers: &mut Vec<Node>, seen: &mut Seen, ready: usize) {
    let start = now();
    while seen.ready < ready {
        assert!(now() - start < DEADLINE_MS);
        step(client, servers, seen);
    }
}

fn run_until_faults(client: &mut Node, servers: &mut Vec<Node>, seen: &mut Seen, faults: usize) {
    let start = now();
    while seen.faults.len() < faults {
        assert!(now() - start < DEADLINE_MS);
        step(client, servers, seen);
    }
}

fn assert_blocks_match(blocks: &Vec<Block>) {
    assert!(blocks.len() == BLOCKS.len());
    let mut index: usize = 0;
    while index < blocks.len() {
        assert!(blocks[index].number == BLOCKS[index].number);
        assert!(blocks[index].hash == hash_of(BLOCKS[index].hash));
        assert!(blocks[index].header == unhex(BLOCKS[index].header));
        assert!(blocks[index].body == unhex(BLOCKS[index].body));
        index += 1;
    }
}

fn flip_last_byte(bytes: &mut Vec<u8>) {
    let at = bytes.len() - 1;
    bytes[at] ^= 0x01;
}

#[test]
fn vectors_pass_validation_against_rpc_hashes() {
    let mut previous: Option<[u8; 32]> = None;
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        let header = unhex(BLOCKS[index].header);
        let info = chain::parse_header(header.as_slice()).unwrap();
        assert!(info.hash == hash_of(BLOCKS[index].hash));
        assert!(info.number == BLOCKS[index].number);
        match previous {
            Some(parent) => assert!(info.parent_hash == parent),
            None => {}
        }
        previous = Some(info.hash);
        let body = unhex(BLOCKS[index].body);
        let count = chain::validate_body(&info, &rlp::decode_exact(body.as_slice()).unwrap()).unwrap();
        let receipts = unhex(BLOCKS[index].receipts);
        let encodings = chain::encode_receipts(&rlp::decode_exact(receipts.as_slice()).unwrap(), message::ETH69).unwrap();
        assert!(encodings.count == count && encodings.root == info.receipts_root);
        assert!(encodings.compact == receipts);
        let legacy = chain::encode_receipts(&rlp::decode_exact(encodings.legacy.as_slice()).unwrap(), message::ETH68).unwrap();
        assert!(legacy.compact == receipts && legacy.root == info.receipts_root);
        index += 1;
    }
}

#[test]
fn tampered_payloads_fail_validation() {
    let header = unhex(BLOCKS[0].header);
    let info = chain::parse_header(header.as_slice()).unwrap();
    let next = chain::parse_header(unhex(BLOCKS[1].header).as_slice()).unwrap();
    let body = unhex(BLOCKS[0].body);
    let mut bad_body = unhex(BLOCKS[0].body);
    let middle = bad_body.len() / 2;
    bad_body[middle] ^= 0x01;
    assert!(chain::validate_body(&info, &rlp::decode_exact(bad_body.as_slice()).unwrap()).is_err());
    assert!(chain::validate_body(&next, &rlp::decode_exact(body.as_slice()).unwrap()) == Err(Fault::TransactionsRoot));
    let mut bad_header = unhex(BLOCKS[0].header);
    flip_last_byte(&mut bad_header);
    assert!(chain::parse_header(bad_header.as_slice()).unwrap().hash != info.hash);
    assert!(chain::parse_header(&header.as_slice()[0..header.len() - 1]).is_err());
}

fn attend_for(client: &mut Node, servers: &mut Vec<Node>, millis: u64, room: usize) -> Vec<Block> {
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let line = scope.spawn(|| client.attend(&done, room));
        let start = now();
        while now() - start < millis {
            for server in servers.iter_mut() {
                server.poll(1).unwrap();
            }
        }
        done.store(true, std::sync::atomic::Ordering::Release);
        let (blocks, failed) = line.join().unwrap();
        assert!(failed.is_none());
        blocks
    })
}

#[test]
fn a_thread_that_attends_the_node_brings_blocks_until_they_fill_the_room() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server(41));
    let mut client = Node::new(config(42)).unwrap();
    connect(&mut client, &servers[0]);
    client.start_backfill(first_number(), last_number(), Some(last_hash()));
    let mut blocks = attend_for(&mut client, &mut servers, 500, 0);
    assert!(blocks.len() == 0);
    client.set_emit_ceiling(u64::MAX);
    let start = now();
    while blocks.len() < BLOCKS.len() {
        assert!(now() - start < DEADLINE_MS);
        blocks.extend(attend_for(&mut client, &mut servers, 20, usize::MAX));
    }
    assert!(client.is_done());
    assert_blocks_match(&blocks);
}

#[test]
fn backfill_over_loopback_adopts_peer_fork_id() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server(1));
    let mut client = Node::new(config(2)).unwrap();
    connect(&mut client, &servers[0]);
    client.start_backfill(first_number(), last_number(), Some(last_hash()));
    let mut seen = seen();
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(seen.versions.len() == 1 && seen.versions[0] == message::ETH69);
    assert!(seen.statuses.len() == 1);
    let (theirs, ours, sent) = seen.statuses[0];
    assert!(theirs != ours);
    assert!(sent == Some(theirs));
    assert!(seen.faults.len() == 0);
}

#[test]
fn backfill_falls_back_to_eth68() {
    let mut legacy = server_config(3);
    legacy.versions = Vec::new();
    legacy.versions.push(message::ETH68);
    let mut node = Node::new(legacy).unwrap();
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        node.store_mut().insert(stored(index));
        index += 1;
    }
    let mut servers: Vec<Node> = Vec::new();
    servers.push(node);
    let mut settings = config(4);
    settings.sched.header_batch = 5;
    settings.sched.body_batch = 3;
    let mut client = Node::new(settings).unwrap();
    connect(&mut client, &servers[0]);
    client.start_backfill(first_number(), last_number(), None);
    let mut seen = seen();
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(seen.versions.len() == 1 && seen.versions[0] == message::ETH68);
}

#[test]
fn onward_backfill_links_to_our_head_and_forgets_what_it_handed_out() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server(15));
    let mut settings = config(16);
    settings.sched.header_batch = 2;
    settings.sched.body_batch = 1;
    settings.sched.window = 2;
    let mut client = Node::new(settings).unwrap();
    connect(&mut client, &servers[0]);
    let first = chain::parse_header(unhex(BLOCKS[0].header).as_slice()).unwrap();
    client.start_onward(first.parent_hash, first_number(), last_number());
    let mut seen = seen();
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(seen.faults.len() == 0);
}

#[test]
fn onward_backfill_refuses_a_chain_that_does_not_start_at_our_head() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server(17));
    let mut client = Node::new(config(18)).unwrap();
    connect(&mut client, &servers[0]);
    client.start_onward([7; 32], first_number(), last_number());
    let mut seen = seen();
    run_until_faults(&mut client, &mut servers, &mut seen, 1);
    assert!(seen.faults[0] == Fault::HeaderLink);
    assert!(seen.blocks.len() == 0);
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
    let checked = |bytes: &[u8], version: u64| chain::encode_receipts(&rlp::decode_exact(bytes).unwrap(), version).unwrap();
    let noted = checked(wire(&[5]).as_slice(), message::ETH69);
    assert!(noted.compact == wire(&[5]) && noted.root == root);
    let legacy = checked(noted.legacy.as_slice(), message::ETH68);
    assert!(legacy.compact == wire(&[5]) && legacy.root == root);
    assert!(checked(wire(&[]).as_slice(), message::ETH69).root == root);
    assert!(checked(wire(&[5, 1]).as_slice(), message::ETH69).root != root);
}

#[test]
fn incompatible_fork_id_is_rejected_without_adoption() {
    let mut other = server_config(5);
    other.time_forks[0] += 1;
    let mut servers: Vec<Node> = Vec::new();
    servers.push(Node::new(other).unwrap());
    let mut settings = server_config(6);
    settings.adopt_peer_fork_id = false;
    let mut client = Node::new(settings).unwrap();
    connect(&mut client, &servers[0]);
    let mut seen = seen();
    let start = now();
    while seen.reasons.len() == 0 {
        assert!(now() - start < DEADLINE_MS);
        step(&mut client, &mut servers, &mut seen);
    }
    assert!(seen.reasons[0] == DropReason::BadStatus);
    assert!(seen.ready == 0);
}

#[test]
fn tampered_peers_are_dropped_and_range_completes() {
    let mut bad_body = server(7);
    let mut block = stored(4);
    let middle = block.body.len() / 2;
    block.body[middle] ^= 0x01;
    bad_body.store_mut().insert(block);
    let mut bad_header = server(9);
    let mut block = stored(9);
    flip_last_byte(&mut block.header);
    bad_header.store_mut().insert(block);
    let honest = server(10);
    let mut servers: Vec<Node> = Vec::new();
    servers.push(bad_body);
    servers.push(bad_header);
    servers.push(honest);
    let mut client = Node::new(config(11)).unwrap();
    client.start_backfill(first_number(), last_number(), Some(last_hash()));
    let mut seen = seen();
    connect(&mut client, &servers[1]);
    run_until_faults(&mut client, &mut servers, &mut seen, 1);
    assert!(seen.faults[0] == Fault::HeaderLink);
    assert!(client.verified_headers() == 0);
    connect(&mut client, &servers[0]);
    run_until_faults(&mut client, &mut servers, &mut seen, 2);
    assert!(seen.faults[1] == Fault::TransactionsRoot || seen.faults[1] == Fault::Malformed);
    assert!(!client.is_done());
    assert!(seen.blocks.len() == 4);
    connect(&mut client, &servers[2]);
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(seen.faults.len() == 2);
}

#[test]
fn wrong_anchor_rejects_header_chain() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server(12));
    let mut client = Node::new(config(13)).unwrap();
    connect(&mut client, &servers[0]);
    client.start_backfill(first_number(), last_number(), Some(hash_of(BLOCKS[0].hash)));
    let mut seen = seen();
    run_until_faults(&mut client, &mut servers, &mut seen, 1);
    assert!(seen.faults[0] == Fault::AnchorMismatch);
    assert!(seen.blocks.len() == 0);
}

#[test]
fn range_completes_with_silent_and_incomplete_peers() {
    let mut incomplete = Node::new(server_config(14)).unwrap();
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        if index % 3 != 1 {
            incomplete.store_mut().insert(stored(index));
        }
        index += 1;
    }
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server(15));
    servers.push(incomplete);
    servers.push(server(16));
    let mut settings = config(17);
    settings.sched.max_seconds = 0;
    settings.sched.header_batch = 4;
    settings.sched.body_batch = 2;
    settings.sched.inflight_per_peer = 1;
    let mut client = Node::new(settings).unwrap();
    connect(&mut client, &servers[0]);
    connect(&mut client, &servers[1]);
    connect(&mut client, &servers[2]);
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 3);
    let silent = servers.remove(0);
    client.start_backfill(first_number(), last_number(), Some(last_hash()));
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    let stats = client.sched_stats().unwrap();
    assert_eq!(stats.lost, 0);
    assert_eq!(client.stats().lost, 0);
    assert!(stats.timeouts[0] + stats.timeouts[1] > 0);
    assert!(stats.empty[0] + stats.empty[1] > 0);
    assert!(seen.faults.len() == 0);
    assert!(silent.tcp_port() != 0);
}

#[test]
fn sepolia_fork_id_matches_live_peer_status() {
    let mut settings = Config::base_sepolia(&[5u8; 32], &[6u8; 32]);
    settings.head_number = 73_630_523;
    settings.head_timestamp = 1_797_647_000;
    let node = Node::new(settings).unwrap();
    let found = node.local_fork_id();
    assert!(found.hash == [0xc6, 0x75, 0x7f, 0x44] && found.next == 0);
    let mut early = Config::base_sepolia(&[5u8; 32], &[6u8; 32]);
    early.head_timestamp = 1_792_605_599;
    let before_denim = Node::new(early).unwrap().local_fork_id();
    assert!(before_denim.hash != found.hash && before_denim.next == 1_792_605_600);
}

#[test]
fn emission_stops_at_the_consumer_ceiling_and_resumes_when_raised() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server(9));
    let mut settings = config(10);
    settings.sched.body_batch = 1;
    let mut client = Node::new(settings).unwrap();
    client.set_emit_ceiling(first_number() + 1);
    connect(&mut client, &servers[0]);
    client.start_backfill(first_number(), last_number(), Some(last_hash()));
    let mut seen = seen();
    let start = now();
    while now() - start < 400 {
        step(&mut client, &mut servers, &mut seen);
    }
    assert!(seen.blocks.len() == 2);
    assert!(seen.blocks[1].number == first_number() + 1);
    assert!(!client.is_done());
    client.set_emit_ceiling(u64::MAX);
    run_until_done(&mut client, &mut servers, &mut seen);
    seen.blocks.extend(client.take_blocks());
    assert_blocks_match(&seen.blocks);
}

fn invented(from: usize) -> Vec<StoredBlock> {
    let mut blocks: Vec<StoredBlock> = Vec::new();
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        let mut block = stored(index);
        if index > from {
            block.header[4..36].copy_from_slice(&blocks[index - 1].hash);
        }
        if index >= from {
            block.header[100] ^= 0x01;
            block.hash = keccak::keccak256(block.header.as_slice());
        }
        assert!(chain::parse_header(block.header.as_slice()).unwrap().number == BLOCKS[index].number);
        blocks.push(block);
        index += 1;
    }
    blocks
}

fn server_at(tag: u8, range: u8, mut blocks: Vec<StoredBlock>) -> Node {
    let mut settings = server_config(tag);
    settings.bind_ip = [127, range, 0, 1];
    let mut node = Node::new(settings).unwrap();
    while blocks.len() > 0 {
        node.store_mut().insert(blocks.remove(0));
    }
    node
}

fn connect_at(client: &mut Node, server: &Node, range: u8) {
    let key = *server.public_key();
    assert!(client.add_peer(&key, [127, range, 0, 1], server.tcp_port()));
}

fn honest() -> Vec<StoredBlock> {
    let mut blocks: Vec<StoredBlock> = Vec::new();
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        blocks.push(stored(index));
        index += 1;
    }
    blocks
}

fn parent_of(index: usize) -> [u8; 32] {
    chain::parse_header(unhex(BLOCKS[index].header).as_slice()).unwrap().parent_hash
}

#[test]
fn a_walk_from_a_known_hash_refuses_the_invented_chain_and_marks_the_real_one() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server_at(20, 2, invented(3)));
    servers.push(server_at(21, 1, honest()));
    let mut settings = config(22);
    settings.sched.header_batch = 4;
    let mut client = Node::new(settings).unwrap();
    connect_at(&mut client, &servers[0], 2);
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 1);
    client.start_walk(first_number(), last_number(), last_hash());
    run_until_faults(&mut client, &mut servers, &mut seen, 1);
    assert!(seen.faults[0] == Fault::AnchorMismatch);
    assert!(client.walked_parent().is_none());
    connect_at(&mut client, &servers[1], 1);
    let start = now();
    while client.walked_parent().is_none() {
        assert!(now() - start < DEADLINE_MS);
        step(&mut client, &mut servers, &mut seen);
    }
    assert!(client.walked_parent() == Some(parent_of(0)));
    assert!(!client.start_walked([9u8; 32], first_number(), last_number()));
    assert!(client.start_walked(parent_of(0), first_number(), last_number()));
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(client.range_of_supplier(seen.blocks[0].supplier) == Some([127, 1]));
}

#[test]
fn marks_catch_a_peer_that_changes_its_story_after_the_walk() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server_at(23, 1, honest()));
    let mut settings = config(24);
    settings.sched.header_batch = 4;
    let mut client = Node::new(settings).unwrap();
    connect_at(&mut client, &servers[0], 1);
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 1);
    client.start_walk(first_number(), last_number(), last_hash());
    let start = now();
    while client.walked_parent().is_none() {
        assert!(now() - start < DEADLINE_MS);
        step(&mut client, &mut servers, &mut seen);
    }
    let mut lies = invented(0);
    while lies.len() > 0 {
        servers[0].store_mut().insert(lies.remove(0));
    }
    assert!(client.start_walked(parent_of(0), first_number(), last_number()));
    run_until_faults(&mut client, &mut servers, &mut seen, 1);
    assert!(seen.faults[0] == Fault::AnchorMismatch);
    assert!(seen.blocks.len() == 0);
}

#[test]
fn a_banned_supplier_is_dropped_and_not_dialed_again() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server_at(25, 1, invented(0)));
    let mut settings = config(26);
    settings.retry_ms = 10;
    let mut client = Node::new(settings).unwrap();
    connect_at(&mut client, &servers[0], 1);
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 1);
    client.start_backfill(first_number(), last_number(), None);
    run_until_done(&mut client, &mut servers, &mut seen);
    seen.blocks.extend(client.take_blocks());
    assert!(client.ban(seen.blocks[0].supplier));
    assert!(!client.ban(987_654));
    let start = now();
    while now() - start < 400 {
        step(&mut client, &mut servers, &mut seen);
    }
    assert!(seen.reasons.len() == 1 && seen.reasons[0] == DropReason::Banned);
    assert!(seen.ready == 1 && client.stats().dials == 1);
}

fn offer_at(client: &mut Node, server: &Node, range: u8) {
    let key = *server.public_key();
    assert!(client.offer(&key, [127, range, 0, 1], server.tcp_port()));
}

fn the_only_ready_peer(client: &Node) -> u64 {
    let peers = client.peers();
    assert!(peers.len() == 1 && peers[0].ready);
    peers[0].id
}

#[test]
fn a_node_without_peers_calls_one_back_that_it_sent_away() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server_at(130, 1, honest()));
    let mut settings = config(131);
    settings.retry_ms = 10;
    let mut client = Node::new(settings).unwrap();
    offer_at(&mut client, &servers[0], 1);
    let mut seen = seen();
    let mut round: usize = 1;
    while round < 4 {
        run_until_ready(&mut client, &mut servers, &mut seen, round);
        client.drop_peer(the_only_ready_peer(&client), false);
        round += 1;
    }
    run_until_ready(&mut client, &mut servers, &mut seen, 4);
    client.drop_peer(the_only_ready_peer(&client), true);
    let start = now();
    while now() - start < 400 {
        step(&mut client, &mut servers, &mut seen);
    }
    assert!(seen.ready == 4 && client.stats().dials == 4);
}

#[test]
fn a_node_with_another_peer_leaves_the_one_it_sent_away_alone() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server_at(132, 1, honest()));
    let mut settings = config(133);
    settings.retry_ms = 10;
    let mut client = Node::new(settings).unwrap();
    offer_at(&mut client, &servers[0], 1);
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 1);
    let first = the_only_ready_peer(&client);
    servers.push(server_at(134, 2, honest()));
    offer_at(&mut client, &servers[1], 2);
    run_until_ready(&mut client, &mut servers, &mut seen, 2);
    client.drop_peer(first, false);
    let start = now();
    while now() - start < 400 {
        step(&mut client, &mut servers, &mut seen);
    }
    assert!(seen.ready == 2 && client.stats().dials == 2);
}

#[test]
fn a_peer_that_was_away_for_long_is_dialed_when_it_returns() {
    let placeholder = server_at(27, 1, honest());
    let port = placeholder.tcp_port();
    let key = *placeholder.public_key();
    let mut placeholder = placeholder;
    placeholder.shutdown();
    let mut settings = config(28);
    settings.retry_ms = 5;
    let mut client = Node::new(settings).unwrap();
    assert!(client.add_peer(&key, [127, 1, 0, 1], port));
    let mut servers: Vec<Node> = Vec::new();
    let mut seen = seen();
    let start = now();
    while client.stats().dial_failures < 8 {
        assert!(now() - start < DEADLINE_MS);
        step(&mut client, &mut servers, &mut seen);
    }
    let mut settings = server_config(27);
    settings.bind_ip = [127, 1, 0, 1];
    settings.tcp_port = Some(port);
    servers.push(Node::new(settings).unwrap());
    run_until_ready(&mut client, &mut servers, &mut seen, 1);
}

#[test]
fn one_boastful_range_does_not_set_the_tip() {
    let mut servers: Vec<Node> = Vec::new();
    let mut boastful = server_config(29);
    boastful.bind_ip = [127, 2, 0, 1];
    boastful.head_number = u64::MAX - 1;
    servers.push(Node::new(boastful).unwrap());
    let mut boastful = server_config(30);
    boastful.bind_ip = [127, 2, 0, 2];
    boastful.head_number = u64::MAX - 1;
    servers.push(Node::new(boastful).unwrap());
    servers.push(server_at(31, 1, honest()));
    let mut client = Node::new(config(32)).unwrap();
    connect_at(&mut client, &servers[0], 2);
    let key = *servers[1].public_key();
    assert!(client.add_peer(&key, [127, 2, 0, 2], servers[1].tcp_port()));
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 2);
    assert!(client.peer_latest() == u64::MAX - 1);
    connect_at(&mut client, &servers[2], 1);
    run_until_ready(&mut client, &mut servers, &mut seen, 3);
    assert!(client.peer_latest() == last_number());
    client.start_vote(last_number() + 1000);
    let start = now();
    while client.stats().ready > 1 {
        assert!(now() - start < DEADLINE_MS);
        step(&mut client, &mut servers, &mut seen);
    }
    assert!(client.vote().is_none());
    assert!(client.peer_latest() == last_number());
}

#[test]
fn a_vote_counts_address_ranges_and_not_peers() {
    let mut servers: Vec<Node> = Vec::new();
    let mut client = Node::new(config(40)).unwrap();
    let mut index: u8 = 0;
    while index < 5 {
        let lies = index < 3;
        let mut settings = server_config(41 + index);
        settings.bind_ip = if lies { [127, 9, 0, index + 1] } else { [127, index, 0, 1] };
        let mut node = Node::new(settings).unwrap();
        let mut blocks = if lies { invented(5) } else { honest() };
        while blocks.len() > 0 {
            node.store_mut().insert(blocks.remove(0));
        }
        let key = *node.public_key();
        assert!(client.add_peer(&key, if lies { [127, 9, 0, index + 1] } else { [127, index, 0, 1] }, node.tcp_port()));
        servers.push(node);
        index += 1;
    }
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 5);
    client.start_vote(last_number());
    assert!(client.vote_open());
    let start = now();
    while client.vote_open() {
        assert!(now() - start < DEADLINE_MS);
        step(&mut client, &mut servers, &mut seen);
    }
    let outcome = client.vote().unwrap();
    assert!(outcome.hash == last_hash());
    assert!(outcome.ranges == 2 && outcome.voters == 3);
    client.start_backfill(first_number(), last_number(), Some(outcome.hash));
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(client.stats().ready == 5);
    assert_eq!(client.stats().lost, 0);
}

#[test]
fn a_peer_on_another_chain_is_banned_only_when_the_anchor_is_certain() {
    let mut certain = 0;
    while certain < 2 {
        let mut servers: Vec<Node> = Vec::new();
        servers.push(server_at(60, 1, invented(5)));
        let mut client = Node::new(config(61)).unwrap();
        let key = *servers[0].public_key();
        assert!(client.add_peer(&key, [127, 1, 0, 1], servers[0].tcp_port()));
        let mut seen = seen();
        run_until_ready(&mut client, &mut servers, &mut seen, 1);
        client.set_anchor_certain(certain == 1);
        client.start_backfill(first_number(), last_number(), Some(last_hash()));
        let start = now();
        while client.stats().ready > 0 {
            assert!(now() - start < DEADLINE_MS);
            step(&mut client, &mut servers, &mut seen);
        }
        assert!(client.stats().bans == certain);
        if certain == 0 {
            run_until_ready(&mut client, &mut servers, &mut seen, 2);
        }
        certain += 1;
    }
}

#[test]
fn a_flood_of_records_leaves_room_for_other_ranges() {
    let mut client = Node::new(config(50)).unwrap();
    let mut count: u32 = 0;
    while count < 20_000 {
        let mut key = [7u8; 64];
        key[0..4].copy_from_slice(&count.to_be_bytes());
        let wide = count >= 10_000;
        let ip = if wide { [(count >> 8) as u8 | 1, count as u8, 3, 4] } else { [66, 66, (count >> 8) as u8, count as u8] };
        client.offer(&key, ip, 30303);
        if count == 9_999 {
            assert!(client.stats().candidates == 64);
        }
        count += 1;
    }
    assert!(client.stats().candidates <= 4096);
    assert!(client.add_peer(&[8u8; 64], [127, 0, 0, 1], 9));
}

#[test]
fn the_next_stretch_is_walked_while_the_present_one_is_fetched() {
    let mut servers: Vec<Node> = Vec::new();
    servers.push(server_at(60, 1, honest()));
    let mut settings = config(61);
    settings.sched.header_batch = 2;
    settings.sched.body_batch = 1;
    let mut client = Node::new(settings).unwrap();
    connect_at(&mut client, &servers[0], 1);
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 1);
    let middle = first_number() + BLOCKS.len() as u64 / 2;
    let joint = parent_of(BLOCKS.len() / 2);
    client.start_backfill(first_number(), middle - 1, Some(joint));
    client.walk_ahead(middle, last_number(), last_hash());
    assert!(client.walks(middle, last_number(), &last_hash()));
    assert!(!client.walks(first_number(), last_number(), &last_hash()));
    let start = now();
    while !client.is_done() || client.walked_parent().is_none() {
        assert!(now() - start < DEADLINE_MS);
        step(&mut client, &mut servers, &mut seen);
    }
    assert!(client.walked_parent() == Some(joint));
    client.start_walk(middle, last_number(), last_hash());
    assert!(client.walked_parent() == Some(joint));
    assert!(client.start_walked(joint, middle, last_number()));
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
}

struct Remote {
    id: u64,
    store: Store,
    delay: u64,
    heads: u64,
    most: usize,
}

fn remote(id: u64, delay: u64, most: usize) -> Remote {
    let mut store = Store::new();
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        store.insert(stored(index));
        index += 1;
    }
    Remote { id, store, delay, heads: 20, most }
}

fn reply(remote: &Remote, code: u64, payload: &[u8]) -> (u64, Vec<u8>) {
    let mut out: Vec<u8> = Vec::new();
    if code == message::GET_BLOCK_HEADERS {
        remote.store.headers(&message::decode_get_block_headers(payload).unwrap(), &mut out);
        return (message::BLOCK_HEADERS, out);
    }
    let mut asked = message::decode_hash_request(payload).unwrap();
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    while let Some(hash) = asked.hashes.next() {
        if hashes.len() < remote.most {
            hashes.push(hash.unwrap());
        }
    }
    let mut cut: Vec<u8> = Vec::new();
    message::encode_hash_request(asked.request_id, hashes.as_slice(), &mut cut);
    remote.store.bodies(&message::decode_hash_request(cut.as_slice()).unwrap(), &mut out);
    (message::BLOCK_BODIES, out)
}

struct Fetched {
    blocks: Vec<Block>,
    whole_at: u64,
    dropped: Vec<u64>,
    stats: SchedStats,
}

fn fetch_from(remotes: &[Remote], settings: SchedConfig, until: u64) -> Fetched {
    let mut scheduler = Scheduler::onward(parent_of(0), first_number(), last_number(), settings);
    for remote in remotes {
        scheduler.add_peer(remote.id, 0, last_number());
    }
    let mut travelling: Vec<(u64, u64, u64, Vec<u8>)> = Vec::new();
    let mut fetched = Fetched { blocks: Vec::new(), whole_at: u64::MAX, dropped: Vec::new(), stats: scheduler.stats() };
    let mut now: u64 = 1;
    while now < until {
        let mut commands: Vec<Command> = Vec::new();
        while let Some(at) = travelling.iter().position(|(arrives, _, _, _)| *arrives <= now) {
            let (_, peer, code, data) = travelling.remove(at);
            scheduler.on_response(peer, code, data.as_slice(), now, &mut commands);
        }
        scheduler.poll(now, &mut commands);
        if scheduler.is_done() {
            assert_eq!(scheduler.buffered(), 0);
        }
        for command in commands {
            match command {
                Command::Send { peer, message, payload } => {
                    let remote = remotes.iter().find(|remote| remote.id == peer).unwrap();
                    let (code, data) = reply(remote, message, payload.as_slice());
                    let delay = if code == message::BLOCK_HEADERS { remote.heads } else { remote.delay };
                    travelling.push((now + delay, peer, code, data));
                }
                Command::Drop { peer, .. } => {
                    scheduler.remove_peer(peer);
                    fetched.dropped.push(peer);
                }
            }
        }
        fetched.blocks.extend(scheduler.take_blocks());
        if scheduler.is_done() && fetched.whole_at == u64::MAX {
            fetched.whole_at = now;
        }
        now += 10;
    }
    fetched.stats = scheduler.stats();
    assert_eq!(fetched.stats.lost, 0);
    fetched
}

fn paced(max_seconds: usize) -> SchedConfig {
    let mut settings = SchedConfig::new();
    settings.header_batch = 4;
    settings.body_batch = 2;
    settings.inflight_per_peer = 1;
    settings.request_timeout_ms = 1600;
    settings.max_seconds = max_seconds;
    settings
}

#[test]
fn blocks_that_a_slow_peer_holds_are_asked_of_another() {
    for (heads, bodies, most) in [(20, 1500, 9), (20, 1500, 1), (1500, 40, 9)] {
        let mut remotes = [remote(1, bodies, 9), remote(2, 40, most), remote(3, 40, most)];
        remotes[0].heads = heads;
        let alone = fetch_from(&remotes, paced(0), 4000);
        let seconded = fetch_from(&remotes, paced(8), 4000);
        for fetched in [&alone, &seconded] {
            assert_blocks_match(&fetched.blocks);
            assert!(fetched.dropped.is_empty());
            assert_eq!(fetched.stats.timeouts, [0, 0]);
        }
        assert!(alone.whole_at > 1500);
        assert!(seconded.whole_at < 1200, "{}", seconded.whole_at);
        assert!(seconded.stats.second_won > 0);
    }
}

#[test]
fn every_block_comes_once_and_in_order_whatever_the_peers_delay() {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut draw = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    let mut won: u64 = 0;
    let mut round: usize = 0;
    while round < 60 {
        let mut remotes: Vec<Remote> = Vec::new();
        remotes.push(remote(1, 10 + draw(300), 9));
        while remotes.len() < 4 {
            let mut slow = remote(remotes.len() as u64 + 1, 10 + draw(1900), 1 + draw(3) as usize);
            slow.heads = 10 + draw(1900);
            remotes.push(slow);
        }
        let mut settings = paced(1 + draw(8) as usize);
        settings.header_batch = 1 + draw(4);
        settings.inflight_per_peer = 1 + draw(3) as usize;
        settings.window = 1 + draw(12);
        let fetched = fetch_from(remotes.as_slice(), settings, 20_000);
        assert!(fetched.whole_at < 20_000);
        assert_blocks_match(&fetched.blocks);
        assert_eq!(fetched.stats.invalid, [0, 0]);
        won += fetched.stats.second_won;
        round += 1;
    }
    assert!(won > 0);
}

#[test]
fn headers_that_a_slow_peer_holds_are_asked_of_another() {
    let walk = |max_seconds: usize, slow: u64| {
        let mut settings = paced(max_seconds);
        settings.header_batch = 2;
        settings.inflight_per_peer = 2;
        let mut spine = Spine::new(first_number(), last_number(), last_hash(), 7, settings);
        let remotes = [remote(1, slow, 9), remote(2, 40, 9), remote(3, 40, 9)];
        for remote in &remotes {
            spine.add_peer(remote.id, 0, last_number());
        }
        let mut travelling: Vec<(u64, u64, u64, Vec<u8>)> = Vec::new();
        let mut now: u64 = 1;
        let mut whole_at: u64 = 0;
        while now < 4000 {
            let mut commands: Vec<Command> = Vec::new();
            while let Some(at) = travelling.iter().position(|(arrives, _, _, _)| *arrives <= now) {
                let (_, peer, code, data) = travelling.remove(at);
                assert!(spine.on_response(peer, code, data.as_slice(), now, &mut commands));
            }
            spine.poll(now, &mut commands);
            for command in commands {
                let Command::Send { peer, message, payload } = command else { panic!("a peer was dropped") };
                let remote = remotes.iter().find(|remote| remote.id == peer).unwrap();
                let (code, data) = reply(remote, message, payload.as_slice());
                travelling.push((now + remote.delay, peer, code, data));
            }
            if spine.is_done() && whole_at == 0 {
                whole_at = now;
                assert_eq!(spine.floor_parent(), Some(parent_of(0)));
                assert_eq!(spine.faults(), 0);
            }
            now += 10;
        }
        whole_at
    };
    assert!(walk(0, 1500) > 1500);
    assert!(walk(8, 1500) < 800, "{}", walk(8, 1500));
    assert!(walk(8, 10_000) < 800);
}

#[test]
fn peers_without_the_blocks_we_need_make_room_for_one_that_has_them() {
    let mut servers: Vec<Node> = Vec::new();
    for tag in [71, 72, 73] {
        servers.push(server_at(tag, 1, honest().split_off(BLOCKS.len() / 2)));
    }
    servers.push(server_at(74, 1, honest()));
    let mut settings = config(75);
    settings.target_peers = 1;
    settings.max_peers = 2;
    settings.lookouts = 1;
    let mut client = Node::new(settings).unwrap();
    for server in &servers {
        connect_at(&mut client, server, 1);
    }
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 1);
    client.start_backfill(first_number(), last_number(), Some(last_hash()));
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(seen.faults.is_empty());
}

fn ethereum_config(tag: u8, sepolia: bool) -> Config {
    let secret = [tag; 32];
    let seed = [tag ^ 0x5a; 32];
    let mut config = if sepolia { Config::sepolia(&secret, &seed, 1_800_000_000) } else { Config::hoodi(&secret, &seed, 1_800_000_000) };
    config.bind_ip = [127, 0, 0, 1];
    config.tcp_port = Some(0);
    config.status_wait_ms = 400;
    config
}

fn relayed(client: &mut Node, servers: &mut Vec<Node>, seen: &mut Seen) -> crate::node::Reply {
    let start = now();
    loop {
        assert!(now() - start < DEADLINE_MS);
        step(client, servers, seen);
        let mut replies = client.take_replies();
        if replies.len() > 0 {
            assert_eq!(replies.len(), 1);
            return replies.remove(0);
        }
    }
}

#[test]
fn eth_and_snap_share_a_connection_and_relayed_answers_come_back() {
    let mut server = Node::new(ethereum_config(0x31, false)).unwrap();
    let mut index: usize = 0;
    while index < BLOCKS.len() {
        server.store_mut().insert(stored(index));
        index += 1;
    }
    let mut config = ethereum_config(0x32, false);
    config.relay = true;
    config.require_snap = true;
    let mut client = Node::new(config).unwrap();
    connect(&mut client, &server);
    let mut servers = vec![server];
    let mut seen = seen();
    run_until_ready(&mut client, &mut servers, &mut seen, 1);
    let peers = client.peers();
    let peer = peers.iter().find(|peer| peer.ready).unwrap();
    assert_eq!((peer.version, peer.snap), (71, 2));
    assert_eq!(client.local_fork_id(), servers[0].local_fork_id());

    let first = crate::node::FIRST_RELAYED_ID + 5;
    let mut payload: Vec<u8> = Vec::new();
    snap::message::encode_get_account_range(&snap::message::GetAccountRange { request_id: first, root: [1u8; 32], origin: [0u8; 32], limit: [0xffu8; 32], bytes: 1000 }, &mut payload);
    assert!(client.request(peer.id, true, snap::message::GET_ACCOUNT_RANGE, payload.as_slice()));
    let reply = relayed(&mut client, &mut servers, &mut seen);
    assert!(reply.snap && reply.peer == peer.id && reply.code == snap::message::ACCOUNT_RANGE);
    assert_eq!(snap::message::request_id_of(reply.data.as_slice()).unwrap(), first);

    let mut payload: Vec<u8> = Vec::new();
    message::encode_get_block_headers(&message::GetBlockHeaders { request_id: first + 1, start: message::BlockId::Hash(last_hash()), limit: 2, skip: 0, reverse: true }, &mut payload);
    assert!(client.request(peer.id, false, message::GET_BLOCK_HEADERS, payload.as_slice()));
    let reply = relayed(&mut client, &mut servers, &mut seen);
    assert!(!reply.snap && reply.code == message::BLOCK_HEADERS);
    let response = message::decode_response(reply.data.as_slice()).unwrap();
    assert_eq!(response.request_id, first + 1);
    let mut items = response.items;
    assert_eq!(items.count().unwrap(), 2);
    assert_eq!(keccak::keccak256(items.next().unwrap().unwrap().raw()), last_hash());

    let mut payload: Vec<u8> = Vec::new();
    message::encode_get_block_headers(&message::GetBlockHeaders { request_id: 77, start: message::BlockId::Hash(last_hash()), limit: 1, skip: 0, reverse: true }, &mut payload);
    assert!(client.request(peer.id, false, message::GET_BLOCK_HEADERS, payload.as_slice()));
    let start = now();
    while now() - start < 300 {
        step(&mut client, &mut servers, &mut seen);
        assert_eq!(client.take_replies().len(), 0);
    }
    assert!(!client.request(peer.id + 1000, true, snap::message::GET_ACCOUNT_RANGE, payload.as_slice()));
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
    client.add_bootnode(discv5::Contact::new(same.public_key(), discv5::Endpoint::v4([127, 0, 0, 1], same.udp_port())).unwrap());
    client.add_bootnode(discv5::Contact::new(other.public_key(), discv5::Endpoint::v4([127, 0, 0, 1], other.udp_port())).unwrap());
    let key = *same.public_key();
    let mut servers = vec![same, other];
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
    assert_eq!(dialed[0].port, servers[0].tcp_port());
    assert!(*servers[0].public_key() == key);
    assert_eq!(servers[1].peers().iter().filter(|peer| peer.ready).count(), 0);
    assert_eq!(client.stats().discv4_discovered, 1);
}

#[test]
fn what_is_sent_over_discv4_expires_after_the_present_on_the_real_clock() {
    let fd = sys::net::socket(sys::numbers::AF_INET, sys::numbers::SOCK_DGRAM | sys::numbers::SOCK_NONBLOCK, 0).unwrap();
    sys::net::bind(fd, sys::net::sockaddr_in([127, 0, 0, 1], 0).as_slice()).unwrap();
    let mut address = [0u8; sys::numbers::SOCKADDR_IN_SIZE];
    sys::net::getsockname(fd, address.as_mut_slice()).unwrap();
    let port = u16::from_be_bytes([address[2], address[3]]);
    let mut config = ethereum_config(0x44, false);
    config.udp_port = Some(0);
    let mut client = Node::new(config).unwrap();
    let key = secp256k1::public_key(&[0x45; 32]).unwrap();
    client.add_bootnode(discv5::Contact::new(&key, discv5::Endpoint::v4([127, 0, 0, 1], port)).unwrap());
    let unix = sys::time::realtime_nanos() / 1_000_000_000;
    let start = now();
    let mut buffer = [0u8; 2048];
    loop {
        assert!(now() - start < DEADLINE_MS);
        client.poll(5).unwrap();
        let count = match sys::net::recvfrom(fd, buffer.as_mut_slice(), sys::numbers::MSG_DONTWAIT, address.as_mut_slice()) {
            Ok((count, _)) => count,
            Err(_) => continue,
        };
        match discv4::packet::decode(&buffer[0..count]) {
            Ok(discv4::packet::Packet { message: discv4::packet::Message::Ping { expiration, .. }, .. }) => {
                assert!(expiration > unix && expiration <= unix + 60);
                break;
            }
            _ => {}
        }
    }
    sys::file::close(fd).unwrap();
}
