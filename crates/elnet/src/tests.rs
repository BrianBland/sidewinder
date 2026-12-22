use crate::chain;
use crate::chain::Fault;
use crate::node::Config;
use crate::node::DropReason;
use crate::node::Event;
use crate::node::Node;
use crate::sched::Block;
use crate::store::StoredBlock;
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
        assert!(blocks[index].receipts == unhex(BLOCKS[index].receipts));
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
        let encodings = chain::validate_receipts(&info, &rlp::decode_exact(receipts.as_slice()).unwrap(), message::ETH69).unwrap();
        assert!(encodings.count == count);
        assert!(encodings.compact == receipts);
        let legacy = chain::validate_receipts(&info, &rlp::decode_exact(encodings.legacy.as_slice()).unwrap(), message::ETH68).unwrap();
        assert!(legacy.compact == receipts);
        index += 1;
    }
}

#[test]
fn tampered_payloads_fail_validation() {
    let header = unhex(BLOCKS[0].header);
    let info = chain::parse_header(header.as_slice()).unwrap();
    let next = chain::parse_header(unhex(BLOCKS[1].header).as_slice()).unwrap();
    let body = unhex(BLOCKS[0].body);
    let receipts = unhex(BLOCKS[0].receipts);
    let mut bad_body = unhex(BLOCKS[0].body);
    let middle = bad_body.len() / 2;
    bad_body[middle] ^= 0x01;
    assert!(chain::validate_body(&info, &rlp::decode_exact(bad_body.as_slice()).unwrap()).is_err());
    assert!(chain::validate_body(&next, &rlp::decode_exact(body.as_slice()).unwrap()) == Err(Fault::TransactionsRoot));
    let mut bad_receipts = unhex(BLOCKS[0].receipts);
    flip_last_byte(&mut bad_receipts);
    assert!(chain::validate_receipts(&info, &rlp::decode_exact(bad_receipts.as_slice()).unwrap(), message::ETH69).is_err());
    assert!(
        chain::validate_receipts(&next, &rlp::decode_exact(receipts.as_slice()).unwrap(), message::ETH69).err() == Some(Fault::ReceiptsRoot)
    );
    let mut bad_header = unhex(BLOCKS[0].header);
    flip_last_byte(&mut bad_header);
    assert!(chain::parse_header(bad_header.as_slice()).unwrap().hash != info.hash);
    assert!(chain::parse_header(&header.as_slice()[0..header.len() - 1]).is_err());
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
    settings.sched.receipt_batch = 2;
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
    settings.sched.receipt_batch = 1;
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
    let mut info = chain::parse_header(unhex(BLOCKS[0].header).as_slice()).unwrap();
    info.receipts_root = types::ordered_trie_root(&[leaf.as_slice()]);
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
    let checked = |bytes: &[u8], version: u64| chain::validate_receipts(&info, &rlp::decode_exact(bytes).unwrap(), version);
    let noted = checked(wire(&[5]).as_slice(), message::ETH69).unwrap();
    assert!(noted.compact == wire(&[5]));
    assert!(checked(noted.legacy.as_slice(), message::ETH68).unwrap().compact == wire(&[5]));
    assert!(checked(wire(&[]).as_slice(), message::ETH69).is_ok());
    assert!(checked(wire(&[5, 1]).as_slice(), message::ETH69).err() == Some(Fault::ReceiptsRoot));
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
    let mut bad_receipt = server(8);
    let mut block = stored(6);
    flip_last_byte(&mut block.receipts);
    bad_receipt.store_mut().insert(block);
    let mut bad_header = server(9);
    let mut block = stored(9);
    flip_last_byte(&mut block.header);
    bad_header.store_mut().insert(block);
    let honest = server(10);
    let mut servers: Vec<Node> = Vec::new();
    servers.push(bad_body);
    servers.push(bad_receipt);
    servers.push(bad_header);
    servers.push(honest);
    let mut client = Node::new(config(11)).unwrap();
    client.start_backfill(first_number(), last_number(), Some(last_hash()));
    let mut seen = seen();
    connect(&mut client, &servers[2]);
    run_until_faults(&mut client, &mut servers, &mut seen, 1);
    assert!(seen.faults[0] == Fault::HeaderLink);
    assert!(client.verified_headers() == 0);
    connect(&mut client, &servers[0]);
    run_until_faults(&mut client, &mut servers, &mut seen, 2);
    assert!(seen.faults[1] == Fault::TransactionsRoot || seen.faults[1] == Fault::Malformed);
    assert!(!client.is_done());
    connect(&mut client, &servers[1]);
    run_until_faults(&mut client, &mut servers, &mut seen, 3);
    assert!(seen.faults[2] == Fault::ReceiptsRoot || seen.faults[2] == Fault::Malformed);
    assert!(!client.is_done());
    assert!(seen.blocks.len() == 4);
    connect(&mut client, &servers[3]);
    run_until_done(&mut client, &mut servers, &mut seen);
    assert_blocks_match(&seen.blocks);
    assert!(seen.faults.len() == 3);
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
    settings.sched.header_batch = 4;
    settings.sched.body_batch = 2;
    settings.sched.receipt_batch = 2;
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
    assert!(stats.timeouts[0] + stats.timeouts[1] + stats.timeouts[2] > 0);
    assert!(stats.empty[0] + stats.empty[1] + stats.empty[2] > 0);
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
    settings.sched.receipt_batch = 1;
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
