use crate::node::Config;
use crate::node::DropReason;
use crate::node::Event;
use crate::node::Node;
use crate::node::FIRST_RELAYED_ID;
use crate::serve::{self, Ask, Backlog, Cost, Desk, Limits, Meter, Seat, Verdict};
use ethwire::message;

const DEADLINE_MS: u64 = 30_000;
const FREE: Cost = Cost { reads: 0, micros: 0 };
const EMPTY: Backlog = Backlog { own: 0, all: 0 };

fn now() -> u64 {
    sys::time::monotonic_nanos() / 1_000_000
}

fn limits() -> Limits {
    Limits::of(1_000, 1)
}

#[test]
fn a_meter_fills_at_its_rate_up_to_its_depth_and_closes_when_overdrawn() {
    let mut meter = Meter::new(1_000, 4, 10_000);
    assert!(meter.open() && meter.level() == 4_000);
    meter.spend(4_000);
    assert!(!meter.open() && meter.level() == 0);
    meter.fill(10_000);
    assert!(!meter.open());
    meter.fill(10_001);
    assert!(meter.open() && meter.level() == 1);
    meter.spend(2_501);
    meter.fill(12_500);
    assert!(meter.level() == -1 && !meter.open());
    meter.fill(12_502);
    assert!(meter.level() == 1);
    meter.fill(99_000);
    assert!(meter.level() == 4_000);
    meter.spend(u64::MAX);
    assert!(meter.level() == -16_000);
    meter.fill(98_000);
    assert!(meter.level() == -16_000);
    let mut slow = Meter::new(1, 1, 0);
    slow.spend(1);
    slow.fill(999);
    assert!(!slow.open());
    slow.fill(1_000);
    assert!(slow.open());
    let mut none = Meter::new(0, 4, 0);
    assert!(!none.open());
    none.fill(1 << 40);
    assert!(!none.open());
}

#[test]
fn the_desk_takes_what_the_limits_allow_holds_what_must_wait_and_refuses_the_rest() {
    let mut rules = limits();
    rules.inflight = 2;
    rules.queued = 3;
    rules.refusals = 4;
    rules.held = 1;
    let mut desk = Desk::new(rules, 0);
    let (mut one, mut two) = (Seat::new(&rules, 0), Seat::new(&rules, 0));
    let ask = |peer: u64, snap: bool, code: u64| Ask { peer: peer, ticket: 0, snap: snap, code: code, version: 2, data: vec![1, 2, 3] };
    assert!(desk.admit(&mut one, serve::HEADERS, 3, EMPTY, true, 0) == Verdict::Take(1));
    assert!(desk.admit(&mut one, serve::BODIES, 3, EMPTY, true, 0) == Verdict::Take(2));
    assert!(desk.admit(&mut one, serve::BODIES, 3, EMPTY, true, 0) == Verdict::Hold);
    desk.hold(&mut one, ask(1, false, message::GET_BLOCK_BODIES));
    assert!(desk.admit(&mut one, serve::BODIES, 3, EMPTY, true, 0) == Verdict::Refuse);
    assert!(desk.release(&mut one, EMPTY, true, 0).is_none() && desk.served.held == 1);
    assert!(desk.settle(&mut one, 1, 10, FREE));
    let freed = desk.release(&mut one, EMPTY, true, 0).unwrap();
    assert!(freed.ticket == 3 && freed.code == message::GET_BLOCK_BODIES && desk.served.held == 0 && desk.waiting() == 2);
    assert!(desk.admit(&mut two, serve::ACCOUNT_RANGE, rules.request_bytes + 1, EMPTY, true, 0) == Verdict::Refuse);
    assert!(desk.admit(&mut two, serve::ACCOUNT_RANGE, 3, Backlog { own: rules.backlog + 1, all: 0 }, true, 0) == Verdict::Hold);
    assert!(desk.admit(&mut two, serve::ACCOUNT_RANGE, 3, Backlog { own: rules.backlog, all: 0 }, true, 0) == Verdict::Take(4));
    assert!(desk.waiting() == 3);
    assert!(desk.admit(&mut two, serve::ACCOUNT_RANGE, 3, EMPTY, true, 0) == Verdict::Hold);
    assert!(!desk.settle(&mut two, 2, 10, FREE));
    assert!(desk.settle(&mut one, 2, 10, FREE));
    assert!(!desk.settle(&mut one, 2, 10, FREE));
    assert!(desk.waiting() == 2 && desk.served.lost == 2 && desk.served.bytes == 20);
    assert!(desk.settle(&mut two, 4, rules.peer_bytes as usize * 4, FREE));
    assert!(desk.admit(&mut two, serve::BYTE_CODES, 3, EMPTY, false, 0) == Verdict::Hold);
    assert!(desk.admit(&mut two, serve::BYTE_CODES, 3, EMPTY, true, 0) == Verdict::Take(5));
    assert!(desk.settle(&mut two, 5, 0, Cost { reads: rules.peer_reads * 4 + 100, micros: 0 }));
    desk.hold(&mut two, ask(2, true, snap::message::GET_BYTE_CODES));
    assert!(desk.admit(&mut two, serve::BYTE_CODES, 3, EMPTY, true, 1) == Verdict::Refuse);
    assert!(desk.admit(&mut two, serve::BYTE_CODES, 3, EMPTY, true, 2) == Verdict::Refuse);
    assert!(desk.admit(&mut two, serve::BYTE_CODES, 3, EMPTY, true, 2) == Verdict::Refuse);
    assert!(desk.admit(&mut two, serve::BYTE_CODES, 3, EMPTY, true, 3) == Verdict::Flood);
    assert!(desk.served.floods == 1 && desk.served.refused == 5);
    assert!(desk.release(&mut two, EMPTY, false, 3).is_none());
    let freed = desk.release(&mut two, EMPTY, false, 20_000).unwrap();
    assert!(freed.ticket == 6 && freed.snap && desk.served.held == 0);
    assert!(desk.settle(&mut two, 6, 0, Cost { reads: 0, micros: rules.peer_micros * 4 + 1 }));
    assert!(desk.admit(&mut two, serve::BYTE_CODES, 3, EMPTY, false, 20_000) == Verdict::Hold);
    assert!(desk.served.asked[serve::BYTE_CODES] == 7 && desk.served.answered[serve::BYTE_CODES] == 2);
    desk.hold(&mut one, ask(1, false, message::GET_BLOCK_HEADERS));
    assert!(desk.waiting() == 1 && desk.served.held == 1);
    desk.leave(&one);
    assert!(desk.waiting() == 0 && desk.served.held == 0);
    let mut all = Desk::new(rules, 0);
    let mut seat = Seat::new(&rules, 0);
    assert!(all.admit(&mut seat, serve::HEADERS, 3, EMPTY, true, 0) == Verdict::Take(1));
    assert!(all.settle(&mut seat, 1, 0, Cost { reads: rules.total_reads * 4 + 1, micros: 0 }));
    let mut other = Seat::new(&rules, 0);
    assert!(all.admit(&mut other, serve::HEADERS, 3, EMPTY, true, 0) == Verdict::Hold);
    let mut busy = Desk::new(rules, 0);
    busy.orphan(Cost { reads: 0, micros: rules.total_micros * 4 + 1 });
    assert!(busy.admit(&mut other, serve::HEADERS, 3, EMPTY, true, 0) == Verdict::Hold);
    let mut wide = Desk::new(rules, 0);
    let mut seat = Seat::new(&rules, 0);
    assert!(wide.admit(&mut seat, serve::HEADERS, 3, EMPTY, true, 0) == Verdict::Take(1));
    assert!(wide.settle(&mut seat, 1, rules.total_bytes as usize * 4 + 1, FREE));
    let mut other = Seat::new(&rules, 0);
    assert!(wide.admit(&mut other, serve::HEADERS, 3, EMPTY, true, 0) == Verdict::Hold);
    assert!(wide.admit(&mut other, serve::HEADERS, 3, EMPTY, true, 60_000) == Verdict::Take(2));
}

#[test]
fn what_all_peers_make_the_node_keep_is_bounded_and_a_peer_that_owes_nothing_is_still_served() {
    let mut rules = limits();
    rules.answer = 100;
    rules.all_backlogs = 900;
    rules.request_bytes = 20;
    rules.held_bytes = 50;
    let mut desk = Desk::new(rules, 0);
    let (mut one, mut two) = (Seat::new(&rules, 0), Seat::new(&rules, 0));
    assert!(desk.admit(&mut one, serve::BODIES, 3, Backlog { own: 10, all: 350 }, true, 0) == Verdict::Take(1));
    assert!(desk.admit(&mut one, serve::BODIES, 20, Backlog { own: 10, all: 251 }, true, 0) == Verdict::Hold);
    let ask = |size: usize| Ask { peer: 1, ticket: 0, snap: false, code: message::GET_BLOCK_BODIES, version: 71, data: vec![1; size] };
    desk.hold(&mut one, ask(20));
    assert!(desk.admit(&mut one, serve::BODIES, 20, EMPTY, true, 0) == Verdict::Hold);
    desk.hold(&mut one, ask(20));
    assert!(desk.admit(&mut one, serve::BODIES, 11, EMPTY, true, 0) == Verdict::Refuse);
    assert!(desk.admit(&mut one, serve::BODIES, 10, EMPTY, true, 0) == Verdict::Hold);
    assert!(desk.release(&mut one, Backlog { own: 0, all: 251 }, true, 0).is_none());
    assert!(desk.release(&mut one, Backlog { own: 0, all: 250 }, true, 0).unwrap().ticket == 2);
    assert!(desk.admit(&mut one, serve::BODIES, 20, EMPTY, true, 0) == Verdict::Hold);
    assert!(desk.admit(&mut two, serve::BODIES, 3, Backlog { own: 1, all: 600 }, true, 0) == Verdict::Hold);
    assert!(desk.admit(&mut two, serve::BODIES, 3, Backlog { own: 0, all: 601 }, true, 0) == Verdict::Hold);
    assert!(desk.admit(&mut two, serve::BODIES, 3, Backlog { own: 0, all: 600 }, true, 0) == Verdict::Take(3));
    assert!(desk.admit(&mut two, serve::BODIES, 3, Backlog { own: 0, all: 500 }, true, 0) == Verdict::Hold);
}

#[test]
fn gossip_is_heard_within_its_own_budget() {
    let rules = limits();
    let mut desk = Desk::new(rules, 0);
    let mut seat = Seat::new(&rules, 0);
    assert!(desk.hears(&mut seat, (rules.gossip_bytes * rules.burst_secs) as usize, 0));
    assert!(!desk.hears(&mut seat, 1, 0));
    assert!(desk.hears(&mut seat, 1, 1_000));
    assert!(desk.served.asked[serve::GOSSIP] == 3 && desk.served.answered[serve::GOSSIP] == 2 && desk.served.refused == 1);
}

#[test]
fn literal_packing_is_read_back_by_the_decompressor() {
    for size in [0usize, 1, 59, 60, 61, 127, 128, 65_535, 65_536, 65_537, 200_000] {
        let mut data = Vec::with_capacity(size);
        let mut at = 0usize;
        while at < size {
            data.push((at * 31 + size) as u8);
            at += 1;
        }
        let mut packed = vec![7u8];
        serve::pack_literal(data.as_slice(), &mut packed);
        assert!(packed[0] == 7 && packed.len() <= 1 + size + size / 65_536 * 3 + 8);
        let mut back = Vec::new();
        assert!(snappy::decompress(&packed[1..], size, &mut back).is_ok());
        assert!(back == data, "size {}", size);
    }
}

fn config(tag: u8) -> Config {
    let secret = [tag; 32];
    let seed = [tag ^ 0x5a; 32];
    let mut config = Config::hoodi(&secret, &seed, 1_800_000_000);
    config.bind_ip = [127, 0, 0, 1];
    config.tcp_port = Some(0);
    config.status_wait_ms = 400;
    config.versions.push(message::ETH72);
    config.relay = true;
    config
}

fn pair(rules: Limits, pool: bool) -> (Node, Node, u64) {
    pair_of(rules, pool, config(0x42))
}

fn pair_of(rules: Limits, pool: bool, other: Config) -> (Node, Node, u64) {
    let mut settings = config(0x41);
    settings.serve = Some(rules);
    settings.pool = pool;
    settings.earliest = 7;
    settings.head_number = 900;
    joined(settings, other)
}

fn joined(settings: Config, other: Config) -> (Node, Node, u64) {
    let server = Node::new(settings).unwrap();
    let mut client = Node::new(other).unwrap();
    let key = *server.public_key();
    assert!(client.add_peer(&key, [127, 0, 0, 1], server.tcp_port()));
    let mut both = (server, client, 0);
    let start = now();
    loop {
        assert!(now() - start < DEADLINE_MS);
        both.0.poll(0).unwrap();
        both.1.poll(1).unwrap();
        let ready: Vec<u64> = both.1.peers().iter().filter(|peer| peer.ready).map(|peer| peer.id).collect();
        if ready.len() == 1 && both.0.peers().iter().any(|peer| peer.ready) {
            both.2 = ready[0];
            return both;
        }
    }
}

fn headers_request(id: u64) -> Vec<u8> {
    let mut payload = Vec::new();
    message::encode_get_block_headers(&message::GetBlockHeaders { request_id: id, start: message::BlockId::Number(5), limit: 3, skip: 0, reverse: false }, &mut payload);
    payload
}

fn turn(server: &mut Node, client: &mut Node, asks: &mut Vec<Ask>, reasons: &mut Vec<DropReason>) {
    server.poll(0).unwrap();
    asks.extend(server.take_asks());
    for event in server.take_events() {
        if let Event::Dropped { reason, .. } = event {
            reasons.push(reason);
        }
    }
    client.poll(1).unwrap();
}

#[test]
fn a_request_reaches_the_owner_and_its_packed_answer_reaches_the_peer() {
    let (mut server, mut client, peer) = pair(limits(), false);
    let seen = client.peers();
    assert!(seen[0].version == 72 && seen[0].snap == 2 && seen[0].earliest == 7 && seen[0].latest == 900);
    let id = FIRST_RELAYED_ID + 9;
    assert!(client.request(peer, false, message::GET_BLOCK_HEADERS, headers_request(id).as_slice()));
    let mut ranged = Vec::new();
    snap::message::encode_get_account_range(&snap::message::GetAccountRange { request_id: id + 1, root: [1u8; 32], origin: [0u8; 32], limit: [0xffu8; 32], bytes: 1000 }, &mut ranged);
    assert!(client.request(peer, true, snap::message::GET_ACCOUNT_RANGE, ranged.as_slice()));
    let mut nodes = Vec::new();
    let marker = rlp::begin_list(&mut nodes);
    rlp::encode_u64(&mut nodes, id + 2);
    rlp::end_list(&mut nodes, marker);
    assert!(client.request(peer, true, snap::message::GET_TRIE_NODES, nodes.as_slice()));
    let (mut asks, mut reasons) = (Vec::new(), Vec::new());
    let start = now();
    while asks.len() < 2 {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
    }
    assert!(asks[0].code == message::GET_BLOCK_HEADERS && !asks[0].snap && asks[0].version == 72 && asks[0].data == headers_request(id));
    assert!(asks[1].code == snap::message::GET_ACCOUNT_RANGE && asks[1].snap && asks[1].version == 2 && asks[1].data == ranged);
    assert!(server.waker().is_some() && server.served().waiting == 2);
    let mut reply = Vec::new();
    message::encode_response(id, &[&[0xc3, 1, 2, 3]], &mut reply);
    let mut packed = Vec::new();
    serve::pack_literal(reply.as_slice(), &mut packed);
    assert!(!server.answer(asks[0].peer, asks[0].ticket + 50, false, message::BLOCK_HEADERS, packed.as_slice(), FREE));
    assert!(!server.answer(asks[0].peer + 50, asks[0].ticket, false, message::BLOCK_HEADERS, packed.as_slice(), FREE));
    assert!(server.answer(asks[0].peer, asks[0].ticket, false, message::BLOCK_HEADERS, packed.as_slice(), FREE));
    assert!(!server.answer(asks[0].peer, asks[0].ticket, false, message::BLOCK_HEADERS, packed.as_slice(), FREE));
    let mut found = Vec::new();
    let start = now();
    while found.len() < 2 {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
        found.extend(client.take_replies());
    }
    assert!(found[0].snap && found[0].code == snap::message::TRIE_NODES && snap::message::request_id_of(found[0].data.as_slice()) == Ok(id + 2) && found[0].data.len() <= 12);
    assert!(!found[1].snap && found[1].code == message::BLOCK_HEADERS && found[1].data == reply);
    let served = server.served();
    assert!(served.asked[serve::HEADERS] == 1 && served.answered[serve::HEADERS] == 1 && served.asked[serve::TRIE_NODES] == 1 && served.answered[serve::TRIE_NODES] == 1);
    assert!(served.waiting == 1 && served.lost == 3 && served.bytes == packed.len() as u64 && reasons.is_empty());
}

#[test]
fn requests_beyond_the_limits_get_empty_answers_and_a_flood_ends_the_connection() {
    let mut rules = limits();
    rules.inflight = 1;
    rules.refusals = 6;
    rules.held = 0;
    let (mut server, mut client, peer) = pair(rules, false);
    let id = FIRST_RELAYED_ID;
    let mut cells = Vec::new();
    message::encode_get_cells(id + 1, &[[3u8; 32]], 5, &mut cells);
    let mut receipts = Vec::new();
    message::encode_get_receipts70(id + 2, 0, &[[4u8; 32]], &mut receipts);
    let mut codes = Vec::new();
    snap::message::encode_hash_request(id + 3, &[[5u8; 32]], 1000, &mut codes);
    assert!(client.request(peer, false, message::GET_BLOCK_HEADERS, headers_request(id).as_slice()));
    assert!(client.request(peer, false, message::GET_CELLS, cells.as_slice()));
    assert!(client.request(peer, false, message::GET_RECEIPTS, receipts.as_slice()));
    assert!(client.request(peer, true, snap::message::GET_BYTE_CODES, codes.as_slice()));
    assert!(client.request(peer, false, message::GET_BLOCK_BODIES, {
        let mut bodies = Vec::new();
        message::encode_hash_request(id + 4, &[[6u8; 32]], &mut bodies);
        bodies
    }.as_slice()));
    let (mut asks, mut reasons, mut found) = (Vec::new(), Vec::new(), Vec::new());
    let start = now();
    while found.len() < 4 {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
        found.extend(client.take_replies());
    }
    assert!(asks.len() == 1 && asks[0].code == message::GET_BLOCK_HEADERS);
    let empty = message::decode_cells(found[0].data.as_slice()).unwrap();
    assert!(found[0].code == message::CELLS && empty.request_id == id + 1 && empty.cells == 0 && empty.hashes.count() == Ok(0));
    let none = message::decode_receipts(found[1].data.as_slice(), message::ETH70).unwrap();
    assert!(found[1].code == message::RECEIPTS && none.request_id == id + 2 && !none.last_incomplete && none.blocks.count() == Ok(0));
    assert!(found[2].snap && found[2].code == snap::message::BYTE_CODES && snap::message::request_id_of(found[2].data.as_slice()) == Ok(id + 3));
    let bodies = message::decode_response(found[3].data.as_slice()).unwrap();
    assert!(found[3].code == message::BLOCK_BODIES && bodies.request_id == id + 4 && bodies.items.count() == Ok(0));
    assert!(server.served().refused == 4 && reasons.is_empty());
    for extra in 0..3u64 {
        assert!(client.request(peer, false, message::GET_BLOCK_HEADERS, headers_request(id + 10 + extra).as_slice()));
    }
    let start = now();
    while reasons.is_empty() {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
    }
    assert!(reasons == vec![DropReason::Flood] && server.served().floods == 1 && server.served().refused == 6 && server.served().waiting == 0);
    assert!(server.stats().bans == 1 && client.stats().bans == 0);
}

#[test]
fn requests_over_a_budget_wait_and_are_answered_in_their_order_when_it_allows() {
    let mut rules = limits();
    rules.inflight = 1;
    rules.held = 3;
    let (mut server, mut client, peer) = pair(rules, false);
    let id = FIRST_RELAYED_ID;
    for extra in 0..5u64 {
        assert!(client.request(peer, false, message::GET_BLOCK_HEADERS, headers_request(id + extra).as_slice()));
    }
    let (mut asks, mut reasons, mut found) = (Vec::new(), Vec::new(), Vec::new());
    let start = now();
    while found.len() < 1 {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
        found.extend(client.take_replies());
    }
    let refused = message::decode_response(found[0].data.as_slice()).unwrap();
    assert!(refused.request_id == id + 4 && refused.items.count() == Ok(0));
    assert!(asks.len() == 1 && server.served().held == 3 && server.served().waiting == 1 && server.served().refused == 1);
    let mut order = Vec::new();
    let start = now();
    while order.len() < 4 {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
        let taken: Vec<Ask> = asks.drain(..).collect();
        for ask in taken.iter() {
            assert!(server.served().waiting == 1);
            order.push(message::decode_get_block_headers(ask.data.as_slice()).unwrap().request_id);
            let mut reply = Vec::new();
            message::encode_response(order[order.len() - 1], &[&[0xc3, 1, 2, 3]], &mut reply);
            let mut packed = Vec::new();
            serve::pack_literal(reply.as_slice(), &mut packed);
            assert!(server.answer(ask.peer, ask.ticket, false, message::BLOCK_HEADERS, packed.as_slice(), FREE));
        }
    }
    assert!(order == vec![id, id + 1, id + 2, id + 3]);
    let start = now();
    while found.len() < 5 {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
        found.extend(client.take_replies());
    }
    let served = server.served();
    assert!(served.held == 0 && served.waiting == 0 && served.answered[serve::HEADERS] == 4 && served.refused == 1 && reasons.is_empty() && asks.is_empty());
}

#[test]
fn a_peer_dropped_for_a_flood_is_turned_away_when_it_comes_back() {
    let mut rules = limits();
    rules.inflight = 1;
    rules.held = 0;
    rules.refusals = 0;
    let mut eager = config(0x42);
    eager.retry_ms = 50;
    let (mut server, mut client, peer) = pair_of(rules, false, eager);
    for extra in 0..2u64 {
        assert!(client.request(peer, false, message::GET_BLOCK_HEADERS, headers_request(FIRST_RELAYED_ID + extra).as_slice()));
    }
    let (mut asks, mut reasons) = (Vec::new(), Vec::new());
    let start = now();
    while reasons.len() < 3 {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
        let again: Vec<u64> = client.peers().iter().filter(|peer| peer.ready).map(|peer| peer.id).collect();
        if reasons.len() > 0 && again.len() == 1 {
            client.request(again[0], false, message::GET_BLOCK_HEADERS, headers_request(FIRST_RELAYED_ID + 9).as_slice());
        }
    }
    assert!(reasons == vec![DropReason::Flood, DropReason::Banned, DropReason::Banned]);
    assert!(asks.len() == 1 && server.served().asked[serve::HEADERS] == 2 && server.stats().bans == 1);
}

#[test]
fn a_small_frame_that_claims_a_large_message_ends_the_connection_and_the_peer_is_not_dialed_again() {
    let (mut server, mut client, peer) = pair(limits(), false);
    assert!(client.request(peer, false, message::GET_BLOCK_HEADERS, headers_request(FIRST_RELAYED_ID).as_slice()));
    let (mut asks, mut reasons) = (Vec::new(), Vec::new());
    let start = now();
    while asks.is_empty() {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
    }
    assert!(server.answer(asks[0].peer, asks[0].ticket, false, message::BLOCK_HEADERS, &[0x80, 0x80, 0x40, 0x00, 0x61], FREE));
    let mut ended = Vec::new();
    while ended.is_empty() {
        assert!(now() - start < DEADLINE_MS);
        server.poll(1).unwrap();
        client.poll(1).unwrap();
        for event in client.take_events() {
            if let Event::Dropped { reason, .. } = event {
                ended.push(reason);
            }
        }
    }
    assert!(matches!(ended[0], DropReason::Conn(crate::conn::ConnFault::Frame(_))));
    assert!(client.stats().bans == 1 && server.stats().bans == 0);
}

#[test]
fn the_peer_with_the_most_unfinished_input_is_dropped_when_all_peers_hold_too_much() {
    let bytes: Vec<u8> = {
        let mut state = 7u32;
        (0..6 << 20).map(|_| { state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345); (state >> 16) as u8 }).collect()
    };
    for (most, dropped) in [(3usize << 20, true), (64 << 20, false)] {
        let mut settings = config(0x41);
        settings.serve = Some(limits());
        settings.most_input = most;
        let (mut server, mut client, peer) = joined(settings, config(0x42));
        assert!(client.request(peer, false, message::TRANSACTIONS, bytes.as_slice()));
        assert!(client.request(peer, false, message::GET_BLOCK_HEADERS, headers_request(FIRST_RELAYED_ID).as_slice()));
        let (mut asks, mut reasons) = (Vec::new(), Vec::new());
        let start = now();
        while reasons.is_empty() && asks.is_empty() {
            assert!(now() - start < DEADLINE_MS);
            turn(&mut server, &mut client, &mut asks, &mut reasons);
        }
        assert!(if dropped { reasons == vec![DropReason::Flood] && asks.is_empty() } else { reasons.is_empty() && asks.len() == 1 });
        assert!(server.stats().bans == 0);
    }
}

#[test]
fn a_request_that_does_not_parse_ends_the_connection() {
    let (mut server, mut client, peer) = pair(limits(), false);
    assert!(client.request(peer, false, message::GET_BLOCK_BODIES, &[0xc2, 0x05, 0x05]));
    let (mut asks, mut reasons) = (Vec::new(), Vec::new());
    let start = now();
    while reasons.is_empty() {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
    }
    assert!(reasons == vec![DropReason::Flood] && asks.is_empty());
}

#[test]
fn a_peer_that_asks_and_never_reads_is_left_alone_and_then_dropped() {
    let mut rules = limits();
    rules.inflight = 64;
    rules.backlog = 64 * 1024 * 1024;
    rules.all_backlogs = 1 << 30;
    rules.peer_bytes = 1 << 40;
    rules.total_bytes = 1 << 40;
    rules.stall_ms = 150;
    rules.stall_drop_ms = 1_200;
    let (mut server, mut client, peer) = pair(rules, false);
    for extra in 0..16u64 {
        assert!(client.request(peer, false, message::GET_BLOCK_HEADERS, headers_request(FIRST_RELAYED_ID + extra).as_slice()));
    }
    let (mut asks, mut reasons) = (Vec::new(), Vec::new());
    let start = now();
    while asks.len() < 16 {
        assert!(now() - start < DEADLINE_MS);
        turn(&mut server, &mut client, &mut asks, &mut reasons);
    }
    let mut big = Vec::new();
    let mut body = vec![0u8; 1 << 20];
    let mut state = 1u32;
    for byte in body.iter_mut() {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        *byte = (state >> 16) as u8;
    }
    serve::pack_literal({
        let mut reply = Vec::new();
        message::encode_response(1, &[], &mut reply);
        rlp::encode_bytes(&mut reply, body.as_slice());
        body = reply;
        body.as_slice()
    }, &mut big);
    for ask in asks.iter() {
        assert!(server.answer(ask.peer, ask.ticket, false, message::BLOCK_HEADERS, big.as_slice(), FREE));
    }
    for extra in 0..200u64 {
        client.request(peer, false, message::GET_BLOCK_HEADERS, headers_request(FIRST_RELAYED_ID + 100 + extra).as_slice());
    }
    client.poll(0).unwrap();
    let (mut later, start) = (Vec::new(), now());
    let mut quiet_from = None;
    while reasons.is_empty() {
        assert!(now() - start < DEADLINE_MS);
        server.poll(5).unwrap();
        let fresh = server.take_asks();
        if now() - start > 400 {
            let asked = server.served().asked[serve::HEADERS];
            if quiet_from.is_none() {
                for extra in 0..50u64 {
                    client.request(peer, false, message::GET_BLOCK_HEADERS, headers_request(FIRST_RELAYED_ID + 1_000 + extra).as_slice());
                }
                client.flush(now());
            }
            assert!(*quiet_from.get_or_insert(asked) == asked && fresh.is_empty());
        }
        later.extend(fresh);
        for event in server.take_events() {
            if let Event::Dropped { reason, .. } = event {
                reasons.push(reason);
            }
        }
    }
    assert!(reasons == vec![DropReason::Stalled] && server.served().stalled == 1 && now() - start >= 1_000);
    assert!(server.peers().is_empty() && server.served().waiting == 0);
}

#[test]
fn announcements_are_handed_on_only_when_a_pool_listens() {
    for pool in [false, true] {
        let (mut server, mut client, peer) = pair(limits(), pool);
        let mut hashes = Vec::new();
        message::encode_new_pooled_transaction_hashes72(&[2], &[100], &[[9u8; 32]], 0, &mut hashes).unwrap();
        assert!(client.request(peer, false, message::NEW_POOLED_TRANSACTION_HASHES, hashes.as_slice()));
        let mut pooled = Vec::new();
        message::encode_hash_request(FIRST_RELAYED_ID + 1, &[[9u8; 32]], &mut pooled);
        assert!(client.request(peer, false, message::GET_POOLED_TRANSACTIONS, pooled.as_slice()));
        let (mut asks, mut reasons) = (Vec::new(), Vec::new());
        let start = now();
        while asks.iter().filter(|ask: &&Ask| ask.code == message::GET_POOLED_TRANSACTIONS).count() == 0 {
            assert!(now() - start < DEADLINE_MS);
            turn(&mut server, &mut client, &mut asks, &mut reasons);
        }
        assert!(asks.len() == if pool { 2 } else { 1 });
        if pool {
            assert!(asks[0].ticket == 0 && asks[0].code == message::NEW_POOLED_TRANSACTION_HASHES && asks[0].data == hashes && asks[0].version == 72);
            assert!(server.served().answered[serve::GOSSIP] == 1);
        }
        assert!(reasons.is_empty());
    }
}

#[test]
fn one_turn_starts_no_more_dials_than_the_limit() {
    let server = Node::new(config(0x41)).unwrap();
    let mut settings = config(0x52);
    settings.max_dials = 3;
    let mut node = Node::new(settings).unwrap();
    for tag in 1..10u8 {
        assert!(node.add_peer(&[tag; 64], [127, 0, 0, 1], server.tcp_port()));
    }
    node.poll(0).unwrap();
    assert_eq!(node.stats().dials, 3);
    assert_eq!(node.peers().len(), 3);
}

#[test]
fn a_fault_keeps_the_key_away_and_a_flood_the_address_too() {
    let mut node = Node::new(config(0x53)).unwrap();
    node.keep_away(&[1; 64], [10, 0, 0, 1], false);
    node.keep_away(&[2; 64], [10, 0, 0, 2], true);
    let at = now();
    assert!(node.banned(&[1; 64], [10, 0, 0, 9], at));
    assert!(!node.banned(&[3; 64], [10, 0, 0, 1], at));
    assert!(node.banned(&[2; 64], [10, 0, 0, 9], at));
    assert!(node.banned(&[3; 64], [10, 0, 0, 2], at));
    assert!(!node.banned(&[3; 64], [10, 0, 0, 3], at));
    assert!(!node.banned(&[1; 64], [10, 0, 0, 1], at + 2 * 3_600_000));
}
