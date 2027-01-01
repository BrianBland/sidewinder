use crate::op_stack;
use crate::vectors::*;
use crate::op_stack::MAX_GOSSIP_BYTES;
use crate::protobuf::Malformed;
use crate::rpc::message_len;
use crate::{Config, Heard, MessageId, Offence, Opener, Outbound, PeerKey, Penalty, PublishError, Refusals, Router, Rpc, RpcBuilder, Subscription, Validation};

fn body(frame: &[u8]) -> &[u8] {
    let (body, rest) = crate::protobuf::read_frame(frame, usize::MAX).unwrap().unwrap();
    assert!(rest.is_empty());
    body
}

fn id_of(topic: &[u8], data: &[u8]) -> MessageId {
    op_stack::message_id(topic, data, MAX_GOSSIP_BYTES).0
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Message(MessageId),
    Penalty(PeerKey, Offence, u32),
}

fn penalties(router: &mut Router) -> Vec<Event> {
    router.take_penalties().into_iter().map(|Penalty { peer, offence, total }| Event::Penalty(peer, offence, total)).collect()
}

fn deliver(router: &mut Router, peer: PeerKey, rpc: &[u8], now: u64) -> Vec<Event> {
    let heard: Vec<Heard> = router.handle_rpc(peer, &Rpc::decode(rpc).unwrap(), now);
    let mut events = penalties(router);
    events.extend(heard.iter().map(|heard| Event::Message(heard.id)));
    events
}

fn drain(router: &mut Router) -> Vec<Outbound> {
    router.take_outbound()
}

fn beat(router: &mut Router, now: u64) -> (Vec<Outbound>, Vec<Event>) {
    router.heartbeat(now);
    (drain(router), penalties(router))
}

fn report(router: &mut Router, id: &MessageId, data: &[u8], validation: Validation, now: u64) -> Vec<Event> {
    router.report_validation(id, TOPIC, data, validation, now);
    penalties(router)
}

fn opener(outbound: bool) -> Opener {
    if outbound { Opener::Us } else { Opener::Them }
}

fn frames_to(outbound: &[Outbound], peer: PeerKey) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for entry in outbound {
        if entry.peer == peer {
            frames.push(entry.frame.clone());
        }
    }
    frames
}

fn recipients(outbound: &[Outbound], frame: &[u8]) -> Vec<PeerKey> {
    let mut peers = Vec::new();
    for entry in outbound {
        if entry.frame.as_slice() == frame {
            peers.push(entry.peer);
        }
    }
    peers.sort();
    peers
}

fn copied<T: Copy>(source: &[T]) -> Vec<T> {
    let mut copy = Vec::new();
    for index in 0..source.len() {
        copy.push(source[index]);
    }
    copy
}

fn sent(peer: PeerKey, frame: &[u8]) -> Outbound {
    Outbound { peer, frame: copied(frame) }
}

fn sorted(keys: &[PeerKey]) -> Vec<PeerKey> {
    let mut copy = copied(keys);
    copy.sort();
    copy
}

fn network(peers: u64, outbound_peers: u64, seed: u64) -> Router {
    let mut router = Router::new(Config::OP_STACK, seed);
    router.subscribe(TOPIC, 0);
    assert!(drain(&mut router).is_empty());
    for peer in 1..=peers {
        router.add_peer(peer, opener(peer <= outbound_peers));
        let hello = drain(&mut router);
        assert_eq!(hello, vec![sent(peer, SUBSCRIBE_FRAME)]);
        assert!(deliver(&mut router, peer, body(SUBSCRIBE_FRAME), 0).is_empty());
    }
    assert!(drain(&mut router).is_empty());
    router
}

fn ihave_frame(topic: &[u8], ids: &[MessageId]) -> Vec<u8> {
    let mut builder = RpcBuilder::new();
    builder.ihave(topic, ids);
    builder.take_frame().unwrap()
}

fn iwant_frame(ids: &[MessageId]) -> Vec<u8> {
    let mut builder = RpcBuilder::new();
    builder.iwant(ids);
    builder.take_frame().unwrap()
}

fn vector_ids(range: std::ops::Range<usize>) -> Vec<MessageId> {
    let mut ids = Vec::new();
    for index in range {
        ids.push(MessageId::new(IDS[index]).unwrap());
    }
    ids
}

#[test]
fn builder_output_matches_the_oracle_encoding() {
    let ids = vector_ids(0..4);
    let mut builder = RpcBuilder::new();
    assert_eq!(builder.take_frame(), None);
    builder.subscription(Subscription::Join(TOPIC));
    builder.message(TOPIC, PAYLOAD_A);
    builder.ihave(TOPIC, &ids[0..2]);
    builder.iwant(&ids[2..4]);
    builder.graft(TOPIC);
    builder.prune(OTHER_TOPIC, 60);
    let length = body(EVERYTHING_FRAME).len();
    assert!(builder.has_room_for(1, length + 1) && !builder.has_room_for(1, length));
    assert_eq!(builder.take_frame().unwrap(), EVERYTHING_FRAME);
    assert!(builder.has_room_for(usize::MAX, 0));
    assert_eq!(ihave_frame(TOPIC, &ids[0..3]).as_slice(), IHAVE_FRAME);
    assert_eq!(iwant_frame(&ids[0..3]).as_slice(), IWANT_FRAME);
    builder.message(TOPIC, PAYLOAD_A);
    builder.message(TOPIC, PAYLOAD_B);
    assert!(!builder.has_room_for(1, message_len(TOPIC, PAYLOAD_A) + message_len(TOPIC, PAYLOAD_B)));
    assert_eq!(builder.take_frame().unwrap(), MESSAGE_A_AND_B_FRAME);
}

#[test]
fn decoder_reads_oracle_and_foreign_encodings() {
    let rpc = Rpc::decode(body(EVERYTHING_FRAME)).unwrap();
    assert_eq!(rpc.subscriptions, [Subscription::Join(TOPIC)]);
    assert_eq!(rpc.messages.len(), 1);
    assert_eq!((rpc.messages[0].topic, rpc.messages[0].data), (Some(TOPIC), PAYLOAD_A));
    assert_eq!(rpc.ihave, [(TOPIC, vec![IDS[0], IDS[1]])]);
    assert_eq!(rpc.iwant, [IDS[2], IDS[3]]);
    assert_eq!(rpc.graft, [TOPIC]);
    assert_eq!(rpc.prune, [(OTHER_TOPIC, Some(60))]);

    let rpc = Rpc::decode(FOREIGN_RPC).unwrap();
    assert_eq!(rpc.subscriptions, [Subscription::Leave(OTHER_TOPIC), Subscription::Join(TOPIC)]);
    assert_eq!(rpc.messages.len(), 3);
    assert_eq!((rpc.messages[0].topic, rpc.messages[0].data), (None, PAYLOAD_A));
    assert_eq!(rpc.messages[1].topic, None);
    assert_eq!((rpc.messages[2].topic, rpc.messages[2].data), (Some(TOPIC), FOREIGN_PAYLOAD_TAIL));
    assert_eq!(rpc.prune, [(OTHER_TOPIC, Some(77)), (rpc.prune[1].0, None)]);
    assert_eq!(rpc.idontwant.len(), 2);
    assert_eq!(rpc.graft.len(), 1);
    assert_eq!(rpc.ihave, [(OTHER_TOPIC, vec![IDS[4], IDS[5]])]);
    assert_eq!(rpc.iwant, [IDS[3], IDS[1]]);
}

#[test]
fn truncated_rpcs_never_decode_past_their_input() {
    let rpc = body(EVERYTHING_FRAME);
    let mut failures = 0;
    for cut in 0..rpc.len() {
        match Rpc::decode(&rpc[0..cut]) {
            Ok(rpc) => assert!(rpc.graft.is_empty()),
            Err(Malformed) => failures += 1,
        }
    }
    assert!(failures > rpc.len() - 8);
    assert_eq!(Rpc::decode(&[0x1a, 0x04, 0x0a, 0x05, 0x01, 0x02]), Err(Malformed));
}

#[test]
fn control_ids_and_entries_are_bounded() {
    let mut control = Vec::new();
    for _ in 0..300 {
        let mut entry = Vec::new();
        crate::protobuf::put_bytes_field(&mut entry, 1, TOPIC);
        for id in 0..100u8 {
            crate::protobuf::put_bytes_field(&mut entry, 2, &[id]);
        }
        crate::protobuf::put_bytes_field(&mut control, 1, &entry);
    }
    let mut rpc = Vec::new();
    crate::protobuf::put_bytes_field(&mut rpc, 3, &control);
    let decoded = Rpc::decode(&rpc).unwrap();
    assert_eq!(decoded.ihave.len(), 256);
    assert_eq!(decoded.ihave.iter().map(|(_, ids)| ids.len()).sum::<usize>(), 5000);
}

fn decode_time(control: &[u8]) -> std::time::Duration {
    let mut rpc = Vec::new();
    crate::protobuf::put_bytes_field(&mut rpc, 3, control);
    let once = || {
        let started = std::time::Instant::now();
        assert!(Rpc::decode(&rpc).unwrap().ihave.len() <= 255);
        started.elapsed()
    };
    [(); 5].map(|()| once()).into_iter().min().unwrap()
}

#[test]
fn ihave_entries_cost_the_same_however_many_are_held() {
    let unkept = [0x0a, 0x00].repeat(2 << 20);
    let held = [0x0a, 0x02, 0x0a, 0x00].repeat(255);
    let (alone, after) = (decode_time(&unkept), decode_time(&[held, unkept].concat()));
    assert!(after < alone * 4, "{after:?} with 255 entries held, {alone:?} with none");
}

#[test]
fn topic_names_longer_than_any_topic_are_not_kept() {
    let mut router = network(1, 0, 1);
    let long = vec![b'a'; 1 << 20];
    let mut builder = RpcBuilder::new();
    builder.subscription(Subscription::Join(&long));
    deliver(&mut router, 1, body(&builder.take_frame().unwrap()), 0);
    assert_eq!(router.topic_peers(&long), 0);
    assert_eq!(router.topic_peers(TOPIC), 1);
}

#[test]
fn op_stack_message_ids_match_the_oracle() {
    for case in OP_MESSAGE_IDS {
        let (id, plain) = op_stack::message_id(case.0, case.1, MAX_GOSSIP_BYTES);
        assert_eq!(id.as_bytes(), case.2.as_slice());
        assert_eq!(plain.is_some(), case.3);
    }
}

#[test]
fn heartbeat_grafts_up_to_the_target_and_then_settles() {
    for seed in 1..6u64 {
        let mut router = network(20, 3, seed);
        let (outbound, events) = beat(&mut router, 500);
        assert!(events.is_empty());
        let grafted = recipients(&outbound, GRAFT_FRAME);
        assert_eq!(grafted.len(), outbound.len());
        assert_eq!(grafted, sorted(router.mesh_peers(TOPIC)));
        let mut distinct = grafted.clone();
        distinct.dedup();
        assert_eq!(distinct.len(), grafted.len());
        let mut outbound_members = 0;
        for peer in &grafted {
            if *peer <= 3 {
                outbound_members += 1;
            }
        }
        assert!(outbound_members >= 2);
        assert!(grafted.len() >= 8 && grafted.len() <= 10);
        let (outbound, _) = beat(&mut router, 1000);
        assert!(outbound.is_empty());
    }
}

#[test]
fn subscribing_with_known_peers_grafts_immediately() {
    let mut router = Router::new(Config::OP_STACK, 7);
    for peer in 1..=10u64 {
        router.add_peer(peer, Opener::Them);
        deliver(&mut router, peer, body(SUBSCRIBE_BOTH_FRAME), 0);
    }
    assert!(drain(&mut router).is_empty());
    router.subscribe(TOPIC, 0);
    router.subscribe(TOPIC, 0);
    let outbound = drain(&mut router);
    assert_eq!(outbound.len(), 10);
    assert_eq!(recipients(&outbound, SUBSCRIBE_AND_GRAFT_FRAME), sorted(router.mesh_peers(TOPIC)));
    assert_eq!(recipients(&outbound, SUBSCRIBE_AND_GRAFT_FRAME).len(), 8);
    assert_eq!(recipients(&outbound, SUBSCRIBE_FRAME).len(), 2);
}

#[test]
fn accepted_messages_are_forwarded_once_to_mesh_peers_that_did_not_send_them() {
    let mut router = network(20, 0, 3);
    beat(&mut router, 500);
    let mesh = sorted(router.mesh_peers(TOPIC));
    let id = id_of(TOPIC, PAYLOAD_A);
    let events = deliver(&mut router, mesh[0], body(MESSAGE_A_FRAME), 600);
    assert_eq!(events, vec![Event::Message(id)]);
    assert!(deliver(&mut router, mesh[1], body(MESSAGE_A_FRAME), 601).is_empty());
    assert!(drain(&mut router).is_empty());
    assert!(report(&mut router, &id, PAYLOAD_A, Validation::Accept, 602).is_empty());
    let outbound = drain(&mut router);
    assert_eq!(outbound.len(), 6);
    assert_eq!(recipients(&outbound, MESSAGE_A_FRAME), copied(&mesh[2..]));
    assert!(deliver(&mut router, mesh[2], body(MESSAGE_A_FRAME), 700).is_empty());
    assert!(drain(&mut router).is_empty());

    let events = deliver(&mut router, mesh[3], body(MESSAGE_A_AND_B_FRAME), 800);
    assert_eq!(events, vec![Event::Message(id_of(TOPIC, PAYLOAD_B))]);
}

#[test]
fn rejected_and_ignored_messages_are_not_forwarded_or_redelivered() {
    let mut router = network(8, 0, 3);
    beat(&mut router, 500);
    let id = id_of(TOPIC, PAYLOAD_A);
    deliver(&mut router, 1, body(MESSAGE_A_FRAME), 600);
    deliver(&mut router, 2, body(MESSAGE_A_FRAME), 600);
    assert_eq!(report(&mut router, &id, PAYLOAD_A, Validation::Reject, 601), vec![Event::Penalty(1, Offence::RejectedMessage, 10)]);
    assert!(drain(&mut router).is_empty());
    assert!(deliver(&mut router, 3, body(MESSAGE_A_FRAME), 602).is_empty());
    assert_eq!(router.peer_penalty(2), Some(0));
    let (outbound, _) = beat(&mut router, 1000);
    assert_eq!(recipients(&outbound, PRUNE_FRAME), vec![1]);
    assert_eq!(router.mesh_peers(TOPIC).len(), 7);

    let other = id_of(TOPIC, PAYLOAD_B);
    deliver(&mut router, 4, body(MESSAGE_B_FRAME), 1100);
    assert!(report(&mut router, &other, PAYLOAD_B, Validation::Ignore, 1101).is_empty());
    assert!(drain(&mut router).is_empty());
}

#[test]
fn messages_violating_strict_no_sign_are_penalized_and_foreign_control_is_applied() {
    let mut router = network(3, 0, 3);
    let events = deliver(&mut router, 1, FOREIGN_RPC, 100);
    let tail_id = id_of(TOPIC, FOREIGN_PAYLOAD_TAIL);
    assert_eq!(
        events,
        vec![
            Event::Penalty(1, Offence::InvalidMessage, 10),
            Event::Penalty(1, Offence::InvalidMessage, 20),
            Event::Message(tail_id),
        ]
    );
    assert!(router.mesh_peers(TOPIC).is_empty());
    assert_eq!(drain(&mut router), vec![sent(1, PRUNE_FRAME)]);
    let events = deliver(&mut router, 1, body(GRAFT_FRAME), 200);
    assert_eq!(events, vec![Event::Penalty(1, Offence::GraftDuringBackoff, 25)]);
    assert_eq!(drain(&mut router), vec![sent(1, PRUNE_FRAME)]);
}

#[test]
fn a_prune_is_respected_until_its_backoff_and_slack_have_passed() {
    let mut router = network(6, 0, 9);
    beat(&mut router, 500);
    assert_eq!(router.mesh_peers(TOPIC).len(), 6);
    assert!(deliver(&mut router, 1, body(PRUNE_FRAME), 1000).is_empty());
    assert_eq!(router.mesh_peers(TOPIC).len(), 5);
    let mut now = 1000;
    let mut regrafted_at = 0;
    while now < 70_000 {
        now += 500;
        let (outbound, _) = beat(&mut router, now);
        if !outbound.is_empty() {
            assert_eq!(outbound, vec![sent(1, GRAFT_FRAME)]);
            regrafted_at = now;
            break;
        }
    }
    assert_eq!(regrafted_at, 1000 + 60_000 + 1500);
    assert_eq!(router.mesh_peers(TOPIC).len(), 6);
}

#[test]
fn grafts_during_backoff_are_pruned_and_accepted_afterwards() {
    let mut router = network(1, 0, 9);
    beat(&mut router, 500);
    deliver(&mut router, 1, body(PRUNE_FRAME), 1000);
    let events = deliver(&mut router, 1, body(GRAFT_FRAME), 2000);
    assert_eq!(events, vec![Event::Penalty(1, Offence::GraftDuringBackoff, 5)]);
    assert_eq!(drain(&mut router), vec![sent(1, PRUNE_FRAME)]);
    assert!(router.mesh_peers(TOPIC).is_empty());
    assert!(deliver(&mut router, 1, body(GRAFT_FRAME), 62_000).is_empty());
    assert!(drain(&mut router).is_empty());
    assert_eq!(router.mesh_peers(TOPIC), &[1]);
    assert!(deliver(&mut router, 1, body(GRAFT_FRAME), 62_001).is_empty());
    assert_eq!(router.mesh_peers(TOPIC), &[1]);
}

#[test]
fn inbound_grafts_stop_at_the_high_watermark_and_excess_is_pruned_keeping_outbound_peers() {
    for seed in 1..12u64 {
        let mut router = Router::new(Config::OP_STACK, seed);
        router.subscribe(TOPIC, 0);
        for peer in 1..=15u64 {
            router.add_peer(peer, opener(peer == 15));
        }
        drain(&mut router);
        for peer in 1..=12u64 {
            assert!(deliver(&mut router, peer, body(GRAFT_FRAME), 10).is_empty());
            assert!(drain(&mut router).is_empty());
        }
        deliver(&mut router, 13, body(GRAFT_FRAME), 10);
        assert_eq!(drain(&mut router), vec![sent(13, PRUNE_FRAME)]);
        deliver(&mut router, 15, body(GRAFT_FRAME), 10);
        assert!(drain(&mut router).is_empty());
        assert_eq!(router.mesh_peers(TOPIC).len(), 13);
        let (outbound, _) = beat(&mut router, 500);
        let mesh = sorted(router.mesh_peers(TOPIC));
        assert_eq!(mesh.len(), 8);
        assert!(mesh.contains(&15));
        let pruned = recipients(&outbound, PRUNE_FRAME);
        assert_eq!(pruned.len(), 5);
        assert_eq!(outbound.len(), 5);
        for peer in &pruned {
            assert!(!mesh.contains(peer));
        }
    }
}

#[test]
fn ihave_triggers_one_bounded_iwant_and_unkept_promises_are_penalized() {
    let mut router = network(4, 0, 5);
    beat(&mut router, 500);
    deliver(&mut router, 3, body(MESSAGE_A_FRAME), 600);
    let seen = id_of(TOPIC, PAYLOAD_A);
    let mut advertised = vector_ids(0..3);
    advertised.insert(1, seen);
    let oversized = [7u8; 33];
    let mut builder = RpcBuilder::new();
    builder.ihave(TOPIC, &advertised);
    builder.ihave(OTHER_TOPIC, &vector_ids(3..5));
    let raw = builder.take_frame().unwrap();
    let mut with_oversized = copied(body(&raw));
    let mut extra = Vec::new();
    crate::protobuf::put_bytes_field(&mut extra, 1, TOPIC);
    crate::protobuf::put_bytes_field(&mut extra, 2, &oversized);
    let mut control = Vec::new();
    crate::protobuf::put_bytes_field(&mut control, 1, &extra);
    crate::protobuf::put_bytes_field(&mut with_oversized, 3, &control);
    assert!(deliver(&mut router, 1, &with_oversized, 700).is_empty());
    assert_eq!(drain(&mut router), vec![sent(1, IWANT_FRAME)]);
    assert!(deliver(&mut router, 2, body(IHAVE_FRAME), 701).is_empty());
    assert!(drain(&mut router).is_empty());

    let (_, events) = beat(&mut router, 3699);
    assert!(events.is_empty());
    let (_, events) = beat(&mut router, 3700);
    assert_eq!(
        events,
        vec![
            Event::Penalty(1, Offence::BrokenPromise, 1),
            Event::Penalty(1, Offence::BrokenPromise, 2),
            Event::Penalty(1, Offence::BrokenPromise, 3),
        ]
    );
    assert!(deliver(&mut router, 2, body(IHAVE_FRAME), 3800).is_empty());
    assert_eq!(drain(&mut router), vec![sent(2, IWANT_FRAME)]);
    router.remove_peer(2);
    let (_, events) = beat(&mut router, 10_000);
    assert!(events.is_empty());
}

#[test]
fn ihave_floods_within_one_heartbeat_are_ignored() {
    let mut router = network(2, 0, 5);
    beat(&mut router, 500);
    for round in 0..10u8 {
        let id = MessageId::new(&[round + 1, 0xaa]).unwrap();
        assert!(deliver(&mut router, 1, body(&ihave_frame(TOPIC, &[id])), 600).is_empty());
        assert_eq!(drain(&mut router), vec![Outbound { peer: 1, frame: iwant_frame(&[id]) }]);
    }
    let late = MessageId::new(&[0xbb]).unwrap();
    let events = deliver(&mut router, 1, body(&ihave_frame(TOPIC, &[late])), 600);
    assert_eq!(events, vec![Event::Penalty(1, Offence::ControlFlood, 1)]);
    assert!(deliver(&mut router, 1, body(&ihave_frame(TOPIC, &[late])), 600).is_empty());
    assert!(drain(&mut router).is_empty());
    beat(&mut router, 1000);
    assert!(deliver(&mut router, 1, body(&ihave_frame(TOPIC, &[late])), 1100).is_empty());
    assert_eq!(drain(&mut router), vec![Outbound { peer: 1, frame: iwant_frame(&[late]) }]);
}

#[test]
fn published_messages_reach_the_mesh_are_gossiped_and_served_a_bounded_number_of_times() {
    let mut router = network(20, 0, 11);
    beat(&mut router, 500);
    let mesh = sorted(router.mesh_peers(TOPIC));
    let id = id_of(TOPIC, PAYLOAD_A);
    assert_eq!(router.publish(TOPIC, PAYLOAD_A, &id, 600), Ok(8));
    assert_eq!(router.publish(TOPIC, PAYLOAD_A, &id, 601), Err(PublishError::Duplicate));
    let outbound = drain(&mut router);
    assert_eq!(recipients(&outbound, MESSAGE_A_FRAME), mesh);
    assert_eq!(outbound.len(), 8);
    assert!(deliver(&mut router, mesh[0], body(MESSAGE_A_FRAME), 650).is_empty());

    let expected_gossip = ihave_frame(TOPIC, &[id]);
    for round in 0..3u64 {
        let (outbound, _) = beat(&mut router, 1000 + 500 * round);
        let gossiped = recipients(&outbound, &expected_gossip);
        assert_eq!(gossiped.len(), 6);
        assert_eq!(outbound.len(), 6);
        for peer in &gossiped {
            assert!(!mesh.contains(peer));
        }
    }
    let (outbound, _) = beat(&mut router, 2500);
    assert!(outbound.is_empty());

    let mut asker = 1u64;
    while mesh.contains(&asker) {
        asker += 1;
    }
    let request = iwant_frame(&[id]);
    for _ in 0..3 {
        assert!(deliver(&mut router, asker, body(&request), 2600).is_empty());
        assert_eq!(drain(&mut router), vec![sent(asker, MESSAGE_A_FRAME)]);
    }
    deliver(&mut router, asker, body(&request), 2600);
    assert!(drain(&mut router).is_empty());
    for round in 0..7u64 {
        beat(&mut router, 3000 + 500 * round);
    }
    deliver(&mut router, mesh[0], body(&request), 6400);
    assert_eq!(drain(&mut router), vec![sent(mesh[0], MESSAGE_A_FRAME)]);
    beat(&mut router, 6500);
    deliver(&mut router, mesh[1], body(&request), 6600);
    assert!(drain(&mut router).is_empty());
    assert!(deliver(&mut router, mesh[1], body(MESSAGE_A_FRAME), 6700).is_empty());
}

#[test]
fn the_seen_cache_expires_after_its_ttl() {
    let mut router = network(2, 0, 11);
    let id = id_of(TOPIC, PAYLOAD_A);
    assert_eq!(deliver(&mut router, 1, body(MESSAGE_A_FRAME), 1000).len(), 1);
    report(&mut router, &id, PAYLOAD_A, Validation::Ignore, 1000);
    beat(&mut router, 120_999);
    assert!(deliver(&mut router, 2, body(MESSAGE_A_FRAME), 120_999).is_empty());
    beat(&mut router, 121_000);
    assert_eq!(deliver(&mut router, 2, body(MESSAGE_A_FRAME), 121_000), vec![Event::Message(id)]);
}

#[test]
fn publishing_without_a_mesh_falls_back_to_subscribed_peers_and_bounds_size() {
    let mut router = Router::new(Config::OP_STACK, 2);
    for peer in 1..=12u64 {
        router.add_peer(peer, Opener::Them);
        deliver(&mut router, peer, body(SUBSCRIBE_FRAME), 0);
    }
    router.add_peer(13, Opener::Them);
    let id = id_of(TOPIC, PAYLOAD_A);
    assert_eq!(router.publish(TOPIC, PAYLOAD_A, &id, 5), Ok(8));
    let outbound = drain(&mut router);
    let reached = recipients(&outbound, MESSAGE_A_FRAME);
    assert_eq!(reached.len(), 8);
    assert!(!reached.contains(&13));

    let mut small = Config::OP_STACK;
    small.max_transmit_bytes = message_len(TOPIC, PAYLOAD_A) - 1;
    let mut limited = Router::new(small, 2);
    assert_eq!(limited.publish(TOPIC, PAYLOAD_A, &id, 5), Err(PublishError::TooLarge));
}

#[test]
fn unsubscribing_prunes_the_mesh_with_the_short_backoff() {
    let mut router = network(9, 0, 4);
    beat(&mut router, 500);
    let mesh = sorted(router.mesh_peers(TOPIC));
    router.unsubscribe(TOPIC, 1000);
    router.unsubscribe(TOPIC, 1000);
    let outbound = drain(&mut router);
    assert_eq!(outbound.len(), 9);
    assert_eq!(recipients(&outbound, UNSUBSCRIBE_AND_PRUNE_FRAME), mesh);
    assert_eq!(recipients(&outbound, UNSUBSCRIBE_FRAME).len(), 1);
    assert!(router.mesh_peers(TOPIC).is_empty());
    assert!(deliver(&mut router, mesh[0], body(GRAFT_FRAME), 1100).is_empty());
    assert!(deliver(&mut router, mesh[0], body(MESSAGE_A_FRAME), 1100).is_empty());
    assert!(drain(&mut router).is_empty());

    router.subscribe(TOPIC, 2000);
    let outbound = drain(&mut router);
    assert_eq!(recipients(&outbound, SUBSCRIBE_FRAME).len(), 8);
    assert_eq!(recipients(&outbound, SUBSCRIBE_AND_GRAFT_FRAME).len(), 1);
    let (outbound, _) = beat(&mut router, 12_499);
    assert!(outbound.is_empty());
    let (outbound, _) = beat(&mut router, 12_500);
    assert_eq!(recipients(&outbound, GRAFT_FRAME).len(), 7);
}

#[test]
fn removed_and_unknown_peers_are_dropped_from_all_state() {
    let mut router = network(8, 0, 6);
    beat(&mut router, 500);
    router.remove_peer(3);
    assert_eq!(router.topic_peers(TOPIC), 7);
    assert!(!router.mesh_peers(TOPIC).contains(&3));
    assert!(deliver(&mut router, 3, body(GRAFT_FRAME), 600).is_empty());
    let id = id_of(TOPIC, PAYLOAD_A);
    router.publish(TOPIC, PAYLOAD_A, &id, 700).unwrap();
    assert!(frames_to(&drain(&mut router), 3).is_empty());
    assert!(deliver(&mut router, 5, body(UNSUBSCRIBE_FRAME), 800).is_empty());
    assert!(!router.mesh_peers(TOPIC).contains(&5));
    assert_eq!(router.mesh_peers(TOPIC).len(), 6);
}

fn busy() -> Config {
    Config { refusals: Some(Refusals { least_bytes: 100, most_ids: 4 }), max_seen: 4, max_messages_per_heartbeat: 3, reject_penalty: 4, max_promise_penalty: 1, ..Config::OP_STACK }
}

fn network_of(config: Config, peers: u64, seed: u64) -> Router {
    let mut router = Router::new(config, seed);
    router.subscribe(TOPIC, 0);
    for peer in 1..=peers {
        router.add_peer(peer, Opener::Them);
        drain(&mut router);
        assert!(deliver(&mut router, peer, body(SUBSCRIBE_FRAME), 0).is_empty());
    }
    router
}

fn refusal_frame(ids: &[MessageId]) -> Vec<u8> {
    let mut builder = RpcBuilder::new();
    builder.idontwant(ids);
    builder.take_frame().unwrap()
}

fn message_frame(data: &[u8]) -> Vec<u8> {
    let mut builder = RpcBuilder::new();
    builder.message(TOPIC, data);
    builder.take_frame().unwrap()
}

#[test]
fn a_large_message_is_refused_to_the_other_mesh_peers_that_understand_it_and_a_small_one_is_not() {
    let mut router = network_of(busy(), 20, 3);
    beat(&mut router, 500);
    let mesh = sorted(router.mesh_peers(TOPIC));
    router.set_refuses(mesh[0]);
    router.set_refuses(mesh[1]);
    router.set_refuses(mesh[2]);
    let outsider = (1..=20).find(|peer| !mesh.contains(peer)).unwrap();
    router.set_refuses(outsider);
    assert!(PAYLOAD_A.len() >= 100);
    let id = id_of(TOPIC, PAYLOAD_A);
    assert_eq!(deliver(&mut router, mesh[0], body(MESSAGE_A_FRAME), 600).len(), 1);
    router.heartbeat(1_200);
    let outbound = drain(&mut router);
    assert_eq!(recipients(&outbound, &refusal_frame(&[id])), vec![mesh[1], mesh[2]]);
    let small = [9u8; 40];
    assert_eq!(deliver(&mut router, mesh[0], body(&message_frame(&small)), 1_300).len(), 1);
    router.heartbeat(1_900);
    let outbound = drain(&mut router);
    assert!(recipients(&outbound, &refusal_frame(&[id_of(TOPIC, &small)])).is_empty());

    let mut plain = network_of(Config::OP_STACK, 20, 3);
    beat(&mut plain, 500);
    let mesh = sorted(plain.mesh_peers(TOPIC));
    plain.set_refuses(mesh[1]);
    deliver(&mut plain, mesh[0], body(MESSAGE_A_FRAME), 600);
    plain.heartbeat(1_200);
    assert!(recipients(&drain(&mut plain), &refusal_frame(&[id])).is_empty());
}

#[test]
fn a_peer_that_refused_a_message_is_not_sent_it_until_the_refusal_is_old() {
    let mut router = network_of(busy(), 20, 3);
    beat(&mut router, 500);
    let mesh = sorted(router.mesh_peers(TOPIC));
    let id = id_of(TOPIC, PAYLOAD_A);
    assert!(deliver(&mut router, mesh[3], body(&refusal_frame(&[id])), 550).is_empty());
    deliver(&mut router, mesh[0], body(MESSAGE_A_FRAME), 600);
    report(&mut router, &id, PAYLOAD_A, Validation::Accept, 610);
    let outbound = drain(&mut router);
    let mut expected = copied(&mesh[1..]);
    expected.retain(|peer| *peer != mesh[3]);
    assert_eq!(recipients(&outbound, MESSAGE_A_FRAME), expected);

    let other = [7u8; 300];
    let late = id_of(TOPIC, &other);
    assert!(deliver(&mut router, mesh[3], body(&refusal_frame(&[late])), 700).is_empty());
    beat(&mut router, 3_701);
    deliver(&mut router, mesh[0], body(&message_frame(&other)), 3_800);
    report(&mut router, &late, &other, Validation::Accept, 3_810);
    assert_eq!(recipients(&drain(&mut router), &message_frame(&other)), copied(&mesh[1..]));
}

#[test]
fn more_refusals_in_a_heartbeat_than_the_limit_are_dropped_and_cost_one_penalty() {
    let mut router = network_of(busy(), 3, 3);
    beat(&mut router, 500);
    let ids: Vec<MessageId> = (0..7u8).map(|index| MessageId::new(&[index + 1, 0xcc]).unwrap()).collect();
    let events = deliver(&mut router, 1, body(&refusal_frame(&ids)), 600);
    assert_eq!(events, vec![Event::Penalty(1, Offence::ControlFlood, 1)]);
    assert!(deliver(&mut router, 1, body(&refusal_frame(&ids)), 610).is_empty());
    beat(&mut router, 1_200);
    assert!(deliver(&mut router, 1, body(&refusal_frame(&ids[..4])), 1_300).is_empty());
    assert_eq!(router.peer_penalty(1), Some(1));
}

#[test]
fn only_the_newest_ids_are_remembered_when_the_seen_cache_is_full() {
    let mut router = network_of(Config { max_messages_per_heartbeat: usize::MAX, ..busy() }, 3, 3);
    beat(&mut router, 500);
    let datas: Vec<[u8; 50]> = (0..6u8).map(|index| [index + 1; 50]).collect();
    for data in datas.iter() {
        let events = deliver(&mut router, 1, body(&message_frame(data)), 600);
        assert_eq!(events.len(), 1);
        report(&mut router, &id_of(TOPIC, data), data, Validation::Ignore, 600);
        assert!(router.seen_count() <= 4 && router.held_count() == 0);
    }
    assert!(deliver(&mut router, 2, body(&message_frame(&datas[5])), 700).is_empty());
    assert!(deliver(&mut router, 2, body(&message_frame(&datas[2])), 700).is_empty());
    assert_eq!(deliver(&mut router, 2, body(&message_frame(&datas[0])), 700).len(), 1);
    assert_eq!(router.seen_count(), 4);
}

#[test]
fn messages_beyond_the_limit_of_a_heartbeat_are_not_admitted_and_cost_one_penalty() {
    let mut router = network_of(busy(), 3, 3);
    beat(&mut router, 500);
    let frames = |tags: std::ops::Range<u8>| -> Vec<u8> { tags.flat_map(|tag| body(&message_frame(&[tag; 50])).to_vec()).collect() };
    assert_eq!(deliver(&mut router, 1, &frames(0..2), 600).len(), 2);
    let events = deliver(&mut router, 1, &frames(2..7), 600);
    assert_eq!(events, [Event::Penalty(1, Offence::MessageFlood, 2), Event::Message(id_of(TOPIC, &[2; 50]))]);
    assert!(deliver(&mut router, 1, &frames(7..12), 600).is_empty());
    assert_eq!(deliver(&mut router, 2, &frames(20..23), 600).len(), 3);
    beat(&mut router, 1_200);
    assert_eq!(deliver(&mut router, 1, &frames(30..33), 1_300).len(), 3);
}

#[test]
fn a_rejected_message_costs_what_the_settings_say() {
    let mut router = network_of(busy(), 3, 3);
    beat(&mut router, 500);
    let id = id_of(TOPIC, PAYLOAD_A);
    deliver(&mut router, 2, body(MESSAGE_A_FRAME), 600);
    deliver(&mut router, 3, body(MESSAGE_A_FRAME), 601);
    assert_eq!(report(&mut router, &id, PAYLOAD_A, Validation::Reject, 610), vec![Event::Penalty(2, Offence::RejectedMessage, 4)]);
    assert_eq!(router.peer_penalty(3), Some(0));
}

#[test]
fn promises_broken_in_one_heartbeat_cost_no_more_than_the_settings_allow() {
    let mut router = network_of(busy(), 3, 3);
    beat(&mut router, 500);
    let first = vector_ids(0..3);
    assert!(deliver(&mut router, 1, body(&ihave_frame(TOPIC, &first)), 700).is_empty());
    assert_eq!(drain(&mut router), vec![Outbound { peer: 1, frame: iwant_frame(&first) }]);
    assert!(deliver(&mut router, 2, body(&ihave_frame(TOPIC, &vector_ids(3..5))), 700).is_empty());
    let (_, events) = beat(&mut router, 3_700);
    assert_eq!(
        events,
        vec![Event::Penalty(1, Offence::BrokenPromise, 1), Event::Penalty(2, Offence::BrokenPromise, 1)]
    );
    let later = [MessageId::new(&[1, 0xdd]).unwrap(), MessageId::new(&[2, 0xdd]).unwrap()];
    assert!(deliver(&mut router, 1, body(&ihave_frame(TOPIC, &later)), 3_800).is_empty());
    let (_, events) = beat(&mut router, 6_800);
    assert_eq!(events, vec![Event::Penalty(1, Offence::BrokenPromise, 2)]);
}
