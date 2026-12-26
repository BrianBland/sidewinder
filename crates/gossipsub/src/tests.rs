use crate::op_stack;
use crate::vectors::*;
use crate::{decode_rpc, Config, Event, MessageId, Outbound, PeerKey, PeerKind, PenaltyReason, PublishError, Router, RpcBuilder, RpcError, Validation};

fn body(frame: &[u8]) -> &[u8] {
    let span = protobuf::read_frame(frame, 0, usize::MAX).unwrap().unwrap();
    assert_eq!(span.end, frame.len());
    span.of(frame)
}

fn id_of(topic: &[u8], data: &[u8]) -> MessageId {
    let mut scratch = Vec::new();
    op_stack::message_id(topic, data, &mut scratch).0
}

fn deliver(router: &mut Router, peer: PeerKey, rpc: &[u8], now: u64) -> Vec<Event> {
    let view = decode_rpc(rpc).unwrap();
    let mut ids = Vec::new();
    for message in &view.messages {
        let topic = match message.topic {
            Some(span) => span.of(rpc),
            None => &[],
        };
        ids.push(id_of(topic, message.data.of(rpc)));
    }
    let mut events = Vec::new();
    assert!(router.handle_rpc(peer, rpc, &view, &ids, now, &mut events));
    events
}

fn drain(router: &mut Router) -> Vec<Outbound> {
    let mut out = Vec::new();
    router.take_outbound(&mut out);
    out
}

fn beat(router: &mut Router, now: u64) -> (Vec<Outbound>, Vec<Event>) {
    let mut events = Vec::new();
    router.heartbeat(now, &mut events);
    (drain(router), events)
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
    assert!(router.subscribe(TOPIC, 0));
    assert!(drain(&mut router).is_empty());
    for peer in 1..=peers {
        assert!(router.add_peer(peer, PeerKind::Gossipsub, peer <= outbound_peers));
        let hello = drain(&mut router);
        assert_eq!(hello, vec![sent(peer, SUBSCRIBE_FRAME)]);
        assert!(deliver(&mut router, peer, body(SUBSCRIBE_FRAME), 0).is_empty());
    }
    assert!(drain(&mut router).is_empty());
    router
}

fn ihave_frame(topic: &[u8], ids: &[MessageId]) -> Vec<u8> {
    let mut builder = RpcBuilder::new();
    builder.add_ihave(topic, ids);
    let mut frame = Vec::new();
    builder.finish_frame(&mut frame);
    frame
}

fn iwant_frame(ids: &[MessageId]) -> Vec<u8> {
    let mut builder = RpcBuilder::new();
    builder.add_iwant(ids);
    let mut frame = Vec::new();
    builder.finish_frame(&mut frame);
    frame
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
    assert!(builder.is_empty());
    builder.add_subscription(true, TOPIC);
    builder.add_message(TOPIC, PAYLOAD_A);
    builder.add_ihave(TOPIC, &ids[0..2]);
    builder.add_iwant(&ids[2..4]);
    builder.add_graft(TOPIC);
    builder.add_prune(OTHER_TOPIC, 60);
    assert_eq!(builder.body_len(), body(EVERYTHING_FRAME).len());
    let mut frame = Vec::new();
    builder.finish_frame(&mut frame);
    assert_eq!(frame.as_slice(), EVERYTHING_FRAME);
    assert!(builder.is_empty());
    assert_eq!(ihave_frame(TOPIC, &ids[0..3]).as_slice(), IHAVE_FRAME);
    assert_eq!(iwant_frame(&ids[0..3]).as_slice(), IWANT_FRAME);
    builder.add_message(TOPIC, PAYLOAD_A);
    builder.add_message(TOPIC, PAYLOAD_B);
    assert_eq!(builder.body_len(), RpcBuilder::message_len(TOPIC, PAYLOAD_A) + RpcBuilder::message_len(TOPIC, PAYLOAD_B));
    frame.clear();
    builder.finish_frame(&mut frame);
    assert_eq!(frame.as_slice(), MESSAGE_A_AND_B_FRAME);
}

#[test]
fn decoder_reads_oracle_and_foreign_encodings() {
    let rpc = body(EVERYTHING_FRAME);
    let view = decode_rpc(rpc).unwrap();
    assert_eq!(view.subscriptions.len(), 1);
    assert!(view.subscriptions[0].subscribe);
    assert_eq!(view.subscriptions[0].topic.of(rpc), TOPIC);
    assert_eq!(view.messages.len(), 1);
    assert_eq!(view.messages[0].data.of(rpc), PAYLOAD_A);
    assert!(!view.messages[0].has_author_fields);
    assert_eq!(view.ihave.len(), 1);
    assert_eq!((view.ihave[0].first_id, view.ihave[0].id_count), (0, 2));
    assert_eq!(view.ihave_ids[1].of(rpc), IDS[1]);
    assert_eq!(view.iwant_ids.len(), 2);
    assert_eq!(view.iwant_ids[0].of(rpc), IDS[2]);
    assert_eq!(view.graft.len(), 1);
    assert_eq!(view.graft[0].of(rpc), TOPIC);
    assert_eq!(view.prune[0].topic.of(rpc), OTHER_TOPIC);
    assert_eq!(view.prune[0].backoff_seconds, Some(60));

    let view = decode_rpc(FOREIGN_RPC).unwrap();
    assert_eq!(view.subscriptions.len(), 2);
    assert_eq!((view.subscriptions[0].subscribe, view.subscriptions[0].topic.of(FOREIGN_RPC)), (false, OTHER_TOPIC));
    assert_eq!((view.subscriptions[1].subscribe, view.subscriptions[1].topic.of(FOREIGN_RPC)), (true, TOPIC));
    assert_eq!(view.messages.len(), 3);
    assert!(view.messages[0].has_author_fields);
    assert_eq!(view.messages[0].topic.unwrap().of(FOREIGN_RPC), TOPIC);
    assert_eq!(view.messages[0].data.of(FOREIGN_RPC), PAYLOAD_A);
    assert_eq!(view.messages[1].topic, None);
    assert_eq!(view.messages[2].data.of(FOREIGN_RPC), FOREIGN_PAYLOAD_TAIL);
    assert!(!view.messages[2].has_author_fields);
    assert_eq!(view.prune.len(), 2);
    assert_eq!(view.prune[0].topic.of(FOREIGN_RPC), OTHER_TOPIC);
    assert_eq!((view.prune[0].backoff_seconds, view.prune[0].exchanged_peers), (Some(77), 2));
    assert_eq!((view.prune[1].backoff_seconds, view.prune[1].exchanged_peers), (None, 0));
    assert_eq!(view.idontwant_ids, 2);
    assert_eq!(view.graft.len(), 1);
    assert_eq!(view.ihave.len(), 1);
    assert_eq!(view.ihave[0].topic.of(FOREIGN_RPC), OTHER_TOPIC);
    assert_eq!(view.ihave_ids.len(), 2);
    assert_eq!(view.ihave_ids[0].of(FOREIGN_RPC), IDS[4]);
    assert_eq!(view.ihave_ids[1].of(FOREIGN_RPC), IDS[5]);
    assert_eq!(view.iwant_ids.len(), 2);
    assert_eq!(view.iwant_ids[0].of(FOREIGN_RPC), IDS[3]);
    assert_eq!(view.iwant_ids[1].of(FOREIGN_RPC), IDS[1]);
}

#[test]
fn truncated_rpcs_never_decode_past_their_input() {
    let rpc = body(EVERYTHING_FRAME);
    let mut failures = 0;
    for cut in 0..rpc.len() {
        match decode_rpc(&rpc[0..cut]) {
            Ok(view) => {
                for message in &view.messages {
                    assert!(message.data.end <= cut);
                }
                assert!(view.graft.is_empty());
            }
            Err(error) => {
                assert_eq!(error, RpcError::Malformed);
                failures += 1;
            }
        }
    }
    assert!(failures > rpc.len() - 8);
    assert_eq!(decode_rpc(&[0x1a, 0x04, 0x0a, 0x05, 0x01, 0x02]), Err(RpcError::Malformed));
}

#[test]
fn op_stack_message_ids_match_the_oracle() {
    for case in OP_MESSAGE_IDS {
        let mut decompressed = vec![9u8; 3];
        let (id, valid) = op_stack::message_id(case.0, case.1, &mut decompressed);
        assert_eq!(id.as_bytes(), case.2.as_slice());
        assert_eq!(valid, case.3);
        if !valid {
            assert!(decompressed.is_empty());
        }
    }
    let mut topic = Vec::new();
    op_stack::blocks_topic(8453, 3, &mut topic);
    assert_eq!(topic.as_slice(), TOPIC);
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
        router.add_peer(peer, PeerKind::Gossipsub, false);
        deliver(&mut router, peer, body(SUBSCRIBE_BOTH_FRAME), 0);
    }
    assert!(drain(&mut router).is_empty());
    assert!(router.subscribe(TOPIC, 0));
    assert!(!router.subscribe(TOPIC, 0));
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
    assert_eq!(events, vec![Event::Message { peer: mesh[0], index: 0, id }]);
    assert!(deliver(&mut router, mesh[1], body(MESSAGE_A_FRAME), 601).is_empty());
    assert!(drain(&mut router).is_empty());
    let mut events = Vec::new();
    router.report_validation(&id, TOPIC, PAYLOAD_A, Validation::Accept, 602, &mut events);
    assert!(events.is_empty());
    let outbound = drain(&mut router);
    assert_eq!(outbound.len(), 6);
    assert_eq!(recipients(&outbound, MESSAGE_A_FRAME), copied(&mesh[2..]));
    assert!(deliver(&mut router, mesh[2], body(MESSAGE_A_FRAME), 700).is_empty());
    assert!(drain(&mut router).is_empty());

    let events = deliver(&mut router, mesh[3], body(MESSAGE_A_AND_B_FRAME), 800);
    assert_eq!(events, vec![Event::Message { peer: mesh[3], index: 1, id: id_of(TOPIC, PAYLOAD_B) }]);
}

#[test]
fn rejected_and_ignored_messages_are_not_forwarded_or_redelivered() {
    let mut router = network(8, 0, 3);
    beat(&mut router, 500);
    let id = id_of(TOPIC, PAYLOAD_A);
    deliver(&mut router, 1, body(MESSAGE_A_FRAME), 600);
    deliver(&mut router, 2, body(MESSAGE_A_FRAME), 600);
    let mut events = Vec::new();
    router.report_validation(&id, TOPIC, PAYLOAD_A, Validation::Reject, 601, &mut events);
    assert_eq!(events, vec![Event::Penalty { peer: 1, reason: PenaltyReason::RejectedMessage, total: 10 }]);
    assert!(drain(&mut router).is_empty());
    assert!(deliver(&mut router, 3, body(MESSAGE_A_FRAME), 602).is_empty());
    assert_eq!(router.peer_penalty(2), Some(0));
    let (outbound, _) = beat(&mut router, 1000);
    assert_eq!(recipients(&outbound, PRUNE_FRAME), vec![1]);
    assert_eq!(router.mesh_peers(TOPIC).len(), 7);

    let other = id_of(TOPIC, PAYLOAD_B);
    deliver(&mut router, 4, body(MESSAGE_B_FRAME), 1100);
    events.clear();
    router.report_validation(&other, TOPIC, PAYLOAD_B, Validation::Ignore, 1101, &mut events);
    assert!(events.is_empty());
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
            Event::Penalty { peer: 1, reason: PenaltyReason::InvalidMessage, total: 10 },
            Event::Penalty { peer: 1, reason: PenaltyReason::InvalidMessage, total: 20 },
            Event::Message { peer: 1, index: 2, id: tail_id },
        ]
    );
    assert!(router.mesh_peers(TOPIC).is_empty());
    assert_eq!(drain(&mut router), vec![sent(1, PRUNE_FRAME)]);
    let events = deliver(&mut router, 1, body(GRAFT_FRAME), 200);
    assert_eq!(events, vec![Event::Penalty { peer: 1, reason: PenaltyReason::GraftDuringBackoff, total: 25 }]);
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
    assert_eq!(events, vec![Event::Penalty { peer: 1, reason: PenaltyReason::GraftDuringBackoff, total: 5 }]);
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
            router.add_peer(peer, PeerKind::Gossipsub, peer == 15);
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
    builder.add_ihave(TOPIC, &advertised);
    builder.add_ihave(OTHER_TOPIC, &vector_ids(3..5));
    let mut raw = Vec::new();
    builder.finish_frame(&mut raw);
    let mut with_oversized = copied(body(&raw));
    let mut extra = Vec::new();
    protobuf::put_bytes_field(&mut extra, 1, TOPIC);
    protobuf::put_bytes_field(&mut extra, 2, &oversized);
    let mut control = Vec::new();
    protobuf::put_bytes_field(&mut control, 1, &extra);
    protobuf::put_bytes_field(&mut with_oversized, 3, &control);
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
            Event::Penalty { peer: 1, reason: PenaltyReason::BrokenPromise, total: 1 },
            Event::Penalty { peer: 1, reason: PenaltyReason::BrokenPromise, total: 2 },
            Event::Penalty { peer: 1, reason: PenaltyReason::BrokenPromise, total: 3 },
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
    assert_eq!(events, vec![Event::Penalty { peer: 1, reason: PenaltyReason::ControlFlood, total: 1 }]);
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
    let mut events = Vec::new();
    router.report_validation(&id, TOPIC, PAYLOAD_A, Validation::Ignore, 1000, &mut events);
    beat(&mut router, 120_999);
    assert!(deliver(&mut router, 2, body(MESSAGE_A_FRAME), 120_999).is_empty());
    beat(&mut router, 121_000);
    assert_eq!(deliver(&mut router, 2, body(MESSAGE_A_FRAME), 121_000), vec![Event::Message { peer: 2, index: 0, id }]);
}

#[test]
fn publishing_without_a_mesh_falls_back_to_subscribed_peers_and_bounds_size() {
    let mut router = Router::new(Config::OP_STACK, 2);
    for peer in 1..=12u64 {
        router.add_peer(peer, PeerKind::Gossipsub, false);
        deliver(&mut router, peer, body(SUBSCRIBE_FRAME), 0);
    }
    router.add_peer(13, PeerKind::Gossipsub, false);
    let id = id_of(TOPIC, PAYLOAD_A);
    assert_eq!(router.publish(TOPIC, PAYLOAD_A, &id, 5), Ok(8));
    let outbound = drain(&mut router);
    let reached = recipients(&outbound, MESSAGE_A_FRAME);
    assert_eq!(reached.len(), 8);
    assert!(!reached.contains(&13));
    assert!(!router.is_subscribed(TOPIC));

    let mut small = Config::OP_STACK;
    small.max_transmit_bytes = RpcBuilder::message_len(TOPIC, PAYLOAD_A) - 1;
    let mut limited = Router::new(small, 2);
    assert_eq!(limited.publish(TOPIC, PAYLOAD_A, &id, 5), Err(PublishError::TooLarge));
}

#[test]
fn unsubscribing_prunes_the_mesh_with_the_short_backoff() {
    let mut router = network(9, 0, 4);
    beat(&mut router, 500);
    let mesh = sorted(router.mesh_peers(TOPIC));
    assert!(router.unsubscribe(TOPIC, 1000));
    assert!(!router.unsubscribe(TOPIC, 1000));
    let outbound = drain(&mut router);
    assert_eq!(outbound.len(), 9);
    assert_eq!(recipients(&outbound, UNSUBSCRIBE_AND_PRUNE_FRAME), mesh);
    assert_eq!(recipients(&outbound, UNSUBSCRIBE_FRAME).len(), 1);
    assert!(router.mesh_peers(TOPIC).is_empty());
    assert!(deliver(&mut router, mesh[0], body(GRAFT_FRAME), 1100).is_empty());
    assert!(deliver(&mut router, mesh[0], body(MESSAGE_A_FRAME), 1100).is_empty());
    assert!(drain(&mut router).is_empty());

    assert!(router.subscribe(TOPIC, 2000));
    let outbound = drain(&mut router);
    assert_eq!(recipients(&outbound, SUBSCRIBE_FRAME).len(), 8);
    assert_eq!(recipients(&outbound, SUBSCRIBE_AND_GRAFT_FRAME).len(), 1);
    let (outbound, _) = beat(&mut router, 12_499);
    assert!(outbound.is_empty());
    let (outbound, _) = beat(&mut router, 12_500);
    assert_eq!(recipients(&outbound, GRAFT_FRAME).len(), 7);
}

#[test]
fn floodsub_peers_receive_messages_but_no_control() {
    let mut router = Router::new(Config::OP_STACK, 4);
    router.subscribe(TOPIC, 0);
    router.add_peer(1, PeerKind::Floodsub, false);
    router.add_peer(2, PeerKind::Gossipsub, false);
    drain(&mut router);
    deliver(&mut router, 1, body(SUBSCRIBE_AND_GRAFT_FRAME), 0);
    deliver(&mut router, 2, body(SUBSCRIBE_FRAME), 0);
    assert!(router.mesh_peers(TOPIC).is_empty());
    let (outbound, _) = beat(&mut router, 500);
    assert_eq!(outbound, vec![sent(2, GRAFT_FRAME)]);
    let id = id_of(TOPIC, PAYLOAD_A);
    deliver(&mut router, 2, body(MESSAGE_A_FRAME), 600);
    let mut events = Vec::new();
    router.report_validation(&id, TOPIC, PAYLOAD_A, Validation::Accept, 600, &mut events);
    assert_eq!(drain(&mut router), vec![sent(1, MESSAGE_A_FRAME)]);
    let (outbound, _) = beat(&mut router, 1000);
    assert!(outbound.is_empty());
    assert!(deliver(&mut router, 1, body(IHAVE_FRAME), 1100).is_empty());
    assert!(drain(&mut router).is_empty());
}

#[test]
fn removed_and_unknown_peers_are_dropped_from_all_state() {
    let mut router = network(8, 0, 6);
    beat(&mut router, 500);
    router.remove_peer(3);
    assert_eq!(router.peer_count(), 7);
    assert!(!router.mesh_peers(TOPIC).contains(&3));
    let view = decode_rpc(body(GRAFT_FRAME)).unwrap();
    let mut events = Vec::new();
    assert!(!router.handle_rpc(3, body(GRAFT_FRAME), &view, &[], 600, &mut events));
    assert!(!router.add_peer(4, PeerKind::Gossipsub, true));
    let message_view = decode_rpc(body(MESSAGE_A_FRAME)).unwrap();
    assert!(!router.handle_rpc(4, body(MESSAGE_A_FRAME), &message_view, &[], 600, &mut events));
    let id = id_of(TOPIC, PAYLOAD_A);
    router.publish(TOPIC, PAYLOAD_A, &id, 700).unwrap();
    assert!(frames_to(&drain(&mut router), 3).is_empty());
    assert!(deliver(&mut router, 5, body(UNSUBSCRIBE_FRAME), 800).is_empty());
    assert!(!router.mesh_peers(TOPIC).contains(&5));
    assert_eq!(router.mesh_peers(TOPIC).len(), 6);
}

fn busy() -> Config {
    Config { idontwant_bytes: 100, max_idontwant: 4, max_seen: 4, max_messages_per_heartbeat: 3, reject_penalty: 4, max_promise_penalty: 1, ..Config::OP_STACK }
}

fn network_of(config: Config, peers: u64, seed: u64) -> Router {
    let mut router = Router::new(config, seed);
    assert!(router.subscribe(TOPIC, 0));
    for peer in 1..=peers {
        assert!(router.add_peer(peer, PeerKind::Gossipsub, false));
        drain(&mut router);
        assert!(deliver(&mut router, peer, body(SUBSCRIBE_FRAME), 0).is_empty());
    }
    router
}

fn refusal_frame(ids: &[MessageId]) -> Vec<u8> {
    let mut builder = RpcBuilder::new();
    builder.add_idontwant(ids);
    let mut frame = Vec::new();
    builder.finish_frame(&mut frame);
    frame
}

fn message_frame(data: &[u8]) -> Vec<u8> {
    let mut builder = RpcBuilder::new();
    builder.add_message(TOPIC, data);
    let mut frame = Vec::new();
    builder.finish_frame(&mut frame);
    frame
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
    let mut events = Vec::new();
    router.heartbeat(1_200, &mut events);
    let outbound = drain(&mut router);
    assert_eq!(recipients(&outbound, &refusal_frame(&[id])), vec![mesh[1], mesh[2]]);
    let small = [9u8; 40];
    assert_eq!(deliver(&mut router, mesh[0], body(&message_frame(&small)), 1_300).len(), 1);
    router.heartbeat(1_900, &mut events);
    let outbound = drain(&mut router);
    assert!(recipients(&outbound, &refusal_frame(&[id_of(TOPIC, &small)])).is_empty());

    let mut plain = network_of(Config::OP_STACK, 20, 3);
    beat(&mut plain, 500);
    let mesh = sorted(plain.mesh_peers(TOPIC));
    plain.set_refuses(mesh[1]);
    deliver(&mut plain, mesh[0], body(MESSAGE_A_FRAME), 600);
    plain.heartbeat(1_200, &mut events);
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
    let mut events = Vec::new();
    router.report_validation(&id, TOPIC, PAYLOAD_A, Validation::Accept, 610, &mut events);
    let outbound = drain(&mut router);
    let mut expected = copied(&mesh[1..]);
    expected.retain(|peer| *peer != mesh[3]);
    assert_eq!(recipients(&outbound, MESSAGE_A_FRAME), expected);

    let other = [7u8; 300];
    let late = id_of(TOPIC, &other);
    assert!(deliver(&mut router, mesh[3], body(&refusal_frame(&[late])), 700).is_empty());
    beat(&mut router, 3_701);
    deliver(&mut router, mesh[0], body(&message_frame(&other)), 3_800);
    router.report_validation(&late, TOPIC, &other, Validation::Accept, 3_810, &mut events);
    assert_eq!(recipients(&drain(&mut router), &message_frame(&other)), copied(&mesh[1..]));
}

#[test]
fn more_refusals_in_a_heartbeat_than_the_limit_are_dropped_and_cost_one_penalty() {
    let mut router = network_of(busy(), 3, 3);
    beat(&mut router, 500);
    let ids: Vec<MessageId> = (0..7u8).map(|index| MessageId::new(&[index + 1, 0xcc]).unwrap()).collect();
    let events = deliver(&mut router, 1, body(&refusal_frame(&ids)), 600);
    assert_eq!(events, vec![Event::Penalty { peer: 1, reason: PenaltyReason::ControlFlood, total: 1 }]);
    assert!(deliver(&mut router, 1, body(&refusal_frame(&ids)), 610).is_empty());
    beat(&mut router, 1_200);
    assert!(deliver(&mut router, 1, body(&refusal_frame(&ids[..4])), 1_300).is_empty());
    assert_eq!(router.peer_penalty(1), Some(1));
}

#[test]
fn only_the_newest_ids_are_remembered_when_the_seen_cache_is_full() {
    let mut router = network_of(busy(), 3, 3);
    beat(&mut router, 500);
    let datas: Vec<[u8; 50]> = (0..6u8).map(|index| [index + 1; 50]).collect();
    for data in datas.iter() {
        let events = deliver(&mut router, 1, body(&message_frame(data)), 600);
        assert_eq!(events.len(), 1);
        let mut none = Vec::new();
        router.report_validation(&id_of(TOPIC, data), TOPIC, data, Validation::Ignore, 600, &mut none);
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
    let mut events = Vec::new();
    assert_eq!(router.admit_messages(1, 2, &mut events), 2);
    assert!(events.is_empty());
    assert_eq!(router.admit_messages(1, 5, &mut events), 1);
    assert_eq!(events, vec![Event::Penalty { peer: 1, reason: PenaltyReason::MessageFlood, total: 2 }]);
    assert_eq!(router.admit_messages(1, 5, &mut events), 0);
    assert_eq!(router.admit_messages(2, 3, &mut events), 3);
    assert_eq!(events.len(), 1);
    beat(&mut router, 1_200);
    assert_eq!(router.admit_messages(1, 3, &mut events), 3);
    assert_eq!(events.len(), 1);
}

#[test]
fn a_rejected_message_costs_what_the_settings_say() {
    let mut router = network_of(busy(), 3, 3);
    beat(&mut router, 500);
    let id = id_of(TOPIC, PAYLOAD_A);
    deliver(&mut router, 2, body(MESSAGE_A_FRAME), 600);
    deliver(&mut router, 3, body(MESSAGE_A_FRAME), 601);
    let mut events = Vec::new();
    router.report_validation(&id, TOPIC, PAYLOAD_A, Validation::Reject, 610, &mut events);
    assert_eq!(events, vec![Event::Penalty { peer: 2, reason: PenaltyReason::RejectedMessage, total: 4 }]);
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
        vec![Event::Penalty { peer: 1, reason: PenaltyReason::BrokenPromise, total: 1 }, Event::Penalty { peer: 2, reason: PenaltyReason::BrokenPromise, total: 1 }]
    );
    let later = [MessageId::new(&[1, 0xdd]).unwrap(), MessageId::new(&[2, 0xdd]).unwrap()];
    assert!(deliver(&mut router, 1, body(&ihave_frame(TOPIC, &later)), 3_800).is_empty());
    let (_, events) = beat(&mut router, 6_800);
    assert_eq!(events, vec![Event::Penalty { peer: 1, reason: PenaltyReason::BrokenPromise, total: 2 }]);
}
