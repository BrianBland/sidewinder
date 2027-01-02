use crate::bootnodes;
use crate::connection::drop_front;
use crate::connection::ConnEvent;
use crate::connection::Connection;
use crate::connection::Failure;
use crate::connection::Keys;
use crate::connection::Origin;
use crate::connection::Terms;
use crate::connection::AGENT;
use crate::node::CloseReason;
use crate::node::Config;
use crate::node::Event;
use crate::node::IgnoreReason;
use crate::node::Node;
use crate::node::Verdict;
use crate::node::Now;
use crate::reactor::Reactor;
use crate::record;
use crate::record::BeaconChain;
use crate::record::Chain;
use crate::swarm;
use crate::swarm::full_backoff_ms;
use crate::swarm::full_dialing_paused;
use crate::swarm::DialBudget;
use crate::swarm::Swarm;
use crate::peer::PeerId;
use gossipsub::protobuf;
use payload::Version;

const CHAIN_ID: u64 = 8453;
const BLOCK_TIMESTAMP: u64 = 1_800_000_000;
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

pub fn secret(tag: u8) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[31] = tag;
    bytes[0] = 1;
    bytes
}

fn address_of(secret: &[u8; 32]) -> [u8; 20] {
    let public = secp256k1::public_key(secret).unwrap();
    let digest = keccak::keccak256_64(&public);
    let mut address = [0u8; 20];
    let mut index = 0;
    while index < 20 {
        address[index] = digest[12 + index];
        index += 1;
    }
    address
}

fn peer_of(secret: &[u8; 32]) -> PeerId {
    let public = secp256k1::public_key(secret).unwrap();
    PeerId(secp256k1::compress_pubkey(&public).unwrap())
}

fn signed_block(signer: &[u8; 32], number: u64) -> (Vec<u8>, [u8; 32]) {
    signed_block_at(signer, number, BLOCK_TIMESTAMP)
}

fn signed_block_at(signer: &[u8; 32], number: u64, timestamp: u64) -> (Vec<u8>, [u8; 32]) {
    let beacon_root = [0x42u8; 32];
    let header = types::Header {
        parent_hash: [0x11u8; 32],
        ommers_hash: payload::EMPTY_OMMERS_HASH,
        beneficiary: [0x22u8; 20],
        state_root: [0x33u8; 32],
        transactions_root: payload::EMPTY_TRIE_ROOT,
        receipts_root: [0x44u8; 32],
        logs_bloom: [0u8; 256],
        difficulty: types::U256::ZERO,
        number: number,
        gas_limit: 400_000_000,
        gas_used: 0,
        timestamp: timestamp,
        extra_data: &[],
        mix_hash: [0x55u8; 32],
        nonce: [0u8; 8],
        base_fee: Some(types::U256::from_u64(1_000_000)),
        withdrawals_root: Some(payload::EMPTY_TRIE_ROOT),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(beacon_root),
        requests_hash: Some(payload::EMPTY_REQUESTS_HASH),
        block_access_list_hash: None,
        slot_number: None,
    };
    let mut draft: Vec<u8> = Vec::new();
    payload::encode_payload(Version::V4, &header, &[0u8; 32], &[], &mut draft).unwrap();
    let block_hash = payload::Payload::decode(Version::V4, draft.as_slice()).unwrap().compute_block_hash(Some(beacon_root)).unwrap();
    let mut ssz: Vec<u8> = Vec::new();
    payload::encode_payload(Version::V4, &header, &block_hash, &[], &mut ssz).unwrap();
    let mut signed: Vec<u8> = Vec::new();
    signed.extend_from_slice(&beacon_root);
    signed.extend_from_slice(ssz.as_slice());
    let digest = payload::signing_hash(CHAIN_ID, &keccak::keccak256(signed.as_slice()));
    let (compact, recovery) = secp256k1::sign_recoverable(signer, &digest).unwrap();
    let mut signature = [0u8; 65];
    let mut index = 0;
    while index < 64 {
        signature[index] = compact[index];
        index += 1;
    }
    signature[64] = recovery;
    let mut envelope: Vec<u8> = Vec::new();
    payload::encode_envelope(Version::V4, &signature, Some(beacon_root), ssz.as_slice(), &mut envelope).unwrap();
    let mut compressed: Vec<u8> = Vec::new();
    payload::compress_envelope(envelope.as_slice(), &mut compressed).unwrap();
    (compressed, block_hash)
}

pub fn keys(tag: u8) -> Keys {
    let mut noise_static = [tag; 32];
    noise_static[0] = 0x40;
    let mut noise_ephemeral = [tag; 32];
    noise_ephemeral[0] = 0x50;
    Keys { identity_secret: secret(tag), peer: peer_of(&secret(tag)), noise_static: noise_static, noise_ephemeral: noise_ephemeral }
}

pub fn connection(origin: Origin, tag: u8) -> Connection {
    Connection::new(Terms { origin, keys: keys(tag), remote: (LOOPBACK, 9222), gossip: &gossipsub::PLAIN, served: &[] })
}

fn shuttle(from: &mut Connection, to: &mut Connection, chunk: usize) -> usize {
    let bytes = from.take_output();
    let mut at = 0;
    while at < bytes.len() {
        let end = if bytes.len() - at < chunk { bytes.len() } else { at + chunk };
        to.receive(&bytes[at..end]);
        at = end;
    }
    bytes.len()
}

fn settle(left: &mut Connection, right: &mut Connection, chunk: usize, left_events: &mut Vec<ConnEvent>, right_events: &mut Vec<ConnEvent>) {
    loop {
        let moved = shuttle(left, right, chunk) + shuttle(right, left, chunk);
        left_events.append(&mut left.take_events());
        right_events.append(&mut right.take_events());
        if moved == 0 {
            break;
        }
    }
}

fn count_established(events: &Vec<ConnEvent>, expected: PeerId) -> usize {
    let mut count = 0;
    for event in events.iter() {
        match event {
            ConnEvent::Established { peer } => {
                assert!(*peer == expected);
                count += 1;
            }
            _ => {}
        }
    }
    count
}

fn count_gossip_ready(events: &Vec<ConnEvent>) -> usize {
    let mut count = 0;
    for event in events.iter() {
        match event {
            ConnEvent::GossipReady { refuses } => {
                assert!(!*refuses);
                count += 1;
            }
            _ => {}
        }
    }
    count
}

fn rpc_bodies(events: &Vec<ConnEvent>) -> Vec<Vec<u8>> {
    let mut bodies = Vec::new();
    for event in events.iter() {
        match event {
            ConnEvent::Rpc { body } => bodies.push(body.clone()),
            _ => {}
        }
    }
    bodies
}

fn identified_agents(events: &Vec<ConnEvent>) -> Vec<Vec<u8>> {
    let mut agents = Vec::new();
    for event in events.iter() {
        match event {
            ConnEvent::Identified { agent, protocols, gossip } => {
                assert!(*protocols == 4);
                assert!(*gossip);
                agents.push(agent.clone());
            }
            _ => {}
        }
    }
    agents
}

fn patterned(len: usize, salt: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(len);
    let mut index = 0;
    while index < len {
        body.push((index as u8).wrapping_mul(31).wrapping_add(salt).wrapping_add((index >> 8) as u8));
        index += 1;
    }
    body
}

fn connection_pair_carries_frames(chunk: usize, big: usize) {
    let dialer_keys = keys(7);
    let listener_keys = keys(9);
    let mut dialer = connection(Origin::Dialed(Some(listener_keys.peer)), 7);
    let mut listener = connection(Origin::Accepted, 9);
    let mut dialer_events = Vec::new();
    let mut listener_events = Vec::new();
    settle(&mut dialer, &mut listener, chunk, &mut dialer_events, &mut listener_events);
    assert!(count_established(&dialer_events, peer_of(&listener_keys.identity_secret)) == 1);
    assert!(count_established(&listener_events, peer_of(&dialer_keys.identity_secret)) == 1);
    assert!(count_gossip_ready(&dialer_events) == 1 && count_gossip_ready(&listener_events) == 1);
    assert!(identified_agents(&dialer_events) == vec![AGENT.to_vec()]);
    assert!(identified_agents(&listener_events) == vec![AGENT.to_vec()]);

    let large = patterned(big, 11);
    let small = patterned(33, 5);
    let mut frames = Vec::new();
    protobuf::put_frame(&mut frames, large.as_slice());
    protobuf::put_frame(&mut frames, small.as_slice());
    listener.send_rpc(frames.as_slice());
    let mut reply = Vec::new();
    protobuf::put_frame(&mut reply, small.as_slice());
    dialer.send_rpc(reply.as_slice());
    dialer_events.clear();
    listener_events.clear();
    settle(&mut dialer, &mut listener, chunk, &mut dialer_events, &mut listener_events);
    assert!(rpc_bodies(&dialer_events) == vec![large, small.clone()]);
    assert!(rpc_bodies(&listener_events) == vec![small]);
}

#[test]
fn connection_pair_negotiates_and_carries_frames_byte_by_byte() {
    connection_pair_carries_frames(1, 3000);
}

#[test]
fn connection_pair_carries_frames_beyond_the_yamux_window() {
    connection_pair_carries_frames(4096, 700_000);
}

#[test]
fn dialer_rejects_an_unexpected_peer_identity() {
    let mut dialer = connection(Origin::Dialed(Some(peer_of(&secret(8)))), 7);
    let mut listener = connection(Origin::Accepted, 9);
    let mut dialer_events = Vec::new();
    let mut listener_events = Vec::new();
    settle(&mut dialer, &mut listener, 64, &mut dialer_events, &mut listener_events);
    assert!(dialer_events == vec![ConnEvent::Failed { reason: Failure::PeerMismatch }]);
    assert!(count_gossip_ready(&listener_events) == 0);
}

#[test]
fn garbage_after_the_handshake_kills_the_connection() {
    let mut dialer = connection(Origin::Dialed(None), 7);
    let mut listener = connection(Origin::Accepted, 9);
    let mut dialer_events = Vec::new();
    let mut listener_events = Vec::new();
    settle(&mut dialer, &mut listener, 64, &mut dialer_events, &mut listener_events);
    assert!(count_established(&listener_events, peer_of(&secret(7))) == 1);
    listener.receive(&[0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]);
    assert!(listener.take_events() == vec![ConnEvent::Failed { reason: Failure::Transport }]);
}

#[test]
fn a_peer_id_is_read_back_and_no_other_key_kind_is_taken() {
    let peer = peer_of(&secret(7));
    assert!(PeerId::from_protobuf(&peer.to_protobuf()) == Some(peer));
    assert!(PeerId::from_protobuf(&peer.to_protobuf()[..36]).is_none());
    let mut ed25519 = peer.to_protobuf();
    ed25519[1] = 1;
    assert!(PeerId::from_protobuf(&ed25519).is_none());
}

#[test]
fn drop_front_keeps_the_tail() {
    let mut buffer = vec![1u8, 2, 3, 4, 5];
    drop_front(&mut buffer, 0);
    assert!(buffer == vec![1u8, 2, 3, 4, 5]);
    drop_front(&mut buffer, 2);
    assert!(buffer == vec![3u8, 4, 5]);
    drop_front(&mut buffer, 9);
    assert!(buffer.is_empty());
}

#[test]
fn bootnode_records_are_filtered_by_opstack_chain() {
    let mainnet = bootnodes::parse(&bootnodes::BASE_MAINNET);
    let sepolia = bootnodes::parse(&bootnodes::BASE_SEPOLIA);
    assert!(mainnet.len() == bootnodes::BASE_MAINNET.len());
    assert!(sepolia.len() == bootnodes::BASE_SEPOLIA.len());
    let dialable = |enr: &discv5::Enr, chain_id: u64| record::dialable::<keyops::Native>(enr, &Chain::OpStack(chain_id));
    for enr in mainnet.iter() {
        let found = dialable(enr, 8453).unwrap();
        assert!(Some(found.ip) == enr.ip4() && Some(found.port) == enr.tcp4());
        assert!(Some(found.peer.0) == secp256k1::compress_pubkey(enr.public_key()));
        assert!(dialable(enr, 84532).is_none() && dialable(enr, 10).is_none());
    }
    for enr in sepolia.iter() {
        assert!(dialable(enr, 8453).is_none() && dialable(enr, 84532).is_some());
    }
    let local = record::sign_local::<keyops::Native>(&secret(3), 5, &Chain::OpStack(8453), Some(([10, 1, 2, 3], 9003, 9222))).unwrap();
    let found = dialable(&local, 8453).unwrap();
    assert!(found.ip == [10, 1, 2, 3] && found.port == 9222 && found.peer == peer_of(&secret(3)));
    assert!(local.udp4() == Some(9003));
    assert!(dialable(&record::sign_local::<keyops::Native>(&secret(3), 5, &Chain::OpStack(8453), None).unwrap(), 8453).is_none());
    assert!(record::decode_opstack(&[0x85]).is_none());
    assert!(record::decode_opstack(&[0x85, 0x42]).is_none());
    assert!(record::decode_opstack(&[0x85, 0x42, 0x01]) == Some(record::OpStack { chain_id: 8453, version: 1 }));
    let mut node = Node::new(Config::base_mainnet(), &[7u8; 32]).unwrap();
    assert!(node.swarm.add_record(&mainnet[0]));
    assert!(!node.swarm.add_record(&mainnet[0]));
    assert!(!node.swarm.add_record(&sepolia[0]));
    assert!(node.swarm.candidates_mut().len() == 1);
}

struct Cluster {
    reactors: Vec<Reactor>,
    events: Vec<Vec<Event>>,
    now: Now,
}

impl Cluster {
    fn round(&mut self) {
        self.now = Now { mono_ms: self.now.mono_ms + 10, wall_ms: self.now.wall_ms + 10 };
        let mut index = 0;
        while index < self.reactors.len() {
            self.reactors[index].step(self.now, 0);
            let mut fresh = self.reactors[index].take_events();
            self.events[index].append(&mut fresh);
            index += 1;
        }
    }

    fn rounds(&mut self, count: usize) {
        let mut done = 0;
        while done < count {
            self.round();
            done += 1;
        }
    }

    fn blocks(&self, index: usize) -> Vec<[u8; 32]> {
        let mut hashes = Vec::new();
        for event in self.events[index].iter() {
            match event {
                Event::Block(block) => {
                    assert!(block.timestamp == BLOCK_TIMESTAMP && block.transaction_count == 0 && block.millis_part.is_none());
                    assert!(block.received_wall_ms == self.now.wall_ms || block.received_wall_ms < self.now.wall_ms);
                    hashes.push(block.hash);
                }
                _ => {}
            }
        }
        hashes
    }

    fn rejections(&self, index: usize) -> Vec<payload::Error> {
        let mut errors = Vec::new();
        for event in self.events[index].iter() {
            match event {
                Event::Rejected { conn: _, error } => errors.push(*error),
                _ => {}
            }
        }
        errors
    }

    fn closes(&self, index: usize) -> Vec<CloseReason> {
        let mut reasons = Vec::new();
        for event in self.events[index].iter() {
            match event {
                Event::Peer(swarm::Event::PeerClosed { reason, .. }) => reasons.push(*reason),
                _ => {}
            }
        }
        reasons
    }
}

pub fn reactor(seed: u8, config: Config) -> Reactor {
    let node = Node::new(config, &[seed; 32]).unwrap();
    let mut reactor = Reactor::new(node, (LOOPBACK, 0), Some((LOOPBACK, 0))).unwrap();
    let (udp, tcp) = (reactor.udp_port().unwrap(), reactor.tcp_port().unwrap());
    assert!(reactor.node_mut().swarm.set_advertised(LOOPBACK, udp, tcp));
    reactor
}

pub fn test_config(signer: &[u8; 32]) -> Config {
    let mut config = Config::base_mainnet();
    config.unsafe_signer = address_of(signer);
    config.limits.bootnodes = Vec::new();
    config.limits.target_peers = 1;
    config
}

fn publisher_relay_and_reader(sequencer: &[u8; 32], believed: &[u8; 32]) -> Cluster {
    let mut relay_config = test_config(sequencer);
    relay_config.limits.pace.max_dials = 0;
    let relay = reactor(1, relay_config);
    let relay_record = relay.node().swarm.local_record().clone();
    assert!(record::dialable::<keyops::Native>(&relay_record, &Chain::OpStack(CHAIN_ID)).unwrap().port == relay.tcp_port().unwrap());

    let mut publisher_config = test_config(sequencer);
    publisher_config.limits.bootnodes.push(relay_record.clone());
    publisher_config.limits.discovery = false;
    let publisher = reactor(2, publisher_config);

    let mut reader_config = test_config(believed);
    reader_config.limits.bootnodes.push(relay_record);
    reader_config.limits.gossip.penalty_threshold = 1000;
    let reader = reactor(3, reader_config);

    let mut cluster = Cluster {
        reactors: vec![publisher, relay, reader],
        events: vec![Vec::new(), Vec::new(), Vec::new()],
        now: Now { mono_ms: 1_000_000, wall_ms: BLOCK_TIMESTAMP * 1000 + 250 },
    };
    let topic = cluster.reactors[1].node().topic.clone();
    let mut waited = 0;
    while (0..3).any(|index| cluster.reactors[index].node().swarm.mesh_size(topic.as_slice()) != [1, 2, 1][index]) {
        cluster.round();
        waited += 1;
        assert!(waited < 2000);
    }
    cluster
}

#[test]
fn a_block_is_told_before_its_signature_is_checked_and_passed_on_only_after_it() {
    let sequencer = secret(23);
    let mut cluster = publisher_relay_and_reader(&sequencer, &sequencer);
    let topic = cluster.reactors[1].node().topic.clone();
    let (good, good_hash) = signed_block(&sequencer, 500);
    let publish_time = cluster.now;
    assert!(cluster.reactors[0].node_mut().publish(topic.as_slice(), good.as_slice(), publish_time) == Ok(1));
    let doubtful = (0..2000).find_map(|_| {
        cluster.now = Now { mono_ms: cluster.now.mono_ms + 10, wall_ms: cluster.now.wall_ms + 10 };
        cluster.reactors[0].step(cluster.now, 0);
        cluster.reactors[1].step(cluster.now, 0);
        cluster.reactors[1].node_mut().next_heard()
    });
    let doubtful = doubtful.unwrap();
    assert!(doubtful.block.hash == good_hash && doubtful.block.number == 500);
    cluster.rounds(50);
    assert!(cluster.blocks(1).is_empty() && cluster.blocks(2).is_empty());
    let signed = cluster.reactors[1].node().check_signer(&doubtful.block);
    assert!(signed == Ok(()));
    cluster.reactors[1].node_mut().judge(&doubtful, signed);
    cluster.rounds(50);
    assert!(cluster.blocks(1) == vec![good_hash] && cluster.blocks(2) == vec![good_hash]);
    for reactor in cluster.reactors.iter_mut() {
        reactor.shutdown();
    }
}

#[test]
fn relay_verifies_forwards_accepted_blocks_and_withholds_rejected_ones() {
    let sequencer = secret(21);
    let impostor = secret(22);
    let mut cluster = publisher_relay_and_reader(&sequencer, &impostor);
    let relay_peer = cluster.reactors[1].node().swarm.local_peer();
    let topic = cluster.reactors[1].node().topic.clone();
    assert!(topic == b"/optimism/8453/3/blocks".to_vec());
    for index in [0usize, 2] {
        let mut connected = 0;
        for event in cluster.events[index].iter() {
            match event {
                Event::Peer(swarm::Event::PeerConnected { peer, ip, outbound, .. }) => {
                    assert!(*peer == relay_peer && *ip == LOOPBACK && *outbound);
                    connected += 1;
                }
                _ => {}
            }
        }
        assert!(connected == 1);
    }
    assert!(cluster.reactors[1].node().swarm.established_count() == 2);
    assert!(cluster.reactors[1].node().swarm.stats().dials == 0);

    let (good, good_hash) = signed_block(&sequencer, 500);
    let (forged, forged_hash) = signed_block(&impostor, 501);
    assert!(good_hash != forged_hash);

    let publish_time = cluster.now;
    assert!(cluster.reactors[0].node_mut().publish(topic.as_slice(), good.as_slice(), publish_time) == Ok(1));
    cluster.rounds(100);
    assert!(cluster.blocks(1) == vec![good_hash]);
    assert!(cluster.rejections(1).is_empty());
    assert!(cluster.blocks(2).is_empty());
    assert!(cluster.rejections(2) == vec![payload::Error::WrongSigner]);
    assert!(cluster.reactors[2].node().swarm.stats().messages == 1);
    assert!(cluster.reactors[1].node().swarm.mesh_size(topic.as_slice()) == 2);
    assert!(cluster.reactors[2].node().swarm.mesh_size(topic.as_slice()) == 1);

    let publish_time = cluster.now;
    assert!(cluster.reactors[0].node_mut().publish(topic.as_slice(), forged.as_slice(), publish_time) == Ok(1));
    assert!(cluster.reactors[0].node_mut().publish(topic.as_slice(), forged.as_slice(), publish_time) == Err(gossipsub::PublishError::Duplicate));
    cluster.rounds(100);
    assert!(cluster.blocks(1) == vec![good_hash]);
    assert!(cluster.rejections(1) == vec![payload::Error::WrongSigner]);
    assert!(cluster.closes(1) == vec![CloseReason::Penalized]);
    assert!(cluster.closes(0) == vec![CloseReason::RemoteClosed]);
    assert!(cluster.reactors[1].node().swarm.stats().messages == 2);
    assert!(cluster.reactors[1].node().swarm.mesh_size(topic.as_slice()) == 1);
    assert!(cluster.reactors[2].node().swarm.mesh_size(topic.as_slice()) == 1);
    assert!(cluster.reactors[2].node().swarm.established_count() == 1);
    assert!(cluster.blocks(2).is_empty());
    assert!(cluster.reactors[2].node().swarm.stats().messages == 1);
    assert!(cluster.reactors[2].node().swarm.stats().accepted == 0);

    let stale = Now { mono_ms: cluster.now.mono_ms, wall_ms: (BLOCK_TIMESTAMP + 3600) * 1000 };
    cluster.now = stale;
    let (late, _) = signed_block(&impostor, 502);
    cluster.round();
    let relay_messages = cluster.reactors[1].node().swarm.stats().messages;
    let publish_time = cluster.now;
    let _ = cluster.reactors[2].node_mut().publish(topic.as_slice(), late.as_slice(), publish_time);
    cluster.rounds(50);
    assert!(cluster.reactors[1].node().swarm.stats().messages == relay_messages + 1);
    assert!(cluster.events[1].iter().filter(|event| matches!(event, Event::Ignored { .. })).count() == 1);
    assert!(cluster.rejections(1) == vec![payload::Error::WrongSigner]);
    for index in 0..3 {
        cluster.reactors[index].shutdown();
    }
}

#[test]
fn sepolia_node_subscribes_the_sepolia_topic_and_takes_only_sepolia_records() {
    let mut node = Node::new(Config::base_sepolia(), &[9u8; 32]).unwrap();
    assert!(node.topic.as_slice() == b"/optimism/84532/3/blocks".as_slice());
    let sepolia = bootnodes::parse(&bootnodes::BASE_SEPOLIA);
    let mainnet = bootnodes::parse(&bootnodes::BASE_MAINNET);
    assert!(node.swarm.add_record(&sepolia[0]));
    assert!(node.swarm.add_record(&sepolia[1]));
    assert!(!node.swarm.add_record(&mainnet[0]));
    assert!(node.swarm.candidates_mut().len() == 2);
}

#[test]
fn full_peer_redial_schedule_backs_off_under_budget() {
    let pace = swarm::Pace::BASE;
    let candidates: usize = 40;
    let mut next_dial: Vec<u64> = Vec::new();
    let mut attempts: Vec<u32> = Vec::new();
    let mut last_gap: Vec<u64> = Vec::new();
    let mut ids: Vec<[u8; 32]> = Vec::new();
    let mut index: usize = 0;
    while index < candidates {
        let mut id = [0u8; 32];
        id[0] = index as u8;
        id[31] = 0x5a;
        ids.push(id);
        next_dial.push(0);
        attempts.push(0);
        last_gap.push(0);
        index += 1;
    }
    let mut budget = DialBudget::FULL;
    let mut dials: u64 = 0;
    let mut window_start: u64 = 0;
    let mut window_dials: u64 = 0;
    let end_ms: u64 = 30 * 60 * 1000;
    let mut now: u64 = 0;
    while now < end_ms {
        if now >= window_start + 60_000 {
            assert!(window_dials <= 60 + pace.max_dials as u64);
            window_start = now;
            window_dials = 0;
        }
        index = 0;
        while index < candidates {
            if next_dial[index] <= now {
                if !budget.take(now, pace.dial_interval_ms, pace.max_dials as u64) {
                    break;
                }
                dials += 1;
                window_dials += 1;
                attempts[index] += 1;
                let gap = full_backoff_ms(pace.full_redial_ms, &ids[index], attempts[index]);
                assert!(gap >= pace.full_redial_ms * 3 / 4);
                assert!(gap <= swarm::FULL_BACKOFF_CAP_MS);
                if attempts[index] > 1 && last_gap[index] < swarm::FULL_BACKOFF_CAP_MS * 3 / 4 {
                    assert!(gap > last_gap[index]);
                }
                last_gap[index] = gap;
                next_dial[index] = now + gap;
            }
            index += 1;
        }
        now += 100;
    }
    let flat: u64 = candidates as u64 * (end_ms / pace.full_redial_ms);
    assert!(dials <= end_ms / pace.dial_interval_ms + pace.max_dials as u64);
    assert!(dials * 4 < flat);
    index = 0;
    while index < candidates {
        assert!(attempts[index] >= 4);
        assert!(attempts[index] <= 8);
        index += 1;
    }
    let a = full_backoff_ms(pace.full_redial_ms, &ids[0], 3);
    let b = full_backoff_ms(pace.full_redial_ms, &ids[1], 3);
    assert_eq!(a, full_backoff_ms(pace.full_redial_ms, &ids[0], 3));
    assert!(a != b);
    assert!(full_backoff_ms(pace.full_redial_ms, &ids[0], 16) <= swarm::FULL_BACKOFF_CAP_MS);
    assert!(full_backoff_ms(pace.full_redial_ms, &ids[0], 16) >= swarm::FULL_BACKOFF_CAP_MS * 3 / 4);
    let mut paused = false;
    paused = full_dialing_paused(paused, 11);
    assert!(!paused);
    paused = full_dialing_paused(paused, 12);
    assert!(paused);
    paused = full_dialing_paused(paused, 9);
    assert!(paused);
    paused = full_dialing_paused(paused, 7);
    assert!(!paused);
}

fn judged(node: &mut Node, signer: &[u8; 32], number: u64, timestamp: u64, wall_seconds: u64) -> Verdict {
    let topic = node.topic.clone();
    let (_, plain) = gossipsub::op_stack::message_id(topic.as_slice(), signed_block_at(signer, number, timestamp).0.as_slice(), gossipsub::op_stack::MAX_GOSSIP_BYTES);
    let block = match node.read(7, topic.as_slice(), plain, Now { mono_ms: 1_000_000, wall_ms: wall_seconds * 1000 }) {
        Ok(block) => block,
        Err(verdict) => return verdict,
    };
    let signed = node.check_signer(&block);
    node.weigh(&block, signed)
}

fn taken(verdict: &Verdict) -> Option<bool> {
    match verdict {
        Verdict::Take(block) => Some(block.timely),
        _ => None,
    }
}

#[test]
fn replayed_and_contradicting_signed_blocks_are_bounded() {
    let sequencer = secret(41);
    let mut node = Node::new(test_config(&sequencer), &[41; 32]).unwrap();
    let now = BLOCK_TIMESTAMP + 10;
    assert!(taken(&judged(&mut node, &sequencer, 500, BLOCK_TIMESTAMP, now)) == Some(true));
    assert!(judged(&mut node, &sequencer, 500, BLOCK_TIMESTAMP, now) == Verdict::Ignore(IgnoreReason::Repeated));
    let mut other: u64 = 1;
    while other < 5 {
        assert!(taken(&judged(&mut node, &sequencer, 500, BLOCK_TIMESTAMP + other, now)) == Some(true));
        other += 1;
    }
    assert!(judged(&mut node, &sequencer, 500, BLOCK_TIMESTAMP + 5, now) == Verdict::Ignore(IgnoreReason::TooManyAtHeight));
    assert!(judged(&mut node, &sequencer, 90, BLOCK_TIMESTAMP - 3600, now) == Verdict::Ignore(IgnoreReason::TooOld));
    assert!(judged(&mut node, &secret(42), 501, BLOCK_TIMESTAMP + 6, now) == Verdict::Reject(payload::Error::WrongSigner));
    assert!(taken(&judged(&mut node, &sequencer, 501, BLOCK_TIMESTAMP + 6, now)) == Some(true));
}

#[test]
fn a_wrong_clock_does_not_stop_the_signed_chain() {
    let sequencer = secret(43);
    for wall in [BLOCK_TIMESTAMP + 86_400, BLOCK_TIMESTAMP - 86_400, 0] {
        let mut node = Node::new(test_config(&sequencer), &[43; 32]).unwrap();
        let reason = if wall > BLOCK_TIMESTAMP { IgnoreReason::TooOld } else { IgnoreReason::TooNew };
        assert!(taken(&judged(&mut node, &sequencer, 500, BLOCK_TIMESTAMP, wall)) == Some(false));
        assert!(taken(&judged(&mut node, &sequencer, 501, BLOCK_TIMESTAMP + 1, wall)) == Some(false));
        assert!(judged(&mut node, &sequencer, 400, BLOCK_TIMESTAMP - 100, wall) == Verdict::Ignore(reason));
        assert!(judged(&mut node, &secret(44), 502, BLOCK_TIMESTAMP + 2, wall) == Verdict::Reject(payload::Error::WrongSigner));
        assert!(taken(&judged(&mut node, &sequencer, 502, BLOCK_TIMESTAMP + 2, BLOCK_TIMESTAMP + 3)) == Some(true));
    }
}

fn record_at(seed: u16, ip: [u8; 4]) -> discv5::Enr {
    let mut bytes = [9u8; 32];
    bytes[0] = seed as u8;
    bytes[1] = (seed >> 8) as u8;
    let mut node = Node::new(test_config(&secret(1)), &bytes).unwrap();
    assert!(node.swarm.set_advertised(ip, 9000, 9000));
    node.swarm.local_record().clone()
}

#[test]
fn one_address_range_cannot_fill_the_table_or_the_seats() {
    let mut config = test_config(&secret(45));
    config.limits.target_peers = 30;
    config.limits.pace.max_dials = 40;
    let mut node = Node::new(config, &[45; 32]).unwrap();
    let mut seed: u16 = 0;
    let mut added: usize = 0;
    while seed < 80 {
        if node.swarm.add_record(&record_at(seed, [66, 66, 1, seed as u8])) {
            added += 1;
        }
        seed += 1;
    }
    assert!(added == 64);
    assert!(node.swarm.add_record(&record_at(300, [77, 7, 7, 7])));
    let mut now = Now { mono_ms: 1_000_000, wall_ms: BLOCK_TIMESTAMP * 1000 };
    let mut near: usize = 0;
    let mut far: usize = 0;
    let mut round = 0;
    while round < 40 {
        node.swarm.tick(now);
        for action in node.swarm.take_actions() {
            match action {
                crate::node::Action::Dial { conn: _, ip, port: _ } => {
                    if ip[0] == 66 {
                        near += 1;
                    } else {
                        far += 1;
                    }
                }
                crate::node::Action::Close { conn: _ } => {}
            }
        }
        now.mono_ms += 100;
        round += 1;
    }
    assert!(near == 4 && far == 1);
    let mut seated: usize = 0;
    let mut knock: u8 = 0;
    while knock < 200 {
        if node.swarm.accept([88, 8, 1, knock], 9000, now).is_some() {
            seated += 1;
        }
        knock += 1;
    }
    assert!(seated == 4);
    knock = 0;
    while knock < 200 {
        if node.swarm.accept([knock, 9, 1, 1], 9000, now).is_some() {
            seated += 1;
        }
        knock += 1;
    }
    assert!(seated <= 25);
}

#[test]
fn few_peers_make_the_search_hurry() {
    let mut limits = test_config(&secret(1)).limits;
    limits.target_peers = 16;
    limits.pace = swarm::Pace::ETHEREUM;
    let pauses: Vec<u64> = [0, 7, 8, 15, 16, 40].iter().map(|peers| limits.lookup_pause_ms(*peers)).collect();
    assert_eq!(pauses, [100, 100, 500, 500, 60_000, 60_000]);
}

#[test]
fn whoever_waits_beside_the_reactor_sees_a_datagram_and_a_caller() {
    let reactor = reactor(31, test_config(&secret(21)));
    let ready = |waiting: i32| {
        let mut watched = reactor.watched();
        sys::net::poll(watched.as_mut_slice(), waiting).unwrap();
        watched.iter().filter(|entry| sys::net::pollfd_revents(entry) != 0).count()
    };
    assert_eq!(ready(0), 0);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.send_to(b"ping", ("127.0.0.1", reactor.udp_port().unwrap())).unwrap();
    assert_eq!(ready(30_000), 1);
    let _caller = std::net::TcpStream::connect(("127.0.0.1", reactor.tcp_port().unwrap())).unwrap();
    assert_eq!(ready(30_000), 2);
}
