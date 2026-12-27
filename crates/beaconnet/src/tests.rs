use beacon::config::BlobLimit;
use beacon::config::Fork;
use beacon::config::Network;
use beacon::config::Scheduled;
use beacon::config::FAR_FUTURE_EPOCH;
use beacon::config::MINIMAL_PRESET;
use beaconwire::wire;
use beaconwire::wire::Asked;
use beaconwire::wire::Chunk;
use beaconwire::wire::Reading;
use beaconwire::wire::Status;
use clnet::connection::ConnEvent;
use clnet::connection::Connection;
use clnet::connection::Keys;
use clnet::swarm::Action;
use clnet::swarm::CloseReason;
use clnet::swarm::Machine;
use clnet::swarm::Now;
use gossipsub::Validation;

use crate::kinds;
use crate::kinds::Kind;
use crate::node::BeaconNet;
use crate::node::Bounds;
use crate::node::Note;
use crate::node::Out;
use crate::node::Outcome;
use crate::node::Reply;
use crate::node::Settings;
use crate::node::Standing;
use crate::node::GOODBYE_FAULT;
use crate::node::GOODBYE_FULL;
use crate::quota::Bucket;
use crate::service::Do;
use crate::service::Handle;
use crate::subnets;
use crate::vectors::*;

#[test]
fn a_bucket_refills_at_its_rate() {
    let mut bucket = Bucket::full(128, 1_000);
    assert!(bucket.take(128, 128, 1_000));
    assert!(!bucket.take(128, 1, 1_000));
    assert!(!bucket.take(128, 13, 2_000));
    assert!(bucket.take(128, 12, 2_000));
    assert!(bucket.take(128, 128, 60_000));
    assert!(!bucket.take(128, 1, 60_000));
}

#[test]
fn indices_are_shuffled_as_the_whole_list_is() {
    for (count, seed, shuffled) in SHUFFLES {
        for index in 0..*count {
            assert!(subnets::shuffled_index(index, *count, seed, subnets::SHUFFLE_ROUNDS) == shuffled[index as usize], "{count} {index}");
        }
    }
}

#[test]
fn a_node_id_names_its_attestation_subnets() {
    let mut seen = [false; 64];
    for (node, epoch, nets) in SUBSCRIBED {
        assert!(subnets::subscribed_subnets(node, *epoch) == *nets, "{epoch}");
        seen[nets[0] as usize] = true;
    }
    assert!(seen.iter().filter(|hit| **hit).count() > 10);
    assert!(subnets::subnet_bits(&[0, 63]) == 1 | 1 << 63 && subnets::column_bits(&[1, 127, 128]) == 2 | 1 << 127);
}

#[test]
fn topics_are_named_and_sized_as_the_network_does() {
    let network = network(0);
    assert!(Kind::Attestation(7).name() == b"beacon_attestation_7" && Kind::Attestation(63).name() == b"beacon_attestation_63");
    assert!(Kind::Column(0).name() == b"data_column_sidecar_0" && Kind::Column(127).name() == b"data_column_sidecar_127");
    assert!(Kind::Column(100).name() == b"data_column_sidecar_100" && Kind::Column(109).name() == b"data_column_sidecar_109");
    assert!(kinds::common(Fork::Fulu).len() == 7 && kinds::common(Fork::Gloas).len() == 11);
    assert!(!kinds::common(Fork::Fulu).contains(&Kind::Payload) && kinds::common(Fork::Gloas).contains(&Kind::Bid));
    for kind in kinds::common(Fork::Gloas).into_iter().chain([Kind::Attestation(1), Kind::Column(1)]) {
        assert!(kind.least_bytes() <= kind.most_bytes(&network) && kind.most_bytes(&network) <= wire::MAX_PAYLOAD_BYTES, "{kind:?}");
    }
    assert!(Kind::Attestation(0).most_bytes(&network) == 240 && Kind::Exit.least_bytes() == 112 && Kind::Contribution.most_bytes(&network) == 360);
    assert!(Kind::Column(0).most_bytes(&network) >= 356 + 6 * 2144);
}

fn network(gloas: u64) -> Network {
    let names = [Fork::Phase0, Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu, Fork::Gloas];
    let mut forks = Vec::new();
    for (index, fork) in names.into_iter().enumerate() {
        let epoch = if fork == Fork::Gloas { gloas } else { 0 };
        forks.push(Scheduled { fork, epoch, version: [index as u8, 0, 0, 9] });
    }
    Network {
        preset: MINIMAL_PRESET,
        genesis_time: 1000,
        slot_ms: 12_000,
        genesis_validators_root: [7; 32],
        forks,
        blob_schedule: vec![BlobLimit { epoch: 0, blobs: 6 }],
        attester_slashings_disabled_epoch: u64::MAX,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Manner {
    Honest,
    Silent,
    Garbage,
    TooMany,
    Cut,
    Huge,
    Refusing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Serve {
    Whole,
    Parts(usize),
    Unavailable,
    Never,
}

static SPOKEN: [&[u8]; 6] = [wire::STATUS_V2, wire::METADATA_V3, wire::GOODBYE, wire::PING, wire::BLOCKS_BY_RANGE, wire::BLOCKS_BY_ROOT];

struct Link {
    a: usize,
    conn_a: u64,
    b: usize,
    conn_b: u64,
}

struct Fake {
    net: usize,
    conn: u64,
    connection: Connection,
    manner: Manner,
    deaf: bool,
    requests: Vec<(usize, Vec<u8>)>,
    answers: Vec<(u32, Vec<u8>)>,
    ended: Vec<(u32, bool)>,
}

impl Fake {
    fn chunks(&self, stream: u32) -> Vec<Chunk> {
        let mut reading = Reading::new(true, wire::MAX_PAYLOAD_BYTES);
        let mut chunks = Vec::new();
        for (from, bytes) in self.answers.iter() {
            if *from == stream {
                reading.feed(bytes, &mut chunks).unwrap();
            }
        }
        chunks
    }
}

struct World {
    network: Network,
    nets: Vec<BeaconNet>,
    links: Vec<Link>,
    fakes: Vec<Fake>,
    manners: Vec<Manner>,
    now: Now,
    step_ms: u64,
    outs: Vec<Vec<Out>>,
    notes: Vec<Vec<Note>>,
    verdicts: Vec<Option<Validation>>,
    serve: Vec<Serve>,
    parts: Vec<Vec<(u64, Vec<Vec<u8>>)>>,
    given: usize,
    asked: u64,
    stores: Vec<Vec<(u64, Vec<u8>)>>,
    deaf: Vec<bool>,
}

fn block(slot: u64, bytes: usize) -> Vec<u8> {
    let mut plain = slot.to_le_bytes().to_vec();
    let mut state = slot.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    while plain.len() < bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        plain.push(state as u8);
    }
    plain
}

fn plains(asked: &Asked, store: &[(u64, Vec<u8>)]) -> Vec<Vec<u8>> {
    let within = |start: u64, count: u64| store.iter().filter(move |(slot, _)| *slot >= start && *slot - start < count);
    let named = |root: &[u8; 32], more: &[u8]| [root.as_slice(), more].concat();
    match asked {
        Asked::BlocksByRange { start, count } => within(*start, *count).map(|(_, plain)| plain.clone()).collect(),
        Asked::EnvelopesByRange { start, count } => within(*start, *count).map(|(_, plain)| [b"envelope".as_slice(), plain.as_slice()].concat()).collect(),
        Asked::BlocksByRoot { roots } => roots.iter().map(|root| named(root, b"block")).collect(),
        Asked::EnvelopesByRoot { roots } => roots.iter().map(|root| named(root, b"envelope")).collect(),
        Asked::ColumnsByRange { start, count, columns } => {
            within(*start, *count).flat_map(|(slot, _)| columns.iter().map(move |column| [slot.to_le_bytes(), column.to_le_bytes()].concat())).collect()
        }
        Asked::ColumnsByRoot { wanted } => {
            wanted.iter().flat_map(|(root, columns)| columns.iter().map(move |column| named(root, &column.to_le_bytes()))).collect()
        }
    }
}

const SLOT: u64 = 6;

impl World {
    fn new(custody: &[u64], edges: &[(usize, usize)], gloas: u64, bounds: Bounds) -> World {
        World::with_targets(custody, &vec![8; custody.len()], edges, gloas, bounds)
    }

    fn with_targets(custody: &[u64], targets: &[usize], edges: &[(usize, usize)], gloas: u64, bounds: Bounds) -> World {
        let network = network(gloas);
        let now = Now { mono_ms: 1_000_000, wall_ms: network.slot_start_ms(SLOT) + 100 };
        let mut nets = Vec::new();
        for index in 0..custody.len() {
            let settings = Settings {
                network: network.clone(),
                bootnodes: Vec::new(),
                target_peers: targets[index],
                discovery: false,
                custody_groups: custody[index],
                standing: Standing {
                    head_root: [index as u8 + 1; 32],
                    head_slot: 40 + index as u64,
                    finalized_root: [index as u8 + 101; 32],
                    finalized_epoch: 3,
                    earliest_slot: index as u64,
                },
                bounds,
            };
            nets.push(BeaconNet::new(settings, &[index as u8 + 1; 32], now).unwrap());
        }
        for (from, to) in edges {
            nets[*from].swarm().add_static_peer(None, [10, *to as u8, 0, 1], 9000);
        }
        let count = nets.len();
        World {
            network,
            nets,
            links: Vec::new(),
            fakes: Vec::new(),
            manners: Vec::new(),
            now,
            step_ms: 50,
            outs: vec![Vec::new(); count],
            notes: vec![Vec::new(); count],
            verdicts: vec![Some(Validation::Accept); count],
            serve: vec![Serve::Whole; count],
            parts: vec![Vec::new(); count],
            given: 0,
            asked: 0,
            stores: vec![(0..200).map(|slot| (slot, block(slot, 300 + slot as usize))).collect(); count],
            deaf: vec![false; count],
        }
    }

    fn fake(&mut self, net: usize, manner: Manner) -> usize {
        self.nets[net].swarm().add_static_peer(None, [10, 100 + self.manners.len() as u8, 0, 1], 9000);
        self.manners.push(manner);
        let wanted = self.manners.len();
        while self.fakes.len() < wanted {
            self.turn();
        }
        self.run(20);
        wanted - 1
    }

    fn digest(&self) -> [u8; 4] {
        self.network.digest_at(self.network.epoch_of(self.network.slot_at(self.now.wall_ms)))
    }

    fn conn(&self, from: usize, to: usize) -> u64 {
        for link in self.links.iter() {
            if link.a == from && link.b == to {
                return link.conn_a;
            }
            if link.b == from && link.a == to {
                return link.conn_b;
            }
        }
        0
    }

    fn act(&mut self) {
        for index in 0..self.nets.len() {
            for action in self.nets[index].swarm().take_actions() {
                match action {
                    Action::Dial { conn, ip, port: _ } => {
                        let to = ip[1] as usize;
                        if to >= 100 {
                            let tag = ip[1];
                            let keys = Keys { identity_secret: [tag; 32], noise_static: [tag + 1; 32], noise_ephemeral: [tag + 2; 32] };
                            let connection = Connection::serving(false, keys, None, &[], b"fake", &SPOKEN);
                            self.fakes.push(Fake {
                                net: index,
                                conn,
                                connection,
                                manner: self.manners[to - 100],
                                deaf: false,
                                requests: Vec::new(),
                                answers: Vec::new(),
                                ended: Vec::new(),
                            });
                            self.nets[index].swarm().dial_succeeded(conn, self.now);
                            continue;
                        }
                        match self.nets[to].swarm().accept([10, index as u8, 0, 1], 9000, self.now) {
                            Some(other) => {
                                self.nets[index].swarm().dial_succeeded(conn, self.now);
                                self.links.push(Link { a: index, conn_a: conn, b: to, conn_b: other });
                            }
                            None => self.nets[index].swarm().dial_failed(conn, self.now),
                        }
                    }
                    Action::Close { conn } => {
                        let found = self.links.iter().position(|link| (link.a == index && link.conn_a == conn) || (link.b == index && link.conn_b == conn));
                        if let Some(at) = found {
                            let link = self.links.swap_remove(at);
                            let (other, theirs) = if link.a == index && link.conn_a == conn { (link.b, link.conn_b) } else { (link.a, link.conn_a) };
                            self.nets[other].swarm().connection_closed(theirs, self.now);
                        }
                        self.fakes.retain(|fake| fake.net != index || fake.conn != conn);
                    }
                }
            }
        }
    }

    fn carry(&mut self) -> bool {
        let mut moved = false;
        for at in 0..self.links.len() {
            let (a, conn_a, b, conn_b) = (self.links[at].a, self.links[at].conn_a, self.links[at].b, self.links[at].conn_b);
            for (from, conn_from, to, conn_to) in [(a, conn_a, b, conn_b), (b, conn_b, a, conn_a)] {
                let out = self.nets[from].swarm().take_stream_output(conn_from);
                if !out.is_empty() && !self.deaf[to] {
                    self.nets[to].on_stream(conn_to, &out, self.now);
                    moved = true;
                }
            }
        }
        let mut fakes = std::mem::take(&mut self.fakes);
        for fake in fakes.iter_mut() {
            let out = self.nets[fake.net].swarm().take_stream_output(fake.conn);
            if !fake.deaf {
                fake.connection.receive(&out);
            }
            for event in fake.connection.take_events() {
                match event {
                    ConnEvent::Request { stream, protocol, body } => {
                        if let Some(reply) = self.reply(fake.manner, SPOKEN[protocol], &body) {
                            fake.connection.answer(stream, &reply);
                        }
                        fake.requests.push((protocol, body));
                    }
                    ConnEvent::Answer { stream, bytes } => fake.answers.push((stream, bytes)),
                    ConnEvent::AnswerEnd { stream, clean } => fake.ended.push((stream, clean)),
                    _ => {}
                }
            }
            let back = fake.connection.take_output();
            if !back.is_empty() {
                self.nets[fake.net].on_stream(fake.conn, &back, self.now);
                moved = true;
            }
        }
        self.fakes.append(&mut fakes);
        moved
    }

    fn reply(&self, manner: Manner, protocol: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        if protocol == wire::STATUS_V2 {
            let status = Status::decode(&wire::read_request(body, 92).unwrap()).unwrap();
            return Some(wire::answer(wire::SUCCESS, &status.encode(true)));
        }
        if protocol == wire::METADATA_V3 {
            let metadata = wire::Metadata { seq: 1, attnets: 0, syncnets: 0, custody: 4 };
            return Some(wire::answer(wire::SUCCESS, &metadata.encode(3)));
        }
        if protocol == wire::PING || protocol == wire::GOODBYE {
            return Some(wire::answer(wire::SUCCESS, &1u64.to_le_bytes()));
        }
        let asked = Asked::decode(wire::AskedKind::BlocksByRange, &wire::read_request(body, 24).unwrap()).unwrap();
        let mut plains = plains(&asked, &self.stores[0]);
        let mut out = Vec::new();
        match manner {
            Manner::Silent => return None,
            Manner::Garbage => return Some(vec![0, 1, 2, 3, 4, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Manner::Refusing => return Some(wire::answer(wire::SERVER_ERROR, b"no")),
            Manner::TooMany => plains.push(block(999, 50)),
            Manner::Huge => plains[0] = vec![0; wire::MAX_PAYLOAD_BYTES + 1],
            Manner::Cut | Manner::Honest => {}
        }
        for plain in plains.iter() {
            out.push(wire::SUCCESS);
            out.extend_from_slice(&wire::stored(self.digest(), plain));
        }
        if manner == Manner::Cut {
            out.truncate(out.len() - 5);
        }
        Some(out)
    }

    fn chain(&mut self) {
        for index in 0..self.nets.len() {
            self.notes[index].append(&mut self.nets[index].take_notes());
            let outs = self.nets[index].take_outs();
            for out in outs.iter() {
                match out {
                    Out::Arrival { ticket, .. } => {
                        if let Some(outcome) = self.verdicts[index] {
                            self.nets[index].verdict(*ticket, outcome, self.now);
                        }
                    }
                    Out::Question { ticket, asked, .. } => {
                        let digest = self.digest();
                        let chunks: Vec<Vec<u8>> = plains(asked, &self.stores[index]).iter().map(|plain| wire::stored(digest, plain)).collect();
                        match self.serve[index] {
                            Serve::Whole => {
                                self.given += chunks.len();
                                self.nets[index].answer(*ticket, Reply::Chunks { chunks, last: true }, self.now);
                            }
                            Serve::Parts(_) => {
                                self.parts[index].push((*ticket, chunks));
                                self.more(index, *ticket);
                            }
                            Serve::Unavailable => self.nets[index].answer(*ticket, Reply::Unavailable, self.now),
                            Serve::Never => {}
                        }
                    }
                    Out::More { ticket } => self.more(index, *ticket),
                    _ => {}
                }
            }
            self.nets[index].flush();
            self.outs[index].extend(outs);
        }
    }

    fn more(&mut self, index: usize, ticket: u64) {
        let size = match self.serve[index] {
            Serve::Parts(size) => size,
            _ => return,
        };
        if let Some(at) = self.parts[index].iter().position(|part| part.0 == ticket) {
            let rest = self.parts[index][at].1.len();
            let chunks: Vec<Vec<u8>> = self.parts[index][at].1.drain(..size.min(rest)).collect();
            self.given += chunks.len();
            self.nets[index].answer(ticket, Reply::Chunks { chunks, last: rest <= size }, self.now);
        }
    }

    fn ask(&mut self, net: usize, asked: Asked, preferred: &[u64], budget: usize) -> u64 {
        self.ask_but(net, asked, preferred, &[], budget)
    }

    fn ask_but(&mut self, net: usize, asked: Asked, preferred: &[u64], avoid: &[u64], budget: usize) -> u64 {
        self.asked += 1;
        self.nets[net].ask(self.asked, asked, preferred, avoid, budget, self.now);
        self.asked
    }

    fn turn(&mut self) {
        self.now.mono_ms += self.step_ms;
        self.now.wall_ms += self.step_ms;
        for net in self.nets.iter_mut() {
            net.step(self.now);
        }
        for _ in 0..16 {
            self.act();
            let moved = self.carry();
            self.chain();
            if !moved {
                break;
            }
        }
        self.act();
    }

    fn run(&mut self, turns: usize) {
        for _ in 0..turns {
            self.turn();
        }
    }

    fn until_slot(&mut self, slot: u64) {
        while self.network.slot_at(self.now.wall_ms) < slot {
            self.turn();
        }
    }

    fn answered(&mut self, net: usize, id: u64) -> (u64, Vec<Chunk>, Outcome) {
        for _ in 0..2_000 {
            let found = self.outs[net].iter().find_map(|out| match out {
                Out::Answered { id: of, conn, chunks, outcome } if *of == id => Some((*conn, chunks.clone(), *outcome)),
                _ => None,
            });
            if let Some(found) = found {
                return found;
            }
            self.turn();
        }
        panic!("no answer to {id}");
    }

    fn arrivals(&self, net: usize) -> Vec<(u64, Kind, Fork, Vec<u8>)> {
        self.outs[net]
            .iter()
            .filter_map(|out| match out {
                Out::Arrival { conn, kind, fork, bytes, .. } => Some((*conn, *kind, *fork, bytes.clone())),
                _ => None,
            })
            .collect()
    }

    fn closed(&self, net: usize, reason: CloseReason) -> usize {
        self.notes[net].iter().filter(|note| matches!(note, Note::Closed { reason: why, .. } if *why == reason)).count()
    }
}

fn quick() -> Bounds {
    Bounds::USUAL
}

#[test]
fn two_nodes_meet_and_learn_what_the_other_holds() {
    let mut world = World::new(&[4, 64], &[(0, 1)], 0, quick());
    world.run(40);
    assert!(world.nets[0].friend_count() == 1 && world.nets[1].friend_count() == 1);
    for (here, there) in [(0, 1), (1, 0)] {
        let status = world.outs[here].iter().find_map(|out| match out {
            Out::Status { status, .. } => Some(*status),
            _ => None,
        });
        assert!(status == Some(world.nets[there].local_status()) && status.unwrap().head_slot == 40 + there as u64);
        let custody = world.outs[here].iter().rev().find_map(|out| match out {
            Out::Custody { groups, columns, .. } => Some((*groups, *columns)),
            _ => None,
        });
        let groups = world.nets[there].custody_groups();
        let held = subnets::column_bits(&subnets::custody_columns(world.nets[there].node_id(), groups));
        assert!(custody == Some((groups, held)) && held.count_ones() as u64 == groups, "{here}");
        let friend = &world.nets[here].friends().list[0];
        assert!(friend.more.attnets == subnets::subnet_bits(&world.nets[there].attestation_nets()) && friend.more.attnets.count_ones() == 2);
        assert!(friend.agent == clnet::swarm::AGENT);
    }
    assert!(world.nets[1].sampled().len() == 64 && world.nets[0].sampled().len() == 8);
    world.nets[1].set_groups(128, world.now);
    assert!(world.nets[1].metadata().custody == 128 && world.nets[1].metadata().seq == 2);
    world.run(1_000);
    let last = world.outs[0].iter().rev().find_map(|out| match out {
        Out::Custody { groups, columns, .. } => Some((*groups, *columns)),
        _ => None,
    });
    assert!(last == Some((128, u128::MAX)));
    assert!(world.nets[1].topic_names().iter().filter(|name| name.windows(12).any(|part| part == b"data_column_")).count() == 128);
    world.nets[1].set_status(Standing { head_root: [9; 32], head_slot: 77, finalized_root: [8; 32], finalized_epoch: 6, earliest_slot: 5 });
    world.run(6_200);
    let latest = world.outs[0].iter().rev().find_map(|out| match out {
        Out::Status { status, .. } => Some(*status),
        _ => None,
    });
    assert!(latest.unwrap().head_slot == 77 && latest.unwrap().earliest_slot == 5 && latest.unwrap().finalized_epoch == 6);
}

#[test]
fn a_newer_status_is_asked_for_before_its_time() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    world.run(40);
    world.nets[1].set_status(Standing { head_root: [9; 32], head_slot: 77, finalized_root: [8; 32], finalized_epoch: 6, earliest_slot: 5 });
    let latest = |world: &World| world.outs[0].iter().rev().find_map(|out| if let Out::Status { status, .. } = out { Some(status.head_slot) } else { None });
    let age = 40 * world.step_ms;
    world.nets[0].ask_status(age, world.now);
    world.run(20);
    assert!(latest(&world) == Some(41));
    world.nets[0].ask_status(age, world.now);
    world.run(20);
    assert!(latest(&world) == Some(77));
}

#[test]
fn a_question_names_the_peer_it_went_to() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    let asked = || Asked::BlocksByRoot { roots: vec![[1; 32]] };
    assert!(world.nets[0].ask(1, asked(), &[], &[], 1 << 20, world.now).is_none());
    world.run(40);
    let conn = world.conn(0, 1);
    assert!(world.nets[0].ask(2, asked(), &[], &[], 1 << 20, world.now) == Some(conn));
    assert!(world.nets[0].ask(3, asked(), &[], &[conn], 1 << 20, world.now).is_none());
}

fn every_question() -> Vec<Asked> {
    vec![
        Asked::BlocksByRange { start: 10, count: 20 },
        Asked::BlocksByRoot { roots: vec![[1; 32], [2; 32], [3; 32]] },
        Asked::ColumnsByRange { start: 5, count: 3, columns: vec![0, 9, 127] },
        Asked::ColumnsByRoot { wanted: vec![([4; 32], vec![1, 2]), ([5; 32], vec![64])] },
        Asked::EnvelopesByRange { start: 190, count: 12 },
        Asked::EnvelopesByRoot { roots: vec![[6; 32]] },
    ]
}

#[test]
fn every_request_is_answered_in_order() {
    for serve in [Serve::Whole, Serve::Parts(3)] {
        let mut world = World::new(&[128, 128], &[(0, 1)], 0, quick());
        world.serve[1] = serve;
        world.run(40);
        let theirs = world.conn(0, 1);
        for asked in every_question() {
            let id = world.ask(0, asked.clone(), &[], 1 << 20);
            let (conn, chunks, outcome) = world.answered(0, id);
            let expected = plains(&asked, &world.stores[1]);
            assert!(outcome == Outcome::Complete && conn == theirs && !expected.is_empty(), "{asked:?}");
            assert!(chunks.iter().map(|chunk| chunk.plain.clone()).eq(expected), "{asked:?}");
            assert!(chunks.iter().all(|chunk| chunk.digest == world.digest()));
            let question = world.outs[1].iter().rev().find_map(|out| match out {
                Out::Question { asked, conn, .. } => Some((asked.clone(), *conn)),
                _ => None,
            });
            assert!(question == Some((asked, world.conn(1, 0))));
        }
        assert!(world.nets[1].serving_count() == 0 && world.nets[1].tally.questions == [1; 6]);
        let mores = world.outs[1].iter().filter(|out| matches!(out, Out::More { .. })).count();
        assert!((mores > 0) == (serve == Serve::Parts(3)));
    }
}

#[test]
fn a_question_beyond_the_limits_is_cut_to_them() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    world.stores[1] = (0..400).map(|slot| (slot, block(slot, 40))).collect();
    world.run(40);
    let id = world.ask(0, Asked::BlocksByRange { start: 0, count: 1_000 }, &[], 1 << 20);
    let (_, chunks, outcome) = world.answered(0, id);
    assert!(outcome == Outcome::Broken || chunks.len() == 128, "{outcome:?} {}", chunks.len());
    assert!(world.outs[1].iter().any(|out| matches!(out, Out::Question { asked: Asked::BlocksByRange { start: 0, count: 128 }, .. })));
}

#[test]
fn what_is_missing_is_said_so_and_a_budget_is_kept() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    world.run(40);
    let id = world.ask(0, Asked::BlocksByRange { start: 0, count: 10 }, &[], 300 + 301 + 302 + 100);
    let (_, chunks, outcome) = world.answered(0, id);
    assert!(outcome == Outcome::OverBudget && chunks.len() == 3 && chunks[2].plain == block(2, 302));
    world.serve[1] = Serve::Unavailable;
    let id = world.ask(0, Asked::BlocksByRoot { roots: vec![[1; 32]] }, &[], 1 << 20);
    let (_, chunks, outcome) = world.answered(0, id);
    assert!(outcome == Outcome::Refused(wire::UNAVAILABLE) && chunks.is_empty());
    world.serve[1] = Serve::Never;
    let id = world.ask(0, Asked::EnvelopesByRoot { roots: vec![[1; 32]] }, &[], 1 << 20);
    let (_, _, outcome) = world.answered(0, id);
    assert!(outcome == Outcome::Refused(wire::SERVER_ERROR));
    assert!(world.outs[1].iter().filter(|out| matches!(out, Out::Dropped { .. })).count() == 1 && world.nets[1].serving_count() == 0);
    assert!(world.nets[0].friend_count() == 1 && world.notes[0].iter().all(|note| !matches!(note, Note::BadPeer { .. })));
    let none = world.ask(0, Asked::BlocksByRoot { roots: vec![[1; 32]] }, &[77], 1 << 20);
    assert!(world.answered(0, none).2 == Outcome::NoPeer);
    let peer = world.conn(0, 1);
    let shunned = world.ask_but(0, Asked::BlocksByRoot { roots: vec![[1; 32]] }, &[], &[peer], 1 << 20);
    assert!(world.answered(0, shunned).2 == Outcome::NoPeer, "the only peer is one not to ask");
    let empty = world.ask(0, Asked::BlocksByRange { start: 5_000, count: 4 }, &[], 1 << 20);
    world.serve[1] = Serve::Whole;
    let (_, chunks, outcome) = world.answered(0, empty);
    assert!(outcome == Outcome::Complete && chunks.is_empty());
}

#[test]
fn two_asks_with_one_id_keep_their_own_answers_and_are_cancelled_together() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    world.run(40);
    let now = world.now;
    world.nets[0].ask(7, Asked::BlocksByRange { start: 0, count: 6 }, &[], &[], 1 << 20, now);
    world.nets[0].ask(7, Asked::BlocksByRange { start: 20, count: 3 }, &[], &[], 1 << 20, now);
    world.run(20);
    let mut answers: Vec<(Vec<Chunk>, Outcome)> =
        world.outs[0].iter().filter_map(|out| if let Out::Answered { id: 7, chunks, outcome, .. } = out { Some((chunks.clone(), *outcome)) } else { None }).collect();
    answers.sort_by_key(|answer| answer.0.len());
    assert!(answers.len() == 2 && answers[0].1 == Outcome::Complete && answers[1].1 == Outcome::Complete);
    assert!(answers[0].0.len() == 3 && answers[0].0.iter().enumerate().all(|(at, chunk)| chunk.plain == block(20 + at as u64, 320 + at)));
    assert!(answers[1].0.len() == 6 && answers[1].0.iter().enumerate().all(|(at, chunk)| chunk.plain == block(at as u64, 300 + at)));
    assert!(world.notes[0].iter().all(|note| !matches!(note, Note::BadPeer { .. })));
    world.serve[1] = Serve::Never;
    world.nets[0].ask(9, Asked::BlocksByRange { start: 0, count: 6 }, &[], &[], 1 << 20, now);
    world.nets[0].ask(9, Asked::BlocksByRoot { roots: vec![[1; 32]] }, &[], &[], 1 << 20, now);
    world.run(3);
    let now = world.now;
    world.nets[0].cancel(9, now);
    world.run(3);
    let cancelled = world.outs[0].iter().filter(|out| matches!(out, Out::Answered { id: 9, outcome: Outcome::Cancelled, .. })).count();
    assert!(cancelled == 2);
}

#[test]
fn a_node_that_cannot_check_gossip_leaves_its_topics_and_still_asks_and_answers() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    world.run(60);
    let joined = world.nets[1].topic_names().len();
    assert!(joined > 10 && world.nets[0].publish(Kind::Block, &block(1, 500), world.now) == 1);
    world.run(10);
    assert!(world.arrivals(1).len() == 1);
    let now = world.now;
    world.nets[1].set_gossip(false, now);
    world.run(20);
    assert!(world.nets[1].topic_names().is_empty() && !world.nets[1].gossips());
    assert!(world.nets[0].publish(Kind::Block, &block(2, 500), world.now) == 0);
    world.run(10);
    assert!(world.nets[1].tally.arrivals[0] == 1 && world.nets[1].net_stats().messages == 1);
    let id = world.ask(1, Asked::BlocksByRange { start: 0, count: 2 }, &[], 1 << 20);
    assert!(world.answered(1, id).2 == Outcome::Complete);
    let id = world.ask(0, Asked::BlocksByRange { start: 0, count: 2 }, &[], 1 << 20);
    assert!(world.answered(0, id).1.len() == 2 && world.nets[0].friend_count() == 1);
    let now = world.now;
    world.nets[1].set_gossip(true, now);
    world.run(60);
    assert!(world.nets[1].topic_names().len() == joined && world.nets[0].publish(Kind::Block, &block(3, 500), world.now) == 1);
    world.run(10);
    assert!(world.arrivals(1).iter().any(|got| got.3 == block(3, 500)) && world.nets[1].tally.arrivals[0] >= 2, "{:?}", world.nets[1].tally);
}

#[test]
fn a_peer_is_never_asked_for_more_than_its_limits_allow() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    world.run(40);
    let peer = world.conn(0, 1);
    let whole = world.ask(0, Asked::BlocksByRange { start: 0, count: 128 }, &[peer], 1 << 22);
    let more = world.ask(0, Asked::BlocksByRoot { roots: vec![[1; 32]] }, &[peer], 1 << 20);
    assert!(world.answered(0, more).2 == Outcome::NoPeer);
    let held = subnets::custody_columns(world.nets[1].node_id(), 4);
    let other = (0..128).find(|column| !held.contains(column)).unwrap();
    let columns = world.ask(0, Asked::ColumnsByRange { start: 0, count: 2, columns: vec![held[0], other] }, &[peer], 1 << 20);
    assert!(world.answered(0, columns).2 == Outcome::NoPeer, "the peer does not hold one of the columns");
    let columns = world.ask(0, Asked::ColumnsByRange { start: 0, count: 2, columns: vec![held[0], held[3]] }, &[peer], 1 << 20);
    assert!(world.answered(0, columns).1.len() == 4);
    assert!(world.answered(0, whole).1.len() == 128);
    world.run(20);
    let early = world.ask(0, Asked::BlocksByRange { start: 0, count: 40 }, &[peer], 1 << 22);
    assert!(world.answered(0, early).2 == Outcome::NoPeer);
    world.run(60);
    let later = world.ask(0, Asked::BlocksByRange { start: 0, count: 40 }, &[peer], 1 << 22);
    assert!(world.answered(0, later).2 == Outcome::Complete);
    let mut open = Vec::new();
    world.serve[1] = Serve::Never;
    world.run(400);
    for _ in 0..3 {
        open.push(world.ask(0, Asked::BlocksByRoot { roots: vec![[1; 32]] }, &[peer], 1 << 20));
    }
    world.run(2);
    let refused = world.outs[0].iter().filter(|out| matches!(out, Out::Answered { id, outcome: Outcome::NoPeer, .. } if open.contains(id))).count();
    assert!(refused == 1, "two at once for one protocol, not three");
}

#[test]
fn answers_are_withheld_at_a_peers_rate_and_never_refused_for_it() {
    let mut world = World::new(&[4], &[], 0, quick());
    let fake = world.fake(0, Manner::Honest);
    let body = wire::request(&Asked::BlocksByRange { start: 0, count: 128 }.encode());
    let first = world.fakes[fake].connection.ask(&[wire::BLOCKS_BY_RANGE], vec![body.clone()]).unwrap();
    world.run(20);
    assert!(world.fakes[fake].chunks(first).len() == 128 && world.fakes[fake].ended.contains(&(first, true)));
    let second = world.fakes[fake].connection.ask(&[wire::BLOCKS_BY_RANGE], vec![body.clone()]).unwrap();
    let third = world.fakes[fake].connection.ask(&[wire::BLOCKS_BY_RANGE], vec![body.clone()]).unwrap();
    let fourth = world.fakes[fake].connection.ask(&[wire::BLOCKS_BY_RANGE], vec![body]).unwrap();
    world.run(40);
    let soon = world.fakes[fake].chunks(second).len() + world.fakes[fake].chunks(third).len();
    assert!(soon >= 20 && soon <= 45, "{soon}");
    assert!(world.fakes[fake].ended.iter().all(|(stream, _)| *stream == first || *stream == fourth));
    assert!(world.fakes[fake].ended.contains(&(fourth, false)) && world.nets[0].tally.crowded_questions == 1);
    world.run(400);
    let chunks = world.fakes[fake].chunks(second);
    assert!(chunks.len() == 128 && world.fakes[fake].chunks(third).len() == 128 && world.fakes[fake].ended.contains(&(second, true)));
    assert!(chunks.iter().all(|chunk| chunk.code == wire::SUCCESS) && chunks[127].plain == block(127, 427));
    assert!(world.nets[0].friend_count() == 1 && world.nets[0].tally.chunks_out == 384);
}

#[test]
fn every_topic_crosses_two_hops_once_it_is_accepted() {
    let mut world = World::new(&[128, 128, 128], &[(0, 1), (1, 2)], 0, quick());
    world.run(80);
    assert!(world.nets[0].friend_count() == 1 && world.nets[1].friend_count() == 2);
    let network = world.network.clone();
    let mut sent = Vec::new();
    for kind in kinds::common(Fork::Gloas).into_iter().chain([Kind::Column(0), Kind::Column(127)]) {
        let size = if kind.least_bytes() == kind.most_bytes(&network) { kind.least_bytes() } else { kind.least_bytes() + 700 };
        let plain = block(kind.index() as u64 * 7 + sent.len() as u64, size);
        assert!(world.nets[0].publish(kind, &plain, world.now) == 1, "{kind:?}");
        sent.push((kind, plain));
    }
    let big = block(4242, 2_000_000);
    assert!(world.nets[0].publish(Kind::Block, &big, world.now) == 1);
    sent.push((Kind::Block, big));
    world.run(40);
    for (net, from) in [(1, 0), (2, 1)] {
        let got = world.arrivals(net);
        assert!(got.len() == sent.len(), "{net} {}", got.len());
        for (kind, plain) in sent.iter() {
            assert!(got.contains(&(world.conn(net, from), *kind, Fork::Gloas, plain.clone())), "{net} {kind:?}");
        }
    }
    assert!(world.arrivals(0).is_empty() && world.nets[1].held_count() == 0 && world.nets[1].tally.arrivals.iter().sum::<u64>() == 14);
    for net in world.nets[1].attestation_nets() {
        assert!(world.nets[0].publish(Kind::Attestation(net as u8), &block(net, 240), world.now) == 1);
    }
    world.run(20);
    assert!(world.arrivals(1).iter().filter(|got| matches!(got.1, Kind::Attestation(_))).count() == 2);
    assert!(world.nets[0].publish(Kind::Attestation(0), &block(1, 241), world.now) == 0);
}

fn accept_held(world: &mut World, net: usize) {
    let tickets: Vec<u64> = world.outs[net].iter().filter_map(|out| if let Out::Arrival { ticket, .. } = out { Some(*ticket) } else { None }).collect();
    let last = tickets[tickets.len() - 1];
    world.nets[net].verdict(last, Validation::Accept, world.now);
}

#[test]
fn a_large_message_is_not_sent_to_a_peer_that_said_it_has_it() {
    let mut world = World::new(&[4, 4, 4], &[(0, 1), (0, 2), (1, 2)], 0, quick());
    world.run(80);
    world.verdicts[1] = None;
    world.verdicts[2] = None;
    for (size, copies) in [(60_000, 0), (500, 1)] {
        let plain = block(size as u64, size);
        assert!(world.nets[0].publish(Kind::Block, &plain, world.now) == 2);
        world.run(4);
        let before = [world.nets[1].net_stats().messages, world.nets[2].net_stats().messages];
        assert!(world.nets[1].held_count() == 1 && world.nets[2].held_count() == 1);
        accept_held(&mut world, 1);
        accept_held(&mut world, 2);
        world.run(6);
        assert!(world.nets[1].net_stats().messages == before[0] + copies && world.nets[2].net_stats().messages == before[1] + copies, "{size}");
    }
}

#[test]
fn nothing_goes_on_before_its_verdict_and_a_late_one_counts_as_ignored() {
    let mut bounds = quick();
    bounds.most_held = 3;
    let mut world = World::new(&[4, 4, 4], &[(0, 1), (1, 2)], 0, bounds);
    world.verdicts[1] = None;
    world.run(80);
    for slot in 0..5 {
        world.nets[0].publish(Kind::Block, &block(slot, 500), world.now);
    }
    world.run(40);
    assert!(world.arrivals(1).len() == 3 && world.nets[1].held_count() == 3 && world.nets[1].tally.unheld == 2 && world.arrivals(2).is_empty());
    assert!(world.nets[1].held_bytes() > 1_500 && world.nets[1].held_bytes() < 4_000);
    let tickets: Vec<u64> = world.outs[1].iter().filter_map(|out| if let Out::Arrival { ticket, .. } = out { Some(*ticket) } else { None }).collect();
    world.nets[1].verdict(tickets[0], Validation::Accept, world.now);
    world.nets[1].verdict(tickets[1], Validation::Ignore, world.now);
    world.run(10);
    assert!(world.arrivals(2).len() == 1 && world.arrivals(2)[0].3 == block(0, 500) && world.nets[1].held_count() == 1);
    world.run(120);
    assert!(world.nets[1].held_count() == 0 && world.nets[1].held_bytes() == 0 && world.nets[1].tally.late_verdicts == 1);
    world.nets[1].verdict(tickets[2], Validation::Accept, world.now);
    world.run(10);
    assert!(world.arrivals(2).len() == 1 && world.nets[1].friend_count() == 2);
}

#[test]
fn a_reject_that_comes_after_the_time_for_verdicts_still_costs_the_sender() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    world.verdicts[1] = None;
    world.run(80);
    for slot in 0..4 {
        world.nets[0].publish(Kind::Block, &block(slot, 500), world.now);
    }
    world.run(160);
    let tickets: Vec<u64> = world.outs[1].iter().filter_map(|out| if let Out::Arrival { ticket, .. } = out { Some(*ticket) } else { None }).collect();
    assert!(tickets.len() == 4 && world.nets[1].held_count() == 0 && world.nets[1].tally.late_verdicts == 4);
    world.nets[1].verdict(tickets[0], Validation::Accept, world.now);
    world.nets[1].verdict(tickets[1], Validation::Reject, world.now);
    world.nets[1].verdict(tickets[1], Validation::Reject, world.now);
    world.nets[1].verdict(tickets[2], Validation::Reject, world.now);
    world.run(4);
    assert!(world.nets[1].friend_count() == 1 && world.nets[1].tally.late_rejects == 2 && world.nets[1].net_stats().penalties[1] == 2);
    world.nets[1].verdict(tickets[3], Validation::Reject, world.now);
    world.run(4);
    assert!(world.nets[1].friend_count() == 0 && world.closed(1, CloseReason::Penalized) == 1 && world.nets[1].tally.late_rejects == 3);
}

#[test]
fn rejected_messages_cost_the_sender_its_place() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    world.verdicts[1] = Some(Validation::Reject);
    world.run(80);
    for slot in 0..2 {
        world.nets[0].publish(Kind::Block, &block(slot, 500), world.now);
    }
    world.run(10);
    assert!(world.nets[1].friend_count() == 1);
    world.nets[0].publish(Kind::Block, &block(2, 500), world.now);
    world.run(10);
    assert!(world.nets[1].friend_count() == 0 && world.closed(1, CloseReason::Penalized) == 1);
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    world.run(80);
    for slot in 0..3 {
        world.nets[0].publish(Kind::Exit, &block(slot, 112), world.now);
    }
    world.run(10);
    assert!(world.arrivals(1).len() == 3 && world.nets[1].friend_count() == 1 && world.nets[1].tally.size_rejects == [0; kinds::KINDS]);
}

#[test]
fn a_flood_of_messages_or_requests_costs_a_peer_its_place() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 0, quick());
    world.run(80);
    let mut slot = 0;
    let mut turns = 0;
    while world.nets[1].friend_count() == 1 && turns < 200 {
        for _ in 0..600 {
            slot += 1;
            world.nets[0].publish(Kind::Exit, &block(slot, 112), world.now);
        }
        world.turn();
        turns += 1;
    }
    let got = world.arrivals(1).len();
    assert!(world.closed(1, CloseReason::Penalized) == 1 && turns < 90, "{turns}");
    assert!(got >= 4_096 && got <= 4_096 * (turns / 14 + 2) && got < turns * 400, "{got} {turns}");
    let mut world = World::new(&[4], &[], 0, quick());
    let fake = world.fake(0, Manner::Honest);
    for _ in 0..90 {
        for _ in 0..3 {
            world.fakes[fake].connection.ask(&[wire::PING], vec![wire::request(&1u64.to_le_bytes())]);
        }
        world.turn();
        if world.fakes.is_empty() {
            break;
        }
    }
    world.run(2);
    assert!(world.fakes.is_empty() && world.closed(0, CloseReason::Refused) == 1 && world.nets[0].tally.requests_in <= 260);
    assert!(world.notes[0].contains(&Note::BadPeer { conn: 1, what: "request flood" }) && world.nets[0].friend_count() == 0);
}

#[test]
fn lies_and_broken_answers_are_told_apart_and_three_strikes_end_it() {
    for (manner, outcome, chunks, blamed) in [
        (Manner::Honest, Outcome::Complete, 4, false),
        (Manner::Garbage, Outcome::Broken, 0, true),
        (Manner::TooMany, Outcome::Broken, 0, true),
        (Manner::Huge, Outcome::Broken, 0, true),
        (Manner::Cut, Outcome::Broken, 3, false),
        (Manner::Refusing, Outcome::Refused(wire::SERVER_ERROR), 0, false),
        (Manner::Silent, Outcome::TimedOut, 0, false),
    ] {
        let mut world = World::new(&[4], &[], 0, quick());
        let fake = world.fake(0, manner);
        let peer = world.fakes[fake].conn;
        let mut strikes = 0;
        for round in 0..3 {
            let id = world.ask(0, Asked::BlocksByRange { start: 10, count: 4 }, &[peer], 1 << 24);
            let (conn, got, how) = world.answered(0, id);
            if how == Outcome::NoPeer {
                break;
            }
            assert!(how == outcome && got.len() == chunks && conn == peer, "{manner:?} {how:?} {}", got.len());
            assert!(got.iter().enumerate().all(|(at, chunk)| chunk.plain == block(10 + at as u64, 310 + at)), "{manner:?}");
            strikes = world.notes[0].iter().filter(|note| matches!(note, Note::BadPeer { .. })).count();
            assert!(strikes == if blamed { round + 1 } else { 0 }, "{manner:?}");
        }
        world.run(60);
        let parted = world.notes[0].contains(&Note::Parted { conn: peer, code: GOODBYE_FAULT });
        assert!(parted == blamed && world.nets[0].friend_count() == if blamed { 0 } else { 1 }, "{manner:?} {strikes}");
    }
}

#[test]
fn a_peer_that_never_reads_is_dropped_and_holds_nothing() {
    let mut bounds = quick();
    bounds.most_gossip_backlog = 100_000;
    let mut world = World::new(&[4, 4, 4], &[(0, 1), (0, 2)], 0, bounds);
    world.run(80);
    world.deaf[1] = true;
    for slot in 0..200 {
        world.nets[0].publish(Kind::Block, &block(slot, 20_000), world.now);
        world.turn();
    }
    assert!(world.closed(0, CloseReason::Stalled) == 1 && world.nets[0].friend_count() == 1);
    assert!(world.arrivals(2).len() == 200, "the other peer missed nothing");
    let mut world = World::new(&[4], &[], 0, quick());
    world.stores[0] = (0..128).map(|slot| (slot, block(slot, 100_000))).collect();
    world.serve[0] = Serve::Parts(4);
    let fake = world.fake(0, Manner::Honest);
    let body = wire::request(&Asked::BlocksByRange { start: 0, count: 128 }.encode());
    world.fakes[fake].connection.ask(&[wire::BLOCKS_BY_RANGE], vec![body]).unwrap();
    world.run(3);
    world.fakes[fake].deaf = true;
    world.run(200);
    let given = world.given;
    assert!(world.nets[0].serving_count() == 1 && given <= 48, "{given}");
    world.run(500);
    assert!(world.nets[0].serving_count() == 0 && world.given == given && world.outs[0].iter().any(|out| matches!(out, Out::Dropped { .. })));
}

#[test]
fn both_sets_of_topics_live_across_a_fork_and_the_old_set_is_left() {
    let mut world = World::new(&[4, 4], &[(0, 1)], 2, quick());
    world.step_ms = 250;
    let old = world.digest();
    let named = |world: &World, digest: [u8; 4]| world.nets[0].topic_names().iter().filter(|name| name.starts_with(&wire::topic(digest, b"")[..15])).count();
    world.run(40);
    assert!(named(&world, old) == 7 + 2 + 8 && world.nets[0].topic_names().len() == 17);
    world.until_slot(9);
    let new = world.network.digest_at(2);
    assert!(old != new && named(&world, old) == 17 && named(&world, new) == 21 && world.nets[0].digest() == old);
    assert!(world.nets[0].publish(Kind::Block, &block(1, 500), world.now) == 1);
    world.until_slot(16);
    world.run(20);
    assert!(world.nets[0].digest() == new && world.nets[0].local_status().digest == new && named(&world, old) == 17);
    assert!(world.nets[0].publish(Kind::Block, &block(2, 500), world.now) == 1);
    assert!(world.nets[0].publish(Kind::Payload, &block(3, 500), world.now) == 1);
    world.run(20);
    let got = world.arrivals(1);
    assert!(got.len() == 3 && got[0].2 == Fork::Fulu && got[1].2 == Fork::Gloas && got[2].1 == Kind::Payload);
    world.until_slot(33);
    assert!(named(&world, old) == 0 && named(&world, new) == 21 && world.nets[0].friend_count() == 1 && world.nets[1].friend_count() == 1);
    world.run(1_300);
    let status = world.outs[0].iter().rev().find_map(|out| if let Out::Status { status, .. } = out { Some(*status) } else { None });
    assert!(status.unwrap().digest == new && world.nets[0].friend_count() == 1);
}

#[test]
fn above_its_target_a_node_parts_with_the_peer_worth_least() {
    let mut world = World::with_targets(&[8, 128, 128, 4], &[2, 8, 8, 8], &[(1, 0), (2, 0), (3, 0)], 0, quick());
    world.run(100);
    assert!(world.nets[0].friend_count() == 3);
    world.run(700);
    assert!(world.nets[0].friend_count() == 2 && world.nets[0].tally.pruned == 1);
    assert!(world.notes[3].iter().any(|note| matches!(note, Note::Goodbye { code: GOODBYE_FULL, .. })));
    assert!(world.nets[1].friend_count() == 1 && world.nets[2].friend_count() == 1 && world.nets[3].friend_count() == 0);
    world.nets[0].farewell(world.now);
    world.run(60);
    assert!(world.nets[0].friend_count() == 0 && world.notes[1].iter().any(|note| matches!(note, Note::Goodbye { code: 1, .. })));
}

fn lone(seed: u8, custody: u64) -> BeaconNet {
    let network = network(0);
    let now = clnet::reactor::clock();
    let slot = network.slot_at(now.wall_ms);
    let settings = Settings {
        network,
        bootnodes: Vec::new(),
        target_peers: 4,
        discovery: false,
        custody_groups: custody,
        standing: Standing { head_root: [seed; 32], head_slot: slot, finalized_root: [0; 32], finalized_epoch: 0, earliest_slot: slot },
        bounds: quick(),
    };
    BeaconNet::new(settings, &[seed; 32], now).unwrap()
}

fn wait_for<T>(handle: &Handle, seconds: u64, mut pick: impl FnMut(&Out) -> Option<T>) -> T {
    let started = std::time::Instant::now();
    while started.elapsed().as_secs() < seconds {
        for out in handle.wait(64, 50) {
            if let Some(found) = pick(&out) {
                return found;
            }
        }
    }
    panic!("nothing came in {seconds} s");
}

#[test]
fn two_services_talk_over_real_sockets_through_their_queues() {
    let any = [127, 0, 0, 1];
    let mut first = Handle::start(lone(1, 4), (any, 0), Some((any, 0)), 1_024, 1 << 24).unwrap();
    let port = loop {
        if let Some(view) = first.view() {
            break view.tcp_port;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    let mut net = lone(2, 4);
    net.swarm().add_static_peer(None, any, port);
    let mut second = Handle::start(net, (any, 0), None, 1_024, 1 << 24).unwrap();
    let peer = wait_for(&second, 20, |out| if let Out::Status { conn, status } = out { Some((*conn, *status)) } else { None });
    assert!(peer.1.head_root == [1; 32]);
    assert!(second.send(Do::Ask { id: 7, asked: Asked::BlocksByRoot { roots: vec![[3; 32], [4; 32]] }, preferred: vec![peer.0], avoid: Vec::new(), budget: 1 << 20 }));
    let (ticket, asked) = wait_for(&first, 20, |out| if let Out::Question { ticket, asked, .. } = out { Some((*ticket, asked.clone())) } else { None });
    assert!(asked == Asked::BlocksByRoot { roots: vec![[3; 32], [4; 32]] });
    let digest = network(0).digest_at(0);
    let chunks = vec![wire::stored(digest, &block(3, 70_000)), wire::stored(digest, &block(4, 9))];
    assert!(first.send(Do::Answer { ticket, reply: Reply::Chunks { chunks, last: true } }));
    let (chunks, outcome) = wait_for(&second, 20, |out| if let Out::Answered { id: 7, chunks, outcome, .. } = out { Some((chunks.clone(), *outcome)) } else { None });
    assert!(outcome == Outcome::Complete && chunks.len() == 2 && chunks[0].plain == block(3, 70_000) && chunks[1].plain == block(4, 9));
    assert!(second.send(Do::Publish { kind: Kind::Exit, bytes: block(5, 112) }));
    let started = std::time::Instant::now();
    let mut ticket = None;
    while ticket.is_none() && started.elapsed().as_secs() < 20 {
        second.send(Do::Publish { kind: Kind::Exit, bytes: block(started.elapsed().as_millis() as u64 + 10, 112) });
        ticket = first.wait(64, 100).iter().find_map(|out| if let Out::Arrival { ticket, kind: Kind::Exit, .. } = out { Some(*ticket) } else { None });
    }
    assert!(first.send(Do::Verdict { ticket: ticket.unwrap(), outcome: Validation::Ignore }));
    assert!(first.view().unwrap().peers == 1 && first.view().unwrap().tally.questions[1] == 1);
    second.stop();
    first.stop();
    assert!(first.view().unwrap().peers == 0 && !first.send(Do::Stop) == false);
}
