use beacon::columns;
use beacon::columns::Assembled;
use beacon::columns::Assembler;
use beacon::config::BlobLimit;
use beacon::config::Fork;
use beacon::config::Network;
use beacon::config::Scheduled;
use beacon::config::FAR_FUTURE_EPOCH;
use beacon::config::MINIMAL_PRESET;
use beacon::execution::Execution;
use beacon::follow::Confirmed;
use beacon::hash::branch_root;
use beacon::light;
use beacon::schema::TypeId;
use beacon::synthetic;
use beacon::types::Types;
use beacon::types::BID_BLOCK_HASH;
use beacon::types::BID_PARENT_HASH;
use beacon::types::BODY_BID;
use bls12_381::g1::g1_affine_to_compressed;
use bls12_381::g1::g1_from_affine;
use bls12_381::g1::g1_mul_u64;
use bls12_381::g1::g1_to_affine;
use bls12_381::g1::G1_GENERATOR;
use clnet::connection::ConnEvent;
use clnet::connection::Connection;
use clnet::connection::Keys;
use clnet::swarm::Action;
use clnet::swarm::Machine;
use clnet::swarm::Now;
use gossipsub::Validation;

use crate::blobs::BlobFault;
use crate::blobs::Helper;
use crate::blobs::Job;
use crate::blobs::Fetched;
use crate::blobs::JobReport;
use crate::blobs::JOB_MS;
use crate::node::LightClient;
use crate::node::Note;
use crate::node::Settings;
use crate::service::HeadEvent;
use crate::vectors::*;
use crate::wire;
use crate::wire::Reading;
use crate::wire::Status;
use crate::wire::WireFault;

fn with_context(digest: [u8; 4], plain: &[u8]) -> Vec<u8> {
    let bytes = wire::answer(wire::SUCCESS, plain);
    let mut out = vec![bytes[0]];
    out.extend_from_slice(&digest);
    out.extend_from_slice(&bytes[1..]);
    out
}

#[test]
fn a_response_is_read_in_any_pieces() {
    let mut plain: Vec<u8> = Vec::new();
    for index in 0..70_000u32 {
        plain.push((index.wrapping_mul(index) >> 7) as u8);
    }
    let mut bytes: Vec<u8> = Vec::new();
    for part in [&plain[..], &plain[..9]] {
        bytes.extend_from_slice(&with_context([1, 2, 3, 4], part));
    }
    bytes.extend_from_slice(&wire::answer(wire::UNAVAILABLE, b"none"));
    for step in [1, 7, 5000, bytes.len()] {
        let mut reading = Reading::new(true, 70_000);
        let mut chunks = Vec::new();
        for piece in bytes.chunks(step) {
            reading.feed(piece, &mut chunks).unwrap();
        }
        assert!(reading.is_clean() && chunks.len() == 3);
        assert!(chunks[0].plain == plain && chunks[0].digest == [1, 2, 3, 4] && chunks[1].plain == plain[..9]);
        assert!(chunks[2].code == wire::UNAVAILABLE && chunks[2].plain == b"none");
    }
    let mut reading = Reading::new(true, 70_000);
    let mut chunks = Vec::new();
    reading.feed(&bytes[..bytes.len() - 1], &mut chunks).unwrap();
    assert!(!reading.is_clean() && chunks.len() == 2);
    assert!(Reading::new(true, 69_999).feed(&bytes, &mut chunks) == Err(WireFault::TooLarge));
    bytes[40] ^= 1;
    assert!(Reading::new(true, 70_000).feed(&bytes, &mut chunks) == Err(WireFault::Frame));
}

#[test]
fn requests_are_exact() {
    let status = Status { digest: [1; 4], finalized_root: [2; 32], finalized_epoch: 3, head_root: [4; 32], head_slot: 5, earliest_slot: 6 };
    let bytes = wire::request(&status.encode(true));
    assert!(Status::decode(&wire::read_request(&bytes, 92).unwrap()) == Some(status));
    assert!(status.encode(false).len() == 84 && Status::decode(&[0; 85]).is_none());
    assert!(wire::read_request(&bytes, 91) == Err(WireFault::TooLarge));
    assert!(wire::read_request(&bytes[..bytes.len() - 1], 92) == Err(WireFault::Frame));
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(wire::read_request(&longer, 92) == Err(WireFault::Padding));
    assert!(wire::topic([0xab, 0, 0x1f, 9], b"beacon_block") == b"/eth2/ab001f09/beacon_block/ssz_snappy");
    let columns = wire::columns_request(&[9; 32], &[3, 127]);
    assert!(columns.len() == 4 + 36 + 16 && columns[..4] == [4, 0, 0, 0] && columns[36..40] == [36, 0, 0, 0] && columns[48] == 127);
}

#[test]
fn columns_are_shared_out_once() {
    let all: Vec<u64> = (0..128).collect();
    let helper = |conn: u64, columns: Vec<u64>, speed_ms: u64| Helper { conn, columns, busy: 0, speed_ms };
    let mut job = Job::new(0, 1, [0; 32], &[[1; 32]], 0);
    let plan = job.assign(&[helper(1, all.clone(), 100), helper(2, all.clone(), 50), helper(3, vec![3, 4], 1)], 0);
    let mut asked: Vec<usize> = plan.iter().flat_map(|part| part.1.clone()).collect();
    asked.sort();
    assert!(asked == (0..64).collect::<Vec<usize>>() && plan[0].0 == 2 && plan.len() == 2);
    assert!(job.assign(&[helper(4, all.clone(), 1)], 749).is_empty());
    job.fail_helper(2);
    let again = job.assign(&[helper(2, all.clone(), 1), helper(1, all.clone(), 1)], 9);
    assert!(again.len() == 1 && again[0].0 == 1 && again[0].1 == plan[0].1);
    let late = job.assign(&[helper(4, all.clone(), 1)], 750);
    assert!(late.len() == 1 && late[0].1 == (64..96).collect::<Vec<usize>>());
    assert!(job.assign(&[helper(5, all.clone(), 1)], 758).is_empty() && job.assign(&[helper(5, all.clone(), 1)], 759)[0].1.len() == 32);
    assert!(job.assign(&[helper(6, all.clone(), 1)], 9_000).is_empty());
    let mut thin = Job::new(0, 1, [0; 32], &[[1; 32]], 0);
    let odd = all.iter().copied().filter(|column| column % 2 == 1).collect::<Vec<u64>>();
    let few = all.iter().copied().filter(|column| column % 4 == 0).collect::<Vec<u64>>();
    let plan = thin.assign(&[helper(1, few.clone(), 1), helper(2, few, 1)], 0);
    assert!(plan.len() == 1 && plan[0].1.len() == 32);
    let plan = thin.assign(&[helper(3, odd, 1)], 0);
    assert!(plan.len() == 1 && plan[0].1.len() == 32);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Manner {
    Honest,
    Silent,
    WrongCell,
    WrongProof,
    WrongBlock,
    Truncated,
    Empty,
    BadUpdates,
    OtherFinal,
}

static SPOKEN: [&[u8]; 9] = [
    wire::STATUS_V2,
    wire::METADATA_V3,
    wire::GOODBYE,
    wire::BOOTSTRAP,
    wire::UPDATES_BY_RANGE,
    wire::FINALITY_UPDATE,
    wire::OPTIMISTIC_UPDATE,
    wire::COLUMNS_BY_ROOT,
    wire::BLOCKS_BY_ROOT,
];

struct Fake {
    conn: u64,
    connection: Connection,
    manner: Manner,
    custody: u64,
}

struct World {
    network: Network,
    types: Types,
    client: LightClient,
    now: Now,
    manners: Vec<(Manner, u64)>,
    fakes: Vec<Fake>,
    heads: Vec<HeadEvent>,
    notes: Vec<Note>,
    root: [u8; 32],
    header: Vec<u8>,
    commitments: Vec<u8>,
    other_header: Vec<u8>,
    other_commitments: Vec<u8>,
    inclusion: Vec<[u8; 32]>,
    column_asks: usize,
    block_asks: Vec<[u8; 32]>,
    blocks: Vec<Sent>,
}

const SLOT: u64 = 90;
const VALUES: [u8; 2] = [5, 77];
const OTHER_VALUES: [u8; 2] = [6, 78];

fn network(last: Fork) -> Network {
    let names = [Fork::Phase0, Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu, Fork::Gloas];
    let mut forks = Vec::new();
    for (index, fork) in names.into_iter().enumerate() {
        let epoch = if last.at_least(fork) { 0 } else { FAR_FUTURE_EPOCH };
        forks.push(Scheduled { fork, epoch, version: [index as u8, 0, 0, 1] });
    }
    Network {
        preset: MINIMAL_PRESET,
        genesis_time: 1000,
        slot_ms: 12_000,
        genesis_validators_root: CHAIN_GENESIS,
        forks,
        blob_schedule: vec![BlobLimit { epoch: 0, blobs: 6 }],
        attester_slashings_disabled_epoch: u64::MAX,
    }
}

fn element(value: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[31] = value;
    out
}

fn block_with(types: &Types, values: &[u8], inclusion: &[[u8; 32]]) -> (Vec<u8>, Vec<u8>) {
    let mut commitments: Vec<u8> = Vec::new();
    for value in values {
        let point = g1_mul_u64(&g1_from_affine(&G1_GENERATOR), *value as u64);
        commitments.extend_from_slice(&g1_affine_to_compressed(&g1_to_affine(&point)));
    }
    let leaf = types.schema.root(types.commitments, &commitments).unwrap();
    let mut header: Vec<u8> = Vec::new();
    header.extend_from_slice(&SLOT.to_le_bytes());
    header.extend_from_slice(&[0; 72]);
    header.extend_from_slice(&branch_root(&leaf, inclusion, 27));
    (header, commitments)
}

fn world(last: Fork, slot: u64, manners: &[(Manner, u64)]) -> World {
    let network = network(last);
    let types = Types::new(MINIMAL_PRESET, last);
    let now = Now { mono_ms: 1_000_000, wall_ms: network.slot_start_ms(slot) + 100 };
    let settings = Settings {
        network: network.clone(),
        checkpoints: vec![CHAIN_ROOT],
        bootnodes: Vec::new(),
        target_peers: 16,
        payloads: true,
        discovery: false,
    };
    let mut client = LightClient::new(settings, &[4; 32], now).unwrap();
    for index in 0..manners.len() {
        client.swarm().add_static_peer(None, [10, index as u8, 0, 1], 9000);
    }
    let inclusion = vec![[1; 32], [2; 32], [3; 32], [4; 32]];
    let (header, commitments) = block_with(&types, &VALUES, &inclusion);
    let (other_header, other_commitments) = block_with(&types, &OTHER_VALUES, &inclusion);
    World {
        root: types.schema.root(types.header, &header).unwrap(),
        network,
        types,
        client,
        now,
        manners: manners.to_vec(),
        fakes: Vec::new(),
        heads: Vec::new(),
        notes: Vec::new(),
        header,
        commitments,
        other_header,
        other_commitments,
        inclusion,
        column_asks: 0,
        block_asks: Vec::new(),
        blocks: Vec::new(),
    }
}

impl World {
    fn sidecar(&self, column: usize, manner: Manner) -> Vec<u8> {
        let other = manner == Manner::WrongBlock || manner == Manner::WrongProof;
        let mut cells: Vec<u8> = Vec::new();
        for value in if other { OTHER_VALUES } else { VALUES } {
            for _ in 0..64 {
                cells.extend_from_slice(&element(value));
            }
        }
        if manner == Manner::WrongCell && column % 13 == 5 {
            cells[2048 + 31] ^= 1;
        }
        let mut proofs = vec![0u8; 96];
        proofs[0] = 0xc0;
        proofs[48] = 0xc0;
        let header = if manner == Manner::WrongBlock { &self.other_header } else { &self.header };
        let commitments = if other { &self.other_commitments } else { &self.commitments };
        let fixed = 8 + 4 + 4 + 4 + 208 + 128;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&(column as u64).to_le_bytes());
        for offset in [fixed, fixed + cells.len(), fixed + cells.len() + 96] {
            out.extend_from_slice(&(offset as u32).to_le_bytes());
        }
        out.extend_from_slice(header);
        out.extend_from_slice(&[0; 96]);
        for node in self.inclusion.iter() {
            out.extend_from_slice(node);
        }
        out.extend_from_slice(&cells);
        out.extend_from_slice(commitments);
        out.extend_from_slice(&proofs);
        out
    }

    fn chunk(&self, plain: &[u8]) -> Vec<u8> {
        with_context(self.network.digest_at(3), plain)
    }

    fn reply(&mut self, manner: Manner, custody: u64, protocol: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        if protocol == wire::STATUS_V2 {
            let mut status = Status::decode(&wire::read_request(body, 92).unwrap()).unwrap();
            if manner == Manner::OtherFinal {
                status.finalized_root = [9; 32];
                status.finalized_epoch = 9;
            }
            return Some(wire::answer(wire::SUCCESS, &status.encode(true)));
        }
        if protocol == wire::METADATA_V3 {
            let mut metadata = wire::metadata(3);
            metadata[17] = custody as u8;
            return Some(wire::answer(wire::SUCCESS, &metadata));
        }
        if manner == Manner::Silent {
            return None;
        }
        if manner == Manner::Empty {
            return Some(Vec::new());
        }
        if protocol != wire::COLUMNS_BY_ROOT && !self.network.fork_at(0).at_least(Fork::Gloas) {
            return Some(wire::answer(wire::UNAVAILABLE, b""));
        }
        if protocol == wire::BOOTSTRAP {
            let known = wire::read_request(body, 32).unwrap() == CHAIN_ROOT;
            return Some(if known { self.chunk(CHAIN_BOOTSTRAP) } else { wire::answer(wire::UNAVAILABLE, b"") });
        }
        if protocol == wire::BLOCKS_BY_ROOT {
            let root = wire::read_request(body, 32).unwrap();
            self.block_asks.push(root.as_slice().try_into().unwrap());
            let block = self.blocks.iter().find(|block| block.root.as_slice() == root);
            return Some(block.map(|block| self.chunk(&block.bytes)).unwrap_or_default());
        }
        if protocol == wire::UPDATES_BY_RANGE || protocol == wire::FINALITY_UPDATE || protocol == wire::OPTIMISTIC_UPDATE {
            if protocol != wire::UPDATES_BY_RANGE {
                return Some(wire::answer(wire::UNAVAILABLE, b""));
            }
            let mut out: Vec<u8> = Vec::new();
            for (_, update, _, _) in CHAIN_STEPS {
                let mut bytes = update.to_vec();
                let end = bytes.len();
                bytes[end - 9] ^= (manner == Manner::BadUpdates) as u8;
                out.extend_from_slice(&self.chunk(&bytes));
            }
            return Some(out);
        }
        if protocol == wire::COLUMNS_BY_ROOT {
            self.column_asks += 1;
            let request = wire::read_request(body, 2000).unwrap();
            assert!(request[4..36] == self.root);
            let mut out: Vec<u8> = Vec::new();
            for column in request[40..].chunks(8) {
                out.extend_from_slice(&self.chunk(&self.sidecar(column[0] as usize, manner)));
            }
            if manner == Manner::Truncated {
                out.truncate(out.len() - 7);
            }
            return Some(out);
        }
        None
    }

    fn add_chain<const N: usize>(&mut self, mut parent: [u8; 32], slots: [u64; N]) -> Vec<[u8; 32]> {
        let (whole, inner) = (self.types.signed_block.unwrap(), self.types.block.unwrap());
        let mut roots = Vec::new();
        for slot in slots {
            let mut block = sent_block(&self.types, slot, [0; 32], [0; 32]);
            put(&self.types, &mut block.bytes, &[(whole, 0), (inner, 2)], &parent);
            let place = self.types.schema.fields(whole, &block.bytes).unwrap()[0];
            block.root = self.types.schema.root(inner, place.of(&block.bytes)).unwrap();
            parent = block.root;
            roots.push(parent);
            self.blocks.push(block);
        }
        roots
    }

    fn turn(&mut self) {
        self.now.mono_ms += 50;
        self.now.wall_ms += 50;
        self.client.step(self.now);
        for action in self.client.swarm().take_actions() {
            match action {
                Action::Dial { conn, ip, port: _ } => {
                    let (manner, custody) = self.manners[ip[1] as usize];
                    let tag = ip[1] + 60;
                    let keys = Keys { identity_secret: [tag; 32], noise_static: [tag + 1; 32], noise_ephemeral: [tag + 2; 32] };
                    let connection = Connection::serving(false, keys, None, &[], b"fake", &SPOKEN);
                    self.fakes.push(Fake { conn, connection, manner, custody });
                    self.client.swarm().dial_succeeded(conn, self.now);
                }
                Action::Close { conn } => self.fakes.retain(|fake| fake.conn != conn),
            }
        }
        for _ in 0..12 {
            let mut fakes = std::mem::take(&mut self.fakes);
            for fake in fakes.iter_mut() {
                let out = self.client.swarm().take_stream_output(fake.conn);
                fake.connection.receive(&out);
                for event in fake.connection.take_events() {
                    if let ConnEvent::Request { stream, protocol, body } = event {
                        if let Some(reply) = self.reply(fake.manner, fake.custody, SPOKEN[protocol], &body) {
                            fake.connection.answer(stream, &reply);
                        }
                    }
                }
                let back = fake.connection.take_output();
                if !back.is_empty() {
                    self.client.on_stream(fake.conn, &back, self.now);
                }
            }
            self.fakes = fakes;
        }
        self.heads.append(&mut self.client.take_heads());
        self.notes.append(&mut self.client.take_notes());
    }

    fn fetch(&mut self) -> (Result<Vec<Vec<u8>>, BlobFault>, JobReport) {
        for _ in 0..20 {
            self.turn();
        }
        let versioned = columns::versioned_hashes(&self.commitments);
        self.client.want_blobs(SLOT, self.root, &[versioned[1], versioned[0]], self.now);
        let done = self.wait();
        (done.result, done.report)
    }

    fn wait(&mut self) -> Fetched {
        loop {
            self.turn();
            if let Some(done) = self.client.take_blobs(self.now) {
                return done;
            }
        }
    }
}

fn right(blobs: &[Vec<u8>]) -> bool {
    blobs.len() == 2
        && blobs[0].len() == 131_072
        && blobs[0].chunks(32).all(|part| part == element(VALUES[1]))
        && blobs[1].chunks(32).all(|part| part == element(VALUES[0]))
}

#[test]
fn blobs_come_back_whatever_one_peer_does() {
    use Manner::*;
    for (what, manners, liars, refused, second) in [
        ("one honest peer", vec![(Honest, 128)], false, false, 1),
        ("four honest peers", vec![(Honest, 128); 4], false, false, 4),
        ("a wrong cell", vec![(WrongCell, 128), (Honest, 128)], true, false, 3),
        ("a wrong inclusion proof", vec![(WrongProof, 128), (Honest, 128)], false, true, 3),
        ("another block", vec![(WrongBlock, 128), (Honest, 128)], false, true, 3),
        ("a cut answer", vec![(Truncated, 128), (Honest, 128)], false, true, 3),
        ("a silent peer", vec![(Silent, 128), (Honest, 128)], false, false, 3),
        ("an empty answer", vec![(Empty, 128), (Honest, 128)], false, true, 3),
    ] {
        let mut world = world(Fork::Fulu, SLOT + 1, &manners);
        let (result, report) = world.fetch();
        assert!(right(&result.unwrap()), "{what}");
        assert!((report.liars > 0) == liars && (report.refused > 0) == refused && report.asks <= second, "{what} {report:?}");
        assert!(report.ms < 1_000, "{what} {report:?}");
    }
}

#[test]
fn half_the_columns_from_many_peers_are_enough() {
    let mut world = world(Fork::Fulu, SLOT + 1, &[(Manner::Honest, 64), (Manner::Silent, 8)]);
    let (result, report) = world.fetch();
    assert!(right(&result.unwrap()) && report.recovered && world.column_asks == 1);
    let mut thin = self::world(Fork::Fulu, SLOT + 1, &[(Manner::Honest, 20)]);
    let (result, _) = thin.fetch();
    assert!(result == Err(BlobFault::Timeout { held: 20 }));
}

#[test]
fn blobs_of_several_blocks_are_fetched_side_by_side() {
    let mut world = world(Fork::Fulu, SLOT + 1, &[(Manner::Honest, 128); 3]);
    for _ in 0..20 {
        world.turn();
    }
    let hashes = columns::versioned_hashes(&world.commitments);
    let asked = [vec![hashes[1], hashes[0]], vec![[1; 32]], vec![hashes[0]], vec![hashes[1]], vec![hashes[1], hashes[0]]];
    let ids: Vec<u64> = asked.iter().map(|wanted| world.client.want_blobs(SLOT, world.root, wanted, world.now)).collect();
    let mut done: Vec<Fetched> = asked.iter().map(|_| world.wait()).collect();
    done.sort_by_key(|done| done.id);
    assert!(done.iter().map(|done| done.id).eq(ids));
    let blobs = |value: usize| element(VALUES[value]).repeat(4_096);
    assert!(done[0].result == Ok(vec![blobs(1), blobs(0)]) && done[4].result == done[0].result);
    assert!(done[1].result == Err(BlobFault::UnknownHash));
    assert!(done[2].result == Ok(vec![blobs(0)]) && done[3].result == Ok(vec![blobs(1)]));
    assert!(world.client.take_blobs(world.now).is_none());
}

#[test]
fn columns_are_joined_outside_when_that_is_asked_for() {
    let mut world = world(Fork::Fulu, SLOT + 1, &[(Manner::Honest, 128), (Manner::Honest, 128)]);
    for _ in 0..20 {
        world.turn();
    }
    world.client.hand_out_parts();
    let hash = columns::versioned_hashes(&world.commitments)[0];
    let ids = [(); 2].map(|_| world.client.want_blobs(SLOT, world.root, &[hash], world.now));
    let (assembler, mut parts) = (Assembler::new(), Vec::new());
    for _ in 0..40 {
        world.turn();
        parts.extend(std::iter::from_fn(|| world.client.take_parts()));
    }
    assert!(parts.iter().map(|parts| parts.id).eq(ids) && world.client.take_blobs(world.now).is_none());
    world.client.give_back(ids[1], parts[1].join(&assembler), world.now);
    let first = world.client.take_blobs(world.now).unwrap();
    assert!(first.id == ids[1] && first.result == Ok(vec![element(VALUES[0]).repeat(4_096)]));
    world.client.give_back(ids[1], Assembled::Unusable, world.now);
    world.client.give_back(ids[0], Assembled::Bad(vec![0, 5]), world.now);
    assert!(world.client.take_blobs(world.now).is_none());
    let again = (0..40).find_map(|_| {
        world.turn();
        world.client.take_parts()
    });
    let again = again.unwrap();
    assert!(again.id == ids[0]);
    world.client.give_back(again.id, again.join(&assembler), world.now);
    let second = world.client.take_blobs(world.now).unwrap();
    assert!(second.id == ids[0] && second.result == first.result && second.report.liars == 2);
}

#[test]
fn the_clock_of_a_block_starts_with_its_first_question() {
    let mut world = world(Fork::Fulu, SLOT + 1, &[(Manner::Silent, 128)]);
    for _ in 0..20 {
        world.turn();
    }
    let (began, hash) = (world.now.mono_ms, columns::versioned_hashes(&world.commitments)[0]);
    let ids: Vec<u64> = (0..3).map(|_| world.client.want_blobs(SLOT, world.root, &[hash], world.now)).collect();
    let mut ends = Vec::new();
    for id in ids {
        let done = world.wait();
        assert!(done.id == id && done.result == Err(BlobFault::Timeout { held: 0 }) && done.report.asks > 0);
        assert!(done.report.ms > JOB_MS && done.report.ms < JOB_MS + 1_000);
        ends.push(world.now.mono_ms - began);
    }
    assert!(ends[1] >= ends[0] + 4_000 && ends[2] >= ends[1] + 4_000, "{ends:?}");
}

#[test]
fn a_hash_outside_the_block_is_refused() {
    let mut world = world(Fork::Fulu, SLOT + 1, &[(Manner::Honest, 128)]);
    for _ in 0..20 {
        world.turn();
    }
    world.client.want_blobs(SLOT, world.root, &[[1; 32]], world.now);
    for _ in 0..10 {
        world.turn();
    }
    assert!(world.client.take_blobs(world.now).unwrap().result == Err(BlobFault::UnknownHash));
}

#[test]
fn the_head_is_found_through_a_lying_peer() {
    let last = CHAIN_STEPS.last().unwrap();
    let mut world = world(Fork::Gloas, last.0, &[(Manner::BadUpdates, 4), (Manner::Silent, 4), (Manner::Honest, 4)]);
    for _ in 0..400 {
        world.turn();
    }
    assert!(world.notes.iter().any(|note| matches!(note, Note::BadPeer { what: "signature or proof", .. })));
    let mut finals = Vec::new();
    let mut heads = Vec::new();
    for event in world.heads.iter() {
        match event {
            HeadEvent::Finalized(last) => finals.push(last.beacon_root),
            HeadEvent::Confirmed(head) => heads.push(head.beacon_root),
            _ => {}
        }
    }
    assert!(finals.last() == Some(&last.2) && heads.last() == Some(&last.3));
}

#[test]
fn a_checkpoint_inside_an_epoch_is_followed_back_to_the_start_of_one() {
    let last = CHAIN_STEPS.last().unwrap();
    let mut world = world(Fork::Gloas, last.0, &[(Manner::Honest, 4), (Manner::Empty, 4), (Manner::Honest, 4)]);
    let start = light::bootstrap_of(&world.network, &world.types, CHAIN_BOOTSTRAP).unwrap().header.beacon.slot;
    let parent = world.add_chain(CHAIN_ROOT, [1, 2, 5, 7].map(|ahead| start + ahead)).pop().unwrap();
    let settings = Settings { network: world.network.clone(), checkpoints: vec![parent], bootnodes: Vec::new(), target_peers: 16, payloads: true, discovery: false };
    world.client = LightClient::new(settings, &[4; 32], world.now).unwrap();
    for index in 0..3 {
        world.client.swarm().add_static_peer(None, [10, index, 0, 1], 9000);
    }
    for _ in 0..400 {
        world.turn();
    }
    let heads: Vec<[u8; 32]> = world.heads.iter().filter_map(|event| if let HeadEvent::Confirmed(head) = event { Some(head.beacon_root) } else { None }).collect();
    assert!(heads.last() == Some(&last.3));
}

#[test]
fn blobs_are_looked_for_in_the_ancestor_that_stands_in_their_slot() {
    let last = CHAIN_STEPS.last().unwrap();
    let mut world = world(Fork::Gloas, last.0, &[(Manner::Honest, 0)]);
    let roots = world.add_chain(CHAIN_ROOT, [last.0 - 9, last.0 - 7, last.0 - 6, last.0 - 5]);
    for (slot, from, asked) in [(last.0 - 9, 2, vec![roots[2], roots[1], roots[0]]), (last.0 - 7, 1, vec![roots[1]]), (last.0 - 8, 1, vec![roots[1], roots[0]])] {
        for _ in 0..20 {
            world.turn();
        }
        world.block_asks.clear();
        world.client.want_blobs(slot, roots[from], &[[1; 32]], world.now);
        assert!(world.wait().result == Err(BlobFault::NoBlobs));
        world.block_asks.retain(|root| *root != CHAIN_ROOT);
        assert!(world.block_asks == asked);
    }
}

#[test]
fn many_peers_on_another_chain_stop_the_head() {
    let last = CHAIN_STEPS.last().unwrap();
    let mut other = vec![(Manner::Honest, 4)];
    other.extend_from_slice(&[(Manner::OtherFinal, 4); 3]);
    let mut world = world(Fork::Gloas, last.0, &other);
    for _ in 0..400 {
        world.turn();
    }
    assert!(world.client.is_disputed());
    assert!(world.notes.iter().any(|note| matches!(note, Note::Disputed { disagree: 3, .. })));
    let mut calm = self::world(Fork::Gloas, last.0, &other[..3]);
    for _ in 0..400 {
        calm.turn();
    }
    assert!(!calm.client.is_disputed() && !calm.heads.is_empty());
}

fn put(types: &Types, bytes: &mut [u8], path: &[(TypeId, usize)], value: &[u8]) {
    let (mut start, mut end) = (0, bytes.len());
    for (id, field) in path {
        let place = types.schema.fields(*id, &bytes[start..end]).unwrap()[*field];
        (start, end) = (start + place.start, start + place.end);
    }
    bytes[start..end].copy_from_slice(value);
}

struct Sent {
    bytes: Vec<u8>,
    root: [u8; 32],
}

fn sent_block(types: &Types, slot: u64, builds_on: [u8; 32], offers: [u8; 32]) -> Sent {
    let (whole, block, body) = (types.signed_block.unwrap(), types.block.unwrap(), types.body.unwrap());
    let mut bytes = synthetic::blank(&types.schema, whole);
    put(types, &mut bytes, &[(whole, 0), (block, 0)], &slot.to_le_bytes());
    for (field, value) in [(BID_PARENT_HASH, builds_on), (BID_BLOCK_HASH, offers)] {
        put(types, &mut bytes, &[(whole, 0), (block, 4), (body, BODY_BID), (types.signed_bid.unwrap(), 0), (types.bid.unwrap(), field)], &value);
    }
    let place = types.schema.fields(whole, &bytes).unwrap()[0];
    let root = types.schema.root(block, place.of(&bytes)).unwrap();
    Sent { bytes, root }
}

fn at(slot: u64) -> Now {
    Now { mono_ms: 1_000_000 + 12_000 * slot, wall_ms: synthetic::network().slot_start_ms(slot) + 6_000 }
}

fn topic(name: &[u8]) -> Vec<u8> {
    wire::topic(synthetic::network().digest_at(5), name)
}

fn head(hash: u8, slot: u64, beacon_root: [u8; 32], signers: u16) -> Confirmed {
    Confirmed { hash: [hash; 32], slot, beacon_root, signers }
}

fn client_at_40(network: &Network, types: &Types) -> LightClient {
    let (bootstrap, checkpoint) = synthetic::bootstrap(types, 16, 1);
    let settings = Settings { network: network.clone(), checkpoints: vec![checkpoint], bootnodes: Vec::new(), target_peers: 0, payloads: true, discovery: false };
    let mut client = LightClient::new(settings, &[4; 32], at(41)).unwrap();
    client.follower.on_bootstrap(&light::bootstrap_of(network, types, &bootstrap).unwrap()).unwrap();
    let first = synthetic::update(network, types, &synthetic::plan(40, 24));
    client.follower.on_update(&light::update_of(network, types, &first.update).unwrap(), 41).unwrap();
    client
}

#[test]
fn single_votes_make_a_block_the_head_before_anybody_adds_them_up() {
    let network = synthetic::network();
    let types = Types::new(MINIMAL_PRESET, Fork::Gloas);
    let mut client = client_at_40(&network, &types);
    let (blocks, votes) = (topic(b"beacon_block"), topic(b"sync_committee_contribution_and_proof"));
    let subnet = |seat: usize| topic(format!("sync_committee_{}", seat / 8).as_bytes());
    let blocks_sent: Vec<Sent> = (41..45u64).map(|slot| sent_block(&types, slot, [slot as u8 - 1; 32], [slot as u8; 32])).collect();
    let single = |slot: u64, root: &[u8; 32], seat: usize| synthetic::single(&network, slot, root, seat, 900 - seat as u64);

    let one = &blocks_sent[0];
    for seat in 0..12 {
        client.on_message(1, &subnet(seat), &single(41, &one.root, seat), at(41));
    }
    client.on_message(1, &blocks, &one.bytes, at(41));
    for seat in 11..21 {
        client.on_message(1, &subnet(seat), &single(41, &one.root, seat), at(41));
    }
    assert!(client.take_heads().is_empty());
    for seat in 21..30 {
        client.on_message(1, &subnet(seat), &single(41, &one.root, seat), at(41));
    }
    assert!(client.take_heads() == [HeadEvent::Confirmed(head(40, 41, one.root, 22))]);
    client.on_message(1, &votes, &synthetic::vote(&network, 41, &one.root, 0, 8), at(41));

    let two = &blocks_sent[1];
    client.on_message(1, &blocks, &two.bytes, at(42));
    for seat in 0..22 {
        let told = if seat == 3 { single(42, &[9; 32], seat) } else { single(42, &two.root, seat) };
        let mut renamed = told.clone();
        renamed[8..40].copy_from_slice(&two.root);
        client.on_message(1, &subnet(seat), &renamed, at(42));
    }
    assert!(client.take_heads().is_empty() && client.tally.false_votes == 1);
    client.on_message(1, &subnet(29), &single(42, &two.root, 29), at(42));
    assert!(client.take_heads() == [HeadEvent::Confirmed(head(41, 42, two.root, 22))]);
    assert!(client.tally.single_heads == 2 && client.tally.vote_heads == 0);
    assert!(client.on_message(1, &subnet(0), &single(42, &two.root, 0)[1..], at(42)) == Validation::Reject);

    for sent in &blocks_sent[2..] {
        let slot = light::number(&sent.bytes[100..108]);
        client.on_message(1, &blocks, &sent.bytes, at(slot));
        for part in 0..4 {
            client.on_message(1, &votes, &synthetic::vote(&network, slot, &sent.root, part, 8), at(slot));
        }
        assert!(client.take_heads() == [HeadEvent::Confirmed(head(slot as u8 - 1, slot, sent.root, 24))]);
    }
}

#[test]
fn a_block_is_the_head_in_its_own_slot_once_two_thirds_have_voted() {
    let network = synthetic::network();
    let types = Types::new(MINIMAL_PRESET, Fork::Gloas);
    let mut client = client_at_40(&network, &types);
    let (blocks, votes) = (topic(b"beacon_block"), topic(b"sync_committee_contribution_and_proof"));
    let payload = |hash: [u8; 32]| Some(Execution { hash, header: Vec::new(), body: Vec::new(), access_list: Vec::new() });
    let one = sent_block(&types, 41, [40; 32], [41; 32]);
    let two = sent_block(&types, 42, [41; 32], [42; 32]);
    let vote = |slot: u64, root: &[u8; 32], part: usize, count: usize| synthetic::vote(&network, slot, root, part, count);

    assert!(client.on_message(1, &votes, &vote(41, &one.root, 0, 8), at(41)) == Validation::Ignore);
    client.on_message(1, &blocks, &one.bytes, at(41));
    assert!(client.on_message(1, &votes, &vote(42, &one.root, 0, 8), at(41)) == Validation::Ignore);
    let mut forged = vote(41, &one.root, 0, 7);
    forged[56] = 0xff;
    assert!(client.on_message(1, &votes, &forged, at(41)) == Validation::Reject);
    assert!(client.on_message(1, &votes, &forged[1..], at(41)) == Validation::Reject);
    for (part, count) in [(0, 8), (1, 8), (2, 5)] {
        client.on_message(1, &votes, &vote(41, &one.root, part, count), at(41));
    }
    assert!(client.take_heads().is_empty() && client.tally.vote_heads == 0);
    client.on_message(1, &votes, &vote(41, &one.root, 3, 1), at(41));
    client.on_stream(1, &[], at(41));
    assert!(client.take_heads() == [HeadEvent::Confirmed(head(40, 41, one.root, 22))]);
    client.on_execution(41, payload([41; 32]));
    client.on_stream(1, &[], at(41));
    client.on_stream(1, &[], at(41));
    let told = client.take_heads();
    assert!(told.len() == 2 && told[1] == HeadEvent::Revealed(head(41, 41, one.root, 22)));

    client.on_message(1, &blocks, &two.bytes, at(42));
    client.on_execution(42, payload([42; 32]));
    client.on_stream(1, &[], at(42));
    assert!(client.take_heads().len() == 1);
    for part in 0..4 {
        client.on_message(1, &votes, &vote(42, &two.root, part, 8), at(42));
    }
    client.on_stream(1, &[], at(42));
    assert!(client.take_heads() == [HeadEvent::Confirmed(head(41, 42, two.root, 24)), HeadEvent::Revealed(head(42, 42, two.root, 24))]);
    assert!(client.tally.vote_heads == 2);
}
