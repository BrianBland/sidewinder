use std::collections::VecDeque;

use beacon::config::BlobLimit;
use beacon::config::Fork;
use beacon::config::Network;
use beacon::config::Forks;
use beacon::config::Scheduled;
use beacon::preset::MINIMAL;
use beacon::schema::Kind;
use beacon::schema::Schema;
use beacon::schema::TypeId;
use beacon::synthetic;
use beacon::types::Types;
use beacon::types::BID_COMMITMENTS;
use beacon::types::BODY_BID;
use beacon::types::BODY_COMMITMENTS;
use beacon::types::CELL_BYTES;
use beaconwire::wire::Asked;
use beaconwire::wire::Chunk;
use beaconwire::wire::Status;
use clnet::swarm::Now;

use crate::node::Outcome;
use crate::rangesync::Command;
use crate::rangesync::Got;
use crate::rangesync::Judgement;
use crate::rangesync::Part;
use crate::rangesync::RangeSync;
use crate::rangesync::Segment;
use crate::rangesync::Settings;

pub(crate) const ANCHOR: [u8; 32] = [0xaa; 32];
const SAMPLED: [u64; 4] = [3, 40, 77, 120];
const SIDECAR_ROOT_AT: usize = 24;

fn network(gloas: u64) -> Network {
    let forks = Forks { genesis: [0, 0, 0, 3], capella: [3, 0, 0, 3], fulu: Scheduled { epoch: 0, version: [6, 0, 0, 3] }, gloas: Scheduled { epoch: gloas, version: [7, 0, 0, 3] } };
    Network { preset: MINIMAL, genesis_time: 1000, slot_ms: 12_000, genesis_validators_root: [5; 32], forks, blob_schedule: vec![BlobLimit { epoch: 0, blobs: 6 }], attester_slashings_disabled_epoch: u64::MAX }
}

fn put(types: &Types, bytes: &mut [u8], path: &[(TypeId, usize)], value: &[u8]) {
    let (mut start, mut end) = (0, bytes.len());
    for (id, field) in path {
        let place = types.schema.fields(*id, &bytes[start..end]).unwrap()[*field];
        (start, end) = (start + place.start, start + place.end);
    }
    bytes[start..end].copy_from_slice(value);
}

fn replaced(schema: &Schema, id: TypeId, bytes: &[u8], path: &[usize], value: &[u8]) -> Vec<u8> {
    let Some((field, rest)) = path.split_first() else { return value.to_vec() };
    let (Kind::Container(kinds) | Kind::ProgressiveContainer(kinds)) = schema.kind(id) else { panic!("a path through no container") };
    let spans = schema.fields(id, bytes).unwrap();
    let start: usize = kinds.iter().map(|kind| schema.fixed_size(*kind).unwrap_or(4)).sum();
    let (mut fixed, mut variable) = (Vec::new(), Vec::new());
    for (at, kind) in kinds.iter().enumerate() {
        let part = if at == *field { replaced(schema, *kind, spans[at].of(bytes), rest, value) } else { spans[at].of(bytes).to_vec() };
        if schema.fixed_size(*kind).is_some() {
            fixed.extend_from_slice(&part);
        } else {
            fixed.extend_from_slice(&((start + variable.len()) as u32).to_le_bytes());
            variable.extend_from_slice(&part);
        }
    }
    fixed.extend_from_slice(&variable);
    fixed
}

#[derive(Clone)]
pub(crate) struct Made {
    pub(crate) slot: u64,
    pub(crate) root: [u8; 32],
    digest: [u8; 4],
    pub(crate) block: Vec<u8>,
    envelope: Option<Vec<u8>>,
    sidecar: Option<Vec<u8>>,
}

fn sidecar_of(types: &Types, slot: u64, root: &[u8; 32]) -> Vec<u8> {
    let form = types.column_sidecar;
    let mut bytes = replaced(&types.schema, form, &synthetic::blank(&types.schema, form), &[1], &[0; CELL_BYTES]);
    bytes = replaced(&types.schema, form, &bytes, &[2], &[0; 48]);
    put(types, &mut bytes, &[(form, 3)], &slot.to_le_bytes());
    put(types, &mut bytes, &[(form, 4)], root);
    bytes
}

fn chain(network: &Network, slots: &[u64], tag: u64, onto: [u8; 32]) -> Vec<Made> {
    chain_of(network, slots, tag, onto, &|_| true)
}

pub(crate) fn chain_of(network: &Network, slots: &[u64], tag: u64, onto: [u8; 32], blobs: &dyn Fn(u64) -> bool) -> Vec<Made> {
    let mut parent = onto;
    let mut made = Vec::new();
    for slot in slots {
        let fork = network.fork_of_slot(*slot);
        let types = Types::new(MINIMAL, fork);
        let (whole, inner) = (types.blocks.signed_block, types.blocks.block);
        let mut block = synthetic::blank(&types.schema, whole);
        if blobs(*slot) {
            let place: &[usize] = if fork.is_gloas() { &[0, 4, BODY_BID, 0, BID_COMMITMENTS] } else { &[0, 4, BODY_COMMITMENTS] };
            block = replaced(&types.schema, whole, &block, place, &[0xc0; 48]);
        }
        put(&types, &mut block, &[(whole, 0), (inner, 0)], &slot.to_le_bytes());
        put(&types, &mut block, &[(whole, 0), (inner, 1)], &tag.to_le_bytes());
        put(&types, &mut block, &[(whole, 0), (inner, 2)], &parent);
        let place = types.schema.fields(whole, &block).unwrap()[0];
        let root = types.schema.root(inner, place.of(&block)).unwrap();
        let mut envelope = None;
        let mut sidecar = None;
        if fork.is_gloas() {
            let (signed, plain) = (types.bids.unwrap().signed_envelope, types.bids.unwrap().envelope);
            let mut bytes = synthetic::blank(&types.schema, signed);
            put(&types, &mut bytes, &[(signed, 0), (plain, 3)], &root);
            put(&types, &mut bytes, &[(signed, 0), (plain, 0), (types.payload, 18)], &slot.to_le_bytes());
            envelope = Some(bytes);
            sidecar = Some(sidecar_of(&types, *slot, &root));
        }
        made.push(Made { slot: *slot, root, digest: network.digest_at(network.epoch_of(*slot)), block, envelope, sidecar });
        parent = root;
    }
    made
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Manner {
    Honest,
    Omits(u64, u64),
    Stops(usize),
    Shuffles,
    Unlinks,
    Strays,
    OtherData,
    Silent,
    Refuses,
}

struct Peer {
    conn: u64,
    chain: Vec<Made>,
    manner: Manner,
    asked_blocks: u64,
    open: [i32; 3],
    most_open: i32,
}

struct Sim {
    network: Network,
    sync: RangeSync,
    peers: Vec<Peer>,
    now: Now,
    started_ms: u64,
    pending: Vec<(u64, u64, u64, usize, Vec<Chunk>, Outcome)>,
    waiting: VecDeque<(u64, Segment)>,
    judge_ms: u64,
    busy_until: u64,
    valid: Vec<[u8; 32]>,
    tip: [u8; 32],
    got: Vec<Got>,
    segments: Vec<Segment>,
    blames: Vec<(u64, &'static str)>,
    voids: Vec<(u64, u64)>,
    most_seen: usize,
    most: usize,
    asks: usize,
    column_asks: Vec<(u64, u64)>,
    delay_ms: [u64; 3],
    again: Option<u64>,
    dropped: Vec<u64>,
}

fn status(network: &Network, chain: &[Made], finalized: u64, head: Option<u64>) -> Status {
    let last = chain.last().unwrap();
    Status {
        digest: network.digest_at(network.epoch_of(last.slot)),
        finalized_root: [finalized as u8; 32],
        finalized_epoch: finalized,
        head_root: last.root,
        head_slot: head.unwrap_or(last.slot),
        earliest_slot: 0,
    }
}

impl Sim {
    fn new(network: Network, clock_slot: u64, most: usize, columns: &[u64]) -> Sim {
        let now = Now { mono_ms: 5_000_000, wall_ms: network.slot_start_ms(clock_slot) + 500 };
        let sync = RangeSync::new(Settings {
            network: network.clone(),
            anchor_root: ANCHOR,
            anchor_slot: 0,
            columns: columns.to_vec(),
            batch_slots: 32,
            most_waiting_bytes: most,
            first_id: 1 << 40,
        });
        let mut sync = sync;
        sync.anchor_is_final();
        Sim {
            network,
            sync,
            peers: Vec::new(),
            now,
            started_ms: now.mono_ms,
            pending: Vec::new(),
            waiting: VecDeque::new(),
            judge_ms: 0,
            busy_until: 0,
            valid: Vec::new(),
            tip: ANCHOR,
            got: Vec::new(),
            segments: Vec::new(),
            blames: Vec::new(),
            voids: Vec::new(),
            most_seen: 0,
            most,
            asks: 0,
            column_asks: Vec::new(),
            delay_ms: [100; 3],
            again: None,
            dropped: Vec::new(),
        }
    }

    fn peer(&mut self, chain: &[Made], manner: Manner, finalized: u64, head: Option<u64>, columns: u128) -> u64 {
        let conn = self.peers.len() as u64 + 1;
        self.sync.set_peer(conn, status(&self.network, chain, finalized, head), columns, self.now.mono_ms);
        self.peers.push(Peer { conn, chain: chain.to_vec(), manner, asked_blocks: 0, open: [0; 3], most_open: 0 });
        conn
    }

    fn trust(&mut self, chain: &[Made]) {
        for made in chain {
            self.valid.push(made.root);
        }
    }

    fn reply(&mut self, peer: usize, asked: &Asked, budget: usize) -> (Vec<Chunk>, Outcome) {
        let manner = self.peers[peer].manner;
        if let Asked::BlocksByRange { count, .. } = asked {
            self.peers[peer].asked_blocks += count;
        }
        if let Asked::ColumnsByRange { start, count, .. } = asked {
            self.column_asks.push((*start, *count));
        }
        let chain = &self.peers[peer].chain;
        let chunk = |digest: [u8; 4], plain: &Vec<u8>| Chunk { code: 0, digest, plain: plain.clone() };
        let mut chunks = Vec::new();
        match asked {
            Asked::BlocksByRange { start, count } => {
                for made in chain.iter().filter(|made| made.slot >= *start && made.slot - start < *count) {
                    if matches!(manner, Manner::Omits(from, to) if made.slot >= from && made.slot < to) {
                        continue;
                    }
                    chunks.push(chunk(made.digest, &made.block));
                }
                if manner == Manner::Shuffles && chunks.len() > 1 {
                    chunks.swap(0, 1);
                }
                if manner == Manner::Unlinks && chunks.len() > 2 {
                    chunks.remove(1);
                }
                if manner == Manner::Strays {
                    if let Some(far) = chain.iter().find(|made| made.slot >= start + count) {
                        chunks.push(chunk(far.digest, &far.block));
                    }
                }
            }
            Asked::ColumnsByRange { start, count, columns } => {
                for made in chain.iter().filter(|made| made.slot >= *start && made.slot - start < *count) {
                    for column in columns.iter() {
                        let Some(mut plain) = made.sidecar.clone() else { continue };
                        plain[..8].copy_from_slice(&column.to_le_bytes());
                        if manner == Manner::OtherData {
                            plain[SIDECAR_ROOT_AT] ^= 1;
                        }
                        chunks.push(Chunk { code: 0, digest: made.digest, plain });
                    }
                }
            }
            Asked::EnvelopesByRange { start, count } => {
                for made in chain.iter().filter(|made| made.slot >= *start && made.slot - start < *count) {
                    if let Some(envelope) = &made.envelope {
                        chunks.push(chunk(made.digest, envelope));
                    }
                }
            }
            _ => panic!("range sync asks by range only"),
        }
        match manner {
            Manner::Silent => return (Vec::new(), Outcome::TimedOut),
            Manner::Refuses => return (Vec::new(), Outcome::Refused(3)),
            Manner::Stops(after) if chunks.len() > after => {
                chunks.truncate(after);
                return (chunks, Outcome::Broken);
            }
            _ => {}
        }
        let mut used = 0;
        for at in 0..chunks.len() {
            if used + chunks[at].plain.len() > budget {
                chunks.truncate(at);
                return (chunks, Outcome::OverBudget);
            }
            used += chunks[at].plain.len();
        }
        (chunks, Outcome::Complete)
    }

    fn turn(&mut self) {
        self.now.mono_ms += 50;
        self.now.wall_ms += 50;
        for command in self.sync.step(self.now) {
            match command {
                Command::Ask { id, asked, peer, budget } => {
                    self.asks += 1;
                    let at = self.peers.iter().position(|one| one.conn == peer).unwrap();
                    let lane = match asked {
                        Asked::BlocksByRange { .. } => 0,
                        Asked::ColumnsByRange { .. } => 1,
                        _ => 2,
                    };
                    self.peers[at].open[lane] += 1;
                    self.peers[at].most_open = self.peers[at].most_open.max(self.peers[at].open[lane]);
                    let (chunks, outcome) = self.reply(at, &asked, budget);
                    let wait = if outcome == Outcome::TimedOut { 15_000 } else { self.delay_ms[lane] };
                    self.pending.push((self.now.mono_ms + wait, id, peer, lane, chunks, outcome));
                }
                Command::Cancel { id } => {
                    self.dropped.retain(|one| *one != id);
                    for gone in self.pending.iter().filter(|one| one.1 == id) {
                        let at = self.peers.iter().position(|one| one.conn == gone.2).unwrap();
                        self.peers[at].open[gone.3] -= 1;
                    }
                    self.pending.retain(|one| one.1 != id);
                }
                Command::Blame { conn, what } => self.blames.push((conn, what)),
            }
        }
        assert!(self.dropped.is_empty(), "requests {:?} were forgotten without a cancel", self.dropped);
        let mut index = 0;
        while index < self.pending.len() {
            if self.pending[index].0 <= self.now.mono_ms {
                let (_, id, peer, lane, chunks, outcome) = self.pending.remove(index);
                let at = self.peers.iter().position(|one| one.conn == peer).unwrap();
                self.peers[at].open[lane] -= 1;
                if !self.sync.owns(id) {
                    self.dropped.push(id);
                }
                self.sync.answered(id, chunks, outcome, self.now.mono_ms);
            } else {
                index += 1;
            }
        }
        for segment in self.sync.take_segments() {
            self.busy_until = self.busy_until.max(self.now.mono_ms) + self.judge_ms;
            self.waiting.push_back((self.busy_until, segment));
        }
        while self.waiting.front().is_some_and(|first| first.0 <= self.now.mono_ms) {
            let (_, segment) = self.waiting.pop_front().unwrap();
            let judgement = if self.again == Some(segment.serial) { Judgement::Again } else { self.inspect(&segment) };
            if judgement == Judgement::Again {
                self.again = None;
            }
            let next = self.sync.judge(segment.serial, judgement);
            if judgement == Judgement::Good {
                self.tip = segment.blocks.last().unwrap().root;
                self.got.extend(segment.blocks.iter().cloned());
                self.segments.push(segment);
            } else {
                self.voids.push((segment.serial, next));
                self.waiting.retain(|later| later.1.serial >= next);
            }
        }
        self.most_seen = self.most_seen.max(self.sync.progress().waiting_bytes);
    }

    fn inspect(&self, segment: &Segment) -> Judgement {
        assert!(segment.blocks[0].parent == self.tip, "a segment that does not follow the last one");
        if segment.blocks.iter().any(|block| !self.valid.contains(&block.root)) {
            return Judgement::Bad(Part::Blocks);
        }
        Judgement::Good
    }

    fn run(&mut self, seconds: u64) -> u64 {
        while !self.sync.progress().done && self.now.mono_ms - self.started_ms < seconds * 1_000 {
            self.turn();
        }
        let took = self.now.mono_ms - self.started_ms;
        self.turn();
        assert!(self.most_seen <= self.most, "{} waiting", self.most_seen);
        for peer in self.peers.iter() {
            let allowed = 128 + 13 * (self.now.mono_ms - self.started_ms) / 1_000 + 1;
            assert!(peer.most_open <= 1 && peer.asked_blocks <= allowed, "{} asked of peer {}", peer.asked_blocks, peer.conn);
        }
        took
    }

    fn blamed(&self, conn: u64, what: &str) -> bool {
        self.blames.iter().any(|blame| blame.0 == conn && blame.1 == what)
    }

    fn same_as(&self, chain: &[Made]) -> bool {
        self.got.len() == chain.len() && self.got.iter().zip(chain).all(|(got, made)| got.root == made.root && got.slot == made.slot && got.bytes == made.block)
    }
}

fn slots(last: u64) -> Vec<u64> {
    (1..=last).filter(|slot| slot % 7 != 3 && !(200..290).contains(slot)).collect()
}

const ALL: u128 = u128::MAX;

#[test]
fn a_thousand_slots_arrive_in_order_once_with_their_data() {
    let network = network(0);
    let canon = chain(&network, &slots(1_000), 0, ANCHOR);
    let mut sim = Sim::new(network, 1_000, 1 << 20, &SAMPLED);
    sim.trust(&canon);
    for _ in 0..6 {
        sim.peer(&canon, Manner::Honest, 100, None, ALL);
    }
    let took = sim.run(120);
    assert!(sim.sync.progress().done && sim.same_as(&canon) && sim.blames.is_empty(), "{:?} {:?}", sim.sync.progress(), sim.blames);
    assert!(took < 30_000, "{took} ms for what six peers allow in about fifteen seconds");
    let mut sidecars = 0;
    for segment in sim.segments.iter() {
        assert!(segment.envelopes.len() == segment.blocks.len() && segment.columns.len() == SAMPLED.len() * segment.blocks.len());
        assert!(segment.from.blocks != 0 && !segment.from.columns.is_empty() && !segment.from.envelopes.is_empty());
        assert!(segment.blocks.iter().all(|block| block.slot >= segment.start && block.slot < segment.start + segment.count));
        sidecars += segment.columns.len();
    }
    assert!(sidecars == 4 * canon.len() && sim.sync.progress().waiting_bytes == 0 && sim.sync.progress().tip_slot == 1_000);
    assert!(sim.segments.windows(2).all(|pair| pair[0].serial < pair[1].serial));
}

#[test]
fn never_more_waits_for_the_chain_than_the_bound_however_slow_it_is() {
    let network = network(0);
    let canon = chain(&network, &slots(600), 0, ANCHOR);
    let size: usize = canon.iter().map(|made| made.block.len()).sum::<usize>() / canon.len();
    let mut sim = Sim::new(network, 600, 64 * size, &[]);
    sim.judge_ms = 700;
    sim.trust(&canon);
    for _ in 0..5 {
        sim.peer(&canon, Manner::Honest, 50, None, ALL);
    }
    sim.run(400);
    assert!(sim.sync.progress().done && sim.same_as(&canon) && sim.most_seen > 16 * size, "{:?} {}", sim.sync.progress(), sim.most_seen);
}

#[test]
fn lies_cost_the_liar_and_the_blocks_still_come() {
    for (manner, what) in [
        (Manner::Shuffles, "blocks out of order"),
        (Manner::Unlinks, "blocks that do not link"),
        (Manner::Strays, "a block outside the range"),
        (Manner::OtherData, "data of no block"),
        (Manner::Omits(1, 150), "blocks left out"),
    ] {
        let network = network(0);
        let canon = chain(&network, &slots(400), 0, ANCHOR);
        let mut sim = Sim::new(network, 400, 1 << 20, &SAMPLED);
        sim.trust(&canon);
        let liar = sim.peer(&canon, manner, 45, None, ALL);
        for _ in 0..3 {
            sim.peer(&canon, Manner::Honest, 45, None, ALL);
        }
        sim.run(200);
        assert!(sim.sync.progress().done && sim.same_as(&canon), "{manner:?} {:?} {:?}", sim.sync.progress(), sim.blames);
        assert!(sim.blamed(liar, what) && sim.blames.iter().all(|blame| blame.0 == liar), "{manner:?} {:?}", sim.blames);
    }
}

#[test]
fn two_peers_with_data_of_no_block_cost_the_honest_sender_of_the_blocks_nothing() {
    let network = network(0);
    let canon = chain(&network, &slots(400), 0, ANCHOR);
    let mut sim = Sim::new(network, 400, 1 << 20, &SAMPLED);
    sim.trust(&canon);
    let liars = [(); 2].map(|()| sim.peer(&canon, Manner::OtherData, 45, None, ALL));
    for _ in 0..3 {
        sim.peer(&canon, Manner::Honest, 45, None, ALL);
    }
    sim.run(200);
    assert!(sim.sync.progress().done && sim.same_as(&canon), "{:?} {:?}", sim.sync.progress(), sim.blames);
    assert!(liars.iter().all(|liar| sim.blamed(*liar, "data of no block")) && sim.blames.iter().all(|blame| liars.contains(&blame.0)), "{:?}", sim.blames);
}

#[test]
fn a_peer_that_stops_is_silent_or_refuses_is_passed_by_without_blame() {
    for manner in [Manner::Stops(5), Manner::Silent, Manner::Refuses, Manner::Stops(0)] {
        let network = network(0);
        let canon = chain(&network, &slots(300), 0, ANCHOR);
        let mut sim = Sim::new(network, 300, 1 << 20, &SAMPLED);
        sim.trust(&canon);
        sim.peer(&canon, manner, 30, None, ALL);
        sim.peer(&canon, Manner::Honest, 30, None, ALL);
        sim.peer(&canon, Manner::Honest, 30, None, ALL);
        sim.run(300);
        assert!(sim.sync.progress().done && sim.same_as(&canon) && sim.blames.is_empty(), "{manner:?} {:?} {:?}", sim.sync.progress(), sim.blames);
    }
}

#[test]
fn another_branch_is_blamed_below_finality_and_only_passed_by_above_it() {
    for (finalized, columns) in [(40u64, [].as_slice()), (2, &[]), (40, &SAMPLED), (2, &SAMPLED)] {
        let network = network(0);
        let canon = chain(&network, &slots(300), 0, ANCHOR);
        let split = canon.iter().position(|made| made.slot > 100).unwrap();
        let later: Vec<u64> = canon[split..].iter().map(|made| made.slot).collect();
        let mut other = canon[..split].to_vec();
        other.extend(chain(&network, &later, 9, canon[split - 1].root));
        let mut sim = Sim::new(network, 300, 1 << 20, columns);
        sim.trust(&canon);
        sim.trust(&other);
        let stray = sim.peer(&other, Manner::Honest, finalized, None, ALL);
        for _ in 0..3 {
            sim.peer(&canon, Manner::Honest, finalized, None, ALL);
        }
        sim.run(300);
        assert!(sim.sync.progress().done && sim.got.len() == canon.len(), "{finalized} {:?} {:?}", sim.sync.progress(), sim.blames);
        assert!(sim.got.windows(2).all(|pair| pair[1].parent == pair[0].root) && sim.got[0].parent == ANCHOR);
        let blamed = sim.blamed(stray, "blocks of another branch") || sim.blamed(stray, "blocks left out");
        assert!(blamed == (finalized == 40) && sim.blames.iter().all(|blame| blame.0 == stray), "{finalized} {:?}", sim.blames);
    }
}

#[test]
fn a_claimed_head_that_is_not_there_is_found_out() {
    let network = network(0);
    let canon = chain(&network, &slots(300), 0, ANCHOR);
    let mut sim = Sim::new(network, 600, 1 << 20, &[]);
    sim.trust(&canon);
    let liar = sim.peer(&canon, Manner::Honest, 30, Some(500), ALL);
    sim.peer(&canon, Manner::Honest, 30, None, ALL);
    sim.peer(&canon, Manner::Honest, 30, None, ALL);
    let early = sim.peer(&canon, Manner::Honest, 30, Some(5_000), ALL);
    sim.run(300);
    assert!(sim.sync.progress().done && sim.same_as(&canon), "{:?} {:?}", sim.sync.progress(), sim.blames);
    assert!(sim.blamed(early, "a head in the future") && sim.blames.len() == 1, "{:?}", sim.blames);
    assert!(sim.sync.progress().target_slot == 300 && sim.sync.progress().peers == 2);
    let _ = liar;
}

#[test]
fn a_head_that_falls_while_blocks_are_on_their_way_loses_none_of_them() {
    let network = network(0);
    let canon = chain(&network, &every(40), 0, ANCHOR);
    let mut sim = Sim::new(network, 600, 1 << 20, &[]);
    let conn = sim.peer(&canon, Manner::Honest, 30, None, ALL);
    let asks = sim.sync.step(sim.now);
    let Some(Command::Ask { id, asked, budget, .. }) = asks.into_iter().next() else { panic!("no ask") };
    let (chunks, outcome) = sim.reply(0, &asked, budget);
    assert_eq!(outcome, Outcome::Complete);
    let fallen = Status { head_slot: canon[9].slot, head_root: canon[9].root, ..status(&sim.network, &canon, 30, None) };
    sim.sync.set_peer(conn, fallen, ALL, sim.now.mono_ms);
    sim.sync.answered(id, chunks, outcome, sim.now.mono_ms);
    sim.sync.set_peer(conn, status(&sim.network, &canon, 30, None), ALL, sim.now.mono_ms);
    sim.trust(&canon);
    sim.run(300);
    assert!(sim.same_as(&canon));
}

#[test]
fn what_the_chain_refuses_is_fetched_again_from_others() {
    let network = network(0);
    let canon = chain(&network, &slots(300), 0, ANCHOR);
    let forged = chain(&network, &slots(300), 4, ANCHOR);
    let mut sim = Sim::new(network, 300, 1 << 20, &[]);
    sim.trust(&canon);
    sim.judge_ms = 300;
    let forger = sim.peer(&forged, Manner::Honest, 30, None, ALL);
    for _ in 0..60 {
        sim.turn();
    }
    assert!(sim.got.is_empty() && sim.voids.len() == 1 && sim.sync.progress().tip_slot == 0, "{:?}", sim.sync.progress());
    sim.peer(&canon, Manner::Honest, 30, None, ALL);
    sim.peer(&canon, Manner::Honest, 30, None, ALL);
    sim.run(400);
    assert!(sim.sync.progress().done && sim.same_as(&canon), "{:?} {:?}", sim.sync.progress(), sim.blames);
    assert!(sim.blamed(forger, "data the chain refused") && sim.blames.iter().all(|blame| blame.0 == forger));
    assert!(!sim.voids.is_empty() && sim.voids.iter().all(|(judged, next)| next > judged));
    assert!(sim.segments.iter().all(|segment| sim.voids.iter().all(|(judged, next)| segment.serial < *judged || segment.serial >= *next)));
}

#[test]
fn columns_come_from_whoever_holds_them_and_wait_until_someone_does() {
    let network = network(0);
    let canon = chain(&network, &slots(100), 0, ANCHOR);
    let mut sim = Sim::new(network, 100, 1 << 20, &SAMPLED);
    sim.trust(&canon);
    let first = sim.peer(&canon, Manner::Honest, 10, None, 1 << 3 | 1 << 40);
    let second = sim.peer(&canon, Manner::Honest, 10, None, 1 << 77);
    for _ in 0..400 {
        sim.turn();
    }
    assert!(sim.got.is_empty() && !sim.sync.progress().done && sim.sync.progress().waiting_bytes <= 1 << 20);
    let third = sim.peer(&canon, Manner::Honest, 10, None, 1 << 120);
    sim.run(200);
    assert!(sim.sync.progress().done && sim.same_as(&canon) && sim.blames.is_empty(), "{:?}", sim.sync.progress());
    for segment in sim.segments.iter() {
        assert!(segment.columns.len() == 4 * segment.blocks.len() && segment.from.columns.contains(&first) && segment.from.columns.contains(&second) && segment.from.columns.contains(&third));
        assert!(segment.from.columns.iter().all(|conn| [first, second, third].contains(conn)));
    }
}

#[test]
fn blocks_without_blobs_wait_for_no_holder_of_columns_and_the_others_ask_for_their_slots_only() {
    let network = network(0);
    let bare = chain_of(&network, &slots(100), 0, ANCHOR, &|_| false);
    let mut sim = Sim::new(network.clone(), 100, 1 << 20, &SAMPLED);
    sim.trust(&bare);
    sim.peer(&bare, Manner::Honest, 10, None, 0);
    sim.run(200);
    assert!(sim.sync.progress().done && sim.same_as(&bare) && sim.blames.is_empty(), "{:?}", sim.sync.progress());
    assert!(sim.column_asks.is_empty(), "{:?}", sim.column_asks);
    let some = chain_of(&network, &slots(100), 0, ANCHOR, &|slot| (40..=44).contains(&slot));
    let mut sim = Sim::new(network, 100, 1 << 20, &SAMPLED);
    sim.trust(&some);
    sim.peer(&some, Manner::Honest, 10, None, 0);
    for _ in 0..400 {
        sim.turn();
    }
    assert!(!sim.sync.progress().done && sim.got.last().is_some_and(|last| last.slot == 32), "{:?}", sim.sync.progress());
    let holder = sim.peer(&some, Manner::Honest, 10, None, ALL);
    sim.run(200);
    assert!(sim.sync.progress().done && sim.same_as(&some) && sim.blames.is_empty(), "{:?}", sim.sync.progress());
    assert!(!sim.column_asks.is_empty() && sim.column_asks.iter().all(|(start, count)| *start >= 40 && start + count <= 45), "{:?}", sim.column_asks);
    let sidecars: usize = sim.segments.iter().map(|segment| segment.columns.len()).sum();
    assert_eq!(sidecars, SAMPLED.len() * 5);
    assert!(sim.segments.iter().all(|segment| segment.columns.is_empty() || segment.from.columns == [holder]));
}

#[test]
fn a_fork_inside_the_range_changes_what_is_asked() {
    let network = network(6);
    let canon = chain(&network, &slots(120), 0, ANCHOR);
    let mut sim = Sim::new(network, 120, 1 << 20, &[]);
    sim.trust(&canon);
    sim.peer(&canon, Manner::Honest, 10, None, ALL);
    sim.peer(&canon, Manner::Honest, 10, None, ALL);
    sim.run(200);
    assert!(sim.sync.progress().done && sim.same_as(&canon) && sim.blames.is_empty(), "{:?} {:?}", sim.sync.progress(), sim.blames);
    let envelopes: usize = sim.segments.iter().map(|segment| segment.envelopes.len()).sum();
    assert!(envelopes == canon.iter().filter(|made| made.slot >= 48).count() && envelopes > 0);
}

fn every(last: u64) -> Vec<u64> {
    (1..=last).collect()
}

#[test]
fn a_target_that_falls_and_rises_again_leaves_no_slot_unasked() {
    let network = network(0);
    let canon = chain(&network, &every(200), 0, ANCHOR);
    let mut sim = Sim::new(network.clone(), 200, 1 << 20, &[]);
    sim.trust(&canon);
    for _ in 0..3 {
        sim.peer(&canon, Manner::Honest, 3, None, ALL);
    }
    sim.turn();
    assert!(sim.sync.progress().target_slot == 200 && sim.asks > 0);
    for head in [130, 180] {
        for conn in 1..=3 {
            sim.sync.set_peer(conn, status(&network, &canon[..head], 3, None), ALL, sim.now.mono_ms);
        }
        sim.turn();
        assert!(sim.sync.progress().target_slot == head as u64);
    }
    sim.run(100);
    assert!(sim.sync.progress().done && sim.sync.progress().tip_slot == 180 && sim.same_as(&canon[..180]) && sim.blames.is_empty(), "{:?} {:?}", sim.sync.progress(), sim.blames);
}

#[test]
fn a_range_larger_than_the_bound_is_split_until_it_fits_and_one_slot_may_pass_it() {
    let network = network(0);
    let wide: Vec<u64> = (0..64).collect();
    let canon = chain(&network, &every(96), 0, ANCHOR);
    let slot: usize = canon[0].block.len() + canon[0].envelope.as_ref().unwrap().len() + wide.len() * canon[0].sidecar.as_ref().unwrap().len();
    for (most, within) in [(6 * slot, true), (slot - slot / 8, false)] {
        let mut sim = Sim::new(network.clone(), 96, most, &wide);
        sim.trust(&canon);
        for _ in 0..4 {
            sim.peer(&canon, Manner::Honest, 3, None, ALL);
        }
        while !sim.sync.progress().done && sim.now.mono_ms - sim.started_ms < 900_000 {
            sim.turn();
        }
        let progress = sim.sync.progress();
        assert!(progress.done && !progress.stuck && sim.same_as(&canon) && sim.blames.is_empty(), "{within} {progress:?} {:?}", sim.blames);
        assert!(sim.segments.iter().all(|segment| segment.columns.len() == 64 * segment.blocks.len() && segment.envelopes.len() == segment.blocks.len()));
        assert!(if within { sim.most_seen <= most } else { sim.most_seen > most && sim.most_seen <= most + slot }, "{within} {} of {most}", sim.most_seen);
    }
}

#[test]
fn a_split_keeps_the_request_that_is_already_past_it() {
    let network = network(0);
    let wide: Vec<u64> = (0..128).collect();
    let mut canon = chain(&network, &every(32), 0, ANCHOR);
    let types = Types::new(MINIMAL, Fork::Gloas);
    for made in canon.iter_mut() {
        let blank = made.envelope.take().unwrap();
        made.envelope = Some(replaced(&types.schema, types.bids.unwrap().signed_envelope, &blank, &[0, 0, 13], &[&4u32.to_le_bytes()[..], &[0; 300_000]].concat()));
    }
    let mut sim = Sim::new(network, 32, 32 << 20, &wide);
    sim.trust(&canon);
    sim.delay_ms = [100, 2_000, 3_000];
    for _ in 0..4 {
        sim.peer(&canon, Manner::Honest, 3, None, ALL);
    }
    sim.run(600);
    let progress = sim.sync.progress();
    assert!(progress.done && sim.same_as(&canon) && sim.blames.is_empty() && progress.open_asks == 0, "{progress:?} {:?}", sim.blames);
}

#[test]
fn a_segment_to_fetch_again_costs_nobody_anything() {
    let network = network(0);
    let canon = chain(&network, &slots(300), 0, ANCHOR);
    let mut sim = Sim::new(network, 300, 1 << 20, &SAMPLED);
    sim.trust(&canon);
    sim.judge_ms = 200;
    sim.again = Some(3);
    for _ in 0..3 {
        sim.peer(&canon, Manner::Honest, 30, None, ALL);
    }
    sim.run(300);
    assert!(sim.sync.progress().done && sim.same_as(&canon) && sim.blames.is_empty(), "{:?} {:?}", sim.sync.progress(), sim.blames);
    assert!(sim.voids.len() == 1 && sim.voids[0].0 == 3 && sim.voids[0].1 > 3 && sim.sync.progress().peers == 3, "{:?}", sim.voids);
    assert!(sim.segments.iter().all(|segment| segment.serial < 3 || segment.serial >= sim.voids[0].1));
}

#[test]
fn a_slow_clock_of_ours_is_not_held_against_the_peers() {
    let network = network(0);
    let canon = chain(&network, &every(140), 0, ANCHOR);
    let mut sim = Sim::new(network.clone(), 100, 1 << 20, &[]);
    sim.trust(&canon);
    for _ in 0..3 {
        sim.peer(&canon, Manner::Honest, 3, None, ALL);
    }
    sim.peer(&canon[..90], Manner::Honest, 3, None, ALL);
    sim.run(100);
    let progress = sim.sync.progress();
    assert!(sim.blames.is_empty() && progress.peers == 4 && progress.done && progress.tip_slot == 101, "{progress:?} {:?}", sim.blames);
    let mut sim = Sim::new(network.clone(), 100, 1 << 20, &[]);
    sim.trust(&canon);
    sim.peer(&canon[..104], Manner::Honest, 3, None, ALL);
    let far = sim.peer(&canon[..105], Manner::Honest, 3, None, ALL);
    for _ in 0..3 {
        sim.peer(&canon[..100], Manner::Honest, 3, None, ALL);
    }
    sim.run(100);
    let progress = sim.sync.progress();
    assert!(sim.blames == vec![(far, "a head in the future")] && progress.peers == 4 && progress.done && progress.tip_slot == 101, "{progress:?} {:?}", sim.blames);
}

fn dead_branch(final_anchor: bool) -> Sim {
    let network = network(0);
    let canon = chain(&network, &every(200), 0, ANCHOR);
    let dead = chain(&network, &[41, 42, 43], 7, canon[39].root);
    let mut sync = RangeSync::new(Settings {
        network: network.clone(),
        anchor_root: dead[2].root,
        anchor_slot: 43,
        columns: Vec::new(),
        batch_slots: 32,
        most_waiting_bytes: 1 << 20,
        first_id: 1 << 40,
    });
    if final_anchor {
        sync.anchor_is_final();
    }
    let mut sim = Sim::new(network, 200, 1 << 20, &[]);
    sim.sync = sync;
    sim.trust(&canon);
    for _ in 0..5 {
        sim.peer(&canon, Manner::Honest, 20, None, ALL);
    }
    sim
}

#[test]
fn a_start_on_a_dead_branch_is_given_up_soon_and_nobody_is_blamed_for_it() {
    let mut sim = dead_branch(false);
    while !sim.sync.progress().stuck && sim.now.mono_ms - sim.started_ms < 60_000 {
        sim.turn();
    }
    let took = sim.now.mono_ms - sim.started_ms;
    assert!(sim.sync.progress().stuck && sim.blames.is_empty() && sim.got.is_empty() && took < 5_000, "{took} {:?} {:?}", sim.sync.progress(), sim.blames);
    let mut sim = dead_branch(true);
    while !sim.sync.progress().stuck && sim.now.mono_ms - sim.started_ms < 60_000 {
        sim.turn();
    }
    assert!(sim.sync.progress().stuck && sim.blames.len() == 3 && sim.blames.iter().all(|blame| blame.1 == "blocks of another branch"), "{:?}", sim.blames);
}

#[test]
fn data_of_another_branch_above_finality_is_passed_by_and_blocks_no_peer_has_data_for_are_fetched_again() {
    let network = network(0);
    let canon = chain(&network, &every(120), 0, ANCHOR);
    let later: Vec<u64> = (81..=120).collect();
    let mut other = canon[..80].to_vec();
    other.extend(chain(&network, &later, 9, canon[79].root));
    let mut sim = Sim::new(network.clone(), 120, 1 << 20, &SAMPLED);
    sim.trust(&canon);
    sim.trust(&other);
    let stray = sim.peer(&other, Manner::Honest, 3, None, ALL);
    for _ in 0..3 {
        sim.peer(&canon, Manner::Honest, 3, None, ALL);
    }
    sim.run(300);
    assert!(sim.sync.progress().done && sim.blames.is_empty() && sim.got.len() == 120, "{:?} {:?}", sim.sync.progress(), sim.blames);
    for segment in sim.segments.iter() {
        assert!(segment.columns.len() == 4 * segment.blocks.len() && segment.envelopes.len() == segment.blocks.len());
        let ours = segment.blocks.iter().all(|block| canon.iter().any(|made| made.root == block.root));
        assert!(ours || segment.from.blocks == stray || segment.start <= 80, "{:?}", segment.from.blocks);
    }
    let mut sim = Sim::new(network, 120, 1 << 20, &SAMPLED);
    sim.trust(&canon);
    sim.trust(&other);
    let first = sim.peer(&other, Manner::Honest, 3, None, 0);
    for _ in 0..40 {
        sim.turn();
    }
    assert!(sim.got.is_empty() && sim.sync.progress().waiting_bytes > 100 * other[0].block.len());
    sim.sync.drop_peer(first);
    sim.peers[0].manner = Manner::Silent;
    for _ in 0..3 {
        sim.peer(&canon, Manner::Honest, 3, None, ALL);
    }
    sim.run(300);
    assert!(sim.sync.progress().done && !sim.sync.progress().stuck && sim.blames.is_empty() && sim.same_as(&canon), "{:?} {:?}", sim.sync.progress(), sim.blames);
}
