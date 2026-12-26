use std::sync::OnceLock;

use beacon::config::{BlobLimit, Fork, Network, Scheduled, MINIMAL_PRESET};
use beacon::schema::TypeId;
use beacon::synthetic;
use beacon::types::Types;
use beaconnet::rangesync::{Command, Judgement, Part, RangeSync, Settings};
use beaconnet::{subnets, Outcome};
use beaconwire::wire::{self, Asked, AskedKind, Chunk, Metadata, Reading, Status, WireFault};
use clnet::swarm::Now;
use fuzz_engine::Digest;

use crate::world::Take;

const KINDS: [AskedKind; 6] =
    [AskedKind::BlocksByRange, AskedKind::BlocksByRoot, AskedKind::ColumnsByRange, AskedKind::ColumnsByRoot, AskedKind::EnvelopesByRange, AskedKind::EnvelopesByRoot];

fn pieces(cuts: &[u8], len: usize) -> Vec<usize> {
    let mut points: Vec<usize> = cuts.iter().map(|byte| (*byte as usize * len) / 256).collect();
    points.push(0);
    points.push(len);
    points.sort_unstable();
    points.dedup();
    points
}

fn asked(kind: AskedKind, data: &[u8], digest: &mut Digest) {
    let Some(asked) = Asked::decode(kind, data) else { return };
    assert!(asked.kind() == kind && data.len() <= kind.most_request_bytes());
    let again = asked.encode();
    if kind == AskedKind::BlocksByRange {
        assert_eq!(again[..16], data[..16]);
    } else {
        assert_eq!(again, data, "an accepted request has one form");
    }
    assert_eq!(Asked::decode(kind, &again).as_ref(), Some(&asked));
    match &asked {
        Asked::BlocksByRoot { roots } | Asked::EnvelopesByRoot { roots } => assert!(roots.len() <= wire::MAX_REQUEST_BLOCKS),
        Asked::ColumnsByRange { columns, .. } => assert!(columns.len() <= wire::COLUMN_COUNT && columns.iter().all(|column| *column < 128)),
        Asked::ColumnsByRoot { wanted } => {
            assert!(wanted.len() <= wire::MAX_REQUEST_BLOCKS);
            assert!(wanted.iter().all(|one| one.1.len() <= wire::COLUMN_COUNT && one.1.iter().all(|column| *column < 128)));
            assert!(asked.most_chunks() <= (wire::MAX_REQUEST_BLOCKS * wire::COLUMN_COUNT) as u64);
        }
        _ => {}
    }
    if !again.is_empty() {
        assert_eq!(wire::read_request(&wire::request(&again), kind.most_request_bytes()).as_ref(), Ok(&again));
    }
    digest.text(&asked);
}

pub fn beacon_requests(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let mut take = Take(input);
    let mode = take.byte();
    match mode & 3 {
        0 => asked(KINDS[(mode >> 2) as usize % 6], take.0, &mut digest),
        1 => {
            let data = take.0;
            if let Some(metadata) = Metadata::decode(data) {
                let version = if data.len() == 16 { 1 } else if data.len() == 17 { 2 } else { 3 };
                assert_eq!(metadata.encode(version), data);
                assert_eq!(wire::custody_in(data), if version == 3 { Some(metadata.custody) } else { None });
                digest.text(&metadata);
            } else {
                assert!(![16, 17, 25].contains(&data.len()));
            }
            if let Some(status) = Status::decode(data) {
                assert_eq!(status.encode(data.len() == wire::STATUS_BYTES), data);
            }
        }
        2 => {
            let context = mode & 4 != 0;
            let most = (u16::from_le_bytes([take.byte(), take.byte()]) as usize).min(65_536);
            let room = u16::from_le_bytes([take.byte(), take.byte()]) as usize * 4;
            let count = take.byte() as usize % 16;
            let cuts = take.piece(count);
            let data = take.0;
            let mut free = Reading::new(context, most);
            let mut all = Vec::new();
            let unbound = free.feed(data, &mut all);
            let mut whole = Reading::within(context, most, room);
            let mut chunks = Vec::new();
            let result = whole.feed(data, &mut chunks);
            let mut parts = Reading::within(context, most, room);
            let mut cut_chunks = Vec::new();
            let mut cut_result = Ok(());
            for window in pieces(cuts, data.len()).windows(2) {
                if let Err(fault) = parts.feed(&data[window[0]..window[1]], &mut cut_chunks) {
                    cut_result = Err(fault);
                    break;
                }
            }
            assert_eq!(result, cut_result, "whole and in pieces end alike");
            assert_eq!(chunks, cut_chunks, "whole and in pieces give the same chunks");
            let taken: usize = chunks.iter().filter(|chunk| chunk.code == wire::SUCCESS).map(|chunk| chunk.plain.len()).sum();
            assert!(taken <= room && taken + whole.room() <= room, "never more than the budget");
            assert!(chunks.len() <= all.len() && chunks[..] == all[..chunks.len()], "a budget only cuts the answer short");
            if result != Err(WireFault::Budget) {
                assert_eq!(result, unbound);
                assert_eq!(chunks.len(), all.len());
            } else {
                assert!(all.len() == chunks.len() || all[chunks.len()].plain.len() > room - taken);
            }
            digest.text(&result);
            digest.word(chunks.len() as u64);
        }
        _ => {
            let mut node = [0u8; 32];
            let seed = take.piece(32);
            node[..seed.len()].copy_from_slice(seed);
            let epoch = u64::from_le_bytes([take.byte(), take.byte(), take.byte(), take.byte(), take.byte(), 0, 0, 0]);
            let groups = take.byte() as u64 % 140;
            let nets = subnets::subscribed_subnets(&node, epoch);
            assert!(nets[0] < 64 && nets[1] < 64 && nets[0] != nets[1]);
            let period = (epoch + node[31] as u64) / 256;
            assert_eq!(subnets::subscribed_subnets(&node, period * 256 + 255 - node[31] as u64), nets, "one choice for a whole period");
            assert_eq!(nets[1], (nets[0] + 1) % 64);
            assert_eq!(subnets::subnet_bits(&nets).count_ones(), 2);
            let held = subnets::custody_columns(&node, groups);
            assert_eq!(held.len() as u64, groups.min(128));
            assert!(held.windows(2).all(|pair| pair[0] < pair[1]) && held.iter().all(|column| *column < 128));
            let bits = subnets::column_bits(&held);
            assert_eq!(bits.count_ones() as usize, held.len());
            let more = subnets::column_bits(&subnets::custody_columns(&node, groups + 1));
            assert_eq!(bits & more, bits, "more groups never lose a column");
            let sampled = subnets::sampled_columns(&node, groups);
            assert_eq!(sampled.len() as u64, groups.clamp(8, 128));
            assert_eq!(subnets::column_bits(&sampled) & bits, bits);
            digest.text(&nets);
            digest.text(&held);
        }
    }
    digest.finish()
}

pub fn beacon_request_seeds() -> Vec<Vec<u8>> {
    let examples = [
        Asked::BlocksByRange { start: 100, count: 64 },
        Asked::BlocksByRoot { roots: vec![[7; 32], [8; 32]] },
        Asked::ColumnsByRange { start: 100, count: 16, columns: vec![1, 5, 127] },
        Asked::ColumnsByRoot { wanted: vec![([7; 32], vec![3, 4]), ([9; 32], vec![]), ([8; 32], vec![127])] },
        Asked::EnvelopesByRange { start: 5, count: 9 },
        Asked::EnvelopesByRoot { roots: vec![[1; 32]] },
    ];
    let mut seeds: Vec<Vec<u8>> = examples.iter().enumerate().map(|(index, asked)| [vec![(index as u8) << 2], asked.encode()].concat()).collect();
    let metadata = Metadata { seq: 7, attnets: 3 << 40, syncnets: 1, custody: 8 };
    for version in 1..=3 {
        seeds.push([vec![1], metadata.encode(version)].concat());
    }
    let digest = [1, 2, 3, 4];
    let stream: Vec<u8> = [vec![0; 300], vec![1; 900], vec![2; 40]].iter().flat_map(|plain| [vec![wire::SUCCESS], wire::stored(digest, plain)].concat()).collect();
    seeds.push([vec![6, 0, 16, 200, 0, 2, 80, 160], stream.clone()].concat());
    seeds.push([vec![6, 0, 16, 255, 255, 0], stream, wire::answer(wire::UNAVAILABLE, b"gone")].concat());
    seeds.push([vec![2, 0, 16, 0, 1, 1, 128], wire::answer(wire::SUCCESS, &[9; 700]), wire::answer(wire::SUCCESS, &[9; 700])].concat());
    seeds.push([vec![3], vec![0x5a; 32], vec![9, 1, 0, 0, 0, 4]].concat());
    seeds.push([vec![3], (0..32).collect(), vec![255, 255, 255, 0, 0, 130]].concat());
    seeds
}

const SLOTS: u64 = 72;
const SAMPLED: [u64; 3] = [3, 40, 120];
const ANCHOR: [u8; 32] = [0xaa; 32];
const BOUND: usize = 1 << 18;

struct Made {
    slot: u64,
    root: [u8; 32],
    digest: [u8; 4],
    block: Vec<u8>,
    envelope: Option<Vec<u8>>,
    sidecars: Vec<(u64, Vec<u8>)>,
}

struct Scene {
    network: Network,
    chains: [Vec<Made>; 2],
    fulu: Types,
    gloas: Types,
}

fn root_of_data(scene: &Scene, chunk: &Chunk, column: bool) -> Option<[u8; 32]> {
    let fork = scene.network.fork_of_digest(chunk.digest)?;
    let types = if fork.at_least(Fork::Gloas) { &scene.gloas } else { &scene.fulu };
    let plain = chunk.plain.as_slice();
    if !column {
        let spans = types.schema.fields(types.signed_envelope?, plain)?;
        let envelope = spans[0].of(plain);
        return types.schema.fields(types.envelope?, envelope)?[3].of(envelope).try_into().ok();
    }
    let spans = types.schema.fields(types.column_sidecar, plain)?;
    if fork.at_least(Fork::Gloas) {
        return spans[4].of(plain).try_into().ok();
    }
    types.schema.root(types.header, spans[4].of(plain).get(0..112)?)
}

fn put(types: &Types, bytes: &mut [u8], path: &[(TypeId, usize)], value: &[u8]) {
    let (mut start, mut end) = (0, bytes.len());
    for (id, field) in path {
        let place = types.schema.fields(*id, &bytes[start..end]).unwrap()[*field];
        (start, end) = (start + place.start, start + place.end);
    }
    bytes[start..end].copy_from_slice(value);
}

fn chain(network: &Network, tag: u64, skip: u64, from: u64, onto: [u8; 32]) -> Vec<Made> {
    let mut parent = onto;
    let mut made = Vec::new();
    for slot in from..=SLOTS {
        if slot % skip == skip - 1 {
            continue;
        }
        let fork = network.fork_of_slot(slot);
        let types = Types::new(MINIMAL_PRESET, fork);
        let (whole, inner) = (types.signed_block.unwrap(), types.block.unwrap());
        let mut block = synthetic::blank(&types.schema, whole);
        put(&types, &mut block, &[(whole, 0), (inner, 0)], &slot.to_le_bytes());
        put(&types, &mut block, &[(whole, 0), (inner, 1)], &tag.to_le_bytes());
        put(&types, &mut block, &[(whole, 0), (inner, 2)], &parent);
        let place = types.schema.fields(whole, &block).unwrap()[0];
        let root = types.schema.root(inner, place.of(&block)).unwrap();
        let mut envelope = None;
        let mut sidecars = Vec::new();
        for column in SAMPLED {
            let mut bytes = synthetic::blank(&types.schema, types.column_sidecar);
            put(&types, &mut bytes, &[(types.column_sidecar, 0)], &column.to_le_bytes());
            if fork.at_least(Fork::Gloas) {
                put(&types, &mut bytes, &[(types.column_sidecar, 3)], &slot.to_le_bytes());
                put(&types, &mut bytes, &[(types.column_sidecar, 4)], &root);
            } else {
                let fields = types.schema.fields(inner, place.of(&block)).unwrap();
                let body = types.schema.root(types.body.unwrap(), fields[4].of(place.of(&block))).unwrap();
                let path = [(types.column_sidecar, 4), (types.signed_header, 0)];
                put(&types, &mut bytes, &[path[0], path[1], (types.header, 0)], &slot.to_le_bytes());
                put(&types, &mut bytes, &[path[0], path[1], (types.header, 1)], &tag.to_le_bytes());
                put(&types, &mut bytes, &[path[0], path[1], (types.header, 2)], &parent);
                put(&types, &mut bytes, &[path[0], path[1], (types.header, 4)], &body);
            }
            sidecars.push((column, bytes));
        }
        if fork.at_least(Fork::Gloas) {
            let (signed, plain) = (types.signed_envelope.unwrap(), types.envelope.unwrap());
            let mut bytes = synthetic::blank(&types.schema, signed);
            put(&types, &mut bytes, &[(signed, 0), (plain, 3)], &root);
            put(&types, &mut bytes, &[(signed, 0), (plain, 0), (types.payload, 18)], &slot.to_le_bytes());
            envelope = Some(bytes);
        }
        made.push(Made { slot, root, digest: network.digest_at(network.epoch_of(slot)), block, envelope, sidecars });
        parent = root;
    }
    made
}

fn scenes() -> &'static [Scene; 2] {
    static SCENES: OnceLock<[Scene; 2]> = OnceLock::new();
    SCENES.get_or_init(|| {
        [0u64, 5].map(|gloas| {
            let names = [Fork::Phase0, Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu, Fork::Gloas];
            let forks = names.into_iter().enumerate().map(|(index, fork)| Scheduled { fork, epoch: if fork == Fork::Gloas { gloas } else { 0 }, version: [index as u8, 0, 0, 3] }).collect();
            let network = Network { preset: MINIMAL_PRESET, genesis_time: 1000, slot_ms: 12_000, genesis_validators_root: [5; 32], forks, blob_schedule: vec![BlobLimit { epoch: 0, blobs: 6 }], attester_slashings_disabled_epoch: u64::MAX };
            let canon = chain(&network, 0, 7, 1, ANCHOR);
            let other = chain(&network, 1, 5, 31, canon.iter().rev().find(|made| made.slot <= 30).unwrap().root);
            Scene { network, chains: [canon, other], fulu: Types::new(MINIMAL_PRESET, Fork::Fulu), gloas: Types::new(MINIMAL_PRESET, Fork::Gloas) }
        })
    })
}

struct Peer {
    conn: u64,
    side: usize,
    open: [u32; 3],
    here: bool,
}

struct Open {
    id: u64,
    asked: Asked,
    peer: u64,
    budget: usize,
}

fn lane_of(asked: &Asked) -> usize {
    match asked {
        Asked::BlocksByRange { .. } => 0,
        Asked::ColumnsByRange { .. } => 1,
        Asked::EnvelopesByRange { .. } => 2,
        _ => panic!("range sync asks only by range"),
    }
}

fn honest(scene: &Scene, side: usize, asked: &Asked) -> Vec<Chunk> {
    let canon = &scene.chains[0];
    let other = &scene.chains[side];
    let mut view: Vec<&Made> = canon.iter().filter(|made| side == 0 || made.slot <= 30).collect();
    if side == 1 {
        view.extend(other.iter());
    }
    let chunk = |made: &Made, plain: &Vec<u8>| Chunk { code: wire::SUCCESS, digest: made.digest, plain: plain.clone() };
    let mut out = Vec::new();
    match asked {
        Asked::BlocksByRange { start, count } => out.extend(view.iter().filter(|made| made.slot >= *start && made.slot - start < *count).map(|made| chunk(made, &made.block))),
        Asked::ColumnsByRange { start, count, columns } => {
            for made in view.iter().filter(|made| made.slot >= *start && made.slot - start < *count) {
                out.extend(made.sidecars.iter().filter(|sidecar| columns.contains(&sidecar.0)).map(|sidecar| chunk(made, &sidecar.1)));
            }
        }
        Asked::EnvelopesByRange { start, count } => {
            out.extend(view.iter().filter(|made| made.slot >= *start && made.slot - start < *count).filter_map(|made| made.envelope.as_ref().map(|plain| chunk(made, plain))));
        }
        _ => {}
    }
    out
}

pub fn range_sync(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let mut take = Take(input);
    let first = take.byte();
    let scene = &scenes()[(first & 1) as usize];
    let network = &scene.network;
    let with_columns = first & 2 != 0;
    let mut now = Now { mono_ms: 9_000_000, wall_ms: network.slot_start_ms(SLOTS) + 700 };
    let mut sync = RangeSync::new(Settings {
        network: network.clone(),
        anchor_root: ANCHOR,
        anchor_slot: 0,
        columns: if with_columns { SAMPLED.to_vec() } else { Vec::new() },
        batch_slots: 4 + (first as u64 >> 2) % 29,
        most_waiting_bytes: BOUND,
        first_id: 1000,
    });
    if first & 16 != 0 {
        sync.anchor_is_final();
    }
    let status_of = |side: usize, head: u64| {
        let last = scene.chains[side].last().unwrap();
        Status { digest: network.digest_at(network.epoch_of(SLOTS)), finalized_root: scene.chains[0][1].root, finalized_epoch: 3, head_root: last.root, head_slot: head, earliest_slot: 0 }
    };
    let mut peers: Vec<Peer> = Vec::new();
    for conn in 1..=3u64 {
        let side = (first as usize >> (4 + conn)) & 1;
        sync.set_columns(conn, u128::MAX);
        sync.set_peer(conn, status_of(side, scene.chains[side].last().unwrap().slot), now.mono_ms);
        peers.push(Peer { conn, side, open: [0; 3], here: true });
    }
    let mut open: Vec<Open> = Vec::new();
    let mut last_id = 0u64;
    let mut last_serial = 0u64;
    let mut tip = ANCHOR;
    let mut tip_slot = 0u64;
    let mut handed = 0u64;
    let mut turns = 0;
    while !take.0.is_empty() && turns < 400 {
        turns += 1;
        let act = take.byte();
        let how = act >> 4;
        match act & 15 {
            0..=8 if !open.is_empty() => {
                let asking = open.swap_remove(how as usize % open.len());
                let lane = lane_of(&asking.asked);
                if let Some(peer) = peers.iter_mut().find(|peer| peer.conn == asking.peer) {
                    peer.open[lane] -= 1;
                }
                let side = peers.iter().find(|peer| peer.conn == asking.peer).map_or(0, |peer| peer.side);
                let mut chunks = honest(scene, side, &asking.asked);
                let mut outcome = Outcome::Complete;
                match act & 15 {
                    0..=3 => {}
                    4 => {
                        let keep = take.byte() as usize % (chunks.len() + 1);
                        chunks.truncate(keep);
                        outcome = [Outcome::Complete, Outcome::Broken, Outcome::TimedOut, Outcome::Refused(3)][how as usize % 4];
                    }
                    5 => {
                        if !chunks.is_empty() {
                            let at = take.byte() as usize % chunks.len();
                            let place = take.byte() as usize * chunks[at].plain.len() / 256;
                            let value = take.byte();
                            if let Some(byte) = chunks[at].plain.get_mut(place) {
                                *byte ^= value;
                            }
                        }
                    }
                    6 => {
                        if chunks.len() > 1 {
                            let (left, right) = (take.byte() as usize % chunks.len(), take.byte() as usize % chunks.len());
                            chunks.swap(left, right);
                        }
                    }
                    7 => {
                        let from = &scene.chains[how as usize & 1];
                        let made = &from[take.byte() as usize % from.len()];
                        let plain = match how >> 1 & 3 {
                            0 => made.block.clone(),
                            1 => made.sidecars[take.byte() as usize % made.sidecars.len()].1.clone(),
                            2 => made.envelope.clone().unwrap_or_default(),
                            _ => take.piece(40).to_vec(),
                        };
                        let at = take.byte() as usize % (chunks.len() + 1);
                        chunks.insert(at, Chunk { code: wire::SUCCESS, digest: made.digest, plain });
                    }
                    _ => {
                        chunks.clear();
                        outcome = [Outcome::NoPeer, Outcome::Cancelled, Outcome::Refused(1), Outcome::TimedOut][how as usize % 4];
                    }
                }
                let mut room = asking.budget;
                let mut fits = 0;
                while fits < chunks.len() && chunks[fits].plain.len() <= room {
                    room -= chunks[fits].plain.len();
                    fits += 1;
                }
                if fits < chunks.len() {
                    chunks.truncate(fits);
                    outcome = Outcome::OverBudget;
                }
                sync.answered(asking.id, chunks, outcome, now.mono_ms);
            }
            9 => now.mono_ms += 50 * (1 + how as u64),
            10 => now.mono_ms += 2_000 * (1 + how as u64),
            11 => {
                let at = how as usize % peers.len();
                if peers[at].here && peers.iter().filter(|peer| peer.here).count() > 1 {
                    peers[at].here = false;
                    sync.drop_peer(peers[at].conn);
                    let conn = peers[at].conn;
                    for gone in open.iter().filter(|asking| asking.peer == conn) {
                        sync.answered(gone.id, Vec::new(), Outcome::Broken, now.mono_ms);
                    }
                    open.retain(|asking| asking.peer != conn);
                    peers[at].open = [0; 3];
                }
            }
            12 => {
                let conn = peers.len() as u64 + 1;
                if conn <= 8 {
                    let side = how as usize & 1;
                    let claim = if how & 2 != 0 { take.byte() as u64 } else { scene.chains[side].last().unwrap().slot };
                    sync.set_peer(conn, status_of(side, claim), now.mono_ms);
                    sync.set_columns(conn, if how & 4 != 0 { u128::MAX } else { 1 << SAMPLED[how as usize % 3] });
                    peers.push(Peer { conn, side, open: [0; 3], here: true });
                }
            }
            _ => {}
        }
        for command in sync.step(now) {
            match command {
                Command::Ask { id, asked, peer, budget } => {
                    assert!(id > last_id && id >= 1000 && sync.owns(id), "ids rise");
                    last_id = id;
                    let lane = lane_of(&asked);
                    let known = peers.iter_mut().find(|known| known.conn == peer && known.here).expect("only peers that are there are asked");
                    known.open[lane] += 1;
                    assert!(known.open[lane] <= 1, "one ask of a kind per peer");
                    let (start, count, width) = match &asked {
                        Asked::BlocksByRange { start, count } | Asked::EnvelopesByRange { start, count } => (*start, *count, 1),
                        Asked::ColumnsByRange { start, count, columns } => {
                            assert!(with_columns && !columns.is_empty() && columns.iter().all(|column| SAMPLED.contains(column)));
                            (*start, *count, columns.len() as u64)
                        }
                        _ => unreachable!(),
                    };
                    assert!(count >= 1 && count <= wire::MAX_REQUEST_BLOCKS as u64 && count * width <= 2048 && start >= 1 && start + count <= SLOTS + 2);
                    assert!(budget >= 1 && budget <= BOUND);
                    open.push(Open { id, asked, peer, budget });
                }
                Command::Cancel { id } => {
                    if let Some(at) = open.iter().position(|asking| asking.id == id) {
                        let gone = open.swap_remove(at);
                        if let Some(peer) = peers.iter_mut().find(|peer| peer.conn == gone.peer) {
                            peer.open[lane_of(&gone.asked)] -= 1;
                        }
                    }
                }
                Command::Blame { conn, what } => {
                    assert!(peers.iter().any(|peer| peer.conn == conn));
                    digest.text(&what);
                }
            }
        }
        let progress = sync.progress();
        assert!(progress.waiting_bytes <= BOUND, "never more waiting than the bound");
        for segment in sync.take_segments() {
            assert!(segment.serial > last_serial && !segment.blocks.is_empty());
            last_serial = segment.serial;
            assert_eq!(segment.blocks[0].parent, tip, "a segment starts where the chain is");
            let mut parent = tip;
            let mut slot = tip_slot;
            for block in segment.blocks.iter() {
                assert!(block.parent == parent && block.slot > slot && block.slot >= segment.start && block.slot < segment.start + segment.count);
                (parent, slot) = (block.root, block.slot);
            }
            assert!(segment.columns.len() <= segment.blocks.len() * SAMPLED.len() && segment.envelopes.len() <= segment.blocks.len());
            assert!(with_columns || segment.columns.is_empty());
            let roots: Vec<[u8; 32]> = segment.blocks.iter().map(|block| block.root).collect();
            for (list, column) in [(&segment.columns, true), (&segment.envelopes, false)] {
                for chunk in list.iter() {
                    assert!(root_of_data(scene, chunk, column).is_some_and(|root| roots.contains(&root)), "data comes with its block");
                }
            }
            let whole: usize = segment.blocks.iter().map(|block| block.bytes.len()).sum::<usize>() + segment.columns.iter().chain(segment.envelopes.iter()).map(|chunk| chunk.plain.len()).sum::<usize>();
            assert!(segment.bytes == whole && whole <= BOUND);
            let verdict = take.byte();
            let bad = verdict % 16 >= 14;
            let judgement = match verdict % 16 {
                15 => Judgement::Bad([Part::Blocks, Part::Columns, Part::Envelopes][verdict as usize / 16 % 3]),
                14 => Judgement::Again,
                _ => Judgement::Good,
            };
            let next = sync.judge(segment.serial, judgement);
            assert!(next > segment.serial);
            if bad {
                last_serial = next - 1;
                break;
            }
            (tip, tip_slot) = (parent, slot);
            handed += segment.blocks.len() as u64;
        }
        if progress.done {
            assert!(progress.open_asks == 0 && progress.waiting_bytes == 0);
        }
    }
    digest.word(handed);
    digest.bytes(&tip);
    digest.finish()
}

pub fn range_sync_seeds() -> Vec<Vec<u8>> {
    let calm: Vec<u8> = (0..120).map(|turn| if turn % 3 == 0 { 0x09 } else { 0x00 }).collect();
    let rough: Vec<u8> = (0..160u32).flat_map(|turn| [(turn % 13) as u8 | ((turn * 7 % 16) as u8) << 4, (turn * 31 % 251) as u8]).collect();
    vec![
        [vec![0x02], calm.clone()].concat(),
        [vec![0x03], calm.clone()].concat(),
        [vec![0x23], calm].concat(),
        [vec![0x4b], rough.clone()].concat(),
        [vec![0x86], rough].concat(),
    ]
}
