use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};

use beacon::Network;
use beaconchain::gossip::Kind as Topic;
use beaconchain::{anchor, Head, Root};
use beaconmaker::{Maker, Setup, Who, With};
use beaconnet::rangesync::{Got, Judgement, Part, Segment};
use beaconwire::wire::{Asked, Chunk};
use forkchoice::{Checkpoint, Verdict};
use gossiprules::verdict::Kind as Ruling;
use keyed::HashMap;

use crate::beacon_api::{Answer, Shelf};
use crate::beacon_chain::{Clock, Disk, Event, Pass, Runner, Shut, Word};
use crate::beacon_checks::Heard;
use crate::beacon_door::{Ask, Body, Desk};
use crate::beacon_routes::Api;
use crate::beacon_serve::Errand;
use crate::beacon_view::Hub;

const CHAIN: u64 = 77;

type Files = Vec<(String, Vec<u8>)>;
type Sight = (Root, forkchoice::Status, Checkpoint, Checkpoint);

struct Node {
    network: Network,
    genesis: Arc<Vec<u8>>,
    folder: String,
    clock: Arc<AtomicU64>,
    words: Arc<Mutex<Vec<Word>>>,
    events: Sender<Event>,
    runner: Option<Runner>,
    hub: Option<Arc<Hub>>,
    ticket: u64,
    serial: u64,
    sampled: Vec<u64>,
    errands: Option<Receiver<Errand>>,
    may_lose: usize,
    anchor: (u64, Root),
}

#[derive(Clone)]
enum Deed {
    At(u64),
    Heard(Topic, Vec<u8>),
    Block(Vec<u8>),
    Asked(Root, Vec<u8>),
    Envelope(Vec<u8>),
    Segment(Vec<Got>, Vec<Chunk>, Vec<Chunk>),
}

struct Library {
    blocks: Vec<(Root, Vec<u8>)>,
    columns: HashMap<(Root, u64), Vec<u8>>,
    envelopes: HashMap<Root, Vec<u8>>,
}

fn files_of(folder: &str) -> Files {
    let mut files: Files = std::fs::read_dir(folder).expect("the folder").flatten().filter_map(|entry| Some((entry.file_name().to_str()?.to_string(), std::fs::read(entry.path()).ok()?))).collect();
    files.sort();
    files
}

impl Node {
    fn new(name: &str, network: &Network, genesis: &Arc<Vec<u8>>, sampled: &[u64], now: u64, files: Option<&Files>) -> Result<Node, String> {
        let folder = format!("{}/sw-beacon-chain-{}-{name}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).expect("a folder");
        for (name, bytes) in files.into_iter().flatten() {
            std::fs::write(format!("{folder}/{name}"), bytes).expect("a file");
        }
        let (events, _) = channel();
        let mut node = Node {
            network: network.clone(),
            genesis: Arc::clone(genesis),
            folder,
            clock: Arc::new(AtomicU64::new(now)),
            words: Arc::new(Mutex::new(Vec::new())),
            events,
            runner: None,
            hub: None,
            ticket: 0,
            serial: 0,
            sampled: sampled.to_vec(),
            errands: None,
            may_lose: 0,
            anchor: (0, [0; 32]),
        };
        node.start(files.is_none())?;
        Ok(node)
    }

    fn start(&mut self, first: bool) -> Result<(), String> {
        let mut disk = Disk::open(&self.folder, &self.network, CHAIN)?;
        disk.clock = Clock::held(&self.clock);
        if let Some(hub) = &self.hub {
            disk.show_to(Arc::clone(hub));
        }
        let anchor = match disk.newest_state(1) {
            Some(anchor) => anchor,
            None => anchor::read(&self.network, &self.genesis, 1).map_err(|fault| format!("the first state: {fault:?}"))?,
        };
        if first {
            disk.begin(anchor.slot + 1)?;
        }
        self.anchor = (anchor.slot, anchor.root);
        let (events, arrivals) = channel();
        let words = Arc::clone(&self.words);
        let tell = Box::new(move |word| words.lock().expect("the words").push(word));
        let mut runner = Runner::alone(anchor, &self.network, disk, &[7; 32], (events.clone(), arrivals), tell, None)?;
        if first {
            runner.keep_start()?;
        }
        runner.replay()?;
        runner.standing()?;
        if !self.sampled.is_empty() {
            let (errands, kept) = channel();
            runner.join(&self.sampled, self.sampled[..self.sampled.len() / 2].to_vec(), errands);
            self.errands = Some(kept);
        }
        self.events = events;
        self.runner = Some(runner);
        self.settle();
        Ok(())
    }

    fn stop(&mut self) {
        let _ = self.events.send(Event::Stop);
        let mut runner = self.runner.take().expect("a runner");
        while runner.pass(false).expect("the runner stops") != Pass::Stopped {}
    }

    fn settle_seen(&mut self, seen: &mut dyn FnMut(&str, u64, bool)) {
        loop {
            let runner = self.runner.as_mut().expect("a runner");
            let idle = runner.pass(false).expect("the runner goes on") == Pass::Idle;
            assert!(runner.times_lost() <= self.may_lose, "the chain thread lost its way and began again");
            seen(&self.folder, self.clock.load(Ordering::Relaxed), idle);
            if idle {
                break;
            }
        }
    }

    fn settle(&mut self) {
        self.settle_seen(&mut |_, _, _| {});
    }

    fn at(&mut self, slot: u64, into_ms: u64) {
        self.clock.store(self.network.slot_start_ms(slot) + into_ms, Ordering::Relaxed);
        self.settle();
    }

    fn send(&mut self, event: Event) {
        self.events.send(event).expect("the runner listens");
        self.settle();
    }

    fn event_of(&mut self, deed: &Deed) -> Option<Event> {
        match deed {
            Deed::At(now) => {
                self.clock.store(*now, Ordering::Relaxed);
                None
            }
            Deed::Heard(kind, bytes) => {
                self.ticket += 1;
                let gloas = self.network.fork_of_slot(self.network.slot_at(self.clock.load(Ordering::Relaxed))) == beacon::Fork::Gloas;
                Some(Event::Heard(Heard { ticket: self.ticket, kind: *kind, gloas, bytes: bytes.clone() }))
            }
            Deed::Block(bytes) => Some(Event::Block(bytes.clone())),
            Deed::Asked(root, bytes) => Some(Event::AskedBlock { conn: PEER, root: *root, bytes: bytes.clone() }),
            Deed::Envelope(bytes) => Some(Event::Envelope { conn: PEER, root: beaconstate::bytes::root_at(bytes, ENVELOPE_ROOT_AT), bytes: bytes.clone() }),
            Deed::Segment(blocks, columns, envelopes) => {
                self.serial += 1;
                let start = blocks.first().map_or(0, |block| block.slot);
                let count = blocks.last().map_or(0, |block| block.slot + 1 - start);
                let bytes = blocks.iter().map(|block| block.bytes.len()).sum();
                let segment = Segment { serial: self.serial, start, count, blocks: blocks.clone(), columns: columns.clone(), envelopes: envelopes.clone(), blocks_from: Vec::new(), columns_from: Vec::new(), envelopes_from: Vec::new(), bytes };
                Some(Event::Segment(Box::new(segment)))
            }
        }
    }

    fn act_seen(&mut self, deed: &Deed, seen: &mut dyn FnMut(&str, u64, bool)) {
        if let Some(event) = self.event_of(deed) {
            self.events.send(event).expect("the runner listens");
        }
        self.settle_seen(seen);
    }

    fn act(&mut self, deed: &Deed) {
        self.act_seen(deed, &mut |_, _, _| {});
    }

    fn head(&mut self) -> Head {
        self.runner.as_mut().expect("a runner").standing().expect("a head").0
    }

    fn sight(&mut self) -> Sight {
        let head = self.head();
        (head.node.root, head.node.status, head.justified, head.finalized)
    }

    fn said(&mut self) -> Vec<Word> {
        std::mem::take(&mut *self.words.lock().expect("the words"))
    }

    fn asked(&mut self) -> Vec<Root> {
        self.said().into_iter().filter_map(|word| if let Word::Ask(root) = word { Some(root) } else { None }).collect()
    }

    fn help(&mut self, library: &Library) -> bool {
        let mut helped = false;
        let mut kept = Vec::new();
        for word in self.said() {
            match word {
                Word::Ask(root) => {
                    if let Some((_, bytes)) = library.blocks.iter().find(|(held, _)| *held == root) {
                        self.act(&Deed::Asked(root, bytes.clone()));
                        helped = true;
                    }
                }
                Word::AskPayload(root) => {
                    if let Some(bytes) = library.envelopes.get(&root) {
                        self.act(&Deed::Envelope(bytes.clone()));
                        helped = true;
                    }
                }
                Word::AskColumns(root, columns) => {
                    for index in columns {
                        if let Some(bytes) = library.columns.get(&(root, index)) {
                            self.act(&Deed::Heard(Topic::Column(index), bytes.clone()));
                            helped = true;
                        }
                    }
                }
                other => kept.push(other),
            }
        }
        self.words.lock().expect("the words").splice(0..0, kept);
        helped
    }

    fn finish(&mut self, library: &Library, end: u64) -> Sight {
        self.clock.fetch_max(end, Ordering::Relaxed);
        self.settle();
        for (root, bytes) in &library.blocks {
            self.act(&Deed::Block(bytes.clone()));
            if let Some(envelope) = library.envelopes.get(root) {
                self.act(&Deed::Envelope(envelope.clone()));
            }
        }
        for _ in 0..8 {
            self.clock.fetch_add(2_000, Ordering::Relaxed);
            self.settle();
            while self.help(library) {}
        }
        self.sight()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

struct Bench {
    maker: Maker,
    node: Node,
}

impl Bench {
    fn new(name: &str, setup: &Setup) -> Bench {
        Bench::sampling(name, setup, &[])
    }

    fn sampling(name: &str, setup: &Setup, sampled: &[u64]) -> Bench {
        let maker = Maker::new(setup).expect("a maker");
        let node = Node::new(name, &maker.network, &Arc::new(maker.genesis().to_vec()), sampled, maker.slot_ms(0), None).expect("a node");
        Bench { maker, node }
    }

    fn start(&mut self, first: bool) {
        self.node.start(first).expect("the node starts");
    }

    fn stop(&mut self) {
        self.node.stop();
    }

    fn at(&mut self, slot: u64, into_ms: u64) {
        self.node.at(slot, into_ms);
    }

    fn send(&mut self, event: Event) {
        self.node.send(event);
    }

    fn head(&mut self) -> Head {
        self.node.head()
    }

    fn said(&mut self) -> Vec<Word> {
        self.node.said()
    }

    fn asked(&mut self) -> Vec<Root> {
        self.node.asked()
    }

    fn column(&mut self, root: &Root, index: u64) -> u64 {
        let bytes = self.maker.sidecar(root, index as usize).expect("a sidecar");
        self.node.act(&Deed::Heard(Topic::Column(index), bytes));
        self.node.ticket
    }

    fn gossip(&mut self, root: &Root) -> u64 {
        let bytes = self.maker.signed(root).to_vec();
        self.node.act(&Deed::Heard(Topic::Block, bytes));
        self.node.ticket
    }

    fn give(&mut self, root: &Root) {
        let bytes = self.maker.signed(root).to_vec();
        self.node.act(&Deed::Block(bytes));
    }

    fn got(&self, root: &Root) -> Got {
        let made = self.maker.get(root).expect("a made block");
        let digest = self.maker.network.digest_at(made.slot / self.maker.network.preset.slots_per_epoch);
        Got { slot: made.slot, root: made.root, parent: made.parent, digest, bytes: made.signed.clone() }
    }

    fn chunks(&self, blocks: &[Got], columns: &[u64]) -> Vec<Chunk> {
        let mut chunks = Vec::new();
        for block in blocks {
            if self.maker.get(&block.root).is_some_and(|made| !made.blobs.is_empty()) {
                for index in columns {
                    chunks.push(Chunk { code: 0, digest: block.digest, plain: self.maker.sidecar(&block.root, *index as usize).expect("a sidecar") });
                }
            }
        }
        chunks
    }

    fn range_with(&mut self, roots: &[Root], columns: &[u64]) -> u64 {
        let blocks: Vec<Got> = roots.iter().map(|root| self.got(root)).collect();
        let chunks = self.chunks(&blocks, columns);
        self.node.act(&Deed::Segment(blocks, chunks, Vec::new()));
        self.node.serial
    }

    fn range_of(&mut self, blocks: Vec<Got>) -> u64 {
        self.node.act(&Deed::Segment(blocks, Vec::new(), Vec::new()));
        self.node.serial
    }

    fn payload(&mut self, root: &Root) -> u64 {
        let bytes = self.maker.envelope(root).to_vec();
        self.node.act(&Deed::Heard(Topic::Payload, bytes));
        self.node.ticket
    }

    fn range_with_payloads(&mut self, roots: &[Root], payloads: &[Root]) -> u64 {
        let blocks: Vec<Got> = roots.iter().map(|root| self.got(root)).collect();
        let envelopes = payloads.iter().map(|root| Chunk { code: 0, digest: self.got(root).digest, plain: self.maker.envelope(root).to_vec() }).collect();
        self.node.act(&Deed::Segment(blocks, Vec::new(), envelopes));
        self.node.serial
    }

    fn range(&mut self, roots: &[Root]) -> u64 {
        self.range_with(roots, &[])
    }

    fn with_blobs(&mut self, from: &Root, slots: std::ops::RangeInclusive<u64>, blobs: &[usize]) -> Vec<Root> {
        let mut out = Vec::new();
        let mut head = *from;
        for slot in slots {
            let mut with = With::new();
            with.blobs = blobs[..(slot as usize % (blobs.len() + 1))].to_vec();
            head = self.maker.block(&head, slot, &with).expect("a block");
            out.push(head);
        }
        out
    }

    fn chain(&mut self, from: &Root, slots: std::ops::RangeInclusive<u64>, who: &Who) -> Vec<Root> {
        let mut out = Vec::new();
        let mut head = *from;
        for slot in slots {
            head = self.maker.extend(&head, slot, who).expect("a block");
            out.push(head);
        }
        out
    }

    fn library(&self, roots: &[Root]) -> Library {
        let mut blocks: Vec<(u64, Root, Vec<u8>)> = roots.iter().map(|root| (self.maker.slot_of(root).unwrap_or(0), *root, self.maker.signed(root).to_vec())).collect();
        blocks.sort();
        let mut columns = HashMap::default();
        for root in roots {
            if self.maker.get(root).is_some_and(|made| !made.blobs.is_empty()) {
                for index in &self.node.sampled {
                    columns.insert((*root, *index), self.maker.sidecar(root, *index as usize).expect("a sidecar"));
                }
            }
        }
        let envelopes = roots.iter().filter(|root| !self.maker.envelope(root).is_empty()).map(|root| (*root, self.maker.envelope(root).to_vec())).collect();
        Library { blocks: blocks.into_iter().map(|(_, root, bytes)| (root, bytes)).collect(), columns, envelopes }
    }
}

fn verdict_of(words: &[Word], ticket: u64) -> Option<Ruling> {
    words.iter().find_map(|word| match word {
        Word::Verdict(of, ruling) if *of == ticket => Some(*ruling),
        _ => None,
    })
}

fn judged(words: &[Word], serial: u64) -> Option<Judgement> {
    words.iter().find_map(|word| match word {
        Word::Judged(of, judgement) if *of == serial => Some(*judgement),
        _ => None,
    })
}

#[test]
fn blocks_heard_in_order_become_the_head_and_the_chain_finalizes() {
    let mut bench = Bench::new("in-order", &Setup::minimal(64));
    let mut head = bench.maker.genesis_root();
    for slot in 1..=40 {
        if slot % 9 == 4 {
            bench.at(slot, 500);
            continue;
        }
        head = bench.maker.extend(&head, slot, &Who::All).expect("a block");
        bench.at(slot, 500);
        let ticket = bench.gossip(&head);
        assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept), "slot {slot}");
        assert_eq!(bench.head().node.root, head, "slot {slot}");
    }
    let standing = bench.head();
    assert_eq!((standing.slot, standing.node.root), (39, head));
    assert!(standing.finalized.epoch >= 2 && standing.justified.epoch > standing.finalized.epoch, "{standing:?}");
    assert_eq!(bench.maker.slot_of(&standing.finalized.root), Some(standing.finalized.epoch * 8));
}

#[test]
fn blocks_given_backwards_wait_for_their_parents_and_each_missing_parent_is_asked_for() {
    let mut bench = Bench::new("backwards", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=12, &Who::All);
    bench.at(12, 500);
    drop(bench.said());
    for at in (1..made.len()).rev() {
        bench.give(&made[at]);
        assert_eq!(bench.asked(), vec![made[at - 1]], "block {at}");
        assert_eq!(bench.head().node.root, bench.maker.genesis_root());
    }
    bench.give(&made[0]);
    assert_eq!(bench.head().node.root, made[11]);
    assert!(bench.asked().is_empty());
}

#[test]
fn a_block_heard_ahead_of_a_range_is_admitted_when_the_range_reaches_it() {
    let mut bench = Bench::new("range-and-gossip", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=24, &Who::All);
    bench.at(24, 500);
    let first = bench.range(&made[..8]);
    assert_eq!(judged(&bench.said(), first), Some(Judgement::Good));
    assert_eq!(bench.head().node.root, made[7]);
    let ticket = bench.gossip(&made[23]);
    let words = bench.said();
    assert_ne!(verdict_of(&words, ticket), Some(Ruling::Reject));
    bench.give(&made[22]);
    assert_eq!(bench.head().node.root, made[7]);
    let second = bench.range(&made[8..16]);
    let third = bench.range(&made[16..22]);
    let words = bench.said();
    assert_eq!((judged(&words, second), judged(&words, third)), (Some(Judgement::Good), Some(Judgement::Good)));
    assert_eq!(bench.head().node.root, made[23]);
}

#[test]
fn a_bad_block_in_the_middle_of_a_range_condemns_the_range_and_what_follows_it() {
    let mut bench = Bench::new("bad-piece", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=20, &Who::All);
    bench.at(20, 500);
    let mut blocks: Vec<Got> = made[..10].iter().map(|root| bench.got(root)).collect();
    let length = blocks[5].bytes.len();
    blocks[5].bytes[length - 9] ^= 1;
    let bad = bench.range_of(blocks);
    let after = bench.range(&made[10..20]);
    let words = bench.said();
    assert_eq!(judged(&words, bad), Some(Judgement::Bad(Part::Blocks)));
    assert_eq!(judged(&words, after), None);
    assert_eq!(bench.head().node.root, made[4]);
    bench.send(Event::SegmentsFrom(bench.node.serial + 1));
    let again = bench.range(&made[5..10]);
    let rest = bench.range(&made[10..20]);
    let words = bench.said();
    assert_eq!((judged(&words, again), judged(&words, rest)), (Some(Judgement::Good), Some(Judgement::Good)));
    assert_eq!(bench.head().node.root, made[19]);
}

#[test]
fn a_restart_from_the_folder_ends_at_the_same_head() {
    let mut bench = Bench::new("restart", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=30, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let before = bench.head();
    assert_eq!(before.node.root, made[29]);
    bench.stop();
    bench.start(false);
    let after = bench.head();
    assert_eq!((after.node.root, after.justified, after.finalized), (before.node.root, before.justified, before.finalized));
}

const SAMPLED: [u64; 4] = [3, 64, 100, 127];

fn asked_columns(words: &[Word]) -> Vec<(Root, Vec<u64>)> {
    words.iter().filter_map(|word| if let Word::AskColumns(root, columns) = word { Some((*root, columns.clone())) } else { None }).collect()
}

#[test]
fn a_block_waits_for_the_columns_it_samples_and_asks_for_them_when_they_are_late() {
    let mut bench = Bench::sampling("block-first", &Setup::minimal(64), &SAMPLED);
    let made = bench.with_blobs(&bench.maker.genesis_root(), 1..=2, &[0, 1, 2]);
    bench.at(1, 500);
    let ticket = bench.gossip(&made[0]);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, bench.maker.genesis_root());
    bench.at(1, 2_100);
    assert_eq!(asked_columns(&bench.said()), vec![(made[0], SAMPLED.to_vec())]);
    for index in [64, 3, 5, 127] {
        let ticket = bench.column(&made[0], index);
        assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept), "column {index}");
        assert_eq!(bench.head().node.root, bench.maker.genesis_root());
    }
    bench.column(&made[0], 100);
    assert_eq!(bench.head().node.root, made[0]);
    bench.at(2, 9_000);
    assert!(asked_columns(&bench.said()).is_empty());
}

struct Kept(Vec<(Root, Vec<u8>)>);

impl crate::beacon_api::Library for Kept {
    fn fetch(&self, _slot: u64, wanted: &[Root]) -> Answer {
        let found: Vec<Vec<u8>> = wanted.iter().filter_map(|hash| self.0.iter().find(|(name, _)| name == hash)).map(|(_, blob)| blob.clone()).collect();
        if found.len() == wanted.len() { Answer::Blobs(found) } else { Answer::Failed(String::from("no peer has them")) }
    }

    fn is_final(&self, _slot: u64) -> bool {
        false
    }
}

#[test]
fn the_blobs_of_a_block_are_asked_for_by_the_commitments_in_it() {
    let mut bench = Bench::sampling("api-blobs", &Setup::minimal(64), &SAMPLED);
    let made = bench.with_blobs(&bench.maker.genesis_root(), 1..=3, &[0, 1]);
    bench.stop();
    let hub = Arc::new(Hub::new(&bench.maker.network, "minimal", CHAIN, &bench.node.folder, false).expect("a hub"));
    bench.node.hub = Some(Arc::clone(&hub));
    bench.start(false);
    let shelf = Arc::new(OnceLock::new());
    let api = Api::new(hub, Arc::clone(&shelf));
    let ask = |path: String, query: &str, accept: &str| {
        let reply = api.answer(&Ask { post: false, path: path.as_bytes(), query: query.as_bytes(), accept: Some(accept.as_bytes()), kind: None, version: None, body: &[] });
        let Body::Whole(body) = reply.body else { panic!("a whole body") };
        (reply.status, body)
    };
    let (json, bytes) = ("application/json", "application/octet-stream");
    for (slot, root) in [(1, &made[0]), (2, &made[1])] {
        bench.at(slot, 500);
        bench.gossip(root);
        for index in SAMPLED {
            bench.column(root, index);
        }
        assert_eq!(bench.head().node.root, *root);
    }
    let blobs: Vec<(Root, Vec<u8>)> = [0, 1].iter().map(|number| beaconmaker::blobs::blob(*number).expect("a blob")).map(|blob| (beacon::columns::versioned_hashes(&blob.commitment)[0], blob.cells[..131_072].to_vec())).collect();
    let name = |hash: &Root| hash.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let _ = shelf.set(Shelf { store: None, library: Box::new(Kept(blobs.clone())) });
    assert!(ask(String::from("/eth/v1/beacon/blobs/head"), "", bytes) == (200, [blobs[0].1.clone(), blobs[1].1.clone()].concat()));
    assert!(ask(String::from("/eth/v1/beacon/blobs/1"), "", bytes) == (200, blobs[0].1.clone()));
    let both = format!("versioned_hashes=0x{}&versioned_hashes=0x{}", name(&blobs[1].0), name(&blobs[0].0));
    let (status, reply) = ask(String::from("/eth/v1/beacon/blobs/2"), &both, json);
    assert_eq!(status, 200);
    assert!(l1rpc::decode_blobs(&reply).ok() == Some(vec![blobs[0].1.clone(), blobs[1].1.clone()]));
    let one = format!("versioned_hashes=0x{}", name(&blobs[1].0));
    assert!(ask(format!("/eth/v1/beacon/blobs/0x{}", name(&made[1])), &one, bytes) == (200, blobs[1].1.clone()));
    assert_eq!(ask(String::from("/eth/v1/beacon/blobs/1"), &format!("versioned_hashes=0x{}", "11".repeat(32)), bytes), (200, Vec::new()));
    assert_eq!(ask(String::from("/eth/v1/beacon/blobs/1"), "versioned_hashes=0x12", json).0, 400);
    assert_eq!(ask(String::from("/eth/v1/beacon/blobs/3"), "", json).0, 404);
    let bare = Api::new(Arc::clone(&api.hub), Arc::new(OnceLock::from(Shelf { store: None, library: Box::new(Kept(Vec::new())) })));
    assert_eq!(bare.answer(&Ask { post: false, path: b"/eth/v1/beacon/blobs/1", query: b"", accept: None, kind: None, version: None, body: &[] }).status, 503);
}

#[test]
fn columns_that_come_before_their_block_let_it_in_at_once() {
    let mut bench = Bench::sampling("columns-first", &Setup::minimal(64), &SAMPLED);
    let made = bench.with_blobs(&bench.maker.genesis_root(), 1..=3, &[0, 1, 2]);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        for index in SAMPLED {
            let ticket = bench.column(root, index);
            assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept), "column {index} of block {at}");
        }
        let again = bench.column(root, 64);
        assert_eq!(verdict_of(&bench.said(), again), Some(Ruling::Ignore));
        bench.gossip(root);
        assert_eq!(bench.head().node.root, *root, "block {at}");
    }
}

#[test]
fn a_block_that_waits_for_its_columns_is_admitted_when_a_range_brings_them() {
    let mut bench = Bench::sampling("range-brings-columns", &Setup::minimal(64), &SAMPLED);
    let made = bench.with_blobs(&bench.maker.genesis_root(), 1..=6, &[0, 1]);
    bench.at(6, 500);
    for root in &made[..3] {
        bench.give(root);
    }
    assert_eq!(bench.head().node.root, bench.maker.genesis_root());
    let serial = bench.range_with(&made[..3], &SAMPLED);
    assert_eq!(judged(&bench.said(), serial), Some(Judgement::Good));
    assert_eq!(bench.head().node.root, made[2]);
    let lacking = bench.range_with(&made[3..5], &SAMPLED[..2]);
    assert_eq!(judged(&bench.said(), lacking), Some(Judgement::Bad(Part::Columns)));
    bench.send(Event::SegmentsFrom(bench.node.serial + 1));
    for index in &SAMPLED[2..] {
        bench.column(&made[3], *index);
        bench.column(&made[4], *index);
    }
    assert_eq!(bench.head().node.root, made[3]);
    let last = bench.range_with(&made[4..], &SAMPLED);
    assert_eq!(judged(&bench.said(), last), Some(Judgement::Good));
    assert_eq!(bench.head().node.root, made[5]);
}

#[test]
fn a_column_with_a_changed_cell_is_rejected_and_does_not_count() {
    let mut bench = Bench::sampling("bad-column", &Setup::minimal(64), &SAMPLED);
    let made = bench.with_blobs(&bench.maker.genesis_root(), 1..=1, &[0, 1]);
    bench.at(1, 500);
    bench.gossip(&made[0]);
    for index in &SAMPLED[..3] {
        bench.column(&made[0], *index);
    }
    let mut bent = bench.maker.sidecar(&made[0], 127).expect("a sidecar");
    let last = bent.len() - 200;
    bent[last] ^= 1;
    bench.node.act(&Deed::Heard(Topic::Column(127), bent));
    let ticket = bench.node.ticket;
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Reject));
    assert_eq!(bench.head().node.root, bench.maker.genesis_root());
    let ticket = bench.column(&made[0], 127);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, made[0]);
}

fn heads(words: &[Word]) -> Vec<Root> {
    words.iter().filter_map(|word| if let Word::Head(head, _) = word { Some(head.node.root) } else { None }).collect()
}

#[test]
fn a_verdict_of_invalid_several_blocks_later_takes_the_head_back_to_the_last_valid_block() {
    let mut bench = Bench::new("invalid", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=10, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let hash = |bench: &Bench, at: usize| bench.maker.get(&made[at]).expect("a made block").hash;
    assert!(bench.head().optimistic);
    bench.send(Event::Judged(hash(&bench, 5), Verdict::Valid));
    assert_eq!((bench.head().node.root, bench.head().optimistic), (made[9], true));
    bench.send(Event::Judged(hash(&bench, 8), Verdict::Invalid(Some(hash(&bench, 5)))));
    let standing = bench.head();
    assert_eq!((standing.node.root, standing.optimistic), (made[5], false));
    let child = bench.maker.extend(&made[9], 11, &Who::All).expect("a block");
    bench.at(11, 500);
    let ticket = bench.gossip(&child);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Reject));
    bench.give(&made[7]);
    assert_eq!(bench.head().node.root, made[5]);
    let next = bench.maker.extend(&made[5], 12, &Who::All).expect("a block");
    bench.at(12, 500);
    let ticket = bench.gossip(&next);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, next);
}

#[test]
fn a_verdict_of_invalid_without_a_last_valid_block_drops_that_block_and_its_children_only() {
    let mut bench = Bench::new("invalid-alone", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=10, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let hash = bench.maker.get(&made[7]).expect("a made block").hash;
    bench.send(Event::Judged(hash, Verdict::Invalid(None)));
    assert_eq!(bench.head().node.root, made[6]);
    let hash = bench.maker.get(&made[6]).expect("a made block").hash;
    bench.send(Event::Judged(hash, Verdict::Valid));
    let standing = bench.head();
    assert_eq!((standing.node.root, standing.optimistic), (made[6], false));
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    ByRoot,
    ByGossip,
    ByRange,
}

fn reorg(depth: u64, way: Way) {
    let mut bench = Bench::new(&format!("reorg-{depth}-{way:?}"), &Setup::minimal(64));
    let (few, many) = (Who::Below(16), Who::From(16));
    let common = bench.chain(&bench.maker.genesis_root(), 1..=5, &Who::All);
    let first = bench.chain(&common[4], 6..=5 + depth, &few);
    for (at, root) in common.iter().chain(first.iter()).enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    assert_eq!(bench.head().node.root, first[depth as usize - 1], "depth {depth} {way:?}");
    let from = if way == Way::ByGossip { 6 + depth } else { 6 };
    let second = bench.chain(&common[4], from..=from + depth + 1, &many);
    drop(bench.said());
    match way {
        Way::ByRoot => {
            bench.at(from + depth + 1, 500);
            for root in &second {
                bench.give(root);
            }
        }
        Way::ByGossip => {
            let library = bench.library(&second);
            let mut tickets = Vec::new();
            for (at, root) in second.iter().enumerate() {
                bench.at(from + at as u64, 500);
                tickets.push(bench.gossip(root));
                while bench.node.help(&library) {}
            }
            let words = bench.node.words.lock().expect("the words");
            let ignored = tickets.iter().filter(|ticket| verdict_of(&words, **ticket) == Some(Ruling::Ignore)).count();
            let accepted = tickets.iter().filter(|ticket| verdict_of(&words, **ticket) == Some(Ruling::Accept)).count();
            assert!(ignored <= (depth >= 13) as usize && ignored + accepted == second.len(), "depth {depth}: {ignored} ignored, {accepted} accepted of {}", second.len());
        }
        Way::ByRange => {
            bench.at(from + depth + 1, 500);
            let serial = bench.range(&second);
            assert_eq!(judged(&bench.node.words.lock().expect("the words"), serial), Some(Judgement::Good), "depth {depth}");
        }
    }
    let seen = heads(&bench.said());
    assert_eq!(bench.head().node.root, second[depth as usize + 1], "depth {depth} {way:?}");
    let crossings = seen.windows(2).filter(|pair| second.contains(&pair[0]) != second.contains(&pair[1])).count();
    assert!(seen.iter().all(|root| first.contains(root) || second.contains(root)), "depth {depth} {way:?}");
    if way != Way::ByGossip {
        assert_eq!(second.contains(&seen[0]) as usize + crossings, 1, "depth {depth} {way:?}: {} heads", seen.len());
    }
}

const DEPTHS: [u64; 8] = [1, 2, 3, 5, 8, 13, 24, 40];

#[test]
fn a_heavier_branch_given_by_root_takes_the_head_at_every_depth() {
    for depth in DEPTHS {
        reorg(depth, Way::ByRoot);
    }
}

#[test]
fn a_heavier_branch_heard_in_later_slots_takes_the_head_at_every_depth() {
    for depth in DEPTHS {
        reorg(depth, Way::ByGossip);
    }
}

#[test]
fn a_heavier_branch_brought_by_a_range_takes_the_head_at_every_depth() {
    for depth in DEPTHS {
        reorg(depth, Way::ByRange);
    }
}

#[test]
fn the_second_block_of_a_proposer_in_a_slot_is_not_passed_on_but_can_become_the_head() {
    let mut bench = Bench::new("two-blocks", &Setup::minimal(64));
    let common = bench.chain(&bench.maker.genesis_root(), 1..=3, &Who::All);
    let first = bench.maker.block(&common[2], 4, &With::tagged(1)).expect("a block");
    let second = bench.maker.block(&common[2], 4, &With::tagged(2)).expect("a block");
    for (at, root) in common.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    bench.at(4, 500);
    let (one, two) = (bench.gossip(&first), bench.gossip(&second));
    let words = bench.said();
    assert_eq!((verdict_of(&words, one), verdict_of(&words, two)), (Some(Ruling::Accept), Some(Ruling::Ignore)));
    assert_eq!(bench.head().node.root, first);
    bench.give(&second);
    assert_eq!(bench.head().node.root, first);
    let child = bench.maker.extend(&second, 5, &Who::All).expect("a block");
    bench.at(5, 500);
    let ticket = bench.gossip(&child);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, child);
    let mut with = With::new();
    with.proposer_slashings.push(bench.maker.proposer_slashing(&first, &second).expect("two headers"));
    let slashing = bench.maker.block(&child, 6, &with).expect("a block with the slashing");
    bench.at(6, 500);
    let ticket = bench.gossip(&slashing);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, slashing);
}

#[test]
fn nothing_is_final_while_too_few_vote_and_finality_then_passes_a_dead_branch() {
    let mut bench = Bench::sampling("no-finality", &Setup::minimal(64), &SAMPLED);
    let (most, rest) = (Who::Below(38), Who::From(38));
    let mut main = bench.chain(&bench.maker.genesis_root(), 1..=48, &most);
    let dead = bench.chain(&main[19], 21..=26, &rest);
    for (at, root) in main.clone().iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
        if at >= 27 && at < 33 {
            bench.give(&dead[at - 27]);
        }
        let standing = bench.head();
        assert_eq!((standing.node.root, standing.justified.epoch, standing.finalized.epoch), (*root, 0, 0), "slot {}", at + 1);
    }
    main.extend(bench.chain(&main[47].clone(), 49..=88, &Who::All));
    for (at, root) in main.iter().enumerate().skip(48) {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let standing = bench.head();
    assert_eq!(standing.node.root, main[87]);
    assert!(standing.finalized.epoch >= 8, "{standing:?}");
    let late = bench.maker.extend(&dead[5], 89, &rest).expect("a block");
    bench.at(89, 500);
    drop(bench.said());
    let ticket = bench.gossip(&late);
    let words = bench.said();
    assert!(verdict_of(&words, ticket) != Some(Ruling::Accept) && bench.asked().is_empty());
    assert_eq!(bench.head().node.root, main[87]);
    bench.node.ticket += 1;
    let ticket = bench.node.ticket;
    bench.send(Event::Question(ticket, Asked::BlocksByRange { start: 1, count: 64 }));
    let served = match bench.node.errands.as_ref().expect("the errands").try_recv() {
        Ok(Errand::Open(of, places)) if of == ticket => places.iter().map(|place| place.root).collect::<Vec<Root>>(),
        _ => panic!("no answer to the question"),
    };
    assert_eq!(served, main[..64].to_vec());
    let before = bench.head();
    bench.stop();
    bench.start(false);
    let after = bench.head();
    assert_eq!((after.node.root, after.justified, after.finalized), (before.node.root, before.justified, before.finalized));
}

fn started_below_its_head(name: &str, again: bool, quiet: u64) {
    let mut bench = Bench::sampling(name, &Setup::minimal(64), &SAMPLED);
    let main = bench.chain(&bench.maker.genesis_root(), 1..=127, &Who::All);
    for (at, root) in main.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let lost = bench.maker.extend(&main[126], 128, &Who::All).expect("a block");
    bench.at(128, 500);
    bench.gossip(&lost);
    assert_eq!(bench.head().node.root, lost);
    bench.at(128, bench.maker.network.slot_ms * 2 / 3 + 10);
    let states: Vec<u64> = files_of(&bench.node.folder).iter().filter_map(|(name, _)| name.strip_prefix("state-")?.strip_suffix(".state")?.parse().ok()).collect();
    assert!(states.contains(&128), "the state of the first slot of epoch 16 is not saved: {states:?}");
    if again {
        bench.stop();
        bench.start(false);
        assert_eq!(bench.head().node.root, lost);
    }
    let mut won = bench.chain(&main[126], 129..=128 + quiet, &Who::Below(38));
    let last = *won.last().unwrap_or(&main[126]);
    won.extend(bench.chain(&last, 129 + quiet..=168 + quiet, &Who::All));
    for (at, root) in won.iter().enumerate() {
        bench.at(at as u64 + 129, 500);
        bench.gossip(root);
    }
    let before = bench.head();
    assert_eq!(before.node.root, won[won.len() - 1]);
    assert!(before.finalized.epoch > 16, "{before:?}");
    bench.stop();
    bench.start(false);
    let after = bench.head();
    assert!(bench.node.anchor.1 != lost, "the node began again from the state of a block that lost");
    assert_eq!((after.node.root, after.justified, after.finalized), (before.node.root, before.justified, before.finalized));
    assert_eq!(bench.node.runner.as_ref().expect("a runner").times_lost(), 0);
    bench.stop();
    let disk = Disk::open(&bench.node.folder, &bench.node.network, CHAIN).expect("the folder opens");
    assert_eq!(disk.leads_to(&before.finalized.root, 128, &lost), Some(false));
    assert_eq!(disk.leads_to(&before.finalized.root, 127, &main[126]), Some(true));
    assert_eq!(disk.leads_to(&before.finalized.root, 60, &main[59]), Some(true));
    assert_eq!(disk.leads_to(&before.finalized.root, 60, &main[60]), Some(false));
    assert_eq!(disk.leads_to(&[9; 32], 127, &main[126]), None);
    drop(disk);
    bench.start(false);
}

#[test]
fn a_saved_state_of_a_block_that_lost_is_not_where_the_node_begins_again() {
    started_below_its_head("lost-state", false, 0);
    started_below_its_head("lost-state-again", true, 0);
    started_below_its_head("lost-state-far", false, 72);
    started_below_its_head("lost-state-far-again", true, 72);
}

fn tale(bench: &mut Bench, slots: u64) -> (Vec<Deed>, Library) {
    let (most, rest) = (Who::Below(52), Who::From(52));
    let mut deeds = Vec::new();
    let mut all = Vec::new();
    let mut head = bench.maker.genesis_root();
    let mut before = head;
    let mut late: Option<Root> = None;
    let mut ranged: Vec<Root> = Vec::new();
    let mut side: Option<Root> = None;
    let gloas = bench.maker.setup.gloas_epoch == 0;
    let mut withheld: Vec<Root> = Vec::new();
    let mut unused: Vec<Root> = Vec::new();
    for slot in 1..=slots {
        deeds.push(Deed::At(bench.maker.slot_ms(slot) + 500));
        if slot % 11 != 9 {
            let mut with = if withheld.contains(&head) || unused.contains(&head) { bench.maker.honest_without_payload(&head, slot, &most) } else { bench.maker.honest(&head, slot, &most) }.expect("votes");
            if slot % 3 == 1 && !gloas {
                with.blobs = vec![0, 1][..1 + slot as usize % 2].to_vec();
            }
            let block = bench.maker.block(&head, slot, &with).expect("a block");
            let envelope = bench.maker.envelope(&block).to_vec();
            if gloas && slot == 13 {
                withheld.push(block);
            }
            if gloas && slot == 27 {
                unused.push(block);
            }
            let columns = if with.blobs.is_empty() { Vec::new() } else { SAMPLED.to_vec() };
            all.push(block);
            if (33..=36).contains(&slot) {
                ranged.push(block);
                if slot == 36 {
                    let blocks: Vec<Got> = ranged.iter().map(|root| bench.got(root)).collect();
                    let chunks = bench.chunks(&blocks, &SAMPLED);
                    let envelopes = blocks.iter().filter(|_| gloas).map(|got| Chunk { code: 0, digest: got.digest, plain: bench.maker.envelope(&got.root).to_vec() }).collect();
                    deeds.push(Deed::Segment(blocks, chunks, envelopes));
                }
            } else if slot == 6 || slot == 22 {
                late = Some(block);
            } else {
                for index in &columns[..columns.len() / 2] {
                    deeds.push(Deed::Heard(Topic::Column(*index), bench.maker.sidecar(&block, *index as usize).expect("a sidecar")));
                }
                if gloas && slot % 5 == 2 && !withheld.contains(&block) {
                    deeds.push(Deed::Heard(Topic::Payload, envelope.clone()));
                }
                deeds.push(Deed::Heard(Topic::Block, bench.maker.signed(&block).to_vec()));
                if gloas && slot % 5 != 2 && !withheld.contains(&block) {
                    deeds.push(Deed::Heard(Topic::Payload, envelope.clone()));
                }
                if let Some(held) = late.take() {
                    deeds.push(Deed::Block(bench.maker.signed(&held).to_vec()));
                    if gloas {
                        deeds.push(Deed::Envelope(bench.maker.envelope(&held).to_vec()));
                    }
                    if bench.maker.get(&held).is_some_and(|made| !made.blobs.is_empty()) {
                        for index in SAMPLED {
                            deeds.push(Deed::Heard(Topic::Column(index), bench.maker.sidecar(&held, index as usize).expect("a sidecar")));
                        }
                    }
                }
                for index in &columns[columns.len() / 2..] {
                    deeds.push(Deed::Heard(Topic::Column(*index), bench.maker.sidecar(&block, *index as usize).expect("a sidecar")));
                }
            }
            if slot % 7 == 3 {
                let other = bench.maker.extend(&before, slot, &rest).expect("a block");
                deeds.push(Deed::Block(bench.maker.signed(&other).to_vec()));
                if gloas {
                    deeds.push(Deed::Envelope(bench.maker.envelope(&other).to_vec()));
                }
                all.push(other);
                side = Some(other);
            } else if let Some(other) = side.take() {
                let next = bench.maker.extend(&other, slot, &rest).expect("a block");
                deeds.push(Deed::Block(bench.maker.signed(&next).to_vec()));
                all.push(next);
            }
            before = head;
            head = block;
        }
        deeds.push(Deed::At(bench.maker.slot_ms(slot) + 4_100));
    }
    let mut library = bench.library(&all);
    for root in &withheld {
        library.envelopes.remove(root);
    }
    (deeds, library)
}

const SOON: usize = 16;
const PEER: u64 = 41;
const ENVELOPE_ROOT_AT: usize = 116;

struct Told {
    deeds: Vec<Deed>,
    library: Library,
    sights: Vec<Sight>,
    last: u64,
    end: Sight,
    network: Network,
    genesis: Arc<Vec<u8>>,
    start: u64,
}

fn told(name: &str, slots: u64, setup: &Setup) -> Told {
    let mut bench = Bench::sampling(&format!("{name}-tale"), setup, &SAMPLED);
    let (deeds, library) = tale(&mut bench, slots);
    let mut sights = Vec::new();
    for deed in &deeds {
        bench.node.act(deed);
        sights.push(bench.node.sight());
        for word in bench.node.said() {
            match word {
                Word::Judged(_, judgement) => assert_eq!(judgement, Judgement::Good, "deed {}", sights.len()),
                Word::Verdict(_, ruling) => assert_eq!(ruling, Ruling::Accept, "deed {}", sights.len()),
                Word::Refused(_) => panic!("deed {}: a block is refused", sights.len()),
                Word::Blame(_, why) => panic!("deed {}: a peer is blamed for {why}", sights.len()),
                _ => {}
            }
        }
    }
    let last = bench.node.clock.load(Ordering::Relaxed);
    let end = bench.node.finish(&library, last);
    assert!(end.3.epoch + 3 >= slots / 8 && end.0 == library.blocks.last().expect("blocks").0, "{end:?}");
    assert_eq!(sights.last(), Some(&end));
    Told { deeds, library, sights, last, end, network: bench.maker.network.clone(), genesis: Arc::new(bench.maker.genesis().to_vec()), start: bench.maker.slot_ms(0) }
}

impl Told {
    fn twin(&self, name: &str, files: &Files, now: u64) -> Result<Node, String> {
        Node::new(&format!("{name}-twin"), &self.network, &self.genesis, &SAMPLED, now, Some(files))
    }

    fn goes_on(&self, twin: &mut Node, at: usize, whole: bool) -> Result<(), String> {
        for next in at + 1..self.deeds.len() {
            twin.act(&self.deeds[next]);
            while twin.help(&self.library) {}
            if !whole && next >= at + SOON && twin.sight() == self.sights[next] {
                return Ok(());
            }
        }
        if twin.sight() == *self.sights.last().expect("sights") {
            return Ok(());
        }
        let ended = twin.finish(&self.library, self.last);
        if ended == self.end { Ok(()) } else { Err(format!("it ends at {ended:?}, not at {:?}", self.end)) }
    }
}

fn killed(name: &str, setup: &Setup, slots: u64, stride: u64, phase: u64) {
    let told = told(name, slots, setup);
    let mut first = Node::new(&format!("{name}-first"), &told.network, &told.genesis, &SAMPLED, told.start, None).expect("a node");
    let (mut passes, mut kills, mut boosted) = (0u64, 0u64, 0u64);
    for (at, deed) in told.deeds.iter().enumerate() {
        let mut seen = |folder: &str, now: u64, idle: bool| {
            passes += 1;
            if passes % stride != phase {
                return;
            }
            kills += 1;
            let mut twin = told.twin(name, &files_of(folder), now).unwrap_or_else(|error| panic!("deed {at} pass {passes}: {error}"));
            if idle {
                let head = twin.head();
                let slot_of = |root: &Root| told.library.blocks.iter().position(|(held, _)| held == root);
                let without_boost = matches!(told.deeds.get(at + 1), Some(Deed::At(_))) && twin.sight() == told.sights[at + 1];
                if twin.sight() != told.sights[at] && without_boost {
                    boosted += 1;
                } else {
                    assert_eq!(twin.sight(), told.sights[at], "deed {at} pass {passes}: right after the start: head slot {} {:?}, place {:?} against {:?}", head.slot, head.node.status, slot_of(&head.node.root), slot_of(&told.sights[at].0));
                }
            }
            if let Err(error) = told.goes_on(&mut twin, at, kills % 8 == 0) {
                panic!("deed {at} pass {passes}: {error}");
            }
        };
        first.act_seen(deed, &mut seen);
    }
    assert!(kills * stride + stride > passes && passes as usize >= told.deeds.len() * 3 / 2, "{kills} kills in {passes} passes");
    assert!(boosted * 100 < kills, "{boosted} of {kills} starts had another head than the node that ran on");
}

#[test]
fn a_node_killed_after_any_pass_comes_back_to_the_same_head_and_checkpoints() {
    killed("killed-even", &Setup::minimal(64), 44, 2, 0);
}

#[test]
fn a_node_killed_after_any_other_pass_comes_back_to_the_same_head_and_checkpoints() {
    killed("killed-odd", &Setup::minimal(64), 44, 2, 1);
}

#[test]
fn a_gloas_node_killed_after_any_pass_comes_back_to_the_same_head_and_checkpoints() {
    killed("gloas-killed-even", &gloas(), 44, 2, 0);
}

#[test]
fn a_gloas_node_killed_after_any_other_pass_comes_back_to_the_same_head_and_checkpoints() {
    killed("gloas-killed-odd", &gloas(), 44, 2, 1);
}

fn torn(files: &Files, name: &str, length: usize) -> Files {
    files.iter().map(|(held, bytes)| if held == name { (held.clone(), bytes[..length].to_vec()) } else { (held.clone(), bytes.clone()) }).collect()
}

#[test]
fn a_node_whose_last_written_file_is_torn_comes_back_to_the_same_head_and_checkpoints() {
    let name = "torn";
    let told = told(name, 44, &Setup::minimal(64));
    let mut first = Node::new(&format!("{name}-first"), &told.network, &told.genesis, &SAMPLED, told.start, None).expect("a node");
    let mut before = files_of(&first.folder);
    let (mut grown, mut tears, mut entries, mut whole_entries, mut seed) = (0u64, 0u64, 0u64, 0u64, 0x9e37_79b9_7f4a_7c15u64);
    for (at, deed) in told.deeds.iter().enumerate() {
        let mut seen = |folder: &str, now: u64, _idle: bool| {
            let files = files_of(folder);
            for (held, bytes) in &files {
                let old = before.iter().find(|(name, _)| name == held).map_or(0, |(_, bytes)| bytes.len());
                if bytes.len() <= old {
                    continue;
                }
                grown += 1;
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                entries += held.ends_with(".index") as u64;
                let every = held.ends_with(".index") && entries % 25 == 0;
                whole_entries += every as u64;
                let lengths: Vec<usize> = if every { (old..bytes.len()).collect() } else { vec![old + (seed >> 33) as usize % (bytes.len() - old)] };
                for length in lengths {
                    tears += 1;
                    let mut twin = told.twin(name, &torn(&files, held, length), now).unwrap_or_else(|error| panic!("deed {at}: {held} torn at {length} of {}: {error}", bytes.len()));
                    if let Err(error) = told.goes_on(&mut twin, at, false) {
                        panic!("deed {at}: {held} torn at {length} of {}: {error}", bytes.len());
                    }
                }
            }
            before = files;
        };
        first.act_seen(deed, &mut seen);
    }
    assert!(grown > 150 && whole_entries >= 2, "{grown} growths, {tears} torn files");
    let files = files_of(&first.folder);
    let mut kinds = [0usize; 3];
    for (held, bytes) in &files {
        let (kind, lengths): (usize, Vec<usize>) = if held.ends_with(".state") {
            (0, (0..bytes.len()).step_by(bytes.len() / 40 + 1).chain(72..90).collect())
        } else if held == "final" {
            (1, (0..bytes.len()).collect())
        } else if held == "since" {
            (2, (0..bytes.len()).collect())
        } else {
            continue;
        };
        kinds[kind] += lengths.len();
        for length in lengths {
            let mut twin = told.twin(name, &torn(&files, held, length), told.last).unwrap_or_else(|error| panic!("{held} torn at {length} of {}: {error}", bytes.len()));
            assert_eq!(twin.finish(&told.library, told.last), told.end, "{held} torn at {length} of {}", bytes.len());
        }
    }
    assert!(kinds[0] > 40 && kinds[1] > 60 && kinds[2] > 0, "{kinds:?}");
}

#[test]
fn a_block_that_waited_for_its_columns_still_waits_for_them_after_a_restart() {
    let mut bench = Bench::sampling("restart-waiting", &Setup::minimal(64), &SAMPLED);
    let made = bench.with_blobs(&bench.maker.genesis_root(), 1..=2, &[0, 1]);
    bench.at(1, 500);
    bench.column(&made[0], 3);
    bench.gossip(&made[0]);
    assert_eq!(bench.head().slot, 0);
    bench.stop();
    bench.start(false);
    assert_eq!(bench.head().slot, 0);
    bench.at(2, 500);
    drop(bench.said());
    bench.gossip(&made[1]);
    assert_eq!(bench.asked(), vec![made[0]]);
    bench.give(&made[0]);
    assert_eq!(bench.head().slot, 0);
    for index in SAMPLED {
        bench.column(&made[0], index);
    }
    assert_eq!(bench.head().node.root, made[0]);
    for index in SAMPLED {
        bench.column(&made[1], index);
    }
    assert_eq!(bench.head().node.root, made[1]);
}

#[test]
fn a_block_whose_stored_bytes_were_cut_off_is_stored_again_when_it_comes_back() {
    let mut bench = Bench::new("cut-off", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=10, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    bench.stop();
    let (name, bytes) = files_of(&bench.node.folder).into_iter().find(|(name, _)| name.starts_with("blocks-") && name.ends_with(".data")).expect("the blocks");
    std::fs::write(format!("{}/{name}", bench.node.folder), &bytes[..bytes.len() - 5]).expect("a shorter file");
    bench.start(false);
    assert_eq!(bench.head().node.root, made[8]);
    bench.give(&made[9]);
    assert_eq!(bench.head().node.root, made[9]);
    bench.stop();
    bench.start(false);
    assert_eq!(bench.head().node.root, made[9]);
}

fn gloas() -> Setup {
    Setup::minimal(64).gloas_at(0)
}

fn optimistic_api(bench: &mut Bench) -> Api {
    bench.stop();
    let hub = Arc::new(Hub::new(&bench.maker.network, "minimal", CHAIN, &bench.node.folder, true).expect("a hub"));
    bench.node.hub = Some(Arc::clone(&hub));
    bench.start(false);
    Api::new(hub, Arc::new(OnceLock::new()))
}

fn check_optimistic(api: &Api, slot: u64, expected: bool) {
    let path = format!("/eth/v1/beacon/blocks/{slot}/root");
    let reply = api.answer(&Ask { post: false, path: path.as_bytes(), query: b"", accept: None, kind: None, version: None, body: &[] });
    let Body::Whole(body) = reply.body else { panic!("a whole body") };
    let body = std::str::from_utf8(&body).expect("JSON");
    assert_eq!(reply.status, 200, "{body}");
    assert!(body.contains(&format!("\"execution_optimistic\":{expected}")), "{body}");
}

#[test]
fn gloas_beacon_api_uses_the_parent_hash_until_the_envelope_arrives() {
    let mut bench = Bench::new("api-gloas-optimistic", &gloas());
    let api = optimistic_api(&mut bench);
    let made = bench.chain(&bench.maker.genesis_root(), 1..=2, &Who::All);
    bench.at(1, 500);
    bench.gossip(&made[0]);
    check_optimistic(&api, 1, false);
    bench.payload(&made[0]);
    assert_eq!(bench.head().node.status, forkchoice::Status::Full);
    check_optimistic(&api, 1, true);
    bench.at(2, 500);
    bench.gossip(&made[1]);
    check_optimistic(&api, 1, true);
    check_optimistic(&api, 2, true);
    let hash = bench.maker.get(&made[0]).expect("the parent").hash;
    bench.send(Event::Judged(hash, Verdict::Valid));
    check_optimistic(&api, 1, false);
    check_optimistic(&api, 2, false);
}

#[test]
fn the_beacon_api_uses_a_pre_gloas_blocks_own_payload_verdict() {
    let mut bench = Bench::new("api-payload-optimistic", &Setup::minimal(64));
    let api = optimistic_api(&mut bench);
    let made = bench.chain(&bench.maker.genesis_root(), 1..=1, &Who::All);
    bench.at(1, 500);
    bench.gossip(&made[0]);
    check_optimistic(&api, 1, true);
    let hash = bench.maker.get(&made[0]).expect("the block").hash;
    bench.send(Event::Judged(hash, Verdict::Valid));
    check_optimistic(&api, 1, false);
}

#[test]
fn gloas_blocks_and_their_payloads_heard_in_order_become_a_full_head_and_finalize() {
    let mut bench = Bench::new("gloas-in-order", &gloas());
    let mut head = bench.maker.genesis_root();
    for slot in 1..=40 {
        bench.at(slot, 500);
        if slot % 9 == 4 {
            continue;
        }
        head = bench.maker.extend(&head, slot, &Who::All).expect("a block");
        let ticket = bench.gossip(&head);
        assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept), "slot {slot}");
        assert_eq!((bench.head().node.root, bench.head().node.status), (head, forkchoice::Status::Empty), "slot {slot}");
        let ticket = bench.payload(&head);
        assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept), "slot {slot}");
        assert_eq!((bench.head().node.root, bench.head().node.status), (head, forkchoice::Status::Full), "slot {slot}");
        assert_eq!(bench.head().hash, bench.maker.get(&head).expect("the head").hash);
    }
    let standing = bench.head();
    assert!(standing.finalized.epoch >= 2 && standing.justified.epoch > standing.finalized.epoch, "{standing:?}");
}

#[test]
fn a_payload_heard_before_its_block_waits_for_the_block() {
    let mut bench = Bench::new("payload-first", &gloas());
    let made = bench.chain(&bench.maker.genesis_root(), 1..=3, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        let early = bench.payload(root);
        let words = bench.said();
        assert_eq!(verdict_of(&words, early), None, "block {at}");
        assert!(words.iter().any(|word| matches!(word, Word::Ask(asked) if asked == root)), "block {at}");
        let ticket = bench.gossip(root);
        let words = bench.said();
        assert_eq!((verdict_of(&words, ticket), verdict_of(&words, early)), (Some(Ruling::Accept), Some(Ruling::Accept)), "block {at}");
        assert_eq!((bench.head().node.root, bench.head().node.status), (*root, forkchoice::Status::Full), "block {at}");
    }
}

#[test]
fn a_block_goes_on_without_a_withheld_payload_and_one_that_needs_it_asks_for_it() {
    let mut bench = Bench::new("payload-withheld", &gloas());
    let made = bench.chain(&bench.maker.genesis_root(), 1..=4, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
        if at < 3 {
            bench.payload(root);
        }
    }
    assert_eq!((bench.head().node.root, bench.head().node.status), (made[3], forkchoice::Status::Empty));
    let with = bench.maker.honest_without_payload(&made[3], 5, &Who::All).expect("votes");
    let without = bench.maker.block(&made[3], 5, &with).expect("a block that does not build on the payload");
    let needing = bench.maker.block(&made[3], 5, &With::tagged(9)).expect("a block that builds on the payload");
    assert_eq!((bench.maker.get(&without).expect("made").on_payload, bench.maker.get(&needing).expect("made").on_payload), (false, true));
    bench.at(5, 500);
    drop(bench.said());
    let ticket = bench.gossip(&without);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, without);
    bench.give(&needing);
    let words = bench.said();
    assert!(words.iter().any(|word| matches!(word, Word::AskPayload(asked) if *asked == made[3])));
    assert_eq!(bench.head().node.root, without);
    let envelope = bench.maker.envelope(&made[3]).to_vec();
    bench.node.act(&Deed::Envelope(envelope));
    bench.payload(&without);
    let next = bench.maker.extend(&needing, 6, &Who::All).expect("a block");
    bench.at(6, 500);
    let ticket = bench.gossip(&next);
    let words = bench.said();
    assert_eq!(verdict_of(&words, ticket), None);
    assert!(words.iter().any(|word| matches!(word, Word::AskPayload(asked) if *asked == needing)));
    bench.payload(&needing);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, next);
}

#[test]
fn a_range_that_waited_for_the_columns_of_a_parent_is_asked_again_and_nobody_is_called_a_liar() {
    let mut bench = Bench::sampling("range-waits-for-parent", &Setup::minimal(64), &SAMPLED);
    let made = bench.with_blobs(&bench.maker.genesis_root(), 1..=6, &[0, 1]);
    bench.at(6, 500);
    let first = bench.range_with(&made[..3], &SAMPLED);
    assert_eq!(judged(&bench.said(), first), Some(Judgement::Good));
    bench.give(&made[3]);
    assert_eq!(bench.head().node.root, made[2]);
    let waiting = bench.range_with(&made[4..], &SAMPLED);
    assert_eq!(judged(&bench.said(), waiting), None);
    bench.at(15, 500);
    assert_eq!(judged(&bench.said(), waiting), None);
    bench.at(17, 500);
    assert_eq!(judged(&bench.said(), waiting), Some(Judgement::Again));
    assert_eq!(bench.head().node.root, made[2]);
    bench.send(Event::SegmentsFrom(bench.node.serial + 1));
    let whole = bench.range_with(&made[3..], &SAMPLED);
    assert_eq!(judged(&bench.said(), whole), Some(Judgement::Good));
    assert_eq!(bench.head().node.root, made[5]);
}

#[test]
fn a_range_brings_blocks_with_their_payloads_and_stops_at_a_missing_one() {
    let mut bench = Bench::new("gloas-range", &gloas());
    let made = bench.chain(&bench.maker.genesis_root(), 1..=20, &Who::All);
    bench.at(20, 500);
    let first = bench.range_with_payloads(&made[..8], &made[..8]);
    assert_eq!(judged(&bench.said(), first), Some(Judgement::Good));
    assert_eq!((bench.head().node.root, bench.head().node.status), (made[7], forkchoice::Status::Full));
    let mut held: Vec<Root> = made[8..16].to_vec();
    held.remove(3);
    let second = bench.range_with_payloads(&made[8..16], &held);
    let words = bench.said();
    assert_eq!(judged(&words, second), None);
    assert!(words.iter().any(|word| matches!(word, Word::AskPayload(asked) if *asked == made[11])));
    assert_eq!(bench.head().node.root, made[11]);
    let envelope = bench.maker.envelope(&made[11]).to_vec();
    bench.node.act(&Deed::Envelope(envelope));
    assert_eq!(judged(&bench.said(), second), Some(Judgement::Good));
    assert_eq!((bench.head().node.root, bench.head().node.status), (made[15], forkchoice::Status::Full));
    let third = bench.range_with_payloads(&made[16..], &made[18..]);
    bench.at(26, 500);
    assert_eq!(judged(&bench.said(), third), None);
    bench.at(31, 500);
    assert_eq!(judged(&bench.said(), third), Some(Judgement::Again));
    assert_eq!(bench.head().node.root, made[16]);
    bench.send(Event::SegmentsFrom(bench.node.serial + 1));
    let fourth = bench.range_with_payloads(&made[16..], &made[16..]);
    assert_eq!(judged(&bench.said(), fourth), Some(Judgement::Good));
    assert_eq!((bench.head().node.root, bench.head().node.status), (made[19], forkchoice::Status::Full));
}

#[test]
fn a_range_that_reaches_below_finality_with_payloads_is_not_called_bad() {
    let mut bench = Bench::new("gloas-range-old", &gloas());
    let made = bench.chain(&bench.maker.genesis_root(), 1..=40, &Who::All);
    let beside = bench.maker.extend(&made[3], 6, &Who::Nobody).expect("a block");
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
        bench.payload(root);
    }
    let standing = bench.head();
    assert!(standing.finalized.epoch >= 2 && standing.node.root == made[39], "{standing:?}");
    drop(bench.said());
    let known = bench.range_with_payloads(&made[2..12], &made[2..12]);
    assert_eq!(judged(&bench.said(), known), Some(Judgement::Good));
    let dead = bench.range_with_payloads(&[beside], &[beside]);
    assert_eq!(judged(&bench.said(), dead), Some(Judgement::Good));
    let both = bench.range_with_payloads(&made[30..], &made[30..]);
    assert_eq!(judged(&bench.said(), both), Some(Judgement::Good));
    assert_eq!((bench.head().node.root, bench.head().node.status), (made[39], forkchoice::Status::Full));
    assert_eq!(bench.node.runner.as_ref().expect("a runner").times_lost(), 0);
}

#[test]
fn a_payload_judged_invalid_several_blocks_later_takes_the_head_back_to_the_block_without_it() {
    let mut bench = Bench::new("gloas-invalid", &gloas());
    let made = bench.chain(&bench.maker.genesis_root(), 1..=10, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
        bench.payload(root);
    }
    assert_eq!((bench.head().node.root, bench.head().node.status), (made[9], forkchoice::Status::Full));
    let hash = bench.maker.get(&made[6]).expect("made").hash;
    bench.send(Event::Judged(hash, Verdict::Invalid(None)));
    assert_eq!((bench.head().node.root, bench.head().node.status), (made[6], forkchoice::Status::Empty));
    let with = bench.maker.honest_without_payload(&made[6], 11, &Who::All).expect("votes");
    let next = bench.maker.block(&made[6], 11, &with).expect("a block");
    bench.at(11, 500);
    let ticket = bench.gossip(&next);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, next);
}

fn poison(bench: &mut Bench, root: &Root) -> Result<Pass, String> {
    let hash = bench.maker.get(root).expect("a made block").hash;
    bench.node.events.send(Event::Judged(hash, Verdict::Invalid(Some([0; 32])))).expect("the runner listens");
    bench.node.runner.as_mut().expect("a runner").pass(false)
}

#[test]
fn a_chain_thread_that_loses_its_way_begins_again_from_its_folder_and_has_its_head_back() {
    let mut bench = Bench::new("lost", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=30, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let before = bench.node.sight();
    assert_eq!((before.0, before.2.epoch), (made[29], 2));
    bench.node.may_lose = 1;
    assert_eq!(poison(&mut bench, &made[29]), Ok(Pass::Busy));
    assert_eq!(bench.node.runner.as_ref().expect("a runner").times_lost(), 1);
    bench.node.settle();
    assert_eq!(bench.node.sight(), before);
    let next = bench.maker.extend(&made[29], 31, &Who::All).expect("a block");
    bench.at(31, 500);
    let ticket = bench.gossip(&next);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, next);
    bench.node.may_lose = 7;
    for times in 2..=6 {
        assert_eq!(poison(&mut bench, &next), Ok(Pass::Busy), "time {times}");
        assert_eq!(bench.node.runner.as_ref().expect("a runner").times_lost(), times);
    }
    let ended = poison(&mut bench, &next).expect_err("the seventh time within an hour ends the thread");
    assert!(ended.contains("6 times within an hour"), "{ended}");
    bench.node.clock.fetch_add(3_600_001, Ordering::Relaxed);
    assert_eq!(poison(&mut bench, &next), Ok(Pass::Busy));
    assert_eq!(bench.node.runner.as_ref().expect("a runner").times_lost(), 1);
    bench.node.settle();
    assert_eq!(bench.head().node.root, next);
}

#[test]
fn finality_passes_a_dead_branch_on_which_the_last_block_was_laid() {
    let mut bench = Bench::new("dead-walker", &Setup::minimal(64));
    let mut main = bench.chain(&bench.maker.genesis_root(), 1..=31, &Who::All);
    let dead = bench.maker.block(&main[9], 31, &With::tagged(9)).expect("a block");
    for (at, root) in main.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    bench.give(&dead);
    let before = bench.head();
    assert_eq!((before.node.root, before.finalized.epoch), (main[30], 0));
    main.extend(bench.chain(&main[30].clone(), 32..=36, &Who::All));
    bench.at(32, 0);
    let after = bench.head();
    assert_eq!((after.node.root, after.finalized.epoch), (main[30], 2));
    for (at, root) in main.iter().enumerate().skip(31) {
        bench.at(at as u64 + 1, 500);
        let ticket = bench.gossip(root);
        assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept), "slot {}", at + 1);
    }
    assert_eq!(bench.head().node.root, main[35]);
    let late = bench.maker.block(&dead, 37, &With::new()).expect("a block");
    bench.at(37, 500);
    let ticket = bench.gossip(&late);
    assert!(verdict_of(&bench.said(), ticket) != Some(Ruling::Accept));
    bench.give(&late);
    let standing = bench.node.sight();
    assert_eq!(standing.0, main[35]);
    bench.stop();
    bench.start(false);
    assert_eq!(bench.node.sight(), standing);
}

fn header_root(slot: u64, proposer: u64, parent: &Root, state: &Root, body: &Root) -> Root {
    let number = |value: u64| {
        let mut chunk = [0u8; 32];
        chunk[..8].copy_from_slice(&value.to_le_bytes());
        chunk
    };
    let pair = beacon::hash::hash_pair;
    let zero = [0u8; 32];
    let left = pair(&pair(&number(slot), &number(proposer)), &pair(parent, state));
    pair(&left, &pair(&pair(body, &zero), &pair(&zero, &zero)))
}

fn served(bench: &mut Bench, asked: Asked) -> Vec<Root> {
    bench.node.ticket += 1;
    let ticket = bench.node.ticket;
    bench.send(Event::Question(ticket, asked));
    match bench.node.errands.as_ref().expect("the errands").try_recv() {
        Ok(Errand::Open(of, places)) if of == ticket => places.iter().map(|place| place.root).collect(),
        _ => panic!("no answer to the question"),
    }
}

#[test]
fn a_stored_block_that_is_refused_in_the_replay_is_set_aside_and_the_start_goes_on() {
    let mut bench = Bench::sampling("refused-replay", &Setup::minimal(64), &SAMPLED);
    let made = bench.chain(&bench.maker.genesis_root(), 1..=13, &Who::All);
    for (at, root) in made[..12].iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let before = bench.node.sight();
    bench.stop();
    let good = bench.maker.get(&made[12]).expect("a made block").clone();
    let other = (good.proposer + 1) % 64;
    let mut bent = good.signed.clone();
    bent[108..116].copy_from_slice(&other.to_le_bytes());
    let root = header_root(13, other, &good.parent, &good.state_root, &good.body_root);
    assert_eq!(header_root(13, good.proposer, &good.parent, &good.state_root, &good.body_root), good.root);
    let mut disk = Disk::open(&bench.node.folder, &bench.maker.network, CHAIN).expect("the folder opens");
    disk.hold(13, &root, beaconstore::Kind::Block, &bent);
    disk.sync().expect("the folder is written");
    drop(disk);
    bench.node.clock.store(bench.maker.slot_ms(13) + 100, Ordering::Relaxed);
    bench.start(false);
    assert_eq!(bench.node.sight(), before);
    assert_eq!(served(&mut bench, Asked::BlocksByRoot { roots: vec![root, made[11]] }), vec![made[11]]);
    bench.at(13, 500);
    let ticket = bench.gossip(&made[12]);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, made[12]);
    let standing = bench.node.sight();
    bench.stop();
    bench.start(false);
    assert_eq!(bench.node.sight(), standing);
}

#[test]
fn more_ranges_than_can_be_due_are_sent_back_to_be_asked_again() {
    let mut bench = Bench::new("many-ranges", &Setup::minimal(64));
    for serial in 1..=300u64 {
        let segment = Segment { serial, start: 0, count: 0, blocks: Vec::new(), columns: Vec::new(), envelopes: Vec::new(), blocks_from: Vec::new(), columns_from: Vec::new(), envelopes_from: Vec::new(), bytes: 0 };
        bench.node.events.send(Event::Segment(Box::new(segment))).expect("the runner listens");
    }
    bench.node.settle();
    let words = bench.said();
    let count = |wanted: Judgement| words.iter().filter(|word| matches!(word, Word::Judged(_, judgement) if *judgement == wanted)).count();
    assert_eq!((count(Judgement::Good), count(Judgement::Again)), (256, 44));
    assert_eq!((judged(&words, 256), judged(&words, 257)), (Some(Judgement::Good), Some(Judgement::Again)));
}

#[test]
fn more_columns_by_root_than_can_wait_for_their_check_are_dropped() {
    let mut bench = Bench::sampling("many-sidecars", &Setup::minimal(64), &SAMPLED);
    let made = bench.with_blobs(&bench.maker.genesis_root(), 1..=1, &[0, 1]);
    bench.at(1, 500);
    let serial = bench.range_with(&made, &SAMPLED);
    assert_eq!(judged(&bench.said(), serial), Some(Judgement::Good));
    for _ in 0..5_000 {
        bench.node.events.send(Event::Sidecar { conn: PEER, root: made[0], bytes: vec![1, 2, 3] }).expect("the runner listens");
    }
    bench.node.settle();
    let blamed = bench.said().iter().filter(|word| matches!(word, Word::Blame(conn, _) if *conn == PEER)).count();
    assert_eq!(blamed, 4_097);
}

#[test]
fn what_comes_from_outside_waits_for_the_chain_thread_up_to_a_limit_and_is_taken_again_after_it() {
    let mut bench = Bench::sampling("full-gate", &Setup::minimal(64), &SAMPLED);
    bench.at(1, 500);
    let gate = bench.node.runner.as_ref().expect("a runner").gate();
    let unknown = [9; 32];
    let large = crate::beacon_chain::MOST_WAITING_BYTES / 8;
    for _ in 0..8 {
        assert_eq!(gate.send(Event::AskedBlock { conn: PEER, root: unknown, bytes: vec![0; large] }).err(), None);
    }
    assert_eq!(gate.send(Event::AskedBlock { conn: PEER, root: unknown, bytes: vec![0; 1] }).err(), Some(Shut::Full));
    assert_eq!(gate.send(Event::Payload(unknown)).err(), None);
    assert_eq!(gate.send(Event::Dropped(1)).err(), None);
    bench.node.settle();
    for _ in 0..crate::beacon_chain::MOST_WAITING {
        assert_eq!(gate.send(Event::Payload(unknown)).err(), None);
    }
    assert_eq!(gate.send(Event::Payload(unknown)).err(), Some(Shut::Full));
    assert_eq!(gate.send(Event::Envelope { conn: PEER, root: unknown, bytes: Vec::new() }).err(), Some(Shut::Full));
    assert_eq!(gate.send(Event::Dropped(2)).err(), None);
    bench.node.settle();
    assert_eq!(gate.send(Event::AskedBlock { conn: PEER, root: unknown, bytes: vec![0; large] }).err(), None);
    bench.node.settle();
    let empty = Segment { serial: 0, start: 1, count: 0, blocks: Vec::new(), columns: Vec::new(), envelopes: Vec::new(), blocks_from: Vec::new(), columns_from: Vec::new(), envelopes_from: Vec::new(), bytes: 0 };
    assert!(!gate.segments_wait());
    assert_eq!(gate.send(Event::Segment(Box::new(empty))).err(), None);
    assert!(gate.segments_wait());
    bench.node.settle();
    assert!(!gate.segments_wait());
    drop(bench);
    assert_eq!(gate.send(Event::Payload(unknown)).err(), Some(Shut::Gone));
    assert_eq!(gate.send(Event::Dropped(3)).err(), Some(Shut::Gone));
}

#[test]
fn the_blocks_that_lack_columns_are_asked_for_up_to_a_limit() {
    let mut bench = Bench::sampling("many-lacking", &Setup::minimal(64), &SAMPLED);
    let first = bench.chain(&bench.maker.genesis_root(), 1..=1, &Who::All);
    bench.at(1, 500);
    bench.gossip(&first[0]);
    bench.at(2, 500);
    let mut siblings = Vec::new();
    for tag in 0..300usize {
        let mut with = With::new();
        with.graffiti[0] = tag as u8;
        with.graffiti[1] = (tag >> 8) as u8;
        with.blobs = vec![0];
        let root = bench.maker.block(&first[0], 2, &with).expect("a block");
        bench.give(&root);
        siblings.push(root);
    }
    assert_eq!(bench.head().node.root, first[0]);
    bench.said();
    bench.at(2, 4_500);
    let mut asked: Vec<Root> = bench.said().into_iter().filter_map(|word| if let Word::AskColumns(root, _) = word { Some(root) } else { None }).collect();
    asked.sort_unstable();
    asked.dedup();
    assert_eq!(asked.len(), 256);
    assert!(asked.iter().all(|root| siblings[44..].contains(root)));
}

#[test]
fn of_many_finalities_from_elsewhere_only_the_newest_are_kept_and_asked_for() {
    let mut bench = Bench::new("many-finals", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=7, &Who::All);
    for (at, root) in made[..6].iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let strange = |at: u64| {
        let mut root = [0xee; 32];
        root[..8].copy_from_slice(&at.to_le_bytes());
        root
    };
    for at in 0..200u64 {
        bench.send(Event::Final(5, strange(at)));
    }
    assert_eq!(bench.asked().len(), 200);
    bench.at(9, 500);
    bench.gossip(&made[6]);
    assert_eq!(bench.head().node.root, made[6]);
    let mut again = bench.asked();
    again.sort_unstable();
    again.dedup();
    assert_eq!(again, (136..200).map(strange).collect::<Vec<Root>>());
}

#[test]
fn a_block_of_a_slot_far_in_the_future_is_set_aside_by_the_clock_on_every_way_in() {
    const FAR: u64 = 13 + (1 << 40);
    let mut bench = Bench::sampling("far-future", &Setup::minimal(64), &SAMPLED);
    let made = bench.chain(&bench.maker.genesis_root(), 1..=13, &Who::All);
    for (at, root) in made[..12].iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let before = bench.node.sight();
    let good = bench.maker.get(&made[12]).expect("a made block").clone();
    let digest = bench.maker.network.digest_at(13 / bench.maker.network.preset.slots_per_epoch);
    let mut bent = good.signed.clone();
    let mut root = good.root;
    for slot in [13 + 4_000, FAR] {
        bent[100..108].copy_from_slice(&slot.to_le_bytes());
        root = header_root(slot, good.proposer, &good.parent, &good.state_root, &good.body_root);
        bench.node.act(&Deed::Heard(Topic::Block, bent.clone()));
        let ticket = bench.node.ticket;
        assert_ne!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
        bench.node.act(&Deed::Block(bent.clone()));
        bench.node.act(&Deed::Asked(root, bent.clone()));
        bench.send(Event::SegmentsFrom(bench.node.serial + 1));
        let serial = bench.range_of(vec![Got { slot, root, parent: good.parent, digest, bytes: bent.clone() }]);
        let words = bench.said();
        assert_eq!(judged(&words, serial), Some(Judgement::Bad(Part::Blocks)));
        assert!(!words.iter().any(|word| matches!(word, Word::Refused(refused) if *refused == root)), "slot {slot}");
        assert_eq!(bench.node.sight(), before);
    }
    bench.stop();
    let mut disk = Disk::open(&bench.node.folder, &bench.maker.network, CHAIN).expect("the folder opens");
    disk.hold(FAR, &root, beaconstore::Kind::Block, &bent);
    disk.sync().expect("the folder is written");
    drop(disk);
    bench.start(false);
    assert_eq!(bench.node.sight(), before);
    bench.at(13, 500);
    let ticket = bench.gossip(&made[12]);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, made[12]);
}

#[test]
fn a_start_with_the_clock_behind_leaves_the_blocks_of_later_slots_in_the_folder() {
    let mut bench = Bench::sampling("clock-behind", &Setup::minimal(64), &SAMPLED);
    let made = bench.chain(&bench.maker.genesis_root(), 1..=20, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let standing = bench.node.sight();
    assert_eq!(standing.0, made[19]);
    bench.stop();
    bench.node.clock.store(bench.maker.slot_ms(10) + 500, Ordering::Relaxed);
    bench.start(false);
    assert_eq!(bench.head().node.root, made[9]);
    assert_eq!(served(&mut bench, Asked::BlocksByRoot { roots: made.clone() }), made);
    bench.stop();
    bench.node.clock.store(bench.maker.slot_ms(20) + 500, Ordering::Relaxed);
    bench.start(false);
    assert_eq!(bench.node.sight(), standing);
}

#[test]
fn blocks_that_were_judged_invalid_are_not_there_after_a_restart() {
    let mut bench = Bench::sampling("invalid-restart", &Setup::minimal(64), &SAMPLED);
    let made = bench.chain(&bench.maker.genesis_root(), 1..=10, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let hash = |bench: &Bench, at: usize| bench.maker.get(&made[at]).expect("a made block").hash;
    bench.send(Event::Judged(hash(&bench, 8), Verdict::Invalid(Some(hash(&bench, 5)))));
    assert_eq!(bench.head().node.root, made[5]);
    assert_eq!(served(&mut bench, Asked::BlocksByRoot { roots: made.clone() }), made[..6].to_vec());
    bench.stop();
    bench.start(false);
    assert_eq!(bench.head().node.root, made[5]);
    assert_eq!(served(&mut bench, Asked::BlocksByRoot { roots: made.clone() }), made[..6].to_vec());
    let next = bench.maker.extend(&made[5], 11, &Who::All).expect("a block");
    bench.at(11, 500);
    let ticket = bench.gossip(&next);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, next);
}

#[test]
fn a_clock_that_jumps_back_and_forward_by_minutes_and_by_a_day_does_not_stop_the_node() {
    let mut bench = Bench::new("clock-jumps", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=64, &Who::All);
    let library = bench.library(&made);
    let follow = |bench: &mut Bench, slots: std::ops::RangeInclusive<usize>| {
        for slot in slots {
            bench.at(slot as u64, 500);
            bench.gossip(&made[slot - 1]);
            while bench.node.help(&library) {}
        }
    };
    follow(&mut bench, 1..=20);
    assert_eq!(bench.head().node.root, made[19]);
    bench.at(10, 500);
    assert_eq!(bench.head().node.root, made[19]);
    drop(bench.said());
    let ticket = bench.gossip(&made[20]);
    assert_eq!(verdict_of(&bench.said(), ticket), None);
    bench.at(10, 5_500);
    assert_eq!(verdict_of(&bench.said(), ticket), None);
    bench.at(21, 500);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Ignore));
    follow(&mut bench, 21..=24);
    assert_eq!(bench.head().node.root, made[23]);
    let day = 86_400_000;
    let now = bench.node.clock.load(Ordering::Relaxed);
    for minutes in [1, 5, 30] {
        bench.node.clock.store(now + minutes * 60_000, Ordering::Relaxed);
        bench.node.settle();
        bench.node.clock.store(now.saturating_sub(minutes * 60_000), Ordering::Relaxed);
        bench.node.settle();
    }
    bench.node.clock.store(now + day, Ordering::Relaxed);
    bench.node.settle();
    bench.gossip(&made[24]);
    bench.node.clock.store(now + day + 9_000, Ordering::Relaxed);
    bench.node.settle();
    bench.node.clock.store(now.saturating_sub(day), Ordering::Relaxed);
    bench.node.settle();
    bench.gossip(&made[25]);
    bench.node.clock.store(now, Ordering::Relaxed);
    bench.node.settle();
    drop(bench.said());
    follow(&mut bench, 25..=64);
    let standing = bench.head();
    assert_eq!(standing.node.root, made[63]);
    assert!(standing.finalized.epoch >= 5, "{standing:?}");
    let before = bench.node.sight();
    bench.stop();
    bench.start(false);
    assert_eq!(bench.node.sight(), before);
}

fn blames(words: &[Word]) -> Vec<u64> {
    words.iter().filter_map(|word| if let Word::Blame(conn, _) = word { Some(*conn) } else { None }).collect()
}

#[test]
fn an_answer_that_is_not_what_was_asked_for_is_blamed_on_the_one_who_sent_it() {
    let mut bench = Bench::sampling("blame", &Setup::minimal(64), &SAMPLED);
    let mut made = bench.chain(&bench.maker.genesis_root(), 1..=5, &Who::All);
    let mut with = With::new();
    with.blobs = vec![0, 1];
    made.push(bench.maker.block(&made[4], 6, &with).expect("a block"));
    made.push(bench.maker.block(&made[5], 7, &with).expect("a block"));
    let stranger = bench.maker.block(&made[2], 5, &With::tagged(3)).expect("a block");
    for (at, root) in made[..3].iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    bench.at(5, 500);
    drop(bench.said());
    bench.give(&made[4]);
    assert_eq!(bench.asked(), vec![made[3]]);
    bench.send(Event::AskedBlock { conn: 5, root: made[3], bytes: bench.maker.signed(&stranger).to_vec() });
    let mut bent = bench.maker.signed(&made[3]).to_vec();
    bent[20] ^= 1;
    bench.send(Event::AskedBlock { conn: 6, root: made[3], bytes: bent });
    assert_eq!(blames(&bench.said()), vec![5, 6]);
    assert_eq!(bench.head().node.root, made[2]);
    bench.send(Event::AskedBlock { conn: 7, root: made[3], bytes: bench.maker.signed(&made[3]).to_vec() });
    assert_eq!(blames(&bench.said()), Vec::<u64>::new());
    assert_eq!(bench.head().node.root, made[4]);
    bench.at(6, 500);
    bench.gossip(&made[5]);
    assert_eq!(bench.head().node.root, made[4]);
    drop(bench.said());
    let other = bench.maker.sidecar(&made[6], 3).expect("a sidecar");
    bench.send(Event::Sidecar { conn: 8, root: made[5], bytes: other });
    let mut changed = bench.maker.sidecar(&made[5], 3).expect("a sidecar");
    let last = changed.len() - 300;
    changed[last] ^= 1;
    bench.send(Event::Sidecar { conn: 9, root: made[5], bytes: changed });
    assert_eq!(blames(&bench.said()), vec![8, 9]);
    assert_eq!(bench.head().node.root, made[4]);
    for index in SAMPLED {
        let bytes = bench.maker.sidecar(&made[5], index as usize).expect("a sidecar");
        bench.send(Event::Sidecar { conn: 10, root: made[5], bytes });
    }
    assert_eq!(blames(&bench.said()), Vec::<u64>::new());
    assert_eq!(bench.head().node.root, made[5]);
}

#[test]
fn an_envelope_that_is_not_the_one_asked_for_is_blamed_on_the_one_who_sent_it() {
    let mut bench = Bench::new("gloas-blame", &gloas());
    let made = bench.chain(&bench.maker.genesis_root(), 1..=4, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
        if at < 2 {
            bench.payload(root);
        }
    }
    assert_eq!(bench.head().node.status, forkchoice::Status::Empty);
    drop(bench.said());
    let (third, fourth) = (bench.maker.envelope(&made[2]).to_vec(), bench.maker.envelope(&made[3]).to_vec());
    bench.send(Event::Envelope { conn: 5, root: made[2], bytes: fourth.clone() });
    let mut bent = third.clone();
    let last = bent.len() - 40;
    bent[last] ^= 1;
    bench.send(Event::Envelope { conn: 6, root: made[2], bytes: bent });
    bench.send(Event::Envelope { conn: 7, root: [9; 32], bytes: third.clone() });
    assert_eq!(blames(&bench.said()), vec![5, 6]);
    bench.send(Event::Envelope { conn: 8, root: made[2], bytes: third });
    bench.send(Event::Envelope { conn: 8, root: made[3], bytes: fourth });
    assert_eq!(blames(&bench.said()), Vec::<u64>::new());
    assert_eq!((bench.head().node.root, bench.head().node.status), (made[3], forkchoice::Status::Full));
}

#[test]
fn a_finality_from_elsewhere_ends_the_thread_only_when_it_contradicts_our_own() {
    let mut bench = Bench::new("two-finalities", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=40, &Who::All);
    let side = bench.maker.block(&made[33], 36, &With::tagged(5)).expect("a block");
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    let standing = bench.node.sight();
    assert!(standing.3.epoch >= 3, "{standing:?}");
    drop(bench.said());
    bench.send(Event::Final(16, made[15]));
    bench.send(Event::Final(36, side));
    bench.send(Event::Final(4_000, [7; 32]));
    assert_eq!(bench.asked(), vec![side]);
    assert_eq!(bench.node.sight(), standing);
    bench.give(&side);
    assert_eq!(bench.node.sight(), standing);
    bench.node.events.send(Event::Final(16, made[14])).expect("the runner listens");
    let ended = bench.node.runner.as_mut().expect("a runner").pass(false).expect_err("two finalities end the thread");
    assert!(ended.contains("two finalities contradict each other"), "{ended}");
}

#[test]
fn blocks_without_parents_are_asked_for_only_up_to_a_limit_and_the_node_goes_on() {
    let mut bench = Bench::new("ask-limit", &Setup::minimal(64));
    let made = bench.chain(&bench.maker.genesis_root(), 1..=6, &Who::All);
    for (at, root) in made[..4].iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    bench.at(6, 500);
    drop(bench.said());
    let mut orphans = Vec::new();
    for tag in 0..200u8 {
        let mut with = With::tagged(1);
        with.graffiti[1] = tag;
        let parent = bench.maker.block(&made[3], 5, &with).expect("a block");
        orphans.push(bench.maker.block(&parent, 6, &With::new()).expect("a block"));
    }
    for orphan in &orphans {
        bench.give(orphan);
    }
    let asked = bench.asked();
    assert_eq!(asked.len(), 128);
    bench.give(&made[5]);
    assert_eq!(bench.asked(), Vec::<Root>::new());
    bench.give(&made[4]);
    bench.give(&made[5]);
    assert_eq!(bench.head().node.root, made[5]);
}

#[test]
fn a_block_on_a_parent_older_than_the_undo_journal_does_not_stop_the_node() {
    let mut bench = Bench::new("journal", &Setup::minimal(64));
    let most = Who::Below(38);
    let main = bench.chain(&bench.maker.genesis_root(), 1..=1_600, &most);
    bench.at(1_600, 500);
    for part in main.chunks(32) {
        let serial = bench.range(part);
        assert_eq!(judged(&bench.said(), serial), Some(Judgement::Good));
    }
    let standing = bench.head();
    assert_eq!((standing.node.root, standing.finalized.epoch), (main[1_599], 0));
    let old = bench.maker.block(&main[3], 1_601, &With::tagged(7)).expect("a block");
    let near = bench.maker.block(&main[1_500], 1_601, &With::tagged(8)).expect("a block");
    bench.at(1_601, 500);
    bench.give(&old);
    bench.give(&near);
    assert_eq!(bench.head().node.root, main[1_599]);
    let next = bench.maker.extend(&main[1_599], 1_602, &most).expect("a block");
    bench.at(1_602, 500);
    let ticket = bench.gossip(&next);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, next);
    let before = bench.node.sight();
    bench.stop();
    bench.start(false);
    assert_eq!(bench.node.sight(), before);
}

#[test]
fn a_first_state_that_claims_a_slot_at_the_end_of_time_is_refused_without_a_crash() {
    let maker = Maker::new(&Setup::minimal(64)).expect("a maker");
    let folder = format!("{}/sw-beacon-chain-{}-end-of-time", std::env::temp_dir().display(), std::process::id());
    for (slot, fits) in [(u64::MAX, false), (u64::MAX - 6, false), (u64::MAX - 7, true), (u64::MAX - 8, true)] {
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).expect("a folder");
        let mut bytes = maker.genesis().to_vec();
        bytes[40..48].copy_from_slice(&slot.to_le_bytes());
        let anchor = anchor::read(&maker.network, &bytes, 1).expect("a state in form");
        let disk = Disk::open(&folder, &maker.network, CHAIN).expect("the folder opens");
        let made = Runner::alone(anchor, &maker.network, disk, &[7; 32], channel(), Box::new(|_| ()), None);
        assert!(fits || made.is_err(), "slot {slot}");
    }
    let _ = std::fs::remove_dir_all(&folder);
}

fn hear(bench: &mut Bench, kind: Topic, bytes: &[u8]) -> Option<Ruling> {
    bench.node.act(&Deed::Heard(kind, bytes.to_vec()));
    let ticket = bench.node.ticket;
    verdict_of(&bench.said(), ticket)
}

fn follow(bench: &mut Bench, slots: u64) -> Vec<Root> {
    let from = bench.maker.genesis_root();
    let made = bench.chain(&from, 1..=slots, &Who::All);
    for (at, root) in made.iter().enumerate() {
        bench.at(at as u64 + 1, 500);
        bench.gossip(root);
    }
    made
}

fn bent(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] ^= 1;
    out
}

#[test]
fn single_votes_and_aggregates_are_accepted_once_and_changed_ones_are_rejected() {
    let mut bench = Bench::new("votes-heard", &Setup::minimal(64));
    let made = follow(&mut bench, 3);
    bench.at(3, 2_500);
    let votes = bench.maker.votes(&made[2], 3, &Who::All).expect("votes");
    assert!(votes.committees.len() >= 2);
    let member = votes.committees[0][0];
    let outsider = (0..64u32).find(|index| !votes.committees[0].contains(index)).expect("someone else");
    let subnet = bench.maker.vote_subnet(&votes, 0);
    let single = bench.maker.single_vote(&votes, 0, member).expect("a vote");
    assert_eq!(single.len(), 240);
    assert_eq!(hear(&mut bench, Topic::Attestation((subnet + 1) % 64), &single), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::Attestation(subnet), &bent(&single, 16 + 100)), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::Attestation(subnet), &bent(&single, 200)), Some(Ruling::Reject));
    let stranger = bench.maker.single_vote(&votes, 0, outsider).expect("a vote");
    assert_eq!(hear(&mut bench, Topic::Attestation(subnet), &stranger), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::Attestation(subnet), &single), Some(Ruling::Accept));
    assert_eq!(hear(&mut bench, Topic::Attestation(subnet), &single), Some(Ruling::Ignore));
    for committee in 0..votes.committees.len() {
        let aggregate = bench.maker.aggregate(&votes, committee).expect("an aggregate").expect("an aggregator");
        assert_eq!(hear(&mut bench, Topic::Aggregate, &bent(&aggregate, 50)), Some(Ruling::Reject), "committee {committee}");
        assert_eq!(hear(&mut bench, Topic::Aggregate, &bent(&aggregate, 150)), Some(Ruling::Reject), "committee {committee}");
        assert_eq!(hear(&mut bench, Topic::Aggregate, &bent(&aggregate, aggregate.len() - 150)), Some(Ruling::Reject), "committee {committee}");
        assert_eq!(hear(&mut bench, Topic::Aggregate, &aggregate), Some(Ruling::Accept), "committee {committee}");
        assert_eq!(hear(&mut bench, Topic::Aggregate, &aggregate), Some(Ruling::Ignore), "committee {committee}");
    }
    let half = bench.maker.votes(&made[2], 3, &Who::Below(32)).expect("votes");
    if let Some(covered) = bench.maker.aggregate_by(&half, 0, 1).expect("an aggregate") {
        assert_eq!(hear(&mut bench, Topic::Aggregate, &covered), Some(Ruling::Ignore));
    }
}

#[test]
fn a_branch_that_the_records_let_go_is_let_go_by_the_fork_choice_too() {
    let mut bench = Bench::new("branch-let-go", &Setup::minimal(64));
    bench.node.runner.as_mut().expect("a runner").limit_records(12);
    let made = follow(&mut bench, 3);
    let mut side = vec![made[2]];
    for slot in 4..=6 {
        let next = bench.maker.block(&side[side.len() - 1], slot, &With::tagged(1)).expect("a block of the side branch");
        bench.at(slot, 500);
        bench.gossip(&next);
        side.push(next);
    }
    assert_eq!(bench.head().node.root, side[3]);
    let main = bench.chain(&made[2], 7..=12, &Who::All);
    for (at, root) in main.iter().enumerate().take(5) {
        bench.at(at as u64 + 7, 500);
        bench.gossip(root);
    }
    assert_eq!((bench.head().node.root, bench.node.runner.as_ref().expect("a runner").held()), (main[4], (12, 12)));
    bench.at(12, 500);
    bench.gossip(&main[5]);
    assert_eq!((bench.head().node.root, bench.node.runner.as_ref().expect("a runner").held()), (main[5], (10, 10)));
    let late = bench.maker.block(&side[3], 13, &With::tagged(2)).expect("a block on the branch that was let go");
    bench.at(13, 500);
    bench.said();
    bench.gossip(&late);
    assert!(bench.asked().contains(&side[3]));
    assert_eq!(bench.node.runner.as_ref().expect("a runner").held(), (10, 10));
}

#[test]
fn votes_heard_by_gossip_decide_between_two_blocks() {
    let mut bench = Bench::new("votes-decide", &Setup::minimal(64));
    let made = follow(&mut bench, 3);
    let early = bench.maker.block(&made[2], 4, &With::tagged(1)).expect("a block");
    let late = bench.maker.block(&made[2], 5, &With::tagged(2)).expect("its sibling a slot later");
    bench.at(4, 500);
    bench.gossip(&early);
    bench.at(5, 500);
    bench.gossip(&late);
    bench.at(6, 500);
    let head = bench.head().node.root;
    let other = if head == early { late } else { early };
    assert!(head == early || head == late);
    let votes = bench.maker.votes(&other, 5, &Who::All).expect("votes");
    for committee in 0..votes.committees.len() {
        let aggregate = bench.maker.aggregate(&votes, committee).expect("an aggregate").expect("an aggregator");
        assert_eq!(hear(&mut bench, Topic::Aggregate, &aggregate), Some(Ruling::Accept));
    }
    bench.at(6, 1_500);
    assert_eq!(bench.head().node.root, other);
    let back = bench.maker.votes(&head, 6, &Who::All).expect("votes");
    for committee in 0..back.committees.len() {
        for member in back.committees[committee].clone() {
            let subnet = bench.maker.vote_subnet(&back, committee);
            let single = bench.maker.single_vote(&back, committee, member).expect("a vote");
            assert_eq!(hear(&mut bench, Topic::Attestation(subnet), &single), Some(Ruling::Accept));
        }
    }
    bench.at(7, 500);
    assert_eq!(bench.head().node.root, head);
    let more = bench.maker.votes(&other, 7, &Who::All).expect("votes");
    for committee in 0..more.committees.len() {
        let aggregate = bench.maker.aggregate(&more, committee).expect("an aggregate").expect("an aggregator");
        assert_eq!(hear(&mut bench, Topic::Aggregate, &aggregate), Some(Ruling::Accept));
    }
    bench.at(8, 500);
    assert_eq!(bench.head().node.root, other);
}

#[test]
fn sync_messages_and_contributions_are_accepted_in_their_slot_on_their_subnet() {
    let mut bench = Bench::new("sync-heard", &Setup::minimal(64));
    let made = follow(&mut bench, 3);
    bench.at(3, 2_500);
    let head = made[2];
    let committee = bench.maker.sync_committee(&head, 3).expect("the committee");
    assert_eq!(committee.len(), 32);
    let member = committee[0];
    let subnets = bench.maker.sync_subnets(&head, 3, member).expect("subnets");
    assert_eq!(subnets.first(), Some(&0));
    let message = bench.maker.sync_message(&head, 3, member).expect("a message");
    assert_eq!(message.len(), 144);
    if let Some(other) = (0..4u64).find(|subnet| !subnets.contains(subnet)) {
        assert_eq!(hear(&mut bench, Topic::SyncMessage(other), &message), Some(Ruling::Reject));
    }
    assert_eq!(hear(&mut bench, Topic::SyncMessage(0), &bent(&message, 100)), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::SyncMessage(0), &bent(&message, 10)), Some(Ruling::Reject));
    let before = bench.maker.sync_message(&made[1], 2, member).expect("a message");
    assert_eq!(hear(&mut bench, Topic::SyncMessage(0), &before), Some(Ruling::Ignore));
    assert_eq!(hear(&mut bench, Topic::SyncMessage(0), &message), Some(Ruling::Accept));
    assert_eq!(hear(&mut bench, Topic::SyncMessage(0), &message), Some(Ruling::Ignore));
    for subcommittee in 0..4u64 {
        let contribution = bench.maker.contribution(&head, 3, subcommittee, &Who::All).expect("a contribution").expect("an aggregator");
        assert_eq!(contribution.len(), 8 + 48 + 1 + 96 + 96 + 96);
        assert_eq!(hear(&mut bench, Topic::Contribution, &bent(&contribution, contribution.len() - 50)), Some(Ruling::Reject), "subcommittee {subcommittee}");
        assert_eq!(hear(&mut bench, Topic::Contribution, &bent(&contribution, 100)), Some(Ruling::Reject), "subcommittee {subcommittee}");
        assert_eq!(hear(&mut bench, Topic::Contribution, &bent(&contribution, 20)), Some(Ruling::Reject), "subcommittee {subcommittee}");
        assert_eq!(hear(&mut bench, Topic::Contribution, &contribution), Some(Ruling::Accept), "subcommittee {subcommittee}");
        assert_eq!(hear(&mut bench, Topic::Contribution, &contribution), Some(Ruling::Ignore), "subcommittee {subcommittee}");
    }
    let some = bench.maker.contribution(&head, 3, 1, &Who::Below(32)).expect("a contribution");
    if let Some(covered) = some {
        assert_eq!(hear(&mut bench, Topic::Contribution, &covered), Some(Ruling::Ignore));
    }
}

#[test]
fn a_change_of_old_credentials_is_accepted_once_and_then_goes_into_a_block() {
    let mut bench = Bench::new("bls-heard", &Setup::minimal(64).with_old_credentials(4));
    let made = follow(&mut bench, 2);
    bench.at(2, 2_500);
    let change = bench.maker.bls_change(62, &[0x77; 20]).expect("a change");
    assert_eq!(change.len(), 172);
    let foreign = bench.maker.bls_change(3, &[0x77; 20]).expect("a change");
    assert_eq!(hear(&mut bench, Topic::BlsChange, &foreign), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::BlsChange, &bent(&change, 60)), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::BlsChange, &bent(&change, 120)), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::BlsChange, &change), Some(Ruling::Accept));
    assert_eq!(hear(&mut bench, Topic::BlsChange, &change), Some(Ruling::Ignore));
    let mut with = bench.maker.honest(&made[1], 3, &Who::All).expect("votes for a block");
    with.bls_changes.push(change);
    let block = bench.maker.block(&made[1], 3, &with).expect("a block with the change");
    bench.at(3, 500);
    let ticket = bench.gossip(&block);
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
    assert_eq!(bench.head().node.root, block);
}

#[test]
fn slashings_heard_by_gossip_are_accepted_once() {
    let mut bench = Bench::new("slashings-heard", &Setup::minimal(64));
    let made = follow(&mut bench, 2);
    let one = bench.maker.block(&made[1], 3, &With::tagged(1)).expect("a block");
    let other = bench.maker.block(&made[1], 3, &With::tagged(2)).expect("the same proposer's other block");
    bench.at(3, 2_500);
    let slashing = bench.maker.proposer_slashing(&one, &other).expect("two headers");
    assert_eq!(hear(&mut bench, Topic::ProposerSlashing, &bent(&slashing, 150)), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::ProposerSlashing, &slashing), Some(Ruling::Accept));
    assert_eq!(hear(&mut bench, Topic::ProposerSlashing, &slashing), Some(Ruling::Ignore));
    let twice = bench.maker.votes(&one, 3, &Who::All).expect("votes");
    let again = bench.maker.votes(&other, 3, &Who::All).expect("votes for the other block");
    let double = bench.maker.attester_slashing(&twice, &again).expect("two votes");
    assert_eq!(hear(&mut bench, Topic::AttesterSlashing, &bent(&double, double.len() - 40)), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::AttesterSlashing, &double), Some(Ruling::Accept));
    assert_eq!(hear(&mut bench, Topic::AttesterSlashing, &double), Some(Ruling::Ignore));
}

#[test]
fn votes_for_blocks_nobody_has_cause_asks_only_up_to_a_limit_and_are_judged_when_their_block_comes() {
    let mut bench = Bench::new("votes-ask", &Setup::minimal(64));
    let made = follow(&mut bench, 3);
    bench.at(4, 2_500);
    let mut asked: Vec<Root> = Vec::new();
    let mut tickets: Vec<(u64, Root)> = Vec::new();
    for tag in 1..=40u8 {
        let block = bench.maker.block(&made[2], 4, &With::tagged(tag)).expect("a block nobody sends");
        let votes = bench.maker.votes(&block, 4, &Who::All).expect("votes");
        let subnet = bench.maker.vote_subnet(&votes, 0);
        let single = bench.maker.single_vote(&votes, 0, votes.committees[0][0]).expect("a vote");
        bench.node.act(&Deed::Heard(Topic::Attestation(subnet), single));
        tickets.push((bench.node.ticket, block));
        let words = bench.said();
        assert_eq!(verdict_of(&words, bench.node.ticket), None, "block {tag}");
        asked.extend(words.into_iter().filter_map(|word| if let Word::Ask(root) = word { Some(root) } else { None }));
    }
    assert_eq!(asked.len(), 32);
    assert!(asked.iter().zip(tickets.iter()).all(|(root, (_, block))| root == block));
    let (ticket, block) = tickets[5];
    bench.node.act(&Deed::Asked(block, bench.maker.signed(&block).to_vec()));
    assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept));
}

#[test]
fn a_builder_that_came_by_deposit_bids_by_gossip_and_its_block_and_payload_are_followed() {
    let mut bench = Bench::new("builder", &gloas());
    let mut head = bench.maker.genesis_root();
    let deposit = bench.maker.builder_deposit(0, 10_000_000_000).expect("a deposit");
    for slot in 1..=36 {
        bench.at(slot, 500);
        let mut with = bench.maker.honest(&head, slot, &Who::All).expect("votes");
        if slot == 1 {
            with.builder_deposits.push(deposit.clone());
        }
        head = bench.maker.block(&head, slot, &with).expect("a block");
        let ticket = bench.gossip(&head);
        assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept), "slot {slot}");
        let ticket = bench.payload(&head);
        assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept), "slot {slot}");
    }
    assert!(bench.head().finalized.epoch >= 1);
    assert_eq!(bench.maker.builder_index(&head, 0).expect("the builders"), Some(0));
    let slot = 37;
    let limit = beaconmaker::genesis::GAS_LIMIT;
    let wish = [0x99u8; 20];
    let builder = (0, 0, 1_000_000_000);
    let proposer = bench.maker.proposer(&head, slot).expect("a proposer");
    let dependent = bench.maker.dependent_root(&head, slot).expect("the dependent block");
    let preferences = bench.maker.preferences(&dependent, slot, proposer, &wish, limit).expect("preferences");
    let bid = bench.maker.bid(&head, slot, builder, true, &wish, limit, 0xb1).expect("a bid");
    bench.at(36, 3_000);
    for member in bench.maker.payload_committee(&head).expect("the committee") {
        let vote = bench.maker.payload_vote(&head, member, true, true).expect("a vote");
        let heard = hear(&mut bench, Topic::PayloadAttestation, &vote);
        assert!(heard == Some(Ruling::Accept) || heard == Some(Ruling::Ignore), "{heard:?}");
    }
    assert_eq!(hear(&mut bench, Topic::Bid, &bid), Some(Ruling::Ignore));
    bench.at(36, 5_000);
    assert_eq!(hear(&mut bench, Topic::Bid, &bid), Some(Ruling::Ignore));
    let foreign = bench.maker.preferences(&dependent, slot, (proposer + 1) % 64, &wish, limit).expect("preferences");
    assert_eq!(hear(&mut bench, Topic::Preferences, &foreign), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::Preferences, &bent(&preferences, 100)), Some(Ruling::Reject));
    assert_eq!(hear(&mut bench, Topic::Preferences, &preferences), Some(Ruling::Accept));
    assert_eq!(hear(&mut bench, Topic::Preferences, &preferences), Some(Ruling::Ignore));
    let forged = bench.maker.bid(&head, slot, (0, 1, 1_000_000_000), true, &wish, limit, 0xb1).expect("a bid");
    assert_eq!(hear(&mut bench, Topic::Bid, &forged), Some(Ruling::Reject));
    let elsewhere = bench.maker.bid(&head, slot, builder, true, &[0x98; 20], limit, 0xb1).expect("a bid");
    assert_eq!(hear(&mut bench, Topic::Bid, &elsewhere), Some(Ruling::Ignore));
    let unknown = bench.maker.bid(&head, slot, (5, 0, 1_000_000_000), true, &wish, limit, 0xb1).expect("a bid");
    assert_eq!(hear(&mut bench, Topic::Bid, &unknown), Some(Ruling::Reject));
    let greedy = bench.maker.bid(&head, slot, (0, 0, 9_500_000_000), true, &wish, limit, 0xb1).expect("a bid");
    assert_eq!(hear(&mut bench, Topic::Bid, &greedy), Some(Ruling::Ignore));
    assert_eq!(hear(&mut bench, Topic::Bid, &bid), Some(Ruling::Accept));
    let lower = bench.maker.bid(&head, slot, (0, 0, 500_000_000), true, &wish, limit, 0xb2).expect("a bid");
    assert_eq!(hear(&mut bench, Topic::Bid, &lower), Some(Ruling::Ignore));
    let higher = bench.maker.bid(&head, slot, (0, 0, 2_000_000_000), true, &wish, limit, 0xb3).expect("a bid");
    assert_eq!(hear(&mut bench, Topic::Bid, &higher), Some(Ruling::Accept));
    for slot in 37..=41 {
        bench.at(slot, 500);
        let mut with = bench.maker.honest(&head, slot, &Who::All).expect("votes");
        with.builder = Some(builder);
        head = bench.maker.block(&head, slot, &with).expect("a block of the builder");
        let ticket = bench.gossip(&head);
        assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept), "slot {slot}");
        assert_eq!((bench.head().node.root, bench.head().node.status), (head, forkchoice::Status::Empty), "slot {slot}");
        let envelope = bench.maker.envelope(&head).to_vec();
        assert_eq!(hear(&mut bench, Topic::Payload, &bent(&envelope, envelope.len() - 40)), Some(Ruling::Reject), "slot {slot}");
        let ticket = bench.payload(&head);
        assert_eq!(verdict_of(&bench.said(), ticket), Some(Ruling::Accept), "slot {slot}");
        assert_eq!((bench.head().node.root, bench.head().node.status), (head, forkchoice::Status::Full), "slot {slot}");
    }
    let before = bench.node.sight();
    bench.stop();
    bench.start(false);
    assert_eq!(bench.node.sight(), before);
}

enum Chore {
    Publish(Vec<u8>),
    Holds(Root, std::time::Duration, std::sync::mpsc::Sender<bool>),
    Stop,
}

struct Watch {
    chores: std::sync::mpsc::Sender<Chore>,
    thread: Option<std::thread::JoinHandle<()>>,
}

struct Looking {
    root: Root,
    until: std::time::Instant,
    answer: std::sync::mpsc::Sender<bool>,
    flying: Option<(u64, std::time::Instant)>,
    next: std::time::Instant,
}

impl Watch {
    fn start(network: &Network, seed: u8, peer: u16) -> Watch {
        use clnet::swarm::Machine;
        let now = clnet::reactor::clock();
        let standing = beaconnet::Standing { head_root: [0; 32], head_slot: 0, finalized_root: [0; 32], finalized_epoch: 0, earliest_slot: 0 };
        let settings = beaconnet::Settings { network: network.clone(), bootnodes: Vec::new(), target_peers: 4, discovery: false, custody_groups: 0, standing, bounds: beaconnet::Bounds::USUAL };
        let mut net = beaconnet::BeaconNet::new(settings, &[seed; 32], now).expect("a network node");
        net.swarm().add_static_peer(None, [127, 0, 0, 1], peer);
        let handle = beaconservice::Handle::start(net, ([127, 0, 0, 1], 0), Some(([127, 0, 0, 1], 0)), 4_096, 1 << 26).expect("its sockets");
        let (chores, inbox) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || Watch::run(handle, inbox));
        Watch { chores, thread: Some(thread) }
    }

    fn run(mut handle: beaconservice::Handle, inbox: std::sync::mpsc::Receiver<Chore>) {
        use beaconnet::service::Do;
        use std::time::{Duration, Instant};
        let mut asked = 0u64;
        let mut looking: Option<Looking> = None;
        loop {
            match inbox.try_recv() {
                Ok(Chore::Publish(bytes)) => {
                    handle.send(Do::Publish { kind: beaconnet::Kind::Block, bytes });
                }
                Ok(Chore::Holds(root, within, answer)) => looking = Some(Looking { root, until: Instant::now() + within, answer, flying: None, next: Instant::now() }),
                Ok(Chore::Stop) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    handle.stop();
                    return;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
            for out in handle.wait(64, 10) {
                match out {
                    beaconnet::Out::Question { ticket, .. } => {
                        handle.send(Do::Answer { ticket, reply: beaconnet::Reply::Chunks { chunks: Vec::new(), last: true } });
                    }
                    beaconnet::Out::Arrival { ticket, .. } => {
                        handle.send(Do::Verdict { ticket, outcome: gossipsub::Validation::Ignore });
                    }
                    beaconnet::Out::Answered { id, chunks, .. } => {
                        if looking.as_ref().is_some_and(|one| one.flying.is_some_and(|flying| flying.0 == id)) {
                            if chunks.is_empty() {
                                if let Some(one) = looking.as_mut() {
                                    one.flying = None;
                                    one.next = Instant::now() + Duration::from_millis(50);
                                }
                            } else if let Some(one) = looking.take() {
                                let _ = one.answer.send(true);
                            }
                        }
                    }
                    _ => {}
                }
            }
            let now = Instant::now();
            if let Some(one) = looking.as_mut() {
                if one.flying.is_some_and(|flying| now >= flying.1 + Duration::from_millis(800)) {
                    one.flying = None;
                }
                if one.flying.is_none() && now >= one.until {
                    if let Some(one) = looking.take() {
                        let _ = one.answer.send(false);
                    }
                } else if one.flying.is_none() && now >= one.next {
                    asked += 1;
                    one.flying = Some((asked, now));
                    handle.send(Do::Ask { id: asked, asked: Asked::BlocksByRoot { roots: vec![one.root] }, preferred: Vec::new(), avoid: Vec::new(), budget: 1 << 22 });
                }
            }
        }
    }

    fn publish(&self, bytes: &[u8]) {
        self.chores.send(Chore::Publish(bytes.to_vec())).expect("the watcher runs");
    }

    fn holds(&mut self, root: &Root, within: std::time::Duration) -> bool {
        let (answer, verdict) = std::sync::mpsc::channel();
        self.chores.send(Chore::Holds(*root, within, answer)).expect("the watcher runs");
        verdict.recv_timeout(within + std::time::Duration::from_secs(5)).unwrap_or(false)
    }

    fn stop(&mut self) {
        let _ = self.chores.send(Chore::Stop);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("the watcher ends");
        }
    }
}

fn listening(port: u16) {
    let started = std::time::Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "nothing listens on port {port}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").expect("a port").local_addr().expect("its address").port()
}

fn whole(network: &Network, folder: &str, state: &str, port: u16, statics: &[u16], vouched: (u64, Root)) -> crate::beacon_full::Full {
    let wish = crate::beacon_full::Wish {
        network: network.clone(),
        name: "pair",
        chain_id: CHAIN,
        folder: folder.to_string(),
        sources: vec![state.to_string()],
        blocks_from: String::new(),
        port,
        peers: 4,
        api: None,
        statics: statics.iter().map(|port| ([127, 0, 0, 1], *port)).collect(),
    };
    let full = crate::beacon_full::Full::start(wish, None).expect("a whole client");
    let last = beacon::follow::Confirmed { hash: [0; 32], slot: vouched.0, beacon_root: vouched.1, signers: 0 };
    full.hear(&crate::consensus::Sight::Head(lightclient::HeadEvent::Finalized(last)));
    listening(port);
    full
}

#[test]
fn a_second_client_syncs_from_the_first_follows_it_by_gossip_and_serves_it_when_it_comes_back() {
    use std::time::Duration;
    const PAST: u64 = 40;
    const AWAY: u64 = 48;
    const BACK: u64 = 57;
    const LAST: u64 = 64;
    let now = crate::beacon_chain::unix_ms();
    let mut setup = Setup::minimal(64);
    setup.slot_ms = 1_000;
    setup.genesis_time = now / 1_000 - PAST;
    let mut maker = Maker::new(&setup).expect("a maker");
    let network = maker.network.clone();
    let genesis = maker.genesis_root();
    let mut made: Vec<Root> = Vec::new();
    let mut head = genesis;
    for slot in 1..=LAST {
        head = maker.extend(&head, slot, &Who::All).expect("a block");
        made.push(head);
    }
    let root_of = |slot: u64| made[slot as usize - 1];
    let base = format!("{}/sw-beacon-chain-{}-pair", std::env::temp_dir().display(), std::process::id());
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("a folder");
    let (first_state, second_state) = (format!("{base}/first.ssz"), format!("{base}/second.ssz"));
    std::fs::write(&first_state, maker.genesis()).expect("a file");
    std::fs::write(&second_state, maker.state_bytes(&root_of(24), 24).expect("a state")).expect("a file");
    let (first_folder, second_folder) = (format!("{base}/first"), format!("{base}/second"));
    let (first_port, second_port) = (free_port(), free_port());
    let mut first = whole(&network, &first_folder, &first_state, first_port, &[], (0, genesis));
    let ahead = network.slot_at(crate::beacon_chain::unix_ms());
    assert!(ahead >= PAST && ahead < AWAY - 4, "slot {ahead}");
    for slot in 1..=ahead {
        first.events.send(Event::Block(maker.signed(&root_of(slot)).to_vec())).expect("the first client listens");
    }
    let mut watch_first = Watch::start(&network, 0xa1, first_port);
    assert!(watch_first.holds(&root_of(ahead), Duration::from_secs(15)), "the first client has the chain");
    let second = whole(&network, &second_folder, &second_state, second_port, &[first_port], (24, root_of(24)));
    let mut watch_second = Watch::start(&network, 0xa2, second_port);
    let mut by_gossip = (0, 0);
    for slot in ahead + 1..=LAST {
        let start = network.slot_start_ms(slot) + 100;
        let now = crate::beacon_chain::unix_ms();
        let in_time = now < start + 300;
        std::thread::sleep(Duration::from_millis(start.saturating_sub(now)));
        if slot == AWAY {
            assert!(watch_second.holds(&root_of(slot - 1), Duration::from_secs(5)), "the second client is at the head before the first goes away");
            first.stop();
        }
        if slot == BACK {
            first = whole(&network, &first_folder, &first_state, first_port, &[second_port], (0, genesis));
        }
        let signed = maker.signed(&root_of(slot)).to_vec();
        watch_first.publish(&signed);
        watch_second.publish(&signed);
        if slot >= AWAY - 4 && in_time {
            by_gossip.1 += 1;
            by_gossip.0 += watch_second.holds(&root_of(slot), Duration::from_millis(500)) as usize;
        }
    }
    assert!(by_gossip.1 >= 6 && by_gossip.0 * 2 >= by_gossip.1, "the second client had {} of {} blocks within their slot", by_gossip.0, by_gossip.1);
    assert!(watch_second.holds(&root_of(LAST), Duration::from_secs(10)), "the second client has the last block");
    let mut third = Watch::start(&network, 0xa3, first_port);
    assert!(third.holds(&root_of(LAST), Duration::from_secs(15)), "the first client has the last block after it came back");
    assert!(third.holds(&root_of(BACK - 2), Duration::from_secs(5)), "and the blocks it missed");
    first.stop();
    second.stop();
    watch_first.stop();
    watch_second.stop();
    third.stop();
    let state = Arc::new(maker.genesis().to_vec());
    let at = crate::beacon_chain::unix_ms();
    let mut sights = Vec::new();
    for (name, folder) in [("pair-first", &first_folder), ("pair-second", &second_folder)] {
        let mut node = Node::new(name, &network, &state, &[], at, Some(&files_of(folder))).expect("the folder opens again");
        sights.push(node.sight());
    }
    assert_eq!(sights[0], sights[1]);
    assert_eq!(sights[0].0, root_of(LAST));
    assert!(sights[0].3.epoch >= 5, "{:?}", sights[0]);
    let _ = std::fs::remove_dir_all(&base);
}

#[path = "beacon_walk.rs"]
mod walk;
