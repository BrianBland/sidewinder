use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use beacon::Network;
use beaconchain::asked::{Envelope, Judge};
use beaconchain::chain::Unsummed;
use beaconchain::gossip::Kind as Topic;
use beaconchain::{anchor, Anchor, Chain, Data, Ears, Everything, Fate, Gathering, Head, Root, Shelf, Until, Waiting};
use beaconnet::node::Reply;
use beaconnet::rangesync::{Judgement, Part, Segment};
use beaconstate::Config;
use beaconstore::{snapshot, Kind, Place, Reader, Settings, Store};
use beaconwire::wire::Asked;
use gossiprules::batch::{outcomes, Factors};
use gossiprules::epochs::Committees;
use gossiprules::verdict::{Awaited, Kind as Ruling};
use gossiprules::{Claim, Look, Verdict};
use keyed::HashMap;

use crate::beacon_checks::{Checked, Checks, Heard, Piece, Ready, Sidecars};
use crate::beacon_exec::Feeder;
use crate::beacon_serve::Errand;
use crate::beacon_view::{Hub, Job, Step};
use crate::consensus::Sight;
use crate::halt;
use crate::run::{hex, write_atomic};

const SLOTS_PER_FILE: u64 = 256;
const WAITING_GOSSIP: usize = 16_384;
const WAITING_GOSSIP_BYTES: usize = 32 << 20;
const GOSSIP_PATIENCE_MS: u64 = 24_000;
const COLUMNS_LATE_MS: u64 = 1_500;
const RECENT_BLOCKS: usize = 128;
const WAITING_BLOCKS: usize = 1_024;
const WAITING_BYTES: usize = 128 << 20;
const PATIENCE_MS: u64 = 600_000;
const NEAR_SLOTS: u64 = 64;
const ASK_AGAIN_MS: u64 = 8_000;
const EPOCHS_PER_STATE: u64 = 16;
const MOST_AGE_EPOCHS: u64 = 225;
const FINAL_STATES: usize = 2;
const COLUMN_EPOCHS: u64 = 4_096;
const HALTED_MS: u64 = 60_000;
const MOST_SERVED: usize = 128;
const MOST_JOBS: usize = 4_096;
const LOST_WINDOW_MS: u64 = 3_600_000;
const MOST_LOST: usize = 6;
const MOST_ASKED: usize = 128;
const MOST_ASKED_FOR_VOTES: usize = 32;
const COLUMNS_AGAIN_MS: u64 = 3_000;
const JOB_SLICE: Duration = Duration::from_millis(1);

pub enum Event {
    Block(Vec<u8>),
    Heard(Heard),
    Checked(Checked),
    Segment(Box<Segment>),
    SegmentsFrom(u64),
    Ready(Ready),
    AskedBlock { conn: u64, root: Root, bytes: Vec<u8> },
    Sidecar { conn: u64, root: Root, bytes: Vec<u8> },
    Sidecars(Sidecars),
    Fed,
    Judged(Root, forkchoice::Verdict),
    Envelope { conn: u64, root: Root, bytes: Vec<u8> },
    Question(u64, Asked),
    Dropped(u64),
    Payload(Root),
    Final(u64, Root),
    Sums(Arc<Committees>),
    Saved(u64, Root, bool),
    Told { root: Root, justified: (u64, Root), finalized: (u64, Root) },
    Job(Box<dyn Job>),
    Stop,
}

pub enum Word {
    Ask(Root),
    AskPayload(Root),
    AskColumns(Root, Vec<u64>),
    Verdict(u64, Ruling),
    Judged(u64, Judgement),
    Reply(u64, Reply),
    Head(Head, u64),
    Refused(Root),
    Blame(u64, &'static str),
}

#[derive(Debug)]
enum Fault {
    Fatal(String),
    Lost(String),
}

impl From<String> for Fault {
    fn from(reason: String) -> Fault {
        Fault::Fatal(reason)
    }
}

fn lost(what: impl std::fmt::Display, trouble: impl std::fmt::Debug) -> Fault {
    Fault::Lost(format!("{what}: {trouble:?}"))
}

pub fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64)
}

#[derive(Clone)]
pub struct Clock(Option<Arc<AtomicU64>>);

impl Clock {
    pub fn real() -> Clock {
        Clock(None)
    }

    pub fn held(at: &Arc<AtomicU64>) -> Clock {
        Clock(Some(Arc::clone(at)))
    }

    pub fn now(&self) -> u64 {
        self.0.as_ref().map_or_else(unix_ms, |at| at.load(Ordering::Relaxed))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    Busy,
    Idle,
    Stopped,
}

pub struct Disk {
    pub clock: Clock,
    folder: String,
    chain_id: u64,
    store: Store,
    columns: Store,
    network: Network,
    recent: Vec<(Root, Arc<Vec<u8>>)>,
    hub: Option<Arc<Hub>>,
}

impl Disk {
    pub fn open(folder: &str, network: &Network, chain_id: u64) -> Result<Disk, String> {
        let open = |name: &str| {
            let present = numbered(folder, name, ".index")?;
            Store::open(Settings { prefix: format!("{folder}/{name}").as_bytes(), chain: chain_id, slots_per_file: SLOTS_PER_FILE }, &present).map_err(|error| format!("{folder}: {error:?}"))
        };
        Ok(Disk { clock: Clock::real(), folder: folder.to_string(), chain_id, store: open("blocks-")?, columns: open("columns-")?, network: network.clone(), recent: Vec::new(), hub: None })
    }

    pub fn readers(&self) -> (Reader, Reader) {
        (Reader::new(format!("{}/blocks-", self.folder).as_bytes(), self.chain_id), Reader::new(format!("{}/columns-", self.folder).as_bytes(), self.chain_id))
    }

    pub fn show_to(&mut self, hub: Arc<Hub>) {
        for kind in [Kind::Block, Kind::Envelope] {
            for place in self.store.range(0, u64::MAX, kind) {
                hub.stored(place);
            }
        }
        self.hub = Some(hub);
    }

    pub fn columns_of(&self, root: &Root) -> Vec<Place> {
        (0..=u8::MAX).filter_map(|column| self.columns.find(root, Kind::Column(column))).collect()
    }

    pub fn begin(&self, slot: u64) -> Result<(), String> {
        std::fs::write(format!("{}/since", self.folder), format!("{slot}\n")).map_err(|error| format!("{}: {error}", self.folder))
    }

    fn since(&self) -> u64 {
        std::fs::read_to_string(format!("{}/since", self.folder)).ok().and_then(|text| text.trim().parse().ok()).unwrap_or(u64::MAX)
    }

    pub fn hold(&mut self, slot: u64, root: &Root, kind: Kind, plain: &[u8]) {
        let store = if let Kind::Column(_) = kind { &mut self.columns } else { &mut self.store };
        if store.find(root, kind).is_none() {
            if let Err(error) = store.put(slot, root, kind, &framed(&self.network, slot, plain)) {
                halt::stop(&format!("the beacon store: {error:?}"));
            }
            if let (Some(hub), Some(place)) = (&self.hub, store.find(root, kind)) {
                hub.stored(place);
            }
        }
    }

    fn orphan(&mut self, slot: u64, root: &Root) {
        for store in [&mut self.store, &mut self.columns] {
            if let Err(error) = store.orphan(slot, root) {
                halt::stop(&format!("the beacon store: {error:?}"));
            }
        }
        if let Some(hub) = &self.hub {
            hub.orphaned(slot, root);
        }
    }

    fn states(&self) -> String {
        format!("{}/state-", self.folder)
    }

    fn final_file(&self) -> String {
        format!("{}/final", self.folder)
    }

    fn write_final(&self, slot: u64, root: &Root) -> std::io::Result<()> {
        write_atomic(&self.final_file(), format!("{slot} 0x{}\n", hex(root)).as_bytes())
    }

    fn can_start_from(&self, slot: u64) -> bool {
        self.store.range(slot + 1, slot.next_multiple_of(self.network.preset.slots_per_epoch) - slot, Kind::Block).is_empty()
    }

    pub fn newest_state(&self, threads: usize) -> Option<Anchor> {
        let last = std::fs::read_to_string(self.final_file()).ok()?;
        let last: u64 = last.split(' ').next()?.parse().ok()?;
        let oldest = self.network.slot_at(self.clock.now()).saturating_sub(MOST_AGE_EPOCHS * self.network.preset.slots_per_epoch);
        let mut slots = numbered(&self.folder, "state-", ".state").ok()?;
        slots.sort_unstable();
        while let Some(slot) = slots.pop() {
            let start = slot.next_multiple_of(self.network.preset.slots_per_epoch);
            if start > last || slot < oldest || !self.can_start_from(slot) {
                continue;
            }
            match snapshot::read(self.states().as_bytes(), self.chain_id, slot) {
                Ok(held) => match anchor::read(&self.network, &held.bytes, threads) {
                    Ok(anchor) if anchor.root == held.root => return Some(anchor),
                    Ok(_) => say!("W\tstate\tslot={slot}\tof another block"),
                    Err(fault) => say!("W\tstate\tslot={slot}\t{fault:?}"),
                },
                Err(error) => {
                    say!("W\tstate\tslot={slot}\t{error:?}");
                    if let ledger::Error::Damaged = error {
                        snapshot::remove(self.states().as_bytes(), slot);
                    }
                }
            }
        }
        None
    }

    fn bodies_after(&self, slot: u64) -> Vec<Place> {
        self.store.range(slot + 1, u64::MAX, Kind::Block)
    }

    fn read(&self, place: &Place) -> Option<Vec<u8>> {
        let mut framed = Vec::new();
        self.store.read(place, &mut framed).ok()?;
        unframed(&framed)
    }

    pub fn sync(&mut self) -> Result<(), String> {
        self.store.sync().and_then(|()| self.columns.sync()).map_err(|error| format!("the beacon store: {error:?}"))
    }
}

fn numbered(folder: &str, before: &str, after: &str) -> Result<Vec<u64>, String> {
    let entries = std::fs::read_dir(folder).map_err(|error| format!("{folder}: {error}"))?;
    let number = |name: &str| name.strip_prefix(before).and_then(|name| name.strip_suffix(after)).and_then(|digits| digits.parse().ok());
    Ok(entries.flatten().filter_map(|entry| entry.file_name().to_str().and_then(number)).collect())
}

fn framed(network: &Network, slot: u64, plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plain.len() / 2 + 64);
    out.extend_from_slice(&network.digest_at(slot / network.preset.slots_per_epoch));
    let mut length = plain.len() as u64;
    while length >= 128 {
        out.push(length as u8 | 128);
        length >>= 7;
    }
    out.push(length as u8);
    snappy::frame::encode(plain, &mut out);
    out
}

pub fn unframed(framed: &[u8]) -> Option<Vec<u8>> {
    let (mut length, mut shift, mut at) = (0u64, 0u32, 4usize);
    loop {
        let byte = *framed.get(at)?;
        at += 1;
        length |= u64::from(byte & 127).checked_shl(shift)?;
        shift += 7;
        if byte & 128 == 0 {
            break;
        }
    }
    let mut decoder = snappy::frame::Decoder::new(usize::try_from(length).ok()?);
    decoder.feed(&framed[at..]).ok()?;
    decoder.is_done().then(|| std::mem::take(&mut decoder.plain))
}

impl Shelf for Disk {
    fn keep(&mut self, root: &Root, slot: u64, signed: &[u8]) {
        self.hold(slot, root, Kind::Block, signed);
        if self.recent.len() >= RECENT_BLOCKS {
            self.recent.remove(0);
        }
        self.recent.push((*root, Arc::new(signed.to_vec())));
    }

    fn body(&self, root: &Root) -> Option<Vec<u8>> {
        if let Some((_, body)) = self.recent.iter().rev().find(|(held, _)| held == root) {
            return Some(body.as_ref().clone());
        }
        self.read(&self.store.find(root, Kind::Block)?)
    }
}

struct Columns(Option<Gathering>);

impl Data for Columns {
    fn here(&self, root: &Root, slot: u64, commitments: usize) -> bool {
        self.0.as_ref().is_none_or(|gathering| gathering.here(root, slot, commitments))
    }
}

pub struct Runner {
    chain: Chain<Disk>,
    network: Network,
    events: Receiver<Event>,
    tell: Box<dyn FnMut(Word) + Send>,
    sums: Sums,
    clock: Clock,
    waiting: Waiting<Vec<u8>>,
    parked: Waiting<Heard>,
    ears: Ears,
    checks: Checks,
    judge: Arc<Judge>,
    factors: Factors,
    feeder: Option<Arc<Feeder>>,
    columns: Columns,
    lacking: Vec<(Root, u64)>,
    due: VecDeque<u64>,
    heeded_from: u64,
    ready: HashMap<u64, Ready>,
    halted: Option<(Root, u64, Part)>,
    custody: Vec<u64>,
    errands: Option<Sender<Errand>>,
    since: u64,
    orphaned_to: u64,
    asked: HashMap<Until, u64>,
    finals: Vec<(u64, Root)>,
    head: Option<Head>,
    saves: Saves,
    saving: bool,
    saved: Vec<(u64, Root)>,
    last_final: u64,
    prepared: u64,
    agreed: (u64, u64),
    jobs: VecDeque<Box<dyn Job>>,
    stalled: Vec<Box<dyn Job>>,
    seed: [u8; 32],
    lost: Vec<u64>,
}

enum Sums {
    Thread(Sender<Unsummed>),
    Here(Sender<Event>),
}

impl Sums {
    fn send(&self, job: Unsummed) -> bool {
        match self {
            Sums::Thread(jobs) => jobs.send(job).is_ok(),
            Sums::Here(events) => events.send(Event::Sums(Arc::new(job.summed()))).is_ok(),
        }
    }
}

enum Saves {
    Thread(Sender<(u64, Root, Vec<u8>)>),
    Here(Sender<Event>, String, u64),
}

impl Saves {
    fn send(&self, (slot, root, bytes): (u64, Root, Vec<u8>)) -> bool {
        match self {
            Saves::Thread(jobs) => jobs.send((slot, root, bytes)).is_ok(),
            Saves::Here(events, prefix, chain_id) => {
                let good = saved(prefix, *chain_id, slot, &root, &bytes);
                events.send(Event::Saved(slot, root, good)).is_ok()
            }
        }
    }
}

fn saved(prefix: &str, chain_id: u64, slot: u64, root: &Root, bytes: &[u8]) -> bool {
    let written = snapshot::write(prefix.as_bytes(), chain_id, slot, root, bytes);
    if let Err(error) = &written {
        say!("W\tstate\tslot={slot}\tnot written: {error:?}");
        snapshot::remove(prefix.as_bytes(), slot);
    }
    written.is_ok()
}

fn summing(events: Sender<Event>) -> Result<Sender<Unsummed>, String> {
    let (sender, jobs) = channel::<Unsummed>();
    let work = move || {
        while let Ok(job) = jobs.recv() {
            if events.send(Event::Sums(Arc::new(job.summed()))).is_err() {
                return;
            }
        }
    };
    std::thread::Builder::new().name(String::from("beacon-sums")).spawn(work).map_err(|error| error.to_string())?;
    Ok(sender)
}

fn saving(events: Sender<Event>, prefix: String, chain_id: u64) -> Result<Sender<(u64, Root, Vec<u8>)>, String> {
    let (sender, jobs) = channel::<(u64, Root, Vec<u8>)>();
    let work = move || {
        while let Ok((slot, root, bytes)) = jobs.recv() {
            let good = saved(&prefix, chain_id, slot, &root, &bytes);
            if events.send(Event::Saved(slot, root, good)).is_err() {
                return;
            }
        }
    };
    std::thread::Builder::new().name(String::from("beacon-states")).spawn(work).map_err(|error| error.to_string())?;
    Ok(sender)
}

impl Runner {
    pub fn new(anchor: Anchor, network: &Network, disk: Disk, seed: &[u8; 32], events: (Sender<Event>, Receiver<Event>), tell: Box<dyn FnMut(Word) + Send>, feeder: Option<Feeder>) -> Result<Runner, String> {
        Runner::made(anchor, network, disk, seed, events, tell, feeder, true)
    }

    pub fn alone(anchor: Anchor, network: &Network, disk: Disk, seed: &[u8; 32], events: (Sender<Event>, Receiver<Event>), tell: Box<dyn FnMut(Word) + Send>, feeder: Option<Feeder>) -> Result<Runner, String> {
        Runner::made(anchor, network, disk, seed, events, tell, feeder, false)
    }

    fn made(anchor: Anchor, network: &Network, disk: Disk, seed: &[u8; 32], events: (Sender<Event>, Receiver<Event>), tell: Box<dyn FnMut(Word) + Send>, feeder: Option<Feeder>, threads: bool) -> Result<Runner, String> {
        let clock = disk.clock.clone();
        let config = Config::of(network).ok_or("this node does not know the rules of that network")?;
        let since = disk.since();
        let feeder = feeder.map(Arc::new);
        let chain = Chain::new(anchor, &config, network.genesis_time * 1000, network.attester_slashings_disabled_epoch, seed, disk).map_err(|trouble| format!("the state to start from: {trouble:?}"))?;
        let ears = Ears::new(&config, chain.forms(), network.genesis_time, network.attester_slashings_disabled_epoch);
        let lanes = std::thread::available_parallelism().map_or(2, |count| (count.get() / 4).clamp(2, 8));
        let judge = Arc::new(Judge::new(&config, chain.forms(), network.genesis_time));
        let (prefix, chain_id) = (chain.shelf().states(), chain.shelf().chain_id);
        let (checks, saves, sums) = if threads {
            (Checks::start(lanes, &judge, feeder.clone(), &events.0)?, Saves::Thread(saving(events.0.clone(), prefix, chain_id)?), Sums::Thread(summing(events.0)?))
        } else {
            (Checks::alone(&judge, feeder.clone(), &events.0), Saves::Here(events.0.clone(), prefix, chain_id), Sums::Here(events.0))
        };
        Ok(Runner {
            chain,
            network: network.clone(),
            events: events.1,
            tell,
            sums,
            clock,
            waiting: Waiting::new(WAITING_BLOCKS, WAITING_BYTES),
            parked: Waiting::new(WAITING_GOSSIP, WAITING_GOSSIP_BYTES),
            ears,
            checks,
            judge,
            factors: Factors::new(crate::run::random()),
            feeder,
            columns: Columns(None),
            lacking: Vec::new(),
            due: VecDeque::new(),
            heeded_from: 0,
            ready: HashMap::default(),
            halted: None,
            custody: Vec::new(),
            errands: None,
            since,
            orphaned_to: 0,
            asked: HashMap::default(),
            finals: Vec::new(),
            head: None,
            saves,
            saving: false,
            saved: Vec::new(),
            last_final: 0,
            prepared: 0,
            agreed: (0, 0),
            jobs: VecDeque::new(),
            stalled: Vec::new(),
            seed: *seed,
            lost: Vec::new(),
        })
    }

    pub fn join(&mut self, sampled: &[u64], custody: Vec<u64>, errands: Sender<Errand>) {
        self.columns = Columns(Some(Gathering::new(sampled)));
        self.custody = custody;
        self.errands = Some(errands);
    }

    pub fn standing(&mut self) -> Result<(Head, u64), String> {
        self.look("start", Instant::now()).map_err(|fault| format!("{fault:?}"))?;
        self.head.map(|head| (head, self.since)).ok_or(String::from("no head"))
    }

    pub fn replay(&mut self) -> Result<u64, String> {
        self.chain.tick(self.clock.now()).map_err(|trouble| format!("the first tick: {trouble:?}"))?;
        let anchor = self.chain.walker().slot();
        let started = Instant::now();
        let places = self.chain.shelf().bodies_after(self.chain.store().oldest().1);
        let (mut claimed, mut last, mut count) = (None, anchor, 0);
        self.replay_envelope(&self.chain.store().oldest().0);
        for place in places {
            let Some(body) = self.chain.shelf().read(&place) else { continue };
            let mut fate = self.chain.import(&body, &Everything, true);
            if let Fate::NoPayload(_, parent) = fate {
                let _ = self.chain.payload_here(&parent, None);
                fate = self.chain.import(&body, &Everything, true);
            }
            match fate {
                Fate::Imported(root) => {
                    self.replay_envelope(&root);
                    claimed = body.get(100 + 48..100 + 80).map(<[u8]>::to_vec);
                    last = last.max(place.slot);
                    count += 1;
                }
                Fate::Known(_) | Fate::Old(_) | Fate::NoParent(_, _) => {}
                Fate::Stuck(_, trouble) => return Err(format!("the stored block of slot {}: {trouble:?}", place.slot)),
                other => {
                    say!("W\treplay\tslot={}\t0x{}\t{other:?}", place.slot, hex(&place.root));
                    self.chain.shelf_mut().orphan(place.slot, &place.root);
                }
            }
        }
        if claimed.is_some_and(|claimed| claimed != self.chain.state_root()) {
            return Err(format!("the stored state and blocks in {} do not fit together; without that folder the node starts from a checkpoint again", self.chain.shelf().folder));
        }
        drop(self.chain.take_unsummed());
        if count > 0 {
            say!("I\treplayed\tblocks={count}\tslot={last}\tms={}", started.elapsed().as_millis());
        }
        self.saved = numbered(&self.chain.shelf().folder, "state-", ".state")?.into_iter().map(|slot| (slot, [0; 32])).collect();
        Ok(last)
    }

    fn replay_envelope(&mut self, root: &Root) {
        let disk = self.chain.shelf();
        let sent = disk.store.find(root, Kind::Envelope).and_then(|place| disk.read(&place)).and_then(|bytes| self.judge.envelope_of(&bytes));
        if let Some(sent) = sent {
            let _ = self.chain.payload_here(root, Some(&sent));
        }
    }

    pub fn keep_start(&mut self) -> Result<(), String> {
        let start = self.chain.finalized();
        let slot = start.epoch * self.network.preset.slots_per_epoch;
        self.chain.shelf().write_final(slot, &start.root).map_err(|error| format!("{}: {error}", self.chain.shelf().folder))?;
        self.last_final = slot;
        self.save().map_err(|fault| format!("{fault:?}"))
    }

    fn restart(&mut self, reason: &str) -> Result<(), String> {
        let now = self.clock.now();
        self.lost.retain(|when| *when + LOST_WINDOW_MS > now);
        self.lost.push(now);
        say!("W\tlost\t{reason}\ttimes={}", self.lost.len());
        if self.lost.len() > MOST_LOST {
            return Err(format!("{reason}; the consensus client began again from its folder {MOST_LOST} times within an hour and came back to this"));
        }
        let old = self.chain.shelf_mut();
        old.sync()?;
        let (folder, chain_id, clock, hub) = (old.folder.clone(), old.chain_id, old.clock.clone(), old.hub.clone());
        let mut disk = Disk::open(&folder, &self.network, chain_id)?;
        disk.clock = clock;
        if let Some(hub) = hub {
            disk.show_to(hub);
        }
        let threads = std::thread::available_parallelism().map_or(4, |count| count.get().min(16));
        let anchor = disk.newest_state(threads).ok_or_else(|| format!("{reason}; and {folder} holds no state to begin again from"))?;
        let config = Config::of(&self.network).ok_or("this node does not know the rules of that network")?;
        let slashings = self.network.attester_slashings_disabled_epoch;
        self.chain = Chain::new(anchor, &config, self.network.genesis_time * 1000, slashings, &self.seed, disk).map_err(|trouble| format!("the state to start from: {trouble:?}"))?;
        self.ears = Ears::new(&config, self.chain.forms(), self.network.genesis_time, slashings);
        for heard in self.parked.expired(u64::MAX).into_iter().chain(self.checks.forget()) {
            (self.tell)(Word::Verdict(heard.ticket, Ruling::Ignore));
        }
        self.waiting = Waiting::new(WAITING_BLOCKS, WAITING_BYTES);
        self.lacking.clear();
        self.due.clear();
        self.ready.clear();
        self.halted = None;
        self.asked.clear();
        self.stalled.clear();
        (self.head, self.orphaned_to, self.last_final, self.prepared) = (None, 0, 0, 0);
        self.replay()?;
        self.look("again", Instant::now()).map_err(|fault| format!("{fault:?}"))
    }

    fn save(&mut self) -> Result<(), Fault> {
        let started = Instant::now();
        let (slot, root, bytes) = self.chain.state_bytes().map_err(|trouble| lost("the state to save", trouble))?;
        say!("I\tstate\tslot={slot}\tbytes={}\tus={}", bytes.len(), started.elapsed().as_micros());
        self.saving = self.saves.send((slot, root, bytes));
        Ok(())
    }

    fn tidy(&mut self) {
        self.lacking.retain(|(root, _)| self.chain.facts().find(root).is_some());
        let finalized = self.chain.finalized();
        let first = finalized.epoch * self.network.preset.slots_per_epoch;
        if first > self.last_final {
            self.last_final = first;
            if let Err(error) = self.chain.shelf().write_final(first, &finalized.root) {
                say!("W\tfinal\t{error}");
            }
        }
        self.leave_behind(first);
        self.saved.sort_unstable();
        let prefix = self.chain.shelf().states();
        let mut good = 0;
        for at in (0..self.saved.len()).rev() {
            let (slot, root) = self.saved[at];
            if slot > first {
                continue;
            }
            let ours = self.chain.shelf().can_start_from(slot) && (root == [0; 32] || self.chain.on_our_chain(slot, &root) != Some(false));
            good += ours as usize;
            if !ours || good > FINAL_STATES {
                snapshot::remove(prefix.as_bytes(), slot);
                self.saved.remove(at);
            }
        }
    }

    fn leave_behind(&mut self, first: u64) {
        let from = self.orphaned_to.max(first.saturating_sub(self.chain.config().preset.slots_per_historical_root / 2));
        for place in self.chain.shelf().store.range(from, first.saturating_sub(from), Kind::Block) {
            if self.chain.on_our_chain(place.slot, &place.root) == Some(false) {
                self.chain.shelf_mut().orphan(place.slot, &place.root);
            }
        }
        self.orphaned_to = self.orphaned_to.max(first);
        let oldest = self.chain.now().saturating_sub(COLUMN_EPOCHS * self.network.preset.slots_per_epoch);
        self.chain.shelf_mut().columns.drop_before(oldest);
    }

    fn near(&self) -> bool {
        self.head.as_ref().is_some_and(|head| head.slot + NEAR_SLOTS >= self.chain.now())
    }

    pub fn run(mut self) -> Result<(), String> {
        while self.pass(true)? != Pass::Stopped {}
        Ok(())
    }

    pub fn times_lost(&self) -> usize {
        self.lost.len()
    }

    pub fn pass(&mut self, patient: bool) -> Result<Pass, String> {
        match self.round(patient) {
            Ok(pass) => Ok(pass),
            Err(Fault::Fatal(reason)) => Err(reason),
            Err(Fault::Lost(reason)) => self.restart(&reason).map(|()| Pass::Busy),
        }
    }

    fn round(&mut self, patient: bool) -> Result<Pass, Fault> {
        let now = self.clock.now();
        if self.chain.tick(now).map_err(|trouble| lost("the clock", trouble))? {
            self.turn(now)?;
        }
        let slot = self.chain.now();
        let start = self.network.slot_start_ms(slot);
        let idle = start + self.network.slot_ms * 2 / 3;
        if self.prepared < slot && now >= idle {
            self.prepare(slot)?;
        }
        let next = if self.prepared < slot { idle } else { start + self.network.slot_ms };
        for heard in self.checks.stale(now) {
            (self.tell)(Word::Verdict(heard.ticket, Ruling::Ignore));
        }
        self.checks.hand_out();
        self.ask_for_columns();
        let advanced = self.advance()?;
        let patience = match (advanced || !self.jobs.is_empty(), self.lacking.is_empty()) {
            (true, _) => 0,
            (false, true) => next.saturating_sub(self.clock.now()).max(1),
            (false, false) => next.saturating_sub(self.clock.now()).clamp(1, 250),
        };
        let event = if patient {
            self.events.recv_timeout(Duration::from_millis(patience))
        } else {
            self.events.try_recv().map_err(|error| if error == TryRecvError::Empty { RecvTimeoutError::Timeout } else { RecvTimeoutError::Disconnected })
        };
        match event {
            Ok(Event::Stop) => Ok(self.chain.shelf_mut().sync().map(|()| Pass::Stopped)?),
            Ok(event) => self.take(event).map(|()| Pass::Busy),
            Err(RecvTimeoutError::Timeout) => {
                let due = self.prepared < slot && self.clock.now() >= idle;
                Ok(if advanced || due || self.answer() { Pass::Busy } else { Pass::Idle })
            }
            Err(RecvTimeoutError::Disconnected) => Ok(Pass::Stopped),
        }
    }

    fn answer(&mut self) -> bool {
        let Some(mut job) = self.jobs.pop_front() else { return false };
        let began = Instant::now();
        let step = job.step(&mut self.chain, began + JOB_SLICE);
        if let Some(hub) = &self.chain.shelf().hub {
            hub.worked(began.elapsed());
        }
        match step {
            Step::Done => {}
            Step::More => self.jobs.push_back(job),
            Step::Blocked => self.stalled.push(job),
        }
        true
    }

    fn show(&mut self) {
        self.jobs.extend(self.stalled.drain(..));
        if let (Some(hub), Some(head)) = (&self.chain.shelf().hub, &self.head) {
            hub.show(&self.chain, head, self.since);
            if let Some(line) = hub.work_told() {
                say!("{line}");
            }
        }
    }

    fn turn(&mut self, now: u64) -> Result<(), Fault> {
        let slot = self.chain.now();
        self.prepared = self.prepared.min(slot);
        crate::beacon_metrics::clock(slot);
        let ready = self.waiting.woken(&Until::Slot(slot));
        self.blocks(ready)?;
        drop(self.waiting.expired(now));
        for heard in self.parked.expired(now) {
            (self.tell)(Word::Verdict(heard.ticket, Ruling::Ignore));
        }
        for until in self.waiting.untils().into_iter().chain(self.parked.untils()) {
            self.want(until, now, MOST_ASKED);
        }
        if let Some((parent, _, Part::Envelopes)) = self.halted {
            self.want(Until::Payload(parent), now, usize::MAX);
        }
        let first = self.chain.facts().first_slot(self.chain.finalized().epoch);
        self.ears.turn(now, first);
        if let Some(gathering) = &mut self.columns.0 {
            gathering.drop_before(first);
            gathering.no_data_before(slot.saturating_sub(COLUMN_EPOCHS * self.network.preset.slots_per_epoch));
        }
        self.wake(Until::Slot(slot))?;
        self.asked.retain(|_, when| when.abs_diff(now) < ASK_AGAIN_MS);
        if self.near() {
            let started = Instant::now();
            let confirmed = self.chain.confirm();
            if let Err(trouble) = confirmed {
                say!("I\tunconfirmed\tslot={slot}\t{trouble:?}");
            }
            self.look("turn", started)?;
            self.choose();
        }
        Ok(self.chain.shelf_mut().sync()?)
    }

    fn advance(&mut self) -> Result<bool, Fault> {
        let Some(serial) = self.due.front().copied() else { return Ok(false) };
        let now = self.clock.now();
        if self.halted.is_some_and(|(_, until, _)| now < until && until <= now + HALTED_MS) {
            return Ok(false);
        }
        let Some(ready) = self.ready.get_mut(&serial) else { return Ok(false) };
        let judged = match (ready.bad, self.halted.take()) {
            (Some(part), _) => Some(Judgement::Bad(part)),
            (None, Some((_, _, part))) => Some(Judgement::Bad(part)),
            (None, None) => match ready.pieces.pop_front() {
                None => Some(Judgement::Good),
                Some(piece) => self.piece(serial, piece)?.map(Judgement::Bad),
            },
        };
        if let Some(judgement) = judged {
            self.due.pop_front();
            self.ready.remove(&serial);
            if judgement != Judgement::Good {
                self.due.clear();
                self.ready.clear();
                self.heeded_from = u64::MAX;
                self.checks.drop_segments();
            }
            (self.tell)(Word::Judged(serial, judgement));
        }
        Ok(true)
    }

    fn piece(&mut self, serial: u64, piece: Piece) -> Result<Option<Part>, Fault> {
        for (index, bytes) in &piece.columns {
            self.column(piece.root, piece.slot, *index, bytes)?;
        }
        let started = Instant::now();
        let fate = self.chain.import(&piece.block, &self.columns, false);
        let bad = match &fate {
            Fate::Known(root) if self.chain.is_pending(root) => {
                self.lack(*root);
                Some(Part::Columns)
            }
            Fate::Imported(_) | Fate::Known(_) | Fate::Old(_) => None,
            Fate::NoData(root) => {
                self.lack(*root);
                Some(Part::Columns)
            }
            Fate::NoPayload(_, parent) | Fate::ParentPending(_, parent) => {
                let part = if let Fate::NoPayload(..) = fate { Part::Envelopes } else { Part::Columns };
                if part == Part::Envelopes {
                    self.want(Until::Payload(*parent), self.clock.now(), usize::MAX);
                }
                self.halted = Some((*parent, self.clock.now() + HALTED_MS, part));
                if let Some(ready) = self.ready.get_mut(&serial) {
                    ready.pieces.push_front(piece);
                }
                return Ok(None);
            }
            Fate::Stuck(root, trouble) => return Err(lost(format!("the block 0x{}", hex(root)), trouble)),
            Fate::Early(..) | Fate::NoParent(..) | Fate::Refused(..) => Some(Part::Blocks),
        };
        if bad.is_some() {
            say!("W\trange\tslot={}\t0x{}\t{fate:?}", piece.slot, hex(&piece.root));
            return Ok(bad);
        }
        if let Fate::Imported(_) = fate {
            let ready = self.landed(fate, None, started)?;
            self.blocks(ready)?;
        }
        if let Some(envelope) = piece.envelope {
            if !self.asked_envelope(&piece.root, envelope)? {
                return Ok(Some(Part::Envelopes));
            }
        }
        Ok(None)
    }

    fn keep_column(&mut self, root: &Root, slot: u64, index: u64, plain: &[u8]) -> bool {
        if self.custody.contains(&index) {
            self.chain.shelf_mut().hold(slot, root, Kind::Column(index as u8), plain);
        }
        self.columns.0.as_mut().is_some_and(|gathering| gathering.note(root, slot, index))
    }

    fn signed_well(&mut self, claim: &Claim, bytes: &[u8]) -> bool {
        let found = outcomes(std::slice::from_ref(claim), &[bytes], None, &mut self.factors);
        claim.after_signatures.is_accept() && claim.after_cells.is_accept() && found.iter().all(|outcome| outcome.signatures.iter().take(claim.sets.len()).all(|good| *good))
    }

    fn asked_envelope(&mut self, root: &Root, bytes: Vec<u8>) -> Result<bool, Fault> {
        let now = self.clock.now();
        let claim = self.judge.envelope_of(&bytes).and_then(|sent| self.ears.look_asked(&self.chain, &bytes, root, sent.slot, now));
        if !claim.is_some_and(|claim| self.signed_well(&claim, &bytes)) {
            return Ok(false);
        }
        self.envelope(bytes)?;
        Ok(true)
    }

    fn asked_block(&mut self, conn: u64, root: &Root, bytes: Vec<u8>) -> Result<(), Fault> {
        if self.chain.facts().find(root).is_some() {
            return Ok(());
        }
        let claim = self.ears.look_asked_block(&self.chain, &bytes, root, self.clock.now());
        if !claim.is_some_and(|claim| self.signed_well(&claim, &bytes)) {
            (self.tell)(Word::Blame(conn, "another block than the one asked for"));
            return Ok(());
        }
        self.feed_asked(&bytes);
        self.block(bytes)
    }

    fn envelope(&mut self, bytes: Vec<u8>) -> Result<(), Fault> {
        self.feed(true, &bytes);
        let Some(sent) = self.judge.envelope_of(&bytes) else { return Ok(()) };
        let (root, slot) = (sent.root, sent.slot);
        if self.chain.payload_here(&root, Some(&sent)).is_ok() {
            self.chain.shelf_mut().hold(slot, &root, Kind::Envelope, &bytes);
            self.halted = self.halted.filter(|(parent, _, _)| *parent != root);
        }
        self.wake(Until::Payload(root))?;
        let ready = self.waiting.woken(&Until::Payload(root));
        self.blocks(ready)
    }

    fn judged(&mut self, hash: &Root, verdict: forkchoice::Verdict) -> Result<(), Fault> {
        let gone = self.chain.judged(hash, verdict).map_err(|refusal| lost(format!("the payload 0x{}", hex(hash)), refusal))?;
        for (slot, root) in &gone {
            self.chain.shelf_mut().orphan(*slot, root);
        }
        if let forkchoice::Verdict::Invalid(_) = verdict {
            say!("W\tpayload\t0x{}\t{verdict:?}\tblocks_dropped={}", hex(hash), gone.len());
        }
        if !gone.is_empty() || self.head.is_some_and(|head| head.hash == *hash) {
            return self.look("verdict", Instant::now());
        }
        Ok(())
    }

    fn feed(&mut self, gloas: bool, bytes: &[u8]) {
        if self.feeder.is_some() && self.near() {
            self.checks.add_feed(gloas, bytes.to_vec());
        }
    }

    fn feed_asked(&mut self, signed: &[u8]) {
        let slot = signed.get(100..108).and_then(|bytes| bytes.try_into().ok()).map_or(u64::MAX, u64::from_le_bytes);
        if !self.chain.is_gloas(slot) {
            self.feed(false, signed);
        }
    }

    fn choose(&self) {
        if let (Some(feeder), Some(head), true) = (&self.feeder, &self.head, self.near()) {
            (feeder.tell)(Sight::Chosen { head: head.hash, safe: head.safe, finalized: head.finalized_hash });
        }
    }

    fn question(&mut self, ticket: u64, asked: &Asked) {
        let places = self.places(asked);
        say!("P\tbeacon\tanswer\t{ticket}\t{}", places.as_ref().map_or(String::from("not kept"), |places| format!("chunks={}", places.len())));
        let Some(errands) = &self.errands else { return };
        match places {
            Some(places) => drop(errands.send(Errand::Open(ticket, places))),
            None => (self.tell)(Word::Reply(ticket, Reply::Unavailable)),
        }
    }

    fn on_chain(&self, start: u64, count: u64) -> Vec<Place> {
        let finalized = self.chain.finalized().epoch * self.network.preset.slots_per_epoch;
        let mut places = self.chain.shelf().store.range(start, count.min(MOST_SERVED as u64), Kind::Block);
        places.retain(|place| place.slot <= finalized || self.chain.on_our_chain(place.slot, &place.root) == Some(true));
        places
    }

    fn places(&self, asked: &Asked) -> Option<Vec<Place>> {
        let disk = self.chain.shelf();
        let there = |start: &u64| *start >= self.since;
        Some(match asked {
            Asked::BlocksByRange { start, count } if there(start) => self.on_chain(*start, *count),
            Asked::EnvelopesByRange { start, count } if there(start) => self.on_chain(*start, *count).iter().filter_map(|block| disk.store.find(&block.root, Kind::Envelope)).collect(),
            Asked::ColumnsByRange { start, count, columns } if there(start) => {
                let of_block = |block: Place| columns.iter().filter_map(move |column| disk.columns.find(&block.root, Kind::Column(u8::try_from(*column).ok()?)));
                self.on_chain(*start, *count).into_iter().flat_map(of_block).collect()
            }
            Asked::BlocksByRange { .. } | Asked::EnvelopesByRange { .. } | Asked::ColumnsByRange { .. } => return None,
            Asked::BlocksByRoot { roots } => roots.iter().take(MOST_SERVED).filter_map(|root| disk.store.find(root, Kind::Block)).collect(),
            Asked::EnvelopesByRoot { roots } => roots.iter().take(MOST_SERVED).filter_map(|root| disk.store.find(root, Kind::Envelope)).collect(),
            Asked::ColumnsByRoot { wanted } => {
                let one = |(root, columns): &(Root, Vec<u64>)| columns.iter().filter_map(|column| disk.columns.find(root, Kind::Column(*column as u8))).collect::<Vec<Place>>();
                wanted.iter().take(MOST_SERVED).flat_map(one).collect()
            }
        })
    }

    fn want(&mut self, until: Until, now: u64, most: usize) {
        let word = match until {
            Until::Block(_) if self.errands.is_some() && !self.near() => return,
            Until::Block(root) => Word::Ask(root),
            Until::Payload(root) => Word::AskPayload(root),
            Until::Data(_) | Until::Slot(_) => return,
        };
        let known = self.asked.get(&until).copied();
        if known.is_none_or(|when| when.abs_diff(now) >= ASK_AGAIN_MS) && (known.is_some() || self.asked.len() < most) {
            self.asked.insert(until, now);
            (self.tell)(word);
        }
    }

    fn prepare(&mut self, slot: u64) -> Result<(), Fault> {
        self.prepared = slot;
        if !self.near() {
            return Ok(());
        }
        let epochs = |slot: u64| slot / self.network.preset.slots_per_epoch;
        let first = slot % self.network.preset.slots_per_epoch == 0;
        if first && !self.saving && self.head.is_some_and(|head| self.saved.iter().all(|(saved, _)| epochs(*saved) + EPOCHS_PER_STATE <= epochs(head.slot))) {
            self.save()?;
        }
        let started = Instant::now();
        self.chain.prepare().map_err(|trouble| lost("the state of the next slot", trouble))?;
        if (slot + 1) % self.network.preset.slots_per_epoch == 0 {
            say!("I\tepoch\tslot={}\tahead_us={}", slot + 1, started.elapsed().as_micros());
        }
        self.sum();
        Ok(())
    }

    fn sum(&mut self) {
        for job in self.chain.take_unsummed() {
            self.sums.send(job);
        }
    }

    fn park(&mut self, awaited: Awaited, heard: Heard, now: u64) {
        let until = match awaited {
            Awaited::Block(root) | Awaited::Import(root) => Until::Block(root),
            Awaited::Payload(root) => Until::Payload(root),
            Awaited::Slot(slot) => Until::Slot(slot),
            Awaited::Shuffling(_, _) => return (self.tell)(Word::Verdict(heard.ticket, Ruling::Ignore)),
        };
        if let Awaited::Block(_) = awaited {
            self.want(until, now, MOST_ASKED_FOR_VOTES);
        }
        for turned_away in self.parked.put(until, heard.bytes.len(), now + GOSSIP_PATIENCE_MS, heard) {
            (self.tell)(Word::Verdict(turned_away.ticket, Ruling::Ignore));
        }
    }

    fn hear(&mut self, heard: Heard) -> Result<(), Fault> {
        let now = self.clock.now();
        if !self.near() && !matches!(heard.kind, Topic::Block | Topic::Column(_) | Topic::Payload) {
            (self.tell)(Word::Verdict(heard.ticket, Ruling::Ignore));
            return Ok(());
        }
        if let Topic::Exit | Topic::ProposerSlashing | Topic::AttesterSlashing | Topic::BlsChange | Topic::Bid = heard.kind {
            self.chain.stand_at_head().map_err(|trouble| lost("the state of the head", trouble))?;
        }
        if heard.kind == Topic::Bid {
            self.chain.study_head();
        }
        let looked = self.ears.look(&self.chain, heard.kind, heard.gloas, &heard.bytes, now);
        match looked.look {
            Look::Claim(claim) => self.checks.add(heard, claim, now),
            Look::Done(Verdict::Wait(_, awaited)) => self.park(awaited, heard, now),
            Look::Done(verdict) => (self.tell)(Word::Verdict(heard.ticket, verdict.kind())),
        }
        Ok(())
    }

    fn wake(&mut self, until: Until) -> Result<(), Fault> {
        for heard in self.parked.woken(&until) {
            self.hear(heard)?;
        }
        Ok(())
    }

    fn checked(&mut self, checked: Checked) -> Result<(), Fault> {
        self.checks.done();
        for ((heard, claim), outcome) in checked.heard.into_iter().zip(&checked.claims).zip(&checked.outcomes) {
            let verdict = self.ears.settle(&mut self.chain, &heard.bytes, claim, outcome);
            if let Verdict::Wait(_, awaited) = verdict {
                let block = (heard.kind == Topic::Block).then(|| heard.bytes.clone());
                self.park(awaited, heard, self.clock.now());
                if let Some(block) = block {
                    self.block(block)?;
                }
                continue;
            }
            (self.tell)(Word::Verdict(heard.ticket, verdict.kind()));
            if !verdict.is_accept() {
                continue;
            }
            match heard.kind {
                Topic::Block => {
                    if !heard.gloas {
                        self.feed(false, &heard.bytes);
                        self.checks.hand_out();
                    }
                    self.block(heard.bytes)?;
                }
                Topic::Payload => self.envelope(heard.bytes)?,
                Topic::Column(_) => {
                    if let Some(column) = self.judge.column_of(&heard.bytes, heard.gloas) {
                        self.column(column.root, column.slot, column.index, &heard.bytes)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn column(&mut self, root: Root, slot: u64, index: u64, bytes: &[u8]) -> Result<(), Fault> {
        if self.keep_column(&root, slot, index, bytes) && self.lacking.iter().any(|(lacking, _)| *lacking == root) {
            self.lacking.retain(|(lacking, _)| *lacking != root);
            self.halted = self.halted.filter(|(parent, _, _)| *parent != root);
            let body = self.chain.body(&root);
            let fate = self.chain.admit(&root);
            let ready = self.landed(fate, body, Instant::now())?;
            return self.blocks(ready);
        }
        Ok(())
    }

    fn take(&mut self, event: Event) -> Result<(), Fault> {
        match event {
            Event::Block(body) => {
                self.feed_asked(&body);
                self.block(body)
            }
            Event::Heard(heard) => self.hear(heard),
            Event::AskedBlock { conn, root, bytes } => self.asked_block(conn, &root, bytes),
            Event::Dropped(ticket) => {
                if let Some(errands) = &self.errands {
                    let _ = errands.send(Errand::Drop(ticket));
                }
                Ok(())
            }
            Event::Checked(checked) => self.checked(checked),
            Event::Segment(segment) => {
                if segment.serial < self.heeded_from {
                    return Ok(());
                }
                self.due.push_back(segment.serial);
                self.checks.add_segment(segment);
                Ok(())
            }
            Event::Ready(ready) => {
                self.checks.done();
                if self.due.contains(&ready.serial) {
                    self.ready.insert(ready.serial, ready);
                }
                Ok(())
            }
            Event::SegmentsFrom(serial) => {
                self.due.clear();
                self.ready.clear();
                self.halted = None;
                self.checks.drop_segments();
                self.heeded_from = serial;
                Ok(())
            }
            Event::Sidecar { conn, root, bytes } => {
                if let Some(block) = self.chain.body(&root) {
                    self.checks.add_sidecar(conn, root, block, bytes);
                }
                Ok(())
            }
            Event::Sidecars(sidecars) => {
                self.checks.done();
                if sidecars.good.is_empty() {
                    (self.tell)(Word::Blame(sidecars.conn, "a column that does not belong to its block"));
                }
                for (index, bytes) in &sidecars.good {
                    self.column(sidecars.root, sidecars.slot, *index, bytes)?;
                }
                Ok(())
            }
            Event::Envelope { conn, root, bytes } => {
                let known = self.chain.facts().find(&root).is_some();
                if !self.asked_envelope(&root, bytes)? && known {
                    (self.tell)(Word::Blame(conn, "an envelope that does not belong to its block"));
                }
                Ok(())
            }
            Event::Fed => {
                self.checks.done();
                Ok(())
            }
            Event::Judged(hash, verdict) => self.judged(&hash, verdict),
            Event::Question(ticket, asked) => {
                self.question(ticket, &asked);
                Ok(())
            }
            Event::Payload(root) => {
                let _ = self.chain.payload_here(&root, None);
                self.wake(Until::Payload(root))?;
                let ready = self.waiting.woken(&Until::Payload(root));
                self.blocks(ready)
            }
            Event::Final(slot, root) => {
                self.finals.push((slot, root));
                self.contradicted()
            }
            Event::Sums(made) => {
                self.chain.put_sums(&made);
                Ok(())
            }
            Event::Saved(slot, root, good) => {
                self.saving = false;
                if good {
                    self.saved.retain(|(held, _)| *held != slot);
                    self.saved.push((slot, root));
                    self.tidy();
                }
                Ok(())
            }
            Event::Told { root, justified, finalized } => {
                self.compare(root, justified, finalized);
                Ok(())
            }
            Event::Job(job) => {
                if self.jobs.len() + self.stalled.len() < MOST_JOBS {
                    self.jobs.push_back(job);
                }
                Ok(())
            }
            Event::Stop => Ok(()),
        }
    }

    fn block(&mut self, body: Vec<u8>) -> Result<(), Fault> {
        self.blocks(vec![body])
    }

    fn blocks(&mut self, mut ready: Vec<Vec<u8>>) -> Result<(), Fault> {
        while let Some(body) = ready.pop() {
            let started = Instant::now();
            let fate = self.chain.import(&body, &self.columns, false);
            ready.extend(self.landed(fate, Some(body), started)?);
        }
        Ok(())
    }

    fn landed(&mut self, fate: Fate, body: Option<Vec<u8>>, started: Instant) -> Result<Vec<Vec<u8>>, Fault> {
        let now = self.clock.now();
        let bytes = body.as_ref().map_or(0, Vec::len);
        let mut wait = |until: Until| {
            if let Some(body) = body {
                drop(self.waiting.put(until, bytes, now + PATIENCE_MS, body));
            }
        };
        match fate {
            Fate::Imported(root) => {
                let took = started.elapsed();
                let slot = gossiprules::Chain::slot(self.chain.facts(), &root).unwrap_or(0);
                say!("S\t{slot}\t0x{}\timport_us={}\tbytes={bytes}\tsteps={}\tafter_ms={}", hex(&root), took.as_micros(), self.chain.walker().len(), now as i64 - self.network.slot_start_ms(slot) as i64);
                crate::beacon_metrics::imported(took.as_nanos() as u64, now.checked_sub(self.network.slot_start_ms(slot)).filter(|late| *late < self.network.slot_ms));
                self.look("block", Instant::now())?;
                self.wake(Until::Block(root))?;
                if self.near() {
                    self.sum();
                } else {
                    drop(self.chain.take_unsummed());
                }
                return Ok(self.waiting.woken(&Until::Block(root)));
            }
            Fate::Known(_) | Fate::Old(_) => {}
            Fate::Early(_, slot) => wait(Until::Slot(slot)),
            Fate::NoParent(_, parent) => {
                wait(Until::Block(parent));
                self.want(Until::Block(parent), now, MOST_ASKED);
            }
            Fate::ParentPending(_, parent) => wait(Until::Block(parent)),
            Fate::NoPayload(_, parent) => {
                wait(Until::Payload(parent));
                self.want(Until::Payload(parent), now, MOST_ASKED);
            }
            Fate::NoData(root) => self.lack(root),
            Fate::Refused(root, reason) => {
                let root = root.unwrap_or([0; 32]);
                say!("W\trefused\t0x{}\t{reason:?}", hex(&root));
                crate::beacon_metrics::refused();
                (self.tell)(Word::Refused(root));
            }
            Fate::Stuck(root, trouble) => return Err(lost(format!("the block 0x{}", hex(&root)), trouble)),
        }
        Ok(Vec::new())
    }

    fn lack(&mut self, root: Root) {
        if !self.lacking.iter().any(|(lacking, _)| *lacking == root) {
            self.lacking.push((root, self.clock.now() + COLUMNS_LATE_MS));
        }
    }

    fn ask_for_columns(&mut self) {
        let now = self.clock.now();
        let Some(gathering) = &self.columns.0 else { return };
        for (root, when) in &mut self.lacking {
            if *when <= now || *when > now + COLUMNS_AGAIN_MS {
                *when = now + COLUMNS_AGAIN_MS;
                (self.tell)(Word::AskColumns(*root, gathering.missing(root)));
            }
        }
    }

    fn look(&mut self, why: &str, started: Instant) -> Result<(), Fault> {
        let head = self.chain.head().map_err(|trouble| lost("the head", trouble))?;
        if self.head.as_ref() != Some(&head) {
            say!(
                "H\t{}\t0x{}\t{why}\tsafe=0x{}\tjustified={}\tfinal={}\tus={}",
                head.slot,
                hex(&head.node.root),
                hex(&head.safe[..4]),
                head.justified.epoch,
                head.finalized.epoch,
                started.elapsed().as_micros()
            );
            let moved = self.head.is_none_or(|before| before.finalized != head.finalized);
            let reorg = self.head.is_some_and(|before| gossiprules::Chain::ancestor(self.chain.facts(), &head.node.root, before.slot) != Some(before.node.root));
            crate::beacon_metrics::head(&head, self.network.preset.slots_per_epoch, reorg);
            self.head = Some(head);
            self.show();
            (self.tell)(Word::Head(head, self.since));
            self.choose();
            if moved {
                self.tidy();
            }
            self.contradicted()?;
        }
        Ok(())
    }

    fn contradicted(&mut self) -> Result<(), Fault> {
        let Some(head) = self.head else { return Ok(()) };
        let mut kept = Vec::new();
        let ours = head.finalized.epoch * self.network.preset.slots_per_epoch;
        for (slot, root) in std::mem::take(&mut self.finals) {
            if slot > ours {
                if slot <= head.slot && self.chain.on_our_chain(slot, &root) == Some(false) {
                    say!("W\tfinal\tslot={slot}\t0x{}\tnot below our head", hex(&root));
                    self.want(Until::Block(root), self.clock.now(), usize::MAX);
                }
                kept.push((slot, root));
            } else if self.chain.on_our_chain(slot, &root) == Some(false) {
                return Err(Fault::Fatal(format!("the block of slot {slot} that the sync committee calls final (0x{}) is not on our chain: two finalities contradict each other", hex(&root))));
            }
        }
        self.finals = kept;
        Ok(())
    }

    fn compare(&mut self, root: Root, justified: (u64, Root), finalized: (u64, Root)) {
        let Some(head) = self.head else { return };
        let ours = ((head.justified.epoch, head.justified.root), (head.finalized.epoch, head.finalized.root));
        let same = (head.node.root == root) as u64 + 2 * (ours.0 == justified) as u64 + 4 * (ours.1 == finalized) as u64;
        self.agreed.0 += 1;
        self.agreed.1 += (same == 7) as u64;
        say!("V\t{}\thead={}\tjustified={}\tfinal={}\t{} of {}", self.chain.now(), same & 1, same >> 1 & 1, same >> 2, self.agreed.1, self.agreed.0);
    }
}
