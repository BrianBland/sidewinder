use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use beacon::Network;
use beaconchain::chain::Unsummed;
use beaconchain::{anchor, Anchor, Head, Root, Shelf};
use beaconrun::{self as beacon_run, Disk as _, End, Lost, Note, Replay, Start, Task, MOST_LOST};
use beaconstore::{snapshot, Kind, Place, Reader, Settings, Store};
use gossiprules::batch::{outcomes, Factors};
use gossiprules::Claim;

use crate::beacon_checks::checks;
use crate::beacon_exec::Feeder;
use crate::beacon_serve::Errand;
use crate::consensus::Sight;
use crate::run::{hex, write_atomic};
use crate::worker::{bench, Bench, Hands};

pub use beaconrun::{Event, Pass, Word};

const SLOTS_PER_FILE: u64 = 256;
const RECENT_BLOCKS: usize = 128;
const MOST_AGE_EPOCHS: u64 = 225;
const MOST_BACK: usize = 16_384;
pub const MOST_WAITING: usize = 4_096;
pub const MOST_WAITING_BYTES: usize = 128 << 20;

#[derive(Default)]
struct Load {
    events: AtomicUsize,
    bytes: AtomicUsize,
    segments: AtomicUsize,
}

fn lessened(count: &AtomicUsize, by: usize) {
    let _ = count.fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| Some(held.saturating_sub(by)));
}

impl Load {
    fn took(&self, event: &Event) {
        if let Event::Segment(_) = event {
            lessened(&self.segments, 1);
        }
        if let Some(bytes) = weight(event) {
            self.less(bytes);
        }
    }

    fn less(&self, bytes: usize) {
        lessened(&self.events, 1);
        lessened(&self.bytes, bytes);
    }
}

fn weight(event: &Event) -> Option<usize> {
    match event {
        Event::Block(bytes) | Event::AskedBlock { bytes, .. } | Event::Sidecar { bytes, .. } | Event::Envelope { bytes, .. } => Some(bytes.len()),
        Event::Question(..) | Event::Payload(_) => Some(0),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shut {
    Full,
    Gone,
}

#[derive(Clone)]
pub struct Gate {
    events: Sender<Event>,
    load: Arc<Load>,
}

impl Gate {
    pub fn segments_wait(&self) -> bool {
        self.load.segments.load(Ordering::Acquire) != 0
    }

    pub fn send(&self, event: Event) -> Result<(), Shut> {
        if let Event::Segment(_) = &event {
            self.load.segments.fetch_add(1, Ordering::AcqRel);
            return self.events.send(event).map_err(|_| {
                lessened(&self.load.segments, 1);
                Shut::Gone
            });
        }
        let Some(bytes) = weight(&event) else { return self.events.send(event).map_err(|_| Shut::Gone) };
        let events = self.load.events.fetch_add(1, Ordering::AcqRel);
        let held = self.load.bytes.fetch_add(bytes, Ordering::AcqRel);
        let shut = if events >= MOST_WAITING || held.saturating_add(bytes) > MOST_WAITING_BYTES { Some(Shut::Full) } else { self.events.send(event).err().map(|_| Shut::Gone) };
        match shut {
            Some(shut) => {
                self.load.less(bytes);
                Err(shut)
            }
            None => Ok(()),
        }
    }
}

pub fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64)
}

#[derive(Clone)]
pub struct Clock {
    held: Option<Arc<AtomicU64>>,
    began: Instant,
}

impl Clock {
    pub fn real() -> Clock {
        Clock { held: None, began: Instant::now() }
    }

    pub fn held(at: &Arc<AtomicU64>) -> Clock {
        Clock { held: Some(Arc::clone(at)), began: Instant::now() }
    }

    pub fn now(&self) -> u64 {
        self.held.as_ref().map_or_else(unix_ms, |at| at.load(Ordering::Relaxed))
    }
}

impl beacon_run::Clock for Clock {
    fn now_ms(&self) -> u64 {
        self.now()
    }

    fn nanos(&self) -> u64 {
        self.began.elapsed().as_nanos() as u64
    }
}

pub struct Disk {
    pub clock: Clock,
    folder: String,
    chain_id: u64,
    store: Store,
    columns: Store,
    network: Network,
    recent: VecDeque<(Root, Arc<Vec<u8>>)>,
    broken: Option<ledger::Error>,
}

impl Disk {
    pub fn open(folder: &str, network: &Network, chain_id: u64) -> Result<Disk, String> {
        let open = |name: &str| {
            let present = numbered(folder, name, ".index")?;
            Store::open(Settings { prefix: format!("{folder}/{name}").as_bytes(), chain: chain_id, slots_per_file: SLOTS_PER_FILE }, &present).map_err(|error| format!("{folder}: {error:?}"))
        };
        Ok(Disk { clock: Clock::real(), folder: folder.to_string(), chain_id, store: open("blocks-")?, columns: open("columns-")?, network: network.clone(), recent: VecDeque::new(), broken: None })
    }

    pub fn readers(&self) -> (Reader, Reader) {
        (Reader::new(format!("{}/blocks-", self.folder).as_bytes(), self.chain_id), Reader::new(format!("{}/columns-", self.folder).as_bytes(), self.chain_id))
    }

    pub fn begin(&self, slot: u64) -> Result<(), String> {
        write_atomic(&format!("{}/since", self.folder), format!("{slot}\n").as_bytes()).map_err(|error| format!("{}: {error}", self.folder))
    }

    fn since(&self) -> u64 {
        std::fs::read_to_string(format!("{}/since", self.folder)).ok().and_then(|text| text.trim().parse().ok()).unwrap_or(u64::MAX)
    }

    fn prefix(&self) -> String {
        format!("{}/state-", self.folder)
    }

    fn final_file(&self) -> String {
        format!("{}/final", self.folder)
    }

    fn can_start_from(&self, slot: u64) -> bool {
        self.store.range(slot + 1, slot.next_multiple_of(self.network.preset.slots_per_epoch) - slot, Kind::Block).is_empty()
    }

    pub fn leads_to(&self, from: &Root, slot: u64, root: &Root) -> Option<bool> {
        let mut at = *from;
        for _ in 0..MOST_BACK {
            let Some(place) = self.store.find(&at, Kind::Block) else { return (at == *root).then_some(true) };
            if place.slot <= slot {
                return Some(at == *root);
            }
            at = self.read(&place)?.get(100 + 16..100 + 48)?.try_into().ok()?;
        }
        None
    }

    pub fn newest_state(&self, threads: usize) -> Option<Anchor> {
        let last = std::fs::read_to_string(self.final_file()).ok()?;
        let mut words = last.trim_end().split(' ');
        let last: u64 = words.next()?.parse().ok()?;
        let last_root: Option<Root> = words.next().and_then(root_of);
        let oldest = self.network.slot_at(self.clock.now()).saturating_sub(MOST_AGE_EPOCHS * self.network.preset.slots_per_epoch);
        let mut slots = numbered(&self.folder, "state-", ".state").ok()?;
        slots.sort_unstable();
        while let Some(slot) = slots.pop() {
            let start = slot.next_multiple_of(self.network.preset.slots_per_epoch);
            if start > last || slot < oldest || !self.can_start_from(slot) {
                continue;
            }
            let lost = match (snapshot::root(self.prefix().as_bytes(), self.chain_id, slot), last_root) {
                (Ok(root), Some(last_root)) => self.leads_to(&last_root, slot, &root) == Some(false),
                _ => false,
            };
            if lost {
                say!("W\tstate\tslot={slot}\tof a block that is not below the finalized one");
                snapshot::remove(self.prefix().as_bytes(), slot);
                continue;
            }
            match snapshot::read(self.prefix().as_bytes(), self.chain_id, slot) {
                Ok(held) => match anchor::read(&self.network, &held.bytes, threads) {
                    Ok(anchor) if anchor.root == held.root => return Some(anchor),
                    Ok(_) => say!("W\tstate\tslot={slot}\tof another block"),
                    Err(fault) => say!("W\tstate\tslot={slot}\t{fault:?}"),
                },
                Err(error) => {
                    say!("W\tstate\tslot={slot}\t{error:?}");
                    if let ledger::Error::Damaged = error {
                        snapshot::remove(self.prefix().as_bytes(), slot);
                    }
                }
            }
        }
        None
    }

}

fn root_of(word: &str) -> Option<Root> {
    let digits = word.strip_prefix("0x")?.as_bytes();
    let mut root: Root = [0; 32];
    if digits.len() != 64 {
        return None;
    }
    for (place, pair) in root.iter_mut().zip(digits.chunks(2)) {
        *place = pair.iter().try_fold(0u8, |byte, digit| Some(byte << 4 | char::from(*digit).to_digit(16)? as u8))?;
    }
    Some(root)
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
    decoder.feed(framed.get(at..)?).ok()?;
    decoder.is_done().then(|| std::mem::take(&mut decoder.plain))
}

impl Shelf for Disk {
    fn keep(&mut self, root: &Root, slot: u64, signed: &[u8]) {
        self.hold(slot, root, Kind::Block, signed);
        if self.recent.len() >= RECENT_BLOCKS {
            let _ = self.recent.pop_front();
        }
        self.recent.push_back((*root, Arc::new(signed.to_vec())));
    }

    fn body(&self, root: &Root) -> Option<Vec<u8>> {
        if let Some((_, body)) = self.recent.iter().rev().find(|(held, _)| held == root) {
            return Some(body.as_ref().clone());
        }
        self.read(&self.store.find(root, Kind::Block)?)
    }
}

impl beacon_run::Disk for Disk {
    fn hold(&mut self, slot: u64, root: &Root, kind: Kind, plain: &[u8]) {
        let store = if let Kind::Column(_) = kind { &mut self.columns } else { &mut self.store };
        if store.find(root, kind).is_none() {
            if let Err(error) = store.put(slot, root, kind, &framed(&self.network, slot, plain)) {
                self.broken = self.broken.or(Some(error));
            }
        }
    }

    fn orphan(&mut self, slot: u64, root: &Root) {
        for store in [&mut self.store, &mut self.columns] {
            if let Err(error) = store.orphan(slot, root) {
                self.broken = self.broken.or(Some(error));
            }
        }
    }

    fn find(&self, root: &Root, kind: Kind) -> Option<Place> {
        let store = if let Kind::Column(_) = kind { &self.columns } else { &self.store };
        store.find(root, kind)
    }

    fn range(&self, from: u64, count: u64) -> Vec<Place> {
        self.store.range(from, count, Kind::Block)
    }

    fn read(&self, place: &Place) -> Option<Vec<u8>> {
        let mut framed = Vec::new();
        self.store.read(place, &mut framed).ok()?;
        unframed(&framed)
    }

    fn drop_columns_before(&mut self, slot: u64) {
        self.columns.drop_before(slot);
    }

    fn write_final(&mut self, slot: u64, root: &Root) -> bool {
        let written = write_atomic(&self.final_file(), format!("{slot} 0x{}\n", hex(root)).as_bytes());
        if let Err(error) = &written {
            say!("W\tfinal\t{error}");
        }
        written.is_ok()
    }

    fn states(&self) -> Vec<(u64, Root)> {
        let slots = numbered(&self.folder, "state-", ".state").unwrap_or_default();
        slots.into_iter().filter_map(|slot| snapshot::root(self.prefix().as_bytes(), self.chain_id, slot).ok().map(|root| (slot, root))).collect()
    }

    fn remove_state(&mut self, slot: u64) {
        snapshot::remove(self.prefix().as_bytes(), slot);
    }

    fn sync(&mut self) {
        if let Err(error) = self.store.sync().and_then(|()| self.columns.sync()) {
            self.broken = self.broken.or(Some(error));
        }
    }

    fn broken(&self) -> Option<ledger::Error> {
        self.broken
    }

    fn again(&mut self) -> Option<(Disk, Anchor)> {
        let mut disk = match Disk::open(&self.folder, &self.network, self.chain_id) {
            Ok(disk) => disk,
            Err(reason) => {
                say!("W\tlost\t{reason}");
                return None;
            }
        };
        disk.clock = self.clock.clone();
        let threads = std::thread::available_parallelism().map_or(4, |count| count.get().min(16));
        let anchor = disk.newest_state(threads)?;
        Some((disk, anchor))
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

pub struct Outer {
    tell: Box<dyn FnMut(Word) + Send>,
    sums: Bench<Unsummed>,
    saves: Bench<(u64, Root, Vec<u8>)>,
    lanes: usize,
    checks: Bench<Task>,
    factors: Factors,
    feeder: Option<Arc<Feeder>>,
    errands: Option<Sender<Errand>>,
}

impl beacon_run::Outside<Disk> for Outer {
    fn tell(&mut self, word: Word) {
        (self.tell)(word);
    }

    fn note(&mut self, note: Note) {
        match note {
            Note::Slot(slot) => crate::beacon_metrics::clock(slot),
            Note::Replayed { blocks, slot, nanos } => say!("I\treplayed\tblocks={blocks}\tslot={slot}\tms={}", nanos / 1_000_000),
            Note::SetAside { slot, root, fate } => say!("W\treplay\tslot={slot}\t0x{}\t{fate:?}", hex(&root)),
            Note::Lost { why, times } => say!("W\tlost\t{}\ttimes={times}", lost_told(&why)),
            Note::State { slot, bytes, nanos } => say!("I\tstate\tslot={slot}\tbytes={bytes}\tus={}", nanos / 1_000),
            Note::Range { slot, root, fate } => say!("W\trange\tslot={slot}\t0x{}\t{fate:?}", hex(&root)),
            Note::Payload { hash, verdict, dropped } => say!("W\tpayload\t0x{}\t{verdict:?}\tblocks_dropped={dropped}", hex(&hash)),
            Note::Answer { ticket, chunks } => say!("P\tbeacon\tanswer\t{ticket}\t{}", chunks.map_or(String::from("not kept"), |chunks| format!("chunks={chunks}"))),
            Note::Epoch { slot, nanos } => say!("I\tepoch\tslot={slot}\tahead_us={}", nanos / 1_000),
            Note::Imported { slot, root, nanos, bytes, steps, now_ms, start_ms, slot_ms } => {
                say!("S\t{slot}\t0x{}\timport_us={}\tbytes={bytes}\tsteps={steps}\tafter_ms={}", hex(&root), nanos / 1_000, now_ms as i64 - start_ms as i64);
                crate::beacon_metrics::imported(nanos, now_ms.checked_sub(start_ms).filter(|late| *late < slot_ms));
            }
            Note::Refused { root, reason } => {
                say!("W\trefused\t0x{}\t{reason:?}", hex(&root));
                crate::beacon_metrics::refused();
            }
            Note::Head { head, why, nanos, reorg, slots_per_epoch } => {
                say!(
                    "H\t{}\t0x{}\t{why}\tsafe=0x{}\tjustified={}\tfinal={}\tus={}",
                    head.slot,
                    hex(&head.node.root),
                    hex(head.safe.first_chunk::<4>().map_or(&[], |first| first.as_slice())),
                    head.justified.epoch,
                    head.finalized.epoch,
                    nanos / 1_000
                );
                crate::beacon_metrics::head(&head, slots_per_epoch, reorg);
            }
            Note::FinalElsewhere { slot, root } => say!("W\tfinal\tslot={slot}\t0x{}\tnot below our head", hex(&root)),
        }
    }

    fn sum(&mut self, job: Unsummed) {
        let _ = (self.sums)(job);
    }

    fn save(&mut self, slot: u64, root: Root, bytes: Vec<u8>) -> bool {
        (self.saves)((slot, root, bytes))
    }

    fn lanes(&self) -> usize {
        self.lanes
    }

    fn check(&mut self, task: Task) -> bool {
        (self.checks)(task)
    }

    fn signed(&mut self, claim: &Claim, bytes: &[u8]) -> bool {
        let found = outcomes(std::slice::from_ref(claim), &[bytes], None, &mut self.factors);
        claim.after.is_ok() && found.iter().all(|outcome| outcome.is_ok())
    }

    fn feeds(&self) -> bool {
        self.feeder.is_some()
    }

    fn chosen(&mut self, head: Root, safe: Root, finalized: Root) {
        if let Some(feeder) = &self.feeder {
            (feeder.tell)(Sight::Chosen { head, safe, finalized });
        }
    }

    fn open(&mut self, ticket: u64, places: Vec<Place>) {
        if let Some(errands) = &self.errands {
            let _ = errands.send(Errand::Open(ticket, places));
        }
    }

    fn close(&mut self, ticket: u64) {
        if let Some(errands) = &self.errands {
            let _ = errands.send(Errand::Drop(ticket));
        }
    }
}

fn lost_told(lost: &Lost) -> String {
    match lost {
        Lost::Clock(trouble) => format!("the clock: {trouble:?}"),
        Lost::StateToSave(trouble) => format!("the state to save: {trouble:?}"),
        Lost::Block(root, trouble) => format!("the block 0x{}: {trouble:?}", hex(root)),
        Lost::Payload(hash, refusal) => format!("the payload 0x{}: {refusal:?}", hex(hash)),
        Lost::HeadState(trouble) => format!("the state of the head: {trouble:?}"),
        Lost::NextSlot(trouble) => format!("the state of the next slot: {trouble:?}"),
        Lost::Head(trouble) => format!("the head: {trouble:?}"),
        Lost::Broken => String::from("the fork choice met a state of its own that should not be"),
    }
}

fn replay_told(replay: &Replay, folder: &str) -> String {
    match replay {
        Replay::Tick(trouble) => format!("the first tick: {trouble:?}"),
        Replay::Stuck(slot, trouble) => format!("the stored block of slot {slot}: {trouble:?}"),
        Replay::Misfit => format!("the stored state and blocks in {folder} do not fit together; without that folder the node starts from a checkpoint again"),
    }
}

fn start_told(start: &Start, folder: &str) -> String {
    match start {
        Start::Rules => String::from("this node does not know the rules of that network"),
        Start::State(trouble) => format!("the state to start from: {trouble:?}"),
        Start::NoState => format!("{folder} holds no state to begin again from"),
        Start::Final => format!("{folder}: the file of the final block cannot be written"),
        Start::Replay(replay) => replay_told(replay, folder),
        Start::Head(lost) => lost_told(lost),
        Start::NoHead => String::from("no head"),
    }
}

fn end_told(end: &End, folder: &str) -> String {
    match end {
        End::Disk(error) => format!("the beacon store: {error:?}"),
        End::Contradiction { slot, root } => format!("the block of slot {slot} that the sync committee calls final (0x{}) is not on our chain: two finalities contradict each other", hex(root)),
        End::LostTooOften(lost) => format!("{}; the consensus client began again from its folder {MOST_LOST} times within an hour and came back to this", lost_told(lost)),
        End::NoWayBack(lost, start) => format!("{}; and {}", lost_told(lost), start_told(start, folder)),
    }
}

pub struct Ends {
    pub events: (Sender<Event>, Receiver<Event>),
    pub tell: Box<dyn FnMut(Word) + Send>,
    pub feeder: Option<Feeder>,
    pub hands: Hands,
}

pub struct Runner {
    pub inner: beacon_run::Runner<Disk, Clock, Outer>,
    events: Receiver<Event>,
    door: Sender<Event>,
    load: Arc<Load>,
    folder: String,
}

impl Runner {
    pub fn new(anchor: Anchor, disk: Disk, seed: &[u8; 32], ends: Ends) -> Result<Runner, String> {
        let Ends { events: (door, events), tell, feeder, hands } = ends;
        let (network, clock, since, folder) = (disk.network.clone(), disk.clock.clone(), disk.since(), disk.folder.clone());
        let feeder = feeder.map(Arc::new);
        let (prefix, chain_id) = (disk.prefix(), disk.chain_id);
        let (one, lanes) = match hands {
            #[cfg(test)]
            Hands::Here => (Hands::Here, 1),
            Hands::Threads(lanes) => (Hands::Threads(1), lanes),
        };
        let sums = bench("beacon-sums", one, &door, || |job: Unsummed| Event::Sums(Arc::new(job.summed())))?;
        let saves = bench("beacon-states", one, &door, || {
            let prefix = prefix.clone();
            move |(slot, root, bytes): (u64, Root, Vec<u8>)| Event::Saved(slot, root, saved(&prefix, chain_id, slot, &root, &bytes))
        })?;
        let outer = Outer { tell, sums, saves, lanes: 0, checks: Box::new(|_| false), factors: Factors::new(crate::run::random()), feeder: feeder.clone(), errands: None };
        let mut inner = beacon_run::Runner::new(anchor, &network, disk, clock, outer, seed, since).map_err(|start| start_told(&start, &folder))?;
        let checks = checks(hands, &inner.judge(), feeder.as_ref(), &door)?;
        let outer = inner.outside();
        (outer.lanes, outer.checks) = (lanes, checks);
        Ok(Runner { inner, events, door, load: Arc::new(Load::default()), folder })
    }

    pub fn gate(&self) -> Gate {
        Gate { events: self.door.clone(), load: Arc::clone(&self.load) }
    }

    pub fn join(&mut self, sampled: &[u64], custody: Vec<u64>, errands: Sender<Errand>) {
        self.inner.outside().errands = Some(errands);
        self.inner.join(sampled, custody);
    }

    pub fn standing(&mut self) -> Result<(Head, u64), String> {
        self.inner.standing().map_err(|start| start_told(&start, &self.folder))
    }

    pub fn replay(&mut self) -> Result<u64, String> {
        self.inner.replay().map_err(|replay| replay_told(&replay, &self.folder))
    }

    pub fn keep_start(&mut self) -> Result<(), String> {
        self.inner.keep_start().map_err(|start| start_told(&start, &self.folder))
    }

    pub fn run(mut self) -> Result<(), String> {
        while self.pass(true)? != Pass::Stopped {}
        Ok(())
    }

    pub fn pass(&mut self, patient: bool) -> Result<Pass, String> {
        let wait = match self.inner.ahead() {
            Ok(Some(wait)) => wait,
            Ok(None) => return Ok(Pass::Busy),
            Err(end) => return Err(end_told(&end, &self.folder)),
        };
        let event = if patient {
            self.events.recv_timeout(Duration::from_millis(wait))
        } else {
            self.events.try_recv().map_err(|error| if error == TryRecvError::Empty { RecvTimeoutError::Timeout } else { RecvTimeoutError::Disconnected })
        };
        let pass = match event {
            Ok(event) => {
                self.load.took(&event);
                self.inner.step(Some(event))
            }
            Err(RecvTimeoutError::Timeout) => self.inner.step(None),
            Err(RecvTimeoutError::Disconnected) => return Ok(Pass::Stopped),
        };
        pass.map_err(|end| end_told(&end, &self.folder))
    }
}
