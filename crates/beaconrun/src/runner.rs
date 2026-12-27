use std::collections::VecDeque;
use std::sync::Arc;

use beacon::Network;
use beaconchain::asked::Judge;
use beaconchain::chain::{Reason, Trouble, Unsummed};
use beaconchain::gossip::Kind as Topic;
use beaconchain::{Anchor, Chain, Data, Ears, Everything, Fate, Gathering, Head, Root, Shelf, Until, Waiting};
use beaconnet::node::Reply;
use beaconnet::rangesync::{Judgement, Part, Segment};
use beaconstate::Config;
use beaconstore::{Error, Kind, Place};
use beaconwire::wire::Asked;
use gossiprules::epochs::Committees;
use gossiprules::verdict::{Awaited, Kind as Ruling};
use gossiprules::{Claim, Look, Outcome, Verdict};
use keyed::lawful::HashMap;

const WAITING_GOSSIP: usize = 16_384;
const WAITING_GOSSIP_BYTES: usize = 32 << 20;
const GOSSIP_PATIENCE_MS: u64 = 24_000;
const COLUMNS_LATE_MS: u64 = 1_500;
const WAITING_BLOCKS: usize = 1_024;
const WAITING_BYTES: usize = 128 << 20;
const PATIENCE_MS: u64 = 600_000;
const NEAR_SLOTS: u64 = 64;
const ASK_AGAIN_MS: u64 = 8_000;
const EPOCHS_PER_STATE: u64 = 16;
const FINAL_STATES: usize = 2;
const COLUMN_EPOCHS: u64 = 4_096;
const HALTED_MS: u64 = 60_000;
const MOST_SERVED: usize = 128;
const MOST_JOBS: usize = 4_096;
const LOST_WINDOW_MS: u64 = 3_600_000;
pub const MOST_LOST: usize = 6;
const MOST_ASKED: usize = 128;
const MOST_ASKED_FOR_VOTES: usize = 32;
const COLUMNS_AGAIN_MS: u64 = 3_000;
const MOST_IN_BATCH: usize = 128;
const LEAST_PER_LANE: usize = 16;
const STALE_MS: u64 = 6_000;
const TURNS_FOR_SEGMENTS: usize = 4;
pub const MOST_URGENT: usize = 4_096;
pub const MOST_USUAL: usize = 32_768;
const MOST_DUE: usize = 256;
const MOST_LACKING: usize = 256;
const MOST_FINALS: usize = 64;
const MOST_SAVED: usize = 8;

pub struct Heard {
    pub ticket: u64,
    pub kind: Topic,
    pub gloas: bool,
    pub bytes: Vec<u8>,
}

pub struct Checked {
    pub heard: Vec<Heard>,
    pub claims: Vec<Claim>,
    pub outcomes: Vec<Outcome>,
}

pub struct Piece {
    pub root: Root,
    pub slot: u64,
    pub block: Vec<u8>,
    pub columns: Vec<(u64, Vec<u8>)>,
    pub envelope: Option<Vec<u8>>,
}

pub struct Ready {
    pub serial: u64,
    pub pieces: VecDeque<Piece>,
    pub bad: Option<Part>,
}

pub struct Sidecars {
    pub conn: u64,
    pub root: Root,
    pub slot: u64,
    pub good: Vec<(u64, Vec<u8>)>,
}

pub enum Task {
    Heard(Vec<(Heard, Claim)>),
    Segment(Box<Segment>),
    Sidecar(u64, Root, Vec<u8>, Vec<u8>),
    Feed(bool, Vec<u8>),
}

pub enum Event<J> {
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
    Job(J),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    Busy,
    Idle,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Done,
    More,
    Blocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    Clock(Trouble),
    StateToSave(Trouble),
    Block(Root, Trouble),
    Payload(Root, forkchoice::Refusal),
    HeadState(Trouble),
    NextSlot(Trouble),
    Head(Trouble),
    Faults(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replay {
    Tick(Trouble),
    Stuck(u64, Trouble),
    Misfit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    Rules,
    State(Trouble),
    NoState,
    Final,
    Replay(Replay),
    Head(Lost),
    NoHead,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Disk(Error),
    Contradiction { slot: u64, root: Root },
    LostTooOften(Lost),
    NoWayBack(Lost, Start),
}

#[derive(Clone, Copy, Debug)]
pub enum Note {
    Slot(u64),
    Replayed { blocks: u64, slot: u64, nanos: u64 },
    SetAside { slot: u64, root: Root, fate: Fate },
    Lost { why: Lost, times: usize },
    State { slot: u64, bytes: usize, nanos: u64 },
    Unconfirmed { slot: u64, trouble: Trouble },
    Range { slot: u64, root: Root, fate: Fate },
    Payload { hash: Root, verdict: forkchoice::Verdict, dropped: usize },
    Answer { ticket: u64, chunks: Option<usize> },
    Epoch { slot: u64, nanos: u64 },
    Imported { slot: u64, root: Root, nanos: u64, bytes: usize, steps: usize, now_ms: u64, start_ms: u64, slot_ms: u64 },
    Refused { root: Root, reason: Reason },
    Head { head: Head, why: &'static str, nanos: u64, reorg: bool, slots_per_epoch: u64 },
    FinalElsewhere { slot: u64, root: Root },
    Compared { slot: u64, same: u64, agreed: (u64, u64) },
}

pub trait Clock {
    fn now_ms(&self) -> u64;
    fn nanos(&self) -> u64;
}

pub trait Disk: Shelf + Sized {
    fn hold(&mut self, slot: u64, root: &Root, kind: Kind, plain: &[u8]);
    fn orphan(&mut self, slot: u64, root: &Root);
    fn find(&self, root: &Root, kind: Kind) -> Option<Place>;
    fn range(&self, from: u64, count: u64) -> Vec<Place>;
    fn read(&self, place: &Place) -> Option<Vec<u8>>;
    fn drop_columns_before(&mut self, slot: u64);
    fn write_final(&mut self, slot: u64, root: &Root) -> bool;
    fn states(&self) -> Vec<(u64, Root)>;
    fn remove_state(&mut self, slot: u64);
    fn sync(&mut self);
    fn broken(&self) -> Option<Error>;
    fn again(&mut self) -> Option<(Self, Anchor)>;
}

pub trait Outside<D: Disk> {
    type Job;
    fn tell(&mut self, word: Word);
    fn note(&mut self, note: Note);
    fn sum(&mut self, job: Unsummed);
    fn save(&mut self, slot: u64, root: Root, bytes: Vec<u8>) -> bool;
    fn lanes(&self) -> usize;
    fn check(&mut self, task: Task) -> bool;
    fn signed(&mut self, claim: &Claim, bytes: &[u8]) -> bool;
    fn feeds(&self) -> bool;
    fn chosen(&mut self, head: Root, safe: Root, finalized: Root);
    fn open(&mut self, ticket: u64, places: Vec<Place>);
    fn close(&mut self, ticket: u64);
    fn work(&mut self, job: &mut Self::Job, chain: &mut Chain<D>) -> Step;
    fn show(&mut self, chain: &Chain<D>, head: &Head, since: u64);
}

enum Fault {
    Lost(Lost),
    End(End),
}

pub(crate) struct Checks {
    pub(crate) urgent: VecDeque<Task>,
    pub(crate) usual: VecDeque<(Heard, Claim, u64)>,
    late: VecDeque<Task>,
    turns: usize,
    running: usize,
}

impl Checks {
    pub(crate) fn new() -> Checks {
        Checks { urgent: VecDeque::new(), usual: VecDeque::new(), late: VecDeque::new(), turns: 0, running: 0 }
    }

    pub(crate) fn add(&mut self, heard: Heard, claim: Claim, now: u64) -> Option<Heard> {
        match heard.kind {
            Topic::Block | Topic::Column(_) | Topic::Payload => {
                if self.urgent.len() >= MOST_URGENT {
                    return Some(heard);
                }
                self.urgent.push_back(Task::Heard(vec![(heard, claim)]));
                None
            }
            _ => {
                let oldest = if self.usual.len() >= MOST_USUAL { self.usual.pop_front().map(|(heard, _, _)| heard) } else { None };
                self.usual.push_back((heard, claim, now));
                oldest
            }
        }
    }

    pub(crate) fn add_sidecar(&mut self, conn: u64, root: Root, block: Vec<u8>, bytes: Vec<u8>) {
        if self.urgent.len() < MOST_URGENT {
            self.urgent.push_back(Task::Sidecar(conn, root, block, bytes));
        }
    }

    pub(crate) fn add_feed(&mut self, gloas: bool, bytes: Vec<u8>) {
        if self.urgent.len() < MOST_URGENT.saturating_mul(2) {
            self.urgent.push_front(Task::Feed(gloas, bytes));
        }
    }

    pub(crate) fn stale(&mut self, now: u64) -> Vec<Heard> {
        let mut out = Vec::new();
        while self.usual.front().is_some_and(|(_, _, when)| when.abs_diff(now) > STALE_MS) {
            out.extend(self.usual.pop_front().map(|(heard, _, _)| heard));
        }
        out
    }

    pub(crate) fn forget(&mut self) -> Vec<Heard> {
        self.late.clear();
        let mut out: Vec<Heard> = std::mem::take(&mut self.usual).into_iter().map(|(heard, _, _)| heard).collect();
        for task in std::mem::take(&mut self.urgent) {
            if let Task::Heard(held) = task {
                out.extend(held.into_iter().map(|(heard, _)| heard));
            }
        }
        out
    }

    fn done(&mut self) {
        self.running = self.running.saturating_sub(1);
    }

    pub(crate) fn next(&mut self, lanes: usize) -> Option<Task> {
        if let Some(task) = self.urgent.pop_front() {
            return Some(task);
        }
        self.turns = self.turns.wrapping_add(1);
        if self.usual.is_empty() || self.turns % TURNS_FOR_SEGMENTS == 0 {
            if let Some(task) = self.late.pop_front() {
                return Some(task);
            }
        }
        if self.usual.is_empty() {
            return None;
        }
        let share = (self.usual.len() / lanes.saturating_sub(self.running).max(1)).clamp(LEAST_PER_LANE, MOST_IN_BATCH).min(self.usual.len());
        let mut batch = Vec::with_capacity(share);
        while batch.len() < share {
            match self.usual.pop_front() {
                Some((heard, claim, _)) => batch.push((heard, claim)),
                None => break,
            }
        }
        Some(Task::Heard(batch))
    }
}

struct Columns(Option<Gathering>);

impl Data for Columns {
    fn here(&self, root: &Root, slot: u64, commitments: usize) -> bool {
        self.0.as_ref().is_none_or(|gathering| gathering.here(root, slot, commitments))
    }
}

pub struct Runner<D: Disk, C: Clock, O: Outside<D>> {
    chain: Chain<D>,
    network: Network,
    clock: C,
    outside: O,
    waiting: Waiting<Vec<u8>>,
    parked: Waiting<Heard>,
    ears: Ears,
    checks: Checks,
    judge: Arc<Judge>,
    columns: Columns,
    lacking: VecDeque<(Root, u64)>,
    due: VecDeque<u64>,
    heeded_from: u64,
    ready: HashMap<u64, Ready>,
    halted: Option<(Root, u64, Part)>,
    custody: Vec<u64>,
    joined: bool,
    since: u64,
    orphaned_to: u64,
    asked: HashMap<Until, u64>,
    finals: VecDeque<(u64, Root)>,
    head: Option<Head>,
    saving: bool,
    saved: Vec<(u64, Root)>,
    last_final: u64,
    prepared: u64,
    agreed: (u64, u64),
    jobs: VecDeque<O::Job>,
    stalled: Vec<O::Job>,
    seed: [u8; 32],
    lost: Vec<u64>,
    round: (bool, u64, u64),
}

impl<D: Disk, C: Clock, O: Outside<D>> Runner<D, C, O> {
    pub fn new(anchor: Anchor, network: &Network, disk: D, clock: C, outside: O, seed: &[u8; 32], since: u64) -> Result<Runner<D, C, O>, Start> {
        let config = Config::of(network).ok_or(Start::Rules)?;
        let chain = Chain::new(anchor, &config, network.genesis_time.saturating_mul(1000), network.attester_slashings_disabled_epoch, seed, disk).map_err(Start::State)?;
        let ears = Ears::new(&config, chain.forms(), network.genesis_time, network.attester_slashings_disabled_epoch);
        let judge = Arc::new(Judge::new(&config, chain.forms(), network.genesis_time));
        Ok(Runner {
            chain,
            network: network.clone(),
            clock,
            outside,
            waiting: Waiting::new(WAITING_BLOCKS, WAITING_BYTES),
            parked: Waiting::new(WAITING_GOSSIP, WAITING_GOSSIP_BYTES),
            ears,
            checks: Checks::new(),
            judge,
            columns: Columns(None),
            lacking: VecDeque::new(),
            due: VecDeque::new(),
            heeded_from: 0,
            ready: HashMap::default(),
            halted: None,
            custody: Vec::new(),
            joined: false,
            since,
            orphaned_to: 0,
            asked: HashMap::default(),
            finals: VecDeque::new(),
            head: None,
            saving: false,
            saved: Vec::new(),
            last_final: 0,
            prepared: 0,
            agreed: (0, 0),
            jobs: VecDeque::new(),
            stalled: Vec::new(),
            seed: *seed,
            lost: Vec::new(),
            round: (false, 0, 0),
        })
    }

    pub fn judge(&self) -> Arc<Judge> {
        Arc::clone(&self.judge)
    }

    pub fn weight_of(&mut self, node: &forkchoice::Node) -> Option<u64> {
        self.chain.weight_of(node)
    }

    pub fn chain(&self) -> &Chain<D> {
        &self.chain
    }

    pub fn limit_records(&mut self, most: usize) {
        self.chain.limit_records(most);
    }

    pub fn outside(&mut self) -> &mut O {
        &mut self.outside
    }

    pub fn join(&mut self, sampled: &[u64], custody: Vec<u64>) {
        self.columns = Columns(Some(Gathering::new(sampled)));
        self.custody = custody;
        self.joined = true;
    }

    pub fn times_lost(&self) -> usize {
        self.lost.len()
    }

    fn spent(&self, since: u64) -> u64 {
        self.clock.nanos().saturating_sub(since)
    }

    fn slots_per_epoch(&self) -> u64 {
        self.network.preset.slots_per_epoch.max(1)
    }

    fn disk_holds(&self) -> Result<(), End> {
        match self.chain.shelf().broken() {
            Some(error) => Err(End::Disk(error)),
            None => Ok(()),
        }
    }

    pub fn standing(&mut self) -> Result<(Head, u64), Start> {
        let started = self.clock.nanos();
        match self.look("start", started) {
            Ok(()) => self.head.map(|head| (head, self.since)).ok_or(Start::NoHead),
            Err(Fault::Lost(lost)) => Err(Start::Head(lost)),
            Err(Fault::End(_)) => Err(Start::NoHead),
        }
    }

    pub fn replay(&mut self) -> Result<u64, Replay> {
        self.chain.tick(self.clock.now_ms()).map_err(Replay::Tick)?;
        let anchor = self.chain.walker().slot();
        let started = self.clock.nanos();
        let places = self.chain.shelf().range(self.chain.store().oldest().1.saturating_add(1), u64::MAX);
        let (mut claimed, mut last, mut count) = (None, anchor, 0u64);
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
                    claimed = body.get(100 + 48..100 + 80).map(|claimed| (root, claimed.to_vec()));
                    last = last.max(place.slot);
                    count = count.saturating_add(1);
                }
                Fate::Known(_) | Fate::Old(_) | Fate::NoParent(_, _) | Fate::Early(_, _) => {}
                Fate::Stuck(_, trouble) => return Err(Replay::Stuck(place.slot, trouble)),
                other => {
                    self.outside.note(Note::SetAside { slot: place.slot, root: place.root, fate: other });
                    self.chain.shelf_mut().orphan(place.slot, &place.root);
                }
            }
        }
        if let Some((root, claimed)) = claimed {
            match self.chain.state_root_after(&root) {
                Ok(found) if found[..] == claimed[..] => {}
                Ok(_) => return Err(Replay::Misfit),
                Err(trouble) => return Err(Replay::Stuck(last, trouble)),
            }
        }
        drop(self.chain.take_unsummed());
        if count > 0 {
            self.outside.note(Note::Replayed { blocks: count, slot: last, nanos: self.spent(started) });
        }
        self.saved = self.chain.shelf().states();
        Ok(last)
    }

    fn replay_envelope(&mut self, root: &Root) {
        let disk = self.chain.shelf();
        let sent = disk.find(root, Kind::Envelope).and_then(|place| disk.read(&place)).and_then(|bytes| self.judge.envelope_of(&bytes));
        if let Some(sent) = sent {
            let _ = self.chain.payload_here(root, Some(&sent));
        }
    }

    pub fn keep_start(&mut self) -> Result<(), Start> {
        let start = self.chain.finalized();
        let slot = start.epoch.saturating_mul(self.slots_per_epoch());
        if !self.chain.shelf_mut().write_final(slot, &start.root) {
            return Err(Start::Final);
        }
        self.last_final = slot;
        match self.save() {
            Ok(()) => Ok(()),
            Err(Fault::Lost(lost)) => Err(Start::Head(lost)),
            Err(Fault::End(_)) => Err(Start::NoHead),
        }
    }

    fn restart(&mut self, why: Lost) -> Result<(), End> {
        let now = self.clock.now_ms();
        self.lost.retain(|when| when.saturating_add(LOST_WINDOW_MS) > now);
        self.lost.push(now);
        self.outside.note(Note::Lost { why, times: self.lost.len() });
        if self.lost.len() > MOST_LOST {
            return Err(End::LostTooOften(why));
        }
        self.chain.shelf_mut().sync();
        self.disk_holds()?;
        let Some((disk, anchor)) = self.chain.shelf_mut().again() else { return Err(End::NoWayBack(why, Start::NoState)) };
        let config = Config::of(&self.network).ok_or(End::NoWayBack(why, Start::Rules))?;
        let slashings = self.network.attester_slashings_disabled_epoch;
        self.chain = Chain::new(anchor, &config, self.network.genesis_time.saturating_mul(1000), slashings, &self.seed, disk).map_err(|trouble| End::NoWayBack(why, Start::State(trouble)))?;
        self.ears = Ears::new(&config, self.chain.forms(), self.network.genesis_time, slashings);
        for heard in self.parked.expired(u64::MAX).into_iter().chain(self.checks.forget()) {
            self.outside.tell(Word::Verdict(heard.ticket, Ruling::Ignore));
        }
        self.waiting = Waiting::new(WAITING_BLOCKS, WAITING_BYTES);
        self.lacking.clear();
        self.due.clear();
        self.ready.clear();
        self.halted = None;
        self.asked.clear();
        self.stalled.clear();
        (self.head, self.orphaned_to, self.last_final, self.prepared) = (None, 0, 0, 0);
        self.replay().map_err(|replay| End::NoWayBack(why, Start::Replay(replay)))?;
        let started = self.clock.nanos();
        match self.look("again", started) {
            Ok(()) => self.disk_holds(),
            Err(Fault::Lost(lost)) => Err(End::NoWayBack(why, Start::Head(lost))),
            Err(Fault::End(end)) => Err(end),
        }
    }

    fn save(&mut self) -> Result<(), Fault> {
        let started = self.clock.nanos();
        let (slot, root, bytes) = self.chain.state_bytes().map_err(|trouble| Fault::Lost(Lost::StateToSave(trouble)))?;
        self.outside.note(Note::State { slot, bytes: bytes.len(), nanos: self.spent(started) });
        self.saving = self.outside.save(slot, root, bytes);
        Ok(())
    }

    fn can_start_from(&self, slot: u64) -> bool {
        let next = slot.checked_next_multiple_of(self.slots_per_epoch()).unwrap_or(u64::MAX);
        self.chain.shelf().range(slot.saturating_add(1), next.saturating_sub(slot)).is_empty()
    }

    fn tidy(&mut self) {
        self.lacking.retain(|(root, _)| self.chain.facts().find(root).is_some());
        let finalized = self.chain.finalized();
        let first = finalized.epoch.saturating_mul(self.slots_per_epoch());
        if first > self.last_final {
            self.last_final = first;
            self.chain.shelf_mut().write_final(first, &finalized.root);
        }
        self.leave_behind(first);
        self.saved.sort_unstable();
        let mut good: usize = 0;
        let mut kept: Vec<(u64, Root)> = Vec::with_capacity(self.saved.len());
        for (slot, root) in std::mem::take(&mut self.saved).into_iter().rev() {
            if slot > first {
                kept.push((slot, root));
                continue;
            }
            let ours = self.can_start_from(slot) && self.chain.on_our_chain(slot, &root) != Some(false);
            good = good.saturating_add(ours as usize);
            if !ours || good > FINAL_STATES {
                self.chain.shelf_mut().remove_state(slot);
            } else {
                kept.push((slot, root));
            }
        }
        kept.reverse();
        self.saved = kept;
    }

    fn thin_out(&mut self) {
        let last_final = self.last_final;
        while self.saved.iter().filter(|(slot, _)| *slot > last_final).count() > MOST_SAVED {
            let mut oldest: Option<u64> = None;
            for (slot, _) in self.saved.iter() {
                if *slot > last_final && oldest.is_none_or(|least| *slot < least) {
                    oldest = Some(*slot);
                }
            }
            let Some(oldest) = oldest else { return };
            self.chain.shelf_mut().remove_state(oldest);
            self.saved.retain(|(slot, _)| *slot != oldest);
        }
    }

    fn leave_behind(&mut self, first: u64) {
        let from = self.orphaned_to.max(first.saturating_sub(self.chain.config().preset.slots_per_historical_root / 2));
        for place in self.chain.shelf().range(from, first.saturating_sub(from)) {
            if self.chain.on_our_chain(place.slot, &place.root) == Some(false) {
                self.chain.shelf_mut().orphan(place.slot, &place.root);
            }
        }
        self.orphaned_to = self.orphaned_to.max(first);
        let oldest = self.chain.now().saturating_sub(COLUMN_EPOCHS.saturating_mul(self.slots_per_epoch()));
        self.chain.shelf_mut().drop_columns_before(oldest);
    }

    fn near(&self) -> bool {
        self.head.as_ref().is_some_and(|head| head.slot.saturating_add(NEAR_SLOTS) >= self.chain.now())
    }

    fn settled<T>(&mut self, done: Result<T, Fault>) -> Result<Option<T>, End> {
        let done = match done {
            Ok(_) if self.chain.faults() > 0 => Err(Fault::Lost(Lost::Faults(self.chain.faults()))),
            other => other,
        };
        match done {
            Ok(found) => self.disk_holds().map(|()| Some(found)),
            Err(Fault::End(end)) => Err(end),
            Err(Fault::Lost(lost)) => self.restart(lost).map(|()| None),
        }
    }

    pub fn ahead(&mut self) -> Result<Option<u64>, End> {
        let done = self.before();
        self.settled(done)
    }

    pub fn step(&mut self, event: Option<Event<O::Job>>) -> Result<Pass, End> {
        let done = match event {
            Some(Event::Stop) => {
                self.chain.shelf_mut().sync();
                return self.disk_holds().map(|()| Pass::Stopped);
            }
            Some(event) => self.take(event).map(|()| Pass::Busy),
            None => {
                let (advanced, slot, idle) = self.round;
                let due = self.prepared < slot && self.clock.now_ms() >= idle;
                Ok(if advanced || due || self.answer() { Pass::Busy } else { Pass::Idle })
            }
        };
        Ok(self.settled(done)?.unwrap_or(Pass::Busy))
    }

    fn before(&mut self) -> Result<u64, Fault> {
        let now = self.clock.now_ms();
        if self.chain.tick(now).map_err(|trouble| Fault::Lost(Lost::Clock(trouble)))? {
            self.turn(now)?;
        }
        let slot = self.chain.now();
        let start = self.network.slot_start_ms(slot);
        let idle = start.saturating_add(self.network.slot_ms.saturating_mul(2) / 3);
        if self.prepared < slot && now >= idle {
            self.prepare(slot)?;
        }
        let next = if self.prepared < slot { idle } else { start.saturating_add(self.network.slot_ms) };
        for heard in self.checks.stale(now) {
            self.outside.tell(Word::Verdict(heard.ticket, Ruling::Ignore));
        }
        self.hand_out();
        self.ask_for_columns();
        let advanced = self.advance()?;
        self.round = (advanced, slot, idle);
        Ok(match (advanced || !self.jobs.is_empty(), self.lacking.is_empty()) {
            (true, _) => 0,
            (false, true) => next.saturating_sub(self.clock.now_ms()).max(1),
            (false, false) => next.saturating_sub(self.clock.now_ms()).clamp(1, 250),
        })
    }

    fn hand_out(&mut self) {
        let lanes = self.outside.lanes();
        while self.checks.running < lanes {
            let Some(task) = self.checks.next(lanes) else { return };
            if !self.outside.check(task) {
                return;
            }
            self.checks.running = self.checks.running.saturating_add(1);
        }
    }

    fn answer(&mut self) -> bool {
        let Some(mut job) = self.jobs.pop_front() else { return false };
        match self.outside.work(&mut job, &mut self.chain) {
            Step::Done => {}
            Step::More => self.jobs.push_back(job),
            Step::Blocked => self.stalled.push(job),
        }
        true
    }

    fn show(&mut self) {
        self.jobs.extend(std::mem::take(&mut self.stalled));
        if let Some(head) = &self.head {
            self.outside.show(&self.chain, head, self.since);
        }
    }

    fn turn(&mut self, now: u64) -> Result<(), Fault> {
        let slot = self.chain.now();
        self.prepared = self.prepared.min(slot);
        self.outside.note(Note::Slot(slot));
        let ready = self.waiting.woken(&Until::Slot(slot));
        self.blocks(ready)?;
        drop(self.waiting.expired(now));
        for heard in self.parked.expired(now) {
            self.outside.tell(Word::Verdict(heard.ticket, Ruling::Ignore));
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
            gathering.no_data_before(slot.saturating_sub(COLUMN_EPOCHS.saturating_mul(self.network.preset.slots_per_epoch)));
        }
        self.wake(Until::Slot(slot))?;
        self.asked.retain(|_, when| when.abs_diff(now) < ASK_AGAIN_MS);
        if self.near() {
            let started = self.clock.nanos();
            if let Err(trouble) = self.chain.confirm() {
                self.outside.note(Note::Unconfirmed { slot, trouble });
            }
            self.look("turn", started)?;
            self.choose();
        }
        self.chain.shelf_mut().sync();
        Ok(())
    }

    fn advance(&mut self) -> Result<bool, Fault> {
        let Some(serial) = self.due.front().copied() else { return Ok(false) };
        let now = self.clock.now_ms();
        if self.halted.is_some_and(|(_, until, _)| now < until && until <= now.saturating_add(HALTED_MS)) {
            return Ok(false);
        }
        let Some(ready) = self.ready.get_mut(&serial) else { return Ok(false) };
        let judged = match (ready.bad, self.halted.take()) {
            (Some(part), _) => Some(Judgement::Bad(part)),
            (None, Some(_)) => Some(Judgement::Again),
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
                self.checks.late.clear();
            }
            self.outside.tell(Word::Judged(serial, judgement));
        }
        Ok(true)
    }

    fn piece(&mut self, serial: u64, piece: Piece) -> Result<Option<Part>, Fault> {
        for (index, bytes) in &piece.columns {
            self.column(piece.root, piece.slot, *index, bytes)?;
        }
        let started = self.clock.nanos();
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
                let now = self.clock.now_ms();
                if part == Part::Envelopes {
                    self.want(Until::Payload(*parent), now, usize::MAX);
                }
                self.halted = Some((*parent, now.saturating_add(HALTED_MS), part));
                if let Some(ready) = self.ready.get_mut(&serial) {
                    ready.pieces.push_front(piece);
                }
                return Ok(None);
            }
            Fate::Stuck(root, trouble) => return Err(Fault::Lost(Lost::Block(*root, *trouble))),
            Fate::Early(..) | Fate::NoParent(..) | Fate::Refused(..) => Some(Part::Blocks),
        };
        if bad.is_some() {
            self.outside.note(Note::Range { slot: piece.slot, root: piece.root, fate });
            return Ok(bad);
        }
        let old = matches!(fate, Fate::Old(_));
        if let Fate::Imported(_) = fate {
            let ready = self.landed(fate, None, started)?;
            self.blocks(ready)?;
        }
        if let Some(envelope) = piece.envelope {
            if !old && !self.asked_envelope(&piece.root, envelope)? {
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

    fn asked_envelope(&mut self, root: &Root, bytes: Vec<u8>) -> Result<bool, Fault> {
        let now = self.clock.now_ms();
        let claim = self.judge.envelope_of(&bytes).and_then(|sent| self.ears.look_asked(&self.chain, &bytes, root, sent.slot, now));
        if !claim.is_some_and(|claim| self.outside.signed(&claim, &bytes)) {
            return Ok(false);
        }
        self.envelope(bytes)?;
        Ok(true)
    }

    fn asked_block(&mut self, conn: u64, root: &Root, bytes: Vec<u8>) -> Result<(), Fault> {
        if self.chain.facts().find(root).is_some() {
            return Ok(());
        }
        let claim = self.ears.look_asked_block(&self.chain, &bytes, root, self.clock.now_ms());
        if !claim.is_some_and(|claim| self.outside.signed(&claim, &bytes)) {
            self.outside.tell(Word::Blame(conn, "another block than the one asked for"));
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
        let gone = self.chain.judged(hash, verdict).map_err(|refusal| Fault::Lost(Lost::Payload(*hash, refusal)))?;
        for (slot, root) in &gone {
            self.chain.shelf_mut().orphan(*slot, root);
        }
        if let forkchoice::Verdict::Invalid(_) = verdict {
            self.outside.note(Note::Payload { hash: *hash, verdict, dropped: gone.len() });
        }
        if !gone.is_empty() || self.head.is_some_and(|head| head.hash == *hash) {
            let started = self.clock.nanos();
            return self.look("verdict", started);
        }
        Ok(())
    }

    fn feed(&mut self, gloas: bool, bytes: &[u8]) {
        if self.outside.feeds() && self.near() {
            self.checks.add_feed(gloas, bytes.to_vec());
        }
    }

    fn feed_asked(&mut self, signed: &[u8]) {
        let slot = signed.get(100..108).and_then(|bytes| bytes.try_into().ok()).map_or(u64::MAX, u64::from_le_bytes);
        if !self.chain.is_gloas(slot) {
            self.feed(false, signed);
        }
    }

    fn choose(&mut self) {
        if let (Some(head), true) = (self.head, self.outside.feeds() && self.near()) {
            self.outside.chosen(head.hash, head.safe, head.finalized_hash);
        }
    }

    fn question(&mut self, ticket: u64, asked: &Asked) {
        let places = self.places(asked);
        self.outside.note(Note::Answer { ticket, chunks: places.as_ref().map(Vec::len) });
        if !self.joined {
            return;
        }
        match places {
            Some(places) => self.outside.open(ticket, places),
            None => self.outside.tell(Word::Reply(ticket, Reply::Unavailable)),
        }
    }

    fn on_chain(&self, start: u64, count: u64) -> Vec<Place> {
        let finalized = self.chain.finalized().epoch.saturating_mul(self.slots_per_epoch());
        let mut places = self.chain.shelf().range(start, count.min(MOST_SERVED as u64));
        places.retain(|place| place.slot <= finalized || self.chain.on_our_chain(place.slot, &place.root) == Some(true));
        places
    }

    fn places(&self, asked: &Asked) -> Option<Vec<Place>> {
        let disk = self.chain.shelf();
        let there = |start: &u64| *start >= self.since;
        Some(match asked {
            Asked::BlocksByRange { start, count } if there(start) => self.on_chain(*start, *count),
            Asked::EnvelopesByRange { start, count } if there(start) => self.on_chain(*start, *count).iter().filter_map(|block| disk.find(&block.root, Kind::Envelope)).collect(),
            Asked::ColumnsByRange { start, count, columns } if there(start) => {
                let of_block = |block: Place| columns.iter().filter_map(move |column| disk.find(&block.root, Kind::Column(u8::try_from(*column).ok()?)));
                self.on_chain(*start, *count).into_iter().flat_map(of_block).collect()
            }
            Asked::BlocksByRange { .. } | Asked::EnvelopesByRange { .. } | Asked::ColumnsByRange { .. } => return None,
            Asked::BlocksByRoot { roots } => roots.iter().take(MOST_SERVED).filter_map(|root| disk.find(root, Kind::Block)).collect(),
            Asked::EnvelopesByRoot { roots } => roots.iter().take(MOST_SERVED).filter_map(|root| disk.find(root, Kind::Envelope)).collect(),
            Asked::ColumnsByRoot { wanted } => {
                let one = |(root, columns): &(Root, Vec<u64>)| columns.iter().filter_map(|column| disk.find(root, Kind::Column(*column as u8))).collect::<Vec<Place>>();
                wanted.iter().take(MOST_SERVED).flat_map(one).collect()
            }
        })
    }

    fn want(&mut self, until: Until, now: u64, most: usize) {
        let word = match until {
            Until::Block(_) if self.joined && !self.near() => return,
            Until::Block(root) => Word::Ask(root),
            Until::Payload(root) => Word::AskPayload(root),
            Until::Data(_) | Until::Slot(_) => return,
        };
        let known = self.asked.get(&until).copied();
        if known.is_none_or(|when| when.abs_diff(now) >= ASK_AGAIN_MS) && (known.is_some() || self.asked.len() < most) {
            self.asked.insert(until, now);
            self.outside.tell(word);
        }
    }

    fn prepare(&mut self, slot: u64) -> Result<(), Fault> {
        self.prepared = slot;
        if !self.near() {
            return Ok(());
        }
        let per_epoch = self.slots_per_epoch().max(1);
        let first = slot % per_epoch == 0;
        if first && !self.saving && self.head.is_some_and(|head| self.saved.iter().all(|(saved, _)| (*saved / per_epoch).saturating_add(EPOCHS_PER_STATE) <= head.slot / per_epoch)) {
            self.save()?;
        }
        let started = self.clock.nanos();
        self.chain.prepare().map_err(|trouble| Fault::Lost(Lost::NextSlot(trouble)))?;
        if slot.saturating_add(1) % per_epoch == 0 {
            self.outside.note(Note::Epoch { slot: slot.saturating_add(1), nanos: self.spent(started) });
        }
        self.sum();
        Ok(())
    }

    fn sum(&mut self) {
        for job in self.chain.take_unsummed() {
            self.outside.sum(job);
        }
    }

    fn park(&mut self, awaited: Awaited, heard: Heard, now: u64) {
        let until = match awaited {
            Awaited::Block(root) | Awaited::Import(root) => Until::Block(root),
            Awaited::Payload(root) => Until::Payload(root),
            Awaited::Slot(slot) => Until::Slot(slot),
            Awaited::Shuffling(_, _) => return self.outside.tell(Word::Verdict(heard.ticket, Ruling::Ignore)),
        };
        if let Awaited::Block(_) = awaited {
            self.want(until, now, MOST_ASKED_FOR_VOTES);
        }
        for turned_away in self.parked.put(until, heard.bytes.len(), now.saturating_add(GOSSIP_PATIENCE_MS), heard) {
            self.outside.tell(Word::Verdict(turned_away.ticket, Ruling::Ignore));
        }
    }

    fn hear(&mut self, heard: Heard) -> Result<(), Fault> {
        let now = self.clock.now_ms();
        if !self.near() && !matches!(heard.kind, Topic::Block | Topic::Column(_) | Topic::Payload) {
            self.outside.tell(Word::Verdict(heard.ticket, Ruling::Ignore));
            return Ok(());
        }
        if let Topic::Exit | Topic::ProposerSlashing | Topic::AttesterSlashing | Topic::BlsChange | Topic::Bid = heard.kind {
            self.chain.stand_at_head().map_err(|trouble| Fault::Lost(Lost::HeadState(trouble)))?;
        }
        if heard.kind == Topic::Bid {
            self.chain.study_head();
        }
        let looked = self.ears.look(&self.chain, heard.kind, heard.gloas, &heard.bytes, now);
        match looked.look {
            Look::Claim(claim) => {
                if let Some(turned_away) = self.checks.add(heard, claim, now) {
                    self.outside.tell(Word::Verdict(turned_away.ticket, Ruling::Ignore));
                }
            }
            Look::Done(Verdict::Wait(_, awaited)) => self.park(awaited, heard, now),
            Look::Done(verdict) => self.outside.tell(Word::Verdict(heard.ticket, verdict.kind())),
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
                let now = self.clock.now_ms();
                self.park(awaited, heard, now);
                if let Some(block) = block {
                    self.block(block)?;
                }
                continue;
            }
            self.outside.tell(Word::Verdict(heard.ticket, verdict.kind()));
            if !verdict.is_accept() {
                continue;
            }
            match heard.kind {
                Topic::Block => {
                    if !heard.gloas {
                        self.feed(false, &heard.bytes);
                        self.hand_out();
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
            let started = self.clock.nanos();
            let ready = self.landed(fate, body, started)?;
            return self.blocks(ready);
        }
        Ok(())
    }

    fn take(&mut self, event: Event<O::Job>) -> Result<(), Fault> {
        match event {
            Event::Block(body) => {
                self.feed_asked(&body);
                self.block(body)
            }
            Event::Heard(heard) => self.hear(heard),
            Event::AskedBlock { conn, root, bytes } => self.asked_block(conn, &root, bytes),
            Event::Dropped(ticket) => {
                if self.joined {
                    self.outside.close(ticket);
                }
                Ok(())
            }
            Event::Checked(checked) => self.checked(checked),
            Event::Segment(segment) => {
                if segment.serial < self.heeded_from {
                    return Ok(());
                }
                if self.due.len() >= MOST_DUE {
                    self.outside.tell(Word::Judged(segment.serial, Judgement::Again));
                    return Ok(());
                }
                self.due.push_back(segment.serial);
                self.checks.late.push_back(Task::Segment(segment));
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
                self.checks.late.clear();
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
                    self.outside.tell(Word::Blame(sidecars.conn, "a column that does not belong to its block"));
                }
                for (index, bytes) in &sidecars.good {
                    self.column(sidecars.root, sidecars.slot, *index, bytes)?;
                }
                Ok(())
            }
            Event::Envelope { conn, root, bytes } => {
                let known = self.chain.facts().find(&root).is_some();
                if !self.asked_envelope(&root, bytes)? && known {
                    self.outside.tell(Word::Blame(conn, "an envelope that does not belong to its block"));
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
                if self.finals.len() >= MOST_FINALS {
                    self.finals.pop_front();
                }
                self.finals.push_back((slot, root));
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
                    self.thin_out();
                }
                Ok(())
            }
            Event::Told { root, justified, finalized } => {
                self.compare(root, justified, finalized);
                Ok(())
            }
            Event::Job(job) => {
                if self.jobs.len().saturating_add(self.stalled.len()) < MOST_JOBS {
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
            let started = self.clock.nanos();
            let fate = self.chain.import(&body, &self.columns, false);
            ready.extend(self.landed(fate, Some(body), started)?);
        }
        Ok(())
    }

    fn landed(&mut self, fate: Fate, body: Option<Vec<u8>>, started: u64) -> Result<Vec<Vec<u8>>, Fault> {
        let now = self.clock.now_ms();
        let bytes = body.as_ref().map_or(0, Vec::len);
        let mut wait = |until: Until| {
            if let Some(body) = body {
                drop(self.waiting.put(until, bytes, now.saturating_add(PATIENCE_MS), body));
            }
        };
        match fate {
            Fate::Imported(root) => {
                let nanos = self.spent(started);
                let slot = gossiprules::Chain::slot(self.chain.facts(), &root).unwrap_or(0);
                self.outside.note(Note::Imported { slot, root, nanos, bytes, steps: self.chain.walker().len(), now_ms: now, start_ms: self.network.slot_start_ms(slot), slot_ms: self.network.slot_ms });
                let looking = self.clock.nanos();
                self.look("block", looking)?;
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
                self.outside.note(Note::Refused { root, reason });
                self.outside.tell(Word::Refused(root));
            }
            Fate::Stuck(root, trouble) => return Err(Fault::Lost(Lost::Block(root, trouble))),
        }
        Ok(Vec::new())
    }

    fn lack(&mut self, root: Root) {
        if !self.lacking.iter().any(|(lacking, _)| *lacking == root) {
            if self.lacking.len() >= MOST_LACKING {
                self.lacking.pop_front();
            }
            self.lacking.push_back((root, self.clock.now_ms().saturating_add(COLUMNS_LATE_MS)));
        }
    }

    fn ask_for_columns(&mut self) {
        let now = self.clock.now_ms();
        let Some(gathering) = &self.columns.0 else { return };
        for (root, when) in &mut self.lacking {
            if *when <= now || *when > now.saturating_add(COLUMNS_AGAIN_MS) {
                *when = now.saturating_add(COLUMNS_AGAIN_MS);
                self.outside.tell(Word::AskColumns(*root, gathering.missing(root)));
            }
        }
    }

    fn look(&mut self, why: &'static str, started: u64) -> Result<(), Fault> {
        let head = self.chain.head().map_err(|trouble| Fault::Lost(Lost::Head(trouble)))?;
        if self.head.as_ref() != Some(&head) {
            let moved = self.head.is_none_or(|before| before.finalized != head.finalized);
            let reorg = self.head.is_some_and(|before| gossiprules::Chain::ancestor(self.chain.facts(), &head.node.root, before.slot) != Some(before.node.root));
            self.outside.note(Note::Head { head, why, nanos: self.spent(started), reorg, slots_per_epoch: self.network.preset.slots_per_epoch });
            self.head = Some(head);
            self.show();
            self.outside.tell(Word::Head(head, self.since));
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
        let mut kept = VecDeque::new();
        let ours = head.finalized.epoch.saturating_mul(self.slots_per_epoch());
        for (slot, root) in std::mem::take(&mut self.finals) {
            if slot > ours {
                if slot <= head.slot && self.chain.on_our_chain(slot, &root) == Some(false) {
                    self.outside.note(Note::FinalElsewhere { slot, root });
                    let now = self.clock.now_ms();
                    self.want(Until::Block(root), now, usize::MAX);
                }
                kept.push_back((slot, root));
            } else if self.chain.on_our_chain(slot, &root) == Some(false) {
                return Err(Fault::End(End::Contradiction { slot, root }));
            }
        }
        self.finals = kept;
        Ok(())
    }

    fn compare(&mut self, root: Root, justified: (u64, Root), finalized: (u64, Root)) {
        let Some(head) = self.head else { return };
        let ours = ((head.justified.epoch, head.justified.root), (head.finalized.epoch, head.finalized.root));
        let same = (head.node.root == root) as u64 + 2 * (ours.0 == justified) as u64 + 4 * (ours.1 == finalized) as u64;
        self.agreed.0 = self.agreed.0.saturating_add(1);
        self.agreed.1 = self.agreed.1.saturating_add((same == 7) as u64);
        self.outside.note(Note::Compared { slot: self.chain.now(), same, agreed: self.agreed });
    }
}
