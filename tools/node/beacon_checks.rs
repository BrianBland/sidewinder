use std::collections::VecDeque;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};

use beaconchain::asked::{Judge, Told};
use beaconchain::gossip::Kind;
use beaconchain::Root;
use beaconnet::rangesync::{Part, Segment};
use gossiprules::batch::{self, outcomes, Factors};
use gossiprules::claim::CellClaim;
use gossiprules::{Claim, Outcome};
use keyed::HashMap;
use kzg::Cells;

use crate::beacon_chain::Event;
use crate::beacon_exec::Feeder;

const MOST_IN_BATCH: usize = 128;
const LEAST_PER_LANE: usize = 16;
const STALE_MS: u64 = 6_000;
const TURNS_FOR_SEGMENTS: usize = 4;

pub struct Heard {
    pub ticket: u64,
    pub kind: Kind,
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

enum Job {
    Heard(Vec<(Heard, Claim)>),
    Segment(Box<Segment>),
    Sidecar(u64, Root, Vec<u8>, Vec<u8>),
    Feed(bool, Vec<u8>),
}

struct Alone {
    judge: Arc<Judge>,
    feeder: Option<Arc<Feeder>>,
    events: Sender<Event>,
    factors: Factors,
}

pub struct Checks {
    jobs: Option<Sender<Job>>,
    alone: Option<Alone>,
    urgent: VecDeque<Job>,
    usual: VecDeque<(Heard, Claim, u64)>,
    late: VecDeque<Job>,
    turns: usize,
    running: usize,
    lanes: usize,
}

fn cells() -> &'static Cells {
    static CELLS: OnceLock<Cells> = OnceLock::new();
    CELLS.get_or_init(Cells::new)
}

fn hold(claims: &[(&CellClaim, &[u8])]) -> bool {
    claims.is_empty() || batch::cells(claims, cells()).into_iter().all(|good| good)
}

fn ready(judge: &Judge, segment: Segment) -> Ready {
    let serial = segment.serial;
    let bad = |part| Ready { serial, pieces: VecDeque::new(), bad: Some(part) };
    let mut told: Vec<Told> = Vec::with_capacity(segment.blocks.len());
    for block in &segment.blocks {
        match judge.told(&block.root, &block.bytes) {
            Some(one) => told.push(one),
            None => return bad(Part::Blocks),
        }
    }
    let at: HashMap<Root, usize> = told.iter().enumerate().map(|(at, told)| (told.root, at)).collect();
    let mut columns: Vec<Vec<(u64, Vec<u8>)>> = told.iter().map(|_| Vec::new()).collect();
    let mut claims: Vec<(usize, usize, CellClaim)> = Vec::with_capacity(segment.columns.len());
    for chunk in segment.columns {
        let found = [false, true].into_iter().find_map(|gloas| at.get(&judge.column_of(&chunk.plain, gloas)?.root).copied().filter(|at| told[*at].gloas == gloas));
        let Some((block, claim)) = found.and_then(|block| Some((block, judge.column(&told[block], &chunk.plain)?))) else { return bad(Part::Columns) };
        columns[block].push((claim.column, chunk.plain));
        claims.push((block, columns[block].len() - 1, claim));
    }
    let shown: Vec<(&CellClaim, &[u8])> = claims.iter().map(|(block, column, claim)| (claim, columns[*block][*column].1.as_slice())).collect();
    if !hold(&shown) {
        return bad(Part::Columns);
    }
    let mut envelopes: HashMap<Root, Vec<u8>> = HashMap::default();
    for chunk in segment.envelopes {
        match judge.envelope_of(&chunk.plain) {
            Some(envelope) => drop(envelopes.insert(envelope.root, chunk.plain)),
            None => return bad(Part::Envelopes),
        }
    }
    let pieces = segment.blocks.into_iter().zip(columns).map(|(block, columns)| Piece { root: block.root, slot: block.slot, envelope: envelopes.remove(&block.root), block: block.bytes, columns });
    Ready { serial, pieces: pieces.collect(), bad: None }
}

fn sidecar(judge: &Judge, conn: u64, root: Root, block: &[u8], bytes: Vec<u8>) -> Sidecars {
    let Some(told) = judge.told(&root, block) else { return Sidecars { conn, root, slot: 0, good: Vec::new() } };
    let good = judge.column(&told, &bytes).filter(|claim| hold(&[(claim, &bytes)])).map(|claim| (claim.column, bytes));
    Sidecars { conn, root, slot: told.slot, good: good.into_iter().collect() }
}

fn heard(job: Vec<(Heard, Claim)>, factors: &mut Factors) -> Checked {
    let (heard, claims): (Vec<Heard>, Vec<Claim>) = job.into_iter().unzip();
    let messages: Vec<&[u8]> = heard.iter().map(|heard| heard.bytes.as_slice()).collect();
    let kernel = claims.iter().any(Claim::needs_cells).then(cells);
    let outcomes = outcomes(&claims, &messages, kernel, factors);
    Checked { heard, claims, outcomes }
}

fn done(judge: &Judge, feeder: Option<&Feeder>, job: Job, factors: &mut Factors) -> Event {
    match job {
        Job::Heard(job) => Event::Checked(heard(job, factors)),
        Job::Segment(segment) => Event::Ready(ready(judge, *segment)),
        Job::Sidecar(conn, root, block, bytes) => Event::Sidecars(sidecar(judge, conn, root, &block, bytes)),
        Job::Feed(gloas, bytes) => {
            if let Some(feeder) = feeder {
                feeder.feed(gloas, &bytes);
            }
            Event::Fed
        }
    }
}

fn work(judge: &Judge, feeder: Option<&Feeder>, jobs: &Mutex<Receiver<Job>>, events: &Sender<Event>) {
    let mut factors = Factors::new(crate::run::random());
    loop {
        let Ok(job) = jobs.lock().map_err(|_| ()).and_then(|jobs| jobs.recv().map_err(|_| ())) else { return };
        if events.send(done(judge, feeder, job, &mut factors)).is_err() {
            return;
        }
    }
}

impl Checks {
    pub fn start(lanes: usize, judge: &Arc<Judge>, feeder: Option<Arc<Feeder>>, events: &Sender<Event>) -> Result<Checks, String> {
        let (sender, jobs) = channel();
        let jobs = Arc::new(Mutex::new(jobs));
        for lane in 0..lanes {
            let (judge, feeder, jobs, events) = (Arc::clone(judge), feeder.clone(), Arc::clone(&jobs), events.clone());
            std::thread::Builder::new().name(format!("beacon-check-{lane}")).spawn(move || work(&judge, feeder.as_deref(), &jobs, &events)).map_err(|error| error.to_string())?;
        }
        Ok(Checks { jobs: Some(sender), alone: None, urgent: VecDeque::new(), usual: VecDeque::new(), late: VecDeque::new(), turns: 0, running: 0, lanes })
    }

    pub fn alone(judge: &Arc<Judge>, feeder: Option<Arc<Feeder>>, events: &Sender<Event>) -> Checks {
        let alone = Alone { judge: Arc::clone(judge), feeder, events: events.clone(), factors: Factors::new(crate::run::random()) };
        Checks { jobs: None, alone: Some(alone), urgent: VecDeque::new(), usual: VecDeque::new(), late: VecDeque::new(), turns: 0, running: 0, lanes: 1 }
    }

    pub fn add(&mut self, heard: Heard, claim: Claim, now: u64) {
        match heard.kind {
            Kind::Block | Kind::Column(_) | Kind::Payload => self.urgent.push_back(Job::Heard(vec![(heard, claim)])),
            _ => self.usual.push_back((heard, claim, now)),
        }
    }

    pub fn add_sidecar(&mut self, conn: u64, root: Root, block: Vec<u8>, bytes: Vec<u8>) {
        self.urgent.push_back(Job::Sidecar(conn, root, block, bytes));
    }

    pub fn drop_segments(&mut self) {
        self.late.clear();
    }

    pub fn stale(&mut self, now: u64) -> Vec<Heard> {
        let mut out = Vec::new();
        while self.usual.front().is_some_and(|(_, _, when)| when.abs_diff(now) > STALE_MS) {
            out.extend(self.usual.pop_front().map(|(heard, _, _)| heard));
        }
        out
    }

    pub fn forget(&mut self) -> Vec<Heard> {
        self.late.clear();
        let mut out: Vec<Heard> = self.usual.drain(..).map(|(heard, _, _)| heard).collect();
        for job in std::mem::take(&mut self.urgent) {
            if let Job::Heard(held) = job {
                out.extend(held.into_iter().map(|(heard, _)| heard));
            }
        }
        out
    }

    pub fn add_feed(&mut self, gloas: bool, bytes: Vec<u8>) {
        self.urgent.push_front(Job::Feed(gloas, bytes));
    }

    pub fn add_segment(&mut self, segment: Box<Segment>) {
        self.late.push_back(Job::Segment(segment));
    }

    pub fn done(&mut self) {
        self.running = self.running.saturating_sub(1);
    }

    fn next(&mut self) -> Option<Job> {
        if let Some(job) = self.urgent.pop_front() {
            return Some(job);
        }
        self.turns = self.turns.wrapping_add(1);
        if self.usual.is_empty() || self.turns % TURNS_FOR_SEGMENTS == 0 {
            if let Some(job) = self.late.pop_front() {
                return Some(job);
            }
        }
        if self.usual.is_empty() {
            return None;
        }
        let share = (self.usual.len() / (self.lanes - self.running)).clamp(LEAST_PER_LANE, MOST_IN_BATCH);
        Some(Job::Heard(self.usual.drain(..share.min(self.usual.len())).map(|(heard, claim, _)| (heard, claim)).collect()))
    }

    pub fn hand_out(&mut self) {
        while self.running < self.lanes {
            let Some(job) = self.next() else { return };
            let sent = match (&self.jobs, &mut self.alone) {
                (Some(jobs), _) => jobs.send(job).is_ok(),
                (None, Some(alone)) => alone.events.send(done(&alone.judge, alone.feeder.as_deref(), job, &mut alone.factors)).is_ok(),
                (None, None) => false,
            };
            if !sent {
                return;
            }
            self.running += 1;
        }
    }
}
