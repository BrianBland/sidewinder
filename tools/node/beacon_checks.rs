use std::collections::VecDeque;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};

use beaconchain::asked::{Judge, Told};
use beaconchain::Root;
use beaconnet::rangesync::{Part, Segment};
use gossiprules::batch::{self, outcomes, Factors};
use gossiprules::claim::CellClaim;
use gossiprules::Claim;
use keyed::HashMap;
use kzg::Cells;

use crate::beacon_chain::Event;
use crate::beacon_exec::Feeder;
use crate::beacon_run::Task;

pub use crate::beacon_run::{Checked, Heard, Piece, Ready, Sidecars};

struct Alone {
    judge: Arc<Judge>,
    feeder: Option<Arc<Feeder>>,
    events: Sender<Event>,
    factors: Factors,
}

pub struct Lanes {
    jobs: Option<Sender<Task>>,
    alone: Option<Alone>,
    count: usize,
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
        let found = [false, true].into_iter().find_map(|gloas| at.get(&judge.column_of(&chunk.plain, gloas)?.root).copied().filter(|at| told.get(*at).is_some_and(|told| told.gloas == gloas)));
        let Some((block, claim)) = found.and_then(|block| Some((block, judge.column(told.get(block)?, &chunk.plain)?))) else { return bad(Part::Columns) };
        let Some(held) = columns.get_mut(block) else { return bad(Part::Columns) };
        let place = (block, held.len());
        held.push((claim.column, chunk.plain));
        claims.push((place.0, place.1, claim));
    }
    let shown: Vec<(&CellClaim, &[u8])> = claims.iter().filter_map(|(block, column, claim)| Some((claim, columns.get(*block)?.get(*column)?.1.as_slice()))).collect();
    if shown.len() != claims.len() || !hold(&shown) {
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

fn done(judge: &Judge, feeder: Option<&Feeder>, job: Task, factors: &mut Factors) -> Event {
    match job {
        Task::Heard(job) => Event::Checked(heard(job, factors)),
        Task::Segment(segment) => Event::Ready(ready(judge, *segment)),
        Task::Sidecar(conn, root, block, bytes) => Event::Sidecars(sidecar(judge, conn, root, &block, bytes)),
        Task::Feed(gloas, bytes) => {
            if let Some(feeder) = feeder {
                feeder.feed(gloas, &bytes);
            }
            Event::Fed
        }
    }
}

fn work(judge: &Judge, feeder: Option<&Feeder>, jobs: &Mutex<Receiver<Task>>, events: &Sender<Event>) {
    let mut factors = Factors::new(crate::run::random());
    loop {
        let Ok(job) = jobs.lock().map_err(|_| ()).and_then(|jobs| jobs.recv().map_err(|_| ())) else { return };
        if events.send(done(judge, feeder, job, &mut factors)).is_err() {
            return;
        }
    }
}

impl Lanes {
    pub fn start(lanes: usize, judge: &Arc<Judge>, feeder: Option<Arc<Feeder>>, events: &Sender<Event>) -> Result<Lanes, String> {
        let (sender, jobs) = channel();
        let jobs = Arc::new(Mutex::new(jobs));
        for lane in 0..lanes {
            let (judge, feeder, jobs, events) = (Arc::clone(judge), feeder.clone(), Arc::clone(&jobs), events.clone());
            std::thread::Builder::new().name(format!("beacon-check-{lane}")).spawn(move || work(&judge, feeder.as_deref(), &jobs, &events)).map_err(|error| error.to_string())?;
        }
        Ok(Lanes { jobs: Some(sender), alone: None, count: lanes })
    }

    pub fn alone(judge: &Arc<Judge>, feeder: Option<Arc<Feeder>>, events: &Sender<Event>) -> Lanes {
        let alone = Alone { judge: Arc::clone(judge), feeder, events: events.clone(), factors: Factors::new(crate::run::random()) };
        Lanes { jobs: None, alone: Some(alone), count: 1 }
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn send(&mut self, task: Task) -> bool {
        match (&self.jobs, &mut self.alone) {
            (Some(jobs), _) => jobs.send(task).is_ok(),
            (None, Some(alone)) => alone.events.send(done(&alone.judge, alone.feeder.as_deref(), task, &mut alone.factors)).is_ok(),
            (None, None) => false,
        }
    }
}
