use std::collections::VecDeque;
use std::sync::mpsc::Sender;
use std::sync::{Arc, OnceLock};

use beaconchain::asked::{Judge, Told};
use beaconchain::Root;
use beaconnet::rangesync::{Part, Segment};
use beaconrun::Task;
use gossiprules::batch::{self, outcomes, Factors};
use gossiprules::claim::CellClaim;
use gossiprules::Claim;
use keyed::HashMap;
use kzg::Cells;

use crate::beacon_chain::Event;
use crate::beacon_exec::Feeder;
use crate::worker::{bench, Bench, Hands};
pub use beaconrun::{Checked, Heard, Piece, Ready, Sidecars};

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
    let kernel = claims.iter().any(|claim| claim.cells.is_some()).then(cells);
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

pub fn checks(hands: Hands, judge: &Arc<Judge>, feeder: Option<&Arc<Feeder>>, events: &Sender<Event>) -> Result<Bench<Task>, String> {
    bench("beacon-check", hands, events, || {
        let (judge, feeder, mut factors) = (Arc::clone(judge), feeder.cloned(), Factors::new(crate::run::random()));
        move |task| done(&judge, feeder.as_deref(), task, &mut factors)
    })
}
