use std::sync::Arc;

use crate::chart::{Annals, Chart, Held};
use crate::error::{Error, Flaw};
use crate::key::Word;
use crate::merge::{in_memory, of_step, Part};
use crate::run::{Run, Step};
use crate::writer::{Limits, Writer};

pub struct Settings {
    pub prefix: Vec<u8>,
    pub chain: u64,
    pub limits: Limits,
}

pub struct Opened {
    pub annals: Arc<Annals>,
    pub writer: Writer,
    pub refused: Vec<(u64, Flaw)>,
    pub unfinished: u64,
    pub unused: u64,
    pub recovered: u64,
}

fn holder(runs: &mut Vec<Arc<Run>>, number: u64, hash: &Word, refused: &mut Vec<(u64, Flaw)>) -> Option<Arc<Run>> {
    let mut best: Option<usize> = None;
    let mut at = 0;
    while at < runs.len() {
        let run = &runs[at];
        if run.index.base >= number || run.index.last < number {
            at += 1;
            continue;
        }
        match run.hash_of(number) {
            Ok(Some(found)) if found == *hash => {
                if best.is_none_or(|best| runs[best].index.base > run.index.base) {
                    best = Some(at);
                }
            }
            Ok(_) => {}
            Err(error) => {
                refused.push((run.seq().unwrap_or(0), Flaw::from(error)));
                runs.swap_remove(at);
                best = None;
                at = 0;
                continue;
            }
        }
        at += 1;
    }
    best.map(|best| runs.swap_remove(best))
}

fn joined(steps: Vec<Held>) -> Result<Vec<Held>, Error> {
    if steps.len() < 2 {
        return Ok(steps);
    }
    let last = steps[steps.len() - 1].last;
    let parts: Vec<Part> = steps.into_iter().map(|held| Part { run: held.run, last: held.last }).collect();
    Ok(vec![Held { run: Arc::new(in_memory(parts.as_slice())?), last }])
}

pub fn open<F: FnMut() -> Option<Step>>(settings: Settings, present: &[u64], number: u64, hash: &Word, mut older: F) -> Result<Opened, Error> {
    let Settings { prefix, chain, limits } = settings;
    let mut refused = Vec::new();
    let mut doomed = Vec::new();
    let mut runs: Vec<Arc<Run>> = Vec::new();
    let mut next = 1;
    for seq in present.iter() {
        next = next.max(*seq + 1);
        match Run::load(prefix.as_slice(), *seq, chain) {
            Ok(Some(run)) => runs.push(Arc::new(run)),
            Ok(None) => doomed.push(*seq),
            Err(flaw) => refused.push((*seq, flaw)),
        }
    }
    let unfinished = doomed.len() as u64;
    let mut files: Vec<Held> = Vec::new();
    let mut steps: Vec<Held> = Vec::new();
    let mut want = (number, *hash);
    loop {
        if let Some(run) = holder(&mut runs, want.0, &want.1, &mut refused) {
            let last = want.0;
            want = (run.index.base, run.index.parent);
            files.push(Held { run, last });
            continue;
        }
        if !files.is_empty() {
            break;
        }
        match older() {
            Some(mut step) if step.number == want.0 && step.hash == want.1 => {
                want = (step.base(), step.parent);
                steps.push(Held { run: Arc::new(of_step(&mut step)), last: step.number });
            }
            _ => break,
        }
    }
    files.reverse();
    steps.reverse();
    let recovered = steps.len() as u64;
    files.append(&mut joined(steps)?);
    let unused = runs.len() as u64;
    doomed.extend(runs.iter().filter_map(|run| run.seq()));
    let annals = Arc::new(Annals::new(Chart { held: files, number, hash: *hash }, doomed));
    let writer = Writer { annals: Arc::clone(&annals), prefix, chain, limits, next };
    Ok(Opened { annals, writer, refused, unfinished, unused, recovered })
}
