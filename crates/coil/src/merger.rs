use crate::rest::{Bell, Helper};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const SHORTEST_REST: u32 = 1_000;
const LONGEST_REST: u32 = 32_000;
const QUICK_NANOS: u64 = 30_000;

pub struct Merger {
    blocks: usize,
    merged: Arc<AtomicUsize>,
    _helper: Helper,
}

fn merge(blocks: usize, breath: Duration, collapse: impl Fn(usize) -> bool, merged: &AtomicUsize, bell: &Bell) {
    let mut pending: Vec<usize> = (0..blocks).collect();
    let mut rest = SHORTEST_REST;
    while !pending.is_empty() {
        let mut stopped = false;
        pending.retain(|block| {
            if stopped {
                return true;
            }
            let began = sys::time::monotonic_nanos();
            let done = collapse(*block);
            merged.fetch_add(done as usize, Ordering::Relaxed);
            stopped = sys::time::monotonic_nanos() - began > QUICK_NANOS && bell.rest(breath);
            !done
        });
        if stopped || bell.rest(breath * rest) {
            return;
        }
        rest = (rest * 2).min(LONGEST_REST);
    }
}

impl Merger {
    pub fn start<F: Fn(usize) -> bool + Send + 'static>(blocks: usize, breath: Duration, collapse: F) -> Option<Merger> {
        let merged = Arc::new(AtomicUsize::new(0));
        let theirs = Arc::clone(&merged);
        let helper = Helper::start("merger", move |bell| merge(blocks, breath, collapse, &theirs, bell))?;
        Some(Merger { blocks, merged, _helper: helper })
    }

    pub fn counts(&self) -> (usize, usize) {
        let merged = self.merged.load(Ordering::Relaxed);
        (merged, self.blocks - merged)
    }
}
