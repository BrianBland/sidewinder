use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

const PASSES: usize = 3;
const LONGEST_REST: usize = 5;
const REFUSALS: usize = 64;
const QUICK_NANOS: u64 = 30_000;

struct Turn {
    stop: bool,
    settled: bool,
}

struct Progress {
    turn: Mutex<Turn>,
    changed: Condvar,
    blocks: usize,
    merged: AtomicUsize,
}

impl Progress {
    fn stopped(&self) -> bool {
        self.turn.lock().unwrap().stop
    }

    fn settle(&self) {
        self.turn.lock().unwrap().settled = true;
        self.changed.notify_all();
    }

    fn rest(&self, most: Duration) {
        let until = sys::time::monotonic_nanos() + most.as_nanos() as u64;
        let mut turn = self.turn.lock().unwrap();
        while !turn.stop {
            let now = sys::time::monotonic_nanos();
            if now >= until {
                return;
            }
            turn = self.changed.wait_timeout(turn, Duration::from_nanos(until - now)).unwrap().0;
        }
    }
}

pub struct Merger {
    progress: Arc<Progress>,
    thread: Option<JoinHandle<()>>,
}

fn sweep<F: Fn(usize) -> bool>(collapse: &F, pending: &mut Vec<usize>, patience: usize, breath: Duration, progress: &Progress) {
    let mut kept = 0usize;
    let mut index = 0usize;
    let mut row = 0usize;
    while index < pending.len() && row < patience {
        if progress.stopped() {
            return;
        }
        let block = pending[index];
        index += 1;
        let began = sys::time::monotonic_nanos();
        if collapse(block) {
            progress.merged.fetch_add(1, Ordering::Relaxed);
            row = 0;
        } else {
            pending[kept] = block;
            kept += 1;
            row += 1;
        }
        if sys::time::monotonic_nanos() - began > QUICK_NANOS {
            std::thread::sleep(breath);
        }
    }
    pending.drain(kept..index);
    pending.rotate_left(kept);
}

fn merge<F: Fn(usize) -> bool>(collapse: &F, breath: Duration, progress: &Progress) {
    let mut pending: Vec<usize> = (0..progress.blocks).collect();
    let mut pass = 0usize;
    while !progress.stopped() {
        let patience = if pass < PASSES { progress.blocks } else { REFUSALS };
        sweep(collapse, &mut pending, patience, breath, progress);
        if pending.is_empty() {
            break;
        }
        if pass + 1 == PASSES {
            progress.settle();
        }
        progress.rest(breath * (1000 << pass.min(LONGEST_REST)));
        pass += 1;
    }
    progress.settle();
}

impl Merger {
    pub fn start<F: Fn(usize) -> bool + Send + 'static>(blocks: usize, breath: Duration, collapse: F) -> Option<Merger> {
        let progress = Arc::new(Progress { turn: Mutex::new(Turn { stop: false, settled: false }), changed: Condvar::new(), blocks, merged: AtomicUsize::new(0) });
        let theirs = Arc::clone(&progress);
        let thread = std::thread::Builder::new().name("merger".to_string()).spawn(move || merge(&collapse, breath, &theirs)).ok()?;
        Some(Merger { progress, thread: Some(thread) })
    }

    pub fn counts(&self) -> (usize, usize) {
        let merged = self.progress.merged.load(Ordering::Relaxed);
        (merged, self.progress.blocks - merged)
    }

    pub fn settle(&self) {
        let mut turn = self.progress.turn.lock().unwrap();
        while !turn.settled {
            turn = self.progress.changed.wait(turn).unwrap();
        }
    }
}

impl Drop for Merger {
    fn drop(&mut self) {
        self.progress.turn.lock().unwrap().stop = true;
        self.progress.changed.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
