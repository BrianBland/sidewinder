use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;
use sysraw::HugeArena;
use sysraw::memory::PAGE_2M;

const PASSES: usize = 3;
const QUICK_NANOS: u64 = 30_000;

struct Progress {
    stop: AtomicBool,
    merged: AtomicUsize,
    refused: AtomicUsize,
}

pub struct Merger {
    progress: Arc<Progress>,
    thread: Option<JoinHandle<()>>,
}

fn merge(arena: &HugeArena, blocks: usize, breath: Duration, progress: &Progress) {
    let mut pending: Vec<usize> = (0..blocks).collect();
    for pass in 0..PASSES {
        let mut kept = 0usize;
        for index in 0..pending.len() {
            if progress.stop.load(Ordering::Relaxed) {
                return;
            }
            let block = pending[index];
            let began = sys::time::monotonic_nanos();
            if arena.collapse(block * PAGE_2M).is_ok() {
                progress.merged.fetch_add(1, Ordering::Relaxed);
            } else {
                pending[kept] = block;
                kept += 1;
            }
            if sys::time::monotonic_nanos() - began > QUICK_NANOS {
                std::thread::sleep(breath);
            }
        }
        pending.truncate(kept);
        progress.refused.store(kept, Ordering::Relaxed);
        if kept == 0 {
            return;
        }
        std::thread::sleep(breath * (1000 << pass));
    }
}

impl Merger {
    pub fn start(arena: Arc<HugeArena>, end: usize, breath: Duration) -> Option<Merger> {
        let progress = Arc::new(Progress { stop: AtomicBool::new(false), merged: AtomicUsize::new(0), refused: AtomicUsize::new(0) });
        let theirs = Arc::clone(&progress);
        let blocks = end.min(arena.len()) / PAGE_2M;
        let thread = std::thread::Builder::new().name("merger".to_string()).spawn(move || merge(&arena, blocks, breath, &theirs)).ok()?;
        Some(Merger { progress, thread: Some(thread) })
    }

    pub fn counts(&self) -> (usize, usize) {
        (self.progress.merged.load(Ordering::Relaxed), self.progress.refused.load(Ordering::Relaxed))
    }

    pub fn finish(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Merger {
    fn drop(&mut self) {
        self.progress.stop.store(true, Ordering::Relaxed);
        self.finish();
    }
}
