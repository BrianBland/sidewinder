use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use rootd::{PersistJob, RootState};

use crate::archive::Archive;
use crate::halt::{self, OrStop};
use crate::recent::Recent;
use crate::run::now_ns;

const BLOCKS_PATIENCE: Duration = Duration::from_secs(1);
pub const PERSIST_NANOS: u64 = 60_000_000_000;
const CALM_BYTES_A_SECOND: u64 = 32 << 20;
const STEP_PAGES: usize = 512;
const STEP_PAGES_BEHIND: usize = 4096;

#[derive(Clone, Copy)]
pub struct Rhythm {
    pub blocks: u64,
    pub nanos: u64,
}

pub enum Pace {
    AtOnce,
    Calm,
}

struct Saving {
    block: u64,
    hurry: Arc<AtomicBool>,
    thread: JoinHandle<Result<(u64, PersistJob), String>>,
}

pub struct Saver {
    prefix: String,
    rhythm: Rhythm,
    whole: u64,
    whole_lsn: u64,
    begun_at: u64,
    under_way: Option<Saving>,
    pub blocks: Option<Arc<Archive>>,
}

impl Saver {
    pub fn new(prefix: String, rhythm: Rhythm, block: u64, lsn: u64) -> Saver {
        Saver { prefix, rhythm, whole: block, whole_lsn: lsn, begun_at: now_ns(), under_way: None, blocks: None }
    }

    pub fn whole(&self) -> u64 {
        self.whole
    }

    pub fn newest(&self) -> u64 {
        self.under_way.as_ref().map_or(self.whole, |saving| saving.block)
    }

    pub fn is_due(&self, store: &coil::Store, number: u64) -> bool {
        let undo_due = (store.lsn() - self.whole_lsn).saturating_mul(2) >= store.undo_ring() as u64;
        let rested = self.under_way.as_ref().is_none_or(|saving| saving.thread.is_finished()) && now_ns() - self.begun_at >= self.rhythm.nanos;
        number.saturating_sub(self.newest()) >= self.rhythm.blocks && (undo_due || rested)
    }

    pub fn step(&mut self, roots: &mut RootState, behind: bool) {
        let Some(saving) = &self.under_way else { return };
        if roots.persisting() {
            roots.persist_step(if behind { STEP_PAGES_BEHIND } else { STEP_PAGES });
        }
        if saving.thread.is_finished() {
            self.finish(roots);
        }
    }

    pub fn finish(&mut self, roots: &mut RootState) {
        let Some(saving) = self.under_way.take() else { return };
        roots.persist_hand_over();
        saving.hurry.store(true, Ordering::Release);
        let done = saving.thread.join().unwrap_or_else(|_| halt::stop("the thread that saves the state root died"));
        let (lsn, job) = done.unwrap_or_else(|error| halt::stop(&format!("saving the state root failed: {}", error)));
        roots.persist_settle(job).or_stop("saving the state root failed");
        (self.whole, self.whole_lsn) = (saving.block, lsn);
    }

    pub fn save(&mut self, store: &coil::Store, roots: &mut RootState, recent: &Recent, pace: Pace, behind: bool) {
        self.finish(roots);
        let block = roots.block();
        if block > store.head().number {
            halt::stop(&format!("the state root is at block {} and the store at {}", block, store.head().number));
        }
        if self.prefix.is_empty() || self.whole == block {
            return;
        }
        let image = recent.image(self.whole, block).or_stop("a block whose hash is not known, or with no block below it that a start can go back to, cannot be saved");
        let (prefix, wal, lull, lsn) = (self.prefix.clone(), store.wal_handle(), store.lull(), store.lsn());
        let mut job = roots.persist_begin(prefix.as_bytes()).or_stop("rootd persist");
        eprintln!("I\tpersist_begin\tblock={}\tpages={}", block, job.pages());
        let blocks = self.blocks.clone().zip(recent.hash(block));
        let hurry = Arc::new(AtomicBool::new(behind));
        let hurried = Arc::clone(&hurry);
        let rate = match pace {
            Pace::AtOnce => 0,
            Pace::Calm => CALM_BYTES_A_SECOND,
        };
        let work = move || {
            crate::place::aside();
            let started = now_ns();
            wal.sync().map_err(|error| format!("coil wal sync {:?}", error))?;
            image.write(&prefix)?;
            let mut block_kept = None;
            let settle = || block_kept = blocks.map(|(files, hash)| files.settle(block, &hash, BLOCKS_PATIENCE));
            job.run_then(rate, &hurried, &lull, settle).map_err(|error| format!("{:?}", error))?;
            eprintln!("I\tpersist_done\tblock={}\tblock_kept={:?}\tms={}", block, block_kept, (now_ns() - started) / 1_000_000);
            Ok((lsn, job))
        };
        self.begun_at = now_ns();
        self.under_way = Some(Saving { block, hurry, thread: std::thread::Builder::new().spawn(work).or_stop("the thread that saves the state") });
        if matches!(pace, Pace::AtOnce) {
            self.finish(roots);
        }
    }
}
