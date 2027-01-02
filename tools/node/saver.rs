use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use rootd::{Images, RootState};

use crate::archive::Archive;
use crate::halt::{self, OrStop};
use crate::recent::Recent;
use crate::run::now_ns;

const BLOCKS_PATIENCE: Duration = Duration::from_secs(1);
pub const PERSIST_NANOS: u64 = 60_000_000_000;
const LOOK_AGAIN: Duration = Duration::from_millis(100);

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
    turn: Arc<AtomicBool>,
    thread: JoinHandle<Result<u64, String>>,
}

pub struct Saver {
    prefix: String,
    images: Arc<Mutex<Images>>,
    rhythm: Rhythm,
    whole: u64,
    whole_lsn: u64,
    begun_at: u64,
    under_way: Option<Saving>,
    pub blocks: Option<Arc<Archive>>,
}

impl Saver {
    pub fn new(prefix: String, images: Images, rhythm: Rhythm, block: u64, lsn: u64) -> Saver {
        Saver { prefix, images: Arc::new(Mutex::new(images)), rhythm, whole: block, whole_lsn: lsn, begun_at: now_ns(), under_way: None, blocks: None }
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

    pub fn step(&mut self) {
        if self.under_way.as_ref().is_some_and(|saving| saving.thread.is_finished()) {
            self.finish();
        }
    }

    pub fn committed(&self) {
        if let Some(saving) = &self.under_way {
            saving.turn.store(true, Ordering::Release);
            saving.thread.thread().unpark();
        }
    }

    pub fn finish(&mut self) {
        let Some(saving) = self.under_way.take() else { return };
        saving.hurry.store(true, Ordering::Release);
        saving.thread.thread().unpark();
        let done = saving.thread.join().unwrap_or_else(|_| halt::stop("the thread that saves the state root died"));
        self.whole_lsn = done.unwrap_or_else(|error| halt::stop(&format!("saving the state root failed: {}", error)));
        self.whole = saving.block;
    }

    pub fn save(&mut self, store: &coil::Store, roots: &mut RootState, recent: &Recent, pace: Pace, behind: bool) {
        self.finish();
        if self.whole != roots.block() {
            self.begin(store, roots, recent, pace, behind);
        }
    }

    pub fn begin(&mut self, store: &coil::Store, roots: &mut RootState, recent: &Recent, pace: Pace, behind: bool) {
        let block = roots.block();
        if block > store.head().number {
            halt::stop(&format!("the state root is at block {} and the store at {}", block, store.head().number));
        }
        let names = recent.image(self.whole, block).or_stop("a block whose hash is not known, or with no block below it that a start can go back to, cannot be saved");
        let (prefix, wal, lsn) = (self.prefix.clone(), store.wal_handle(), store.lsn());
        let hash = recent.hash(block).or_stop("the hash of the block to save");
        let began = now_ns();
        let image = roots.image(&hash).or_stop("the tops of the state tries");
        eprintln!("I\tpersist_begin\tblock={}\tbytes={}\tus={}", block, image.len(), (now_ns() - began) / 1_000);
        let (images, blocks) = (Arc::clone(&self.images), self.blocks.clone());
        let hurry = Arc::new(AtomicBool::new(behind || matches!(pace, Pace::AtOnce)));
        let turn = Arc::new(AtomicBool::new(false));
        let (hurried, given) = (Arc::clone(&hurry), Arc::clone(&turn));
        let work = move || {
            crate::place::aside();
            let started = now_ns();
            wal.sync().map_err(|error| format!("coil wal sync {:?}", error))?;
            let block_kept = blocks.map(|files| files.settle(block, &hash, BLOCKS_PATIENCE));
            names.write(&prefix)?;
            let mut images = images.lock().unwrap_or_else(PoisonError::into_inner);
            let wait = || while !hurried.load(Ordering::Acquire) && !given.swap(false, Ordering::AcqRel) {
                std::thread::park_timeout(LOOK_AGAIN);
            };
            images.write(image, &wait).map_err(|error| format!("{:?}", error))?;
            eprintln!("I\tpersist_done\tblock={}\tblock_kept={:?}\tms={}", block, block_kept, (now_ns() - started) / 1_000_000);
            Ok(lsn)
        };
        self.begun_at = now_ns();
        self.under_way = Some(Saving { block, hurry, turn, thread: std::thread::Builder::new().spawn(work).or_stop("the thread that saves the state") });
        if matches!(pace, Pace::AtOnce) {
            self.finish();
        }
    }
}
