use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

pub const WINDOW: u64 = 256 << 20;
const SPELLS: u64 = 200;

pub trait Maps: Send + 'static {
    fn load(&self, file: i32) -> bool;
    fn size(&self, file: i32) -> u64;
    fn count(&self, file: i32, at: u64, length: u64) -> u64;
}

pub struct Kernel;

impl Maps for Kernel {
    fn load(&self, file: i32) -> bool {
        sysraw::file::load_extents(file).is_ok()
    }

    fn size(&self, file: i32) -> u64 {
        sysraw::file::size(file).unwrap_or(0)
    }

    fn count(&self, file: i32, at: u64, length: u64) -> u64 {
        sysraw::file::count_extents(file, at, length).unwrap_or(0)
    }
}

struct Shared {
    stop: Mutex<bool>,
    changed: Condvar,
    held: AtomicU64,
}

impl Shared {
    fn rest(&self, most: Duration) -> bool {
        let stop = self.stop.lock().unwrap_or_else(PoisonError::into_inner);
        *self.changed.wait_timeout_while(stop, most, |stop| !*stop).unwrap_or_else(PoisonError::into_inner).0
    }
}

pub struct Extents {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

fn hold<M: Maps>(maps: &M, mut files: Vec<i32>, round: Duration, shared: &Shared) {
    files.retain(|file| maps.load(*file));
    while !files.is_empty() {
        let windows: Vec<(i32, u64)> = files.iter().flat_map(|file| (0..maps.size(*file).div_ceil(WINDOW)).map(|index| (*file, index * WINDOW))).collect();
        let share = (windows.len() as u64).div_ceil(SPELLS).max(1);
        let pause = round / (windows.len() as u64 / share + 1) as u32;
        let mut held = 0u64;
        for spell in windows.chunks(share as usize) {
            if shared.rest(pause) {
                return;
            }
            held += spell.iter().map(|(file, at)| maps.count(*file, *at, WINDOW)).sum::<u64>();
        }
        shared.held.store(held, Ordering::Relaxed);
        if windows.is_empty() && shared.rest(round) {
            return;
        }
    }
}

impl Extents {
    pub fn start<M: Maps>(maps: M, files: Vec<i32>, round: Duration) -> Option<Extents> {
        let shared = Arc::new(Shared { stop: Mutex::new(false), changed: Condvar::new(), held: AtomicU64::new(0) });
        let theirs = Arc::clone(&shared);
        let thread = std::thread::Builder::new().name("extents".to_string()).spawn(move || hold(&maps, files, round, &theirs)).ok()?;
        Some(Extents { shared, thread: Some(thread) })
    }

    pub fn held(&self) -> u64 {
        self.shared.held.load(Ordering::Relaxed)
    }
}

impl Drop for Extents {
    fn drop(&mut self) {
        *self.shared.stop.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.shared.changed.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
