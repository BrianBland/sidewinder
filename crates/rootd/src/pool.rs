use crate::lanes::{drain, Lane, TrieDone, TrieWork};
use coil::changes::SlotChange;
use coil::frontier::TrieRead;
use coil::view::StoreRead;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

const CLOSED: u64 = 1 << 31;
const COUNT: u64 = CLOSED - 1;
const SPIN: u32 = 1 << 12;
const PRIMED_SPIN: u32 = 1 << 16;

struct Job<'a> {
    readers: &'a [TrieRead<'a>],
    store: &'a StoreRead<'a>,
    slots: &'a [SlotChange],
    work: &'a [TrieWork],
    next: &'a AtomicUsize,
}

struct Shared {
    state: AtomicU64,
    job: AtomicUsize,
    primed: AtomicBool,
    quit: AtomicBool,
    broken: AtomicBool,
    sleepers: AtomicUsize,
    sleep: Mutex<()>,
    wake: Condvar,
    results: Vec<Mutex<Vec<(usize, TrieDone)>>>,
}

pub struct Pool {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
    epoch: u64,
}

struct Leave<'a> {
    shared: &'a Shared,
    clean: bool,
}

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        if !self.clean {
            self.shared.broken.store(true, Ordering::Release);
        }
        self.shared.state.fetch_sub(1, Ordering::AcqRel);
    }
}

fn epoch_of(state: u64) -> u64 {
    state >> 32
}

fn idle(shared: &Shared, seen: u64) -> bool {
    let mut spins: u32 = 0;
    loop {
        if shared.quit.load(Ordering::Acquire) {
            return false;
        }
        let state = shared.state.load(Ordering::Acquire);
        if epoch_of(state) != seen && state & CLOSED == 0 {
            return true;
        }
        spins += 1;
        let limit = if shared.primed.load(Ordering::Relaxed) { PRIMED_SPIN } else { SPIN };
        if spins < limit {
            std::hint::spin_loop();
            continue;
        }
        spins = 0;
        shared.primed.store(false, Ordering::Relaxed);
        let guard = match shared.sleep.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shared.sleepers.fetch_add(1, Ordering::AcqRel);
        let state = shared.state.load(Ordering::Acquire);
        if (epoch_of(state) == seen || state & CLOSED != 0) && !shared.quit.load(Ordering::Acquire) && !shared.primed.load(Ordering::Acquire) {
            let _ = shared.wake.wait_timeout(guard, Duration::from_millis(50));
        }
        shared.sleepers.fetch_sub(1, Ordering::AcqRel);
    }
}

fn join(shared: &Shared, seen: &mut u64) -> bool {
    loop {
        let state = shared.state.load(Ordering::Acquire);
        if epoch_of(state) == *seen || state & CLOSED != 0 {
            return false;
        }
        if shared.state.compare_exchange(state, state + 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            *seen = epoch_of(state);
            return true;
        }
    }
}

fn worker(shared: Arc<Shared>, index: usize) {
    let mut lane = Lane::new();
    let mut seen: u64 = 0;
    loop {
        if !idle(&shared, seen) {
            return;
        }
        if !join(&shared, &mut seen) {
            let state = shared.state.load(Ordering::Acquire);
            seen = epoch_of(state);
            continue;
        }
        let mut leave = Leave { shared: &shared, clean: false };
        let job = unsafe { &*(shared.job.load(Ordering::Acquire) as *const Job) };
        let out = drain(&mut lane, job.readers, job.store, job.slots, job.work, job.next);
        match shared.results[index].lock() {
            Ok(mut slot) => *slot = out,
            Err(poisoned) => *poisoned.into_inner() = out,
        }
        leave.clean = true;
    }
}

impl Pool {
    pub fn new(helpers: usize) -> Pool {
        let mut results = Vec::with_capacity(helpers);
        let mut index = 0usize;
        while index < helpers {
            results.push(Mutex::new(Vec::new()));
            index += 1;
        }
        let shared = Arc::new(Shared {
            state: AtomicU64::new(CLOSED),
            job: AtomicUsize::new(0),
            primed: AtomicBool::new(false),
            quit: AtomicBool::new(false),
            broken: AtomicBool::new(false),
            sleepers: AtomicUsize::new(0),
            sleep: Mutex::new(()),
            wake: Condvar::new(),
            results,
        });
        let mut threads = Vec::with_capacity(helpers);
        index = 0;
        while index < helpers {
            let shared = shared.clone();
            let at = index;
            let spawned = std::thread::Builder::new().name(format!("rootd{}", at)).spawn(move || worker(shared, at));
            match spawned {
                Ok(handle) => threads.push(handle),
                Err(_) => break,
            }
            index += 1;
        }
        Pool { shared, threads, epoch: 0 }
    }

    pub fn helpers(&self) -> usize {
        self.threads.len()
    }

    fn notify(&self) {
        if self.shared.sleepers.load(Ordering::Acquire) > 0 {
            let _guard = match self.shared.sleep.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            self.shared.wake.notify_all();
        }
    }

    pub fn prime(&self) {
        self.shared.primed.store(true, Ordering::Release);
        self.notify();
    }

    pub fn run(&mut self, lane: &mut Lane, readers: &[TrieRead], store: &StoreRead, slots: &[SlotChange], work: &[TrieWork]) -> Option<Vec<(usize, TrieDone)>> {
        let next = AtomicUsize::new(0);
        let job = Job { readers, store, slots, work, next: &next };
        self.epoch += 1;
        self.shared.job.store(&job as *const Job as usize, Ordering::Release);
        self.shared.state.store(self.epoch << 32, Ordering::Release);
        self.notify();
        let mut all = drain(lane, readers, store, slots, work, &next);
        self.shared.state.fetch_or(CLOSED, Ordering::AcqRel);
        while self.shared.state.load(Ordering::Acquire) & COUNT != 0 {
            std::hint::spin_loop();
        }
        self.shared.primed.store(false, Ordering::Relaxed);
        if self.shared.broken.load(Ordering::Acquire) {
            return None;
        }
        for slot in self.shared.results.iter() {
            let mut part = match slot.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            all.append(&mut part);
        }
        Some(all)
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.shared.quit.store(true, Ordering::Release);
        {
            let _guard = match self.shared.sleep.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            self.shared.wake.notify_all();
        }
        while let Some(handle) = self.threads.pop() {
            let _ = handle.join();
        }
    }
}
