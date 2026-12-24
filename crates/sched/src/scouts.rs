use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;

use evm::Aside;
use evm::Errand;

use crate::shared::locked;

const QUEUE_LIMIT: usize = 256;
const FLYING_ROUNDS: u8 = 2;

pub struct Mission {
    pub(crate) tx: u32,
    pub(crate) aside: Aside,
    over: AtomicBool,
    out: AtomicU32,
}

impl Mission {
    pub(crate) fn new(tx: u32, aside: Aside) -> Arc<Mission> {
        Arc::new(Mission { tx, aside, over: AtomicBool::new(false), out: AtomicU32::new(0) })
    }

    pub(crate) fn over(&self) -> bool {
        self.over.load(Ordering::SeqCst)
    }

    pub(crate) fn finish(&self) -> bool {
        self.over.store(true, Ordering::SeqCst);
        self.out.load(Ordering::SeqCst) > 0
    }

    fn set_out(&self) -> bool {
        self.out.fetch_add(1, Ordering::SeqCst);
        if self.over() {
            self.out.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        true
    }

    fn come_back(&self) {
        self.out.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct Chore {
    pub(crate) mission: Arc<Mission>,
    pub(crate) errand: Errand,
    pub(crate) rounds: u8,
}

pub(crate) struct Errands {
    open: bool,
    queue: Mutex<VecDeque<Chore>>,
    waiting: AtomicU32,
    under_way: AtomicU32,
    wanted: AtomicBool,
    posted: AtomicU32,
    run: AtomicU32,
    nanos: AtomicU64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ScoutStats {
    pub posted: u32,
    pub run: u32,
    pub nanos: u64,
}

impl ScoutStats {
    pub const NONE: ScoutStats = ScoutStats { posted: 0, run: 0, nanos: 0 };
}

impl Errands {
    pub(crate) fn new(open: bool) -> Errands {
        Errands {
            open,
            queue: Mutex::new(VecDeque::new()),
            waiting: AtomicU32::new(0),
            under_way: AtomicU32::new(0),
            wanted: AtomicBool::new(false),
            posted: AtomicU32::new(0),
            run: AtomicU32::new(0),
            nanos: AtomicU64::new(0),
        }
    }

    pub(crate) fn room(&self, idle: u32) -> bool {
        self.open && idle + self.under_way.load(Ordering::Relaxed) > self.waiting.load(Ordering::Relaxed)
    }

    pub(crate) fn post(&self, mission: &Arc<Mission>, errands: Vec<Errand>) {
        let mut queue = locked(&self.queue);
        let count = errands.len().min(QUEUE_LIMIT.saturating_sub(queue.len()));
        queue.extend(errands.into_iter().take(count).map(|errand| Chore { mission: Arc::clone(mission), errand, rounds: 0 }));
        self.waiting.store(queue.len() as u32, Ordering::Release);
        self.posted.fetch_add(count as u32, Ordering::Relaxed);
    }

    pub(crate) fn next(&self) -> Option<Chore> {
        if self.waiting.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut queue = locked(&self.queue);
        let mut found = None;
        while let Some(chore) = queue.pop_front() {
            if chore.mission.set_out() {
                found = Some(chore);
                break;
            }
        }
        self.waiting.store(queue.len() as u32, Ordering::Release);
        if found.is_some() {
            self.wanted.store(false, Ordering::Relaxed);
            self.under_way.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    pub(crate) fn flits(&self, chore: &Chore) -> bool {
        chore.rounds < FLYING_ROUNDS && self.waiting.load(Ordering::Relaxed) > 0
    }

    pub(crate) fn done(&self, mut chore: Chore, absent: bool, nanos: u64) {
        chore.mission.come_back();
        self.under_way.fetch_sub(1, Ordering::Relaxed);
        self.nanos.fetch_add(nanos, Ordering::Relaxed);
        if absent && !chore.mission.over() {
            chore.rounds += 1;
            let mut queue = locked(&self.queue);
            queue.push_back(chore);
            self.waiting.store(queue.len() as u32, Ordering::Release);
        } else {
            self.run.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn want_hands(&self) {
        if self.under_way.load(Ordering::Relaxed) > 0 {
            self.wanted.store(true, Ordering::Relaxed);
        }
    }

    pub(crate) fn wanted(&self) -> bool {
        self.wanted.load(Ordering::Relaxed) && self.wanted.swap(false, Ordering::Relaxed)
    }

    pub(crate) fn stats(&self) -> ScoutStats {
        ScoutStats {
            posted: self.posted.load(Ordering::Relaxed),
            run: self.run.load(Ordering::Relaxed),
            nanos: self.nanos.load(Ordering::Relaxed),
        }
    }
}
