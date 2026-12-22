const BACKOFF_NS: u64 = 1_000_000;
const BACKOFF_DOUBLINGS: u32 = 4;
const EAGER_ATTEMPTS: u32 = 64;

pub struct Attempt {
    pub arrivals: u64,
    pub deferred: usize,
    pub unfinished: bool,
    pub reads: u64,
    pub progressed: bool,
}

pub struct Retry {
    arrivals: u64,
    deferred: usize,
    awaiting: bool,
    reads: u64,
    waiting_since: u64,
    attempted: u64,
    fruitless: u32,
}

impl Retry {
    pub fn after_first(now: u64, attempt: &Attempt) -> Retry {
        let mut retry = Retry { arrivals: 0, deferred: 0, awaiting: false, reads: 0, waiting_since: now, attempted: now, fruitless: 0 };
        retry.after(now, attempt);
        retry.fruitless = 0;
        retry
    }

    pub fn after(&mut self, now: u64, attempt: &Attempt) {
        self.arrivals = attempt.arrivals;
        self.deferred = attempt.deferred;
        self.awaiting = attempt.deferred > 0 && (attempt.unfinished || attempt.progressed);
        self.reads = attempt.reads;
        self.waiting_since = now;
        self.attempted = now;
        self.fruitless = if attempt.progressed { 0 } else { self.fruitless.saturating_add(1) };
    }

    pub fn arrived(&mut self, now: u64, arrivals: u64) {
        if self.arrivals == arrivals {
            self.waiting_since = now;
        }
    }

    pub fn seen(&self) -> u64 {
        self.arrivals
    }

    pub fn deferred(&self) -> usize {
        self.deferred
    }

    pub fn idle(&self, arrivals: u64) -> bool {
        self.arrivals == arrivals && self.deferred == 0
    }

    pub fn eager(&self) -> bool {
        self.awaiting && self.fruitless < EAGER_ATTEMPTS
    }

    pub fn due_in(&self, now: u64, arrivals: u64, reads: u64, batch: u64, gather_ns: u64) -> Option<u64> {
        if self.idle(arrivals) {
            return None;
        }
        let fresh = arrivals - self.arrivals;
        if fresh >= batch.max(1) || (self.eager() && reads != self.reads) {
            return Some(0);
        }
        let due = if fresh > 0 {
            self.waiting_since + gather_ns
        } else {
            self.attempted + (gather_ns.max(BACKOFF_NS) << self.fruitless.min(BACKOFF_DOUBLINGS))
        };
        Some(due.saturating_sub(now))
    }
}
