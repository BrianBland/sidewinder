use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

pub const BOUNDS: usize = 15;
pub const BUCKETS: usize = BOUNDS + 1;

const ABSENT: u64 = u64::MAX;

pub struct Counter {
    value: AtomicU64,
}

impl Counter {
    pub const fn new() -> Counter {
        Counter { value: AtomicU64::new(0) }
    }

    pub fn add(&self, amount: u64) {
        self.value.fetch_add(amount, Ordering::Relaxed);
    }

    pub fn set_total(&self, total: u64) {
        self.value.store(total, Ordering::Relaxed);
    }

    pub fn total(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }
}

pub struct Gauge {
    value: AtomicU64,
}

impl Gauge {
    pub const fn new() -> Gauge {
        Gauge { value: AtomicU64::new(ABSENT) }
    }

    pub fn set(&self, value: Option<u64>) {
        let value = match value {
            Some(value) => value,
            None => ABSENT,
        };
        self.value.store(value, Ordering::Relaxed);
    }

    pub fn value(&self) -> Option<u64> {
        let value = self.value.load(Ordering::Relaxed);
        if value == ABSENT { None } else { Some(value) }
    }
}

pub struct Histogram {
    bounds: [u64; BOUNDS],
    counts: [AtomicU64; BUCKETS],
    sum: AtomicU64,
}

pub struct Reading {
    pub bounds: [u64; BOUNDS],
    pub cumulative: [u64; BUCKETS],
    pub sum: u64,
}

impl Histogram {
    pub const fn new(bounds: [u64; BOUNDS]) -> Histogram {
        Histogram {
            bounds,
            counts: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            sum: AtomicU64::new(0),
        }
    }

    pub fn observe(&self, nanos: u64) {
        let mut bucket: usize = 0;
        while bucket < BOUNDS && nanos > self.bounds[bucket] {
            bucket += 1;
        }
        self.counts[bucket].fetch_add(1, Ordering::Relaxed);
        self.sum.fetch_add(nanos, Ordering::Relaxed);
    }

    pub fn read(&self) -> Reading {
        let mut cumulative = [0u64; BUCKETS];
        let mut seen: u64 = 0;
        let mut bucket: usize = 0;
        while bucket < BUCKETS {
            seen = seen.wrapping_add(self.counts[bucket].load(Ordering::Relaxed));
            cumulative[bucket] = seen;
            bucket += 1;
        }
        Reading { bounds: self.bounds, cumulative, sum: self.sum.load(Ordering::Relaxed) }
    }
}
