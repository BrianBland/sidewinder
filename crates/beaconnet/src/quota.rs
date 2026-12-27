pub const QUOTA_MS: u64 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bucket {
    milli: u64,
    at_ms: u64,
}

impl Bucket {
    pub fn full(capacity: u64, now_ms: u64) -> Bucket {
        Bucket { milli: capacity.saturating_mul(1000), at_ms: now_ms }
    }

    fn refill(&mut self, capacity: u64, now_ms: u64) {
        let passed = now_ms.saturating_sub(self.at_ms);
        let gained = passed.saturating_mul(capacity).saturating_mul(1000) / QUOTA_MS;
        if gained > 0 {
            let most = capacity.saturating_mul(1000);
            let sum = self.milli.saturating_add(gained);
            self.milli = if sum > most { most } else { sum };
            self.at_ms = now_ms;
        }
    }

    pub fn has(&mut self, capacity: u64, cost: u64, now_ms: u64) -> bool {
        self.refill(capacity, now_ms);
        self.milli >= cost.saturating_mul(1000)
    }

    pub fn take(&mut self, capacity: u64, cost: u64, now_ms: u64) -> bool {
        if !self.has(capacity, cost, now_ms) {
            return false;
        }
        self.milli = self.milli.saturating_sub(cost.saturating_mul(1000));
        true
    }
}
