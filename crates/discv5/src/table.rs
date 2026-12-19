use crate::enr::Enr;
use crate::util::closer;
use crate::util::log_distance;

pub const BUCKET_SIZE: usize = 16;
pub const BUCKET_COUNT: usize = 256;
pub const MAX_REPLACEMENTS: usize = 8;
pub const MAX_FAILURES: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InsertOutcome {
    Added,
    Updated,
    Queued,
    Rejected,
}

pub struct Entry {
    pub record: Enr,
    pub last_seen: u64,
    pub last_pinged: Option<u64>,
    pub failures: u8,
}

struct Bucket {
    entries: Vec<Entry>,
    replacements: Vec<Enr>,
}

pub struct RoutingTable {
    local_id: [u8; 32],
    buckets: Vec<Bucket>,
    count: usize,
}

fn position_of(entries: &Vec<Entry>, node_id: &[u8; 32]) -> Option<usize> {
    let mut index: usize = 0;
    while index < entries.len() {
        if entries[index].record.node_id() == node_id {
            return Some(index);
        }
        index += 1;
    }
    None
}

impl RoutingTable {
    pub fn new(local_id: &[u8; 32]) -> RoutingTable {
        let mut buckets: Vec<Bucket> = Vec::with_capacity(BUCKET_COUNT);
        let mut index: usize = 0;
        while index < BUCKET_COUNT {
            buckets.push(Bucket { entries: Vec::new(), replacements: Vec::new() });
            index += 1;
        }
        RoutingTable { local_id: *local_id, buckets: buckets, count: 0 }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn local_id(&self) -> &[u8; 32] {
        &self.local_id
    }

    pub fn insert(&mut self, record: Enr, now: u64, live: bool) -> InsertOutcome {
        let distance = log_distance(&self.local_id, record.node_id()) as usize;
        if distance == 0 {
            return InsertOutcome::Rejected;
        }
        let bucket = &mut self.buckets[distance - 1];
        match position_of(&bucket.entries, record.node_id()) {
            Some(index) => {
                let mut entry = bucket.entries.remove(index);
                if record.seq() >= entry.record.seq() {
                    entry.record = record;
                }
                if live {
                    entry.last_seen = now;
                    entry.failures = 0;
                }
                bucket.entries.push(entry);
                return InsertOutcome::Updated;
            }
            None => {}
        }
        if bucket.entries.len() < BUCKET_SIZE {
            let last_pinged = if live { Some(now) } else { None };
            bucket.entries.push(Entry { record: record, last_seen: now, last_pinged: last_pinged, failures: 0 });
            self.count += 1;
            return InsertOutcome::Added;
        }
        let mut index: usize = 0;
        while index < bucket.replacements.len() {
            if bucket.replacements[index].node_id() == record.node_id() {
                if record.seq() >= bucket.replacements[index].seq() {
                    bucket.replacements[index] = record;
                }
                return InsertOutcome::Queued;
            }
            index += 1;
        }
        if bucket.replacements.len() >= MAX_REPLACEMENTS {
            bucket.replacements.remove(0);
        }
        bucket.replacements.push(record);
        InsertOutcome::Queued
    }

    pub fn mark_seen(&mut self, node_id: &[u8; 32], now: u64) -> bool {
        let distance = log_distance(&self.local_id, node_id) as usize;
        if distance == 0 {
            return false;
        }
        let bucket = &mut self.buckets[distance - 1];
        match position_of(&bucket.entries, node_id) {
            Some(index) => {
                let mut entry = bucket.entries.remove(index);
                entry.last_seen = now;
                entry.failures = 0;
                bucket.entries.push(entry);
                true
            }
            None => false,
        }
    }

    pub fn mark_failed(&mut self, node_id: &[u8; 32], now: u64) -> bool {
        let distance = log_distance(&self.local_id, node_id) as usize;
        if distance == 0 {
            return false;
        }
        let bucket = &mut self.buckets[distance - 1];
        let index = match position_of(&bucket.entries, node_id) {
            Some(found) => found,
            None => return false,
        };
        let failures = bucket.entries[index].failures.saturating_add(1);
        bucket.entries[index].failures = failures;
        if failures < MAX_FAILURES {
            bucket.entries[index].last_pinged = None;
            return false;
        }
        bucket.entries.remove(index);
        match bucket.replacements.pop() {
            Some(record) => {
                bucket.entries.push(Entry { record: record, last_seen: now, last_pinged: None, failures: 0 });
            }
            None => {
                self.count -= 1;
            }
        }
        true
    }

    pub fn get(&self, node_id: &[u8; 32]) -> Option<&Enr> {
        let distance = log_distance(&self.local_id, node_id) as usize;
        if distance == 0 {
            return None;
        }
        let bucket = &self.buckets[distance - 1];
        match position_of(&bucket.entries, node_id) {
            Some(index) => Some(&bucket.entries[index].record),
            None => None,
        }
    }

    pub fn at_distance(&self, distance: u16, limit: usize, out: &mut Vec<Enr>) {
        if distance == 0 || distance as usize > BUCKET_COUNT {
            return;
        }
        let bucket = &self.buckets[distance as usize - 1];
        let mut index: usize = 0;
        while index < bucket.entries.len() && out.len() < limit {
            out.push(bucket.entries[index].record.clone());
            index += 1;
        }
    }

    pub fn closest(&self, target: &[u8; 32], limit: usize) -> Vec<Enr> {
        let mut best: Vec<(usize, usize)> = Vec::with_capacity(limit + 1);
        let mut bucket_index: usize = 0;
        while bucket_index < BUCKET_COUNT {
            let entries = &self.buckets[bucket_index].entries;
            let mut entry_index: usize = 0;
            while entry_index < entries.len() {
                let candidate = entries[entry_index].record.node_id();
                let mut slot = best.len();
                while slot > 0 {
                    let (other_bucket, other_entry) = best[slot - 1];
                    let incumbent = self.buckets[other_bucket].entries[other_entry].record.node_id();
                    if !closer(target, candidate, incumbent) {
                        break;
                    }
                    slot -= 1;
                }
                if slot < limit {
                    best.insert(slot, (bucket_index, entry_index));
                    if best.len() > limit {
                        best.truncate(limit);
                    }
                }
                entry_index += 1;
            }
            bucket_index += 1;
        }
        let mut out: Vec<Enr> = Vec::with_capacity(best.len());
        let mut index: usize = 0;
        while index < best.len() {
            let (bucket, entry) = best[index];
            out.push(self.buckets[bucket].entries[entry].record.clone());
            index += 1;
        }
        out
    }

    pub fn next_ping(&mut self, now: u64, interval: u64) -> Option<Enr> {
        let mut chosen: Option<(usize, usize, Option<u64>)> = None;
        let mut bucket_index: usize = 0;
        while bucket_index < BUCKET_COUNT {
            let entries = &self.buckets[bucket_index].entries;
            let mut entry_index: usize = 0;
            while entry_index < entries.len() {
                let last = entries[entry_index].last_pinged;
                let due = match last {
                    Some(at) => now.saturating_sub(at) >= interval,
                    None => true,
                };
                if due {
                    let better = match chosen {
                        Some((_, _, Some(best))) => match last {
                            Some(at) => at < best,
                            None => true,
                        },
                        Some((_, _, None)) => false,
                        None => true,
                    };
                    if better {
                        chosen = Some((bucket_index, entry_index, last));
                    }
                }
                entry_index += 1;
            }
            bucket_index += 1;
        }
        match chosen {
            Some((bucket, entry, _)) => {
                self.buckets[bucket].entries[entry].last_pinged = Some(now);
                Some(self.buckets[bucket].entries[entry].record.clone())
            }
            None => None,
        }
    }
}
