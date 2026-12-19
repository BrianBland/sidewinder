use crate::packet::Node;

pub const BUCKET_SIZE: usize = 16;
pub const BUCKET_COUNT: usize = 256;

pub fn log_distance(left: &[u8; 32], right: &[u8; 32]) -> usize {
    let mut index: usize = 0;
    while index < 32 {
        let difference = left[index] ^ right[index];
        if difference != 0 {
            return 256 - index * 8 - (difference.leading_zeros() as usize);
        }
        index += 1;
    }
    0
}

pub fn is_closer(target: &[u8; 32], candidate: &[u8; 32], incumbent: &[u8; 32]) -> bool {
    let mut index: usize = 0;
    while index < 32 {
        let near = candidate[index] ^ target[index];
        let far = incumbent[index] ^ target[index];
        if near != far {
            return near < far;
        }
        index += 1;
    }
    false
}

#[derive(Clone, Copy)]
pub struct Entry {
    pub id: [u8; 32],
    pub node: Node,
    pub last_seen: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Insert {
    Added,
    Refreshed,
    BucketFull { least_recently_seen: Node },
    IsLocal,
}

pub struct Table {
    local_id: [u8; 32],
    buckets: Vec<Vec<Entry>>,
    count: usize,
}

pub fn insert_closest(target: &[u8; 32], limit: usize, node: &Node, id: &[u8; 32], ids: &mut Vec<[u8; 32]>, out: &mut Vec<Node>) -> bool {
    let mut slot = ids.len();
    while slot > 0 && is_closer(target, id, &ids[slot - 1]) {
        slot -= 1;
    }
    if slot > 0 && ids[slot - 1] == *id {
        return false;
    }
    if slot >= limit {
        return false;
    }
    ids.insert(slot, *id);
    out.insert(slot, *node);
    if ids.len() > limit {
        ids.truncate(limit);
        out.truncate(limit);
    }
    true
}

impl Table {
    pub fn new(local_id: [u8; 32]) -> Table {
        let mut buckets: Vec<Vec<Entry>> = Vec::with_capacity(BUCKET_COUNT);
        let mut index: usize = 0;
        while index < BUCKET_COUNT {
            buckets.push(Vec::new());
            index += 1;
        }
        Table { local_id: local_id, buckets: buckets, count: 0 }
    }

    pub fn local_id(&self) -> [u8; 32] {
        self.local_id
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn bucket_index(&self, id: &[u8; 32]) -> Option<usize> {
        let distance = log_distance(&self.local_id, id);
        if distance == 0 {
            None
        } else {
            Some(distance - 1)
        }
    }

    pub fn bucket_len(&self, index: usize) -> usize {
        self.buckets[index].len()
    }

    fn position(&self, bucket: usize, id: &[u8; 32]) -> Option<usize> {
        let entries = &self.buckets[bucket];
        let mut index: usize = 0;
        while index < entries.len() {
            if entries[index].id == *id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn get(&self, id: &[u8; 32]) -> Option<Entry> {
        let bucket = match self.bucket_index(id) {
            Some(index) => index,
            None => return None,
        };
        match self.position(bucket, id) {
            Some(index) => Some(self.buckets[bucket][index]),
            None => None,
        }
    }

    pub fn insert(&mut self, node: Node, now: u64) -> Insert {
        let id = node.id();
        let bucket = match self.bucket_index(&id) {
            Some(index) => index,
            None => return Insert::IsLocal,
        };
        match self.position(bucket, &id) {
            Some(index) => {
                self.buckets[bucket].remove(index);
                self.buckets[bucket].push(Entry { id: id, node: node, last_seen: now });
                Insert::Refreshed
            }
            None => {
                if self.buckets[bucket].len() >= BUCKET_SIZE {
                    return Insert::BucketFull { least_recently_seen: self.buckets[bucket][0].node };
                }
                self.buckets[bucket].push(Entry { id: id, node: node, last_seen: now });
                self.count += 1;
                Insert::Added
            }
        }
    }

    pub fn remove(&mut self, id: &[u8; 32]) -> bool {
        let bucket = match self.bucket_index(id) {
            Some(index) => index,
            None => return false,
        };
        match self.position(bucket, id) {
            Some(index) => {
                self.buckets[bucket].remove(index);
                self.count -= 1;
                true
            }
            None => false,
        }
    }

    pub fn closest(&self, target: &[u8; 32], limit: usize, out: &mut Vec<Node>) {
        out.clear();
        let mut ids: Vec<[u8; 32]> = Vec::with_capacity(limit + 1);
        let mut bucket: usize = 0;
        while bucket < BUCKET_COUNT {
            let entries = &self.buckets[bucket];
            let mut index: usize = 0;
            while index < entries.len() {
                insert_closest(target, limit, &entries[index].node, &entries[index].id, &mut ids, out);
                index += 1;
            }
            bucket += 1;
        }
    }

    pub fn least_recently_seen(&self, seen_before: u64) -> Option<Node> {
        let mut best: Option<Entry> = None;
        let mut bucket: usize = 0;
        while bucket < BUCKET_COUNT {
            if self.buckets[bucket].len() > 0 {
                let entry = self.buckets[bucket][0];
                if entry.last_seen < seen_before {
                    let better = match best {
                        Some(current) => entry.last_seen < current.last_seen,
                        None => true,
                    };
                    if better {
                        best = Some(entry);
                    }
                }
            }
            bucket += 1;
        }
        match best {
            Some(entry) => Some(entry.node),
            None => None,
        }
    }
}
