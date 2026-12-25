use keyed::{HashMap, HashSet};

pub const MOST_HASHES: usize = 256;
pub const MOST_BYTES: u64 = 128 * 1024;
pub const MOST_PER_PEER: usize = 4096;
pub const MOST_WAITING: usize = 32768;
pub const MOST_SOURCES: usize = 4;
pub const MOST_SCANNED: usize = 1024;
pub const MOST_KNOWN: usize = 16384;
pub const WAIT_MS: u64 = 5_000;
pub const MOST_LATE: u32 = 3;
pub const SIZE_SLACK: u32 = 8;
pub const WHOLE_UP_TO: u32 = 4096;
pub const BLOB_KIND: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Told {
    pub hash: [u8; 32],
    pub kind: u8,
    pub size: u32,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    pub peer: u64,
    pub id: u64,
    pub hashes: Vec<[u8; 32]>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Blame {
    Nothing,
    Late,
    Unasked,
    Mismatch,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Counts {
    pub told: u64,
    pub refused: u64,
    pub asked: u64,
    pub delivered: u64,
    pub missing: u64,
    pub late: u64,
    pub mismatched: u64,
    pub unasked: u64,
}

struct Want {
    sources: [u64; MOST_SOURCES],
    flying: u64,
    arrived: bool,
}

struct Flight {
    id: u64,
    sent_at: u64,
    asked: Vec<Told>,
}

struct Source {
    queue: Vec<Told>,
    head: usize,
    flight: Option<Flight>,
    late: u32,
}

pub struct Fetcher {
    wants: HashMap<[u8; 32], Want>,
    sources: HashMap<u64, Source>,
    order: Vec<u64>,
    next_id: u64,
    pub counts: Counts,
}

fn forget(want: &mut Want, peer: u64) -> bool {
    let mut left = false;
    let mut at = 0;
    while at < MOST_SOURCES {
        if want.sources[at] == peer {
            want.sources[at] = 0;
        }
        if want.sources[at] != 0 {
            left = true;
        }
        at += 1;
    }
    left
}

impl Fetcher {
    pub fn new(first_id: u64) -> Fetcher {
        Fetcher { wants: HashMap::default(), sources: HashMap::default(), order: Vec::new(), next_id: first_id, counts: Counts::default() }
    }

    pub fn waiting(&self) -> usize {
        self.wants.len()
    }

    pub fn flying(&self) -> usize {
        let mut count = 0;
        for want in self.wants.values() {
            if want.flying != 0 {
                count += 1;
            }
        }
        count
    }

    pub fn queued(&self, peer: u64) -> usize {
        match self.sources.get(&peer) {
            Some(source) => source.queue.len() - source.head,
            None => 0,
        }
    }

    pub fn told(&mut self, peer: u64, items: &[Told]) -> usize {
        if peer == 0 {
            return 0;
        }
        if !self.sources.contains_key(&peer) {
            self.sources.insert(peer, Source { queue: Vec::new(), head: 0, flight: None, late: 0 });
            self.order.push(peer);
            self.order.sort_unstable();
        }
        let mut taken = 0;
        for item in items {
            let source = match self.sources.get_mut(&peer) {
                Some(source) => source,
                None => break,
            };
            if source.queue.len() - source.head >= MOST_PER_PEER {
                break;
            }
            match self.wants.get_mut(&item.hash) {
                Some(want) => {
                    let mut free = MOST_SOURCES;
                    let mut held = false;
                    let mut at = 0;
                    while at < MOST_SOURCES {
                        if want.sources[at] == peer {
                            held = true;
                        }
                        if want.sources[at] == 0 && free == MOST_SOURCES {
                            free = at;
                        }
                        at += 1;
                    }
                    if held || free == MOST_SOURCES {
                        continue;
                    }
                    want.sources[free] = peer;
                }
                None => {
                    if self.wants.len() >= MOST_WAITING {
                        break;
                    }
                    let mut sources = [0u64; MOST_SOURCES];
                    sources[0] = peer;
                    self.wants.insert(item.hash, Want { sources: sources, flying: 0, arrived: false });
                }
            }
            source.queue.push(*item);
            taken += 1;
        }
        self.counts.told += taken as u64;
        self.counts.refused += (items.len() - taken) as u64;
        taken
    }

    pub fn arrived(&mut self, hash: &[u8; 32]) {
        let flying = match self.wants.get_mut(hash) {
            Some(want) => {
                want.arrived = true;
                want.flying != 0
            }
            None => return,
        };
        if !flying {
            self.wants.remove(hash);
        }
    }

    fn release(&mut self, peer: u64, asked: &[Told]) {
        for item in asked {
            let (gone, missed) = match self.wants.get_mut(&item.hash) {
                Some(want) => {
                    let left = forget(want, peer);
                    if want.flying == peer {
                        want.flying = 0;
                        (want.arrived || !left, !want.arrived && !left)
                    } else {
                        (!left && want.flying == 0, false)
                    }
                }
                None => (false, false),
            };
            if gone {
                self.wants.remove(&item.hash);
            }
            if missed {
                self.counts.missing += 1;
            }
        }
    }

    pub fn left(&mut self, peer: u64) {
        let source = match self.sources.remove(&peer) {
            Some(source) => source,
            None => return,
        };
        let mut at = 0;
        while at < self.order.len() {
            if self.order[at] == peer {
                self.order.remove(at);
            } else {
                at += 1;
            }
        }
        if let Some(flight) = &source.flight {
            self.release(peer, &flight.asked);
        }
        let mut at = source.head;
        while at < source.queue.len() {
            let hash = source.queue[at].hash;
            let gone = match self.wants.get_mut(&hash) {
                Some(want) => !forget(want, peer) && want.flying == 0,
                None => false,
            };
            if gone {
                self.wants.remove(&hash);
            }
            at += 1;
        }
    }

    pub fn plan(&mut self, now: u64, requests: &mut Vec<Request>, blamed: &mut Vec<(u64, Blame)>) {
        let mut turn = 0;
        while turn < self.order.len() {
            let peer = self.order[turn];
            turn += 1;
            let overdue = match self.sources.get_mut(&peer) {
                Some(source) => match &source.flight {
                    Some(flight) if now.saturating_sub(flight.sent_at) >= WAIT_MS => {
                        source.late += 1;
                        source.flight.take()
                    }
                    _ => None,
                },
                None => None,
            };
            if let Some(flight) = overdue {
                self.counts.late += 1;
                self.release(peer, &flight.asked);
                let late = match self.sources.get(&peer) {
                    Some(source) => source.late,
                    None => 0,
                };
                if late >= MOST_LATE {
                    blamed.push((peer, Blame::Late));
                }
            }
        }
        let mut turn = 0;
        while turn < self.order.len() {
            let peer = self.order[turn];
            turn += 1;
            let source = match self.sources.get_mut(&peer) {
                Some(source) => source,
                None => continue,
            };
            if source.flight.is_some() {
                continue;
            }
            let mut asked: Vec<Told> = Vec::new();
            let mut kept: Vec<Told> = Vec::new();
            let mut bytes = 0u64;
            let mut scanned = 0;
            while source.head < source.queue.len() && asked.len() < MOST_HASHES && scanned < MOST_SCANNED {
                let item = source.queue[source.head];
                if !asked.is_empty() && bytes + item.size as u64 > MOST_BYTES {
                    break;
                }
                source.head += 1;
                scanned += 1;
                match self.wants.get_mut(&item.hash) {
                    Some(want) => {
                        if want.arrived {
                        } else if want.flying != 0 {
                            kept.push(item);
                        } else {
                            want.flying = peer;
                            bytes += item.size as u64;
                            asked.push(item);
                        }
                    }
                    None => {}
                }
            }
            if !kept.is_empty() || source.head > 4 * MOST_PER_PEER {
                let mut rest: Vec<Told> = Vec::with_capacity(kept.len() + source.queue.len() - source.head);
                rest.extend_from_slice(&kept);
                rest.extend_from_slice(&source.queue[source.head..]);
                source.queue = rest;
                source.head = 0;
            }
            if source.head == source.queue.len() {
                source.queue.clear();
                source.head = 0;
            }
            if asked.is_empty() {
                continue;
            }
            let id = self.next_id;
            self.next_id += 1;
            let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(asked.len());
            for item in &asked {
                hashes.push(item.hash);
            }
            self.counts.asked += asked.len() as u64;
            source.flight = Some(Flight { id: id, sent_at: now, asked: asked });
            requests.push(Request { peer: peer, id: id, hashes: hashes });
        }
    }

    pub fn failed(&mut self, peer: u64, id: u64) {
        let flight = match self.sources.get_mut(&peer) {
            Some(source) => match &source.flight {
                Some(flight) if flight.id == id => source.flight.take(),
                _ => None,
            },
            None => None,
        };
        if let Some(flight) = flight {
            self.release(peer, &flight.asked);
        }
    }

    pub fn delivered(&mut self, peer: u64, id: u64, got: &[Told], fresh: &mut Vec<bool>) -> Blame {
        fresh.clear();
        let flight = match self.sources.get_mut(&peer) {
            Some(source) => match &source.flight {
                Some(flight) if flight.id == id => {
                    source.late = 0;
                    source.flight.take()
                }
                _ => None,
            },
            None => None,
        };
        let mut flight = match flight {
            Some(flight) => flight,
            None => {
                self.counts.unasked += 1;
                for _ in got {
                    fresh.push(false);
                }
                return Blame::Unasked;
            }
        };
        let mut blame = Blame::Nothing;
        for item in got {
            let mut found = flight.asked.len();
            let mut at = 0;
            while at < flight.asked.len() {
                if flight.asked[at].hash == item.hash {
                    found = at;
                    break;
                }
                at += 1;
            }
            if found == flight.asked.len() {
                fresh.push(false);
                if blame == Blame::Nothing {
                    blame = Blame::Unasked;
                }
                self.counts.unasked += 1;
                continue;
            }
            let said = flight.asked[found];
            let apart = if said.size > item.size { said.size - item.size } else { item.size - said.size };
            if said.kind != item.kind || apart > SIZE_SLACK {
                self.counts.mismatched += 1;
                blame = Blame::Mismatch;
                fresh.push(false);
                continue;
            }
            flight.asked.swap_remove(found);
            let ours = match self.wants.get(&item.hash) {
                Some(want) => want.flying == peer,
                None => false,
            };
            let mut new = false;
            if ours {
                new = match self.wants.remove(&item.hash) {
                    Some(want) => !want.arrived,
                    None => false,
                };
            }
            fresh.push(new);
            self.counts.delivered += 1;
        }
        self.release(peer, &flight.asked);
        blame
    }
}

pub struct Known {
    ring: Vec<u64>,
    next: usize,
    set: HashSet<u64>,
    seed: u64,
}

impl Known {
    pub fn new(seed: u64) -> Known {
        Known { ring: Vec::new(), next: 0, set: HashSet::default(), seed: seed | 1 }
    }

    fn mark(&self, hash: &[u8; 32]) -> u64 {
        let mut low = [0u8; 8];
        let mut high = [0u8; 8];
        low.copy_from_slice(&hash[0..8]);
        high.copy_from_slice(&hash[24..32]);
        (u64::from_le_bytes(low) ^ u64::from_le_bytes(high).rotate_left(29)).wrapping_mul(self.seed)
    }

    pub fn has(&self, hash: &[u8; 32]) -> bool {
        self.set.contains(&self.mark(hash))
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn add(&mut self, hash: &[u8; 32]) -> bool {
        let mark = self.mark(hash);
        if !self.set.insert(mark) {
            return false;
        }
        if self.ring.len() < MOST_KNOWN {
            self.ring.push(mark);
            return true;
        }
        let old = self.ring[self.next];
        self.set.remove(&old);
        self.ring[self.next] = mark;
        self.next = (self.next + 1) % MOST_KNOWN;
        true
    }
}

pub fn whole_count(peers: usize) -> usize {
    let mut root = 0;
    while root * root < peers {
        root += 1;
    }
    root
}

pub fn goes_whole(hash: &[u8; 32], kind: u8, size: u32, place: usize, peers: usize) -> bool {
    if kind == BLOB_KIND || size > WHOLE_UP_TO || peers == 0 || place >= peers {
        return false;
    }
    let mut low = [0u8; 8];
    low.copy_from_slice(&hash[8..16]);
    let first = (u64::from_le_bytes(low) % peers as u64) as usize;
    let apart = if place >= first { place - first } else { place + peers - first };
    apart < whole_count(peers)
}
