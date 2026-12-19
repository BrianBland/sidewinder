use crate::packet::Node;
use crate::table::is_closer;
use crate::table::BUCKET_SIZE;

pub const ALPHA: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Progress {
    Fresh,
    Querying { since: u64 },
    Answered,
    Failed,
}

#[derive(Clone, Copy)]
pub struct Candidate {
    pub id: [u8; 32],
    pub node: Node,
    pub progress: Progress,
}

pub struct Lookup {
    target_key: [u8; 64],
    target: [u8; 32],
    candidates: Vec<Candidate>,
}

impl Lookup {
    pub fn new(target_key: [u8; 64], seeds: &[Node]) -> Lookup {
        let mut lookup = Lookup {
            target_key: target_key,
            target: keccak::keccak256_64(&target_key),
            candidates: Vec::with_capacity(BUCKET_SIZE + 1),
        };
        let mut index: usize = 0;
        while index < seeds.len() {
            lookup.offer(&seeds[index]);
            index += 1;
        }
        lookup
    }

    pub fn target_key(&self) -> [u8; 64] {
        self.target_key
    }

    pub fn target(&self) -> [u8; 32] {
        self.target
    }

    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    pub fn candidate(&self, index: usize) -> Candidate {
        self.candidates[index]
    }

    fn index_of(&self, id: &[u8; 32]) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.candidates.len() {
            if self.candidates[index].id == *id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn offer(&mut self, node: &Node) -> bool {
        let id = node.id();
        if self.index_of(&id).is_some() {
            return false;
        }
        let mut slot = self.candidates.len();
        while slot > 0 && is_closer(&self.target, &id, &self.candidates[slot - 1].id) {
            slot -= 1;
        }
        if slot >= BUCKET_SIZE {
            return false;
        }
        self.candidates.insert(slot, Candidate { id: id, node: *node, progress: Progress::Fresh });
        if self.candidates.len() > BUCKET_SIZE {
            self.candidates.truncate(BUCKET_SIZE);
        }
        true
    }

    pub fn in_flight(&self) -> usize {
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < self.candidates.len() {
            match self.candidates[index].progress {
                Progress::Querying { since: _ } => count += 1,
                _ => {}
            }
            index += 1;
        }
        count
    }

    pub fn begin_query(&mut self, index: usize, now: u64) {
        self.candidates[index].progress = Progress::Querying { since: now };
    }

    pub fn mark_failed(&mut self, id: &[u8; 32]) {
        match self.index_of(id) {
            Some(index) => self.candidates[index].progress = Progress::Failed,
            None => {}
        }
    }

    pub fn mark_answered(&mut self, id: &[u8; 32]) -> bool {
        match self.index_of(id) {
            Some(index) => match self.candidates[index].progress {
                Progress::Querying { since: _ } => {
                    self.candidates[index].progress = Progress::Answered;
                    true
                }
                _ => false,
            },
            None => false,
        }
    }

    pub fn expire(&mut self, now: u64, timeout: u64) {
        let mut index: usize = 0;
        while index < self.candidates.len() {
            match self.candidates[index].progress {
                Progress::Querying { since } => {
                    if now >= since + timeout {
                        self.candidates[index].progress = Progress::Failed;
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }

    pub fn is_finished(&self) -> bool {
        let mut index: usize = 0;
        while index < self.candidates.len() {
            match self.candidates[index].progress {
                Progress::Fresh => return false,
                Progress::Querying { since: _ } => return false,
                _ => {}
            }
            index += 1;
        }
        true
    }

    pub fn closest_answered(&self, out: &mut Vec<Node>) {
        out.clear();
        let mut index: usize = 0;
        while index < self.candidates.len() {
            if self.candidates[index].progress == Progress::Answered {
                out.push(self.candidates[index].node);
            }
            index += 1;
        }
    }
}
