use crate::util::closer;

pub const LOOKUP_PARALLELISM: usize = 3;
pub const LOOKUP_RESULT_SIZE: usize = 16;
pub const LOOKUP_MAX_QUERIES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Fresh,
    Waiting,
    Succeeded,
    Failed,
}

#[derive(Clone, Copy)]
struct Candidate {
    id: [u8; 32],
    state: State,
}

pub struct Lookup {
    target: [u8; 32],
    local_id: [u8; 32],
    candidates: Vec<Candidate>,
    in_flight: usize,
    issued: usize,
}

impl Lookup {
    pub fn new(target: &[u8; 32], local_id: &[u8; 32]) -> Lookup {
        Lookup { target: *target, local_id: *local_id, candidates: Vec::new(), in_flight: 0, issued: 0 }
    }

    pub fn target(&self) -> &[u8; 32] {
        &self.target
    }

    pub fn add_candidate(&mut self, id: &[u8; 32]) -> bool {
        if *id == self.local_id {
            return false;
        }
        let mut slot: usize = 0;
        while slot < self.candidates.len() {
            if self.candidates[slot].id == *id {
                return false;
            }
            if closer(&self.target, id, &self.candidates[slot].id) {
                break;
            }
            slot += 1;
        }
        let mut later = slot;
        while later < self.candidates.len() {
            if self.candidates[later].id == *id {
                return false;
            }
            later += 1;
        }
        self.candidates.insert(slot, Candidate { id: *id, state: State::Fresh });
        true
    }

    fn first_fresh_in_window(&self) -> Option<usize> {
        let mut usable: usize = 0;
        let mut index: usize = 0;
        while index < self.candidates.len() && usable < LOOKUP_RESULT_SIZE {
            let state = self.candidates[index].state;
            if state == State::Fresh {
                return Some(index);
            }
            if state != State::Failed {
                usable += 1;
            }
            index += 1;
        }
        None
    }

    pub fn next_query(&mut self) -> Option<[u8; 32]> {
        if self.in_flight >= LOOKUP_PARALLELISM || self.issued >= LOOKUP_MAX_QUERIES {
            return None;
        }
        match self.first_fresh_in_window() {
            Some(index) => {
                self.candidates[index].state = State::Waiting;
                self.in_flight += 1;
                self.issued += 1;
                Some(self.candidates[index].id)
            }
            None => None,
        }
    }

    fn settle(&mut self, peer: &[u8; 32], outcome: State) -> bool {
        let mut index: usize = 0;
        while index < self.candidates.len() {
            if self.candidates[index].id == *peer && self.candidates[index].state == State::Waiting {
                self.candidates[index].state = outcome;
                self.in_flight -= 1;
                return true;
            }
            index += 1;
        }
        false
    }

    pub fn on_success(&mut self, peer: &[u8; 32], discovered: &[[u8; 32]]) {
        if !self.settle(peer, State::Succeeded) {
            return;
        }
        let mut index: usize = 0;
        while index < discovered.len() {
            self.add_candidate(&discovered[index]);
            index += 1;
        }
    }

    pub fn on_failure(&mut self, peer: &[u8; 32]) {
        self.settle(peer, State::Failed);
    }

    pub fn is_finished(&self) -> bool {
        if self.in_flight > 0 {
            return false;
        }
        if self.issued >= LOOKUP_MAX_QUERIES {
            return true;
        }
        match self.first_fresh_in_window() {
            Some(_) => false,
            None => true,
        }
    }

    pub fn closest(&self) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = Vec::with_capacity(LOOKUP_RESULT_SIZE);
        let mut index: usize = 0;
        while index < self.candidates.len() && out.len() < LOOKUP_RESULT_SIZE {
            if self.candidates[index].state == State::Succeeded {
                out.push(self.candidates[index].id);
            }
            index += 1;
        }
        out
    }
}
