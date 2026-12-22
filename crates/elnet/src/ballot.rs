use crate::chain;
use crate::sched::Command;
use ethwire::message;

const PATIENCE_MS: u64 = 5000;

struct Voter {
    peer: u64,
    range: [u8; 2],
    request_id: u64,
    answered: bool,
    counted: bool,
    hash: Option<[u8; 32]>,
}

pub struct Ballot {
    number: u64,
    began: u64,
    next_id: u64,
    voters: Vec<Voter>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Outcome {
    pub hash: [u8; 32],
    pub ranges: usize,
    pub voters: usize,
}

impl Ballot {
    pub fn new(number: u64, now: u64, first_id: u64) -> Ballot {
        Ballot { number: number, began: now, next_id: first_id, voters: Vec::new() }
    }

    pub fn next_id(&self) -> u64 {
        self.next_id
    }

    pub fn number(&self) -> u64 {
        self.number
    }

    pub fn ask(&mut self, peer: u64, range: [u8; 2], out: &mut Vec<Command>) {
        let mut index: usize = 0;
        while index < self.voters.len() {
            if self.voters[index].peer == peer {
                return;
            }
            index += 1;
        }
        let id = self.next_id;
        self.next_id += 1;
        let request = message::GetBlockHeaders { request_id: id, start: message::BlockId::Number(self.number), limit: 1, skip: 0, reverse: false };
        let mut payload: Vec<u8> = Vec::new();
        message::encode_get_block_headers(&request, &mut payload);
        self.voters.push(Voter { peer: peer, range: range, request_id: id, answered: false, counted: false, hash: None });
        out.push(Command::Send { peer: peer, message: message::GET_BLOCK_HEADERS, payload: payload });
    }

    pub fn on_response(&mut self, peer: u64, code: u64, data: &[u8]) -> bool {
        if code != message::BLOCK_HEADERS {
            return false;
        }
        let mut response = match message::decode_response(data) {
            Ok(response) => response,
            Err(_) => return false,
        };
        let mut index: usize = 0;
        while index < self.voters.len() {
            if self.voters[index].peer == peer && self.voters[index].request_id == response.request_id {
                self.voters[index].answered = true;
                self.voters[index].hash = match response.items.next() {
                    Some(Ok(item)) => match chain::parse_header(item.raw()) {
                        Ok(info) => {
                            if info.number == self.number {
                                Some(info.hash)
                            } else {
                                None
                            }
                        }
                        Err(_) => None,
                    },
                    _ => None,
                };
                return true;
            }
            index += 1;
        }
        false
    }

    pub fn closed(&self, now: u64) -> bool {
        if now.saturating_sub(self.began) >= PATIENCE_MS {
            return true;
        }
        let mut index: usize = 0;
        while index < self.voters.len() {
            if !self.voters[index].answered {
                return false;
            }
            index += 1;
        }
        self.voters.len() > 0
    }

    pub fn take_silent(&mut self) -> Vec<u64> {
        let mut out: Vec<u64> = Vec::new();
        let mut index: usize = 0;
        while index < self.voters.len() {
            let voter = &mut self.voters[index];
            if !voter.counted && voter.hash.is_none() {
                out.push(voter.peer);
            }
            voter.counted = true;
            index += 1;
        }
        out
    }

    pub fn against(&self, hash: &[u8; 32]) -> Vec<u64> {
        let mut out: Vec<u64> = Vec::new();
        let mut index: usize = 0;
        while index < self.voters.len() {
            match &self.voters[index].hash {
                Some(own) => {
                    if *own != *hash {
                        out.push(self.voters[index].peer);
                    }
                }
                None => {}
            }
            index += 1;
        }
        out
    }

    fn ranges_for(&self, hash: Option<&[u8; 32]>) -> usize {
        let mut ranges: Vec<[u8; 2]> = Vec::new();
        let mut index: usize = 0;
        while index < self.voters.len() {
            let voter = &self.voters[index];
            let counts = match (&voter.hash, hash) {
                (Some(own), Some(wanted)) => *own == *wanted,
                (Some(_), None) => true,
                (None, _) => false,
            };
            let mut known = false;
            let mut at: usize = 0;
            while at < ranges.len() {
                known = known || ranges[at] == voter.range;
                at += 1;
            }
            if counts && !known {
                ranges.push(voter.range);
            }
            index += 1;
        }
        ranges.len()
    }

    pub fn outcome(&self) -> Option<Outcome> {
        let voters = self.ranges_for(None);
        let mut best: Option<Outcome> = None;
        let mut index: usize = 0;
        while index < self.voters.len() {
            match &self.voters[index].hash {
                Some(hash) => {
                    let ranges = self.ranges_for(Some(hash));
                    let better = match &best {
                        Some(best) => ranges > best.ranges,
                        None => true,
                    };
                    if better {
                        best = Some(Outcome { hash: *hash, ranges: ranges, voters: voters });
                    }
                }
                None => {}
            }
            index += 1;
        }
        best
    }
}
