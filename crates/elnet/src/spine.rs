use crate::chain;
use crate::chain::Fault;
use crate::sched;
use crate::sched::Command;
use crate::sched::SchedConfig;
use ethwire::message;

const OPEN: u8 = 0;
const ASKED: u8 = 1;
const HELD: u8 = 2;

struct Segment {
    state: u8,
    parent_hash: [u8; 32],
    last_hash: [u8; 32],
    supplier: u64,
}

struct Request {
    id: u64,
    peer: u64,
    segment: usize,
    sent_at: u64,
}

struct Walker {
    id: u64,
    earliest: u64,
    claimed: u64,
    inflight: usize,
    failures: u32,
    backoff_until: u64,
}

pub struct Spine {
    config: SchedConfig,
    first: u64,
    last: u64,
    anchor: [u8; 32],
    segments: Vec<Segment>,
    proven_from: usize,
    requests: Vec<Request>,
    walkers: Vec<Walker>,
    next_id: u64,
    rotor: usize,
    pace_ms: u64,
}

impl Spine {
    pub fn new(first: u64, last: u64, anchor: [u8; 32], first_id: u64, config: SchedConfig) -> Spine {
        let step = sched::header_step(&config) as u64;
        let mut segments: Vec<Segment> = Vec::new();
        let mut at = first;
        while at <= last {
            segments.push(Segment { state: OPEN, parent_hash: [0u8; 32], last_hash: [0u8; 32], supplier: 0 });
            if last - at < step {
                break;
            }
            at += step;
        }
        let proven_from = segments.len();
        Spine {
            config: config,
            first: first,
            last: last,
            anchor: anchor,
            segments: segments,
            proven_from: proven_from,
            requests: Vec::new(),
            walkers: Vec::new(),
            next_id: first_id,
            rotor: 0,
            pace_ms: config.request_timeout_ms / 8,
        }
    }

    pub fn next_id(&self) -> u64 {
        self.next_id
    }

    pub fn first(&self) -> u64 {
        self.first
    }

    pub fn covers(&self, first: u64, last: u64, anchor: &[u8; 32]) -> bool {
        self.first == first && self.last == last && self.anchor == *anchor
    }

    pub fn is_done(&self) -> bool {
        self.proven_from == 0
    }

    pub fn left(&self) -> usize {
        self.proven_from
    }

    pub fn floor_parent(&self) -> [u8; 32] {
        self.segments[0].parent_hash
    }

    pub fn marks(&self) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = Vec::with_capacity(self.segments.len());
        let mut index: usize = 0;
        while index < self.segments.len() {
            out.push(self.segments[index].last_hash);
            index += 1;
        }
        out
    }

    fn walker(&self, id: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.walkers.len() {
            if self.walkers[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn add_peer(&mut self, id: u64, earliest: u64, latest: u64) {
        if self.walker(id).is_none() {
            self.walkers.push(Walker { id: id, earliest: earliest, claimed: latest, inflight: 0, failures: 0, backoff_until: 0 });
        }
    }

    pub fn update_range(&mut self, id: u64, earliest: u64, latest: u64) {
        match self.walker(id) {
            Some(index) => {
                self.walkers[index].earliest = earliest;
                self.walkers[index].claimed = latest;
            }
            None => {}
        }
    }

    pub fn remove_peer(&mut self, id: u64) {
        let mut index: usize = 0;
        while index < self.requests.len() {
            if self.requests[index].peer == id {
                let request = self.requests.remove(index);
                self.reopen(request.segment);
            } else {
                index += 1;
            }
        }
        match self.walker(id) {
            Some(index) => {
                self.walkers.remove(index);
            }
            None => {}
        }
    }

    fn bounds(&self, segment: usize) -> (u64, u64) {
        let step = sched::header_step(&self.config) as u64;
        let from = self.first + segment as u64 * step;
        let left = self.last - from;
        (from, if left < step { left + 1 } else { step })
    }

    fn stumble(&mut self, peer: u64, segment: usize, now: u64, out: &mut Vec<Command>) {
        let (from, count) = self.bounds(segment);
        match self.walker(peer) {
            Some(index) => {
                let walker = &mut self.walkers[index];
                walker.backoff_until = now + self.config.backoff_ms;
                if from + count - 1 <= walker.claimed {
                    walker.failures += 1;
                    if walker.failures >= self.config.max_failures {
                        out.push(Command::Drop { peer: peer, fault: None });
                    }
                }
            }
            None => {}
        }
    }

    fn requests_for(&self, segment: usize) -> usize {
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < self.requests.len() {
            if self.requests[index].segment == segment {
                count += 1;
            }
            index += 1;
        }
        count
    }

    fn reopen(&mut self, segment: usize) {
        if self.segments[segment].state == ASKED && self.requests_for(segment) == 0 {
            self.segments[segment].state = OPEN;
        }
    }

    fn ask(&mut self, walker: usize, segment: usize, now: u64, out: &mut Vec<Command>) {
        let (from, count) = self.bounds(segment);
        let id = self.next_id;
        self.next_id += 1;
        let request = message::GetBlockHeaders { request_id: id, start: message::BlockId::Number(from), limit: count, skip: 0, reverse: false };
        let mut payload: Vec<u8> = Vec::new();
        message::encode_get_block_headers(&request, &mut payload);
        self.segments[segment].state = ASKED;
        self.walkers[walker].inflight += 1;
        let peer = self.walkers[walker].id;
        self.requests.push(Request { id: id, peer: peer, segment: segment, sent_at: now });
        out.push(Command::Send { peer: peer, message: message::GET_BLOCK_HEADERS, payload: payload });
    }

    fn second(&mut self, now: u64, out: &mut Vec<Command>) {
        if self.config.max_seconds == 0 {
            return;
        }
        let patience = sched::patience(self.pace_ms);
        let mut index: usize = 0;
        while index < self.requests.len() {
            let (peer, segment) = (self.requests[index].peer, self.requests[index].segment);
            if now.saturating_sub(self.requests[index].sent_at) > patience && self.segments[segment].state == ASKED && self.requests_for(segment) == 1 {
                let mut walker: usize = 0;
                while walker < self.walkers.len() {
                    let other = &self.walkers[walker];
                    if other.id != peer && other.inflight < self.config.inflight_per_peer && now >= other.backoff_until && self.bounds(segment).0 >= other.earliest {
                        self.ask(walker, segment, now, out);
                        return;
                    }
                    walker += 1;
                }
            }
            index += 1;
        }
    }

    fn pick(&self, walker: usize) -> Option<usize> {
        let mut segment = self.proven_from;
        while segment > 0 {
            segment -= 1;
            if self.segments[segment].state == OPEN && self.bounds(segment).0 >= self.walkers[walker].earliest {
                return Some(segment);
            }
        }
        None
    }

    pub fn poll(&mut self, now: u64, out: &mut Vec<Command>) {
        let mut index: usize = 0;
        while index < self.requests.len() {
            if now.saturating_sub(self.requests[index].sent_at) >= self.config.request_timeout_ms {
                let request = self.requests.remove(index);
                self.reopen(request.segment);
                match self.walker(request.peer) {
                    Some(walker) => self.walkers[walker].inflight -= 1,
                    None => {}
                }
                self.stumble(request.peer, request.segment, now, out);
            } else {
                index += 1;
            }
        }
        if self.is_done() || self.walkers.len() == 0 {
            return;
        }
        self.rotor = (self.rotor + 1) % self.walkers.len();
        let mut visited: usize = 0;
        while visited < self.walkers.len() {
            let walker = (self.rotor + visited) % self.walkers.len();
            visited += 1;
            while self.walkers[walker].inflight < self.config.inflight_per_peer && now >= self.walkers[walker].backoff_until {
                let segment = match self.pick(walker) {
                    Some(segment) => segment,
                    None => break,
                };
                self.ask(walker, segment, now, out);
            }
        }
        self.second(now, out);
    }

    fn read<'a>(&mut self, segment: usize, mut items: message::ItemCursor<'a>) -> Result<bool, Fault> {
        let (from, count) = self.bounds(segment);
        let mut seen: u64 = 0;
        let mut parent_hash = [0u8; 32];
        let mut last_hash = [0u8; 32];
        loop {
            let item = match items.next() {
                None => break,
                Some(Err(_)) => return Err(Fault::Malformed),
                Some(Ok(item)) => item,
            };
            if seen >= count {
                return Err(Fault::TooManyItems);
            }
            let info = chain::parse_header(item.raw())?;
            if info.number != from + seen {
                return Err(Fault::HeaderNumber);
            }
            if seen == 0 {
                parent_hash = info.parent_hash;
            } else if info.parent_hash != last_hash {
                return Err(Fault::HeaderLink);
            }
            last_hash = info.hash;
            seen += 1;
        }
        if seen < count {
            return Ok(false);
        }
        self.segments[segment].parent_hash = parent_hash;
        self.segments[segment].last_hash = last_hash;
        Ok(true)
    }

    fn link(&mut self, out: &mut Vec<Command>) {
        while self.proven_from > 0 {
            let segment = self.proven_from - 1;
            if self.segments[segment].state != HELD {
                return;
            }
            let top = self.proven_from == self.segments.len();
            let expected = if top { self.anchor } else { self.segments[self.proven_from].parent_hash };
            if self.segments[segment].last_hash != expected {
                self.segments[segment].state = OPEN;
                let fault = if top { Fault::AnchorMismatch } else { Fault::HeaderLink };
                out.push(Command::Drop { peer: self.segments[segment].supplier, fault: Some(fault) });
                return;
            }
            self.proven_from = segment;
        }
    }

    pub fn on_response(&mut self, peer_id: u64, code: u64, data: &[u8], now: u64, out: &mut Vec<Command>) -> bool {
        if code != message::BLOCK_HEADERS {
            return false;
        }
        let response = match message::decode_response(data) {
            Ok(response) => response,
            Err(_) => return false,
        };
        let mut position: usize = 0;
        while position < self.requests.len() && !(self.requests[position].id == response.request_id && self.requests[position].peer == peer_id) {
            position += 1;
        }
        if position == self.requests.len() {
            return false;
        }
        let request = self.requests.remove(position);
        let wanted = self.segments[request.segment].state == ASKED;
        self.reopen(request.segment);
        match self.walker(peer_id) {
            Some(walker) => self.walkers[walker].inflight -= 1,
            None => return true,
        }
        self.pace_ms = (15 * self.pace_ms + now.saturating_sub(request.sent_at)) / 16;
        if !wanted {
            return true;
        }
        match self.read(request.segment, response.items) {
            Ok(true) => {
                match self.walker(peer_id) {
                    Some(walker) => self.walkers[walker].failures = 0,
                    None => {}
                }
                self.segments[request.segment].state = HELD;
                self.segments[request.segment].supplier = peer_id;
                self.link(out);
            }
            Ok(false) => self.stumble(peer_id, request.segment, now, out),
            Err(fault) => out.push(Command::Drop { peer: peer_id, fault: Some(fault) }),
        }
        true
    }
}
