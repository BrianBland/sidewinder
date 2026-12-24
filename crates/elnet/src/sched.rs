use crate::chain;
use crate::chain::Fault;
use crate::chain::HeaderInfo;
use ethwire::message;

pub const KIND_HEADERS: usize = 0;
pub const KIND_BODIES: usize = 1;
const KINDS: usize = 2;
const LEAST_PATIENCE_MS: u64 = 200;

const BATCH_IDLE: u8 = 0;
const BATCH_BUSY: u8 = 1;
const BATCH_HELD: u8 = 2;
const BATCH_VERIFIED: u8 = 3;

#[derive(Clone, Copy)]
pub struct SchedConfig {
    pub header_batch: u64,
    pub body_batch: usize,
    pub request_timeout_ms: u64,
    pub inflight_per_peer: usize,
    pub window: u64,
    pub buffer_bytes: usize,
    pub max_failures: u32,
    pub backoff_ms: u64,
    pub max_seconds: usize,
}

impl SchedConfig {
    pub fn new() -> SchedConfig {
        SchedConfig {
            header_batch: message::MAX_HEADERS_PER_REQUEST,
            body_batch: 64,
            request_timeout_ms: 8000,
            inflight_per_peer: 4,
            window: 8192,
            buffer_bytes: 512 << 20,
            max_failures: 3,
            backoff_ms: 500,
            max_seconds: 8,
        }
    }
}

pub struct Block {
    pub number: u64,
    pub hash: [u8; 32],
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub transaction_count: usize,
    pub supplier: u64,
}

pub enum Command {
    Send { peer: u64, message: u64, payload: Vec<u8> },
    Drop { peer: u64, fault: Option<Fault> },
}

#[derive(Clone, Copy)]
pub struct SchedStats {
    pub requests: [u64; KINDS],
    pub delivered: [u64; KINDS],
    pub timeouts: [u64; KINDS],
    pub empty: [u64; KINDS],
    pub invalid: [u64; KINDS],
    pub late: u64,
    pub seconded: u64,
    pub second_won: u64,
    pub emitted: u64,
    pub emitted_bytes: u64,
}

struct Slot {
    info: HeaderInfo,
    header: Vec<u8>,
    body: Vec<u8>,
    transaction_count: usize,
    supplier: u64,
    have_header: bool,
    verified: bool,
    have: [bool; KINDS],
    busy: [u8; KINDS],
}

struct Batch {
    first: usize,
    count: usize,
    state: u8,
    supplier: u64,
}

struct Request {
    id: u64,
    peer: u64,
    kind: usize,
    first: usize,
    count: usize,
    sent_at: u64,
    second: bool,
}

struct PeerState {
    id: u64,
    earliest: u64,
    latest: u64,
    claimed: u64,
    pace_ms: [u64; KINDS],
    inflight: usize,
    failures: [u32; KINDS],
    disabled: [bool; KINDS],
    backoff_until: u64,
}

pub struct Scheduler {
    config: SchedConfig,
    first_number: u64,
    goal: u64,
    parent: Option<[u8; 32]>,
    marks: Vec<[u8; 32]>,
    marked_from: u64,
    anchor: Option<[u8; 32]>,
    buffered: usize,
    slots: Vec<Slot>,
    batches: Vec<Batch>,
    requests: Vec<Request>,
    peers: Vec<PeerState>,
    emit_index: usize,
    floor: [usize; KINDS],
    ceiling: u64,
    next_id: u64,
    rotor: usize,
    pace_ms: [u64; KINDS],
    blocks: Vec<Block>,
    stats: SchedStats,
}

fn empty_info() -> HeaderInfo {
    HeaderInfo {
        hash: [0u8; 32],
        parent_hash: [0u8; 32],
        ommers_hash: [0u8; 32],
        transactions_root: [0u8; 32],
        receipts_root: [0u8; 32],
        number: 0,
        timestamp: 0,
    }
}

fn empty_slot() -> Slot {
    Slot {
        info: empty_info(),
        header: Vec::new(),
        body: Vec::new(),
        transaction_count: 0,
        supplier: 0,
        have_header: false,
        verified: false,
        have: [false; KINDS],
        busy: [0; KINDS],
    }
}

pub fn patience(pace_ms: u64) -> u64 {
    LEAST_PATIENCE_MS.max(2 * pace_ms)
}

pub fn header_step(config: &SchedConfig) -> usize {
    let step = config.header_batch as usize;
    if step == 0 || step > message::MAX_HEADERS_PER_REQUEST as usize {
        return message::MAX_HEADERS_PER_REQUEST as usize;
    }
    step
}

fn copy_of(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    out.extend_from_slice(bytes);
    out
}

impl Scheduler {
    pub fn new(first: u64, last: u64, anchor: Option<[u8; 32]>, config: SchedConfig) -> Scheduler {
        let mut scheduler = Scheduler {
            config: config,
            first_number: first,
            goal: last,
            parent: None,
            marks: Vec::new(),
            marked_from: first,
            anchor: anchor,
            buffered: 0,
            slots: Vec::new(),
            batches: Vec::new(),
            requests: Vec::new(),
            peers: Vec::new(),
            emit_index: 0,
            floor: [0; KINDS],
            ceiling: u64::MAX,
            next_id: 1,
            rotor: 0,
            pace_ms: [config.request_timeout_ms / 8; KINDS],
            blocks: Vec::new(),
            stats: SchedStats {
                requests: [0; KINDS],
                delivered: [0; KINDS],
                timeouts: [0; KINDS],
                empty: [0; KINDS],
                invalid: [0; KINDS],
                late: 0,
                seconded: 0,
                second_won: 0,
                emitted: 0,
                emitted_bytes: 0,
            },
        };
        scheduler.extend(usize::MAX);
        scheduler
    }

    pub fn onward(parent: [u8; 32], first: u64, last: u64, config: SchedConfig) -> Scheduler {
        let mut scheduler = Scheduler::new(first, first.saturating_sub(1), None, config);
        scheduler.goal = last;
        scheduler.parent = Some(parent);
        scheduler.slide();
        scheduler
    }

    pub fn marked(parent: [u8; 32], first: u64, last: u64, marks: Vec<[u8; 32]>, config: SchedConfig) -> Scheduler {
        let mut scheduler = Scheduler::onward(parent, first, last, config);
        scheduler.marks = marks;
        scheduler
    }

    pub fn next_id(&self) -> u64 {
        self.next_id
    }

    pub fn number_requests_from(&mut self, id: u64) {
        self.next_id = id;
    }

    fn mark_of(&self, batch: usize) -> Option<[u8; 32]> {
        let step = header_step(&self.config) as u64;
        let index = ((self.first_number - self.marked_from + self.batches[batch].first as u64) / step) as usize;
        if index < self.marks.len() { Some(self.marks[index]) } else { None }
    }

    fn extend(&mut self, limit: usize) {
        let step = header_step(&self.config);
        loop {
            let first = self.slots.len();
            let next = self.first_number + first as u64;
            if first >= limit || next > self.goal {
                return;
            }
            let left = self.goal - next;
            let count = if left < step as u64 { left as usize + 1 } else { step };
            let mut index: usize = 0;
            while index < count {
                self.slots.push(empty_slot());
                index += 1;
            }
            self.batches.push(Batch { first: first, count: count, state: BATCH_IDLE, supplier: 0 });
        }
    }

    fn slide(&mut self) {
        if self.parent.is_none() {
            return;
        }
        let step = header_step(&self.config);
        let mut settled = self.emit_index;
        let mut index: usize = 0;
        while index < self.requests.len() {
            settled = settled.min(self.requests[index].first);
            index += 1;
        }
        let passed = settled / step;
        if passed >= 4 && passed <= self.batches.len() {
            let shift = passed * step;
            self.parent = Some(self.slots[shift - 1].info.hash);
            self.slots.drain(0..shift);
            self.batches.drain(0..passed);
            let mut index: usize = 0;
            while index < self.batches.len() {
                self.batches[index].first -= shift;
                index += 1;
            }
            index = 0;
            while index < self.requests.len() {
                self.requests[index].first -= shift;
                index += 1;
            }
            index = 0;
            while index < self.floor.len() {
                self.floor[index] = self.floor[index].saturating_sub(shift);
                index += 1;
            }
            self.first_number += shift as u64;
            self.emit_index -= shift;
        }
        self.extend(self.emit_index + self.config.window as usize + 4 * step);
    }

    pub fn stats(&self) -> SchedStats {
        self.stats
    }

    pub fn is_done(&self) -> bool {
        self.next_number() > self.goal
    }

    pub fn total(&self) -> usize {
        self.stats.emitted as usize + (self.goal + 1 - self.first_number) as usize - self.emit_index
    }

    pub fn next_number(&self) -> u64 {
        self.first_number + self.emit_index as u64
    }

    pub fn emitted(&self) -> usize {
        self.stats.emitted as usize
    }

    fn window_end(&self) -> usize {
        let window = self.config.window as usize;
        let reach = if self.buffered > self.config.buffer_bytes { window / 32 } else { window };
        let end = self.emit_index + reach;
        if end > self.slots.len() { self.slots.len() } else { end }
    }

    pub fn verified_headers(&self) -> usize {
        let mut total: usize = 0;
        let mut index: usize = 0;
        while index < self.batches.len() {
            if self.batches[index].state == BATCH_VERIFIED {
                total += self.batches[index].count;
            }
            index += 1;
        }
        total
    }

    pub fn buffered(&self) -> usize {
        self.buffered
    }

    pub fn inflight(&self) -> usize {
        self.requests.len()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn take_blocks(&mut self) -> Vec<Block> {
        core::mem::replace(&mut self.blocks, Vec::new())
    }

    fn peer_index(&self, id: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn add_peer(&mut self, id: u64, earliest: u64, latest: u64) {
        self.add_peer_raised(id, earliest, latest, latest);
    }

    pub fn add_peer_raised(&mut self, id: u64, earliest: u64, claimed: u64, latest: u64) {
        if self.peer_index(id).is_some() {
            return;
        }
        self.peers.push(PeerState {
            id: id,
            earliest: earliest,
            latest: latest,
            claimed: claimed,
            pace_ms: self.pace_ms,
            inflight: 0,
            failures: [0; KINDS],
            disabled: [false; KINDS],
            backoff_until: 0,
        });
    }

    pub fn update_range(&mut self, id: u64, earliest: u64, latest: u64) {
        match self.peer_index(id) {
            Some(index) => {
                self.peers[index].earliest = earliest;
                self.peers[index].latest = latest;
                self.peers[index].claimed = latest;
            }
            None => {}
        }
    }

    pub fn remove_peer(&mut self, id: u64) {
        let mut index: usize = 0;
        while index < self.requests.len() {
            if self.requests[index].peer == id {
                let request = self.requests.remove(index);
                self.release(&request);
            } else {
                index += 1;
            }
        }
        match self.peer_index(id) {
            Some(position) => {
                self.peers.remove(position);
            }
            None => {}
        }
    }

    fn batch_of(&self, first: usize) -> usize {
        let mut index: usize = 0;
        while index < self.batches.len() {
            if self.batches[index].first == first {
                return index;
            }
            index += 1;
        }
        0
    }

    fn release(&mut self, request: &Request) {
        if request.kind == KIND_HEADERS {
            let batch = self.batch_of(request.first);
            if self.batches[batch].state == BATCH_BUSY && !self.asked_twice(request) {
                self.batches[batch].state = BATCH_IDLE;
            }
            return;
        }
        if request.first < self.floor[request.kind] {
            self.floor[request.kind] = request.first;
        }
        let mut index = request.first;
        while index < request.first + request.count {
            self.slots[index].busy[request.kind] -= 1;
            index += 1;
        }
    }

    fn soft_failure(&mut self, peer: usize, request: &Request, now: u64, out: &mut Vec<Command>) {
        let kind = request.kind;
        let last = self.first_number + (request.first + request.count) as u64 - 1;
        let state = &mut self.peers[peer];
        state.backoff_until = now + self.config.backoff_ms;
        if last > state.claimed {
            return;
        }
        state.failures[kind] += 1;
        if state.failures[kind] >= self.config.max_failures {
            state.disabled[kind] = true;
        }
        if state.disabled[kind] {
            out.push(Command::Drop { peer: state.id, fault: None });
        }
    }

    fn has_block(&self, peer: usize, index: usize) -> bool {
        let number = self.first_number + index as u64;
        number >= self.peers[peer].earliest && number <= self.peers[peer].latest
    }

    fn advance_floor(&mut self, kind: usize) {
        let end = self.window_end();
        let mut index = if self.floor[kind] > self.emit_index { self.floor[kind] } else { self.emit_index };
        while index < end && (self.slots[index].have[kind] || self.slots[index].busy[kind] > 0) {
            index += 1;
        }
        self.floor[kind] = index;
    }

    fn find_run(&self, peer: usize, kind: usize, limit: usize) -> Option<(usize, usize)> {
        let end = self.window_end();
        let mut index = if self.floor[kind] > self.emit_index { self.floor[kind] } else { self.emit_index };
        while index < end {
            let slot = &self.slots[index];
            if slot.verified && !slot.have[kind] && slot.busy[kind] == 0 && self.has_block(peer, index) {
                break;
            }
            index += 1;
        }
        if index >= end {
            return None;
        }
        let start = index;
        while index < end && index - start < limit {
            let slot = &self.slots[index];
            if !(slot.verified && !slot.have[kind] && slot.busy[kind] == 0 && self.has_block(peer, index)) {
                break;
            }
            index += 1;
        }
        Some((start, index - start))
    }

    fn issue(&mut self, peer: usize, kind: usize, first: usize, count: usize, second: bool, now: u64, out: &mut Vec<Command>) {
        let id = self.next_id;
        self.next_id += 1;
        let mut payload: Vec<u8> = Vec::new();
        let code = if kind == KIND_HEADERS {
            let request = message::GetBlockHeaders {
                request_id: id,
                start: message::BlockId::Number(self.first_number + first as u64),
                limit: count as u64,
                skip: 0,
                reverse: false,
            };
            message::encode_get_block_headers(&request, &mut payload);
            let batch = self.batch_of(first);
            self.batches[batch].state = BATCH_BUSY;
            message::GET_BLOCK_HEADERS
        } else {
            let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(count);
            let mut index = first;
            while index < first + count {
                hashes.push(self.slots[index].info.hash);
                self.slots[index].busy[kind] += 1;
                index += 1;
            }
            message::encode_hash_request(id, hashes.as_slice(), &mut payload);
            message::GET_BLOCK_BODIES
        };
        self.requests.push(Request { id: id, peer: self.peers[peer].id, kind: kind, first: first, count: count, sent_at: now, second: second });
        self.peers[peer].inflight += 1;
        self.stats.requests[kind] += 1;
        out.push(Command::Send { peer: self.peers[peer].id, message: code, payload: payload });
    }

    fn pick(&mut self, peer: usize, now: u64, out: &mut Vec<Command>) -> bool {
        if !self.peers[peer].disabled[KIND_HEADERS] {
            let total = self.batches.len();
            let mut step: usize = 0;
            while step < total {
                let index = if self.parent.is_some() { step } else { total - 1 - step };
                step += 1;
                let first = self.batches[index].first;
                let count = self.batches[index].count;
                if self.batches[index].state == BATCH_IDLE && self.has_block(peer, first) && self.has_block(peer, first + count - 1) {
                    self.issue(peer, KIND_HEADERS, first, count, false, now, out);
                    return true;
                }
            }
        }
        self.advance_floor(KIND_BODIES);
        if self.peers[peer].disabled[KIND_BODIES] {
            return false;
        }
        match self.find_run(peer, KIND_BODIES, self.config.body_batch) {
            Some((first, count)) => {
                self.issue(peer, KIND_BODIES, first, count, false, now, out);
                true
            }
            None => false,
        }
    }

    pub fn poll(&mut self, now: u64, out: &mut Vec<Command>) {
        let mut index: usize = 0;
        while index < self.requests.len() {
            if now.saturating_sub(self.requests[index].sent_at) >= self.config.request_timeout_ms {
                let request = self.requests.remove(index);
                self.release(&request);
                self.stats.timeouts[request.kind] += 1;
                match self.peer_index(request.peer) {
                    Some(peer) => {
                        self.peers[peer].inflight -= 1;
                        self.soft_failure(peer, &request, now, out);
                    }
                    None => {}
                }
            } else {
                index += 1;
            }
        }
        if self.is_done() || self.peers.len() == 0 {
            return;
        }
        self.rotor = (self.rotor + 1) % self.peers.len();
        let mut visited: usize = 0;
        while visited < self.peers.len() {
            let peer = (self.rotor + visited) % self.peers.len();
            while self.peers[peer].inflight < self.config.inflight_per_peer && now >= self.peers[peer].backoff_until {
                if !self.pick(peer, now, out) {
                    break;
                }
            }
            visited += 1;
        }
        self.second(now, out);
    }

    fn asked_twice(&self, request: &Request) -> bool {
        let mut index: usize = 0;
        while index < self.requests.len() {
            let other = &self.requests[index];
            if other.id != request.id && other.kind == request.kind && other.first <= request.first && request.first < other.first + other.count {
                return true;
            }
            index += 1;
        }
        false
    }

    fn fastest(&self, besides: u64, kind: usize, first: usize, last: usize, now: u64) -> Option<usize> {
        let mut best: Option<usize> = None;
        let mut index: usize = 0;
        while index < self.peers.len() {
            let peer = &self.peers[index];
            let free = peer.inflight <= self.config.inflight_per_peer && now >= peer.backoff_until && !peer.disabled[kind];
            if free && peer.id != besides && self.has_block(index, first) && self.has_block(index, last) {
                best = match best {
                    Some(other) if self.peers[other].pace_ms[kind] <= peer.pace_ms[kind] => Some(other),
                    _ => Some(index),
                };
            }
            index += 1;
        }
        best
    }

    fn missing(&self, request: &Request) -> Option<usize> {
        if request.kind == KIND_HEADERS {
            let waits = self.batches[self.batch_of(request.first)].state == BATCH_BUSY && !self.asked_twice(request);
            return if waits { Some(request.first) } else { None };
        }
        let mut index = request.first;
        while index < request.first + request.count {
            if !self.slots[index].have[KIND_BODIES] {
                return if self.slots[index].busy[KIND_BODIES] == 1 { Some(index) } else { None };
            }
            index += 1;
        }
        None
    }

    fn second(&mut self, now: u64, out: &mut Vec<Command>) {
        let mut running: usize = 0;
        let mut slowest: Option<(usize, usize)> = None;
        let mut index: usize = 0;
        while index < self.requests.len() {
            let request = &self.requests[index];
            if request.second {
                running += 1;
            }
            if now.saturating_sub(request.sent_at) > patience(self.pace_ms[request.kind]) {
                slowest = match (slowest, self.missing(request)) {
                    (Some(other), Some(missing)) if missing < other.0 => Some((missing, index)),
                    (None, Some(missing)) => Some((missing, index)),
                    (found, _) => found,
                };
            }
            index += 1;
        }
        if running >= self.config.max_seconds {
            return;
        }
        let (peer, kind, first, count) = match slowest {
            Some((missing, index)) => {
                let request = &self.requests[index];
                (request.peer, request.kind, missing, request.first + request.count - missing)
            }
            None => return,
        };
        match self.fastest(peer, kind, first, first + count - 1, now) {
            Some(other) => {
                self.issue(other, kind, first, count, true, now, out);
                self.stats.seconded += 1;
            }
            None => {}
        }
    }

    fn reject_batch(&mut self, batch: usize, fault: Fault, out: &mut Vec<Command>) {
        let first = self.batches[batch].first;
        let count = self.batches[batch].count;
        let mut index = first;
        while index < first + count {
            self.slots[index].have_header = false;
            self.slots[index].header = Vec::new();
            index += 1;
        }
        self.batches[batch].state = BATCH_IDLE;
        self.stats.invalid[KIND_HEADERS] += 1;
        out.push(Command::Drop { peer: self.batches[batch].supplier, fault: Some(fault) });
    }

    fn accept_batch(&mut self, batch: usize) {
        let first = self.batches[batch].first;
        let count = self.batches[batch].count;
        let supplier = self.batches[batch].supplier;
        let mut index = first;
        while index < first + count {
            self.slots[index].supplier = supplier;
            self.slots[index].verified = true;
            index += 1;
        }
        self.batches[batch].state = BATCH_VERIFIED;
    }

    fn link_marked(&mut self, out: &mut Vec<Command>) {
        let mut batch: usize = 0;
        while batch < self.batches.len() {
            if self.batches[batch].state == BATCH_HELD {
                let last = self.batches[batch].first + self.batches[batch].count - 1;
                match self.mark_of(batch) {
                    Some(mark) => {
                        if self.slots[last].info.hash == mark {
                            self.accept_batch(batch);
                        } else {
                            self.reject_batch(batch, Fault::AnchorMismatch, out);
                        }
                    }
                    None => {}
                }
            }
            batch += 1;
        }
    }

    fn link_onward(&mut self, parent: [u8; 32], out: &mut Vec<Command>) {
        let mut expected = parent;
        let mut batch: usize = 0;
        while batch < self.batches.len() {
            let first = self.batches[batch].first;
            if self.batches[batch].state == BATCH_HELD {
                if self.slots[first].info.parent_hash == expected {
                    self.accept_batch(batch);
                } else {
                    self.reject_batch(batch, Fault::HeaderLink, out);
                }
            }
            if self.batches[batch].state != BATCH_VERIFIED {
                return;
            }
            expected = self.slots[first + self.batches[batch].count - 1].info.hash;
            batch += 1;
        }
    }

    fn link(&mut self, out: &mut Vec<Command>) {
        match self.parent {
            Some(parent) => {
                self.link_marked(out);
                self.link_onward(parent, out);
                return;
            }
            None => {}
        }
        let mut batch = self.batches.len();
        while batch > 0 {
            batch -= 1;
            if self.batches[batch].state != BATCH_HELD {
                continue;
            }
            let last = self.batches[batch].first + self.batches[batch].count - 1;
            if batch + 1 == self.batches.len() {
                let matches = match self.anchor {
                    Some(anchor) => self.slots[last].info.hash == anchor,
                    None => true,
                };
                if matches {
                    self.accept_batch(batch);
                } else {
                    self.reject_batch(batch, Fault::AnchorMismatch, out);
                }
            } else if self.batches[batch + 1].state == BATCH_VERIFIED {
                if self.slots[last + 1].info.parent_hash == self.slots[last].info.hash {
                    self.accept_batch(batch);
                } else {
                    self.reject_batch(batch, Fault::HeaderLink, out);
                }
            }
        }
    }

    fn on_headers<'a>(&mut self, request: &Request, mut items: message::ItemCursor<'a>) -> Result<usize, Fault> {
        let mut infos: Vec<HeaderInfo> = Vec::with_capacity(request.count);
        let mut raws: Vec<&[u8]> = Vec::with_capacity(request.count);
        loop {
            let item = match items.next() {
                None => break,
                Some(Err(_)) => return Err(Fault::Malformed),
                Some(Ok(item)) => item,
            };
            if infos.len() >= request.count {
                return Err(Fault::TooManyItems);
            }
            let info = chain::parse_header(item.raw())?;
            if info.number != self.first_number + (request.first + infos.len()) as u64 {
                return Err(Fault::HeaderNumber);
            }
            if infos.len() > 0 && info.parent_hash != infos[infos.len() - 1].hash {
                return Err(Fault::HeaderLink);
            }
            infos.push(info);
            raws.push(item.raw());
        }
        if infos.len() < request.count {
            return Ok(0);
        }
        let mut index: usize = 0;
        while index < infos.len() {
            let slot = &mut self.slots[request.first + index];
            slot.info = infos[index];
            slot.header = copy_of(raws[index]);
            slot.have_header = true;
            index += 1;
        }
        Ok(infos.len())
    }

    fn try_body<'a>(&mut self, index: usize, item: &rlp::Rlp<'a>) -> Result<(), Fault> {
        let slot = &mut self.slots[index];
        let count = chain::validate_body(&slot.info, item)?;
        if slot.have[KIND_BODIES] {
            return Ok(());
        }
        slot.body = copy_of(item.raw());
        slot.transaction_count = count;
        slot.have[KIND_BODIES] = true;
        self.buffered += slot.body.len();
        Ok(())
    }

    fn on_bodies<'a>(&mut self, request: &Request, mut items: message::ItemCursor<'a>) -> (usize, Option<Fault>) {
        let end = request.first + request.count;
        let mut accepted: usize = 0;
        let mut next = request.first;
        loop {
            let item = match items.next() {
                None => return (accepted, None),
                Some(Err(_)) => return (accepted, Some(Fault::Malformed)),
                Some(Ok(item)) => item,
            };
            if next >= end {
                return (accepted, Some(Fault::TooManyItems));
            }
            let mut candidate = next;
            let mut first_fault: Option<Fault> = None;
            let mut placed = false;
            while candidate < end {
                match self.try_body(candidate, &item) {
                    Ok(()) => {
                        placed = true;
                        break;
                    }
                    Err(fault) => {
                        if first_fault.is_none() {
                            first_fault = Some(fault);
                        }
                    }
                }
                candidate += 1;
            }
            if !placed {
                return (accepted, first_fault);
            }
            accepted += 1;
            next = candidate + 1;
        }
    }

    pub fn set_ceiling(&mut self, number: u64) {
        self.ceiling = number;
        self.emit();
    }

    fn emit(&mut self) {
        while self.emit_index < self.slots.len() {
            if self.first_number + self.emit_index as u64 > self.ceiling {
                break;
            }
            let slot = &mut self.slots[self.emit_index];
            if !(slot.verified && slot.have[KIND_BODIES]) {
                break;
            }
            let block = Block {
                number: slot.info.number,
                hash: slot.info.hash,
                header: core::mem::replace(&mut slot.header, Vec::new()),
                body: core::mem::replace(&mut slot.body, Vec::new()),
                transaction_count: slot.transaction_count,
                supplier: slot.supplier,
            };
            self.buffered -= block.body.len();
            self.stats.emitted += 1;
            self.stats.emitted_bytes += (block.header.len() + block.body.len()) as u64;
            self.blocks.push(block);
            self.emit_index += 1;
        }
        self.slide();
    }

    pub fn on_response(&mut self, peer_id: u64, code: u64, data: &[u8], now: u64, out: &mut Vec<Command>) {
        let kind = if code == message::BLOCK_HEADERS {
            KIND_HEADERS
        } else if code == message::BLOCK_BODIES {
            KIND_BODIES
        } else {
            return;
        };
        let response = match message::decode_response(data) {
            Ok(response) => response,
            Err(_) => {
                out.push(Command::Drop { peer: peer_id, fault: Some(Fault::Malformed) });
                return;
            }
        };
        let mut position: usize = 0;
        let mut found = false;
        while position < self.requests.len() {
            if self.requests[position].id == response.request_id && self.requests[position].peer == peer_id {
                found = true;
                break;
            }
            position += 1;
        }
        if !found {
            self.stats.late += 1;
            return;
        }
        if self.requests[position].kind != kind {
            out.push(Command::Drop { peer: peer_id, fault: Some(Fault::UnknownRequest) });
            return;
        }
        let request = self.requests.remove(position);
        let peer = match self.peer_index(peer_id) {
            Some(peer) => peer,
            None => {
                self.release(&request);
                return;
            }
        };
        self.peers[peer].inflight -= 1;
        let took = now.saturating_sub(request.sent_at);
        self.peers[peer].pace_ms[kind] = (7 * self.peers[peer].pace_ms[kind] + took) / 8;
        self.pace_ms[kind] = (31 * self.pace_ms[kind] + took) / 32;
        if kind == KIND_HEADERS && self.batches[self.batch_of(request.first)].state != BATCH_BUSY {
            return;
        }
        if request.second && !self.slots[request.first].have[kind] {
            self.stats.second_won += 1;
        }
        let (accepted, fault) = if kind == KIND_HEADERS {
            match self.on_headers(&request, response.items) {
                Ok(count) => (count, None),
                Err(fault) => (0, Some(fault)),
            }
        } else {
            self.on_bodies(&request, response.items)
        };
        if kind == KIND_HEADERS && accepted > 0 {
            let batch = self.batch_of(request.first);
            self.batches[batch].state = BATCH_HELD;
            self.batches[batch].supplier = peer_id;
            self.link(out);
        } else {
            self.release(&request);
        }
        self.stats.delivered[kind] += accepted as u64;
        match fault {
            Some(fault) => {
                self.stats.invalid[kind] += 1;
                out.push(Command::Drop { peer: peer_id, fault: Some(fault) });
            }
            None => {
                if accepted == 0 {
                    self.stats.empty[kind] += 1;
                    self.soft_failure(peer, &request, now, out);
                } else {
                    self.peers[peer].failures[kind] = 0;
                }
            }
        }
        self.emit();
    }
}
