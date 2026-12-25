use ethwire::message;

pub const KINDS: usize = 12;
pub const HEADERS: usize = 0;
pub const BODIES: usize = 1;
pub const RECEIPTS: usize = 2;
pub const ACCESS_LISTS: usize = 3;
pub const POOLED: usize = 4;
pub const CELLS: usize = 5;
pub const ACCOUNT_RANGE: usize = 6;
pub const STORAGE_RANGES: usize = 7;
pub const BYTE_CODES: usize = 8;
pub const TRIE_NODES: usize = 9;
pub const SNAP_ACCESS_LISTS: usize = 10;
pub const GOSSIP: usize = 11;

pub const KIND_NAMES: [&str; KINDS] = ["headers", "bodies", "receipts", "access_lists", "pooled", "cells", "account_range", "storage_ranges", "byte_codes", "trie_nodes", "snap_access_lists", "gossip"];

const LITERAL_CHUNK: usize = 65536;
const REFUSAL_WINDOW_MS: u64 = 10_000;
const MOST_BACKLOG: usize = 64 * 1024 * 1024;
const MOST_HELD: usize = 32 * 1024 * 1024;
pub const MOST_MEMORY: usize = MOST_BACKLOG + MOST_HELD;

pub struct Ask {
    pub peer: u64,
    pub ticket: u64,
    pub snap: bool,
    pub code: u64,
    pub version: u64,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cost {
    pub reads: u64,
    pub micros: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub inflight: u32,
    pub held: usize,
    pub request_bytes: usize,
    pub held_bytes: usize,
    pub queued: usize,
    pub answer: usize,
    pub backlog: usize,
    pub all_backlogs: usize,
    pub peer_bytes: u64,
    pub total_bytes: u64,
    pub peer_reads: u64,
    pub total_reads: u64,
    pub peer_micros: u64,
    pub total_micros: u64,
    pub burst_secs: u64,
    pub refusals: u32,
    pub gossip_bytes: u64,
    pub stall_ms: u64,
    pub stall_drop_ms: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Backlog {
    pub own: usize,
    pub all: usize,
}

impl Limits {
    pub fn shared_by(mut self, peers: usize) -> Limits {
        let share = MOST_HELD / if peers > 0 { peers } else { 1 };
        if share < self.held_bytes {
            self.held_bytes = share;
        }
        self
    }

    pub fn of(megabits: u64, threads: u64) -> Limits {
        let total = megabits.saturating_mul(125_000);
        let share = if total / 4 > 262_144 { total / 4 } else { 262_144 };
        Limits {
            inflight: 4,
            held: 16,
            request_bytes: 131_072,
            held_bytes: 262_144,
            queued: 256,
            answer: 2 * 1024 * 1024,
            backlog: 4 * 1024 * 1024,
            all_backlogs: MOST_BACKLOG,
            peer_bytes: if share < total { share } else { total },
            total_bytes: total,
            peer_reads: 4_000,
            total_reads: 16_000,
            peer_micros: 250_000,
            total_micros: threads.saturating_mul(800_000),
            burst_secs: 4,
            refusals: 512,
            gossip_bytes: 262_144,
            stall_ms: 2_000,
            stall_drop_ms: 30_000,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Meter {
    level: i64,
    at: u64,
    rate: u64,
    depth: i64,
}

fn capped(value: u64) -> i64 {
    if value > (i64::MAX / 4) as u64 { i64::MAX / 4 } else { value as i64 }
}

impl Meter {
    pub fn new(rate: u64, burst_secs: u64, now: u64) -> Meter {
        let depth = capped(rate.saturating_mul(burst_secs));
        Meter { level: depth, at: now, rate: rate, depth: depth }
    }

    pub fn fill(&mut self, now: u64) {
        if now <= self.at {
            return;
        }
        let gained = capped(((now - self.at) as u128 * self.rate as u128 / 1000) as u64);
        if gained == 0 {
            return;
        }
        self.at = now;
        let level = self.level.saturating_add(gained);
        self.level = if level > self.depth { self.depth } else { level };
    }

    pub fn open(&self) -> bool {
        self.level > 0
    }

    pub fn spend(&mut self, amount: u64) {
        let floor = -self.depth.saturating_mul(4);
        let level = self.level.saturating_sub(capped(amount));
        self.level = if level < floor { floor } else { level };
    }

    pub fn level(&self) -> i64 {
        self.level
    }
}

pub struct Seat {
    pub open: Vec<(u64, usize)>,
    pub held: Vec<Ask>,
    pub held_bytes: usize,
    pub bytes: Meter,
    pub reads: Meter,
    pub micros: Meter,
    pub gossip: Meter,
    pub refused: u32,
    pub refused_since: u64,
}

impl Seat {
    pub fn new(limits: &Limits, now: u64) -> Seat {
        Seat {
            open: Vec::new(),
            held: Vec::new(),
            held_bytes: 0,
            bytes: Meter::new(limits.peer_bytes, limits.burst_secs, now),
            reads: Meter::new(limits.peer_reads, limits.burst_secs, now),
            micros: Meter::new(limits.peer_micros, limits.burst_secs, now),
            gossip: Meter::new(limits.gossip_bytes, limits.burst_secs, now),
            refused: 0,
            refused_since: now,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Take(u64),
    Hold,
    Refuse,
    Flood,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Served {
    pub asked: [u64; KINDS],
    pub answered: [u64; KINDS],
    pub refused: u64,
    pub floods: u64,
    pub stalled: u64,
    pub bytes: u64,
    pub lost: u64,
    pub waiting: u64,
    pub held: u64,
}

pub struct Desk {
    pub limits: Limits,
    pub served: Served,
    bytes: Meter,
    reads: Meter,
    micros: Meter,
    waiting: usize,
    next_ticket: u64,
}

impl Desk {
    pub fn new(limits: Limits, now: u64) -> Desk {
        Desk {
            limits: limits,
            served: Served { asked: [0; KINDS], answered: [0; KINDS], refused: 0, floods: 0, stalled: 0, bytes: 0, lost: 0, waiting: 0, held: 0 },
            bytes: Meter::new(limits.total_bytes, limits.burst_secs, now),
            reads: Meter::new(limits.total_reads, limits.burst_secs, now),
            micros: Meter::new(limits.total_micros, limits.burst_secs, now),
            waiting: 0,
            next_ticket: 1,
        }
    }

    pub fn waiting(&self) -> usize {
        self.waiting
    }

    fn refuse(&mut self, seat: &mut Seat, now: u64) -> Verdict {
        if now.saturating_sub(seat.refused_since) > REFUSAL_WINDOW_MS {
            seat.refused = 0;
            seat.refused_since = now;
        }
        seat.refused += 1;
        if seat.refused > self.limits.refusals {
            self.served.floods += 1;
            return Verdict::Flood;
        }
        self.served.refused += 1;
        Verdict::Refuse
    }

    fn fits(&mut self, seat: &mut Seat, backlog: Backlog, alone: bool, now: u64) -> bool {
        self.bytes.fill(now);
        self.reads.fill(now);
        self.micros.fill(now);
        seat.bytes.fill(now);
        seat.reads.fill(now);
        seat.micros.fill(now);
        let room = seat.open.len() < self.limits.inflight as usize && self.waiting < self.limits.queued && backlog.own <= self.limits.backlog;
        let owes_nothing = seat.open.is_empty() && backlog.own == 0;
        let most = if owes_nothing { self.limits.all_backlogs } else { self.limits.all_backlogs / 2 };
        let memory = backlog.all + (self.waiting + 1) * self.limits.answer <= most;
        let all = self.bytes.open() && self.reads.open() && self.micros.open();
        let own = seat.bytes.open() && seat.reads.open() && seat.micros.open();
        room && memory && all && (own || alone)
    }

    fn take(&mut self, seat: &mut Seat, kind: usize) -> u64 {
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        seat.open.push((ticket, kind));
        self.waiting += 1;
        self.served.waiting = self.waiting as u64;
        ticket
    }

    pub fn admit(&mut self, seat: &mut Seat, kind: usize, size: usize, backlog: Backlog, alone: bool, now: u64) -> Verdict {
        self.served.asked[kind] += 1;
        if size > self.limits.request_bytes {
            return self.refuse(seat, now);
        }
        if seat.held.is_empty() && self.fits(seat, backlog, alone, now) {
            return Verdict::Take(self.take(seat, kind));
        }
        if seat.held.len() < self.limits.held && seat.held_bytes + size <= self.limits.held_bytes {
            return Verdict::Hold;
        }
        self.refuse(seat, now)
    }

    pub fn hold(&mut self, seat: &mut Seat, ask: Ask) {
        seat.held_bytes += ask.data.len();
        seat.held.push(ask);
        self.served.held += 1;
    }

    pub fn release(&mut self, seat: &mut Seat, backlog: Backlog, alone: bool, now: u64) -> Option<Ask> {
        if seat.held.is_empty() || !self.fits(seat, backlog, alone, now) {
            return None;
        }
        let mut ask = seat.held.remove(0);
        seat.held_bytes -= ask.data.len();
        self.served.held -= 1;
        let kind = match kind_of(ask.snap, ask.code) {
            Some(kind) => kind,
            None => return None,
        };
        ask.ticket = self.take(seat, kind);
        Some(ask)
    }

    pub fn hears(&mut self, seat: &mut Seat, bytes: usize, now: u64) -> bool {
        self.served.asked[GOSSIP] += 1;
        seat.gossip.fill(now);
        if !seat.gossip.open() || self.waiting >= self.limits.queued {
            self.served.refused += 1;
            return false;
        }
        seat.gossip.spend(bytes as u64);
        self.served.answered[GOSSIP] += 1;
        true
    }

    pub fn settle(&mut self, seat: &mut Seat, ticket: u64, bytes: usize, cost: Cost) -> bool {
        let mut at: usize = 0;
        while at < seat.open.len() {
            if seat.open[at].0 == ticket {
                let kind = seat.open[at].1;
                seat.open.remove(at);
                self.waiting -= 1;
                self.served.waiting = self.waiting as u64;
                self.served.answered[kind] += 1;
                self.served.bytes += bytes as u64;
                self.bytes.spend(bytes as u64);
                self.reads.spend(cost.reads);
                self.micros.spend(cost.micros);
                seat.bytes.spend(bytes as u64);
                seat.reads.spend(cost.reads);
                seat.micros.spend(cost.micros);
                return true;
            }
            at += 1;
        }
        self.served.lost += 1;
        false
    }

    pub fn leave(&mut self, seat: &Seat) {
        self.waiting -= seat.open.len();
        self.served.waiting = self.waiting as u64;
        self.served.held -= seat.held.len() as u64;
    }

    pub fn orphan(&mut self, cost: Cost) {
        self.served.lost += 1;
        self.reads.spend(cost.reads);
        self.micros.spend(cost.micros);
    }
}

pub fn pack_literal(data: &[u8], out: &mut Vec<u8>) {
    out.reserve(data.len() + data.len() / LITERAL_CHUNK * 3 + 16);
    let mut left = data.len();
    while left >= 0x80 {
        out.push((left as u8 & 0x7f) | 0x80);
        left >>= 7;
    }
    out.push(left as u8);
    let mut at: usize = 0;
    while at < data.len() {
        let size = if data.len() - at > LITERAL_CHUNK { LITERAL_CHUNK } else { data.len() - at };
        if size <= 60 {
            out.push(((size - 1) << 2) as u8);
        } else {
            out.push(61 << 2);
            out.push((size - 1) as u8);
            out.push(((size - 1) >> 8) as u8);
        }
        out.extend_from_slice(&data[at..at + size]);
        at += size;
    }
}

pub fn kind_of(snap: bool, code: u64) -> Option<usize> {
    if snap {
        if code == snap::message::GET_ACCOUNT_RANGE {
            Some(ACCOUNT_RANGE)
        } else if code == snap::message::GET_STORAGE_RANGES {
            Some(STORAGE_RANGES)
        } else if code == snap::message::GET_BYTE_CODES {
            Some(BYTE_CODES)
        } else if code == snap::message::GET_TRIE_NODES {
            Some(TRIE_NODES)
        } else if code == snap::message::GET_BLOCK_ACCESS_LISTS {
            Some(SNAP_ACCESS_LISTS)
        } else {
            None
        }
    } else if code == ethwire::message::GET_BLOCK_HEADERS {
        Some(HEADERS)
    } else if code == ethwire::message::GET_BLOCK_BODIES {
        Some(BODIES)
    } else if code == ethwire::message::GET_RECEIPTS {
        Some(RECEIPTS)
    } else if code == ethwire::message::GET_BLOCK_ACCESS_LISTS {
        Some(ACCESS_LISTS)
    } else if code == ethwire::message::GET_POOLED_TRANSACTIONS {
        Some(POOLED)
    } else if code == ethwire::message::GET_CELLS {
        Some(CELLS)
    } else {
        None
    }
}

pub fn request_id(snap: bool, code: u64, version: u64, data: &[u8]) -> Option<u64> {
    if snap {
        return match snap::message::request_id_of(data) {
            Ok(id) => Some(id),
            Err(_) => None,
        };
    }
    if code == message::GET_BLOCK_HEADERS {
        match message::decode_get_block_headers(data) {
            Ok(request) => Some(request.request_id),
            Err(_) => None,
        }
    } else if code == message::GET_RECEIPTS && version >= message::ETH70 {
        match message::decode_get_receipts70(data) {
            Ok(request) => Some(request.request_id),
            Err(_) => None,
        }
    } else if code == message::GET_CELLS {
        match message::decode_get_cells(data) {
            Ok(request) => Some(request.request_id),
            Err(_) => None,
        }
    } else {
        match message::decode_hash_request(data) {
            Ok(request) => Some(request.request_id),
            Err(_) => None,
        }
    }
}

pub fn empty_reply(snap: bool, code: u64, version: u64, id: u64, out: &mut Vec<u8>) -> u64 {
    if snap {
        snap::message::encode_empty_reply(code + 1, id, out);
    } else if code == message::GET_RECEIPTS && version >= message::ETH70 {
        message::encode_receipts70(id, false, &[], out);
    } else if code == message::GET_CELLS {
        match message::encode_cells(id, &[], &[], 0, out) {
            Ok(()) => {}
            Err(_) => {}
        }
    } else {
        message::encode_response(id, &[], out);
    }
    code + 1
}
