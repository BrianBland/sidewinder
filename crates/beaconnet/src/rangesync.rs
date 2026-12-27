use std::collections::VecDeque;

use beacon::blocks;
use beacon::columns;
use beacon::config::Fork;
use beacon::config::Network;
use beacon::hash::array32;
use beacon::hash::same_bytes;
use beacon::light::number;
use beacon::types::Types;
use beaconwire::wire::Asked;
use beaconwire::wire::Chunk;
use beaconwire::wire::Status;
use beaconwire::wire::MAX_PAYLOAD_BYTES;
use beaconwire::wire::MAX_REQUEST_BLOCKS;
use clnet::swarm::Now;

use crate::node::Outcome;
use crate::node::QUOTA_BLOCKS;
use crate::node::QUOTA_COLUMNS_ASKED;
use crate::quota::Bucket;
use crate::subnets;

pub const BATCH_SLOTS: u64 = 32;
pub const MOST_WAITING_BYTES: usize = 64 << 20;
pub const DATA_WINDOW_EPOCHS: u64 = 4_096;
const MOST_BATCHES: usize = 16;
const MOST_ATTEMPTS: u32 = 6;
const RETRY_MS: u64 = 1_000;
const MOST_EARLY: usize = 1_024;
const MOST_SERVED: usize = 64;
const FUTURE_SLOTS: u64 = 3;
const BLOCKS: usize = 0;
const COLUMNS: usize = 1;
const ENVELOPES: usize = 2;

#[derive(Clone)]
pub struct Settings {
    pub network: Network,
    pub anchor_root: [u8; 32],
    pub anchor_slot: u64,
    pub columns: Vec<u64>,
    pub batch_slots: u64,
    pub most_waiting_bytes: usize,
    pub first_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Got {
    pub slot: u64,
    pub root: [u8; 32],
    pub parent: [u8; 32],
    pub digest: [u8; 4],
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub serial: u64,
    pub start: u64,
    pub count: u64,
    pub blocks: Vec<Got>,
    pub columns: Vec<Chunk>,
    pub envelopes: Vec<Chunk>,
    pub blocks_from: Vec<u64>,
    pub columns_from: Vec<u64>,
    pub envelopes_from: Vec<u64>,
    pub bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Blocks,
    Columns,
    Envelopes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Judgement {
    Good,
    Bad(Part),
    Again,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Ask { id: u64, asked: Asked, peer: u64, budget: usize },
    Cancel { id: u64 },
    Blame { conn: u64, what: &'static str },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub tip_slot: u64,
    pub confirmed_slot: u64,
    pub target_slot: u64,
    pub waiting_bytes: usize,
    pub open_asks: usize,
    pub peers: usize,
    pub done: bool,
    pub stuck: bool,
}

struct Peer {
    conn: u64,
    status: Status,
    columns: u128,
    grouped: bool,
    out: bool,
    doubted: bool,
    warned: bool,
    open: [u8; 3],
    buckets: [Bucket; 3],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fetch {
    Idle(u64),
    Asked { id: u64, conn: u64, end: u64 },
    Done,
}

struct Job {
    lane: usize,
    columns: Vec<u64>,
    next: u64,
    end: u64,
    fetch: Fetch,
    chunks: Vec<Chunk>,
    marks: Vec<(u64, u64)>,
    from: Vec<u64>,
    avoid: Vec<u64>,
    budget: usize,
    big: bool,
    most_slots: u64,
}

struct Batch {
    start: u64,
    count: u64,
    blocks: Vec<Got>,
    jobs: Vec<Job>,
    planned: bool,
    bytes: usize,
    gap: bool,
    gap_checked: bool,
    attempts: u32,
    strays: Vec<u64>,
}

struct Handed {
    serial: u64,
    bytes: usize,
    last: ([u8; 32], u64),
    blocks_from: Vec<u64>,
    columns_from: Vec<u64>,
    envelopes_from: Vec<u64>,
}

pub struct RangeSync {
    network: Network,
    forms: Vec<Types>,
    columns: Vec<u64>,
    batch_slots: u64,
    most: usize,
    peers: Vec<Peer>,
    batches: VecDeque<Batch>,
    handed: VecDeque<Handed>,
    segments: Vec<Segment>,
    commands: Vec<Command>,
    served: VecDeque<(u64, u64, u64)>,
    tip: ([u8; 32], u64),
    confirmed: ([u8; 32], u64),
    next_start: u64,
    target: u64,
    owner: u64,
    final_slot: u64,
    clock_slot: u64,
    held: usize,
    reserved: usize,
    early: Vec<(u64, u128)>,
    next_id: u64,
    next_serial: u64,
    turn: usize,
    average: [usize; 3],
    stuck: bool,
    rooted: bool,
    strangers: Vec<u64>,
}

fn job(lane: usize, columns: Vec<u64>, next: u64, end: u64, avoid: Vec<u64>) -> Job {
    Job { lane: lane, columns: columns, next: next, end: end, fetch: Fetch::Idle(0), chunks: Vec::new(), marks: Vec::new(), from: Vec::new(), avoid: avoid, budget: 0, big: false, most_slots: 0 }
}

fn batch(start: u64, count: u64, gap: bool, avoid: Vec<u64>) -> Batch {
    let mut jobs: Vec<Job> = Vec::with_capacity(4);
    jobs.push(job(BLOCKS, Vec::new(), start, start + count, avoid));
    Batch { start: start, count: count, blocks: Vec::new(), jobs: jobs, planned: false, bytes: 0, gap: gap, gap_checked: gap, attempts: 0, strays: Vec::new() }
}

fn note(list: &mut Vec<u64>, conn: u64) {
    if !list.contains(&conn) {
        list.push(conn);
    }
}

impl Batch {
    fn ready(&self) -> bool {
        if !self.planned {
            return false;
        }
        let mut index: usize = 0;
        while index < self.jobs.len() {
            if self.jobs[index].fetch != Fetch::Done {
                return false;
            }
            index += 1;
        }
        true
    }

    fn holds(&self, slot: u64, root: &[u8; 32]) -> bool {
        let mut index: usize = 0;
        while index < self.blocks.len() {
            if self.blocks[index].slot == slot && same_bytes(self.blocks[index].root.as_slice(), root.as_slice()) {
                return true;
            }
            index += 1;
        }
        false
    }
}

impl RangeSync {
    pub fn new(settings: Settings) -> RangeSync {
        let mut forms: Vec<Types> = Vec::new();
        let forks = [Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu, Fork::Gloas];
        let mut index: usize = 0;
        while index < forks.len() {
            forms.push(Types::new(settings.network.preset, forks[index]));
            index += 1;
        }
        RangeSync {
            network: settings.network,
            forms: forms,
            columns: settings.columns,
            batch_slots: if settings.batch_slots == 0 || settings.batch_slots > MAX_REQUEST_BLOCKS as u64 { BATCH_SLOTS } else { settings.batch_slots },
            most: settings.most_waiting_bytes,
            peers: Vec::new(),
            batches: VecDeque::new(),
            handed: VecDeque::new(),
            segments: Vec::new(),
            commands: Vec::new(),
            served: VecDeque::new(),
            tip: (settings.anchor_root, settings.anchor_slot),
            confirmed: (settings.anchor_root, settings.anchor_slot),
            next_start: settings.anchor_slot + 1,
            target: 0,
            owner: 0,
            final_slot: 0,
            clock_slot: 0,
            held: 0,
            reserved: 0,
            early: Vec::new(),
            next_id: settings.first_id,
            next_serial: 1,
            turn: 0,
            average: [96 << 10, 16 << 10, 96 << 10],
            stuck: false,
            rooted: false,
            strangers: Vec::new(),
        }
    }

    pub fn anchor_is_final(&mut self) {
        self.rooted = true;
    }

    fn form(&self, fork: Fork) -> &Types {
        let rank = fork.rank() as usize;
        &self.forms[if rank == 0 { 0 } else { rank - 1 }]
    }

    fn unit(&self) -> usize {
        self.most / 64
    }

    pub fn progress(&self) -> Progress {
        let mut open: usize = 0;
        let mut grouped: usize = 0;
        let mut index: usize = 0;
        while index < self.peers.len() {
            open += (self.peers[index].open[0] + self.peers[index].open[1] + self.peers[index].open[2]) as usize;
            grouped += (self.peers[index].grouped && !self.peers[index].out && !self.peers[index].doubted) as usize;
            index += 1;
        }
        Progress {
            tip_slot: self.tip.1,
            confirmed_slot: self.confirmed.1,
            target_slot: self.target,
            waiting_bytes: self.held + self.reserved,
            open_asks: open,
            peers: grouped,
            done: self.target != 0 && self.next_start > self.target && self.batches.is_empty() && self.handed.is_empty(),
            stuck: self.stuck,
        }
    }

    pub fn take_segments(&mut self) -> Vec<Segment> {
        core::mem::take(&mut self.segments)
    }

    fn peer_index(&self, conn: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].conn == conn {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn early_index(&self, conn: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.early.len() {
            if self.early[index].0 == conn {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn set_peer(&mut self, conn: u64, status: Status, now_ms: u64) {
        let known = match self.early_index(conn) {
            Some(at) => self.early.swap_remove(at).1,
            None => 0,
        };
        match self.peer_index(conn) {
            Some(index) => {
                if !same_bytes(self.peers[index].status.head_root.as_slice(), status.head_root.as_slice()) {
                    self.peers[index].doubted = false;
                }
                self.peers[index].status = status;
            }
            None => self.peers.push(Peer {
                conn: conn,
                status: status,
                columns: known,
                grouped: false,
                out: false,
                doubted: false,
                warned: false,
                open: [0; 3],
                buckets: [Bucket::full(QUOTA_BLOCKS, now_ms), Bucket::full(QUOTA_COLUMNS_ASKED, now_ms), Bucket::full(QUOTA_BLOCKS, now_ms)],
            }),
        }
    }

    pub fn set_columns(&mut self, conn: u64, columns: u128) {
        if let Some(index) = self.peer_index(conn) {
            self.peers[index].columns = columns;
            return;
        }
        match self.early_index(conn) {
            Some(at) => self.early[at].1 = columns,
            None => {
                if self.early.len() >= MOST_EARLY {
                    self.early.remove(0);
                }
                self.early.push((conn, columns));
            }
        }
    }

    pub fn drop_peer(&mut self, conn: u64) {
        if let Some(index) = self.peer_index(conn) {
            self.peers.swap_remove(index);
        }
        if let Some(at) = self.early_index(conn) {
            self.early.swap_remove(at);
        }
    }

    fn blame(&mut self, conn: u64, what: &'static str) {
        self.commands.push(Command::Blame { conn: conn, what: what });
    }

    fn regroup(&mut self, now: Now) {
        self.clock_slot = self.network.slot_at(now.wall_ms);
        let mut usable: usize = 0;
        let mut ahead: usize = 0;
        let mut index: usize = 0;
        while index < self.peers.len() {
            if !self.peers[index].out {
                usable += 1;
                ahead += (self.peers[index].status.head_slot > self.clock_slot + 1) as usize;
            }
            index += 1;
        }
        let slow = 2 * ahead > usable;
        let mut best: Option<(usize, usize)> = None;
        index = 0;
        while index < self.peers.len() {
            if !slow && self.peers[index].status.head_slot > self.clock_slot + 1 + FUTURE_SLOTS && !self.peers[index].warned {
                self.peers[index].warned = true;
                self.peers[index].out = true;
                let conn = self.peers[index].conn;
                self.blame(conn, "a head in the future");
            }
            if !self.peers[index].out && !self.peers[index].doubted {
                let mut same: usize = 0;
                let mut other: usize = 0;
                while other < self.peers.len() {
                    let left = &self.peers[index].status;
                    let right = &self.peers[other].status;
                    if !self.peers[other].out && !self.peers[other].doubted && left.finalized_epoch == right.finalized_epoch && same_bytes(left.finalized_root.as_slice(), right.finalized_root.as_slice()) {
                        same += 1;
                    }
                    other += 1;
                }
                let better = match best {
                    Some((count, at)) => same > count || (same == count && self.peers[index].status.finalized_epoch > self.peers[at].status.finalized_epoch),
                    None => true,
                };
                if better {
                    best = Some((same, index));
                }
            }
            index += 1;
        }
        let chosen = match best {
            Some((_, at)) => self.peers[at].status,
            None => return,
        };
        self.final_slot = chosen.finalized_epoch.saturating_mul(self.network.preset.slots_per_epoch);
        let mut target: u64 = 0;
        index = 0;
        while index < self.peers.len() {
            let status = self.peers[index].status;
            let grouped = !self.peers[index].out && !self.peers[index].doubted && status.finalized_epoch == chosen.finalized_epoch && same_bytes(status.finalized_root.as_slice(), chosen.finalized_root.as_slice());
            self.peers[index].grouped = grouped;
            if grouped && status.head_slot > target {
                target = status.head_slot;
                self.owner = self.peers[index].conn;
            }
            index += 1;
        }
        if target > self.clock_slot + 1 {
            target = self.clock_slot + 1;
        }
        if target < self.tip.1 {
            target = self.tip.1;
        }
        if target < self.target {
            while self.batches.back().is_some_and(|last| last.start > target && !last.gap) {
                if let Some(gone) = self.batches.pop_back() {
                    self.release(&gone);
                    if gone.start < self.next_start {
                        self.next_start = gone.start;
                    }
                }
            }
            if self.next_start > target + 1 && self.batches.is_empty() {
                self.next_start = target + 1;
            }
        }
        self.target = target;
    }

    fn extend(&mut self) {
        while self.batches.len() < MOST_BATCHES && self.next_start <= self.target {
            let left = self.target - self.next_start + 1;
            let count = if left < self.batch_slots { left } else { self.batch_slots };
            self.batches.push_back(batch(self.next_start, count, false, Vec::new()));
            self.next_start += count;
        }
    }

    fn release(&mut self, gone: &Batch) {
        self.held -= gone.bytes;
        let mut index: usize = 0;
        while index < gone.jobs.len() {
            if let Fetch::Asked { id, conn, end: _ } = gone.jobs[index].fetch {
                self.reserved -= gone.jobs[index].budget;
                self.commands.push(Command::Cancel { id: id });
                if let Some(at) = self.peer_index(conn) {
                    let lane = gone.jobs[index].lane;
                    self.peers[at].open[lane] = self.peers[at].open[lane].saturating_sub(1);
                }
            }
            index += 1;
        }
    }

    fn restart(&mut self, at: usize, shunned: &[u64]) {
        let old = match self.batches.get(at) {
            Some(old) => old,
            None => return,
        };
        let mut avoid: Vec<u64> = old.jobs[0].avoid.clone();
        let mut index: usize = 0;
        while index < shunned.len() {
            note(&mut avoid, shunned[index]);
            index += 1;
        }
        let mut fresh = batch(old.start, old.count, old.gap, avoid);
        fresh.gap_checked = old.gap_checked;
        fresh.attempts = old.attempts + 1;
        if fresh.attempts > MOST_ATTEMPTS {
            self.stuck = true;
        }
        let gone = core::mem::replace(&mut self.batches[at], fresh);
        self.release(&gone);
    }

    fn split(&mut self, at: usize) {
        let end = self.batches[at].start + self.batches[at].count;
        let next = self.batches[at].jobs[0].next;
        if next >= end || next <= self.batches[at].start {
            return;
        }
        self.batches[at].count = next - self.batches[at].start;
        self.batches[at].jobs[0].end = next;
        self.batches[at].jobs[0].fetch = Fetch::Done;
        self.batches.insert(at + 1, batch(next, end - next, false, Vec::new()));
    }

    fn evict_back(&mut self) {
        while self.batches.len() > 1 {
            let gone = match self.batches.pop_back() {
                Some(gone) => gone,
                None => return,
            };
            let before = self.held + self.reserved;
            self.release(&gone);
            if gone.start < self.next_start {
                self.next_start = gone.start;
            }
            if self.held + self.reserved < before {
                return;
            }
        }
    }

    fn halve(&mut self) {
        let half = self.batches[0].blocks.len() / 2;
        if half == 0 {
            return;
        }
        let cut = self.batches[0].blocks[half].slot;
        let front = &mut self.batches[0];
        let end = front.start + front.count;
        if cut <= front.start || cut >= end {
            return;
        }
        let mut freed: usize = 0;
        while front.blocks.len() > half {
            if let Some(gone) = front.blocks.pop() {
                freed += gone.bytes.len();
            }
        }
        front.count = cut - front.start;
        let mut index: usize = 0;
        while index < front.jobs.len() {
            let job = &mut front.jobs[index];
            index += 1;
            while job.marks.last().is_some_and(|mark| mark.0 >= cut) {
                job.marks.pop();
                if let Some(chunk) = job.chunks.pop() {
                    freed += chunk.plain.len();
                }
            }
            if job.end > cut {
                job.end = cut;
            }
            if job.next > cut {
                job.next = cut;
            }
            if job.next >= job.end {
                job.fetch = Fetch::Done;
            }
        }
        front.bytes -= freed;
        let mut rest = batch(cut, end - cut, front.gap, Vec::new());
        rest.gap_checked = front.gap_checked;
        self.held -= freed;
        self.batches.insert(1, rest);
    }

    fn usable(&self) -> usize {
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < self.peers.len() {
            count += (self.peers[index].grouped && !self.peers[index].out && !self.peers[index].doubted) as usize;
            index += 1;
        }
        count
    }

    fn record(&mut self, start: u64, end: u64, conn: u64) {
        if self.served.len() >= MOST_SERVED {
            self.served.pop_front();
        }
        self.served.push_back((start, end, conn));
    }

    fn hand_out(&mut self) {
        loop {
            let ready = match self.batches.front() {
                Some(front) => front.ready(),
                None => false,
            };
            if !ready {
                return;
            }
            let empty = self.batches[0].blocks.is_empty();
            let links = !empty && same_bytes(self.batches[0].blocks[0].parent.as_slice(), self.tip.0.as_slice());
            if empty || links {
                let gone = match self.batches.pop_front() {
                    Some(gone) => gone,
                    None => return,
                };
                if !empty {
                    self.pass(gone);
                }
                continue;
            }
            if !self.handed.is_empty() {
                return;
            }
            if self.batches[0].gap {
                if let Some(gone) = self.batches.pop_front() {
                    self.release(&gone);
                }
                continue;
            }
            let first = self.batches[0].blocks[0].slot;
            if !self.batches[0].gap_checked && first > self.tip.1 + 1 {
                self.batches[0].gap_checked = true;
                let mut avoid: Vec<u64> = self.batches[0].jobs[0].from.clone();
                let mut index: usize = 0;
                while index < self.served.len() {
                    let (start, end, conn) = self.served[index];
                    if end > self.tip.1 + 1 && start < first {
                        note(&mut avoid, conn);
                    }
                    index += 1;
                }
                self.batches.push_front(batch(self.tip.1 + 1, first - self.tip.1 - 1, true, avoid));
                return;
            }
            let from = self.batches[0].jobs[0].from.clone();
            let settled = self.rooted && self.batches[0].start + self.batches[0].count <= self.final_slot + 1;
            let mut index: usize = 0;
            while index < from.len() {
                if settled {
                    self.blame(from[index], "blocks of another branch");
                }
                note(&mut self.strangers, from[index]);
                index += 1;
            }
            if 2 * self.strangers.len() > self.usable() {
                self.stuck = true;
            }
            self.restart(0, from.as_slice());
            return;
        }
    }

    fn pass(&mut self, gone: Batch) {
        let mut gone = gone;
        let blocks = core::mem::take(&mut gone.blocks);
        if gone.gap {
            let sender = gone.jobs[0].from.clone();
            let mut index: usize = 0;
            while index < self.served.len() {
                let (start, end, conn) = self.served[index];
                index += 1;
                let mut omitted = false;
                let mut at: usize = 0;
                while at < blocks.len() {
                    omitted = omitted || (self.rooted && blocks[at].slot >= start && blocks[at].slot < end && blocks[at].slot <= self.final_slot);
                    at += 1;
                }
                if omitted && !sender.contains(&conn) {
                    self.blame(conn, "blocks left out");
                }
            }
        }
        let last = (blocks[blocks.len() - 1].root, blocks[blocks.len() - 1].slot);
        let mut segment = Segment {
            serial: self.next_serial,
            start: gone.start,
            count: gone.count,
            blocks: blocks,
            columns: Vec::new(),
            envelopes: Vec::new(),
            blocks_from: Vec::new(),
            columns_from: Vec::new(),
            envelopes_from: Vec::new(),
            bytes: gone.bytes,
        };
        self.next_serial += 1;
        let mut index: usize = 0;
        while index < gone.jobs.len() {
            let job = &mut gone.jobs[index];
            index += 1;
            let mut from: usize = 0;
            while from < job.from.len() {
                let list = if job.lane == BLOCKS { &mut segment.blocks_from } else if job.lane == COLUMNS { &mut segment.columns_from } else { &mut segment.envelopes_from };
                note(list, job.from[from]);
                if job.lane == BLOCKS {
                    if self.served.len() >= MOST_SERVED {
                        self.served.pop_front();
                    }
                    self.served.push_back((gone.start, gone.start + gone.count, job.from[from]));
                }
                from += 1;
            }
            if job.lane == COLUMNS {
                segment.columns.append(&mut job.chunks);
            } else if job.lane == ENVELOPES {
                segment.envelopes.append(&mut job.chunks);
            }
        }
        self.handed.push_back(Handed {
            serial: segment.serial,
            bytes: segment.bytes,
            last: last,
            blocks_from: segment.blocks_from.clone(),
            columns_from: segment.columns_from.clone(),
            envelopes_from: segment.envelopes_from.clone(),
        });
        self.tip = last;
        self.strangers.clear();
        self.segments.push(segment);
    }

    pub fn judge(&mut self, serial: u64, judgement: Judgement) -> u64 {
        let mut at: usize = 0;
        while at < self.handed.len() && self.handed[at].serial != serial {
            at += 1;
        }
        if at >= self.handed.len() {
            return self.next_serial;
        }
        let part = match judgement {
            Judgement::Good => {
                while let Some(first) = self.handed.pop_front() {
                    self.held -= first.bytes;
                    self.confirmed = first.last;
                    if first.serial == serial {
                        break;
                    }
                }
                return self.next_serial;
            }
            Judgement::Bad(part) => Some(part),
            Judgement::Again => None,
        };
        let liars = match part {
            Some(Part::Blocks) => self.handed[at].blocks_from.clone(),
            Some(Part::Columns) => self.handed[at].columns_from.clone(),
            Some(Part::Envelopes) => self.handed[at].envelopes_from.clone(),
            None => Vec::new(),
        };
        let mut index: usize = 0;
        while index < liars.len() {
            self.blame(liars[index], "data the chain refused");
            if let Some(peer) = self.peer_index(liars[index]) {
                self.peers[peer].out = true;
            }
            index += 1;
        }
        self.tip = if at == 0 { self.confirmed } else { self.handed[at - 1].last };
        while self.handed.len() > at {
            if let Some(gone) = self.handed.pop_back() {
                self.held -= gone.bytes;
            }
        }
        while let Some(gone) = self.batches.pop_back() {
            self.release(&gone);
        }
        self.next_start = self.tip.1 + 1;
        self.strangers.clear();
        self.segments.clear();
        self.next_serial
    }

    fn block_of(&self, chunk: &mut Chunk) -> Option<Got> {
        let fork = self.network.fork_of_digest(chunk.digest)?;
        let types = self.form(fork);
        let spans = types.schema.fields(types.signed_block?, chunk.plain.as_slice())?;
        let inner = spans[0].of(chunk.plain.as_slice());
        if inner.len() < 84 {
            return None;
        }
        let beacon = blocks::beacon_of_block(types, inner)?;
        let digest = self.network.digest_at(self.network.epoch_of(beacon.slot));
        if !same_bytes(digest.as_slice(), chunk.digest.as_slice()) {
            return None;
        }
        Some(Got { slot: beacon.slot, root: beacon.root, parent: beacon.parent_root, digest: chunk.digest, bytes: core::mem::take(&mut chunk.plain) })
    }

    fn carries(&self, got: &Got) -> bool {
        let fork = match self.network.fork_of_digest(got.digest) {
            Some(fork) => fork,
            None => return true,
        };
        let types = self.form(fork);
        let whole = match types.signed_block {
            Some(whole) => whole,
            None => return true,
        };
        let spans = match types.schema.fields(whole, got.bytes.as_slice()) {
            Some(spans) => spans,
            None => return true,
        };
        let body = match spans.first() {
            Some(span) => blocks::body_of(types, span.of(got.bytes.as_slice())),
            None => return true,
        };
        match body {
            Some(body) => match columns::commitments_of(types, body) {
                Some(held) => !held.is_empty(),
                None => true,
            },
            None => true,
        }
    }

    fn sidecar_of(&self, chunk: &Chunk) -> Option<(u64, u64, [u8; 32])> {
        let fork = self.network.fork_of_digest(chunk.digest)?;
        let types = self.form(fork);
        let plain = chunk.plain.as_slice();
        let spans = types.schema.fields(types.column_sidecar, plain)?;
        if spans[0].of(plain).len() != 8 {
            return None;
        }
        let column = number(spans[0].of(plain));
        if fork.at_least(Fork::Gloas) {
            if spans.len() < 5 || spans[3].of(plain).len() != 8 || spans[4].of(plain).len() != 32 {
                return None;
            }
            return Some((number(spans[3].of(plain)), column, array32(spans[4].of(plain))));
        }
        if spans.len() < 5 || spans[4].of(plain).len() < 112 {
            return None;
        }
        let header = &spans[4].of(plain)[0..112];
        Some((number(&header[0..8]), column, types.schema.root(types.header, header)?))
    }

    fn envelope_of(&self, chunk: &Chunk) -> Option<(u64, [u8; 32])> {
        let fork = self.network.fork_of_digest(chunk.digest)?;
        let types = self.form(fork);
        let plain = chunk.plain.as_slice();
        let spans = types.schema.fields(types.signed_envelope?, plain)?;
        let envelope = spans[0].of(plain);
        let parts = types.schema.fields(types.envelope?, envelope)?;
        if parts.len() < 4 || parts[3].of(envelope).len() != 32 {
            return None;
        }
        let payload = parts[0].of(envelope);
        let fields = types.schema.fields(types.payload, payload)?;
        if fields.len() < 19 || fields[18].of(payload).len() != 8 {
            return None;
        }
        Some((number(fields[18].of(payload)), array32(parts[3].of(envelope))))
    }

    fn find(&self, id: u64) -> Option<(usize, usize)> {
        let mut at: usize = 0;
        while at < self.batches.len() {
            let mut index: usize = 0;
            while index < self.batches[at].jobs.len() {
                if let Fetch::Asked { id: open, conn: _, end: _ } = self.batches[at].jobs[index].fetch {
                    if open == id {
                        return Some((at, index));
                    }
                }
                index += 1;
            }
            at += 1;
        }
        None
    }

    pub fn owns(&self, id: u64) -> bool {
        self.find(id).is_some()
    }

    pub fn answered(&mut self, id: u64, chunks: Vec<Chunk>, outcome: Outcome, now_ms: u64) {
        let (at, index) = match self.find(id) {
            Some(found) => found,
            None => return,
        };
        let (conn, end) = match self.batches[at].jobs[index].fetch {
            Fetch::Asked { id: _, conn, end } => (conn, end),
            _ => return,
        };
        let lane = self.batches[at].jobs[index].lane;
        self.reserved -= self.batches[at].jobs[index].budget;
        self.batches[at].jobs[index].budget = 0;
        self.batches[at].jobs[index].fetch = Fetch::Idle(now_ms);
        if let Some(peer) = self.peer_index(conn) {
            self.peers[peer].open[lane] = self.peers[peer].open[lane].saturating_sub(1);
        }
        let mut chunks = chunks;
        let before = self.batches[at].jobs[index].next;
        let fault = if lane == BLOCKS { self.take_blocks(at, conn, end, &mut chunks) } else { self.take_data(at, index, end, &mut chunks) };
        match fault {
            Some(Fault::Lie(what)) => {
                self.blame(conn, what);
                note(&mut self.batches[at].jobs[index].avoid, conn);
                self.batches[at].jobs[index].fetch = Fetch::Idle(now_ms + RETRY_MS);
                return;
            }
            Some(Fault::Crossed) => {
                let mut shunned = self.batches[at].jobs[0].from.clone();
                note(&mut shunned, conn);
                self.restart(at, shunned.as_slice());
                return;
            }
            Some(Fault::Stray) => {
                note(&mut self.batches[at].jobs[index].avoid, conn);
                self.batches[at].jobs[index].fetch = Fetch::Idle(now_ms + RETRY_MS);
                note(&mut self.batches[at].strays, conn);
                if 2 * self.batches[at].strays.len() > self.usable() {
                    let shunned = self.batches[at].jobs[0].from.clone();
                    self.restart(at, shunned.as_slice());
                }
                return;
            }
            None => {}
        }
        if lane == COLUMNS && outcome != Outcome::Complete {
            self.settle(at, index);
        }
        let mut hopeless = false;
        let job = &mut self.batches[at].jobs[index];
        let moved = job.next > before;
        let mut more: Option<Job> = None;
        match outcome {
            Outcome::Complete => {
                job.next = end;
                note(&mut job.from, conn);
            }
            Outcome::OverBudget => {
                if moved {
                    job.most_slots = job.next - before;
                } else if lane == COLUMNS && job.columns.len() > 1 {
                    let keep = job.columns.len() / 2;
                    let mut rest: Vec<u64> = Vec::with_capacity(job.columns.len() - keep);
                    let mut column: usize = keep;
                    while column < job.columns.len() {
                        rest.push(job.columns[column]);
                        column += 1;
                    }
                    job.columns.truncate(keep);
                    more = Some(crate::rangesync::job(COLUMNS, rest, job.next, job.end, job.avoid.clone()));
                    job.most_slots = 1;
                } else {
                    hopeless = job.big;
                    job.big = true;
                    job.most_slots = 1;
                }
            }
            Outcome::NoPeer => job.fetch = Fetch::Idle(now_ms + RETRY_MS / 2),
            _ => {
                note(&mut job.avoid, conn);
                job.fetch = Fetch::Idle(now_ms + RETRY_MS);
            }
        }
        if moved {
            note(&mut job.from, conn);
        }
        if job.next >= job.end {
            job.fetch = Fetch::Done;
        }
        let (start, stop) = (before, job.next);
        if let Some(mut more) = more {
            more.most_slots = 1;
            self.batches[at].jobs.push(more);
        }
        if hopeless {
            self.batches[at].attempts += 1;
            if self.batches[at].attempts > MOST_ATTEMPTS {
                self.stuck = true;
            }
        }
        if lane == BLOCKS && outcome == Outcome::Complete {
            self.record(start, stop, conn);
            self.check_head(at, conn, start, stop);
        }
        if lane == BLOCKS && self.batches[at].jobs[0].fetch != Fetch::Done && self.batches[at].bytes > 16 * self.unit() {
            self.split(at);
        }
    }

    fn check_head(&mut self, at: usize, conn: u64, start: u64, end: u64) {
        let status = match self.peer_index(conn) {
            Some(peer) => self.peers[peer].status,
            None => return,
        };
        if status.head_slot < start || status.head_slot >= end {
            return;
        }
        if !self.batches[at].holds(status.head_slot, &status.head_root) {
            if let Some(peer) = self.peer_index(conn) {
                self.peers[peer].doubted = true;
            }
        }
    }

    fn take_blocks(&mut self, at: usize, conn: u64, end: u64, chunks: &mut Vec<Chunk>) -> Option<Fault> {
        let next = self.batches[at].jobs[0].next;
        let inherited = match self.batches[at].blocks.last() {
            Some(last) => Some((last.slot, last.root)),
            None => None,
        };
        let mut previous = inherited;
        let mut fresh: Vec<Got> = Vec::with_capacity(chunks.len());
        let mut index: usize = 0;
        while index < chunks.len() {
            let got = match self.block_of(&mut chunks[index]) {
                Some(got) => got,
                None => return Some(Fault::Lie("a block that cannot be read")),
            };
            index += 1;
            if got.slot < next || got.slot >= end {
                return Some(Fault::Lie("a block outside the range"));
            }
            if let Some((slot, root)) = previous {
                if got.slot <= slot {
                    return Some(Fault::Lie("blocks out of order"));
                }
                if !same_bytes(got.parent.as_slice(), root.as_slice()) {
                    let first = fresh.is_empty() && inherited.is_some() && !self.batches[at].jobs[0].from.contains(&conn);
                    return Some(if first { Fault::Crossed } else { Fault::Lie("blocks that do not link") });
                }
            }
            previous = Some((got.slot, got.root));
            fresh.push(got);
        }
        let mut added: usize = 0;
        index = 0;
        while index < fresh.len() {
            added += fresh[index].bytes.len();
            index += 1;
        }
        if !fresh.is_empty() {
            self.average[BLOCKS] = (3 * self.average[BLOCKS] + added / fresh.len()) / 4;
            self.batches[at].jobs[0].next = fresh[fresh.len() - 1].slot + 1;
        }
        self.batches[at].blocks.append(&mut fresh);
        self.batches[at].bytes += added;
        self.held += added;
        None
    }

    fn take_data(&mut self, at: usize, index: usize, end: u64, chunks: &mut Vec<Chunk>) -> Option<Fault> {
        let lane = self.batches[at].jobs[index].lane;
        let next = self.batches[at].jobs[index].next;
        let wanted = subnets::column_bits(self.batches[at].jobs[index].columns.as_slice());
        let mut previous: Option<(u64, u64)> = self.batches[at].jobs[index].marks.last().copied();
        let mut marks: Vec<(u64, u64)> = Vec::with_capacity(chunks.len());
        let mut added: usize = 0;
        let mut item: usize = 0;
        while item < chunks.len() {
            let (slot, column, root) = if lane == COLUMNS {
                match self.sidecar_of(&chunks[item]) {
                    Some(found) => found,
                    None => return Some(Fault::Lie("a sidecar that cannot be read")),
                }
            } else {
                match self.envelope_of(&chunks[item]) {
                    Some((slot, root)) => (slot, 0, root),
                    None => return Some(Fault::Lie("an envelope that cannot be read")),
                }
            };
            if slot < next || slot >= end || (lane == COLUMNS && (column >= 128 || wanted >> column & 1 == 0)) {
                return Some(Fault::Lie("data outside what was asked"));
            }
            if previous.is_some_and(|(before, last)| slot < before || (slot == before && (lane != COLUMNS || column <= last))) {
                return Some(Fault::Lie("data out of order"));
            }
            if !self.batches[at].holds(slot, &root) {
                return Some(if self.rooted && slot <= self.final_slot { Fault::Lie("data of no block") } else { Fault::Stray });
            }
            previous = Some((slot, column));
            marks.push((slot, column));
            added += chunks[item].plain.len();
            item += 1;
        }
        if marks.is_empty() {
            return None;
        }
        self.average[lane] = (3 * self.average[lane] + added / marks.len()) / 4;
        let last = marks[marks.len() - 1].0;
        let job = &mut self.batches[at].jobs[index];
        job.chunks.append(chunks);
        job.marks.append(&mut marks);
        job.next = last + 1;
        self.batches[at].bytes += added;
        self.held += added;
        None
    }

    fn settle(&mut self, at: usize, index: usize) {
        let job = &mut self.batches[at].jobs[index];
        let last = match job.marks.last() {
            Some(last) => last.0,
            None => return,
        };
        let mut freed: usize = 0;
        while job.marks.last().is_some_and(|mark| mark.0 == last) {
            job.marks.pop();
            if let Some(chunk) = job.chunks.pop() {
                freed += chunk.plain.len();
            }
        }
        job.next = last;
        self.batches[at].bytes -= freed;
        self.held -= freed;
    }

    fn budget(&self, lane: usize, count: u64, columns: usize, big: bool) -> usize {
        let unit = self.unit();
        let each = if lane == COLUMNS { count as usize * columns } else { count as usize };
        let mut wanted = 2 * self.average[lane] * each + unit;
        if big && wanted < MAX_PAYLOAD_BYTES + unit {
            wanted = MAX_PAYLOAD_BYTES + unit;
        }
        if wanted < 2 * unit {
            wanted = 2 * unit;
        }
        if wanted > 16 * unit { 16 * unit } else { wanted }
    }

    fn plan(&mut self, at: usize) {
        let batch = &self.batches[at];
        if batch.planned || batch.jobs[0].fetch != Fetch::Done {
            return;
        }
        let mut carrying: Option<(u64, u64)> = None;
        let mut index: usize = 0;
        while index < batch.blocks.len() {
            if self.carries(&batch.blocks[index]) {
                let slot = batch.blocks[index].slot;
                carrying = match carrying {
                    Some((from, _)) => Some((from, slot)),
                    None => Some((slot, slot)),
                };
            }
            index += 1;
        }
        let batch = &mut self.batches[at];
        batch.planned = true;
        if batch.blocks.is_empty() {
            return;
        }
        let first = batch.blocks[0].slot;
        let last = batch.blocks[batch.blocks.len() - 1].slot;
        let per_epoch = self.network.preset.slots_per_epoch;
        let recent = self.network.epoch_of(self.clock_slot).saturating_sub(self.network.epoch_of(last)) < DATA_WINDOW_EPOCHS;
        if !self.columns.is_empty() && recent && self.network.fork_of_slot(last).at_least(Fork::Fulu) {
            let fulu = self.network.fork_epoch(Fork::Fulu).saturating_mul(per_epoch);
            if let Some((from, to)) = carrying {
                if to >= fulu {
                    batch.jobs.push(job(COLUMNS, self.columns.clone(), if from < fulu { fulu } else { from }, to + 1, Vec::new()));
                }
            }
        }
        if self.network.fork_of_slot(last).at_least(Fork::Gloas) {
            let gloas = self.network.fork_epoch(Fork::Gloas).saturating_mul(per_epoch);
            batch.jobs.push(job(ENVELOPES, Vec::new(), if first < gloas { gloas } else { first }, last + 1, Vec::new()));
        }
    }

    fn choose(&mut self, lane: usize, next: u64, end: u64, cost: u64, wanted: u128, avoid: &[u64], now_ms: u64) -> (Option<usize>, bool) {
        let capacity = if lane == COLUMNS { QUOTA_COLUMNS_ASKED } else { QUOTA_BLOCKS };
        let count = self.peers.len();
        let mut best: Option<(usize, u32)> = None;
        let mut fresh = false;
        let mut step: usize = 0;
        while step < count {
            let index = (self.turn + 1 + step) % count;
            step += 1;
            let owner = self.owner;
            let target = self.target;
            let peer = &mut self.peers[index];
            if !peer.grouped || peer.out || peer.doubted || peer.status.earliest_slot > next || peer.status.head_slot < next {
                continue;
            }
            let score = if lane == COLUMNS { (peer.columns & wanted).count_ones() } else if peer.conn == owner && target >= next && target < end { 2 } else { 1 };
            if score == 0 {
                continue;
            }
            if avoid.contains(&peer.conn) {
                continue;
            }
            fresh = true;
            if peer.open[lane] > 0 || !peer.buckets[lane].has(capacity, cost, now_ms) {
                continue;
            }
            let better = match best {
                Some((_, top)) => score > top,
                None => true,
            };
            if better {
                best = Some((index, score));
            }
        }
        match best {
            Some((index, _)) => {
                self.turn = index;
                (Some(index), true)
            }
            None => (None, fresh),
        }
    }

    fn start(&mut self, at: usize, index: usize, now_ms: u64) {
        let lane = self.batches[at].jobs[index].lane;
        let next = self.batches[at].jobs[index].next;
        let whole = self.batches[at].jobs[index].end;
        let width = self.batches[at].jobs[index].columns.len();
        let mut count = whole - next;
        let most = if lane == COLUMNS && width > 0 { QUOTA_COLUMNS_ASKED / width as u64 } else { MAX_REQUEST_BLOCKS as u64 };
        let most = if most > MAX_REQUEST_BLOCKS as u64 { MAX_REQUEST_BLOCKS as u64 } else if most == 0 { 1 } else { most };
        if count > most {
            count = most;
        }
        let narrow = self.batches[at].jobs[index].most_slots;
        if narrow != 0 && count > narrow {
            count = narrow;
        }
        let budget = self.budget(lane, count, width, self.batches[at].jobs[index].big);
        let room = if at == 0 { self.most } else { self.most - self.most / 3 };
        if self.held + self.reserved + budget > room {
            if at != 0 {
                return;
            }
            self.evict_back();
            if self.batches.len() > 1 || !self.handed.is_empty() || self.reserved != 0 {
                return;
            }
            if self.batches[0].blocks.len() >= 2 && self.batches[0].jobs[0].fetch == Fetch::Done {
                self.halve();
                return;
            }
        }
        let wanted = subnets::column_bits(self.batches[at].jobs[index].columns.as_slice());
        let cost = if lane == COLUMNS { count * width as u64 } else { count };
        let avoid = self.batches[at].jobs[index].avoid.clone();
        let (chosen, fresh) = self.choose(lane, next, next + count, cost, wanted, avoid.as_slice(), now_ms);
        let peer = match chosen {
            Some(peer) => peer,
            None => {
                if !fresh && !avoid.is_empty() {
                    self.batches[at].jobs[index].avoid.clear();
                    self.batches[at].attempts += 1;
                    let wait = RETRY_MS * self.batches[at].attempts as u64;
                    self.batches[at].jobs[index].fetch = Fetch::Idle(now_ms + wait);
                    if self.batches[at].attempts > MOST_ATTEMPTS {
                        self.stuck = true;
                    }
                }
                return;
            }
        };
        let conn = self.peers[peer].conn;
        let mut columns = self.batches[at].jobs[index].columns.clone();
        if lane == COLUMNS {
            let held = self.peers[peer].columns;
            let mut rest: Vec<u64> = Vec::new();
            let mut kept: Vec<u64> = Vec::new();
            let mut item: usize = 0;
            while item < columns.len() {
                if columns[item] < 128 && held >> columns[item] & 1 == 1 {
                    kept.push(columns[item]);
                } else {
                    rest.push(columns[item]);
                }
                item += 1;
            }
            if !rest.is_empty() {
                let more = job(COLUMNS, rest, next, whole, Vec::new());
                self.batches[at].jobs.push(more);
                self.batches[at].jobs[index].columns = kept.clone();
            }
            columns = kept;
        }
        let capacity = if lane == COLUMNS { QUOTA_COLUMNS_ASKED } else { QUOTA_BLOCKS };
        let cost = if lane == COLUMNS { count * columns.len() as u64 } else { count };
        self.peers[peer].buckets[lane].take(capacity, cost, now_ms);
        self.peers[peer].open[lane] += 1;
        let asked = if lane == BLOCKS {
            Asked::BlocksByRange { start: next, count: count }
        } else if lane == COLUMNS {
            Asked::ColumnsByRange { start: next, count: count, columns: columns }
        } else {
            Asked::EnvelopesByRange { start: next, count: count }
        };
        let id = self.next_id;
        self.next_id += 1;
        self.reserved += budget;
        self.batches[at].jobs[index].budget = budget;
        self.batches[at].jobs[index].fetch = Fetch::Asked { id: id, conn: conn, end: next + count };
        self.commands.push(Command::Ask { id: id, asked: asked, peer: conn, budget: budget });
    }

    pub fn step(&mut self, now: Now) -> Vec<Command> {
        self.regroup(now);
        self.extend();
        self.hand_out();
        let mut at: usize = 0;
        while at < self.batches.len() {
            self.plan(at);
            let mut index: usize = 0;
            while at < self.batches.len() && index < self.batches[at].jobs.len() {
                if let Fetch::Idle(after) = self.batches[at].jobs[index].fetch {
                    if after <= now.mono_ms {
                        if self.batches[at].jobs[index].next >= self.batches[at].jobs[index].end {
                            self.batches[at].jobs[index].fetch = Fetch::Done;
                        } else {
                            self.start(at, index, now.mono_ms);
                        }
                    }
                }
                index += 1;
            }
            at += 1;
        }
        self.hand_out();
        core::mem::take(&mut self.commands)
    }
}

enum Fault {
    Lie(&'static str),
    Crossed,
    Stray,
}
