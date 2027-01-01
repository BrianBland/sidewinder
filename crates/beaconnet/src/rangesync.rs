use std::collections::VecDeque;

use beacon::blocks;
use beacon::columns;
use beacon::config::Fork;
use beacon::config::Network;
use beacon::hash::array32;
use beacon::light::number;
use beacon::types::Types;
use beacon::types::CELL_BYTES;
use beaconwire::wire::Asked;
use beaconwire::wire::Chunk;
use beaconwire::wire::Status;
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
const MOST_TRIES: u32 = 6;
const RETRY_MS: u64 = 1_000;
const MOST_SERVED: usize = 64;
const FUTURE_SLOTS: u64 = 3;
const COMMITMENT_BYTES: usize = 48;
const SIDECAR_BYTES: usize = 356;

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
pub struct Senders {
    pub blocks: u64,
    pub columns: Vec<u64>,
    pub envelopes: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub serial: u64,
    pub start: u64,
    pub count: u64,
    pub blocks: Vec<Got>,
    pub columns: Vec<Chunk>,
    pub envelopes: Vec<Chunk>,
    pub from: Senders,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Trust {
    Usual,
    Doubted,
    Out,
}

#[derive(Clone, Copy)]
struct Buckets {
    blocks: Bucket,
    columns: Bucket,
    envelopes: Bucket,
}

impl Buckets {
    fn of(&mut self, part: Part) -> &mut Bucket {
        match part {
            Part::Blocks => &mut self.blocks,
            Part::Columns => &mut self.columns,
            Part::Envelopes => &mut self.envelopes,
        }
    }
}

struct Peer {
    conn: u64,
    status: Status,
    columns: u128,
    trust: Trust,
    buckets: Buckets,
}

#[derive(Clone, Copy)]
struct Sent {
    id: u64,
    conn: u64,
    end: u64,
    budget: usize,
}

#[derive(Clone, Copy)]
enum Fetch {
    Idle(u64),
    Asked(Sent),
    Done,
}

struct Job {
    part: Part,
    columns: Vec<u64>,
    next: u64,
    end: u64,
    fetch: Fetch,
    big: bool,
    avoid: Vec<u64>,
    from: Vec<u64>,
    strays: Vec<u64>,
    items: Vec<(u64, u64, Chunk)>,
}

struct Batch {
    start: u64,
    end: u64,
    tries: u32,
    avoid: Vec<u64>,
    sender: u64,
    blocks: Vec<Got>,
    jobs: Vec<Job>,
}

struct Handed {
    serial: u64,
    bytes: usize,
    last: ([u8; 32], u64),
    from: Senders,
    liars: Vec<(u64, &'static str)>,
}

struct Dispute {
    slot: u64,
    root: [u8; 32],
    data: u64,
    blocks: u64,
}

struct Gap {
    after: [u8; 32],
    until: u64,
    avoid: Vec<u64>,
}

enum Fault {
    Lie(&'static str),
    Stray(u64, [u8; 32]),
}

enum Choice {
    Peer(usize),
    Later,
    Nobody,
}

pub struct RangeSync {
    network: Network,
    forms: [Types; 2],
    columns: Vec<u64>,
    batch_slots: u64,
    most: usize,
    peers: Vec<Peer>,
    group: Option<(u64, [u8; 32])>,
    batches: VecDeque<Batch>,
    handed: VecDeque<Handed>,
    segments: Vec<Segment>,
    commands: Vec<Command>,
    served: VecDeque<(u64, u64, u64)>,
    disputes: VecDeque<Dispute>,
    gap: Option<Gap>,
    strangers: Vec<u64>,
    tip: ([u8; 32], u64),
    confirmed: ([u8; 32], u64),
    next_start: u64,
    target: u64,
    clock_slot: u64,
    next_id: u64,
    next_serial: u64,
    turn: usize,
    stuck: bool,
    rooted: bool,
}

fn note(list: &mut Vec<u64>, conn: u64) {
    if !list.contains(&conn) {
        list.push(conn);
    }
}

fn total(sizes: impl Iterator<Item = usize>) -> usize {
    sizes.fold(0, |sum: usize, size| sum.saturating_add(size))
}

fn sidecar_bytes(blobs: usize) -> usize {
    blobs.saturating_mul(CELL_BYTES + 2 * COMMITMENT_BYTES).saturating_add(SIDECAR_BYTES)
}

fn quota(part: Part, slots: u64, columns: u64) -> (u64, u64) {
    match part {
        Part::Columns => (QUOTA_COLUMNS_ASKED, slots.saturating_mul(columns)),
        Part::Blocks | Part::Envelopes => (QUOTA_BLOCKS, slots),
    }
}

fn job(part: Part, columns: Vec<u64>, next: u64, end: u64, avoid: Vec<u64>) -> Job {
    Job { part, columns, next, end, fetch: Fetch::Idle(0), big: false, avoid, from: Vec::new(), strays: Vec::new(), items: Vec::new() }
}

fn batch(start: u64, end: u64, avoid: Vec<u64>) -> Batch {
    Batch { start, end, tries: 0, avoid: avoid.clone(), sender: 0, blocks: Vec::new(), jobs: vec![job(Part::Blocks, Vec::new(), start, end, avoid)] }
}

impl Batch {
    fn bytes(&self) -> usize {
        let blocks = total(self.blocks.iter().map(|got| got.bytes.len()));
        let data = total(self.jobs.iter().flat_map(|job| job.items.iter()).map(|(_, _, chunk)| chunk.plain.len()));
        blocks.saturating_add(data)
    }

    fn sent(&self) -> impl Iterator<Item = (Part, Sent)> + '_ {
        self.jobs.iter().filter_map(|job| match job.fetch {
            Fetch::Asked(sent) => Some((job.part, sent)),
            Fetch::Idle(_) | Fetch::Done => None,
        })
    }

    fn is_ready(&self) -> bool {
        self.jobs.iter().all(|job| matches!(job.fetch, Fetch::Done))
    }

    fn holds(&self, slot: u64, root: &[u8; 32]) -> bool {
        self.blocks.iter().any(|got| got.slot == slot && got.root == *root)
    }

    fn split(&mut self, at: u64) -> Batch {
        let (blocks, rest) = std::mem::take(&mut self.blocks).into_iter().partition(|got| got.slot < at);
        self.blocks = blocks;
        let mut jobs = Vec::new();
        for held in &mut self.jobs {
            if held.end <= at {
                continue;
            }
            let (items, later) = std::mem::take(&mut held.items).into_iter().partition(|(slot, _, _)| *slot < at);
            held.items = items;
            let mut more = job(held.part, held.columns.clone(), held.next.max(at), held.end, held.avoid.clone());
            more.items = later;
            more.from = held.from.clone();
            if held.next >= at {
                more.fetch = std::mem::replace(&mut held.fetch, Fetch::Done);
                more.strays = std::mem::take(&mut held.strays);
            }
            jobs.push(more);
            held.end = at;
        }
        let end = std::mem::replace(&mut self.end, at);
        Batch { start: at, end, tries: self.tries, avoid: self.avoid.clone(), sender: self.sender, blocks: rest, jobs }
    }
}

impl RangeSync {
    pub fn new(settings: Settings) -> RangeSync {
        RangeSync {
            forms: [Fork::Fulu, Fork::Gloas].map(|fork| Types::new(settings.network.preset, fork)),
            network: settings.network,
            columns: settings.columns,
            batch_slots: settings.batch_slots.clamp(1, MAX_REQUEST_BLOCKS as u64),
            most: settings.most_waiting_bytes,
            peers: Vec::new(),
            group: None,
            batches: VecDeque::new(),
            handed: VecDeque::new(),
            segments: Vec::new(),
            commands: Vec::new(),
            served: VecDeque::new(),
            disputes: VecDeque::new(),
            gap: None,
            strangers: Vec::new(),
            tip: (settings.anchor_root, settings.anchor_slot),
            confirmed: (settings.anchor_root, settings.anchor_slot),
            next_start: settings.anchor_slot.saturating_add(1),
            target: 0,
            clock_slot: 0,
            next_id: settings.first_id,
            next_serial: 1,
            turn: 0,
            stuck: false,
            rooted: false,
        }
    }

    pub fn anchor_is_final(&mut self) {
        self.rooted = true;
    }

    fn form(&self, digest: [u8; 4]) -> Option<&Types> {
        let fork = self.network.fork_of_digest(digest)?;
        self.forms.iter().find(|types| types.fork == fork)
    }

    fn is_final(&self, slot: u64) -> bool {
        let epoch = self.group.map_or(0, |(epoch, _)| epoch);
        self.rooted && slot <= epoch.saturating_mul(self.network.preset.slots_per_epoch)
    }

    fn waiting(&self) -> usize {
        let held = total(self.batches.iter().map(Batch::bytes)).saturating_add(total(self.handed.iter().map(|handed| handed.bytes)));
        held.saturating_add(total(self.batches.iter().flat_map(Batch::sent).map(|(_, sent)| sent.budget)))
    }

    fn is_usable(&self, peer: &Peer) -> bool {
        peer.trust == Trust::Usual && self.group == Some((peer.status.finalized_epoch, peer.status.finalized_root))
    }

    fn usable(&self) -> usize {
        self.peers.iter().filter(|peer| self.is_usable(peer)).count()
    }

    pub fn progress(&self) -> Progress {
        Progress {
            tip_slot: self.tip.1,
            confirmed_slot: self.confirmed.1,
            target_slot: self.target,
            waiting_bytes: self.waiting(),
            open_asks: total(self.batches.iter().flat_map(Batch::sent).map(|_| 1)),
            peers: self.usable(),
            done: self.target != 0 && self.next_start > self.target && self.batches.is_empty() && self.handed.is_empty(),
            stuck: self.stuck,
        }
    }

    pub fn take_segments(&mut self) -> Vec<Segment> {
        std::mem::take(&mut self.segments)
    }

    fn peer_mut(&mut self, conn: u64) -> Option<&mut Peer> {
        self.peers.iter_mut().find(|peer| peer.conn == conn)
    }

    pub fn set_peer(&mut self, conn: u64, status: Status, columns: u128, now_ms: u64) {
        if let Some(peer) = self.peer_mut(conn) {
            if peer.trust == Trust::Doubted && peer.status.head_root != status.head_root {
                peer.trust = Trust::Usual;
            }
            (peer.status, peer.columns) = (status, columns);
            return;
        }
        let full = |quota| Bucket::full(quota, now_ms);
        let buckets = Buckets { blocks: full(QUOTA_BLOCKS), columns: full(QUOTA_COLUMNS_ASKED), envelopes: full(QUOTA_BLOCKS) };
        self.peers.push(Peer { conn, status, columns, trust: Trust::Usual, buckets });
    }

    pub fn drop_peer(&mut self, conn: u64) {
        self.peers.retain(|peer| peer.conn != conn);
    }

    fn blame(&mut self, conn: u64, what: &'static str) {
        self.commands.push(Command::Blame { conn, what });
    }

    fn regroup(&mut self, now: Now) {
        self.clock_slot = self.network.slot_at(now.wall_ms);
        let soon = self.clock_slot.saturating_add(1);
        let heard = self.peers.iter().filter(|peer| peer.trust != Trust::Out).count();
        let ahead = self.peers.iter().filter(|peer| peer.trust != Trust::Out && peer.status.head_slot > soon).count();
        if ahead.saturating_mul(2) <= heard {
            for peer in self.peers.iter_mut().filter(|peer| peer.trust != Trust::Out && peer.status.head_slot > soon.saturating_add(FUTURE_SLOTS)) {
                peer.trust = Trust::Out;
                self.commands.push(Command::Blame { conn: peer.conn, what: "a head in the future" });
            }
        }
        let settled = |peer: &Peer| (peer.status.finalized_epoch, peer.status.finalized_root);
        let mut best: Option<(usize, (u64, [u8; 32]))> = None;
        for peer in self.peers.iter().filter(|peer| peer.trust == Trust::Usual) {
            let same = self.peers.iter().filter(|other| other.trust == Trust::Usual && settled(other) == settled(peer)).count();
            if best.is_none_or(|(most, (epoch, _))| same > most || (same == most && peer.status.finalized_epoch > epoch)) {
                best = Some((same, settled(peer)));
            }
        }
        let Some((_, group)) = best else { return };
        self.group = Some(group);
        let highest = self.peers.iter().filter(|peer| self.is_usable(peer)).fold(0, |most: u64, peer| most.max(peer.status.head_slot));
        self.target = highest.min(soon).max(self.tip.1);
        while self.batches.back().is_some_and(|last| last.start > self.target) {
            if let Some(gone) = self.batches.pop_back() {
                self.release(&gone);
                self.next_start = gone.start;
            }
        }
        if self.batches.is_empty() {
            self.next_start = self.next_start.min(self.target.saturating_add(1));
        }
    }

    fn extend(&mut self) {
        while self.batches.len() < MOST_BATCHES && self.next_start <= self.target {
            let end = self.next_start.saturating_add(self.batch_slots).min(self.target.saturating_add(1));
            let avoid = match &self.gap {
                Some(gap) if self.next_start < gap.until => gap.avoid.clone(),
                _ => Vec::new(),
            };
            self.batches.push_back(batch(self.next_start, end, avoid));
            self.next_start = end;
        }
    }

    fn release(&mut self, gone: &Batch) {
        self.commands.extend(gone.sent().map(|(_, sent)| Command::Cancel { id: sent.id }));
    }

    fn insert(&mut self, place: usize, batch: Batch) {
        if place <= self.batches.len() {
            self.batches.insert(place, batch);
        }
    }

    fn is_asked(&self, conn: u64, part: Part) -> bool {
        self.batches.iter().flat_map(Batch::sent).any(|(asked, sent)| asked == part && sent.conn == conn)
    }

    fn rewind(&mut self) {
        while let Some(gone) = self.batches.pop_back() {
            self.release(&gone);
        }
        self.next_start = self.tip.1.saturating_add(1);
    }

    fn restart(&mut self, at: usize, shunned: u64) {
        let Some(old) = self.batches.get_mut(at) else { return };
        let mut avoid = std::mem::take(&mut old.avoid);
        note(&mut avoid, shunned);
        let fresh = Batch { tries: old.tries.saturating_add(1), ..batch(old.start, old.end, avoid) };
        self.stuck |= fresh.tries > MOST_TRIES;
        let gone = std::mem::replace(old, fresh);
        self.release(&gone);
    }

    fn hand_out(&mut self) {
        while self.batches.front().is_some_and(Batch::is_ready) {
            let Some(front) = self.batches.front() else { return };
            let (sender, end) = (front.sender, front.end);
            let Some((slot, parent)) = front.blocks.first().map(|first| (first.slot, first.parent)) else {
                self.batches.pop_front();
                continue;
            };
            if parent == self.tip.0 {
                if let Some(gone) = self.batches.pop_front() {
                    self.pass(gone);
                }
                continue;
            }
            if !self.handed.is_empty() {
                return;
            }
            let next = self.tip.1.saturating_add(1);
            if slot > next && self.gap.as_ref().is_none_or(|gap| gap.after != self.tip.0) {
                let avoid = self.served.iter().filter(|(from, to, _)| *to > next && *from < slot).map(|served| served.2).collect();
                self.gap = Some(Gap { after: self.tip.0, until: slot, avoid });
                self.rewind();
                return;
            }
            if self.is_final(end.saturating_sub(1)) {
                self.blame(sender, "blocks of another branch");
            }
            note(&mut self.strangers, sender);
            self.stuck |= self.strangers.len().saturating_mul(2) > self.usable();
            self.restart(0, sender);
            return;
        }
    }

    fn pass(&mut self, gone: Batch) {
        let bytes = gone.bytes();
        let Some(last) = gone.blocks.last().map(|last| (last.root, last.slot)) else { return };
        let mut liars = Vec::new();
        for Dispute { slot, root, data, blocks } in self.disputes.iter().filter(|dispute| dispute.slot < gone.end) {
            let liar = if gone.holds(*slot, root) { (*blocks, "blocks of another branch") } else { (*data, "data of no block") };
            if !liars.contains(&liar) {
                liars.push(liar);
            }
        }
        self.disputes.retain(|dispute| dispute.slot >= gone.end);
        if let Some(gap) = &self.gap {
            let omitted: Vec<u64> = gone.blocks.iter().map(|got| got.slot).filter(|slot| *slot < gap.until && self.is_final(*slot)).collect();
            let mut liars = Vec::new();
            for (from, to, conn) in &self.served {
                if *conn != gone.sender && omitted.iter().any(|slot| from <= slot && slot < to) {
                    note(&mut liars, *conn);
                }
            }
            self.served.retain(|served| !liars.contains(&served.2));
            self.commands.extend(liars.into_iter().map(|conn| Command::Blame { conn, what: "blocks left out" }));
        }
        self.remember(gone.start, gone.end, gone.sender);
        let mut from = Senders { blocks: gone.sender, columns: Vec::new(), envelopes: Vec::new() };
        let (mut columns, mut envelopes) = (Vec::new(), Vec::new());
        for held in gone.jobs {
            let (chunks, senders) = match held.part {
                Part::Blocks => continue,
                Part::Columns => (&mut columns, &mut from.columns),
                Part::Envelopes => (&mut envelopes, &mut from.envelopes),
            };
            chunks.extend(held.items.into_iter().map(|(_, _, chunk)| chunk));
            for conn in held.from {
                note(senders, conn);
            }
        }
        let serial = self.next_serial;
        self.next_serial = serial.saturating_add(1);
        self.handed.push_back(Handed { serial, bytes, last, from: from.clone(), liars });
        self.tip = last;
        self.strangers.clear();
        self.segments.push(Segment { serial, start: gone.start, count: gone.end.saturating_sub(gone.start), blocks: gone.blocks, columns, envelopes, from });
    }

    fn remember(&mut self, start: u64, end: u64, conn: u64) {
        if self.served.len() >= MOST_SERVED {
            self.served.pop_front();
        }
        self.served.push_back((start, end, conn));
    }

    pub fn judge(&mut self, serial: u64, judgement: Judgement) -> u64 {
        let Some(from) = self.handed.iter().find(|handed| handed.serial == serial).map(|handed| handed.from.clone()) else { return self.next_serial };
        let liars = match judgement {
            Judgement::Good => {
                while self.handed.front().is_some_and(|first| first.serial <= serial) {
                    if let Some(first) = self.handed.pop_front() {
                        self.confirmed = first.last;
                        self.commands.extend(first.liars.into_iter().map(|(conn, what)| Command::Blame { conn, what }));
                    }
                }
                return self.next_serial;
            }
            Judgement::Bad(Part::Blocks) => vec![from.blocks],
            Judgement::Bad(Part::Columns) => from.columns,
            Judgement::Bad(Part::Envelopes) => from.envelopes,
            Judgement::Again => Vec::new(),
        };
        for conn in liars {
            self.blame(conn, "data the chain refused");
            if let Some(peer) = self.peer_mut(conn) {
                peer.trust = Trust::Out;
            }
        }
        self.handed.retain(|handed| handed.serial < serial);
        self.tip = self.handed.back().map_or(self.confirmed, |handed| handed.last);
        self.rewind();
        self.strangers.clear();
        self.segments.clear();
        self.next_serial
    }

    fn block_of(&self, chunk: Chunk) -> Option<Got> {
        let types = self.form(chunk.digest)?;
        let inner = types.schema.fields(types.blocks.signed_block, chunk.plain.as_slice())?.first()?.of(chunk.plain.as_slice());
        let beacon = blocks::beacon_of_block(types, inner)?;
        if self.network.digest_at(self.network.epoch_of(beacon.slot)) != chunk.digest {
            return None;
        }
        Some(Got { slot: beacon.slot, root: beacon.root, parent: beacon.parent_root, digest: chunk.digest, bytes: chunk.plain })
    }

    fn blobs_of(&self, got: &Got) -> Option<usize> {
        let types = self.form(got.digest)?;
        let spans = types.schema.fields(types.blocks.signed_block, got.bytes.as_slice())?;
        let body = blocks::body_of(types, spans.first()?.of(got.bytes.as_slice()))?;
        Some(columns::commitments_of(types, body)?.len() / COMMITMENT_BYTES)
    }

    fn sidecar_of(&self, chunk: &Chunk) -> Option<(u64, u64, [u8; 32])> {
        let types = self.form(chunk.digest)?;
        let plain = chunk.plain.as_slice();
        let spans = types.schema.fields(types.column_sidecar, plain)?;
        let column = number(spans.first()?.of(plain));
        let fourth = spans.get(4)?.of(plain);
        if types.fork.is_gloas() {
            return Some((number(spans.get(3)?.of(plain)), column, array32(fourth)));
        }
        let header = fourth.get(..112)?;
        Some((number(header.get(..8)?), column, types.schema.root(types.header, header)?))
    }

    fn envelope_of(&self, chunk: &Chunk) -> Option<(u64, u64, [u8; 32])> {
        let types = self.form(chunk.digest)?;
        let plain = chunk.plain.as_slice();
        let envelope = types.schema.fields(types.bids?.signed_envelope, plain)?.first()?.of(plain);
        let parts = types.schema.fields(types.bids?.envelope, envelope)?;
        let payload = parts.first()?.of(envelope);
        let slot = types.schema.fields(types.payload, payload)?.get(18)?.of(payload);
        Some((number(slot), 0, array32(parts.get(3)?.of(envelope))))
    }

    fn find(&self, id: u64) -> Option<(usize, usize)> {
        for (at, batch) in self.batches.iter().enumerate() {
            if let Some(index) = batch.jobs.iter().position(|job| matches!(job.fetch, Fetch::Asked(sent) if sent.id == id)) {
                return Some((at, index));
            }
        }
        None
    }

    pub fn owns(&self, id: u64) -> bool {
        self.find(id).is_some()
    }

    fn job_mut(&mut self, at: usize, index: usize) -> Option<&mut Job> {
        self.batches.get_mut(at)?.jobs.get_mut(index)
    }

    pub fn answered(&mut self, id: u64, chunks: Vec<Chunk>, outcome: Outcome, now_ms: u64) {
        let Some((at, index)) = self.find(id) else { return };
        let Some(job) = self.job_mut(at, index) else { return };
        let Fetch::Asked(sent) = job.fetch else { return };
        let part = job.part;
        job.fetch = Fetch::Idle(now_ms.saturating_add(match outcome {
            Outcome::Complete | Outcome::OverBudget => 0,
            Outcome::NoPeer => RETRY_MS / 2,
            Outcome::Refused(_) | Outcome::Broken | Outcome::TimedOut | Outcome::Cancelled => RETRY_MS,
        }));
        let taken = match part {
            Part::Blocks => self.take_blocks(at, sent, chunks, outcome),
            Part::Columns | Part::Envelopes => self.take_data(at, index, sent, chunks, outcome),
        };
        let moved = match taken {
            Ok(moved) => moved,
            Err(fault) => {
                if let Fault::Lie(what) = fault {
                    self.blame(sent.conn, what);
                }
                if let Some(job) = self.job_mut(at, index) {
                    note(&mut job.avoid, sent.conn);
                    job.fetch = Fetch::Idle(now_ms.saturating_add(RETRY_MS));
                }
                if let Fault::Stray(slot, root) = fault {
                    self.strayed(at, index, sent.conn, (slot, root));
                }
                return;
            }
        };
        if moved || outcome == Outcome::NoPeer {
            return;
        }
        if let Some(job) = self.job_mut(at, index) {
            if outcome == Outcome::OverBudget && !job.big && part != Part::Columns {
                job.big = true;
            } else {
                note(&mut job.avoid, sent.conn);
            }
        }
    }

    fn strayed(&mut self, at: usize, index: usize, conn: u64, (slot, root): (u64, [u8; 32])) {
        let Some(batch) = self.batches.get_mut(at) else { return };
        let sender = batch.sender;
        let Some(job) = batch.jobs.get_mut(index) else { return };
        note(&mut job.strays, conn);
        note(&mut job.avoid, sender);
        let is_doubted = conn == sender || job.strays.len() >= 2;
        if self.is_final(slot) {
            if self.disputes.len() >= MOST_SERVED {
                self.disputes.pop_front();
            }
            self.disputes.push_back(Dispute { slot, root, data: conn, blocks: sender });
        }
        if is_doubted {
            self.restart(at, sender);
        }
    }

    fn take_blocks(&mut self, at: usize, sent: Sent, chunks: Vec<Chunk>, outcome: Outcome) -> Result<bool, Fault> {
        let Some(start) = self.batches.get(at).map(|batch| batch.start) else { return Ok(true) };
        let mut fresh: Vec<Got> = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let got = self.block_of(chunk).ok_or(Fault::Lie("a block that cannot be read"))?;
            if got.slot < start || got.slot >= sent.end {
                return Err(Fault::Lie("a block outside the range"));
            }
            if let Some(before) = fresh.last() {
                if got.slot <= before.slot {
                    return Err(Fault::Lie("blocks out of order"));
                }
                if got.parent != before.root {
                    return Err(Fault::Lie("blocks that do not link"));
                }
            }
            fresh.push(got);
        }
        let status = self.peers.iter().find(|peer| peer.conn == sent.conn).map(|peer| peer.status);
        let proved = fresh.last().map_or(start, |last| last.slot.saturating_add(1));
        let reached = match outcome {
            Outcome::Complete => status.map_or(sent.end, |status| status.head_slot.saturating_add(1).min(sent.end)).max(proved),
            _ => proved,
        };
        if reached <= start {
            return Ok(false);
        }
        self.remember(start, reached, sent.conn);
        let claims = status.filter(|status| outcome == Outcome::Complete && status.head_slot >= start && status.head_slot < reached);
        if claims.is_some_and(|status| !fresh.iter().any(|got| got.slot == status.head_slot && got.root == status.head_root)) {
            if let Some(peer) = self.peer_mut(sent.conn) {
                peer.trust = Trust::Doubted;
            }
            if self.usable() > 0 {
                self.restart(at, sent.conn);
                return Ok(true);
            }
        }
        let Some(front) = self.batches.get_mut(at) else { return Ok(true) };
        let (end, tries) = (front.end, front.tries);
        front.jobs.clear();
        front.sender = sent.conn;
        front.blocks = fresh;
        front.end = reached;
        let mut place = at.saturating_add(1);
        if reached < end {
            self.insert(place, Batch { tries, ..batch(reached, end, Vec::new()) });
        }
        place = at;
        while let Some(cut) = self.plan(place) {
            let Some(rest) = self.batches.get_mut(place).map(|batch| batch.split(cut)) else { break };
            place = place.saturating_add(1);
            self.insert(place, rest);
        }
        Ok(true)
    }

    fn plan(&mut self, at: usize) -> Option<u64> {
        let batch = self.batches.get(at)?;
        let slots_per_epoch = self.network.preset.slots_per_epoch;
        let gloas = self.network.forks.gloas.epoch.saturating_mul(slots_per_epoch);
        let oldest = self.network.epoch_of(self.clock_slot).saturating_sub(DATA_WINDOW_EPOCHS);
        let (mut bytes, mut cut) = (0usize, None);
        let mut carrying: Option<(u64, u64)> = None;
        for got in &batch.blocks {
            let blobs = if self.columns.is_empty() || self.network.epoch_of(got.slot) <= oldest && oldest != 0 { 0 } else { self.blobs_of(got).unwrap_or(1) };
            let data = if blobs == 0 { 0 } else { sidecar_bytes(blobs).saturating_mul(self.columns.len()) };
            bytes = bytes.saturating_add(got.bytes.len()).saturating_add(data);
            if bytes > self.most / 8 * 3 && got.slot != batch.blocks.first()?.slot {
                cut = Some(got.slot);
                break;
            }
            if blobs > 0 {
                carrying = Some((carrying.map_or(got.slot, |(first, _)| first), got.slot));
            }
        }
        let last = batch.blocks.iter().rev().find(|got| cut.is_none_or(|cut| got.slot < cut))?.slot;
        let first = batch.blocks.first()?.slot.max(gloas);
        let mut jobs = Vec::new();
        if let Some((from, to)) = carrying {
            jobs.push(job(Part::Columns, self.columns.clone(), from, to.saturating_add(1), Vec::new()));
        }
        if last >= gloas {
            jobs.push(job(Part::Envelopes, Vec::new(), first, last.saturating_add(1), Vec::new()));
        }
        self.batches.get_mut(at)?.jobs = jobs;
        cut
    }

    fn take_data(&mut self, at: usize, index: usize, sent: Sent, chunks: Vec<Chunk>, outcome: Outcome) -> Result<bool, Fault> {
        let Some(batch) = self.batches.get(at) else { return Ok(true) };
        let Some(job) = batch.jobs.get(index) else { return Ok(true) };
        let (part, next, end) = (job.part, job.next, job.end);
        let mut fresh: Vec<(u64, u64, Chunk)> = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let read = if part == Part::Columns { self.sidecar_of(&chunk) } else { self.envelope_of(&chunk) };
            let (slot, column, root) = read.ok_or(Fault::Lie("data that cannot be read"))?;
            if slot < next || slot >= sent.end || (part == Part::Columns && !job.columns.contains(&column)) {
                return Err(Fault::Lie("data outside what was asked"));
            }
            if fresh.last().is_some_and(|(before, last, _)| (slot, column) <= (*before, *last)) {
                return Err(Fault::Lie("data out of order"));
            }
            if slot < end {
                if !batch.holds(slot, &root) {
                    return Err(Fault::Stray(slot, root));
                }
                fresh.push((slot, column, chunk));
            }
        }
        let reached = match (outcome, fresh.last()) {
            (Outcome::Complete, _) => sent.end.min(end),
            (_, Some((last, _, _))) if part == Part::Columns => *last,
            (_, Some((last, _, _))) => last.saturating_add(1),
            (_, None) => return Ok(false),
        };
        fresh.retain(|(slot, _, _)| *slot < reached);
        if let Some(job) = self.job_mut(at, index) {
            job.next = reached;
            job.items.append(&mut fresh);
            note(&mut job.from, sent.conn);
            if reached >= end {
                job.fetch = Fetch::Done;
                job.strays.clear();
            }
        }
        if outcome == Outcome::OverBudget && reached > next && reached < end {
            if let Some(rest) = self.batches.get_mut(at).map(|batch| batch.split(reached)) {
                self.insert(at.saturating_add(1), rest);
            }
        }
        Ok(reached > next)
    }

    fn choose(&self, at: usize, index: usize, until: u64, now_ms: u64) -> Choice {
        let Some(batch) = self.batches.get(at) else { return Choice::Later };
        let Some(job) = batch.jobs.get(index) else { return Choice::Later };
        let part = job.part;
        let wanted = subnets::column_bits(job.columns.as_slice());
        let slots = until.saturating_sub(job.next);
        let mut best: Option<(usize, u32)> = None;
        let mut own = Choice::Nobody;
        let (mut known, mut shunned) = (false, false);
        let count = self.peers.len().max(1);
        for step in 1..=count {
            let place = self.turn.wrapping_add(step) % count;
            let Some(peer) = self.peers.get(place) else { continue };
            if !self.is_usable(peer) || peer.status.earliest_slot > job.next || peer.status.head_slot < job.next {
                continue;
            }
            let held = (peer.columns & wanted).count_ones();
            let score = match part {
                Part::Columns => held,
                Part::Blocks | Part::Envelopes => 1 + (peer.status.head_slot >= until.saturating_sub(1).min(self.target)) as u32,
            };
            if score == 0 {
                continue;
            }
            if job.avoid.contains(&peer.conn) {
                shunned = true;
                continue;
            }
            let (capacity, cost) = quota(part, slots, held as u64);
            let mut buckets = peer.buckets;
            let is_free = buckets.of(part).has(capacity, cost, now_ms) && !self.is_asked(peer.conn, part);
            if part != Part::Blocks && peer.conn == batch.sender {
                own = if is_free { Choice::Peer(place) } else { Choice::Later };
                continue;
            }
            known = true;
            if is_free && best.is_none_or(|(_, top)| score > top) {
                best = Some((place, score));
            }
        }
        match best {
            Some((place, _)) => Choice::Peer(place),
            None if known => Choice::Later,
            None => match own {
                Choice::Nobody if !shunned => Choice::Later,
                Choice::Nobody | Choice::Later | Choice::Peer(_) => own,
            },
        }
    }

    fn forgive(&mut self, at: usize, index: usize, now_ms: u64) {
        let Some(batch) = self.batches.get_mut(at) else { return };
        let sender = batch.sender;
        let Some(job) = batch.jobs.get_mut(index) else { return };
        if job.part != Part::Blocks {
            self.restart(at, sender);
            return;
        }
        batch.tries = batch.tries.saturating_add(1);
        job.avoid.clear();
        job.fetch = Fetch::Idle(now_ms.saturating_add(RETRY_MS.saturating_mul(batch.tries as u64)));
        self.stuck |= batch.tries > MOST_TRIES;
    }

    fn budget(&self, batch: &Batch, job: &Job, until: u64) -> usize {
        if job.part != Part::Columns {
            return if job.big { self.most / 4 } else { self.most / 8 };
        }
        let asked = batch.blocks.iter().filter(|got| got.slot >= job.next && got.slot < until);
        let each = total(asked.map(|got| self.blobs_of(got).unwrap_or(1)).filter(|blobs| *blobs > 0).map(sidecar_bytes));
        each.saturating_mul(job.columns.len())
    }

    fn fits(&mut self, at: usize, budget: usize) -> bool {
        let room = if at == 0 { self.most } else { self.most / 2 };
        if self.waiting().saturating_add(budget) <= room {
            return true;
        }
        if at != 0 {
            return false;
        }
        while self.batches.len() > 1 && self.waiting().saturating_add(budget) > room {
            if let Some(gone) = self.batches.pop_back() {
                self.release(&gone);
                self.next_start = gone.start;
            }
        }
        if self.waiting().saturating_add(budget) <= room {
            return true;
        }
        self.handed.is_empty() && self.batches.iter().flat_map(Batch::sent).next().is_none()
    }

    fn start(&mut self, at: usize, index: usize, now_ms: u64) {
        let Some(batch) = self.batches.get(at) else { return };
        let Some(job) = batch.jobs.get(index) else { return };
        let (part, next, end) = (job.part, job.next, job.end);
        let most = if part == Part::Columns { (QUOTA_COLUMNS_ASKED / (job.columns.len() as u64).max(1)).clamp(1, MAX_REQUEST_BLOCKS as u64) } else { MAX_REQUEST_BLOCKS as u64 };
        let until = end.min(next.saturating_add(most));
        let budget = self.budget(batch, job, until);
        if !self.fits(at, budget) {
            return;
        }
        let place = match self.choose(at, index, until, now_ms) {
            Choice::Peer(place) => place,
            Choice::Later => return,
            Choice::Nobody => return self.forgive(at, index, now_ms),
        };
        let Some(peer) = self.peers.get_mut(place) else { return };
        let Some(batch) = self.batches.get_mut(at) else { return };
        let Some(job) = batch.jobs.get_mut(index) else { return };
        let (columns, rest): (Vec<u64>, Vec<u64>) = job.columns.iter().partition(|column| **column < 128 && peer.columns >> **column & 1 == 1);
        let budget = if part == Part::Columns { (budget / job.columns.len().max(1)).saturating_mul(columns.len()) } else { budget };
        let count = until.saturating_sub(next);
        let (capacity, cost) = quota(part, count, columns.len() as u64);
        peer.buckets.of(part).take(capacity, cost, now_ms);
        self.turn = place;
        let id = self.next_id;
        self.next_id = id.wrapping_add(1);
        job.fetch = Fetch::Asked(Sent { id, conn: peer.conn, end: until, budget });
        let asked = match part {
            Part::Blocks => Asked::BlocksByRange { start: next, count },
            Part::Columns => Asked::ColumnsByRange { start: next, count, columns: columns.clone() },
            Part::Envelopes => Asked::EnvelopesByRange { start: next, count },
        };
        self.commands.push(Command::Ask { id, asked, peer: peer.conn, budget });
        if part == Part::Columns {
            job.columns = columns;
            if !rest.is_empty() {
                batch.jobs.push(self::job(part, rest, next, end, Vec::new()));
            }
        }
    }

    pub fn step(&mut self, now: Now) -> Vec<Command> {
        self.regroup(now);
        self.hand_out();
        self.extend();
        let mut at: usize = 0;
        while let Some(batch) = self.batches.get(at) {
            let idle: Vec<usize> = batch.jobs.iter().enumerate().filter(|(_, job)| matches!(job.fetch, Fetch::Idle(after) if after <= now.mono_ms)).map(|(index, _)| index).collect();
            for index in idle {
                self.start(at, index, now.mono_ms);
            }
            at = at.saturating_add(1);
        }
        std::mem::take(&mut self.commands)
    }
}
