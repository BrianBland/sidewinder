use std::collections::VecDeque;
use std::io::Write;
use std::time::Instant;

use beacon::config::Fork;
use beacon::types::Types;
use beacon::Network;
use beaconnet::kinds::KINDS;
use beaconnet::rangesync::{Command, Judgement, RangeSync, Segment};
use beaconnet::service::Do;
use beaconnet::{BeaconNet, Bounds, Kind, Note, Out, Outcome, Reply, Settings, Standing};
use beaconservice::Handle;
use beaconwire::wire::{self, Asked, Chunk, Status};
use clnet::reactor::clock;
use gossipsub::Validation;

use crate::vectors::hex;

pub struct Run {
    pub network: Network,
    pub bootnodes: Vec<discv5::Enr>,
    pub seconds: u64,
    pub peers: usize,
    pub port: u16,
    pub custody: u64,
    pub gossip: bool,
    pub blocks: u64,
}

const KIND_NAMES: [&str; KINDS] = [
    "block", "aggregate", "attestation", "exit", "proposer_slashing", "attester_slashing", "bls_change", "contribution", "column", "payload",
    "payload_attestation", "bid", "preferences",
];
const CLIENTS: [&str; 8] = ["lighthouse", "prysm", "teku", "nimbus", "lodestar", "grandine", "erigon", "other"];
const ANCHOR_ASK: u64 = 1;
const PARENT_ASKS: u64 = 100;
const SAMPLE_ASKS: u64 = 10_000;
const SYNC_ASKS: u64 = 1 << 32;
const MOST_KEPT: usize = 1_024;
const PART: usize = 16;
const MOST_LOOSE: usize = 256;
const MOST_ORPHANS: usize = 48;

struct Kept {
    slot: u64,
    root: [u8; 32],
    block: Vec<u8>,
    envelope: Option<Vec<u8>>,
    columns: Vec<(u64, Vec<u8>)>,
}

struct Seen {
    conn: u64,
    agent: String,
    since: Instant,
    status: Option<Status>,
    columns: u128,
}

#[derive(Clone, Copy, Default)]
struct Client {
    met: u64,
    lasted_ms: u64,
    longest_ms: u64,
    goodbyes: [u64; 5],
    closes: [u64; 5],
}

fn client_of(agent: &str) -> usize {
    let lower = agent.to_lowercase();
    CLIENTS.iter().position(|name| lower.contains(name)).unwrap_or(if lower.contains("caplin") { 6 } else { 7 })
}

fn goodbye_slot(code: u64) -> usize {
    match code {
        1 => 0,
        2 => 1,
        3 => 2,
        129 => 3,
        _ => 4,
    }
}

struct World {
    network: Network,
    forms: Vec<Types>,
    handle: Handle,
    kept: Vec<Kept>,
    seen: Vec<Seen>,
    clients: [Client; 8],
    parts: Vec<(u64, VecDeque<Vec<u8>>)>,
    sync: Option<RangeSync>,
    sync_started: Option<Instant>,
    sync_done: Option<(u64, u64, f64)>,
    synced_blocks: u64,
    synced_bytes: u64,
    links_checked: u64,
    links_broken: u64,
    anchor_asked: Option<Instant>,
    anchor_avoid: Vec<u64>,
    finalized: ([u8; 32], u64),
    orphans: Vec<(u64, [u8; 32], [u8; 32], Vec<u8>)>,
    syncs: u64,
    loose: VecDeque<([u8; 32], Option<u64>, Vec<u8>)>,
    next_parent_ask: u64,
    next_sample_ask: u64,
    sample_sent: Vec<(u64, Instant, usize, &'static str)>,
    per_slot: Vec<(u64, [u32; KINDS])>,
    arrivals: [u64; KINDS],
    arrival_bytes: [u64; KINDS],
    block_delays: Vec<i64>,
    payload_delays: Vec<i64>,
    questions: [u64; 6],
    chunks_given: u64,
    unavailable: u64,
    blames: u64,
    gone: Vec<u64>,
    sync_open: Vec<(u64, String)>,
    sync_last: VecDeque<(u64, String)>,
    sync_asks: u64,
    sync_outcomes: [u64; 7],
    sampled: Vec<u64>,
    blocks_wanted: u64,
    started: Instant,
}

fn form(forms: &[Types], fork: Fork) -> &Types {
    let rank = fork.rank() as usize;
    &forms[if rank == 0 { 0 } else { rank - 1 }]
}

impl World {
    fn read_block(&self, fork: Fork, plain: &[u8]) -> Option<(u64, [u8; 32], [u8; 32])> {
        let types = form(&self.forms, fork);
        let spans = types.schema.fields(types.signed_block?, plain)?;
        let beacon = beacon::blocks::beacon_of_block(types, spans[0].of(plain))?;
        Some((beacon.slot, beacon.root, beacon.parent_root))
    }

    fn head(&self) -> Option<&Kept> {
        self.kept.last()
    }

    fn attach(&mut self, root: [u8; 32], column: Option<u64>, stored: Vec<u8>) {
        let Some(kept) = self.kept.iter_mut().rev().find(|kept| kept.root == root) else {
            if self.loose.len() >= MOST_LOOSE {
                self.loose.pop_front();
            }
            self.loose.push_back((root, column, stored));
            return;
        };
        match column {
            None => kept.envelope = Some(stored),
            Some(column) => {
                if let Err(at) = kept.columns.binary_search_by_key(&column, |held| held.0) {
                    kept.columns.insert(at, (column, stored));
                }
            }
        }
    }

    fn keep(&mut self, slot: u64, root: [u8; 32], digest: [u8; 4], plain: &[u8]) {
        self.kept.push(Kept { slot, root, block: wire::stored(digest, plain), envelope: None, columns: Vec::new() });
        let mut at = 0;
        while at < self.loose.len() {
            if self.loose[at].0 == root {
                if let Some((_, column, stored)) = self.loose.remove(at) {
                    self.attach(root, column, stored);
                }
            } else {
                at += 1;
            }
        }
        if self.kept.len() > MOST_KEPT {
            self.kept.remove(0);
        }
        self.say_status();
    }

    fn say_status(&mut self) {
        let (head, first) = match (self.kept.last(), self.kept.first()) {
            (Some(head), Some(first)) => (head, first),
            _ => return,
        };
        let held = self.kept.iter().any(|kept| kept.root == self.finalized.0);
        let standing = Standing {
            head_root: head.root,
            head_slot: head.slot,
            finalized_root: if held { self.finalized.0 } else { [0; 32] },
            finalized_epoch: if held { self.finalized.1 } else { 0 },
            earliest_slot: first.slot,
        };
        self.handle.send(Do::Status(standing));
    }

    fn majority(&self) -> Option<(Status, Vec<u64>)> {
        let statuses: Vec<(u64, Status)> = self.seen.iter().filter_map(|seen| seen.status.map(|status| (seen.conn, status))).collect();
        let mut best: Option<(usize, Status)> = None;
        for (_, status) in statuses.iter() {
            let same = statuses.iter().filter(|other| other.1.finalized_root == status.finalized_root && other.1.finalized_epoch == status.finalized_epoch).count();
            if best.is_none_or(|(count, top)| same > count || (same == count && status.head_slot > top.head_slot)) {
                best = Some((same, *status));
            }
        }
        let (_, chosen) = best?;
        let group = statuses.iter().filter(|one| one.1.finalized_root == chosen.finalized_root && one.1.finalized_epoch == chosen.finalized_epoch);
        let clock = self.network.slot_at(clock().wall_ms);
        let mut top = chosen;
        let mut conns = Vec::new();
        for (conn, status) in group {
            conns.push(*conn);
            if status.head_slot > top.head_slot && status.head_slot <= clock + 1 {
                top = *status;
            }
        }
        Some((top, conns))
    }

    fn begin(&mut self, out: &mut impl Write) {
        if self.sync.is_some() || self.sync_done.is_some() {
            return;
        }
        if self.anchor_asked.is_some_and(|asked| asked.elapsed().as_secs() < 20) {
            return;
        }
        let known = self.seen.iter().filter(|seen| seen.status.is_some()).count();
        if known < 6 && !(known >= 2 && self.started.elapsed().as_secs() > 45) {
            return;
        }
        let (top, group) = match self.majority() {
            Some(found) => found,
            None => return,
        };
        self.finalized = (top.finalized_root, top.finalized_epoch);
        let start = top.head_slot.saturating_sub(self.blocks_wanted + 16);
        writeln!(out, "Y\tanchor\task\t{start}\thead\t{}\tgroup\t{}\tof\t{known}\tfinalized\t{}\t{}", top.head_slot, group.len(), top.finalized_epoch, hex(&top.finalized_root)).unwrap();
        self.anchor_asked = Some(Instant::now());
        self.handle.send(Do::Ask { id: ANCHOR_ASK, asked: Asked::BlocksByRange { start, count: 16 }, preferred: group, avoid: self.anchor_avoid.clone(), budget: 32 << 20 });
    }

    fn on_anchor(&mut self, conn: u64, chunks: Vec<Chunk>, outcome: Outcome, out: &mut impl Write) {
        self.anchor_asked = None;
        let last = chunks.last().and_then(|chunk| {
            let fork = self.network.fork_of_digest(chunk.digest)?;
            Some((self.read_block(fork, &chunk.plain)?, chunk))
        });
        let ((slot, root, _), chunk) = match last {
            Some(found) => found,
            None => {
                writeln!(out, "Y\tanchor\tnone\t{outcome:?}\tconn\t{conn}").unwrap();
                self.anchor_avoid.push(conn);
                return;
            }
        };
        writeln!(out, "Y\tanchor\t{slot}\t{}\tfrom\t{conn}", hex(&root)).unwrap();
        self.keep(slot, root, chunk.digest, &chunk.plain);
        self.start_sync(root, slot);
    }

    fn start_sync(&mut self, root: [u8; 32], slot: u64) {
        self.syncs += 1;
        let mut sync = RangeSync::new(beaconnet::rangesync::Settings {
            network: self.network.clone(),
            anchor_root: root,
            anchor_slot: slot,
            columns: self.sampled.clone(),
            batch_slots: 32,
            most_waiting_bytes: beaconnet::rangesync::MOST_WAITING_BYTES,
            first_id: SYNC_ASKS * self.syncs,
        });
        let now = clock();
        for seen in self.seen.iter() {
            if let Some(status) = seen.status {
                sync.set_peer(seen.conn, status, now.mono_ms);
                sync.set_columns(seen.conn, seen.columns);
            }
        }
        self.sync = Some(sync);
        if self.sync_started.is_none() {
            self.sync_started = Some(Instant::now());
        }
    }

    fn take_segment(&mut self, segment: Segment, out: &mut impl Write) {
        let mut parent = self.head().map(|head| head.root).unwrap_or([0; 32]);
        for block in segment.blocks.iter() {
            self.links_checked += 1;
            if block.parent != parent {
                self.links_broken += 1;
            }
            parent = block.root;
        }
        let elapsed = self.sync_started.map(|started| started.elapsed().as_millis()).unwrap_or(0);
        writeln!(
            out,
            "G\t{}\t{}\t{}\tblocks\t{}\tcolumns\t{}\tenvelopes\t{}\tbytes\t{}\tfrom\t{:?}\t{:?}\t{:?}\tms\t{elapsed}",
            segment.serial,
            segment.start,
            segment.count,
            segment.blocks.len(),
            segment.columns.len(),
            segment.envelopes.len(),
            segment.bytes,
            segment.blocks_from,
            segment.columns_from,
            segment.envelopes_from
        )
        .unwrap();
        self.synced_blocks += segment.blocks.len() as u64;
        self.synced_bytes += segment.bytes as u64;
        for block in segment.blocks.iter() {
            self.kept.push(Kept { slot: block.slot, root: block.root, block: wire::stored(block.digest, &block.bytes), envelope: None, columns: Vec::new() });
        }
        for chunk in segment.columns.iter() {
            let found = self.network.fork_of_digest(chunk.digest).and_then(|fork| self.read_sidecar(fork, &chunk.plain));
            if let Some((column, root)) = found {
                if let Some(kept) = self.kept.iter_mut().rev().find(|kept| kept.root == root) {
                    kept.columns.push((column, wire::stored(chunk.digest, &chunk.plain)));
                }
            }
        }
        for chunk in segment.envelopes.iter() {
            let found = self.network.fork_of_digest(chunk.digest).and_then(|fork| self.read_envelope(fork, &chunk.plain));
            if let Some(root) = found {
                if let Some(kept) = self.kept.iter_mut().rev().find(|kept| kept.root == root) {
                    kept.envelope = Some(wire::stored(chunk.digest, &chunk.plain));
                }
            }
        }
        while self.kept.len() > MOST_KEPT {
            self.kept.remove(0);
        }
        for kept in self.kept.iter_mut() {
            kept.columns.sort_by_key(|column| column.0);
        }
        self.say_status();
    }

    fn read_sidecar(&self, fork: Fork, plain: &[u8]) -> Option<(u64, [u8; 32])> {
        let types = form(&self.forms, fork);
        let spans = types.schema.fields(types.column_sidecar, plain)?;
        let column = beacon::light::number(spans[0].of(plain));
        if fork.at_least(Fork::Gloas) {
            return Some((column, spans[4].of(plain).try_into().ok()?));
        }
        let signed = spans[4].of(plain);
        Some((column, types.schema.root(types.header, signed.get(0..112)?)?))
    }

    fn read_envelope(&self, fork: Fork, plain: &[u8]) -> Option<[u8; 32]> {
        let types = form(&self.forms, fork);
        let spans = types.schema.fields(types.signed_envelope?, plain)?;
        let envelope = spans[0].of(plain);
        let parts = types.schema.fields(types.envelope?, envelope)?;
        parts.get(3)?.of(envelope).try_into().ok()
    }

    fn describe(&self, chunk: &Chunk) -> String {
        let fork = self.network.fork_of_digest(chunk.digest);
        let block = fork.and_then(|fork| self.read_block(fork, &chunk.plain)).map(|read| read.0);
        let sidecar = fork.and_then(|fork| self.read_sidecar(fork, &chunk.plain)).map(|read| read.0);
        format!("digest {} {fork:?} bytes {} block slot {block:?} column {sidecar:?} starts {}", hex(&chunk.digest), chunk.plain.len(), hex(&chunk.plain[..chunk.plain.len().min(24)]))
    }

    fn drive(&mut self, out: &mut impl Write) {
        let now = clock();
        let (commands, segments, progress) = match &mut self.sync {
            Some(sync) => (sync.step(now), sync.take_segments(), sync.progress()),
            None => return,
        };
        for command in commands {
            match command {
                Command::Ask { id, asked, peer, budget } => {
                    self.sync_asks += 1;
                    let text = match &asked {
                        Asked::BlocksByRange { start, count } => format!("blocks\t{start}\t{count}"),
                        Asked::ColumnsByRange { start, count, columns } => format!("columns\t{start}\t{count}x{}", columns.len()),
                        Asked::EnvelopesByRange { start, count } => format!("envelopes\t{start}\t{count}"),
                        _ => String::new(),
                    };
                    writeln!(out, "A\task\t{}\t{peer}\t{text}\tbudget\t{budget}", id - SYNC_ASKS).unwrap();
                    self.sync_open.push((id, text));
                    self.handle.send(Do::Ask { id, asked, preferred: vec![peer], avoid: Vec::new(), budget });
                }
                Command::Cancel { id } => {
                    self.handle.send(Do::Cancel { id });
                }
                Command::Blame { conn, what } => {
                    self.blames += 1;
                    let agent = self.seen.iter().find(|seen| seen.conn == conn).map(|seen| seen.agent.clone()).unwrap_or_default();
                    writeln!(out, "Y\tblame\t{conn}\t{what}\t{agent}").unwrap();
                    for held in self.sync_last.iter().filter(|held| held.0 == conn) {
                        writeln!(out, "Y\tanswered\t{conn}\t{}", held.1).unwrap();
                    }
                    self.handle.send(Do::Blame { conn, what });
                }
            }
        }
        for segment in segments {
            let serial = segment.serial;
            self.take_segment(segment, out);
            if let Some(sync) = &mut self.sync {
                sync.judge(serial, Judgement::Good);
            }
        }
        if progress.done || progress.stuck {
            let seconds = self.sync_started.map(|started| started.elapsed().as_secs_f64()).unwrap_or(0.0);
            writeln!(out, "Y\tsync\t{}\t{progress:?}\tblocks\t{}\tbytes\t{}\tseconds\t{seconds:.1}", if progress.done { "done" } else { "stuck" }, self.synced_blocks, self.synced_bytes).unwrap();
            if self.sync_done.is_none() {
                self.sync_done = Some((self.synced_blocks, self.synced_bytes, seconds));
            }
            self.sync = None;
        }
    }

    fn give(&mut self, ticket: u64) {
        let at = match self.parts.iter().position(|part| part.0 == ticket) {
            Some(at) => at,
            None => return,
        };
        let rest = self.parts[at].1.len();
        let chunks: Vec<Vec<u8>> = self.parts[at].1.drain(..rest.min(PART)).collect();
        self.chunks_given += chunks.len() as u64;
        let last = rest <= PART;
        if last {
            self.parts.swap_remove(at);
        }
        self.handle.send(Do::Answer { ticket, reply: Reply::Chunks { chunks, last } });
    }

    fn on_question(&mut self, ticket: u64, conn: u64, asked: Asked, out: &mut impl Write) {
        let lane = match asked {
            Asked::BlocksByRange { .. } => 0,
            Asked::BlocksByRoot { .. } => 1,
            Asked::ColumnsByRange { .. } => 2,
            Asked::ColumnsByRoot { .. } => 3,
            Asked::EnvelopesByRange { .. } => 4,
            Asked::EnvelopesByRoot { .. } => 5,
        };
        self.questions[lane] += 1;
        if self.kept.len() < 2 || self.sync.is_some() {
            self.unavailable += 1;
            self.handle.send(Do::Answer { ticket, reply: Reply::Unavailable });
            return;
        }
        let earliest = self.kept.first().map_or(0, |kept| kept.slot);
        let below = match &asked {
            Asked::BlocksByRange { start, count } | Asked::EnvelopesByRange { start, count } | Asked::ColumnsByRange { start, count, .. } => start.saturating_add(*count) <= earliest,
            _ => false,
        };
        if below {
            self.unavailable += 1;
            writeln!(out, "W\t{}\t{conn}\tbelow what is held\t{asked:?}", self.started.elapsed().as_secs()).unwrap();
            self.handle.send(Do::Answer { ticket, reply: Reply::Unavailable });
            return;
        }
        let mut chunks: VecDeque<Vec<u8>> = VecDeque::new();
        let within = |kept: &Kept, start: u64, count: u64| kept.slot >= start && kept.slot - start < count;
        match &asked {
            Asked::BlocksByRange { start, count } => chunks.extend(self.kept.iter().filter(|kept| within(kept, *start, *count)).map(|kept| kept.block.clone())),
            Asked::BlocksByRoot { roots } => {
                for root in roots {
                    chunks.extend(self.kept.iter().find(|kept| kept.root == *root).map(|kept| kept.block.clone()));
                }
            }
            Asked::ColumnsByRange { start, count, columns } => {
                for kept in self.kept.iter().filter(|kept| within(kept, *start, *count)) {
                    chunks.extend(kept.columns.iter().filter(|column| columns.contains(&column.0)).map(|column| column.1.clone()));
                }
            }
            Asked::ColumnsByRoot { wanted } => {
                for (root, columns) in wanted {
                    if let Some(kept) = self.kept.iter().find(|kept| kept.root == *root) {
                        chunks.extend(kept.columns.iter().filter(|column| columns.contains(&column.0)).map(|column| column.1.clone()));
                    }
                }
            }
            Asked::EnvelopesByRange { start, count } => chunks.extend(self.kept.iter().filter(|kept| within(kept, *start, *count)).filter_map(|kept| kept.envelope.clone())),
            Asked::EnvelopesByRoot { roots } => {
                for root in roots {
                    chunks.extend(self.kept.iter().find(|kept| kept.root == *root).and_then(|kept| kept.envelope.clone()));
                }
            }
        }
        let text = match &asked {
            Asked::BlocksByRange { start, count } => format!("blocks\t{start}+{count}"),
            Asked::BlocksByRoot { roots } => format!("blocks by root\t{}", roots.len()),
            Asked::ColumnsByRange { start, count, columns } => format!("columns\t{start}+{count}x{}", columns.len()),
            Asked::ColumnsByRoot { wanted } => format!("columns by root\t{}x{}", wanted.len(), wanted.iter().map(|one| one.1.len()).sum::<usize>()),
            Asked::EnvelopesByRange { start, count } => format!("envelopes\t{start}+{count}"),
            Asked::EnvelopesByRoot { roots } => format!("envelopes by root\t{}", roots.len()),
        };
        let agent = self.seen.iter().find(|seen| seen.conn == conn).map(|seen| seen.agent.clone()).unwrap_or_default();
        let (first, last) = (self.kept.first().map_or(0, |kept| kept.slot), self.kept.last().map_or(0, |kept| kept.slot));
        writeln!(out, "W\t{}\t{conn}\t{text}\tgiven\t{}\thave\t{first}..{last}\t{agent}", self.started.elapsed().as_secs(), chunks.len()).unwrap();
        self.parts.push((ticket, chunks));
        self.give(ticket);
    }

    fn on_arrival(&mut self, conn: u64, kind: Kind, fork: Fork, bytes: &[u8]) {
        let now = clock();
        let slot_now = self.network.slot_at(now.wall_ms);
        let index = kind.index();
        self.arrivals[index] += 1;
        self.arrival_bytes[index] += bytes.len() as u64;
        if self.per_slot.last().is_none_or(|last| last.0 != slot_now) {
            self.per_slot.push((slot_now, [0; KINDS]));
        }
        if let Some(last) = self.per_slot.last_mut() {
            last.1[index] += 1;
        }
        let digest = self.network.digest_at(self.network.epoch_of(slot_now));
        if kind == Kind::Payload {
            self.payload_delays.push(now.wall_ms as i64 - self.network.slot_start_ms(slot_now) as i64);
            if let Some(root) = self.read_envelope(fork, bytes) {
                self.attach(root, None, wire::stored(digest, bytes));
            }
        }
        if let Kind::Column(_) = kind {
            if let Some((column, root)) = self.read_sidecar(fork, bytes) {
                self.attach(root, Some(column), wire::stored(digest, bytes));
            }
        }
        if kind != Kind::Block {
            return;
        }
        let (slot, root, parent) = match self.read_block(fork, bytes) {
            Some(found) => found,
            None => return,
        };
        self.block_delays.push(now.wall_ms as i64 - self.network.slot_start_ms(slot) as i64);
        if self.sync.is_some() || self.sync_done.is_none() {
            return;
        }
        let digest = self.network.digest_at(self.network.epoch_of(slot));
        let head = match self.head() {
            Some(head) => (head.slot, head.root),
            None => return,
        };
        if parent == head.1 {
            self.keep(slot, root, digest, bytes);
            self.adopt();
        } else if slot > head.0 + 16 || self.orphans.len() >= MOST_ORPHANS {
            self.orphans.clear();
            self.start_sync(head.1, head.0);
        } else if slot > head.0 && self.orphans.len() < MOST_ORPHANS && !self.orphans.iter().any(|orphan| orphan.1 == root) {
            self.orphans.push((slot, root, parent, bytes.to_vec()));
            self.next_parent_ask += 1;
            self.handle.send(Do::Ask { id: PARENT_ASKS + self.next_parent_ask, asked: Asked::BlocksByRoot { roots: vec![parent] }, preferred: vec![conn], avoid: Vec::new(), budget: 16 << 20 });
        }
    }

    fn adopt(&mut self) {
        loop {
            let head = match self.head() {
                Some(head) => head.root,
                None => return,
            };
            let at = match self.orphans.iter().position(|orphan| orphan.2 == head) {
                Some(at) => at,
                None => break,
            };
            let (slot, root, _, bytes) = self.orphans.swap_remove(at);
            let digest = self.network.digest_at(self.network.epoch_of(slot));
            self.keep(slot, root, digest, &bytes);
        }
        let head = self.head().map(|head| head.slot).unwrap_or(0);
        self.orphans.retain(|orphan| orphan.0 > head);
    }

    fn on_parent(&mut self, conn: u64, chunks: Vec<Chunk>, outcome: Outcome, out: &mut impl Write) {
        let mut linked = false;
        for chunk in chunks.iter() {
            let read = self.network.fork_of_digest(chunk.digest).and_then(|fork| self.read_block(fork, &chunk.plain));
            if let (Some((slot, root, parent)), Some(head)) = (read, self.head().map(|head| (head.root, head.slot))) {
                if parent == head.0 {
                    self.keep(slot, root, chunk.digest, &chunk.plain);
                    linked = true;
                } else if slot > head.1 && self.orphans.len() < MOST_ORPHANS && !self.orphans.iter().any(|orphan| orphan.1 == root) {
                    self.orphans.push((slot, root, parent, chunk.plain.clone()));
                    self.next_parent_ask += 1;
                    self.handle.send(Do::Ask { id: PARENT_ASKS + self.next_parent_ask, asked: Asked::BlocksByRoot { roots: vec![parent] }, preferred: vec![conn], avoid: Vec::new(), budget: 16 << 20 });
                }
            }
        }
        self.adopt();
        writeln!(out, "Q\tparent\t{outcome:?}\tchunks\t{}\tlinked\t{linked}", chunks.len()).unwrap();
    }

    fn sample(&mut self) {
        let head = match self.head() {
            Some(head) => (head.root, head.slot),
            None => return,
        };
        if self.sync_done.is_none() {
            return;
        }
        let gloas = self.network.fork_of_slot(head.1).at_least(Fork::Gloas);
        self.next_sample_ask += 1;
        let id = SAMPLE_ASKS + self.next_sample_ask;
        let asked = if self.next_sample_ask % 2 == 0 && gloas {
            self.sample_sent.push((id, Instant::now(), 1, "envelope"));
            Asked::EnvelopesByRoot { roots: vec![head.0] }
        } else {
            self.sample_sent.push((id, Instant::now(), self.sampled.len(), "columns"));
            Asked::ColumnsByRoot { wanted: vec![(head.0, self.sampled.clone())] }
        };
        self.handle.send(Do::Ask { id, asked, preferred: Vec::new(), avoid: Vec::new(), budget: 32 << 20 });
    }

    fn on_note(&mut self, note: Note, out: &mut impl Write) {
        let second = self.started.elapsed().as_secs();
        match note {
            Note::Connected { conn, outbound } => {
                self.seen_mut(conn);
                writeln!(out, "N\t{second}\tconnected\t{conn}\t{}", if outbound { "out" } else { "in" }).unwrap();
            }
            Note::Identified { conn, agent } => {
                let agent = String::from_utf8_lossy(&agent).to_string();
                writeln!(out, "N\t{second}\tagent\t{conn}\t{agent}").unwrap();
                if let Some(seen) = self.seen.iter_mut().find(|seen| seen.conn == conn) {
                    seen.agent = agent;
                }
            }
            Note::Closed { conn, reason, agent, lasted_ms } => {
                let agent = String::from_utf8_lossy(&agent).to_string();
                writeln!(out, "N\t{second}\tclosed\t{conn}\t{reason:?}\t{lasted_ms}\t{agent}").unwrap();
                let client = &mut self.clients[client_of(&agent)];
                client.met += 1;
                client.lasted_ms += lasted_ms;
                client.longest_ms = client.longest_ms.max(lasted_ms);
                let slot = match reason {
                    clnet::swarm::CloseReason::RemoteClosed => 0,
                    clnet::swarm::CloseReason::Unwanted | clnet::swarm::CloseReason::Full => 1,
                    clnet::swarm::CloseReason::Refused => 2,
                    clnet::swarm::CloseReason::Penalized | clnet::swarm::CloseReason::Stalled => 3,
                    _ => 4,
                };
                client.closes[slot] += 1;
                self.seen.retain(|seen| seen.conn != conn);
                self.gone.retain(|gone| *gone != conn);
            }
            Note::Goodbye { conn, code, agent } => {
                let agent = String::from_utf8_lossy(&agent).to_string();
                writeln!(out, "N\t{second}\tgoodbye\t{conn}\t{code}\t{agent}").unwrap();
                self.clients[client_of(&agent)].goodbyes[goodbye_slot(code)] += 1;
            }
            Note::BadPeer { conn, what } => writeln!(out, "N\t{second}\tbad\t{conn}\t{what}").unwrap(),
            Note::Parted { conn, code } => writeln!(out, "N\t{second}\tparted\t{conn}\t{code}").unwrap(),
        }
    }

    fn seen_mut(&mut self, conn: u64) -> &mut Seen {
        let at = match self.seen.iter().position(|seen| seen.conn == conn) {
            Some(at) => at,
            None => {
                self.seen.push(Seen { conn, agent: String::new(), since: Instant::now(), status: None, columns: 0 });
                self.seen.len() - 1
            }
        };
        &mut self.seen[at]
    }

    fn on_out(&mut self, one: Out, out: &mut impl Write) {
        match one {
            Out::Arrival { ticket, conn, kind, fork, bytes } => {
                self.handle.send(Do::Verdict { ticket, outcome: Validation::Ignore });
                self.on_arrival(conn, kind, fork, &bytes);
            }
            Out::Status { conn, status } => {
                self.seen_mut(conn).status = Some(status);
                if let Some(sync) = &mut self.sync {
                    sync.set_peer(conn, status, clock().mono_ms);
                }
            }
            Out::Custody { conn, groups, columns } => {
                let shared = self.sampled.iter().filter(|column| columns >> **column & 1 == 1).count();
                writeln!(out, "C\t{}\t{conn}\tgroups\t{groups}\tshared\t{shared}", self.started.elapsed().as_secs()).unwrap();
                self.seen_mut(conn).columns = columns;
                if let Some(sync) = &mut self.sync {
                    sync.set_columns(conn, columns);
                }
            }
            Out::Gone { conn } => {
                self.gone.push(conn);
                if let Some(sync) = &mut self.sync {
                    sync.drop_peer(conn);
                }
            }
            Out::Question { ticket, conn, asked } => self.on_question(ticket, conn, asked, out),
            Out::More { ticket } => self.give(ticket),
            Out::Dropped { ticket } => self.parts.retain(|part| part.0 != ticket),
            Out::Answered { id, conn, chunks, outcome } => {
                if id == ANCHOR_ASK {
                    self.on_anchor(conn, chunks, outcome, out);
                } else if id >= SYNC_ASKS {
                    let slot = match outcome {
                        Outcome::Complete => 0,
                        Outcome::Refused(_) => 1,
                        Outcome::Broken => 2,
                        Outcome::TimedOut => 3,
                        Outcome::OverBudget => 4,
                        Outcome::Cancelled => 5,
                        Outcome::NoPeer => 6,
                    };
                    self.sync_outcomes[slot] += 1;
                    let bytes: usize = chunks.iter().map(|chunk| chunk.plain.len()).sum();
                    let text = match self.sync_open.iter().position(|open| open.0 == id) {
                        Some(at) => self.sync_open.swap_remove(at).1,
                        None => String::new(),
                    };
                    let ends: Vec<String> = [chunks.first(), chunks.last()].iter().flatten().map(|chunk| self.describe(chunk)).collect();
                    if self.sync_last.len() >= 256 {
                        self.sync_last.pop_front();
                    }
                    self.sync_last.push_back((conn, format!("{}\t{text}\t{outcome:?}\tchunks\t{}\tfirst\t{}\tlast\t{}", id - SYNC_ASKS, chunks.len(), ends.first().cloned().unwrap_or_default(), ends.last().cloned().unwrap_or_default())));
                    writeln!(out, "A\tgot\t{}\t{conn}\t{outcome:?}\tchunks\t{}\tbytes\t{bytes}", id - SYNC_ASKS, chunks.len()).unwrap();
                    if let Some(sync) = &mut self.sync {
                        sync.answered(id, chunks, outcome, clock().mono_ms);
                    }
                } else if id >= SAMPLE_ASKS {
                    if let Some(at) = self.sample_sent.iter().position(|sent| sent.0 == id) {
                        let (_, since, wanted, what) = self.sample_sent.swap_remove(at);
                        writeln!(out, "Q\t{what}\t{outcome:?}\tchunks\t{}\tof\t{wanted}\tms\t{}\tconn\t{conn}", chunks.len(), since.elapsed().as_millis()).unwrap();
                    }
                } else {
                    self.on_parent(conn, chunks, outcome, out);
                }
            }
        }
    }
}

fn spread(values: &mut Vec<i64>) -> String {
    if values.is_empty() {
        return "none".to_string();
    }
    values.sort();
    let at = |part: usize| values[(values.len() - 1) * part / 100];
    format!("count {} p10 {} p50 {} p90 {} p99 {} max {}", values.len(), at(10), at(50), at(90), at(99), values[values.len() - 1])
}

pub fn run(run: Run, seed: [u8; 32]) {
    let now = clock();
    let slot = run.network.slot_at(now.wall_ms);
    let settings = Settings {
        network: run.network.clone(),
        bootnodes: run.bootnodes,
        target_peers: run.peers,
        discovery: true,
        custody_groups: run.custody,
        standing: Standing { head_root: [0; 32], head_slot: 0, finalized_root: [0; 32], finalized_epoch: 0, earliest_slot: slot },
        bounds: Bounds::USUAL,
    };
    let net = BeaconNet::new(settings, &seed, now).expect("node");
    let sampled = net.sampled().to_vec();
    let mut out = std::io::stdout().lock();
    writeln!(out, "I\tnode\t{}\tnets\t{:?}\tcolumns\t{:?}\tdigest\t{}\tslot\t{slot}", hex(net.node_id()), net.attestation_nets(), sampled, hex(&net.digest())).unwrap();
    let any = [0, 0, 0, 0];
    let handle = Handle::start(net, (any, run.port), Some((any, run.port)), 65_536, 256 << 20).expect("sockets");
    if !run.gossip {
        handle.send(Do::Gossip(false));
    }
    let forks = [Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu, Fork::Gloas];
    let mut world = World {
        forms: forks.iter().map(|fork| Types::new(run.network.preset, *fork)).collect(),
        network: run.network,
        handle,
        kept: Vec::new(),
        seen: Vec::new(),
        clients: [Client::default(); 8],
        parts: Vec::new(),
        sync: None,
        sync_started: None,
        sync_done: None,
        synced_blocks: 0,
        synced_bytes: 0,
        links_checked: 0,
        links_broken: 0,
        anchor_asked: None,
        anchor_avoid: Vec::new(),
        finalized: ([0; 32], 0),
        orphans: Vec::new(),
        syncs: 0,
        loose: VecDeque::new(),
        next_parent_ask: 0,
        next_sample_ask: 0,
        sample_sent: Vec::new(),
        per_slot: Vec::new(),
        arrivals: [0; KINDS],
        arrival_bytes: [0; KINDS],
        block_delays: Vec::new(),
        payload_delays: Vec::new(),
        questions: [0; 6],
        chunks_given: 0,
        unavailable: 0,
        blames: 0,
        gone: Vec::new(),
        sync_open: Vec::new(),
        sync_last: VecDeque::new(),
        sync_asks: 0,
        sync_outcomes: [0; 7],
        sampled,
        blocks_wanted: run.blocks,
        started: Instant::now(),
    };
    let mut said = 0;
    let mut sampled_at = 0;
    while world.started.elapsed().as_secs() < run.seconds {
        for one in world.handle.wait(4_096, 50) {
            world.on_out(one, &mut out);
        }
        for note in world.handle.take_notes() {
            world.on_note(note, &mut out);
        }
        if world.gone.len() > 64 {
            let stale: Vec<u64> = world.gone.drain(..32).collect();
            world.seen.retain(|seen| !stale.contains(&seen.conn));
        }
        world.begin(&mut out);
        world.drive(&mut out);
        let second = world.started.elapsed().as_secs();
        if second >= sampled_at + 60 {
            sampled_at = second;
            world.sample();
        }
        if second >= said {
            said = second + 10;
            if let Some(view) = world.handle.view() {
                writeln!(
                    out,
                    "S\t{second}\tpeers\t{}\theld\t{}\tunread\t{}\tdropped\t{}\thead\t{:?}\tkept\t{}\tarrivals\t{:?}\trejects\t{:?}\tunheld\t{}\tlate\t{}\tin\t{}\tout\t{}\tpruned\t{}\t{:?}",
                    view.peers,
                    view.held,
                    view.unread,
                    view.dropped,
                    world.head().map(|head| head.slot),
                    world.kept.len(),
                    view.tally.arrivals,
                    view.tally.size_rejects,
                    view.tally.unheld,
                    view.tally.late_verdicts,
                    view.tally.requests_in,
                    view.tally.chunks_out,
                    view.tally.pruned,
                    view.stats
                )
                .unwrap();
            }
            let covered = world.sampled.iter().filter(|column| world.seen.iter().any(|seen| seen.columns >> **column & 1 == 1)).count();
            let supers = world.seen.iter().filter(|seen| seen.columns == u128::MAX).count();
            writeln!(out, "Y\tcolumns\t{second}\tcovered\t{covered}\tof\t{}\tpeers with all\t{supers}\twith custody known\t{}", world.sampled.len(), world.seen.iter().filter(|seen| seen.columns != 0).count()).unwrap();
            if let Some(sync) = &world.sync {
                writeln!(out, "Y\tprogress\t{second}\t{:?}\tasks\t{}\toutcomes complete/refused/broken/timed out/over budget/cancelled/no peer\t{:?}", sync.progress(), world.sync_asks, world.sync_outcomes).unwrap();
            }
            out.flush().unwrap();
        }
    }
    world.handle.stop();
    for note in world.handle.take_notes() {
        world.on_note(note, &mut out);
    }
    let seconds = world.started.elapsed().as_secs();
    let gone = core::mem::take(&mut world.gone);
    world.seen.retain(|seen| !gone.contains(&seen.conn));
    for seen in world.seen.iter() {
        let lasted = seen.since.elapsed().as_millis() as u64;
        let client = &mut world.clients[client_of(&seen.agent)];
        client.met += 1;
        client.lasted_ms += lasted;
        client.longest_ms = client.longest_ms.max(lasted);
        writeln!(out, "Z\tkept to the end\t{}\t{lasted}\t{}", seen.conn, seen.agent).unwrap();
    }
    for (name, client) in CLIENTS.iter().zip(world.clients.iter()) {
        let mean = if client.met == 0 { 0 } else { client.lasted_ms / client.met / 1000 };
        writeln!(
            out,
            "Z\tclient\t{name}\tmet\t{}\tmean_s\t{mean}\tlongest_s\t{}\tgoodbyes 1/2/3/129/other\t{:?}\tcloses remote/unwanted/refused/penalized/other\t{:?}",
            client.met,
            client.longest_ms / 1000,
            client.goodbyes,
            client.closes
        )
        .unwrap();
    }
    let whole = world.per_slot.len().saturating_sub(2).max(1) as u64;
    for index in 0..KINDS {
        let inner: u64 = world.per_slot.iter().skip(1).take(whole as usize).map(|slot| slot.1[index] as u64).sum();
        writeln!(out, "Z\ttopic\t{}\ttotal\t{}\tbytes\t{}\tper_slot\t{:.1}", KIND_NAMES[index], world.arrivals[index], world.arrival_bytes[index], inner as f64 / whole as f64).unwrap();
    }
    writeln!(out, "Z\tblock ms after slot start\t{}", spread(&mut world.block_delays)).unwrap();
    writeln!(out, "Z\tpayload ms after slot start\t{}", spread(&mut world.payload_delays)).unwrap();
    writeln!(out, "Z\tquestions range/root blocks, columns, envelopes\t{:?}\tchunks\t{}\tunavailable\t{}", world.questions, world.chunks_given, world.unavailable).unwrap();
    writeln!(out, "Z\tlinks\tchecked\t{}\tbroken\t{}\tblames\t{}\tkept\t{}", world.links_checked, world.links_broken, world.blames, world.kept.len()).unwrap();
    match world.sync_done {
        Some((blocks, bytes, took)) => writeln!(out, "Z\trange sync\tblocks\t{blocks}\tbytes\t{bytes}\tseconds\t{took:.1}\tblocks_per_s\t{:.1}\tmb_per_s\t{:.2}", blocks as f64 / took.max(0.001), bytes as f64 / 1e6 / took.max(0.001)).unwrap(),
        None => writeln!(out, "Z\trange sync\tnot finished\tblocks\t{}", world.synced_blocks).unwrap(),
    }
    if let Some(view) = world.handle.view() {
        writeln!(out, "Z\ttally\t{:?}", view.tally).unwrap();
    }
    writeln!(out, "I\tdone\t{seconds}").unwrap();
}
