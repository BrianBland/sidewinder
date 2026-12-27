use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use beacon::config::Fork;
use beacon::Network;
use beaconchain::gossip::Kind as Topic;
use beaconchain::{Head, Root};
use beaconnet::kinds::Kind;
use beaconnet::node::{BeaconNet, Bounds, Note, Out, Outcome, Reply, Settings, Standing};
use beaconnet::rangesync::{self, Command, Judgement, RangeSync};
use beaconnet::subnets;
use beaconwire::wire::{Asked, Chunk};
use clnet::reactor::{clock, Wires};
use clnet::swarm::Machine;
use discv5::Enr;
use gossiprules::verdict::Kind as Ruling;
use gossipsub::Validation;
use keyed::HashMap;

use crate::beacon_view::{Guest, Hub, NetFacts, Said, LOCAL};
use crate::beacon_chain::{Event, Gate, Shut, Word};
use crate::beacon_checks::Heard;
use crate::beacon_serve::Errand;
use crate::run::hex;

const PATIENCE_MS: i32 = 100;
const BLOCK_BYTES: usize = 16 << 20;
const COLUMN_BYTES: usize = 1 << 20;
const RANGE_IDS: u64 = 1 << 40;
const SERIAL_BITS: u32 = 40;
const SLOTS_BEHIND: u64 = 6;
const MOST_UNJUDGED: usize = 24_576;
const MOST_UNJUDGED_BYTES: usize = 48 << 20;
const MOST_TRIES: usize = 4;
const REPORT_EVERY: Duration = Duration::from_secs(30);
const SHOW_EVERY: Duration = Duration::from_secs(1);
const SLOW_ANSWER: Duration = Duration::from_millis(1_500);
const OLD_STATUS_MS: u64 = 12_000;
const IDLE_RANGE: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct Bell(Arc<i32>);

impl Bell {
    pub fn new() -> Result<Bell, String> {
        sys::file::eventfd2(0, sys::numbers::EFD_CLOEXEC | sys::numbers::EFD_NONBLOCK).map(|fd| Bell(Arc::new(fd))).map_err(|error| format!("{error:?}"))
    }

    pub fn ring(&self) {
        let _ = sys::file::write(*self.0, &1u64.to_ne_bytes());
    }
}

pub struct Plan {
    pub network: Network,
    pub bootnodes: Vec<Enr>,
    pub port: u16,
    pub peers: usize,
    pub seed: [u8; 32],
    pub hub: Option<Arc<Hub>>,
    pub statics: Vec<([u8; 4], u16)>,
}

#[derive(Clone, PartialEq, Eq)]
enum Want {
    Block,
    Payload,
    Columns(Vec<u64>),
}

struct Open {
    root: Root,
    want: Want,
    avoid: Vec<u64>,
    tried: usize,
    since: Instant,
    conn: Option<u64>,
    doubled: bool,
}

impl Open {
    fn first(root: Root, want: Want) -> Open {
        Open::new(root, want, Vec::new(), 0)
    }

    fn new(root: Root, want: Want, avoid: Vec<u64>, tried: usize) -> Open {
        Open { root, want, avoid, tried, since: Instant::now(), conn: None, doubled: false }
    }

    fn elsewhere(&self) -> Open {
        let mut avoid = self.avoid.clone();
        avoid.extend(self.conn);
        Open::new(self.root, self.want.clone(), avoid, self.tried + 1)
    }

    fn asked(&self) -> Asked {
        match &self.want {
            Want::Block => Asked::BlocksByRoot { roots: vec![self.root] },
            Want::Payload => Asked::EnvelopesByRoot { roots: vec![self.root] },
            Want::Columns(columns) => Asked::ColumnsByRoot { wanted: vec![(self.root, columns.clone())] },
        }
    }
}

fn shared_out(columns: &[u64], peers: &[(u64, u128)]) -> Vec<(Option<u64>, Vec<u64>)> {
    let has = |held: u128, column: u64| column < 128 && held >> column & 1 != 0;
    let mut left = columns.to_vec();
    let mut out = Vec::new();
    while !left.is_empty() {
        let covers = |held: u128| left.iter().filter(|column| has(held, **column)).count();
        let Some(best) = peers.iter().filter(|(_, held)| covers(*held) > 0).max_by_key(|(_, held)| covers(*held)) else { break };
        let (taken, rest): (Vec<u64>, Vec<u64>) = left.iter().partition(|column| has(best.1, **column));
        out.push((Some(best.0), taken));
        left = rest;
    }
    if !left.is_empty() {
        out.push((None, left));
    }
    out
}

pub struct Net {
    wires: Wires<BeaconNet>,
    network: Network,
    range: Option<RangeSync>,
    moved: (Instant, u64),
    peers: Vec<(u64, Option<beaconwire::wire::Status>, u128)>,
    words: Receiver<Word>,
    events: Gate,
    errands: Sender<Errand>,
    open: HashMap<u64, Open>,
    next_id: u64,
    ranges: u64,
    head: Option<Head>,
    told: Instant,
    again: VecDeque<(Instant, Open)>,
    rotated: usize,
    unjudged: (usize, usize),
    judging: HashMap<u64, usize>,
    stuck: bool,
    hub: Option<Arc<Hub>>,
    shown: Instant,
}

pub struct Running {
    stopping: Arc<AtomicBool>,
    bell: Bell,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    pub fn stop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        self.bell.ring();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub fn topic_of(kind: Kind) -> Topic {
    match kind {
        Kind::Block => Topic::Block,
        Kind::Aggregate => Topic::Aggregate,
        Kind::Attestation(subnet) => Topic::Attestation(u64::from(subnet)),
        Kind::Exit => Topic::Exit,
        Kind::ProposerSlashing => Topic::ProposerSlashing,
        Kind::AttesterSlashing => Topic::AttesterSlashing,
        Kind::BlsChange => Topic::BlsChange,
        Kind::Contribution => Topic::Contribution,
        Kind::Column(subnet) => Topic::Column(u64::from(subnet)),
        Kind::Payload => Topic::Payload,
        Kind::PayloadAttestation => Topic::PayloadAttestation,
        Kind::Preferences => Topic::Preferences,
        Kind::Bid => Topic::Bid,
    }
}

fn validation(ruling: Ruling) -> Validation {
    match ruling {
        Ruling::Accept => Validation::Accept,
        Ruling::Reject => Validation::Reject,
        Ruling::Ignore => Validation::Ignore,
    }
}

fn standing_of(head: Option<&Head>, earliest: u64) -> Standing {
    head.map_or(Standing { head_root: [0; 32], head_slot: 0, finalized_root: [0; 32], finalized_epoch: 0, earliest_slot: earliest }, |head| Standing {
        head_root: head.node.root,
        head_slot: head.slot,
        finalized_root: head.finalized.root,
        finalized_epoch: head.finalized.epoch,
        earliest_slot: earliest,
    })
}

fn question_of(asked: &Asked) -> String {
    match asked {
        Asked::BlocksByRange { start, count } => format!("blocks from={start} count={count}"),
        Asked::EnvelopesByRange { start, count } => format!("envelopes from={start} count={count}"),
        Asked::ColumnsByRange { start, count, columns } => format!("columns from={start} count={count} of={}", columns.len()),
        Asked::BlocksByRoot { roots } => format!("blocks roots={}", roots.len()),
        Asked::EnvelopesByRoot { roots } => format!("envelopes roots={}", roots.len()),
        Asked::ColumnsByRoot { wanted } => format!("columns roots={}", wanted.len()),
    }
}

fn line_of(note: &Note) -> Option<String> {
    let name = |agent: &[u8]| String::from_utf8_lossy(agent).chars().filter(|letter| !letter.is_control()).take(48).collect::<String>();
    match note {
        Note::Identified { conn, agent } => Some(format!("P\tbeacon\t{conn}\t{}", name(agent))),
        Note::Goodbye { conn, code, agent } => Some(format!("P\tbeacon\t{conn}\tgoodbye={code}\t{}", name(agent))),
        Note::BadPeer { conn, what } => Some(format!("P\tbeacon\t{conn}\tfault={what}")),
        _ => None,
    }
}

impl Net {
    pub fn new(plan: Plan, head: &Head, earliest: u64, words: Receiver<Word>, events: Gate, errands: Sender<Errand>, bell: &Bell) -> Result<Net, String> {
        let settings = Settings {
            network: plan.network.clone(),
            bootnodes: plan.bootnodes,
            target_peers: plan.peers,
            discovery: true,
            custody_groups: 0,
            standing: standing_of(Some(head), earliest),
            bounds: Bounds::USUAL,
        };
        let mut node = BeaconNet::new(settings, &plan.seed, clock()).ok_or("the beacon network cannot start with that key")?;
        for (ip, port) in plan.statics {
            node.swarm().add_static_peer(None, ip, port);
        }
        let any = [0; 4];
        let mut wires = Wires::new(node, (any, plan.port), Some((any, plan.port))).map_err(|error| format!("beacon port {}: {:?}", plan.port, error))?;
        wires.set_waker(*bell.0);
        Ok(Net { wires, network: plan.network, range: None, moved: (Instant::now(), 0), peers: Vec::new(), words, events, errands, open: HashMap::default(), next_id: 1, ranges: 0, head: Some(*head), told: Instant::now(), again: VecDeque::new(), rotated: 0, unjudged: (0, 0), judging: HashMap::default(), stuck: false, hub: plan.hub, shown: Instant::now() })
    }

    pub fn sampled(&self) -> Vec<u64> {
        self.wires.node().sampled().to_vec()
    }

    pub fn custody(&self) -> Vec<u64> {
        let node = self.wires.node();
        subnets::custody_columns(node.node_id(), node.custody_groups())
    }

    pub fn start(mut self, bell: Bell) -> Result<Running, String> {
        let stopping = Arc::new(AtomicBool::new(false));
        let told = Arc::clone(&stopping);
        let work = move || {
            while !told.load(Ordering::Acquire) {
                if self.turn().is_err() {
                    break;
                }
            }
            self.wires.node_mut().farewell(clock());
            self.wires.run_once(0);
            self.wires.shutdown();
        };
        let thread = std::thread::Builder::new().name(String::from("beacon-net")).spawn(work).map_err(|error| error.to_string())?;
        Ok(Running { stopping, bell, thread: Some(thread) })
    }

    fn turn(&mut self) -> Result<(), ()> {
        self.orders();
        self.ranging();
        self.wires.run_once(PATIENCE_MS);
        for out in self.wires.node_mut().take_outs() {
            self.take(out)?;
        }
        for note in self.wires.node_mut().take_notes() {
            if let Some(line) = line_of(&note) {
                say!("{line}");
            }
        }
        while self.again.front().is_some_and(|(when, _)| *when <= Instant::now()) {
            if let Some((_, open)) = self.again.pop_front() {
                self.ask(open);
            }
        }
        self.ask_a_second();
        if self.told.elapsed() >= REPORT_EVERY {
            self.report();
        }
        if self.hub.is_some() && self.shown.elapsed() >= SHOW_EVERY {
            self.show();
        }
        Ok(())
    }

    fn show(&mut self) {
        self.shown = Instant::now();
        let Some(hub) = &self.hub else { return };
        let node = self.wires.node();
        let text = |record: &Enr| {
            let mut out = Vec::new();
            record.to_text(&mut out);
            out
        };
        let name = |peer: &multiaddr::PeerId| {
            let mut out = Vec::new();
            peer.to_base58(&mut out);
            out
        };
        let (record, metadata) = (node.local_record(), node.metadata());
        let guests = node.seen().iter().map(|seen| Guest { peer_id: name(&seen.peer), enr: seen.record.as_ref().map(text), ip: seen.ip, port: seen.port, outbound: seen.outbound, established: seen.established }).collect();
        hub.show_net(NetFacts {
            peer_id: name(&node.local_peer()),
            enr: text(record),
            tcp: record.ip4().zip(record.tcp4()),
            udp: record.ip4().zip(record.udp4()),
            seq: metadata.seq,
            attnets: metadata.attnets,
            syncnets: metadata.syncnets,
            custody: metadata.custody,
            guests,
        });
    }

    fn report(&mut self) {
        self.told = Instant::now();
        let node = self.wires.node();
        let tally = &node.tally;
        let arrived = |kind: Kind| tally.arrivals.get(kind.index()).copied().unwrap_or(0);
        crate::beacon_metrics::network(node.friend_count(), tally);
        say!(
            "N\tbeacon\tpeers={}\theld={}\tblocks={}\tvotes={}\tcolumns={}\tlate={}\tasks={}\tfailed={}\tquestions={}\tbytes_out={}",
            node.friend_count(),
            node.held_count(),
            arrived(Kind::Block),
            arrived(Kind::Aggregate) + arrived(Kind::Attestation(0)),
            arrived(Kind::Column(0)),
            tally.late_verdicts,
            tally.asks,
            tally.asks_failed,
            tally.questions.iter().sum::<u64>(),
            tally.bytes_out
        );
        if let Some(range) = &self.range {
            say!("N\trange\t{:?}", range.progress());
        }
    }

    fn ask(&mut self, open: Open) {
        let Want::Columns(columns) = &open.want else { return self.ask_one(open, None) };
        self.rotated = self.rotated.wrapping_add(1);
        let mut holders: Vec<(u64, u128)> = self.peers.iter().filter(|(conn, status, _)| status.is_some() && !open.avoid.contains(conn)).map(|(conn, _, held)| (*conn, *held)).collect();
        if let Some(first) = self.rotated.checked_rem(holders.len()) {
            let turned = holders.iter().chain(&holders).skip(first).take(holders.len()).copied().collect();
            holders = turned;
        }
        for (peer, columns) in shared_out(columns, &holders) {
            self.ask_one(Open::new(open.root, Want::Columns(columns), open.avoid.clone(), open.tried), peer);
        }
    }

    fn ask_one(&mut self, mut open: Open, peer: Option<u64>) {
        let id = self.next_id;
        self.next_id += 1;
        let asked = open.asked();
        let budget = if let Want::Columns(columns) = &open.want { COLUMN_BYTES * columns.len().max(1) } else { BLOCK_BYTES };
        open.conn = self.wires.node_mut().ask(id, asked, peer.as_slice(), &open.avoid, budget, clock());
        self.open.insert(id, open);
    }

    fn ask_a_second(&mut self) {
        let mut more = Vec::new();
        for open in self.open.values_mut().filter(|open| open.conn.is_some() && !open.doubled && open.tried + 1 < MOST_TRIES && open.since.elapsed() >= SLOW_ANSWER) {
            open.doubled = true;
            more.push(open.elsewhere());
        }
        for open in more {
            self.ask(open);
        }
    }

    fn is_answered(&mut self, root: &Root, want: &Want) {
        let late: Vec<u64> = self.open.iter().filter(|(_, open)| open.root == *root && open.want == *want).map(|(id, _)| *id).collect();
        for id in late {
            self.open.remove(&id);
            self.wires.node_mut().cancel(id, clock());
        }
        self.again.retain(|(_, open)| open.root != *root || open.want != *want);
    }

    fn orders(&mut self) {
        let mut verdicts = 0;
        while let Ok(word) = self.words.try_recv() {
            match word {
                Word::Verdict(ticket, ruling) if ticket >= LOCAL => {
                    let said = match ruling {
                        Ruling::Accept => Said::Accepted,
                        Ruling::Ignore => Said::Ignored,
                        Ruling::Reject => Said::Rejected,
                    };
                    if let Some((kind, bytes)) = self.hub.as_ref().and_then(|hub| hub.judged(ticket, said)) {
                        let peers = self.wires.node_mut().publish(kind, &bytes, clock());
                        say!("I\tbeacon_api\tpublished\t{}\tpeers={peers}", String::from_utf8_lossy(&kind.name()));
                    }
                }
                Word::Verdict(ticket, ruling) => {
                    if let Some(bytes) = self.judging.remove(&ticket) {
                        self.unjudged = (self.unjudged.0 - 1, self.unjudged.1 - bytes);
                    }
                    self.wires.node_mut().verdict(ticket, validation(ruling), clock());
                    verdicts += 1;
                }
                Word::Ask(root) => self.ask(Open::first(root, Want::Block)),
                Word::AskPayload(root) => self.ask(Open::first(root, Want::Payload)),
                Word::AskColumns(root, columns) => self.ask(Open::first(root, Want::Columns(columns))),
                Word::Head(head, earliest) => {
                    self.wires.node_mut().set_status(standing_of(Some(&head), earliest));
                    self.head = Some(head);
                }
                Word::Judged(serial, judgement) => {
                    let own = self.ranges << SERIAL_BITS;
                    if let Some(range) = self.range.as_mut().filter(|_| serial >> SERIAL_BITS == own >> SERIAL_BITS) {
                        let next = range.judge(serial - own, judgement);
                        if judgement != Judgement::Good {
                            self.stuck = true;
                            let _ = self.events.send(Event::SegmentsFrom(own + next));
                        }
                    }
                }
                Word::Reply(ticket, reply) => self.wires.node_mut().answer(ticket, reply, clock()),
                Word::Refused(_) => {}
                Word::Blame(conn, what) => self.wires.node_mut().blame(conn, what, clock()),
            }
        }
        if verdicts > 0 {
            self.wires.node_mut().flush();
        }
    }

    fn ranging(&mut self) {
        let Some(head) = self.head else { return };
        let now = clock();
        let slot = self.network.slot_at(now.wall_ms);
        if self.range.is_none() && head.slot + SLOTS_BEHIND < slot && !self.events.segments_wait() {
            let again = std::mem::take(&mut self.stuck);
            let base = if again { (head.finalized.root, head.finalized.epoch * self.network.preset.slots_per_epoch) } else { (head.node.root, head.slot) };
            say!("I\trange\tfrom={}\t0x{}\tbehind={}", base.1, hex(&base.0), slot - head.slot);
            let mut range = RangeSync::new(rangesync::Settings {
                network: self.network.clone(),
                anchor_root: base.0,
                anchor_slot: base.1,
                columns: self.sampled(),
                batch_slots: rangesync::BATCH_SLOTS,
                most_waiting_bytes: rangesync::MOST_WAITING_BYTES,
                first_id: RANGE_IDS * (self.ranges + 1),
            });
            if again {
                range.anchor_is_final();
            }
            for (conn, status, columns) in &self.peers {
                if let Some(status) = status {
                    range.set_peer(*conn, *status, now.mono_ms);
                }
                range.set_columns(*conn, *columns);
            }
            self.range = Some(range);
            self.moved = (Instant::now(), 0);
            self.ranges += 1;
            let _ = self.events.send(Event::SegmentsFrom(self.ranges << SERIAL_BITS));
        }
        let Some(range) = &mut self.range else { return };
        for command in range.step(now) {
            let node = self.wires.node_mut();
            match command {
                Command::Ask { id, asked, peer, budget } => {
                    let _ = node.ask(id, asked, &[peer], &[], budget, now);
                }
                Command::Cancel { id } => node.cancel(id, now),
                Command::Blame { conn, what } => node.blame(conn, what, now),
            }
        }
        for mut segment in range.take_segments() {
            segment.serial += self.ranges << SERIAL_BITS;
            let _ = self.events.send(Event::Segment(Box::new(segment)));
        }
        let progress = range.progress();
        if progress.open_asks != 0 || progress.waiting_bytes != 0 || progress.confirmed_slot != self.moved.1 {
            self.moved = (Instant::now(), progress.confirmed_slot);
        }
        let behind = head.slot + SLOTS_BEHIND < slot;
        let idle = self.moved.0.elapsed() >= IDLE_RANGE;
        if progress.stuck || idle || (progress.done && !behind) {
            say!("I\trange\t{}\tslot={}", if progress.stuck { "stuck" } else if progress.done { "done" } else { "nobody" }, progress.confirmed_slot);
            self.stuck = progress.stuck;
            self.range = None;
        }
        if behind && (progress.done || idle) {
            self.wires.node_mut().ask_status(OLD_STATUS_MS, now);
        }
    }

    fn take(&mut self, out: Out) -> Result<(), ()> {
        let now = clock();
        let event = match out {
            Out::Arrival { ticket, conn: _, kind, fork: _, bytes } if self.is_full(kind, bytes.len()) => {
                self.wires.node_mut().verdict(ticket, Validation::Ignore, now);
                return Ok(());
            }
            Out::Arrival { ticket, conn: _, kind, fork, bytes } => Event::Heard(Heard { ticket, kind: topic_of(kind), gloas: fork.at_least(Fork::Gloas), bytes }),
            Out::Answered { id, conn, chunks, outcome } => {
                if let Some(range) = self.range.as_mut().filter(|range| range.owns(id)) {
                    range.answered(id, chunks, outcome, now.mono_ms);
                    return Ok(());
                }
                return self.answered(id, conn, chunks, outcome);
            }
            Out::Question { ticket, conn, asked } => {
                say!("P\tbeacon\t{conn}\tasks\t{}\t{ticket}", question_of(&asked));
                return match self.events.send(Event::Question(ticket, asked)) {
                    Ok(()) => Ok(()),
                    Err(Shut::Full) => {
                        self.wires.node_mut().answer(ticket, Reply::Unavailable, now);
                        Ok(())
                    }
                    Err(Shut::Gone) => Err(()),
                };
            }
            Out::More { ticket } => return self.errands.send(Errand::More(ticket)).map_err(|_| ()),
            Out::Dropped { ticket } => Event::Dropped(ticket),
            Out::Status { conn, status } => {
                self.learn(conn, Some(status), None);
                if let Some(range) = &mut self.range {
                    range.set_peer(conn, status, now.mono_ms);
                }
                return Ok(());
            }
            Out::Custody { conn, groups: _, columns } => {
                self.learn(conn, None, Some(columns));
                if let Some(range) = &mut self.range {
                    range.set_columns(conn, columns);
                }
                return Ok(());
            }
            Out::Gone { conn } => {
                self.peers.retain(|peer| peer.0 != conn);
                if let Some(range) = &mut self.range {
                    range.drop_peer(conn);
                }
                return Ok(());
            }
        };
        if let Event::Heard(heard) = &event {
            self.unjudged = (self.unjudged.0 + 1, self.unjudged.1 + heard.bytes.len());
            self.judging.insert(heard.ticket, heard.bytes.len());
        }
        self.events.send(event).map_err(|_| ())
    }

    fn is_full(&self, kind: Kind, bytes: usize) -> bool {
        let share = if let Kind::Block | Kind::Payload | Kind::Column(_) = kind { 2 } else { 1 };
        self.unjudged.0 >= MOST_UNJUDGED * share || self.unjudged.1 + bytes > MOST_UNJUDGED_BYTES * share
    }

    fn learn(&mut self, conn: u64, status: Option<beaconwire::wire::Status>, columns: Option<u128>) {
        match self.peers.iter_mut().find(|peer| peer.0 == conn) {
            Some(peer) => *peer = (conn, status.or(peer.1), columns.unwrap_or(peer.2)),
            None => self.peers.push((conn, status, columns.unwrap_or(0))),
        }
    }

    fn answered(&mut self, id: u64, conn: u64, chunks: Vec<Chunk>, outcome: Outcome) -> Result<(), ()> {
        let Some(mut open) = self.open.remove(&id) else { return Ok(()) };
        let root = open.root;
        let mut missing = chunks.is_empty() || outcome == Outcome::Broken;
        let mut full = false;
        for chunk in chunks {
            let bytes = chunk.plain;
            let index = bytes.first_chunk().map_or(u64::MAX, |index| u64::from_le_bytes(*index));
            let event = match &open.want {
                Want::Block => Event::AskedBlock { conn, root, bytes },
                Want::Payload => Event::Envelope { conn, root, bytes },
                Want::Columns(_) => Event::Sidecar { conn, root, bytes },
            };
            match self.events.send(event) {
                Ok(()) => {
                    if let Want::Columns(columns) = &mut open.want {
                        columns.retain(|column| *column != index);
                    }
                }
                Err(Shut::Full) => {
                    full = true;
                    break;
                }
                Err(Shut::Gone) => return Err(()),
            }
        }
        if let Want::Columns(columns) = &open.want {
            missing = !columns.is_empty();
        }
        if !missing && !full {
            self.is_answered(&root, &open.want);
        } else if !open.doubled {
            open.tried += 1;
            if !full {
                open.avoid.push(conn);
            }
            if open.tried < MOST_TRIES {
                self.again.push_back((Instant::now() + Duration::from_millis(150), open));
            }
        }
        Ok(())
    }
}
