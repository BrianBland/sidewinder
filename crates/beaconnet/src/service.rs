use std::collections::VecDeque;

use beaconwire::wire::Asked;
use clnet::reactor::clock;
use clnet::reactor::Wires;
use clnet::swarm;
use gossipsub::Validation;
use keyops::KeyOps;

use crate::kinds::Kind;
use crate::node::BeaconNetOf;
use crate::node::Note;
use crate::node::Out;
use crate::node::Reply;
use crate::node::Standing;
use crate::node::Tally;

pub const MOST_COMMANDS: usize = 65_536;
const MOST_NOTES: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Do {
    Verdict { ticket: u64, outcome: Validation },
    Status(Standing),
    Answer { ticket: u64, reply: Reply },
    Ask { id: u64, asked: Asked, preferred: Vec<u64>, avoid: Vec<u64>, budget: usize },
    Cancel { id: u64 },
    Publish { kind: Kind, bytes: Vec<u8> },
    Groups(u64),
    Gossip(bool),
    Blame { conn: u64, what: &'static str },
    Part { conn: u64, code: u64 },
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    pub peers: usize,
    pub held: usize,
    pub held_bytes: usize,
    pub serving: usize,
    pub unread: usize,
    pub dropped: u64,
    pub tally: Tally,
    pub stats: swarm::Stats,
    pub tcp_port: u16,
    pub udp_port: u16,
}

pub struct Outbox {
    queue: VecDeque<Out>,
    bytes: usize,
    dropped: u64,
    notes: Vec<Note>,
    view: Option<View>,
    stopped: bool,
    most_unread: usize,
    most_unread_bytes: usize,
}

fn weight(out: &Out) -> usize {
    match out {
        Out::Arrival { bytes, .. } => bytes.len(),
        _ => 0,
    }
}

pub fn apply<K: KeyOps>(net: &mut BeaconNetOf<K>, command: Do) -> bool {
    let now = clock();
    match command {
        Do::Verdict { ticket, outcome } => net.verdict(ticket, outcome, now),
        Do::Status(standing) => net.set_status(standing),
        Do::Answer { ticket, reply } => net.answer(ticket, reply, now),
        Do::Ask { id, asked, preferred, avoid, budget } => {
            net.ask(id, asked, preferred.as_slice(), avoid.as_slice(), budget, now);
        }
        Do::Cancel { id } => net.cancel(id, now),
        Do::Publish { kind, bytes } => {
            net.publish(kind, bytes.as_slice(), now);
        }
        Do::Groups(groups) => net.set_groups(groups, now),
        Do::Gossip(on) => net.set_gossip(on, now),
        Do::Blame { conn, what } => net.blame(conn, what, now),
        Do::Part { conn, code } => net.part(conn, code, now),
        Do::Stop => {
            net.farewell(now);
            return false;
        }
    }
    true
}

impl Outbox {
    pub fn new(most_unread: usize, most_unread_bytes: usize) -> Outbox {
        Outbox { queue: VecDeque::new(), bytes: 0, dropped: 0, notes: Vec::new(), view: None, stopped: false, most_unread: most_unread, most_unread_bytes: most_unread_bytes }
    }

    pub fn take_in<K: KeyOps>(&mut self, wires: &mut Wires<BeaconNetOf<K>>, stopped: bool) -> bool {
        let outs = wires.node_mut().take_outs();
        let mut notes = wires.node_mut().take_notes();
        let fresh = !outs.is_empty() || stopped;
        let mut outs = outs;
        let mut index: usize = 0;
        while index < outs.len() {
            let out = core::mem::replace(&mut outs[index], Out::More { ticket: 0 });
            index += 1;
            let size = weight(&out);
            let full = self.queue.len() >= self.most_unread || self.bytes.saturating_add(size) > self.most_unread_bytes;
            if size > 0 && full {
                self.dropped = self.dropped.wrapping_add(1);
                continue;
            }
            self.bytes = self.bytes.saturating_add(size);
            self.queue.push_back(out);
        }
        if self.notes.len().saturating_add(notes.len()) <= MOST_NOTES {
            self.notes.append(&mut notes);
        }
        let node = wires.node();
        self.view = Some(View {
            peers: node.friend_count(),
            held: node.held_count(),
            held_bytes: node.held_bytes(),
            serving: node.serving_count(),
            unread: self.queue.len(),
            dropped: self.dropped,
            tally: node.tally,
            stats: node.net_stats(),
            tcp_port: wires.tcp_port().unwrap_or(0),
            udp_port: wires.udp_port().unwrap_or(0),
        });
        self.stopped = stopped;
        fresh
    }

    pub fn drain(&mut self, most: usize, into: &mut Vec<Out>) {
        while into.len() < most {
            match self.queue.pop_front() {
                Some(out) => {
                    self.bytes = self.bytes.saturating_sub(weight(&out));
                    into.push(out);
                }
                None => return,
            }
        }
    }

    pub fn take_notes(&mut self) -> Vec<Note> {
        core::mem::take(&mut self.notes)
    }

    pub fn view(&self) -> Option<View> {
        self.view
    }

    pub fn is_waiting(&self) -> bool {
        self.queue.is_empty() && !self.stopped
    }
}
