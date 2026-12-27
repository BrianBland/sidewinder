use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

use beaconwire::wire::Asked;
use clnet::reactor::clock;
use clnet::reactor::Wires;
use clnet::swarm;
use gossipsub::Validation;
use sys::numbers::EFD_CLOEXEC;
use sys::numbers::EFD_NONBLOCK;
use sys::Errno;

use crate::kinds::Kind;
use crate::node::BeaconNet;
use crate::node::Note;
use crate::node::Out;
use crate::node::Reply;
use crate::node::Standing;
use crate::node::Tally;

pub const MOST_COMMANDS: usize = 65_536;
const MOST_NOTES: usize = 4_096;
const POLL_MS: i32 = 20;
const FAREWELL_STEPS: usize = 20;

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

struct Outbox {
    queue: VecDeque<Out>,
    bytes: usize,
    dropped: u64,
    notes: Vec<Note>,
    view: Option<View>,
    stopped: bool,
}

struct Shared {
    commands: Mutex<VecDeque<Do>>,
    outbox: Mutex<Outbox>,
    ready: Condvar,
    waker: i32,
    most_unread: usize,
    most_unread_bytes: usize,
}

pub struct Handle {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

fn weight(out: &Out) -> usize {
    match out {
        Out::Arrival { bytes, .. } => bytes.len(),
        _ => 0,
    }
}

fn apply(net: &mut BeaconNet, command: Do) -> bool {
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

fn hand_over(shared: &Shared, wires: &mut Wires<BeaconNet>, stopped: bool) {
    let outs = wires.node_mut().take_outs();
    let mut notes = wires.node_mut().take_notes();
    let node = wires.node();
    let mut outbox = match shared.outbox.lock() {
        Ok(outbox) => outbox,
        Err(_) => return,
    };
    let fresh = !outs.is_empty() || stopped;
    let mut outs = outs;
    let mut index: usize = 0;
    while index < outs.len() {
        let out = core::mem::replace(&mut outs[index], Out::More { ticket: 0 });
        index += 1;
        let size = weight(&out);
        let full = outbox.queue.len() >= shared.most_unread || outbox.bytes + size > shared.most_unread_bytes;
        if size > 0 && full {
            outbox.dropped += 1;
            continue;
        }
        outbox.bytes += size;
        outbox.queue.push_back(out);
    }
    if outbox.notes.len() + notes.len() <= MOST_NOTES {
        outbox.notes.append(&mut notes);
    }
    outbox.view = Some(View {
        peers: node.friend_count(),
        held: node.held_count(),
        held_bytes: node.held_bytes(),
        serving: node.serving_count(),
        unread: outbox.queue.len(),
        dropped: outbox.dropped,
        tally: node.tally,
        stats: node.net_stats(),
        tcp_port: wires.tcp_port().unwrap_or(0),
        udp_port: wires.udp_port().unwrap_or(0),
    });
    outbox.stopped = stopped;
    if fresh {
        shared.ready.notify_all();
    }
}

fn run(shared: Arc<Shared>, wires: Wires<BeaconNet>) {
    let mut wires = wires;
    let mut going = true;
    while going {
        let mut commands: VecDeque<Do> = match shared.commands.lock() {
            Ok(mut queue) => core::mem::take(&mut *queue),
            Err(_) => VecDeque::new(),
        };
        while let Some(command) = commands.pop_front() {
            if !apply(wires.node_mut(), command) {
                going = false;
            }
        }
        wires.node_mut().flush();
        wires.run_once(POLL_MS);
        hand_over(&shared, &mut wires, false);
    }
    let mut step: usize = 0;
    while step < FAREWELL_STEPS {
        wires.run_once(POLL_MS);
        step += 1;
    }
    wires.shutdown();
    hand_over(&shared, &mut wires, true);
    let _ = sys::file::close(shared.waker);
}

impl Handle {
    pub fn start(net: BeaconNet, udp: ([u8; 4], u16), tcp: Option<([u8; 4], u16)>, most_unread: usize, most_unread_bytes: usize) -> Result<Handle, Errno> {
        let mut wires = Wires::new(net, udp, tcp)?;
        let waker = sys::file::eventfd2(0, EFD_CLOEXEC | EFD_NONBLOCK)?;
        wires.set_waker(waker);
        let shared = Arc::new(Shared {
            commands: Mutex::new(VecDeque::new()),
            outbox: Mutex::new(Outbox { queue: VecDeque::new(), bytes: 0, dropped: 0, notes: Vec::new(), view: None, stopped: false }),
            ready: Condvar::new(),
            waker: waker,
            most_unread: most_unread,
            most_unread_bytes: most_unread_bytes,
        });
        let theirs = shared.clone();
        let spawned = std::thread::Builder::new().name("beacon-net".to_string()).spawn(move || run(theirs, wires));
        match spawned {
            Ok(thread) => Ok(Handle { shared: shared, thread: Some(thread) }),
            Err(_) => {
                let _ = sys::file::close(waker);
                Err(Errno(sys::numbers::EAGAIN))
            }
        }
    }

    pub fn send(&self, command: Do) -> bool {
        match self.shared.commands.lock() {
            Ok(mut queue) => {
                if queue.len() >= MOST_COMMANDS {
                    return false;
                }
                queue.push_back(command);
            }
            Err(_) => return false,
        }
        let _ = sys::file::write(self.shared.waker, 1u64.to_le_bytes().as_slice());
        true
    }

    fn drain(outbox: &mut Outbox, most: usize, into: &mut Vec<Out>) {
        while into.len() < most {
            match outbox.queue.pop_front() {
                Some(out) => {
                    outbox.bytes -= weight(&out);
                    into.push(out);
                }
                None => return,
            }
        }
    }

    pub fn take(&self, most: usize) -> Vec<Out> {
        let mut taken: Vec<Out> = Vec::new();
        if let Ok(mut outbox) = self.shared.outbox.lock() {
            Handle::drain(&mut outbox, most, &mut taken);
        }
        taken
    }

    pub fn wait(&self, most: usize, timeout_ms: u64) -> Vec<Out> {
        let mut taken: Vec<Out> = Vec::new();
        let outbox = match self.shared.outbox.lock() {
            Ok(outbox) => outbox,
            Err(_) => return taken,
        };
        let mut outbox = outbox;
        if outbox.queue.is_empty() && !outbox.stopped {
            outbox = match self.shared.ready.wait_timeout(outbox, Duration::from_millis(timeout_ms)) {
                Ok((outbox, _)) => outbox,
                Err(_) => return taken,
            };
        }
        Handle::drain(&mut outbox, most, &mut taken);
        taken
    }

    pub fn take_notes(&self) -> Vec<Note> {
        match self.shared.outbox.lock() {
            Ok(mut outbox) => core::mem::take(&mut outbox.notes),
            Err(_) => Vec::new(),
        }
    }

    pub fn view(&self) -> Option<View> {
        match self.shared.outbox.lock() {
            Ok(outbox) => outbox.view,
            Err(_) => None,
        }
    }

    pub fn stop(&mut self) {
        self.send(Do::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
