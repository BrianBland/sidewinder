use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

use elnet::{Config, Event, Node};
use evm::B256;
use keyed::HashSet;

use crate::block_fetch::{BlockFetch, Fate, Heard, Seen};
use crate::chain::Payload;
use crate::run::now_ns;

const MOST_ON_THE_WAY: usize = 64;
const POLL_MS: i32 = 20;

pub enum Order {
    Fetch { target: B256, known: HashSet<B256>, lowest: u64 },
    Forget,
    Head { number: u64, hash: B256, time: u64 },
}

pub enum Found {
    Blocks(Vec<Payload>),
    End(B256, Fate),
    Peers(usize),
}

pub struct Peers {
    orders: Sender<Order>,
    stopping: Arc<AtomicBool>,
    on_the_way: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

pub struct Settings {
    pub config: Config,
    pub bootnodes: Vec<discv5::Contact>,
}

struct Line {
    node: Node,
    tell: Box<dyn Fn(Found) + Send>,
    on_the_way: Arc<AtomicUsize>,
    quest: Option<(B256, BlockFetch)>,
    next_id: u64,
    ready: usize,
}

impl Line {
    fn obey(&mut self, order: Order) {
        match order {
            Order::Fetch { target, known, lowest } => {
                if let Some((_, old)) = self.quest.take() {
                    self.next_id = old.next_id();
                }
                self.quest = Some((target, BlockFetch::new(target, known, lowest, self.next_id)));
            }
            Order::Forget => {
                if let Some((_, old)) = self.quest.take() {
                    self.next_id = old.next_id();
                }
            }
            Order::Head { number, hash, time } => self.node.set_head(number, hash, time),
        }
    }

    fn hear(&mut self) {
        for event in self.node.take_events() {
            if let (Event::Dropped { peer, .. }, Some((_, quest))) = (event, &mut self.quest) {
                quest.lost(peer);
            }
        }
        for reply in self.node.take_replies() {
            let Some((_, quest)) = &mut self.quest else { continue };
            if !reply.snap && quest.hear(reply.peer, reply.code, &reply.data) == Heard::Lie {
                quest.lost(reply.peer);
                self.node.drop_peer(reply.peer, true);
            }
        }
    }

    fn step(&mut self) {
        let now = now_ns() / 1_000_000;
        let seen: Vec<Seen> = self.node.peers().iter().filter(|peer| peer.ready).map(|peer| Seen { id: peer.id, version: peer.version }).collect();
        if seen.len() != self.ready {
            self.ready = seen.len();
            (self.tell)(Found::Peers(self.ready));
        }
        let Some((target, quest)) = &mut self.quest else { return };
        for peer in quest.late(now) {
            quest.lost(peer);
            self.node.drop_peer(peer, false);
        }
        for ask in quest.asks(&seen, now) {
            if !self.node.request(ask.peer, false, ask.code, &ask.data) {
                quest.lost(ask.peer);
            }
        }
        let room = MOST_ON_THE_WAY.saturating_sub(self.on_the_way.load(Ordering::Acquire));
        let blocks = quest.take(room);
        if !blocks.is_empty() {
            let _ = self.on_the_way.fetch_add(blocks.len(), Ordering::AcqRel);
            (self.tell)(Found::Blocks(blocks));
        }
        if quest.fate() != Fate::Going {
            let (target, fate) = (*target, quest.fate());
            self.next_id = quest.next_id();
            self.quest = None;
            (self.tell)(Found::End(target, fate));
        }
    }
}

impl Peers {
    pub fn start(settings: Settings, tell: Box<dyn Fn(Found) + Send>) -> Result<Peers, String> {
        let mut node = Node::new(settings.config).map_err(|error| format!("--p2p-port: {:?}", error))?;
        for contact in settings.bootnodes {
            node.add_bootnode(contact);
        }
        let (orders, inbox): (Sender<Order>, Receiver<Order>) = channel();
        let (stopping, on_the_way) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
        let told = Arc::clone(&stopping);
        let mut line = Line { node, tell, on_the_way: Arc::clone(&on_the_way), quest: None, next_id: elnet::node::FIRST_RELAYED_ID, ready: 0 };
        let thread = std::thread::Builder::new()
            .name(String::from("peers"))
            .spawn(move || {
                while !told.load(Ordering::Acquire) {
                    while let Ok(order) = inbox.try_recv() {
                        line.obey(order);
                    }
                    if line.node.poll(POLL_MS).is_err() {
                        std::thread::sleep(std::time::Duration::from_millis(POLL_MS as u64));
                    }
                    line.hear();
                    line.step();
                }
            })
            .map_err(|error| format!("peers thread {}", error))?;
        Ok(Peers { orders, stopping, on_the_way, thread: Some(thread) })
    }

    pub fn order(&self, order: Order) {
        let _ = self.orders.send(order);
    }

    pub fn taken(&self, blocks: usize) {
        let _ = self.on_the_way.fetch_sub(blocks, Ordering::AcqRel);
    }

    pub fn stop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
