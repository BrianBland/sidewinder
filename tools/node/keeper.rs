use crate::l1::{self, Told, Verdict, Watch};
use crate::guide::Reach;
use crate::l1_net::Net;
use crate::recent::Anchor;
use crate::{hex, now_ns, CoilRun, Item, FAR_GOSSIP};
use evm::B256;
use derive::{Build, Step, Trail};
use std::sync::Arc;

pub const LOOK_BACK: u64 = 10_800;
const PROVEN_BACK: u64 = 9_000;
const TRAIL: usize = 1 << 14;
const CHUNK: u64 = 1_800;
const HASHES: u64 = 1_099;
const BUILDING_NS: u64 = 1_000_000_000;
const GOSSIP_GRACE_NS: u64 = 10_000_000_000;
const RESTART_NS: u64 = 60_000_000_000;
const PEERS_GRACE_NS: u64 = 60_000_000_000;
const NOTED_AGAIN_NS: u64 = 60_000_000_000;

pub struct Keeper {
    chain: &'static chainspec::ChainConfig,
    trail: Trail,
    floor: u64,
    source: Option<Arc<Net>>,
    watch: Option<Watch>,
    watch_from: u64,
    wanted: Option<Build>,
    moved_at: u64,
    born: u64,
    turns: u64,
    safe: Option<u64>,
    finalized: Option<u64>,
    built_at: Option<u64>,
    noted: (String, u64),
}

fn step_of(item: &Item) -> Step {
    let first_transaction = node::transactions_of(&item.body).and_then(|list| list.first().map(|raw| raw.to_vec())).unwrap_or_default();
    Step { number: item.number, hash: item.hash, parent_hash: item.parent_hash, header: item.header.clone(), first_transaction }
}

impl Keeper {
    pub fn new(chain: &'static chainspec::ChainConfig, source: Option<Arc<Net>>) -> Keeper {
        Keeper { chain, trail: Trail::new(TRAIL), floor: 0, source, watch: None, watch_from: 0, wanted: None, moved_at: now_ns(), born: now_ns(), turns: 0, safe: None, finalized: None, built_at: None, noted: (String::new(), 0) }
    }

    pub fn proven(&self) -> (Option<u64>, Option<u64>) {
        (self.safe, self.finalized)
    }

    pub fn executed(&mut self, block: &Item) {
        let step = step_of(block);
        if self.wanted.as_ref().is_some_and(|build| build.replaces.is_none() || build.parent.number < block.number) {
            self.wanted = None;
        }
        self.moved_at = now_ns();
        if let Some(watch) = &self.watch {
            watch.tell(Told::Block(step.clone()));
        }
        self.trail.push(step);
    }

    pub fn ours(&self, run: &CoilRun, number: u64) -> Option<B256> {
        self.trail.at(number).map(|step| step.hash).or_else(|| run.recent.hash(number))
    }

    pub fn reach(&self, run: &CoilRun) -> Reach {
        let undoable = run.store.head().number.saturating_sub(run.store.unwindable_blocks());
        let lowest = self.floor.max(undoable);
        Reach { lowest, stop: run.store.landing(lowest).map_or(lowest, |landing| landing.number), by_undo: undoable > self.floor }
    }

    pub fn known(&self, number: u64) -> Option<&Step> {
        self.trail.at(number)
    }

    pub fn prepend(&mut self, items: &[Item]) -> bool {
        self.trail.prepend(items.iter().map(step_of).collect())
    }

    pub fn recall(&self, run: &mut CoilRun, target: u64) {
        for number in target.saturating_sub(HASHES)..run.store.head().number + 1 {
            if let Some(step) = self.trail.at(number) {
                run.recent.recall(number, step.hash, node::parse_header(step.header.as_slice()).map(|header| header.timestamp));
            }
        }
    }

    pub fn rewound(&mut self, target: u64) {
        self.trail.rewind(target);
        self.wanted = None;
        self.moved_at = now_ns();
        self.safe = self.safe.map(|safe| safe.min(target));
        if let Some(watch) = &self.watch {
            self.turns += 1;
            watch.tell(Told::Rewound(target));
        }
    }

    pub fn is_near(&self, next: u64, tip: u64) -> bool {
        if tip == 0 { now_ns() - self.born > PEERS_GRACE_NS } else { next + FAR_GOSSIP > tip }
    }

    pub fn look_back(&mut self, head: &Anchor) -> Option<(u64, u64, B256)> {
        if self.watch.is_some() || now_ns() < self.watch_from {
            return None;
        }
        let source = self.source.as_ref()?;
        let from = head.number.saturating_sub(LOOK_BACK).max(1);
        let (last, anchor) = match self.trail.first() {
            Some(first) => (first.number - 1, first.parent_hash),
            None => (head.number, head.hash),
        };
        if last >= from {
            return Some((from.max((last + 1).saturating_sub(CHUNK)), last, anchor));
        }
        self.safe = None;
        self.floor = head.number.saturating_sub(PROVEN_BACK).max(from);
        self.turns = 0;
        println!("I\tl1_start\tassumed_safe\t{}\thead\t{}", self.floor, head.number);
        self.watch = Some(l1::start(self.chain, source.clone(), self.trail.since(from), self.floor));
        None
    }

    pub fn listen(&mut self) {
        let mut ended = false;
        while let Some((turns, verdict)) = self.watch.as_ref().and_then(|watch| watch.hear(self.turns)) {
            if turns != self.turns && !matches!(verdict, Verdict::Note(_) | Verdict::Halted(_)) {
                continue;
            }
            match verdict {
                Verdict::Safe(block, _) => {
                    self.safe = Some(block.number);
                    self.floor = self.floor.max(block.number);
                }
                Verdict::Reset(block) => {
                    news!("R\tl1\tsafe\t{}\tback_to\t{}", self.safe.unwrap_or(self.floor), block.number);
                    self.safe = Some(block.number);
                    self.floor = block.number;
                    self.wanted = None;
                }
                Verdict::Finalized(block) => self.finalized = Some(block.number),
                Verdict::Build(build) => self.wanted = Some(build),
                Verdict::CaughtUp(l1) => {
                    let safe = self.safe.unwrap_or(self.floor);
                    if let Some(step) = self.trail.at(safe) {
                        println!("S\t{}\t0x{}\tl1\t{}\tfinalized\t{}\tbehind\t{}", safe, hex(&step.hash), l1, self.finalized.unwrap_or(0), self.trail.last().map_or(0, |last| last.number - safe));
                    }
                }
                Verdict::Note(text) => {
                    let what = text.split('\t').next().unwrap_or_default();
                    if self.noted.0 != what || now_ns() - self.noted.1 > NOTED_AGAIN_NS {
                        self.noted = (what.to_string(), now_ns());
                        news!("I\tl1\t{}", text);
                    }
                }
                Verdict::Halted(text) => {
                    news!("E\tl1\t{}", text);
                    ended = true;
                    break;
                }
            }
        }
        if ended {
            self.watch = None;
            self.wanted = None;
            self.watch_from = now_ns() + RESTART_NS;
        }
    }

    pub fn due(&mut self, head: &B256) -> Option<(Build, Step)> {
        let build = self.wanted.as_ref()?;
        let ready = match build.replaces {
            Some(_) => true,
            None => build.parent.hash == *head && now_ns() - self.moved_at > GOSSIP_GRACE_NS,
        };
        if !ready {
            return None;
        }
        let parent = self.trail.at(build.parent.number).filter(|step| step.hash == build.parent.hash).cloned();
        let build = self.wanted.take()?;
        if let Some(field) = build.replaces {
            news!("R\tl1\treplaces\t{}\tdiffers_in\t{:?}", build.parent.number + 1, field);
        }
        Some((build, parent?))
    }

    pub fn building(&self) -> bool {
        self.built_at.is_some_and(|at| now_ns() - at < BUILDING_NS)
    }

    pub fn built(&mut self, number: u64) {
        self.built_at = Some(now_ns());
        self.floor = self.floor.max(number);
    }

    pub fn refused(&mut self) {
        if let Some(watch) = &self.watch {
            watch.tell(Told::Refused);
        }
    }
}
