use beaconmaker::{Setup, Votes, Who, With};
use forkchoice::{Block, Checkpoint, Vote};
use keyed::{HashMap, HashSet};

use super::{Bench, Deed, Root, Ruling, Topic, Word};

mod config {
    pub use forkchoice::{Config, BASIS_POINTS};
}

mod door {
    pub use forkchoice::{Block, Chain, Checkpoint, Hash, Node, PayloadVote, Root, Status, Verdict, Vote, NO_ROOT};
}

mod stakes {
    pub use forkchoice::Balances;
}

#[allow(dead_code)]
#[path = "../../../crates/forkchoice/src/tests/model.rs"]
mod model;
#[allow(dead_code)]
#[path = "../../../crates/forkchoice/src/tests/world.rs"]
mod world;

use model::Model;
use world::{Person, Rng, World};

const VALIDATORS: usize = 64;
const WAITS_MS: (u64, u64) = (400_000, 700_000);
const HEARD_FOR_MS: u64 = 24_000;
const VOTED_SLOTS: u64 = 3;

struct Walk {
    bench: Bench,
    model: Model,
    world: World,
    rng: Rng,
    seed: u64,
    step: usize,
    now: u64,
    made: Vec<Root>,
    twins: HashSet<(Root, u64)>,
    inside: HashMap<Root, Vec<Votes>>,
    sent: HashMap<Root, (u64, (u64, u64))>,
    tickets: HashMap<u64, Root>,
    known: HashSet<Root>,
    order: Vec<Root>,
    refused: HashSet<Root>,
    fresh: Vec<Root>,
    trace: Vec<String>,
    counts: [usize; 8],
    mix: Mix,
    hurried: bool,
    withheld: HashSet<Root>,
    enveloped: HashSet<Root>,
    full: HashSet<Root>,
    starved: HashSet<Root>,
    columns: HashMap<Root, HashSet<u64>>,
}

#[derive(Clone, Copy)]
struct Mix {
    calm: bool,
    strays: bool,
    gloas: bool,
    blobs: bool,
}

fn short(root: &Root) -> String {
    format!("{:02x}{:02x}{:02x}", root[0], root[1], root[2])
}

fn vote_of(votes: &Votes) -> Vote {
    let mut target = [0u8; 32];
    target.copy_from_slice(&votes.data[96..128]);
    Vote { slot: votes.slot, index: beaconstate::bytes::u64_at(&votes.data, 8), block: votes.head, target: Checkpoint { epoch: votes.target_epoch(), root: target } }
}

impl Walk {
    fn new(seed: u64, mix: Mix) -> Walk {
        let setup = if mix.gloas { Setup::minimal(VALIDATORS).gloas_at(0) } else { Setup::minimal(VALIDATORS) };
        let name = format!("walk-{}{}{}{}-{seed}", mix.calm as u8, mix.strays as u8, mix.gloas as u8, mix.blobs as u8);
        let bench = if mix.blobs { Bench::sampling(&name, &setup, &super::SAMPLED) } else { Bench::new(&name, &setup) };
        let now = bench.maker.slot_ms(0);
        let (model, world) = Walk::anchored(&bench, bench.maker.genesis_root(), 0, None);
        let mut walk = Walk {
            bench,
            model,
            world,
            rng: Rng(world::mix(seed, 0x7761_6c6b)),
            seed,
            step: 0,
            now,
            made: Vec::new(),
            twins: HashSet::default(),
            inside: HashMap::default(),
            sent: HashMap::default(),
            tickets: HashMap::default(),
            known: HashSet::default(),
            order: Vec::new(),
            refused: HashSet::default(),
            fresh: Vec::new(),
            trace: Vec::new(),
            counts: [0; 8],
            mix,
            hurried: false,
            withheld: HashSet::default(),
            enveloped: HashSet::default(),
            full: HashSet::default(),
            starved: HashSet::default(),
            columns: HashMap::default(),
        };
        walk.known.insert(walk.bench.maker.genesis_root());
        walk.fill();
        walk
    }

    fn anchored(bench: &Bench, root: Root, slot: u64, block: Option<Block>) -> (Model, World) {
        let network = &bench.maker.network;
        let config = beaconchain::chain::choice_config(&bench.maker.config, network.attester_slashings_disabled_epoch);
        let per_epoch = config.slots_per_epoch;
        let start = slot.div_ceil(per_epoch) * per_epoch;
        let held = Checkpoint { epoch: start / per_epoch, root };
        let mut anchor = block.unwrap_or(Block {
            root,
            parent: [0; 32],
            slot,
            proposer: 0,
            justified: held,
            finalized: held,
            unrealized_justified: held,
            unrealized_finalized: held,
            payload_hash: beaconmaker::genesis::FIRST_HASH,
            parent_payload_hash: [0; 32],
            payload_validated: true,
            attester_slashings: 0,
        });
        (anchor.justified, anchor.finalized, anchor.unrealized_justified, anchor.unrealized_finalized, anchor.payload_validated) = (held, held, held, held, true);
        let mut world = World::new(config, VALIDATORS, 1);
        world.fixed = Some(vec![Person { balance: 32_000_000_000, active: true, slashed: false }; VALIDATORS]);
        world.see(&anchor.root, &anchor.parent, anchor.slot, &[]);
        let model = Model::get_forkchoice_store(config, network.genesis_time * 1_000, &anchor, start);
        (model, world)
    }

    fn slot(&self) -> u64 {
        self.bench.maker.network.slot_at(self.now)
    }

    fn slot_ms(&self) -> u64 {
        self.bench.maker.network.slot_ms
    }

    fn slot_of(&self, root: &Root) -> u64 {
        self.bench.maker.slot_of(root).expect("a made block")
    }

    fn note(&mut self, what: String) {
        self.trace.push(format!("{} slot {} +{}: {}", self.step, self.slot(), self.now - self.bench.maker.slot_ms(self.slot()), what));
    }

    fn fail(&self, why: String) -> ! {
        let from = if std::env::var("SW_WALK_TRACE").is_ok() { 0 } else { self.trace.len().saturating_sub(40) };
        panic!("seed {} step {}: {}\n{}", self.seed, self.step, why, self.trace[from..].join("\n"));
    }

    fn block_of(&mut self, root: &Root) -> Block {
        let points = self.bench.maker.checkpoints(root).expect("the checkpoints of a made block");
        let made = self.bench.maker.get(root).expect("a made block");
        let point = |at: usize| Checkpoint { epoch: points[at].0, root: points[at].1 };
        Block {
            root: *root,
            parent: made.parent,
            slot: made.slot,
            proposer: made.proposer,
            justified: point(0),
            finalized: point(1),
            unrealized_justified: point(2),
            unrealized_finalized: point(3),
            payload_hash: made.hash,
            parent_payload_hash: made.parent_hash,
            payload_validated: false,
            attester_slashings: 0,
        }
    }

    fn take(&mut self, root: &Root) -> bool {
        let block = self.block_of(root);
        self.world.see(&block.root, &block.parent, block.slot, &[]);
        match self.model.on_block(&block, &self.world) {
            Ok(_) => {
                self.known.insert(*root);
                self.order.push(*root);
                for votes in self.inside.get(root).cloned().unwrap_or_default() {
                    let _ = self.model.on_attestation(&vote_of(&votes), &votes.voters(), true);
                }
                true
            }
            Err(why) => {
                self.note(format!("the model refuses {}: {why}", short(root)));
                self.refused.insert(*root);
                false
            }
        }
    }

    fn has(&self, root: &Root) -> bool {
        self.bench.node.runner.as_ref().expect("a runner").inner.chain().facts().find(root).is_some_and(|record| record.status == gossiprules::chain::Status::Imported)
    }

    fn feed(&mut self) -> Vec<Root> {
        let mut taken = Vec::new();
        loop {
            let now = self.slot();
            let mut ready: Vec<(u64, Root)> = Vec::new();
            for root in self.sent.keys() {
                if self.known.contains(root) || self.refused.contains(root) {
                    continue;
                }
                let made = self.bench.maker.get(root).expect("a made block");
                if made.slot <= now && self.known.contains(&made.parent) && (!self.mix.gloas || !made.on_payload || self.full.contains(&made.parent)) && (made.blobs.is_empty() || self.has(root)) {
                    ready.push((made.slot, *root));
                }
            }
            if ready.is_empty() && !self.fill() {
                return taken;
            }
            ready.sort();
            for (_, root) in ready {
                if self.take(&root) {
                    taken.push(root);
                }
            }
        }
    }

    fn payload_known(&self, root: &Root) -> bool {
        self.bench.node.runner.as_ref().expect("a runner").inner.chain().store().payload_known(root)
    }

    fn fill(&mut self) -> bool {
        if !self.mix.gloas {
            return false;
        }
        let mut found: Vec<(u64, Root)> = self.known.iter().filter(|root| !self.full.contains(*root) && self.payload_known(root)).map(|root| (self.bench.maker.slot_of(root).unwrap_or(0), *root)).collect();
        found.sort();
        for (_, root) in &found {
            if let Err(why) = self.model.on_execution_payload_envelope(root, true) {
                self.fail(format!("the model refuses the payload of {}: {why}", short(root)));
            }
            self.full.insert(*root);
        }
        !found.is_empty()
    }

    fn fill_from(&mut self, was: &HashSet<Root>, root: &Root) {
        if self.mix.gloas && was.contains(root) {
            if let Err(why) = self.model.on_execution_payload_envelope(root, true) {
                self.fail(format!("the model refuses the payload of {}: {why}", short(root)));
            }
            self.full.insert(*root);
        }
    }

    fn envelope(&mut self, root: &Root) {
        let had = self.has(root);
        let bytes = self.bench.maker.envelope(root).to_vec();
        self.bench.node.act(&Deed::Heard(Topic::Payload, bytes));
        let ticket = self.bench.node.ticket;
        let words = self.answer();
        let ruling = super::verdict_of(&words, ticket);
        self.note(format!("payload of {} {:?}", short(root), ruling));
        self.enveloped.insert(*root);
        if had && ruling == Some(Ruling::Accept) && !self.payload_known(root) {
            self.fail(format!("the payload of {} was accepted and the fork choice does not know it", short(root)));
        }
        self.counts[7] += 1;
    }

    fn pending(&self, root: &Root) -> bool {
        self.bench.node.runner.as_ref().expect("a runner").inner.chain().is_pending(root)
    }

    fn column(&mut self, root: &Root, index: u64) {
        let waited = self.pending(root);
        let ticket = self.bench.column(root, index);
        let words = self.answer();
        let ruling = super::verdict_of(&words, ticket);
        self.note(format!("column {index} of {} {:?}", short(root), ruling));
        if ruling == Some(Ruling::Accept) {
            self.columns.entry(*root).or_default().insert(index);
        }
        let all = super::SAMPLED.iter().all(|sampled| self.columns.get(root).is_some_and(|held| held.contains(sampled)));
        if waited && all && ruling == Some(Ruling::Accept) && !self.has(root) {
            self.fail(format!("{} waited for its columns, all of them are here, and it is not taken", short(root)));
        }
        self.counts[7] += 1;
    }

    fn give_columns(&mut self) {
        let slot = self.slot();
        let lacking: Vec<Root> = self
            .made
            .iter()
            .filter(|root| {
                let made = self.bench.maker.get(*root).expect("a made block");
                !made.blobs.is_empty() && made.slot <= slot && !self.known.contains(*root) && !self.starved.contains(*root) && !super::SAMPLED.iter().all(|sampled| self.columns.get(*root).is_some_and(|held| held.contains(sampled)))
            })
            .copied()
            .collect();
        if lacking.is_empty() {
            return;
        }
        let root = self.rng.pick(&lacking);
        let whole = self.rng.chance(60);
        for index in super::SAMPLED {
            if !self.columns.get(&root).is_some_and(|held| held.contains(&index)) {
                self.column(&root, index);
                if !whole {
                    return;
                }
            }
        }
    }

    fn payload(&mut self) {
        let slot = self.slot();
        let held: Vec<Root> = self.made.iter().filter(|root| !self.full.contains(*root) && !self.withheld.contains(*root) && self.slot_of(root) <= slot).copied().collect();
        if !held.is_empty() {
            let root = self.rng.pick(&held);
            if !self.waits_below(&root) {
                self.envelope(&root);
            }
        }
    }

    fn answer(&mut self) -> Vec<Word> {
        let mut kept = Vec::new();
        loop {
            let mut asked = Vec::new();
            let mut payloads = Vec::new();
            let mut columns: Vec<(Root, Vec<u64>)> = Vec::new();
            for word in self.bench.said() {
                match word {
                    Word::Ask(root) => asked.push(root),
                    Word::AskPayload(root) => payloads.push(root),
                    Word::AskColumns(root, indices) if self.mix.blobs => columns.push((root, indices)),
                    Word::Verdict(ticket, ruling) => {
                        if let Some(root) = self.tickets.remove(&ticket) {
                            let is_early = self.sent.get(&root).is_some_and(|(since, _)| self.now.saturating_sub(*since) < HEARD_FOR_MS);
                            if is_early && matches!(ruling, Ruling::Ignore | Ruling::Reject) && !self.known.contains(&root) && !self.has(&root) {
                                self.sent.remove(&root);
                                self.note(format!("the node lets go of {} ({ruling:?})", short(&root)));
                            }
                        }
                        kept.push(Word::Verdict(ticket, ruling));
                    }
                    other => kept.push(other),
                }
            }
            let mut helped = false;
            for (root, indices) in columns {
                if self.bench.maker.get(&root).is_some_and(|made| !made.blobs.is_empty()) && !self.starved.contains(&root) {
                    self.note(format!("asked for columns {indices:?} of {}", short(&root)));
                    for index in indices {
                        if self.columns.entry(root).or_default().insert(index) {
                            let bytes = self.bench.maker.sidecar(&root, index as usize).expect("a sidecar");
                            self.bench.node.act(&Deed::Heard(Topic::Column(index), bytes));
                            helped = true;
                        }
                    }
                }
            }
            for root in payloads {
                if self.bench.maker.get(&root).is_some() && !self.withheld.contains(&root) {
                    self.note(format!("asked for the payload of {}", short(&root)));
                    let bytes = self.bench.maker.envelope(&root).to_vec();
                    self.bench.node.act(&Deed::Envelope(bytes));
                    self.enveloped.insert(root);
                    helped = true;
                }
            }
            for root in asked {
                if self.sent.contains_key(&root) {
                    let bytes = self.bench.maker.signed(&root).to_vec();
                    self.bench.node.act(&Deed::Asked(root, bytes));
                    helped = true;
                }
            }
            if !helped {
                return kept;
            }
        }
    }

    fn compare(&mut self) {
        let taken = self.feed();
        for root in taken {
            if !self.has(&root) {
                self.fail(format!("the model has taken {}, the node has not", short(&root)));
            }
        }
        let settled = self.model.finalized_checkpoint.epoch * self.bench.maker.network.preset.slots_per_epoch;
        for root in std::mem::take(&mut self.fresh) {
            if self.slot_of(&root) > settled && self.has(&root) != self.known.contains(&root) {
                self.fail(format!("{} was delivered: the node {} it, the model {}", short(&root), if self.has(&root) { "has" } else { "has not" }, if self.known.contains(&root) { "has" } else { "has not" }));
            }
        }
        let sight = self.bench.node.sight();
        let head = self.model.get_head(&self.world);
        if self.mix.gloas && self.trace.last().is_some_and(|last| !last.ends_with("head")) {
            self.note(format!("{:?} head", sight.1));
        }
        let wanted = (head.root, self.model.justified_checkpoint, self.model.finalized_checkpoint);
        if (sight.0, sight.2, sight.3) != wanted || self.mix.gloas && sight.1 != head.status {
            let told = |root: &Root, justified: &Checkpoint, finalized: &Checkpoint| format!("head {} justified {}:{} finalized {}:{}", short(root), justified.epoch, short(&justified.root), finalized.epoch, short(&finalized.root));
            let statuses = [forkchoice::Status::Pending, forkchoice::Status::Empty, forkchoice::Status::Full];
            let mut ours: Vec<Vec<Option<u64>>> = Vec::new();
            for root in [sight.0, wanted.0] {
                let runner = self.bench.node.runner.as_mut().expect("a runner");
                ours.push(statuses.iter().map(|status| runner.inner.weight_of(&forkchoice::Node { root, status: *status }).map(|weight| weight / 1_000_000_000)).collect());
            }
            let weigh = |root: &Root| self.model.blocks.contains_key(root).then(|| statuses.iter().map(|status| self.model.get_weight(forkchoice::Node { root: *root, status: *status }, &self.world) / 1_000_000_000).collect::<Vec<u64>>());
            let store = self.bench.node.runner.as_ref().expect("a runner").inner.chain().store();
            let boosted = (store.proposer_boost_root(), store.time_ms());
            let voters = |root: &Root| self.model.latest_messages.iter().filter(|(_, message)| message.root == *root).map(|(voter, _)| *voter).collect::<Vec<u32>>();
            self.fail(format!(
                "the node has {} {:?}, the model {} {:?}\nin the model {} weighs {:?} (voters {:?}) and {} weighs {:?} (voters {:?}), boost for {} at {} ms; the node boosts {} at {} ms and weighs them {:?} (pending, empty, full)",
                told(&sight.0, &sight.2, &sight.3),
                sight.1,
                told(&wanted.0, &wanted.1, &wanted.2),
                head.status,
                short(&sight.0),
                weigh(&sight.0),
                voters(&sight.0),
                short(&wanted.0),
                weigh(&wanted.0),
                voters(&wanted.0),
                short(&self.model.proposer_boost_root),
                self.model.time_ms,
                short(&boosted.0),
                boosted.1,
                ours
            ));
        }
    }

    fn tick(&mut self, to: u64) {
        self.now = to;
        self.bench.node.act(&Deed::At(to));
        self.answer();
        self.see(to);
        let gone: Vec<Root> = self.sent.iter().filter(|(root, (since, waits))| !self.known.contains(*root) && to.saturating_sub(*since) > waits.1).map(|(root, _)| *root).collect();
        for root in gone {
            self.sent.remove(&root);
        }
    }

    fn see(&mut self, time: u64) {
        if let Err(why) = self.model.on_tick(time) {
            self.fail(format!("the model refuses the time: {why}"));
        }
    }

    fn stray(&mut self) {
        let by = if self.rng.chance(15) { 86_400_000 } else { 60_000 * (1 + self.rng.below(10)) };
        let ahead = self.rng.chance(50);
        let wrong = if ahead { self.now + by } else { self.now.saturating_sub(by).max(self.bench.maker.slot_ms(0)) };
        self.note(format!("the clock is {} by {} s", if ahead { "ahead" } else { "behind" }, by / 1000));
        self.bench.node.act(&Deed::At(wrong));
        self.answer();
        self.see(wrong);
        self.hurried = true;
        for _ in 0..if ahead { self.rng.below(3) } else { 0 } {
            let slot = self.slot();
            let held: Vec<Root> = self.made.iter().filter(|root| !self.sent.contains_key(*root) && self.slot_of(root) <= slot).copied().collect();
            if !held.is_empty() {
                let root = self.rng.pick(&held);
                if !self.waits_below(&root) {
                    let way = 1 + self.rng.below(2);
                    self.deliver_by(&root, way);
                    self.compare();
                }
            }
        }
        self.bench.node.act(&Deed::At(self.now));
        self.answer();
        self.see(self.now);
        let mut waiting: Vec<(u64, Root)> = self.sent.keys().filter(|root| !self.known.contains(*root) && !self.refused.contains(*root)).map(|root| (self.slot_of(root), *root)).collect();
        waiting.sort();
        for (_, root) in waiting {
            let bytes = self.bench.maker.signed(&root).to_vec();
            self.bench.node.act(&Deed::Block(bytes));
            self.answer();
            self.sent.insert(root, (self.now, WAITS_MS));
        }
        self.counts[6] += 1;
    }

    fn pass_time(&mut self) {
        let slot_ms = self.slot_ms();
        let next = self.bench.maker.slot_ms(self.slot() + 1);
        let to = match self.rng.below(100) {
            0..=44 => (self.now + 100 + self.rng.below(slot_ms / 2)).min(next - 1),
            45..=84 => next + self.rng.below(slot_ms / 3),
            85..=95 => next + self.rng.below(4) * slot_ms + self.rng.below(slot_ms),
            _ => next + (8 + self.rng.below(20)) * slot_ms,
        };
        self.note(format!("time +{} ms", to - self.now));
        self.counts[0] += 1;
        self.tick(to);
    }

    fn who(&mut self) -> Who {
        let share = self.rng.pick(&[100, 100, 100, 90, 70, 50, 30, 0]);
        if share == 100 { Who::All } else { Who::Share(share, self.rng.next()) }
    }

    fn make(&mut self) -> Option<Root> {
        let slot = self.slot();
        if slot == 0 {
            return None;
        }
        let head = self.bench.node.sight().0;
        let mut parent = head;
        if self.rng.chance(30) && !self.made.is_empty() {
            let from = self.made.len().saturating_sub(12);
            parent = self.rng.pick(&self.made[from..]);
        }
        if self.slot_of(&parent) >= slot || !self.twins.insert((parent, slot)) && self.rng.chance(90) {
            return None;
        }
        let who = self.who();
        let on_payload = !self.mix.gloas || self.rng.chance(70);
        let blobs = if self.mix.blobs && self.rng.chance(35) { 1 + self.rng.below(2) as usize } else { 0 };
        let root = self.build(parent, who, on_payload, blobs)?;
        if blobs > 0 && self.rng.chance(20) {
            self.starved.insert(root);
        }
        Some(root)
    }

    fn build(&mut self, parent: Root, who: Who, on_payload: bool, blobs: usize) -> Option<Root> {
        let slot = self.slot();
        let parent_slot = self.slot_of(&parent);
        let mut with = With::tagged(self.rng.below(250) as u8);
        with.sync = who.clone();
        with.on_payload = on_payload;
        with.blobs = (0..blobs).collect();
        let mut inside = Vec::new();
        for voted in slot.saturating_sub(VOTED_SLOTS).max(parent_slot)..slot {
            let mut votes = self.bench.maker.votes(&parent, voted, &who).expect("votes");
            if !on_payload {
                votes = votes.without_payload();
            }
            if let Some(attestation) = self.bench.maker.attestation(&votes).expect("an attestation") {
                with.attestations.push(attestation);
                inside.push(votes);
            }
        }
        let root = match self.bench.maker.block(&parent, slot, &with) {
            Ok(root) => root,
            Err(trouble) => self.fail(format!("the maker makes no block on {} at slot {slot}: {trouble:?}", short(&parent))),
        };
        if self.inside.contains_key(&root) {
            return None;
        }
        self.note(format!("made {} on {} ({} votes inside)", short(&root), short(&parent), inside.iter().map(|votes| votes.voters().len()).sum::<usize>()));
        self.inside.insert(root, inside);
        self.made.push(root);
        if self.mix.gloas && self.rng.chance(15) {
            self.withheld.insert(root);
        }
        self.counts[1] += 1;
        Some(root)
    }

    fn waits_below(&self, root: &Root) -> bool {
        self.sent.iter().any(|(waiting, (since, waits))| {
            if self.known.contains(waiting) || self.now.saturating_sub(*since) <= waits.0 {
                return false;
            }
            let mut at = *waiting;
            while let Some(parent) = self.bench.maker.parent_of(&at) {
                if parent == *root {
                    return true;
                }
                if self.known.contains(&parent) {
                    return false;
                }
                at = parent;
            }
            false
        })
    }

    fn deliver(&mut self, root: &Root) {
        if self.sent.contains_key(root) || self.slot_of(root) > self.slot() || self.waits_below(root) {
            return;
        }
        let way = self.rng.below(3);
        self.deliver_by(root, way);
    }

    fn deliver_by(&mut self, root: &Root, way: u64) {
        let bytes = self.bench.maker.signed(root).to_vec();
        let waits = WAITS_MS;
        if way == 0 {
            self.bench.node.act(&Deed::Heard(Topic::Block, bytes));
            let ticket = self.bench.node.ticket;
            self.tickets.insert(ticket, *root);
            let words = self.answer();
            let ruling = super::verdict_of(&words, ticket);
            self.note(format!("gossip {} {:?}", short(root), ruling));
            if matches!(ruling, Some(Ruling::Ignore | Ruling::Reject)) && !self.has(root) && !self.pending(root) {
                return;
            }
        } else if way == 1 {
            self.note(format!("given {}", short(root)));
            self.bench.node.act(&Deed::Block(bytes));
            self.answer();
        } else {
            let mut chain = vec![*root];
            if self.starved.contains(root) {
                return self.deliver_by(root, 1);
            }
            while let Some(parent) = self.bench.maker.parent_of(&chain[chain.len() - 1]) {
                if self.starved.contains(&parent) {
                    break;
                }
                if self.sent.contains_key(&parent) || self.known.contains(&parent) || self.waits_below(&parent) || self.slot_of(&parent) <= self.bench.node.anchor.0 {
                    break;
                }
                chain.push(parent);
            }
            chain.reverse();
            self.note(format!("range {}", chain.iter().map(short).collect::<Vec<String>>().join(" ")));
            let serial = if self.mix.gloas {
                let payloads: Vec<Root> = chain.iter().filter(|other| !self.withheld.contains(*other)).copied().collect();
                self.enveloped.extend(payloads.iter().copied());
                self.bench.range_with_payloads(&chain, &payloads)
            } else if self.mix.blobs {
                for other in &chain {
                    if self.bench.maker.get(other).is_some_and(|made| !made.blobs.is_empty()) {
                        self.columns.entry(*other).or_default().extend(super::SAMPLED);
                    }
                }
                self.bench.range_with(&chain, &super::SAMPLED)
            } else {
                self.bench.range(&chain)
            };
            let words = self.answer();
            let judged = super::judged(&words, serial);
            self.note(format!("range judged {judged:?}"));
            if judged != Some(super::Judgement::Good) {
                self.bench.send(super::Event::SegmentsFrom(serial + 1));
                if self.mix.gloas {
                    self.answer();
                }
            }
            for other in &chain {
                if judged == Some(super::Judgement::Good) || self.has(other) || self.pending(other) {
                    self.sent.entry(*other).or_insert((self.now, waits));
                    self.fresh.push(*other);
                }
            }
            if judged != Some(super::Judgement::Good) && !self.has(root) && !self.pending(root) {
                return;
            }
        }
        self.sent.entry(*root).or_insert((self.now, waits));
        self.fresh.push(*root);
        self.counts[2] += 1;
    }

    fn release(&mut self) {
        let slot = self.slot();
        let held: Vec<Root> = self.made.iter().filter(|root| !self.sent.contains_key(*root) && self.slot_of(root) <= slot).copied().collect();
        if !held.is_empty() {
            let root = self.rng.pick(&held);
            self.deliver(&root);
        }
    }

    fn vote(&mut self) {
        let slot = self.slot();
        if slot < 2 {
            return;
        }
        let voted = slot - 1 - self.rng.below(2).min(slot - 2);
        let mut head = self.bench.node.sight().0;
        if self.rng.chance(30) && !self.order.is_empty() {
            let from = self.order.len().saturating_sub(10);
            head = self.rng.pick(&self.order[from..]);
        }
        if self.slot_of(&head) > voted || !self.known.contains(&head) {
            return;
        }
        let who = self.who();
        let mut votes = self.bench.maker.votes(&head, voted, &who).expect("votes");
        if self.mix.gloas && (!self.payload_known(&head) || self.rng.chance(20)) {
            votes = votes.without_payload();
        }
        let mut taken = 0;
        for committee in 0..votes.committees.len() {
            let Some(aggregate) = self.bench.maker.aggregate(&votes, committee).expect("an aggregate") else { continue };
            self.bench.node.act(&Deed::Heard(Topic::Aggregate, aggregate));
            let ticket = self.bench.node.ticket;
            let words = self.answer();
            if super::verdict_of(&words, ticket) == Some(Ruling::Accept) {
                let members: Vec<u32> = votes.committees[committee].iter().zip(&votes.voted[committee]).filter(|(_, voted)| **voted).map(|(member, _)| *member).collect();
                let _ = self.model.on_attestation(&vote_of(&votes), &members, false);
                taken += members.len();
            }
        }
        self.note(format!("votes of slot {voted} for {}: {taken} taken", short(&head)));
        self.counts[3] += 1;
    }

    fn restart(&mut self) {
        let before = self.bench.node.sight();
        self.bench.stop();
        if let Err(why) = self.bench.node.start(false) {
            let files = super::files_of(&self.bench.node.folder).iter().map(|(name, bytes)| format!("{name} {}", bytes.len())).collect::<Vec<String>>().join(", ");
            self.fail(format!("the node does not start again: {why}\nhead before {} justified {}:{} finalized {}:{}\n{files}", short(&before.0), before.2.epoch, short(&before.2.root), before.3.epoch, short(&before.3.root)));
        }
        let (slot, root) = self.bench.node.anchor;
        self.note(format!("restart from slot {slot} {}", short(&root)));
        let mut at = before.0;
        let below = self.slot_of(&root);
        while at != root && self.slot_of(&at) > below {
            at = self.bench.maker.parent_of(&at).expect("a parent");
        }
        if at != root {
            self.fail(format!("the node began again from {} at slot {slot}, which is not below its head {} (justified {}:{}, finalized {}:{})", short(&root), short(&before.0), before.2.epoch, short(&before.2.root), before.3.epoch, short(&before.3.root)));
        }
        let block = if root == self.bench.maker.genesis_root() { None } else { Some(self.block_of(&root)) };
        (self.model, self.world) = Walk::anchored(&self.bench, root, slot, block);
        self.see(self.now);
        let mut order = std::mem::take(&mut self.order);
        order.sort_by_key(|root| self.slot_of(root));
        self.known.clear();
        self.refused.clear();
        self.known.insert(root);
        self.sent.retain(|root, _| order.contains(root));
        let was = std::mem::take(&mut self.full);
        self.fill_from(&was, &root);
        for root in order {
            let made = self.bench.maker.get(&root).expect("a made block");
            let (parent, on_payload) = (made.parent, made.on_payload);
            if self.slot_of(&root) > slot && self.known.contains(&parent) && (!self.mix.gloas || !on_payload || self.full.contains(&parent)) && self.take(&root) {
                self.fill_from(&was, &root);
            }
        }
        self.columns.retain(|root, _| self.known.contains(root));
        if self.mix.gloas {
            let mut held: Vec<Root> = self.known.iter().filter(|root| self.has(root)).copied().collect();
            held.sort();
            for root in held {
                if self.payload_known(&root) != self.full.contains(&root) {
                    self.fail(format!("the payload of {} was {} before the restart and is {} after it", short(&root), if self.full.contains(&root) { "known" } else { "unknown" }, if self.payload_known(&root) { "known" } else { "unknown" }));
                }
            }
        }
        self.answer();
        self.counts[4] += 1;
        let after = self.bench.node.sight();
        let hurried = std::mem::take(&mut self.hurried);
        if after.3.epoch < before.3.epoch && !hurried {
            self.fail(format!("the finalized epoch went back from {} to {} over a restart", before.3.epoch, after.3.epoch));
        }
    }

    fn calm(&mut self) {
        let slots = 12 + self.rng.below(28);
        self.note(format!("{slots} calm slots"));
        for _ in 0..slots {
            let next = self.bench.maker.slot_ms(self.slot() + 1);
            self.tick(next + 300);
            let head = self.bench.node.sight().0;
            let on_payload = !self.mix.gloas || self.payload_known(&head);
            let blobs = (self.mix.blobs && self.slot() % 3 == 0) as usize;
            if let Some(root) = self.build(head, Who::All, on_payload, blobs) {
                self.withheld.remove(&root);
                self.deliver_by(&root, 1);
                for index in super::SAMPLED.into_iter().filter(|_| blobs > 0) {
                    if !self.columns.get(&root).is_some_and(|held| held.contains(&index)) {
                        self.column(&root, index);
                    }
                }
                if self.mix.gloas {
                    self.envelope(&root);
                }
            }
            self.compare();
        }
        self.counts[5] += 1;
    }

    fn go(&mut self, steps: usize) {
        while self.step < steps {
            self.step += 1;
            match self.rng.below(100) {
                0..=29 => self.pass_time(),
                30..=54 => {
                    if let Some(root) = self.make() {
                        if self.rng.chance(75) {
                            self.deliver(&root);
                        }
                    }
                }
                55..=66 => self.release(),
                93..=95 if self.mix.strays => self.stray(),
                80..=92 if self.mix.gloas => self.payload(),
                80..=92 if self.mix.blobs => self.give_columns(),
                67..=95 => self.vote(),
                96..=97 if self.mix.calm => self.calm(),
                96..=97 => self.vote(),
                _ => self.restart(),
            }
            self.compare();
        }
    }
}

fn walked(seed: u64, steps: usize, mix: Mix) -> Walk {
    let mut walk = Walk::new(seed, mix);
    walk.go(steps);
    if std::env::var("SW_WALK_TRACE").is_ok() {
        println!("{}", walk.trace.join("\n"));
    }
    let sight = walk.bench.node.sight();
    println!(
        "walk seed {seed}: {steps} steps, {} slots, {} blocks made, {} delivered, {} known, {} rounds of votes, {} restarts, {} calm stretches, {} times a wrong clock, {} payloads, justified {}, finalized {}",
        walk.slot(),
        walk.counts[1],
        walk.counts[2],
        walk.known.len(),
        walk.counts[3],
        walk.counts[4],
        walk.counts[5],
        walk.counts[6],
        walk.counts[7],
        sight.2.epoch,
        sight.3.epoch
    );
    walk
}

fn walks(mix: Mix, seeds: std::ops::RangeInclusive<u64>, steps: usize) {
    let seeds: Vec<u64> = match std::env::var("SW_WALK_SEED") {
        Ok(seed) => vec![seed.parse().expect("SW_WALK_SEED is a number")],
        Err(_) => {
            let more: u64 = std::env::var("SW_WALKS").ok().and_then(|count| count.parse().ok()).unwrap_or(0);
            seeds.chain(1_000..1_000 + more).collect()
        }
    };
    let steps = std::env::var("SW_WALK_STEPS").ok().and_then(|steps| steps.parse().ok()).unwrap_or(steps);
    let mix = match std::env::var("SW_WALK_KIND") {
        Ok(kind) => Mix { calm: kind.contains("calm"), strays: kind.contains("clock"), gloas: kind.contains("gloas"), blobs: kind.contains("blobs") },
        Err(_) => mix,
    };
    for seed in seeds {
        let walk = walked(seed, steps, mix);
        assert!(walk.counts[1] > steps / 10 && walk.known.len() > 1, "seed {seed}: the walk made too little");
    }
}

#[test]
fn a_random_walk_of_blocks_votes_time_and_restarts_ends_where_the_slow_fork_choice_does() {
    walks(Mix { calm: true, strays: false, gloas: false, blobs: false }, 1..=4, 600);
}

#[test]
fn a_random_walk_that_never_calms_down_ends_where_the_slow_fork_choice_does() {
    walks(Mix { calm: false, strays: false, gloas: false, blobs: false }, 4..=5, 520);
}

#[test]
fn a_random_walk_with_a_clock_that_goes_wrong_ends_where_the_slow_fork_choice_does() {
    walks(Mix { calm: true, strays: true, gloas: false, blobs: false }, 1..=2, 600);
}

#[test]
fn a_random_walk_of_blocks_with_blobs_and_their_columns_ends_where_the_slow_fork_choice_does() {
    walks(Mix { calm: true, strays: false, gloas: false, blobs: true }, 1..=2, 400);
}

#[test]
fn a_random_walk_of_gloas_blocks_and_their_payloads_ends_where_the_slow_fork_choice_does() {
    walks(Mix { calm: true, strays: false, gloas: true, blobs: false }, 1..=2, 500);
}
