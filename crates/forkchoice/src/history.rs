use crate::config::Config;
use crate::door::Block;
use crate::door::Checkpoint;
use crate::door::Hash;
use crate::door::Node;
use crate::door::PayloadVote;
use crate::door::Refusal;
use crate::door::Root;
use crate::door::Status;
use crate::door::Verdict;
use crate::door::Vote;
use crate::door::NO_ROOT;
use crate::model::Model;
use crate::store::Store;
use crate::maker::Maker;
use crate::world::mix;
use crate::world::root_of;
use crate::world::Rng;
use crate::world::World;

#[derive(Clone, PartialEq, Debug)]
pub enum Step {
    Tick(u64),
    Block(Block, Vec<u32>),
    Payload(Root, bool),
    Attest(Vote, Vec<u32>, bool),
    Slash(Vec<u32>),
    PayloadAttest(PayloadVote, Vec<u32>, bool),
    Verdict(Hash, Verdict),
    Confirm,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Setup {
    pub config: Config,
    pub validators: usize,
    pub seed: u64,
    pub anchor_slot: u64,
    pub state_slot: u64,
    pub regular: bool,
    pub verdicts: bool,
    pub calm: bool,
    pub ffg: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Seen {
    pub steps: u64,
    pub blocks: u64,
    pub refused: u64,
    pub votes: u64,
    pub votes_refused: u64,
    pub justified: u64,
    pub finalized: u64,
    pub pruned: u64,
    pub boosted: u64,
    pub boost_withheld: u64,
    pub full_heads: u64,
    pub empty_heads: u64,
    pub reorgs: u64,
    pub proposer_reorgs: u64,
    pub confirmed: u64,
    pub confirmed_recent: u64,
    pub invalidated: u64,
    pub equivocators: u64,
    pub unviable: u64,
    pub no_head: u64,
    pub lost: u64,
    pub optimistic: u64,
    pub ptc_agreed: u64,
    pub confirmed_current: u64,
    pub late_blocks: u64,
    pub moved_votes: u64,
    pub refusals: [u64; 32],
}

impl Seen {
    pub fn add(&mut self, other: &Seen) {
        self.steps += other.steps;
        self.blocks += other.blocks;
        self.refused += other.refused;
        self.votes += other.votes;
        self.votes_refused += other.votes_refused;
        self.justified += other.justified;
        self.finalized += other.finalized;
        self.pruned += other.pruned;
        self.boosted += other.boosted;
        self.boost_withheld += other.boost_withheld;
        self.full_heads += other.full_heads;
        self.empty_heads += other.empty_heads;
        self.reorgs += other.reorgs;
        self.proposer_reorgs += other.proposer_reorgs;
        self.confirmed += other.confirmed;
        self.confirmed_recent += other.confirmed_recent;
        self.invalidated += other.invalidated;
        self.equivocators += other.equivocators;
        self.unviable += other.unviable;
        self.no_head += other.no_head;
        self.lost += other.lost;
        self.optimistic += other.optimistic;
        self.ptc_agreed += other.ptc_agreed;
        self.confirmed_current += other.confirmed_current;
        self.late_blocks += other.late_blocks;
        self.moved_votes += other.moved_votes;
        let mut at = 0;
        while at < self.refusals.len() {
            self.refusals[at] += other.refusals[at];
            at += 1;
        }
    }
}

pub struct Run {
    pub store: Store,
    pub model: Model,
    pub world: World,
    pub setup: Setup,
    pub anchor: Block,
    pub seen: Seen,
    pub last_head: Root,
    pub deep: bool,
}

pub fn short(root: &Root) -> String {
    format!("{:02x}{:02x}{:02x}", root[0], root[1], root[2])
}

pub fn show(step: &Step) -> String {
    match step {
        Step::Tick(time) => format!("tick {}", time),
        Step::Block(block, slashed) => format!(
            "block {} on {} slot {} by {} j {}:{} f {}:{} uj {}:{} uf {}:{} pay {} on {} ok {} slashings {} {:?}",
            short(&block.root),
            short(&block.parent),
            block.slot,
            block.proposer,
            block.justified.epoch,
            short(&block.justified.root),
            block.finalized.epoch,
            short(&block.finalized.root),
            block.unrealized_justified.epoch,
            short(&block.unrealized_justified.root),
            block.unrealized_finalized.epoch,
            short(&block.unrealized_finalized.root),
            short(&block.payload_hash),
            short(&block.parent_payload_hash),
            block.payload_validated,
            block.attester_slashings,
            slashed
        ),
        Step::Payload(root, validated) => format!("payload {} ok {}", short(root), validated),
        Step::Attest(vote, attesters, from_block) => {
            format!("attest slot {} index {} block {} target {}:{} by {:?} from_block {}", vote.slot, vote.index, short(&vote.block), vote.target.epoch, short(&vote.target.root), attesters, from_block)
        }
        Step::Slash(validators) => format!("slash {:?}", validators),
        Step::PayloadAttest(vote, positions, from_block) => {
            format!("ptc block {} slot {} present {} available {} at {:?} from_block {}", short(&vote.block), vote.slot, vote.present, vote.available, positions, from_block)
        }
        Step::Verdict(hash, verdict) => match verdict {
            Verdict::Valid => format!("verdict {} valid", short(hash)),
            Verdict::NotValidated => format!("verdict {} not validated", short(hash)),
            Verdict::Invalid(None) => format!("verdict {} invalid", short(hash)),
            Verdict::Invalid(Some(latest)) => format!("verdict {} invalid, latest valid {}", short(hash), short(latest)),
        },
        Step::Confirm => "confirm".to_string(),
    }
}

fn agree<A: std::fmt::Debug, B: std::fmt::Debug>(what: &str, got: &Result<A, Refusal>, want: &Result<B, &'static str>) -> Result<(), String> {
    if got.is_ok() != want.is_ok() {
        return Err(format!("{}: store {:?}, model {:?}", what, got, want));
    }
    Ok(())
}

fn same<T: PartialEq + std::fmt::Debug>(what: &str, got: T, want: T) -> Result<(), String> {
    if got != want {
        return Err(format!("{}: store {:?}, model {:?}", what, got, want));
    }
    Ok(())
}

fn asked<T>(what: &str, got: Result<T, Refusal>) -> Result<T, String> {
    match got {
        Ok(value) => Ok(value),
        Err(refusal) => Err(format!("{}: store refused with {:?}", what, refusal)),
    }
}

impl Run {
    pub fn new(setup: &Setup) -> Run {
        let config = setup.config;
        let root = root_of(0, setup.seed);
        let epoch = config.epoch_of(setup.state_slot);
        let held = Checkpoint { epoch: epoch.saturating_sub(setup.seed % 3), root: if setup.seed % 3 == 0 { root } else { root_of(1, setup.seed) } };
        let anchor = Block {
            root,
            parent: NO_ROOT,
            slot: setup.anchor_slot,
            proposer: 0,
            justified: held,
            finalized: held,
            unrealized_justified: held,
            unrealized_finalized: held,
            payload_hash: root_of(2, setup.seed),
            parent_payload_hash: root_of(3, setup.seed),
            payload_validated: true,
            attester_slashings: 0,
        };
        let genesis = 1_000_000 + setup.seed % 1_000;
        let mut world = World::new(config, setup.validators, setup.seed);
        world.see(&anchor.root, &anchor.parent, anchor.slot, &[]);
        let store = match Store::new(config, genesis, &anchor, setup.state_slot) {
            Ok(store) => store,
            Err(refusal) => panic!("anchor refused: {:?}", refusal),
        };
        let model = Model::get_forkchoice_store(config, genesis, &anchor, setup.state_slot);
        Run { store, model, world, setup: *setup, anchor, seen: Seen::default(), last_head: root, deep: true }
    }

    fn pruned(&self, root: &Root) -> bool {
        self.model.blocks.contains_key(root) && !self.store.knows(root)
    }

    pub fn apply(&mut self, step: &Step) -> Result<Option<Refusal>, String> {
        self.seen.steps += 1;
        let before = (self.model.justified_checkpoint, self.model.finalized_checkpoint, self.store.blocks());
        let mut refused = None;
        let mut heavy = false;
        match step {
            Step::Tick(time) => {
                let got = self.store.on_tick(*time);
                let want = self.model.on_tick(*time);
                agree("tick", &got, &want)?;
                refused = got.err();
            }
            Step::Block(block, slashed) => {
                heavy = true;
                self.world.see(&block.root, &block.parent, block.slot, slashed);
                let got = self.store.on_block(block, &mut self.world);
                if self.pruned(&block.root) {
                    if got.is_ok() {
                        return Err(format!("block: a pruned block came back: {:?}", got));
                    }
                } else {
                    let want = self.model.on_block(block, &self.world);
                    agree("block", &got, &want)?;
                    if let (Ok(got), Ok(want)) = (&got, &want) {
                        same("block was new", *got, *want)?;
                    }
                }
                match got {
                    Ok(true) => {
                        self.seen.blocks += 1;
                        if block.slot < self.model.get_current_slot() {
                            self.seen.late_blocks += 1;
                        }
                    }
                    Ok(false) => {}
                    Err(refusal) => {
                        self.seen.refused += 1;
                        refused = Some(refusal);
                    }
                }
            }
            Step::Payload(root, validated) => {
                heavy = true;
                let got = self.store.on_payload(root, *validated);
                if self.pruned(root) {
                    if got.is_ok() {
                        return Err("payload: accepted for a pruned block".to_string());
                    }
                } else {
                    let want = self.model.on_execution_payload_envelope(root, *validated);
                    agree("payload", &got, &want)?;
                }
                refused = got.err();
            }
            Step::Attest(vote, attesters, from_block) => {
                let cast = self.store.cast;
                let got = self.store.on_attestation(vote, attesters, *from_block);
                if self.store.cast != cast {
                    self.seen.moved_votes += 1;
                }
                if self.pruned(&vote.block) || self.pruned(&vote.target.root) {
                    if got.is_ok() {
                        return Err("attest: accepted for a pruned block".to_string());
                    }
                } else {
                    let want = self.model.on_attestation(vote, attesters, *from_block);
                    agree("attest", &got, &want)?;
                }
                match got {
                    Ok(()) => self.seen.votes += 1,
                    Err(refusal) => {
                        self.seen.votes_refused += 1;
                        refused = Some(refusal);
                    }
                }
            }
            Step::Slash(validators) => {
                let got = self.store.on_attester_slashing(validators);
                self.model.on_attester_slashing(validators);
                asked("slash", got)?;
                self.seen.equivocators += validators.len() as u64;
            }
            Step::PayloadAttest(vote, positions, from_block) => {
                let got = self.store.on_payload_attestation(vote, positions, *from_block);
                if self.pruned(&vote.block) {
                    if got.is_ok() {
                        return Err("ptc: accepted for a pruned block".to_string());
                    }
                } else {
                    let want = self.model.on_payload_attestation_message(vote, positions, *from_block);
                    agree("ptc", &got, &want)?;
                    if let (Ok(got), Ok(want)) = (&got, &want) {
                        same("ptc counted", *got, *want)?;
                    }
                }
                refused = got.err();
            }
            Step::Verdict(hash, verdict) => {
                heavy = true;
                let tree_root = self.store.tree.roots[0];
                let got = self.store.on_verdict(hash, *verdict);
                let want = self.model.on_verdict(hash, *verdict, &tree_root);
                agree("verdict", &got, &want)?;
                if let (Ok(got), Ok(want)) = (&got, &want) {
                    same("verdict removed", *got, *want)?;
                    self.seen.invalidated += *got as u64;
                }
                refused = got.err();
            }
            Step::Confirm => {
                heavy = true;
                let got = self.store.on_fast_confirmation(&mut self.world);
                asked("confirm", got)?;
                self.model.on_fast_confirmation(&self.world);
                if self.store.confirmed_root() != self.store.finalized().root {
                    self.seen.confirmed += 1;
                    let slot = self.model.blocks[&self.model.fast.confirmed_root].slot;
                    if slot + 2 >= self.model.get_current_slot() {
                        self.seen.confirmed_recent += 1;
                    }
                    if self.model.config.epoch_of(slot) == self.model.get_current_store_epoch() {
                        self.seen.confirmed_current += 1;
                    }
                }
            }
        }
        if self.store.confirm.watch.lost && !self.model.fast.lost {
            if self.setup.regular && self.store.confirm.watch.ran != u64::MAX {
                return Err("fast confirmation lost its blocks although it ran every slot".to_string());
            }
            self.model.fast.lost = true;
            self.seen.lost += 1;
        }
        if self.model.justified_checkpoint != before.0 {
            self.seen.justified += 1;
        }
        if self.model.finalized_checkpoint != before.1 {
            self.seen.finalized += 1;
        }
        if self.store.blocks() < before.2 && !matches!(step, Step::Verdict(_, _)) {
            self.seen.pruned += 1;
        }
        if let Some(refusal) = refused {
            self.seen.refusals[refusal as usize] += 1;
        }
        self.compare(heavy || self.seen.steps % 4 == 0)?;
        Ok(refused)
    }

    fn nodes_of(&self, root: &Root) -> Vec<Node> {
        let mut nodes = vec![Node { root: *root, status: Status::Pending }];
        if self.model.three(root) {
            nodes.push(Node { root: *root, status: Status::Empty });
            if self.model.payloads.contains(root) {
                nodes.push(Node { root: *root, status: Status::Full });
            }
        }
        nodes
    }

    pub fn compare(&mut self, heavy: bool) -> Result<(), String> {
        same("time", self.store.time_ms(), self.model.time_ms)?;
        if !self.store.sums_recounted() {
            return Err("committee sums differ from a recount".to_string());
        }
        if self.store.faults() != 0 {
            return Err(format!("{} reads outside the store's tables", self.store.faults()));
        }
        same("justified", self.store.justified(), self.model.justified_checkpoint)?;
        same("finalized", self.store.finalized(), self.model.finalized_checkpoint)?;
        same("unrealized justified", self.store.unrealized_justified(), self.model.unrealized_justified_checkpoint)?;
        same("unrealized finalized", self.store.unrealized_finalized(), self.model.unrealized_finalized_checkpoint)?;
        same("proposer boost", self.store.proposer_boost_root(), self.model.proposer_boost_root)?;
        let head = asked("head", self.store.head(&mut self.world))?;
        let want = self.model.get_head(&self.world);
        same("head", head, want)?;
        let now = self.model.get_current_slot();
        if head.root != self.last_head {
            if self.model.blocks.contains_key(&self.last_head) && !self.model.is_ancestor(want, Node { root: self.last_head, status: Status::Pending }) {
                self.seen.reorgs += 1;
            }
            self.last_head = head.root;
        }
        match head.status {
            Status::Full => self.seen.full_heads += 1,
            Status::Empty => self.seen.empty_heads += 1,
            Status::Pending => {}
        }
        let mut got = asked("viable", self.store.viable(&mut self.world))?;
        let mut viable = self.model.get_filtered_node_tree();
        got.sort_by_key(|node| (node.root, node.status.number()));
        viable.sort_by_key(|node| (node.root, node.status.number()));
        same("viable", &got, &viable)?;
        if viable.is_empty() {
            self.seen.no_head += 1;
        }
        if self.model.proposer_boost_root != NO_ROOT {
            if self.model.should_apply_proposer_boost(&self.world) {
                self.seen.boosted += 1;
            } else {
                self.seen.boost_withheld += 1;
            }
        }
        if heavy || self.deep {
            for node in viable.iter() {
                let got = asked("weight", self.store.weight(node, &mut self.world))?;
                let want = self.model.get_weight(*node, &self.world);
                if got != want {
                    return Err(format!("weight of {} {:?}: store {}, model {}", short(&node.root), node.status, got, want));
                }
            }
        }
        if heavy {
            let state = self.model.get_checkpoint_state(&self.model.justified_checkpoint, &self.world);
            let roots: Vec<Root> = self.model.blocks.keys().copied().collect();
            let mut known = 0;
            for root in roots.iter() {
                if !self.store.knows(root) {
                    continue;
                }
                known += 1;
                for node in self.nodes_of(root) {
                    let got = asked("attestation weight", self.store.attestation_weight(&node, &mut self.world))?;
                    let want = self.model.get_attestation_score(node, &state);
                    if got != want {
                        return Err(format!("attestation weight of {} {:?}: store {}, model {}", short(&node.root), node.status, got, want));
                    }
                }
                same("payload known", self.store.payload_known(root), self.model.is_payload_verified(root))?;
                if !viable.iter().any(|node| node.root == *root) {
                    self.seen.unviable += 1;
                }
            }
            same("blocks held", self.store.blocks(), known)?;
            let mut who = 0;
            while who < self.setup.validators {
                same("equivocating", self.store.equivocating(who as u32), self.model.equivocating_indices.contains(&(who as u32)))?;
                who += 1;
            }
        }
        let tree_root = self.store.tree.roots[0];
        if head.root != tree_root {
            let block = self.model.blocks[&head.root];
            let hidden = self.model.blocks.iter().any(|(root, other)| other.slot == block.slot && other.proposer == block.proposer && !self.store.knows(root));
            for slot in [now, block.slot + 1] {
                let got = self.store.proposer_head(&head, slot, &mut self.world);
                if self.model.proposer_boost_root == head.root {
                    same("proposer head refusal", got, Err(Refusal::BoostNotWornOff))?;
                } else if !hidden {
                    let want = self.model.get_proposer_head(head, slot, &self.world);
                    let got = asked("proposer head", got)?;
                    same("proposer head", Ok(got), want)?;
                    if got != head {
                        self.seen.proposer_reorgs += 1;
                    }
                }
            }
        }
        if self.model.three(&head.root) {
            for node in self.nodes_of(&head.root) {
                for slot in [now, self.model.blocks[&head.root].slot + 1] {
                    let got = self.store.should_build_on_full(&node, slot);
                    let want = self.model.should_build_on_full(node, slot);
                    agree("build on full", &got, &want)?;
                    if let (Ok(got), Ok(want)) = (got, want) {
                        same("build on full", got, want)?;
                    }
                }
            }
        }
        for root in [head.root, self.model.proposer_boost_root, self.model.blocks[&head.root].parent] {
            if !self.store.knows(&root) || !self.model.blocks.contains_key(&root) {
                continue;
            }
            let got = self.store.payload_votes(&root);
            let want = (self.model.payload_timeliness_vote[&root].clone(), self.model.payload_data_availability_vote[&root].clone());
            same("payload votes", got, Some(want))?;
            if let Some(at) = self.store.at(&root) {
                for side in [true, false] {
                    same("payload timeliness", self.store.payload_timeliness(at, side), self.model.payload_timeliness(&root, side))?;
                    same("payload availability", self.store.payload_availability(at, side), self.model.payload_data_availability(&root, side))?;
                }
                if self.model.payload_timeliness(&root, true) && self.model.payload_data_availability(&root, true) {
                    self.seen.ptc_agreed += 1;
                }
            }
            for node in self.nodes_of(&root) {
                let got = asked("optimistic", self.store.is_optimistic(&node))?;
                same("optimistic", got, self.model.is_optimistic(node))?;
                if got {
                    self.seen.optimistic += 1;
                }
                let got = asked("verified ancestor", self.store.latest_verified_ancestor(&node))?;
                let want = self.model.latest_verified_ancestor(node);
                if self.store.knows(&want.root) {
                    same("verified ancestor", got, want)?;
                }
            }
            let dependent = self.model.blocks[&root].slot + now % 3;
            let got = asked("dependent root", self.store.is_valid_dependent_root(&root, dependent, &mut self.world))?;
            same("dependent root", got, self.model.is_valid_dependent_root(&root, dependent, &self.world))?;
        }
        let fast = self.model.seen_fast();
        same("confirmed", self.store.confirmed_root(), fast.confirmed_root)?;
        same("previous slot head", self.store.previous_slot_head(), fast.previous_slot_head)?;
        same("current slot head", self.store.current_slot_head(), fast.current_slot_head)?;
        same("previous observed", self.store.previous_epoch_observed_justified(), fast.previous_epoch_observed_justified_checkpoint)?;
        same("current observed", self.store.current_epoch_observed_justified(), fast.current_epoch_observed_justified_checkpoint)?;
        same("greatest unrealized", self.store.previous_epoch_greatest_unrealized(), fast.previous_epoch_greatest_unrealized_checkpoint)?;
        same("safe hash", self.store.safe_execution_hash(), self.model.get_safe_execution_block_hash())?;
        if heavy && self.store.knows(&fast.confirmed_root) {
            for before in [head.root, self.model.blocks[&head.root].parent, self.model.justified_checkpoint.root] {
                if self.store.knows(&before) {
                    let got = asked("restart", self.store.restart_resilient_confirmed_root(&before, &mut self.world))?;
                    same("restart", got, self.model.get_restart_resilient_confirmed_root(&before, &self.world))?;
                }
            }
        }
        Ok(())
    }
}

pub fn replay(setup: &Setup, steps: &[Step]) -> Result<Seen, String> {
    let mut run = Run::new(setup);
    run.compare(true)?;
    let mut at = 0;
    while at < steps.len() {
        if let Err(found) = run.apply(&steps[at]) {
            return Err(format!("step {} ({}): {}", at, show(&steps[at]), found));
        }
        at += 1;
    }
    Ok(run.seen)
}

pub fn shrink(setup: &Setup, steps: &[Step]) -> Vec<Step> {
    let mut held: Vec<Step> = steps.to_vec();
    let mut chunk = held.len() / 2;
    while chunk >= 1 {
        let mut from = 0;
        while from < held.len() {
            let to = (from + chunk).min(held.len());
            let mut tried: Vec<Step> = Vec::with_capacity(held.len());
            tried.extend_from_slice(&held[..from]);
            tried.extend_from_slice(&held[to..]);
            if replay(setup, &tried).is_err() {
                held = tried;
            } else {
                from = to;
            }
        }
        chunk /= 2;
    }
    held
}

pub fn setup_of(seed: u64, config: Config) -> Setup {
    let mut rng = Rng(mix(seed, 0x5e7));
    let per_epoch = config.slots_per_epoch as usize;
    let validators = per_epoch * (2 + rng.below(6) as usize) + rng.below(per_epoch as u64) as usize;
    let anchor_slot = rng.pick(&[0, 0, 0, 5, 16, 100]);
    let state_slot = anchor_slot + if rng.chance(25) { rng.below(12) } else { 0 };
    Setup { config, validators, seed, anchor_slot, state_slot, regular: !rng.chance(25), verdicts: rng.chance(40), calm: rng.chance(50), ffg: rng.pick(&[4, 22, 22, 45]) }
}

pub fn history(setup: &Setup, length: usize) -> Result<Seen, String> {
    let mut maker = Maker::new(setup);
    if let Err(found) = maker.run.compare(true) {
        return Err(format!("at the start: {}", found));
    }
    match maker.work(length) {
        Ok(()) => Ok(maker.run.seen),
        Err(found) => {
            let small = shrink(setup, &maker.steps);
            let mut text = format!("seed {} failed: {}\nsetup {:?}\nshrunk from {} to {} steps:\n", setup.seed, found, setup, maker.steps.len(), small.len());
            for step in small.iter() {
                text.push_str(&show(step));
                text.push('\n');
            }
            if let Err(again) = replay(setup, &small) {
                text.push_str(&format!("shrunk history fails with: {}\n", again));
            }
            Err(text)
        }
    }
}
