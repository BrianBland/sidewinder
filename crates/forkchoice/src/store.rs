use keyed::lawful::HashMap;
use keyed::lawful::HashSet;

use crate::amiss::Amiss;
use crate::config::Config;
use crate::confirm::Confirm;
use crate::door::Block;
use crate::door::Chain;
use crate::door::Checkpoint;
use crate::door::Hash;
use crate::door::Node;
use crate::door::PayloadVote;
use crate::door::Refusal;
use crate::door::Root;
use crate::door::Status;
use crate::door::Vote;
use crate::door::NO_ROOT;
use crate::stakes::raw_of;
use crate::tree::Leaf;
use crate::tree::Sight;
use crate::tree::Tree;
use crate::tree::EMPTY;
use crate::tree::FILLED;
use crate::tree::FINAL;
use crate::tree::FULL;
use crate::tree::FULL_INVALID;
use crate::tree::PENDING;
use crate::tree::PTC_AGREED;
use crate::tree::PTC_TIMELY;
use crate::tree::THREE;
use crate::tree::TIMELY;
use crate::units::component;
use crate::units::fraction;
use crate::votes::padded;
use crate::votes::Votes;
use crate::votes::BLOCKS_MOST;
use crate::votes::LATEST;
use crate::votes::NONE;

const SOURCES_KEPT: usize = 5;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Source {
    pub checkpoint: Checkpoint,
    pub stakes: Vec<u16>,
    pub voting: u64,
    pub active: u64,
    pub used: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ptc {
    pub seen: Vec<u64>,
    pub present: Vec<u64>,
    pub available: Vec<u64>,
    pub present_yes: u32,
    pub available_yes: u32,
    pub cast: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cast {
    pub node: u32,
    pub when: u32,
    pub bar: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Weak {
    pub block: u32,
    pub equivocators: usize,
    pub source: Checkpoint,
    pub sum: u64,
}

pub struct Store {
    pub(crate) config: Config,
    pub(crate) genesis_ms: u64,
    pub(crate) time_ms: u64,
    pub(crate) tree: Tree,
    pub(crate) votes: Votes,
    pub(crate) index: HashMap<Root, u32>,
    pub(crate) justified: Checkpoint,
    pub(crate) justified_at: u32,
    pub(crate) finalized: Checkpoint,
    pub(crate) finalized_at: u32,
    pub(crate) unrealized_justified: Checkpoint,
    pub(crate) unrealized_justified_at: u32,
    pub(crate) unrealized_finalized: Checkpoint,
    pub(crate) unrealized_finalized_at: u32,
    pub(crate) boost: u32,
    pub(crate) sources: Vec<Source>,
    pub(crate) installed: Option<Checkpoint>,
    pub(crate) fresh: bool,
    weighed: bool,
    pub(crate) cast: u64,
    pub(crate) shape: u64,
    pub(crate) clock: u64,
    pub(crate) ptc: HashMap<u32, Ptc>,
    pub(crate) optimistic: HashSet<Hash>,
    pub(crate) invalid: Vec<(Root, u64)>,
    pub(crate) weak: Option<Weak>,
    pub(crate) prune_due: bool,
    pub(crate) confirm: Confirm,
    pub(crate) members: Vec<u32>,
    pub(crate) amiss: Amiss,
}

pub(crate) fn stakes_of<'a>(sources: &'a [Source], amiss: &Amiss, held: usize) -> &'a [u16] {
    match sources.get(held) {
        Some(source) => source.stakes.as_slice(),
        None => {
            amiss.note();
            &[]
        }
    }
}

pub fn component_ms(config: &Config, basis_points: u64) -> u64 {
    component(basis_points, config.slot_ms)
}

pub fn committee_fraction(config: &Config, total: u64, percent: u64) -> u64 {
    fraction(total, config.increment, config.slots_per_epoch, percent)
}

impl Store {
    pub fn new(config: Config, genesis_ms: u64, anchor: &Block, state_slot: u64) -> Result<Store, Refusal> {
        if !config.sound() || state_slot > LATEST || anchor.slot > state_slot {
            return Err(Refusal::Config);
        }
        let time_ms = match state_slot.checked_mul(config.slot_ms).and_then(|span| span.checked_add(genesis_ms)) {
            Some(time_ms) => time_ms,
            None => return Err(Refusal::Config),
        };
        let epoch = config.epoch_of(state_slot);
        let checkpoint = Checkpoint { epoch, root: anchor.root };
        let three = config.gloas_at(anchor.slot);
        let mut tree = Tree::new();
        tree.push(&Leaf {
            root: anchor.root,
            parent: NONE,
            side: 0,
            slot: anchor.slot,
            proposer: anchor.proposer,
            flags: FINAL | if three { THREE | TIMELY | PTC_TIMELY } else { 0 },
            justified_epoch: anchor.justified.epoch,
            unrealized: checkpoint,
            target: NONE,
            payload_hash: anchor.payload_hash,
            parent_payload_hash: anchor.parent_payload_hash,
        });
        let mut votes = Votes::starting(0, config.start_of(config.epoch_of(anchor.slot)) as u32);
        votes.opened();
        let mut index: HashMap<Root, u32> = HashMap::default();
        index.insert(anchor.root, 0);
        Ok(Store {
            config,
            genesis_ms,
            time_ms,
            tree,
            votes,
            index,
            justified: checkpoint,
            justified_at: 0,
            finalized: checkpoint,
            finalized_at: 0,
            unrealized_justified: checkpoint,
            unrealized_justified_at: 0,
            unrealized_finalized: checkpoint,
            unrealized_finalized_at: 0,
            boost: NONE,
            sources: Vec::new(),
            installed: None,
            fresh: false,
            weighed: false,
            cast: 0,
            shape: 0,
            clock: 0,
            ptc: HashMap::default(),
            optimistic: HashSet::default(),
            invalid: Vec::new(),
            weak: None,
            prune_due: false,
            confirm: Confirm::new(checkpoint),
            members: Vec::new(),
            amiss: Amiss::new(),
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn time_ms(&self) -> u64 {
        self.time_ms
    }

    pub fn genesis_ms(&self) -> u64 {
        self.genesis_ms
    }

    pub fn faults(&self) -> u64 {
        self.amiss.count() as u64 + self.tree.amiss.count() as u64 + self.votes.amiss.count() as u64
    }

    pub(crate) fn lost(&self) -> Refusal {
        self.amiss.note();
        Refusal::Broken
    }

    pub(crate) fn sum(&self, left: u64, right: u64) -> u64 {
        match left.checked_add(right) {
            Some(sum) => sum,
            None => {
                self.amiss.note();
                u64::MAX
            }
        }
    }

    pub(crate) fn less(&self, left: u64, right: u64) -> u64 {
        match left.checked_sub(right) {
            Some(rest) => rest,
            None => {
                self.amiss.note();
                0
            }
        }
    }

    pub(crate) fn times(&self, left: u64, right: u64) -> u64 {
        match left.checked_mul(right) {
            Some(product) => product,
            None => {
                self.amiss.note();
                u64::MAX
            }
        }
    }

    pub(crate) fn whole(&self, held: usize) -> u64 {
        match self.sources.get(held) {
            Some(source) => self.times(source.active.max(1), self.config.increment),
            None => {
                self.amiss.note();
                0
            }
        }
    }

    pub(crate) fn voting_at(&self, held: usize) -> u64 {
        match self.sources.get(held) {
            Some(source) => source.voting,
            None => {
                self.amiss.note();
                0
            }
        }
    }

    pub fn now(&self) -> u64 {
        self.time_ms.saturating_sub(self.genesis_ms).checked_div(self.config.slot_ms).unwrap_or(0)
    }

    pub fn epoch(&self) -> u64 {
        self.config.epoch_of(self.now())
    }

    pub fn into_slot_ms(&self) -> u64 {
        self.time_ms.saturating_sub(self.genesis_ms).checked_rem(self.config.slot_ms).unwrap_or(0)
    }

    pub fn justified(&self) -> Checkpoint {
        self.justified
    }

    pub fn finalized(&self) -> Checkpoint {
        self.finalized
    }

    pub fn unrealized_justified(&self) -> Checkpoint {
        self.unrealized_justified
    }

    pub fn unrealized_finalized(&self) -> Checkpoint {
        self.unrealized_finalized
    }

    pub fn proposer_boost_root(&self) -> Root {
        if self.boost == NONE { NO_ROOT } else { self.tree.root(self.boost) }
    }

    pub fn blocks(&self) -> usize {
        self.tree.len()
    }

    pub fn oldest(&self) -> (Root, u64) {
        (self.tree.root(0), self.tree.slot(0))
    }

    pub fn validators(&self) -> usize {
        self.votes.len()
    }

    pub fn knows(&self, root: &Root) -> bool {
        self.index.contains_key(root)
    }

    pub fn slot_of(&self, root: &Root) -> Option<u64> {
        self.at(root).map(|at| self.tree.slot(at))
    }

    pub fn parent_of(&self, root: &Root) -> Option<Root> {
        let at = self.at(root)?;
        let parent = self.tree.parent(at);
        if parent == NONE { None } else { Some(self.tree.root(parent)) }
    }

    pub fn payload_known(&self, root: &Root) -> bool {
        match self.at(root) {
            Some(at) => self.verified(at),
            None => false,
        }
    }

    pub fn equivocating(&self, validator: u32) -> bool {
        self.votes.equivocated(validator)
    }

    pub(crate) fn at(&self, root: &Root) -> Option<u32> {
        self.index.get(root).copied()
    }

    pub(crate) fn verified(&self, at: u32) -> bool {
        let flags = self.tree.flags(at);
        flags & THREE == 0 || flags & FULL != 0
    }

    pub(crate) fn node(&self, node: &Node) -> Option<u32> {
        let at = self.at(&node.root)?;
        let pending = at.wrapping_mul(3);
        let id = if self.tree.has(at, THREE) {
            pending.wrapping_add(match node.status {
                Status::Pending => PENDING,
                Status::Empty => EMPTY,
                Status::Full => FILLED,
            })
        } else {
            pending
        };
        if self.tree.exists(id) { Some(id) } else { None }
    }

    pub(crate) fn named(&self, node: u32) -> Node {
        let status = match node % 3 {
            EMPTY => Status::Empty,
            FILLED => Status::Full,
            _ => Status::Pending,
        };
        Node { root: self.tree.root(node / 3), status }
    }

    pub fn on_tick(&mut self, time_ms: u64) -> Result<(), Refusal> {
        if time_ms < self.genesis_ms {
            return Err(Refusal::BeforeGenesis);
        }
        match (time_ms - self.genesis_ms).checked_div(self.config.slot_ms) {
            Some(slot) if slot <= LATEST => {}
            _ => return Err(Refusal::SlotTooLarge),
        }
        let before = self.now();
        self.time_ms = time_ms;
        let after = self.now();
        if after != before {
            self.fresh = false;
        }
        if after > before {
            self.boost = NONE;
            if self.config.epoch_of(after) > self.config.epoch_of(before) {
                let justified = (self.unrealized_justified, self.unrealized_justified_at);
                let finalized = (self.unrealized_finalized, self.unrealized_finalized_at);
                self.update_checkpoints(justified, finalized);
            }
        }
        self.prune();
        Ok(())
    }

    fn update_checkpoints(&mut self, justified: (Checkpoint, u32), finalized: (Checkpoint, u32)) {
        if justified.0.epoch > self.justified.epoch {
            self.justified = justified.0;
            self.justified_at = justified.1;
            self.fresh = false;
        }
        if finalized.0.epoch > self.finalized.epoch {
            self.finalized = finalized.0;
            self.finalized_at = finalized.1;
            self.fresh = false;
            self.prune_due = true;
            self.mark_final();
        }
    }

    fn mark_final(&mut self) {
        let start = self.config.start_of(self.finalized.epoch);
        let blocks = self.tree.len() as u32;
        let mut at = 0;
        while at < blocks {
            let parent = self.tree.parent(at);
            let on = if self.finalized.epoch == 0 {
                true
            } else if self.tree.slot(at) <= start || parent == NONE {
                at == self.finalized_at
            } else {
                self.tree.has(parent, FINAL)
            };
            if on {
                self.tree.raise(at, FINAL);
            } else {
                self.tree.lower(at, FINAL);
            }
            at += 1;
        }
    }

    fn resolve(&self, checkpoint: &Checkpoint, block: &Block) -> Result<u32, Refusal> {
        if checkpoint.root == block.root {
            return Ok(self.tree.len() as u32);
        }
        match self.at(&checkpoint.root) {
            Some(at) => Ok(at),
            None => Err(Refusal::UnknownCheckpoint),
        }
    }

    pub fn admit(&self, block: &Block) -> Result<Option<u32>, Refusal> {
        if self.knows(&block.root) {
            return Ok(None);
        }
        if self.invalid.iter().any(|gone| gone.0 == block.root || gone.0 == block.parent) {
            return Err(Refusal::InvalidPayload);
        }
        let parent = match self.at(&block.parent) {
            Some(parent) => parent,
            None => return Err(Refusal::UnknownParent),
        };
        if block.slot > LATEST {
            return Err(Refusal::SlotTooLarge);
        }
        if self.tree.len() >= BLOCKS_MOST {
            return Err(Refusal::TooManyBlocks);
        }
        if self.config.gloas_at(block.slot) && self.tree.has(parent, THREE) && block.parent_payload_hash == self.tree.payload_hash(parent) {
            if self.tree.has(parent, FULL_INVALID) {
                return Err(Refusal::InvalidPayload);
            }
            if !self.tree.has(parent, FULL) {
                return Err(Refusal::UnknownPayload);
            }
        }
        if self.now() < block.slot {
            return Err(Refusal::FutureSlot);
        }
        if block.slot <= self.config.start_of(self.finalized.epoch) {
            return Err(Refusal::BeforeFinalized);
        }
        if !self.tree.has(parent, FINAL) {
            return Err(Refusal::NotFinalizedDescendant);
        }
        if self.config.epoch_of(block.slot) >= self.config.attester_slashings_disabled_epoch && block.attester_slashings != 0 {
            return Err(Refusal::SlashingsDisabled);
        }
        Ok(Some(parent))
    }

    pub fn on_block<C: Chain>(&mut self, block: &Block, chain: &mut C) -> Result<bool, Refusal> {
        let parent = match self.admit(block)? {
            Some(parent) => parent,
            None => return Ok(false),
        };
        let config = self.config;
        let justified = (block.justified, if block.justified.epoch > self.justified.epoch { self.resolve(&block.justified, block)? } else { NONE });
        let finalized = (block.finalized, if block.finalized.epoch > self.finalized.epoch { self.resolve(&block.finalized, block)? } else { NONE });
        let pulled_justified = (
            block.unrealized_justified,
            if block.unrealized_justified.epoch > self.unrealized_justified.epoch.min(self.justified.epoch) { self.resolve(&block.unrealized_justified, block)? } else { NONE },
        );
        let pulled_finalized = (
            block.unrealized_finalized,
            if block.unrealized_finalized.epoch > self.unrealized_finalized.epoch.min(self.finalized.epoch) { self.resolve(&block.unrealized_finalized, block)? } else { NONE },
        );
        let three = config.gloas_at(block.slot);
        let current = self.now() == block.slot;
        let into = self.into_slot_ms();
        let due = component_ms(&config, if three { config.attestation_due_bps_gloas } else { config.attestation_due_bps });
        let timely = current && into < due;
        let ptc_timely = three && current && into < component_ms(&config, config.payload_attestation_due_bps);
        let mut boosted = false;
        if timely && self.boost == NONE {
            let head = self.head_at(chain)? / 3;
            let lookahead = config.start_of(self.epoch().saturating_sub(config.min_seed_lookahead)).saturating_sub(1);
            boosted = self.tree.ancestor(head, lookahead) == self.tree.ancestor(parent, lookahead);
        }
        let parent_three = self.tree.has(parent, THREE);
        let side = if three && parent_three && block.parent_payload_hash == self.tree.payload_hash(parent) { 1 } else { 0 };
        let parent_slot = self.tree.slot(parent);
        let target = if config.offset_of(block.slot) == 0 {
            NONE
        } else if config.epoch_of(parent_slot) < config.epoch_of(block.slot) {
            parent
        } else {
            self.tree.target(parent)
        };
        let mut flags = FINAL;
        if three {
            flags |= THREE;
        }
        if timely {
            flags |= TIMELY;
        }
        if ptc_timely {
            flags |= PTC_TIMELY;
        }
        let at = self.tree.push(&Leaf {
            root: block.root,
            parent,
            side,
            slot: block.slot,
            proposer: block.proposer,
            flags,
            justified_epoch: block.justified.epoch,
            unrealized: block.unrealized_justified,
            target,
            payload_hash: block.payload_hash,
            parent_payload_hash: block.parent_payload_hash,
        });
        self.votes.opened();
        self.index.insert(block.root, at);
        if !block.payload_validated && !three {
            self.optimistic.insert(block.payload_hash);
        }
        self.fresh = false;
        self.shape = self.shape.wrapping_add(1);
        if boosted {
            self.boost = at;
        }
        self.update_checkpoints(justified, finalized);
        if pulled_justified.0.epoch > self.unrealized_justified.epoch {
            self.unrealized_justified = pulled_justified.0;
            self.unrealized_justified_at = pulled_justified.1;
        }
        if pulled_finalized.0.epoch > self.unrealized_finalized.epoch {
            self.unrealized_finalized = pulled_finalized.0;
            self.unrealized_finalized_at = pulled_finalized.1;
        }
        if config.epoch_of(block.slot) < self.epoch() {
            self.update_checkpoints(pulled_justified, pulled_finalized);
        }
        self.prune();
        Ok(true)
    }

    pub fn on_payload(&mut self, root: &Root, validated: bool) -> Result<(), Refusal> {
        let at = match self.at(root) {
            Some(at) => at,
            None => return Err(Refusal::UnknownBlock),
        };
        if !self.tree.has(at, THREE) {
            return Ok(());
        }
        if self.tree.has(at, FULL_INVALID) {
            return Err(Refusal::InvalidPayload);
        }
        if !self.tree.has(at, FULL) {
            self.tree.raise(at, FULL);
            self.fresh = false;
            self.shape = self.shape.wrapping_add(1);
            if !validated {
                self.optimistic.insert(self.tree.payload_hash(at));
            }
        }
        Ok(())
    }

    pub fn judge(&self, vote: &Vote, from_block: bool) -> Result<Cast, Refusal> {
        let config = &self.config;
        let now = self.now();
        let epoch = config.epoch_of(now);
        if !from_block {
            if vote.target.epoch > epoch {
                return Err(Refusal::FutureEpoch);
            }
            if vote.target.epoch.saturating_add(1) < epoch {
                return Err(Refusal::PastEpoch);
            }
        }
        if vote.slot > LATEST {
            return Err(Refusal::SlotTooLarge);
        }
        if vote.target.epoch != config.epoch_of(vote.slot) {
            return Err(Refusal::TargetNotOfSlot);
        }
        let target = match self.at(&vote.target.root) {
            Some(target) => target,
            None => return Err(Refusal::UnknownTarget),
        };
        let at = match self.at(&vote.block) {
            Some(at) => at,
            None => return Err(Refusal::UnknownBlock),
        };
        let slot = self.tree.slot(at);
        if slot > vote.slot {
            return Err(Refusal::BlockAfterSlot);
        }
        let gloas = config.gloas_at(vote.slot);
        let mut node = at.wrapping_mul(3);
        if gloas {
            if vote.index > 1 || (slot == vote.slot && vote.index != 0) {
                return Err(Refusal::PayloadIndex);
            }
            if vote.index == 1 && !self.verified(at) {
                return Err(Refusal::UnknownPayload);
            }
            if self.tree.has(at, THREE) && slot < vote.slot {
                node = node.wrapping_add(if vote.index == 1 { FILLED } else { EMPTY });
            }
        }
        let found = if config.epoch_of(slot) == vote.target.epoch { self.tree.target(at) } else { at };
        if found != target {
            return Err(Refusal::TargetMismatch);
        }
        if now <= vote.slot {
            return Err(Refusal::FutureSlot);
        }
        let when = (vote.slot as u32).wrapping_add(1);
        let bar = if gloas { when } else { (config.start_of(vote.target.epoch) as u32).wrapping_add(1) };
        Ok(Cast { node, when, bar })
    }

    pub(crate) fn roomy(&mut self, validators: usize) -> Result<(), Refusal> {
        if validators > self.config.validators_most {
            return Err(Refusal::ValidatorTooLarge);
        }
        if validators > self.votes.len() {
            self.votes.grow(validators);
            for source in self.sources.iter_mut() {
                padded(&mut source.stakes, validators);
            }
        }
        Ok(())
    }

    pub(crate) fn source(&self, checkpoint: &Checkpoint) -> Option<usize> {
        self.sources.iter().position(|source| source.checkpoint == *checkpoint)
    }

    pub fn on_attestation(&mut self, vote: &Vote, attesters: &[u32], from_block: bool) -> Result<(), Refusal> {
        let cast = self.judge(vote, from_block)?;
        let mut most = 0;
        for &who in attesters {
            most = most.max((who as usize).saturating_add(1));
        }
        self.roomy(most)?;
        let (moved, weighed) = self.votes.cast(attesters, cast.node, cast.when, cast.bar, &mut self.tree.direct, self.config.increment);
        if moved {
            self.cast = self.cast.wrapping_add(1);
        }
        if weighed {
            self.fresh = false;
            self.weighed = false;
        }
        Ok(())
    }

    pub fn on_attester_slashing(&mut self, validators: &[u32]) -> Result<(), Refusal> {
        let mut most = 0;
        for &who in validators {
            most = most.max((who as usize).saturating_add(1));
        }
        self.roomy(most)?;
        for &who in validators {
            if self.votes.equivocate(who, &mut self.tree.direct, self.config.increment) {
                self.fresh = false;
                self.weighed = false;
                self.cast = self.cast.wrapping_add(1);
            }
        }
        Ok(())
    }

    pub fn on_payload_attestation(&mut self, vote: &PayloadVote, positions: &[u32], from_block: bool) -> Result<bool, Refusal> {
        let at = match self.at(&vote.block) {
            Some(at) => at,
            None => return Err(Refusal::UnknownBlock),
        };
        if vote.slot != self.tree.slot(at) {
            return Ok(false);
        }
        let size = self.config.ptc_size;
        if positions.is_empty() || positions.iter().any(|place| *place as usize >= size) || !self.tree.has(at, THREE) {
            return Err(Refusal::NotInCommittee);
        }
        if !from_block && vote.slot != self.now() {
            return Err(Refusal::NotCurrentSlot);
        }
        let words = size.saturating_add(63) / 64;
        let timely_most = (size as u64).checked_div(self.config.payload_timely_threshold_denominator).unwrap_or(u64::MAX);
        let available_most = (size as u64).checked_div(self.config.data_availability_threshold_denominator).unwrap_or(u64::MAX);
        let ptc = self.ptc.entry(at).or_insert_with(|| Ptc { seen: vec![0; words], present: vec![0; words], available: vec![0; words], present_yes: 0, available_yes: 0, cast: 0 });
        let most = ptc.seen.len().min(ptc.present.len()).min(ptc.available.len());
        let mut cast = ptc.cast;
        let mut present_yes = ptc.present_yes;
        let mut available_yes = ptc.available_yes;
        if let (Some(seen), Some(present), Some(available)) = (ptc.seen.get_mut(..most), ptc.present.get_mut(..most), ptc.available.get_mut(..most)) {
            for &place in positions {
                let word = place as usize / 64;
                let bit = 1u64 << (place % 64);
                if let (Some(seen), Some(present), Some(available)) = (seen.get_mut(word), present.get_mut(word), available.get_mut(word)) {
                    if *seen & bit == 0 {
                        *seen |= bit;
                        cast = cast.wrapping_add(1);
                    } else {
                        if *present & bit != 0 {
                            present_yes = present_yes.wrapping_sub(1);
                        }
                        if *available & bit != 0 {
                            available_yes = available_yes.wrapping_sub(1);
                        }
                    }
                    if vote.present {
                        *present |= bit;
                        present_yes = present_yes.wrapping_add(1);
                    } else {
                        *present &= !bit;
                    }
                    if vote.available {
                        *available |= bit;
                        available_yes = available_yes.wrapping_add(1);
                    } else {
                        *available &= !bit;
                    }
                }
            }
        }
        ptc.cast = cast;
        ptc.present_yes = present_yes;
        ptc.available_yes = available_yes;
        let agreed = ptc.present_yes as u64 > timely_most && ptc.available_yes as u64 > available_most;
        if agreed {
            self.tree.raise(at, PTC_AGREED);
        } else {
            self.tree.lower(at, PTC_AGREED);
        }
        self.fresh = false;
        Ok(true)
    }

    pub fn payload_votes(&self, root: &Root) -> Option<(Vec<Option<bool>>, Vec<Option<bool>>)> {
        let at = self.at(root)?;
        let size = self.config.ptc_size;
        let mut present = vec![None; size];
        let mut available = vec![None; size];
        if let Some(ptc) = self.ptc.get(&at) {
            let mut place = 0;
            while place < size {
                let bit = 1u64 << (place % 64);
                if let (Some(seen), Some(yes), Some(there), Some(first), Some(second)) = (ptc.seen.get(place / 64), ptc.present.get(place / 64), ptc.available.get(place / 64), present.get_mut(place), available.get_mut(place)) {
                    if *seen & bit != 0 {
                        *first = Some(*yes & bit != 0);
                        *second = Some(*there & bit != 0);
                    }
                }
                place += 1;
            }
        }
        Some((present, available))
    }

    pub(crate) fn payload_timeliness(&self, at: u32, timely: bool) -> bool {
        if !self.tree.has(at, FULL) {
            return !timely;
        }
        let (yes, cast) = match self.ptc.get(&at) {
            Some(ptc) => (ptc.present_yes, ptc.cast),
            None => (0, 0),
        };
        let agreeing = if timely { yes } else { cast.saturating_sub(yes) };
        agreeing as u64 > (self.config.ptc_size as u64).checked_div(self.config.payload_timely_threshold_denominator).unwrap_or(u64::MAX)
    }

    pub(crate) fn payload_availability(&self, at: u32, available: bool) -> bool {
        if !self.tree.has(at, FULL) {
            return !available;
        }
        let (yes, cast) = match self.ptc.get(&at) {
            Some(ptc) => (ptc.available_yes, ptc.cast),
            None => (0, 0),
        };
        let agreeing = if available { yes } else { cast.saturating_sub(yes) };
        agreeing as u64 > (self.config.ptc_size as u64).checked_div(self.config.data_availability_threshold_denominator).unwrap_or(u64::MAX)
    }

    pub(crate) fn fetch<C: Chain>(&mut self, checkpoint: &Checkpoint, chain: &mut C) -> Result<usize, Refusal> {
        self.clock = self.clock.wrapping_add(1);
        let clock = self.clock;
        if let Some(found) = self.source(checkpoint) {
            if let Some(source) = self.sources.get_mut(found) {
                source.used = clock;
            }
            return Ok(found);
        }
        let balances = match chain.balances(checkpoint) {
            Some(balances) => balances,
            None => return Err(Refusal::NoBalances),
        };
        if !balances.sound(self.config.validators_most) {
            return Err(Refusal::NoBalances);
        }
        self.roomy(balances.stakes.len())?;
        let mut stakes = balances.stakes;
        padded(&mut stakes, self.votes.len());
        if self.sources.len() >= SOURCES_KEPT {
            let mut oldest: Option<(usize, u64)> = None;
            for (at, source) in self.sources.iter().enumerate() {
                let held = Some(source.checkpoint) == self.installed || source.checkpoint == self.justified;
                let older = match oldest {
                    Some((_, used)) => source.used < used,
                    None => true,
                };
                if !held && older {
                    oldest = Some((at, source.used));
                }
            }
            if let Some((at, _)) = oldest {
                if at < self.sources.len() {
                    self.sources.swap_remove(at);
                }
            }
        }
        self.sources.push(Source { checkpoint: *checkpoint, stakes, voting: balances.voting, active: balances.active, used: clock });
        Ok(self.sources.len().saturating_sub(1))
    }

    fn sight(&self, boost_gwei: u64) -> Sight {
        let now = self.now();
        let epoch = self.config.epoch_of(now);
        Sight { now, epoch, epoch_start: self.config.start_of(epoch), justified_epoch: self.justified.epoch, boost: self.boost, boost_gwei }
    }

    pub(crate) fn settle<C: Chain>(&mut self, chain: &mut C) -> Result<(), Refusal> {
        if self.justified_at == NONE || self.finalized_at == NONE {
            return Err(Refusal::UnknownCheckpoint);
        }
        if self.installed != Some(self.justified) {
            let justified = self.justified;
            let held = self.fetch(&justified, chain)?;
            let before = self.installed.and_then(|before| self.source(&before)).and_then(|before| self.sources.get(before)).map(|before| &before.stakes[..]);
            let stakes = match self.sources.get(held) {
                Some(source) => &source.stakes[..],
                None => return Err(self.lost()),
            };
            self.votes.install(before, stakes, &mut self.tree.direct, self.config.increment);
            self.installed = Some(justified);
            self.fresh = false;
            self.weighed = false;
        }
        if self.fresh {
            return Ok(());
        }
        if !self.weighed {
            self.tree.weigh();
            self.weighed = true;
        }
        let boost_gwei = self.boost_gwei(chain)?;
        let sight = self.sight(boost_gwei);
        self.tree.choose(&sight);
        self.fresh = true;
        Ok(())
    }

    pub(crate) fn held(&self) -> Option<&Source> {
        let at = self.installed.and_then(|held| self.source(&held)).unwrap_or(0);
        self.sources.get(at)
    }

    pub(crate) fn held_voting(&self) -> u64 {
        match self.held() {
            Some(source) => source.voting,
            None => 0,
        }
    }

    pub(crate) fn proposer_score(&self) -> u64 {
        committee_fraction(&self.config, self.held_voting(), self.config.proposer_score_boost)
    }

    fn boost_gwei<C: Chain>(&mut self, chain: &mut C) -> Result<u64, Refusal> {
        if self.boost == NONE {
            return Ok(0);
        }
        let score = self.proposer_score();
        if !self.tree.has(self.boost, THREE) {
            return Ok(score);
        }
        let parent = self.tree.parent(self.boost);
        let slot = self.tree.slot(self.boost);
        if parent == NONE || self.tree.slot(parent).saturating_add(1) < slot {
            return Ok(score);
        }
        if !self.head_weak(parent, chain)? {
            return Ok(score);
        }
        let proposer = self.tree.proposer(parent);
        let mut at = self.tree.len() as u32;
        while at > 0 && self.tree.peak(at - 1).saturating_add(1) >= slot {
            at -= 1;
            if at != parent && self.tree.has(at, PTC_TIMELY) && self.tree.proposer(at) == proposer && self.tree.slot(at).saturating_add(1) == slot {
                return Ok(0);
            }
        }
        Ok(score)
    }

    pub(crate) fn head_weak<C: Chain>(&mut self, at: u32, chain: &mut C) -> Result<bool, Refusal> {
        let threshold = committee_fraction(&self.config, self.held_voting(), self.config.reorg_head_weight_threshold);
        let mut weight = self.tree.weight(at.wrapping_mul(3)) as u128;
        if !self.votes.equivocators.is_empty() {
            let source = match self.held() {
                Some(source) => source.checkpoint,
                None => return Err(self.lost()),
            };
            let known = Weak { block: at, equivocators: self.votes.equivocators.len(), source, sum: 0 };
            let sum = match self.weak {
                Some(weak) if weak.block == known.block && weak.equivocators == known.equivocators && weak.source == known.source => weak.sum,
                _ => {
                    let root = self.tree.root(at);
                    let mut members = std::mem::take(&mut self.members);
                    members.clear();
                    let answered = chain.committees(&root, self.tree.slot(at), &mut members);
                    let mut sum: u64 = 0;
                    if let Some(held) = self.held() {
                        for &who in members.iter() {
                            if self.votes.equivocated(who) {
                                if let Some(stake) = held.stakes.get(who as usize) {
                                    sum = sum.wrapping_add(raw_of(*stake));
                                }
                            }
                        }
                    }
                    self.members = members;
                    if !answered {
                        return Err(Refusal::NoCommittee);
                    }
                    self.weak = Some(Weak { sum, ..known });
                    sum
                }
            };
            weight = weight.saturating_add(sum as u128 * self.config.increment as u128);
        }
        Ok(weight < threshold as u128)
    }

    pub(crate) fn head_at<C: Chain>(&mut self, chain: &mut C) -> Result<u32, Refusal> {
        self.settle(chain)?;
        let best = self.tree.best(self.justified_at);
        if best != NONE {
            return Ok(best);
        }
        Ok(self.justified_at.wrapping_mul(3).wrapping_add(if self.tree.has(self.justified_at, THREE) { EMPTY } else { PENDING }))
    }

    pub fn head<C: Chain>(&mut self, chain: &mut C) -> Result<Node, Refusal> {
        let at = self.head_at(chain)?;
        Ok(self.named(at))
    }

    pub fn attestation_weight<C: Chain>(&mut self, node: &Node, chain: &mut C) -> Result<u64, Refusal> {
        self.settle(chain)?;
        match self.node(node) {
            Some(at) => Ok(self.tree.weight(at)),
            None => Err(Refusal::UnknownBlock),
        }
    }

    pub fn weight<C: Chain>(&mut self, node: &Node, chain: &mut C) -> Result<u64, Refusal> {
        self.settle(chain)?;
        let at = match self.node(node) {
            Some(at) => at,
            None => return Err(Refusal::UnknownBlock),
        };
        if at % 3 != PENDING && self.tree.slot(at / 3).saturating_add(1) == self.now() {
            return Ok(0);
        }
        let boost = self.boost_gwei(chain)?;
        let boosted = boost != 0 && self.tree.descends(self.boost.wrapping_mul(3), at);
        Ok(self.tree.weight(at).wrapping_add(if boosted { boost } else { 0 }))
    }

    pub fn viable<C: Chain>(&mut self, chain: &mut C) -> Result<Vec<Node>, Refusal> {
        self.settle(chain)?;
        let sight = self.sight(0);
        let viable = self.tree.viable(&sight);
        let mut nodes = Vec::new();
        for (at, viable) in viable.iter().enumerate() {
            if *viable && self.tree.descends(at as u32, self.justified_at.wrapping_mul(3)) {
                nodes.push(self.named(at as u32));
            }
        }
        Ok(nodes)
    }

    pub fn is_valid_dependent_root<C: Chain>(&mut self, root: &Root, dependent_slot: u64, chain: &mut C) -> Result<bool, Refusal> {
        let head = self.head_at(chain)? / 3;
        let at = match self.at(root) {
            Some(at) => at,
            None => return Ok(false),
        };
        if at == head {
            return Ok(true);
        }
        let blocks = self.tree.len() as u32;
        let mut child = at;
        while child < blocks {
            if self.tree.parent(child) == at && self.tree.slot(child) > dependent_slot {
                return Ok(true);
            }
            child += 1;
        }
        Ok(false)
    }

    fn prune(&mut self) {
        if !self.prune_due {
            return;
        }
        self.prune_due = false;
        if self.finalized_at == NONE || self.justified_at == NONE || self.unrealized_justified_at == NONE || self.unrealized_finalized_at == NONE {
            return;
        }
        let before = self.config.start_of(self.finalized.epoch.saturating_sub(1));
        let mut anchor = self.tree.ancestor(self.finalized_at, before);
        anchor = self.tree.common(anchor, self.justified_at);
        anchor = self.tree.common(anchor, self.unrealized_justified_at);
        anchor = self.tree.common(anchor, self.unrealized_finalized_at);
        if self.boost != NONE {
            anchor = self.tree.common(anchor, self.boost);
        }
        let now = self.now();
        let pinned = self.confirm.pinned(now);
        for &at in pinned.iter() {
            if at != NONE {
                anchor = self.tree.common(anchor, at);
            }
        }
        if anchor == 0 {
            return;
        }
        let blocks = self.tree.len();
        let mut keep = vec![false; blocks];
        let mut at = anchor as usize;
        while at < blocks {
            let parent = self.tree.parent(at as u32);
            let kept = at == anchor as usize || (parent != NONE && keep.get(parent as usize) == Some(&true));
            if let Some(cell) = keep.get_mut(at) {
                *cell = kept;
            }
            at += 1;
        }
        self.compact(&keep);
    }

    pub fn forget(&mut self, roots: &[Root]) -> Vec<Root> {
        let blocks = self.tree.len();
        let mut needed = vec![false; blocks];
        let now = self.now();
        let pinned = self.confirm.pinned(now);
        let head = if self.fresh && self.justified_at != NONE { self.tree.best(self.justified_at) / 3 } else { NONE };
        let named = [0, self.justified_at, self.finalized_at, self.unrealized_justified_at, self.unrealized_finalized_at, self.boost, head];
        for &at in named.iter().chain(pinned.iter()) {
            if let Some(cell) = needed.get_mut(at as usize) {
                *cell = true;
            }
        }
        let mut at = blocks;
        while at > 1 {
            at = at.wrapping_sub(1);
            if needed.get(at) == Some(&true) {
                if let Some(cell) = needed.get_mut(self.tree.parent(at as u32) as usize) {
                    *cell = true;
                }
            }
        }
        let mut keep = vec![true; blocks];
        for root in roots.iter() {
            if let Some(at) = self.at(root) {
                if needed.get(at as usize) == Some(&false) {
                    if let Some(cell) = keep.get_mut(at as usize) {
                        *cell = false;
                    }
                }
            }
        }
        let mut gone: Vec<Root> = Vec::new();
        let mut at = 1;
        while at < blocks {
            if keep.get(self.tree.parent(at as u32) as usize) == Some(&false) {
                if let Some(cell) = keep.get_mut(at) {
                    *cell = false;
                }
            }
            if keep.get(at) == Some(&false) {
                gone.push(self.tree.root(at as u32));
            }
            at += 1;
        }
        if !gone.is_empty() {
            self.compact(&keep);
            self.cast = self.cast.wrapping_add(1);
        }
        gone
    }

    pub(crate) fn compact(&mut self, keep: &[bool]) {
        let blocks = self.tree.len();
        let mut places = vec![NONE; blocks];
        let mut kept: usize = 0;
        let mut at = 0;
        while at < blocks {
            if keep.get(at) == Some(&true) {
                if let Some(place) = places.get_mut(at) {
                    *place = kept as u32;
                }
                kept = kept.wrapping_add(1);
            } else {
                self.index.remove(&self.tree.root(at as u32));
            }
            at += 1;
        }
        self.tree.keep(&places, kept);
        let mut at = 0;
        while at < kept {
            self.index.insert(self.tree.root(at as u32), at as u32);
            at += 1;
        }
        self.votes.moved(&places);
        let moved = |at: u32| places.get(at as usize).copied().unwrap_or(NONE);
        self.justified_at = moved(self.justified_at);
        self.finalized_at = moved(self.finalized_at);
        self.unrealized_justified_at = moved(self.unrealized_justified_at);
        self.unrealized_finalized_at = moved(self.unrealized_finalized_at);
        self.boost = moved(self.boost);
        let mut ptc: HashMap<u32, Ptc> = HashMap::default();
        let mut old: Vec<u32> = self.ptc.keys().copied().collect();
        old.sort_unstable();
        for at in old {
            let to = moved(at);
            if to != NONE {
                if let Some(votes) = self.ptc.remove(&at) {
                    ptc.insert(to, votes);
                }
            }
        }
        self.ptc = ptc;
        let mut optimistic: HashSet<Hash> = HashSet::default();
        let mut at = 0;
        while at < kept {
            if self.optimistic.contains(&self.tree.payload_hash(at as u32)) {
                optimistic.insert(self.tree.payload_hash(at as u32));
            }
            if self.optimistic.contains(&self.tree.parent_payload_hash(at as u32)) {
                optimistic.insert(self.tree.parent_payload_hash(at as u32));
            }
            at += 1;
        }
        self.optimistic = optimistic;
        let floor = self.tree.slot(0);
        self.invalid.retain(|gone| gone.1 > floor);
        self.confirm.moved(&places);
        self.weak = None;
        self.fresh = false;
        self.weighed = false;
        self.shape = self.shape.wrapping_add(1);
    }
}
