use keyed::lawful::HashMap;
use keyed::lawful::HashSet;

use crate::config::Config;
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
use crate::stakes::Balances;
use crate::tree::cell;
use crate::tree::read;
use crate::tree::Entry;
use crate::tree::Payload;
use crate::tree::Picture;
use crate::tree::Said;
use crate::tree::Sight;
use crate::tree::Tree;
use crate::units::component;
use crate::units::fraction;

const LATEST: u64 = 0x7fff_fffc;
const BLOCKS_MOST: usize = 4_194_304;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ballot {
    Never,
    Lost { slot: u32 },
    Cast { slot: u32, block: u32, status: Status },
    Equivocated,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Aim {
    at: usize,
    status: Status,
    slot: u32,
    since: u32,
}

pub struct Store {
    config: Config,
    genesis_ms: u64,
    time_ms: u64,
    pub(crate) tree: Tree,
    index: HashMap<Root, usize>,
    justified: Checkpoint,
    finalized: Checkpoint,
    unrealized_justified: Checkpoint,
    unrealized_finalized: Checkpoint,
    boost: Option<Root>,
    head: Root,
    pub(crate) ballots: Vec<Ballot>,
    equivocators: usize,
    balances: Option<(Checkpoint, Balances)>,
    pub(crate) optimistic: HashSet<Hash>,
    pub(crate) invalid: Vec<(Root, u64)>,
}

impl Store {
    pub fn new(config: Config, genesis_ms: u64, anchor: &Block, state_slot: u64) -> Result<Store, Refusal> {
        if !config.sound() || state_slot > LATEST || anchor.slot > state_slot {
            return Err(Refusal::Config);
        }
        let time_ms = state_slot.checked_mul(config.slot_ms).and_then(|span| span.checked_add(genesis_ms)).ok_or(Refusal::Config)?;
        let checkpoint = Checkpoint { epoch: config.epoch_of(state_slot), root: anchor.root };
        let three = config.gloas_at(anchor.slot);
        let mut index: HashMap<Root, usize> = HashMap::default();
        index.insert(anchor.root, 0);
        Ok(Store {
            config,
            genesis_ms,
            time_ms,
            tree: Tree::new(Entry { block: Block { unrealized_justified: checkpoint, ..*anchor }, above: None, payload: if three { Payload::Awaited } else { Payload::Inside }, early: three, said: Vec::new(), votes: [0; 3] }),
            index,
            justified: checkpoint,
            finalized: checkpoint,
            unrealized_justified: checkpoint,
            unrealized_finalized: checkpoint,
            boost: None,
            head: anchor.root,
            ballots: Vec::new(),
            equivocators: 0,
            balances: None,
            optimistic: HashSet::default(),
            invalid: Vec::new(),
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

    pub fn now(&self) -> u64 {
        self.time_ms.saturating_sub(self.genesis_ms).checked_div(self.config.slot_ms).unwrap_or(0)
    }

    fn into_slot_ms(&self) -> u64 {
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
        self.boost.unwrap_or(NO_ROOT)
    }

    pub fn blocks(&self) -> usize {
        self.tree.len()
    }

    pub fn oldest(&self) -> Result<(Root, u64), Refusal> {
        let oldest = self.tree.get(0)?;
        Ok((oldest.block.root, oldest.block.slot))
    }

    pub fn knows(&self, root: &Root) -> bool {
        self.index.contains_key(root)
    }

    pub fn slot_of(&self, root: &Root) -> Option<u64> {
        self.find(root).ok().map(|(_, entry)| entry.block.slot)
    }

    pub fn payload_known(&self, root: &Root) -> bool {
        self.find(root).is_ok_and(|(_, entry)| entry.verified())
    }

    pub fn payload_votes(&self, root: &Root) -> Option<&[Option<Said>]> {
        self.find(root).ok().map(|(_, entry)| entry.said.as_slice())
    }

    pub(crate) fn at(&self, root: &Root) -> Option<usize> {
        self.index.get(root).copied()
    }

    pub(crate) fn find(&self, root: &Root) -> Result<(usize, &Entry), Refusal> {
        let at = self.at(root).ok_or(Refusal::UnknownBlock)?;
        Ok((at, self.tree.get(at)?))
    }

    fn anchor(&self, checkpoint: &Checkpoint) -> Result<usize, Refusal> {
        self.at(&checkpoint.root).ok_or(Refusal::UnknownCheckpoint)
    }

    fn sight(&self) -> Result<Sight<'_>, Refusal> {
        Ok(Sight {
            config: &self.config,
            now: self.now(),
            justified: self.justified,
            finalized: (self.finalized.epoch, self.anchor(&self.finalized)?),
            boost: self.boost.and_then(|root| self.at(&root)),
        })
    }

    pub fn on_tick(&mut self, time_ms: u64) -> Result<(), Refusal> {
        let since = time_ms.checked_sub(self.genesis_ms).ok_or(Refusal::BeforeGenesis)?;
        if since.checked_div(self.config.slot_ms).is_none_or(|slot| slot > LATEST) {
            return Err(Refusal::SlotTooLarge);
        }
        let before = self.now();
        self.time_ms = time_ms;
        let after = self.now();
        if after > before {
            self.boost = None;
        }
        if self.config.epoch_of(after) > self.config.epoch_of(before) {
            self.update_checkpoints(self.unrealized_justified, self.unrealized_finalized)?;
        }
        Ok(())
    }

    fn update_checkpoints(&mut self, justified: Checkpoint, finalized: Checkpoint) -> Result<(), Refusal> {
        if justified.epoch > self.justified.epoch {
            self.justified = justified;
        }
        if finalized.epoch > self.finalized.epoch {
            self.finalized = finalized;
            self.prune()?;
        }
        Ok(())
    }

    fn resolves(&self, checkpoint: &Checkpoint, above: &[Checkpoint], block: &Block) -> Result<(), Refusal> {
        let newer = above.iter().any(|held| checkpoint.epoch > held.epoch);
        if newer && checkpoint.root != block.root && !self.knows(&checkpoint.root) { Err(Refusal::UnknownCheckpoint) } else { Ok(()) }
    }

    pub fn admit(&self, block: &Block) -> Result<Option<usize>, Refusal> {
        if self.knows(&block.root) {
            return Ok(None);
        }
        if self.invalid.iter().any(|gone| gone.0 == block.root || gone.0 == block.parent) {
            return Err(Refusal::InvalidPayload);
        }
        let at = self.at(&block.parent).ok_or(Refusal::UnknownParent)?;
        let parent = self.tree.get(at)?;
        if block.slot > LATEST {
            return Err(Refusal::SlotTooLarge);
        }
        if self.tree.len() >= BLOCKS_MOST {
            return Err(Refusal::TooManyBlocks);
        }
        if self.config.gloas_at(block.slot) && block.parent_payload_hash == parent.block.payload_hash {
            match parent.payload {
                Payload::Invalid => return Err(Refusal::InvalidPayload),
                Payload::Awaited => return Err(Refusal::UnknownPayload),
                Payload::Inside | Payload::Here => {}
            }
        }
        if self.now() < block.slot {
            return Err(Refusal::FutureSlot);
        }
        if block.slot <= self.config.start_of(self.finalized.epoch) {
            return Err(Refusal::BeforeFinalized);
        }
        if !self.tree.on_final(at, &self.sight()?)? {
            return Err(Refusal::NotFinalizedDescendant);
        }
        if self.config.epoch_of(block.slot) >= self.config.attester_slashings_disabled_epoch && block.attester_slashings != 0 {
            return Err(Refusal::SlashingsDisabled);
        }
        Ok(Some(at))
    }

    pub fn on_block<C: Chain>(&mut self, block: &Block, chain: &mut C) -> Result<bool, Refusal> {
        let parent = match self.admit(block)? {
            Some(parent) => parent,
            None => return Ok(false),
        };
        self.resolves(&block.justified, &[self.justified], block)?;
        self.resolves(&block.finalized, &[self.finalized], block)?;
        self.resolves(&block.unrealized_justified, &[self.unrealized_justified, self.justified], block)?;
        self.resolves(&block.unrealized_finalized, &[self.unrealized_finalized, self.finalized], block)?;
        let config = self.config;
        let three = config.gloas_at(block.slot);
        let into = if self.now() == block.slot { Some(self.into_slot_ms()) } else { None };
        let due = component(if three { config.attestation_due_bps_gloas } else { config.attestation_due_bps }, config.slot_ms);
        if self.boost.is_none() && into.is_some_and(|into| into < due) {
            let (head, _) = self.choose(chain)?;
            let lookahead = config.start_of(config.epoch_of(self.now()).saturating_sub(config.min_seed_lookahead)).saturating_sub(1);
            if self.tree.ancestor(head, lookahead)? == self.tree.ancestor(parent, lookahead)? {
                self.boost = Some(block.root);
            }
        }
        let above = self.tree.get(parent)?;
        let status = match above.payload {
            Payload::Inside => Status::Pending,
            Payload::Awaited | Payload::Here | Payload::Invalid if three && block.parent_payload_hash == above.block.payload_hash => Status::Full,
            Payload::Awaited | Payload::Here | Payload::Invalid => Status::Empty,
        };
        self.index.insert(block.root, self.tree.len());
        self.tree.push(Entry {
            block: *block,
            above: Some((parent, status)),
            payload: if three { Payload::Awaited } else { Payload::Inside },
            early: three && into.is_some_and(|into| into < component(config.payload_attestation_due_bps, config.slot_ms)),
            said: Vec::new(),
            votes: [0; 3],
        });
        if !block.payload_validated && !three {
            self.optimistic.insert(block.payload_hash);
        }
        if block.unrealized_justified.epoch > self.unrealized_justified.epoch {
            self.unrealized_justified = block.unrealized_justified;
        }
        if block.unrealized_finalized.epoch > self.unrealized_finalized.epoch {
            self.unrealized_finalized = block.unrealized_finalized;
        }
        self.update_checkpoints(block.justified, block.finalized)?;
        if config.epoch_of(block.slot) < config.epoch_of(self.now()) {
            self.update_checkpoints(block.unrealized_justified, block.unrealized_finalized)?;
        }
        Ok(true)
    }

    pub fn on_payload(&mut self, root: &Root, validated: bool) -> Result<(), Refusal> {
        let at = self.at(root).ok_or(Refusal::UnknownBlock)?;
        let entry = self.tree.get_mut(at)?;
        match entry.payload {
            Payload::Inside | Payload::Here => {}
            Payload::Invalid => return Err(Refusal::InvalidPayload),
            Payload::Awaited => {
                entry.payload = Payload::Here;
                if !validated {
                    self.optimistic.insert(entry.block.payload_hash);
                }
            }
        }
        Ok(())
    }

    pub fn judge(&self, vote: &Vote, from_block: bool) -> Result<Aim, Refusal> {
        let config = &self.config;
        let now = self.now();
        let epoch = config.epoch_of(now);
        if !from_block && vote.target.epoch > epoch {
            return Err(Refusal::FutureEpoch);
        }
        if !from_block && vote.target.epoch.saturating_add(1) < epoch {
            return Err(Refusal::PastEpoch);
        }
        if vote.slot > LATEST {
            return Err(Refusal::SlotTooLarge);
        }
        if vote.target.epoch != config.epoch_of(vote.slot) {
            return Err(Refusal::TargetNotOfSlot);
        }
        let target = self.at(&vote.target.root).ok_or(Refusal::UnknownTarget)?;
        let (at, entry) = self.find(&vote.block)?;
        let slot = entry.block.slot;
        if slot > vote.slot {
            return Err(Refusal::BlockAfterSlot);
        }
        let gloas = config.gloas_at(vote.slot);
        if gloas && (vote.index > 1 || (slot == vote.slot && vote.index != 0)) {
            return Err(Refusal::PayloadIndex);
        }
        if gloas && vote.index == 1 && !entry.verified() {
            return Err(Refusal::UnknownPayload);
        }
        let start = config.start_of(vote.target.epoch);
        let found = self.tree.ancestor(at, start)?;
        if found != target || self.tree.get(found)?.block.slot > start {
            return Err(Refusal::TargetMismatch);
        }
        if now <= vote.slot {
            return Err(Refusal::FutureSlot);
        }
        let status = match entry.payload {
            Payload::Awaited | Payload::Here | Payload::Invalid if slot < vote.slot => if vote.index == 1 { Status::Full } else { Status::Empty },
            Payload::Inside | Payload::Awaited | Payload::Here | Payload::Invalid => Status::Pending,
        };
        Ok(Aim { at, status, slot: vote.slot as u32, since: if gloas { vote.slot } else { start } as u32 })
    }

    fn roomy(&mut self, validators: usize) -> Result<(), Refusal> {
        if validators > self.config.validators_most {
            return Err(Refusal::ValidatorTooLarge);
        }
        if validators > self.ballots.len() {
            self.ballots.resize(validators, Ballot::Never);
        }
        Ok(())
    }

    fn take_back(&mut self, who: usize, ballot: Ballot) -> Result<u64, Refusal> {
        let stake = self.balances.as_ref().map_or(0, |(_, balances)| balances.vote_of(who));
        match ballot {
            Ballot::Cast { block, status, .. } => {
                let sum = cell(&mut self.tree.get_mut(block as usize)?.votes, status);
                *sum = sum.wrapping_sub(stake);
            }
            Ballot::Never | Ballot::Lost { .. } | Ballot::Equivocated => {}
        }
        Ok(stake)
    }

    pub fn on_attestation(&mut self, vote: &Vote, attesters: &[u32], from_block: bool) -> Result<(), Refusal> {
        let aim = self.judge(vote, from_block)?;
        self.roomy(room_for(attesters))?;
        let mut added: u64 = 0;
        for who in attesters {
            let who = *who as usize;
            let ballot = *self.ballots.get(who).ok_or(Refusal::Broken)?;
            let counts = match ballot {
                Ballot::Never => true,
                Ballot::Lost { slot } | Ballot::Cast { slot, .. } => slot < aim.since,
                Ballot::Equivocated => false,
            };
            if counts {
                added = added.wrapping_add(self.take_back(who, ballot)?);
                *self.ballots.get_mut(who).ok_or(Refusal::Broken)? = Ballot::Cast { slot: aim.slot, block: aim.at as u32, status: aim.status };
            }
        }
        let sum = cell(&mut self.tree.get_mut(aim.at)?.votes, aim.status);
        *sum = sum.wrapping_add(added);
        Ok(())
    }

    pub fn on_attester_slashing(&mut self, validators: &[u32]) -> Result<(), Refusal> {
        self.roomy(room_for(validators))?;
        for who in validators {
            let who = *who as usize;
            let ballot = *self.ballots.get(who).ok_or(Refusal::Broken)?;
            if ballot != Ballot::Equivocated {
                self.take_back(who, ballot)?;
                *self.ballots.get_mut(who).ok_or(Refusal::Broken)? = Ballot::Equivocated;
                self.equivocators = self.equivocators.saturating_add(1);
            }
        }
        Ok(())
    }

    pub fn on_payload_attestation(&mut self, vote: &PayloadVote, positions: &[u32], from_block: bool) -> Result<bool, Refusal> {
        let size = self.config.ptc_size;
        let now = self.now();
        let at = self.at(&vote.block).ok_or(Refusal::UnknownBlock)?;
        let entry = self.tree.get_mut(at)?;
        if vote.slot != entry.block.slot {
            return Ok(false);
        }
        if positions.is_empty() || positions.iter().any(|position| *position as usize >= size) || entry.payload == Payload::Inside {
            return Err(Refusal::NotInCommittee);
        }
        if !from_block && vote.slot != now {
            return Err(Refusal::NotCurrentSlot);
        }
        entry.said.resize(size, None);
        for position in positions {
            *entry.said.get_mut(*position as usize).ok_or(Refusal::Broken)? = Some(Said { present: vote.present, available: vote.available });
        }
        Ok(true)
    }

    fn supply<C: Chain>(&mut self, chain: &mut C) -> Result<(), Refusal> {
        if self.balances.as_ref().is_some_and(|(checkpoint, _)| *checkpoint == self.justified) {
            return Ok(());
        }
        let balances = chain.balances(&self.justified).ok_or(Refusal::NoBalances)?;
        self.roomy(balances.len()).map_err(|_| Refusal::NoBalances)?;
        for at in 0..self.tree.len() {
            self.tree.get_mut(at)?.votes = [0; 3];
        }
        for (who, ballot) in self.ballots.iter().enumerate() {
            match ballot {
                Ballot::Cast { block, status, .. } => {
                    let sum = cell(&mut self.tree.get_mut(*block as usize)?.votes, *status);
                    *sum = sum.wrapping_add(balances.vote_of(who));
                }
                Ballot::Never | Ballot::Lost { .. } | Ballot::Equivocated => {}
            }
        }
        self.balances = Some((self.justified, balances));
        Ok(())
    }

    fn share<C: Chain>(&mut self, percent: u64, chain: &mut C) -> Result<u64, Refusal> {
        self.supply(chain)?;
        let (_, balances) = self.balances.as_ref().ok_or(Refusal::NoBalances)?;
        Ok(fraction(balances.units(), self.config.increment, self.config.slots_per_epoch, percent))
    }

    fn is_weak<C: Chain>(&mut self, at: usize, weights: &[[u64; 3]], chain: &mut C) -> Result<bool, Refusal> {
        let threshold = self.share(self.config.reorg_head_weight_threshold, chain)?;
        let mut weight = read(weights.get(at).ok_or(Refusal::Broken)?, Status::Pending) as u128;
        if self.equivocators > 0 {
            let block = self.tree.get(at)?.block;
            let (_, balances) = self.balances.as_ref().ok_or(Refusal::NoBalances)?;
            for who in chain.committee(&block.root, block.slot).ok_or(Refusal::NoCommittee)? {
                if self.ballots.get(who as usize) == Some(&Ballot::Equivocated) {
                    weight = weight.saturating_add(balances.raw_of(who as usize) as u128);
                }
            }
        }
        Ok(weight < threshold as u128)
    }

    fn boost_holds<C: Chain>(&mut self, boost: usize, weights: &[[u64; 3]], chain: &mut C) -> Result<bool, Refusal> {
        let entry = self.tree.get(boost)?;
        let slot = entry.block.slot;
        let parent = match (entry.payload, entry.above) {
            (Payload::Awaited | Payload::Here | Payload::Invalid, Some((parent, _))) => parent,
            (Payload::Inside, _) | (_, None) => return Ok(true),
        };
        let above = self.tree.get(parent)?.block;
        if above.slot.saturating_add(1) < slot || !self.is_weak(parent, weights, chain)? {
            return Ok(true);
        }
        Ok(!self.tree.entries().iter().any(|other| other.early && other.block.proposer == above.proposer && other.block.slot == above.slot && other.block.root != above.root))
    }

    fn picture<C: Chain>(&mut self, chain: &mut C) -> Result<Picture, Refusal> {
        self.anchor(&self.justified)?;
        self.supply(chain)?;
        let mut weights = self.tree.weights()?;
        if let Some(boost) = self.boost.and_then(|root| self.at(&root)) {
            if self.boost_holds(boost, &weights, chain)? {
                let score = self.share(self.config.proposer_score_boost, chain)?;
                self.tree.boosted(&mut weights, boost, score)?;
            }
        }
        self.tree.picture(weights, &self.sight()?)
    }

    fn choose<C: Chain>(&mut self, chain: &mut C) -> Result<(usize, Status), Refusal> {
        let picture = self.picture(chain)?;
        self.tree.head(self.anchor(&self.justified)?, &picture, &self.sight()?)
    }

    pub fn head<C: Chain>(&mut self, chain: &mut C) -> Result<Node, Refusal> {
        let (at, status) = self.choose(chain)?;
        self.head = self.tree.get(at)?.block.root;
        Ok(Node { root: self.head, status })
    }

    pub fn weight<C: Chain>(&mut self, node: &Node, chain: &mut C) -> Result<u64, Refusal> {
        let picture = self.picture(chain)?;
        let (at, entry) = self.find(&node.root)?;
        if !entry.has(node.status) {
            return Err(Refusal::UnknownBlock);
        }
        if node.status != Status::Pending && entry.block.slot.saturating_add(1) == self.now() {
            return Ok(0);
        }
        Ok(read(picture.weights.get(at).ok_or(Refusal::Broken)?, node.status))
    }

    pub fn viable<C: Chain>(&mut self, chain: &mut C) -> Result<Vec<Node>, Refusal> {
        let picture = self.picture(chain)?;
        let mut nodes = Vec::new();
        for (at, status) in self.tree.viable(self.anchor(&self.justified)?, &picture)? {
            nodes.push(Node { root: self.tree.get(at)?.block.root, status });
        }
        Ok(nodes)
    }

    fn prune(&mut self) -> Result<(), Refusal> {
        let before = self.config.start_of(self.finalized.epoch.saturating_sub(1));
        let mut anchor = self.tree.ancestor(self.anchor(&self.finalized)?, before)?;
        for root in [Some(self.justified.root), Some(self.unrealized_justified.root), Some(self.unrealized_finalized.root), self.boost].into_iter().flatten() {
            anchor = self.tree.common(anchor, self.at(&root).ok_or(Refusal::UnknownCheckpoint)?)?;
        }
        if anchor == 0 {
            return Ok(());
        }
        let mut keep: Vec<bool> = Vec::with_capacity(self.tree.len());
        for (at, entry) in self.tree.entries().iter().enumerate() {
            keep.push(at == anchor || entry.above.is_some_and(|(parent, _)| keep.get(parent) == Some(&true)));
        }
        self.compact(&keep)
    }

    pub fn forget(&mut self, roots: &[Root]) -> Result<Vec<Root>, Refusal> {
        let mut needed = vec![false; self.tree.len()];
        let named = [self.justified.root, self.finalized.root, self.unrealized_justified.root, self.unrealized_finalized.root, self.head];
        for root in named.iter().chain(self.boost.iter()) {
            let mut next = self.at(root);
            while let Some(at) = next {
                *needed.get_mut(at).ok_or(Refusal::Broken)? = true;
                next = self.tree.get(at)?.above.map(|(parent, _)| parent);
            }
        }
        let mut asked = vec![false; self.tree.len()];
        for at in roots.iter().filter_map(|root| self.at(root)) {
            *asked.get_mut(at).ok_or(Refusal::Broken)? = needed.get(at) == Some(&false);
        }
        let mut keep: Vec<bool> = Vec::with_capacity(self.tree.len());
        let mut gone: Vec<Root> = Vec::new();
        for (at, entry) in self.tree.entries().iter().enumerate() {
            let kept = asked.get(at) == Some(&false) && entry.above.is_none_or(|(parent, _)| keep.get(parent) == Some(&true));
            keep.push(kept);
            if !kept {
                gone.push(entry.block.root);
            }
        }
        if !gone.is_empty() {
            self.compact(&keep)?;
        }
        Ok(gone)
    }

    pub(crate) fn compact(&mut self, keep: &[bool]) -> Result<(), Refusal> {
        let places = self.tree.keep(keep);
        self.index = HashMap::default();
        let before = std::mem::take(&mut self.optimistic);
        for (at, entry) in self.tree.entries().iter().enumerate() {
            self.index.insert(entry.block.root, at);
            for hash in [entry.block.payload_hash, entry.block.parent_payload_hash] {
                if before.contains(&hash) {
                    self.optimistic.insert(hash);
                }
            }
        }
        for ballot in self.ballots.iter_mut() {
            if let Ballot::Cast { slot, block, status } = *ballot {
                *ballot = match places.get(block as usize).copied().flatten() {
                    Some(at) => Ballot::Cast { slot, block: at as u32, status },
                    None => Ballot::Lost { slot },
                };
            }
        }
        if self.boost.is_some_and(|root| !self.knows(&root)) {
            self.boost = None;
        }
        let (_, floor) = self.oldest()?;
        self.invalid.retain(|gone| gone.1 > floor);
        Ok(())
    }

    pub(crate) fn unrealize(&mut self) {
        if !self.knows(&self.unrealized_justified.root) || !self.knows(&self.unrealized_finalized.root) {
            self.unrealized_justified = self.justified;
            self.unrealized_finalized = self.finalized;
        }
    }
}

fn room_for(validators: &[u32]) -> usize {
    validators.iter().fold(0, |room: usize, who| room.max((*who as usize).saturating_add(1)))
}
