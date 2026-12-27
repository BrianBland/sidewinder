use std::collections::BTreeMap;
use std::collections::BTreeSet;

use super::config::Config;
use super::config::BASIS_POINTS;
use super::door::Block;
use super::door::Checkpoint;
use super::door::Hash;
use super::door::Node;
use super::door::PayloadVote;
use super::door::Root;
use super::door::Status;
use super::door::Verdict;
use super::door::Vote;
use super::door::NO_ROOT;
use super::world::Person;
use super::world::World;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Message {
    pub slot: u64,
    pub epoch: u64,
    pub root: Root,
    pub payload_present: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fast {
    pub confirmed_root: Root,
    pub previous_epoch_observed_justified_checkpoint: Checkpoint,
    pub current_epoch_observed_justified_checkpoint: Checkpoint,
    pub previous_epoch_greatest_unrealized_checkpoint: Checkpoint,
    pub previous_slot_head: Root,
    pub current_slot_head: Root,
    pub lost: bool,
}

#[derive(Clone)]
pub struct Model {
    pub config: Config,
    pub time_ms: u64,
    pub genesis_time_ms: u64,
    pub justified_checkpoint: Checkpoint,
    pub finalized_checkpoint: Checkpoint,
    pub unrealized_justified_checkpoint: Checkpoint,
    pub unrealized_finalized_checkpoint: Checkpoint,
    pub proposer_boost_root: Root,
    pub equivocating_indices: BTreeSet<u32>,
    pub blocks: BTreeMap<Root, Block>,
    pub block_timeliness: BTreeMap<Root, [bool; 2]>,
    pub latest_messages: BTreeMap<u32, Message>,
    pub unrealized_justifications: BTreeMap<Root, Checkpoint>,
    pub payloads: BTreeSet<Root>,
    pub payload_timeliness_vote: BTreeMap<Root, Vec<Option<bool>>>,
    pub payload_data_availability_vote: BTreeMap<Root, Vec<Option<bool>>>,
    pub fast: Fast,
    pub optimistic_payloads: BTreeSet<Hash>,
    pub invalidated: BTreeSet<Root>,
    pub invalid_payloads: BTreeSet<Root>,
    pub head: Option<Node>,
}

pub type Asserted<T> = Result<T, &'static str>;

fn pending(root: Root) -> Node {
    Node { root, status: Status::Pending }
}

fn total(state: &[Person], active_only: bool, unslashed_only: bool, increment: u64) -> u64 {
    let mut sum = 0;
    for person in state.iter() {
        if (!active_only || person.active) && (!unslashed_only || !person.slashed) {
            sum += person.balance;
        }
    }
    sum.max(increment)
}

impl Model {
    pub fn get_forkchoice_store(config: Config, genesis_time_ms: u64, anchor: &Block, state_slot: u64) -> Model {
        let anchor_epoch = config.epoch_of(state_slot);
        let justified_checkpoint = Checkpoint { epoch: anchor_epoch, root: anchor.root };
        let finalized_checkpoint = justified_checkpoint;
        let mut model = Model {
            config,
            time_ms: genesis_time_ms + state_slot * config.slot_ms,
            genesis_time_ms,
            justified_checkpoint,
            finalized_checkpoint,
            unrealized_justified_checkpoint: justified_checkpoint,
            unrealized_finalized_checkpoint: finalized_checkpoint,
            proposer_boost_root: NO_ROOT,
            equivocating_indices: BTreeSet::new(),
            blocks: BTreeMap::new(),
            block_timeliness: BTreeMap::new(),
            latest_messages: BTreeMap::new(),
            unrealized_justifications: BTreeMap::new(),
            payloads: BTreeSet::new(),
            payload_timeliness_vote: BTreeMap::new(),
            payload_data_availability_vote: BTreeMap::new(),
            fast: Fast {
                confirmed_root: finalized_checkpoint.root,
                previous_epoch_observed_justified_checkpoint: finalized_checkpoint,
                current_epoch_observed_justified_checkpoint: finalized_checkpoint,
                previous_epoch_greatest_unrealized_checkpoint: finalized_checkpoint,
                previous_slot_head: finalized_checkpoint.root,
                current_slot_head: finalized_checkpoint.root,
                lost: false,
            },
            optimistic_payloads: BTreeSet::new(),
            invalidated: BTreeSet::new(),
            invalid_payloads: BTreeSet::new(),
            head: None,
        };
        let timely = config.gloas_at(anchor.slot);
        model.blocks.insert(anchor.root, *anchor);
        model.block_timeliness.insert(anchor.root, [timely, timely]);
        model.unrealized_justifications.insert(anchor.root, justified_checkpoint);
        model.payload_timeliness_vote.insert(anchor.root, vec![None; config.ptc_size]);
        model.payload_data_availability_vote.insert(anchor.root, vec![None; config.ptc_size]);
        model
    }

    pub fn three(&self, root: &Root) -> bool {
        self.config.gloas_at(self.blocks[root].slot)
    }

    pub fn get_time_into_slot_ms(&self) -> u64 {
        self.time_ms - (self.genesis_time_ms + self.get_current_slot() * self.config.slot_ms)
    }

    pub fn get_current_slot(&self) -> u64 {
        (self.time_ms - self.genesis_time_ms) / self.config.slot_ms
    }

    pub fn get_current_store_epoch(&self) -> u64 {
        self.config.epoch_of(self.get_current_slot())
    }

    pub fn compute_slots_since_epoch_start(&self, slot: u64) -> u64 {
        slot - self.config.start_of(self.config.epoch_of(slot))
    }

    pub fn get_parent_payload_status(&self, block: &Block) -> Status {
        let parent = &self.blocks[&block.parent];
        if !self.config.gloas_at(parent.slot) {
            return Status::Pending;
        }
        if !self.config.gloas_at(block.slot) {
            return Status::Empty;
        }
        if block.parent_payload_hash == parent.payload_hash { Status::Full } else { Status::Empty }
    }

    pub fn is_parent_node_full(&self, block: &Block) -> bool {
        self.get_parent_payload_status(block) == Status::Full
    }

    pub fn get_ancestor(&self, node: Node, slot: u64) -> Node {
        let block = &self.blocks[&node.root];
        if block.slot > slot && self.blocks.contains_key(&block.parent) {
            let parent = Node { root: block.parent, status: self.get_parent_payload_status(block) };
            return self.get_ancestor(parent, slot);
        }
        node
    }

    pub fn is_ancestor(&self, node: Node, ancestor: Node) -> bool {
        let node_ancestor = self.get_ancestor(node, self.blocks[&ancestor.root].slot);
        if node_ancestor.root != ancestor.root {
            return false;
        }
        node_ancestor.status == ancestor.status || ancestor.status == Status::Pending
    }

    pub fn calculate_committee_fraction(&self, state: &[Person], committee_percent: u64) -> u64 {
        let total_balance = total(state, true, true, self.config.increment);
        let committee_weight = total_balance / self.config.slots_per_epoch;
        committee_weight * committee_percent / 100
    }

    pub fn get_checkpoint_block(&self, root: &Root, epoch: u64) -> Root {
        let epoch_first_slot = self.config.start_of(epoch);
        self.get_ancestor(pending(*root), epoch_first_slot).root
    }

    pub fn get_supported_node(&self, message: &Message) -> Option<Node> {
        let block = self.blocks.get(&message.root)?;
        let status = if !self.config.gloas_at(block.slot) {
            Status::Pending
        } else if block.slot < message.slot {
            if message.payload_present { Status::Full } else { Status::Empty }
        } else {
            Status::Pending
        };
        Some(Node { root: message.root, status })
    }

    pub fn get_attestation_score(&self, node: Node, state: &[Person]) -> u64 {
        let mut sum = 0;
        let mut index = 0;
        while index < state.len() {
            let person = &state[index];
            if person.active && !person.slashed && !self.equivocating_indices.contains(&(index as u32)) {
                if let Some(message) = self.latest_messages.get(&(index as u32)) {
                    if let Some(supported) = self.get_supported_node(message) {
                        if self.is_ancestor(supported, node) {
                            sum += person.balance;
                        }
                    }
                }
            }
            index += 1;
        }
        sum
    }

    pub fn compute_proposer_score(&self, state: &[Person]) -> u64 {
        self.calculate_committee_fraction(state, self.config.proposer_score_boost)
    }

    pub fn get_checkpoint_state(&self, checkpoint: &Checkpoint, world: &World) -> Vec<Person> {
        world.registry(checkpoint)
    }

    pub fn get_proposer_score(&self, world: &World) -> u64 {
        let justified_checkpoint_state = self.get_checkpoint_state(&self.justified_checkpoint, world);
        self.compute_proposer_score(&justified_checkpoint_state)
    }

    pub fn is_previous_slot_payload_decision(&self, node: Node) -> bool {
        let is_previous_slot = self.blocks[&node.root].slot + 1 == self.get_current_slot();
        let is_payload_decision = node.status == Status::Empty || node.status == Status::Full;
        is_previous_slot && is_payload_decision
    }

    pub fn get_weight(&self, node: Node, world: &World) -> u64 {
        if self.is_previous_slot_payload_decision(node) {
            return 0;
        }
        let state = self.get_checkpoint_state(&self.justified_checkpoint, world);
        let attestation_score = self.get_attestation_score(node, &state);
        if !self.should_apply_proposer_boost(world) {
            return attestation_score;
        }
        let mut proposer_score = 0;
        if self.is_ancestor(pending(self.proposer_boost_root), node) {
            proposer_score = self.get_proposer_score(world);
        }
        attestation_score + proposer_score
    }

    pub fn get_voting_source(&self, block_root: &Root) -> Checkpoint {
        let block = &self.blocks[block_root];
        let current_epoch = self.get_current_store_epoch();
        let block_epoch = self.config.epoch_of(block.slot);
        if current_epoch > block_epoch { self.unrealized_justifications[block_root] } else { block.justified }
    }

    pub fn get_node_children(&self, node: Node) -> Vec<Node> {
        let three = self.three(&node.root);
        if node.status == Status::Pending && three {
            let mut children = vec![Node { root: node.root, status: Status::Empty }];
            if self.is_payload_verified(&node.root) {
                children.push(Node { root: node.root, status: Status::Full });
            }
            return children;
        }
        let mut children = Vec::new();
        for (root, block) in self.blocks.iter() {
            if block.parent == node.root && *root != node.root && node.status == self.get_parent_payload_status(block) {
                children.push(pending(*root));
            }
        }
        children
    }

    pub fn filter_node_tree(&self, node: Node) -> Vec<Node> {
        let children = self.get_node_children(node);
        if !children.is_empty() {
            let mut viable_nodes = Vec::new();
            for child in children {
                viable_nodes.extend(self.filter_node_tree(child));
            }
            if !viable_nodes.is_empty() {
                viable_nodes.push(node);
                return viable_nodes;
            }
            return Vec::new();
        }
        let current_epoch = self.get_current_store_epoch();
        let voting_source = self.get_voting_source(&node.root);
        let correct_justified = self.justified_checkpoint.epoch == 0 || voting_source.epoch == self.justified_checkpoint.epoch || voting_source.epoch + 2 >= current_epoch;
        let finalized_checkpoint_block = self.get_checkpoint_block(&node.root, self.finalized_checkpoint.epoch);
        let correct_finalized = self.finalized_checkpoint.epoch == 0 || self.finalized_checkpoint.root == finalized_checkpoint_block;
        if correct_justified && correct_finalized {
            return vec![node];
        }
        Vec::new()
    }

    pub fn get_filtered_node_tree(&self) -> Vec<Node> {
        self.filter_node_tree(pending(self.justified_checkpoint.root))
    }

    pub fn get_payload_status_tiebreaker(&self, node: Node) -> u8 {
        if self.is_previous_slot_payload_decision(node) {
            if node.status == Status::Empty {
                return 1;
            }
            if self.should_extend_payload(&node.root) {
                return 2;
            }
            0
        } else {
            node.status.number()
        }
    }

    pub fn get_head(&self, world: &World) -> Node {
        if let Some(head) = self.head {
            return head;
        }
        let nodes = self.get_filtered_node_tree();
        let root = self.justified_checkpoint.root;
        if nodes.is_empty() {
            return Node { root, status: if self.three(&root) { Status::Empty } else { Status::Pending } };
        }
        let mut head = pending(root);
        loop {
            let mut best: Option<(u64, Root, u8, Node)> = None;
            for child in self.get_node_children(head) {
                if !nodes.contains(&child) {
                    continue;
                }
                let key = (self.get_weight(child, world), child.root, self.get_payload_status_tiebreaker(child), child);
                let better = match best {
                    Some(held) => (key.0, key.1, key.2) > (held.0, held.1, held.2),
                    None => true,
                };
                if better {
                    best = Some(key);
                }
            }
            match best {
                Some(found) => head = found.3,
                None => return head,
            }
        }
    }

    pub fn update_checkpoints(&mut self, justified_checkpoint: Checkpoint, finalized_checkpoint: Checkpoint) {
        if justified_checkpoint.epoch > self.justified_checkpoint.epoch {
            self.justified_checkpoint = justified_checkpoint;
        }
        if finalized_checkpoint.epoch > self.finalized_checkpoint.epoch {
            self.finalized_checkpoint = finalized_checkpoint;
        }
    }

    pub fn update_unrealized_checkpoints(&mut self, unrealized_justified_checkpoint: Checkpoint, unrealized_finalized_checkpoint: Checkpoint) {
        if unrealized_justified_checkpoint.epoch > self.unrealized_justified_checkpoint.epoch {
            self.unrealized_justified_checkpoint = unrealized_justified_checkpoint;
        }
        if unrealized_finalized_checkpoint.epoch > self.unrealized_finalized_checkpoint.epoch {
            self.unrealized_finalized_checkpoint = unrealized_finalized_checkpoint;
        }
    }

    pub fn get_slot_component_duration_ms(&self, basis_points: u64) -> u64 {
        (basis_points * self.config.slot_ms + BASIS_POINTS / 2) / BASIS_POINTS
    }

    pub fn get_attestation_due_ms(&self, slot: u64) -> u64 {
        self.get_slot_component_duration_ms(if self.config.gloas_at(slot) { self.config.attestation_due_bps_gloas } else { self.config.attestation_due_bps })
    }

    pub fn get_proposer_reorg_cutoff_ms(&self) -> u64 {
        self.get_slot_component_duration_ms(self.config.proposer_reorg_cutoff_bps)
    }

    pub fn get_payload_attestation_due_ms(&self) -> u64 {
        self.get_slot_component_duration_ms(self.config.payload_attestation_due_bps)
    }

    pub fn is_head_late(&self, head_root: &Root) -> bool {
        !self.block_timeliness[head_root][0]
    }

    pub fn is_ffg_competitive(&self, head_root: &Root, parent_root: &Root) -> bool {
        self.unrealized_justifications[head_root] == self.unrealized_justifications[parent_root]
    }

    pub fn is_finalization_ok(&self, slot: u64) -> bool {
        let epochs_since_finalization = self.config.epoch_of(slot).saturating_sub(self.finalized_checkpoint.epoch);
        epochs_since_finalization <= self.config.reorg_max_epochs_since_finalization
    }

    pub fn is_proposing_on_time(&self) -> bool {
        self.get_time_into_slot_ms() <= self.get_proposer_reorg_cutoff_ms()
    }

    pub fn is_head_weak(&self, head_root: &Root, world: &World) -> bool {
        let justified_state = self.get_checkpoint_state(&self.justified_checkpoint, world);
        let reorg_threshold = self.calculate_committee_fraction(&justified_state, self.config.reorg_head_weight_threshold);
        let head_block = &self.blocks[head_root];
        let mut head_weight = self.get_attestation_score(pending(*head_root), &justified_state);
        for index in world.committee(head_root, head_block.slot) {
            if self.equivocating_indices.contains(&index) {
                head_weight += justified_state[index as usize].balance;
            }
        }
        head_weight < reorg_threshold
    }

    pub fn is_parent_strong(&self, root: &Root, world: &World) -> bool {
        let justified_state = self.get_checkpoint_state(&self.justified_checkpoint, world);
        let parent_threshold = self.calculate_committee_fraction(&justified_state, self.config.reorg_parent_weight_threshold);
        let parent_root = self.blocks[root].parent;
        let parent_weight = self.get_attestation_score(pending(parent_root), &justified_state);
        parent_weight > parent_threshold
    }

    pub fn is_proposer_equivocation(&self, root: &Root) -> bool {
        let block = &self.blocks[root];
        let mut matching_roots = 0;
        for other in self.blocks.values() {
            if other.proposer == block.proposer && other.slot == block.slot {
                matching_roots += 1;
            }
        }
        matching_roots > 1
    }

    pub fn get_proposer_head(&self, head_node: Node, slot: u64, world: &World) -> Asserted<Node> {
        let head_block = &self.blocks[&head_node.root];
        let parent_root = head_block.parent;
        let parent_block = &self.blocks[&parent_root];
        let parent_node = Node { root: parent_root, status: self.get_parent_payload_status(head_block) };
        let head_late = self.is_head_late(&head_node.root);
        let ffg_competitive = self.is_ffg_competitive(&head_node.root, &parent_root);
        let finalization_ok = self.is_finalization_ok(slot);
        let proposing_on_time = self.is_proposing_on_time();
        let parent_slot_ok = parent_block.slot + 1 == head_block.slot;
        let current_time_ok = head_block.slot + 1 == slot;
        let single_slot_reorg = parent_slot_ok && current_time_ok;
        if self.proposer_boost_root == head_node.root {
            return Err("boost has not worn off");
        }
        let head_weak = self.is_head_weak(&head_node.root, world);
        let parent_strong = self.is_parent_strong(&head_node.root, world);
        let proposer_equivocation = self.is_proposer_equivocation(&head_node.root);
        if head_late && ffg_competitive && finalization_ok && proposing_on_time && single_slot_reorg && head_weak && parent_strong {
            Ok(parent_node)
        } else if head_weak && current_time_ok && proposer_equivocation {
            Ok(parent_node)
        } else {
            Ok(head_node)
        }
    }

    pub fn compute_pulled_up_tip(&mut self, block_root: &Root) {
        let block = self.blocks[block_root];
        self.unrealized_justifications.insert(*block_root, block.unrealized_justified);
        self.update_unrealized_checkpoints(block.unrealized_justified, block.unrealized_finalized);
        let block_epoch = self.config.epoch_of(block.slot);
        let current_epoch = self.get_current_store_epoch();
        if block_epoch < current_epoch {
            self.update_checkpoints(block.unrealized_justified, block.unrealized_finalized);
        }
    }

    pub fn on_tick_per_slot(&mut self, time_ms: u64) {
        let previous_slot = self.get_current_slot();
        self.time_ms = time_ms;
        let current_slot = self.get_current_slot();
        if current_slot > previous_slot {
            self.proposer_boost_root = NO_ROOT;
        }
        if current_slot > previous_slot && self.compute_slots_since_epoch_start(current_slot) == 0 {
            self.update_checkpoints(self.unrealized_justified_checkpoint, self.unrealized_finalized_checkpoint);
        }
    }

    pub fn validate_on_attestation(&self, vote: &Vote, is_from_block: bool) -> Asserted<()> {
        let target = vote.target;
        if !is_from_block {
            let current_epoch = self.get_current_store_epoch();
            let previous_epoch = current_epoch.saturating_sub(1);
            if target.epoch != current_epoch && target.epoch != previous_epoch {
                return Err("target epoch against current time");
            }
        }
        if target.epoch != self.config.epoch_of(vote.slot) {
            return Err("target epoch of slot");
        }
        if !self.blocks.contains_key(&target.root) {
            return Err("target known");
        }
        let block = match self.blocks.get(&vote.block) {
            Some(block) => block,
            None => return Err("block known"),
        };
        if block.slot > vote.slot {
            return Err("block not after slot");
        }
        if self.config.gloas_at(vote.slot) {
            if vote.index > 1 {
                return Err("index");
            }
            if block.slot == vote.slot && vote.index != 0 {
                return Err("index of same slot");
            }
            if vote.index == 1 && !self.is_payload_verified(&vote.block) {
                return Err("payload known");
            }
        }
        if target.root != self.get_checkpoint_block(&vote.block, target.epoch) {
            return Err("target of block");
        }
        if self.get_current_slot() < vote.slot + 1 {
            return Err("slot in the past");
        }
        Ok(())
    }

    pub fn update_latest_messages(&mut self, attesting_indices: &[u32], vote: &Vote) {
        let gloas = self.config.gloas_at(vote.slot);
        for index in attesting_indices {
            if self.equivocating_indices.contains(index) {
                continue;
            }
            let newer = match self.latest_messages.get(index) {
                Some(message) => {
                    if gloas { vote.slot > message.slot } else { vote.target.epoch > message.epoch }
                }
                None => true,
            };
            if newer {
                self.latest_messages.insert(*index, Message { slot: vote.slot, epoch: vote.target.epoch, root: vote.block, payload_present: vote.index == 1 });
            }
        }
    }

    pub fn record_block_timeliness(&mut self, root: &Root) {
        let block = self.blocks[root];
        let time_into_slot_ms = self.get_time_into_slot_ms();
        let is_current_slot = self.get_current_slot() == block.slot;
        let attestation_threshold_ms = self.get_attestation_due_ms(block.slot);
        let ptc_threshold_ms = self.get_payload_attestation_due_ms();
        let three = self.config.gloas_at(block.slot);
        self.block_timeliness.insert(*root, [is_current_slot && time_into_slot_ms < attestation_threshold_ms, three && is_current_slot && time_into_slot_ms < ptc_threshold_ms]);
    }

    pub fn compute_shuffling_dependent_slot(&self, epoch: u64) -> u64 {
        self.config.start_of(epoch.saturating_sub(self.config.min_seed_lookahead)).saturating_sub(1)
    }

    pub fn get_shuffling_dependent_root(&self, root: &Root, epoch: u64) -> Root {
        self.get_ancestor(pending(*root), self.compute_shuffling_dependent_slot(epoch)).root
    }

    pub fn update_proposer_boost_root(&mut self, head: &Root, root: &Root) {
        let is_first_block = self.proposer_boost_root == NO_ROOT;
        let is_timely = self.block_timeliness[root][0];
        let epoch = self.get_current_store_epoch();
        let head_dependent_root = self.get_shuffling_dependent_root(head, epoch);
        let block_dependent_root = self.get_shuffling_dependent_root(root, epoch);
        let is_same_dependent_root = head_dependent_root == block_dependent_root;
        if is_timely && is_first_block && is_same_dependent_root {
            self.proposer_boost_root = *root;
        }
    }

    pub fn on_tick(&mut self, time_ms: u64) -> Asserted<()> {
        if time_ms < self.genesis_time_ms {
            return Err("before genesis");
        }
        let tick_slot = (time_ms - self.genesis_time_ms) / self.config.slot_ms;
        while self.get_current_slot() < tick_slot {
            let next_slot = self.get_current_slot() + 1;
            let next_slot_time_ms = self.genesis_time_ms + next_slot * self.config.slot_ms;
            self.on_tick_per_slot(next_slot_time_ms);
        }
        self.on_tick_per_slot(time_ms);
        Ok(())
    }

    pub fn on_block(&mut self, block: &Block, world: &World) -> Asserted<bool> {
        if self.blocks.contains_key(&block.root) {
            return Ok(false);
        }
        if self.invalidated.contains(&block.root) || self.invalidated.contains(&block.parent) {
            return Err("invalid payload");
        }
        if !self.blocks.contains_key(&block.parent) {
            return Err("parent known");
        }
        if self.config.gloas_at(block.slot) && self.is_parent_node_full(block) && !self.is_payload_verified(&block.parent) {
            return Err("parent payload verified");
        }
        let current_slot = self.get_current_slot();
        if current_slot < block.slot {
            return Err("not from the future");
        }
        let finalized_slot = self.config.start_of(self.finalized_checkpoint.epoch);
        if block.slot <= finalized_slot {
            return Err("later than finalized");
        }
        let finalized_checkpoint_block = self.get_checkpoint_block(&block.parent, self.finalized_checkpoint.epoch);
        if self.finalized_checkpoint.root != finalized_checkpoint_block {
            return Err("descendant of finalized");
        }
        if self.config.epoch_of(block.slot) >= self.config.attester_slashings_disabled_epoch && block.attester_slashings != 0 {
            return Err("attester slashings disabled");
        }
        let head = self.get_head(world);
        self.blocks.insert(block.root, *block);
        self.payload_timeliness_vote.insert(block.root, vec![None; self.config.ptc_size]);
        self.payload_data_availability_vote.insert(block.root, vec![None; self.config.ptc_size]);
        if !block.payload_validated && !self.config.gloas_at(block.slot) {
            self.optimistic_payloads.insert(block.payload_hash);
        }
        self.record_block_timeliness(&block.root);
        self.update_proposer_boost_root(&head.root, &block.root);
        self.update_checkpoints(block.justified, block.finalized);
        self.compute_pulled_up_tip(&block.root);
        Ok(true)
    }

    pub fn on_attestation(&mut self, vote: &Vote, attesting_indices: &[u32], is_from_block: bool) -> Asserted<()> {
        self.validate_on_attestation(vote, is_from_block)?;
        self.update_latest_messages(attesting_indices, vote);
        Ok(())
    }

    pub fn on_attester_slashing(&mut self, indices: &[u32]) {
        for index in indices {
            self.equivocating_indices.insert(*index);
        }
    }

    pub fn is_payload_verified(&self, root: &Root) -> bool {
        match self.blocks.get(root) {
            Some(block) => !self.config.gloas_at(block.slot) || self.payloads.contains(root),
            None => false,
        }
    }

    pub fn payload_timeliness(&self, root: &Root, timely: bool) -> bool {
        if !self.payloads.contains(root) {
            return !timely;
        }
        let votes = &self.payload_timeliness_vote[root];
        let threshold = votes.len() as u64 / self.config.payload_timely_threshold_denominator;
        let mut agreeing = 0;
        for vote in votes.iter() {
            if *vote == Some(timely) {
                agreeing += 1;
            }
        }
        agreeing > threshold
    }

    pub fn payload_data_availability(&self, root: &Root, available: bool) -> bool {
        if !self.payloads.contains(root) {
            return !available;
        }
        let votes = &self.payload_data_availability_vote[root];
        let threshold = votes.len() as u64 / self.config.data_availability_threshold_denominator;
        let mut agreeing = 0;
        for vote in votes.iter() {
            if *vote == Some(available) {
                agreeing += 1;
            }
        }
        agreeing > threshold
    }

    pub fn should_build_on_full(&self, head: Node, slot: u64) -> Asserted<bool> {
        if head.status == Status::Pending || !self.three(&head.root) {
            return Err("pending node");
        }
        if self.blocks[&head.root].slot + 1 != slot {
            return Ok(head.status == Status::Full);
        }
        if head.status == Status::Empty {
            return Ok(false);
        }
        if self.payload_timeliness(&head.root, false) {
            return Ok(false);
        }
        if self.payload_data_availability(&head.root, false) {
            return Ok(false);
        }
        Ok(true)
    }

    pub fn should_extend_payload(&self, root: &Root) -> bool {
        if !self.payloads.contains(root) {
            return false;
        }
        let proposer_root = self.proposer_boost_root;
        let payload_is_timely = self.payload_timeliness(root, true);
        let payload_data_is_available = self.payload_data_availability(root, true);
        (payload_is_timely && payload_data_is_available) || proposer_root == NO_ROOT || self.blocks[&proposer_root].parent != *root || self.is_parent_node_full(&self.blocks[&proposer_root])
    }

    pub fn should_apply_proposer_boost(&self, world: &World) -> bool {
        if self.proposer_boost_root == NO_ROOT {
            return false;
        }
        let block = &self.blocks[&self.proposer_boost_root];
        if !self.config.gloas_at(block.slot) {
            return true;
        }
        let parent_root = block.parent;
        let parent = &self.blocks[&parent_root];
        let slot = block.slot;
        if parent.slot + 1 < slot {
            return true;
        }
        if !self.is_head_weak(&parent_root, world) {
            return true;
        }
        let mut equivocations = 0;
        for (root, other) in self.blocks.iter() {
            if self.block_timeliness[root][1] && other.proposer == parent.proposer && other.slot + 1 == slot && *root != parent_root {
                equivocations += 1;
            }
        }
        equivocations == 0
    }

    pub fn is_valid_dependent_root(&self, root: &Root, dependent_slot: u64, world: &World) -> bool {
        if *root == self.get_head(world).root {
            return true;
        }
        for block in self.blocks.values() {
            if block.parent == *root && block.slot > dependent_slot {
                return true;
            }
        }
        false
    }

    pub fn on_execution_payload_envelope(&mut self, root: &Root, validated: bool) -> Asserted<()> {
        let block = match self.blocks.get(root) {
            Some(block) => *block,
            None => return Err("block known"),
        };
        if !self.config.gloas_at(block.slot) {
            return Ok(());
        }
        if self.invalid_payloads.contains(root) {
            return Err("invalid payload");
        }
        if self.payloads.insert(*root) && !validated {
            self.optimistic_payloads.insert(block.payload_hash);
        }
        Ok(())
    }

    pub fn on_payload_attestation_message(&mut self, vote: &PayloadVote, ptc_indices: &[u32], is_from_block: bool) -> Asserted<bool> {
        let block = match self.blocks.get(&vote.block) {
            Some(block) => *block,
            None => return Err("block known"),
        };
        if vote.slot != block.slot {
            return Ok(false);
        }
        if ptc_indices.is_empty() || !self.config.gloas_at(block.slot) {
            return Err("in the committee");
        }
        for ptc_index in ptc_indices {
            if *ptc_index as usize >= self.config.ptc_size {
                return Err("in the committee");
            }
        }
        if !is_from_block && vote.slot != self.get_current_slot() {
            return Err("current slot");
        }
        for ptc_index in ptc_indices {
            if let Some(votes) = self.payload_timeliness_vote.get_mut(&vote.block) {
                votes[*ptc_index as usize] = Some(vote.present);
            }
            if let Some(votes) = self.payload_data_availability_vote.get_mut(&vote.block) {
                votes[*ptc_index as usize] = Some(vote.available);
            }
        }
        Ok(true)
    }

    pub fn is_optimistic(&self, node: Node) -> bool {
        let block = &self.blocks[&node.root];
        if node.status == Status::Full || !self.config.gloas_at(block.slot) {
            return self.optimistic_payloads.contains(&block.payload_hash);
        }
        self.optimistic_payloads.contains(&block.parent_payload_hash)
    }

    pub fn latest_verified_ancestor(&self, node: Node) -> Node {
        let mut node = node;
        loop {
            if !self.is_optimistic(node) {
                return node;
            }
            let block = &self.blocks[&node.root];
            if node.status != Status::Pending {
                node = pending(node.root);
            } else if !self.blocks.contains_key(&block.parent) {
                return node;
            } else {
                node = Node { root: block.parent, status: self.get_parent_payload_status(block) };
            }
        }
    }

    fn execution_parent(&self, root: &Root) -> Option<Root> {
        let block = &self.blocks[root];
        let parent = self.blocks.get(&block.parent)?;
        if !self.config.gloas_at(parent.slot) || self.is_parent_node_full(block) {
            return Some(block.parent);
        }
        self.execution_parent(&block.parent)
    }

    fn first_invalid(&self, root: &Root, latest_valid: Option<Hash>) -> Root {
        let latest_valid = match latest_valid {
            Some(latest_valid) => latest_valid,
            None => return *root,
        };
        let mut child = *root;
        while let Some(parent) = self.execution_parent(&child) {
            if self.blocks[&parent].payload_hash == latest_valid {
                return child;
            }
            child = parent;
        }
        *root
    }

    fn validate_ancestors(&mut self, root: &Root) {
        if let Some(block) = self.blocks.get(root) {
            let block = *block;
            self.optimistic_payloads.remove(&block.parent_payload_hash);
            self.validate_ancestors(&block.parent);
        }
    }

    fn tainted(&self, root: &Root, bad_blocks: &BTreeSet<Root>, bad_payloads: &BTreeSet<Root>) -> bool {
        if bad_blocks.contains(root) {
            return true;
        }
        let block = &self.blocks[root];
        if !self.blocks.contains_key(&block.parent) {
            return false;
        }
        if bad_payloads.contains(&block.parent) && self.get_parent_payload_status(block) == Status::Full {
            return true;
        }
        self.tainted(&block.parent, bad_blocks, bad_payloads)
    }

    pub fn on_verdict(&mut self, hash: &Hash, verdict: Verdict, tree_root: &Root) -> Asserted<usize> {
        let mut asked = Vec::new();
        for (root, block) in self.blocks.iter() {
            if block.payload_hash == *hash {
                asked.push(*root);
            }
        }
        let latest_valid = match verdict {
            Verdict::NotValidated => return Ok(0),
            Verdict::Valid => {
                for root in asked {
                    self.optimistic_payloads.remove(hash);
                    self.validate_ancestors(&root);
                }
                return Ok(0);
            }
            Verdict::Invalid(latest_valid) => latest_valid,
        };
        if latest_valid == Some([0u8; 32]) && !asked.is_empty() {
            return Err("poisoned");
        }
        let mut bad_blocks = BTreeSet::new();
        let mut bad_payloads = BTreeSet::new();
        for root in asked.iter() {
            let first = self.first_invalid(root, latest_valid);
            if self.three(&first) {
                bad_payloads.insert(first);
            } else {
                bad_blocks.insert(first);
            }
        }
        let mut removed = BTreeSet::new();
        for root in self.blocks.keys() {
            if self.tainted(root, &bad_blocks, &bad_payloads) {
                removed.insert(*root);
            }
        }
        if removed.contains(&self.justified_checkpoint.root) || removed.contains(&self.finalized_checkpoint.root) || removed.contains(tree_root) {
            return Err("poisoned");
        }
        if removed.is_empty() && bad_payloads.is_empty() {
            return Ok(0);
        }
        for root in bad_payloads.iter() {
            self.payloads.remove(root);
            self.invalid_payloads.insert(*root);
            let own = self.blocks[root].payload_hash;
            self.optimistic_payloads.remove(&own);
        }
        let mut gone = Vec::new();
        for (index, message) in self.latest_messages.iter() {
            let hollowed = bad_payloads.contains(&message.root) && self.get_supported_node(message).map(|node| node.status == Status::Full).unwrap_or(false);
            if removed.contains(&message.root) || hollowed {
                gone.push(*index);
            }
        }
        for index in gone {
            if let Some(message) = self.latest_messages.get_mut(&index) {
                message.root = NO_ROOT;
            }
        }
        for root in removed.iter() {
            self.blocks.remove(root);
            self.block_timeliness.remove(root);
            self.unrealized_justifications.remove(root);
            self.payloads.remove(root);
            self.payload_timeliness_vote.remove(root);
            self.payload_data_availability_vote.remove(root);
            self.invalidated.insert(*root);
        }
        let mut attached = BTreeSet::new();
        for block in self.blocks.values() {
            attached.insert(block.payload_hash);
            attached.insert(block.parent_payload_hash);
        }
        let kept: Vec<Hash> = self.optimistic_payloads.iter().copied().filter(|held| attached.contains(held)).collect();
        self.optimistic_payloads = kept.into_iter().collect();
        if removed.contains(&self.unrealized_justified_checkpoint.root) || removed.contains(&self.unrealized_finalized_checkpoint.root) {
            self.unrealized_justified_checkpoint = self.justified_checkpoint;
            self.unrealized_finalized_checkpoint = self.finalized_checkpoint;
        }
        if removed.contains(&self.proposer_boost_root) {
            self.proposer_boost_root = NO_ROOT;
        }
        let fast = &self.fast;
        let held = [
            fast.confirmed_root,
            fast.previous_epoch_observed_justified_checkpoint.root,
            fast.current_epoch_observed_justified_checkpoint.root,
            fast.previous_epoch_greatest_unrealized_checkpoint.root,
            fast.previous_slot_head,
            fast.current_slot_head,
        ];
        if held.iter().any(|root| removed.contains(root)) {
            self.fast.lost = true;
        }
        Ok(removed.len())
    }

    pub fn get_fast_confirmation_store(&self) -> Fast {
        Fast {
            confirmed_root: self.finalized_checkpoint.root,
            previous_epoch_observed_justified_checkpoint: self.finalized_checkpoint,
            current_epoch_observed_justified_checkpoint: self.finalized_checkpoint,
            previous_epoch_greatest_unrealized_checkpoint: self.finalized_checkpoint,
            previous_slot_head: self.finalized_checkpoint.root,
            current_slot_head: self.finalized_checkpoint.root,
            lost: false,
        }
    }

    pub fn seen_fast(&self) -> Fast {
        if self.fast.lost { self.get_fast_confirmation_store() } else { self.fast }
    }

    pub fn get_block_slot(&self, block_root: &Root) -> u64 {
        self.blocks[block_root].slot
    }

    pub fn get_block_epoch(&self, block_root: &Root) -> u64 {
        self.config.epoch_of(self.blocks[block_root].slot)
    }

    pub fn get_checkpoint_for_block(&self, block_root: &Root, epoch: u64) -> Checkpoint {
        Checkpoint { epoch, root: self.get_checkpoint_block(block_root, epoch) }
    }

    pub fn get_current_target(&self, world: &World) -> Checkpoint {
        let head = self.get_head(world).root;
        let current_epoch = self.get_current_store_epoch();
        self.get_checkpoint_for_block(&head, current_epoch)
    }

    pub fn is_start_slot_at_epoch(&self, slot: u64) -> bool {
        self.compute_slots_since_epoch_start(slot) == 0
    }

    pub fn get_ancestor_roots(&self, block_root: &Root, terminal_root: &Root) -> Vec<Root> {
        let mut root = *block_root;
        let mut ancestor_roots = Vec::new();
        while self.blocks[&root].slot > self.blocks[terminal_root].slot {
            ancestor_roots.insert(0, root);
            root = self.blocks[&root].parent;
            if root == *terminal_root {
                return ancestor_roots;
            }
            if !self.blocks.contains_key(&root) {
                break;
            }
        }
        Vec::new()
    }

    pub fn get_slot_committee(&self, slot: u64, world: &World) -> BTreeSet<u32> {
        let head = self.get_head(world).root;
        world.committee(&head, slot).into_iter().collect()
    }

    pub fn get_pulled_up_head_state(&self, world: &World) -> Vec<Person> {
        let head = self.get_head(world).root;
        let mut state = world.registry(&self.get_current_target(world));
        for index in world.slashed(&head) {
            state[index as usize].slashed = true;
        }
        state
    }

    pub fn get_previous_balance_source(&self, world: &World) -> Vec<Person> {
        self.get_checkpoint_state(&self.fast.previous_epoch_observed_justified_checkpoint, world)
    }

    pub fn get_current_balance_source(&self, world: &World) -> Vec<Person> {
        self.get_checkpoint_state(&self.fast.current_epoch_observed_justified_checkpoint, world)
    }

    pub fn get_node_support_between_slots(&self, balance_source: &[Person], nodes: &[Node], start_slot: u64, end_slot: u64, world: &World) -> u64 {
        let mut participants = BTreeSet::new();
        let mut slot = start_slot;
        while slot <= end_slot {
            participants.extend(self.get_slot_committee(slot, world));
            slot += 1;
        }
        let mut sum = 0;
        for index in participants {
            let person = &balance_source[index as usize];
            if person.slashed || !person.active || self.equivocating_indices.contains(&index) {
                continue;
            }
            if let Some(message) = self.latest_messages.get(&index) {
                if let Some(supported) = self.get_supported_node(message) {
                    if nodes.contains(&supported) {
                        sum += person.balance;
                    }
                }
            }
        }
        sum
    }

    pub fn is_full_validator_set_covered(&self, start_slot: u64, end_slot: u64) -> bool {
        let start_full_epoch = self.config.epoch_of(start_slot + self.config.slots_per_epoch - 1);
        let end_full_epoch = self.config.epoch_of(end_slot + 1);
        start_full_epoch < end_full_epoch
    }

    pub fn compute_committee_weight_between_slots(&self, balance_source: &[Person], start_slot: u64, end_slot: u64, world: &World) -> u64 {
        if start_slot > end_slot {
            return 0;
        }
        if self.is_full_validator_set_covered(start_slot, end_slot) {
            return total(balance_source, true, false, self.config.increment);
        }
        let mut participants = BTreeSet::new();
        let mut slot = start_slot;
        while slot <= end_slot {
            participants.extend(self.get_slot_committee(slot, world));
            slot += 1;
        }
        let mut sum = 0;
        for index in participants {
            if balance_source[index as usize].active {
                sum += balance_source[index as usize].balance;
            }
        }
        sum.max(self.config.increment)
    }

    pub fn get_equivocation_score(&self, balance_source: &[Person], start_slot: u64, end_slot: u64, world: &World) -> u64 {
        let mut committee_indices = BTreeSet::new();
        let mut slot = start_slot;
        while slot <= end_slot {
            committee_indices.extend(self.get_slot_committee(slot, world));
            slot += 1;
        }
        let mut sum = 0;
        for index in committee_indices {
            if self.equivocating_indices.contains(&index) && balance_source[index as usize].active {
                sum += balance_source[index as usize].balance;
            }
        }
        sum
    }

    pub fn compute_adversarial_weight(&self, balance_source: &[Person], start_slot: u64, end_slot: u64, world: &World) -> u64 {
        let maximum_weight = self.compute_committee_weight_between_slots(balance_source, start_slot, end_slot, world);
        let max_adversarial_weight = maximum_weight / 100 * self.config.confirmation_byzantine_threshold;
        let equivocation_score = self.get_equivocation_score(balance_source, start_slot, end_slot, world);
        if max_adversarial_weight > equivocation_score { max_adversarial_weight - equivocation_score } else { 0 }
    }

    pub fn get_adversarial_weight(&self, balance_source: &[Person], block_root: &Root, world: &World) -> u64 {
        let current_slot = self.get_current_slot();
        let block = &self.blocks[block_root];
        if self.get_block_epoch(block_root) > self.get_block_epoch(&block.parent) {
            let start_slot = self.config.start_of(self.get_block_epoch(block_root));
            self.compute_adversarial_weight(balance_source, start_slot, current_slot - 1, world)
        } else {
            self.compute_adversarial_weight(balance_source, block.slot, current_slot - 1, world)
        }
    }

    pub fn compute_empty_slot_support_discount(&self, balance_source: &[Person], block_root: &Root, world: &World) -> u64 {
        let block = &self.blocks[block_root];
        let parent_block = &self.blocks[&block.parent];
        if parent_block.slot + 1 == block.slot {
            return 0;
        }
        let parent_node = self.get_ancestor(pending(*block_root), parent_block.slot);
        let parent_pending_node = pending(block.parent);
        let parent_support_in_empty_slots = self.get_node_support_between_slots(balance_source, &[parent_pending_node, parent_node], parent_block.slot + 1, block.slot - 1, world);
        let adversarial_weight = self.compute_adversarial_weight(balance_source, parent_block.slot + 1, block.slot - 1, world);
        if parent_support_in_empty_slots > adversarial_weight { parent_support_in_empty_slots - adversarial_weight } else { 0 }
    }

    pub fn compute_safety_threshold(&self, block_root: &Root, balance_source: &[Person], world: &World) -> Option<u64> {
        let current_slot = self.get_current_slot();
        let block = &self.blocks[block_root];
        let parent_block = &self.blocks[&block.parent];
        let proposer_score = self.compute_proposer_score(balance_source);
        let maximum_support = self.compute_committee_weight_between_slots(balance_source, parent_block.slot + 1, current_slot - 1, world);
        let support_discount = self.compute_empty_slot_support_discount(balance_source, block_root, world);
        let adversarial_weight = self.get_adversarial_weight(balance_source, block_root, world);
        if support_discount > maximum_support {
            return None;
        }
        Some((maximum_support + proposer_score + 2 * adversarial_weight - support_discount) / 2)
    }

    pub fn is_one_confirmed(&self, balance_source: &[Person], block_root: &Root, world: &World) -> bool {
        if !self.blocks.contains_key(&self.blocks[block_root].parent) || self.get_current_slot() == 0 {
            return false;
        }
        let support = self.get_attestation_score(pending(*block_root), balance_source);
        match self.compute_safety_threshold(block_root, balance_source, world) {
            Some(safety_threshold) => support > safety_threshold,
            None => false,
        }
    }

    pub fn is_confirmed_chain_safe(&self, confirmed_root: &Root, world: &World) -> bool {
        let observed = self.fast.current_epoch_observed_justified_checkpoint;
        if observed != self.get_checkpoint_for_block(confirmed_root, observed.epoch) {
            return false;
        }
        let current_epoch = self.get_current_store_epoch();
        let start_root_exclusive = if observed.epoch + 1 >= current_epoch {
            observed.root
        } else {
            let ancestor_at_previous_epoch_start = self.get_ancestor(pending(*confirmed_root), self.config.start_of(current_epoch - 1)).root;
            if self.get_block_epoch(&ancestor_at_previous_epoch_start) + 1 == current_epoch {
                self.blocks[&ancestor_at_previous_epoch_start].parent
            } else {
                ancestor_at_previous_epoch_start
            }
        };
        if !self.blocks.contains_key(&start_root_exclusive) {
            return false;
        }
        let chain_roots = self.get_ancestor_roots(confirmed_root, &start_root_exclusive);
        let source = self.get_previous_balance_source(world);
        for root in chain_roots {
            if !self.is_one_confirmed(&source, &root, world) {
                return false;
            }
        }
        true
    }

    pub fn get_current_target_score(&self, world: &World) -> u64 {
        let target = self.get_current_target(world);
        let state = self.get_pulled_up_head_state(world);
        let mut sum = 0;
        let mut index = 0;
        while index < state.len() {
            let person = &state[index];
            if person.active && !person.slashed && !self.equivocating_indices.contains(&(index as u32)) {
                if let Some(message) = self.latest_messages.get(&(index as u32)) {
                    if self.blocks.contains_key(&message.root) && target == self.get_checkpoint_for_block(&message.root, message.epoch) {
                        sum += person.balance;
                    }
                }
            }
            index += 1;
        }
        sum
    }

    pub fn compute_honest_ffg_support_for_current_target(&self, world: &World) -> u64 {
        let current_slot = self.get_current_slot();
        let current_epoch = self.config.epoch_of(current_slot);
        let balance_source = self.get_pulled_up_head_state(world);
        let total_active_balance = total(&balance_source, true, false, self.config.increment);
        let ffg_support_for_checkpoint = self.get_current_target_score(world);
        let start = self.config.start_of(current_epoch);
        let (ffg_weight_till_now, adversarial_weight) = if current_slot == start {
            (0, 0)
        } else {
            (
                self.compute_committee_weight_between_slots(&balance_source, start, current_slot - 1, world),
                self.compute_adversarial_weight(&balance_source, start, current_slot - 1, world),
            )
        };
        let remaining_ffg_weight = total_active_balance.saturating_sub(ffg_weight_till_now);
        let remaining_honest_ffg_weight = remaining_ffg_weight / 100 * (100 - self.config.confirmation_byzantine_threshold);
        let min_honest_ffg_support = ffg_support_for_checkpoint.saturating_sub(adversarial_weight);
        min_honest_ffg_support + remaining_honest_ffg_weight
    }

    pub fn will_no_conflicting_checkpoint_be_justified(&self, world: &World) -> bool {
        if self.get_current_target(world) == self.unrealized_justified_checkpoint {
            return true;
        }
        let state = self.get_pulled_up_head_state(world);
        let total_active_balance = total(&state, true, false, self.config.increment);
        let honest_ffg_support = self.compute_honest_ffg_support_for_current_target(world);
        3 * honest_ffg_support > total_active_balance
    }

    pub fn will_current_target_be_justified(&self, world: &World) -> bool {
        let state = self.get_pulled_up_head_state(world);
        let total_active_balance = total(&state, true, false, self.config.increment);
        let honest_ffg_support = self.compute_honest_ffg_support_for_current_target(world);
        3 * honest_ffg_support >= 2 * total_active_balance
    }

    pub fn update_fast_confirmation_variables(&mut self, world: &World) {
        self.fast.previous_slot_head = self.fast.current_slot_head;
        self.fast.current_slot_head = self.get_head(world).root;
        if self.is_start_slot_at_epoch(self.get_current_slot() + 1) {
            self.fast.previous_epoch_greatest_unrealized_checkpoint = self.unrealized_justified_checkpoint;
        }
        if self.is_start_slot_at_epoch(self.get_current_slot()) {
            self.fast.previous_epoch_observed_justified_checkpoint = self.fast.current_epoch_observed_justified_checkpoint;
            self.fast.current_epoch_observed_justified_checkpoint = self.fast.previous_epoch_greatest_unrealized_checkpoint;
        }
    }

    pub fn find_latest_confirmed_descendant(&self, latest_confirmed_root: &Root, world: &World) -> Root {
        let head = self.get_head(world).root;
        let current_epoch = self.get_current_store_epoch();
        let mut confirmed_root = *latest_confirmed_root;
        let previous_slot_head = self.fast.previous_slot_head;
        let start = self.is_start_slot_at_epoch(self.get_current_slot());
        if self.get_block_epoch(&confirmed_root) + 1 == current_epoch
            && self.get_voting_source(&previous_slot_head).epoch + 2 >= current_epoch
            && (start
                || (self.will_no_conflicting_checkpoint_be_justified(world)
                    && (self.unrealized_justifications[&previous_slot_head].epoch + 1 >= current_epoch || self.unrealized_justifications[&head].epoch + 1 >= current_epoch)))
        {
            let canonical_roots = self.get_ancestor_roots(&head, &confirmed_root);
            let source = self.get_current_balance_source(world);
            for block_root in canonical_roots {
                let block_epoch = self.get_block_epoch(&block_root);
                if block_epoch == current_epoch {
                    break;
                }
                if !self.is_ancestor(pending(previous_slot_head), pending(block_root)) {
                    break;
                }
                if !self.is_one_confirmed(&source, &block_root, world) {
                    break;
                }
                confirmed_root = block_root;
            }
        }
        if start || self.unrealized_justifications[&head].epoch + 1 >= current_epoch {
            let canonical_roots = self.get_ancestor_roots(&head, &confirmed_root);
            let source = self.get_current_balance_source(world);
            let mut tentative_confirmed_root = confirmed_root;
            for block_root in canonical_roots {
                let block_epoch = self.get_block_epoch(&block_root);
                let tentative_confirmed_epoch = self.get_block_epoch(&tentative_confirmed_root);
                if block_epoch > tentative_confirmed_epoch && !self.will_current_target_be_justified(world) {
                    break;
                }
                if !self.is_one_confirmed(&source, &block_root, world) {
                    break;
                }
                tentative_confirmed_root = block_root;
            }
            if self.get_block_epoch(&tentative_confirmed_root) == current_epoch
                || (self.get_voting_source(&tentative_confirmed_root).epoch + 2 >= current_epoch && (start || self.will_no_conflicting_checkpoint_be_justified(world)))
            {
                confirmed_root = tentative_confirmed_root;
            }
        }
        confirmed_root
    }

    pub fn get_latest_confirmed(&self, world: &World) -> Root {
        let mut confirmed_root = self.fast.confirmed_root;
        let current_epoch = self.get_current_store_epoch();
        let head = self.get_head(world).root;
        let start = self.is_start_slot_at_epoch(self.get_current_slot());
        if self.get_block_epoch(&confirmed_root) + 1 < current_epoch
            || !self.is_ancestor(pending(head), pending(confirmed_root))
            || (start && !self.is_confirmed_chain_safe(&confirmed_root, world))
        {
            confirmed_root = self.finalized_checkpoint.root;
        }
        let observed = self.fast.current_epoch_observed_justified_checkpoint;
        let observed_justified_block_slot = self.get_block_slot(&observed.root);
        let is_observed_justified_block_epoch_ok = self.config.epoch_of(observed_justified_block_slot) + 1 == current_epoch;
        let is_head_unrealized_justified_ok = observed == self.unrealized_justifications[&head];
        let is_confirmed_block_stale = self.get_block_slot(&confirmed_root) < observed_justified_block_slot;
        if start && is_observed_justified_block_epoch_ok && is_head_unrealized_justified_ok && is_confirmed_block_stale {
            confirmed_root = observed.root;
        }
        if self.get_block_epoch(&confirmed_root) + 1 >= current_epoch {
            self.find_latest_confirmed_descendant(&confirmed_root, world)
        } else {
            confirmed_root
        }
    }

    pub fn block_should_be_finalized(&self, block_root: &Root) -> bool {
        let block_slot = self.get_block_slot(block_root);
        let next_checkpoint_epoch = self.config.epoch_of(block_slot + self.config.slots_per_epoch - 1);
        let earliest_finality_slot = self.config.start_of(next_checkpoint_epoch + 2);
        earliest_finality_slot <= self.get_current_slot()
    }

    pub fn get_restart_resilient_confirmed_root(&self, root_before_restart: &Root, world: &World) -> Root {
        let confirmed_root = self.seen_fast().confirmed_root;
        let root_before_restart_slot = self.get_block_slot(root_before_restart);
        if root_before_restart_slot <= self.get_block_slot(&confirmed_root) {
            return confirmed_root;
        }
        if self.block_should_be_finalized(root_before_restart) {
            return confirmed_root;
        }
        if !self.is_ancestor(self.get_head(world), pending(*root_before_restart)) {
            return confirmed_root;
        }
        *root_before_restart
    }

    pub fn on_fast_confirmation(&mut self, world: &World) {
        if self.fast.lost {
            self.fast = self.get_fast_confirmation_store();
        }
        self.head = None;
        self.head = Some(self.get_head(world));
        self.update_fast_confirmation_variables(world);
        self.fast.confirmed_root = self.get_latest_confirmed(world);
        self.head = None;
    }

    pub fn get_safe_execution_block_hash(&self) -> Hash {
        let safe_block = &self.blocks[&self.seen_fast().confirmed_root];
        if self.config.gloas_at(safe_block.slot) { safe_block.parent_payload_hash } else { safe_block.payload_hash }
    }
}
