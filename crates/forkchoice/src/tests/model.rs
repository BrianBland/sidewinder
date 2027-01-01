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

    pub fn get_payload_attestation_due_ms(&self) -> u64 {
        self.get_slot_component_duration_ms(self.config.payload_attestation_due_bps)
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
        Ok(removed.len())
    }
}
