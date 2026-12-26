use crate::door::Chain;
use crate::door::Node;
use crate::door::Refusal;
use crate::door::Status;
use crate::store::committee_fraction;
use crate::store::component_ms;
use crate::store::Store;
use crate::tree::THREE;
use crate::tree::TIMELY;
use crate::votes::NONE;

impl Store {
    pub fn proposer_head<C: Chain>(&mut self, head: &Node, slot: u64, chain: &mut C) -> Result<Node, Refusal> {
        self.settle(chain)?;
        let at = match self.node(head) {
            Some(node) => node / 3,
            None => return Err(Refusal::UnknownBlock),
        };
        let parent = self.tree.parent(at);
        if parent == NONE {
            return Ok(*head);
        }
        let config = self.config;
        let head_slot = self.tree.slot(at);
        let head_late = self.is_head_late(at);
        let competitive = self.tree.unrealized(at) == self.tree.unrealized(parent);
        let finalizing = config.epoch_of(slot).saturating_sub(self.finalized.epoch) <= config.reorg_max_epochs_since_finalization;
        let on_time = self.into_slot_ms() <= component_ms(&config, config.proposer_reorg_cutoff_bps);
        let parent_next = self.tree.slot(parent).saturating_add(1) == head_slot;
        let slot_next = head_slot.saturating_add(1) == slot;
        if self.boost == at {
            return Err(Refusal::BoostNotWornOff);
        }
        let weak = self.head_weak(at, chain)?;
        let strong = self.tree.weight(parent.wrapping_mul(3)) > committee_fraction(&config, self.held_voting(), config.reorg_parent_weight_threshold);
        let twice = self.is_proposer_equivocation(at);
        let above = self.named(self.tree.above(at));
        if head_late && competitive && finalizing && on_time && parent_next && slot_next && weak && strong {
            return Ok(above);
        }
        if weak && slot_next && twice {
            return Ok(above);
        }
        Ok(*head)
    }

    fn is_head_late(&self, at: u32) -> bool {
        !self.tree.has(at, TIMELY)
    }

    fn is_proposer_equivocation(&self, at: u32) -> bool {
        let head_slot = self.tree.slot(at);
        let proposer = self.tree.proposer(at);
        let mut same: u32 = 0;
        let mut other = self.tree.len() as u32;
        while other > 0 && self.tree.peak(other - 1) >= head_slot {
            other -= 1;
            if self.tree.proposer(other) == proposer && self.tree.slot(other) == head_slot {
                same = same.saturating_add(1);
            }
        }
        same > 1
    }

    pub fn head_doubts(&self, head: &Node) -> Result<(bool, bool), Refusal> {
        match self.node(head) {
            Some(node) => Ok((self.is_head_late(node / 3), self.is_proposer_equivocation(node / 3))),
            None => Err(Refusal::UnknownBlock),
        }
    }

    pub fn should_build_on_full(&self, head: &Node, slot: u64) -> Result<bool, Refusal> {
        let at = match self.node(head) {
            Some(node) => node / 3,
            None => return Err(Refusal::UnknownBlock),
        };
        if head.status == Status::Pending || !self.tree.has(at, THREE) {
            return Err(Refusal::PendingNode);
        }
        if self.tree.slot(at).saturating_add(1) != slot {
            return Ok(head.status == Status::Full);
        }
        if head.status == Status::Empty || self.payload_timeliness(at, false) || self.payload_availability(at, false) {
            return Ok(false);
        }
        Ok(true)
    }
}
