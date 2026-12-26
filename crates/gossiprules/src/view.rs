use bls12_381::g1::G1Projective;
use bls12_381::g1::g1_from_affine;

use crate::chain::Chain;
use crate::chain::Status;
use crate::epochs::Committees;
use crate::epochs::Epochs;
use crate::epochs::Known;
use crate::rules::Rules;
use crate::seen::Seen;
use crate::verdict::Awaited;
use crate::verdict::Verdict;

pub struct View<'a, C: Chain> {
    pub rules: &'a Rules,
    pub seen: &'a Seen,
    pub chain: &'a C,
    pub known: &'a Known,
    pub now_ms: u64,
}

pub fn key_of(epochs: &Epochs, validator: u64) -> Option<G1Projective> {
    if validator >= epochs.validator_count {
        return None;
    }
    match epochs.keys.point(validator) {
        Some(point) => Some(g1_from_affine(&point)),
        None => None,
    }
}

impl<'a, C: Chain> View<'a, C> {
    pub fn finalized_slot(&self) -> u64 {
        self.rules.clock.first_slot_capped(self.chain.finalized().0)
    }

    pub fn finalized_above(&self, root: &[u8; 32]) -> bool {
        let (epoch, held) = self.chain.finalized();
        match self.chain.ancestor(root, self.rules.clock.first_slot_capped(epoch)) {
            Some(found) => found == held,
            None => false,
        }
    }

    pub fn checkpoint_block(&self, root: &[u8; 32], epoch: u64) -> Option<[u8; 32]> {
        self.chain.ancestor(root, self.rules.clock.first_slot_capped(epoch))
    }

    pub fn known_block(&self, root: &[u8; 32], unseen: &'static str, failed: &'static str) -> Verdict {
        match self.chain.status(root) {
            Status::Unknown => Verdict::Wait(unseen, Awaited::Block(*root)),
            Status::Pending => Verdict::Wait(unseen, Awaited::Import(*root)),
            Status::Failed => Verdict::Reject(failed),
            Status::Imported => Verdict::Accept,
        }
    }

    pub fn committees(&self, root: &[u8; 32], epoch: u64) -> Result<(&'a Epochs, &'a Committees), Awaited> {
        let decision = self.chain.decision(root, self.rules.clock.decision_slot(epoch));
        match self.known.committees(epoch, &decision) {
            Some(found) => Ok(found),
            None => Err(Awaited::Shuffling(epoch, decision)),
        }
    }

    pub fn proposer(&self, parent: &[u8; 32], slot: u64) -> Result<u64, Awaited> {
        let epoch = self.rules.clock.epoch_of(slot);
        let decision = self.chain.decision(parent, self.rules.clock.decision_slot(epoch));
        match self.known.proposer(self.rules.clock.slots_per_epoch, slot, &decision) {
            Some(found) => Ok(found),
            None => Err(Awaited::Shuffling(epoch, decision)),
        }
    }
}
