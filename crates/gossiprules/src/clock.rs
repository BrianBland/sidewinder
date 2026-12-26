#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    pub genesis_ms: u64,
    pub slot_ms: u64,
    pub disparity_ms: u64,
    pub slots_per_epoch: u64,
}

pub fn slot_at(genesis_ms: u64, slot_ms: u64, time_ms: u64) -> Option<u64> {
    if time_ms < genesis_ms || slot_ms == 0 {
        return None;
    }
    Some((time_ms - genesis_ms) / slot_ms)
}

pub fn start_ms(genesis_ms: u64, slot_ms: u64, slot: u128) -> u128 {
    (genesis_ms as u128) + slot * (slot_ms as u128)
}

pub fn future_slot(genesis_ms: u64, slot_ms: u64, disparity_ms: u64, slot: u64, now_ms: u64) -> bool {
    match slot_at(genesis_ms, slot_ms, now_ms.saturating_add(disparity_ms)) {
        Some(current) => current < slot,
        None => true,
    }
}

pub fn within_slots(genesis_ms: u64, slot_ms: u64, disparity_ms: u64, first: u128, span: u64, now_ms: u64) -> bool {
    if first > u64::MAX as u128 || future_slot(genesis_ms, slot_ms, disparity_ms, first as u64, now_ms) {
        return false;
    }
    let end = start_ms(genesis_ms, slot_ms, first + (span as u128) + 1);
    end + (disparity_ms as u128) >= now_ms as u128
}

pub fn subnet_of_committee(committees_per_slot: u64, slot_in_epoch: u64, committee: u64, subnets: u64) -> Option<u64> {
    if subnets == 0 {
        return None;
    }
    let before = (committees_per_slot as u128) * (slot_in_epoch as u128) + (committee as u128);
    Some((before % (subnets as u128)) as u64)
}

impl Clock {
    pub fn epoch_of(&self, slot: u64) -> u64 {
        if self.slots_per_epoch == 0 { 0 } else { slot / self.slots_per_epoch }
    }

    pub fn first_slot(&self, epoch: u64) -> u128 {
        (epoch as u128) * (self.slots_per_epoch as u128)
    }

    pub fn first_slot_capped(&self, epoch: u64) -> u64 {
        let slot = self.first_slot(epoch);
        if slot > u64::MAX as u128 { u64::MAX } else { slot as u64 }
    }

    pub fn slot_now(&self, now_ms: u64) -> Option<u64> {
        slot_at(self.genesis_ms, self.slot_ms, now_ms.saturating_add(self.disparity_ms))
    }

    pub fn is_future_slot(&self, slot: u64, now_ms: u64) -> bool {
        future_slot(self.genesis_ms, self.slot_ms, self.disparity_ms, slot, now_ms)
    }

    pub fn is_future_epoch(&self, epoch: u64, now_ms: u64) -> bool {
        match self.slot_now(now_ms) {
            Some(current) => self.epoch_of(current) < epoch,
            None => true,
        }
    }

    pub fn is_within_slots(&self, first: u64, span: u64, now_ms: u64) -> bool {
        within_slots(self.genesis_ms, self.slot_ms, self.disparity_ms, first as u128, span, now_ms)
    }

    pub fn is_current_slot(&self, slot: u64, now_ms: u64) -> bool {
        self.is_within_slots(slot, 0, now_ms)
    }

    pub fn is_within_epoch(&self, epoch: u128, now_ms: u64) -> bool {
        if self.slots_per_epoch == 0 {
            return false;
        }
        within_slots(self.genesis_ms, self.slot_ms, self.disparity_ms, epoch * (self.slots_per_epoch as u128), self.slots_per_epoch - 1, now_ms)
    }

    pub fn is_current_or_previous_epoch(&self, epoch: u64, now_ms: u64) -> bool {
        self.is_within_epoch(epoch as u128, now_ms) || self.is_within_epoch((epoch as u128) + 1, now_ms)
    }

    pub fn is_current_or_next_slot(&self, slot: u64, now_ms: u64) -> bool {
        self.is_current_slot(slot, now_ms) || (slot > 0 && self.is_current_slot(slot - 1, now_ms))
    }

    pub fn is_past_slot(&self, slot: u64, now_ms: u64) -> bool {
        if self.is_future_slot(slot, now_ms) {
            return false;
        }
        (now_ms as u128) > start_ms(self.genesis_ms, self.slot_ms, slot as u128) + (self.disparity_ms as u128)
    }

    pub fn decision_slot(&self, epoch: u64) -> u64 {
        self.first_slot_capped(epoch.saturating_sub(1)).saturating_sub(1)
    }
}
