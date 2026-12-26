use std::hash::BuildHasher;
use std::hash::Hasher;

use keyed::HashMap;
use keyed::Keyed;

use crate::bits::covers;
use crate::bits::flag;
use crate::bits::raise;
use crate::clock::Clock;
use crate::clock::slot_at;
use crate::wire::Bits;

pub const NO_NEXT: u32 = u32::MAX;
pub const MOST_VALIDATORS: u64 = 4_294_967_296;

pub struct Lists {
    pub len: u32,
    pub words: Vec<u64>,
}

impl Lists {
    pub fn new() -> Lists {
        Lists { len: 0, words: Vec::new() }
    }

    pub fn count(&self) -> usize {
        let each = ((self.len as usize) + 63) / 64;
        if each == 0 { 0 } else { self.words.len() / each }
    }

    pub fn covered(&self, bits: &Bits) -> bool {
        if self.words.is_empty() || self.len != bits.len {
            return false;
        }
        let each = bits.word_count();
        if each == 0 {
            return true;
        }
        let mut at: usize = 0;
        while at + each <= self.words.len() {
            if covers(&self.words[at..at + each], &bits.words[0..each]) {
                return true;
            }
            at += each;
        }
        false
    }

    pub fn add(&mut self, bits: &Bits) {
        let each = bits.word_count();
        if each == 0 {
            return;
        }
        if self.words.is_empty() {
            self.len = bits.len;
        }
        if self.len != bits.len {
            return;
        }
        let mut kept: Vec<u64> = Vec::with_capacity(self.words.len() + each);
        let mut at: usize = 0;
        while at + each <= self.words.len() {
            if !covers(&bits.words[0..each], &self.words[at..at + each]) {
                kept.extend_from_slice(&self.words[at..at + each]);
            }
            at += each;
        }
        kept.extend_from_slice(&bits.words[0..each]);
        self.words = kept;
    }
}

pub struct Voted {
    pub data: [u8; 128],
    pub committee: u64,
    pub lists: Lists,
    pub next: u32,
}

pub struct EpochSeen {
    pub epoch: u64,
    pub attesters: Vec<u64>,
    pub aggregators: Vec<u64>,
    pub heads: HashMap<u64, u32>,
    pub voted: Vec<Voted>,
}

pub struct Contribution {
    pub block_root: [u8; 32],
    pub subcommittee: u64,
    pub lists: Lists,
}

pub struct SlotSeen {
    pub slot: u64,
    pub contributions: Vec<Contribution>,
    pub contributors: Vec<(u64, u64)>,
    pub messages: HashMap<u64, u8>,
    pub payload_attesters: Vec<u64>,
}

pub struct ColumnsSeen {
    pub slot: u64,
    pub proposer: u64,
    pub columns: [u64; 4],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preference {
    pub slot: u64,
    pub dependent: [u8; 32],
    pub fee_recipient: [u8; 20],
    pub gas_limit: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeSeen {
    pub slot: u64,
    pub root: [u8; 32],
    pub builder: u64,
    pub block_hash: [u8; 32],
    pub gas_limit: u64,
}

pub struct BidsSeen {
    pub slot: u64,
    pub parent_hash: [u8; 32],
    pub parent_root: [u8; 32],
    pub best: u64,
    pub counts: Vec<(u64, u64)>,
}

pub struct BlockColumns {
    pub slot: u64,
    pub root: [u8; 32],
    pub columns: [u64; 4],
}

pub struct Seen {
    pub seed: Keyed,
    pub floor_epoch: u64,
    pub floor_slot: u64,
    pub final_slot: u64,
    pub epochs: Vec<EpochSeen>,
    pub slots: Vec<SlotSeen>,
    pub proposer_slots: Vec<(u64, u64)>,
    pub columns: Vec<ColumnsSeen>,
    pub block_columns: Vec<BlockColumns>,
    pub preferences: Vec<Preference>,
    pub envelopes: Vec<EnvelopeSeen>,
    pub bids: Vec<BidsSeen>,
    pub exits: Vec<u64>,
    pub proposer_slashings: Vec<u64>,
    pub attester_slashings: Vec<u64>,
    pub bls_changes: Vec<u64>,
}

fn fingerprint(seed: &Keyed, data: &[u8], committee: u64) -> u64 {
    let mut hasher = seed.build_hasher();
    hasher.write(data);
    hasher.write_u64(committee);
    hasher.finish()
}

impl EpochSeen {
    fn new(epoch: u64) -> EpochSeen {
        EpochSeen { epoch: epoch, attesters: Vec::new(), aggregators: Vec::new(), heads: HashMap::default(), voted: Vec::new() }
    }

    fn find(&self, mark: u64, data: &[u8], committee: u64) -> Option<usize> {
        let mut at = match self.heads.get(&mark) {
            Some(first) => *first,
            None => return None,
        };
        while at != NO_NEXT {
            let entry = &self.voted[at as usize];
            if entry.committee == committee && entry.data.as_slice() == data {
                return Some(at as usize);
            }
            at = entry.next;
        }
        None
    }
}

impl Seen {
    pub fn new() -> Seen {
        Seen {
            seed: Keyed::default(),
            floor_epoch: 0,
            floor_slot: 0,
            final_slot: 0,
            epochs: Vec::new(),
            slots: Vec::new(),
            proposer_slots: Vec::new(),
            columns: Vec::new(),
            block_columns: Vec::new(),
            preferences: Vec::new(),
            envelopes: Vec::new(),
            bids: Vec::new(),
            exits: Vec::new(),
            proposer_slashings: Vec::new(),
            attester_slashings: Vec::new(),
            bls_changes: Vec::new(),
        }
    }

    pub fn advance(&mut self, clock: &Clock, now_ms: u64, finalized_slot: u64) {
        let back = now_ms.saturating_sub(clock.disparity_ms.saturating_add(1));
        let slot = match slot_at(clock.genesis_ms, clock.slot_ms, back) {
            Some(slot) => slot,
            None => 0,
        };
        let epoch = clock.epoch_of(slot).saturating_sub(1);
        if epoch > self.floor_epoch {
            self.floor_epoch = epoch;
            let mut kept: Vec<EpochSeen> = Vec::new();
            while let Some(entry) = self.epochs.pop() {
                if entry.epoch >= epoch {
                    kept.push(entry);
                }
            }
            self.epochs = kept;
        }
        if slot > self.floor_slot {
            self.floor_slot = slot;
            let mut kept: Vec<SlotSeen> = Vec::new();
            while let Some(entry) = self.slots.pop() {
                if entry.slot >= slot {
                    kept.push(entry);
                }
            }
            self.slots = kept;
            let mut wished: Vec<Preference> = Vec::new();
            while let Some(entry) = self.preferences.pop() {
                if entry.slot >= slot {
                    wished.push(entry);
                }
            }
            self.preferences = wished;
            let mut offered: Vec<BidsSeen> = Vec::new();
            while let Some(entry) = self.bids.pop() {
                if entry.slot >= slot {
                    offered.push(entry);
                }
            }
            self.bids = offered;
        }
        if finalized_slot > self.final_slot {
            self.final_slot = finalized_slot;
            let mut first: usize = 0;
            while first < self.proposer_slots.len() && self.proposer_slots[first].0 <= finalized_slot {
                first += 1;
            }
            self.proposer_slots = self.proposer_slots.split_off(first);
            let mut kept: Vec<ColumnsSeen> = Vec::new();
            while let Some(entry) = self.columns.pop() {
                if entry.slot > finalized_slot {
                    kept.push(entry);
                }
            }
            self.columns = kept;
            let mut held: Vec<BlockColumns> = Vec::new();
            while let Some(entry) = self.block_columns.pop() {
                if entry.slot >= finalized_slot {
                    held.push(entry);
                }
            }
            self.block_columns = held;
            let mut sent: Vec<EnvelopeSeen> = Vec::new();
            while let Some(entry) = self.envelopes.pop() {
                if entry.slot >= finalized_slot {
                    sent.push(entry);
                }
            }
            self.envelopes = sent;
        }
    }

    pub fn epoch_forgotten(&self, epoch: u64) -> bool {
        epoch < self.floor_epoch
    }

    pub fn slot_forgotten(&self, slot: u64) -> bool {
        slot < self.floor_slot
    }

    pub fn final_forgotten(&self, slot: u64) -> bool {
        self.final_slot > 0 && slot <= self.final_slot
    }

    fn epoch(&self, epoch: u64) -> Option<&EpochSeen> {
        let mut at: usize = 0;
        while at < self.epochs.len() {
            if self.epochs[at].epoch == epoch {
                return Some(&self.epochs[at]);
            }
            at += 1;
        }
        None
    }

    fn epoch_place(&mut self, epoch: u64) -> usize {
        let mut at: usize = 0;
        while at < self.epochs.len() {
            if self.epochs[at].epoch == epoch {
                return at;
            }
            at += 1;
        }
        self.epochs.push(EpochSeen::new(epoch));
        self.epochs.len() - 1
    }

    fn slot(&self, slot: u64) -> Option<&SlotSeen> {
        let mut at: usize = 0;
        while at < self.slots.len() {
            if self.slots[at].slot == slot {
                return Some(&self.slots[at]);
            }
            at += 1;
        }
        None
    }

    fn slot_place(&mut self, slot: u64) -> usize {
        let mut at: usize = 0;
        while at < self.slots.len() {
            if self.slots[at].slot == slot {
                return at;
            }
            at += 1;
        }
        self.slots.push(SlotSeen { slot: slot, contributions: Vec::new(), contributors: Vec::new(), messages: HashMap::default(), payload_attesters: Vec::new() });
        self.slots.len() - 1
    }

    pub fn attester(&self, epoch: u64, validator: u64) -> bool {
        match self.epoch(epoch) {
            Some(entry) => flag(entry.attesters.as_slice(), validator),
            None => false,
        }
    }

    pub fn mark_attester(&mut self, epoch: u64, validator: u64) {
        if validator < MOST_VALIDATORS && !self.epoch_forgotten(epoch) {
            let at = self.epoch_place(epoch);
            raise(&mut self.epochs[at].attesters, validator);
        }
    }

    pub fn aggregator(&self, epoch: u64, validator: u64) -> bool {
        match self.epoch(epoch) {
            Some(entry) => flag(entry.aggregators.as_slice(), validator),
            None => false,
        }
    }

    pub fn aggregate_covered(&self, epoch: u64, data: &[u8], committee: u64, bits: &Bits) -> bool {
        let entry = match self.epoch(epoch) {
            Some(entry) => entry,
            None => return false,
        };
        match entry.find(fingerprint(&self.seed, data, committee), data, committee) {
            Some(at) => entry.voted[at].lists.covered(bits),
            None => false,
        }
    }

    pub fn mark_aggregate(&mut self, epoch: u64, aggregator: u64, data: &[u8], committee: u64, bits: &Bits) {
        if aggregator >= MOST_VALIDATORS || data.len() != 128 || self.epoch_forgotten(epoch) {
            return;
        }
        let mark = fingerprint(&self.seed, data, committee);
        let place = self.epoch_place(epoch);
        let entry = &mut self.epochs[place];
        raise(&mut entry.aggregators, aggregator);
        let at = match entry.find(mark, data, committee) {
            Some(at) => at,
            None => {
                let mut held = [0u8; 128];
                held.copy_from_slice(data);
                let next = match entry.heads.get(&mark) {
                    Some(first) => *first,
                    None => NO_NEXT,
                };
                entry.voted.push(Voted { data: held, committee: committee, lists: Lists::new(), next: next });
                entry.heads.insert(mark, (entry.voted.len() - 1) as u32);
                entry.voted.len() - 1
            }
        };
        entry.voted[at].lists.add(bits);
    }

    pub fn contribution_covered(&self, slot: u64, block_root: &[u8; 32], subcommittee: u64, bits: &Bits) -> bool {
        let entry = match self.slot(slot) {
            Some(entry) => entry,
            None => return false,
        };
        let mut at: usize = 0;
        while at < entry.contributions.len() {
            let held = &entry.contributions[at];
            if held.subcommittee == subcommittee && held.block_root == *block_root {
                return held.lists.covered(bits);
            }
            at += 1;
        }
        false
    }

    pub fn contributor(&self, slot: u64, aggregator: u64, subcommittee: u64) -> bool {
        let entry = match self.slot(slot) {
            Some(entry) => entry,
            None => return false,
        };
        let mut at: usize = 0;
        while at < entry.contributors.len() {
            if entry.contributors[at].0 == aggregator && entry.contributors[at].1 == subcommittee {
                return true;
            }
            at += 1;
        }
        false
    }

    pub fn mark_contribution(&mut self, slot: u64, aggregator: u64, block_root: &[u8; 32], subcommittee: u64, bits: &Bits) {
        if self.slot_forgotten(slot) {
            return;
        }
        let place = self.slot_place(slot);
        let entry = &mut self.slots[place];
        entry.contributors.push((aggregator, subcommittee));
        let mut at: usize = 0;
        while at < entry.contributions.len() {
            if entry.contributions[at].subcommittee == subcommittee && entry.contributions[at].block_root == *block_root {
                entry.contributions[at].lists.add(bits);
                return;
            }
            at += 1;
        }
        let mut lists = Lists::new();
        lists.add(bits);
        entry.contributions.push(Contribution { block_root: *block_root, subcommittee: subcommittee, lists: lists });
    }

    pub fn sync_message(&self, slot: u64, validator: u64, subnet: u64) -> bool {
        if subnet >= 8 {
            return false;
        }
        match self.slot(slot) {
            Some(entry) => match entry.messages.get(&validator) {
                Some(subnets) => (*subnets >> subnet) & 1 == 1,
                None => false,
            },
            None => false,
        }
    }

    pub fn mark_sync_message(&mut self, slot: u64, validator: u64, subnet: u64) {
        if subnet >= 8 || self.slot_forgotten(slot) {
            return;
        }
        let place = self.slot_place(slot);
        let held = match self.slots[place].messages.get(&validator) {
            Some(subnets) => *subnets,
            None => 0,
        };
        self.slots[place].messages.insert(validator, held | (1u8 << subnet));
    }

    fn proposer_place(&self, slot: u64) -> usize {
        let mut low: usize = 0;
        let mut high = self.proposer_slots.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if self.proposer_slots[middle].0 < slot {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    pub fn proposer_slot(&self, slot: u64, proposer: u64) -> bool {
        let mut at = self.proposer_place(slot);
        while at < self.proposer_slots.len() && self.proposer_slots[at].0 == slot {
            if self.proposer_slots[at].1 == proposer {
                return true;
            }
            at += 1;
        }
        false
    }

    pub fn mark_proposer_slot(&mut self, slot: u64, proposer: u64) {
        if self.final_forgotten(slot) || self.proposer_slot(slot, proposer) {
            return;
        }
        let at = self.proposer_place(slot);
        self.proposer_slots.insert(at, (slot, proposer));
    }

    pub fn column(&self, slot: u64, proposer: u64, index: u64) -> bool {
        if index >= 256 {
            return false;
        }
        let mut at: usize = 0;
        while at < self.columns.len() {
            let held = &self.columns[at];
            if held.slot == slot && held.proposer == proposer {
                return (held.columns[(index / 64) as usize] >> (index % 64)) & 1 == 1;
            }
            at += 1;
        }
        false
    }

    pub fn mark_column(&mut self, slot: u64, proposer: u64, index: u64) {
        if index >= 256 || self.final_forgotten(slot) {
            return;
        }
        let mut at: usize = 0;
        while at < self.columns.len() {
            if self.columns[at].slot == slot && self.columns[at].proposer == proposer {
                self.columns[at].columns[(index / 64) as usize] |= 1u64 << (index % 64);
                return;
            }
            at += 1;
        }
        let mut columns = [0u64; 4];
        columns[(index / 64) as usize] |= 1u64 << (index % 64);
        self.columns.push(ColumnsSeen { slot: slot, proposer: proposer, columns: columns });
    }

    pub fn block_column(&self, root: &[u8; 32], index: u64) -> bool {
        if index >= 256 {
            return false;
        }
        let mut at: usize = 0;
        while at < self.block_columns.len() {
            let held = &self.block_columns[at];
            if held.root == *root {
                return (held.columns[(index / 64) as usize] >> (index % 64)) & 1 == 1;
            }
            at += 1;
        }
        false
    }

    pub fn mark_block_column(&mut self, slot: u64, root: &[u8; 32], index: u64) {
        if index >= 256 || slot < self.final_slot {
            return;
        }
        let mut at: usize = 0;
        while at < self.block_columns.len() {
            if self.block_columns[at].root == *root {
                self.block_columns[at].columns[(index / 64) as usize] |= 1u64 << (index % 64);
                return;
            }
            at += 1;
        }
        let mut columns = [0u64; 4];
        columns[(index / 64) as usize] |= 1u64 << (index % 64);
        self.block_columns.push(BlockColumns { slot: slot, root: *root, columns: columns });
    }

    pub fn payload_attester(&self, slot: u64, validator: u64) -> bool {
        match self.slot(slot) {
            Some(entry) => flag(entry.payload_attesters.as_slice(), validator),
            None => false,
        }
    }

    pub fn mark_payload_attester(&mut self, slot: u64, validator: u64) {
        if validator < MOST_VALIDATORS && !self.slot_forgotten(slot) {
            let at = self.slot_place(slot);
            raise(&mut self.slots[at].payload_attesters, validator);
        }
    }

    pub fn preference(&self, slot: u64, dependent: &[u8; 32]) -> Option<Preference> {
        let mut at: usize = 0;
        while at < self.preferences.len() {
            if self.preferences[at].slot == slot && self.preferences[at].dependent == *dependent {
                return Some(self.preferences[at]);
            }
            at += 1;
        }
        None
    }

    pub fn mark_preference(&mut self, wish: &Preference) {
        if self.slot_forgotten(wish.slot) || self.preference(wish.slot, &wish.dependent).is_some() {
            return;
        }
        self.preferences.push(*wish);
    }

    pub fn envelope(&self, root: &[u8; 32], builder: u64) -> bool {
        let mut at: usize = 0;
        while at < self.envelopes.len() {
            if self.envelopes[at].root == *root && self.envelopes[at].builder == builder {
                return true;
            }
            at += 1;
        }
        false
    }

    pub fn payload_gas_limit(&self, block_hash: &[u8; 32]) -> Option<u64> {
        let mut at: usize = 0;
        while at < self.envelopes.len() {
            if self.envelopes[at].block_hash == *block_hash {
                return Some(self.envelopes[at].gas_limit);
            }
            at += 1;
        }
        None
    }

    pub fn mark_envelope(&mut self, sent: &EnvelopeSeen) {
        if sent.slot < self.final_slot || self.envelope(&sent.root, sent.builder) {
            return;
        }
        self.envelopes.push(*sent);
    }

    fn bids_place(&self, slot: u64, parent_hash: &[u8; 32], parent_root: &[u8; 32]) -> Option<usize> {
        let mut at: usize = 0;
        while at < self.bids.len() {
            if self.bids[at].slot == slot && self.bids[at].parent_hash == *parent_hash && self.bids[at].parent_root == *parent_root {
                return Some(at);
            }
            at += 1;
        }
        None
    }

    pub fn best_bid(&self, slot: u64, parent_hash: &[u8; 32], parent_root: &[u8; 32]) -> Option<u64> {
        match self.bids_place(slot, parent_hash, parent_root) {
            Some(place) => Some(self.bids[place].best),
            None => None,
        }
    }

    pub fn bid_count(&self, slot: u64, parent_hash: &[u8; 32], parent_root: &[u8; 32], builder: u64) -> u64 {
        if let Some(place) = self.bids_place(slot, parent_hash, parent_root) {
            let counts = &self.bids[place].counts;
            let mut at: usize = 0;
            while at < counts.len() {
                if counts[at].0 == builder {
                    return counts[at].1;
                }
                at += 1;
            }
        }
        0
    }

    pub fn mark_bid(&mut self, slot: u64, parent_hash: &[u8; 32], parent_root: &[u8; 32], builder: u64, value: u64) {
        if self.slot_forgotten(slot) {
            return;
        }
        let place = match self.bids_place(slot, parent_hash, parent_root) {
            Some(place) => place,
            None => {
                self.bids.push(BidsSeen { slot: slot, parent_hash: *parent_hash, parent_root: *parent_root, best: value, counts: Vec::new() });
                self.bids.len() - 1
            }
        };
        self.bids[place].best = value;
        let mut at: usize = 0;
        while at < self.bids[place].counts.len() {
            if self.bids[place].counts[at].0 == builder {
                self.bids[place].counts[at].1 = self.bids[place].counts[at].1.saturating_add(1);
                return;
            }
            at += 1;
        }
        self.bids[place].counts.push((builder, 1));
    }

    pub fn exit(&self, validator: u64) -> bool {
        flag(self.exits.as_slice(), validator)
    }

    pub fn mark_exit(&mut self, validator: u64) {
        if validator < MOST_VALIDATORS {
            raise(&mut self.exits, validator);
        }
    }

    pub fn proposer_slashing(&self, validator: u64) -> bool {
        flag(self.proposer_slashings.as_slice(), validator)
    }

    pub fn mark_proposer_slashing(&mut self, validator: u64) {
        if validator < MOST_VALIDATORS {
            raise(&mut self.proposer_slashings, validator);
        }
    }

    pub fn attester_slashing(&self, validator: u64) -> bool {
        flag(self.attester_slashings.as_slice(), validator)
    }

    pub fn mark_attester_slashing(&mut self, validator: u64) {
        if validator < MOST_VALIDATORS {
            raise(&mut self.attester_slashings, validator);
        }
    }

    pub fn bls_change(&self, validator: u64) -> bool {
        flag(self.bls_changes.as_slice(), validator)
    }

    pub fn mark_bls_change(&mut self, validator: u64) {
        if validator < MOST_VALIDATORS {
            raise(&mut self.bls_changes, validator);
        }
    }
}
