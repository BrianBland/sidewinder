use crate::config::Network;
use crate::hash::same_bytes;
use crate::light::Bootstrap;
use crate::light::Header;
use crate::light::Update;
use crate::rules;
use crate::rules::Fault;
use crate::store::Seated;
use crate::store::Store;

const REMEMBERED: usize = 256;
pub const MAX_PERIODS: u64 = 128;
const LEAST_SLOTS_KNOWN: u64 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confirmed {
    pub hash: [u8; 32],
    pub slot: u64,
    pub beacon_root: [u8; 32],
    pub signers: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    Head(Confirmed),
    Final(Confirmed),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Contradiction {
    TwoHeads { slot: u64, first: [u8; 32], second: [u8; 32] },
    TwoFinals { slot: u64, first: [u8; 32], second: [u8; 32] },
    TwoCommittees { period: u64, first: [u8; 32], second: [u8; 32] },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Halted,
    Weak,
    NotReady,
    Fault(Fault),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    Bootstrap([u8; 32]),
    Updates { from: u64, count: u64 },
    Nothing,
}

#[derive(Clone, Copy)]
struct Seen {
    slot: u64,
    root: [u8; 32],
}

pub struct Follower {
    network: Network,
    checkpoints: Vec<[u8; 32]>,
    stores: Vec<Option<Store>>,
    heads: Vec<Seen>,
    finals: Vec<Seen>,
    head: Option<Confirmed>,
    last: Option<Confirmed>,
    halted: Option<Contradiction>,
}

fn confirmed(header: &Header, signers: u64) -> Confirmed {
    Confirmed { hash: header.execution_hash, slot: header.beacon.slot, beacon_root: header.beacon.root, signers: signers as u16 }
}

fn other_root(seen: &[Seen], slot: u64, root: &[u8; 32]) -> Option<[u8; 32]> {
    let mut index: usize = 0;
    while index < seen.len() {
        if seen[index].slot == slot && !same_bytes(seen[index].root.as_slice(), root.as_slice()) {
            return Some(seen[index].root);
        }
        index += 1;
    }
    None
}

fn remember(seen: &mut Vec<Seen>, slot: u64, root: [u8; 32]) {
    let mut index: usize = 0;
    while index < seen.len() {
        if seen[index].slot == slot && same_bytes(seen[index].root.as_slice(), root.as_slice()) {
            return;
        }
        index += 1;
    }
    if seen.len() >= REMEMBERED {
        seen.remove(0);
    }
    seen.push(Seen { slot: slot, root: root });
}

impl Follower {
    pub fn new(network: Network, checkpoints: &[[u8; 32]]) -> Follower {
        let mut roots: Vec<[u8; 32]> = Vec::with_capacity(checkpoints.len());
        let mut stores: Vec<Option<Store>> = Vec::with_capacity(checkpoints.len());
        let mut index: usize = 0;
        while index < checkpoints.len() {
            let mut known = false;
            let mut other: usize = 0;
            while other < roots.len() {
                known = known || same_bytes(roots[other].as_slice(), checkpoints[index].as_slice());
                other += 1;
            }
            if !known {
                roots.push(checkpoints[index]);
                stores.push(None);
            }
            index += 1;
        }
        Follower {
            network: network,
            checkpoints: roots,
            stores: stores,
            heads: Vec::new(),
            finals: Vec::new(),
            head: None,
            last: None,
            halted: None,
        }
    }

    pub fn network(&self) -> &Network {
        &self.network
    }

    pub fn halted(&self) -> Option<Contradiction> {
        self.halted
    }

    pub fn head(&self) -> Option<Confirmed> {
        self.head
    }

    pub fn finalized(&self) -> Option<Confirmed> {
        self.last
    }

    pub fn store(&self, index: usize) -> Option<&Store> {
        if index < self.stores.len() { self.stores[index].as_ref() } else { None }
    }

    fn halt(&mut self, contradiction: Contradiction) -> Refusal {
        if self.halted.is_none() {
            self.halted = Some(contradiction);
        }
        Refusal::Halted
    }

    pub fn need(&self, now: u64) -> Need {
        if self.halted.is_some() {
            return Need::Nothing;
        }
        let mut index: usize = 0;
        while index < self.stores.len() {
            if self.stores[index].is_none() {
                return Need::Bootstrap(self.checkpoints[index]);
            }
            index += 1;
        }
        index = 0;
        while index < self.stores.len() {
            if let Some(store) = &self.stores[index] {
                let own = store.period(&self.network);
                let present = self.network.period_of(now);
                if store.next.is_none() || present > own + 1 {
                    let missing = if present > own { present - own + 1 } else { 1 };
                    return Need::Updates { from: own, count: if missing > MAX_PERIODS { MAX_PERIODS } else { missing } };
                }
            }
            index += 1;
        }
        Need::Nothing
    }

    pub fn is_ready(&self, now: u64) -> bool {
        let mut index: usize = 0;
        while index < self.stores.len() {
            match &self.stores[index] {
                None => return false,
                Some(store) => {
                    let own = store.period(&self.network);
                    let present = self.network.period_of(now);
                    if present > own + 1 || (present == own + 1 && store.next.is_none()) {
                        return false;
                    }
                }
            }
            index += 1;
        }
        !self.stores.is_empty() && self.halted.is_none()
    }

    pub fn step_back(&mut self, root: &[u8; 32], parent: &[u8; 32]) -> bool {
        let mut index: usize = 0;
        while index < self.stores.len() {
            if self.stores[index].is_none() && same_bytes(self.checkpoints[index].as_slice(), root.as_slice()) {
                self.checkpoints[index] = *parent;
                return true;
            }
            index += 1;
        }
        false
    }

    pub fn on_bootstrap(&mut self, bootstrap: &Bootstrap) -> Result<(), Refusal> {
        if self.halted.is_some() {
            return Err(Refusal::Halted);
        }
        let mut index: usize = 0;
        while index < self.stores.len() {
            if self.stores[index].is_none()
                && same_bytes(self.checkpoints[index].as_slice(), bootstrap.header.beacon.root.as_slice())
            {
                let store = match Store::new(&self.network, &self.checkpoints[index], bootstrap) {
                    Ok(store) => store,
                    Err(fault) => return Err(Refusal::Fault(fault)),
                };
                self.stores[index] = Some(store);
                return Ok(());
            }
            index += 1;
        }
        Err(Refusal::Fault(Fault::Header))
    }

    fn genuine(&self, update: &Update, now: u64) -> bool {
        let mut index: usize = 0;
        while index < self.stores.len() {
            if let Some(store) = &self.stores[index] {
                let facts = store.facts(&self.network, update, now);
                let holds = facts.headers_hold && facts.finality_holds && facts.committee_holds;
                if holds && facts.signature_slot <= now && facts.signature_slot > facts.attested_slot {
                    if let Some(signer) = rules::signer_of(&facts) {
                        return store.signature_holds(&self.network, update, signer);
                    }
                }
            }
            index += 1;
        }
        false
    }

    fn conflict(&self, update: &Update) -> Option<Contradiction> {
        let attested = &update.attested.beacon;
        if let Some(first) = other_root(self.heads.as_slice(), attested.slot, &attested.root) {
            return Some(Contradiction::TwoHeads { slot: attested.slot, first: first, second: attested.root });
        }
        if let Some(finalized) = &update.finalized {
            let own = &finalized.beacon;
            if let Some(first) = other_root(self.finals.as_slice(), own.slot, &own.root) {
                return Some(Contradiction::TwoFinals { slot: own.slot, first: first, second: own.root });
            }
        }
        if let Some(committee) = &update.committee {
            let period = self.network.period_of(attested.slot);
            let mut index: usize = 0;
            while index < self.stores.len() {
                if let Some(store) = &self.stores[index] {
                    if store.period(&self.network) == period {
                        if let Some(next) = &store.next {
                            if !same_bytes(next.committee.root.as_slice(), committee.root.as_slice()) {
                                return Some(Contradiction::TwoCommittees {
                                    period: period + 1,
                                    first: next.committee.root,
                                    second: committee.root,
                                });
                            }
                        }
                    }
                }
                index += 1;
            }
        }
        None
    }

    fn seated_in(&self, store: &Store, period: u64) -> Option<[u8; 32]> {
        let own = store.period(&self.network);
        if period == own {
            return Some(store.current.committee.root);
        }
        match &store.next {
            Some(next) => if period == own + 1 { Some(next.committee.root) } else { None },
            None => None,
        }
    }

    pub fn seated_at(&self, slot: u64) -> Option<&Seated> {
        let period = self.network.period_of(slot);
        for store in self.stores.iter().flatten() {
            let own = store.period(&self.network);
            if period == own {
                return Some(&store.current);
            }
            if period == own + 1 && store.next.is_some() {
                return store.next.as_ref();
            }
        }
        None
    }

    fn quarrel(&self, one: &Store, two: &Store) -> Option<Contradiction> {
        let left = &one.finalized.beacon;
        let right = &two.finalized.beacon;
        if left.slot == right.slot && !same_bytes(left.root.as_slice(), right.root.as_slice()) {
            return Some(Contradiction::TwoFinals { slot: left.slot, first: left.root, second: right.root });
        }
        let mut period = one.period(&self.network);
        let last = period + 1;
        while period <= last {
            if let (Some(first), Some(second)) = (self.seated_in(one, period), self.seated_in(two, period)) {
                if !same_bytes(first.as_slice(), second.as_slice()) {
                    return Some(Contradiction::TwoCommittees { period: period, first: first, second: second });
                }
            }
            period += 1;
        }
        None
    }

    fn disagreement(&self) -> Option<Contradiction> {
        let mut index: usize = 0;
        while index < self.stores.len() {
            let mut other = index + 1;
            while other < self.stores.len() {
                if let (Some(one), Some(two)) = (&self.stores[index], &self.stores[other]) {
                    let found = self.quarrel(one, two);
                    if found.is_some() {
                        return found;
                    }
                }
                other += 1;
            }
            index += 1;
        }
        None
    }

    pub fn on_update(&mut self, update: &Update, now: u64) -> Result<Vec<Notice>, Refusal> {
        if self.halted.is_some() {
            return Err(Refusal::Halted);
        }
        let signers = update.signers();
        if !rules::is_strong(signers, self.network.preset.committee_size as u64) {
            return Err(Refusal::Weak);
        }
        if let Some(contradiction) = self.conflict(update) {
            return if self.genuine(update, now) { Err(self.halt(contradiction)) } else { Err(Refusal::Fault(Fault::Signature)) };
        }
        let mut accepted = false;
        let mut waiting = false;
        let mut refusal = Refusal::NotReady;
        let mut index: usize = 0;
        while index < self.stores.len() {
            match &mut self.stores[index] {
                Some(store) => match store.process(&self.network, update, now) {
                    Ok(_) => accepted = true,
                    Err(fault) => {
                        refusal = Refusal::Fault(fault);
                        waiting = true;
                    }
                },
                None => waiting = true,
            }
            index += 1;
        }
        if !accepted {
            return Err(refusal);
        }
        let attested = &update.attested.beacon;
        remember(&mut self.heads, attested.slot, attested.root);
        if let Some(finalized) = &update.finalized {
            remember(&mut self.finals, finalized.beacon.slot, finalized.beacon.root);
        }
        if let Some(contradiction) = self.disagreement() {
            return Err(self.halt(contradiction));
        }
        let mut notices: Vec<Notice> = Vec::new();
        if waiting || !self.is_ready(now) {
            return Ok(notices);
        }
        let head = confirmed(&update.attested, signers);
        let newer = match &self.head {
            Some(old) => head.slot > old.slot,
            None => true,
        };
        if newer && attested.slot + LEAST_SLOTS_KNOWN > now {
            self.head = Some(head);
            notices.push(Notice::Head(head));
        }
        if let Some(finalized) = &update.finalized {
            let last = confirmed(finalized, signers);
            let newer = match &self.last {
                Some(old) => last.slot > old.slot,
                None => true,
            };
            if newer && !finalized.empty {
                self.last = Some(last);
                notices.push(Notice::Final(last));
            }
        }
        Ok(notices)
    }

    pub fn agrees(&self, epoch: u64, root: &[u8; 32]) -> Option<bool> {
        let each = self.network.preset.slots_per_epoch;
        let mut found: Option<bool> = None;
        let mut index: usize = 0;
        while index < self.finals.len() {
            if self.finals[index].slot.div_ceil(each) == epoch {
                let same = same_bytes(self.finals[index].root.as_slice(), root.as_slice());
                found = Some(same || found == Some(true));
            }
            index += 1;
        }
        found
    }

    pub fn is_stale(&self, update: &Update) -> bool {
        let attested = &update.attested.beacon;
        if update.committee.is_some() || other_root(self.heads.as_slice(), attested.slot, &attested.root).is_some() {
            return false;
        }
        let old = match &self.head {
            Some(head) => attested.slot <= head.slot,
            None => false,
        };
        let settled = match &update.finalized {
            Some(finalized) => {
                let own = &finalized.beacon;
                other_root(self.finals.as_slice(), own.slot, &own.root).is_none()
                    && match &self.last {
                        Some(last) => own.slot <= last.slot,
                        None => false,
                    }
            }
            None => true,
        };
        old && settled
    }
}
