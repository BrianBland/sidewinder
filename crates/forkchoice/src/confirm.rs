use crate::amiss::Amiss;
use crate::door::Chain;
use crate::door::Checkpoint;
use crate::door::Hash;
use crate::door::Refusal;
use crate::door::Root;
use crate::stakes::active_of;
use crate::stakes::voting_of;
use crate::store::committee_fraction;
use crate::store::stakes_of;
use crate::store::Store;
use crate::tree::GONE;
use crate::units::threshold;
use crate::tree::THREE;
use crate::votes::AHEAD;
use crate::votes::differs;
use crate::votes::NONE;

const NEVER: u64 = u64::MAX;
const ABSENT: u8 = 255;
const ROSTERS_KEPT: usize = 4;
const SCORES_KEPT: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Watch {
    pub confirmed: u32,
    pub previous_observed: Checkpoint,
    pub previous_observed_at: u32,
    pub current_observed: Checkpoint,
    pub current_observed_at: u32,
    pub greatest_unrealized: Checkpoint,
    pub greatest_unrealized_at: u32,
    pub previous_head: u32,
    pub current_head: u32,
    pub ran: u64,
    pub lost: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Sums {
    source: Checkpoint,
    weights: Vec<u64>,
    have: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Overlap {
    source: Checkpoint,
    next: Root,
    cells: Vec<u64>,
    have: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Roster {
    epoch: u64,
    key: Root,
    members: Vec<u32>,
    starts: Vec<u32>,
    place: Vec<u8>,
    sums: Vec<Sums>,
    overlaps: Vec<Overlap>,
    used: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Scores {
    source: Checkpoint,
    cast: u64,
    shape: u64,
    weight: Vec<u64>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Confirm {
    pub watch: Watch,
    rosters: Vec<Roster>,
    scores: Vec<Scores>,
    seen: Vec<u64>,
    direct: Vec<u64>,
    clock: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Run {
    head: u32,
    now: u64,
    epoch: u64,
    start: bool,
    previous: Checkpoint,
    current: Checkpoint,
    pulled: Checkpoint,
    target: u32,
    honest: Option<u64>,
}

impl Confirm {
    pub fn new(finalized: Checkpoint) -> Confirm {
        Confirm { watch: Watch::fresh(finalized, 0), rosters: Vec::new(), scores: Vec::new(), seen: Vec::new(), direct: Vec::new(), clock: 0 }
    }

    pub fn pinned(&self, now: u64) -> [u32; 6] {
        let watch = &self.watch;
        if watch.lost || watch.ran == NEVER || watch.ran.saturating_add(1) < now {
            return [NONE; 6];
        }
        [watch.confirmed, watch.previous_observed_at, watch.current_observed_at, watch.greatest_unrealized_at, watch.previous_head, watch.current_head]
    }

    pub fn moved(&mut self, places: &[u32]) {
        let watch = &mut self.watch;
        let moved = |at: u32| places.get(at as usize).copied().unwrap_or(NONE);
        watch.confirmed = moved(watch.confirmed);
        watch.previous_observed_at = moved(watch.previous_observed_at);
        watch.current_observed_at = moved(watch.current_observed_at);
        watch.greatest_unrealized_at = moved(watch.greatest_unrealized_at);
        watch.previous_head = moved(watch.previous_head);
        watch.current_head = moved(watch.current_head);
        let all = [watch.confirmed, watch.previous_observed_at, watch.current_observed_at, watch.greatest_unrealized_at, watch.previous_head, watch.current_head];
        if all.iter().any(|at| *at == NONE) {
            watch.lost = true;
        }
        self.scores.clear();
    }
}

impl Watch {
    fn fresh(finalized: Checkpoint, at: u32) -> Watch {
        Watch {
            confirmed: at,
            previous_observed: finalized,
            previous_observed_at: at,
            current_observed: finalized,
            current_observed_at: at,
            greatest_unrealized: finalized,
            greatest_unrealized_at: at,
            previous_head: at,
            current_head: at,
            ran: NEVER,
            lost: false,
        }
    }
}

pub fn turned(weights: &mut [u64], place: &[u8], old: &[u16], new: &[u16]) {
    let most = old.len().min(new.len()).min(place.len());
    let mut who = differs(old, new, 0, most);
    while who < most {
        if let (Some(place), Some(before), Some(after)) = (place.get(who), old.get(who), new.get(who)) {
            if let Some(weight) = weights.get_mut(*place as usize) {
                *weight = weight.wrapping_add(active_of(*after)).wrapping_sub(active_of(*before));
            }
        }
        who = differs(old, new, who.wrapping_add(1), most);
    }
}

#[inline]
fn bit(offset: usize) -> u64 {
    if offset < 64 { 1 << offset } else { 0 }
}

fn span<'a>(starts: &[u32], members: &'a [u32], offset: usize, amiss: &Amiss) -> &'a [u32] {
    let found = match (starts.get(offset), starts.get(offset.wrapping_add(1))) {
        (Some(from), Some(to)) => members.get(*from as usize..*to as usize),
        _ => None,
    };
    match found {
        Some(found) => found,
        None => {
            amiss.note();
            &[]
        }
    }
}

fn among(sorted: &[u32], who: u32) -> bool {
    let mut low = 0;
    let mut high = sorted.len();
    while low < high {
        let middle = low.wrapping_add(high.wrapping_sub(low) / 2);
        match sorted.get(middle) {
            Some(found) if *found < who => low = middle.wrapping_add(1),
            Some(found) if *found == who => return true,
            _ => high = middle,
        }
    }
    false
}

impl Store {
    pub fn confirmed_root(&self) -> Root {
        self.rooted(self.confirm.watch.confirmed)
    }

    pub fn previous_slot_head(&self) -> Root {
        self.rooted(self.confirm.watch.previous_head)
    }

    pub fn current_slot_head(&self) -> Root {
        self.rooted(self.confirm.watch.current_head)
    }

    pub fn previous_epoch_observed_justified(&self) -> Checkpoint {
        if self.confirm.watch.lost { self.finalized } else { self.confirm.watch.previous_observed }
    }

    pub fn current_epoch_observed_justified(&self) -> Checkpoint {
        if self.confirm.watch.lost { self.finalized } else { self.confirm.watch.current_observed }
    }

    pub fn previous_epoch_greatest_unrealized(&self) -> Checkpoint {
        if self.confirm.watch.lost { self.finalized } else { self.confirm.watch.greatest_unrealized }
    }

    pub fn safe_execution_hash(&self) -> Hash {
        let at = if self.confirm.watch.lost || self.confirm.watch.confirmed == NONE { self.finalized_at } else { self.confirm.watch.confirmed };
        if at == NONE {
            return [0u8; 32];
        }
        if self.tree.has(at, THREE) { self.tree.parent_payload_hash(at) } else { self.tree.payload_hash(at) }
    }

    fn rooted(&self, at: u32) -> Root {
        if self.confirm.watch.lost || at == NONE { self.finalized.root } else { self.tree.root(at) }
    }

    fn block_epoch(&self, at: u32) -> u64 {
        self.config.epoch_of(self.tree.slot(at))
    }

    fn voting_epoch(&self, at: u32, epoch: u64) -> u64 {
        if epoch > self.block_epoch(at) { self.tree.unrealized_epoch(at) } else { self.tree.justified_epoch(at) }
    }

    fn ancestors(&self, from: u32, until: u32) -> Vec<u32> {
        let mut found = Vec::new();
        if until == NONE {
            return found;
        }
        let mut at = from;
        while self.tree.slot(at) > self.tree.slot(until) {
            found.push(at);
            at = self.tree.parent(at);
            if at == until {
                found.reverse();
                return found;
            }
            if at == NONE {
                break;
            }
        }
        Vec::new()
    }

    pub fn on_fast_confirmation<C: Chain>(&mut self, chain: &mut C) -> Result<(), Refusal> {
        let head = self.head_at(chain)? / 3;
        let before = self.confirm.watch;
        if self.confirm.watch.lost {
            self.confirm.watch = Watch::fresh(self.finalized, self.finalized_at);
        }
        match self.confirm_at(head, chain) {
            Ok(confirmed) => {
                self.confirm.watch.confirmed = confirmed;
                self.confirm.watch.ran = self.now();
                Ok(())
            }
            Err(refusal) => {
                self.confirm.watch = before;
                Err(refusal)
            }
        }
    }

    fn confirm_at<C: Chain>(&mut self, head: u32, chain: &mut C) -> Result<u32, Refusal> {
        let now = self.now();
        let epoch = self.config.epoch_of(now);
        let start = self.config.offset_of(now) == 0;
        {
            let watch = &mut self.confirm.watch;
            watch.previous_head = watch.current_head;
            watch.current_head = head;
            if self.config.offset_of(now.saturating_add(1)) == 0 {
                watch.greatest_unrealized = self.unrealized_justified;
                watch.greatest_unrealized_at = self.unrealized_justified_at;
            }
            if start {
                watch.previous_observed = watch.current_observed;
                watch.previous_observed_at = watch.current_observed_at;
                watch.current_observed = watch.greatest_unrealized;
                watch.current_observed_at = watch.greatest_unrealized_at;
            }
        }
        let watch = self.confirm.watch;
        let target = self.tree.ancestor(head, self.config.start_of(epoch));
        let mut run = Run {
            head,
            now,
            epoch,
            start,
            previous: watch.previous_observed,
            current: watch.current_observed,
            pulled: Checkpoint { epoch, root: self.tree.root(target) },
            target,
            honest: None,
        };
        let mut confirmed = watch.confirmed;
        if self.block_epoch(confirmed).saturating_add(1) < epoch || !self.tree.descends(head.wrapping_mul(3), confirmed.wrapping_mul(3)) || (start && !self.chain_safe(&mut run, confirmed, chain)?) {
            confirmed = self.finalized_at;
        }
        let observed = watch.current_observed_at;
        let observed_slot = self.tree.slot(observed);
        if start
            && self.config.epoch_of(observed_slot).saturating_add(1) == epoch
            && watch.current_observed == self.tree.unrealized(head)
            && self.tree.slot(confirmed) < observed_slot
        {
            confirmed = observed;
        }
        if self.block_epoch(confirmed).saturating_add(1) >= epoch {
            return self.advance(&mut run, confirmed, chain);
        }
        Ok(confirmed)
    }

    fn chain_safe<C: Chain>(&mut self, run: &mut Run, confirmed: u32, chain: &mut C) -> Result<bool, Refusal> {
        let watch = self.confirm.watch;
        let observed = watch.current_observed;
        if self.tree.ancestor(confirmed, self.config.start_of(observed.epoch)) != watch.current_observed_at {
            return Ok(false);
        }
        let until = if observed.epoch.saturating_add(1) >= run.epoch {
            watch.current_observed_at
        } else {
            let first = self.tree.ancestor(confirmed, self.config.start_of(run.epoch.saturating_sub(1)));
            if self.block_epoch(first).saturating_add(1) == run.epoch { self.tree.parent(first) } else { first }
        };
        if until == NONE {
            return Ok(false);
        }
        let source = run.previous;
        for at in self.ancestors(confirmed, until) {
            if !self.one_confirmed(run, &source, at, chain)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn advance<C: Chain>(&mut self, run: &mut Run, latest: u32, chain: &mut C) -> Result<u32, Refusal> {
        let watch = self.confirm.watch;
        let head = run.head;
        let epoch = run.epoch;
        let source = run.current;
        let mut confirmed = latest;
        let head_recent = self.tree.unrealized_epoch(head).saturating_add(1) >= epoch;
        if self.block_epoch(confirmed).saturating_add(1) == epoch
            && self.voting_epoch(watch.previous_head, epoch).saturating_add(2) >= epoch
            && (run.start || (self.none_conflicting(run, chain)? && (self.tree.unrealized_epoch(watch.previous_head).saturating_add(1) >= epoch || head_recent)))
        {
            for at in self.ancestors(head, confirmed) {
                if self.block_epoch(at) == epoch || !self.tree.descends(watch.previous_head.wrapping_mul(3), at.wrapping_mul(3)) || !self.one_confirmed(run, &source, at, chain)? {
                    break;
                }
                confirmed = at;
            }
        }
        if run.start || head_recent {
            let mut tentative = confirmed;
            for at in self.ancestors(head, confirmed) {
                if self.block_epoch(at) > self.block_epoch(tentative) && !self.target_justified(run, chain)? {
                    break;
                }
                if !self.one_confirmed(run, &source, at, chain)? {
                    break;
                }
                tentative = at;
            }
            if self.block_epoch(tentative) == epoch || (self.voting_epoch(tentative, epoch).saturating_add(2) >= epoch && (run.start || self.none_conflicting(run, chain)?)) {
                confirmed = tentative;
            }
        }
        Ok(confirmed)
    }

    fn scores<C: Chain>(&mut self, source: &Checkpoint, chain: &mut C) -> Result<usize, Refusal> {
        if let Some(found) = self.confirm.scores.iter().position(|scores| scores.source == *source && scores.cast == self.cast && scores.shape == self.shape) {
            return Ok(found);
        }
        self.settle(chain)?;
        let held = self.fetch(source, chain)?;
        let mut direct = std::mem::take(&mut self.confirm.direct);
        direct.clear();
        direct.extend_from_slice(&self.tree.direct);
        let new = stakes_of(&self.sources, &self.amiss, held);
        match self.installed.and_then(|base| self.source(&base)).and_then(|base| self.sources.get(base)) {
            Some(base) => self.votes.shift(&base.stakes, new, &mut direct, self.config.increment),
            None => self.votes.tally(new, &mut direct, self.config.increment),
        }
        let mut weight = vec![0u64; direct.len()];
        self.tree.weigh_into(&direct, &mut weight);
        self.confirm.direct = direct;
        if self.confirm.scores.len() >= SCORES_KEPT {
            self.confirm.scores.remove(0);
        }
        self.confirm.scores.push(Scores { source: *source, cast: self.cast, shape: self.shape, weight });
        Ok(self.confirm.scores.len().saturating_sub(1))
    }

    fn score<C: Chain>(&mut self, source: &Checkpoint, node: u32, chain: &mut C) -> Result<u64, Refusal> {
        if self.installed == Some(*source) {
            self.settle(chain)?;
            return Ok(self.tree.weight(node));
        }
        let found = self.scores(source, chain)?;
        match self.confirm.scores.get(found).and_then(|scores| scores.weight.get(node as usize)) {
            Some(weight) => Ok(*weight),
            None => Err(self.lost()),
        }
    }

    fn one_confirmed<C: Chain>(&mut self, run: &mut Run, source: &Checkpoint, at: u32, chain: &mut C) -> Result<bool, Refusal> {
        let parent = self.tree.parent(at);
        if parent == NONE {
            return Ok(false);
        }
        let support = self.score(source, at.wrapping_mul(3), chain)?;
        let held = self.fetch(source, chain)?;
        let proposer = committee_fraction(&self.config, self.voting_at(held), self.config.proposer_score_boost);
        let last = match run.now.checked_sub(1) {
            Some(last) => last,
            None => return Ok(false),
        };
        let parent_slot = self.tree.slot(parent);
        let slot = self.tree.slot(at);
        let after = parent_slot.saturating_add(1);
        let most = self.committee_weight(run, source, after, last, chain)?;
        let mut discount = 0;
        if after != slot && slot > 0 {
            let through = self.tree.above(at);
            let backing = self.support_between(run, source, parent.wrapping_mul(3), through, after, slot.saturating_sub(1), chain)?;
            let adversarial = self.adversarial_weight(run, source, after, slot.saturating_sub(1), chain)?;
            discount = backing.saturating_sub(adversarial);
        }
        let from = if self.block_epoch(at) > self.block_epoch(parent) { self.config.start_of(self.block_epoch(at)) } else { slot };
        let adversarial = self.adversarial_weight(run, source, from, last, chain)?;
        if discount > most {
            return Ok(false);
        }
        Ok(support as u128 > threshold(most, proposer, adversarial, discount))
    }

    fn adversarial_weight<C: Chain>(&mut self, run: &mut Run, source: &Checkpoint, from: u64, to: u64, chain: &mut C) -> Result<u64, Refusal> {
        let most = self.committee_weight(run, source, from, to, chain)?;
        let adversarial = self.times(most / 100, self.config.confirmation_byzantine_threshold);
        let equivocating = self.equivocation_score(run, source, from, to, chain)?;
        Ok(adversarial.saturating_sub(equivocating))
    }

    fn roster<C: Chain>(&mut self, run: &Run, epoch: u64, chain: &mut C) -> Result<usize, Refusal> {
        let config = self.config;
        let lookahead = config.start_of(epoch.saturating_sub(config.min_seed_lookahead)).saturating_sub(1);
        let key = self.tree.root(self.tree.ancestor(run.head, lookahead));
        self.confirm.clock = self.confirm.clock.wrapping_add(1);
        let clock = self.confirm.clock;
        if let Some(found) = self.confirm.rosters.iter().position(|roster| roster.epoch == epoch && roster.key == key) {
            if let Some(roster) = self.confirm.rosters.get_mut(found) {
                roster.used = clock;
            }
            return Ok(found);
        }
        let head = self.tree.root(run.head);
        let mut members: Vec<u32> = Vec::new();
        let mut starts: Vec<u32> = Vec::new();
        let mut buffer = std::mem::take(&mut self.members);
        let mut offset: u64 = 0;
        let mut answered = true;
        while offset < config.slots_per_epoch && answered {
            starts.push(members.len() as u32);
            buffer.clear();
            answered = chain.committees(&head, config.start_of(epoch).saturating_add(offset), &mut buffer) && members.len().saturating_add(buffer.len()) <= config.validators_most;
            if answered {
                members.extend_from_slice(&buffer);
            }
            offset = offset.wrapping_add(1);
        }
        buffer.clear();
        self.members = buffer;
        if !answered {
            return Err(Refusal::NoCommittee);
        }
        starts.push(members.len() as u32);
        let mut most: usize = 0;
        for &who in members.iter() {
            most = most.max((who as usize).saturating_add(1));
        }
        self.roomy(most)?;
        let mut place = vec![ABSENT; self.votes.len()];
        let mut offset = 0;
        while offset < config.slots_per_epoch as usize {
            for &who in span(&starts, &members, offset, &self.amiss).iter() {
                if let Some(cell) = place.get_mut(who as usize) {
                    *cell = offset as u8;
                }
            }
            offset = offset.wrapping_add(1);
        }
        if self.confirm.rosters.len() >= ROSTERS_KEPT {
            let mut oldest: Option<(usize, u64)> = None;
            for (at, roster) in self.confirm.rosters.iter().enumerate() {
                let older = match oldest {
                    Some((_, used)) => roster.used < used,
                    None => true,
                };
                if older {
                    oldest = Some((at, roster.used));
                }
            }
            if let Some((at, _)) = oldest {
                if at < self.confirm.rosters.len() {
                    self.confirm.rosters.swap_remove(at);
                }
            }
        }
        self.confirm.rosters.push(Roster { epoch, key, members, starts, place, sums: Vec::new(), overlaps: Vec::new(), used: clock });
        Ok(self.confirm.rosters.len().saturating_sub(1))
    }

    fn slot_weight<C: Chain>(&mut self, run: &Run, source: &Checkpoint, slot: u64, chain: &mut C) -> Result<u64, Refusal> {
        let held = self.fetch(source, chain)?;
        let at = self.roster(run, self.config.epoch_of(slot), chain)?;
        let offset = self.config.offset_of(slot) as usize;
        let known = match self.confirm.rosters.get(at) {
            Some(roster) => roster.sums.iter().position(|sums| sums.source == *source),
            None => return Err(self.lost()),
        };
        let found = match known {
            Some(found) => found,
            None => {
                let sums = self.turned_sums(at, held, source);
                match self.confirm.rosters.get_mut(at) {
                    Some(roster) => {
                        roster.sums.push(sums);
                        roster.sums.len().saturating_sub(1)
                    }
                    None => return Err(self.lost()),
                }
            }
        };
        let amiss = &self.amiss;
        let stakes = stakes_of(&self.sources, amiss, held);
        let roster = match self.confirm.rosters.get_mut(at) {
            Some(roster) => roster,
            None => return Err(self.lost()),
        };
        let sums = match roster.sums.get_mut(found) {
            Some(sums) => sums,
            None => return Err(self.lost()),
        };
        if sums.have & bit(offset) == 0 {
            let mut sum: u64 = 0;
            for &who in span(&roster.starts, &roster.members, offset, amiss).iter() {
                if let Some(stake) = stakes.get(who as usize) {
                    sum = sum.wrapping_add(active_of(*stake));
                }
            }
            amiss.write(&mut sums.weights, offset, sum);
            sums.have |= bit(offset);
        }
        Ok(amiss.read(&sums.weights, offset, 0))
    }

    fn turned_sums(&self, at: usize, held: usize, source: &Checkpoint) -> Sums {
        let per_epoch = self.config.slots_per_epoch as usize;
        let all = bit(per_epoch).wrapping_sub(1);
        let mut sums = Sums { source: *source, weights: vec![0; per_epoch], have: 0 };
        let roster = match self.confirm.rosters.get(at) {
            Some(roster) => roster,
            None => return sums,
        };
        let new = stakes_of(&self.sources, &self.amiss, held);
        for known in roster.sums.iter() {
            let old = match self.source(&known.source).and_then(|from| self.sources.get(from)) {
                Some(from) if known.have == all => from.stakes.as_slice(),
                _ => continue,
            };
            if old.len() != new.len() || known.weights.len() != per_epoch {
                continue;
            }
            sums.weights.clear();
            sums.weights.extend_from_slice(&known.weights);
            turned(&mut sums.weights, &roster.place, old, new);
            sums.have = all;
            break;
        }
        sums
    }

    #[cfg(test)]
    pub fn sums_recounted(&self) -> bool {
        for roster in self.confirm.rosters.iter() {
            for sums in roster.sums.iter() {
                let stakes = match self.source(&sums.source).and_then(|held| self.sources.get(held)) {
                    Some(held) => &held.stakes,
                    None => continue,
                };
                let mut offset: usize = 0;
                while offset.wrapping_add(1) < roster.starts.len() {
                    let mut sum: u64 = 0;
                    for &who in span(&roster.starts, &roster.members, offset, &self.amiss).iter() {
                        if let Some(stake) = stakes.get(who as usize) {
                            sum = sum.wrapping_add(active_of(*stake));
                        }
                    }
                    if sums.have & bit(offset) != 0 && sums.weights.get(offset) != Some(&sum) {
                        return false;
                    }
                    offset = offset.wrapping_add(1);
                }
            }
        }
        true
    }

    fn overlap<C: Chain>(&mut self, run: &Run, source: &Checkpoint, from: u64, to: u64, chain: &mut C) -> Result<u64, Refusal> {
        let per_epoch = self.config.slots_per_epoch as usize;
        let held = self.fetch(source, chain)?;
        self.roster(run, self.config.epoch_of(to), chain)?;
        let earlier = self.roster(run, self.config.epoch_of(from), chain)?;
        let later = self.roster(run, self.config.epoch_of(to), chain)?;
        let next = match self.confirm.rosters.get(later) {
            Some(roster) => roster.key,
            None => return Err(self.lost()),
        };
        let known = match self.confirm.rosters.get(earlier) {
            Some(roster) => roster.overlaps.iter().position(|overlap| overlap.source == *source && overlap.next == next),
            None => return Err(self.lost()),
        };
        let found = match known {
            Some(found) => found,
            None => match self.confirm.rosters.get_mut(earlier) {
                Some(roster) => {
                    roster.overlaps.push(Overlap { source: *source, next, cells: vec![0; per_epoch.saturating_mul(per_epoch)], have: 0 });
                    roster.overlaps.len().saturating_sub(1)
                }
                None => return Err(self.lost()),
            },
        };
        let first = self.config.offset_of(from) as usize;
        let last = self.config.offset_of(to) as usize;
        let mut sum: u64 = 0;
        let mut column = 0;
        while column <= last && column < per_epoch {
            let have = match self.confirm.rosters.get(earlier).and_then(|roster| roster.overlaps.get(found)) {
                Some(overlap) => overlap.have,
                None => return Err(self.lost()),
            };
            if have & bit(column) == 0 {
                let mut cells = vec![0u64; per_epoch];
                let stakes = stakes_of(&self.sources, &self.amiss, held);
                let (place, roster) = match (self.confirm.rosters.get(earlier), self.confirm.rosters.get(later)) {
                    (Some(earlier), Some(later)) => (&earlier.place, later),
                    _ => return Err(self.lost()),
                };
                for &member in span(&roster.starts, &roster.members, column, &self.amiss).iter() {
                    let who = member as usize;
                    if let (Some(row), Some(stake)) = (place.get(who), stakes.get(who)) {
                        if *row != ABSENT {
                            if let Some(cell) = cells.get_mut(*row as usize) {
                                *cell = cell.wrapping_add(active_of(*stake));
                            }
                        }
                    }
                }
                let amiss = &self.amiss;
                let overlap = match self.confirm.rosters.get_mut(earlier).and_then(|roster| roster.overlaps.get_mut(found)) {
                    Some(overlap) => overlap,
                    None => return Err(self.lost()),
                };
                let mut row = 0;
                while row < per_epoch {
                    amiss.write(&mut overlap.cells, row.wrapping_mul(per_epoch).wrapping_add(column), amiss.read(&cells, row, 0));
                    row = row.wrapping_add(1);
                }
                overlap.have |= bit(column);
            }
            let overlap = match self.confirm.rosters.get(earlier).and_then(|roster| roster.overlaps.get(found)) {
                Some(overlap) => overlap,
                None => return Err(self.lost()),
            };
            let mut row = first;
            while row < per_epoch {
                sum = sum.wrapping_add(self.amiss.read(&overlap.cells, row.wrapping_mul(per_epoch).wrapping_add(column), 0));
                row = row.wrapping_add(1);
            }
            column = column.wrapping_add(1);
        }
        Ok(sum)
    }

    fn committee_weight<C: Chain>(&mut self, run: &Run, source: &Checkpoint, from: u64, to: u64, chain: &mut C) -> Result<u64, Refusal> {
        if from > to {
            return Ok(0);
        }
        let config = self.config;
        let held = self.fetch(source, chain)?;
        if config.epoch_of(from.saturating_add(config.slots_per_epoch).saturating_sub(1)) < config.epoch_of(to.saturating_add(1)) {
            return Ok(self.whole(held));
        }
        let mut sum = 0;
        let mut slot = from;
        while slot <= to && slot < u64::MAX {
            let weight = self.slot_weight(run, source, slot, chain)?;
            sum = self.sum(sum, weight);
            slot = slot.wrapping_add(1);
        }
        if config.epoch_of(from) != config.epoch_of(to) {
            let twice = self.overlap(run, source, from, to, chain)?;
            sum = self.less(sum, twice);
        }
        Ok(self.times(sum.max(1), config.increment))
    }

    fn equivocation_score<C: Chain>(&mut self, run: &Run, source: &Checkpoint, from: u64, to: u64, chain: &mut C) -> Result<u64, Refusal> {
        if self.votes.equivocators.is_empty() || from > to {
            return Ok(0);
        }
        let config = self.config;
        let held = self.fetch(source, chain)?;
        let mut counted = vec![false; self.votes.equivocators.len()];
        let mut sum: u64 = 0;
        let mut epoch = config.epoch_of(from);
        let end = config.epoch_of(to);
        while epoch <= end && epoch < u64::MAX {
            let at = self.roster(run, epoch, chain)?;
            let start = config.start_of(epoch);
            let first = from.max(start).saturating_sub(start);
            let last = to.min(start.saturating_add(config.slots_per_epoch).saturating_sub(1)).saturating_sub(start);
            let roster = match self.confirm.rosters.get(at) {
                Some(roster) => roster,
                None => return Err(self.lost()),
            };
            let stakes = stakes_of(&self.sources, &self.amiss, held);
            let mut index = 0;
            while index < counted.len() {
                if let (Some(done), Some(who)) = (counted.get_mut(index), self.votes.equivocators.get(index)) {
                    let who = *who as usize;
                    if let Some(place) = roster.place.get(who) {
                        if !*done && *place != ABSENT && *place as u64 >= first && *place as u64 <= last {
                            *done = true;
                            if let Some(stake) = stakes.get(who) {
                                sum = sum.wrapping_add(active_of(*stake));
                            }
                        }
                    }
                }
                index = index.wrapping_add(1);
            }
            epoch = epoch.wrapping_add(1);
        }
        Ok(self.times(sum, config.increment))
    }

    fn support_between<C: Chain>(&mut self, run: &Run, source: &Checkpoint, one: u32, other: u32, from: u64, to: u64, chain: &mut C) -> Result<u64, Refusal> {
        let config = self.config;
        let held = self.fetch(source, chain)?;
        let words = self.votes.len().saturating_add(63) / 64;
        let mut seen = std::mem::take(&mut self.confirm.seen);
        seen.clear();
        seen.resize(words, 0);
        let mut sum: u64 = 0;
        let mut slot = from;
        let mut failed = None;
        while slot <= to && slot < u64::MAX {
            let at = match self.roster(run, config.epoch_of(slot), chain) {
                Ok(at) => at,
                Err(refusal) => {
                    failed = Some(refusal);
                    break;
                }
            };
            let offset = config.offset_of(slot) as usize;
            let roster = match self.confirm.rosters.get(at) {
                Some(roster) => roster,
                None => {
                    failed = Some(self.lost());
                    break;
                }
            };
            let stakes = stakes_of(&self.sources, &self.amiss, held);
            for group in span(&roster.starts, &roster.members, offset, &self.amiss).chunks(AHEAD) {
                self.votes.touch(group);
                for &member in group {
                    let who = member as usize;
                    let (ballot, stake) = match (self.votes.ballots.get(who), stakes.get(who)) {
                        (Some(ballot), Some(stake)) => (*ballot, *stake),
                        _ => continue,
                    };
                    let node = self.votes.node(ballot);
                    if node == one || node == other {
                        if let Some(word) = seen.get_mut(who / 64) {
                            let mask = bit(who % 64);
                            if *word & mask == 0 {
                                *word |= mask;
                                sum = sum.wrapping_add(voting_of(stake));
                            }
                        }
                    }
                }
            }
            slot = slot.wrapping_add(1);
        }
        self.confirm.seen = seen;
        match failed {
            Some(refusal) => Err(refusal),
            None => Ok(self.times(sum, config.increment)),
        }
    }

    fn honest_support<C: Chain>(&mut self, run: &mut Run, chain: &mut C) -> Result<u64, Refusal> {
        if let Some(honest) = run.honest {
            return Ok(honest);
        }
        let config = self.config;
        let pulled = run.pulled;
        let held = self.fetch(&pulled, chain)?;
        let total = self.whole(held);
        let first = config.start_of(run.epoch);
        let mut slashed: Vec<u32> = Vec::new();
        let head = self.tree.root(run.head);
        if !chain.slashed_since_epoch_start(&head, &mut slashed) {
            return Err(Refusal::NoBalances);
        }
        slashed.sort_unstable();
        let mut backing: u64 = 0;
        let mut slot = first;
        while slot < run.now {
            let at = self.roster(run, run.epoch, chain)?;
            let offset = slot.saturating_sub(first) as usize;
            let roster = match self.confirm.rosters.get(at) {
                Some(roster) => roster,
                None => return Err(self.lost()),
            };
            let stakes = stakes_of(&self.sources, &self.amiss, held);
            for group in span(&roster.starts, &roster.members, offset, &self.amiss).chunks(AHEAD) {
                self.votes.touch(group);
                for &member in group {
                    let who = member as usize;
                    let (ballot, stake) = match (self.votes.ballots.get(who), stakes.get(who)) {
                        (Some(ballot), Some(stake)) => (*ballot, *stake),
                        _ => continue,
                    };
                    let node = self.votes.node(ballot);
                    let when = self.votes.when(ballot);
                    if node == NONE || when <= first || when > run.now {
                        continue;
                    }
                    let block = node / 3;
                    let aimed = if self.tree.slot(block) >= first { self.tree.target(block) } else { block };
                    if aimed == run.target && aimed != GONE && (slashed.is_empty() || !among(&slashed, member)) {
                        backing = backing.wrapping_add(voting_of(stake));
                    }
                }
            }
            slot = slot.wrapping_add(1);
        }
        let backing = self.times(backing, config.increment);
        let last = run.now.saturating_sub(1);
        let (so_far, adversarial) = if run.now == first {
            (0, 0)
        } else {
            (self.committee_weight(run, &pulled, first, last, chain)?, self.adversarial_weight(run, &pulled, first, last, chain)?)
        };
        let remaining = self.times(total.saturating_sub(so_far) / 100, 100u64.saturating_sub(config.confirmation_byzantine_threshold));
        let honest = self.sum(backing.saturating_sub(adversarial), remaining);
        run.honest = Some(honest);
        Ok(honest)
    }

    fn none_conflicting<C: Chain>(&mut self, run: &mut Run, chain: &mut C) -> Result<bool, Refusal> {
        if run.pulled == self.unrealized_justified {
            return Ok(true);
        }
        let honest = self.honest_support(run, chain)?;
        let pulled = run.pulled;
        let held = self.fetch(&pulled, chain)?;
        let total = self.whole(held);
        Ok((honest as u128).saturating_mul(3) > total as u128)
    }

    fn target_justified<C: Chain>(&mut self, run: &mut Run, chain: &mut C) -> Result<bool, Refusal> {
        let honest = self.honest_support(run, chain)?;
        let pulled = run.pulled;
        let held = self.fetch(&pulled, chain)?;
        let total = self.whole(held);
        Ok((honest as u128).saturating_mul(3) >= (total as u128).saturating_mul(2))
    }

    pub fn restart_resilient_confirmed_root<C: Chain>(&mut self, before: &Root, chain: &mut C) -> Result<Root, Refusal> {
        let confirmed = self.confirmed_root();
        let (at, known) = match (self.at(before), self.at(&confirmed)) {
            (Some(at), Some(known)) => (at, known),
            _ => return Ok(confirmed),
        };
        let slot = self.tree.slot(at);
        if slot <= self.tree.slot(known) {
            return Ok(confirmed);
        }
        let config = self.config;
        let next = config.epoch_of(slot.saturating_add(config.slots_per_epoch).saturating_sub(1));
        if config.start_of(next.saturating_add(2)) <= self.now() {
            return Ok(confirmed);
        }
        let head = self.head_at(chain)?;
        if !self.tree.descends(head, at.wrapping_mul(3)) {
            return Ok(confirmed);
        }
        Ok(*before)
    }
}
