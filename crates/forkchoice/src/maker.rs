use std::collections::BTreeMap;

use crate::config::Config;
use crate::door::Block;
use crate::door::Checkpoint;
use crate::door::Hash;
use crate::door::PayloadVote;
use crate::door::Refusal;
use crate::door::Root;
use crate::door::Status;
use crate::door::Verdict;
use crate::door::Vote;
use crate::history::show;
use crate::history::Run;
use crate::history::Setup;
use crate::history::Step;
use crate::world::mix;
use crate::world::root_of;
use crate::world::Rng;

pub struct Maker {
    pub rng: Rng,
    pub run: Run,
    pub steps: Vec<Step>,
    made: BTreeMap<Root, Block>,
    order: Vec<Root>,
    waiting: Vec<Step>,
    pool: Vec<(Vote, Vec<u32>)>,
    number: u64,
}

impl Maker {
    pub fn new(setup: &Setup) -> Maker {
        let run = Run::new(setup);
        let mut made = BTreeMap::new();
        made.insert(run.anchor.root, run.anchor);
        let order = vec![run.anchor.root];
        Maker { rng: Rng(mix(setup.seed, 0xabcd)), run, steps: Vec::new(), made, order, waiting: Vec::new(), pool: Vec::new(), number: 16 }
    }

    fn emit(&mut self, step: Step) -> Result<Option<Refusal>, String> {
        self.steps.push(step.clone());
        match self.run.apply(&step) {
            Ok(refused) => {
                if let Some(refusal) = refused {
                    if refusal.may_come_later() && self.waiting.len() < 40 && !matches!(step, Step::Tick(_)) {
                        self.waiting.push(step);
                    }
                }
                Ok(refused)
            }
            Err(found) => Err(format!("step {} ({}): {}", self.steps.len() - 1, show(&step), found)),
        }
    }

    fn config(&self) -> Config {
        self.run.setup.config
    }

    fn now(&self) -> u64 {
        self.run.model.get_current_slot()
    }

    fn fresh(&mut self) -> Root {
        self.number += 1;
        root_of(self.number, self.run.setup.seed)
    }

    fn checkpoint_block(&self, root: &Root, epoch: u64) -> Root {
        let slot = self.config().start_of(epoch);
        let mut at = *root;
        loop {
            let block = match self.made.get(&at) {
                Some(block) => block,
                None => return at,
            };
            if block.slot <= slot || !self.made.contains_key(&block.parent) {
                return at;
            }
            at = block.parent;
        }
    }

    fn slot_start(&self, slot: u64) -> u64 {
        self.run.model.genesis_time_ms + slot * self.config().slot_ms
    }

    fn go(&mut self, time: u64) -> Result<(), String> {
        let config = self.config();
        let target = (time - self.run.model.genesis_time_ms) / config.slot_ms;
        if self.run.setup.regular {
            let mut slot = self.now() + 1;
            while slot <= target {
                self.emit(Step::Tick(self.slot_start(slot)))?;
                self.emit(Step::Confirm)?;
                slot += 1;
            }
            if time != self.run.model.time_ms {
                self.emit(Step::Tick(time))?;
            }
        } else {
            self.emit(Step::Tick(time))?;
        }
        Ok(())
    }

    fn pass_time(&mut self) -> Result<(), String> {
        let config = self.config();
        let time = self.run.model.time_ms;
        let now = self.now();
        let into = self.run.model.get_time_into_slot_ms();
        let roll = self.rng.below(100);
        let next = if roll < 38 {
            time + 1 + self.rng.below(config.slot_ms / 3)
        } else if roll < 74 {
            let late = if self.rng.chance(30) { self.rng.below(config.slot_ms / 2) } else { 0 };
            self.slot_start(now + 1) + late
        } else if roll < 84 {
            let marks = [
                self.run.model.get_attestation_due_ms(now),
                self.run.model.get_payload_attestation_due_ms(),
                self.run.model.get_proposer_reorg_cutoff_ms(),
            ];
            let mark = self.rng.pick(&marks) + self.rng.below(3);
            let mark = mark.saturating_sub(1);
            if mark > into { time - into + mark } else { self.slot_start(now + 1) }
        } else if roll < 94 {
            let ahead = 2 + self.rng.below(4);
            self.slot_start(now + ahead) + self.rng.below(config.slot_ms)
        } else if roll < 98 {
            let ahead = config.slots_per_epoch + self.rng.below(config.slots_per_epoch);
            self.slot_start(now + ahead)
        } else {
            let back = self.rng.below(config.slot_ms);
            if self.run.setup.regular || time < self.run.model.genesis_time_ms + back { time + 1 } else { time - back }
        };
        self.go(next)
    }

    fn recent(&mut self) -> Root {
        let most = self.order.len().min(6) as u64;
        self.order[self.order.len() - 1 - self.rng.below(most) as usize]
    }

    fn any(&mut self) -> Root {
        let at = self.rng.below(self.order.len() as u64) as usize;
        self.order[at]
    }

    fn proposer_of(&self, slot: u64) -> u64 {
        mix(self.run.setup.seed, slot) % self.run.setup.validators as u64
    }

    fn build(&mut self, parent_root: Root, slot: u64, proposer: u64, full: Option<bool>) -> Result<(Root, Option<Refusal>), String> {
        let config = self.config();
        let calm = self.run.setup.calm;
        let parent = self.made[&parent_root];
        let root = self.fresh();
        let epoch = config.epoch_of(slot);
        let crossed = epoch > config.epoch_of(parent.slot);
        let (justified, finalized) = if crossed { (parent.unrealized_justified, parent.unrealized_finalized) } else { (parent.justified, parent.finalized) };
        let (mut unrealized_justified, mut unrealized_finalized) = if crossed { (justified, finalized) } else { (parent.unrealized_justified, parent.unrealized_finalized) };
        let roll = self.rng.below(100);
        let rate = self.run.setup.ffg;
        let aimed = if roll < rate {
            Some(epoch)
        } else if roll < rate + rate / 2 && epoch > 0 {
            Some(epoch - 1)
        } else {
            None
        };
        if let Some(aimed) = aimed {
            if aimed > unrealized_justified.epoch {
                let start = config.start_of(aimed);
                let at = if slot <= start { root } else { self.checkpoint_block(&parent_root, aimed) };
                if (aimed == unrealized_justified.epoch + 1 || self.rng.chance(30)) && unrealized_justified.epoch > unrealized_finalized.epoch && self.made.contains_key(&unrealized_justified.root) {
                    unrealized_finalized = unrealized_justified;
                }
                unrealized_justified = Checkpoint { epoch: aimed, root: at };
            }
        }
        let payload_hash = root_of(self.number, self.run.setup.seed ^ 0x7777);
        let three = config.gloas_at(slot);
        let parent_three = config.gloas_at(parent.slot);
        let parent_payload_hash = if three && parent_three {
            let known = self.run.model.payloads.contains(&parent_root);
            let full = match full {
                Some(full) => full,
                None => {
                    if known { self.rng.chance(65) } else { self.rng.chance(4) }
                }
            };
            if full { parent.payload_hash } else { parent.parent_payload_hash }
        } else {
            parent.payload_hash
        };
        let mut slashed = Vec::new();
        if self.rng.chance(if calm { 1 } else { 7 }) {
            let count = 1 + self.rng.below(2);
            while (slashed.len() as u64) < count {
                slashed.push(self.rng.below(self.run.setup.validators as u64) as u32);
            }
        }
        let block = Block {
            root,
            parent: parent_root,
            slot,
            proposer,
            justified,
            finalized,
            unrealized_justified,
            unrealized_finalized,
            payload_hash,
            parent_payload_hash,
            payload_validated: self.rng.chance(85),
            attester_slashings: slashed.len() as u32,
        };
        self.made.insert(root, block);
        self.order.push(root);
        let refused = self.emit(Step::Block(block, slashed.clone()))?;
        if refused.is_some() {
            return Ok((root, refused));
        }
        if !slashed.is_empty() && self.rng.chance(60) {
            self.emit(Step::Slash(slashed))?;
        }
        if !self.pool.is_empty() && self.rng.chance(50) {
            let count = 1 + self.rng.below(3);
            let mut done = 0;
            while done < count {
                let at = self.rng.below(self.pool.len() as u64) as usize;
                let (vote, attesters) = self.pool[at].clone();
                self.emit(Step::Attest(vote, attesters, true))?;
                done += 1;
            }
        }
        if three && parent_three && self.rng.chance(40) {
            let vote = PayloadVote { block: parent_root, slot: parent.slot, present: self.rng.chance(70), available: self.rng.chance(70) };
            let positions = self.positions();
            self.emit(Step::PayloadAttest(vote, positions, true))?;
        }
        Ok((root, None))
    }

    fn make_block(&mut self) -> Result<(), String> {
        let config = self.config();
        let now = self.now();
        let roll = self.rng.below(100);
        let head = self.run.model.get_head(&self.run.world).root;
        let mut parent_root = if roll < 55 {
            head
        } else if roll < 88 {
            self.recent()
        } else {
            self.any()
        };
        if self.made[&parent_root].slot >= now && self.rng.chance(70) {
            let above = self.made[&parent_root].parent;
            if self.made.contains_key(&above) {
                parent_root = above;
            }
        }
        let mut twin = None;
        if self.rng.chance(6) {
            let near = self.recent();
            let other = self.made[&near];
            if self.made.contains_key(&other.parent) {
                parent_root = other.parent;
                twin = Some(other);
            }
        }
        let parent = self.made[&parent_root];
        let mut slot = now;
        let roll = self.rng.below(100);
        if roll < 15 && now > parent.slot + 1 {
            slot = parent.slot + 1 + self.rng.below(now - parent.slot);
        } else if roll < 18 {
            slot = now + 1;
        }
        if slot <= parent.slot {
            slot = parent.slot + 1;
        }
        let mut proposer = self.proposer_of(slot);
        if self.rng.chance(10) {
            proposer = (proposer + 1) % self.run.setup.validators as u64;
        }
        if let Some(other) = twin {
            if other.slot > parent.slot {
                slot = other.slot;
                proposer = other.proposer;
            }
        }
        let (root, refused) = self.build(parent_root, slot, proposer, None)?;
        if refused.is_none() && config.gloas_at(slot) && self.rng.chance(55) {
            let validated = self.rng.chance(80);
            self.emit(Step::Payload(root, validated))?;
        }
        Ok(())
    }

    fn positions(&mut self) -> Vec<u32> {
        let size = self.config().ptc_size as u64;
        let mut positions = Vec::new();
        if self.rng.chance(60) {
            let mut place = 0;
            while place < size {
                if self.rng.chance(75) {
                    positions.push(place as u32);
                }
                place += 1;
            }
        }
        if positions.is_empty() {
            let count = 1 + self.rng.below(3);
            while (positions.len() as u64) < count {
                positions.push(self.rng.below(size) as u32);
            }
        }
        if self.rng.chance(2) {
            positions.push(size as u32);
        }
        positions
    }

    fn cast(&mut self, block_root: Root, slot: u64, index: u64, share: u64, from_block: bool) -> Result<(), String> {
        let config = self.config();
        let epoch = config.epoch_of(slot);
        let mut target = Checkpoint { epoch, root: self.checkpoint_block(&block_root, epoch) };
        if share < 100 && self.rng.chance(3) {
            target.root = self.recent();
        }
        if share < 100 && self.rng.chance(2) {
            target.epoch += 1;
        }
        let committee = self.run.world.committee(&block_root, slot);
        let mut attesters = Vec::new();
        for &who in committee.iter() {
            if share >= 100 || self.rng.chance(share) {
                attesters.push(who);
            }
        }
        if attesters.is_empty() {
            if committee.is_empty() {
                return Ok(());
            }
            attesters.push(committee[0]);
        }
        let vote = Vote { slot, index, block: block_root, target };
        if self.pool.len() < 200 {
            self.pool.push((vote, attesters.clone()));
        }
        self.emit(Step::Attest(vote, attesters, from_block))?;
        Ok(())
    }

    fn make_vote(&mut self) -> Result<(), String> {
        let config = self.config();
        let now = self.now();
        let roll = self.rng.below(100);
        let mut slot = if roll < 75 && now > 0 {
            now - 1
        } else if roll < 80 || now == 0 {
            now
        } else {
            let span = (2 * config.slots_per_epoch).min(now);
            now - 1 - self.rng.below(span)
        };
        let head = self.run.model.get_head(&self.run.world);
        let roll = self.rng.below(100);
        let block_root = if roll < 55 {
            self.run.model.get_ancestor(head, slot).root
        } else if roll < 95 {
            self.recent()
        } else {
            self.any()
        };
        let block = self.made[&block_root];
        if block.slot > slot && self.rng.chance(85) {
            slot = block.slot;
        }
        let mut index = 0;
        if config.gloas_at(slot) {
            let known = self.run.model.is_payload_verified(&block_root);
            if block.slot < slot && (if known { self.rng.chance(60) } else { self.rng.chance(4) }) {
                index = 1;
            }
            if self.rng.chance(2) {
                index = 1 + self.rng.below(2);
            }
        }
        let share = if self.rng.chance(60) { 99 } else { 50 };
        let from_block = self.rng.chance(15);
        self.cast(block_root, slot, index, share, from_block)
    }

    fn honest_slot(&mut self) -> Result<(), String> {
        let config = self.config();
        let calm = self.run.setup.calm;
        let slot = self.now() + 1;
        let due = self.run.model.get_attestation_due_ms(slot);
        let early = self.rng.below(due / 2 + 1);
        let start = self.slot_start(slot);
        self.go(start + early)?;
        if slot > 0 {
            let head = self.run.model.get_head(&self.run.world);
            let voted = self.run.model.get_ancestor(head, slot - 1);
            let block = self.made[&voted.root];
            let index = if config.gloas_at(slot - 1) && block.slot < slot - 1 && voted.status == Status::Full { 1 } else { 0 };
            let share = if calm || self.rng.chance(60) { 100 } else { 80 };
            self.cast(voted.root, slot - 1, index, share, false)?;
        }
        let roll = self.rng.below(100);
        if roll < 5 {
            return Ok(());
        }
        if roll < 15 {
            let late = due + self.rng.below(config.slot_ms - due);
            self.go(self.slot_start(slot) + late)?;
        }
        let head = self.run.model.get_head(&self.run.world);
        let mut parent = head;
        if self.run.store.knows(&self.made[&head.root].parent) && self.run.model.proposer_boost_root != head.root {
            if let Ok(chosen) = self.run.model.get_proposer_head(head, slot, &self.run.world) {
                parent = chosen;
            }
        }
        if self.made[&parent.root].slot >= slot {
            return Ok(());
        }
        let full = match parent.status {
            Status::Full => Some(true),
            Status::Empty => Some(false),
            Status::Pending => None,
        };
        let proposer = self.proposer_of(slot);
        let (root, refused) = self.build(parent.root, slot, proposer, full)?;
        if refused.is_some() || !config.gloas_at(slot) {
            return Ok(());
        }
        if self.rng.chance(if calm { 95 } else { 80 }) {
            let validated = self.rng.chance(85);
            self.emit(Step::Payload(root, validated))?;
        }
        if self.rng.chance(85) && self.now() == slot {
            let size = config.ptc_size as u32;
            let seen = self.rng.chance(90);
            let mut positions = Vec::new();
            let mut place = 0;
            while place < size {
                if self.rng.chance(90) {
                    positions.push(place);
                }
                place += 1;
            }
            if !positions.is_empty() {
                self.emit(Step::PayloadAttest(PayloadVote { block: root, slot, present: seen, available: seen }, positions, false))?;
            }
        }
        Ok(())
    }

    fn make_payload(&mut self) -> Result<(), String> {
        let mut tries = 0;
        while tries < 6 {
            tries += 1;
            let root = self.recent();
            if self.run.model.blocks.contains_key(&root) && self.run.model.three(&root) && !self.run.model.payloads.contains(&root) {
                let validated = self.rng.chance(80);
                self.emit(Step::Payload(root, validated))?;
                return Ok(());
            }
        }
        let root = if self.rng.chance(50) { self.recent() } else { self.fresh() };
        self.emit(Step::Payload(root, true))?;
        Ok(())
    }

    fn make_payload_vote(&mut self) -> Result<(), String> {
        let now = self.now();
        let mut root = self.recent();
        let mut tries = 0;
        while tries < 6 && self.made[&root].slot != now {
            root = self.recent();
            tries += 1;
        }
        let mut slot = self.made[&root].slot;
        if self.rng.chance(4) {
            slot += 1;
        }
        let vote = PayloadVote { block: root, slot, present: self.rng.chance(75), available: self.rng.chance(75) };
        let positions = self.positions();
        let from_block = self.rng.chance(10);
        self.emit(Step::PayloadAttest(vote, positions, from_block))?;
        Ok(())
    }

    fn make_slashing(&mut self) -> Result<(), String> {
        let count = 1 + self.rng.below(3);
        let mut validators = Vec::new();
        while (validators.len() as u64) < count {
            validators.push(self.rng.below(self.run.setup.validators as u64) as u32);
        }
        self.emit(Step::Slash(validators))?;
        Ok(())
    }

    fn make_verdict(&mut self) -> Result<(), String> {
        if self.rng.chance(50) {
            let held: Vec<Hash> = self.run.model.optimistic_payloads.iter().copied().collect();
            let near = self.recent();
            let hash = if held.is_empty() { self.made[&near].payload_hash } else { self.rng.pick(&held) };
            let verdict = if self.rng.chance(90) { Verdict::Valid } else { Verdict::NotValidated };
            self.emit(Step::Verdict(hash, verdict))?;
            return Ok(());
        }
        let root = self.recent();
        if !self.run.store.knows(&root) {
            return Ok(());
        }
        let block = self.made[&root];
        let roll = self.rng.below(100);
        let mut latest = if roll < 45 {
            None
        } else if roll < 80 {
            let mut above = block.parent;
            let mut steps = self.rng.below(3);
            while steps > 0 && self.made.contains_key(&above) && self.run.store.knows(&self.made[&above].parent) {
                above = self.made[&above].parent;
                steps -= 1;
            }
            if self.run.store.knows(&above) { Some(self.made[&above].payload_hash) } else { None }
        } else if roll < 84 {
            Some([0u8; 32])
        } else {
            Some(self.fresh())
        };
        if let Some(hash) = latest {
            let hidden = self.run.model.blocks.iter().any(|(other, held)| held.payload_hash == hash && !self.run.store.knows(other));
            if hidden {
                latest = None;
            }
        }
        self.emit(Step::Verdict(block.payload_hash, Verdict::Invalid(latest)))?;
        Ok(())
    }

    fn retry(&mut self) -> Result<(), String> {
        if self.waiting.is_empty() {
            return Ok(());
        }
        let at = self.rng.below(self.waiting.len() as u64) as usize;
        let step = self.waiting.swap_remove(at);
        self.emit(step)?;
        Ok(())
    }

    pub fn work(&mut self, length: usize) -> Result<(), String> {
        let gloas = self.config().gloas_epoch != u64::MAX;
        let calm = self.run.setup.calm;
        let marks: [u64; 9] = if calm { [45, 53, 63, 78, 82, 87, 88, 90, 96] } else { [15, 30, 48, 71, 76, 84, 87, 89, 95] };
        while self.steps.len() < length {
            let roll = self.rng.below(100);
            if roll < marks[0] {
                self.honest_slot()?;
            } else if roll < marks[1] {
                self.pass_time()?;
            } else if roll < marks[2] {
                self.make_block()?;
            } else if roll < marks[3] {
                self.make_vote()?;
            } else if roll < marks[4] {
                if gloas { self.make_payload()? } else { self.make_vote()? }
            } else if roll < marks[5] {
                if gloas { self.make_payload_vote()? } else { self.make_vote()? }
            } else if roll < marks[6] {
                self.make_slashing()?;
            } else if roll < marks[7] {
                if self.run.setup.verdicts { self.make_verdict()? } else { self.make_block()? }
            } else if roll < marks[8] {
                self.retry()?;
            } else if !self.run.setup.regular {
                self.emit(Step::Confirm)?;
            } else {
                self.make_vote()?;
            }
        }
        Ok(())
    }
}
