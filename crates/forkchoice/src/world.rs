use std::collections::BTreeMap;

use super::config::Config;
use super::door::Chain;
use super::door::Checkpoint;
use super::door::Root;
use super::stakes::Balances;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Person {
    pub balance: u64,
    pub active: bool,
    pub slashed: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Seen {
    pub parent: Root,
    pub slot: u64,
    pub slashed: Vec<u32>,
}

#[derive(Clone)]
pub struct World {
    pub config: Config,
    pub validators: usize,
    pub seed: u64,
    pub blocks: BTreeMap<Root, Seen>,
    pub balances_asked: u64,
    pub committees_asked: u64,
    pub slashed_asked: u64,
    pub silent: bool,
    pub fixed: Option<Vec<Person>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rng(pub u64);

pub fn mix(left: u64, right: u64) -> u64 {
    let mut word = left.wrapping_add(right.wrapping_mul(0x9e37_79b9_7f4a_7c15)).wrapping_add(0x632b_e59b_d9b4_e019);
    word ^= word >> 30;
    word = word.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    word ^= word >> 27;
    word = word.wrapping_mul(0x94d0_49bb_1331_11eb);
    word ^ (word >> 31)
}

pub fn word(root: &Root) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&root[..8]);
    u64::from_le_bytes(bytes)
}

pub fn root_of(number: u64, salt: u64) -> Root {
    let mut root = [0u8; 32];
    let mut part = 0;
    while part < 4 {
        let bytes = mix(mix(number, salt), part as u64 + 1).to_le_bytes();
        root[8 * part..8 * part + 8].copy_from_slice(&bytes);
        part += 1;
    }
    root
}

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        mix(self.0, 0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 { 0 } else { self.next() % bound }
    }

    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

const UNITS: [u64; 16] = [32, 32, 32, 32, 32, 32, 32, 32, 32, 31, 64, 2_048, 1, 0, 16, 33];

impl World {
    pub fn new(config: Config, validators: usize, seed: u64) -> World {
        World { config, validators, seed, blocks: BTreeMap::new(), balances_asked: 0, committees_asked: 0, slashed_asked: 0, silent: false, fixed: None }
    }

    pub fn see(&mut self, root: &Root, parent: &Root, slot: u64, slashed: &[u32]) {
        if self.blocks.contains_key(root) {
            return;
        }
        let mut all = match self.blocks.get(parent) {
            Some(above) => above.slashed.clone(),
            None => Vec::new(),
        };
        for &who in slashed {
            if !all.contains(&who) {
                all.push(who);
            }
        }
        all.sort_unstable();
        self.blocks.insert(*root, Seen { parent: *parent, slot, slashed: all });
    }

    pub fn ancestor(&self, root: &Root, slot: u64) -> Root {
        let mut at = *root;
        loop {
            let seen = match self.blocks.get(&at) {
                Some(seen) => seen,
                None => return at,
            };
            if seen.slot <= slot || !self.blocks.contains_key(&seen.parent) {
                return at;
            }
            at = seen.parent;
        }
    }

    pub fn slashed(&self, root: &Root) -> Vec<u32> {
        match self.blocks.get(root) {
            Some(seen) => seen.slashed.clone(),
            None => Vec::new(),
        }
    }

    pub fn registry(&self, checkpoint: &Checkpoint) -> Vec<Person> {
        if let Some(fixed) = &self.fixed {
            return fixed.clone();
        }
        let slashed = self.slashed(&checkpoint.root);
        let key = mix(mix(self.seed, checkpoint.epoch), word(&checkpoint.root));
        let mut people = Vec::with_capacity(self.validators);
        let mut who = 0;
        while who < self.validators {
            let own = mix(self.seed ^ 0x51, who as u64);
            let mut units = UNITS[(own % 16) as usize];
            let turn = mix(key, who as u64);
            if turn % 8 == 0 {
                units = UNITS[((turn >> 8) % 16) as usize];
            }
            let active = mix(mix(self.seed ^ 0x77, checkpoint.epoch / 3), who as u64) % 10 != 0;
            people.push(Person { balance: units * self.config.increment, active, slashed: slashed.binary_search(&(who as u32)).is_ok() || mix(self.seed ^ 0x13, who as u64) % 13 == 0 });
            who += 1;
        }
        people
    }

    pub fn dependent(&self, state: &Root, epoch: u64) -> Root {
        let lookahead = self.config.start_of(epoch.saturating_sub(self.config.min_seed_lookahead)).saturating_sub(1);
        self.ancestor(state, lookahead)
    }

    pub fn committee(&self, state: &Root, slot: u64) -> Vec<u32> {
        let per_epoch = self.config.slots_per_epoch;
        let epoch = slot / per_epoch;
        let key = mix(mix(self.seed ^ 0x33, epoch), word(&self.dependent(state, epoch)));
        let mut order: Vec<u32> = Vec::with_capacity(self.validators);
        let mut who = 0;
        while who < self.validators {
            order.push(who as u32);
            who += 1;
        }
        let mut rng = Rng(key);
        let mut left = self.validators;
        while left > 1 {
            let other = rng.below(left as u64) as usize;
            order.swap(left - 1, other);
            left -= 1;
        }
        let offset = (slot % per_epoch) as usize;
        let from = offset * self.validators / per_epoch as usize;
        let to = (offset + 1) * self.validators / per_epoch as usize;
        order[from..to].to_vec()
    }
}

impl Chain for World {
    fn balances(&mut self, checkpoint: &Checkpoint) -> Option<Balances> {
        self.balances_asked += 1;
        if self.silent || !self.blocks.contains_key(&checkpoint.root) {
            return None;
        }
        let mut balances = Balances::new(self.config.increment, self.validators);
        for person in self.registry(checkpoint) {
            balances.push(person.balance, person.active, person.slashed);
        }
        Some(balances)
    }

    fn committees(&mut self, state: &Root, slot: u64, members: &mut Vec<u32>) -> bool {
        self.committees_asked += 1;
        if self.silent || !self.blocks.contains_key(state) {
            return false;
        }
        members.extend_from_slice(&self.committee(state, slot));
        true
    }

    fn slashed_since_epoch_start(&mut self, state: &Root, slashed: &mut Vec<u32>) -> bool {
        self.slashed_asked += 1;
        let seen = match self.blocks.get(state) {
            Some(seen) => seen,
            None => return false,
        };
        if self.silent {
            return false;
        }
        let start = self.config.start_of(self.config.epoch_of(seen.slot));
        let before = self.slashed(&self.ancestor(state, start.saturating_sub(1)));
        let whole = start == 0 || self.blocks.get(&self.ancestor(state, start.saturating_sub(1))).map(|above| above.slot >= start).unwrap_or(true);
        for &who in seen.slashed.iter() {
            if whole || before.binary_search(&who).is_err() {
                slashed.push(who);
            }
        }
        true
    }
}
