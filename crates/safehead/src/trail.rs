use chainspec::ChainConfig;

use crate::observed::Observed;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Step {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub header: Vec<u8>,
    pub first_transaction: Vec<u8>,
}

impl Step {
    pub fn observed(&self, cfg: &ChainConfig) -> Option<Observed> {
        Observed::new(cfg, &self.hash, self.header.as_slice(), self.first_transaction.as_slice())
    }
}

fn follows(step: &Step, before: &Step) -> bool {
    before.number.checked_add(1) == Some(step.number) && step.parent_hash == before.hash
}

fn linked(steps: &[Step]) -> bool {
    let mut index: usize = 1;
    while let (Some(before), Some(step)) = (steps.get(index.wrapping_sub(1)), steps.get(index)) {
        if !follows(step, before) {
            return false;
        }
        index += 1;
    }
    true
}

pub struct Trail {
    steps: Vec<Step>,
    keep: usize,
}

impl Trail {
    pub fn new(keep: usize) -> Trail {
        Trail { steps: Vec::new(), keep: keep }
    }

    pub fn first(&self) -> Option<&Step> {
        if self.steps.len() == 0 { None } else { Some(&self.steps[0]) }
    }

    pub fn last(&self) -> Option<&Step> {
        if self.steps.len() == 0 { None } else { Some(&self.steps[self.steps.len() - 1]) }
    }

    fn position(&self, number: u64) -> Option<usize> {
        if self.steps.len() == 0 || number < self.steps[0].number {
            return None;
        }
        let index = (number - self.steps[0].number) as usize;
        if index < self.steps.len() { Some(index) } else { None }
    }

    pub fn at(&self, number: u64) -> Option<&Step> {
        self.steps.get(self.position(number)?)
    }

    pub fn push(&mut self, step: Step) {
        let joins = match self.last() {
            Some(last) => follows(&step, last),
            None => true,
        };
        if !joins {
            self.steps.clear();
        }
        self.steps.push(step);
        if self.steps.len() > self.keep.saturating_mul(2) {
            let kept = self.steps.split_off(self.steps.len().saturating_sub(self.keep));
            self.steps = kept;
        }
    }

    pub fn prepend(&mut self, mut older: Vec<Step>) -> bool {
        if older.len() == 0 || !linked(older.as_slice()) {
            return false;
        }
        match self.first() {
            Some(first) => {
                let last = &older[older.len() - 1];
                if !follows(first, last) {
                    return false;
                }
            }
            None => {}
        }
        older.append(&mut self.steps);
        self.steps = older;
        true
    }

    pub fn rewind(&mut self, number: u64) {
        match self.position(number) {
            Some(index) => self.steps.truncate(index.saturating_add(1)),
            None => {
                if self.steps.len() > 0 && number < self.steps[0].number {
                    self.steps.clear();
                }
            }
        }
    }

    pub fn since(&self, from: u64) -> Vec<Step> {
        let index = match self.position(from) {
            Some(index) => index,
            None => 0,
        };
        match self.steps.get(index..) {
            Some(steps) => steps.to_vec(),
            None => Vec::new(),
        }
    }
}
