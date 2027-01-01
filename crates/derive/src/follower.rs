use chainspec::ChainConfig;

use crate::config::CHANNEL_TIMEOUT;
use crate::attributes::PayloadAttributes;
use crate::observed::difference;
use crate::observed::Field;
use crate::observed::Observed;
use crate::pipeline::CriticalReason;
use crate::pipeline::DerivedAttributes;
use crate::pipeline::L1BlockInput;
use crate::pipeline::Pipeline;
use crate::pipeline::StepError;
use crate::validity::L1BlockRef;
use crate::validity::L2BlockRef;

pub const LEAD: usize = 1800;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Halt {
    Critical(CriticalReason),
    DepositsRefused,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Build {
    pub parent: L2BlockRef,
    pub attributes: PayloadAttributes,
    pub replaces: Option<Field>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    Fetch(u64),
    Check(u64),
    Safe(L2BlockRef, u64),
    Build(Build),
    Older(u64),
    Halted(Halt),
}

enum Phase<'a> {
    Restart,
    Checking(usize),
    Reading(Pipeline<'a>),
    Settling(Pipeline<'a>, DerivedAttributes),
    Waiting(Pipeline<'a>),
    Halted(Halt),
}

#[derive(Clone, Copy)]
struct Mark {
    origin: L1BlockRef,
    safe: u64,
}

pub struct Follower<'a> {
    cfg: &'a ChainConfig,
    eldest: L2BlockRef,
    observed: Vec<Observed>,
    safe: u64,
    floor: u64,
    finalized: Option<u64>,
    marks: Vec<Mark>,
    phase: Phase<'a>,
    resets: u64,
}

impl<'a> Follower<'a> {
    pub fn new(cfg: &'a ChainConfig, blocks: Vec<Observed>, safe: u64) -> Option<Follower<'a>> {
        let mut follower = Follower {
            cfg,
            eldest: blocks.first()?.block,
            observed: Vec::with_capacity(blocks.len()),
            safe,
            floor: safe,
            finalized: None,
            marks: Vec::new(),
            phase: Phase::Restart,
            resets: 0,
        };
        for block in blocks {
            if !follower.observe(block) {
                return None;
            }
        }
        follower.at(safe)?;
        Some(follower)
    }

    fn position(&self, number: u64) -> Option<usize> {
        Some(number.checked_sub(self.observed.first()?.block.number)? as usize)
    }

    pub fn at(&self, number: u64) -> Option<&Observed> {
        self.observed.get(self.position(number)?)
    }

    pub fn safe(&self) -> L2BlockRef {
        self.at(self.safe).map_or(self.eldest, |held| held.block)
    }

    pub fn finalized(&self) -> Option<L2BlockRef> {
        Some(self.at(self.finalized?)?.block)
    }

    pub fn head(&self) -> L2BlockRef {
        self.observed.last().map_or(self.eldest, |held| held.block)
    }

    pub fn resets(&self) -> u64 {
        self.resets
    }

    pub fn observe(&mut self, next: Observed) -> bool {
        if let Some(head) = self.observed.last() {
            if head.block.number.checked_add(1) != Some(next.block.number) || next.block.parent_hash != head.block.hash {
                return false;
            }
        }
        self.observed.push(next);
        true
    }

    pub fn rewind(&mut self, number: u64) -> bool {
        let Some(index) = self.position(number) else { return false };
        if index >= self.observed.len() || number < self.finalized.unwrap_or(self.floor) {
            return false;
        }
        self.observed.truncate(index.saturating_add(1));
        if number < self.safe {
            while self.marks.last().is_some_and(|mark| mark.safe > number) {
                self.marks.pop();
            }
            self.restart();
        }
        true
    }

    fn restart(&mut self) {
        self.resets = self.resets.saturating_add(1);
        self.check(self.marks.len());
    }

    fn check(&mut self, below: usize) {
        self.marks.truncate(below);
        self.phase = match below.checked_sub(1) {
            Some(last) => Phase::Checking(last),
            None => {
                self.safe = self.floor;
                Phase::Restart
            }
        };
    }

    pub fn canonical(&mut self, number: u64, hash: &[u8; 32]) {
        let Phase::Checking(index) = self.phase else { return };
        match self.marks.get(index) {
            Some(mark) if mark.origin.number != number => {}
            Some(mark) if mark.origin.hash == *hash => {
                self.safe = mark.safe;
                self.phase = Phase::Restart;
            }
            Some(_) | None => self.check(index),
        }
    }

    fn first_origin(&self) -> u64 {
        self.safe().l1_origin_number.saturating_sub(CHANNEL_TIMEOUT).max(self.cfg.genesis_l1_number)
    }

    pub fn provide(&mut self, input: L1BlockInput) {
        let number = input.epoch.header.number;
        match core::mem::replace(&mut self.phase, Phase::Restart) {
            Phase::Restart => {
                if number == self.first_origin() {
                    if let Some(block) = self.at(self.safe) {
                        self.phase = Phase::Reading(Pipeline::new(self.cfg, input, block.config));
                    }
                }
            }
            Phase::Waiting(mut pipeline) => {
                if number != pipeline.origin().number.saturating_add(1) {
                    self.phase = Phase::Waiting(pipeline);
                } else if pipeline.advance_origin(input) {
                    self.phase = Phase::Reading(pipeline);
                } else {
                    self.restart();
                }
            }
            phase @ (Phase::Checking(_) | Phase::Reading(_) | Phase::Settling(..) | Phase::Halted(_)) => self.phase = phase,
        }
    }

    fn mark(&mut self, origin: L1BlockRef) {
        if self.marks.last().is_some_and(|mark| mark.origin.number >= origin.number) || origin.number < self.safe().l1_origin_number {
            return;
        }
        self.marks.push(Mark { origin, safe: self.safe });
    }

    pub fn finalize(&mut self, l1_number: u64) -> Option<L2BlockRef> {
        let final_marks = self.marks.iter().take_while(|mark| mark.origin.number <= l1_number).count();
        let gone = final_marks.checked_sub(1)?;
        let number = self.marks.get(gone)?.safe;
        self.marks.drain(..gone);
        if let Phase::Checking(index) = &mut self.phase {
            *index = index.saturating_sub(gone);
        }
        if self.finalized.is_some_and(|before| number <= before) {
            return None;
        }
        self.finalized = Some(number);
        self.floor = number;
        let old = self.position(number)?.saturating_sub(LEAD).min(self.observed.len());
        self.observed.drain(..old);
        self.finalized()
    }

    pub fn refuse(&mut self) {
        match core::mem::replace(&mut self.phase, Phase::Restart) {
            Phase::Settling(mut pipeline, mut derived) => {
                if derived.batch_transaction_count == 0 {
                    self.phase = Phase::Halted(Halt::DepositsRefused);
                    return;
                }
                pipeline.flush_channel();
                let transactions = &mut derived.attributes.transactions;
                transactions.truncate(transactions.len().saturating_sub(derived.batch_transaction_count));
                derived.batch_transaction_count = 0;
                self.phase = Phase::Settling(pipeline, derived);
            }
            phase @ (Phase::Restart | Phase::Checking(_) | Phase::Reading(_) | Phase::Waiting(_) | Phase::Halted(_)) => self.phase = phase,
        }
    }

    fn settle(&mut self, pipeline: Pipeline<'a>, derived: DerivedAttributes) -> Action {
        let parent = self.safe();
        let next = parent.number.saturating_add(1);
        let replaces = match self.at(next) {
            Some(block) => match difference(self.cfg, block, &parent, &derived.attributes) {
                Some(field) => Some(field),
                None => {
                    let reached = Action::Safe(block.block, pipeline.origin().number);
                    self.safe = next;
                    self.phase = Phase::Reading(pipeline);
                    return reached;
                }
            },
            None => None,
        };
        let build = Build { parent, attributes: derived.attributes.clone(), replaces };
        self.phase = Phase::Settling(pipeline, derived);
        Action::Build(build)
    }

    pub fn step(&mut self) -> Action {
        loop {
            match core::mem::replace(&mut self.phase, Phase::Restart) {
                Phase::Restart => return Action::Fetch(self.first_origin()),
                Phase::Checking(index) => {
                    if let Some(mark) = self.marks.get(index) {
                        self.phase = Phase::Checking(index);
                        return Action::Check(mark.origin.number);
                    }
                }
                Phase::Reading(mut pipeline) => {
                    let Some(found) = self.at(self.safe) else {
                        self.phase = Phase::Reading(pipeline);
                        return Action::Older(self.safe);
                    };
                    match pipeline.next_attributes(&found.block, &found.config, self.observed.as_slice()) {
                        Ok(derived) => return self.settle(pipeline, derived),
                        Err(StepError::NotEnoughData) => self.phase = Phase::Reading(pipeline),
                        Err(StepError::Eof) => {
                            self.mark(pipeline.origin());
                            self.phase = Phase::Waiting(pipeline);
                        }
                        Err(StepError::MissingL2Block) => {
                            self.phase = Phase::Reading(pipeline);
                            return Action::Older(self.observed.first().map_or(self.safe, |first| first.block.number));
                        }
                        Err(StepError::Reset) => self.restart(),
                        Err(StepError::Critical(reason)) => self.phase = Phase::Halted(Halt::Critical(reason)),
                    }
                }
                Phase::Settling(pipeline, derived) => return self.settle(pipeline, derived),
                Phase::Waiting(pipeline) => {
                    let next = pipeline.origin().number.saturating_add(1);
                    self.phase = Phase::Waiting(pipeline);
                    return Action::Fetch(next);
                }
                Phase::Halted(reason) => {
                    self.phase = Phase::Halted(reason);
                    return Action::Halted(reason);
                }
            }
        }
    }
}
