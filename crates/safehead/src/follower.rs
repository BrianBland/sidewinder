use chainspec::ChainConfig;
use derive::CriticalReason;
use derive::DerivedAttributes;
use derive::L1BlobSchedule;
use derive::L1BlockInput;
use derive::L1BlockRef;
use derive::L2BlockRef;
use derive::PayloadAttributes;
use derive::Pipeline;
use derive::ResetReason;
use derive::StepError;

use crate::observed::difference;
use crate::observed::Field;
use crate::observed::Observed;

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
    Safe(L2BlockRef),
    Build(Build),
    Older(u64),
    Halted(Halt),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Restart,
    Checking(usize),
    Running,
    Origin(u64),
    Halted(Halt),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Mark {
    origin: L1BlockRef,
    safe: u64,
}

pub struct Follower<'a> {
    cfg: &'a ChainConfig,
    pipeline: Pipeline<'a>,
    refs: Vec<L2BlockRef>,
    observed: Vec<Observed>,
    safe: u64,
    floor: u64,
    finalized: Option<u64>,
    marks: Vec<Mark>,
    pending: Option<DerivedAttributes>,
    phase: Phase,
    resets: u64,
    doubted: Option<u64>,
}

impl<'a> Follower<'a> {
    pub fn new(cfg: &'a ChainConfig, schedule: L1BlobSchedule, blocks: Vec<Observed>, safe: u64) -> Option<Follower<'a>> {
        let mut follower = Follower {
            cfg: cfg,
            pipeline: Pipeline::new(cfg, schedule),
            refs: Vec::new(),
            observed: Vec::new(),
            safe: safe,
            floor: safe,
            finalized: None,
            marks: Vec::new(),
            pending: None,
            phase: Phase::Restart,
            resets: 0,
            doubted: None,
        };
        let mut index: usize = 0;
        while index < blocks.len() {
            if !follower.observe(blocks[index].clone()) {
                return None;
            }
            index += 1;
        }
        follower.at(safe)?;
        Some(follower)
    }

    fn position(&self, number: u64) -> Option<usize> {
        if self.refs.len() == 0 || number < self.refs[0].number {
            return None;
        }
        let index = (number - self.refs[0].number) as usize;
        if index < self.refs.len() { Some(index) } else { None }
    }

    pub fn at(&self, number: u64) -> Option<&Observed> {
        match self.position(number) {
            Some(index) => Some(&self.observed[index]),
            None => None,
        }
    }

    pub fn safe(&self) -> L2BlockRef {
        match self.position(self.safe) {
            Some(index) => self.refs[index],
            None => self.refs[0],
        }
    }

    pub fn finalized(&self) -> Option<L2BlockRef> {
        match self.finalized {
            Some(number) => match self.position(number) {
                Some(index) => Some(self.refs[index]),
                None => None,
            },
            None => None,
        }
    }

    pub fn head(&self) -> L2BlockRef {
        self.refs[self.refs.len() - 1]
    }

    pub fn l1_origin(&self) -> Option<L1BlockRef> {
        self.pipeline.origin()
    }

    pub fn resets(&self) -> u64 {
        self.resets
    }

    pub fn observe(&mut self, block: Observed) -> bool {
        if self.refs.len() > 0 {
            let head = self.head();
            if block.block.number != head.number + 1 || block.block.parent_hash != head.hash {
                return false;
            }
        }
        self.refs.push(block.block);
        self.observed.push(block);
        true
    }

    pub fn rewind(&mut self, number: u64) -> bool {
        let index = match self.position(number) {
            Some(index) => index,
            None => return false,
        };
        let settled = match self.finalized {
            Some(finalized) => finalized,
            None => self.floor,
        };
        if number < settled {
            return false;
        }
        self.refs.truncate(index + 1);
        self.observed.truncate(index + 1);
        if number < self.safe {
            while self.marks.len() > 0 && self.marks[self.marks.len() - 1].safe > number {
                self.marks.pop();
            }
            self.restart();
        }
        true
    }

    pub fn doubt(&mut self, number: u64) {
        self.doubted = Some(number);
    }

    fn restart(&mut self) {
        self.pending = None;
        self.resets += 1;
        self.phase = if self.marks.len() > 0 { Phase::Checking(self.marks.len() - 1) } else { Phase::Restart };
        if self.marks.len() == 0 {
            self.safe = self.floor;
        }
    }

    pub fn canonical(&mut self, number: u64, hash: &[u8; 32]) {
        let index = match self.phase {
            Phase::Checking(index) => index,
            _ => return,
        };
        let mark = self.marks[index];
        if mark.origin.number != number {
            return;
        }
        if mark.origin.hash == *hash {
            self.safe = mark.safe;
            self.marks.truncate(index + 1);
            self.phase = Phase::Restart;
            return;
        }
        self.marks.truncate(index);
        if index == 0 {
            self.safe = self.floor;
            self.phase = Phase::Restart;
        } else {
            self.phase = Phase::Checking(index - 1);
        }
    }

    fn first_origin(&self) -> u64 {
        let origin = self.safe().l1_origin_number;
        let timeout = derive::channel_timeout(self.cfg, self.safe().timestamp);
        let start = origin.saturating_sub(timeout);
        if start < self.cfg.genesis_l1_number { self.cfg.genesis_l1_number } else { start }
    }

    pub fn provide(&mut self, input: L1BlockInput) {
        let number = input.epoch.header.number;
        match self.phase {
            Phase::Restart => {
                if number != self.first_origin() {
                    return;
                }
                let config = match self.at(self.safe) {
                    Some(block) => block.config,
                    None => return,
                };
                self.pipeline.reset(input, config);
                self.phase = Phase::Running;
            }
            Phase::Origin(wanted) => {
                if number != wanted {
                    return;
                }
                self.phase = Phase::Running;
                match self.pipeline.advance_origin(input) {
                    Ok(()) => {}
                    Err(StepError::Reset(ResetReason::HoloceneActivation)) => self.pipeline.activate_holocene(),
                    Err(StepError::Critical(reason)) => self.phase = Phase::Halted(Halt::Critical(reason)),
                    Err(_) => self.restart(),
                }
            }
            _ => {}
        }
    }

    fn mark(&mut self, origin: L1BlockRef) {
        let count = self.marks.len();
        if count > 0 && self.marks[count - 1].origin.number >= origin.number {
            return;
        }
        if origin.number < self.safe().l1_origin_number {
            return;
        }
        self.marks.push(Mark { origin: origin, safe: self.safe });
    }

    pub fn finalize(&mut self, l1_number: u64) -> Option<L2BlockRef> {
        let mut found: Option<usize> = None;
        let mut index: usize = 0;
        while index < self.marks.len() && self.marks[index].origin.number <= l1_number {
            found = Some(index);
            index += 1;
        }
        let at = found?;
        let number = self.marks[at].safe;
        self.marks.drain(0..at);
        if self.phase != Phase::Running {
            match self.phase {
                Phase::Checking(index) => self.phase = Phase::Checking(index.saturating_sub(at)),
                _ => {}
            }
        }
        let risen = match self.finalized {
            Some(before) => number > before,
            None => true,
        };
        if !risen {
            return None;
        }
        self.finalized = Some(number);
        self.floor = number;
        let position = self.position(number)?;
        if position > LEAD {
            let gone = position - LEAD;
            self.refs.drain(0..gone);
            self.observed.drain(0..gone);
        }
        self.finalized()
    }

    pub fn refuse(&mut self) {
        let derived = match self.pending.take() {
            Some(derived) => derived,
            None => return,
        };
        if derived.batch_transaction_count == 0 {
            self.phase = Phase::Halted(Halt::DepositsRefused);
            return;
        }
        self.pipeline.flush_channel();
        let mut deposits = derived;
        let kept = deposits.attributes.transactions.len() - deposits.batch_transaction_count;
        deposits.attributes.transactions.truncate(kept);
        deposits.batch_transaction_count = 0;
        self.pending = Some(deposits);
    }

    fn settle(&mut self, derived: DerivedAttributes) -> Action {
        let parent = self.safe();
        let replaces = match self.at(parent.number + 1) {
            Some(block) => {
                let doubted = self.doubted == Some(parent.number + 1);
                match difference(self.cfg, block, &parent, &derived.attributes) {
                    None if !doubted => {
                        self.safe = parent.number + 1;
                        return Action::Safe(self.safe());
                    }
                    None => {
                        self.doubted = None;
                        Some(Field::Transactions)
                    }
                    Some(field) => Some(field),
                }
            }
            None => None,
        };
        let build = Build { parent: parent, attributes: derived.attributes.clone(), replaces: replaces };
        self.pending = Some(derived);
        Action::Build(build)
    }

    pub fn step(&mut self) -> Action {
        match self.phase {
            Phase::Restart => return Action::Fetch(self.first_origin()),
            Phase::Checking(index) => return Action::Check(self.marks[index].origin.number),
            Phase::Origin(number) => return Action::Fetch(number),
            Phase::Halted(reason) => return Action::Halted(reason),
            Phase::Running => {}
        }
        match self.pending.take() {
            Some(derived) => return self.settle(derived),
            None => {}
        }
        loop {
            let position = match self.position(self.safe) {
                Some(position) => position,
                None => return Action::Older(self.safe),
            };
            let parent = self.refs[position];
            match self.pipeline.next_attributes(&parent, &self.observed[position].config, self.refs.as_slice()) {
                Ok(derived) => return self.settle(derived),
                Err(StepError::NotEnoughData) => {}
                Err(StepError::Eof) => {
                    let origin = match self.pipeline.origin() {
                        Some(origin) => origin,
                        None => {
                            self.phase = Phase::Restart;
                            return Action::Fetch(self.first_origin());
                        }
                    };
                    self.mark(origin);
                    self.phase = Phase::Origin(origin.number + 1);
                    return Action::Fetch(origin.number + 1);
                }
                Err(StepError::MissingL2Block) => return Action::Older(self.refs[0].number),
                Err(StepError::Reset(ResetReason::HoloceneActivation)) => self.pipeline.activate_holocene(),
                Err(StepError::Reset(_)) => {
                    self.restart();
                    return self.step();
                }
                Err(StepError::Critical(reason)) => {
                    self.phase = Phase::Halted(Halt::Critical(reason));
                    return Action::Halted(Halt::Critical(reason));
                }
            }
        }
    }
}
