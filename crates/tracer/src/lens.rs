use evm::Address;
use evm::Database;
use evm::Entered;
use evm::Journal;
use evm::Left;
use evm::Sight;
use evm::Stepped;
use evm::Watch;

use crate::frames::Frames;
use crate::lookups::Lookups;
use crate::ops::Ops;
use crate::steps::Steps;

const BEAT: u32 = 4096;

pub trait Pulse {
    fn beat(&self) -> bool;
}

pub struct Steady;

impl Pulse for Steady {
    fn beat(&self) -> bool {
        true
    }
}

#[derive(Default)]
pub struct Parts {
    pub frames: Option<Frames>,
    pub steps: Option<Steps>,
    pub lookups: Option<Lookups>,
    pub ops: Option<Ops>,
}

impl Parts {
    pub fn full(&self) -> bool {
        self.frames.as_ref().is_some_and(|part| part.full)
            || self.steps.as_ref().is_some_and(|part| part.full)
            || self.lookups.as_ref().is_some_and(|part| part.full)
            || self.ops.as_ref().is_some_and(|part| part.full)
    }
}

pub struct Lens<'p, P, const STEPS: bool> {
    pub parts: Parts,
    pub late: bool,
    pub refund: u64,
    pulse: &'p P,
    budget: u64,
    count: u32,
}

impl<'p, P: Pulse, const STEPS: bool> Lens<'p, P, STEPS> {
    pub fn new(parts: Parts, pulse: &'p P, budget: u64) -> Lens<'p, P, STEPS> {
        Lens { parts, late: false, refund: 0, pulse, budget, count: 0 }
    }
}

impl<P: Pulse, const STEPS: bool> Watch for Lens<'_, P, STEPS> {
    const FRAMES: bool = true;
    const STEPS: bool = STEPS;

    fn enter<D: Database>(&mut self, _journal: &mut Journal<D>, entered: &Entered) {
        if let Some(part) = &mut self.parts.frames {
            part.enter(entered);
        }
        if let Some(part) = &mut self.parts.lookups {
            part.enter(entered);
        }
        if let Some(part) = &mut self.parts.ops {
            part.enter(entered);
        }
    }

    fn leave<D: Database>(&mut self, journal: &mut Journal<D>, left: &Left) {
        if let Some(part) = &mut self.parts.frames {
            part.leave(journal, left);
        }
        if let Some(part) = &mut self.parts.steps {
            part.leave(left);
        }
        if let Some(part) = &mut self.parts.ops {
            part.leave(left);
        }
    }

    #[inline]
    fn step<D: Database>(&mut self, _journal: &mut Journal<D>, sight: &Sight) -> bool {
        self.count = self.count.wrapping_add(1);
        if self.count == BEAT {
            self.count = 0;
            if !self.pulse.beat() {
                self.late = true;
                return false;
            }
        }
        let mut on = true;
        if let Some(part) = &mut self.parts.steps {
            on &= part.step(sight);
        }
        if let Some(part) = &mut self.parts.lookups {
            on &= part.step(sight);
        }
        if let Some(part) = &mut self.parts.ops {
            on &= part.step(sight);
        }
        on
    }

    #[inline]
    fn stepped<D: Database>(&mut self, journal: &mut Journal<D>, stepped: &Stepped) {
        if let Some(part) = &mut self.parts.steps {
            part.stepped(journal, stepped);
        }
        if let Some(part) = &mut self.parts.lookups {
            part.stepped(journal, stepped);
        }
        if let Some(part) = &mut self.parts.ops {
            part.stepped(stepped);
        }
    }

    fn unfounded(&mut self, address: &Address) {
        if let Some(part) = &mut self.parts.lookups {
            part.founded(address);
        }
    }

    fn granted(&mut self, refund: i64) {
        if let Some(part) = &mut self.parts.steps {
            part.granted(refund);
        }
    }

    fn settled(&mut self, left: u64, refund: i64) {
        let used = self.budget.saturating_sub(left);
        self.refund = (refund.max(0) as u64).min(used / 5);
    }
}
