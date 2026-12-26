use crate::amiss::Amiss;
use crate::stakes::voting_of;
use crate::stakes::ABSENT;
pub use crate::units::stake_of;
use crate::units::ticket_of;
use crate::units::when_of;
use crate::units::word;
use crate::units::WHEN_SHIFT;

pub const NONE: u32 = u32::MAX;
pub const LATEST: u64 = 0x7fff_fffc;
pub const BLOCKS_MOST: usize = 4_194_304;
const STAKE: u64 = 0x3fff;
const TICKET: u32 = 0x03ff_ffff;
const LAST_TICKET: u32 = TICKET - 16;
const EQUIVOCATED: u64 = 0x00ff_ffff;
const WHEN_LAST: u32 = 0x00ff_fff0;
const WHEN_BACK: u32 = 0x0080_0000;
const SPARE: usize = 3 * 4096;
const WIDE: usize = 64;
const NARROW: usize = 8;
pub const AHEAD: usize = 512;

#[derive(Clone, PartialEq, Eq)]
pub struct Votes {
    pub ballots: Vec<u64>,
    pub equivocators: Vec<u32>,
    era: u32,
    floor: u32,
    places: Vec<u32>,
    marks: Vec<u32>,
    pub amiss: Amiss,
}

#[inline]
fn same(old: &[u16], new: &[u16], at: usize, width: usize, to: usize) -> bool {
    if to.saturating_sub(at) < width {
        return false;
    }
    match (old.get(at..).and_then(|rest| rest.get(..width)), new.get(at..).and_then(|rest| rest.get(..width))) {
        (Some(before), Some(after)) => before == after,
        _ => false,
    }
}

#[inline]
fn vote(stakes: &[u16], at: usize) -> u64 {
    match stakes.get(at) {
        Some(stake) => voting_of(*stake),
        None => 0,
    }
}

#[inline]
fn seat(places: &[u32], floor: u32, ballot: u64) -> u32 {
    match places.get((ticket_of(ballot).wrapping_sub(floor) & TICKET) as usize) {
        Some(node) => *node,
        None => NONE,
    }
}

pub fn differs(old: &[u16], new: &[u16], from: usize, to: usize) -> usize {
    let mut at = from;
    while same(old, new, at, WIDE, to) {
        at = at.wrapping_add(WIDE);
    }
    while same(old, new, at, NARROW, to) {
        at = at.wrapping_add(NARROW);
    }
    while at < to && same(old, new, at, 1, to) {
        at = at.wrapping_add(1);
    }
    at
}

impl Votes {
    pub fn starting(floor: u32, era: u32) -> Votes {
        Votes { ballots: Vec::new(), equivocators: Vec::new(), era, floor: floor.min(LAST_TICKET), places: Vec::new(), marks: Vec::new(), amiss: Amiss::new() }
    }

    pub fn len(&self) -> usize {
        self.ballots.len()
    }

    pub fn grow(&mut self, validators: usize) {
        if validators > self.ballots.len() {
            self.ballots.resize(validators, word(0, TICKET, 0));
        }
    }

    pub fn opened(&mut self) -> bool {
        if self.marks.len() >= BLOCKS_MOST {
            return false;
        }
        let live = self.marks.len().wrapping_mul(3);
        if (self.floor as usize).saturating_add(self.places.len()).saturating_add(3) > LAST_TICKET as usize || self.places.len() > live.wrapping_mul(2).wrapping_add(SPARE) {
            self.renumber();
        }
        let node = live as u32;
        self.marks.push(self.floor.wrapping_add(self.places.len() as u32));
        self.places.push(node);
        self.places.push(node.wrapping_add(1));
        self.places.push(node.wrapping_add(2));
        true
    }

    fn renumber(&mut self) {
        let floor = self.floor;
        let places = &self.places;
        for ballot in self.ballots.iter_mut() {
            let old = *ballot;
            let node = seat(places, floor, old);
            let ticket = if node == NONE { TICKET } else { node };
            *ballot = word(when_of(old), ticket, stake_of(old));
        }
        let nodes = (self.marks.len() as u32).wrapping_mul(3);
        self.places.clear();
        self.places.extend(0..nodes);
        let mut next = 0u32;
        for mark in self.marks.iter_mut() {
            *mark = next;
            next = next.wrapping_add(3);
        }
        self.floor = 0;
    }

    fn rebase(&mut self, when: u32) {
        let era = when.saturating_sub(WHEN_BACK);
        let back = era.saturating_sub(self.era) as u64;
        for ballot in self.ballots.iter_mut() {
            let old = *ballot;
            let was = when_of(old);
            if was != EQUIVOCATED {
                *ballot = word(was.saturating_sub(back), ticket_of(old), stake_of(old));
            }
        }
        self.era = era;
    }

    #[inline]
    pub fn ticket(&self, node: u32) -> u32 {
        match self.marks.get((node / 3) as usize) {
            Some(mark) => mark.wrapping_add(node % 3),
            None => NONE,
        }
    }

    #[inline]
    pub fn node(&self, ballot: u64) -> u32 {
        seat(&self.places, self.floor, ballot)
    }

    #[inline]
    pub fn when(&self, ballot: u64) -> u64 {
        let when = when_of(ballot);
        if when == EQUIVOCATED { u64::MAX } else { (self.era as u64).wrapping_add(when) }
    }

    #[inline(never)]
    pub fn touch(&self, voters: &[u32]) {
        let mut touched: u64 = 0;
        for &who in voters {
            if let Some(held) = self.ballots.get(who as usize) {
                touched ^= *held;
            }
        }
        std::hint::black_box(touched);
    }

    #[inline(never)]
    pub fn cast(&mut self, attesters: &[u32], node: u32, when: u32, bar: u32, direct: &mut [u64], increment: u64) -> (bool, bool) {
        let ticket = self.ticket(node);
        if ticket == NONE || node as usize >= direct.len() {
            return (false, false);
        }
        if when.saturating_sub(self.era) > WHEN_LAST {
            self.rebase(when);
        }
        self.touch(attesters);
        let fresh = word(when.saturating_sub(self.era) as u64, ticket, 0);
        let limit = (bar.saturating_sub(self.era) as u64).clamp(1, EQUIVOCATED) << WHEN_SHIFT;
        let floor = self.floor;
        let places = &self.places[..];
        let ballots = &mut self.ballots[..];
        let mut added: u64 = 0;
        let mut moved: u64 = 0;
        for &who in attesters {
            if let Some(held) = ballots.get_mut(who as usize) {
                let old = *held;
                if old < limit {
                    let weight = stake_of(old);
                    *held = fresh | weight;
                    added = added.wrapping_add(weight);
                    moved |= fresh;
                    if let Some(place) = places.get((ticket_of(old).wrapping_sub(floor) & TICKET) as usize) {
                        if let Some(cell) = direct.get_mut(*place as usize) {
                            *cell = cell.wrapping_sub(weight.wrapping_mul(increment));
                        }
                    }
                }
            }
        }
        if let Some(cell) = direct.get_mut(node as usize) {
            *cell = cell.wrapping_add(added.wrapping_mul(increment));
        }
        (moved != 0, added != 0)
    }

    pub fn tally(&self, stakes: &[u16], direct: &mut [u64], increment: u64) {
        for cell in direct.iter_mut() {
            *cell = 0;
        }
        let most = self.ballots.len().min(stakes.len());
        let mut at = 0;
        while at < most {
            if let (Some(ballot), Some(stake)) = (self.ballots.get(at), stakes.get(at)) {
                if let Some(cell) = direct.get_mut(self.node(*ballot) as usize) {
                    *cell = cell.wrapping_add(voting_of(*stake));
                }
            }
            at += 1;
        }
        for cell in direct.iter_mut() {
            *cell = cell.wrapping_mul(increment);
        }
    }

    fn turned(&self, at: usize, before: u64, after: u64, direct: &mut [u64], increment: u64) {
        if before != after {
            let ballot = match self.ballots.get(at) {
                Some(ballot) => *ballot,
                None => return self.amiss.note(),
            };
            if let Some(cell) = direct.get_mut(self.node(ballot) as usize) {
                *cell = cell.wrapping_add(after.wrapping_mul(increment)).wrapping_sub(before.wrapping_mul(increment));
            }
        }
    }

    pub fn shift(&self, old: &[u16], new: &[u16], direct: &mut [u64], increment: u64) {
        let both = self.ballots.len().min(old.len()).min(new.len());
        let mut at = differs(old, new, 0, both);
        while at < both {
            self.turned(at, vote(old, at), vote(new, at), direct, increment);
            at = differs(old, new, at.wrapping_add(1), both);
        }
        let all = self.ballots.len().min(old.len().max(new.len()));
        while at < all {
            self.turned(at, vote(old, at), vote(new, at), direct, increment);
            at += 1;
        }
    }

    fn held(&mut self, at: usize, after: u64, direct: &mut [u64], increment: u64) {
        let old = match self.ballots.get(at) {
            Some(old) => *old,
            None => return self.amiss.note(),
        };
        self.turned(at, stake_of(old), after, direct, increment);
        if let Some(ballot) = self.ballots.get_mut(at) {
            *ballot = old & !STAKE | after;
        }
    }

    pub fn install(&mut self, old: Option<&[u16]>, new: &[u16], direct: &mut [u64], increment: u64) {
        let mut at = 0;
        if let Some(old) = old {
            let both = self.ballots.len().min(old.len()).min(new.len());
            at = differs(old, new, 0, both);
            while at < both {
                self.held(at, vote(new, at), direct, increment);
                at = differs(old, new, at.wrapping_add(1), both);
            }
        }
        while let Some(ballot) = self.ballots.get(at) {
            let after = vote(new, at);
            if stake_of(*ballot) != after {
                self.held(at, after, direct, increment);
            }
            at = at.wrapping_add(1);
        }
    }

    pub fn equivocate(&mut self, who: u32, direct: &mut [u64], increment: u64) -> bool {
        let at = who as usize;
        let old = match self.ballots.get(at) {
            Some(old) => *old,
            None => return false,
        };
        if when_of(old) == EQUIVOCATED {
            return false;
        }
        self.turned(at, stake_of(old), 0, direct, increment);
        if let Some(ballot) = self.ballots.get_mut(at) {
            *ballot = word(EQUIVOCATED, TICKET, stake_of(old));
        }
        self.equivocators.push(who);
        true
    }

    pub fn equivocated(&self, who: u32) -> bool {
        match self.ballots.get(who as usize) {
            Some(ballot) => when_of(*ballot) == EQUIVOCATED,
            None => false,
        }
    }

    pub fn moved(&mut self, blocks: &[u32]) {
        let next = self.floor.wrapping_add(self.places.len() as u32);
        let live = blocks.len().min(self.marks.len());
        let mut first = next;
        let mut old = 0;
        while old < live {
            if let (Some(to), Some(mark)) = (blocks.get(old), self.marks.get(old)) {
                if *to != NONE {
                    first = first.min(*mark);
                }
            }
            old += 1;
        }
        let mut places = vec![NONE; next.saturating_sub(first) as usize];
        let mut marks = Vec::new();
        let mut old = 0;
        while old < live {
            if let (Some(to), Some(mark)) = (blocks.get(old), self.marks.get(old)) {
                if *to != NONE {
                    let mut side = 0;
                    while side < 3 {
                        match places.get_mut(mark.wrapping_sub(first).wrapping_add(side) as usize) {
                            Some(place) => *place = to.wrapping_mul(3).wrapping_add(side),
                            None => self.amiss.note(),
                        }
                        side += 1;
                    }
                    marks.push(*mark);
                }
            }
            old += 1;
        }
        self.floor = first;
        self.places = places;
        self.marks = marks;
    }

    pub fn dropped(&mut self, gone: u32) {
        let ticket = self.ticket(gone);
        if ticket == NONE {
            return;
        }
        for ballot in self.ballots.iter_mut() {
            let old = *ballot;
            if ticket_of(old) == ticket {
                *ballot = word(when_of(old), TICKET, stake_of(old));
            }
        }
    }
}

pub fn padded(stakes: &mut Vec<u16>, validators: usize) {
    if stakes.len() < validators {
        stakes.resize(validators, ABSENT);
    }
}
