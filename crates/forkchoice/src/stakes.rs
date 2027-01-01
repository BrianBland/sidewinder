use crate::units::raw_of;
use crate::units::voting_of;
use crate::units::INACTIVE;
use crate::units::RAW;
use crate::units::SLASHED;

const MOST_GWEI: u64 = 0x7fff_ffff_ffff_ffff;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Balances {
    stakes: Vec<u16>,
    increment: u64,
    voting: u64,
}

impl Balances {
    pub fn filled<F: FnMut(usize) -> (u64, bool, bool)>(increment: u64, validators: usize, mut of: F) -> Option<Balances> {
        let mut stakes = vec![0u16; validators];
        let mut voting: u64 = 0;
        for (index, stake) in stakes.iter_mut().enumerate() {
            let (effective_balance, active, slashed) = of(index);
            let units = effective_balance.checked_div(increment)?;
            if units > RAW as u64 || units.wrapping_mul(increment) != effective_balance {
                return None;
            }
            *stake = units as u16 & RAW | if slashed { SLASHED } else { 0 } | if active { 0 } else { INACTIVE };
            voting = voting.checked_add(voting_of(*stake))?;
        }
        if voting > MOST_GWEI.checked_div(increment)? { None } else { Some(Balances { stakes, increment, voting }) }
    }

    pub fn len(&self) -> usize {
        self.stakes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.stakes.is_empty()
    }

    pub fn units(&self) -> u64 {
        self.voting
    }

    pub fn vote_of(&self, who: usize) -> u64 {
        self.stakes.get(who).map_or(0, |stake| voting_of(*stake).wrapping_mul(self.increment))
    }

    pub fn raw_of(&self, who: usize) -> u64 {
        self.stakes.get(who).map_or(0, |stake| raw_of(*stake).wrapping_mul(self.increment))
    }
}
