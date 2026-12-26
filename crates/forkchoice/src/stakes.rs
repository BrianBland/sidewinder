pub use crate::units::active_of;
pub use crate::units::raw_of;
pub use crate::units::voting_of;
pub use crate::units::INACTIVE;
pub use crate::units::RAW;
pub use crate::units::SLASHED;

pub const ABSENT: u16 = 0x8000;
const MOST_GWEI: u64 = 0x7fff_ffff_ffff_ffff;
const USUAL_INCREMENT: u64 = 1_000_000_000;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Balances {
    pub stakes: Vec<u16>,
    pub voting: u64,
    pub active: u64,
    increment: u64,
    sound: bool,
}

impl Balances {
    pub fn new(increment: u64, validators: usize) -> Balances {
        Balances { stakes: Vec::with_capacity(validators), voting: 0, active: 0, increment, sound: increment > 0 }
    }

    pub fn filled<F: FnMut(usize) -> (u64, bool, bool)>(increment: u64, validators: usize, mut of: F) -> Balances {
        if increment == 0 {
            return Balances::new(increment, 0);
        }
        let usual = increment == USUAL_INCREMENT;
        let mut stakes = vec![0u16; validators];
        let mut voting: u64 = 0;
        let mut all: u64 = 0;
        let mut sound = true;
        for (index, stake) in stakes.iter_mut().enumerate() {
            let (effective_balance, active, slashed) = of(index);
            let units = if usual { effective_balance / USUAL_INCREMENT } else { effective_balance / increment };
            sound &= units <= RAW as u64 && units.wrapping_mul(increment) == effective_balance;
            let counted = if active { units } else { 0 };
            all = all.wrapping_add(counted);
            voting = voting.wrapping_add(if slashed { 0 } else { counted });
            *stake = units as u16 & RAW | if slashed { SLASHED } else { 0 } | if active { 0 } else { INACTIVE };
        }
        if !sound {
            return Balances { stakes: Vec::new(), voting: 0, active: 0, increment, sound };
        }
        Balances { stakes, voting, active: all, increment, sound }
    }

    #[inline]
    pub fn push(&mut self, effective_balance: u64, active: bool, slashed: bool) {
        if !self.sound {
            return;
        }
        let units = if self.increment == USUAL_INCREMENT { effective_balance / USUAL_INCREMENT } else { effective_balance.checked_div(self.increment).unwrap_or(0) };
        if units > RAW as u64 || units.wrapping_mul(self.increment) != effective_balance {
            self.sound = false;
            return;
        }
        let counted = if active { units } else { 0 };
        self.active = self.active.wrapping_add(counted);
        self.voting = self.voting.wrapping_add(if slashed { 0 } else { counted });
        self.stakes.push(units as u16 | if slashed { SLASHED } else { 0 } | if active { 0 } else { INACTIVE });
    }

    pub fn sound(&self, most: usize) -> bool {
        self.sound && self.stakes.len() <= most && self.active.max(1) <= MOST_GWEI.checked_div(self.increment).unwrap_or(0)
    }
}
