use evm::{Database, Entered, Journal, Left, Sight, Stepped, Watch};

#[derive(Default)]
pub struct Tally {
    open: Vec<u64>,
    cost: Option<u64>,
    wrong: u64,
}

impl Tally {
    pub fn balanced(&self) -> bool {
        self.open.is_empty() && self.wrong == 0
    }
}

impl Watch for Tally {
    const FRAMES: bool = true;
    const STEPS: bool = true;

    fn enter<D: Database>(&mut self, _journal: &mut Journal<D>, entered: &Entered) {
        self.wrong += (entered.depth != self.open.len()) as u64;
        self.open.push(entered.gas);
        self.cost = None;
    }

    fn leave<D: Database>(&mut self, _journal: &mut Journal<D>, left: &Left) {
        self.wrong += (self.open.pop().is_none() || left.depth != self.open.len()) as u64;
        self.cost = None;
    }

    fn step<D: Database>(&mut self, _journal: &mut Journal<D>, sight: &Sight) -> bool {
        let known = self.open.last_mut();
        if let Some(before) = known {
            self.wrong += self.cost.is_some_and(|cost| *before < cost || *before - cost != sight.gas) as u64;
            *before = sight.gas;
        }
        self.cost = None;
        true
    }

    fn stepped<D: Database>(&mut self, _journal: &mut Journal<D>, stepped: &Stepped) {
        self.wrong += (stepped.fault.is_none() && self.open.last().is_none_or(|gas| *gas < stepped.cost)) as u64;
        self.cost = if stepped.fault.is_none() && stepped.state_cost == 0 { Some(stepped.cost) } else { None };
    }
}
