use u256::U256;

use crate::cast::Cast;
use crate::climbers::Steps;

const LONGEST_LEAP: u32 = 256;
const MOST_STEPS: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    pub tx: u32,
    pub round: u32,
    pub estimate: bool,
    pub delta: bool,
    pub value: U256,
    pub start: Option<U256>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Trend {
    Unknown,
    Fixed,
    Climbs,
    Wild,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Landed {
    pub fresh: bool,
    pub learned: bool,
}

pub struct Versions {
    entries: Vec<Entry>,
    trend: Trend,
    steps: Steps,
}

impl Versions {
    pub fn new() -> Versions {
        Versions { entries: Vec::new(), trend: Trend::Unknown, steps: Vec::new() }
    }

    pub fn climbing(steps: Steps) -> Versions {
        Versions { entries: Vec::new(), trend: Trend::Climbs, steps }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn at(&self, position: usize) -> Entry {
        self.entries[position]
    }

    pub fn lower_bound(&self, tx: u32) -> usize {
        let mut low: usize = 0;
        let mut high: usize = self.entries.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if self.entries[middle].tx < tx {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    pub fn below(&self, tx: u32) -> Option<Entry> {
        let position = self.lower_bound(tx);
        if position == 0 {
            None
        } else {
            Some(self.entries[position - 1])
        }
    }

    pub fn put(&mut self, tx: u32, round: u32, value: U256) -> bool {
        self.put_from(tx, round, None, value).fresh
    }

    pub fn climbs(&self) -> bool {
        self.trend == Trend::Climbs
    }

    pub fn foretell(&self, tx: u32, floor: u32, settled: u32, cast: &Cast) -> (Option<U256>, U256) {
        let lowest = settled.max(tx.saturating_sub(LONGEST_LEAP));
        let mut position = self.lower_bound(tx);
        let mut sum = U256::ZERO;
        let mut asked: Option<(u64, U256)> = None;
        for version in (lowest.max(floor) + 1..tx).rev() {
            match position.checked_sub(1).map(|below| self.entries[below]).filter(|entry| entry.tx == version) {
                Some(entry) => {
                    position -= 1;
                    match entry.start {
                        Some(start) => sum = sum.add(entry.value.sub(start)),
                        None if entry.delta => sum = sum.add(entry.value),
                        None => return (Some(entry.value.add(sum)), U256::ZERO),
                    }
                }
                None => {
                    let Some(purpose) = cast.awaited(version) else { continue };
                    let step = match asked {
                        Some((known, step)) if known == purpose => step,
                        _ => self.step(purpose, cast),
                    };
                    asked = Some((purpose, step));
                    sum = sum.add(step);
                }
            }
        }
        while let Some(entry) = position.checked_sub(1).map(|below| self.entries[below]).filter(|entry| entry.tx >= floor) {
            if !entry.delta {
                return (Some(entry.value.add(sum)), U256::ZERO);
            }
            sum = sum.add(entry.value);
            position -= 1;
        }
        (None, sum)
    }

    fn step(&self, purpose: u64, cast: &Cast) -> U256 {
        for entry in self.entries.iter().rev() {
            if let (Some(start), true) = (entry.start, cast.purpose(entry.tx) == purpose) {
                return entry.value.sub(start);
            }
        }
        self.steps.iter().find(|(known, _)| *known == purpose).map_or(U256::ZERO, |(_, step)| *step)
    }

    pub fn steps(&self, cast: &Cast) -> Steps {
        let mut steps: Steps = Vec::with_capacity(MOST_STEPS);
        let fresh = self.entries.iter().rev().filter_map(|entry| Some((cast.purpose(entry.tx), entry.value.sub(entry.start?))));
        for (purpose, step) in fresh.chain(self.steps.iter().copied()) {
            if steps.len() == MOST_STEPS {
                break;
            }
            if purpose != 0 && !steps.iter().any(|(known, _)| *known == purpose) {
                steps.push((purpose, step));
            }
        }
        steps
    }

    pub fn put_from(&mut self, tx: u32, round: u32, start: Option<U256>, value: U256) -> Landed {
        let entry = Entry { tx, round, estimate: false, delta: false, value, start };
        let position = self.lower_bound(tx);
        let before = self.entries.get(position).filter(|held| held.tx == tx && !held.delta).copied();
        let fresh = self.insert(entry);
        let (Some(before), Some(start)) = (before, start) else { return Landed { fresh, learned: false } };
        let Some(origin) = before.start else { return Landed { fresh, learned: false } };
        let same_step = value.sub(start) == before.value.sub(origin);
        let climbed = self.climbs();
        if start != origin {
            let seen = if value == before.value {
                Trend::Fixed
            } else if same_step {
                Trend::Climbs
            } else {
                Trend::Wild
            };
            self.trend = if self.trend == Trend::Unknown || self.trend == seen { seen } else { Trend::Wild };
        }
        let climbs = self.climbs();
        Landed { fresh: fresh || climbed != climbs || (climbed && !same_step), learned: climbs && !climbed }
    }

    pub fn put_delta(&mut self, tx: u32, round: u32, delta: U256) -> bool {
        self.insert(Entry { tx, round, estimate: false, delta: true, value: delta, start: None })
    }

    fn insert(&mut self, entry: Entry) -> bool {
        let tx = entry.tx;
        let position = self.lower_bound(tx);
        if position < self.entries.len() && self.entries[position].tx == tx {
            self.entries[position] = entry;
            return false;
        }
        self.entries.insert(position, entry);
        true
    }

    pub fn mark(&mut self, tx: u32) {
        let position = self.lower_bound(tx);
        if position < self.entries.len() && self.entries[position].tx == tx {
            self.entries[position].estimate = true;
        }
    }

    pub fn sweep(&mut self, tx: u32, round: u32) {
        let position = self.lower_bound(tx);
        if position < self.entries.len() && self.entries[position].tx == tx && self.entries[position].round != round {
            let _ = self.entries.remove(position);
        }
    }
}
