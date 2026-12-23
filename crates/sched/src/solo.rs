const LEG: u32 = 4;
const FIRST_SPAN: u32 = 8;
const LONGEST_SPAN: u32 = 1024;
const LONGEST_WAIT: u32 = 64;
const ONE: u32 = 16;
const MOST: u32 = 4 * ONE;
const WORTH_SHARING: u32 = ONE + ONE / 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Habit {
    pub span: u32,
    pub wait: u32,
    pub gain: u32,
}

impl Habit {
    pub fn new() -> Habit {
        Habit { span: FIRST_SPAN, wait: 1, gain: 2 * ONE }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Turn {
    Stay,
    Rest,
    Wake,
}

#[derive(Clone, Copy)]
struct Leg {
    calls: u32,
    nanos: u64,
    gas: u64,
    work: u64,
}

impl Leg {
    const EMPTY: Leg = Leg { calls: 0, nanos: 0, gas: 0, work: 0 };

    fn gain(&self) -> u32 {
        (self.work.saturating_mul(ONE as u64) / self.nanos.max(1)).min(MOST as u64) as u32
    }

    fn quicker_than(&self, other: &Leg) -> bool {
        self.nanos as u128 * (other.gas as u128) < other.nanos as u128 * self.gas as u128
    }
}

pub(crate) struct Solo {
    habit: Habit,
    poor: u32,
    until: Option<u32>,
    leg: Leg,
    shared: Leg,
    clock: u64,
    gas: u64,
    runs: u32,
    warm: Option<u32>,
}

impl Solo {
    pub(crate) fn new(habit: Habit) -> Solo {
        Solo { habit, poor: 0, until: None, leg: Leg::EMPTY, shared: Leg::EMPTY, clock: 0, gas: 0, runs: 0, warm: Some(LEG) }
    }

    pub(crate) fn habit(&self) -> Habit {
        self.habit
    }

    pub(crate) fn on(&self) -> bool {
        self.until.is_some()
    }

    pub(crate) fn pass(&mut self, now: u64, gas: u64) {
        self.clock = now;
        self.gas = gas;
    }

    pub(crate) fn settled(&mut self, now: u64, gas: u64, work: u64, runs: u32, next: u32, count: u32) -> Turn {
        self.leg.calls += 1;
        self.leg.nanos += now.saturating_sub(self.clock);
        self.leg.gas += gas.saturating_sub(self.gas);
        self.leg.work += work;
        self.pass(now, gas);
        self.runs = runs;
        match (self.until, self.warm) {
            (Some(until), _) if next >= until => self.wake(),
            (None, Some(warm)) if runs >= warm => {
                self.warm = None;
                self.leg = Leg::EMPTY;
                Turn::Stay
            }
            (None, None) if self.leg.calls >= LEG => self.weigh(next, count),
            _ => Turn::Stay,
        }
    }

    fn weigh(&mut self, next: u32, count: u32) -> Turn {
        self.shared = std::mem::replace(&mut self.leg, Leg::EMPTY);
        self.habit.gain = (self.habit.gain + self.shared.gain()) / 2;
        if self.habit.gain >= WORTH_SHARING {
            self.poor = 0;
            return Turn::Stay;
        }
        self.poor += 1;
        if self.poor < self.habit.wait || next >= count {
            return Turn::Stay;
        }
        self.poor = 0;
        self.until = Some(next.saturating_add(self.habit.span).min(count));
        Turn::Rest
    }

    fn wake(&mut self) -> Turn {
        self.until = None;
        self.warm = Some(self.runs + LEG);
        let alone = std::mem::replace(&mut self.leg, Leg::EMPTY);
        self.habit = if alone.quicker_than(&self.shared) {
            Habit { span: (self.habit.span * 4).min(LONGEST_SPAN), wait: 1, ..self.habit }
        } else {
            Habit { span: FIRST_SPAN, wait: (self.habit.wait * 2).min(LONGEST_WAIT), ..self.habit }
        };
        Turn::Wake
    }

    pub(crate) fn learned(&mut self, runs: u32) -> Turn {
        self.habit = Habit::new();
        self.poor = 0;
        self.leg = Leg::EMPTY;
        self.warm = Some(runs + LEG);
        if self.until.take().is_some() { Turn::Wake } else { Turn::Stay }
    }

    pub(crate) fn blocked(&mut self) -> Turn {
        if self.until.take().is_none() {
            return Turn::Stay;
        }
        self.leg = Leg::EMPTY;
        self.warm = Some(self.runs + LEG);
        Turn::Wake
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pace {
        solo: Solo,
        now: u64,
        gas: u64,
        next: u32,
        runs: u32,
    }

    impl Pace {
        fn from(habit: Habit) -> Pace {
            Pace { solo: Solo::new(habit), now: 0, gas: 0, next: 0, runs: 0 }
        }

        fn settle(&mut self, shared: u64, alone: u64, work: u64) -> Turn {
            self.now += if self.solo.on() { alone } else { shared };
            self.gas += 21_000;
            self.next += 1;
            self.runs += 1;
            self.solo.settled(self.now, self.gas, work, self.runs, self.next, 10_000)
        }

        fn turns(&mut self, count: u32, shared: u64, alone: u64, work: u64) -> Vec<(u32, Turn)> {
            let mut turns: Vec<(u32, Turn)> = Vec::new();
            for _ in 0..count {
                let turn = self.settle(shared, alone, work);
                if turn != Turn::Stay {
                    turns.push((self.next, turn));
                }
            }
            turns
        }
    }

    const LONELY: Habit = Habit { span: 512, wait: 1, gain: ONE };

    #[test]
    fn rests_grow_while_the_caller_is_quicker_alone() {
        let mut pace = Pace::from(Habit::new());
        let turns = pace.turns(300, 100, 60, 80);
        assert_eq!(turns, vec![(12, Turn::Rest), (20, Turn::Wake), (28, Turn::Rest), (60, Turn::Wake), (68, Turn::Rest), (196, Turn::Wake), (204, Turn::Rest)]);
        assert_eq!((pace.solo.habit().span, pace.solo.habit().wait), (512, 1));
    }

    #[test]
    fn a_rest_that_did_not_pay_makes_the_next_one_rarer() {
        let mut pace = Pace::from(LONELY);
        let mut rests: Vec<u32> = Vec::new();
        for (next, turn) in pace.turns(1_200, 100, 120, 80) {
            if turn == Turn::Rest {
                rests.push(next);
            }
        }
        assert_eq!(rests, vec![8, 532, 560, 604, 680, 820, 1088]);
        assert_eq!((pace.solo.habit().span, pace.solo.habit().wait), (8, LONGEST_WAIT));
    }

    #[test]
    fn calls_settled_while_the_workers_wake_up_say_nothing() {
        let mut solo = Solo::new(LONELY);
        for next in 1..30u32 {
            assert_eq!(solo.settled(next as u64 * 100, next as u64, 90, 3, next, 200), Turn::Stay);
        }
        let mut now = 2_900u64;
        for next in 30..100u32 {
            now += 25;
            assert_eq!(solo.settled(now, next as u64, 90, next, next, 200), Turn::Stay);
        }
        assert!(solo.habit().gain > 3 * ONE);
    }

    #[test]
    fn one_slow_leg_among_quick_ones_does_not_stop_the_workers() {
        let mut pace = Pace::from(LONELY);
        assert_eq!(pace.turns(40, 20, 60, 80), Vec::new());
        for _ in 0..20 {
            assert_eq!(pace.turns(8, 100, 60, 80), Vec::new());
            assert_eq!(pace.turns(20, 20, 60, 80), Vec::new());
        }
        assert_eq!(pace.turns(16, 100, 60, 80).len(), 1);
    }

    #[test]
    fn a_slot_found_to_climb_gives_the_workers_another_chance() {
        let mut pace = Pace::from(LONELY);
        assert_eq!(pace.turns(8, 2_000, 1_000, 1_000), vec![(8, Turn::Rest)]);
        assert_eq!(pace.solo.learned(pace.runs), Turn::Wake);
        assert_eq!(pace.solo.habit(), Habit::new());
        assert_eq!(pace.solo.learned(pace.runs), Turn::Stay);
        assert_eq!(pace.turns(11, 2_000, 1_000, 1_000), vec![]);
        assert_eq!(pace.turns(1, 2_000, 1_000, 1_000), vec![(20, Turn::Rest)]);
    }

    #[test]
    fn workers_that_get_ahead_never_rest() {
        let mut pace = Pace::from(Habit::new());
        assert_eq!(pace.turns(500, 60, 60, 80), Vec::new());
    }

    #[test]
    fn a_rest_ends_with_the_block_or_when_the_caller_is_blocked() {
        let mut solo = Solo::new(LONELY);
        let turns: Vec<Turn> = (1..12u32).map(|next| solo.settled(next as u64 * 100, next as u64, 10, next, next, 11)).collect();
        assert_eq!((turns[7], turns[10]), (Turn::Rest, Turn::Wake));
        assert_eq!(turns.iter().filter(|turn| **turn == Turn::Stay).count(), 9);
        let mut solo = Solo::new(LONELY);
        assert_eq!(solo.blocked(), Turn::Stay);
        let turns: Vec<Turn> = (1..9u32).map(|next| solo.settled(next as u64 * 100, next as u64, 10, next, next, 90)).collect();
        assert_eq!(turns[7], Turn::Rest);
        assert_eq!((solo.blocked(), solo.on(), solo.blocked()), (Turn::Wake, false, Turn::Stay));
        assert_eq!(solo.habit().span, 512);
        let turns: Vec<Turn> = (9..17u32).map(|next| solo.settled(next as u64 * 100, next as u64, 10, next, next, 90)).collect();
        assert_eq!((turns[6], turns[7]), (Turn::Stay, Turn::Rest));
    }

    #[test]
    fn time_and_gas_of_transfers_in_between_do_not_count() {
        let mut solo = Solo::new(LONELY);
        let mut now: u64 = 0;
        for next in 1..20u32 {
            now += 1_000_000;
            solo.pass(now, 0);
            now += 100;
            assert_eq!(solo.settled(now, 0, 200, next, next, 90), Turn::Stay);
        }
    }
}
