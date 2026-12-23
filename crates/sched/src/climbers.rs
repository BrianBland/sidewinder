use evm::Address;
use u256::U256;

const MOST: usize = 256;
const LONGEST_IDLE: u32 = 64;

pub type Steps = Vec<(u64, U256)>;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Climb {
    Seen(Steps),
    Idle,
    Over,
}

pub struct Climber {
    pub address: Address,
    pub key: U256,
    pub steps: Steps,
    idle: u32,
}

pub struct Climbers {
    slots: Vec<Climber>,
}

impl Climbers {
    pub fn new() -> Climbers {
        Climbers { slots: Vec::new() }
    }

    pub fn slots(&self) -> &[Climber] {
        self.slots.as_slice()
    }

    pub(crate) fn renew(&mut self, learned: &[(Address, U256)], climb: &dyn Fn(&Address, &U256) -> Climb) {
        self.slots.retain_mut(|slot| match climb(&slot.address, &slot.key) {
            Climb::Seen(steps) => {
                slot.steps = steps;
                slot.idle = 0;
                true
            }
            Climb::Idle => {
                slot.idle += 1;
                slot.idle <= LONGEST_IDLE
            }
            Climb::Over => false,
        });
        for (address, key) in learned {
            let known = self.slots.iter().any(|slot| slot.address == *address && slot.key == *key);
            if let (false, Climb::Seen(steps)) = (known, climb(address, key)) {
                self.slots.push(Climber { address: *address, key: *key, steps, idle: 0 });
            }
        }
        self.slots.sort_by_key(|slot| slot.idle);
        self.slots.truncate(MOST);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(number: u64) -> (Address, U256) {
        ([number as u8; 20], U256::from_u64(number))
    }

    fn seen() -> Climb {
        Climb::Seen(Vec::new())
    }

    fn held(climbers: &Climbers) -> Vec<u64> {
        climbers.slots().iter().map(|slot| slot.key.low_u64()).collect()
    }

    #[test]
    fn a_slot_is_forgotten_when_it_stops_to_climb_or_is_not_seen_for_long() {
        let mut climbers = Climbers::new();
        climbers.renew(&[slot(1), slot(2), slot(3), slot(1)], &|_, key| if key.low_u64() == 3 { Climb::Over } else { seen() });
        assert_eq!(held(&climbers), vec![1, 2]);
        for _ in 0..LONGEST_IDLE {
            climbers.renew(&[], &|_, key| if key.low_u64() == 1 { Climb::Idle } else { seen() });
        }
        assert_eq!(held(&climbers), vec![2, 1]);
        climbers.renew(&[], &|_, _| Climb::Idle);
        assert_eq!(held(&climbers), vec![2]);
        climbers.renew(&[slot(4)], &|_, key| if key.low_u64() == 2 { Climb::Over } else { seen() });
        assert_eq!(held(&climbers), vec![4]);
    }

    #[test]
    fn the_slots_seen_last_are_kept_when_there_are_too_many() {
        let mut climbers = Climbers::new();
        let many: Vec<(Address, U256)> = (0..MOST as u64).map(slot).collect();
        climbers.renew(&many, &|_, _| seen());
        climbers.renew(&[slot(1000)], &|_, key| if key.low_u64() < 10 { Climb::Idle } else { seen() });
        let held = held(&climbers);
        assert_eq!((held.len(), held.contains(&1000), held.iter().filter(|key| **key < 10).count()), (MOST, true, 9));
    }
}
