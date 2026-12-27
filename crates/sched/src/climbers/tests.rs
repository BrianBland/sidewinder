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

struct Check<F>(F);

impl<F: Fn(&Address, &U256) -> Climb> ClimbCheck for Check<F> {
    fn climb(&self, address: &Address, key: &U256) -> Climb {
        (self.0)(address, key)
    }
}

#[test]
fn a_slot_is_forgotten_when_it_stops_to_climb_or_is_not_seen_for_long() {
    let mut climbers = Climbers::new();
    climbers.renew(&[slot(1), slot(2), slot(3), slot(1)], &Check(|_: &Address, key: &U256| if key.low_u64() == 3 { Climb::Over } else { seen() }));
    assert_eq!(held(&climbers), vec![1, 2]);
    for _ in 0..LONGEST_IDLE {
        climbers.renew(&[], &Check(|_: &Address, key: &U256| if key.low_u64() == 1 { Climb::Idle } else { seen() }));
    }
    assert_eq!(held(&climbers), vec![2, 1]);
    climbers.renew(&[], &Check(|_: &Address, _: &U256| Climb::Idle));
    assert_eq!(held(&climbers), vec![2]);
    climbers.renew(&[slot(4)], &Check(|_: &Address, key: &U256| if key.low_u64() == 2 { Climb::Over } else { seen() }));
    assert_eq!(held(&climbers), vec![4]);
}

#[test]
fn the_slots_seen_last_are_kept_when_there_are_too_many() {
    let mut climbers = Climbers::new();
    let many: Vec<(Address, U256)> = (0..MOST as u64).map(slot).collect();
    climbers.renew(&many, &Check(|_: &Address, _: &U256| seen()));
    climbers.renew(&[slot(1000)], &Check(|_: &Address, key: &U256| if key.low_u64() < 10 { Climb::Idle } else { seen() }));
    let held = held(&climbers);
    assert_eq!((held.len(), held.contains(&1000), held.iter().filter(|key| **key < 10).count()), (MOST, true, 9));
}
