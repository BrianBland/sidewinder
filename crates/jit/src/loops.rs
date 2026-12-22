use crate::asm::{Goal, ABOVE, NOT_EQUAL, R13, R14};
use crate::pool::{home_at, Home, Place, Pool, Word, BIAS, POOL};

pub struct Header {
    pub floor: i32,
    pub targets: Vec<Place>,
    pub narrow: Vec<i32>,
}

impl Header {
    pub fn layout(pool: &Pool, counters: &[(i32, Word)]) -> Option<Header> {
        let floor = pool.floor;
        if floor < -16 || floor == 0 || pool.code.len() > 2048 {
            return None;
        }
        let mut narrow = Vec::new();
        let mut targets = Vec::new();
        let mut used: usize = 0;
        for position in floor..0 {
            let word = pool.words[(position + BIAS) as usize];
            if narrow.len() < 2 && counters.contains(&(position, word)) {
                targets.push(Place::Reg(if narrow.is_empty() { R13 } else { R14 }));
                targets.extend_from_slice(&[Place::Set(0); 3]);
                narrow.push(position);
                continue;
            }
            for (index, id) in word.iter().enumerate() {
                let home = Home::Slot(position, index as u8);
                if used < POOL.len() && pool.limb(*id).home != home {
                    targets.push(Place::Reg(POOL[used]));
                    used += 1;
                } else {
                    targets.push(Place::At(home_at(home)));
                }
            }
        }
        if used == 0 && narrow.is_empty() {
            return None;
        }
        Some(Header { floor, targets, narrow })
    }

    pub fn guard(&self, pool: &mut Pool, fallback: Goal) {
        for position in self.narrow.iter() {
            let word = pool.peek(-*position);
            if pool.bits(word[0]) > 31 {
                let limit = pool.constant(0x7fff_ffff);
                pool.compare(word[0], limit);
                pool.drop_limb(limit);
                pool.code.branch(ABOVE, fallback);
            }
            if pool.any_set(&word[1..]) {
                pool.code.branch(NOT_EQUAL, fallback);
            }
        }
    }

    pub fn enter(&self, pool: &mut Pool) {
        pool.reach(-self.floor);
        for (index, target) in self.targets.iter().enumerate() {
            let position = self.floor + (index / 4) as i32;
            let id = pool.peek(-position)[index % 4];
            match target {
                Place::Reg(reg) => {
                    pool.fetch(*reg, id);
                    let limb = &mut pool.limbs[id as usize];
                    limb.reg = *reg;
                    limb.home = Home::None;
                    if self.narrow.contains(&position) {
                        limb.bits = 31;
                    }
                    pool.owner[*reg as usize] = id;
                }
                Place::Set(_) => pool.known_zero(id),
                Place::At(_) => {}
            }
        }
    }

    pub fn rotated(&self, pool: &mut Pool) -> bool {
        let mut changed: usize = 0;
        for (index, target) in self.targets.iter().enumerate() {
            if let Place::Reg(to) = target {
                let word = pool.peek(-self.floor - (index / 4) as i32);
                match pool.place(word[index % 4]) {
                    Place::Reg(reg) => changed += (reg != *to) as usize,
                    _ => return false,
                }
            }
        }
        changed >= 4
    }
}
