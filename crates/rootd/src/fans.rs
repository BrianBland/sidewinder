use coil::approach::{every_line, touch};
use roots::fan::Fan;
use roots::leaf::{CellKey, cell_id};
use std::sync::{Mutex, MutexGuard};

const SHELVES: usize = 4096;
const WAYS: usize = 4;

#[derive(Clone, Copy, Default)]
struct Mark {
    key: CellKey,
    used: u64,
}

#[derive(Default)]
struct Shelf {
    marks: Vec<[Mark; WAYS]>,
    fans: Vec<[Fan; WAYS]>,
    clock: u64,
}

impl Shelf {
    fn find(&self, set: usize, key: &CellKey) -> Option<usize> {
        self.marks.get(set)?.iter().position(|mark| mark.used > 0 && mark.key == *key)
    }

    fn open(&mut self, sets: usize) {
        if self.marks.is_empty() {
            self.marks = vec![[Mark::default(); WAYS]; sets];
            self.fans = vec![[Fan::blank(); WAYS]; sets];
        }
    }
}

pub struct Fans {
    shelves: Vec<Mutex<Shelf>>,
    sets: usize,
}

impl Fans {
    pub fn new(budget: usize) -> Fans {
        let sets = budget / std::mem::size_of::<[(Mark, Fan); WAYS]>();
        let shelves = sets.min(SHELVES);
        Fans { shelves: (0..shelves).map(|_| Mutex::default()).collect(), sets: sets.checked_div(shelves).unwrap_or_default() }
    }

    fn shelf(&self, key: &CellKey) -> Option<(MutexGuard<'_, Shelf>, usize)> {
        let at = (cell_id(key).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 16) as usize;
        let shelf = self.shelves.get(at.checked_rem(self.shelves.len())?)?;
        let set = (at / self.shelves.len()).checked_rem(self.sets)?;
        Some((shelf.lock().unwrap_or_else(|poisoned| poisoned.into_inner()), set))
    }

    pub fn approach(&self, key: &CellKey) {
        let Some((shelf, set)) = self.shelf(key) else { return };
        if let Some(fan) = shelf.find(set, key).and_then(|way| shelf.fans.get(set)?.get(way)) {
            touch(fan);
            every_line(&fan.refs);
        }
    }

    pub fn holds(&self, key: &CellKey) -> bool {
        self.shelf(key).is_some_and(|(shelf, set)| shelf.find(set, key).is_some())
    }

    pub fn get(&self, key: &CellKey) -> Option<Fan> {
        let (mut shelf, set) = self.shelf(key)?;
        let way = shelf.find(set, key)?;
        shelf.clock += 1;
        let used = shelf.clock;
        shelf.marks.get_mut(set)?.get_mut(way)?.used = used;
        shelf.fans.get(set)?.get(way).copied()
    }

    pub fn put(&self, key: CellKey, fan: Fan) {
        let Some((mut shelf, set)) = self.shelf(&key) else { return };
        shelf.open(self.sets);
        shelf.clock += 1;
        let used = shelf.clock;
        let held = shelf.find(set, &key);
        let Shelf { marks, fans, .. } = &mut *shelf;
        let (Some(marks), Some(fans)) = (marks.get_mut(set), fans.get_mut(set)) else { return };
        let oldest = || marks.iter().enumerate().min_by_key(|(_, mark)| mark.used).map(|(way, _)| way);
        let Some(way) = held.or_else(oldest) else { return };
        if let (Some(mark), Some(place)) = (marks.get_mut(way), fans.get_mut(way)) {
            *mark = Mark { key, used };
            *place = fan;
        }
    }

    pub fn remove(&self, key: &CellKey) {
        let Some((mut shelf, set)) = self.shelf(key) else { return };
        if let Some(way) = shelf.find(set, key) {
            if let Some(mark) = shelf.marks.get_mut(set).and_then(|marks| marks.get_mut(way)) {
                mark.used = 0;
            }
        }
    }
}
