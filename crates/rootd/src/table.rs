use coil::frontier::Place;
pub use roots::table::{Rows, Table, TrieState};
use std::sync::{Arc, Mutex};

pub struct Signs {
    rows: Mutex<Arc<Rows>>,
}

impl Signs {
    pub fn of(rows: Arc<Rows>) -> Signs {
        Signs { rows: Mutex::new(rows) }
    }

    fn newest(&self) -> Arc<Rows> {
        let mut rows = match self.rows.lock() {
            Ok(rows) => rows,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            let next = match rows.next() {
                Some(next) => Arc::clone(next),
                None => return Arc::clone(&*rows),
            };
            *rows = next;
        }
    }

    pub fn refresh(&self) {
        let _ = self.newest();
    }

    pub fn place(&self, key: &[u8; 32]) -> Option<Place> {
        self.newest().place(key)
    }
}

#[cfg(test)]
mod tests {
    use super::{Signs, Table, TrieState};
    use coil::frontier::Place;
    use std::collections::BTreeMap;

    #[test]
    fn a_reader_from_the_start_sees_every_change_through_growth() {
        let mut table = Table::new();
        let (early, idle): (Signs, Signs) = (Signs::of(table.rows()), Signs::of(table.rows()));
        let mut known: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        let mut state = 0x9e37_79b9u64;
        for step in 1..6000u64 {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            let mut key = [0u8; 32];
            key[0] = (state >> 40) as u8 & 3;
            key[8..16].copy_from_slice(&((state >> 45) % (step / 4 + 1)).to_le_bytes());
            if (state >> 60) < 5 {
                assert_eq!(table.remove(&key).map(|state| state.count), known.remove(&key));
            } else {
                let id = known.get(&key).filter(|_| step % 3 > 0).map_or(step, |packed| packed >> 12 & 0xffff_ffff);
                let packed = step << 44 | id << 12 | 3;
                table.put(&key, TrieState { depth: 3, id: id as u32, count: packed }, Place::unpack(packed).unwrap());
                known.insert(key, packed);
            }
            assert_eq!(early.place(&key).map(|place| place.pack()), known.get(&key).copied());
            assert_eq!(table.len(), known.len());
        }
        assert!(table.capacity() > 1024);
        for (key, packed) in known.iter() {
            assert_eq!(idle.place(key).unwrap().pack(), *packed);
            let state = TrieState { depth: 3, id: (packed >> 12) as u32, count: *packed };
            assert_eq!(table.get(key), Some(state));
        }
    }
}
