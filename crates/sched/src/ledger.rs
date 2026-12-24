use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

use crate::pages::Pages;
pub use crate::pages::Reads;
use crate::shared::locked;

pub struct Ledger {
    pages: Mutex<Pages>,
    length: AtomicU32,
}

impl Ledger {
    pub fn new(count: usize) -> Ledger {
        Ledger { pages: Mutex::new(Pages::new(count)), length: AtomicU32::new(0) }
    }

    pub fn length(&self) -> u32 {
        self.length.load(Ordering::Acquire)
    }

    pub fn finish(&self, tx: u32, since: u32, reads: &Reads, touched: &[u64], doubtful: &mut Vec<u32>) -> bool {
        let mut pages = locked(&self.pages);
        let overtaken = pages.file(tx, since, reads, touched);
        self.length.store(pages.noted() as u32, Ordering::Release);
        pages.readers(tx, touched, doubtful);
        overtaken
    }

    pub fn note(&self, tx: u32, touched: &[u64], doubtful: &mut Vec<u32>) {
        if touched.len() == 0 {
            return;
        }
        let mut pages = locked(&self.pages);
        pages.note(tx, touched);
        self.length.store(pages.noted() as u32, Ordering::Release);
        pages.readers(tx, touched, doubtful);
    }
}

#[cfg(test)]
mod tests {
    use super::Ledger;
    use super::Reads;

    fn key(seed: u64) -> u64 {
        (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29).wrapping_mul(0xbf58_476d_1ce4_e5b9)
    }

    #[test]
    fn a_write_names_the_later_runs_that_read_it_and_a_run_learns_what_it_missed() {
        let ledger = Ledger::new(6);
        let mut doubtful = Vec::new();
        let began = ledger.length();
        assert!(!ledger.finish(1, began, &Reads::of(&[key(1), key(2)]), &[key(10)], &mut doubtful));
        assert!(!ledger.finish(4, began, &Reads::of(&[key(2), key(3)]), &[], &mut doubtful));
        assert!(!ledger.finish(2, began, &Reads::of(&[key(11)]), &[key(3)], &mut doubtful));
        assert_eq!(std::mem::take(&mut doubtful), [4]);
        assert!(ledger.finish(5, began, &Reads::of(&[key(10)]), &[key(1), key(2)], &mut doubtful));
        assert!(!ledger.finish(5, ledger.length(), &Reads::of(&[key(10)]), &[], &mut doubtful));
        assert!(!ledger.finish(0, began, &Reads::of(&[key(10)]), &[], &mut doubtful));
        assert!(doubtful.is_empty());
        ledger.note(0, &[key(2)], &mut doubtful);
        assert_eq!(std::mem::take(&mut doubtful), [1, 4]);
        ledger.note(4, &[key(2), key(10)], &mut doubtful);
        assert_eq!(doubtful, [5]);
    }

    #[test]
    fn a_filter_never_misses_a_read_and_seldom_claims_one() {
        for count in [1usize, 5, 40, 300] {
            let keys: Vec<u64> = (0..count as u64).map(key).collect();
            let reads = Reads::of(&keys);
            assert!(keys.iter().all(|key| crate::pages::holds(&reads.words, *key)));
            let claimed = (1_000_000..1_010_000).filter(|seed| crate::pages::holds(&reads.words, key(*seed))).count();
            assert!(claimed < 100, "{claimed} of 10000 at {count}");
        }
    }
}
