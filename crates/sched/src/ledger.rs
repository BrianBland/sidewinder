use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

use crate::shared::locked;

const BITS_PER_READ: usize = 32;

pub struct Reads {
    words: Vec<u64>,
}

fn place(key: u64) -> (usize, u64) {
    ((key >> 32) as usize, (1 << (key & 63)) | (1 << ((key >> 6) & 63)) | (1 << ((key >> 12) & 63)))
}

impl Reads {
    pub fn of(keys: &[u64]) -> Reads {
        let count = (keys.len() * BITS_PER_READ).div_ceil(64).next_power_of_two();
        let mut words = vec![0u64; count];
        for key in keys {
            let (word, bits) = place(*key);
            words[word & (count - 1)] |= bits;
        }
        Reads { words }
    }
}

fn holds(words: &[u64], key: u64) -> bool {
    let (word, bits) = place(key);
    words[word & (words.len() - 1)] & bits == bits
}

fn holds_any(words: &[u64], keys: &[u64]) -> bool {
    words.len() != 0 && keys.iter().any(|key| holds(words, *key))
}

#[derive(Clone, Copy)]
struct Span {
    from: usize,
    to: usize,
}

struct Pages {
    reads: Vec<Span>,
    top: usize,
    words: Vec<u64>,
    notes: Vec<(u32, Span)>,
    keys: Vec<u64>,
}

pub struct Ledger {
    pages: Mutex<Pages>,
    length: AtomicU32,
}

impl Pages {
    fn note(&mut self, tx: u32, touched: &[u64]) {
        if touched.len() != 0 {
            let from = self.keys.len();
            self.keys.extend_from_slice(touched);
            self.notes.push((tx, Span { from, to: self.keys.len() }));
        }
    }

    fn readers(&self, tx: u32, touched: &[u64], doubtful: &mut Vec<u32>) {
        if touched.len() == 0 {
            return;
        }
        for reader in tx as usize + 1..self.top {
            let span = self.reads[reader];
            if holds_any(&self.words[span.from..span.to], touched) {
                doubtful.push(reader as u32);
            }
        }
    }
}

impl Ledger {
    pub fn new(count: usize) -> Ledger {
        let pages = Pages { reads: vec![Span { from: 0, to: 0 }; count], top: 0, words: Vec::new(), notes: Vec::new(), keys: Vec::new() };
        Ledger { pages: Mutex::new(pages), length: AtomicU32::new(0) }
    }

    pub fn length(&self) -> u32 {
        self.length.load(Ordering::Acquire)
    }

    pub fn finish(&self, tx: u32, since: u32, reads: &Reads, touched: &[u64], doubtful: &mut Vec<u32>) -> bool {
        let mut pages = locked(&self.pages);
        let overtaken = pages.notes[since as usize..].iter().any(|(earlier, span)| *earlier < tx && holds_any(&reads.words, &pages.keys[span.from..span.to]));
        let from = pages.words.len();
        pages.words.extend_from_slice(&reads.words);
        let to = pages.words.len();
        pages.reads[tx as usize] = Span { from, to };
        pages.top = pages.top.max(tx as usize + 1);
        pages.note(tx, touched);
        self.length.store(pages.notes.len() as u32, Ordering::Release);
        pages.readers(tx, touched, doubtful);
        overtaken
    }

    pub fn note(&self, tx: u32, touched: &[u64], doubtful: &mut Vec<u32>) {
        if touched.len() == 0 {
            return;
        }
        let mut pages = locked(&self.pages);
        pages.note(tx, touched);
        self.length.store(pages.notes.len() as u32, Ordering::Release);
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
            assert!(keys.iter().all(|key| super::holds(&reads.words, *key)));
            let claimed = (1_000_000..1_010_000).filter(|seed| super::holds(&reads.words, key(*seed))).count();
            assert!(claimed < 100, "{claimed} of 10000 at {count}");
        }
    }
}
