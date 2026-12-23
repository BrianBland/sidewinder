use std::cmp::Ordering;

use ledger::bytes::{fold, get_u64};

pub type Word = [u8; 32];

pub const ACCOUNTS: Word = [0u8; 32];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Key {
    pub trie: Word,
    pub path: Word,
}

pub type Head = [u64; 3];

pub const TRIE_PARTS: usize = 2;
pub const ALL_PARTS: usize = 3;

fn part(word: &Word, at: usize) -> u64 {
    get_u64(word.as_slice(), at).swap_bytes()
}

fn order_words(left: &Word, right: &Word) -> Ordering {
    let mut at = 0;
    while at < 32 {
        let (from, to) = (part(left, at), part(right, at));
        if from != to {
            return if from < to { Ordering::Less } else { Ordering::Greater };
        }
        at += 8;
    }
    Ordering::Equal
}

pub fn order_heads(left: &Head, right: &Head, parts: usize) -> Ordering {
    let mut at = 0;
    while at < parts {
        if left[at] != right[at] {
            return if left[at] < right[at] { Ordering::Less } else { Ordering::Greater };
        }
        at += 1;
    }
    Ordering::Equal
}

impl Key {
    pub fn head(&self) -> Head {
        [part(&self.trie, 0), part(&self.trie, 8), part(&self.path, 0)]
    }

    pub fn is_twin_of(&self, other: &Key) -> bool {
        self.trie != other.trie && order_heads(&self.head(), &other.head(), TRIE_PARTS) == Ordering::Equal
    }

    pub fn tag(&self) -> u64 {
        fold(part(&self.trie, 8) ^ 0x8d1f_7c4b_a2e6_9035, part(&self.path, 8) ^ 0x3b9a_e5d0_617c_f248)
    }

    pub fn order(&self, other: &Key) -> Ordering {
        match order_words(&self.trie, &other.trie) {
            Ordering::Equal => order_words(&self.path, &other.path),
            order => order,
        }
    }
}
