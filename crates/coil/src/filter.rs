use crate::page::{KIND_FILTER, kind, set_lsn};
use crate::view::head;
pub use ::page::filter::*;

#[derive(Clone, Copy)]
pub struct Mark {
    depth: u32,
    head: u64,
    word: u64,
}

impl Mark {
    pub fn of(depth: u32, key: &[u8; 32]) -> Mark {
        Mark { depth, head: head(key), word: word(key.as_slice()) }
    }

    pub fn is_in(&self, page: &[u8]) -> bool {
        holds(page, self.depth, self.head, self.word)
    }

    pub fn put(&self, page: &mut [u8]) {
        admit(page, self.depth, self.head, self.word);
    }
}

pub fn whole(page: &[u8]) -> Option<&[u8]> {
    (kind(page) == KIND_FILTER).then_some(page)
}

pub fn done(page: &mut [u8], lsn: u64) {
    finish(page);
    set_lsn(page, lsn);
}
