use std::cmp::Ordering;

use ledger::bytes::word32;

use crate::error::Error;
use crate::key::{Key, Word, ACCOUNTS};

const SAME_TRIE: u8 = 0;
const NEXT_TRIE: u8 = 1;

pub const MOST_CHUNK: usize = 32_768;

pub struct Pen {
    pub body: Vec<u8>,
    key: Option<Key>,
    sized_at: usize,
    block: u64,
}

fn push_number(out: &mut Vec<u8>, value: u64) {
    let mut left = value;
    while left >= 128 {
        out.push((left % 128) as u8 | 128);
        left /= 128;
    }
    out.push(left as u8);
}

impl Pen {
    pub fn new() -> Pen {
        Pen { body: Vec::new(), key: None, sized_at: 0, block: 0 }
    }

    pub fn clear(&mut self) {
        self.body.clear();
        self.key = None;
    }

    pub fn put(&mut self, key: &Key, block: u64, value: &[u8]) {
        let (same_key, same_trie) = match &self.key {
            Some(open) => (*open == *key, open.trie == key.trie),
            None => (false, false),
        };
        if !same_key {
            if same_trie {
                self.body.push(SAME_TRIE);
            } else {
                self.body.push(NEXT_TRIE);
                self.body.extend_from_slice(key.trie.as_slice());
            }
            self.body.extend_from_slice(key.path.as_slice());
            self.sized_at = self.body.len();
            self.body.extend_from_slice([0u8; 2].as_slice());
            self.block = 0;
            self.key = Some(*key);
        }
        push_number(&mut self.body, block - self.block);
        self.block = block;
        self.body.push(value.len() as u8);
        self.body.extend_from_slice(value);
        let size = self.body.len() - self.sized_at - 2;
        self.body[self.sized_at] = size as u8;
        self.body[self.sized_at + 1] = (size >> 8) as u8;
    }
}

#[derive(Clone, Copy)]
pub struct Spot {
    pub key: Key,
    pub block: u64,
    pub from: usize,
    pub to: usize,
}

#[derive(Clone, Copy)]
pub struct Walk {
    at: usize,
    end: usize,
    key: Option<Key>,
    block: u64,
}

impl Walk {
    pub fn new() -> Walk {
        Walk { at: 0, end: 0, key: None, block: 0 }
    }

    fn group(&mut self, bytes: &[u8]) -> Result<Option<Key>, Error> {
        let mut at = self.end;
        if at == bytes.len() {
            return Ok(None);
        }
        let mark = bytes[at];
        at += 1;
        let trie: Word = if mark == NEXT_TRIE {
            if bytes.len() - at < 32 {
                return Err(Error::Damaged);
            }
            at += 32;
            word32(&bytes[at - 32..at])
        } else {
            match &self.key {
                Some(key) if mark == SAME_TRIE => key.trie,
                _ => return Err(Error::Damaged),
            }
        };
        if bytes.len() - at < 34 {
            return Err(Error::Damaged);
        }
        let key = Key { trie, path: word32(&bytes[at..at + 32]) };
        let size = bytes[at + 32] as usize | (bytes[at + 33] as usize) << 8;
        at += 34;
        if size == 0 || bytes.len() - at < size {
            return Err(Error::Damaged);
        }
        if let Some(earlier) = &self.key {
            if earlier.order(&key) != Ordering::Less || (mark == NEXT_TRIE && earlier.trie == key.trie) {
                return Err(Error::Damaged);
            }
        }
        self.at = at;
        self.end = at + size;
        self.block = 0;
        self.key = Some(key);
        Ok(Some(key))
    }

    fn item(&mut self, bytes: &[u8]) -> Result<Option<(u64, usize, usize)>, Error> {
        if self.at == self.end {
            return Ok(None);
        }
        let mut gap = 0u64;
        let mut shift = 0u32;
        loop {
            if self.at == self.end || shift > 56 {
                return Err(Error::Damaged);
            }
            let byte = bytes[self.at];
            self.at += 1;
            gap |= ((byte & 127) as u64) << shift;
            if byte < 128 {
                if byte == 0 {
                    return Err(Error::Damaged);
                }
                break;
            }
            shift += 7;
        }
        if self.at == self.end {
            return Err(Error::Damaged);
        }
        let len = bytes[self.at] as usize;
        let from = self.at + 1;
        if self.end - from < len {
            return Err(Error::Damaged);
        }
        self.at = from + len;
        self.block = match self.block.checked_add(gap) {
            Some(block) => block,
            None => return Err(Error::Damaged),
        };
        Ok(Some((self.block, from, from + len)))
    }

    pub fn next(&mut self, bytes: &[u8]) -> Result<Option<Spot>, Error> {
        if self.at == self.end && self.group(bytes)?.is_none() {
            return Ok(None);
        }
        match (self.item(bytes)?, &self.key) {
            (Some((block, from, to)), Some(key)) => Ok(Some(Spot { key: *key, block, from, to })),
            _ => Err(Error::Damaged),
        }
    }
}

pub fn starts_with(bytes: &[u8], key: &Key) -> bool {
    let mut walk = Walk::new();
    match walk.group(bytes) {
        Ok(Some(first)) => first == *key,
        _ => false,
    }
}

pub enum Look {
    Found(usize, usize),
    Nothing,
    MayGoOn,
}

pub fn search(bytes: &[u8], key: &Key, after: u64, upto: u64) -> Result<Look, Error> {
    let mut walk = Walk::new();
    while let Some(here) = walk.group(bytes)? {
        match here.order(key) {
            Ordering::Less => {}
            Ordering::Greater => return Ok(Look::Nothing),
            Ordering::Equal => {
                while let Some((block, from, to)) = walk.item(bytes)? {
                    if block > after {
                        return Ok(if block <= upto { Look::Found(from, to) } else { Look::Nothing });
                    }
                }
                if walk.end < bytes.len() {
                    return Ok(Look::Nothing);
                }
            }
        }
    }
    Ok(Look::MayGoOn)
}

pub struct Swept {
    pub last: Option<Key>,
    pub settled: bool,
    pub over: bool,
}

pub fn sweep<F: FnMut(&Word, &[u8]) -> bool>(bytes: &[u8], low: &Key, high: &Key, done: Option<&Key>, after: u64, upto: u64, mut found: F) -> Result<Swept, Error> {
    let mut walk = Walk::new();
    let mut swept = Swept { last: None, settled: false, over: false };
    while let Some(here) = walk.group(bytes)? {
        if here.order(high) == Ordering::Greater {
            swept.over = true;
            return Ok(swept);
        }
        swept.last = Some(here);
        swept.settled = here.order(low) == Ordering::Less || done.is_some_and(|done| *done == here);
        while !swept.settled {
            let Some((block, from, to)) = walk.item(bytes)? else { break };
            if block > after {
                swept.settled = true;
                if block <= upto && !found(&here.path, &bytes[from..to]) {
                    swept.over = true;
                    return Ok(swept);
                }
            }
        }
    }
    Ok(swept)
}

pub fn check_chunk(bytes: &[u8]) -> Option<u64> {
    let mut walk = Walk::new();
    let mut pen = Pen::new();
    let mut count = 0;
    let mut last = Key { trie: ACCOUNTS, path: ACCOUNTS };
    while let Ok(Some(spot)) = walk.next(bytes) {
        let value = &bytes[spot.from..spot.to];
        match search(bytes, &spot.key, spot.block - 1, spot.block) {
            Ok(Look::Found(from, to)) => assert!(from == spot.from && to == spot.to),
            Ok(_) => panic!("an entry the search does not find"),
            Err(_) => return None,
        }
        let mut seen = 0;
        let swept = sweep(bytes, &spot.key, &spot.key, None, spot.block - 1, spot.block, |path, found| {
            assert!(*path == spot.key.path && found == value);
            seen += 1;
            true
        });
        if swept.is_err() {
            return None;
        }
        assert!(seen == 1);
        pen.put(&spot.key, spot.block, value);
        last = spot.key;
        count += 1;
    }
    if pen.body.len() != bytes.len() {
        return None;
    }
    assert!(pen.body.as_slice() == bytes);
    assert!(count == 0 || matches!(search(bytes, &last, u64::MAX, u64::MAX), Ok(Look::MayGoOn)));
    Some(count)
}
