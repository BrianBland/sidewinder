use seglog::bytes::sum;
use seglog::{Error, Key, Log, Segment, Tag, MARK};

use crate::ledger::BlockRow;
use crate::record::Receipt;
use crate::table::print_of;

const ADDRESS: u64 = 0xbc31_a2dd_6f46_bfb5;
const TOPIC: u64 = 0x9320_87f4_cad3_52f1;

#[derive(Debug)]
pub enum SearchError {
    Storage(Error),
    Limit,
}

impl From<Error> for SearchError {
    fn from(error: Error) -> SearchError {
        SearchError::Storage(error)
    }
}

pub struct Work {
    left: u64,
}

impl Work {
    pub fn new(limit: u64) -> Work {
        Work { left: limit }
    }

    pub fn spend(&mut self, bytes: u64) -> Result<(), SearchError> {
        self.left = self.left.checked_sub(bytes).ok_or(SearchError::Limit)?;
        Ok(())
    }
}

pub fn address_tag(address: &[u8; 20]) -> u64 {
    sum(ADDRESS, address.as_slice())
}

pub fn topic_tag(position: usize, topic: &[u8; 32]) -> u64 {
    sum(TOPIC ^ position as u64, topic.as_slice())
}

pub fn tags_of(receipts: &[Receipt]) -> Vec<u64> {
    let mut tags = Vec::new();
    for receipt in receipts {
        for log in receipt.logs.iter() {
            tags.push(address_tag(&log.address));
            let topics = log.topics.get(..log.topic_count).unwrap_or(log.topics.as_slice());
            for (position, topic) in topics.iter().enumerate() {
                tags.push(topic_tag(position, topic));
            }
        }
    }
    tags.sort_unstable();
    tags.dedup();
    tags
}

fn rows_of(log: &Log<BlockRow>, segment: &Segment<BlockRow>, tag: u64, first: u32, last: u32) -> Result<Vec<u32>, Error> {
    if let Some(dense) = &segment.dense {
        return dense.index.posts.rows(&log.dense_file(segment.seq)?, dense.seed, print_of(tag));
    }
    let tag = Tag { high: tag, low: 0 };
    let keys = log.keys_between(segment, Key { tag, row: first, place: 0 }, &Key { tag, row: last, place: MARK })?;
    Ok(keys.iter().filter(|key| key.place == MARK).map(|key| key.row).collect())
}

pub fn candidates(log: &Log<BlockRow>, segment: &Segment<BlockRow>, from: u64, to: u64, groups: &[Vec<u64>]) -> Result<Vec<u64>, Error> {
    let first = from.saturating_sub(segment.first);
    let last = to.min(segment.end.saturating_sub(1)).saturating_sub(segment.first);
    let mut marks = Vec::new();
    marks.resize(last.saturating_sub(first).saturating_add(1) as usize, 0u8);
    let mut required = 0u8;
    for tags in groups {
        let mut matched = false;
        for tag in tags.iter() {
            for row in rows_of(log, segment, *tag, first as u32, last as u32)? {
                let mark = (row as u64).checked_sub(first).and_then(|at| marks.get_mut(at as usize));
                if let Some(mark) = mark.filter(|mark| **mark == required) {
                    *mark = mark.saturating_add(1);
                    matched = true;
                }
            }
        }
        if !matched {
            return Ok(Vec::new());
        }
        required = required.saturating_add(1);
    }
    let some = marks.iter().enumerate().filter(|(_, mark)| **mark == required);
    Ok(some.map(|(at, _)| segment.first.saturating_add(first).saturating_add(at as u64)).collect())
}
