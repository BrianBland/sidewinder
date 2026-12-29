use crate::bytes::sum;
use crate::error::Error;
use crate::record::Receipt;

pub const PER_PAGE: u64 = 511;
pub const GROUP: u64 = 16;
const ROW_BITS: u32 = 20;
const ROW_MASK: u64 = 1_048_575;
const TAG_MASK: u64 = 8_796_093_022_207;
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
    sum(ADDRESS, address.as_slice()) & TAG_MASK
}

pub fn topic_tag(position: usize, topic: &[u8; 32]) -> u64 {
    sum(TOPIC ^ position as u64, topic.as_slice()) & TAG_MASK
}

pub fn tags_of(receipts: &[Receipt]) -> Vec<u64> {
    let mut tags = Vec::new();
    for receipt in receipts {
        for log in receipt.logs.iter() {
            tags.push(address_tag(&log.address));
            let topics = log.topics.get(..log.topic_count).unwrap_or(log.topics.as_slice());
            let mut position = 0usize;
            for topic in topics {
                tags.push(topic_tag(position, topic));
                position = position.saturating_add(1);
            }
        }
    }
    tags.sort_unstable();
    tags.dedup();
    tags
}

pub fn post(tag: u64, group: u64) -> u64 {
    (tag & TAG_MASK) << ROW_BITS | (group & ROW_MASK)
}

pub fn group(post: u64) -> u64 {
    post & ROW_MASK
}

pub fn pages(entries: u64) -> u64 {
    let mut left = entries;
    let mut total: u64 = 0;
    while left > 0 {
        let count = left.div_ceil(PER_PAGE);
        total = total.saturating_add(count);
        if count <= 1 {
            break;
        }
        left = count;
    }
    total
}

pub fn contains(tags: &[u64], wanted: u64) -> bool {
    let mut low = 0usize;
    let mut high = tags.len();
    while low < high {
        let mid = low + (high - low) / 2;
        match tags.get(mid) {
            Some(tag) if *tag < wanted => low = mid.saturating_add(1),
            Some(tag) if *tag == wanted => return true,
            _ => high = mid,
        }
    }
    false
}
