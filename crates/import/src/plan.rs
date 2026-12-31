use coil::page::{KIND_ACCOUNT, KIND_SMALL};
use coil::segment::{self, Segment};
use coil::store::{FILL_TARGET, SMALL_FILL_TARGET, global_size, ideal_size, room_for};

pub const SLOT_MEAN_BYTES: u64 = 49;

pub fn extent_size(slots: u64) -> u8 {
    ideal_size(slots * SLOT_MEAN_BYTES)
}

pub fn pages_size(bits: u8) -> u8 {
    segment::fitting(1u64 << bits)
}

fn least_size(shard_bits: u8) -> u8 {
    if shard_bits == 0 { 0 } else { 15 + 8 * (shard_bits - 1) }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Plan {
    pub account_size: u8,
    pub small_size: u8,
    pub shard_bits: u8,
}

impl Plan {
    pub fn new(account_size: u8, small_size: u8, shard_bits: u8) -> Option<Plan> {
        let shards = shard_bits as u32;
        if account_size > segment::LARGEST || small_size > segment::LARGEST || shards > segment::depth(account_size) || shards > segment::depth(small_size) {
            return None;
        }
        Some(Plan { account_size, small_size, shard_bits })
    }

    pub fn sized(account_bytes: u64, small_bytes: u64, shard_bits: u8) -> Plan {
        let least = least_size(shard_bits);
        Plan { account_size: global_size(account_bytes, FILL_TARGET, least), small_size: global_size(small_bytes, SMALL_FILL_TARGET, least), shard_bits }
    }

    pub fn accounts(&self) -> Segment {
        Segment::within(1, self.account_size, room_for(self.account_size, 2), KIND_ACCOUNT)
    }

    pub fn small(&self) -> Segment {
        Segment::within(1 + (1u64 << self.accounts().room), self.small_size, room_for(self.small_size, 2), KIND_SMALL)
    }

    pub fn dynamic_base(&self) -> u64 {
        let small = self.small();
        small.base + (1u64 << small.room)
    }

    pub fn shard_count(&self) -> u64 {
        1u64 << self.shard_bits
    }

    pub fn shard_of(&self, key: &[u8; 32]) -> u64 {
        if self.shard_bits == 0 { 0 } else { segment::head(key) >> (64 - self.shard_bits as u32) }
    }

    pub fn shard_start(&self, shard: u64) -> [u8; 32] {
        if self.shard_bits == 0 {
            return [0u8; 32];
        }
        let [b0, b1, b2, b3, b4, b5, b6, b7] = (shard << (64 - self.shard_bits as u32)).to_be_bytes();
        [b0, b1, b2, b3, b4, b5, b6, b7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }

    fn range(&self, size: u8, shard: u64) -> (u64, u64) {
        let first = segment::bucket_of(size, &self.shard_start(shard));
        let end = if shard + 1 >= self.shard_count() { segment::pages(size) } else { segment::bucket_of(size, &self.shard_start(shard + 1)) };
        (first, end)
    }

    pub fn account_range(&self, shard: u64) -> (u64, u64) {
        self.range(self.account_size, shard)
    }

    pub fn small_range(&self, shard: u64) -> (u64, u64) {
        self.range(self.small_size, shard)
    }
}
