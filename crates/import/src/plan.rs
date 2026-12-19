use coil::page::{KIND_ACCOUNT, KIND_SMALL};
use coil::segment::Segment;
use coil::store::{EXTENT_TARGET_SLOTS, GLOBAL_TARGET_BYTES, MAX_BITS};

pub fn bits_for_bytes(bytes: u64) -> u8 {
    let mut bits = 0u8;
    while bits < MAX_BITS && bytes > GLOBAL_TARGET_BYTES << bits {
        bits += 1;
    }
    bits
}

pub fn extent_bits(count: u64) -> u8 {
    let mut bits = 0u8;
    while bits < MAX_BITS && count > EXTENT_TARGET_SLOTS << bits {
        bits += 1;
    }
    bits
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Plan {
    pub account_bits: u8,
    pub small_bits: u8,
    pub shard_bits: u8,
}

impl Plan {
    pub fn new(account_bits: u8, small_bits: u8, shard_bits: u8) -> Option<Plan> {
        if account_bits > MAX_BITS || small_bits > MAX_BITS || shard_bits > account_bits || shard_bits > small_bits {
            return None;
        }
        Some(Plan { account_bits, small_bits, shard_bits })
    }

    pub fn sized(account_bytes: u64, small_bytes: u64, shard_bits: u8) -> Plan {
        let mut account_bits = bits_for_bytes(account_bytes);
        let mut small_bits = bits_for_bytes(small_bytes);
        if account_bits < shard_bits {
            account_bits = shard_bits;
        }
        if small_bits < shard_bits {
            small_bits = shard_bits;
        }
        Plan { account_bits, small_bits, shard_bits }
    }

    pub fn accounts(&self) -> Segment {
        Segment { base: 1, bits: self.account_bits, kind: KIND_ACCOUNT }
    }

    pub fn small(&self) -> Segment {
        Segment { base: 1 + (1u64 << self.account_bits), bits: self.small_bits, kind: KIND_SMALL }
    }

    pub fn dynamic_base(&self) -> u64 {
        1 + (1u64 << self.account_bits) + (1u64 << self.small_bits)
    }

    pub fn shard_count(&self) -> u64 {
        1u64 << self.shard_bits
    }

    pub fn shard_of(&self, key: &[u8; 32]) -> u64 {
        Segment { base: 0, bits: self.shard_bits, kind: 0 }.bucket(key)
    }

    pub fn shard_start(&self, shard: u64) -> [u8; 32] {
        let mut key = [0u8; 32];
        if self.shard_bits > 0 {
            let head = (shard << (64 - self.shard_bits as u32)).to_be_bytes();
            key[0..8].copy_from_slice(head.as_slice());
        }
        key
    }

    pub fn account_range(&self, shard: u64) -> (u64, u64) {
        let shift = (self.account_bits - self.shard_bits) as u32;
        (shard << shift, (shard + 1) << shift)
    }

    pub fn small_range(&self, shard: u64) -> (u64, u64) {
        let shift = (self.small_bits - self.shard_bits) as u32;
        (shard << shift, (shard + 1) << shift)
    }
}
