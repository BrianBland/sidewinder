use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

const SHARDS: usize = 64;
const SHARD_ENTRIES: usize = 512;

struct Entry {
    gas_used: u64,
    output: Vec<u8>,
}

struct Shard {
    entries: HashMap<(u16, u8), HashMap<Vec<u8>, Entry>>,
    count: usize,
}

static SHARDED: OnceLock<Vec<Mutex<Shard>>> = OnceLock::new();
static ENABLED: AtomicBool = AtomicBool::new(false);
static HITS: AtomicU64 = AtomicU64::new(0);
static STORES: AtomicU64 = AtomicU64::new(0);

fn shards() -> &'static [Mutex<Shard>] {
    SHARDED.get_or_init(|| (0..SHARDS).map(|_| Mutex::new(Shard { entries: HashMap::new(), count: 0 })).collect())
}

fn shard_of(index: u16, input: &[u8]) -> usize {
    let mut mixed = (index as u64) ^ ((input.len() as u64) << 16);
    let mut at = 0usize;
    while at < input.len() && at < 64 {
        mixed = (mixed ^ input[at] as u64).wrapping_mul(0x0100_0000_01b3);
        at += 1;
    }
    (mixed ^ (mixed >> 29)) as usize % SHARDS
}

pub fn enable() {
    ENABLED.store(true, Ordering::Release);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Acquire)
}

pub fn hits() -> u64 {
    HITS.load(Ordering::Relaxed)
}

pub fn stores() -> u64 {
    STORES.load(Ordering::Relaxed)
}

pub fn lookup(index: u16, epoch: u8, input: &[u8], gas_limit: u64) -> Option<(u64, Vec<u8>)> {
    let shard = match shards()[shard_of(index, input)].lock() {
        Ok(shard) => shard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let entry = shard.entries.get(&(index, epoch))?.get(input)?;
    if entry.gas_used > gas_limit {
        return None;
    }
    HITS.fetch_add(1, Ordering::Relaxed);
    Some((entry.gas_used, entry.output.clone()))
}

pub fn store(index: u16, epoch: u8, input: &[u8], gas_used: u64, output: &[u8]) {
    let mut shard = match shards()[shard_of(index, input)].lock() {
        Ok(shard) => shard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if shard.count >= SHARD_ENTRIES {
        shard.entries.clear();
        shard.count = 0;
    }
    let mut key: Vec<u8> = Vec::with_capacity(input.len());
    key.extend_from_slice(input);
    let mut value: Vec<u8> = Vec::with_capacity(output.len());
    value.extend_from_slice(output);
    let fresh = shard.entries.entry((index, epoch)).or_insert_with(HashMap::new).insert(key, Entry { gas_used, output: value }).is_none();
    if fresh {
        shard.count += 1;
        STORES.fetch_add(1, Ordering::Relaxed);
    }
}
