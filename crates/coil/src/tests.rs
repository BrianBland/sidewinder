use crate::changes::ChangeSet;
use crate::codec::{
    ACCOUNT_MAX, AccountValue, EMPTY_CODE_HASH, EMPTY_STORAGE_ROOT, ENTRY_MAX, Home, INLINE_MAX, PAGE_SIZE, checksum, decode_account, decode_word, encode_account,
    encode_entry, encode_word, inline_blob, put_u64,
};
use crate::extents::{Extents, Maps, WINDOW};
use crate::frontier::{Frontier, TAG_HASH};
use crate::hot::HotAccount;
use crate::io::{CORRUPT_BASE, Error};
use crate::loan::Leaves;
use crate::merger::Merger;
use crate::page;
use crate::pool::{Frames, Kind};
use crate::record;
use crate::roster::ACCOUNTS;
use crate::store::{BlockInfo, Config, FAULT_COMMITTED, FAULT_NONE, FAULT_PAGES, FAULT_RECORD, FAULT_STALE, FAULT_UNSYNCED, FAULTS, Store};
use crate::view::{Answer, Cursor, Miss};
use crate::wal;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use sysraw::PageBacking;
use sys::numbers::{AT_FDCWD, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR};
use u256::U256;

const ZERO: [u8; 32] = [0u8; 32];
const LAST: [u8; 32] = [0xffu8; 32];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.next().to_le_bytes());
            i += 1;
        }
        out
    }

    fn word(&mut self) -> U256 {
        let len = 1 + self.below(32) as usize;
        let mut bytes = self.bytes32();
        if bytes[32 - len] == 0 {
            bytes[32 - len] = 1;
        }
        U256::from_be_slice(&bytes[32 - len..32])
    }
}

fn fresh_prefix() -> Vec<u8> {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1 << 20);
    prefix(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

static TAGS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

fn prefix(tag: u32) -> Vec<u8> {
    let mut tags = TAGS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    assert!(!tags.contains(&tag), "two tests write to the files of tag {tag}");
    tags.push(tag);
    format!("/tmp/coil-test-{}-{}", sys::thread::getpid(), tag).into_bytes()
}

fn remove_files(prefix: &[u8]) {
    for suffix in [".pages", ".tab0", ".tab1", ".gen0", ".gen1", ".meta", ".code", ".frontier", ".base", ".cidx", ".values"] {
        let name = crate::io::path(prefix, suffix.as_bytes());
        let _ = sys::file::unlinkat(AT_FDCWD, name.as_slice(), 0);
    }
    let mut seq = 1u64;
    while seq < 4096 {
        wal::remove_segment(prefix, seq);
        seq += 1;
    }
}

fn bare_table(fd: i32) -> Arc<crate::map::Shared> {
    let mut free = pagemap::free::FreeMap::new();
    free.extend(1);
    Arc::new(crate::map::Shared::new(crate::map::Live::new().unwrap(), free, Vec::new(), fd, -1))
}

const NO_FILTERS: usize = crate::roster::MOST_LEAVES + 1;

fn small_config() -> Config {
    let mut config = Config::new();
    config.pool_pages = 160;
    config.ring_entries = 32;
    config.backing = PageBacking::Base;
    config.group_pages = 4;
    config.filter_pages = 2;
    config.hot_account_sets = 16;
    config.hot_slot_sets = 16;
    config.undo_blocks = 8;
    config.wal_segment_bytes = 48 << 10;
    config.checkpoint_dirty_pages = 0;
    config.checkpoint_blocks = 0;
    config
}

fn roomy(config: Config) -> Config {
    Config { pool_pages: 4096, ..config }
}

fn cold(mut store: Store, prefix: &[u8], config: Config) -> Store {
    store.checkpoint().unwrap();
    drop(store);
    Store::open(prefix, config).unwrap()
}

#[derive(Clone)]
struct Model {
    accounts: BTreeMap<[u8; 32], AccountValue>,
    slots: BTreeMap<([u8; 32], [u8; 32]), U256>,
}

struct Universe {
    accounts: Vec<[u8; 32]>,
    slot_counts: Vec<u64>,
    burst: Vec<u64>,
}

const CROWDED: usize = 44;
const HEAVY: usize = 5;
const MEDIUM: usize = 14;

fn universe(seed: u64, total: usize) -> Universe {
    let mut rng = Rng(seed);
    let mut out = Universe { accounts: Vec::new(), slot_counts: Vec::new(), burst: Vec::new() };
    let mut index = 0usize;
    while index < total {
        let mut key = rng.bytes32();
        if index < CROWDED {
            key[0] = 0xab;
            key[1] = 0xcd;
            key[2] = 0xef;
        }
        out.accounts.push(key);
        if index >= CROWDED && index < CROWDED + HEAVY {
            out.slot_counts.push(520);
            out.burst.push(70);
        } else if index >= CROWDED + HEAVY && index < CROWDED + HEAVY + MEDIUM {
            out.slot_counts.push(90);
            out.burst.push(24);
        } else {
            out.slot_counts.push(5);
            out.burst.push(3);
        }
        index += 1;
    }
    out
}

fn slot_key(account: usize, slot: u64) -> [u8; 32] {
    let mut rng = Rng(0x5107_0000_0000_0000 ^ ((account as u64) << 24) ^ slot);
    let mut key = rng.bytes32();
    if account == CROWDED && slot % 2 == 0 {
        key[0] = 0x77;
        key[1] = 0x11;
    }
    key
}

fn random_account(rng: &mut Rng, rich: bool) -> AccountValue {
    let mut value = AccountValue::empty();
    value.nonce = if rng.below(4) == 0 { 0 } else { rng.next() >> rng.below(64) as u32 };
    value.balance = if rng.below(5) == 0 { U256::ZERO } else { rng.word() };
    if rich || rng.below(3) == 0 {
        value.code_hash = rng.bytes32();
    }
    if rich || rng.below(2) == 0 {
        value.storage_root = rng.bytes32();
    }
    value
}

fn build_block(rng: &mut Rng, model: &mut Model, universe: &Universe, changes: &mut ChangeSet, zero_percent: u64) {
    let operations = 3 + rng.below(14);
    build_changes(rng, model, universe, changes, zero_percent, operations);
}

fn build_changes(rng: &mut Rng, model: &mut Model, universe: &Universe, changes: &mut ChangeSet, zero_percent: u64, operations: u64) {
    changes.clear();
    let mut touched: BTreeSet<usize> = BTreeSet::new();
    let mut operation = 0;
    while operation < operations {
        operation += 1;
        let index = if rng.below(4) == 0 {
            CROWDED + rng.below((HEAVY + MEDIUM) as u64) as usize
        } else {
            rng.below(universe.accounts.len() as u64) as usize
        };
        let key = universe.accounts[index];
        let roll = rng.below(100);
        if roll < 6 {
            if !touched.contains(&index) {
                touched.insert(index);
                changes.delete_account_hashed(&key);
                model.accounts.remove(&key);
                let doomed: Vec<([u8; 32], [u8; 32])> = model.slots.range((key, ZERO)..=(key, LAST)).map(|entry| *entry.0).collect();
                for slot in doomed {
                    model.slots.remove(&slot);
                }
            }
            continue;
        }
        if touched.contains(&index) && !model.accounts.contains_key(&key) {
            continue;
        }
        touched.insert(index);
        let value = random_account(rng, index < CROWDED);
        changes.set_account_hashed(&key, &value);
        model.accounts.insert(key, value);
        let writes = rng.below(universe.burst[index] + 1);
        let mut write = 0;
        while write < writes {
            write += 1;
            let slot = slot_key(index, rng.below(universe.slot_counts[index]));
            let value = if rng.below(100) < zero_percent { U256::ZERO } else { rng.word() };
            changes.set_slot_hashed(&key, &slot, value);
            if value.is_zero() {
                model.slots.remove(&(key, slot));
            } else {
                model.slots.insert((key, slot), value);
            }
        }
    }
}

fn block_info(number: u64) -> BlockInfo {
    let mut rng = Rng(number ^ 0xb10c);
    let mut parent = Rng((number.wrapping_sub(1)) ^ 0xb10c);
    BlockInfo { number, hash: rng.bytes32(), parent_hash: parent.bytes32() }
}

fn ask_range(store: &mut Store, owner: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> usize {
    let gaps = store.range_gaps(owner, start, end, limit).unwrap();
    store.ask(gaps.as_slice()).unwrap();
    gaps.len()
}

fn landed<T>(store: &mut Store, look: impl Fn(&mut Store) -> Result<Option<T>, Error>) -> T {
    loop {
        if let Some(value) = look(store).unwrap() {
            return value;
        }
        store.prefetch_poll(true).unwrap();
    }
}

fn all_accounts(store: &mut Store, keys: &[[u8; 32]]) -> Vec<Option<AccountValue>> {
    store.bring_each(keys.len(), &mut |reader, index| reader.account(&keys[index]).map(|_| ())).unwrap();
    keys.iter().map(|key| store.account_hashed(key).unwrap()).collect()
}

fn all_slots(store: &mut Store, pairs: &[([u8; 32], [u8; 32])]) -> Vec<U256> {
    store.bring_each(pairs.len(), &mut |reader, index| reader.slot_hashed(&pairs[index].0, &pairs[index].1).map(|_| ())).unwrap();
    pairs.iter().map(|(account, slot)| store.storage_hashed(account, slot).unwrap()).collect()
}

fn saved_account(reader: &crate::Snapshot, state: &crate::CheckpointState, address: &[u8; 20]) -> Result<Option<AccountValue>, Error> {
    reader.account_hashed(state, &keccak::keccak256_20(address))
}

fn saved_slot(reader: &crate::Snapshot, state: &crate::CheckpointState, address: &[u8; 20], slot: &[u8; 32]) -> Result<U256, Error> {
    reader.slot_hashed(state, &keccak::keccak256_20(address), &keccak::keccak256_32(slot))
}

fn bring_missed(store: &mut Store, miss: Miss) {
    store.bring(&[miss.pages().expect("corrupt view read").page]).unwrap();
}

fn read_slots(store: &mut Store, key: &[u8; 32], low: &[u8; 32], high: Option<&[u8; 32]>) -> (Vec<([u8; 32], U256)>, u64) {
    let mut needs = 0u64;
    loop {
        let mut slots: Vec<([u8; 32], U256)> = Vec::new();
        let outcome = store.reader().scan_storage(key, &mut Cursor::new(low), high, |slot, value| {
            slots.push((*slot, value));
            true
        });
        match outcome {
            Ok(()) => return (slots, needs),
            Err(miss) => {
                needs += 1;
                bring_missed(store, miss);
            }
        }
    }
}

fn view_accounts(store: &mut Store, low: &[u8; 32], high: Option<&[u8; 32]>) -> Vec<([u8; 32], AccountValue)> {
    loop {
        let mut accounts: Vec<([u8; 32], AccountValue)> = Vec::new();
        let outcome = store.reader().scan_accounts(&mut Cursor::new(low), high, |key, value| {
            accounts.push((*key, *value));
            true
        });
        match outcome {
            Ok(()) => return accounts,
            Err(miss) => bring_missed(store, miss),
        }
    }
}

fn read_account(store: &mut Store, key: &[u8; 32]) -> Option<AccountValue> {
    loop {
        match store.reader().account(key) {
            Ok(found) => return found.map(|(value, _)| value),
            Err(miss) => bring_missed(store, miss),
        }
    }
}

fn check(store: &mut Store, model: &Model, universe: &Universe, rng: &mut Rng) {
    let mut seen: Vec<([u8; 32], AccountValue)> = Vec::new();
    store
        .scan_accounts(&ZERO, None, &mut |key, value| {
            seen.push((*key, *value));
            true
        })
        .unwrap();
    let expected: Vec<([u8; 32], AccountValue)> = model.accounts.iter().map(|entry| (*entry.0, *entry.1)).collect();
    assert_eq!(seen.len(), expected.len());
    assert!(seen == expected);
    assert!(view_accounts(store, &ZERO, None) == expected);
    let low = rng.bytes32();
    let high = rng.bytes32();
    let (low, high) = if low <= high { (low, high) } else { (high, low) };
    let ranged: Vec<([u8; 32], AccountValue)> = model.accounts.range(low..high).map(|entry| (*entry.0, *entry.1)).collect();
    assert!(view_accounts(store, &low, Some(&high)) == ranged);
    for key in universe.accounts.iter() {
        assert_eq!(store.account_hashed(key).unwrap(), model.accounts.get(key).copied());
        let mut slots: Vec<([u8; 32], U256)> = Vec::new();
        store
            .scan_storage(key, &ZERO, None, &mut |slot, value| {
                slots.push((*slot, value));
                true
            })
            .unwrap();
        let wanted: Vec<([u8; 32], U256)> =
            model.slots.range((*key, ZERO)..=(*key, LAST)).map(|entry| ((entry.0).1, *entry.1)).collect();
        assert!(slots == wanted);
        assert!(read_slots(store, key, &ZERO, None).0 == wanted);
        assert_eq!(read_account(store, key), model.accounts.get(key).copied());
    }
    let mut probes = 0;
    while probes < 300 {
        probes += 1;
        let index = rng.below(universe.accounts.len() as u64) as usize;
        let key = universe.accounts[index];
        let slot = slot_key(index, rng.below(universe.slot_counts[index]));
        let wanted = model.slots.get(&(key, slot)).copied().unwrap_or(U256::ZERO);
        assert_eq!(store.storage_hashed(&key, &slot).unwrap(), wanted);
    }
    let mut ranges = 0;
    while ranges < 6 {
        ranges += 1;
        let mut low = rng.bytes32();
        let mut high = rng.bytes32();
        if ranges % 2 == 0 {
            low = universe.accounts[rng.below(CROWDED as u64) as usize];
            high = universe.accounts[rng.below(CROWDED as u64) as usize];
        }
        if low > high {
            std::mem::swap(&mut low, &mut high);
        }
        let mut got: Vec<[u8; 32]> = Vec::new();
        store
            .scan_accounts(&low, Some(&high), &mut |key, _| {
                got.push(*key);
                true
            })
            .unwrap();
        let wanted: Vec<[u8; 32]> = model.accounts.range(low..high).map(|entry| *entry.0).collect();
        assert!(got == wanted);
        let heavy = universe.accounts[CROWDED];
        let mut slots: Vec<[u8; 32]> = Vec::new();
        store
            .scan_storage(&heavy, &low, Some(&high), &mut |slot, _| {
                slots.push(*slot);
                true
            })
            .unwrap();
        let wanted: Vec<[u8; 32]> = model.slots.range((heavy, low)..(heavy, high)).map(|entry| (entry.0).1).collect();
        assert!(slots == wanted);
        let viewed: Vec<[u8; 32]> = read_slots(store, &heavy, &low, Some(&high)).0.iter().map(|entry| entry.0).collect();
        assert!(viewed == wanted);
    }
}

fn empty_model() -> Model {
    Model { accounts: BTreeMap::new(), slots: BTreeMap::new() }
}

#[test]
fn empty_hashes_match_keccak() {
    assert_eq!(EMPTY_CODE_HASH, keccak::keccak256(&[]));
    assert_eq!(EMPTY_STORAGE_ROOT, keccak::keccak256(&[0x80]));
}

#[test]
fn account_encoding_round_trips_and_rejects_truncation() {
    let mut rng = Rng(11);
    let mut round = 0;
    while round < 2000 {
        round += 1;
        let mut value = random_account(&mut rng, round % 7 == 0);
        if round % 11 == 0 {
            value.nonce = 0xffff_ffff_ffff_ffff;
            value.balance = U256::MAX;
        }
        let home = match round % 3 {
            0 => Home::Empty,
            1 => Home::Stored(1),
            _ => Home::Stored(rng.next() as u32 | 1),
        };
        let mut bytes = [0u8; ACCOUNT_MAX];
        let len = encode_account(&value, home, &mut bytes);
        assert_eq!(decode_account(&bytes[0..len]), Some((value, home)));
        assert!((0..len).all(|cut| decode_account(&bytes[0..cut]).is_none()));
        let word = rng.word();
        let mut trimmed = [0u8; 32];
        let word_len = encode_word(word, &mut trimmed);
        assert_eq!(word_len, 32 - (word.to_be_bytes().iter().position(|byte| *byte != 0).unwrap()));
        assert_eq!(decode_word(&trimmed[0..word_len]), Some(word));
    }
    assert!(decode_word(&[0u8, 1u8]).is_none());
    assert_eq!(decode_word(&[]), Some(U256::ZERO));
}

fn filled_page(rng: &mut Rng, id: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; PAGE_SIZE];
    page::init(bytes.as_mut_slice(), page::KIND_SLOT, 1, id);
    let mut index = 0;
    while index < 40 {
        let key = rng.bytes32();
        let (_, at) = page::search(bytes.as_slice(), &key[1..32]);
        assert!(page::insert(bytes.as_mut_slice(), at, &key[1..32], &[&[1], &key[0..index % 32]].concat()));
        index += 1;
    }
    bytes
}

#[test]
fn legacy_and_wide_sealed_pages_verify_and_catch_corruption() {
    let mut rng = Rng(11);
    let mut legacy = filled_page(&mut rng, 77);
    let sum = checksum(&legacy[0..32]) ^ checksum(&legacy[page::HEADER..PAGE_SIZE]).rotate_left(1);
    put_u64(legacy.as_mut_slice(), 32, sum);
    assert!(page::verify(legacy.as_slice(), 77));
    let mut wide = legacy.clone();
    page::seal(wide.as_mut_slice());
    assert!(page::verify(wide.as_slice(), 77));
    assert_eq!(page::kind(wide.as_slice()), page::KIND_SLOT);
    assert_ne!(page::stored_checksum(wide.as_slice()), sum);
    for image in [legacy, wide] {
        let mut position = 0;
        while position < PAGE_SIZE {
            if position < 32 || position >= 40 {
                let mut flipped = image.clone();
                flipped[position] ^= 1 << (position % 8);
                assert!(!page::verify(flipped.as_slice(), 77), "flip at {} went unnoticed", position);
            }
            position += 1;
        }
    }
}

#[test]
fn leaf_page_matches_ordered_map() {
    let mut rng = Rng(7);
    for skip in [0usize, 1, 3] {
        let mut bytes = vec![0u8; PAGE_SIZE];
        page::init(bytes.as_mut_slice(), page::KIND_SMALL, skip, 9);
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut step = 0;
        while step < 6000 {
            step += 1;
            let mut key = rng.bytes32();
            key[skip] = rng.below(3) as u8;
            key[skip + 1] = rng.below(24) as u8;
            let mut i = skip + 2;
            while i < 32 {
                key[i] = 5;
                i += 1;
            }
            let suffix = key[skip..32].to_vec();
            let (found, index) = page::search(bytes.as_slice(), suffix.as_slice());
            assert_eq!(found, model.contains_key(&suffix));
            for fraction in [0, rng.next(), u64::MAX] {
                assert_eq!(page::search_near(bytes.as_slice(), suffix.as_slice(), fraction), (found, index));
            }
            let roll = rng.below(10);
            if roll < 4 {
                if found {
                    page::remove(bytes.as_mut_slice(), index);
                    model.remove(&suffix);
                }
            } else {
                let len = if roll == 9 { rng.below(900) as usize } else { rng.below(90) as usize };
                let value: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                let stored = if found {
                    page::replace(bytes.as_mut_slice(), index, value.as_slice())
                } else {
                    page::insert(bytes.as_mut_slice(), index, suffix.as_slice(), value.as_slice())
                };
                let used: usize = model.iter().map(|entry| entry.0.len() + entry.1.len() + 2).sum();
                let freed = if found { model.get(&suffix).unwrap().len() + suffix.len() + 2 } else { 0 };
                assert_eq!(stored, used - freed + suffix.len() + value.len() + 2 <= page::CAPACITY);
                if stored {
                    model.insert(suffix, value);
                }
            }
            assert_eq!(page::count(bytes.as_slice()), model.len());
            if step % 97 == 0 {
                let mut position = 0;
                for entry in model.iter() {
                    assert!(page::key_at(bytes.as_slice(), position) == entry.0.as_slice());
                    assert!(page::value_at(bytes.as_slice(), position) == entry.1.as_slice());
                    position += 1;
                }
                page::seal(bytes.as_mut_slice());
                assert!(page::verify(bytes.as_slice(), 9));
                assert!(!page::verify(bytes.as_slice(), 10));
                let flip = page::HEADER + rng.below((PAGE_SIZE - page::HEADER) as u64) as usize;
                bytes[flip] ^= 0x40;
                assert!(!page::verify(bytes.as_slice(), 9));
                bytes[flip] ^= 0x40;
            }
        }
    }
}

fn add_stats(total: &mut [u64; 4], store: &Store) {
    let stats = store.stats();
    total[0] += stats.page_evens;
    total[1] += stats.page_splits;
    total[2] += stats.page_joins;
    total[3] += stats.page_evictions;
}

#[test]
fn random_blocks_match_model_across_checkpoints_and_reopen() {
    run_model(101, 1);
    run_model(9001, 11);
}

fn run_model(seed: u64, tag: u32) {
    let prefix = prefix(tag);
    remove_files(prefix.as_slice());
    let universe = universe(seed ^ 3, 700);
    let mut rng = Rng(seed);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut config = small_config();
    config.pool_pages = 64;
    config.checkpoint_dirty_pages = 24;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let blocks = 1200u64;
    let mut overlapped = 0u64;
    let mut number = 1u64;
    let mut most_groups = 0usize;
    let mut most_pages = 0u64;
    let mut totals = [0u64; 4];
    while number <= blocks {
        let zero_percent = if number <= 550 { 10 } else { 88 };
        build_block(&mut rng, &mut model, &universe, &mut changes, zero_percent);
        assert_eq!(store.commit(&block_info(number), &mut changes).unwrap(), number);
        if store.checkpointing() {
            overlapped += 1;
        }
        if number % 150 == 0 || number == 550 {
            check(&mut store, &model, &universe, &mut rng);
        }
        if number % 190 == 0 {
            add_stats(&mut totals, &store);
            drop(store);
            store = Store::open(prefix.as_slice(), config).unwrap();
            assert_eq!(store.lsn(), number);
            assert_eq!(store.head(), block_info(number));
        }
        most_groups = most_groups.max(store.roster().groups(ACCOUNTS).count());
        most_pages = most_pages.max(store.allocated_pages());
        number += 1;
    }
    add_stats(&mut totals, &store);
    assert!(overlapped > 20);
    assert!(most_groups >= 8, "{}", most_groups);
    assert!(most_pages > config.pool_pages as u64 * 5 / 4, "{}", most_pages);
    assert!(store.allocated_pages() * 4 < most_pages * 3);
    assert!(totals.iter().all(|total| *total > 5), "{:?}", totals);
    groups_hold(&mut store, &config);
    assert!(store.wal_position().0 > 2);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

fn truncate_segment(prefix: &[u8], seq: u64, len: u64) {
    let name = crate::io::path(prefix, wal::segment_name(seq).as_slice());
    let fd = sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
    sys::file::ftruncate(fd, len).unwrap();
    sys::file::close(fd).unwrap();
}

#[test]
fn crash_recovers_exactly_the_surviving_log_prefix() {
    run_crashes(202, 2);
    run_crashes(7002, 12);
}

fn live_blocks(applies: &[bool], capacity: usize) -> Vec<usize> {
    let mut stack: Vec<usize> = Vec::new();
    let mut lsn = 1usize;
    while lsn < applies.len() {
        if applies[lsn] {
            stack.push(lsn);
            if stack.len() > capacity {
                stack.remove(0);
            }
        } else {
            stack.pop();
        }
        lsn += 1;
    }
    stack
}

fn run_crashes(seed: u64, tag: u32) {
    let prefix = prefix(tag);
    remove_files(prefix.as_slice());
    let universe = universe(seed ^ 5, 260);
    let mut rng = Rng(seed);
    let mut snapshots: Vec<Model> = vec![empty_model()];
    let mut ends: Vec<(u64, u64)> = vec![(0, 0)];
    let mut applies: Vec<bool> = vec![true];
    let mut bases: Vec<usize> = vec![0];
    let mut heads: Vec<u64> = vec![0];
    let mut changes = ChangeSet::new();
    let mut config = small_config();
    config.wal_segment_bytes = 24 << 10;
    let mut round = 0;
    let mut partial = 0;
    let mut unwound = 0;
    while round < 24 {
        round += 1;
        let mut store = if round == 1 { Store::create(prefix.as_slice(), config) } else { Store::open(prefix.as_slice(), config) }.unwrap();
        let recovered = store.lsn() as usize;
        assert_eq!(recovered + 1, snapshots.len());
        let mut stack = live_blocks(applies.as_slice(), config.undo_blocks);
        assert_eq!(store.unwindable_blocks(), stack.len() as u64);
        assert_eq!(store.head().number, heads[recovered]);
        let mut model = snapshots[recovered].clone();
        check(&mut store, &model, &universe, &mut rng);
        let blocks = 3 + rng.below(12);
        let mut block = 0;
        while block < blocks {
            block += 1;
            if rng.below(6) == 0 && stack.len() > 0 {
                let undone = stack.pop().unwrap();
                assert_eq!(store.unwind().unwrap(), block_info(heads[undone]));
                model = snapshots[bases[undone]].clone();
                applies.push(false);
                bases.push(0);
                heads.push(heads[undone] - 1);
                unwound += 1;
            } else {
                let number = heads[heads.len() - 1] + 1;
                build_block(&mut rng, &mut model, &universe, &mut changes, 25);
                let lsn = store.commit(&block_info(number), &mut changes).unwrap();
                assert_eq!(lsn as usize, snapshots.len());
                stack.push(snapshots.len());
                if stack.len() > config.undo_blocks {
                    stack.remove(0);
                }
                applies.push(true);
                bases.push(snapshots.len() - 1);
                heads.push(number);
            }
            snapshots.push(model.clone());
            ends.push(store.wal_position());
            match rng.below(6) {
                0 => store.sync().unwrap(),
                1 => store.checkpoint().unwrap(),
                _ => {}
            }
        }
        let (last_seq, end) = store.wal_position();
        let (durable_seq, durable_offset) = store.durable_wal_position();
        drop(store);
        let floor = if durable_seq == last_seq { durable_offset } else { wal::SEGMENT_HEADER };
        let cut = floor + rng.below(end - floor + 1);
        truncate_segment(prefix.as_slice(), last_seq, cut);
        let mut survivors = snapshots.len() - 1;
        while survivors > 0 && ends[survivors].0 == last_seq && ends[survivors].1 > cut {
            survivors -= 1;
        }
        if survivors + 1 < snapshots.len() {
            partial += 1;
        }
        snapshots.truncate(survivors + 1);
        ends.truncate(survivors + 1);
        applies.truncate(survivors + 1);
        bases.truncate(survivors + 1);
        heads.truncate(survivors + 1);
    }
    assert!(partial >= 8 && unwound >= 8);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!(store.lsn() as usize + 1, snapshots.len());
    check(&mut store, &snapshots[snapshots.len() - 1], &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn checkpoints_overlap_commits_and_recover_from_every_fault() {
    run_faults(300, 0);
    run_faults(0xbac6, 4);
}

fn run_faults(seed: u64, beside: u64) {
    for (fault, older) in (FAULT_NONE..=FAULTS).flat_map(|fault| [(fault, false), (fault, true)]) {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let universe = universe(seed ^ 9, 150);
        let mut rng = Rng(seed + fault as u64);
        let mut model = empty_model();
        let mut config = small_config();
        config.pool_pages = 2048;
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        let mut number = 1u64;
        for blocks in [9, 9, 8] {
            commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, blocks);
            if number <= 19 {
                store.checkpoint().unwrap();
            }
        }
        assert!(store.dirty_pages() > 4);
        let reading = store.lull().read();
        store.checkpoint_background(fault).unwrap();
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, beside);
        assert!(store.checkpointing());
        drop(reading);
        if fault == FAULT_NONE {
            store.checkpoint_settle().unwrap();
            assert_eq!((store.generation().lsn, store.dirty_pages() > 0), (26, beside > 0));
            check(&mut store, &model, &universe, &mut rng);
        } else {
            assert_eq!(store.checkpoint_settle(), Err(Error::Injected));
            let mut changes = ChangeSet::new();
            build_block(&mut rng, &mut model.clone(), &universe, &mut changes, 20);
            assert_eq!(store.commit(&block_info(number), &mut changes), Err(Error::Poisoned));
        }
        drop(store);
        let mut store = Store::open(prefix.as_slice(), Config { older_generation: older, ..config }).unwrap();
        assert_eq!(store.lsn(), 26 + beside);
        let newest = if [FAULT_NONE, FAULT_STALE, FAULT_COMMITTED].contains(&fault) { 26 } else { 18 };
        let stale = fault == FAULT_STALE;
        let expected_checkpoint = if older && newest == 18 { 9 } else if older || stale { 18 } else { newest };
        assert_eq!(store.generation().lsn, expected_checkpoint, "fault {} older {}", fault, older);
        assert_eq!(store.fell_back(), older || stale, "fault {}", fault);
        assert_eq!(store.audit().twice, 0);
        check(&mut store, &model, &universe, &mut rng);
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 8);
        store = cold(store, prefix.as_slice(), config);
        check(&mut store, &model, &universe, &mut rng);
        drop(store);
        remove_files(prefix.as_slice());
    }
}

#[test]
fn unwind_restores_earlier_blocks_and_survives_restart() {
    let prefix = prefix(4);
    remove_files(prefix.as_slice());
    let universe = universe(13, 150);
    let mut rng = Rng(404);
    let mut model = empty_model();
    let mut snapshots: Vec<Model> = vec![model.clone()];
    let mut changes = ChangeSet::new();
    let mut config = small_config();
    config.undo_blocks = 6;
    config.wal_segment_bytes = 16 << 10;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let heavy = universe.accounts[CROWDED];
    let mut number = 1u64;
    while number <= 30 {
        if number == 28 {
            assert!(model.slots.range((heavy, ZERO)..=(heavy, LAST)).count() > 100);
            changes.clear();
            changes.delete_account_hashed(&heavy);
            model.accounts.remove(&heavy);
            let doomed: Vec<([u8; 32], [u8; 32])> = model.slots.range((heavy, ZERO)..=(heavy, LAST)).map(|entry| *entry.0).collect();
            for slot in doomed {
                model.slots.remove(&slot);
            }
        } else {
            build_block(&mut rng, &mut model, &universe, &mut changes, 15);
            let destroyed = changes.accounts.iter().any(|change| change.key == heavy && change.value.is_none());
            if number < 28 && !destroyed {
                let value = random_account(&mut rng, false);
                changes.set_account_hashed(&heavy, &value);
                model.accounts.insert(heavy, value);
                let mut extra = 0;
                while extra < 30 {
                    let slot = slot_key(CROWDED, 1000 + number * 64 + extra);
                    let word = rng.word();
                    changes.set_slot_hashed(&heavy, &slot, word);
                    model.slots.insert((heavy, slot), word);
                    extra += 1;
                }
            }
        }
        store.commit(&block_info(number), &mut changes).unwrap();
        snapshots.push(model.clone());
        if number % 9 == 0 {
            store.checkpoint().unwrap();
        }
        number += 1;
    }
    assert_eq!(store.unwindable_blocks(), 6);
    let mut undone = 0;
    while undone < 4 {
        assert_eq!(store.unwind().unwrap(), block_info(30 - undone));
        undone += 1;
        if undone == 2 {
            store.checkpoint().unwrap();
        }
    }
    assert_eq!(store.head().number, 26);
    assert_eq!(store.head().hash, block_info(26).hash);
    assert_eq!(store.lsn(), 34);
    check(&mut store, &snapshots[26], &universe, &mut rng);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!(store.lsn(), 34);
    assert_eq!(store.unwindable_blocks(), 2);
    check(&mut store, &snapshots[26], &universe, &mut rng);
    assert_eq!(store.unwind().unwrap(), block_info(26));
    assert_eq!(store.unwind().unwrap(), block_info(25));
    assert_eq!(store.unwind(), Err(Error::NothingToUnwind));
    check(&mut store, &snapshots[24], &universe, &mut rng);
    let mut model = snapshots[24].clone();
    number = 25;
    commit_to(&mut store, &mut rng, &mut model, &universe, &mut number, 29, 15);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!(store.head(), block_info(29));
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn plain_key_reads_follow_commits_unwinds_and_hashed_writes() {
    let prefix = prefix(5);
    remove_files(prefix.as_slice());
    let mut rng = Rng(505);
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    let mut changes = ChangeSet::new();
    let mut addresses: Vec<[u8; 20]> = Vec::new();
    let mut slots: Vec<[u8; 32]> = Vec::new();
    let mut i = 0;
    while i < 40 {
        let bytes = rng.bytes32();
        let mut address = [0u8; 20];
        address.copy_from_slice(&bytes[0..20]);
        addresses.push(address);
        slots.push(rng.bytes32());
        i += 1;
    }
    let mut first: Vec<(AccountValue, U256)> = Vec::new();
    for at in 0..40 {
        let value = random_account(&mut rng, false);
        let word = rng.word();
        changes.set_account(&addresses[at], &value);
        changes.set_slot(&addresses[at], &slots[at], word);
        first.push((value, word));
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    for at in 0..40 {
        assert_eq!(store.account(&addresses[at]).unwrap(), Some(first[at].0));
        assert_eq!(store.storage(&addresses[at], &slots[at]).unwrap(), first[at].1);
        assert_eq!(store.storage(&addresses[at], &slots[(at + 1) % 40]).unwrap(), U256::ZERO);
        let key = keccak::keccak256_20(&addresses[at]);
        assert_eq!(store.account_hashed(&key).unwrap(), Some(first[at].0));
        assert_eq!(store.storage_hashed(&key, &keccak::keccak256_32(&slots[at])).unwrap(), first[at].1);
    }
    let before = store.stats();
    for at in 0..40 {
        assert_eq!(store.account(&addresses[at]).unwrap(), Some(first[at].0));
    }
    assert!(store.stats().hot_account_hits > before.hot_account_hits);
    changes.clear();
    let second = random_account(&mut rng, true);
    let second_word = rng.word();
    changes.set_account(&addresses[0], &second);
    changes.set_slot(&addresses[0], &slots[0], second_word);
    changes.set_slot(&addresses[0], &slots[1], second_word);
    changes.delete_account(&addresses[2]);
    changes.set_slot(&addresses[3], &slots[3], U256::ZERO);
    store.commit(&block_info(2), &mut changes).unwrap();
    assert_eq!(store.account(&addresses[0]).unwrap(), Some(second));
    assert_eq!(store.storage(&addresses[0], &slots[0]).unwrap(), second_word);
    assert_eq!(store.storage(&addresses[0], &slots[1]).unwrap(), second_word);
    assert_eq!(store.account(&addresses[2]).unwrap(), None);
    assert_eq!(store.storage(&addresses[2], &slots[2]).unwrap(), U256::ZERO);
    assert_eq!(store.storage(&addresses[3], &slots[3]).unwrap(), U256::ZERO);
    assert_eq!(store.account(&addresses[1]).unwrap(), Some(first[1].0));
    changes.clear();
    let third = random_account(&mut rng, false);
    let third_word = rng.word();
    let key = keccak::keccak256_20(&addresses[1]);
    changes.set_account_hashed(&key, &third);
    changes.set_slot_hashed(&key, &keccak::keccak256_32(&slots[1]), third_word);
    store.commit(&block_info(3), &mut changes).unwrap();
    assert_eq!(store.account(&addresses[1]).unwrap(), Some(third));
    assert_eq!(store.storage(&addresses[1], &slots[1]).unwrap(), third_word);
    changes.clear();
    let fourth = random_account(&mut rng, false);
    let fourth_word = rng.word();
    changes.set_account(&addresses[5], &fourth);
    changes.set_slot(&addresses[5], &slots[5], fourth_word);
    store.commit(&block_info(4), &mut changes).unwrap();
    let before = store.stats();
    assert_eq!(store.account(&addresses[5]).unwrap(), Some(fourth));
    assert_eq!(store.storage(&addresses[5], &slots[5]).unwrap(), fourth_word);
    assert_eq!(store.stats().hot_account_misses, before.hot_account_misses);
    assert_eq!(store.stats().hot_slot_misses, before.hot_slot_misses);
    store.unwind().unwrap();
    store.unwind().unwrap();
    store.unwind().unwrap();
    for at in 0..40 {
        assert_eq!(store.account(&addresses[at]).unwrap(), Some(first[at].0));
        assert_eq!(store.storage(&addresses[at], &slots[at]).unwrap(), first[at].1);
    }
    assert_eq!(store.storage(&addresses[0], &slots[1]).unwrap(), U256::ZERO);
    changes.clear();
    changes.set_slot(&addresses[2], &slots[5], second_word);
    changes.delete_account(&addresses[2]);
    assert_eq!(store.commit(&block_info(2), &mut changes), Err(Error::InvalidChange));
    changes.clear();
    let mut stranger = [9u8; 20];
    stranger[0] = 1;
    changes.set_slot(&stranger, &slots[5], second_word);
    assert_eq!(store.commit(&block_info(2), &mut changes), Err(Error::OrphanStorage));
    assert_eq!(store.lsn(), 7);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn cold_reads_cost_one_page_per_table_and_batches_use_prefetch() {
    let prefix = prefix(6);
    remove_files(prefix.as_slice());
    let mut rng = Rng(606);
    let mut config = small_config();
    config.pool_pages = 1200;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut keys: Vec<[u8; 32]> = Vec::new();
    let mut values: Vec<AccountValue> = Vec::new();
    for _ in 0..1500 {
        let key = rng.bytes32();
        let value = random_account(&mut rng, false);
        changes.set_account_hashed(&key, &value);
        keys.push(key);
        values.push(value);
    }
    let holder = keys[0];
    let mut slot_keys: Vec<[u8; 32]> = Vec::new();
    let mut words: Vec<U256> = Vec::new();
    for _ in 0..500 {
        let slot = rng.bytes32();
        let word = rng.word();
        changes.set_slot_hashed(&holder, &slot, word);
        slot_keys.push(slot);
        words.push(word);
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    let home = store.storage_home(&holder).unwrap();
    let pages: usize = borders(&mut store, &holder).iter().map(|(_, leaves)| leaves.len()).sum();
    assert!((8..=12).contains(&pages), "{}", pages);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    store.reset_stats();
    let mut account_pages: BTreeSet<u64> = BTreeSet::new();
    for at in 0..200 {
        let before = store.stats().page_reads;
        assert_eq!(store.account_hashed(&keys[at]).unwrap(), Some(values[at]));
        let cost = store.stats().page_reads - before;
        assert_eq!(cost, account_pages.insert(page_of(&store, Home::Empty, &keys[at])) as u64);
    }
    let stats = store.stats();
    assert_eq!(stats.page_misses, account_pages.len() as u64);
    let (mut slot_pages, mut filters): (BTreeSet<u64>, BTreeSet<u64>) = (BTreeSet::new(), BTreeSet::new());
    for at in 0..120 {
        let before = store.stats().page_reads;
        assert_eq!(store.storage_hashed(&holder, &slot_keys[at]).unwrap(), words[at]);
        while store.prefetch_poll(true).unwrap() > 0 {}
        let cost = store.stats().page_reads - before;
        let first = slot_pages.insert(page_of(&store, home, &slot_keys[at]));
        assert_eq!(cost, first as u64 + (first && filter_of(&store, home, &slot_keys[at]).is_some_and(|page| filters.insert(page))) as u64);
    }
    assert!(filters.len() > 1);
    assert_eq!(slot_pages.len(), pages);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    store.reset_stats();
    let mut wanted: Vec<[u8; 32]> = Vec::new();
    let mut distinct: BTreeSet<u64> = BTreeSet::new();
    for at in 300..420 {
        wanted.push(keys[at]);
        distinct.insert(page_of(&store, Home::Empty, &keys[at]));
    }
    wanted.push(rng.bytes32());
    distinct.insert(page_of(&store, Home::Empty, &wanted[120]));
    let out = all_accounts(&mut store, wanted.as_slice());
    for at in 0..120 {
        assert_eq!(out[at], Some(values[300 + at]));
    }
    assert_eq!(out[120], None);
    let stats = store.stats();
    assert_eq!(stats.page_prefetches, distinct.len() as u64);
    assert_eq!(stats.page_reads, distinct.len() as u64);
    assert_eq!(stats.page_misses, 0);
    store.reset_stats();
    let mut pairs: Vec<([u8; 32], [u8; 32])> = Vec::new();
    for at in 200..330 {
        pairs.push((holder, slot_keys[at]));
    }
    pairs.push((holder, rng.bytes32()));
    pairs.push((keys[7], slot_keys[3]));
    let got = all_slots(&mut store, pairs.as_slice());
    for at in 0..130 {
        assert_eq!(got[at], words[200 + at]);
    }
    assert_eq!(got[130], U256::ZERO);
    assert_eq!(got[131], U256::ZERO);
    assert_eq!(store.stats().page_misses, 0);
    assert!(store.stats().page_prefetches >= pages as u64);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn code_is_content_addressed_and_replayed_after_a_crash() {
    let prefix = prefix(7);
    remove_files(prefix.as_slice());
    let mut rng = Rng(707);
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    let mut changes = ChangeSet::new();
    let mut codes: Vec<Vec<u8>> = Vec::new();
    for len in [0usize, 1, 7, 8, 4095, 24576] {
        codes.push((0..len).map(|_| rng.next() as u8).collect());
    }
    for at in 0..3 {
        changes.add_code(&keccak::keccak256(codes[at].as_slice()), codes[at].as_slice());
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    changes.clear();
    for at in 2..6 {
        changes.add_code(&keccak::keccak256(codes[at].as_slice()), codes[at].as_slice());
    }
    store.commit(&block_info(2), &mut changes).unwrap();
    assert_eq!(store.stats().code_writes, 6);
    store.sync().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
    let mut out = Vec::new();
    for code in codes.iter() {
        let hash = keccak::keccak256(code.as_slice());
        assert!(store.code(&hash, &mut out).unwrap());
        assert!(out == *code);
    }
    assert!(!store.code(&rng.bytes32(), &mut out).unwrap());
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn every_level_of_every_top_reads_back_what_was_put() {
    let mut rng = Rng(77);
    let capacity = Frontier::bytes_for(3) + Frontier::bytes_for(2) + Frontier::bytes_for(0) + 4096;
    let mut frontier = Frontier::new(capacity, PageBacking::Base).unwrap();
    let tops = [(frontier.create(3).unwrap(), 3usize), (frontier.create(2).unwrap(), 2), (frontier.create(0).unwrap(), 0)];
    assert_eq!(frontier.create(5), Err(Error::ArenaFull));
    let mut refs: BTreeMap<(u32, usize, usize), (u8, [u8; 32])> = BTreeMap::new();
    for _ in 0..3000 {
        let (trie, limit) = tops[[2, 1, 1, 0, 0, 0, 0, 0][rng.below(8) as usize]];
        let depth = rng.below(limit as u64 + 1) as usize;
        let index = rng.below(1u64 << (4 * depth)) as usize;
        let tag = if rng.below(3) == 0 { 1 + rng.below(31) as u8 } else { TAG_HASH };
        let mut bytes = rng.bytes32();
        frontier.cells(trie).put(depth, index, tag, bytes.as_slice());
        bytes[tag as usize..32].fill(0);
        refs.insert((trie, depth, index), (tag, bytes));
    }
    let window = frontier.window();
    for (trie, limit) in tops {
        let place = frontier.place(trie);
        assert_eq!((frontier.depth(trie), window.top(&place)), (limit, refs.get(&(trie, 0, 0)).copied().unwrap_or((0, [0u8; 32]))));
        for (depth, index) in (0..=limit).flat_map(|depth| (0..1usize << (4 * depth)).map(move |index| (depth, index))) {
            let (tag, bytes) = refs.get(&(trie, depth, index)).copied().unwrap_or((0, [0u8; 32]));
            assert_eq!(frontier.cells(trie).get(depth, index), (tag, bytes.as_slice()));
            if depth < limit {
                let (tags, span) = frontier.cells(trie).children(depth, index);
                let (mut own_tags, mut own_span) = ([0u8; 16], [0u8; 512]);
                window.children(&place, depth, index, &mut own_tags, &mut own_span);
                assert!(tags == own_tags && span == own_span);
                for child in 0..16 {
                    assert_eq!(frontier.cells(trie).get(depth + 1, index * 16 + child), (tags[child], &span[child * 32..child * 32 + 32]));
                }
            }
        }
    }
    assert!(!frontier.is_faulted());
}

#[test]
fn missing_chunks_are_known_to_readers_until_they_arrive() {
    let mut frontier = Frontier::new(1usize << 23, PageBacking::Base).unwrap();
    let (small, large) = (frontier.create(1).unwrap(), frontier.create(4).unwrap());
    frontier.know(small, 1);
    frontier.know(large, 2);
    assert!((frontier.known(small), frontier.missing(small)) == (1, 0) && (frontier.known(large), frontier.missing(large)) == (2, 256));
    let (window, place) = (frontier.window(), frontier.place(large));
    let seen = |frontier: &Frontier, level: usize, index: usize| {
        let reader = frontier.cells(large);
        let chunk = reader.chunk_missing(level, index);
        assert!(window.is_missing(&place, level, index) == chunk.is_some());
        chunk
    };
    assert!((0..2).all(|level| seen(&frontier, level, 0).is_none()));
    assert!(seen(&frontier, 2, 0xa7) == Some(0xa7) && seen(&frontier, 3, 0xa75) == Some(0xa7) && seen(&frontier, 4, 0xa75f) == Some(0xa7));
    frontier.arrived(large, 0xa7);
    frontier.arrived(large, 0xa7);
    assert!(frontier.missing(large) == 255 && seen(&frontier, 4, 0xa75f).is_none() && seen(&frontier, 4, 0xa800) == Some(0xa8) && seen(&frontier, 2, 0xa6) == Some(0xa6));
    assert!(frontier.lacking(large).eq((0..256).filter(|chunk| *chunk != 0xa7)) && frontier.lacking(small).next().is_none());
    (0..256).for_each(|chunk| frontier.arrived(large, chunk));
    assert!((frontier.known(large), frontier.missing(large)) == (4, 0) && window.known(&place) == 4 && seen(&frontier, 4, 0).is_none());
    frontier.know(large, 1);
    assert!(frontier.lacking(large).eq(0..16));
    frontier.know(large, 2);
    assert!(frontier.missing(large) == 256 && seen(&frontier, 4, 0xa75f) == Some(0xa7));
    assert!(!frontier.is_faulted());
    frontier.know(large, 5);
    frontier.arrived(large, 1 << 20);
    assert!(frontier.is_faulted());
}

#[test]
fn the_upper_levels_of_a_top_are_saved_and_loaded_into_another_arena() {
    let mut rng = Rng(5151);
    let capacity = 2 * Frontier::bytes_for(4) + Frontier::bytes_for(1) + 4096;
    let (mut old, mut new) = (Frontier::new(capacity, PageBacking::Base).unwrap(), Frontier::new(capacity, PageBacking::Base).unwrap());
    new.create(1).unwrap();
    let (from, to) = (old.create(4).unwrap(), new.create(4).unwrap());
    let places = || (0..=4usize).flat_map(|level| (0..1usize << (4 * level)).map(move |index| (level, index)));
    for (level, index) in places() {
        old.cells(from).put(level, index, rng.below(34) as u8, &rng.bytes32());
        new.cells(to).put(level, index, TAG_HASH, &[1; 32]);
    }
    let mut saved = Vec::new();
    old.cells(from).saved(3).for_each(|bytes| saved.extend_from_slice(bytes.unwrap()));
    assert_eq!(saved.len(), crate::frontier::saved_bytes(3));
    assert!(new.cells(to).load(3, &saved[..saved.len() - 1]).is_err() && new.cells(to).load(2, &saved).is_err());
    new.cells(to).load(3, &saved).unwrap();
    for (level, index) in places() {
        let expected = if level < 3 { old.cells(from).get(level, index) } else { (TAG_HASH, [1u8; 32].as_slice()) };
        assert_eq!(new.cells(to).get(level, index), expected);
    }
    assert!(old.cells(from).saved(6).any(|bytes| bytes.is_none()));
    assert!(!old.is_faulted() && !new.is_faulted());
}

#[test]
fn open_without_meta_fails_and_leaves_files_untouched() {
    let prefix = prefix(9);
    remove_files(prefix.as_slice());
    let pages = crate::io::path(prefix.as_slice(), b".pages");
    let fd = sys::file::openat(AT_FDCWD, pages.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644).unwrap();
    let payload = [0xA5u8; 8192];
    sys::file::pwrite(fd, payload.as_slice(), 0).unwrap();
    sys::file::close(fd).unwrap();
    assert!(Store::open(prefix.as_slice(), small_config()).is_err());
    let fd = sys::file::openat(AT_FDCWD, pages.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
    let mut back = [0u8; 8193];
    let got = sys::file::pread(fd, back.as_mut_slice(), 0).unwrap();
    sys::file::close(fd).unwrap();
    assert_eq!(got, 8192);
    assert!(back[..8192].iter().all(|byte| *byte == 0xA5));
    for suffix in [".tab0", ".tab1", ".gen0", ".gen1", ".meta", ".code"] {
        let name = crate::io::path(prefix.as_slice(), suffix.as_bytes());
        assert!(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CLOEXEC, 0).is_err());
    }
    drop(Store::create(prefix.as_slice(), small_config()).unwrap());
    drop(Store::open(prefix.as_slice(), small_config()).unwrap());
    remove_files(prefix.as_slice());
}

fn file_digest(name: &[u8]) -> [u8; 32] {
    match sys::file::openat(AT_FDCWD, name, O_RDONLY | O_CLOEXEC, 0) {
        Err(_) => [0u8; 32],
        Ok(fd) => {
            let mut bytes: Vec<u8> = Vec::new();
            let mut chunk = vec![0u8; 65536];
            loop {
                let got = sys::file::pread(fd, chunk.as_mut_slice(), bytes.len() as u64).unwrap();
                if got == 0 {
                    break;
                }
                bytes.extend_from_slice(&chunk[0..got]);
            }
            sys::file::close(fd).unwrap();
            keccak::keccak256(bytes.as_slice())
        }
    }
}

fn base_names(prefix: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for suffix in [".pages", ".code", ".meta", ".tab0", ".tab1", ".gen0", ".gen1"] {
        out.push(crate::io::path(prefix, suffix.as_bytes()));
    }
    let mut seq = 1u64;
    while seq < 64 {
        out.push(crate::io::path(prefix, wal::segment_name(seq).as_slice()));
        seq += 1;
    }
    out
}

fn set_mode(prefix: &[u8], mode: u32) {
    for name in base_names(prefix) {
        if let Ok(fd) = sys::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_CLOEXEC, 0) {
            sysraw::file::fchmod(fd, mode).unwrap();
            sys::file::close(fd).unwrap();
        }
    }
}

fn digest(prefix: &[u8]) -> Vec<[u8; 32]> {
    base_names(prefix).iter().map(|name| file_digest(name.as_slice())).collect()
}

#[test]
fn overlay_writes_never_touch_the_base_and_survive_crashes() {
    let base = prefix(20);
    let top = prefix(21);
    remove_files(base.as_slice());
    remove_files(top.as_slice());
    let universe = universe(0x0e1a, 500);
    let mut rng = Rng(2020);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut config = small_config();
    config.pool_pages = 128;
    config.checkpoint_dirty_pages = 32;
    let mut quiet = config;
    quiet.checkpoint_dirty_pages = 0;
    let base_code: Vec<u8> = (0..5000).map(|_| rng.next() as u8).collect();
    let base_hash = keccak::keccak256(base_code.as_slice());
    let mut store = Store::create(base.as_slice(), config).unwrap();
    let mut number = 1u64;
    while number <= 250 {
        build_block(&mut rng, &mut model, &universe, &mut changes, 10);
        if number == 3 {
            changes.add_code(&base_hash, base_code.as_slice());
        }
        store.commit(&block_info(number), &mut changes).unwrap();
        number += 1;
    }
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(base.as_slice(), quiet).unwrap();
    commit_to(&mut store, &mut rng, &mut model, &universe, &mut number, 254, 10);
    store.sync().unwrap();
    assert!(store.generation().lsn < store.lsn());
    drop(store);
    let base_model = model.clone();
    let before = digest(base.as_slice());
    set_mode(base.as_slice(), 0o444);
    let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
    assert_eq!(store.lsn(), 254);
    assert_eq!(store.head(), block_info(254));
    check(&mut store, &model, &universe, &mut rng);
    let mut out = Vec::new();
    assert!(store.code(&base_hash, &mut out).unwrap());
    assert!(out == base_code);
    let top_code: Vec<u8> = (0..777).map(|_| rng.next() as u8).collect();
    let top_hash = keccak::keccak256(top_code.as_slice());
    while number <= 700 {
        let zero_percent = if number <= 480 { 10 } else { 88 };
        build_block(&mut rng, &mut model, &universe, &mut changes, zero_percent);
        if number == 300 {
            changes.add_code(&top_hash, top_code.as_slice());
        }
        store.commit(&block_info(number), &mut changes).unwrap();
        if number % 100 == 0 {
            check(&mut store, &model, &universe, &mut rng);
        }
        if number % 150 == 0 {
            store.sync().unwrap();
            drop(store);
            store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
            assert_eq!(store.lsn(), number);
        }
        number += 1;
    }
    assert!(store.audit().named > 0);
    drop(store);
    let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), quiet).unwrap();
    commit_to(&mut store, &mut rng, &mut model, &universe, &mut number, 712, 20);
    assert!(store.dirty_pages() > 4);
    assert_eq!(store.checkpoint_interrupted(FAULT_COMMITTED), Err(Error::Injected));
    drop(store);
    let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
    assert_eq!(store.lsn(), 712);
    assert_eq!(store.generation().lsn, 712);
    check(&mut store, &model, &universe, &mut rng);
    assert!(store.code(&top_hash, &mut out).unwrap());
    assert!(out == top_code);
    assert!(store.code(&base_hash, &mut out).unwrap());
    assert!(out == base_code);
    drop(store);
    assert!(digest(base.as_slice()) == before);
    set_mode(base.as_slice(), 0o644);
    assert_eq!(Store::open(top.as_slice(), config).err(), Some(Error::Corrupt(CORRUPT_BASE)));
    assert_eq!(Store::create(base.as_slice(), config).err(), Some(Error::Exists));
    let mut original = Store::open(base.as_slice(), config).unwrap();
    assert_eq!(original.lsn(), 254);
    check(&mut original, &base_model, &universe, &mut rng);
    drop(original);
    let pin = crate::io::path(top.as_slice(), b".base");
    let fd = sys::file::openat(AT_FDCWD, pin.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
    sys::file::pwrite(fd, [0x5au8].as_slice(), 40).unwrap();
    sys::file::close(fd).unwrap();
    assert_eq!(Store::open_overlay(base.as_slice(), top.as_slice(), config).err(), Some(Error::Corrupt(CORRUPT_BASE)));
    remove_files(base.as_slice());
    remove_files(top.as_slice());
}

#[test]
fn an_overlay_starts_after_a_power_cut_while_its_first_file_was_written() {
    let base = fresh_prefix();
    let mut store = Store::create(base.as_slice(), small_config()).unwrap();
    let mut changes = ChangeSet::new();
    let address = [3u8; 20];
    changes.set_account(&address, &AccountValue::empty());
    changes.set_slot(&address, &ZERO, U256::ONE);
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let name = |prefix: &[u8], suffix: &str| format!("{}{}", std::str::from_utf8(prefix).unwrap(), suffix);
    let first = fresh_prefix();
    drop(Store::open_overlay(base.as_slice(), first.as_slice(), small_config()).unwrap());
    let whole = std::fs::read(name(&first, ".base")).unwrap();
    remove_files(first.as_slice());
    for left in [0, 40, whole.len() - 1] {
        let top = fresh_prefix();
        std::fs::write(name(&top, ".base"), &whole[..left]).unwrap();
        let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), small_config()).unwrap();
        assert_eq!(store.storage(&address, &ZERO).unwrap(), U256::ONE);
        drop(store);
        assert_eq!(std::fs::read(name(&top, ".base")).unwrap(), whole);
        remove_files(top.as_slice());
    }
    remove_files(base.as_slice());
}

#[test]
fn overlay_background_checkpoints_leave_the_base_untouched_and_recover_from_faults() {
    let base = prefix(950);
    let top = prefix(951);
    remove_files(base.as_slice());
    remove_files(top.as_slice());
    let universe = universe(0x0e1b, 400);
    let mut rng = Rng(9509);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut config = small_config();
    config.pool_pages = 128;
    config.checkpoint_dirty_pages = 32;
    let mut store = Store::create(base.as_slice(), config).unwrap();
    let mut number = 1u64;
    commit_to(&mut store, &mut rng, &mut model, &universe, &mut number, 200, 10);
    store.checkpoint().unwrap();
    drop(store);
    let before = digest(base.as_slice());
    set_mode(base.as_slice(), 0o444);
    let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
    let mut checkpoints = 0u64;
    while number <= 560 {
        build_block(&mut rng, &mut model, &universe, &mut changes, if number <= 400 { 10 } else { 80 });
        store.commit(&block_info(number), &mut changes).unwrap();
        if number % 90 == 0 {
            check(&mut store, &model, &universe, &mut rng);
        }
        if number % 120 == 0 {
            checkpoints += store.stats().checkpoints;
            drop(store);
            store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
            assert_eq!(store.lsn(), number);
            check(&mut store, &model, &universe, &mut rng);
        }
        number += 1;
    }
    checkpoints += store.stats().checkpoints;
    assert!(checkpoints >= 10);
    assert!(store.audit().named > 0);
    drop(store);
    for fault in [FAULT_COMMITTED, FAULT_STALE, FAULT_RECORD] {
        let mut manual = config;
        manual.checkpoint_dirty_pages = 0;
        manual.pool_pages = 2048;
        let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), manual).unwrap();
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 8);
        assert!(store.dirty_pages() > 4);
        let reading = store.lull().read();
        store.checkpoint_background(fault).unwrap();
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 4);
        assert!(store.checkpointing());
        drop(reading);
        assert_eq!(store.checkpoint_settle(), Err(Error::Injected));
        drop(store);
        let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
        assert_eq!(store.lsn(), number - 1);
        check(&mut store, &model, &universe, &mut rng);
        drop(store);
    }
    assert!(digest(base.as_slice()) == before);
    set_mode(base.as_slice(), 0o644);
    remove_files(base.as_slice());
    remove_files(top.as_slice());
}

fn slot_at(index: u64) -> [u8; 32] {
    let mut slot = [0u8; 32];
    slot[24..32].copy_from_slice(&index.to_be_bytes());
    slot[0] = 0x5e;
    slot
}

fn word_at(value: u64) -> U256 {
    if value >= 1 << 40 { U256([value, value, value, value]) } else { U256::from_u64(value) }
}

fn write_slots(store: &mut Store, number: u64, address: &[u8; 20], rng: &mut Rng, writes: &[(u64, u64)], model: &mut BTreeMap<u64, u64>) {
    let mut changes = ChangeSet::new();
    changes.set_account(address, &random_account(rng, false));
    for (index, value) in writes.iter() {
        changes.set_slot(address, &slot_at(*index), word_at(*value));
        if *value == 0 {
            model.remove(index);
        } else {
            model.insert(*index, *value);
        }
    }
    store.commit(&block_info(number), &mut changes).unwrap();
    store.checkpoint().unwrap();
}

fn check_slots(store: &mut Store, address: &[u8; 20], model: &BTreeMap<u64, u64>, span: u64) {
    let mut index = 0u64;
    while index < span {
        let expected = match model.get(&index) {
            Some(value) => word_at(*value),
            None => U256::ZERO,
        };
        assert_eq!(store.storage(address, &slot_at(index)).unwrap(), expected, "slot {}", index);
        index += 1;
    }
}

fn put_codes(store: &mut Store, rng: &mut Rng, number: u64, count: usize, codes: &mut Vec<Vec<u8>>) {
    let mut changes = ChangeSet::new();
    let mut made = 0usize;
    while made < count {
        let len = (rng.below(3000) + made as u64) as usize;
        let code: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        changes.add_code(&keccak::keccak256(code.as_slice()), code.as_slice());
        codes.push(code);
        made += 1;
    }
    store.commit(&block_info(number), &mut changes).unwrap();
}

fn all_codes_readable(store: &mut Store, codes: &[Vec<u8>], rng: &mut Rng) {
    let mut out = Vec::new();
    for code in codes.iter() {
        let hash = keccak::keccak256(code.as_slice());
        assert!(store.code(&hash, &mut out).unwrap());
        assert!(out == *code);
    }
    let mut misses = 0;
    while misses < 50 {
        assert!(!store.code(&rng.bytes32(), &mut out).unwrap());
        misses += 1;
    }
}

fn poke_all(store: &mut Store, wanted: &[([u8; 32], Option<Vec<u8>>)]) -> u64 {
    let mut left: Vec<usize> = (0..wanted.len()).collect();
    let mut out = Vec::new();
    let mut polls = 0u64;
    let start = std::time::Instant::now();
    while left.len() > 0 {
        left.retain(|at| match store.poke_code(&wanted[*at].0, &mut out).unwrap() {
            Some(found) => {
                assert_eq!(if found { Some(&out) } else { None }, wanted[*at].1.as_ref());
                false
            }
            None => true,
        });
        store.prefetch_poll(false).unwrap();
        polls += 1;
        assert!(start.elapsed().as_secs() < 40, "{} codes never came", left.len());
        std::thread::yield_now();
    }
    polls
}

#[test]
fn poked_code_arrives_whole_with_more_requests_than_lanes_and_colliding_hashes() {
    let prefix = prefix(938);
    remove_files(prefix.as_slice());
    let mut rng = Rng(3131);
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    let mut wanted: Vec<([u8; 32], Option<Vec<u8>>)> = Vec::new();
    let mut hash = rng.bytes32();
    for at in 0..300usize {
        if at % 5 != 0 {
            hash[31] = hash[31].wrapping_add(1);
        } else {
            hash = rng.bytes32();
        }
        let len = match at {
            0 => 0,
            7 => 40_000,
            8 => crate::pool::CODE_SPAN - 48,
            9 => crate::pool::CODE_SPAN - 47,
            _ => 1 + (rng.next() % 3000) as usize,
        };
        wanted.push((hash, Some((0..len).map(|_| rng.next() as u8).collect())));
    }
    for (number, half) in wanted.chunks(150).enumerate() {
        let mut changes = ChangeSet::new();
        for (hash, code) in half.iter() {
            changes.add_code(hash, code.as_ref().unwrap());
        }
        store.commit(&block_info(number as u64 + 1), &mut changes).unwrap();
        if number == 0 {
            store.checkpoint().unwrap();
        }
    }
    let mut missing = wanted[1].0;
    missing[31] = missing[31].wrapping_add(100);
    wanted.push((missing, None));
    wanted.push((rng.bytes32(), None));
    let reads = store.stats().code_fills;
    let polls = poke_all(&mut store, wanted.as_slice());
    assert!(polls > 1);
    assert!(store.stats().code_fills - reads >= 300);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
    wanted.truncate(150);
    poke_all(&mut store, wanted.as_slice());
    remove_files(prefix.as_slice());
}

#[test]
fn code_index_skips_scans_and_survives_crash_corruption_and_layers() {
    let prefix = prefix(30);
    let top = prefix_tag_suffix(30);
    remove_files(prefix.as_slice());
    remove_files(top.as_slice());
    let mut rng = Rng(3030);
    let mut codes: Vec<Vec<u8>> = Vec::new();
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    put_codes(&mut store, &mut rng, 1, 40, &mut codes);
    put_codes(&mut store, &mut rng, 2, 40, &mut codes);
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
    assert_eq!(store.code_layers(), (0, 80, 0));
    all_codes_readable(&mut store, codes.as_slice(), &mut rng);
    put_codes(&mut store, &mut rng, 3, 900, &mut codes);
    store.sync().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
    assert_eq!(store.code_layers().1, 80);
    all_codes_readable(&mut store, codes.as_slice(), &mut rng);
    store.checkpoint().unwrap();
    assert_eq!(store.code_layers(), (0, 980, 0));
    drop(store);
    let index = crate::io::path(prefix.as_slice(), b".cidx");
    let fd = sys::file::openat(AT_FDCWD, index.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
    sys::file::pwrite(fd, [0x77u8; 8].as_slice(), 16).unwrap();
    sys::file::close(fd).unwrap();
    let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
    assert_eq!(store.code_layers(), (980, 0, 0));
    all_codes_readable(&mut store, codes.as_slice(), &mut rng);
    store.checkpoint().unwrap();
    drop(store);
    sys::file::unlinkat(AT_FDCWD, index.as_slice(), 0).unwrap();
    assert_eq!(Store::index_code(prefix.as_slice()).unwrap(), 980);
    set_mode(prefix.as_slice(), 0o444);
    let mut layered = Store::open_overlay(prefix.as_slice(), top.as_slice(), small_config()).unwrap();
    assert_eq!(layered.code_layers(), (0, 0, 980));
    all_codes_readable(&mut layered, codes.as_slice(), &mut rng);
    let base_count = codes.len();
    put_codes(&mut layered, &mut rng, 4, 30, &mut codes);
    put_codes(&mut layered, &mut rng, 5, 0, &mut Vec::new());
    let mut changes = ChangeSet::new();
    changes.add_code(&keccak::keccak256(codes[3].as_slice()), codes[3].as_slice());
    layered.commit(&block_info(6), &mut changes).unwrap();
    layered.checkpoint().unwrap();
    assert_eq!(layered.code_layers(), (0, 30, 980));
    drop(layered);
    let mut layered = Store::open_overlay(prefix.as_slice(), top.as_slice(), small_config()).unwrap();
    assert_eq!(layered.code_layers(), (0, 30, 980));
    all_codes_readable(&mut layered, codes.as_slice(), &mut rng);
    put_codes(&mut layered, &mut rng, 7, 200, &mut codes);
    layered.checkpoint().unwrap();
    assert_eq!(layered.code_layers(), (0, 230, 980));
    drop(layered);
    let mut layered = Store::open_overlay(prefix.as_slice(), top.as_slice(), small_config()).unwrap();
    assert_eq!(layered.code_layers(), (0, 230, 980));
    all_codes_readable(&mut layered, codes.as_slice(), &mut rng);
    drop(layered);
    set_mode(prefix.as_slice(), 0o644);
    sys::file::unlinkat(AT_FDCWD, index.as_slice(), 0).unwrap();
    let mut layered = Store::open_overlay(prefix.as_slice(), top.as_slice(), small_config()).unwrap();
    assert_eq!(layered.code_layers(), (base_count, 230, 0));
    all_codes_readable(&mut layered, codes.as_slice(), &mut rng);
    drop(layered);
    remove_files(prefix.as_slice());
    remove_files(top.as_slice());
}

fn kindred(rng: &mut Rng, count: usize) -> Vec<Vec<u8>> {
    let words: Vec<[u8; 24]> = (0..40).map(|word| std::array::from_fn(|at| (word * 31 + at * at * 7) as u8)).collect();
    (0..count).map(|_| (0..rng.below(60)).flat_map(|_| if rng.below(9) == 0 { [rng.next() as u8; 24] } else { words[rng.below(40) as usize] }).collect()).collect()
}

fn put_all(store: &mut Store, codes: &[Vec<u8>]) {
    let mut changes = ChangeSet::new();
    codes.iter().for_each(|code| changes.add_code(&keccak::keccak256(code), code));
    store.commit(&block_info(store.head().number + 1), &mut changes).unwrap();
}

#[test]
fn codes_are_packed_with_a_dictionary_learned_from_the_codes_before() {
    let (prefix, top) = (prefix(31), prefix_tag_suffix(31));
    remove_files(prefix.as_slice());
    remove_files(top.as_slice());
    let config = || Config { code_sample: 1 << 20, ..small_config() };
    let mut rng = Rng(3131);
    let mut codes: Vec<Vec<u8>> = Vec::new();
    let mut store = Store::create(prefix.as_slice(), config()).unwrap();
    let name = String::from_utf8(prefix.clone()).unwrap() + ".code";
    let packs = |store: &mut Store, rng: &mut Rng, codes: &mut Vec<Vec<u8>>| {
        let (before, some) = (std::fs::metadata(&name).unwrap().len(), kindred(rng, 100));
        let raw: usize = some.iter().map(Vec::len).sum();
        put_all(store, &some);
        codes.extend(some);
        std::fs::metadata(&name).unwrap().len() - before < raw as u64 / 2 + 4_800
    };
    let learned = (0..2_000).position(|_| packs(&mut store, &mut rng, &mut codes)).unwrap();
    assert!(learned > 10, "{learned}");
    all_codes_readable(&mut store, codes.as_slice(), &mut rng);
    store.checkpoint().unwrap();
    assert!(packs(&mut store, &mut rng, &mut codes));
    store.sync().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config()).unwrap();
    assert!(packs(&mut store, &mut rng, &mut codes));
    all_codes_readable(&mut store, codes.as_slice(), &mut rng);
    store.checkpoint().unwrap();
    drop(store);
    set_mode(prefix.as_slice(), 0o444);
    let mut layered = Store::open_overlay(prefix.as_slice(), top.as_slice(), config()).unwrap();
    let some = kindred(&mut rng, 100);
    put_all(&mut layered, &some);
    codes.extend(some);
    layered.checkpoint().unwrap();
    all_codes_readable(&mut layered, codes.as_slice(), &mut rng);
    let wanted: Vec<_> = codes.iter().step_by(40).map(|code| (keccak::keccak256(code), Some(code.clone()))).chain([([0xff; 32], None)]).collect();
    poke_all(&mut layered, &wanted);
    assert!(!layered.code(&[0xff; 32], &mut Vec::new()).unwrap());
    drop(layered);
    set_mode(prefix.as_slice(), 0o644);
    remove_files(prefix.as_slice());
    remove_files(top.as_slice());
}

fn prefix_tag_suffix(tag: u32) -> Vec<u8> {
    format!("/tmp/coil-test-{}-{}-top", sys::thread::getpid(), tag).into_bytes()
}

#[test]
fn a_damaged_code_entry_is_an_error_and_never_a_missing_code() {
    let prefix = prefix(939);
    remove_files(prefix.as_slice());
    let mut rng = Rng(77);
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    let hash = rng.bytes32();
    let mut changes = ChangeSet::new();
    changes.add_code(&hash, [0x60u8; 100].as_slice());
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    let mut out = Vec::new();
    assert_eq!(store.code(&hash, &mut out), Ok(true));
    let fd = sys::file::openat(AT_FDCWD, crate::io::path(prefix.as_slice(), b".code").as_slice(), O_RDWR, 0).unwrap();
    for at in [33u64, 37, 41, 5] {
        let mut byte = [0u8; 1];
        sys::file::pread(fd, byte.as_mut_slice(), at).unwrap();
        sys::file::pwrite(fd, [byte[0] ^ 0x5a].as_slice(), at).unwrap();
        let expected = Err(Error::Corrupt(crate::io::CORRUPT_CODE));
        assert_eq!(store.code(&hash, &mut out), expected);
        let poked = loop {
            match store.poke_code(&hash, &mut out) {
                Ok(None) => store.prefetch_poll(false).unwrap(),
                Ok(Some(found)) => break Ok(found),
                Err(error) => break Err(error),
            };
        };
        assert_eq!(poked, expected);
        sys::file::pwrite(fd, byte.as_slice(), at).unwrap();
    }
    sys::file::ftruncate(fd, 60).unwrap();
    assert_eq!(store.code(&hash, &mut out), Err(Error::Corrupt(crate::io::CORRUPT_CODE)));
    sys::file::ftruncate(fd, 20).unwrap();
    assert_eq!(store.code(&hash, &mut out), Err(Error::Corrupt(crate::io::CORRUPT_CODE)));
    let _ = sys::file::close(fd);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn pokes_never_block_and_agree_once_their_pages_land() {
    let prefix = prefix(931);
    remove_files(prefix.as_slice());
    let mut rng = Rng(3131);
    let mut config = small_config();
    config.pool_pages = 600;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut addresses: Vec<[u8; 20]> = Vec::new();
    let mut values: Vec<AccountValue> = Vec::new();
    for _ in 0..400 {
        let bytes = rng.bytes32();
        let mut address = [0u8; 20];
        address.copy_from_slice(&bytes[0..20]);
        let value = random_account(&mut rng, false);
        changes.set_account(&address, &value);
        addresses.push(address);
        values.push(value);
    }
    let holder = addresses[0];
    let mut slots: Vec<[u8; 32]> = Vec::new();
    let mut words: Vec<U256> = Vec::new();
    for _ in 0..300 {
        let slot = rng.bytes32();
        let word = rng.word();
        changes.set_slot(&holder, &slot, word);
        slots.push(slot);
        words.push(word);
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    store.reset_stats();
    let mut deferred = 0usize;
    for at in 0..60 {
        match store.poke_account(&addresses[at]).unwrap() {
            Some(found) => assert_eq!(found, Some(values[at])),
            None => deferred += 1,
        }
    }
    let mut absent = [0u8; 20];
    absent[0] = 0xee;
    absent[19] = 0x11;
    let mut slot_deferred = 0usize;
    for at in 0..80 {
        match store.poke_storage(&holder, &slots[at]).unwrap() {
            Some(found) => assert_eq!(found, words[at]),
            None => slot_deferred += 1,
        }
    }
    assert!(deferred > 30 && slot_deferred > 0);
    assert_eq!(store.stats().page_misses, 0);
    while store.prefetch_poll(true).unwrap() > 0 {}
    for at in 0..60 {
        assert_eq!(landed(&mut store, |store| store.poke_account(&addresses[at])), Some(values[at]));
    }
    for at in 0..80 {
        assert_eq!(landed(&mut store, |store| store.poke_storage(&holder, &slots[at])), words[at]);
    }
    assert_eq!(landed(&mut store, |store| store.poke_account(&absent)), None);
    assert_eq!(store.stats().page_misses, 0);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_cold_slot_brings_the_slot_after_it() {
    let prefix = prefix(935);
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.pool_pages = 600;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let holder = [7u8; 20];
    changes.set_account(&holder, &random_account(&mut Rng(3535), false));
    for slot in 0..2000u64 {
        changes.set_slot(&holder, &slot_at(slot), U256::from_u64(slot + 1));
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!(landed(&mut store, |store| store.poke_storage(&holder, &[0xff; 32])), U256::ZERO);
    let mut brought = 0;
    for slot in 0..1999u64 {
        if store.poke_storage(&holder, &slot_at(slot)).unwrap().is_none() {
            while store.prefetch_poll(true).unwrap() > 0 {}
            assert_eq!(store.poke_storage(&holder, &slot_at(slot + 1)).unwrap(), Some(U256::from_u64(slot + 2)));
            brought += 1;
        }
    }
    assert!(brought > 10);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn view_reads_report_missing_pages_and_match_the_store_once_loaded() {
    let prefix = prefix(934);
    remove_files(prefix.as_slice());
    let mut rng = Rng(3333);
    let mut config = small_config();
    config.pool_pages = 600;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut addresses: Vec<[u8; 20]> = Vec::new();
    for _ in 0..300 {
        let bytes = rng.bytes32();
        let mut address = [0u8; 20];
        address.copy_from_slice(&bytes[0..20]);
        changes.set_account(&address, &random_account(&mut rng, false));
        addresses.push(address);
    }
    for at in 0..3 {
        let count = if at == 0 { 3000 } else { 3 };
        for _ in 0..count {
            let slot = rng.bytes32();
            changes.set_slot(&addresses[at], &slot, rng.word());
        }
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut cold = Store::open(prefix.as_slice(), config).unwrap();
    let mut start = [0u8; 32];
    start[0] = 0x30;
    let mut end = [0u8; 32];
    end[0] = 0xa0;
    for at in 0..3 {
        let key = keccak::keccak256_20(&addresses[at]);
        let (low, high) = if at == 0 { (start, Some(&end)) } else { (ZERO, None) };
        let (viewed, needs) = read_slots(&mut cold, &key, &low, high);
        assert!(needs > 0 || at > 0);
        let mut wanted: Vec<([u8; 32], U256)> = Vec::new();
        cold.scan_storage(&key, &low, high, &mut |slot, value| {
            wanted.push((*slot, value));
            true
        })
        .unwrap();
        assert!(viewed.len() > 0);
        assert!(viewed == wanted);
        assert_eq!(read_slots(&mut cold, &key, &low, high).1, 0);
    }
    let heavy = keccak::keccak256_20(&addresses[0]);
    assert!(ask_range(&mut cold, Some(&heavy), &end, None, 64) > 0);
    let loading = cold.reader().scan_storage(&heavy, &mut Cursor::new(&end), None, |_, _| true);
    assert!(matches!(loading, Err(Miss::Need(_))));
    while cold.prefetch_poll(true).unwrap() > 0 {}
    assert!(read_slots(&mut cold, &heavy, &end, None).0.len() > 0);
    let absent = keccak::keccak256(b"absent");
    assert_eq!(read_account(&mut cold, &absent), None);
    drop(cold);
    remove_files(prefix.as_slice());
}

#[test]
fn prefetches_wait_out_retried_reads_and_resolve_every_level() {
    let prefix = prefix(997);
    remove_files(prefix.as_slice());
    let mut rng = Rng(9797);
    let mut config = small_config();
    config.pool_pages = 600;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let bytes = rng.bytes32();
    let mut holder = [0u8; 20];
    holder.copy_from_slice(&bytes[0..20]);
    let value = random_account(&mut rng, false);
    changes.set_account(&holder, &value);
    let mut slots: Vec<[u8; 32]> = Vec::new();
    let mut words: Vec<U256> = Vec::new();
    for _ in 0..300 {
        let slot = rng.bytes32();
        let word = rng.word();
        changes.set_slot(&holder, &slot, word);
        slots.push(slot);
        words.push(word);
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut cold = Store::open(prefix.as_slice(), config).unwrap();
    cold.reset_stats();
    cold.fault_reads(7);
    assert_eq!(cold.poke_storage(&holder, &slots[5]).unwrap(), None);
    while cold.prefetch_poll(true).unwrap() > 0 {}
    assert_eq!(cold.stats().read_retries, 7);
    assert_eq!(landed(&mut cold, |cold| cold.poke_storage(&holder, &slots[5])), words[5]);
    assert_eq!(landed(&mut cold, |cold| cold.poke_account(&holder)), Some(value));
    drop(cold);
    remove_files(prefix.as_slice());
}

#[test]
fn transient_and_short_page_reads_are_retried_until_the_budget_runs_out() {
    let prefix = prefix(936);
    remove_files(prefix.as_slice());
    let mut rng = Rng(3636);
    let mut config = small_config();
    config.pool_pages = 600;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut accounts: Vec<([u8; 20], AccountValue)> = Vec::new();
    for _ in 0..200 {
        let bytes = rng.bytes32();
        let mut address = [0u8; 20];
        address.copy_from_slice(&bytes[0..20]);
        let value = random_account(&mut rng, false);
        changes.set_account(&address, &value);
        (0..20).for_each(|_| changes.set_slot(&address, &rng.bytes32(), full_word(&mut rng)));
        accounts.push((address, value));
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    assert!(store.allocated_pages() > 80);
    drop(store);
    config.pool_pages = 64;
    let mut cold = Store::open(prefix.as_slice(), config).unwrap();
    cold.reset_stats();
    cold.fault_reads(7);
    for at in 0..100 {
        assert_eq!(cold.account(&accounts[at].0).unwrap(), Some(accounts[at].1));
    }
    assert_eq!(cold.stats().read_retries, 7);
    cold.fault_reads(1000);
    let mut failed = 0usize;
    for at in 100..200 {
        if cold.account(&accounts[at].0).is_err() {
            failed += 1;
        }
    }
    assert!(failed > 0);
    cold.fault_reads(0);
    for at in 100..200 {
        assert_eq!(cold.account(&accounts[at].0).unwrap(), Some(accounts[at].1));
    }
    for at in 0..200 {
        cold.fault_reads(3);
        assert_eq!(cold.account(&accounts[at].0).unwrap(), Some(accounts[at].1));
    }
    drop(cold);
    remove_files(prefix.as_slice());
}

fn model_storage(model: &Model, key: &[u8; 32]) -> ([u8; 32], Vec<([u8; 32], U256)>) {
    let root = match model.accounts.get(key) {
        Some(value) => value.storage_root,
        None => EMPTY_STORAGE_ROOT,
    };
    let slots = model.slots.range((*key, [0u8; 32])..=(*key, [0xffu8; 32])).map(|((_, slot), value)| (*slot, *value)).collect();
    (root, slots)
}

struct ScrubCheck {
    seen: BTreeSet<[u8; 32]>,
    partial: Option<([u8; 32], [u8; 32], Vec<([u8; 32], U256)>)>,
    aborts: u64,
    wholes: u64,
}

impl ScrubCheck {
    fn new() -> ScrubCheck {
        ScrubCheck { seen: BTreeSet::new(), partial: None, aborts: 0, wholes: 0 }
    }

    fn visit(&mut self, model: &Model, key: &[u8; 32], root: &[u8; 32], slots: &[([u8; 32], U256)], part: crate::scrub::Part, unique: bool) {
        let finished = match part {
            crate::scrub::Part::Whole => {
                assert!(self.partial.is_none());
                Some((*key, *root, slots.to_vec()))
            }
            crate::scrub::Part::Abort => {
                assert!(self.partial.take().map(|(held, _, _)| held) == Some(*key) || slots.is_empty());
                self.aborts += 1;
                None
            }
            crate::scrub::Part::More | crate::scrub::Part::Last => {
                let mut held = match self.partial.take() {
                    Some(held) => held,
                    None => (*key, *root, Vec::new()),
                };
                assert!(held.0 == *key && held.1 == *root);
                held.2.extend_from_slice(slots);
                if part == crate::scrub::Part::Last {
                    Some(held)
                } else {
                    self.partial = Some(held);
                    None
                }
            }
        };
        if let Some((key, root, slots)) = finished {
            self.wholes += 1;
            if unique {
                assert!(self.seen.insert(key));
            }
            let (want_root, want_slots) = model_storage(model, &key);
            assert!(root == want_root);
            assert!(slots == want_slots);
        }
    }
}

fn scrub_pass(store: &mut Store, model: &Model, max_pages: u64, extent_cap: u64) -> (BTreeSet<[u8; 32]>, crate::scrub::ScrubStep) {
    let mut check = ScrubCheck::new();
    let mut total = crate::scrub::ScrubStep::default();
    let passes = store.scrub_passes();
    let mut steps = 0u64;
    while store.scrub_passes() == passes {
        let step = store.scrub_step(max_pages, extent_cap, |key, root, slots, part| check.visit(model, key, root, slots, part, true)).unwrap();
        total.pages += step.pages;
        total.accounts += step.accounts;
        total.storage_accounts += step.storage_accounts;
        total.slots += step.slots;
        total.big_started += step.big_started;
        total.big_done += step.big_done;
        total.unstable += step.unstable;
        steps += 1;
        assert!(steps < 100_000);
    }
    assert!(check.partial.is_none());
    assert_eq!(check.aborts, 0);
    (check.seen, total)
}

#[test]
fn scrub_sees_every_storage_account_once_per_pass_and_consistently_between_commits() {
    let path = prefix(995);
    remove_files(path.as_slice());
    let universe = universe(0x5c4b, 300);
    let mut rng = Rng(995);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut config = small_config();
    config.checkpoint_dirty_pages = 24;
    let mut store = Store::create(path.as_slice(), config).unwrap();
    let mut edge = [0xffu8; 32];
    edge[0] = 0x7f;
    changes.clear();
    for key in [edge, [0xffu8; 32], [0u8; 32]] {
        let value = random_account(&mut rng, true);
        changes.set_account_hashed(&key, &value);
        model.accounts.insert(key, value);
        let slot = rng.bytes32();
        changes.set_slot_hashed(&key, &slot, U256::ONE);
        model.slots.insert((key, slot), U256::ONE);
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    let mut number = 2u64;
    commit_to(&mut store, &mut rng, &mut model, &universe, &mut number, 400, 10);
    let wanted: BTreeSet<[u8; 32]> = model
        .accounts
        .iter()
        .filter(|(key, value)| value.storage_root != EMPTY_STORAGE_ROOT || !model_storage(&model, key).1.is_empty())
        .map(|(key, _)| *key)
        .collect();
    let (seen, total) = scrub_pass(&mut store, &model, 6, 1 << 20);
    assert!(wanted.is_subset(&seen));
    for key in seen.difference(&wanted) {
        assert!(model_storage(&model, key).1.is_empty());
    }
    assert_eq!(total.big_started, 0);
    assert_eq!(total.accounts, model.accounts.len() as u64);
    assert_eq!(total.slots, model.slots.len() as u64);
    let (incremental, chunked) = scrub_pass(&mut store, &model, 2, 1);
    assert!(incremental == seen);
    assert!(chunked.big_started > 3);
    assert_eq!(chunked.big_done, chunked.big_started);
    assert_eq!(chunked.slots, model.slots.len() as u64);
    let mut check = ScrubCheck::new();
    let mut visits = 0u64;
    let mut unstable = 0u64;
    let mut big_done = 0u64;
    let passes = store.scrub_passes();
    while store.scrub_passes() < passes + 3 || store.stats().checkpoints <= 4 {
        let step = store.scrub_step(2, 2, |key, root, slots, part| check.visit(&model, key, root, slots, part, false)).unwrap();
        visits += step.storage_accounts;
        unstable += step.unstable;
        big_done += step.big_done;
        build_block(&mut rng, &mut model, &universe, &mut changes, 30);
        store.commit(&block_info(number), &mut changes).unwrap();
        number += 1;
    }
    assert!(unstable > 0);
    assert!(big_done > 0);
    assert_eq!(check.aborts, unstable);
    assert!(visits > 3 * wanted.len() as u64 / 2);
    drop(store);
    remove_files(path.as_slice());
}

#[test]
fn a_pool_that_tills_its_memory_ahead_keeps_every_page_while_frames_are_left() {
    let path = prefix(989);
    remove_files(path.as_slice());
    let mut rng = Rng(995);
    let mut config = small_config();
    config.pool_pages = 1 << 14;
    config.wal_segment_bytes = 4 << 20;
    let mut store = Store::create(path.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut accounts: Vec<([u8; 32], AccountValue)> = Vec::new();
    for number in 1..=10u64 {
        changes.clear();
        for _ in 0..1_000 {
            let (key, value) = (rng.bytes32(), random_account(&mut rng, false));
            changes.set_account_hashed(&key, &value);
            (0..20).for_each(|_| changes.set_slot_hashed(&key, &rng.bytes32(), full_word(&mut rng)));
            accounts.push((key, value));
        }
        store.commit(&block_info(number), &mut changes).unwrap();
        store.checkpoint().unwrap();
    }
    drop(store);
    let mut store = Store::open(path.as_slice(), config).unwrap();
    store.reset_stats();
    for (key, value) in accounts.iter().chain(accounts.iter()) {
        assert_eq!(store.account_hashed(key).unwrap(), Some(*value));
    }
    assert!(store.stats().page_misses > 4_000);
    assert_eq!(store.stats().page_evictions, 0);
    drop(store);
    remove_files(path.as_slice());
}

#[test]
fn a_commit_finds_every_page_it_changes_once_they_were_asked_for() {
    let path = prefix(1011);
    remove_files(path.as_slice());
    let mut rng = Rng(1011);
    let mut config = small_config();
    config.pool_pages = 512;
    let mut store = Store::create(path.as_slice(), config).unwrap();
    let value = random_account(&mut rng, true);
    let accounts: Vec<[u8; 32]> = (0..60).map(|_| rng.bytes32()).collect();
    let mut changes = ChangeSet::new();
    for (index, account) in accounts.iter().enumerate() {
        changes.set_account_hashed(account, &value);
        for _ in 0..if index % 6 == 0 { 150 } else { 8 } {
            changes.set_slot_hashed(account, &rng.bytes32(), U256::ONE);
        }
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    assert!(accounts.iter().enumerate().all(|(index, account)| (store.storage_home(account).unwrap() == Home::Inline) == (index % 6 != 0)));
    store.checkpoint().unwrap();
    drop(store);
    for (number, warm) in [(2, false), (3, true)] {
        let mut store = Store::open(path.as_slice(), config).unwrap();
        changes.clear();
        for account in accounts.iter().take(13) {
            changes.set_slot_hashed(account, &rng.bytes32(), U256::ONE);
        }
        for account in accounts.iter().take(13).chain(accounts.iter().skip(40)) {
            if warm {
                store.account_hashed(account).unwrap();
            }
            changes.set_account_hashed(account, &random_account(&mut rng, true));
        }
        store.bring_changes(&mut changes).unwrap();
        while store.prefetch_poll(true).unwrap() > 0 {}
        let before = store.stats();
        assert!(before.page_reads > 3);
        store.commit(&block_info(number), &mut changes).unwrap();
        let after = store.stats();
        assert_eq!((after.page_misses, after.page_waits), (before.page_misses, before.page_waits));
        store.checkpoint().unwrap();
    }
    remove_files(path.as_slice());
}

#[test]
fn sealing_sorts_by_whole_keys_and_keeps_the_last_of_equal_ones() {
    let mut rng = Rng(77);
    let heads: Vec<[u8; 32]> = (0..5).map(|_| rng.bytes32()).collect();
    let mut key = |rng: &mut Rng| {
        let mut key = heads[rng.below(5) as usize];
        key[8 + rng.below(24) as usize] ^= rng.below(3) as u8;
        key
    };
    let mut changes = ChangeSet::new();
    for round in 0..4u64 {
        changes.clear();
        let mut accounts: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        let mut slots: BTreeMap<([u8; 32], [u8; 32]), U256> = BTreeMap::new();
        for nonce in 0..300 + round {
            let mut value = AccountValue::empty();
            value.nonce = nonce;
            let account = key(&mut rng);
            changes.set_account_hashed(&account, &value);
            accounts.insert(account, nonce);
            let (owner, slot) = (key(&mut rng), key(&mut rng));
            changes.set_slot_hashed(&owner, &slot, U256([nonce, 0, 0, 0]));
            slots.insert((owner, slot), U256([nonce, 0, 0, 0]));
        }
        changes.seal().unwrap();
        assert!(changes.accounts.iter().map(|change| (change.key, change.value.unwrap().nonce)).eq(accounts.into_iter()));
        assert!(changes.slots.iter().map(|change| ((change.account_key, change.slot_key), change.value)).eq(slots.into_iter()));
    }
}

#[test]
fn keys_compare_like_their_bytes_wherever_they_first_differ() {
    let mut rng = Rng(78);
    for _ in 0..4000 {
        let left = rng.bytes32();
        let mut right = left;
        if rng.below(4) > 0 {
            right[rng.below(32) as usize] ^= 1 << rng.below(8);
            right[rng.below(32) as usize] ^= 1 << rng.below(8);
        }
        let (from, to) = (rng.below(33) as usize, rng.below(33) as usize);
        let expected = left[..from].cmp(&right[..to]) as i32;
        assert_eq!(crate::codec::compare(&left[..from], &right[..to]), expected);
    }
}

#[test]
fn prefetched_ranges_scan_without_blocking_misses() {
    let prefix = prefix(932);
    remove_files(prefix.as_slice());
    let mut rng = Rng(3232);
    let mut config = small_config();
    config.pool_pages = 600;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut addresses: Vec<[u8; 20]> = Vec::new();
    for _ in 0..400 {
        let bytes = rng.bytes32();
        let mut address = [0u8; 20];
        address.copy_from_slice(&bytes[0..20]);
        changes.set_account(&address, &random_account(&mut rng, false));
        addresses.push(address);
    }
    let holder = addresses[0];
    for _ in 0..2000 {
        let slot = rng.bytes32();
        changes.set_slot(&holder, &slot, rng.word());
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let holder_key = keccak::keccak256_20(&holder);
    let mut start = [0u8; 32];
    start[0] = 0x40;
    let mut end = [0u8; 32];
    end[0] = 0x80;
    let mut cold = Store::open(prefix.as_slice(), config).unwrap();
    cold.account_hashed(&holder_key).unwrap();
    cold.reset_stats();
    let mut cold_accounts = 0usize;
    cold.scan_accounts(&start, Some(&end), &mut |_, _| {
        cold_accounts += 1;
        true
    })
    .unwrap();
    let mut cold_slots = 0usize;
    cold.scan_storage(&holder_key, &start, Some(&end), &mut |_, _| {
        cold_slots += 1;
        true
    })
    .unwrap();
    assert!(cold.stats().page_reads > 0);
    drop(cold);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    store.account_hashed(&holder_key).unwrap();
    store.reset_stats();
    assert_eq!(ask_range(&mut store, Some(&holder_key), &start, Some(&end), 2), 2);
    let accounts_issued = ask_range(&mut store, None, &start, Some(&end), 1000);
    let slots_issued = ask_range(&mut store, Some(&holder_key), &start, Some(&end), 1000);
    assert!(accounts_issued > 0 && slots_issued > 0);
    while store.prefetch_poll(true).unwrap() > 0 {}
    let mut accounts = 0usize;
    store.scan_accounts(&start, Some(&end), &mut |_, _| {
        accounts += 1;
        true
    })
    .unwrap();
    let mut slots = 0usize;
    store.scan_storage(&holder_key, &start, Some(&end), &mut |_, _| {
        slots += 1;
        true
    })
    .unwrap();
    assert_eq!(accounts, cold_accounts);
    assert_eq!(slots, cold_slots);
    assert!(accounts > 0 && slots > 0);
    assert_eq!(store.stats().page_misses, 0);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_frontier_is_written_while_its_pages_are_merged() {
    let mut rng = Rng(9107);
    let capacity = Frontier::bytes_for(5);
    let mut frontier = Frontier::new(capacity, PageBacking::Transparent).unwrap();
    let trie = frontier.create(5).unwrap();
    let mut refs: BTreeMap<usize, [u8; 32]> = BTreeMap::new();
    let mut write = |frontier: &mut Frontier, count: usize| {
        for _ in 0..count {
            let index = rng.below(1 << 20) as usize;
            let bytes = rng.bytes32();
            frontier.cells(trie).put(5, index, TAG_HASH, bytes.as_slice());
            refs.insert(index, bytes);
        }
    };
    write(&mut frontier, 20_000);
    frontier.merge_pages(std::time::Duration::from_micros(50));
    write(&mut frontier, 200_000);
    std::thread::sleep(Duration::from_millis(20));
    let (merged, small) = frontier.merged_pages();
    assert_eq!(merged + small, frontier.used() / sysraw::memory::PAGE_2M);
    for (index, bytes) in refs.iter() {
        assert_eq!(frontier.cells(trie).get(5, *index), (TAG_HASH, bytes.as_slice()));
    }
}

#[test]
fn blocks_refused_at_the_start_are_merged_once_the_kernel_has_room() {
    let room = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&room);
    let merger = Merger::start(300, Duration::from_micros(20), move |block| block >= 100 && seen.load(Ordering::Relaxed)).unwrap();
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(merger.counts(), (0, 300));
    room.store(true, Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(20);
    while merger.counts() != (200, 100) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_merger_that_rests_ends_when_it_is_dropped() {
    let merger = Merger::start(3, Duration::from_millis(1), |_| false).unwrap();
    let began = Instant::now();
    drop(merger);
    assert!(began.elapsed() < Duration::from_secs(2));
}

struct Shelf {
    looked: Arc<std::sync::Mutex<Vec<(i32, u64)>>>,
}

impl Maps for Shelf {
    fn load(&self, file: i32) -> bool {
        file > 0
    }

    fn size(&self, file: i32) -> u64 {
        [0, 500 * WINDOW + 1, 0, 3 * WINDOW][file as usize]
    }

    fn count(&self, file: i32, at: u64, _: u64) -> u64 {
        self.looked.lock().unwrap().push((file, at));
        2
    }
}

#[test]
fn every_part_of_the_files_that_can_be_held_is_looked_up_in_each_round() {
    let looked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let extents = Extents::start(Shelf { looked: Arc::clone(&looked) }, vec![-1, 0, 1, 2, 3], Duration::from_millis(50)).unwrap();
    let every: Vec<(i32, u64)> = (0..501).map(|index| (1, index * WINDOW)).chain((0..3).map(|index| (3, index * WINDOW))).collect();
    let deadline = Instant::now() + Duration::from_secs(20);
    while looked.lock().unwrap().len() < 2 * every.len() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(extents.held(), 2 * every.len() as u64);
    drop(extents);
    let looked = looked.lock().unwrap();
    assert_eq!((&looked[..every.len()], &looked[every.len()..2 * every.len()]), (every.as_slice(), every.as_slice()));
}

#[test]
fn files_that_cannot_be_held_are_left_alone() {
    let looked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let extents = Extents::start(Shelf { looked: Arc::clone(&looked) }, vec![-1, 0], Duration::from_secs(1000)).unwrap();
    let began = Instant::now();
    drop(extents);
    assert!(looked.lock().unwrap().is_empty() && began.elapsed() < Duration::from_secs(2));
}

#[test]
fn wide_sum_changes_with_every_single_bit_flip_and_with_length() {
    let mut rng = Rng(0x5eed);
    for len in [0usize, 1, 7, 8, 9, 63, 64, 65, 127, 128, 200, 4096, 4100] {
        let mut bytes: Vec<u8> = (0..len).map(|_| rng.below(256) as u8).collect();
        let sum = crate::codec::wide_sum(bytes.as_slice());
        for bit in 0..len * 8 {
            bytes[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(crate::codec::wide_sum(bytes.as_slice()), sum, "len {} bit {}", len, bit);
            bytes[bit / 8] ^= 1 << (bit % 8);
        }
        bytes.push(0);
        assert_ne!(crate::codec::wide_sum(bytes.as_slice()), sum);
    }
    let zeros = [0u8; 4096];
    let mut seen = BTreeSet::new();
    for len in 0..=4096usize {
        assert!(seen.insert(crate::codec::wide_sum(&zeros[0..len])));
    }
}

#[test]
fn unwound_changes_restore_every_key_the_block_touched() {
    let prefix = prefix(998);
    remove_files(prefix.as_slice());
    let universe = universe(13, 150);
    let mut rng = Rng(505);
    let mut model = empty_model();
    let mut snapshots: Vec<Model> = vec![model.clone()];
    let mut changes = ChangeSet::new();
    let mut config = small_config();
    config.undo_blocks = 8;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut number = 1u64;
    while number <= 12 {
        build_block(&mut rng, &mut model, &universe, &mut changes, 15);
        store.commit(&block_info(number), &mut changes).unwrap();
        snapshots.push(model.clone());
        number += 1;
    }
    let mut restored = ChangeSet::new();
    let mut undone = 0u64;
    while undone < 6 {
        store.undo_changes(1, &mut restored).unwrap();
        assert_eq!(store.unwind().unwrap(), block_info(12 - undone));
        let mut replayed = snapshots[(12 - undone) as usize].clone();
        for change in restored.accounts.iter() {
            match change.value {
                Some(value) => {
                    replayed.accounts.insert(change.key, value);
                }
                None => {
                    replayed.accounts.remove(&change.key);
                }
            }
        }
        for change in restored.slots.iter() {
            if change.value.is_zero() {
                replayed.slots.remove(&(change.account_key, change.slot_key));
            } else {
                replayed.slots.insert((change.account_key, change.slot_key), change.value);
            }
        }
        let expected = &snapshots[(11 - undone) as usize];
        assert!(restored.accounts.len() + restored.slots.len() > 0);
        assert!(replayed.accounts == expected.accounts);
        assert!(replayed.slots == expected.slots);
        check(&mut store, expected, &universe, &mut rng);
        undone += 1;
    }
    remove_files(prefix.as_slice());
}

#[test]
fn changes_that_undo_several_blocks_can_be_read_without_unwinding() {
    let prefix = prefix(1003);
    remove_files(prefix.as_slice());
    let universe = universe(17, 150);
    let mut rng = Rng(909);
    let mut model = empty_model();
    let mut snapshots: Vec<Model> = vec![model.clone()];
    let mut changes = ChangeSet::new();
    let mut config = small_config();
    config.undo_blocks = 8;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    for number in 1..13u64 {
        build_block(&mut rng, &mut model, &universe, &mut changes, 15);
        store.commit(&block_info(number), &mut changes).unwrap();
        snapshots.push(model.clone());
    }
    for blocks in 0..9usize {
        store.undo_changes(blocks, &mut changes).unwrap();
        changes.seal().unwrap();
        let mut undone = snapshots[12].clone();
        for change in changes.accounts.iter() {
            match change.value {
                Some(value) => undone.accounts.insert(change.key, value),
                None => undone.accounts.remove(&change.key),
            };
        }
        for change in changes.slots.iter() {
            if change.value.is_zero() {
                undone.slots.remove(&(change.account_key, change.slot_key));
            } else {
                undone.slots.insert((change.account_key, change.slot_key), change.value);
            }
        }
        assert!(undone.accounts == snapshots[12 - blocks].accounts, "{} blocks", blocks);
        assert!(undone.slots == snapshots[12 - blocks].slots, "{} blocks", blocks);
    }
    let mut read = snapshots[12].clone();
    let mut bytes = Vec::new();
    for back in 0..8usize {
        assert!(store.record_back(back, &mut bytes).unwrap());
        assert!(back > 0 || bytes.as_slice() == store.last_record());
        assert_eq!(record::block(bytes.as_slice()), 12 - back as u64);
        record::olds(bytes.as_slice(), |trie, path, old| {
            if *trie == record::ACCOUNT_TRIE {
                match decode_account(old) {
                    Some((value, _)) => read.accounts.insert(*path, value),
                    None => read.accounts.remove(path),
                };
            } else {
                match decode_word(old).unwrap() {
                    U256::ZERO => read.slots.remove(&(*trie, *path)),
                    value => read.slots.insert((*trie, *path), value),
                };
            }
        })
        .unwrap();
        assert!(read.accounts == snapshots[11 - back].accounts && read.slots == snapshots[11 - back].slots, "{} back", back);
    }
    assert_eq!(store.record_back(8, &mut bytes), Ok(false));
    assert_eq!(store.undo_changes(9, &mut changes), Err(Error::NothingToUnwind));
    assert_eq!(store.head(), block_info(12));
    check(&mut store, &snapshots[12], &universe, &mut rng);
    remove_files(prefix.as_slice());
}

#[test]
fn records_built_from_hot_values_unwind_to_the_committed_slots() {
    let prefix = prefix(97);
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    let holder = [0x5au8; 20];
    let mut value = AccountValue::empty();
    value.nonce = 1;
    let slots: Vec<[u8; 32]> = (0..12u64).map(|slot| U256::from_u64(slot * 7 + 1).to_be_bytes()).collect();
    let mut number = 1u64;
    let mut history: Vec<Vec<U256>> = Vec::new();
    while number <= 4 {
        let mut changes = ChangeSet::new();
        changes.set_account(&holder, &value);
        let words: Vec<U256> = (0..slots.len() as u64).map(|slot| U256::from_u64(number * 100 + slot)).collect();
        for (slot, word) in slots.iter().zip(words.iter()) {
            changes.set_slot(&holder, slot, *word);
        }
        if number > 1 {
            for slot in slots.iter().step_by(3) {
                let _ = store.storage(&holder, slot).unwrap();
            }
        }
        store.commit(&block_info(number), &mut changes).unwrap();
        history.push(words);
        number += 1;
    }
    let mut undone = 3usize;
    while undone > 0 {
        let _ = store.unwind().unwrap();
        let expected = &history[undone - 1];
        let account_key = keccak::keccak256_20(&holder);
        for (slot, word) in slots.iter().zip(expected.iter()) {
            assert_eq!(store.storage_hashed(&account_key, &keccak::keccak256_32(slot)).unwrap(), *word);
            assert_eq!(store.storage(&holder, slot).unwrap(), *word);
        }
        undone -= 1;
    }
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn hot_cache_fills_empty_ways_and_then_evicts_the_entry_nobody_read() {
    let ways = crate::hot::WAYS as u8;
    let holder = [0x77u8; 20];
    let mut hot = crate::hot::HotCache::new(1, 1);
    let mut value = AccountValue::empty();
    let mut index = 0u8;
    while index < ways {
        value.nonce = index as u64 + 1;
        hot.put_account(&[index; 20], HotAccount { key: [index; 32], value: Some(value), home: None });
        hot.put_slot(&holder, &[index; 32], U256::from_u64(index as u64 + 10));
        index += 1;
    }
    for index in (0..ways).filter(|index| *index != 5) {
        assert_eq!(hot.account(&[index; 20]).and_then(|account| account.value).map(|value| value.nonce), Some(index as u64 + 1));
        assert_eq!(hot.slot(&holder, &[index; 32]), Some(U256::from_u64(index as u64 + 10)));
    }
    let absent = HotAccount { key: [90; 32], value: None, home: Some(Home::Empty) };
    hot.put_account(&[90; 20], absent);
    hot.put_slot(&holder, &[90; 32], U256::from_u64(99));
    assert_eq!(hot.account(&[90; 20]), Some(absent));
    assert_eq!(hot.slot(&holder, &[90; 32]), Some(U256::from_u64(99)));
    for index in 0..ways {
        assert_eq!(hot.account(&[index; 20]).is_some(), index != 5);
        assert_eq!(hot.slot(&holder, &[index; 32]).is_some(), index != 5);
    }
}

#[test]
fn zero_bytes_flags_exactly_the_zero_bytes() {
    let mut rng = Rng(0x2e20);
    for _ in 0..100_000 {
        let mut bytes = rng.next().to_le_bytes();
        let shape = rng.next();
        for (at, byte) in bytes.iter_mut().enumerate() {
            match (shape >> (at * 2)) & 3 {
                0 => *byte = 0,
                1 => *byte = 1,
                2 => *byte = 0x80,
                _ => {}
            }
        }
        let expected = bytes.map(|byte| if byte == 0 { 0x80 } else { 0 });
        assert_eq!(crate::hot::zero_bytes(u64::from_le_bytes(bytes)).to_le_bytes(), expected, "{:x?}", bytes);
    }
}

#[test]
fn a_cleared_hot_cache_never_finds_an_old_entry_beside_a_new_one() {
    let mut hot = crate::hot::HotCache::new(1, 1);
    let holder = [0x33u8; 20];
    let word = |index: u64| U256::from_u64(index).to_be_bytes();
    for round in 0..100_000u64 {
        for index in 0..8 {
            hot.put_slot(&holder, &word(round * 8 + index), U256::ONE);
        }
        hot.clear();
        for index in 0..4 {
            hot.put_slot(&holder, &word(round * 8 + index), U256::ZERO);
        }
        for index in 4..8 {
            assert_eq!(hot.slot(&holder, &word(round * 8 + index)), None);
        }
        hot.clear();
    }
}

#[test]
fn hot_cache_never_serves_a_stale_value() {
    let mut hot = crate::hot::HotCache::new(8, 256);
    let mut rng = Rng(0x407);
    let mut model: BTreeMap<(u8, u64), u64> = BTreeMap::new();
    let mut hits = 0u64;
    for step in 0..200_000u64 {
        let holder = (rng.next() % 5) as u8;
        let slot = (rng.next() % 900) * (rng.next() % 2 + 1);
        let word = U256::from_u64(slot).to_be_bytes();
        match rng.next() % 20_000 {
            0 => {
                hot.clear();
                model.clear();
            }
            1..=8_000 => {
                hot.put_slot(&[holder; 20], &word, U256::from_u64(step));
                model.insert((holder, slot), step);
            }
            _ => {
                if let Some(value) = hot.slot(&[holder; 20], &word) {
                    assert_eq!(Some(value), model.get(&(holder, slot)).map(|value| U256::from_u64(*value)));
                    hits += 1;
                }
            }
        }
    }
    assert!(hits > 10_000);
}

#[test]
fn hot_cache_keeps_the_read_set_through_a_scan() {
    let mut hot = crate::hot::HotCache::new(1, 512);
    let holder = [0x55u8; 20];
    let word = |index: u64| U256::from_u64(index).to_be_bytes();
    for index in 0..1024u64 {
        hot.put_slot(&holder, &word(index), U256::from_u64(index));
        hot.slot(&holder, &word(index));
    }
    for cold in 10_000..14_000u64 {
        hot.put_slot(&holder, &word(cold), U256::ZERO);
        let index = cold % 1024;
        hot.slot(&holder, &word(index));
    }
    let kept = (0..1024u64).filter(|index| hot.slot(&holder, &word(*index)).is_some()).count();
    assert!(kept > 1000, "{}", kept);
}

#[test]
fn hot_cache_keeps_keys_that_differ_only_in_middle_bytes() {
    let mut hot = crate::hot::HotCache::new(4096, 4096);
    let holder = [0x77u8; 20];
    let mut index = 0u8;
    while index < 32 {
        let mut address = [0x11u8; 20];
        address[8 + (index % 4) as usize] = index;
        hot.put_account(&address, HotAccount { key: [index; 32], value: None, home: None });
        for at in [8usize, 20usize] {
            let mut slot = [0x22u8; 32];
            slot[at + (index % 4) as usize] = index;
            hot.put_slot(&holder, &slot, U256::from_u64(index as u64));
        }
        index += 1;
    }
    index = 0;
    while index < 32 {
        let mut address = [0x11u8; 20];
        address[8 + (index % 4) as usize] = index;
        assert_eq!(hot.account(&address).map(|account| account.key), Some([index; 32]));
        for at in [8usize, 20usize] {
            let mut slot = [0x22u8; 32];
            slot[at + (index % 4) as usize] = index;
            assert_eq!(hot.slot(&holder, &slot), Some(U256::from_u64(index as u64)));
        }
        index += 1;
    }
}

#[test]
fn blocks_go_on_beside_a_slow_checkpoint_until_four_of_them_wait() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.pool_pages = 1024;
    config.checkpoint_dirty_pages = 32;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut reading = Some(store.lull().read());
    let universe = universe(47, 4000);
    let mut rng = Rng(23);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut number = 1u64;
    let mut most = 0usize;
    let created = store.stats();
    while store.stats().checkpoints == created.checkpoints {
        assert_eq!(store.stats().checkpoint_join_nanos, created.checkpoint_join_nanos);
        most = most.max(store.dirty_pages());
        reading = reading.filter(|_| most < 96);
        build_block(&mut rng, &mut model, &universe, &mut changes, 4);
        store.commit(&block_info(number), &mut changes).unwrap();
        number += 1;
    }
    assert!((96..128).contains(&most), "{}", most);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!(store.head(), block_info(number - 1));
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

fn file_bytes(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let name = crate::io::path(prefix, suffix);
    std::fs::read(std::str::from_utf8(&name[..name.len() - 1]).unwrap()).unwrap()
}

#[test]
fn a_checkpoint_writes_only_while_nobody_reads_and_never_holds_up_its_join() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.pool_pages = 512;
    config.checkpoint_dirty_pages = 0;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let universe = universe(43, 400);
    let mut rng = Rng(19);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let suffixes = [".pages", ".tab0", ".tab1", ".gen0", ".gen1"];
    let mut number = 1u64;
    for joined in [false, true] {
        for _ in 0..20 {
            build_block(&mut rng, &mut model, &universe, &mut changes, 10);
            store.commit(&block_info(number), &mut changes).unwrap();
            number += 1;
        }
        let before = suffixes.map(|suffix| file_bytes(prefix.as_slice(), suffix.as_bytes()));
        let reading = store.lull().read();
        store.checkpoint_background(FAULT_NONE).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(60));
        assert!(suffixes.map(|suffix| file_bytes(prefix.as_slice(), suffix.as_bytes())) == before);
        if joined {
            store.checkpoint_settle().unwrap();
            drop(reading);
        } else {
            drop(reading);
            let began = std::time::Instant::now();
            while file_bytes(prefix.as_slice(), b".meta") == before[3] {
                assert!(began.elapsed().as_secs() < 20);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            store.checkpoint_settle().unwrap();
        }
        assert_eq!(store.generation().lsn, number - 1);
    }
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!(store.generation().lsn, number - 1);
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_checkpoint_started_by_a_stride_is_not_spread() {
    let prefix = fresh_prefix();
    let mut config = small_config();
    config.pool_pages = 512;
    config.checkpoint_dirty_pages = 0;
    config.checkpoint_spread = 100;
    config.checkpoint_blocks = 40;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let universe = universe(41, 400);
    let mut rng = Rng(17);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut number = 1u64;
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 1);
    store.checkpoint_background(FAULT_NONE).unwrap();
    store.checkpoint_settle().unwrap();
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 39);
    std::thread::sleep(Duration::from_secs(2));
    build_block(&mut rng, &mut model, &universe, &mut changes, 10);
    let mut end = block_info(72);
    end.parent_hash = store.head().hash;
    let (written, began) = (store.stats().page_writes, sys::time::monotonic_nanos());
    store.commit_stride(&end, &mut changes).unwrap();
    while !store.checkpoint_idle() {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(sys::time::monotonic_nanos() - began < 1_000_000_000);
    store.checkpoint_settle().unwrap();
    assert!(store.stats().page_writes - written >= 20);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!(store.head(), end);
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_cached_storage_location_follows_growth_wipes_and_unwinds() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x10ca);
    let mut config = small_config();
    config.pool_pages = 1024;
    config.hot_slot_sets = 1;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let address = [0x4cu8; 20];
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    write_slots(&mut store, 1, &address, &mut rng, &[(0, 1)], &mut model);
    let mut commit = |store: &mut Store, number: u64, writes: &[(u64, u64)], model: &mut BTreeMap<u64, u64>| {
        let mut changes = ChangeSet::new();
        for (index, value) in writes.iter() {
            changes.set_slot(&address, &slot_at(*index), word_at(*value));
            if *value == 0 { model.remove(index) } else { model.insert(*index, *value) };
        }
        store.commit(&block_info(number), &mut changes).unwrap();
        check_slots(store, &address, model, 6_000);
    };
    let mut number = 2u64;
    let mut size = 4u64;
    while size <= 4_096 {
        let writes: Vec<(u64, u64)> = (0..size).map(|index| (index, index + number)).collect();
        commit(&mut store, number, writes.as_slice(), &mut model);
        number += 1;
        size *= 4;
    }
    let grown = model.clone();
    let cleared: Vec<(u64, u64)> = model.keys().map(|index| (*index, 0)).collect();
    commit(&mut store, number, cleared.as_slice(), &mut model);
    store.unwind().unwrap();
    model = grown;
    check_slots(&mut store, &address, &model, 6_000);
    let kept: Vec<(u64, u64)> = model.keys().skip(3).map(|index| (*index, 0)).collect();
    commit(&mut store, number, kept.as_slice(), &mut model);
    let mut changes = ChangeSet::new();
    changes.delete_account(&address);
    store.commit(&block_info(number + 1), &mut changes).unwrap();
    model.clear();
    check_slots(&mut store, &address, &model, 64);
    write_slots(&mut store, number + 2, &address, &mut rng, &[(9, 5)], &mut model);
    check_slots(&mut store, &address, &model, 64);
    drop(store);
    remove_files(prefix.as_slice());
}

fn log_record(rng: &mut Rng, lsn: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    record::begin(&mut bytes, lsn, &rng.bytes32(), &rng.bytes32());
    for _ in 0..rng.below(600) {
        bytes.extend_from_slice(rng.next().to_le_bytes().as_slice());
    }
    record::finish(&mut bytes, record::KIND_APPLY, lsn);
    bytes
}

#[test]
fn a_range_ending_at_a_page_boundary_leaves_the_next_page_alone() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0xe4d);
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    let (key, mut changes) = (rng.bytes32(), ChangeSet::new());
    changes.set_account_hashed(&key, &random_account(&mut rng, false));
    (0..2_000).for_each(|_| changes.set_slot_hashed(&key, &rng.bytes32(), full_word(&mut rng)));
    store.commit(&block_info(1), &mut changes).unwrap();
    let Home::Stored(storage) = store.storage_home(&key).unwrap() else { panic!("so many slots are a storage of their own") };
    let roster = store.roster().clone();
    let leaves: Vec<(u64, u64)> = roster.between(storage, 0, u64::MAX).map(|place| (place.lower(), place.page())).collect();
    assert!(leaves.len() > 30);
    let bare = crate::view::Held::default();
    let asked = |end: &[u8; 32]| {
        let mut gaps = Vec::new();
        crate::view::StoreRead::new(&bare, &roster).storage_gaps(storage, &ZERO, Some(end), 1_000, &mut gaps).unwrap();
        gaps
    };
    for at in 1..leaves.len() {
        let mut end = crate::view::head_key(leaves[at].0);
        let before: Vec<u64> = leaves[..at].iter().map(|leaf| leaf.1).collect();
        assert_eq!(asked(&end), before);
        end[31] = 1;
        assert_eq!(asked(&end), [before.as_slice(), &[leaves[at].1]].concat());
    }
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_range_counts_as_resident_only_when_its_own_pages_are_loaded() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x4e51);
    let address = [0x52u8; 20];
    let key = keccak::keccak256_20(&address);
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    let writes: Vec<(u64, u64)> = (0..4_000u64).map(|index| (index, index + 1)).collect();
    write_slots(&mut store, 1, &address, &mut rng, writes.as_slice(), &mut model);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
    store.account(&address).unwrap();
    let mut middle = ZERO;
    middle[0] = 0x80;
    let halves = [(ZERO, Some(middle)), (middle, None)];
    for (start, end) in halves.iter() {
        assert!(!store.range_resident(Some(&key), start, end.as_ref(), 1_000).unwrap());
    }
    let issued = ask_range(&mut store, Some(&key), &ZERO, Some(&middle), 1_000);
    assert!(issued > 8);
    while store.prefetch_poll(true).unwrap() > 0 {}
    assert!(store.range_resident(Some(&key), &ZERO, Some(&middle), 1_000).unwrap());
    let before = store.stats().page_reads;
    let mut seen = 0u64;
    store.scan_storage(&key, &ZERO, Some(&middle), &mut |_, _| { seen += 1; true }).unwrap();
    assert!(seen > 1_000);
    assert_eq!(store.stats().page_reads, before);
    assert!(!store.range_resident(Some(&key), &middle, None, 1).unwrap());
    remove_files(prefix.as_slice());
}

#[test]
fn asking_for_a_range_behind_a_cold_account_does_not_wait_for_the_account() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x4e52);
    let address = [0x53u8; 20];
    let key = keccak::keccak256_20(&address);
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    let writes: Vec<(u64, u64)> = (0..4_000u64).map(|index| (index, index + 1)).collect();
    write_slots(&mut store, 1, &address, &mut rng, writes.as_slice(), &mut model);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
    let before = store.stats();
    assert!(!store.range_resident(Some(&key), &ZERO, None, 1_000).unwrap());
    assert_eq!(store.reads_inflight(), 0);
    assert!(store.reach_range(Some(&key), &ZERO, None, 1_000).unwrap().is_some());
    assert_eq!(store.reads_inflight(), 1);
    assert_eq!(store.stats().settle_nanos, before.settle_nanos);
    while store.prefetch_poll(true).unwrap() > 0 {}
    assert!(store.reach_range(Some(&key), &ZERO, None, 1_000).unwrap().is_some());
    assert!(store.reads_inflight() > 1);
    while store.prefetch_poll(true).unwrap() > 0 {}
    assert!(store.range_resident(Some(&key), &ZERO, None, 1_000).unwrap());
    assert_eq!(store.stats().settle_nanos, before.settle_nanos);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn queued_log_records_reach_the_disk_in_order_across_segments() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x7a11);
    let mut wal = wal::Wal::create(prefix.as_slice(), 1, 20_000).unwrap();
    let mut placed = Vec::new();
    for lsn in 1..=400u64 {
        let bytes = log_record(&mut rng, lsn);
        let (seq, offset) = wal.append(bytes.as_slice()).unwrap();
        placed.push((seq, offset, bytes));
        if lsn % 97 == 0 {
            let tail = wal.tail();
            std::thread::spawn(move || tail.wait()).join().unwrap().unwrap();
            let (seq, offset, bytes) = &placed[placed.len() - 1];
            let fd = wal::open_segment(prefix.as_slice(), *seq, crate::io::READ).unwrap().unwrap();
            let mut out = Vec::new();
            assert!(wal::read_record(fd.0, *offset, &mut out).unwrap());
            assert_eq!(&out, bytes);
        }
    }
    assert!(wal.seq() > 20);
    let mut out = Vec::new();
    for (seq, offset, bytes) in placed.iter() {
        assert!(wal.read(*seq, *offset, &mut out).unwrap());
        assert_eq!(&out, bytes);
    }
    drop(wal);
    remove_files(prefix.as_slice());
}

#[test]
fn a_failed_log_write_is_reported_to_everyone_who_depends_on_it() {
    let mut directory = fresh_prefix();
    directory.extend_from_slice(b".gone".as_slice());
    let path = std::path::PathBuf::from(String::from_utf8(directory.clone()).unwrap());
    std::fs::create_dir_all(&path).unwrap();
    let mut prefix = directory.clone();
    prefix.extend_from_slice(b"/coil".as_slice());
    let mut rng = Rng(0x7a12);
    let mut wal = wal::Wal::create(prefix.as_slice(), 1, 64).unwrap();
    wal.append(log_record(&mut rng, 1).as_slice()).unwrap();
    wal.tail().wait().unwrap();
    std::fs::remove_dir_all(&path).unwrap();
    wal.append(log_record(&mut rng, 2).as_slice()).unwrap();
    let missing = Err(Error::Io(sys::numbers::ENOENT));
    assert_eq!(wal.tail().wait(), missing);
    assert_eq!(wal.written_fd().map(|_| ()), missing);
    assert_eq!(wal.append(log_record(&mut rng, 3).as_slice()).map(|_| ()), missing);
}

#[test]
fn a_slot_of_a_cached_account_needs_one_read_after_its_account_page_is_evicted() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x10cb);
    let mut config = small_config();
    config.hot_slot_sets = 1;
    config.filter_pages = NO_FILTERS;
    let mut store = Store::create(prefix.as_slice(), roomy(config)).unwrap();
    let (quiet, busy) = ([0x4du8; 20], [0x4eu8; 20]);
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    let writes: Vec<(u64, u64)> = (0..20_000u64).map(|index| (index, index + 1)).collect();
    write_slots(&mut store, 1, &quiet, &mut rng, writes.as_slice(), &mut model);
    write_slots(&mut store, 2, &busy, &mut rng, writes.as_slice(), &mut model);
    let mut store = cold(store, prefix.as_slice(), config);
    let mut reads = 0u64;
    for round in 0..16u64 {
        store.account(&quiet).unwrap();
        for _ in 0..1_000 {
            let index = rng.next() % 20_000;
            store.storage(&busy, &slot_at(index)).unwrap();
        }
        let before = store.stats().page_reads;
        assert_eq!(store.storage(&quiet, &slot_at(round * 777)).unwrap(), word_at(round * 777 + 1));
        reads += store.stats().page_reads - before;
    }
    assert!(reads <= 20, "{}", reads);
    drop(store);
    remove_files(prefix.as_slice());
}

fn all_slots_answer(store: &mut Store, address: &[u8; 20], model: &BTreeMap<u64, u64>, count: u64) -> u64 {
    let before = store.stats().hot_slot_hits;
    for index in 0..count {
        let want = model.get(&index).map_or(U256::ZERO, |value| word_at(*value));
        assert_eq!(store.storage(address, &slot_at(index)).unwrap(), want, "slot {}", index);
    }
    store.stats().hot_slot_hits - before
}

struct Stopped {
    prefix: Vec<u8>,
    config: Config,
    image: String,
    address: [u8; 20],
    rng: Rng,
    model: BTreeMap<u64, u64>,
}

impl Stopped {
    fn with(slots: u64) -> (Stopped, Store) {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let config = Config { hot_slot_sets: 4_096, ..roomy(small_config()) };
        let image = format!("{}.values", std::str::from_utf8(prefix.as_slice()).unwrap());
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        let mut stopped = Stopped { prefix, config, image, address: [0x4fu8; 20], rng: Rng(0x5a1e), model: BTreeMap::new() };
        let writes: Vec<(u64, u64)> = (0..slots).map(|index| (index, index + 1)).collect();
        stopped.write(&mut store, 1, writes.as_slice());
        all_slots_answer(&mut store, &stopped.address, &stopped.model, slots);
        (stopped, store)
    }

    fn write(&mut self, store: &mut Store, number: u64, writes: &[(u64, u64)]) {
        write_slots(store, number, &self.address, &mut self.rng, writes, &mut self.model);
    }

    fn open(&self) -> Store {
        Store::open(self.prefix.as_slice(), self.config).unwrap()
    }
}

#[test]
fn saved_values_answer_after_a_restart_and_the_first_write_wins_over_them() {
    let (mut stopped, mut store) = Stopped::with(5_000);
    let saved = store.save_values().unwrap();
    assert!(saved > 4_900, "{}", saved);
    drop(store);
    let mut store = stopped.open();
    assert!(!std::path::Path::new(&stopped.image).exists());
    stopped.write(&mut store, 2, &[(7, 1_000_000), (8, 0)]);
    assert_eq!(store.stats().hot_restored, saved);
    let hits = all_slots_answer(&mut store, &stopped.address, &stopped.model, 5_000);
    assert!(hits > 4_900, "{}", hits);
    let again = store.save_values().unwrap();
    drop(store);
    let mut store = stopped.open();
    assert_eq!(store.save_values().unwrap(), again);
    assert_eq!(store.stats().hot_restored, again);
    drop(store);
    let mut store = stopped.open();
    store.unwind().unwrap();
    for (slot, value) in [(7, 8), (8, 9)] {
        stopped.model.insert(slot, value);
    }
    all_slots_answer(&mut store, &stopped.address, &stopped.model, 5_000);
    drop(store);
    remove_files(stopped.prefix.as_slice());
}

#[test]
fn saved_values_keep_accounts_of_every_kind_of_storage_and_none() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let config = Config { hot_slot_sets: 4_096, hot_account_sets: 64, ..roomy(small_config()) };
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let (mut rng, mut changes) = (Rng(0x1dd), ChangeSet::new());
    let holders: Vec<([u8; 20], u64)> = [0u64, 1, 2, 12, 40, 3_000].into_iter().enumerate().map(|(at, slots)| ([at as u8 + 1; 20], slots)).collect();
    for (address, slots) in holders.iter() {
        changes.set_account(address, &random_account(&mut rng, false));
        (0..*slots).for_each(|slot| changes.set_slot(address, &slot_at(slot), word_at(slot + 1)));
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    let homes: BTreeSet<usize> = holders.iter().map(|(address, _)| home_kind(store.storage_home(&keccak::keccak256_20(address)).unwrap())).collect();
    assert_eq!(homes.len(), 3);
    let mut addresses: Vec<[u8; 20]> = holders.iter().map(|(address, _)| *address).collect();
    addresses.push([0x77; 20]);
    let values: Vec<Option<AccountValue>> = addresses.iter().map(|address| store.account(address).unwrap()).collect();
    store.save_values().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    store.save_values().unwrap();
    assert!(store.stats().hot_restored >= 3_062);
    let hits = store.stats().hot_account_hits;
    for (address, value) in addresses.iter().zip(values) {
        assert_eq!(store.account(address).unwrap(), value);
    }
    assert_eq!(store.stats().hot_account_hits - hits, 7);
    for (address, slots) in holders.iter() {
        for slot in 0..*slots + 3 {
            assert_eq!(store.storage(address, &slot_at(slot)).unwrap(), if slot < *slots { word_at(slot + 1) } else { U256::ZERO });
        }
    }
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn saved_values_of_the_same_block_in_other_pages_are_not_used() {
    let mut refused = 0;
    for seed in 1..=20u64 {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let config = Config { hot_slot_sets: 1, hot_account_sets: 64, undo_blocks: 4, checkpoint_dirty_pages: 0, ..roomy(small_config()) };
        let image = format!("{}.values", std::str::from_utf8(prefix.as_slice()).unwrap());
        let (mut rng, mut model) = (Rng(0x77aa * seed), BTreeMap::<(u8, u64), U256>::new());
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        for number in 1..=90u64 {
            let mut changes = ChangeSet::new();
            for holder in 1..=12u8 {
                changes.set_account(&[holder; 20], &random_account(&mut rng, false));
                for _ in 0..rng.next() % 200 {
                    model.insert((holder, rng.next() % (40 << (holder % 8))), word_at(rng.next()));
                }
                if rng.next() % 9 == 0 {
                    model.range_mut((holder, 0)..=(holder, u64::MAX)).for_each(|(_, value)| *value = U256::ZERO);
                }
                for ((_, slot), value) in model.range((holder, 0)..=(holder, u64::MAX)) {
                    changes.set_slot(&[holder; 20], &slot_at(*slot), *value);
                }
            }
            store.commit(&block_info(number), &mut changes).unwrap();
            if number % (20 + seed) == 0 {
                store.checkpoint().unwrap();
            }
        }
        (1..=12u8).for_each(|holder| drop(store.account(&[holder; 20]).unwrap()));
        store.save_values().unwrap();
        let (saved, mark) = (std::fs::read(&image).unwrap(), store.generation());
        drop(store);
        let mut store = Store::open(prefix.as_slice(), Config { older_generation: true, ..config }).unwrap();
        store.checkpoint().unwrap();
        assert_eq!((store.fell_back(), store.generation().seq, store.lsn()), (true, mark.seq, mark.lsn));
        drop(store);
        std::fs::write(&image, &saved).unwrap();
        let mut store = Store::open(prefix.as_slice(), config).unwrap();
        store.save_values().unwrap();
        refused += store.stats().hot_refused;
        for ((holder, slot), value) in model {
            assert_eq!(store.storage(&[holder; 20], &slot_at(slot)).unwrap(), value, "seed {} holder {} slot {}", seed, holder, slot);
        }
        drop(store);
        remove_files(prefix.as_slice());
    }
    assert!(refused > 0);
}

#[test]
fn saved_values_of_another_state_are_not_used() {
    let (mut stopped, mut store) = Stopped::with(1_000);
    store.save_values().unwrap();
    let first = std::fs::read(&stopped.image).unwrap();
    stopped.write(&mut store, 2, &[(7, 1_000_000)]);
    drop(store);
    let mut store = stopped.open();
    store.unwind().unwrap();
    stopped.write(&mut store, 2, &[(7, 2_000_000)]);
    store.save_values().unwrap();
    let second = std::fs::read(&stopped.image).unwrap();
    drop(store);
    for (image, used) in [(&second, true), (&first, false)] {
        std::fs::write(&stopped.image, image).unwrap();
        let mut store = stopped.open();
        store.save_values().unwrap();
        assert_eq!((store.stats().hot_restored > 0, store.stats().hot_refused), (used, !used as u64));
        all_slots_answer(&mut store, &stopped.address, &stopped.model, 1_000);
    }
    remove_files(stopped.prefix.as_slice());
}

#[test]
fn a_damaged_or_cut_file_of_values_is_dropped_whole() {
    let (stopped, mut store) = Stopped::with(1_000);
    store.save_values().unwrap();
    drop(store);
    let whole = std::fs::read(&stopped.image).unwrap();
    let places = [3, 20, 40, 64, 72, 80, 88, 95, 100, 149, 400, whole.len() / 2, whole.len() - 9, whole.len() - 1];
    let damaged = places.into_iter().map(|at| {
        let mut image = whole.clone();
        image[at] ^= 1;
        image
    });
    let cut = [0, 50, 96, whole.len() / 2, whole.len() - 1].into_iter().map(|length| whole[..length].to_vec());
    for image in damaged.chain(cut) {
        std::fs::write(&stopped.image, &image).unwrap();
        let mut store = stopped.open();
        store.save_values().unwrap();
        assert_eq!((store.stats().hot_restored, store.stats().hot_refused), (0, 1));
        all_slots_answer(&mut store, &stopped.address, &stopped.model, 1_000);
    }
    remove_files(stopped.prefix.as_slice());
}

fn pages_of(set: &[(u64, u32)]) -> Vec<u64> {
    set.iter().map(|(page, _)| *page).collect()
}

fn check_frozen_pages(tag: u32, beside: bool) {
    let name = prefix(tag);
    let mut path = name.clone();
    path.push(0);
    let fd = sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o600).unwrap();
    let mut pool = crate::pool::Pool::new(bare_table(fd), Frames { data: 1024, filters: 0, beyond: Kind::Data }, 8, PageBacking::Base).unwrap();
    let pages: Vec<u64> = (0..1000u64).map(|index| (index * 7919) % 5003 + 1).collect();
    for page in pages.iter() {
        let frame = pool.create(*page, Kind::Data).unwrap();
        pool.page_mut(frame).fill(*page as u8);
    }
    let (epoch, frozen) = pool.freeze_dirty();
    let mut sorted = pages.clone();
    sorted.sort_unstable();
    let set = frozen.by_page().unwrap();
    assert_eq!(pages_of(&set), sorted);
    let ids = sorted;
    let seen = |at: usize| {
        let place = set[at].1 as usize;
        let mut image = [0u8; PAGE_SIZE];
        frozen.copy(place, &mut image).unwrap();
        assert!(image.iter().all(|byte| *byte == ids[at] as u8), "page {}", ids[at]);
    };
    for at in 0..5 {
        seen(at);
    }
    let writer = if beside {
        let (frozen, ids, set) = (Arc::clone(&frozen), ids.clone(), set.clone());
        Some(std::thread::spawn(move || {
            for at in 5..ids.len() {
                let place = set[at].1 as usize;
                let mut image = [0u8; PAGE_SIZE];
                frozen.copy(place, &mut image).unwrap();
                assert!(image.iter().all(|byte| *byte == ids[at] as u8), "page {}", ids[at]);
                if at % 16 == 0 {
                    std::thread::yield_now();
                }
            }
        }))
    } else {
        None
    };
    let changed = pool.fetch(ids[20]).unwrap();
    pool.page_mut(changed).fill(0xee);
    pool.page_mut(changed).fill(0xed);
    let stamped = pool.fetch(ids[21]).unwrap();
    pool.raw_mut(stamped)[0] = 0xec;
    pool.discard(ids[22]).unwrap();
    let again = pool.create(ids[22], Kind::Data).unwrap();
    pool.page_mut(again).fill(0xeb);
    let _ = pool.create(ids[23], Kind::Data).unwrap();
    pool.discard(ids[2]).unwrap();
    for round in 0..3u64 {
        for at in (30 + round as usize..ids.len()).step_by(7) {
            let frame = pool.fetch(ids[at]).unwrap();
            pool.page_mut(frame).fill(0xd0 + round as u8);
        }
    }
    match writer {
        Some(writer) => writer.join().unwrap(),
        None => {
            for at in 5..ids.len() {
                seen(at);
            }
            assert_eq!(frozen.copies.load(Ordering::Relaxed), 4 + (30..ids.len()).step_by(7).count() as u64 + (31..ids.len()).step_by(7).count() as u64 + (32..ids.len()).step_by(7).count() as u64);
        }
    }
    frozen.close();
    pool.thawed();
    pool.clean_before(epoch);
    assert_eq!(pool.dirty_pages(), 3 + (30..ids.len()).step_by(7).count() + (31..ids.len()).step_by(7).count() + (32..ids.len()).step_by(7).count());
    assert!(pool.stats.frozen_copies > 0);
    let mut changed: Vec<u64> = [20, 22, 23].map(|at| ids[at]).to_vec();
    changed.extend((30..ids.len()).filter(|at| (at - 30) % 7 < 3).map(|at| ids[at]));
    changed.sort_unstable();
    let (epoch, frozen) = pool.freeze_dirty();
    assert!(pages_of(&frozen.by_page().unwrap()) == changed && pool.dirty_pages() == changed.len());
    let held = pool.fetch(ids[3]).unwrap();
    pool.page_mut(held).fill(0xc0);
    frozen.close();
    pool.thawed();
    pool.clean_before(epoch);
    assert_eq!(pool.dirty_pages(), 1);
    drop(pool);
    let _ = sys::file::close(fd);
    let _ = sys::file::unlinkat(AT_FDCWD, path.as_slice(), 0);
}

#[test]
fn pages_changed_dropped_or_replaced_while_a_checkpoint_writes_are_written_as_they_were() {
    check_frozen_pages(1810, false);
}

#[test]
fn a_writer_beside_the_changes_takes_every_page_as_it_was_frozen() {
    check_frozen_pages(1811, true);
    check_frozen_pages(1812, true);
}

struct Town {
    addresses: Vec<[u8; 20]>,
    spans: Vec<u64>,
    accounts: Vec<Option<AccountValue>>,
    words: BTreeMap<(usize, u64), U256>,
}

impl Town {
    fn new(rng: &mut Rng, spans: &[(usize, u64)]) -> Town {
        let mut town = Town { addresses: Vec::new(), spans: Vec::new(), accounts: Vec::new(), words: BTreeMap::new() };
        for (count, span) in spans.iter() {
            for _ in 0..*count {
                let mut address = [0u8; 20];
                address.copy_from_slice(&rng.bytes32()[0..20]);
                town.addresses.push(address);
                town.spans.push(*span);
                town.accounts.push(None);
            }
        }
        town
    }

    fn write(&mut self, rng: &mut Rng, changes: &mut ChangeSet, at: usize, slots: &[u64]) {
        let value = random_account(rng, false);
        changes.set_account(&self.addresses[at], &value);
        self.accounts[at] = Some(value);
        for slot in slots.iter() {
            let word = if rng.below(5) == 0 { U256::ZERO } else { rng.word() };
            changes.set_slot(&self.addresses[at], &slot_at(*slot), word);
            self.words.insert((at, *slot), word);
        }
    }

    fn word(&self, at: usize, slot: u64) -> U256 {
        match self.words.get(&(at, slot)) {
            Some(word) => *word,
            None => U256::ZERO,
        }
    }

    fn pick(&self, rng: &mut Rng) -> (usize, u64) {
        let among = if rng.below(2) == 0 { 4 } else { self.addresses.len() as u64 };
        let at = rng.below(among) as usize;
        (at, rng.below(self.spans[at] + self.spans[at] / 4 + 1))
    }
}

struct Stop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

fn shelved(shelves: &[std::sync::Mutex<Option<std::sync::Arc<crate::Lens>>>], lens: Option<std::sync::Arc<crate::Lens>>) {
    for shelf in shelves.iter() {
        *shelf.lock().unwrap() = lens.clone();
    }
}

#[test]
fn readers_see_what_the_store_holds_while_pages_land_and_leave() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x1e45);
    let mut config = small_config();
    config.pool_pages = 384;
    let mut store = Store::create(prefix.as_slice(), roomy(config)).unwrap();
    let mut town = Town::new(&mut rng, &[(4, 9_000), (60, 30), (300, 0)]);
    let mut changes = ChangeSet::new();
    for at in 0..town.addresses.len() {
        let slots: Vec<u64> = (0..town.spans[at]).collect();
        town.write(&mut rng, &mut changes, at, slots.as_slice());
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    let mut store = cold(store, prefix.as_slice(), config);
    let shelves: Vec<Mutex<Option<std::sync::Arc<crate::Lens>>>> = (0..4).map(|_| Mutex::new(None)).collect();
    let held = [AtomicU64::new(0), AtomicU64::new(0)];
    let away = AtomicU64::new(0);
    let mut loans = 0u64;
    let mut landed = 0u64;
    for round in 2..14u64 {
        let done = AtomicBool::new(false);
        let lens = store.lend();
        assert!(lens.is_some());
        shelved(shelves.as_slice(), lens);
        std::thread::scope(|scope| {
            for reader in 0..shelves.len() {
                let (town, shelf, done, held, away) = (&town, &shelves[reader], &done, &held, &away);
                scope.spawn(move || {
                    let mut rng = Rng(round * 100 + reader as u64);
                    while !done.load(Ordering::Acquire) {
                        let guard = shelf.lock().unwrap();
                        let lens = match &*guard {
                            Some(lens) => lens,
                            None => continue,
                        };
                        let (at, slot) = town.pick(&mut rng);
                        if rng.below(3) == 0 {
                            match lens.account(reader, &town.addresses[at]) {
                                Some(value) => {
                                    assert_eq!(value, town.accounts[at]);
                                    held[0].fetch_add(1, Ordering::Relaxed);
                                }
                                None => _ = away.fetch_add(1, Ordering::Relaxed),
                            }
                        } else {
                            match lens.slot(reader, &town.addresses[at], &slot_at(slot)) {
                                Some(value) => {
                                    assert_eq!(value, town.word(at, slot), "account {} slot {}", at, slot);
                                    held[1].fetch_add(1, Ordering::Relaxed);
                                }
                                None => _ = away.fetch_add(1, Ordering::Relaxed),
                            }
                        }
                    }
                });
            }
            let _stop = Stop(&done);
            for _ in 0..1_500 {
                let (at, slot) = town.pick(&mut rng);
                if let Some(value) = store.poke_storage(&town.addresses[at], &slot_at(slot)).unwrap() {
                    assert_eq!(value, town.word(at, slot));
                    landed += 1;
                } else if town.word(at, slot).is_zero() {
                }
                store.prefetch_poll(false).unwrap();
                if store.starving() {
                    shelved(shelves.as_slice(), None);
                    store.recall().unwrap();
                    let lens = store.lend();
                    loans += lens.is_some() as u64;
                    shelved(shelves.as_slice(), lens);
                }
            }
        });
        shelved(shelves.as_slice(), None);
        store.recall().unwrap();
        for _ in 0..6 {
            let (at, _) = town.pick(&mut rng);
            let slots: Vec<u64> = (0..town.spans[at].min(40)).map(|_| rng.below(town.spans[at] + town.spans[at] / 4)).collect();
            town.write(&mut rng, &mut changes, at, slots.as_slice());
        }
        store.commit(&block_info(round), &mut changes).unwrap();
        store.checkpoint().unwrap();
        for _ in 0..2_000 {
            let (at, slot) = town.pick(&mut rng);
            assert_eq!(store.storage(&town.addresses[at], &slot_at(slot)).unwrap(), town.word(at, slot));
            assert_eq!(store.account(&town.addresses[at]).unwrap(), town.accounts[at]);
        }
    }
    assert!(loans > 20 && landed > 1_000, "loans {} landed {}", loans, landed);
    assert!(held[0].load(Ordering::Relaxed) > 1_000 && held[1].load(Ordering::Relaxed) > 1_000 && away.load(Ordering::Relaxed) > 1_000);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_lent_store_refuses_changes_and_keeps_what_its_readers_found() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x1e46);
    let mut config = small_config();
    config.pool_pages = 1024;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut town = Town::new(&mut rng, &[(1, 4_000), (2, 0)]);
    let mut changes = ChangeSet::new();
    let slots: Vec<u64> = (0..4_000).collect();
    town.write(&mut rng, &mut changes, 0, slots.as_slice());
    town.write(&mut rng, &mut changes, 1, &[]);
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let address = town.addresses[0];
    let key = keccak::keccak256_20(&address);
    let slot_keys = [keccak::keccak256_32(&slot_at(5)), keccak::keccak256_32(&slot_at(6)), keccak::keccak256_32(&slot_at(7))];
    for slot_key in slot_keys.iter() {
        store.storage_hashed(&key, slot_key).unwrap();
    }
    let nobody = [0x99u8; 20];
    assert_eq!(store.account_hashed(&keccak::keccak256_20(&nobody)).unwrap(), None);

    let lens = store.lend().unwrap();
    assert!(store.lend().is_none());
    assert_eq!(lens.slot(3, &address, &slot_at(5)), Some(town.word(0, 5)));
    assert_eq!(lens.slot(9, &address, &slot_at(6)), Some(town.word(0, 6)));
    assert_eq!(lens.account(9, &address), Some(town.accounts[0]));
    assert_eq!(lens.account(0, &nobody), Some(None));
    assert_eq!(lens.slot(0, &nobody, &slot_at(5)), Some(U256::ZERO));
    let cold = (8..4_000u64).filter(|slot| lens.slot(0, &address, &slot_at(*slot)) .is_none()).count();
    assert!(cold > 3_000, "{}", cold);
    assert_eq!(lens.slot(9, &address, &slot_at(7)), Some(town.word(0, 7)));

    let mut next = ChangeSet::new();
    let fresh = U256::from_u64(77_777);
    next.set_slot(&address, &slot_at(5), fresh);
    assert_eq!(store.commit(&block_info(2), &mut next), Err(Error::Lent));
    assert_eq!(store.unwind(), Err(Error::Lent));
    assert_eq!(store.checkpoint(), Err(Error::Lent));
    assert_eq!(store.recall(), Err(Error::Lent));
    drop(lens);
    store.recall().unwrap();
    store.commit(&block_info(2), &mut next).unwrap();
    let before = store.stats();
    assert_eq!(store.storage(&address, &slot_at(5)).unwrap(), fresh);
    assert_eq!(store.storage(&address, &slot_at(6)).unwrap(), town.word(0, 6));
    assert_eq!(store.storage(&address, &slot_at(7)).unwrap(), town.word(0, 7));
    assert_eq!(store.account(&address).unwrap(), town.accounts[0]);
    let after = store.stats();
    assert_eq!((after.hot_slot_hits - before.hot_slot_hits, after.hot_account_hits - before.hot_account_hits), (3, 1));
    assert_eq!(after.page_hits, before.page_hits);

    let mut hashed = ChangeSet::new();
    hashed.set_slot_hashed(&key, &slot_keys[1], fresh);
    store.commit(&block_info(3), &mut hashed).unwrap();
    let lens = store.lend().unwrap();
    assert_eq!(lens.slot(0, &address, &slot_at(6)), Some(fresh));
    drop(lens);
    store.recall().unwrap();
    store.unwind().unwrap();
    let mut other = ChangeSet::new();
    other.set_slot(&address, &slot_at(5), U256::from_u64(5));
    store.commit(&block_info(3), &mut other).unwrap();
    assert_eq!(store.storage(&address, &slot_at(5)).unwrap(), U256::from_u64(5));
    assert_eq!(store.storage(&address, &slot_at(6)).unwrap(), town.word(0, 6));
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_lent_pool_loads_into_spare_pages_and_stops_when_they_run_out() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x1e47);
    let config = Config { filter_pages: NO_FILTERS, ..small_config() };
    let mut store = Store::create(prefix.as_slice(), roomy(config)).unwrap();
    let mut town = Town::new(&mut rng, &[(1, 27_000)]);
    let mut changes = ChangeSet::new();
    let slots: Vec<u64> = (0..27_000).collect();
    town.write(&mut rng, &mut changes, 0, slots.as_slice());
    store.commit(&block_info(1), &mut changes).unwrap();
    let mut store = cold(store, prefix.as_slice(), config);
    let address = town.addresses[0];
    for slot in 0..2_000 {
        store.storage(&address, &slot_at(slot)).unwrap();
    }
    let lens = store.lend().unwrap();
    let evictions = store.stats().page_evictions;
    let mut refused = 0u32;
    let mut slot = 2_000u64;
    while refused == 0 {
        if store.poke_storage(&address, &slot_at(slot)).unwrap().is_none() && store.awaiting() == 0 {
            refused += 1;
        }
        store.prefetch_poll(true).unwrap();
        slot += 1;
    }
    assert!(store.starving());
    assert_eq!(store.stats().page_evictions, evictions);
    drop(lens);
    store.recall().unwrap();
    assert!(!store.starving());
    let lens = store.lend().unwrap();
    assert!(store.stats().page_evictions > evictions);
    assert_eq!(store.poke_storage(&address, &slot_at(slot - 1)).unwrap(), None);
    assert!(store.awaiting() != 0);
    store.prefetch_poll(true).unwrap();
    assert_eq!(store.poke_storage(&address, &slot_at(slot - 1)).unwrap(), Some(town.word(0, slot - 1)));
    drop(lens);
    store.recall().unwrap();
    drop(store);
    remove_files(prefix.as_slice());
}

fn fleet_block(block: u64, first: u64) -> ChangeSet {
    let mut changes = ChangeSet::new();
    let grown = |start: u64| U256::from_u64(start + block);
    let code = vec![0x60u8, block as u8, 0x60, 0x00, 0xf3];
    let code_hash = keccak::keccak256(code.as_slice());
    changes.add_code(&code_hash, code.as_slice());
    changes.set_account(&[0x11u8; 20], &AccountValue { nonce: 7, balance: grown(1000), code_hash, storage_root: EMPTY_STORAGE_ROOT });
    changes.set_slot(&[0x11u8; 20], &slot_at(1), grown(42));
    changes.set_account(&[0x22u8; 20], &AccountValue { nonce: 1, balance: U256::from_u64(500), code_hash: EMPTY_CODE_HASH, storage_root: EMPTY_STORAGE_ROOT });
    let mut slot = if block == first { 0 } else { 99 };
    while slot < 120 {
        changes.set_slot(&[0x22u8; 20], &slot_at(slot), grown(1000 + slot));
        slot += 7;
    }
    changes
}

#[test]
fn snapshot_reads_match_their_checkpoint_while_checkpoints_overwrite_pages() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, RwLock};
    let base_prefix = fresh_prefix();
    let top_prefix = fresh_prefix();
    remove_files(base_prefix.as_slice());
    remove_files(top_prefix.as_slice());
    let mut base_store = Store::create(base_prefix.as_slice(), small_config()).unwrap();
    base_store.commit(&block_info(1), &mut fleet_block(1, 1)).unwrap();
    base_store.checkpoint().unwrap();
    drop(base_store);

    let mut config = small_config();
    config.checkpoint_blocks = 2;
    config.checkpoint_spread = 100;
    let mut store = Store::open_overlay(base_prefix.as_slice(), top_prefix.as_slice(), config).unwrap();
    store.checkpoint().unwrap();
    let (reader, initial) = store.snapshot().unwrap();
    let first_lsn = initial.lsn;
    let reader = Arc::new(reader);
    let shared = Arc::new(RwLock::new(Arc::new(initial)));
    let (hook_shared, hook_reader) = (Arc::clone(&shared), Arc::clone(&reader));
    store.set_checkpoint_hook(Some(Arc::new(move |event| match event {
        crate::CheckpointEvent::Starting(state) => {
            hook_reader.advance_code(state.code_len).unwrap();
            *hook_shared.write().unwrap() = state;
        }
        crate::CheckpointEvent::Finished { lsn } => {
            assert_eq!(hook_shared.read().unwrap().lsn, lsn);
        }
    })));

    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let (reader, shared, stop) = (Arc::clone(&reader), Arc::clone(&shared), Arc::clone(&stop));
        handles.push(std::thread::spawn(move || {
            let mut reads = 0u64;
            let mut code = Vec::new();
            while !stop.load(Ordering::Acquire) {
                let state = Arc::clone(&*shared.read().unwrap());
                let block = 1 + state.lsn - first_lsn;
                match saved_account(&reader, &state, &[0x11u8; 20]) {
                    Ok(Some(account)) => {
                        assert_eq!(account.balance, U256::from_u64(1000 + block));
                        assert!(reader.code(&account.code_hash, &mut code).unwrap());
                        assert_eq!(code[1], block as u8);
                    }
                    Ok(None) => panic!("account vanished"),
                    Err(Error::Superseded) => continue,
                    Err(error) => panic!("{:?}", error),
                }
                match saved_slot(&reader, &state, &[0x11u8; 20], &slot_at(1)) {
                    Ok(value) => assert_eq!(value, U256::from_u64(42 + block)),
                    Err(Error::Superseded) => continue,
                    Err(error) => panic!("{:?}", error),
                }
                match saved_slot(&reader, &state, &[0x22u8; 20], &slot_at(0)) {
                    Ok(value) => assert_eq!(value, U256::from_u64(1001)),
                    Err(Error::Superseded) => continue,
                    Err(error) => panic!("{:?}", error),
                }
                match saved_slot(&reader, &state, &[0x22u8; 20], &slot_at(if block == 1 { 98 } else { 99 })) {
                    Ok(value) => assert_eq!(value, U256::from_u64(if block == 1 { 1099 } else { 1099 + block })),
                    Err(Error::Superseded) => continue,
                    Err(error) => panic!("{:?}", error),
                }
                reads += 1;
            }
            reads
        }));
    }
    for block in 2..=60u64 {
        store.commit(&block_info(block), &mut fleet_block(block, 1)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    store.checkpoint().unwrap();
    stop.store(true, Ordering::Release);
    for handle in handles {
        assert!(handle.join().unwrap() > 0);
    }
    let last = Arc::clone(&*shared.read().unwrap());
    assert_eq!(last.lsn, store.lsn());
    assert_eq!(saved_slot(&reader, &last, &[0x11u8; 20], &slot_at(1)), Ok(U256::from_u64(102)));
    assert_eq!(saved_slot(&reader, &last, &[0x33u8; 20], &slot_at(1)), Ok(U256::ZERO));
    drop(reader);
    drop(store);
    remove_files(top_prefix.as_slice());
    remove_files(base_prefix.as_slice());
}

#[test]
fn a_stride_unwinds_to_its_parent_after_wal_replay() {
    let path = fresh_prefix();
    let mut store = Store::create(&path, small_config()).unwrap();
    let mut changes = ChangeSet::new();
    let address = [3u8; 20];
    changes.set_account(&address, &AccountValue::empty());
    changes.set_slot(&address, &ZERO, U256::ONE);
    store.commit(&block_info(7), &mut changes).unwrap();
    store.checkpoint().unwrap();
    changes.clear();
    changes.delete_account(&address);
    let mut end = block_info(7 + crate::MAX_STRIDE);
    assert_eq!(store.commit_stride(&end, &mut changes), Err(Error::InvalidChange));
    end.parent_hash = block_info(7).hash;
    let beyond = BlockInfo { number: end.number + 1, ..end };
    assert_eq!(store.commit_stride(&beyond, &mut changes), Err(Error::InvalidChange));
    store.commit_stride(&end, &mut changes).unwrap();
    changes.clear();
    store.commit(&block_info(end.number + 1), &mut changes).unwrap();
    drop(store);
    let mut store = Store::open(&path, small_config()).unwrap();
    assert_eq!(store.unwindable_blocks(), 2 + crate::MAX_STRIDE);
    for (target, landing) in [(end.number + 1, (0, end.number + 1)), (end.number, (1, end.number)), (end.number - 1, (2, 7)), (7, (2, 7))] {
        assert_eq!(store.landing(target).map(|landing| (landing.records, landing.number)), Some(landing));
    }
    assert_eq!(store.landing(5), None);
    assert_eq!(store.account(&address).unwrap(), None);
    store.unwind().unwrap();
    assert_eq!(store.head().hash, end.hash);
    store.unwind().unwrap();
    drop(store);
    let mut store = Store::open(&path, small_config()).unwrap();
    assert_eq!(store.head().number, 7);
    assert_eq!(store.head().hash, block_info(7).hash);
    assert_eq!(store.storage(&address, &ZERO).unwrap(), U256::ONE);
    drop(store);
    remove_files(&path);
}

fn stride_after(store: &Store, blocks: u64) -> BlockInfo {
    let head = store.head();
    BlockInfo { parent_hash: head.hash, ..block_info(head.number + blocks) }
}

#[test]
fn a_stride_of_four_threads_refreshes_the_cached_accounts_and_slots() {
    refreshed_by_four(4096, 40);
}

#[test]
fn a_stride_of_four_threads_refreshes_where_the_slots_of_cached_accounts_lie() {
    refreshed_by_four(1, 900);
}

fn refreshed_by_four(slot_sets: usize, span: u64) {
    let path = fresh_prefix();
    let mut config = small_config();
    config.pool_pages = 4096;
    config.hot_account_sets = 64;
    config.hot_slot_sets = slot_sets;
    let mut store = Store::create(&path, config).unwrap();
    store.share_strides(4, 7);
    let mut rng = Rng(0xca11);
    let mut accounts: BTreeMap<[u8; 20], AccountValue> = BTreeMap::new();
    let mut slots: BTreeMap<([u8; 20], [u8; 32]), U256> = BTreeMap::new();
    let mut changes = ChangeSet::new();
    for _ in 0..30 {
        changes.clear();
        let holders: BTreeSet<u64> = (0..40).map(|_| rng.below(90)).collect();
        for holder in holders {
            let address = [holder as u8 + 1; 20];
            if !accounts.contains_key(&address) || rng.below(3) == 0 {
                let value = random_account(&mut rng, true);
                changes.set_account(&address, &value);
                accounts.insert(address, value);
            }
            for _ in 0..rng.below(span / 2) {
                let slot = slot_at(rng.below(span));
                let value = if rng.below(4) == 0 { U256::ZERO } else { rng.word() };
                changes.set_slot(&address, &slot, value);
                slots.insert((address, slot), value);
            }
        }
        let end = stride_after(&store, 5);
        store.commit_stride(&end, &mut changes).unwrap();
        let before = store.stats();
        for (address, value) in accounts.iter() {
            assert_eq!(store.account(address).unwrap(), Some(*value));
        }
        for ((address, slot), value) in slots.iter() {
            assert_eq!(store.storage(address, slot).unwrap(), *value);
        }
        let after = store.stats();
        assert!(slot_sets == 1 || (after.hot_slot_hits - before.hot_slot_hits) * 10 > slots.len() as u64 * 9);
        assert!((after.hot_account_hits - before.hot_account_hits) * 10 > accounts.len() as u64 * 9);
        let again = stride_after(&store, 2);
        store.commit_stride(&again, &mut changes).unwrap();
        assert_eq!(crate::record::section_count(store.last_record()), 0);
    }
    drop(store);
    remove_files(&path);
}

#[test]
fn first_slots_of_a_stride_read_their_pages_together() {
    let path = fresh_prefix();
    let mut config = small_config();
    config.pool_pages = 900;
    config.ring_entries = 256;
    let mut store = Store::create(&path, config).unwrap();
    store.share_strides(4, 16);
    let mut rng = Rng(0xf37c);
    let address = |index: usize| -> [u8; 20] {
        let mut address = [0x3au8; 20];
        address[0..8].copy_from_slice(&(index as u64).to_le_bytes());
        address
    };
    let slot = slot_at(3);
    let mut held = vec![U256::ZERO; 48_000];
    let mut changes = ChangeSet::new();
    for first in (0..held.len()).step_by(300) {
        changes.clear();
        for index in first..first + 300 {
            changes.set_account(&address(index), &random_account(&mut rng, true));
            if index % 6 != 0 {
                held[index] = rng.word();
                changes.set_slot(&address(index), &slot, held[index]);
            }
        }
        let end = stride_after(&store, 5);
        store.commit_stride(&end, &mut changes).unwrap();
        store.checkpoint().unwrap();
    }
    let (mut read, mut alone) = (0, 0);
    for round in 0..20 {
        changes.clear();
        for index in (round * 6..held.len()).step_by(120) {
            held[index] = rng.word();
            changes.set_slot(&address(index), &slot, held[index]);
        }
        let end = stride_after(&store, 5);
        let before = store.stats();
        store.commit_stride(&end, &mut changes).unwrap();
        let after = store.stats();
        read += after.page_reads - before.page_reads;
        alone += after.page_misses - before.page_misses;
        store.checkpoint().unwrap();
    }
    for (index, value) in held.iter().enumerate() {
        assert_eq!(store.storage(&address(index), &slot).unwrap(), *value);
    }
    assert!(read > 1500, "only {} pages were not in memory", read);
    assert!(alone * 8 < read, "{} of {} pages read alone", alone, read);
    let earlier = held.clone();
    for round in 0..3 {
        changes.clear();
        for index in (round * 7..held.len()).step_by(240) {
            held[index] = rng.word();
            changes.set_slot(&address(index), &slot, held[index]);
        }
        let end = stride_after(&store, 5);
        store.commit_stride(&end, &mut changes).unwrap();
    }
    drop(store);
    let mut store = Store::open(&path, config).unwrap();
    let replayed = store.stats();
    assert!(replayed.page_reads > 300 && replayed.page_misses * 20 < replayed.page_reads, "{} of {} pages read alone", replayed.page_misses, replayed.page_reads);
    for (index, value) in held.iter().enumerate() {
        assert_eq!(store.storage(&address(index), &slot).unwrap(), *value);
    }
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(&path, config).unwrap();
    let before = store.stats();
    for _ in 0..3 {
        store.unwind().unwrap();
    }
    let after = store.stats();
    let (read, alone) = (after.page_reads - before.page_reads, after.page_misses - before.page_misses);
    assert!(read > 300 && alone * 20 < read, "{} of {} pages read alone", alone, read);
    for (index, value) in earlier.iter().enumerate() {
        assert_eq!(store.storage(&address(index), &slot).unwrap(), *value);
    }
    drop(store);
    remove_files(&path);
}

fn strides_by_four(seed: u64) {
    let mut rng = Rng(0x57a1 + seed);
    let (alone, by_four) = (fresh_prefix(), fresh_prefix());
    let mut config = small_config();
    config.pool_pages = 224;
    let mut stores = [Store::create(&alone, config).unwrap(), Store::create(&by_four, config).unwrap()];
    let universe = universe(seed ^ 0x1d, 500);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut earlier = Vec::new();
    for round in 0..40u64 {
        stores[1].share_strides(4, 1 + rng.below(60) as usize);
        let before = model.clone();
        let (zeros, operations) = (10 + rng.below(50), 1 + rng.below(400));
        build_changes(&mut rng, &mut model, &universe, &mut changes, zeros, operations);
        for (key, slot) in before.slots.keys().filter(|(key, _)| before.accounts.contains_key(key) && !model.accounts.contains_key(key)) {
            if rng.below(2) == 0 {
                changes.set_slot_hashed(key, slot, U256::ZERO);
            }
        }
        let end = stride_after(&stores[0], 2 + rng.below(30));
        for store in stores.iter_mut() {
            store.commit_stride(&end, &mut changes).unwrap();
        }
        assert!(stores[0].last_record() == stores[1].last_record(), "seed {} round {}", seed, round);
        assert_eq!(borders_of(&stores[0], ACCOUNTS), borders_of(&stores[1], ACCOUNTS));
        for key in model.accounts.keys() {
            assert_eq!(borders(&mut stores[0], key), borders(&mut stores[1], key));
        }
        check(&mut stores[1], &model, &universe, &mut rng);
        earlier.push(before);
        match rng.below(6) {
            0 => {
                for store in stores.iter_mut() {
                    store.unwind().unwrap();
                }
                model = earlier.pop().unwrap();
                check(&mut stores[1], &model, &universe, &mut rng);
            }
            1 => stores[1].checkpoint().unwrap(),
            2 => {
                let [first, second] = stores;
                drop(second);
                stores = [first, Store::open(&by_four, config).unwrap()];
                check(&mut stores[1], &model, &universe, &mut rng);
            }
            _ => {}
        }
    }
    drop(stores);
    remove_files(&alone);
    remove_files(&by_four);
}

#[test]
fn strides_written_by_four_threads_leave_the_record_and_state_of_one() {
    std::thread::scope(|scope| {
        for seed in 0..8 {
            scope.spawn(move || strides_by_four(seed));
        }
    });
}

#[test]
fn a_stride_starts_its_checkpoint_without_another_commit_or_settle() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    let path = fresh_prefix();
    let mut config = small_config();
    config.checkpoint_blocks = 1;
    let mut store = Store::create(&path, config).unwrap();
    let completed = Arc::new(AtomicU64::new(0));
    let seen = Arc::clone(&completed);
    store.set_checkpoint_hook(Some(Arc::new(move |event| {
        if let crate::CheckpointEvent::Finished { lsn } = event {
            seen.store(lsn, Ordering::Release);
        }
    })));
    let mut end = block_info(32);
    end.parent_hash = store.head().hash;
    let mut changes = ChangeSet::new();
    let address = [3u8; 20];
    changes.set_account(&address, &AccountValue::empty());
    changes.set_slot(&address, &ZERO, U256::ONE);
    let lsn = store.commit_stride(&end, &mut changes).unwrap();
    drop(store);
    assert_eq!(completed.load(Ordering::Acquire), lsn);
    let mut store = Store::open(&path, config).unwrap();
    assert_eq!(store.generation().lsn, lsn);
    assert_eq!(store.storage(&address, &ZERO).unwrap(), U256::ONE);
    drop(store);
    remove_files(&path);
}

#[test]
fn whole_keys_and_words_read_like_their_bytes() {
    let mut rng = Rng(0x3a9e_0001);
    for skip in 0..6usize {
        let border = rng.bytes32();
        let head = u64::from_be_bytes(*border.first_chunk().unwrap());
        let mut bytes = vec![0u8; PAGE_SIZE];
        page::init(&mut bytes, page::KIND_SLOT, skip, 9);
        for length in 0..33usize {
            let suffix = rng.bytes32();
            let mut value = rng.bytes32();
            value[0] |= 1;
            assert!(page::insert(&mut bytes, length, &suffix[skip..], &value[..length]));
            assert_eq!(page::word_at(&bytes, length), crate::codec::decode_word(&value[..length]));
        }
        for index in 0..page::count(&bytes) {
            assert_eq!(page::whole_key(&bytes, index, head).unwrap().to_vec(), [&border[..skip], page::key_at(&bytes, index)].concat());
        }
        let suffix = rng.bytes32();
        assert!(!page::insert(&mut bytes, 33, &suffix[skip..], &[1; 33]));
        assert!(!page::insert(&mut bytes, 33, &suffix[skip..], &[0, 1]));
        assert_eq!(page::word_at(&bytes, 33), None);
    }
}

fn place_of<'a>(store: &'a Store, home: Home, key: &[u8; 32]) -> crate::roster::Place<'a> {
    let storage = match home {
        Home::Stored(storage) => storage,
        _ => ACCOUNTS,
    };
    store.roster().place(storage, u64::from_be_bytes(*key.first_chunk().unwrap())).unwrap()
}

fn page_of(store: &Store, home: Home, key: &[u8; 32]) -> u64 {
    place_of(store, home, key).page()
}

fn filter_of(store: &Store, home: Home, key: &[u8; 32]) -> Option<u64> {
    place_of(store, home, key).filter()
}

fn borders(store: &mut Store, account: &[u8; 32]) -> Vec<(u32, Vec<u64>)> {
    match store.storage_home(account).unwrap() {
        Home::Stored(storage) => borders_of(store, storage),
        _ => Vec::new(),
    }
}

fn borders_of(store: &Store, storage: u32) -> Vec<(u32, Vec<u64>)> {
    store.roster().groups(storage).map(|group| (group.depth(), group.leaves().iter().map(|leaf| leaf.border).collect())).collect()
}

fn build_filters(store: &mut Store) {
    store.load_filters().unwrap();
    let mut steps = 0;
    while store.filters_owed() {
        store.filter_step().unwrap();
        while store.prefetch_poll(true).unwrap() > 0 {}
        steps += 1;
        assert!(steps < 10_000);
    }
}

fn groups_hold(store: &mut Store, config: &Config) {
    build_filters(store);
    let mut pages: BTreeSet<u64> = BTreeSet::new();
    let roster = store.roster().clone();
    assert!(roster.is_whole());
    for (storage, _) in roster.each_storage() {
        for group in roster.groups(storage) {
            assert!(group.len() <= config.group_pages && group.pages().all(|page| pages.insert(page as u64)));
            assert!(group.filter() != 0 || group.len() < config.filter_pages, "storage {} has no filter for a group of {}", storage, group.len());
        }
        for place in roster.between(storage, 0, u64::MAX) {
            let both: Vec<u64> = [Some(place.page()), place.filter()].into_iter().flatten().collect();
            store.bring(both.as_slice()).unwrap();
            let bytes = store.reader().leaf(storage, &place).unwrap();
            for at in 0..page::count(bytes) {
                let key = page::whole_key(bytes, at, place.lower()).unwrap();
                let head = u64::from_be_bytes(*key.first_chunk().unwrap());
                assert_eq!(store.reader().lets_in(&place, &key), Ok(true), "storage {} page {} entry {}", storage, place.page(), at);
                assert!(head >= place.lower() && place.upper().is_none_or(|upper| head < upper), "storage {} page {}", storage, place.page());
            }
        }
    }
    assert!(store.allocated_pages() >= pages.len() as u64);
}

struct Sieved {
    prefix: Vec<u8>,
    config: Config,
    address: [u8; 20],
}

impl Sieved {
    fn new(seed: u64, filter_pages: usize, slots: u64) -> (Sieved, Store) {
        Sieved::in_groups(seed, 64, filter_pages, slots)
    }

    fn in_groups(seed: u64, group_pages: usize, filter_pages: usize, slots: u64) -> (Sieved, Store) {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let config = Config { group_pages, filter_pages, ..roomy(small_config()) };
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        let writes: Vec<(u64, u64)> = (0..slots).map(|index| (index * 2, index + 1)).collect();
        write_slots(&mut store, 1, &[0x51; 20], &mut Rng(seed), writes.as_slice(), &mut BTreeMap::new());
        let store = cold(store, prefix.as_slice(), config);
        (Sieved { prefix, config, address: [0x51; 20] }, store)
    }

    fn storage(&self, store: &mut Store) -> u32 {
        match store.storage_home(&keccak::keccak256_20(&self.address)).unwrap() {
            Home::Stored(storage) => storage,
            Home::Empty | Home::Inline => panic!("so many slots are a storage of their own"),
        }
    }

    fn groups(&self, store: &mut Store) -> (usize, usize) {
        let storage = self.storage(store);
        let filters = store.roster().groups(storage).filter(|group| group.filter() != 0).count();
        (store.roster().groups(storage).count(), filters)
    }
}

fn wait_for_reads(store: &mut Store) {
    while store.prefetch_poll(true).unwrap() > 0 {}
}

#[test]
fn a_filter_in_memory_spares_the_read_of_an_absent_slot() {
    let (sieved, mut store) = Sieved::new(0xf117, 16, 40_000);
    let storage = sieved.storage(&mut store);
    let (groups, filters) = sieved.groups(&mut store);
    assert!(groups >= 4 && groups == filters, "{} groups, {} filters", groups, filters);
    let (mut both, mut denied, mut passed, mut seen) = (0u64, 0u64, 0u64, store.landings());
    for index in 0..1_500u64 {
        let slot = slot_at(index * 2 + 1);
        let key = keccak::keccak256_32(&slot);
        let place = place_of(&store, Home::Stored(storage), &key);
        let (is_away, lets_in) = (store.reader().leaf(storage, &place).is_err(), store.reader().lets_in(&place, &key));
        let before = store.stats();
        let found = store.poke_storage(&sieved.address, &slot).unwrap();
        let asked = store.stats().page_prefetches - before.page_prefetches;
        let token = store.awaiting();
        wait_for_reads(&mut store);
        let mut tokens = Vec::new();
        assert!(store.landed_since(&mut seen, &mut tokens));
        let woken = tokens.iter().filter(|landed| **landed == token).count();
        match lets_in {
            Ok(_) if !is_away => assert_eq!((found, asked), (Some(U256::ZERO), 0)),
            Ok(false) => {
                assert_eq!((found, asked, store.stats().filter_denials), (Some(U256::ZERO), 0, before.filter_denials + 1));
                denied += 1;
            }
            Ok(true) => {
                assert!(found.is_none() && asked >= 1 && woken == 1);
                assert_eq!(store.poke_storage(&sieved.address, &slot).unwrap(), Some(U256::ZERO));
                assert_eq!(store.stats().filter_wasted, before.filter_wasted + 1);
                passed += 1;
            }
            Err(Miss::Need(_)) => {
                assert!(found.is_none() && asked >= 2 && woken == 1, "{} pages asked for, woken {} times", asked, woken);
                assert_eq!(store.poke_storage(&sieved.address, &slot).unwrap(), Some(U256::ZERO));
                both += 1;
            }
            Err(miss) => panic!("{:?}", miss),
        }
    }
    assert!(both == filters as u64 && denied > 300 && passed > 0, "{} both, {} denied, {} passed", both, denied, passed);
    let stats = store.stats();
    assert_eq!((stats.filter_reads, stats.filter_misses, stats.filter_asks), (filters as u64, both, both + denied + passed));
    for index in 0..1_500u64 {
        assert_eq!(landed(&mut store, |store| store.poke_storage(&sieved.address, &slot_at(index * 2))), word_at(index + 1));
    }
    drop(store);
    remove_files(sieved.prefix.as_slice());
}

fn person(index: u64) -> [u8; 20] {
    let mut address = [0xacu8; 20];
    address[12..20].copy_from_slice(&index.to_be_bytes());
    address
}

#[test]
fn an_account_that_does_not_exist_is_denied_without_a_read() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let config = Config { filter_pages: 1, ..roomy(small_config()) };
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let (mut rng, mut model) = (Rng(0xacc7), BTreeMap::new());
    for (number, people) in [(1, 0..30_000u64), (2, 30_000..31_000)] {
        let mut changes = ChangeSet::new();
        for index in people {
            let value = random_account(&mut rng, true);
            changes.set_account(&person(index * 2), &value);
            model.insert(index, value);
        }
        store.commit(&block_info(number), &mut changes).unwrap();
        build_filters(&mut store);
    }
    let mut store = cold(store, prefix.as_slice(), config);
    store.load_filters().unwrap();
    let before = store.stats();
    assert_eq!(before.filters_held as usize, store.roster().groups(ACCOUNTS).count());
    let strangers = 2_000u64;
    for index in 0..strangers {
        assert_eq!(landed(&mut store, |store| store.poke_account(&person(index * 2 + 1))), None);
    }
    assert!(store.stats().page_reads - before.page_reads < strangers / 20);
    for (index, value) in model.iter() {
        assert_eq!(landed(&mut store, |store| store.poke_account(&person(index * 2))).as_ref(), Some(value));
    }
    groups_hold(&mut store, &config);
    drop(store);
    remove_files(prefix.as_slice());
}

fn filters_loaded(store: &mut Store) -> u64 {
    let before = store.stats();
    store.load_filters().unwrap();
    assert!(store.reads_inflight() == 0 && !store.filters_owed());
    let after = store.stats();
    assert_eq!(after.page_reads - before.page_reads, after.filter_reads - before.filter_reads);
    after.filter_reads - before.filter_reads
}

#[test]
fn every_filter_is_loaded_at_the_start() {
    for (group_pages, filter_pages, pool_pages, room) in [(64, 16, 4096, usize::MAX), (4, 2, 2048, usize::MAX), (4, 2, 64, 48)] {
        let (sieved, store) = Sieved::in_groups(0xf11c, group_pages, filter_pages, 40_000);
        drop(store);
        let config = Config { pool_pages, ..sieved.config };
        let mut store = Store::open(sieved.prefix.as_slice(), config).unwrap();
        let (_, filters) = sieved.groups(&mut store);
        assert!(filters * group_pages > 256, "{} filters", filters);
        assert_eq!(store.poke_storage(&sieved.address, &slot_at(0)).unwrap(), None);
        wait_for_reads(&mut store);
        assert_eq!((store.stats().filter_reads, store.stats().filters_held), (1, 1));
        assert_eq!(1 + filters_loaded(&mut store), filters.min(room) as u64);
        assert_eq!(store.stats().filters_held, filters.min(room) as u64);
        assert_eq!(filters_loaded(&mut store), 0);
        for index in (0..40_000u64).step_by(97) {
            assert_eq!(store.storage(&sieved.address, &slot_at(index * 2 + 1)).unwrap(), U256::ZERO);
        }
        assert_eq!(store.stats().filter_reads > filters as u64, filters > room);
        assert_eq!(store.stats().filters_held, filters.min(room) as u64);
        drop(store);
        remove_files(sieved.prefix.as_slice());
    }
}

#[test]
fn a_page_of_data_never_pushes_a_filter_out() {
    let (sieved, store) = Sieved::new(0xf11d, 16, 40_000);
    drop(store);
    let mut store = Store::open(sieved.prefix.as_slice(), Config { pool_pages: 128, ..sieved.config }).unwrap();
    let filters = sieved.groups(&mut store).1 as u64;
    assert_eq!(filters_loaded(&mut store), filters);
    for index in 0..4_000u64 {
        assert_eq!(store.storage(&sieved.address, &slot_at(index * 2)).unwrap(), word_at(index + 1));
        assert_eq!(store.storage(&sieved.address, &slot_at(index * 2 + 1)).unwrap(), U256::ZERO);
    }
    let stats = store.stats();
    assert!(stats.page_evictions > 1_000 && stats.filter_denials > 1_000, "{:?}", stats);
    assert_eq!((stats.filters_held, stats.filter_reads, stats.filter_misses), (filters, filters, 0));
    drop(store);
    remove_files(sieved.prefix.as_slice());
}

#[test]
fn a_write_to_an_absent_slot_brings_its_pages_before_the_commit() {
    let (sieved, mut store) = Sieved::new(0xf118, 16, 40_000);
    let (mut changes, mut denied) = (ChangeSet::new(), 0u64);
    changes.set_account(&sieved.address, &random_account(&mut Rng(7), false));
    for index in 0..400u64 {
        let slot = slot_at(index * 2 + 1);
        let before = store.stats().filter_denials;
        assert_eq!(store.storage(&sieved.address, &slot).unwrap(), U256::ZERO);
        if store.stats().filter_denials > before {
            denied += 1;
            changes.set_slot(&sieved.address, &slot, word_at(index + 9));
        }
    }
    assert!(denied > 40, "{}", denied);
    store.bring_changes(&mut changes).unwrap();
    wait_for_reads(&mut store);
    let before = store.stats();
    store.commit(&block_info(2), &mut changes).unwrap();
    let (after, neighbours) = (store.stats(), |stats: &crate::io::Stats| 2 * (stats.page_evens + stats.page_splits));
    assert!(after.page_reads - before.page_reads <= neighbours(&after) - neighbours(&before) && neighbours(&after) < neighbours(&before) + denied / 2);
    groups_hold(&mut store, &sieved.config);
    let mut store = cold(store, sieved.prefix.as_slice(), sieved.config);
    store.scan_storage(&keccak::keccak256_20(&sieved.address), &ZERO, None, &mut |_, _| true).unwrap();
    changes.clear();
    changes.set_account(&sieved.address, &random_account(&mut Rng(8), false));
    (1_000..1_200u64).for_each(|index| changes.set_slot(&sieved.address, &slot_at(index * 2 + 1), word_at(index)));
    assert_eq!(store.stats().filter_reads, 0);
    store.bring_changes(&mut changes).unwrap();
    wait_for_reads(&mut store);
    let before = store.stats();
    assert_eq!(before.filter_reads, sieved.groups(&mut store).1 as u64);
    store.commit(&block_info(3), &mut changes).unwrap();
    assert_eq!(store.stats().page_reads, before.page_reads);
    drop(store);
    remove_files(sieved.prefix.as_slice());
}

#[test]
fn the_scrub_finds_a_filter_that_denies_a_key() {
    for loses in [false, true] {
        let (sieved, mut store) = Sieved::new(0xf11b, 16, 40_000);
        let storage = sieved.storage(&mut store);
        let filter = store.roster().groups(storage).last().unwrap().filter() as u64;
        let (_, at) = store.shared().place(filter).unwrap();
        drop(store);
        let pages = std::fs::OpenOptions::new().read(true).write(true).open(format!("{}.pages", std::str::from_utf8(&sieved.prefix).unwrap())).unwrap();
        let mut bytes = vec![0u8; PAGE_SIZE];
        pages.read_exact_at(&mut bytes, at).unwrap();
        let block = bytes[64..].chunks_mut(63).next().unwrap();
        assert!(block.iter().any(|byte| *byte != 0));
        block.fill(if loses { 0 } else { 0xff });
        page::seal(&mut bytes);
        pages.write_all_at(&bytes, at).unwrap();
        let mut store = Store::open(sieved.prefix.as_slice(), sieved.config).unwrap();
        let mut scrubbed = Ok(crate::scrub::ScrubStep::default());
        while store.scrub_passes() == 0 && scrubbed.is_ok() {
            scrubbed = store.scrub_step(32, 64, |_, _, _, _| {});
        }
        assert_eq!(scrubbed.err(), loses.then_some(Error::Corrupt(crate::scrub::CORRUPT_SCRUB)));
        drop(store);
        remove_files(sieved.prefix.as_slice());
    }
}

#[test]
fn groups_without_a_filter_are_given_one() {
    let (mut sieved, store) = Sieved::new(0xf119, NO_FILTERS, 40_000);
    drop(store);
    sieved.config = Config { filter_pages: 16, pool_pages: 400, ..sieved.config };
    let mut store = Store::open(sieved.prefix.as_slice(), sieved.config).unwrap();
    let (groups, filters) = sieved.groups(&mut store);
    store.load_filters().unwrap();
    assert!(groups >= 4 && filters == 0 && store.filters_owed());
    let pages = store.allocated_pages();
    build_filters(&mut store);
    assert_eq!((sieved.groups(&mut store), store.allocated_pages()), ((groups, groups), pages + groups as u64));
    assert_eq!(store.stats().filter_builds, groups as u64);
    store.filter_step().unwrap();
    assert_eq!(store.stats().filter_builds, groups as u64);
    let mut store = cold(store, sieved.prefix.as_slice(), sieved.config);
    assert_eq!(sieved.groups(&mut store), (groups, groups));
    build_filters(&mut store);
    assert_eq!(store.stats().filter_builds, 0);
    groups_hold(&mut store, &sieved.config);
    drop(store);
    remove_files(sieved.prefix.as_slice());
}

fn let_in(store: &Store, storage: u32, first: u64) -> usize {
    let keys = (0..20_000).map(|index| keccak::keccak256_32(&slot_at(first + index)));
    keys.filter(|key| store.reader().lets_in(&place_of(store, Home::Stored(storage), key), key).unwrap()).count()
}

#[test]
fn a_filter_full_of_deleted_keys_is_built_anew() {
    let (sieved, mut store) = Sieved::new(0xf11a, 16, 20_000);
    let (storage, never) = (sieved.storage(&mut store), 1 << 30);
    let mut changes = ChangeSet::new();
    for round in 0..16u64 {
        changes.clear();
        changes.set_account(&sieved.address, &random_account(&mut Rng(round), false));
        for index in round * 2_500..(round + 1) * 2_500 {
            changes.set_slot(&sieved.address, &slot_at(index * 2), U256::ZERO);
            changes.set_slot(&sieved.address, &slot_at((index + 20_000) * 2), word_at(index + 1));
        }
        store.commit(&block_info(round + 2), &mut changes).unwrap();
    }
    groups_hold(&mut store, &sieved.config);
    let (full, builds) = (let_in(&store, storage, never), store.stats().filter_builds);
    let mut store = cold(store, sieved.prefix.as_slice(), sieved.config);
    (0..400).for_each(|index| assert_eq!(store.storage(&sieved.address, &slot_at(never + index)).unwrap(), U256::ZERO));
    assert!(builds == 0 && store.filters_owed());
    build_filters(&mut store);
    groups_hold(&mut store, &sieved.config);
    let (groups, filters) = sieved.groups(&mut store);
    assert!(groups == filters && store.stats().filter_builds > 0);
    let fresh = let_in(&store, storage, never);
    assert!(fresh * 3 < full * 2, "{} let in, {} before", fresh, full);
    (0..400).for_each(|index| assert_eq!(store.storage(&sieved.address, &slot_at(never + 400 + index)).unwrap(), U256::ZERO));
    build_filters(&mut store);
    assert!(store.stats().filter_builds <= groups as u64);
    drop(store);
    remove_files(sieved.prefix.as_slice());
}

#[derive(Clone, Copy)]
enum Crowd {
    Nowhere,
    Behind([u8; 5]),
    AtEdges,
}

struct Wide {
    holder: [u8; 32],
    value: AccountValue,
    slots: BTreeMap<[u8; 32], U256>,
    accounts: BTreeMap<[u8; 32], AccountValue>,
    lone: BTreeMap<[u8; 32], ([u8; 32], U256)>,
    most_groups: usize,
    crowd: Crowd,
}

fn widening_config() -> Config {
    let mut config = small_config();
    config.pool_pages = 256;
    config.hot_account_sets = 1;
    config.hot_slot_sets = 1;
    config
}

fn wide_new(rng: &mut Rng) -> Wide {
    Wide { holder: rng.bytes32(), value: random_account(rng, true), slots: BTreeMap::new(), accounts: BTreeMap::new(), lone: BTreeMap::new(), most_groups: 0, crowd: Crowd::Nowhere }
}

fn wide_key(wide: &Wide, rng: &mut Rng) -> [u8; 32] {
    let mut key = rng.bytes32();
    match wide.crowd {
        Crowd::Behind(first) if rng.below(4) != 0 => key[..5].copy_from_slice(&first),
        Crowd::AtEdges if rng.below(4) != 0 => key[..8].copy_from_slice(&near_an_edge(rng).to_be_bytes()),
        Crowd::Nowhere | Crowd::Behind(_) | Crowd::AtEdges => {}
    }
    key
}

fn near_an_edge(rng: &mut Rng) -> u64 {
    let (edge, apart) = (rng.next() << 60, 1 << rng.below(58));
    match rng.below(6) {
        0 => edge,
        1 => edge.wrapping_sub(1),
        2 => edge + 1,
        3 => edge + apart,
        _ => edge.wrapping_sub(apart),
    }
}

fn wide_block(wide: &mut Wide, rng: &mut Rng, changes: &mut ChangeSet, adds: u64, drops: u64) {
    changes.clear();
    changes.set_account_hashed(&wide.holder, &wide.value);
    for _ in 0..adds {
        let slot = wide_key(wide, rng);
        let word = rng.word();
        changes.set_slot_hashed(&wide.holder, &slot, word);
        wide.slots.insert(slot, word);
    }
    for turn in 0..drops + rng.below(3) {
        if wide.slots.is_empty() {
            break;
        }
        let slot = *wide.slots.keys().nth(rng.below(wide.slots.len() as u64) as usize).unwrap();
        if turn < drops || rng.below(3) == 0 {
            changes.set_slot_hashed(&wide.holder, &slot, U256::ZERO);
            wide.slots.remove(&slot);
        } else {
            let word = rng.word();
            changes.set_slot_hashed(&wide.holder, &slot, word);
            wide.slots.insert(slot, word);
        }
    }
    if adds > 0 {
        for _ in 0..3 {
            let key = wide_key(wide, rng);
            let value = random_account(rng, false);
            changes.set_account_hashed(&key, &value);
            wide.accounts.insert(key, value);
            if rng.below(4) != 0 {
                let slot = rng.bytes32();
                let word = rng.word();
                changes.set_slot_hashed(&key, &slot, word);
                wide.lone.insert(key, (slot, word));
            }
        }
    }
    wide.accounts.insert(wide.holder, wide.value);
}

fn wide_note(store: &mut Store, wide: &mut Wide) {
    let groups = borders(store, &wide.holder);
    wide.most_groups = wide.most_groups.max(groups.len());
    assert!(!groups.is_empty() || wide.slots.len() <= 64);
}

fn wide_read(store: &mut Store, wide: &Wide, rng: &mut Rng) {
    for (slot, word) in wide.slots.iter() {
        assert_eq!(store.storage_hashed(&wide.holder, slot).unwrap(), *word);
    }
    for _ in 0..40 {
        let absent = wide_key(wide, rng);
        assert_eq!(store.storage_hashed(&wide.holder, &absent).unwrap(), wide.slots.get(&absent).copied().unwrap_or(U256::ZERO));
    }
    let wanted: Vec<([u8; 32], U256)> = wide.slots.iter().map(|entry| (*entry.0, *entry.1)).collect();
    let mut seen: Vec<([u8; 32], U256)> = Vec::new();
    store
        .scan_storage(&wide.holder, &ZERO, None, &mut |slot, value| {
            seen.push((*slot, value));
            true
        })
        .unwrap();
    assert!(seen == wanted);
    assert!(read_slots(store, &wide.holder, &ZERO, None).0 == wanted);
    let low = wide_key(wide, rng);
    let high = wide_key(wide, rng);
    let (low, high) = if low <= high { (low, high) } else { (high, low) };
    let ranged: Vec<([u8; 32], U256)> = wide.slots.range(low..high).map(|entry| (*entry.0, *entry.1)).collect();
    seen.clear();
    store
        .scan_storage(&wide.holder, &low, Some(&high), &mut |slot, value| {
            seen.push((*slot, value));
            true
        })
        .unwrap();
    assert!(seen == ranged);
    assert!(read_slots(store, &wide.holder, &low, Some(&high)).0 == ranged);
    for (key, value) in wide.accounts.iter() {
        assert_eq!(store.account_hashed(key).unwrap(), Some(*value));
        assert_eq!(read_account(store, key), Some(*value));
    }
    assert_eq!(store.account_hashed(&low).unwrap(), wide.accounts.get(&low).copied());
    let every: Vec<([u8; 32], AccountValue)> = wide.accounts.iter().map(|entry| (*entry.0, *entry.1)).collect();
    let mut found: Vec<([u8; 32], AccountValue)> = Vec::new();
    store
        .scan_accounts(&ZERO, None, &mut |key, value| {
            found.push((*key, *value));
            true
        })
        .unwrap();
    assert!(found == every);
    let between: Vec<([u8; 32], AccountValue)> = wide.accounts.range(low..high).map(|entry| (*entry.0, *entry.1)).collect();
    assert!(view_accounts(store, &low, Some(&high)) == between);
    for (key, (slot, word)) in wide.lone.iter() {
        assert_eq!(store.storage_hashed(key, slot).unwrap(), *word);
    }
}

fn wide_batch(store: &mut Store, wide: &Wide) {
    let pairs: Vec<([u8; 32], [u8; 32])> = wide.slots.keys().map(|slot| (wide.holder, *slot)).chain(wide.lone.iter().map(|entry| (*entry.0, (entry.1).0))).collect();
    let words: Vec<U256> = wide.slots.values().copied().chain(wide.lone.values().map(|entry| entry.1)).collect();
    assert!(all_slots(store, pairs.as_slice()) == words);
    let keys: Vec<[u8; 32]> = wide.accounts.keys().copied().collect();
    let out = all_accounts(store, keys.as_slice());
    assert!(out.iter().zip(wide.accounts.values()).all(|(got, value)| *got == Some(*value)));
}

fn wide_asked(store: &mut Store, wide: &Wide) {
    let sample: Vec<([u8; 32], U256)> = wide.slots.iter().step_by(wide.slots.len() / 60 + 1).map(|entry| (*entry.0, *entry.1)).collect();
    let mut changes = ChangeSet::new();
    changes.set_account_hashed(&wide.holder, &wide.value);
    sample.iter().for_each(|(slot, word)| changes.set_slot_hashed(&wide.holder, slot, *word));
    for _ in 0..3 {
        store.bring_changes(&mut changes).unwrap();
        while store.prefetch_poll(true).unwrap() > 0 {}
    }
    let home = store.reader().home(&wide.holder).expect("the account was asked for and is away");
    for (slot, word) in sample.iter() {
        assert!(matches!(store.reader().slot(home, &wide.holder, slot), Ok(found) if found.value() == *word));
    }
}

fn wide_snapshot(store: &mut Store, wide: &Wide) {
    let (reader, state) = store.snapshot().unwrap();
    for (slot, word) in wide.slots.iter().step_by(3) {
        assert_eq!(reader.slot_hashed(&state, &wide.holder, slot), Ok(*word));
    }
    let wanted: Vec<([u8; 32], U256)> = wide.slots.iter().map(|entry| (*entry.0, *entry.1)).collect();
    let middle = [0x80u8; 32];
    let parts = reader.slots_between(&state, &wide.holder, &[(ZERO, Some(middle)), (middle, None)], 1 << 30).unwrap();
    assert!(parts.concat() == wanted);
    let every: Vec<([u8; 32], AccountValue)> = wide.accounts.iter().map(|entry| (*entry.0, *entry.1)).collect();
    assert!(reader.accounts_between(&state, &ZERO, None, 1 << 30).unwrap() == every);
    for (key, (slot, word)) in wide.lone.iter().step_by(5) {
        assert_eq!(reader.slot_hashed(&state, key, slot), Ok(*word));
    }
}

fn wide_commit(store: &mut Store, changes: &mut ChangeSet, strides: bool, rng: &mut Rng) {
    if strides && rng.below(3) != 0 {
        let end = stride_after(store, 2 + rng.below(5));
        store.commit_stride(&end, changes).unwrap();
    } else {
        store.commit(&block_info(store.head().number + 1), changes).unwrap();
    }
}

fn wide_adds(rng: &mut Rng, first: bool) -> u64 {
    if first {
        400
    } else if rng.below(40) == 0 {
        60
    } else {
        1 + rng.below(4)
    }
}

fn widening(seed: u64, strides: bool, crowd: Crowd) {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(seed);
    let config = widening_config();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    if strides {
        store.share_strides(4, 8);
    }
    store.checkpoint().unwrap();
    let mut wide = Wide { crowd, ..wide_new(&mut rng) };
    let (mut changes, mut work) = (ChangeSet::new(), [0u64; 3]);
    let mut tally = |store: &Store| {
        let stats = store.stats();
        work = [work[0] + stats.page_evens, work[1] + stats.page_splits, work[2] + stats.page_joins];
        work
    };
    for block in 0..480u64 {
        let adds = wide_adds(&mut rng, block == 0);
        wide_block(&mut wide, &mut rng, &mut changes, adds, 0);
        wide_commit(&mut store, &mut changes, strides, &mut rng);
        wide_note(&mut store, &mut wide);
        if block % 3 == 0 {
            wide_read(&mut store, &wide, &mut rng);
        }
        if block % 11 == 10 {
            store.checkpoint().unwrap();
            wide_snapshot(&mut store, &wide);
        }
        if block % 53 == 52 {
            groups_hold(&mut store, &config);
            tally(&store);
            drop(store);
            store = Store::open(prefix.as_slice(), config).unwrap();
            if strides {
                store.share_strides(4, 8);
            }
            wide_asked(&mut store, &wide);
            wide_batch(&mut store, &wide);
            wide_read(&mut store, &wide, &mut rng);
        }
    }
    assert!(wide.slots.len() > 1200);
    while !wide.slots.is_empty() {
        wide_block(&mut wide, &mut rng, &mut changes, 0, 30);
        wide_commit(&mut store, &mut changes, strides, &mut rng);
        wide_note(&mut store, &mut wide);
        wide_read(&mut store, &wide, &mut rng);
        if wide.slots.len() % 7 == 0 {
            store.checkpoint().unwrap();
            groups_hold(&mut store, &config);
            wide_snapshot(&mut store, &wide);
        }
    }
    let [evens, splits, joins] = tally(&store);
    assert!(evens >= 20 && splits >= 20 && joins >= 10 && wide.most_groups >= 8, "{} {} {} {}", evens, splits, joins, wide.most_groups);
    assert_eq!(store.storage_home(&wide.holder).unwrap(), Home::Empty);
    store.checkpoint().unwrap();
    groups_hold(&mut store, &config);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    wide_read(&mut store, &wide, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn every_key_is_read_while_groups_grow_split_and_shrink() {
    widening(0x57e9, false, Crowd::Nowhere);
}

#[test]
fn every_key_is_read_while_four_threads_write_into_groups_that_grow_and_shrink() {
    widening(0x57ea, true, Crowd::Nowhere);
}

#[test]
fn keys_that_share_their_first_forty_bits_are_held_like_any_other() {
    widening(0x57eb, false, Crowd::Behind([0xa7, 0x01, 0xff, 0x00, 0x3c]));
    widening(0x57ec, true, Crowd::Behind([0xff; 5]));
}

#[test]
fn keys_on_and_beside_the_edge_of_a_group_are_held_like_any_other() {
    widening(0x57ed, false, Crowd::AtEdges);
    widening(0x57ee, true, Crowd::AtEdges);
}

#[test]
fn a_checkpoint_cut_at_any_stage_while_groups_change_loses_no_key() {
    for fault in [FAULT_PAGES, FAULT_UNSYNCED, FAULT_RECORD, FAULT_STALE, FAULT_COMMITTED] {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let mut rng = Rng(0xc07 + fault as u64);
        let config = widening_config();
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        let mut wide = wide_new(&mut rng);
        let mut changes = ChangeSet::new();
        let (mut cuts, mut block) = (0u32, 0u64);
        let mut saved = Vec::new();
        while cuts < 12 {
            assert!(block < 2000);
            let adds = wide_adds(&mut rng, block == 0);
            wide_block(&mut wide, &mut rng, &mut changes, adds, if cuts > 8 { 20 } else { 0 });
            wide_commit(&mut store, &mut changes, false, &mut rng);
            block += 1;
            let laid = borders(&mut store, &wide.holder);
            if laid == saved || rng.below(3) != 0 {
                continue;
            }
            saved = laid;
            if rng.below(3) == 0 {
                store.checkpoint().unwrap();
                continue;
            }
            cuts += 1;
            assert_eq!(store.checkpoint_interrupted(fault), Err(Error::Injected));
            drop(store);
            store = Store::open(prefix.as_slice(), config).unwrap();
            assert_eq!(store.head().number, block);
            assert_eq!(borders(&mut store, &wide.holder), saved);
            wide_read(&mut store, &wide, &mut rng);
            groups_hold(&mut store, &config);
        }
        store.checkpoint().unwrap();
        wide_snapshot(&mut store, &wide);
        drop(store);
        let mut store = Store::open(prefix.as_slice(), config).unwrap();
        wide_batch(&mut store, &wide);
        wide_read(&mut store, &wide, &mut rng);
        drop(store);
        remove_files(prefix.as_slice());
    }
}

#[test]
fn an_overlay_goes_on_with_the_groups_of_its_base_and_leaves_the_base_alone() {
    let base = fresh_prefix();
    let top = fresh_prefix();
    remove_files(base.as_slice());
    remove_files(top.as_slice());
    let mut rng = Rng(0x0b1a);
    let config = widening_config();
    let mut store = Store::create(base.as_slice(), config).unwrap();
    let mut wide = wide_new(&mut rng);
    let mut changes = ChangeSet::new();
    for block in 0..200u64 {
        let adds = wide_adds(&mut rng, block == 0);
        wide_block(&mut wide, &mut rng, &mut changes, adds, 0);
        wide_commit(&mut store, &mut changes, false, &mut rng);
    }
    store.checkpoint().unwrap();
    let from = borders(&mut store, &wide.holder);
    drop(store);
    let pages = crate::io::path(base.as_slice(), b".pages");
    let before = std::fs::read(std::str::from_utf8(&pages[0..pages.len() - 1]).unwrap()).unwrap();
    let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
    assert_eq!(borders(&mut store, &wide.holder), from);
    wide_read(&mut store, &wide, &mut rng);
    for block in 0..300u64 {
        let adds = wide_adds(&mut rng, false);
        wide_block(&mut wide, &mut rng, &mut changes, adds, 0);
        wide_commit(&mut store, &mut changes, false, &mut rng);
        wide_note(&mut store, &mut wide);
        wide_read(&mut store, &wide, &mut rng);
        if block % 13 == 12 {
            store.checkpoint().unwrap();
            wide_snapshot(&mut store, &wide);
        }
        if block % 71 == 70 {
            groups_hold(&mut store, &config);
            drop(store);
            store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
            wide_asked(&mut store, &wide);
            wide_batch(&mut store, &wide);
            wide_read(&mut store, &wide, &mut rng);
        }
    }
    assert!(wide.most_groups > from.len());
    drop(store);
    let after = std::fs::read(std::str::from_utf8(&pages[0..pages.len() - 1]).unwrap()).unwrap();
    assert!(before == after);
    remove_files(base.as_slice());
    remove_files(top.as_slice());
}

fn full_word(rng: &mut Rng) -> U256 {
    U256([rng.next(), rng.next(), rng.next(), rng.next() | 1 << 63])
}

fn touched_pages(store: &mut Store, number: u64, changes: &mut ChangeSet) -> u64 {
    store.checkpoint().unwrap();
    assert_eq!(store.dirty_pages(), 0);
    store.commit(&block_info(number), changes).unwrap();
    store.dirty_pages() as u64
}

#[test]
fn a_storage_grows_by_few_pages_a_commit_and_keeps_them_full() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x5c1b);
    let config = Config { group_pages: 64, ..roomy(small_config()) };
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let (holder, value) = (rng.bytes32(), random_account(&mut rng, true));
    let mut changes = ChangeSet::new();
    let mut model: BTreeMap<[u8; 32], U256> = BTreeMap::new();
    let mut add = |rng: &mut Rng, changes: &mut ChangeSet, count: u64| {
        changes.clear();
        changes.set_account_hashed(&holder, &value);
        for _ in 0..count {
            let (slot, word) = (rng.bytes32(), full_word(rng));
            changes.set_slot_hashed(&holder, &slot, word);
            model.insert(slot, word);
        }
        model.len()
    };
    add(&mut rng, &mut changes, 24_000);
    store.commit(&block_info(1), &mut changes).unwrap();
    let (mut touched, mut most, mut slots, mut filters) = (0u64, 0u64, 0usize, 0u64);
    let Home::Stored(storage) = store.storage_home(&holder).unwrap() else { panic!("so many slots are a storage of their own") };
    for block in 2..402u64 {
        slots = add(&mut rng, &mut changes, 40);
        let pages = touched_pages(&mut store, block, &mut changes) - 1;
        let groups = store.roster().groups(storage).filter(|group| group.filter() != 0).count() as u64;
        filters += groups;
        touched += pages;
        most = most.max(pages - groups);
    }
    let pages = store.roster().groups(storage).map(|group| group.len()).sum::<usize>();
    let full = slots * 68 * 100 / (pages * page::CAPACITY);
    assert!(full >= 89, "{} % of {} pages", full, pages);
    assert!(filters >= 400 * 8);
    assert!((touched - filters) * 100 <= 400 * 40 * 140 && most < 110, "{} pages for {} slots, at most {}", touched, 400 * 40, most);
    let mut doomed = Vec::new();
    store
        .scan_storage(&holder, &ZERO, None, &mut |slot, _| {
            doomed.push(*slot);
            true
        })
        .unwrap();
    assert_eq!(doomed.len(), slots);
    for (at, slots) in doomed.chunks(8_000).enumerate() {
        changes.clear();
        changes.set_account_hashed(&holder, &value);
        slots.iter().skip(if at == 0 { 20 } else { 0 }).for_each(|slot| changes.set_slot_hashed(&holder, slot, U256::ZERO));
        store.commit(&block_info(500 + at as u64), &mut changes).unwrap();
        groups_hold(&mut store, &config);
    }
    store.checkpoint().unwrap();
    store.checkpoint().unwrap();
    assert_eq!(store.storage_home(&holder).unwrap(), Home::Stored(storage));
    changes.clear();
    changes.set_account_hashed(&holder, &value);
    doomed.iter().skip(5).take(15).for_each(|slot| changes.set_slot_hashed(&holder, slot, U256::ZERO));
    store.commit(&block_info(600), &mut changes).unwrap();
    store.checkpoint().unwrap();
    assert_eq!((store.storage_home(&holder).unwrap(), store.allocated_pages()), (Home::Inline, 1));
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_deleted_account_gives_back_its_pages_a_portion_at_a_time() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x1eaf);
    let config = roomy(small_config());
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    store.checkpoint().unwrap();
    let empty = store.allocated_pages();
    let address = [0x31u8; 20];
    let mut changes = ChangeSet::new();
    changes.set_account(&address, &random_account(&mut rng, true));
    (0..80_000u64).for_each(|slot| changes.set_slot(&address, &slot_at(slot), full_word(&mut rng)));
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    let whole = store.allocated_pages();
    assert!(whole > 1_200);
    changes.clear();
    changes.delete_account(&address);
    store.commit(&block_info(2), &mut changes).unwrap();
    assert_eq!(store.storage(&address, &slot_at(7)).unwrap(), U256::ZERO);
    let (mut held, mut blocks) = (store.allocated_pages(), 2u64);
    while held > empty {
        assert!(whole.saturating_sub(held) <= 520 * (blocks - 1), "{} of {} after {}", held, whole, blocks);
        if blocks == 3 {
            store.checkpoint().unwrap();
            drop(store);
            store = Store::open(prefix.as_slice(), config).unwrap();
            store.checkpoint().unwrap();
            assert_eq!(store.allocated_pages(), empty);
        }
        blocks += 1;
        changes.clear();
        changes.set_account(&address, &random_account(&mut rng, false));
        store.commit(&block_info(blocks), &mut changes).unwrap();
        held = store.allocated_pages();
    }
    assert!(blocks >= 3);
    groups_hold(&mut store, &config);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn accounts_with_one_key_head_and_large_inline_storages_find_room() {
    for hands in [1usize, 4] {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let mut rng = Rng(0x40e0 + hands as u64);
        let config = small_config();
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        store.share_strides(hands, 1);
        let head = rng.bytes32();
        let mut model: BTreeMap<([u8; 32], [u8; 32]), U256> = BTreeMap::new();
        let mut keys = Vec::new();
        for at in 0..9u64 {
            let mut key = rng.bytes32();
            key[..8].copy_from_slice(&head[..8]);
            keys.push(key);
            let mut changes = ChangeSet::new();
            changes.set_account_hashed(&key, &random_account(&mut rng, true));
            for _ in 0..21 {
                let (slot, word) = (rng.bytes32(), full_word(&mut rng));
                changes.set_slot_hashed(&key, &slot, word);
                model.insert((key, slot), word);
            }
            store.commit_stride(&stride_after(&store, 2), &mut changes).unwrap();
            if at == 4 {
                store.checkpoint().unwrap();
            }
            for ((key, slot), word) in model.iter() {
                assert_eq!(store.storage_hashed(key, slot).unwrap(), *word);
            }
        }
        let homes: Vec<Home> = keys.iter().map(|key| store.storage_home(key).unwrap()).collect();
        assert!(homes.contains(&Home::Inline) && homes.iter().filter(|home| matches!(home, Home::Stored(_))).count() >= 6, "{:?}", homes);
        groups_hold(&mut store, &config);
        drop(store);
        let mut store = Store::open(prefix.as_slice(), config).unwrap();
        for ((key, slot), word) in model.iter() {
            assert_eq!(store.storage_hashed(key, slot).unwrap(), *word);
        }
        drop(store);
        remove_files(prefix.as_slice());
    }
}

#[test]
fn slots_with_one_key_head_that_fill_a_page_stop_the_store() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x40f0);
    let config = small_config();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let (holder, value, head) = (rng.bytes32(), random_account(&mut rng, true), rng.bytes32());
    let mut changes = ChangeSet::new();
    let mut fill = |changes: &mut ChangeSet, count: usize| {
        changes.clear();
        changes.set_account_hashed(&holder, &value);
        for _ in 0..count {
            let mut slot = rng.bytes32();
            slot[..8].copy_from_slice(&head[..8]);
            changes.set_slot_hashed(&holder, &slot, U256::ONE);
        }
    };
    fill(&mut changes, 90);
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    fill(&mut changes, 90);
    assert_eq!(store.commit(&block_info(2), &mut changes), Err(Error::Full));
    assert!(store.commit(&block_info(2), &mut changes).is_err());
    drop(store);
    assert_eq!(Store::open(prefix.as_slice(), config).err(), Some(Error::Full));
    remove_files(prefix.as_slice());
}

fn shapes(seed: u64, strides: bool, reopen: u64) -> Vec<Vec<Vec<(u32, Vec<u64>)>>> {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(seed);
    let config = widening_config();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut wide = wide_new(&mut rng);
    let mut changes = ChangeSet::new();
    let mut seen = Vec::new();
    for block in 0..420u64 {
        if strides {
            store.share_strides(4, 8);
        }
        let adds = wide_adds(&mut rng, block == 0);
        wide_block(&mut wide, &mut rng, &mut changes, adds, if block > 300 { 9 } else { 0 });
        wide_commit(&mut store, &mut changes, strides, &mut rng);
        seen.push(vec![borders_of(&store, ACCOUNTS), borders(&mut store, &wide.holder)]);
        if block % 17 == 16 {
            store.checkpoint().unwrap();
        }
        if reopen > 0 && block % reopen == reopen - 1 {
            drop(store);
            store = Store::open(prefix.as_slice(), config).unwrap();
            let again = vec![borders_of(&store, ACCOUNTS), borders(&mut store, &wide.holder)];
            assert!(seen.last() == Some(&again), "block {}: {:?} became {:?}", block, seen.last(), again);
        }
    }
    wide_read(&mut store, &wide, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
    seen
}

#[test]
fn a_store_opened_again_lays_its_pages_as_one_that_stayed_open() {
    for strides in [false, true] {
        let straight = shapes(0x1a7, strides, 0);
        let reopened = shapes(0x1a7, strides, 5);
        assert!(straight.iter().any(|shape| shape[1].len() > 4));
        for (block, (one, other)) in straight.iter().zip(reopened.iter()).enumerate() {
            assert!(one == other, "block {}: {:?} and {:?}", block, one, other);
        }
    }
}

#[test]
fn a_store_of_a_format_before_is_refused_whole_and_as_a_base() {
    for (magic, len) in [(0x3141_5445_4d4c_4f43u64, 184), (0x3241_5445_4d4c_4f43, 184), (0x3341_5445_4d4c_4f43, 40), (0x3441_5445_4d4c_4f43, 40)] {
        let before = fresh_prefix();
        let top = fresh_prefix();
        remove_files(before.as_slice());
        remove_files(top.as_slice());
        let name = |prefix: &[u8], suffix: &str| format!("{}{}", std::str::from_utf8(prefix).unwrap(), suffix);
        let mut meta = Vec::new();
        meta.extend_from_slice(magic.to_le_bytes().as_slice());
        meta.resize(len, 0);
        std::fs::write(name(&before, ".meta"), &meta).unwrap();
        assert!(matches!(Store::open(before.as_slice(), small_config()), Err(Error::OldStoreSyncOrImportAgain)));
        assert!(matches!(Store::open_overlay(before.as_slice(), top.as_slice(), small_config()), Err(Error::OldStoreSyncOrImportAgain)));
        assert!(matches!(Store::index_code(before.as_slice()), Err(Error::OldStoreSyncOrImportAgain)));
        assert!(matches!(Store::create(before.as_slice(), small_config()), Err(Error::Exists)));
        assert_eq!(std::fs::read(name(&before, ".meta")).unwrap(), meta);
        for suffix in [".pages", ".tab0", ".tab1", ".gen0", ".gen1", ".code", ".cidx"] {
            assert!(std::fs::metadata(name(&before, suffix)).is_err(), "{}", suffix);
        }
        for suffix in [".meta", ".pages", ".tab0", ".tab1", ".gen0", ".gen1", ".code", ".base"] {
            assert!(std::fs::metadata(name(&top, suffix)).is_err(), "{}", suffix);
        }
        let mut store = Store::create(top.as_slice(), small_config()).unwrap();
        store.checkpoint().unwrap();
        drop(store);
        drop(Store::open(top.as_slice(), small_config()).unwrap());
        remove_files(before.as_slice());
        remove_files(top.as_slice());
    }
}

#[test]
fn an_account_carries_a_small_storage_behind_its_record() {
    let mut rng = Rng(0x1a1e);
    for round in 0..2000 {
        let value = random_account(&mut rng, round % 5 == 0);
        let blob: Vec<u8> = (0..1 + rng.below(INLINE_MAX as u64)).map(|_| rng.next() as u8).collect();
        let mut bytes = [0x5au8; ENTRY_MAX];
        let len = encode_entry(&value, Home::Inline, blob.as_slice(), &mut bytes).unwrap();
        let mut alone = [0u8; ACCOUNT_MAX];
        let own = encode_account(&value, Home::Empty, &mut alone);
        assert!(len == own + blob.len() && bytes[1..own] == alone[1..own] && bytes[0] != alone[0]);
        assert!(bytes[len..].iter().all(|byte| *byte == 0x5a));
        assert_eq!(decode_account(&bytes[0..len]), Some((value, Home::Inline)));
        assert_eq!(inline_blob(&bytes[0..len]), Some(blob.as_slice()));
        assert!(decode_account(&bytes[0..own]).is_none() && inline_blob(&bytes[0..own]).is_none());
        assert!(inline_blob(&alone[0..own]).is_none());
        let mut long = bytes[0..own].to_vec();
        long.resize(own + INLINE_MAX + 1, 7);
        assert!(decode_account(long.as_slice()).is_none() && inline_blob(long.as_slice()).is_none());
        assert!(encode_entry(&value, Home::Stored(9), blob.as_slice(), &mut bytes).is_none());
    }
}

const HOME_SLOTS: [usize; 4] = [0, 3, 16, 80];
const HOME_KINDS: [usize; 4] = [0, 1, 1, 2];

fn home_kind(home: Home) -> usize {
    match home {
        Home::Empty => 0,
        Home::Inline => 1,
        Home::Stored(_) => 2,
    }
}

fn home_slot(index: usize) -> [u8; 32] {
    let mut slot = [0u8; 32];
    let number = if index % 3 == 1 { 1000 + index as u64 } else { index as u64 };
    slot[24..32].copy_from_slice(&number.to_be_bytes());
    slot
}

fn home_address(index: usize) -> [u8; 20] {
    let mut address = [0x71u8; 20];
    address[19] = index as u8;
    address
}

fn home_change(changes: &mut ChangeSet, model: &mut Model, rng: &mut Rng, index: usize, from: usize, to: usize, touch: bool) {
    let address = home_address(index);
    let key = keccak::keccak256_20(&address);
    if touch {
        let value = random_account(rng, true);
        changes.set_account(&address, &value);
        model.accounts.insert(key, value);
    }
    for slot in 0..HOME_SLOTS[from].max(HOME_SLOTS[to]) {
        let hashed = keccak::keccak256_32(&home_slot(slot));
        if slot < HOME_SLOTS[to] {
            let mut bytes = rng.bytes32();
            bytes[0] |= 0x80;
            let word = U256::from_be_bytes(&bytes);
            changes.set_slot(&address, &home_slot(slot), word);
            model.slots.insert((key, hashed), word);
        } else {
            changes.set_slot(&address, &home_slot(slot), U256::ZERO);
            model.slots.remove(&(key, hashed));
        }
    }
}

fn homes_hold(store: &mut Store, model: &Model, homes: &[usize]) {
    for (index, home) in homes.iter().enumerate() {
        let address = home_address(index);
        let key = keccak::keccak256_20(&address);
        assert_eq!(home_kind(store.storage_home(&key).unwrap()), HOME_KINDS[*home], "the home of account {}", index);
        assert_eq!(read_account(store, &key), model.accounts.get(&key).copied());
        assert_eq!(store.account(&address).unwrap(), model.accounts.get(&key).copied());
        let (_, want) = model_storage(model, &key);
        assert_eq!(want.len(), HOME_SLOTS[*home]);
        assert_eq!(read_slots(store, &key, &ZERO, None).0, want);
        let mut scanned: Vec<([u8; 32], U256)> = Vec::new();
        store
            .scan_storage(&key, &ZERO, None, &mut |slot, value| {
                scanned.push((*slot, value));
                true
            })
            .unwrap();
        assert_eq!(scanned, want);
        if want.len() > 2 {
            let (low, high) = (want[1].0, want[want.len() - 1].0);
            assert_eq!(read_slots(store, &key, &low, Some(&high)).0, want[1..want.len() - 1]);
        }
        for slot in 0..HOME_SLOTS[3] + 4 {
            let hashed = keccak::keccak256_32(&home_slot(slot));
            let word = model.slots.get(&(key, hashed)).copied().unwrap_or(U256::ZERO);
            assert_eq!(store.storage_hashed(&key, &hashed).unwrap(), word);
            assert_eq!(store.storage(&address, &home_slot(slot)).unwrap(), word);
            let reader = store.reader();
            assert_eq!(reader.slot(reader.home(&key).unwrap(), &key, &hashed).map(Answer::value), Ok(word));
        }
    }
    let (seen, _) = scrub_pass(store, model, 64, 1 << 20);
    assert!(homes.iter().enumerate().all(|(index, home)| *home == 0 || seen.contains(&keccak::keccak256_20(&home_address(index)))));
}

fn home_commit(store: &mut Store, hands: usize, number: &mut u64, changes: &mut ChangeSet) {
    if hands > 1 {
        *number += 2;
        let block = BlockInfo { parent_hash: store.head().hash, ..block_info(*number) };
        store.commit_stride(&block, changes).unwrap();
    } else {
        *number += 1;
        store.commit(&block_info(*number), changes).unwrap();
    }
}

fn run_moves(first_tag: u32, hands: usize) {
    for from in 0..4 {
        for to in 0..4 {
            let path = prefix(first_tag + (from * 4 + to) as u32);
            remove_files(path.as_slice());
            let mut config = small_config();
            let mut store = Store::create(path.as_slice(), config).unwrap();
            if hands > 1 {
                store.share_strides(hands, 1);
            }
            let mut rng = Rng(0x40e5 + (from * 4 + to) as u64);
            let mut model = empty_model();
            let mut changes = ChangeSet::new();
            let mut homes = vec![from, 1, 2, 3, 0, 1, 2];
            let mut number = 0u64;
            for (index, home) in homes.clone().iter().enumerate() {
                home_change(&mut changes, &mut model, &mut rng, index, 0, *home, true);
            }
            home_commit(&mut store, hands, &mut number, &mut changes);
            homes_hold(&mut store, &model, homes.as_slice());
            if (from + to) % 2 == 0 {
                store.checkpoint().unwrap();
            }
            let before = (model.clone(), number);
            let touch = (from + 2 * to) % 3 != 0;
            for round in 0..2 {
                changes.clear();
                home_change(&mut changes, &mut model, &mut rng, 0, from, to, touch);
                home_change(&mut changes, &mut model, &mut rng, 4, 0, 0, true);
                homes[0] = to;
                home_commit(&mut store, hands, &mut number, &mut changes);
                homes_hold(&mut store, &model, homes.as_slice());
                if round == 0 {
                    store.unwind().unwrap();
                    (model, number) = before.clone();
                    homes[0] = from;
                    homes_hold(&mut store, &model, homes.as_slice());
                }
            }
            drop(store);
            let mut store = Store::open(path.as_slice(), config).unwrap();
            homes_hold(&mut store, &model, homes.as_slice());
            store.checkpoint().unwrap();
            store.unwind().unwrap();
            homes[0] = from;
            homes_hold(&mut store, &before.0, homes.as_slice());
            drop(store);
            let mut store = Store::open(path.as_slice(), config).unwrap();
            homes_hold(&mut store, &before.0, homes.as_slice());
            drop(store);
            remove_files(path.as_slice());
        }
    }
}

#[test]
fn a_storage_moves_between_its_homes_and_back_through_rewinds_and_restarts() {
    run_moves(7100, 1);
}

#[test]
fn four_hands_move_a_storage_between_its_homes_as_one_does() {
    run_moves(7200, 4);
}

#[test]
fn a_storage_that_moves_between_its_homes_keeps_every_slot() {
    let mut config = small_config();
    config.pool_pages = 512;
    config.hot_account_sets = 1;
    config.hot_slot_sets = 1;
    let (owner, ballast) = ([0x44u8; 20], [0x45u8; 20]);
    let key = keccak::keccak256_20(&owner);
    for hands in [1usize, 4] {
        let mut rng = Rng(0x5eed + hands as u64);
        let path = fresh_prefix();
        let mut roomy = config;
        roomy.pool_pages = 8192;
        let mut store = Store::create(&path, roomy).unwrap();
        let mut changes = ChangeSet::new();
        for part in 0..10u64 {
            changes.clear();
            changes.set_account(&ballast, &random_account(&mut rng, true));
            for slot in part * 4000..(part + 1) * 4000 {
                changes.set_slot(&ballast, &slot_at(slot), U256::ONE);
            }
            store.commit_stride(&stride_after(&store, 2), &mut changes).unwrap();
            store.checkpoint().unwrap();
        }
        drop(store);
        let mut store = Store::open(&path, config).unwrap();
        store.share_strides(hands, 8);
        let mut slots: BTreeMap<u64, U256> = BTreeMap::new();
        let (mut homes, mut left) = ([0u64; 3], [0u64; 3]);
        for round in 0..98u64 {
            changes.clear();
            changes.set_account(&owner, &random_account(&mut rng, true));
            let phase = round % 14;
            let (keep, more) = match phase {
                0..4 | 8 | 9 | 11 | 12 => (usize::MAX, 200 + rng.below(1500)),
                4 => (2, 0),
                5 | 13 => (0, 0),
                6 => (0, 3),
                7 => (usize::MAX, 12),
                _ => (9, 0),
            };
            let leaving: Vec<u64> = slots.keys().skip(keep).copied().collect();
            for slot in leaving {
                changes.set_slot(&owner, &slot_at(slot), U256::ZERO);
                slots.remove(&slot);
            }
            for _ in 0..more {
                let (slot, value) = (rng.below(1 << 30) * 2, U256([1 + rng.next(), rng.next(), rng.next(), rng.next()]));
                changes.set_slot(&owner, &slot_at(slot), value);
                slots.insert(slot, value);
            }
            store.commit_stride(&stride_after(&store, 2), &mut changes).unwrap();
            let home = home_kind(store.storage_home(&key).unwrap());
            homes[home] += 1;
            left[home] += (phase >= 4) as u64;
            store.checkpoint().unwrap();
            for pass in 0..2 {
                for (slot, value) in slots.iter() {
                    assert_eq!(store.storage(&owner, &slot_at(*slot)).unwrap(), *value, "slot {} in round {} pass {}", slot, round, pass);
                }
                for _ in 0..1200 {
                    assert_eq!(store.storage(&ballast, &slot_at(rng.below(40000))).unwrap(), U256::ONE);
                }
                for _ in 0..40 {
                    let absent = slot_at(rng.below(1 << 30) * 2 + 1);
                    assert_eq!(store.storage(&owner, &absent).unwrap(), U256::ZERO);
                }
            }
        }
        assert!(homes.iter().all(|seen| *seen >= 12), "{:?}", homes);
        assert!(left[0] >= 2 && left[1] >= 2, "{:?}", left);
        drop(store);
        remove_files(&path);
    }
}

fn sized_word(len: usize, salt: u8) -> U256 {
    let mut bytes = [0u8; 32];
    for at in 32 - len..32 {
        bytes[at] = 0x80 | salt.wrapping_add(at as u8);
    }
    U256::from_be_bytes(&bytes)
}

fn sized_slot(index: usize, low: bool) -> [u8; 32] {
    let mut slot = [0u8; 32];
    let number = if low { index as u64 } else { 0x7700_0000 + index as u64 };
    slot[24..32].copy_from_slice(&number.to_be_bytes());
    slot
}

fn put_sized(store: &mut Store, number: &mut u64, owner: &[u8; 20], low: bool, lens: &[usize]) -> usize {
    let mut changes = ChangeSet::new();
    let mut coded = 0usize;
    for (index, len) in lens.iter().enumerate() {
        let slot = sized_slot(index, low);
        changes.set_slot(owner, &slot, if *len == 0 { U256::ZERO } else { sized_word(*len, index as u8) });
        if *len > 0 {
            coded += ::record::coded::coded_len(&keccak::keccak256_32(&slot), *len);
        }
    }
    *number += 1;
    store.commit(&block_info(*number), &mut changes).unwrap();
    for (index, len) in lens.iter().enumerate() {
        let word = if *len == 0 { U256::ZERO } else { sized_word(*len, index as u8) };
        assert_eq!(store.storage(owner, &sized_slot(index, low)).unwrap(), word, "slot {} of {:?}", index, lens);
    }
    coded
}

fn page_bytes(words: impl Iterator<Item = U256>) -> usize {
    words
        .map(|word| {
            let mut bytes = [0u8; 32];
            let len = encode_word(word, &mut bytes);
            33 + page::Coded::of(page::KIND_SLOT, &bytes[..len]).unwrap().stored().len()
        })
        .sum()
}

fn widen(lens: &mut [usize], from: usize, to: usize) {
    let mut coded = from;
    let mut at = 0usize;
    while coded < to {
        assert!(at < lens.len() * 31);
        if lens[at % lens.len()] < 32 {
            lens[at % lens.len()] += 1;
            coded += 1;
        }
        at += 1;
    }
}

#[test]
fn a_storage_changes_its_home_exactly_at_the_documented_sizes() {
    let path = fresh_prefix();
    let mut config = small_config();
    let mut store = Store::create(&path, config).unwrap();
    let (first, second) = ([0x46u8; 20], [0x47u8; 20]);
    let mut changes = ChangeSet::new();
    let mut rng = Rng(0x51de);
    changes.set_account(&first, &random_account(&mut rng, true));
    changes.set_account(&second, &random_account(&mut rng, true));
    store.commit(&block_info(1), &mut changes).unwrap();
    let mut number = 1u64;
    let key = keccak::keccak256_20(&first);

    let kind = |store: &mut Store, key: &[u8; 32]| home_kind(store.storage_home(key).unwrap());
    let mut lens = vec![1usize; 40];
    let coded = put_sized(&mut store, &mut number, &first, false, &lens);
    assert_eq!(coded, 40 * 35);
    widen(&mut lens, coded, INLINE_MAX);
    assert_eq!(put_sized(&mut store, &mut number, &first, false, &lens), INLINE_MAX);
    assert_eq!(kind(&mut store, &key), 1);
    lens[39] += 1;
    assert_eq!(put_sized(&mut store, &mut number, &first, false, &lens), INLINE_MAX + 1);
    assert_eq!(kind(&mut store, &key), 2);
    lens[39] -= 1;
    assert_eq!(put_sized(&mut store, &mut number, &first, false, &lens), INLINE_MAX);
    assert_eq!(kind(&mut store, &key), 2);
    lens.iter_mut().for_each(|len| *len = (*len).min(1));
    let mut left = lens.len();
    while page_bytes((0..left).map(|index| sized_word(1, index as u8))) > 1200 {
        assert_eq!(kind(&mut store, &key), 2, "{} slots", left);
        left -= 1;
        lens[left] = 0;
        put_sized(&mut store, &mut number, &first, false, &lens);
    }
    assert_eq!((left, kind(&mut store, &key)), (35, 1));

    let key = keccak::keccak256_20(&second);
    let mut lens = vec![1usize; 64];
    assert!(put_sized(&mut store, &mut number, &second, true, &lens) <= INLINE_MAX);
    assert_eq!(kind(&mut store, &key), 1);
    lens.push(1);
    assert!(put_sized(&mut store, &mut number, &second, true, &lens) <= INLINE_MAX);
    assert_eq!(kind(&mut store, &key), 2);

    drop(store);
    let mut store = Store::open(&path, config).unwrap();
    assert_eq!((kind(&mut store, &keccak::keccak256_20(&first)), kind(&mut store, &key)), (1, 2));
    for (index, len) in lens.iter().enumerate() {
        assert_eq!(store.storage(&second, &sized_slot(index, true)).unwrap(), sized_word(*len, index as u8));
    }
    drop(store);
    remove_files(&path);
}

#[test]
fn a_move_between_homes_survives_a_crash_at_every_write_of_its_checkpoint_and_a_cut_log() {
    let mut tag = 7300u32;
    for from in 0..4 {
        for to in 0..4 {
            for fault in [FAULT_NONE, FAULT_PAGES, FAULT_UNSYNCED, FAULT_RECORD, FAULT_STALE, FAULT_COMMITTED] {
                tag += 1;
                let path = prefix(tag);
                remove_files(path.as_slice());
                let mut config = small_config();
                let mut store = Store::create(path.as_slice(), config).unwrap();
                let mut rng = Rng(tag as u64);
                let mut model = empty_model();
                let mut changes = ChangeSet::new();
                let mut homes = vec![from, 3, 2, 1, from, to];
                for (index, home) in homes.clone().iter().enumerate() {
                    home_change(&mut changes, &mut model, &mut rng, index, 0, *home, true);
                }
                store.commit(&block_info(1), &mut changes).unwrap();
                store.checkpoint().unwrap();
                let before = model.clone();
                changes.clear();
                home_change(&mut changes, &mut model, &mut rng, 0, from, to, fault % 2 == 0);
                home_change(&mut changes, &mut model, &mut rng, 4, from, to, true);
                home_change(&mut changes, &mut model, &mut rng, 5, to, from, true);
                store.commit(&block_info(2), &mut changes).unwrap();
                (homes[0], homes[4], homes[5]) = (to, to, from);
                if fault == FAULT_NONE {
                    let (seq, offset) = store.wal_position();
                    drop(store);
                    truncate_segment(path.as_slice(), seq, offset - 9);
                    let mut store = Store::open(path.as_slice(), config).unwrap();
                    assert_eq!(store.lsn(), 1);
                    (homes[0], homes[4], homes[5]) = (from, from, to);
                    homes_hold(&mut store, &before, homes.as_slice());
                } else {
                    assert_eq!(store.checkpoint_interrupted(fault), Err(Error::Injected));
                    drop(store);
                    let mut store = Store::open(path.as_slice(), config).unwrap();
                    assert_eq!(store.lsn(), 2);
                    homes_hold(&mut store, &model, homes.as_slice());
                    store.unwind().unwrap();
                    (homes[0], homes[4], homes[5]) = (from, from, to);
                    homes_hold(&mut store, &before, homes.as_slice());
                }
                remove_files(path.as_slice());
            }
        }
    }
}

#[test]
fn a_storage_that_outgrows_its_account_is_built_without_another_read() {
    for (tag, added, home) in [(7401u32, 1usize, 1usize), (7402, 60, 2)] {
        let path = prefix(tag);
        remove_files(path.as_slice());
        let mut rng = Rng(tag as u64);
        let mut config = small_config();
        config.pool_pages = 512;
        let mut store = Store::create(path.as_slice(), config).unwrap();
        let accounts: Vec<[u8; 32]> = (0..24).map(|_| rng.bytes32()).collect();
        let mut changes = ChangeSet::new();
        for account in accounts.iter() {
            changes.set_account_hashed(account, &random_account(&mut rng, true));
            for _ in 0..5 {
                changes.set_slot_hashed(account, &rng.bytes32(), U256::ONE);
            }
        }
        store.commit(&block_info(1), &mut changes).unwrap();
        assert!(accounts.iter().all(|account| store.storage_home(account).unwrap() == Home::Inline));
        store.checkpoint().unwrap();
        drop(store);
        let mut store = Store::open(path.as_slice(), config).unwrap();
        let wanted: BTreeSet<u64> = accounts.iter().map(|account| page_of(&store, Home::Inline, account)).collect();
        changes.clear();
        for account in accounts.iter() {
            changes.set_account_hashed(account, &random_account(&mut rng, true));
            for _ in 0..added {
                changes.set_slot_hashed(account, &rng.bytes32(), U256::ONE);
            }
        }
        let cold = store.stats();
        store.bring_changes(&mut changes).unwrap();
        while store.prefetch_poll(true).unwrap() > 0 {}
        store.commit(&block_info(2), &mut changes).unwrap();
        let after = store.stats();
        assert_eq!((after.page_misses, after.page_reads - cold.page_reads), (cold.page_misses, wanted.len() as u64));
        assert!(accounts.iter().all(|account| home_kind(store.storage_home(account).unwrap()) == home));
        drop(store);
        remove_files(path.as_slice());
    }
}

#[test]
fn a_sealed_page_that_its_entries_do_not_give_is_a_store_error() {
    let mut path = fresh_prefix();
    path.push(0);
    let fd = sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o600).unwrap();
    let mut pool = crate::pool::Pool::new(bare_table(fd), Frames { data: 8, filters: 0, beyond: Kind::Data }, 8, PageBacking::Base).unwrap();
    for id in 1..=3 {
        let mut bytes = [0; PAGE_SIZE];
        page::init(&mut bytes, page::KIND_ACCOUNT, 0, id);
        assert!(page::insert(&mut bytes, 0, &[1; 32], b"first"));
        assert!(page::insert(&mut bytes, 1, &[2; 32], b"second"));
        match id {
            1 => bytes[page::HEADER] = 3,
            2 => bytes[page::sizes_start(&bytes)] = 4,
            _ => crate::codec::put_u16(&mut bytes, 4, 12),
        }
        page::seal(&mut bytes);
        assert!(page::verify(&bytes, id));
        pool.shared().live.store(id, id as u32);
        crate::io::write_all(fd, &bytes, id * PAGE_SIZE as u64).unwrap();
        let result = pool.fetch(id).map(|frame| page::search(pool.page(frame), &[1; 32]));
        assert_eq!(result, Err(Error::Corrupt(crate::io::CORRUPT_PAGE)));
    }
    drop(pool);
    let _ = sys::file::close(fd);
    let _ = sys::file::unlinkat(AT_FDCWD, path.as_slice(), 0);
}

#[test]
fn contracts_that_one_stride_lays_out_anew_hold_every_slot() {
    let path = fresh_prefix();
    let mut config = small_config();
    config.pool_pages = 4096;
    config.ring_entries = 256;
    let mut store = Store::create(&path, config).unwrap();
    store.share_strides(4, 16);
    let mut rng = Rng(0xa9e4);
    let address = |index: u64| -> [u8; 20] {
        let mut address = [0x3bu8; 20];
        address[0..8].copy_from_slice(&index.to_le_bytes());
        address
    };
    let mut held = BTreeMap::new();
    let mut changes = ChangeSet::new();
    for (round, slots) in [0..340u64, 340..480, 480..680].into_iter().enumerate() {
        for owners in (0..200u64).step_by(20) {
            changes.clear();
            for owner in owners..owners + 20 {
                if round == 0 {
                    changes.set_account(&address(owner), &random_account(&mut rng, true));
                }
                for slot in slots.clone() {
                    let value = rng.word();
                    held.insert((owner, slot), value);
                    changes.set_slot(&address(owner), &slot_at(slot), value);
                }
            }
            let end = stride_after(&store, 5);
            store.commit_stride(&end, &mut changes).unwrap();
            store.checkpoint().unwrap();
        }
        let after = store.stats();
        if round > 0 {
            assert!(after.page_splits >= 100 && after.page_reads > 1000, "{} splits, {} reads", after.page_splits, after.page_reads);
        }
        drop(store);
        store = Store::open(&path, config).unwrap();
        store.share_strides(4, 16);
    }
    for ((owner, slot), value) in held {
        assert_eq!(store.storage(&address(owner), &slot_at(slot)).unwrap(), value);
    }
    drop(store);
    remove_files(&path);
}

#[test]
fn pages_written_anew_are_asked_for_before_they_are_read() {
    let path = fresh_prefix();
    let mut config = small_config();
    config.pool_pages = 4096;
    config.ring_entries = 256;
    let mut store = Store::create(&path, config).unwrap();
    store.share_strides(4, 16);
    let mut rng = Rng(0x71de);
    let address = [0x3cu8; 20];
    let mut held = BTreeMap::new();
    let mut changes = ChangeSet::new();
    changes.set_account(&address, &random_account(&mut rng, true));
    let (mut read, mut alone, mut laid) = (0, 0, 0);
    for round in 0..60u64 {
        for _ in 0..1500 {
            let (slot, value) = (rng.below(1 << 40), rng.word());
            held.insert(slot, value);
            changes.set_slot(&address, &slot_at(slot), value);
        }
        let end = stride_after(&store, 5);
        let before = store.stats();
        store.commit_stride(&end, &mut changes).unwrap();
        let after = store.stats();
        if round >= 20 {
            read += after.page_reads - before.page_reads;
            alone += after.page_misses - before.page_misses;
            laid += after.page_splits + after.page_evens - before.page_splits - before.page_evens;
        }
        changes.clear();
        store.checkpoint().unwrap();
        if round % 2 == 1 {
            drop(store);
            store = Store::open(&path, config).unwrap();
            store.share_strides(4, 16);
        }
    }
    assert!(laid > 1000 && read > 2000, "{} laid, {} read", laid, read);
    assert!(alone * 100 < read, "of {} pages read, {} were read alone", read, alone);
    for (slot, value) in held {
        assert_eq!(store.storage(&address, &slot_at(slot)).unwrap(), value);
    }
    drop(store);
    remove_files(&path);
}

fn table_of(store: &Store) -> BTreeMap<u64, u32> {
    let mut words = BTreeMap::new();
    store.shared().live.each_word(0, crate::map::PAGE_NUMBERS, |page, word| {
        if word != 0 {
            words.insert(page, word);
        }
    });
    words
}

fn slot_of(file: &[u8], slot: u64) -> &[u8] {
    &file[slot as usize * PAGE_SIZE..(slot as usize + 1) * PAGE_SIZE]
}

fn overwrite(prefix: &[u8], suffix: &[u8], at: u64, bytes: &[u8]) {
    use std::os::unix::fs::FileExt;
    let name = crate::io::path(prefix, suffix);
    let file = std::fs::OpenOptions::new().write(true).open(std::str::from_utf8(&name[..name.len() - 1]).unwrap()).unwrap();
    file.write_all_at(bytes, at).unwrap();
    file.sync_all().unwrap();
}

fn resize(prefix: &[u8], suffix: &[u8], length: u64) {
    let name = crate::io::path(prefix, suffix);
    let fd = sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
    sys::file::ftruncate(fd, length).unwrap();
    sys::file::close(fd).unwrap();
}

fn commit_to(store: &mut Store, rng: &mut Rng, model: &mut Model, universe: &Universe, number: &mut u64, last: u64, zero_percent: u64) {
    let mut changes = ChangeSet::new();
    while *number <= last {
        build_block(rng, model, universe, &mut changes, zero_percent);
        store.commit(&block_info(*number), &mut changes).unwrap();
        *number += 1;
    }
}

fn commit_some(store: &mut Store, rng: &mut Rng, model: &mut Model, universe: &Universe, number: &mut u64, blocks: u64) {
    let last = *number + blocks - 1;
    commit_to(store, rng, model, universe, number, last, 20);
}

fn whole_audit(store: &Store) -> crate::map::Audit {
    let audit = store.audit();
    assert_eq!(audit.twice, 0, "{:?}", audit);
    assert_eq!(audit.named + audit.free + audit.quarantined, audit.slots - 1, "{:?}", audit);
    audit
}

#[test]
fn no_write_lands_on_a_slot_that_one_of_the_last_two_generations_names() {
    for fold in [0u64, 1] {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let mut config = small_config();
        config.fold_bytes = fold;
        let universe = universe(71, 300);
        let mut rng = Rng(1701 + fold);
        let mut model = empty_model();
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        let mut tables: Vec<BTreeMap<u64, u32>> = Vec::new();
        let mut file: Vec<u8> = Vec::new();
        let mut number = 1u64;
        let mut checked = 0u64;
        let mut reused = 0u64;
        for round in 0u64..36 {
            commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 4);
            let fault = if round % 4 == 3 { 1 + (round / 4 % crate::store::FAULTS as u64) as u8 } else { FAULT_NONE };
            if fault == FAULT_NONE {
                store.checkpoint().unwrap();
            } else {
                assert_eq!(store.checkpoint_interrupted(fault), Err(Error::Injected));
                reused += store.stats().checkpoint_reused;
                drop(store);
                store = Store::open(prefix.as_slice(), config).unwrap();
            }
            let now = file_bytes(prefix.as_slice(), b".pages");
            for at in tables.len().saturating_sub(2)..tables.len() {
                for (page, word) in tables[at].iter() {
                    if at + 1 < tables.len() && !tables[at + 1].contains_key(page) {
                        continue;
                    }
                    let slot = pagemap::number::own_slot(*word);
                    assert!(slot != 0 && slot_of(now.as_slice(), slot) == slot_of(file.as_slice(), slot), "round {} fault {} page {} slot {}", round, fault, page, slot);
                    checked += 1;
                }
            }
            if fault != FAULT_NONE {
                tables.clear();
                store.checkpoint().unwrap();
            }
            tables.push(table_of(&store));
            file = file_bytes(prefix.as_slice(), b".pages");
        }
        reused += store.stats().checkpoint_reused;
        assert!(checked > 1000 && reused > 100, "{} {}", checked, reused);
        check(&mut store, &model, &universe, &mut rng);
        drop(store);
        remove_files(prefix.as_slice());
    }
}

#[test]
fn a_lost_image_or_a_torn_record_costs_one_generation_and_two_lost_generations_are_refused() {
    for case in 0..4 {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let config = small_config();
        let universe = universe(73, 200);
        let mut rng = Rng(1900 + case);
        let mut model = empty_model();
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        let mut number = 1u64;
        let first = table_of(&store);
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 8);
        store.checkpoint().unwrap();
        let second = table_of(&store);
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 8);
        let crate::map::Mark { epoch, records, end, .. } = store.generation();
        assert_eq!((epoch, records), (0, 2));
        store.checkpoint().unwrap();
        let third = table_of(&store);
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 6);
        drop(store);
        let newest = third.iter().find(|(page, word)| second.get(*page) != Some(*word)).map(|(_, word)| pagemap::number::own_slot(*word)).unwrap();
        let before = second.iter().find(|(page, word)| first.get(*page) != Some(*word)).map(|(_, word)| pagemap::number::own_slot(*word)).unwrap();
        let record = file_bytes(prefix.as_slice(), b".gen0");
        assert!(record.len() as u64 > end + 200);
        match case {
            0 => overwrite(prefix.as_slice(), b".pages", newest * PAGE_SIZE as u64, &[0u8; PAGE_SIZE]),
            1 => overwrite(prefix.as_slice(), b".gen0", end + 100, &[record[end as usize + 100] ^ 1]),
            2 => resize(prefix.as_slice(), b".gen0", end + 70),
            _ => {
                overwrite(prefix.as_slice(), b".pages", newest * PAGE_SIZE as u64 + 900, &[0x5au8; 8]);
                overwrite(prefix.as_slice(), b".pages", before * PAGE_SIZE as u64 + 900, &[0x5au8; 8]);
            }
        }
        if case == 3 {
            assert_eq!(Store::open(prefix.as_slice(), config).err(), Some(Error::Corrupt(crate::io::CORRUPT_META)));
            assert_eq!(file_bytes(prefix.as_slice(), b".gen0"), record);
            remove_files(prefix.as_slice());
            continue;
        }
        let mut store = Store::open(prefix.as_slice(), config).unwrap();
        assert_eq!(store.fell_back(), case == 0, "case {}", case);
        assert_eq!((store.lsn(), store.generation().lsn), (22, 8), "case {}", case);
        assert_eq!(store.generation().end, end);
        check(&mut store, &model, &universe, &mut rng);
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 5);
        store.checkpoint().unwrap();
        whole_audit(&store);
        drop(store);
        let mut store = Store::open(prefix.as_slice(), config).unwrap();
        assert!(!store.fell_back());
        assert_eq!(store.generation().lsn, 27);
        check(&mut store, &model, &universe, &mut rng);
        drop(store);
        remove_files(prefix.as_slice());
    }
}

#[test]
fn code_index_entries_written_before_a_crash_are_not_written_twice() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let entries: Vec<(u64, u64)> = (0u64..40).map(|entry| (entry * 0x9e37_79b9 + 1, entry * 64)).collect();
    let mut index = crate::cidx::IndexFile::open(prefix.as_slice(), crate::io::WRITE).unwrap().unwrap();
    index.persist(0, 640, &entries[..10]).unwrap();
    let header = file_bytes(prefix.as_slice(), b".cidx")[..64].to_vec();
    index.persist(0, 1920, &entries[10..30]).unwrap();
    drop(index);
    overwrite(prefix.as_slice(), b".cidx", 0, header.as_slice());
    let mut index = crate::cidx::IndexFile::open(prefix.as_slice(), crate::io::WRITE).unwrap().unwrap();
    assert_eq!((index.covered, index.count), (640, 10));
    index.persist(0, 2560, &entries[10..]).unwrap();
    let mut held: Vec<(u64, u64)> = Vec::new();
    index.each(|tag, offset| held.push((tag, offset))).unwrap();
    held.sort_unstable();
    assert_eq!(held, entries);
    assert_eq!((index.covered, index.count), (2560, 40));
    drop(index);
    remove_files(prefix.as_slice());
}

#[test]
fn codes_are_found_after_a_crash_that_left_the_index_ahead_of_the_store() {
    for header_arrived in [false, true] {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let file = crate::io::File::made(prefix.as_slice(), b".code").unwrap();
        let open = |durable: u64| {
            let index = crate::cidx::IndexFile::open(prefix.as_slice(), crate::io::WRITE).unwrap();
            crate::code::CodeStore::open_to_append(file.0, durable, index, None, 1 << 20).unwrap()
        };
        let save = |store: &mut crate::code::CodeStore| {
            let mut update = store.take_index().unwrap();
            let written = update.write();
            store.return_index(update, written).unwrap();
            store.len()
        };
        let codes: Vec<([u8; 32], Vec<u8>)> = (0..90u8).map(|fill| (keccak::keccak256(&[fill; 40]), vec![fill; 40 + fill as usize % 7 * 100])).collect();
        let put = |store: &mut crate::code::CodeStore, from: usize, to: usize| {
            codes[from..to].iter().for_each(|(hash, code)| assert_eq!(store.put(1, &[(*hash, code.as_slice())]).unwrap(), 1));
        };
        let mut store = open(0);
        put(&mut store, 0, 30);
        let durable = save(&mut store);
        let header = file_bytes(prefix.as_slice(), b".cidx")[..64].to_vec();
        put(&mut store, 30, 60);
        save(&mut store);
        drop(store);
        if !header_arrived {
            overwrite(prefix.as_slice(), b".cidx", 0, header.as_slice());
        }
        let mut store = open(durable);
        put(&mut store, 60, 90);
        put(&mut store, 30, 60);
        let durable = save(&mut store);
        drop(store);
        let store = open(durable);
        assert_eq!(store.layers(), (0, 90, 0));
        let mut out = Vec::new();
        for (hash, code) in &codes {
            assert!(store.get(hash, &mut out).unwrap() && out == *code);
        }
        drop(store);
        remove_files(prefix.as_slice());
    }
}

#[test]
fn damage_that_no_crash_leaves_is_an_error_and_never_an_older_state() {
    for case in 0u64..4 {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let mut config = small_config();
        config.fold_bytes = if case < 2 { 1 } else { 1 << 30 };
        let universe = universe(97, 200);
        let mut rng = Rng(2500 + case);
        let mut model = empty_model();
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        let mut number = 1u64;
        let mut starts: Vec<u64> = Vec::new();
        while starts.len() < 5 {
            commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 4);
            starts.push(store.generation().end);
            store.checkpoint().unwrap();
        }
        let crate::map::Mark { epoch, records, .. } = store.generation();
        drop(store);
        let (suffix, at): (&[u8], u64) = match case {
            0 => (crate::map::table_file(epoch), 0),
            1 => (crate::map::table_file(epoch), PAGE_SIZE as u64),
            _ => (b".gen0", starts[3] + if case == 2 { 8 } else { 200 }),
        };
        assert!(if case < 2 { epoch > 0 && records > 0 } else { epoch == 0 && records == 6 }, "{} {}", epoch, records);
        let byte = file_bytes(prefix.as_slice(), suffix)[at as usize];
        overwrite(prefix.as_slice(), suffix, at, &[byte ^ 1]);
        let files = |suffix: &[u8]| file_bytes(prefix.as_slice(), suffix);
        let before = [files(b".pages"), files(b".gen0"), files(b".gen1"), files(b".tab0"), files(b".tab1")];
        assert_eq!(Store::open(prefix.as_slice(), config).err(), Some(Error::Corrupt(crate::io::CORRUPT_META)), "case {}", case);
        assert!(before == [files(b".pages"), files(b".gen0"), files(b".gen1"), files(b".tab0"), files(b".tab1")], "case {}", case);
        overwrite(prefix.as_slice(), suffix, at, &[byte]);
        let mut store = Store::open(prefix.as_slice(), config).unwrap();
        assert_eq!(store.lsn(), 20);
        check(&mut store, &model, &universe, &mut rng);
        drop(store);
        remove_files(prefix.as_slice());
    }
}

#[test]
fn a_store_whose_log_is_gone_does_not_open_at_its_checkpoint() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let config = small_config();
    let universe = universe(101, 200);
    let mut rng = Rng(2600);
    let mut model = empty_model();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut number = 1u64;
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 4);
    store.checkpoint().unwrap();
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 4);
    drop(store);
    let mut seq = 1u64;
    while wal::remove_segment(prefix.as_slice(), seq) {
        seq += 1;
    }
    assert!(seq > 1);
    assert_eq!(Store::open(prefix.as_slice(), config).err(), Some(Error::Corrupt(crate::io::CORRUPT_WAL)));
    remove_files(prefix.as_slice());
}

#[test]
fn every_slot_has_one_owner_and_the_table_reads_back_word_for_word() {
    for fold in [0u64, 1] {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let mut config = small_config();
        config.fold_bytes = fold;
        let universe = universe(79, 300);
        let mut rng = Rng(2100 + fold);
        let mut model = empty_model();
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        let mut number = 1u64;
        let mut folds = 0u64;
        for round in 0u64..30 {
            commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 3);
            store.checkpoint().unwrap();
            let audit = whole_audit(&store);
            let crate::map::Mark { records, end, .. } = store.generation();
            if fold == 1 {
                assert!(records <= 2 && end <= 2 * 16 * PAGE_SIZE as u64, "{} {}", records, end);
            }
            if round % 3 == 2 {
                let table = table_of(&store);
                let generation = store.generation();
                folds += store.stats().folds;
                drop(store);
                store = Store::open(prefix.as_slice(), config).unwrap();
                assert!(table_of(&store) == table, "round {}", round);
                assert_eq!(store.generation(), generation);
                assert_eq!(whole_audit(&store), audit);
                assert!(!store.fell_back());
            }
        }
        assert!(if fold == 1 { folds >= 10 } else { folds == 0 }, "{}", folds);
        check(&mut store, &model, &universe, &mut rng);
        drop(store);
        remove_files(prefix.as_slice());
    }
}

#[test]
fn a_damaged_or_cut_table_file_is_refused_wherever_the_damage_lies() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let config = Config { fold_bytes: 1, ..small_config() };
    let universe = universe(89, 300);
    let mut rng = Rng(2200);
    let mut model = empty_model();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut number = 1u64;
    for _ in 0..6 {
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 5);
        store.checkpoint().unwrap();
    }
    let name = crate::map::table_file(store.generation().epoch);
    drop(store);
    let table = file_bytes(prefix.as_slice(), name);
    let refused = || Store::open(prefix.as_slice(), config).err() == Some(Error::Corrupt(crate::io::CORRUPT_META));
    let head = pagemap::table::decode_table_head(&table).unwrap();
    let [words, chunks, sums, groups] = [head.dir_at(), head.chunks_at(), head.sums_at(), head.end()].map(|at| at as usize);
    let used = [words..words + head.granules as usize * 4, chunks..sums, sums..sums + head.groups() as usize * 8];
    for at in used.into_iter().flat_map(|part| part.step_by(61)).chain(groups..table.len()) {
        overwrite(prefix.as_slice(), name, at as u64, &[table[at] ^ 0x10]);
        assert!(refused(), "byte {} of {}", at, table.len());
        overwrite(prefix.as_slice(), name, at as u64, &[table[at]]);
    }
    for length in [0, words, table.len() / 2, table.len() - 1] {
        overwrite(prefix.as_slice(), name, 0, table.as_slice());
        resize(prefix.as_slice(), name, length as u64);
        assert!(refused(), "{} bytes of {}", length, table.len());
    }
    overwrite(prefix.as_slice(), name, 0, table.as_slice());
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_checkpoint_without_room_fails_before_its_first_write() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let config = small_config();
    let universe = universe(83, 200);
    let mut rng = Rng(2300);
    let mut model = empty_model();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut number = 1u64;
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 10);
    store.checkpoint().unwrap();
    drop(store);
    let mut tight = config;
    tight.spare_bytes = u64::MAX / 2;
    let mut store = Store::open(prefix.as_slice(), tight).unwrap();
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 10);
    let files = [file_bytes(prefix.as_slice(), b".pages"), file_bytes(prefix.as_slice(), b".gen0"), file_bytes(prefix.as_slice(), b".tab0")];
    assert_eq!(store.checkpoint(), Err(Error::Io(sys::numbers::ENOSPC)));
    assert!(files == [file_bytes(prefix.as_slice(), b".pages"), file_bytes(prefix.as_slice(), b".gen0"), file_bytes(prefix.as_slice(), b".tab0")]);
    assert_eq!(store.checkpoint(), Err(Error::Poisoned));
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!((store.lsn(), store.generation().lsn), (20, 10));
    check(&mut store, &model, &universe, &mut rng);
    store.checkpoint().unwrap();
    whole_audit(&store);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_checkpoint_syncs_its_pages_before_its_record_and_nothing_more() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.fold_bytes = 1 << 30;
    let universe = universe(97, 200);
    let mut rng = Rng(2700);
    let mut model = empty_model();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut number = 1u64;
    let mut round = 0;
    while round < 3 {
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 6);
        store.sync().unwrap();
        let before = store.stats();
        store.checkpoint().unwrap();
        let after = store.stats();
        assert!(after.checkpoint_pages > before.checkpoint_pages);
        assert_eq!(after.checkpoint_syncs - before.checkpoint_syncs, 4);
        round += 1;
    }
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn the_log_since_the_checkpoint_before_stays_for_a_fallback() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.wal_segment_bytes = 4 << 10;
    let universe = universe(101, 200);
    let mut rng = Rng(2900);
    let mut model = empty_model();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut number = 1u64;
    let mut round = 0;
    while round < 4 {
        let (first, _) = store.wal_position();
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 12);
        assert!(store.wal_position().0 > first + 1);
        store.checkpoint().unwrap();
        round += 1;
    }
    drop(store);
    let mut older = config;
    older.older_generation = true;
    let mut store = Store::open(prefix.as_slice(), older).unwrap();
    assert!(store.fell_back());
    assert_eq!((store.lsn(), store.generation().lsn), (48, 36));
    check(&mut store, &model, &universe, &mut rng);
    whole_audit(&store);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_scan_over_more_pages_than_memory_holds_reads_each_page_once() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.undo_blocks = 1;
    let (mut rng, mut model) = (Rng(0x5ca7), BTreeMap::new());
    let mut store = Store::create(prefix.as_slice(), roomy(config)).unwrap();
    let mut changes = ChangeSet::new();
    for _ in 0..1_500 {
        let (key, value) = (rng.bytes32(), random_account(&mut rng, false));
        changes.set_account_hashed(&key, &value);
        (0..20).for_each(|_| changes.set_slot_hashed(&key, &rng.bytes32(), full_word(&mut rng)));
        model.insert(key, value);
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    let (reader, state) = store.snapshot().unwrap();
    let every: Vec<([u8; 32], AccountValue)> = model.into_iter().collect();
    assert!(reader.accounts_between(&state, &ZERO, None, 1 << 30).unwrap() == every);
    drop(reader);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let mut seen = Vec::new();
    store
        .scan_accounts(&ZERO, None, &mut |key, value| {
            seen.push((*key, *value));
            true
        })
        .unwrap();
    assert!(seen == every);
    let (reads, pages) = (store.stats().page_reads, store.allocated_pages());
    assert!(pages > 4 * config.pool_pages as u64 && reads <= pages + config.pool_pages as u64, "{reads} reads of {pages} pages");
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn the_checkpoint_before_can_be_asked_for_once_and_a_refusal_loses_nothing() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let config = small_config();
    let older = Config { older_generation: true, ..config };
    let universe = universe(102, 200);
    let mut rng = Rng(2901);
    let mut model = empty_model();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut number = 1u64;
    for _ in 0..4 {
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 12);
        store.checkpoint().unwrap();
    }
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 12);
    assert_eq!(store.checkpoint_interrupted(FAULT_UNSYNCED), Err(Error::Injected));
    drop(store);
    let store = Store::open(prefix.as_slice(), older).unwrap();
    assert!(store.fell_back());
    drop(store);
    assert_eq!(Store::open(prefix.as_slice(), older).err(), Some(Error::Corrupt(crate::io::CORRUPT_META)));
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert!(!store.fell_back());
    assert_eq!(store.lsn(), 60);
    check(&mut store, &model, &universe, &mut rng);
    whole_audit(&store);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_reader_of_the_checkpoint_before_still_reads_what_that_checkpoint_held() {
    use std::sync::{Arc, Mutex};
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    store.commit(&block_info(1), &mut fleet_block(1, 1)).unwrap();
    store.checkpoint().unwrap();
    let (reader, first) = store.snapshot().unwrap();
    let states = Arc::new(Mutex::new(vec![Arc::new(first)]));
    let seen = Arc::clone(&states);
    let code = Arc::new(reader);
    let hook_reader = Arc::clone(&code);
    store.set_checkpoint_hook(Some(Arc::new(move |event| {
        if let crate::CheckpointEvent::Starting(state) = event {
            hook_reader.advance_code(state.code_len).unwrap();
            seen.lock().unwrap().push(state);
        }
    })));
    for block in 2..=6u64 {
        store.commit(&block_info(block), &mut fleet_block(block, 1)).unwrap();
        store.checkpoint().unwrap();
        let states = states.lock().unwrap();
        assert_eq!(states.len() as u64, block);
        let newest = &states[block as usize - 1];
        let before = &states[block as usize - 2];
        assert_eq!(saved_slot(&code, newest, &[0x11u8; 20], &slot_at(1)), Ok(U256::from_u64(42 + block)));
        assert_eq!(saved_slot(&code, before, &[0x11u8; 20], &slot_at(1)), Ok(U256::from_u64(41 + block)));
        match saved_account(&code, before, &[0x11u8; 20]) {
            Ok(Some(account)) => assert_eq!(account.balance, U256::from_u64(999 + block)),
            _ => panic!("the account of the checkpoint before is gone"),
        }
        if block > 2 {
            match saved_slot(&code, &states[block as usize - 3], &[0x11u8; 20], &slot_at(1)) {
                Ok(value) => assert_eq!(value, U256::from_u64(40 + block)),
                Err(Error::Superseded) => {}
                Err(error) => panic!("{:?}", error),
            }
        }
    }
    let side = |address: &[u8; 20]| keccak::keccak256(address.as_slice())[0] >> 7;
    let one = [0x51u8; 20];
    let mut other = [0x52u8; 20];
    while side(&other) == side(&one) {
        other[0] += 1;
    }
    let holding = |balance: u64| AccountValue { nonce: 1, balance: U256::from_u64(balance), code_hash: EMPTY_CODE_HASH, storage_root: EMPTY_STORAGE_ROOT };
    for (block, changed) in [(7u64, [true, true]), (8, [false, true]), (9, [true, false])] {
        let mut changes = ChangeSet::new();
        if changed[0] {
            changes.set_account(&one, &holding(block));
        }
        if changed[1] {
            changes.set_account(&other, &holding(block));
        }
        store.commit(&block_info(block), &mut changes).unwrap();
        store.checkpoint().unwrap();
    }
    let states = states.lock().unwrap();
    assert_eq!(states.len(), 9);
    assert_eq!(saved_account(&code, &states[7], &one), Ok(Some(holding(7))));
    assert_eq!(saved_account(&code, &states[7], &other), Ok(Some(holding(8))));
    assert_eq!(saved_account(&code, &states[8], &one), Ok(Some(holding(9))));
    drop(states);
    drop(code);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_lens_goes_back_while_a_checkpoint_writes() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.pool_pages = 512;
    let universe = universe(89, 300);
    let mut rng = Rng(2500);
    let mut model = empty_model();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut number = 1u64;
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 30);
    let reading = store.lull().read();
    store.checkpoint_background(FAULT_NONE).unwrap();
    let lens = store.lend().unwrap();
    drop(lens);
    assert_eq!(store.recall(), Ok(()));
    assert_eq!(store.stats().checkpoints, 1);
    drop(reading);
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 3);
    store.checkpoint_settle().unwrap();
    assert_eq!(store.stats().checkpoints, 2);
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_checkpoint_without_changes_that_nobody_waits_for_ends_well() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    store.checkpoint().unwrap();
    let before = store.stats().checkpoints;
    store.checkpoint_background(FAULT_NONE).unwrap();
    while !store.checkpoint_idle() {
        std::thread::sleep(Duration::from_millis(1));
    }
    store.checkpoint_settle().unwrap();
    assert_eq!(store.stats().checkpoints, before + 1);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_checkpoint_spreads_its_writes_over_a_share_of_the_interval_until_someone_waits() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.pool_pages = 512;
    config.checkpoint_spread = 50;
    let universe = universe(97, 300);
    let mut rng = Rng(2700);
    let mut model = empty_model();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut number = 1u64;
    let mut spent = [0u64; 3];
    let mut interval = 0u64;
    for round in 0..3 {
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 30);
        let began = sys::time::monotonic_nanos();
        let before = store.stats().background_checkpoint_nanos;
        store.checkpoint_background(FAULT_NONE).unwrap();
        if round == 1 {
            interval = began;
            while spent[1] == 0 {
                std::thread::sleep(Duration::from_millis(20));
                assert!(sys::time::monotonic_nanos() - began < 20_000_000_000);
                if store.checkpoint_idle() {
                    store.checkpoint_settle().unwrap();
                    spent[1] = store.stats().background_checkpoint_nanos - before;
                }
            }
        } else {
            if round == 2 {
                interval = began - interval;
            }
            store.checkpoint_settle().unwrap();
            spent[round] = store.stats().background_checkpoint_nanos - before;
        }
        std::thread::sleep(Duration::from_millis(600));
    }
    assert!(spent[1] >= 250_000_000, "{:?}", spent);
    assert!(interval >= 600_000_000 && spent[2] < interval / 4, "{:?} {}", spent, interval);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn empty_code_store_and_short_output_slices_do_not_panic() {
    let empty = crate::code::CodeStore::empty();
    let hash = [0x42u8; 32];
    let mut out = Vec::new();
    assert_eq!(empty.locate(&hash), None);
    assert_eq!(empty.contains(&hash), Ok(false));
    assert_eq!(empty.get(&hash, &mut out), Ok(false));

    let path = prefix(1899);
    remove_files(path.as_slice());
    let mut store = Store::create(path.as_slice(), small_config()).unwrap();
    drop(store);
    remove_files(path.as_slice());
}

#[test]
fn share_preserves_order_and_counts_across_hands() {
    for count in [0usize, 1, 2, 7, 33] {
        for hands in [1usize, 2, 4] {
            let input: Vec<usize> = (0..count).collect();
            let got = crate::hands::share(hands, input, |x| x * 3 + 1).unwrap();
            let want: Vec<usize> = (0..count).map(|x| x * 3 + 1).collect();
            assert_eq!(got, want);
        }
    }
}

#[test]
fn fault_on_out_of_range_frame_stops_store_reads_commits_checkpoints_and_writes() {
    let dir = prefix(1901);
    remove_files(dir.as_slice());
    let mut store = Store::create(dir.as_slice(), small_config()).unwrap();
    let address = [0x11u8; 20];
    let slot = [0x22u8; 32];
    let mut changes = ChangeSet::new();
    let value = AccountValue { nonce: 7, balance: U256::from_u64(100), storage_root: EMPTY_STORAGE_ROOT, code_hash: EMPTY_CODE_HASH };
    changes.set_account(&address, &value);
    changes.set_slot(&address, &slot, U256::from_u64(55));
    let b1 = BlockInfo { number: 1, hash: [1u8; 32], parent_hash: [0u8; 32] };
    store.commit(&b1, &mut changes).unwrap();
    store.checkpoint().unwrap();
    let (snap, snap_state) = store.snapshot().unwrap();
    let acc_key = keccak::keccak256_20(&address);
    let slot_key = keccak::keccak256_32(&slot);
    assert_eq!(store.account(&address).unwrap(), Some(value));
    assert_eq!(store.storage(&address, &slot).unwrap(), U256::from_u64(55));

    let wal_before = store.wal_position();
    let lsn_before = store.lsn();
    let pages_path = crate::io::path(dir.as_slice(), b".pages");
    let pages_fd = sys::file::openat(AT_FDCWD, pages_path.as_slice(), O_RDONLY | O_CLOEXEC, 0).unwrap();
    let pages_size_before = sysraw::file::size(pages_fd).unwrap();
    let _ = sys::file::close(pages_fd);

    let bad_page = page_of(&store, Home::Empty, &acc_key);
    let lens = store.lend().unwrap();
    lens.index.corrupt_table_slot(bad_page, u32::MAX - 1);
    assert_eq!(lens.reader().account(&acc_key), Err(crate::view::Miss::Corrupt));
    assert_eq!(lens.account(0, &address), None);
    assert_eq!(lens.slot(0, &address, &slot), None);
    drop(lens);
    assert!(matches!(store.recall(), Err(Error::Corrupt(_))));

    assert!(store.is_faulted());
    assert!(store.lend().is_none());
    assert!(matches!(store.account(&address), Err(Error::Corrupt(_))));
    assert!(matches!(store.storage(&address, &slot), Err(Error::Corrupt(_))));
    assert!(matches!(store.account_hashed(&acc_key), Err(Error::Corrupt(_))));
    assert!(matches!(store.storage_hashed(&acc_key, &slot_key), Err(Error::Corrupt(_))));
    assert!(matches!(saved_account(&snap, &snap_state, &address), Err(Error::Corrupt(_))));
    let mut next = ChangeSet::new();
    next.set_slot(&address, &slot, U256::from_u64(99));
    let b2 = BlockInfo { number: 2, hash: [2u8; 32], parent_hash: [1u8; 32] };
    assert!(matches!(store.commit(&b2, &mut next), Err(Error::Corrupt(_))));
    assert!(matches!(store.checkpoint(), Err(Error::Corrupt(_))));
    assert!(matches!(store.sync(), Err(Error::Corrupt(_))));

    assert_eq!(store.wal_position(), wal_before);
    assert_eq!(store.lsn(), lsn_before);
    let pages_fd = sys::file::openat(AT_FDCWD, pages_path.as_slice(), O_RDONLY | O_CLOEXEC, 0).unwrap();
    assert_eq!(sysraw::file::size(pages_fd).unwrap(), pages_size_before);
    let _ = sys::file::close(pages_fd);
    drop(snap);
    drop(store);

    let mut reopened = Store::open(dir.as_slice(), small_config()).unwrap();
    assert_eq!(reopened.head(), b1);
    assert_eq!(reopened.storage(&address, &slot).unwrap(), U256::from_u64(55));
    drop(reopened);
    remove_files(dir.as_slice());
}

#[test]
fn a_top_written_by_many_threads_is_the_one_its_owner_puts_together() {
    let mut rng = Rng(0xb1a2);
    let places = || (1..=3usize).flat_map(|level| (0..1usize << (4 * level)).map(move |index| (level, index)));
    let refs: Vec<_> = places().map(|place| (place, rng.below(34) as u8, rng.bytes32())).collect();
    let mut frontier = Frontier::new(1usize << 20, PageBacking::Base).unwrap();
    let (alone, together) = (frontier.create(3).unwrap(), frontier.create(3).unwrap());
    refs.iter().for_each(|((level, index), tag, bytes)| frontier.cells(alone).put(*level, *index, *tag, bytes));
    let fresh = frontier.fresh(together);
    std::thread::scope(|scope| {
        for lane in 0..4 {
            let (cells, refs) = (fresh.cells(), &refs);
            scope.spawn(move || refs.iter().filter(|((_, index), ..)| index / 16 % 4 == lane).for_each(|((level, index), tag, bytes)| cells.put(*level, *index, *tag, bytes)));
        }
    });
    assert!(places().all(|(level, index)| frontier.cells(alone).get(level, index) == frontier.cells(together).get(level, index)));
    assert!(!frontier.is_faulted());
    fresh.cells().put(3, 4096, TAG_HASH, &ZERO);
    assert!(frontier.is_faulted());
}

type Rows = Vec<([u8; 32], Vec<u8>)>;

fn stored_rows(store: &Store, model: &Model) -> Vec<(u32, Rows)> {
    let accounts = model.accounts.iter().map(|(key, value)| (*key, value.balance.to_be_bytes().to_vec())).collect();
    let mut rows = vec![(ACCOUNTS, accounts)];
    let mut bulk = crate::Bulk::new(1).unwrap();
    let homes = bulk.stream(&store.reader()).scan(ACCOUNTS, &ZERO, None, |key, entry| {
        if let Home::Stored(storage) = decode_account(entry.stored().unwrap()).unwrap().1 {
            rows.push((storage, model_storage(model, key).1.into_iter().map(|(slot, word)| (slot, word.to_be_bytes().to_vec())).collect()));
        }
        Ok::<(), Error>(())
    });
    homes.unwrap();
    rows
}

fn streamed(stream: &mut crate::Stream<'_, '_>, storage: u32, start: &[u8; 32], end: Option<&[u8; 32]>) -> Result<Rows, Error> {
    let mut rows = Rows::new();
    stream.scan(storage, start, end, |key, entry| {
        let value = match storage {
            ACCOUNTS => decode_account(entry.stored().unwrap()).unwrap().0.balance.to_be_bytes(),
            _ => entry.bytes().unwrap(),
        };
        rows.push((*key, value.to_vec()));
        Ok::<(), Error>(())
    })?;
    Ok(rows)
}

fn cut(rng: &mut Rng, rows: &Rows) -> [u8; 32] {
    match rng.below(4) {
        0 => rng.bytes32(),
        _ => rows[rng.below(rows.len() as u64) as usize].0,
    }
}

fn check_streams(store: &Store, model: &Model, rng: &mut Rng, passes: usize) -> usize {
    let tables = stored_rows(store, model);
    let mut bulk = crate::Bulk::new(1).unwrap();
    let (misses, mut pages) = (store.stats().page_misses, 0);
    for _ in 0..passes {
        let mut ranges = Vec::new();
        for (table, (_, rows)) in (0..3).flat_map(|_| tables.iter().enumerate()) {
            let mut cuts: Vec<[u8; 32]> = (0..rng.below(3)).map(|_| cut(rng, rows)).collect();
            cuts.sort_unstable();
            let starts: Vec<[u8; 32]> = std::iter::once(ZERO).chain(cuts.iter().copied()).collect();
            let ends = cuts.into_iter().map(Some).chain([None]);
            ranges.extend(starts.into_iter().zip(ends).map(|(start, end)| (table, start, end)));
        }
        let mut stream = bulk.stream(&store.reader());
        let odds = rng.below(2);
        let announced: Vec<bool> = ranges.iter().map(|_| rng.below(8) >= odds).collect();
        for ((table, start, end), _) in ranges.iter().zip(&announced).filter(|(_, announced)| **announced) {
            stream.expect(tables[*table].0, start, end.as_ref()).unwrap();
        }
        for ((table, start, end), announced) in ranges.iter().zip(announced) {
            let (storage, rows) = &tables[*table];
            let want: Rows = rows.iter().filter(|(key, _)| key >= start && end.is_none_or(|end| *key < end)).cloned().collect();
            let places = store.reader().places(*storage, start, end.as_ref()).count();
            if announced && places < 200 && rng.below(2) == 0 {
                let count = stream.count(*storage, start, end.as_ref()).unwrap();
                assert!(count >= want.len() as u64 && (*start != ZERO || end.is_some() || count == rows.len() as u64));
            }
            assert!(streamed(&mut stream, *storage, start, end.as_ref()).unwrap() == want);
            pages += places;
        }
        assert!(odds > 0 || stream.read_alone() == 0);
    }
    assert!(store.stats().page_misses == misses);
    pages
}

#[test]
fn streams_give_every_entry_once_and_in_order_beside_dirty_and_frozen_pages_and_over_a_base() {
    let (base, top) = (fresh_prefix(), fresh_prefix());
    let (universe, mut rng) = (universe(0x57e, 500), Rng(0x57e));
    let (mut model, mut number) = (empty_model(), 1);
    let config = Config { pool_pages: 512, ..small_config() };
    let mut store = Store::create(base.as_slice(), config).unwrap();
    commit_to(&mut store, &mut rng, &mut model, &universe, &mut number, 250, 10);
    build_filters(&mut store);
    let mut store = cold(store, base.as_slice(), config);
    let filters = store.roster().each_storage().flat_map(|(storage, _)| store.roster().groups(storage)).filter(|group| group.filter() != 0).count();
    let pages = check_streams(&store, &model, &mut rng, 16);
    assert!(filters > 0 && pages > 2048, "{filters} filters, {pages} pages");
    commit_to(&mut store, &mut rng, &mut model, &universe, &mut number, 260, 10);
    assert!(store.dirty_pages() > 0);
    check_streams(&store, &model, &mut rng, 4);
    let reading = store.lull().read();
    store.checkpoint_background(0).unwrap();
    commit_to(&mut store, &mut rng, &mut model, &universe, &mut number, 264, 10);
    assert!(store.checkpointing() && store.dirty_pages() > 0);
    check_streams(&store, &model, &mut rng, 4);
    drop(reading);
    store.checkpoint_settle().unwrap();
    drop(cold(store, base.as_slice(), config));
    let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
    commit_to(&mut store, &mut rng, &mut model, &universe, &mut number, 290, 10);
    store.checkpoint().unwrap();
    drop(store);
    let store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
    check_streams(&store, &model, &mut rng, 4);
    drop(store);
    remove_files(base.as_slice());
    remove_files(top.as_slice());
}

#[test]
fn a_stream_reads_pages_that_lie_side_by_side_together_and_goes_round_in_its_buffers() {
    let (prefix, mut rng, mut model, mut changes) = (fresh_prefix(), Rng(0x51de), empty_model(), ChangeSet::new());
    for _ in 0..20_000 {
        let (key, value) = (rng.bytes32(), random_account(&mut rng, false));
        changes.set_account_hashed(&key, &value);
        model.accounts.insert(key, value);
    }
    let config = Config { pool_pages: 2048, ..small_config() };
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    store.commit(&block_info(1), &mut changes).unwrap();
    let store = cold(store, prefix.as_slice(), config);
    assert!(check_streams(&store, &model, &mut rng, 8) > 2048);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_stream_refuses_a_damaged_page_and_one_of_another_kind_and_reads_the_others() {
    let prefix = fresh_prefix();
    let (universe, mut rng) = (universe(0xdab, 300), Rng(0xdab));
    let (mut model, mut number) = (empty_model(), 1);
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    commit_to(&mut store, &mut rng, &mut model, &universe, &mut number, 120, 10);
    let store = cold(store, prefix.as_slice(), small_config());
    let tables = stored_rows(&store, &model);
    let (storage, rows) = tables[1..].iter().max_by_key(|(_, rows)| rows.len()).unwrap();
    let places: Vec<_> = store.reader().places(*storage, &ZERO, None).collect();
    assert!(places.len() > 4);
    let bad = places[places.len() / 2];
    let (low, high) = (crate::view::head_key(bad.lower()), crate::view::head_key(places[places.len() / 2 + 1].lower()));
    let (_, offset) = store.shared().place(bad.page()).unwrap();
    let file = std::fs::OpenOptions::new().read(true).write(true).open(format!("{}.pages", str::from_utf8(&prefix).unwrap())).unwrap();
    let mut whole = [0u8; PAGE_SIZE];
    file.read_exact_at(&mut whole, offset).unwrap();
    let mut flipped = whole;
    flipped[2000] ^= 1;
    let mut other = whole;
    page::init(&mut other, page::KIND_ACCOUNT, page::skip(&whole), bad.page());
    page::seal(&mut other);
    let mut elsewhere = whole;
    page::set_id(&mut elsewhere, bad.page() + 1);
    page::seal(&mut elsewhere);
    for image in [flipped, other, elsewhere] {
        file.write_all_at(&image, offset).unwrap();
        for announced in [true, false] {
            let mut bulk = crate::Bulk::new(1).unwrap();
            let mut stream = bulk.stream(&store.reader());
            if announced {
                stream.expect(*storage, &ZERO, None).unwrap();
            }
            assert!(matches!(streamed(&mut stream, *storage, &ZERO, None), Err(Error::Corrupt(_))));
            drop(stream);
            let mut stream = bulk.stream(&store.reader());
            let parts = [(ZERO, Some(low)), (high, None)].map(|(start, end)| streamed(&mut stream, *storage, &start, end.as_ref()).unwrap());
            assert!(parts.concat() == rows.iter().filter(|(key, _)| *key < low || *key >= high).cloned().collect::<Rows>());
        }
    }
    file.write_all_at(&whole, offset).unwrap();
    check_streams(&store, &model, &mut rng, 1);
    drop(store);
    remove_files(prefix.as_slice());
}
