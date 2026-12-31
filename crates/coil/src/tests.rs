use crate::changes::ChangeSet;
use crate::codec::{
    ACCOUNT_MAX, AccountValue, EMPTY_CODE_HASH, EMPTY_STORAGE_ROOT, ENTRY_MAX, INLINE_MAX, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL,
    Locator, PAGE_SIZE, checksum, decode_account, decode_word, encode_account, encode_entry, encode_word, inline_blob, put_u64,
};
use crate::extents::{Extents, Maps, WINDOW};
use crate::frontier::{Frontier, TAG_HASH};
use crate::hot::HotAccount;
use crate::io::{CORRUPT_BASE, Error};
use crate::merger::Merger;
use crate::page;
use crate::record;
use crate::segment::Segment;
use crate::store::{BlockInfo, Config, Pace, FAULT_COMMITTED, FAULT_FIXES, FAULT_FOLDED, FAULT_NONE, FAULT_PAGES, FAULT_RECORD, FAULT_STALE, FAULT_TABLE, FAULT_UNSYNCED, Store};
use crate::view::{Miss, Reach};
use crate::wal;
use std::collections::{BTreeMap, BTreeSet};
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
    for suffix in [".pages", ".tab0", ".tab1", ".gen0", ".gen1", ".meta", ".code", ".frontier", ".base", ".cidx", ".sieve", ".sieve-index", ".values"] {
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

fn small_config() -> Config {
    let mut config = Config::new();
    config.pool_pages = 160;
    config.ring_entries = 32;
    config.backing = PageBacking::Base;
    config.account_bits = 1;
    config.small_bits = 0;
    config.hot_account_sets = 16;
    config.hot_slot_sets = 16;
    config.undo_blocks = 8;
    config.wal_segment_bytes = 48 << 10;
    config.checkpoint_dirty_pages = 0;
    config.checkpoint_blocks = 0;
    config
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

fn read_slots(store: &mut Store, key: &[u8; 32], low: &[u8; 32], high: Option<&[u8; 32]>) -> (Vec<([u8; 32], U256)>, u64) {
    let mut needs = 0u64;
    loop {
        let mut slots: Vec<([u8; 32], U256)> = Vec::new();
        let outcome = store.reader().scan_storage(key, low, high, |slot, value| {
            slots.push((*slot, value));
            true
        });
        match outcome {
            Ok(()) => return (slots, needs),
            Err(Miss::Need(page)) => {
                needs += 1;
                store.load_page(page).unwrap();
            }
            Err(Miss::Corrupt) => panic!("corrupt view read"),
        }
    }
}

fn view_accounts(store: &mut Store, low: &[u8; 32], high: Option<&[u8; 32]>) -> Vec<([u8; 32], AccountValue)> {
    loop {
        let mut accounts: Vec<([u8; 32], AccountValue)> = Vec::new();
        let outcome = store.reader().scan_accounts(low, high, |key, value| {
            accounts.push((*key, *value));
            true
        });
        match outcome {
            Ok(()) => return accounts,
            Err(Miss::Need(page)) => store.load_page(page).unwrap(),
            Err(Miss::Corrupt) => panic!("corrupt view read"),
        }
    }
}

fn read_account(store: &mut Store, key: &[u8; 32]) -> Option<AccountValue> {
    loop {
        match store.reader().account(key) {
            Ok(found) => return found.map(|(value, _)| value),
            Err(Miss::Need(page)) => store.load_page(page).unwrap(),
            Err(Miss::Corrupt) => panic!("corrupt view read"),
        }
    }
}

fn check(store: &mut Store, model: &Model, universe: &Universe, rng: &mut Rng) {
    let mut seen: Vec<([u8; 32], AccountValue)> = Vec::new();
    store
        .scan_accounts(&ZERO, None, |key, value| {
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
            .scan_storage(key, &ZERO, None, |slot, value| {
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
            .scan_accounts(&low, Some(&high), |key, _| {
                got.push(*key);
                true
            })
            .unwrap();
        let wanted: Vec<[u8; 32]> = model.accounts.range(low..high).map(|entry| *entry.0).collect();
        assert!(got == wanted);
        let heavy = universe.accounts[CROWDED];
        let mut slots: Vec<[u8; 32]> = Vec::new();
        store
            .scan_storage(&heavy, &low, Some(&high), |slot, _| {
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
        let locator = match round % 4 {
            0 => Locator::none(),
            1 => Locator::small(),
            kind => {
                let size = rng.below(239) as u8;
                let room = (crate::segment::order(size) + rng.below(3) as u8).min(32);
                let mut segment = Segment::within(1 + (rng.next() >> 33), size, room, page::KIND_SLOT);
                if kind == 3 {
                    segment.front = 1 + rng.below(segment.buckets());
                    segment.from_base = 1 + (rng.next() >> 33);
                    segment.from_size = rng.below(size as u64 + 1) as u8;
                    segment.from_room = crate::segment::order(segment.from_size);
                }
                Locator::extent(&segment, rng.next() >> 24)
            }
        };
        let mut bytes = [0u8; ACCOUNT_MAX];
        let len = encode_account(&value, &locator, &mut bytes);
        assert_eq!(decode_account(&bytes[0..len]), Some((value, locator)));
        assert_eq!(locator.kind == LOCATOR_EXTENT, locator.segment().base != 0);
        assert!(locator.kind != LOCATOR_NONE || locator == Locator::none());
        let settled = Locator { front: 0, from_base: 0, from_size: 0, from_room: 0, ..locator };
        let mut cut = 0;
        while cut < len {
            if locator.front != 0 && cut + crate::codec::GROWING == len {
                assert_eq!(decode_account(&bytes[0..cut]), Some((value, settled)));
            } else {
                assert!(decode_account(&bytes[0..cut]).is_none());
            }
            cut += 1;
        }
        if locator.kind == LOCATOR_EXTENT {
            let mut wrong = bytes;
            let at = len - if locator.front != 0 { crate::codec::GROWING } else { 0 } - 7;
            wrong[at] = 240;
            assert!(decode_account(&wrong[0..len]).is_none());
        }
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
        assert!(page::insert(bytes.as_mut_slice(), at, &key[1..32], &key[0..(index % 32) + 1]));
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
                let used: usize = model.iter().map(|entry| entry.0.len() + entry.1.len() + 4).sum();
                let freed = if found { model.get(&suffix).unwrap().len() + suffix.len() + 4 } else { 0 };
                assert_eq!(stored, used - freed + suffix.len() + value.len() + 4 <= page::CAPACITY);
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

fn add_stats(total: &mut [u64; 5], store: &Store) {
    let stats = store.stats();
    total[0] += stats.spills;
    total[1] += stats.overflow_pages;
    total[2] += stats.rebuilds;
    total[3] += stats.page_evictions;
    total[4] += stats.direct_writes;
}

#[test]
fn background_checkpoints_match_model_across_reopen() {
    run_model_with(0xbac6, 933, false, true);
}

#[test]
fn random_blocks_match_model_across_checkpoints_and_reopen() {
    run_model(101, 1, true);
    run_model(9001, 11, true);
}

fn run_model(seed: u64, tag: u32, strict: bool) {
    run_model_with(seed, tag, strict, false);
}

fn run_model_with(seed: u64, tag: u32, strict: bool, background: bool) {
    let prefix = prefix(tag);
    remove_files(prefix.as_slice());
    let universe = universe(seed ^ 3, 700);
    let mut rng = Rng(seed);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut config = small_config();
    config.pool_pages = 128;
    config.checkpoint_dirty_pages = 32;
    config.checkpoint_background = background;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let blocks = 900u64;
    let mut overlapped = 0u64;
    let mut number = 1u64;
    let mut most_buckets = 0u64;
    let mut most_pages = 0u64;
    let mut totals = [0u64; 5];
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
        if store.account_buckets() > most_buckets {
            most_buckets = store.account_buckets();
        }
        if store.allocated_pages().unwrap() > most_pages {
            most_pages = store.allocated_pages().unwrap();
        }
        number += 1;
    }
    add_stats(&mut totals, &store);
    if background {
        assert!(overlapped > 20);
        assert!(totals[0] > 0);
    }
    if strict {
        assert!(most_buckets >= 16);
        assert!(store.small_buckets() >= 2);
        assert!(most_pages > config.pool_pages as u64 * 5 / 4);
        assert!(store.allocated_pages().unwrap() * 4 < most_pages * 3);
        assert!(totals[0] > 0 && totals[1] > 0 && totals[2] > 10 && totals[3] > 0 && totals[4] > 0);
        let (last_segment, _) = store.wal_position();
        assert!(last_segment > 2);
    }
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

fn truncate_segment(prefix: &[u8], seq: u64, len: u64) {
    let name = wal::segment_path(prefix, seq);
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
        assert_eq!(store.unwindable_blocks(), stack.len());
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
fn interrupted_checkpoints_recover_to_the_latest_block() {
    run_faults(300, 30);
    run_faults(4300, 40);
}

fn run_faults(seed: u64, first_tag: u32) {
    let mut tag = first_tag;
    for (fault, older) in [FAULT_PAGES, FAULT_UNSYNCED, FAULT_RECORD, FAULT_STALE, FAULT_COMMITTED, FAULT_TABLE, FAULT_FIXES, FAULT_FOLDED].into_iter().flat_map(|fault| [(fault, false), (fault, true)]) {
        tag += !older as u32;
        let prefix = if older { fresh_prefix() } else { prefix(tag) };
        remove_files(prefix.as_slice());
        let universe = universe(seed ^ 9, 150);
        let mut rng = Rng(seed + fault as u64);
        let mut model = empty_model();
        let mut changes = ChangeSet::new();
        let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
        let mut number = 1u64;
        while number <= 26 {
            build_block(&mut rng, &mut model, &universe, &mut changes, 20);
            store.commit(&block_info(number), &mut changes).unwrap();
            if number == 9 || number == 18 {
                store.checkpoint().unwrap();
            }
            number += 1;
        }
        assert!(store.dirty_pages() > 4);
        assert_eq!(store.checkpoint_interrupted(fault), Err(Error::Injected));
        build_block(&mut rng, &mut model.clone(), &universe, &mut changes, 20);
        assert_eq!(store.commit(&block_info(number), &mut changes), Err(Error::Poisoned));
        drop(store);
        let mut config = small_config();
        config.older_generation = older;
        let mut store = Store::open(prefix.as_slice(), config).unwrap();
        assert_eq!(store.lsn(), 26);
        let whole = fault == FAULT_COMMITTED || (older && fault == FAULT_STALE);
        let expected_checkpoint = if whole && !older { 26 } else if whole || !older { 18 } else { 9 };
        assert_eq!(store.checkpoint_lsn(), expected_checkpoint, "fault {} older {}", fault, older);
        assert_eq!(store.fell_back(), older || fault == FAULT_STALE, "fault {}", fault);
        assert_eq!(store.audit().twice, 0);
        check(&mut store, &model, &universe, &mut rng);
        while number <= 34 {
            build_block(&mut rng, &mut model, &universe, &mut changes, 20);
            store.commit(&block_info(number), &mut changes).unwrap();
            number += 1;
        }
        store.checkpoint().unwrap();
        drop(store);
        let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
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
    while number <= 29 {
        build_block(&mut rng, &mut model, &universe, &mut changes, 15);
        store.commit(&block_info(number), &mut changes).unwrap();
        number += 1;
    }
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
    config.account_bits = 8;
    config.pool_pages = 600;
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
    let (extent, _) = store.extent_hashed(&holder).unwrap().unwrap();
    assert!(extent.settled() && extent.buckets() >= 8 && extent.buckets() <= 12);
    assert_eq!(store.account_buckets(), 256);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    store.reset_stats();
    let mut buckets: BTreeSet<u8> = BTreeSet::new();
    for at in 0..200 {
        let before = store.stats().page_reads;
        assert_eq!(store.account_hashed(&keys[at]).unwrap(), Some(values[at]));
        let cost = store.stats().page_reads - before;
        assert_eq!(cost, if buckets.insert(keys[at][0]) { 1 } else { 0 });
    }
    let stats = store.stats();
    assert_eq!(stats.page_misses, buckets.len() as u64);
    assert_eq!(stats.page_hits, 200 - buckets.len() as u64);
    let mut extent_buckets: BTreeSet<u64> = BTreeSet::new();
    for at in 0..120 {
        let before = store.stats().page_reads;
        assert_eq!(store.storage_hashed(&holder, &slot_keys[at]).unwrap(), words[at]);
        let cost = store.stats().page_reads - before;
        assert_eq!(cost, if extent_buckets.insert(extent.bucket(&slot_keys[at])) { 1 } else { 0 });
    }
    assert_eq!(extent_buckets.len() as u64, extent.buckets());
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    store.reset_stats();
    let mut wanted: Vec<[u8; 32]> = Vec::new();
    let mut distinct: BTreeSet<u8> = BTreeSet::new();
    for at in 300..420 {
        wanted.push(keys[at]);
        distinct.insert(keys[at][0]);
    }
    wanted.push(rng.bytes32());
    distinct.insert(wanted[120][0]);
    let mut out: Vec<Option<AccountValue>> = vec![None; wanted.len()];
    store.get_accounts(wanted.as_slice(), out.as_mut_slice()).unwrap();
    for at in 0..120 {
        assert_eq!(out[at], Some(values[300 + at]));
    }
    assert_eq!(out[120], None);
    let stats = store.stats();
    assert_eq!(stats.page_prefetches, distinct.len() as u64);
    assert_eq!(stats.page_reads, distinct.len() as u64);
    assert_eq!(stats.table_loads, stats.page_reads);
    assert_eq!(stats.page_misses, 0);
    store.reset_stats();
    let mut pairs: Vec<([u8; 32], [u8; 32])> = Vec::new();
    for at in 200..330 {
        pairs.push((holder, slot_keys[at]));
    }
    pairs.push((holder, rng.bytes32()));
    pairs.push((keys[7], slot_keys[3]));
    let mut got = vec![U256::ZERO; pairs.len()];
    store.get_slots(pairs.as_slice(), got.as_mut_slice()).unwrap();
    for at in 0..130 {
        assert_eq!(got[at], words[200 + at]);
    }
    assert_eq!(got[130], U256::ZERO);
    assert_eq!(got[131], U256::ZERO);
    assert_eq!(store.stats().page_misses, 0);
    assert!(store.stats().page_prefetches >= extent.buckets() + 1);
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
        assert_eq!(store.code_len(&hash), Ok(Some(code.len())));
        assert!(store.code(&hash, &mut out).unwrap());
        assert!(out == *code);
    }
    assert!(!store.code(&rng.bytes32(), &mut out).unwrap());
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn frontier_levels_are_contiguous_and_track_dirty_ancestors() {
    let mut rng = Rng(808);
    let capacity = Frontier::bytes_for(3) + Frontier::bytes_for(2) + Frontier::bytes_for(0);
    let mut frontier = Frontier::new(capacity, PageBacking::Base).unwrap();
    let first = frontier.create(3).unwrap();
    let second = frontier.create(2).unwrap();
    let third = frontier.create(0).unwrap();
    assert_eq!(frontier.create(5), Err(Error::ArenaFull));
    let mut refs: BTreeMap<(u32, usize, usize), (u8, [u8; 32])> = BTreeMap::new();
    let mut dirty: BTreeSet<(u32, usize, usize)> = BTreeSet::new();
    let mut step = 0;
    while step < 3000 {
        step += 1;
        let (trie, depth_limit) = match rng.below(8) {
            0 => (third, 0usize),
            1 | 2 => (second, 2),
            _ => (first, 3),
        };
        let depth = rng.below(depth_limit as u64 + 1) as usize;
        let index = rng.below(1u64 << (4 * depth)) as usize;
        let tag = if rng.below(3) == 0 { 1 + rng.below(31) as u8 } else { TAG_HASH };
        let mut bytes = rng.bytes32();
        frontier.set(trie, depth, index, tag, bytes.as_slice());
        bytes[tag as usize..32].fill(0);
        refs.insert((trie, depth, index), (tag, bytes));
        let mut level = depth;
        let mut node = index;
        while level > 0 {
            level -= 1;
            node >>= 4;
            dirty.insert((trie, level, node));
        }
    }
    let check = |frontier: &Frontier, dirty: &BTreeSet<(u32, usize, usize)>| {
        for (trie, depth_limit) in [(first, 3usize), (second, 2), (third, 0)] {
            for depth in 0..depth_limit + 1 {
                let mut listed: Vec<usize> = Vec::new();
                let mut from = 0usize;
                while let Some(node) = frontier.next_dirty(trie, depth, from) {
                    listed.push(node);
                    from = node + 1;
                }
                let wanted: Vec<usize> =
                    dirty.range((trie, depth, 0)..(trie, depth + 1, 0)).map(|entry| entry.2).collect();
                assert!(listed == wanted);
                for index in 0..1usize << (4 * depth) {
                    let (tag, bytes) = frontier.get(trie, depth, index);
                    match refs.get(&(trie, depth, index)) {
                        Some(entry) => assert!(tag == entry.0 && bytes == entry.1.as_slice()),
                        None => assert!(tag == 0 && bytes == ZERO.as_slice()),
                    }
                    if depth < depth_limit {
                        let (tags, span) = frontier.children(trie, depth, index);
                        assert_eq!(span.len(), 512);
                        for child in 0..16 {
                            let (tag, bytes) = frontier.get(trie, depth + 1, index * 16 + child);
                            assert!(tags[child] == tag && &span[child * 32..child * 32 + 32] == bytes);
                        }
                    }
                }
            }
        }
    };
    check(&frontier, &dirty);
    let path = crate::io::path(prefix(8).as_slice(), b".frontier");
    frontier.save(path.as_slice(), 77).unwrap();
    let (loaded, stamp) = Frontier::load(path.as_slice(), capacity, PageBacking::Base).unwrap();
    assert_eq!(stamp, 77);
    assert_eq!(loaded.tries(), 3);
    check(&loaded, &dirty);
    frontier.clear_dirty(first, 2);
    let kept: BTreeSet<(u32, usize, usize)> =
        dirty.iter().filter(|entry| !(entry.0 == first && entry.1 == 2)).copied().collect();
    check(&frontier, &kept);
    let fd = sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
    let mut byte = [0u8; 1];
    let at = 4096 + rng.below(frontier.used() as u64 - 4096);
    sys::file::pread(fd, byte.as_mut_slice(), at).unwrap();
    byte[0] ^= 1;
    sys::file::pwrite(fd, byte.as_slice(), at).unwrap();
    sys::file::close(fd).unwrap();
    assert!(Frontier::load(path.as_slice(), capacity, PageBacking::Base).is_err());
    sys::file::unlinkat(AT_FDCWD, path.as_slice(), 0).unwrap();
}

#[test]
fn a_top_made_after_a_save_costs_no_page_until_it_is_written_and_writes_to_a_watched_top_are_noted() {
    let capacity = 1usize << 20;
    let mut frontier = Frontier::new(capacity, PageBacking::Base).unwrap();
    let first = frontier.create(2).unwrap();
    assert!(frontier.touched_pages() == frontier.pages_in_use());
    frontier.set(first, 2, 5, TAG_HASH, &[7u8; 32]);
    frontier.seal_all();
    let name = crate::io::path(prefix(4711).as_slice(), b".fpages");
    let fd = sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644).unwrap();
    sys::file::ftruncate(fd, 0).unwrap();
    frontier.write_all_pages(fd).unwrap();
    let pages = frontier.pages_in_use();
    let second = frontier.create(3).unwrap();
    assert!(frontier.touched_pages() == 0 && frontier.pages_in_use() >= pages + 35);
    let mut meta = vec![0u8; frontier.meta_len()];
    frontier.meta(meta.as_mut_slice());
    let sum = frontier.reseal(&[]);
    let again = Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, sum).unwrap();
    assert!(again.used() == frontier.used() && again.get(first, 2, 5) == (TAG_HASH, [7u8; 32].as_slice()));
    assert!(again.get(second, 3, 4000).0 == 0);
    let mut notes = Vec::new();
    frontier.put(second, 3, 4000, TAG_HASH, &[9u8; 32]);
    frontier.take_notes(&mut notes);
    assert!(notes.len() == 0);
    frontier.watch(second, true);
    frontier.put(second, 3, 4000, TAG_HASH, &[9u8; 32]);
    frontier.set(second, 1, 3, TAG_HASH, &[5u8; 32]);
    frontier.put(first, 2, 6, TAG_HASH, &[4u8; 32]);
    frontier.take_notes(&mut notes);
    assert!(notes == vec![(second, 3u8, 4000usize), (second, 1u8, 3usize)]);
    frontier.watch(second, false);
    frontier.put(second, 3, 4001, TAG_HASH, &[9u8; 32]);
    frontier.take_notes(&mut notes);
    assert!(notes.len() == 0);
    let touched = frontier.take_touched();
    assert!(touched.len() >= 4 && touched.len() <= 8, "{}", touched.len());
    assert!(Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, sum).unwrap().get(second, 3, 4000).0 == 0);
    frontier.write_pages(fd, touched.as_slice()).unwrap();
    let fresh = frontier.reseal(touched.as_slice());
    assert!(fresh != sum && Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, sum).is_err());
    let again = Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, fresh).unwrap();
    assert!(again.get(second, 3, 4000) == (TAG_HASH, [9u8; 32].as_slice()) && again.get(second, 1, 3) == (TAG_HASH, [5u8; 32].as_slice()));
    assert!(again.is_dirty(second, 0, 0) && again.touched_pages() == 0);
    let mut again = again;
    let in_use = again.pages_in_use();
    again.create(2).unwrap();
    assert!(again.touched_pages() == 0 && again.pages_in_use() >= in_use + 2);
    let mut meta = vec![0u8; again.meta_len()];
    again.meta(meta.as_mut_slice());
    let sum = again.reseal(&[]);
    assert!(Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, sum).is_ok());
    sys::file::pwrite(fd, &[3u8; 8], ((in_use + 1) * crate::frontier::PAGE) as u64).unwrap();
    assert!(Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, sum).is_err());
    let mut meta = vec![0u8; frontier.meta_len()];
    frontier.meta(meta.as_mut_slice());
    let mut left = Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, fresh).unwrap();
    let first_page = left.used() / crate::frontier::PAGE;
    assert!(left.pages_in_use() == in_use);
    left.create(2).unwrap();
    assert!(left.touched_pages() == left.pages_in_use() - first_page && left.touched_pages() >= 2);
    sys::file::close(fd).unwrap();
    sys::file::unlinkat(AT_FDCWD, name.as_slice(), 0).unwrap();
}

#[test]
fn pages_a_save_still_needs_are_handed_over_as_they_were_and_the_basket_keeps_to_its_limit() {
    use crate::frontier::{Basket, PAGE};
    let mut frontier = Frontier::new(1usize << 20, PageBacking::Base).unwrap();
    let tries: Vec<u32> = (0..24).map(|_| frontier.create(2).unwrap()).collect();
    let mut rng = 0x6a5e_0001u64;
    let mut next = |below: u64| {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (rng >> 33) % below
    };
    let mut stir = |frontier: &mut Frontier, writes: u64, next: &mut dyn FnMut(u64) -> u64| {
        for _ in 0..writes {
            let trie = tries[next(24) as usize];
            let index = next(256) as usize;
            match next(4) {
                0 => frontier.clear_nodes(trie, 1, &[index % 16]),
                1 => frontier.clear_dirty(trie, 2),
                _ => frontier.set(trie, 2, index, TAG_HASH, &[next(250) as u8 + 1; 32]),
            }
        }
    };
    stir(&mut frontier, 4000, &mut next);
    for (limit, chunk) in [(2usize, 1usize), (3, 4), (64, 256), (2, 7)] {
        let in_use = frontier.pages_in_use();
        let before: Vec<u8> = frontier.arena_bytes()[0..in_use * PAGE].to_vec();
        let wanted: Vec<u32> = (0..in_use as u32).filter(|page| page % 5 != 3).collect();
        let basket = Basket::new(limit, chunk);
        frontier.keep(wanted.as_slice(), std::sync::Arc::clone(&basket));
        assert!(frontier.keeping());
        let taker = std::sync::Arc::clone(&basket);
        let reader = std::thread::spawn(move || {
            let mut got: Vec<(u32, Vec<u8>)> = Vec::new();
            while let Some(kept) = taker.take() {
                assert!(kept.pages.len() <= chunk && kept.bytes.len() == kept.pages.len() * PAGE);
                for (at, page) in kept.pages.iter().enumerate() {
                    got.push((*page, kept.bytes[at * PAGE..at * PAGE + PAGE].to_vec()));
                }
                if got.len() % 3 == 0 {
                    std::thread::sleep(std::time::Duration::from_micros(200));
                }
                taker.give_back(kept);
            }
            got
        });
        let mut round = 0u64;
        while round < 30 && frontier.keeping() {
            stir(&mut frontier, 1 + next(40), &mut next);
            if next(3) == 0 {
                frontier.create(1).unwrap();
            }
            frontier.keep_some(next(6) as usize, limit / 2, false);
            round += 1;
        }
        assert!(frontier.keep_some(0, 0, true) == 0 && !frontier.keeping());
        let mut got = reader.join().unwrap();
        got.sort();
        assert!(got.len() == wanted.len() && basket.most() <= limit && basket.most() > 0 && basket.kept_early() > 0);
        assert!(limit > 3 || basket.waited_nanos() > 0);
        let mut changed = 0usize;
        for (at, (page, bytes)) in got.iter().enumerate() {
            let from = *page as usize * PAGE;
            assert!(*page == wanted[at] && bytes.as_slice() == &before[from..from + PAGE]);
            changed += (bytes.as_slice() != &frontier.arena_bytes()[from..from + PAGE]) as usize;
        }
        assert!(changed > 5, "{}", changed);
        frontier.take_touched();
    }
    let basket = Basket::new(2, 1);
    let all: Vec<u32> = (0..frontier.pages_in_use() as u32).collect();
    frontier.keep(all.as_slice(), std::sync::Arc::clone(&basket));
    assert!(frontier.keep_some(100, 0, false) == all.len() - 2 && basket.most() == 2);
    basket.drop_all();
    stir(&mut frontier, 500, &mut next);
    assert!(frontier.keep_some(0, 0, true) == 0 && basket.take().is_none());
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
        out.push(wal::segment_path(prefix, seq));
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
    let mut out = Vec::new();
    for suffix in [".pages", ".code", ".meta", ".tab0", ".tab1", ".gen0", ".gen1"] {
        out.push(file_digest(crate::io::path(prefix, suffix.as_bytes()).as_slice()));
    }
    let mut seq = 1u64;
    while seq < 64 {
        out.push(file_digest(wal::segment_path(prefix, seq).as_slice()));
        seq += 1;
    }
    out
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
    while number <= 254 {
        build_block(&mut rng, &mut model, &universe, &mut changes, 10);
        store.commit(&block_info(number), &mut changes).unwrap();
        number += 1;
    }
    store.sync().unwrap();
    assert!(store.checkpoint_lsn() < store.lsn());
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
    while number <= 712 {
        build_block(&mut rng, &mut model, &universe, &mut changes, 20);
        store.commit(&block_info(number), &mut changes).unwrap();
        number += 1;
    }
    assert!(store.dirty_pages() > 4);
    assert_eq!(store.checkpoint_interrupted(FAULT_COMMITTED), Err(Error::Injected));
    drop(store);
    let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
    assert_eq!(store.lsn(), 712);
    assert_eq!(store.checkpoint_lsn(), 712);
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
    while number <= 200 {
        build_block(&mut rng, &mut model, &universe, &mut changes, 10);
        store.commit(&block_info(number), &mut changes).unwrap();
        number += 1;
    }
    store.checkpoint().unwrap();
    drop(store);
    let before = digest(base.as_slice());
    set_mode(base.as_slice(), 0o444);
    let mut background = config;
    background.checkpoint_background = true;
    let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), background).unwrap();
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
            store = Store::open_overlay(base.as_slice(), top.as_slice(), background).unwrap();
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
        let mut manual = background;
        manual.checkpoint_dirty_pages = 0;
        manual.pool_pages = 2048;
        manual.background_fault = fault;
        let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), manual).unwrap();
        let first = number;
        while number < first + 8 {
            build_block(&mut rng, &mut model, &universe, &mut changes, 20);
            store.commit(&block_info(number), &mut changes).unwrap();
            number += 1;
        }
        assert!(store.dirty_pages() > 4);
        store.hold_checkpoints(true);
        store.checkpoint_background().unwrap();
        while number < first + 12 {
            build_block(&mut rng, &mut model, &universe, &mut changes, 20);
            store.commit(&block_info(number), &mut changes).unwrap();
            number += 1;
        }
        assert!(store.checkpointing());
        store.hold_checkpoints(false);
        assert_eq!(store.checkpoint_settle(), Err(Error::Injected));
        drop(store);
        let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), background).unwrap();
        assert_eq!(store.lsn(), number - 1);
        check(&mut store, &model, &universe, &mut rng);
        drop(store);
    }
    assert!(digest(base.as_slice()) == before);
    set_mode(base.as_slice(), 0o644);
    remove_files(base.as_slice());
    remove_files(top.as_slice());
}

fn sieve_slot(index: u64) -> [u8; 32] {
    let mut slot = [0u8; 32];
    slot[24..32].copy_from_slice(&index.to_be_bytes());
    slot[0] = 0x5e;
    slot
}

fn poke_absent_slot(store: &mut Store, address: &[u8; 20], slot: &[u8; 32]) -> bool {
    let found = store.poke_storage(address, slot).unwrap();
    if found.is_none() {
        store.missed_slot(address);
    }
    assert_eq!(found.unwrap_or(U256::ZERO), U256::ZERO);
    found.is_none()
}

fn poke_absent_account(store: &mut Store, address: &[u8; 20]) -> bool {
    let found = store.poke_account(address).unwrap();
    if found.is_none() {
        store.missed_account();
    }
    assert_eq!(found.unwrap_or(None), None);
    found.is_none()
}

fn sift(store: &mut Store, pages: u64) -> usize {
    let scans = store.sieve_plan(pages).unwrap();
    let scans = crate::sieve::scan_all(scans, &std::sync::atomic::AtomicBool::new(false)).unwrap();
    let pages = store.sieve_settle(scans).unwrap();
    assert!(store.sieve_open.iter().all(|scan| scan.again.is_empty()));
    pages
}

fn sieve_value(value: u64) -> U256 {
    if value >= 1 << 40 { U256([value, value, value, value]) } else { U256::from_u64(value) }
}

fn sieve_commit(store: &mut Store, number: u64, address: &[u8; 20], rng: &mut Rng, writes: &[(u64, u64)], model: &mut BTreeMap<u64, u64>) {
    let mut changes = ChangeSet::new();
    changes.set_account(address, &random_account(rng, false));
    for (index, value) in writes.iter() {
        changes.set_slot(address, &sieve_slot(*index), sieve_value(*value));
        if *value == 0 {
            model.remove(index);
        } else {
            model.insert(*index, *value);
        }
    }
    store.commit(&block_info(number), &mut changes).unwrap();
    store.checkpoint().unwrap();
}

fn sieve_check(store: &mut Store, address: &[u8; 20], model: &BTreeMap<u64, u64>, span: u64) {
    let mut index = 0u64;
    while index < span {
        let expected = match model.get(&index) {
            Some(value) => sieve_value(*value),
            None => U256::ZERO,
        };
        assert_eq!(store.storage(address, &sieve_slot(index)).unwrap(), expected, "slot {}", index);
        index += 1;
    }
}

#[test]
fn sieve_answers_absent_slots_without_reading_and_never_hides_inserts() {
    let prefix = prefix(960);
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x51e7e);
    let mut config = small_config();
    config.pool_pages = 512;
    config.hot_slot_sets = 1;
    config.sieve_bytes = 6000;
    config.sieve_heat = 1;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let address = [0x11u8; 20];
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    let first: Vec<(u64, u64)> = (0..1000u64).map(|index| (index * 2, index + 1)).collect();
    sieve_commit(&mut store, 1, &address, &mut rng, first.as_slice(), &mut model);
    store.checkpoint().unwrap();
    let mut probe = 1u64;
    let mut deferred = false;
    while !deferred && probe < 8001 {
        deferred = poke_absent_slot(&mut store, &address, &sieve_slot(probe));
        probe += 2;
    }
    assert!(deferred);
    store.prefetch_poll(true).unwrap();
    assert_eq!(sift(&mut store, 7), 7);
    assert!(store.sieve_stats().built == 0);
    let middle: Vec<(u64, u64)> = (0..4500u64).map(|index| (index * 3 + 1, 9_000 + index)).collect();
    sieve_commit(&mut store, 2, &address, &mut rng, middle.as_slice(), &mut model);
    let mut steps = 0u32;
    while store.sieve_stats().built == 0 {
        sift(&mut store, 7);
        steps += 1;
        assert!(steps < 10_000);
    }
    while sift(&mut store, 7) > 0 {}
    let answered = store.sieve_stats().answered;
    sieve_check(&mut store, &address, &model, 14_000);
    assert!(store.sieve_stats().answered > answered + 1000, "{} {:?}", answered, store.sieve_stats());
    let late: Vec<(u64, u64)> = (0..300u64).map(|index| (index * 13 + 3, 20_000 + index)).collect();
    sieve_commit(&mut store, 3, &address, &mut rng, late.as_slice(), &mut model);
    sieve_check(&mut store, &address, &model, 14_000);
    let doomed: Vec<(u64, u64)> = model.keys().skip(10).map(|index| (*index, 0u64)).collect();
    sieve_commit(&mut store, 4, &address, &mut rng, doomed.as_slice(), &mut model);
    assert_eq!(store.sieve_stats().dropped, 1);
    assert_eq!(store.sieve_stats().filters, 0);
    let regrown: Vec<(u64, u64)> = (0..500u64).map(|index| (index * 7 + 5, 30_000 + index)).collect();
    sieve_commit(&mut store, 5, &address, &mut rng, regrown.as_slice(), &mut model);
    sieve_check(&mut store, &address, &model, 14_000);
    let crowded = [0x22u8; 20];
    let mut packed: BTreeMap<u64, u64> = BTreeMap::new();
    let base: Vec<(u64, u64)> = (0..1000u64).map(|index| (index * 3, (1 << 50) + index)).collect();
    sieve_commit(&mut store, 6, &crowded, &mut rng, base.as_slice(), &mut packed);
    let more: Vec<(u64, u64)> = (0..1040u64).map(|index| (index * 3 + 1, (1 << 51) + index)).collect();
    sieve_commit(&mut store, 7, &crowded, &mut rng, more.as_slice(), &mut packed);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let mut probe = 2u64;
    let mut deferred = false;
    while !deferred && probe < 6200 {
        deferred = poke_absent_slot(&mut store, &crowded, &sieve_slot(probe));
        probe += 3;
    }
    assert!(deferred);
    store.prefetch_poll(true).unwrap();
    let pages_before = store.sieve_stats().pages;
    let built = store.sieve_stats().built;
    let mut steps = 0u32;
    while store.sieve_stats().built == built {
        sift(&mut store, 5);
        steps += 1;
        assert!(steps < 10_000);
    }
    assert!(store.sieve_stats().pages - pages_before > 32);
    sieve_check(&mut store, &crowded, &packed, 6200);
    drop(store);
    remove_files(prefix.as_slice());
}

fn sieved_account(prefix: &[u8], slots: u64) -> (Store, [u8; 20], BTreeMap<u64, u64>, Rng) {
    remove_files(prefix);
    let mut rng = Rng(slots);
    let mut config = small_config();
    config.pool_pages = 1024;
    config.hot_slot_sets = 1;
    config.sieve_bytes = 1 << 20;
    config.sieve_heat = 1;
    let mut store = Store::create(prefix, config).unwrap();
    let address = [0x31u8; 20];
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    let first: Vec<(u64, u64)> = (0..slots).map(|index| (index * 2, index + 1)).collect();
    sieve_commit(&mut store, 1, &address, &mut rng, first.as_slice(), &mut model);
    store.checkpoint().unwrap();
    let mut probe = 1u64;
    while !poke_absent_slot(&mut store, &address, &sieve_slot(probe)) {
        probe += 2;
    }
    store.prefetch_poll(true).unwrap();
    while store.sieve_stats().built == 0 {
        sift(&mut store, 16);
    }
    (store, address, model, rng)
}

fn mostly_answered(store: &mut Store, address: &[u8; 20], model: &BTreeMap<u64, u64>) {
    let before = store.sieve_stats().answered;
    let mut probe = 1u64;
    while probe < 4001 {
        assert_eq!(store.storage(address, &sieve_slot(probe)).unwrap(), U256::ZERO);
        probe += 2;
    }
    let answered = store.sieve_stats().answered - before;
    assert!(answered > 1700, "{}", answered);
    sieve_check(store, address, model, 14_000);
}

#[test]
fn a_growing_account_keeps_a_filter_of_the_right_size() {
    let prefix = prefix(977);
    let (mut store, address, mut model, mut rng) = sieved_account(prefix.as_slice(), 2000);
    let small = store.sieve_stats();
    for number in 2..32u64 {
        let more: Vec<(u64, u64)> = (0..1000u64).map(|index| ((number * 1000 + index) * 2, number)).collect();
        sieve_commit(&mut store, number, &address, &mut rng, more.as_slice(), &mut model);
    }
    let stats = store.sieve_stats();
    assert!(stats.pages == small.pages && stats.filters == 1 && stats.bytes > small.bytes * 4, "{:?}", stats);
    mostly_answered(&mut store, &address, &model);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_filter_full_of_deleted_slots_is_built_anew() {
    let prefix = prefix(978);
    let (mut store, address, mut model, mut rng) = sieved_account(prefix.as_slice(), 4000);
    for number in 2..40u64 {
        let turn: Vec<(u64, u64)> = (0..1000u64).flat_map(|index| [((number * 1000 + index) * 2 + 4000, number), ((number * 1000 + index) * 2 - 4000, 0)]).collect();
        sieve_commit(&mut store, number, &address, &mut rng, turn.as_slice(), &mut model);
    }
    let before = store.sieve_stats();
    let mut steps = 0u32;
    while sift(&mut store, 1) > 0 {
        steps += 1;
        assert!(steps < 10_000);
    }
    let stats = store.sieve_stats();
    assert!(stats.built > before.built && stats.filters == 1 && stats.pages > before.pages, "{:?} {:?}", before, stats);
    mostly_answered(&mut store, &address, &model);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn absent_accounts_are_answered_without_reading_until_they_exist() {
    let prefix = prefix(979);
    remove_files(prefix.as_slice());
    let mut rng = Rng(979);
    let mut config = small_config();
    config.pool_pages = 8192;
    config.hot_account_sets = 1;
    config.sieve_bytes = 1 << 20;
    config.sieve_heat = 1;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let address = |index: u64| {
        let mut address = [0x77u8; 20];
        address[..8].copy_from_slice(&index.to_be_bytes());
        address
    };
    let mut model: BTreeMap<u64, AccountValue> = BTreeMap::new();
    let mut commit = |store: &mut Store, number: u64, from: u64, to: u64, dead: u64, model: &mut BTreeMap<u64, AccountValue>| {
        let mut changes = ChangeSet::new();
        for index in from..to {
            let account = random_account(&mut rng, false);
            changes.set_account(&address(index), &account);
            model.insert(index, account);
        }
        for index in from.saturating_sub(dead)..from {
            if model.remove(&index).is_some() {
                changes.delete_account(&address(index));
            }
        }
        store.commit(&block_info(number), &mut changes).unwrap();
        store.checkpoint().unwrap();
    };
    commit(&mut store, 1, 0, 3000, 0, &mut model);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let mut probe = 1 << 20;
    while !poke_absent_account(&mut store, &address(probe)) {
        probe += 1;
    }
    store.prefetch_poll(true).unwrap();
    while store.sieve_stats().built == 0 {
        sift(&mut store, 1);
    }
    for number in 2..40u64 {
        commit(&mut store, number, number * 1500, (number + 1) * 1500, number * 7, &mut model);
        sift(&mut store, 1);
        let answered = store.sieve_stats().answered;
        for index in (number * 1500 - 600)..(number * 1500 + 2400) {
            assert_eq!(store.account(&address(index)).unwrap(), model.get(&index).copied(), "{}", index);
        }
        for index in (1 << 30)..(1 << 30) + 200 {
            assert_eq!(store.poke_account(&address(index)).unwrap(), Some(None));
        }
        assert!(store.sieve_stats().answered > answered);
        let lens = store.lend().unwrap();
        for index in (number * 1500 - 600)..(number * 1500 + 2400) {
            if let crate::Glance::Held(found) = lens.account(0, &address(index)) {
                assert_eq!(found, model.get(&index).copied(), "{}", index);
            }
        }
        drop(lens);
        store.recall().unwrap();
    }
    drop(store);
    remove_files(prefix.as_slice());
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
        assert_eq!(store.code_len(&hash), Ok(Some(code.len())));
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
    for (at, stranger) in [(33u64, false), (41, false), (5, true)] {
        let mut byte = [0u8; 1];
        sys::file::pread(fd, byte.as_mut_slice(), at).unwrap();
        sys::file::pwrite(fd, [byte[0] ^ 0x5a].as_slice(), at).unwrap();
        let expected = if stranger { Ok(false) } else { Err(Error::Corrupt(crate::io::CORRUPT_CODE)) };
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
fn try_reads_never_block_and_agree_after_prefetch() {
    let prefix = prefix(931);
    remove_files(prefix.as_slice());
    let mut rng = Rng(3131);
    let mut config = small_config();
    config.account_bits = 8;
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
        match store.try_account(&addresses[at]).unwrap() {
            Some(found) => assert_eq!(found, Some(values[at])),
            None => deferred += 1,
        }
    }
    let mut absent = [0u8; 20];
    absent[0] = 0xee;
    absent[19] = 0x11;
    let mut slot_deferred = 0usize;
    for at in 0..80 {
        match store.try_storage(&holder, &slots[at]).unwrap() {
            Some(found) => assert_eq!(found, words[at]),
            None => slot_deferred += 1,
        }
    }
    assert!(deferred > 30 && slot_deferred > 0);
    assert_eq!(store.stats().page_misses, 0);
    while store.prefetch_poll(true).unwrap() > 0 {}
    for at in 0..60 {
        assert_eq!(store.try_account(&addresses[at]).unwrap(), Some(Some(values[at])));
    }
    for at in 0..80 {
        assert_eq!(store.try_storage(&holder, &slots[at]).unwrap(), Some(words[at]));
    }
    store.try_account(&absent).unwrap();
    while store.prefetch_poll(true).unwrap() > 0 {}
    assert_eq!(store.try_account(&absent).unwrap(), Some(None));
    assert_eq!(store.stats().page_misses, 0);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn view_reads_report_missing_pages_and_match_the_store_once_loaded() {
    let prefix = prefix(934);
    remove_files(prefix.as_slice());
    let mut rng = Rng(3333);
    let mut config = small_config();
    config.account_bits = 8;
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
        assert!(needs > 0);
        let mut wanted: Vec<([u8; 32], U256)> = Vec::new();
        cold.scan_storage(&key, &low, high, |slot, value| {
            wanted.push((*slot, value));
            true
        })
        .unwrap();
        assert!(viewed.len() > 0);
        assert!(viewed == wanted);
        assert_eq!(read_slots(&mut cold, &key, &low, high).1, 0);
    }
    let heavy = keccak::keccak256_20(&addresses[0]);
    assert!(cold.prefetch_range(Some(&heavy), &end, None, 64).unwrap() > 0);
    let loading = cold.reader().scan_storage(&heavy, &end, None, |_, _| true);
    assert!(matches!(loading, Err(Miss::Need(_))));
    while cold.prefetch_poll(true).unwrap() > 0 {}
    assert!(read_slots(&mut cold, &heavy, &end, None).0.len() > 0);
    let absent = keccak::keccak256(b"absent");
    assert_eq!(read_account(&mut cold, &absent), None);
    drop(cold);
    remove_files(prefix.as_slice());
}

#[test]
fn plain_reads_record_the_hashed_keys_they_touch_while_recording() {
    let prefix = prefix(935);
    remove_files(prefix.as_slice());
    let mut rng = Rng(3535);
    let mut config = small_config();
    config.account_bits = 8;
    config.pool_pages = 600;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut addresses: Vec<[u8; 20]> = Vec::new();
    for _ in 0..8 {
        let bytes = rng.bytes32();
        let mut address = [0u8; 20];
        address.copy_from_slice(&bytes[0..20]);
        changes.set_account(&address, &random_account(&mut rng, false));
        changes.set_slot(&address, &rng.bytes32(), rng.word());
        addresses.push(address);
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut cold = Store::open(prefix.as_slice(), config).unwrap();
    let slot = rng.bytes32();
    let _ = cold.poke_account(&addresses[0]).unwrap();
    let mut touched: Vec<([u8; 32], Option<[u8; 32]>)> = Vec::new();
    cold.take_touches(&mut touched);
    assert!(touched.is_empty());
    cold.record_touches(true);
    let _ = cold.poke_account(&addresses[1]).unwrap();
    let _ = cold.poke_storage(&addresses[2], &slot).unwrap();
    let _ = cold.storage(&addresses[3], &slot).unwrap();
    let _ = cold.account(&addresses[4]).unwrap();
    cold.take_touches(&mut touched);
    let key = |at: usize| keccak::keccak256_20(&addresses[at]);
    let slot_key = keccak::keccak256_32(&slot);
    assert!(touched == vec![(key(1), None), (key(2), Some(slot_key)), (key(3), Some(slot_key)), (key(4), None)]);
    cold.take_touches(&mut touched);
    assert_eq!(touched.len(), 4);
    cold.record_touches(false);
    let _ = cold.poke_account(&addresses[5]).unwrap();
    cold.take_touches(&mut touched);
    assert_eq!(touched.len(), 4);
    drop(cold);
    remove_files(prefix.as_slice());
}

#[test]
fn prefetches_wait_out_retried_reads_and_resolve_every_level() {
    let prefix = prefix(997);
    remove_files(prefix.as_slice());
    let mut rng = Rng(9797);
    let mut config = small_config();
    config.account_bits = 8;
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
    assert_eq!(cold.try_storage(&holder, &slots[5]).unwrap(), None);
    while cold.prefetch_poll(true).unwrap() > 0 {}
    assert_eq!(cold.stats().read_retries, 7);
    assert_eq!(cold.try_storage(&holder, &slots[5]).unwrap(), Some(words[5]));
    assert_eq!(cold.try_account(&holder).unwrap(), Some(Some(value)));
    drop(cold);
    remove_files(prefix.as_slice());
}

#[test]
fn transient_and_short_page_reads_are_retried_until_the_budget_runs_out() {
    let prefix = prefix(936);
    remove_files(prefix.as_slice());
    let mut rng = Rng(3636);
    let mut config = small_config();
    config.account_bits = 8;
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
        accounts.push((address, value));
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    config.pool_pages = 64;
    let mut cold = Store::open(prefix.as_slice(), config).unwrap();
    cold.reset_stats();
    cold.fault_reads(7);
    for at in 0..100 {
        assert_eq!(cold.account(&accounts[at].0).unwrap(), Some(accounts[at].1));
    }
    assert_eq!(cold.stats().read_retries, 7);
    let stats = cold.stats();
    assert!(stats.read_max_ticks <= stats.read_ticks && stats.read_max_ticks <= stats.read_lag_max_ticks && stats.read_lag_max_ticks > 0);
    assert_eq!(cold.take_read_max_ticks(), (stats.read_max_ticks, stats.read_lag_max_ticks));
    assert_eq!((cold.stats().read_max_ticks, cold.stats().read_lag_max_ticks), (0, 0));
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

#[test]
fn a_trickled_manifest_warms_every_page_a_cold_reopen_reads() {
    let prefix = prefix(937);
    let mut rng = Rng(0x7a1c);
    let mut config = Config::new();
    config.account_bits = 8;
    config.pool_pages = 600;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut accounts: Vec<([u8; 20], AccountValue)> = Vec::new();
    for _ in 0..300 {
        let bytes = rng.bytes32();
        let mut address = [0u8; 20];
        address.copy_from_slice(&bytes[0..20]);
        let value = random_account(&mut rng, false);
        changes.set_account(&address, &value);
        accounts.push((address, value));
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut cold = Store::open(prefix.as_slice(), config).unwrap();
    for (address, value) in accounts.iter() {
        assert_eq!(cold.account(address).unwrap(), Some(*value));
    }
    let manifest = cold.warm_pages();
    assert!(manifest.len() > 4);
    drop(cold);
    let mut warm = Store::open(prefix.as_slice(), config).unwrap();
    let mut at = 0usize;
    let mut calls = 0usize;
    while at < manifest.len() {
        let used = warm.prewarm_trickle(&manifest[at..], 3).unwrap();
        at += used;
        calls += 1;
        if used == 0 {
            warm.prefetch_poll(true).unwrap();
        }
    }
    assert!(calls > 1);
    assert_eq!(warm.prewarm(&[]).unwrap(), 0);
    let before = warm.stats().page_reads;
    for (address, value) in accounts.iter() {
        assert_eq!(warm.account(address).unwrap(), Some(*value));
    }
    assert_eq!(warm.stats().page_reads, before);
    drop(warm);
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

    fn visit(&mut self, model: &Model, key: &[u8; 32], root: &[u8; 32], slots: &[([u8; 32], U256)], part: u8, unique: bool) {
        let finished = match part {
            crate::scrub::PART_WHOLE => {
                assert!(self.partial.is_none());
                Some((*key, *root, slots.to_vec()))
            }
            crate::scrub::PART_ABORT => {
                assert!(self.partial.take().map(|(held, _, _)| held) == Some(*key) || slots.is_empty());
                self.aborts += 1;
                None
            }
            _ => {
                let mut held = match self.partial.take() {
                    Some(held) => held,
                    None => (*key, *root, Vec::new()),
                };
                assert!(held.0 == *key && held.1 == *root);
                held.2.extend_from_slice(slots);
                if part == crate::scrub::PART_LAST {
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
        total.orphans += step.orphans;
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
    while number <= 400 {
        build_block(&mut rng, &mut model, &universe, &mut changes, 10);
        store.commit(&block_info(number), &mut changes).unwrap();
        number += 1;
    }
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
    assert_eq!(total.orphans, 0);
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
    while store.scrub_passes() < passes + 3 {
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
    assert!(store.stats().checkpoints > 4);
    drop(store);
    remove_files(path.as_slice());
}

#[test]
fn rereads_count_only_pages_this_process_loaded_before() {
    let path = prefix(996);
    remove_files(path.as_slice());
    let mut rng = Rng(996);
    let mut config = small_config();
    config.account_bits = 7;
    config.pool_pages = 300;
    let mut roomy = config;
    roomy.pool_pages = 8192;
    let mut store = Store::create(path.as_slice(), roomy).unwrap();
    let mut changes = ChangeSet::new();
    let mut number = 1u64;
    while number <= 40 {
        changes.clear();
        for _ in 0..800 {
            changes.set_account_hashed(&rng.bytes32(), &random_account(&mut rng, false));
        }
        store.commit(&block_info(number), &mut changes).unwrap();
        number += 1;
    }
    store.checkpoint().unwrap();
    store.sync().unwrap();
    drop(store);
    let mut store = Store::open(path.as_slice(), config).unwrap();
    let mut count = |store: &mut Store| {
        let mut seen = 0u64;
        store.scan_accounts(&[0u8; 32], None, |_, _| {
            seen += 1;
            true
        })
        .unwrap();
        seen
    };
    let opened = store.stats();
    assert_eq!(count(&mut store), 32_000);
    let first = store.stats();
    assert!(first.page_reads - opened.page_reads > 2 * config.pool_pages as u64);
    assert_eq!(first.page_rereads, opened.page_rereads);
    assert_eq!(count(&mut store), 32_000);
    let second = store.stats();
    assert!(second.page_reads > first.page_reads);
    assert_eq!(second.page_rereads - first.page_rereads, second.page_reads - first.page_reads);
    drop(store);
    remove_files(path.as_slice());
}

#[test]
fn prefetching_stale_page_lists_never_shadows_rewritten_pages() {
    let path = prefix(993);
    remove_files(path.as_slice());
    let universe = universe(0x57a1e, 300);
    let mut rng = Rng(941);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut config = small_config();
    config.checkpoint_dirty_pages = 24;
    let mut store = Store::create(path.as_slice(), config).unwrap();
    let mut lists: Vec<Vec<u64>> = Vec::new();
    let mut number = 1u64;
    while number <= 1200 {
        if number % 20 == 0 {
            lists.push(store.warm_pages());
        }
        if lists.len() > 3 {
            let stale = lists.remove(0);
            let mut at = 0usize;
            while at < stale.len() {
                at += store.prewarm_trickle(&stale[at..], 8).unwrap().max(1);
            }
        }
        build_block(&mut rng, &mut model, &universe, &mut changes, 10);
        store.commit(&block_info(number), &mut changes).unwrap();
        if number % 100 == 0 {
            check(&mut store, &model, &universe, &mut rng);
        }
        number += 1;
    }
    assert!(store.stats().checkpoints > 10);
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    let mut reopened = Store::open(path.as_slice(), config).unwrap();
    check(&mut reopened, &model, &universe, &mut rng);
    drop(reopened);
    remove_files(path.as_slice());
}

#[test]
fn a_pool_that_tills_its_memory_ahead_keeps_every_page_while_frames_are_left() {
    let path = prefix(989);
    remove_files(path.as_slice());
    let mut rng = Rng(995);
    let mut config = small_config();
    config.account_bits = 12;
    config.pool_pages = 1 << 13;
    config.wal_segment_bytes = 4 << 20;
    let mut store = Store::create(path.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut accounts: Vec<([u8; 32], AccountValue)> = Vec::new();
    for _ in 0..20_000 {
        let key = rng.bytes32();
        let value = random_account(&mut rng, false);
        changes.set_account_hashed(&key, &value);
        accounts.push((key, value));
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    let pages = store.warm_pages();
    assert!(pages.len() > 4_000 && pages.len() < 6_000);
    drop(store);
    config.till = true;
    for trickle in [false, true] {
        let mut store = Store::open(path.as_slice(), config).unwrap();
        store.reset_stats();
        let mut at = 0usize;
        while at < pages.len() {
            at += if trickle { store.prewarm_trickle(&pages[at..], 16).unwrap() } else { store.prewarm(pages.as_slice()).unwrap() };
        }
        while store.prefetch_poll(true).unwrap() > 0 {}
        assert_eq!(store.stats().page_evictions, 0);
        for (key, value) in accounts.iter() {
            assert_eq!(store.account_hashed(key).unwrap(), Some(*value));
        }
        assert_eq!((store.stats().page_misses, store.stats().page_evictions), (0, 0));
    }
    config.till = false;
    let mut store = Store::open(path.as_slice(), config).unwrap();
    store.reset_stats();
    let tilled = store.till_by_hand(700);
    assert_eq!(store.prewarm_trickle(pages.as_slice(), 16).unwrap(), 0);
    for (key, value) in accounts.iter() {
        assert_eq!(store.account_hashed(key).unwrap(), Some(*value));
    }
    let held = store.stats();
    assert!(held.page_misses - held.page_evictions <= 700, "{} loads and {} evictions in 700 frames", held.page_misses, held.page_evictions);
    tilled.ready.store(config.pool_pages, std::sync::atomic::Ordering::Release);
    for (key, value) in accounts.iter().chain(accounts.iter()) {
        assert_eq!(store.account_hashed(key).unwrap(), Some(*value));
    }
    assert_eq!(store.stats().page_evictions, held.page_evictions);
    drop(store);
    let mut store = Store::open(path.as_slice(), config).unwrap();
    store.reset_stats();
    let tilled = store.till_by_hand(700);
    let growing = std::thread::spawn(move || {
        for frames in (700..=(1usize << 13)).step_by(100).chain([1usize << 13]) {
            std::thread::sleep(std::time::Duration::from_micros(300));
            tilled.ready.store(frames, std::sync::atomic::Ordering::Release);
        }
    });
    assert_eq!(store.prewarm(pages.as_slice()).unwrap(), pages.len());
    growing.join().unwrap();
    assert_eq!(store.stats().page_evictions, 0);
    drop(store);
    remove_files(path.as_slice());
}

#[test]
fn relaid_lists_exactly_the_accounts_whose_storage_layout_changed() {
    let path = prefix(994);
    remove_files(path.as_slice());
    let mut rng = Rng(994);
    let mut store = Store::create(path.as_slice(), small_config()).unwrap();
    let mut changes = ChangeSet::new();
    let zeroed = rng.bytes32();
    let zeroed_slot = rng.bytes32();
    let value = random_account(&mut rng, true);
    changes.set_account_hashed(&zeroed, &value);
    changes.set_slot_hashed(&zeroed, &zeroed_slot, U256::ONE);
    store.commit(&block_info(1), &mut changes).unwrap();
    assert_eq!(store.take_relaid(), (Vec::new(), 0));
    store.record_relaid(true);
    let first = rng.bytes32();
    let second = rng.bytes32();
    let mut slots: Vec<[u8; 32]> = Vec::new();
    changes.clear();
    changes.set_account_hashed(&zeroed, &value);
    changes.set_slot_hashed(&zeroed, &zeroed_slot, U256::ZERO);
    for account in [first, second] {
        changes.set_account_hashed(&account, &value);
        for _ in 0..2 {
            let slot = rng.bytes32();
            if account == first {
                slots.push(slot);
            }
            changes.set_slot_hashed(&account, &slot, U256::ONE);
        }
    }
    store.commit(&block_info(2), &mut changes).unwrap();
    let (mut relaid, _) = store.take_relaid();
    relaid.sort();
    let mut expected = vec![zeroed, first, second];
    expected.sort();
    assert_eq!(relaid, expected);
    changes.clear();
    changes.set_account_hashed(&second, &value);
    changes.set_slot_hashed(&second, &rng.bytes32(), U256::ONE);
    store.commit(&block_info(3), &mut changes).unwrap();
    assert_eq!(store.take_relaid(), (Vec::new(), 0));
    changes.clear();
    changes.set_account_hashed(&first, &value);
    for _ in 0..100 {
        let slot = rng.bytes32();
        slots.push(slot);
        changes.set_slot_hashed(&first, &slot, U256::ONE);
    }
    store.commit(&block_info(4), &mut changes).unwrap();
    assert_eq!(store.take_relaid(), (vec![first], 0));
    changes.clear();
    changes.set_account_hashed(&first, &value);
    changes.set_slot_hashed(&first, &slots[0], U256([7, 0, 0, 0]));
    store.commit(&block_info(5), &mut changes).unwrap();
    assert_eq!(store.take_relaid(), (Vec::new(), 0));
    changes.clear();
    changes.set_account_hashed(&first, &value);
    for slot in slots[3..].iter() {
        changes.set_slot_hashed(&first, slot, U256::ZERO);
    }
    store.commit(&block_info(6), &mut changes).unwrap();
    assert_eq!(store.take_relaid(), (vec![first], 0));
    let mut kept = 0usize;
    store.scan_storage(&first, &[0u8; 32], None, |_, _| {
        kept += 1;
        true
    })
    .unwrap();
    assert_eq!(kept, 3);
    drop(store);
    remove_files(path.as_slice());
}

#[test]
fn storage_that_outgrows_its_place_moves_without_waiting_for_the_disk() {
    let path = prefix(1010);
    remove_files(path.as_slice());
    let mut rng = Rng(1010);
    let mut config = small_config();
    config.pool_pages = 2048;
    let mut store = Store::create(path.as_slice(), config).unwrap();
    store.checkpoint().unwrap();
    let empty = store.allocated_pages().unwrap();
    let address = rng.bytes32();
    let value = random_account(&mut rng, true);
    let mut model: BTreeMap<[u8; 32], U256> = BTreeMap::new();
    let mut changes = ChangeSet::new();
    let mut number = 0u64;
    let mut moved = 0u64;
    let mut overflowed = 0u64;
    while number < 90 {
        number += 1;
        changes.clear();
        changes.set_account_hashed(&address, &value);
        if number <= 45 {
            for index in 0..36u64 {
                let mut slot = rng.bytes32();
                if index % 2 == 0 {
                    slot[0] = 0;
                }
                let word = U256([rng.next(), rng.next(), rng.next(), rng.next() | 1]);
                changes.set_slot_hashed(&address, &slot, word);
                model.insert(slot, word);
            }
        } else {
            let gone: Vec<[u8; 32]> = model.keys().copied().filter(|_| rng.next() % 45 < 4).collect();
            for slot in gone.iter() {
                changes.set_slot_hashed(&address, slot, U256::ZERO);
                model.remove(slot);
            }
        }
        let before = store.stats();
        store.commit(&block_info(number), &mut changes).unwrap();
        let mut found = Vec::new();
        store
            .scan_storage(&address, &[0u8; 32], None, |slot, word| {
                found.push((*slot, word));
                true
            })
            .unwrap();
        let after = store.stats();
        assert_eq!(after.direct_writes, before.direct_writes);
        assert!(after.page_reads <= before.page_reads + 1);
        assert!(found.iter().map(|(slot, word)| (slot, word)).eq(model.iter()));
        moved += after.rebuilds - before.rebuilds;
        overflowed += after.overflow_pages - before.overflow_pages;
        if number % 10 == 0 {
            if number % 20 == 0 {
                store.checkpoint().unwrap();
            }
            drop(store);
            let mut config = small_config();
            config.pool_pages = 2048;
            store = Store::open(path.as_slice(), config).unwrap();
            for (slot, word) in model.iter() {
                assert_eq!(store.storage_hashed(&address, slot).unwrap(), *word);
            }
            store.scan_storage(&address, &[0u8; 32], None, |_, _| true).unwrap();
        }
    }
    assert!(moved > 5 && overflowed > 10, "{moved} {overflowed}");
    changes.clear();
    changes.set_account_hashed(&address, &value);
    for slot in model.keys() {
        changes.set_slot_hashed(&address, slot, U256::ZERO);
    }
    store.commit(&block_info(91), &mut changes).unwrap();
    store.checkpoint().unwrap();
    assert_eq!(store.allocated_pages().unwrap(), empty);
    drop(store);
    remove_files(path.as_slice());
}

#[test]
fn an_extent_whose_last_buckets_are_empty_answers_for_them() {
    let path = prefix(1013);
    remove_files(path.as_slice());
    let mut rng = Rng(1013);
    let mut config = small_config();
    config.pool_pages = 2048;
    let mut store = Store::create(path.as_slice(), config).unwrap();
    let address = rng.bytes32();
    let value = random_account(&mut rng, true);
    let mut changes = ChangeSet::new();
    changes.set_account_hashed(&address, &value);
    for _ in 0..300 {
        let mut slot = rng.bytes32();
        slot[0] &= 0x1f;
        changes.set_slot_hashed(&address, &slot, U256::ONE);
    }
    let written = store.stats().direct_writes;
    store.commit(&block_info(1), &mut changes).unwrap();
    assert_eq!(store.stats().direct_writes, written);
    let last = [0xffu8; 32];
    assert_eq!(store.storage_hashed(&address, &last).unwrap(), U256::ZERO);
    changes.clear();
    changes.set_account_hashed(&address, &value);
    changes.set_slot_hashed(&address, &last, U256::ONE);
    store.commit(&block_info(2), &mut changes).unwrap();
    assert_eq!(store.storage_hashed(&address, &last).unwrap(), U256::ONE);
    drop(store);
    remove_files(path.as_slice());
}

#[test]
fn a_commit_finds_every_page_it_changes_once_they_were_asked_for() {
    let path = prefix(1011);
    remove_files(path.as_slice());
    let mut rng = Rng(1011);
    let mut config = small_config();
    config.account_bits = 6;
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
    assert!(accounts.iter().enumerate().all(|(index, account)| store.storage_home(account).unwrap() == if index % 6 == 0 { LOCATOR_EXTENT } else { LOCATOR_SMALL }));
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
        store.prefetch_changes(&mut changes).unwrap();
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
fn overlapped_searches_find_what_a_single_search_finds() {
    use crate::approach::{GROUP, Place, approach};
    use crate::segment::{Probe, Spill, probe, put};
    let path = prefix(1012);
    remove_files(path.as_slice());
    let name = crate::io::path(path.as_slice(), b".pages".as_slice());
    let fd = sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644).unwrap();
    let mut pool = crate::pool::Pool::new(bare_table(fd), 512, 8, PageBacking::Base, false).unwrap();
    let mut alloc = crate::alloc::Allocator::new();
    let _ = alloc.alloc(0);
    let mut rng = Rng(1012);
    let segment = Segment::new(alloc.alloc(3).unwrap(), 7, crate::page::KIND_SLOT);
    for bucket in 0..6u64 {
        let frame = pool.create(segment.base + bucket).unwrap();
        crate::page::init(pool.raw_mut(frame), segment.kind, segment.skip(), segment.base + bucket);
    }
    let mut keys: Vec<[u8; 32]> = Vec::new();
    let mut spill = Spill::new();
    for index in 0..420u64 {
        let mut key = rng.bytes32();
        key[0] = if index < 260 { (rng.below(5) * 32) as u8 } else { rng.below(64) as u8 };
        if index % 3 == 0 && !keys.is_empty() {
            let last = keys[keys.len() - 1];
            key[..31].copy_from_slice(&last[..31]);
        }
        put(&mut pool, &mut alloc, &mut spill, &segment, &key, &key[..(index % 33) as usize], 1).unwrap();
        keys.push(key);
    }
    let mut seen = [0usize; 3];
    let mut wants: Vec<(Segment, [u8; 32])> = Vec::new();
    for round in 0..600u64 {
        wants.clear();
        for _ in 0..1 + rng.below(GROUP as u64) {
            let mut key = keys[rng.below(keys.len() as u64) as usize];
            if rng.below(3) == 0 {
                key[rng.below(32) as usize] ^= 1 << rng.below(8);
            }
            wants.push((segment, key));
        }
        let mut places = [Place::Found(usize::MAX, round as usize); GROUP];
        approach(&pool, wants.as_slice(), &mut places);
        for ((_, key), place) in wants.iter().zip(places.iter()) {
            let first = pool.standing(segment.page_of(key).unwrap());
            match (*place, probe(&mut pool, &segment, key).unwrap()) {
                (Place::Found(frame, index), Probe::Found(there, at)) => {
                    assert_eq!((frame, index), (there, at));
                    seen[0] += 1;
                }
                (Place::Absent, Probe::Absent) => seen[1] += 1,
                (Place::Away, Probe::Need(_)) => assert!(first.is_none()),
                (Place::Away, _) => {
                    assert!(first.map(|frame| crate::page::next(pool.page(frame)) != 0).unwrap());
                    seen[2] += 1;
                }
                _ => panic!("the searches disagree"),
            }
        }
    }
    assert!(seen.iter().all(|count| *count > 50), "{seen:?}");
    drop(pool);
    let _ = sys::file::close(fd);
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
    config.account_bits = 8;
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
    cold.scan_accounts(&start, Some(&end), |_, _| {
        cold_accounts += 1;
        true
    })
    .unwrap();
    let mut cold_slots = 0usize;
    cold.scan_storage(&holder_key, &start, Some(&end), |_, _| {
        cold_slots += 1;
        true
    })
    .unwrap();
    assert!(cold.stats().page_misses > 0);
    drop(cold);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    store.account_hashed(&holder_key).unwrap();
    store.reset_stats();
    assert_eq!(store.prefetch_range(Some(&holder_key), &start, Some(&end), 2).unwrap(), 2);
    let accounts_issued = store.prefetch_range(None, &start, Some(&end), 1000).unwrap();
    let slots_issued = store.prefetch_range(Some(&holder_key), &start, Some(&end), 1000).unwrap();
    assert!(accounts_issued > 0 && slots_issued > 0);
    while store.prefetch_poll(true).unwrap() > 0 {}
    let mut accounts = 0usize;
    store.scan_accounts(&start, Some(&end), |_, _| {
        accounts += 1;
        true
    })
    .unwrap();
    let mut slots = 0usize;
    store.scan_storage(&holder_key, &start, Some(&end), |_, _| {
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
fn background_checkpoints_overlap_commits_and_recover_from_every_fault() {
    let seed = 0x5eed_bac6u64;
    let mut tag = 940u32;
    for fault in [FAULT_NONE, FAULT_PAGES, FAULT_UNSYNCED, FAULT_RECORD, FAULT_STALE, FAULT_COMMITTED, FAULT_TABLE, FAULT_FIXES, FAULT_FOLDED] {
        tag += 1;
        let prefix = prefix(tag);
        remove_files(prefix.as_slice());
        let universe = universe(seed ^ 9, 150);
        let mut rng = Rng(seed + fault as u64);
        let mut model = empty_model();
        let mut changes = ChangeSet::new();
        let mut config = small_config();
        config.pool_pages = 2048;
        config.background_fault = fault;
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        let mut number = 1u64;
        while number <= 26 {
            build_block(&mut rng, &mut model, &universe, &mut changes, 20);
            store.commit(&block_info(number), &mut changes).unwrap();
            if number == 9 || number == 18 {
                store.checkpoint().unwrap();
            }
            number += 1;
        }
        assert!(store.dirty_pages() > 4);
        store.hold_checkpoints(true);
        store.checkpoint_background().unwrap();
        while number <= 30 {
            build_block(&mut rng, &mut model, &universe, &mut changes, 20);
            store.commit(&block_info(number), &mut changes).unwrap();
            number += 1;
        }
        assert!(store.checkpointing());
        store.hold_checkpoints(false);
        if fault == FAULT_NONE {
            store.checkpoint_settle().unwrap();
            assert_eq!(store.checkpoint_lsn(), 26);
            assert!(store.dirty_pages() > 0);
            check(&mut store, &model, &universe, &mut rng);
        } else {
            assert_eq!(store.checkpoint_settle(), Err(Error::Injected));
            build_block(&mut rng, &mut model.clone(), &universe, &mut changes, 20);
            assert_eq!(store.commit(&block_info(number), &mut changes), Err(Error::Poisoned));
        }
        drop(store);
        let mut store = Store::open(prefix.as_slice(), config).unwrap();
        assert_eq!(store.lsn(), 30);
        let expected_checkpoint = if fault == FAULT_NONE || fault == FAULT_COMMITTED { 26 } else { 18 };
        assert_eq!(store.checkpoint_lsn(), expected_checkpoint, "fault {}", fault);
        assert_eq!(store.fell_back(), fault == FAULT_STALE, "fault {}", fault);
        check(&mut store, &model, &universe, &mut rng);
        while number <= 38 {
            build_block(&mut rng, &mut model, &universe, &mut changes, 20);
            store.commit(&block_info(number), &mut changes).unwrap();
            number += 1;
        }
        store.checkpoint().unwrap();
        drop(store);
        let mut store = Store::open(prefix.as_slice(), config).unwrap();
        check(&mut store, &model, &universe, &mut rng);
        drop(store);
        remove_files(prefix.as_slice());
    }
}

#[test]
fn sieve_picks_the_hottest_ready_account_and_skips_built_or_forgotten_ones() {
    use crate::sieve::{Filter, Sieve};
    let mut sieve = Sieve::new(1 << 20, 3);
    let account = |tag: u8| [tag; 32];
    assert_eq!(sieve.queue(), Vec::<[u8; 32]>::new());
    for _ in 0..2 {
        sieve.warm(&account(1));
    }
    assert_eq!(sieve.queue(), Vec::<[u8; 32]>::new());
    sieve.warm(&account(1));
    for _ in 0..4 {
        sieve.warm(&account(3));
    }
    for _ in 0..5 {
        sieve.warm(&account(2));
    }
    assert_eq!(sieve.queue(), [account(2), account(3), account(1)]);
    sieve.forget(&account(2));
    assert_eq!(sieve.queue(), [account(3), account(1)]);
    sieve.install(account(3), Filter::of_bytes(64));
    sieve.warm(&account(3));
    assert_eq!(sieve.queue(), [account(1)]);
    sieve.scan(&account(1));
    assert_eq!(sieve.queue(), Vec::<[u8; 32]>::new());
    sieve.scanned(&account(1));
    assert_eq!(sieve.queue(), [account(1)]);
    sieve.forget(&account(1));
    for _ in 0..2 {
        sieve.warm(&account(2));
    }
    assert_eq!(sieve.queue(), Vec::<[u8; 32]>::new());
    sieve.warm(&account(2));
    assert_eq!(sieve.queue(), [account(2)]);
}

#[test]
fn a_filter_grows_with_its_keys_and_takes_more_bits_for_each_while_it_is_small() {
    let sieve = crate::sieve::Sieve::new(1 << 20, 1);
    let mut before = 0usize;
    for keys in (0..2_000_000u64).step_by(997) {
        let bytes = sieve.bytes_for(keys);
        assert!(bytes >= before && bytes % 32 == 0 && bytes as u64 >= keys && bytes as u64 <= (keys * 12).div_ceil(256).max(1) * 32, "{} {}", keys, bytes);
        assert!(keys > (1 << 14) * 2 / 3 || bytes as u64 * 8 >= keys * 12);
        before = bytes;
    }
    assert_eq!(before, sieve.bytes_for(1_999_982));
    assert_eq!(crate::sieve::Filter::of_bytes(before).bytes(), before);
}

fn sieve_with(budget: usize, filters: &[(u8, u32, usize)]) -> crate::sieve::Sieve {
    let mut sieve = crate::sieve::Sieve::new(budget, 2);
    for (tag, reads, bytes) in filters {
        for _ in 0..*reads {
            sieve.warm(&[*tag; 32]);
        }
        sieve.install([*tag; 32], crate::sieve::Filter::of_bytes(*bytes));
    }
    sieve
}

#[test]
fn a_filter_takes_the_place_of_others_only_when_it_spares_twice_as_many_reads() {
    let (rich, fair, poor, new) = ([1u8; 32], [2u8; 32], [3u8; 32], [9u8; 32]);
    let holders = [(1u8, 1600u32, 2048usize), (2, 160, 1024), (3, 16, 1024)];
    assert_eq!(sieve_with(4096, &holders).largest(2), [(rich, 2048, 1600), (fair, 1024, 160)]);
    for (reads, bytes, left) in [
        (31u32, 1024usize, None),
        (32, 1024, Some(vec![rich, fair])),
        (351, 2048, None),
        (352, 2048, Some(vec![rich])),
        (3551, 3072, None),
        (3552, 3072, Some(vec![fair])),
        (3551, 4096, None),
        (3552, 4096, Some(vec![])),
        (100_000, 4128, None),
    ] {
        let mut sieve = sieve_with(4096, &holders);
        for _ in 0..reads.min(60_000) {
            sieve.warm(&new);
        }
        assert_eq!(sieve.admits(&new, bytes), left.is_some(), "{} {}", reads, bytes);
        let kept: Vec<[u8; 32]> = [rich, fair, poor].into_iter().filter(|account| sieve.follows(account)).collect();
        assert_eq!(kept, left.unwrap_or(vec![rich, fair, poor]), "{} {}", reads, bytes);
        assert_eq!(sieve.stats.evicted as usize, 3 - kept.len());
    }
}

#[test]
fn a_filter_that_is_being_made_anew_stays_and_one_that_left_competes_with_what_it_spared() {
    let (old, new, third) = ([1u8; 32], [9u8; 32], [8u8; 32]);
    let mut sieve = sieve_with(4096, &[(1, 320, 4096)]);
    for _ in 0..1000 {
        sieve.warm(&new);
    }
    sieve.scan(&old);
    assert!(!sieve.admits(&new, 1024) && sieve.follows(&old));
    sieve.scanned(&old);
    assert!(sieve.admits(&new, 1024) && !sieve.follows(&old));
    sieve.install(new, crate::sieve::Filter::of_bytes(4096));
    for _ in 0..159 {
        sieve.warm(&third);
    }
    assert_eq!(sieve.queue(), [third]);
    sieve.drop_account(&new);
    assert_eq!(sieve.queue(), [old, third]);
    sieve.install(third, crate::sieve::Filter::of_bytes(4096));
    assert!(sieve.admits(&old, 4096) && !sieve.follows(&third));
}

#[test]
fn a_refused_filter_is_tried_again_when_room_is_made_or_the_counts_were_halved() {
    let (built, large) = ([1u8; 32], [2u8; 32]);
    let mut sieve = sieve_with(4096, &[(1, 160, 3072)]);
    for _ in 0..200 {
        sieve.warm(&large);
    }
    assert_eq!(sieve.queue(), [large]);
    assert!(!sieve.admits(&large, 2048));
    sieve.refuse(&large);
    sieve.warm(&large);
    assert_eq!(sieve.queue(), Vec::<[u8; 32]>::new());
    sieve.install(built, crate::sieve::Filter::of_bytes(2048));
    assert_eq!(sieve.queue(), [large]);
    assert!(sieve.admits(&large, 2048) && sieve.follows(&built));
    assert!(!sieve.admits(&large, 3072));
    sieve.refuse(&large);
    let mut others = 0u32;
    while sieve.queue().is_empty() {
        for tag in 0..200u32 {
            let mut account = [7u8; 32];
            account[..4].copy_from_slice(&(others + tag).to_be_bytes());
            sieve.warm(&account);
        }
        others += 200;
        assert!(others < 70_000);
    }
    assert!(others > 60_000 && sieve.queue() == [large]);
    assert!(!sieve.admits(&large, 3072));
    for _ in 0..60 {
        sieve.warm(&large);
    }
    assert!(sieve.admits(&large, 3072) && !sieve.follows(&built));
}

#[test]
fn only_reads_a_filter_really_spares_count_for_it() {
    let prefix = fresh_prefix();
    let (mut store, address, _, _) = sieved_account(prefix.as_slice(), 4000);
    let mut config = small_config();
    (config.pool_pages, config.hot_slot_sets, config.sieve_bytes, config.sieve_heat) = (1024, 1, 1 << 20, 1);
    let mut spared = Vec::new();
    for lent in [false, true, false, true] {
        let resident = spared.len() >= 2;
        assert_eq!(store.save_sieve().unwrap(), 1);
        drop(store);
        store = Store::open(prefix.as_slice(), config).unwrap();
        let image = crate::sieve::read_image(prefix.as_slice()).unwrap().unwrap();
        let before = image.filters[0].1.spared();
        assert_eq!(store.restore_sieve(image), 1);
        for index in 0..4000u64 {
            if resident {
                store.storage(&address, &sieve_slot(index * 2)).unwrap();
            }
        }
        let asked = (4000..12_000u64).map(|index| sieve_slot(index * 2 + 1));
        store.account(&address).unwrap();
        if lent {
            let lens = store.lend().unwrap();
            for slot in asked {
                lens.slot(0, &address, &slot);
            }
            drop(lens);
            store.recall().unwrap();
        } else {
            for slot in asked {
                assert_eq!(store.storage(&address, &slot).unwrap(), U256::ZERO);
            }
        }
        store.save_sieve().unwrap();
        let image = crate::sieve::read_image(prefix.as_slice()).unwrap().unwrap();
        spared.push(image.filters[0].1.spared() - before);
    }
    assert!(spared[0] > 4000 && spared[1] > 4000 && spared[2] == 0 && spared[3] == 0, "{:?}", spared);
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
            frontier.set(trie, 5, index, TAG_HASH, bytes.as_slice());
            refs.insert(index, bytes);
        }
    };
    write(&mut frontier, 20_000);
    frontier.merge_pages(std::time::Duration::from_micros(50));
    write(&mut frontier, 200_000);
    frontier.await_merged();
    let (merged, small) = frontier.merged_pages();
    assert_eq!(merged + small, frontier.used() / sysraw::memory::PAGE_2M);
    for (index, bytes) in refs.iter() {
        assert_eq!(frontier.get(trie, 5, *index), (TAG_HASH, bytes.as_slice()));
    }
}

#[test]
fn blocks_refused_at_the_start_are_merged_once_the_kernel_has_room() {
    let room = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&room);
    let merger = Merger::start(300, Duration::from_micros(20), move |block| block >= 100 && seen.load(Ordering::Relaxed)).unwrap();
    merger.settle();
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
    merger.settle();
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
fn multi_lane_frontier_snapshot_round_trips_and_rejects_damage_in_any_lane() {
    let mut rng = Rng(4242);
    let capacity = Frontier::bytes_for(5) + Frontier::bytes_for(4) + 12345;
    let mut frontier = Frontier::new(capacity, PageBacking::Base).unwrap();
    let deep = frontier.create(5).unwrap();
    let wide = frontier.create(4).unwrap();
    assert!(frontier.used() > 20 << 20);
    let mut refs: BTreeMap<(u32, usize, usize), (u8, [u8; 32])> = BTreeMap::new();
    for _ in 0..20000 {
        let (trie, limit) = if rng.below(3) == 0 { (wide, 4usize) } else { (deep, 5usize) };
        let depth = rng.below(limit as u64 + 1) as usize;
        let index = rng.below(1u64 << (4 * depth)) as usize;
        let tag = if rng.below(3) == 0 { 1 + rng.below(31) as u8 } else { TAG_HASH };
        let mut bytes = rng.bytes32();
        frontier.set(trie, depth, index, tag, bytes.as_slice());
        bytes[tag as usize..32].fill(0);
        refs.insert((trie, depth, index), (tag, bytes));
    }
    let path = crate::io::path(prefix(980).as_slice(), b".frontier");
    frontier.save(path.as_slice(), 901).unwrap();
    let (loaded, stamp) = Frontier::load(path.as_slice(), capacity, PageBacking::Base).unwrap();
    assert_eq!(stamp, 901);
    assert_eq!(loaded.used(), frontier.used());
    for ((trie, depth, index), (tag, bytes)) in refs.iter() {
        let (got_tag, got) = loaded.get(*trie, *depth, *index);
        assert!(got_tag == *tag && got == bytes.as_slice());
    }
    let size = std::fs::metadata(std::str::from_utf8(&path[..path.len() - 1]).unwrap()).unwrap().len();
    let payload = size - frontier.used() as u64;
    let file = std::fs::read(std::str::from_utf8(&path[..path.len() - 1]).unwrap()).unwrap();
    let mut serial = 0u64;
    for chunk in file[payload as usize..].chunks(1 << 20) {
        serial = serial.rotate_left(7) ^ crate::codec::wide_sum(chunk);
    }
    assert_eq!(serial, u64::from_le_bytes(file[32..40].try_into().unwrap()));
    for fraction in [0u64, 3, 7] {
        let at = payload + (frontier.used() as u64 - 1) * fraction / 7;
        let fd = sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
        let mut byte = [0u8; 1];
        sys::file::pread(fd, byte.as_mut_slice(), at).unwrap();
        byte[0] ^= 0x40;
        sys::file::pwrite(fd, byte.as_slice(), at).unwrap();
        sys::file::close(fd).unwrap();
        assert!(Frontier::load(path.as_slice(), capacity, PageBacking::Base).is_err());
        let fd = sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
        byte[0] ^= 0x40;
        sys::file::pwrite(fd, byte.as_slice(), at).unwrap();
        sys::file::close(fd).unwrap();
        assert!(Frontier::load(path.as_slice(), capacity, PageBacking::Base).is_ok());
    }
    let fd = sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
    sys::file::ftruncate(fd, size - 1).unwrap();
    sys::file::close(fd).unwrap();
    assert!(Frontier::load(path.as_slice(), capacity, PageBacking::Base).is_err());
    sys::file::unlinkat(AT_FDCWD, path.as_slice(), 0).unwrap();
}

#[test]
fn prewarm_from_a_saved_manifest_serves_the_hot_set_without_misses() {
    let prefix = prefix(970);
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x3a12);
    let mut config = small_config();
    config.pool_pages = 2048;
    config.hot_slot_sets = 1;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let address = [0x33u8; 20];
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    let writes: Vec<(u64, u64)> = (0..6000u64).map(|index| (index * 5 / 2, index + 7)).collect();
    sieve_commit(&mut store, 1, &address, &mut rng, writes.as_slice(), &mut model);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    sieve_check(&mut store, &address, &model, 15_000);
    let manifest = store.warm_pages();
    assert!(manifest.len() > 32);
    drop(store);
    let mut cold = Store::open(prefix.as_slice(), config).unwrap();
    let before = cold.stats();
    sieve_check(&mut cold, &address, &model, 15_000);
    let cold_misses = cold.stats().page_misses - before.page_misses;
    assert!(cold_misses > 16);
    drop(cold);
    let mut warm = Store::open(prefix.as_slice(), config).unwrap();
    let mut noisy = manifest.clone();
    noisy.push(1 << 40);
    noisy.push(manifest[0]);
    assert_eq!(warm.prewarm(noisy.as_slice()).unwrap(), noisy.len());
    let before = warm.stats();
    sieve_check(&mut warm, &address, &model, 15_000);
    assert_eq!(warm.stats().page_misses - before.page_misses, 0);
    drop(warm);
    let mut tight = config;
    tight.pool_pages = 64;
    let mut small = Store::open(prefix.as_slice(), tight).unwrap();
    assert_eq!(small.prewarm(manifest.as_slice()).unwrap(), 56);
    sieve_check(&mut small, &address, &model, 15_000);
    drop(small);
    remove_files(prefix.as_slice());
}

#[test]
fn multi_lane_frontier_pages_resume_with_the_sealed_sum_and_reject_damage() {
    let mut rng = Rng(5151);
    let capacity = Frontier::bytes_for(5) + Frontier::bytes_for(3) + 777;
    let mut frontier = Frontier::new(capacity, PageBacking::Base).unwrap();
    let deep = frontier.create(5).unwrap();
    let shallow = frontier.create(3).unwrap();
    for _ in 0..15000 {
        let (trie, limit) = if rng.below(4) == 0 { (shallow, 3usize) } else { (deep, 5usize) };
        let depth = rng.below(limit as u64 + 1) as usize;
        let index = rng.below(1u64 << (4 * depth)) as usize;
        let bytes = rng.bytes32();
        frontier.set(trie, depth, index, TAG_HASH, bytes.as_slice());
    }
    let expected = frontier.seal_all();
    let pages = frontier.pages_in_use();
    assert!(pages * 4096 > 20 << 20);
    let mut meta = vec![0u8; frontier.meta_len()];
    frontier.meta(meta.as_mut_slice());
    let path = crate::io::path(prefix(981).as_slice(), b".fpages");
    let fd = sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644).unwrap();
    frontier.write_all_pages(fd).unwrap();
    let loaded = Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, expected).unwrap();
    for page in 0..pages {
        assert!(loaded.page(page) == frontier.page(page));
        assert_eq!(loaded.page_sum(page), frontier.page_sum(page));
    }
    assert!(Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, expected ^ 1).is_err());
    for page in [1usize, pages / 2, pages - 1] {
        let at = (page * 4096 + 100) as u64;
        let mut byte = [0u8; 1];
        sys::file::pread(fd, byte.as_mut_slice(), at).unwrap();
        byte[0] ^= 0x08;
        sys::file::pwrite(fd, byte.as_slice(), at).unwrap();
        assert!(Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, expected).is_err());
        byte[0] ^= 0x08;
        sys::file::pwrite(fd, byte.as_slice(), at).unwrap();
    }
    let mut last = pages * 4096;
    while frontier.arena_bytes()[last - 1] == 0 {
        last -= 1;
    }
    assert!(last < pages * 4096);
    sys::file::ftruncate(fd, last as u64).unwrap();
    let short = Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, expected).unwrap();
    assert!(short.page(pages - 1) == frontier.page(pages - 1) && short.page(last / 4096) == frontier.page(last / 4096));
    sys::file::ftruncate(fd, (last - 1) as u64).unwrap();
    assert!(Frontier::from_pages(meta.as_slice(), fd, capacity, PageBacking::Base, expected).is_err());
    sys::file::close(fd).unwrap();
    sys::file::unlinkat(AT_FDCWD, path.as_slice(), 0).unwrap();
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

fn sieve_build_all(store: &mut Store, addresses: &[[u8; 20]], span: u64) {
    for address in addresses.iter() {
        let mut probe = 1u64;
        while probe < span {
            let _ = store.poke_storage(address, &sieve_slot(probe)).unwrap();
            store.missed_slot(address);
            probe += 2;
        }
        store.prefetch_poll(true).unwrap();
    }
    let mut steps = 0u32;
    while store.sieve_stats().built < addresses.len() as u64 {
        sift(store, 7);
        steps += 1;
        assert!(steps < 20_000);
    }
}

#[test]
fn saved_sieve_filters_answer_after_reopen_only_for_the_exact_saved_state() {
    let prefix = prefix(992);
    remove_files(prefix.as_slice());
    let sieve_file = crate::io::path(prefix.as_slice(), b".sieve");
    let sieve_name = std::str::from_utf8(&sieve_file[0..sieve_file.len() - 1]).unwrap().to_string();
    let mut rng = Rng(0x5a7e);
    let mut config = small_config();
    config.pool_pages = 1024;
    config.hot_slot_sets = 1;
    config.sieve_bytes = 1 << 20;
    config.sieve_heat = 1;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let addresses = [[0x31u8; 20], [0x32u8; 20], [0x33u8; 20]];
    let mut models: Vec<BTreeMap<u64, u64>> = (0..3).map(|_| BTreeMap::new()).collect();
    for (index, address) in addresses.iter().enumerate() {
        let writes: Vec<(u64, u64)> = (0..900u64 + index as u64 * 400).map(|slot| (slot * 4, slot + 7)).collect();
        sieve_commit(&mut store, 1 + index as u64, address, &mut rng, writes.as_slice(), &mut models[index]);
    }
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    sieve_build_all(&mut store, &addresses, 6000);
    assert_eq!(store.sieve_stats().filters, 3);
    assert_eq!(store.save_sieve().unwrap(), 3);
    let saved = std::fs::read(&sieve_name).unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let image = crate::sieve::read_image(prefix.as_slice()).unwrap().unwrap();
    assert_eq!(image.filters.len(), 3);
    assert_eq!(std::fs::metadata(&sieve_name).unwrap().len(), 0);
    assert!(crate::sieve::read_image(prefix.as_slice()).unwrap().is_none());
    assert_eq!(store.restore_sieve(image), 3);
    assert_eq!(store.sieve_stats().filters, 3);
    assert_eq!(store.sieve_stats().built, 0);
    let answered = store.sieve_stats().answered;
    for (index, address) in addresses.iter().enumerate() {
        sieve_check(&mut store, address, &models[index], 6000);
    }
    assert!(store.sieve_stats().answered > answered + 4000);
    let late: Vec<(u64, u64)> = (0..200u64).map(|slot| (slot * 4 + 1, 50_000 + slot)).collect();
    sieve_commit(&mut store, 4, &addresses[1], &mut rng, late.as_slice(), &mut models[1]);
    sieve_check(&mut store, &addresses[1], &models[1], 6000);
    drop(store);
    std::fs::write(&sieve_name, &saved).unwrap();
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    let stale = crate::sieve::read_image(prefix.as_slice()).unwrap().unwrap();
    assert_eq!(store.restore_sieve(stale), 0);
    assert_eq!(store.sieve_stats().filters, 0);
    sieve_check(&mut store, &addresses[1], &models[1], 6000);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    sieve_build_all(&mut store, &addresses, 6000);
    assert_eq!(store.save_sieve().unwrap(), 3);
    let fresh = std::fs::read(&sieve_name).unwrap();
    drop(store);
    for at in [3usize, 20, 70, fresh.len() / 2, fresh.len() - 1] {
        let mut damaged = fresh.clone();
        damaged[at] ^= 0x04;
        std::fs::write(&sieve_name, &damaged).unwrap();
        assert!(crate::sieve::read_image(prefix.as_slice()).unwrap().is_none());
    }
    std::fs::write(&sieve_name, &fresh[0..fresh.len() - 9]).unwrap();
    assert!(crate::sieve::read_image(prefix.as_slice()).unwrap().is_none());
    remove_files(prefix.as_slice());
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
        assert_eq!(store.unwind_changes(&mut restored).unwrap(), block_info(12 - undone));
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
        hot.put_account(&[index; 20], HotAccount { key: [index; 32], value: Some(value), locator: None });
        hot.put_slot(&holder, &[index; 32], U256::from_u64(index as u64 + 10));
        index += 1;
    }
    for index in (0..ways).filter(|index| *index != 5) {
        assert_eq!(hot.account(&[index; 20]).and_then(|account| account.value).map(|value| value.nonce), Some(index as u64 + 1));
        assert_eq!(hot.slot(&holder, &[index; 32]), Some(U256::from_u64(index as u64 + 10)));
    }
    let absent = HotAccount { key: [90; 32], value: None, locator: Some(Locator::none()) };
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
        hot.put_account(&address, HotAccount { key: [index; 32], value: None, locator: None });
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

fn a_checkpoint_beside_a_pace(rate: u64, stride: bool) {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.pool_pages = 512;
    config.checkpoint_dirty_pages = 0;
    config.checkpoint_background = true;
    config.checkpoint_pace = Pace { bytes_per_second: rate, depth: 2 };
    if stride {
        config.checkpoint_blocks = 41;
    }
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let universe = universe(41, 400);
    let mut rng = Rng(17);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut number = 1u64;
    while number <= 40 {
        build_block(&mut rng, &mut model, &universe, &mut changes, 10);
        assert_eq!(store.commit(&block_info(number), &mut changes).unwrap(), number);
        number += 1;
    }
    let dirty = store.stats().page_writes;
    let began = sys::time::monotonic_nanos();
    let mut end = block_info(40);
    if stride {
        build_block(&mut rng, &mut model, &universe, &mut changes, 10);
        end = block_info(72);
        end.parent_hash = store.head().hash;
        store.commit_stride(&end, &mut changes).unwrap();
    } else {
        store.checkpoint_background().unwrap();
    }
    store.checkpoint_settle().unwrap();
    let spent = sys::time::monotonic_nanos() - began;
    let written = store.stats().page_writes - dirty;
    assert!(written >= 32);
    let due = written as u128 * PAGE_SIZE as u128 * 1_000_000_000 / rate as u128;
    assert!(if stride { (spent as u128) < due / 2 } else { spent as u128 >= due * 9 / 10 });
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!(store.head(), end);
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn blocks_go_on_beside_a_slow_checkpoint_until_four_of_them_wait() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.pool_pages = 1024;
    config.checkpoint_dirty_pages = 32;
    config.checkpoint_background = true;
    config.checkpoint_pace = Pace { bytes_per_second: 4 << 10, depth: 1 };
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let universe = universe(47, 4000);
    let mut rng = Rng(23);
    let mut model = empty_model();
    let mut changes = ChangeSet::new();
    let mut number = 1u64;
    let mut most = 0usize;
    while store.stats().background_checkpoints == 0 {
        assert_eq!(store.stats().checkpoint_join_nanos, 0);
        most = most.max(store.dirty_pages());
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
    config.checkpoint_background = true;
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
        store.checkpoint_background().unwrap();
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
        assert_eq!(store.checkpoint_lsn(), number - 1);
    }
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!(store.checkpoint_lsn(), number - 1);
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn paced_background_checkpoints_hold_the_rate_and_reopen_to_the_committed_state() {
    a_checkpoint_beside_a_pace(4 << 20, false);
}

#[test]
fn a_checkpoint_started_by_a_stride_is_not_held_to_the_pace() {
    a_checkpoint_beside_a_pace(64 << 10, true);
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
    sieve_commit(&mut store, 1, &address, &mut rng, &[(0, 1)], &mut model);
    let mut commit = |store: &mut Store, number: u64, writes: &[(u64, u64)], model: &mut BTreeMap<u64, u64>| {
        let mut changes = ChangeSet::new();
        for (index, value) in writes.iter() {
            changes.set_slot(&address, &sieve_slot(*index), sieve_value(*value));
            if *value == 0 { model.remove(index) } else { model.insert(*index, *value) };
        }
        store.commit(&block_info(number), &mut changes).unwrap();
        sieve_check(store, &address, model, 6_000);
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
    sieve_check(&mut store, &address, &model, 6_000);
    let kept: Vec<(u64, u64)> = model.keys().skip(3).map(|index| (*index, 0)).collect();
    commit(&mut store, number, kept.as_slice(), &mut model);
    let mut changes = ChangeSet::new();
    changes.delete_account(&address);
    store.commit(&block_info(number + 1), &mut changes).unwrap();
    model.clear();
    sieve_check(&mut store, &address, &model, 64);
    sieve_commit(&mut store, number + 2, &address, &mut rng, &[(9, 5)], &mut model);
    sieve_check(&mut store, &address, &model, 64);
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
    let mut rng = Rng(0xe4d);
    for bits in 0..=150u8 {
        let segment = Segment::new(7, bits, page::KIND_SLOT).layout();
        assert_eq!(segment.last_bucket(None), segment.buckets() - 1);
        for round in 0..200u64 {
            let mut end = rng.bytes32();
            if round % 2 == 0 {
                let kept = rng.below(24) as usize;
                let head = u64::from_be_bytes([end[0], end[1], end[2], end[3], end[4], end[5], end[6], end[7]]);
                let mask = if kept == 0 { 0 } else { u64::MAX << (64 - kept) };
                end = ZERO;
                end[0..8].copy_from_slice(&(head & mask).to_be_bytes());
            }
            let mut before = end;
            let mut at = 32;
            while at > 0 {
                at -= 1;
                let (byte, borrow) = before[at].overflowing_sub(1);
                before[at] = byte;
                if !borrow {
                    break;
                }
            }
            let want = if end == ZERO { 0 } else { segment.bucket(&before) };
            assert_eq!(segment.last_bucket(Some(&end)), want, "{} {:?}", bits, end);
        }
    }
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
    sieve_commit(&mut store, 1, &address, &mut rng, writes.as_slice(), &mut model);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
    store.account(&address).unwrap();
    let mut middle = ZERO;
    middle[0] = 0x80;
    let halves = [(ZERO, Some(middle)), (middle, None)];
    for (start, end) in halves.iter() {
        assert!(!store.range_resident(Some(&key), start, end.as_ref(), 1_000).unwrap());
    }
    let issued = store.prefetch_range(Some(&key), &ZERO, Some(&middle), 1_000).unwrap();
    assert!(issued > 8);
    while store.prefetch_poll(true).unwrap() > 0 {}
    assert!(store.range_resident(Some(&key), &ZERO, Some(&middle), 1_000).unwrap());
    let before = store.stats().page_reads;
    let mut seen = 0u64;
    store.scan_storage(&key, &ZERO, Some(&middle), |_, _| { seen += 1; true }).unwrap();
    assert!(seen > 1_000);
    assert_eq!(store.stats().page_reads, before);
    assert!(!store.range_resident(Some(&key), &middle, None, 1).unwrap());
    remove_files(prefix.as_slice());
}

#[test]
fn a_range_reaches_the_overflow_pages_behind_its_buckets() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x4e53);
    let address = [0x54u8; 20];
    let key = keccak::keccak256_20(&address);
    let mut changes = ChangeSet::new();
    changes.set_account(&address, &random_account(&mut rng, false));
    let crowd = rng.bytes32();
    for index in 0..3_000u64 {
        let mut slot = rng.bytes32();
        if index < 600 {
            slot[0..8].copy_from_slice(&crowd[0..8]);
        }
        changes.set_slot_hashed(&key, &slot, U256::from_u64(index + 1));
    }
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
    store.account(&address).unwrap();
    let mut rounds: Vec<(u8, u32)> = Vec::new();
    for part in 0..=255u8 {
        let mut start = ZERO;
        start[0] = part;
        let end = part.checked_add(1).map(|next| {
            let mut end = ZERO;
            end[0] = next;
            end
        });
        let mut asked = 0u32;
        while store.reach_range(Some(&key), &start, end.as_ref(), 1_000).unwrap() != Reach::Whole {
            assert!(!store.range_resident(Some(&key), &start, end.as_ref(), 1_000).unwrap());
            while store.prefetch_poll(true).unwrap() > 0 {}
            asked += 1;
        }
        rounds.push((part, asked));
        let before = store.stats().page_reads;
        assert_eq!(store.reader().scan_storage(&key, &start, end.as_ref(), |_, _| true), Ok(()));
        assert!(store.range_resident(Some(&key), &start, end.as_ref(), 1_000).unwrap());
        assert_eq!(store.stats().page_reads, before);
    }
    assert!(rounds[crowd[0] as usize].1 > 2, "{:?}", rounds);
    drop(store);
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
    sieve_commit(&mut store, 1, &address, &mut rng, writes.as_slice(), &mut model);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), small_config()).unwrap();
    let before = store.stats();
    assert!(!store.range_resident(Some(&key), &ZERO, None, 1_000).unwrap());
    assert_eq!(store.reads_inflight(), 0);
    let mut asked = 0u32;
    while let Reach::Shut(_) = store.reach_range(Some(&key), &ZERO, None, 1_000).unwrap() {
        assert_eq!(store.reads_inflight(), 1);
        assert_eq!(store.stats().settle_nanos, before.settle_nanos);
        while store.prefetch_poll(true).unwrap() > 0 {}
        asked += 1;
    }
    assert!(asked > 0);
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
            let fd = wal::open_segment(prefix.as_slice(), *seq).unwrap().unwrap();
            let mut out = Vec::new();
            assert!(wal::read_record(fd, *offset, &mut out).unwrap());
            assert_eq!(&out, bytes);
            sys::file::close(fd).unwrap();
        }
    }
    assert!(wal.seq() > 20);
    let mut out = Vec::new();
    for (seq, offset, bytes) in placed.iter() {
        assert!(wal.read(*seq, *offset, &mut out).unwrap());
        assert_eq!(&out, bytes);
    }
    wal.remove(1);
    drop(wal);
    assert!(wal::open_segment(prefix.as_slice(), 1).unwrap().is_none());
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
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let (quiet, busy) = ([0x4du8; 20], [0x4eu8; 20]);
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    let writes: Vec<(u64, u64)> = (0..20_000u64).map(|index| (index, index + 1)).collect();
    sieve_commit(&mut store, 1, &quiet, &mut rng, writes.as_slice(), &mut model);
    sieve_commit(&mut store, 2, &busy, &mut rng, writes.as_slice(), &mut model);
    let mut reads = 0u64;
    for round in 0..16u64 {
        store.account(&quiet).unwrap();
        for _ in 0..1_000 {
            let index = rng.next() % 20_000;
            store.storage(&busy, &sieve_slot(index)).unwrap();
        }
        let before = store.stats().page_reads;
        assert_eq!(store.storage(&quiet, &sieve_slot(round * 777)).unwrap(), sieve_value(round * 777 + 1));
        reads += store.stats().page_reads - before;
    }
    assert!(reads <= 20, "{}", reads);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn saved_values_answer_without_reads_and_only_for_the_state_they_were_saved_at() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let image = crate::io::path(prefix.as_slice(), b".values");
    let image = std::str::from_utf8(&image[0..image.len() - 1]).unwrap().to_string();
    let mut rng = Rng(0x5a1e);
    let mut config = small_config();
    config.pool_pages = 1024;
    config.hot_slot_sets = 8_192;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let address = [0x4fu8; 20];
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    let writes: Vec<(u64, u64)> = (0..40_000u64).map(|index| (index, index + 1)).collect();
    sieve_commit(&mut store, 1, &address, &mut rng, writes.as_slice(), &mut model);
    sieve_check(&mut store, &address, &model, 41_000);
    let reopen = |store: Store| {
        drop(store);
        Store::open(prefix.as_slice(), config).unwrap()
    };

    let (accounts, slots) = store.save_values().unwrap();
    assert!(accounts == 1 && slots > 35_000);
    let whole = std::fs::read(&image).unwrap();
    let mut store = reopen(store);
    assert_eq!(store.restore_values().unwrap(), (accounts, slots));
    assert_eq!(std::fs::metadata(&image).unwrap().len(), 0);
    let before = store.stats();
    sieve_check(&mut store, &address, &model, 1_000);
    assert!(store.stats().hot_slot_hits - before.hot_slot_hits > 900);

    let mut torn = whole.clone();
    let last = torn.len() - 100;
    torn[last] ^= 1;
    std::fs::write(&image, &torn).unwrap();
    let mut store = reopen(store);
    let (kept, partial) = store.restore_values().unwrap();
    assert!(kept == accounts && partial > 0 && partial < slots);
    sieve_check(&mut store, &address, &model, 41_000);

    for at in [8usize, 20, 50] {
        torn = whole.clone();
        torn[at] ^= 1;
        std::fs::write(&image, &torn).unwrap();
        store = reopen(store);
        assert_eq!(store.restore_values().unwrap(), (0, 0));
    }

    std::fs::write(&image, &whole).unwrap();
    sieve_commit(&mut store, 2, &address, &mut rng, &[(7, 1_000_000)], &mut model);
    let mut store = reopen(store);
    assert_eq!(store.restore_values().unwrap(), (0, 0));
    sieve_check(&mut store, &address, &model, 1_000);
    drop(store);
    remove_files(prefix.as_slice());
}

fn pages_of(set: &[(u64, u32)]) -> Vec<u64> {
    set.iter().map(|(page, _)| *page).collect()
}

fn check_frozen_pages(tag: u32, beside: bool) {
    let name = prefix(tag);
    let mut path = name.clone();
    path.push(0);
    let fd = sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o600).unwrap();
    let mut pool = crate::pool::Pool::new(bare_table(fd), 1024, 8, PageBacking::Base, false).unwrap();
    let pages: Vec<u64> = (0..1000u64).map(|index| (index * 7919) % 5003 + 1).collect();
    for page in pages.iter() {
        let frame = pool.create(*page).unwrap();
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
        let image = unsafe { std::slice::from_raw_parts(frozen.claim(place).unwrap() as *const u8, PAGE_SIZE) };
        assert!(image.iter().all(|byte| *byte == ids[at] as u8), "page {}", ids[at]);
        frozen.done(place);
    };
    for at in 0..5 {
        seen(at);
    }
    let writer = if beside {
        let (frozen, ids, set) = (Arc::clone(&frozen), ids.clone(), set.clone());
        Some(std::thread::spawn(move || {
            for at in 5..ids.len() {
                let place = set[at].1 as usize;
                let image = unsafe { std::slice::from_raw_parts(frozen.claim(place).unwrap() as *const u8, PAGE_SIZE) };
                assert!(image.iter().all(|byte| *byte == ids[at] as u8), "page {}", ids[at]);
                if at % 16 == 0 {
                    std::thread::yield_now();
                }
                frozen.done(place);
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
    let again = pool.create(ids[22]).unwrap();
    pool.page_mut(again).fill(0xeb);
    let _ = pool.create(ids[23]).unwrap();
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
            changes.set_slot(&self.addresses[at], &sieve_slot(*slot), word);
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
    config.sieve_bytes = 1 << 20;
    config.sieve_heat = 2;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut town = Town::new(&mut rng, &[(4, 9_000), (60, 30), (300, 0)]);
    let mut changes = ChangeSet::new();
    for at in 0..town.addresses.len() {
        let slots: Vec<u64> = (0..town.spans[at]).collect();
        town.write(&mut rng, &mut changes, at, slots.as_slice());
    }
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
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
                                crate::Glance::Held(value) => {
                                    assert_eq!(value, town.accounts[at]);
                                    held[0].fetch_add(1, Ordering::Relaxed);
                                }
                                crate::Glance::Away => _ = away.fetch_add(1, Ordering::Relaxed),
                            }
                        } else {
                            match lens.slot(reader, &town.addresses[at], &sieve_slot(slot)) {
                                crate::Glance::Held(value) => {
                                    assert_eq!(value, town.word(at, slot), "account {} slot {}", at, slot);
                                    held[1].fetch_add(1, Ordering::Relaxed);
                                }
                                crate::Glance::Away => _ = away.fetch_add(1, Ordering::Relaxed),
                            }
                        }
                    }
                });
            }
            let _stop = Stop(&done);
            for _ in 0..1_500 {
                let (at, slot) = town.pick(&mut rng);
                if let Some(value) = store.poke_storage(&town.addresses[at], &sieve_slot(slot)).unwrap() {
                    assert_eq!(value, town.word(at, slot));
                    landed += 1;
                } else if town.word(at, slot).is_zero() {
                    store.missed_slot(&town.addresses[at]);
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
            assert_eq!(store.storage(&town.addresses[at], &sieve_slot(slot)).unwrap(), town.word(at, slot));
            assert_eq!(store.account(&town.addresses[at]).unwrap(), town.accounts[at]);
        }
        sift(&mut store, 64);
    }
    assert!(loans > 20 && landed > 1_000, "loans {} landed {}", loans, landed);
    assert!(held[0].load(Ordering::Relaxed) > 1_000 && held[1].load(Ordering::Relaxed) > 1_000 && away.load(Ordering::Relaxed) > 1_000);
    assert!(store.sieve_stats().answered > 0);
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
    let slot_keys = [keccak::keccak256_32(&sieve_slot(5)), keccak::keccak256_32(&sieve_slot(6)), keccak::keccak256_32(&sieve_slot(7))];
    for slot_key in slot_keys.iter() {
        store.prefetch_slot(&key, slot_key).unwrap();
    }
    let nobody = [0x99u8; 20];
    store.prefetch_account(&keccak::keccak256_20(&nobody)).unwrap();
    while store.prefetch_poll(true).unwrap() > 0 {}

    store.record_touches(true);
    let lens = store.lend().unwrap();
    assert!(store.lend().is_none());
    assert_eq!(lens.slot(3, &address, &sieve_slot(5)), crate::Glance::Held(town.word(0, 5)));
    assert_eq!(lens.slot(9, &address, &sieve_slot(6)), crate::Glance::Held(town.word(0, 6)));
    assert_eq!(lens.account(9, &address), crate::Glance::Held(town.accounts[0]));
    assert_eq!(lens.account(0, &nobody), crate::Glance::Held(None));
    assert_eq!(lens.slot(0, &nobody, &sieve_slot(5)), crate::Glance::Held(U256::ZERO));
    let cold = (8..4_000u64).filter(|slot| lens.slot(0, &address, &sieve_slot(*slot)) == crate::Glance::Away).count();
    assert!(cold > 3_000, "{}", cold);
    let mut touches = Vec::new();
    store.take_touches(&mut touches);
    for wanted in [(key, Some(slot_keys[0])), (key, Some(slot_keys[1])), (key, None)] {
        assert_eq!(touches.iter().filter(|touch| **touch == wanted).count(), 1);
    }
    assert_eq!(lens.slot(9, &address, &sieve_slot(7)), crate::Glance::Held(town.word(0, 7)));

    let mut next = ChangeSet::new();
    let fresh = U256::from_u64(77_777);
    next.set_slot(&address, &sieve_slot(5), fresh);
    assert_eq!(store.commit(&block_info(2), &mut next), Err(Error::Lent));
    assert_eq!(store.unwind(), Err(Error::Lent));
    assert_eq!(store.checkpoint(), Err(Error::Lent));
    assert_eq!(store.save_values(), Err(Error::Lent));
    assert_eq!(store.recall(), Err(Error::Lent));
    drop(lens);
    store.recall().unwrap();
    store.commit(&block_info(2), &mut next).unwrap();
    let before = store.stats();
    assert_eq!(store.storage(&address, &sieve_slot(5)).unwrap(), fresh);
    assert_eq!(store.storage(&address, &sieve_slot(6)).unwrap(), town.word(0, 6));
    assert_eq!(store.storage(&address, &sieve_slot(7)).unwrap(), town.word(0, 7));
    assert_eq!(store.account(&address).unwrap(), town.accounts[0]);
    let after = store.stats();
    assert_eq!((after.hot_slot_hits - before.hot_slot_hits, after.hot_account_hits - before.hot_account_hits), (3, 1));
    assert_eq!(after.page_hits, before.page_hits);

    let mut hashed = ChangeSet::new();
    hashed.set_slot_hashed(&key, &slot_keys[1], fresh);
    store.commit(&block_info(3), &mut hashed).unwrap();
    let lens = store.lend().unwrap();
    assert_eq!(lens.slot(0, &address, &sieve_slot(6)), crate::Glance::Held(fresh));
    drop(lens);
    store.recall().unwrap();
    store.unwind().unwrap();
    let mut other = ChangeSet::new();
    other.set_slot(&address, &sieve_slot(5), U256::from_u64(5));
    store.commit(&block_info(3), &mut other).unwrap();
    assert_eq!(store.storage(&address, &sieve_slot(5)).unwrap(), U256::from_u64(5));
    assert_eq!(store.storage(&address, &sieve_slot(6)).unwrap(), town.word(0, 6));
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_lent_pool_loads_into_spare_pages_and_stops_when_they_run_out() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x1e47);
    let config = small_config();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut town = Town::new(&mut rng, &[(1, 27_000)]);
    let mut changes = ChangeSet::new();
    let slots: Vec<u64> = (0..27_000).collect();
    town.write(&mut rng, &mut changes, 0, slots.as_slice());
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    let address = town.addresses[0];
    for slot in 0..2_000 {
        store.storage(&address, &sieve_slot(slot)).unwrap();
    }
    let lens = store.lend().unwrap();
    let evictions = store.stats().page_evictions;
    let mut refused = 0u32;
    let mut slot = 2_000u64;
    while refused == 0 {
        if store.poke_storage(&address, &sieve_slot(slot)).unwrap().is_none() && store.awaiting() == 0 {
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
    assert_eq!(store.poke_storage(&address, &sieve_slot(slot - 1)).unwrap(), None);
    assert!(store.awaiting() != 0);
    store.prefetch_poll(true).unwrap();
    assert_eq!(store.poke_storage(&address, &sieve_slot(slot - 1)).unwrap(), Some(town.word(0, slot - 1)));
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
    changes.set_slot(&[0x11u8; 20], &sieve_slot(1), grown(42));
    changes.set_account(&[0x22u8; 20], &AccountValue { nonce: 1, balance: U256::from_u64(500), code_hash: EMPTY_CODE_HASH, storage_root: EMPTY_STORAGE_ROOT });
    let mut slot = if block == first { 0 } else { 99 };
    while slot < 120 {
        changes.set_slot(&[0x22u8; 20], &sieve_slot(slot), grown(1000 + slot));
        slot += 7;
    }
    changes
}

fn snapshot_reads_are_exact(background: bool) {
    use crate::snapshot::Glance;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    config.checkpoint_background = background;
    config.checkpoint_blocks = 2;
    config.checkpoint_pace.bytes_per_second = 4 << 20;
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
            let mut guard = hook_shared.write().unwrap();
            assert_eq!(guard.lsn, lsn);
            *guard = Arc::new(guard.settle());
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
                match reader.account(&state, &[0x11u8; 20]).unwrap() {
                    Glance::Ready(Some(account)) => {
                        assert_eq!(account.balance, U256::from_u64(1000 + block));
                        assert!(reader.code(&account.code_hash, &mut code).unwrap());
                        assert_eq!(code[1], block as u8);
                    }
                    Glance::Ready(None) => panic!("account vanished"),
                    Glance::Superseded => continue,
                }
                match reader.slot(&state, &[0x11u8; 20], &sieve_slot(1)).unwrap() {
                    Glance::Ready(value) => assert_eq!(value, U256::from_u64(42 + block)),
                    Glance::Superseded => continue,
                }
                match reader.slot(&state, &[0x22u8; 20], &sieve_slot(0)).unwrap() {
                    Glance::Ready(value) => assert_eq!(value, U256::from_u64(1001)),
                    Glance::Superseded => continue,
                }
                match reader.slot(&state, &[0x22u8; 20], &sieve_slot(if block == 1 { 98 } else { 99 })).unwrap() {
                    Glance::Ready(value) => assert_eq!(value, U256::from_u64(if block == 1 { 1099 } else { 1099 + block })),
                    Glance::Superseded => continue,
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
    assert_eq!(reader.slot(&last, &[0x11u8; 20], &sieve_slot(1)).unwrap(), Glance::Ready(U256::from_u64(102)));
    assert_eq!(reader.slot(&last, &[0x33u8; 20], &sieve_slot(1)).unwrap(), Glance::Ready(U256::ZERO));
    drop(reader);
    drop(store);
    remove_files(top_prefix.as_slice());
    remove_files(base_prefix.as_slice());
}

#[test]
fn snapshot_reads_match_their_checkpoint_while_background_checkpoints_overwrite_pages() {
    snapshot_reads_are_exact(true);
}

#[test]
fn snapshot_reads_match_their_checkpoint_while_foreground_checkpoints_overwrite_pages() {
    snapshot_reads_are_exact(false);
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
    assert_eq!(store.unwindable_blocks(), 1);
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
                let slot = sieve_slot(rng.below(span));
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
    config.pool_pages = 1024;
    config.ring_entries = 256;
    let mut store = Store::create(&path, config).unwrap();
    store.share_strides(4, 16);
    let mut rng = Rng(0xf37c);
    let address = |index: usize| -> [u8; 20] {
        let mut address = [0x3au8; 20];
        address[0..8].copy_from_slice(&(index as u64).to_le_bytes());
        address
    };
    let slot = sieve_slot(3);
    let mut held = vec![U256::ZERO; 24_000];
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
        for index in (round * 7..held.len()).step_by(120) {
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

#[test]
fn slots_and_accounts_written_by_four_threads_pass_the_filters() {
    let path = fresh_prefix();
    let mut rng = Rng(0x51e7);
    let mut config = small_config();
    config.pool_pages = 4096;
    config.hot_account_sets = 1;
    config.hot_slot_sets = 1;
    config.sieve_bytes = 1 << 20;
    config.sieve_heat = 1;
    let mut store = Store::create(&path, config).unwrap();
    store.share_strides(4, 8);
    let holder = |index: u64| {
        let mut address = [0x42u8; 20];
        address[..8].copy_from_slice(&index.to_be_bytes());
        address
    };
    let (wide, mut slots, mut accounts) = (holder(0), BTreeSet::new(), 0u64);
    let mut changes = ChangeSet::new();
    for round in 0..40u64 {
        changes.clear();
        for index in accounts..accounts + 150 {
            changes.set_account(&holder(index), &random_account(&mut rng, false));
        }
        accounts += 150;
        for _ in 0..if round == 0 { 2000 } else { 150 } {
            let slot = rng.below(1 << 20) * 2;
            changes.set_slot(&wide, &sieve_slot(slot), U256::ONE);
            slots.insert(slot);
        }
        let end = stride_after(&store, 3);
        store.commit_stride(&end, &mut changes).unwrap();
        for slot in slots.iter() {
            assert_eq!(store.storage(&wide, &sieve_slot(*slot)).unwrap(), U256::ONE);
        }
        for index in 0..accounts {
            assert!(store.account(&holder(index)).unwrap().is_some());
        }
        let before = store.sieve_stats().answered;
        for absent in 0..200u64 {
            assert_eq!(store.storage(&wide, &sieve_slot(absent * 2 + 1)).unwrap(), U256::ZERO);
            assert_eq!(store.poke_account(&holder((round << 40) + (1 << 32) + absent)).unwrap().unwrap_or(None), None);
        }
        assert!(round < 30 || store.sieve_stats().answered - before > 300, "{} {:?}", round, store.sieve_stats());
        if round == 2 {
            store.checkpoint().unwrap();
            drop(store);
            store = Store::open(&path, config).unwrap();
            store.share_strides(4, 8);
            for absent in 0..8u64 {
                poke_absent_slot(&mut store, &wide, &sieve_slot(absent * 2 + 1));
                poke_absent_account(&mut store, &holder((1 << 41) + absent));
            }
            store.prefetch_poll(true).unwrap();
        }
        sift(&mut store, 1 + rng.below(4));
    }
    assert!(store.sieve_stats().built >= 2, "{:?}", store.sieve_stats());
    drop(store);
    remove_files(&path);
}

#[test]
fn a_filter_sown_while_its_extent_widens_holds_what_was_written_meanwhile() {
    let mut rng = Rng(0x71de);
    let mut config = small_config();
    config.pool_pages = 512;
    config.hot_account_sets = 1;
    config.hot_slot_sets = 1;
    config.sieve_bytes = 1 << 20;
    config.sieve_heat = 1;
    let holder = |index: u64| {
        let mut address = [0x43u8; 20];
        address[..8].copy_from_slice(&index.to_be_bytes());
        address
    };
    for hands in [1usize, 4] {
        let path = fresh_prefix();
        let mut store = Store::create(&path, config).unwrap();
        store.share_strides(hands, 8);
        let (wide, mut slots, mut accounts) = (holder(0), BTreeMap::new(), 0u64);
        let mut changes = ChangeSet::new();
        for round in 0..100u64 {
            changes.clear();
            let (more, wider) = if round < 20 { (400, 300) } else { (1 + rng.below(160), 1 + rng.below(160)) };
            for index in accounts..accounts + more {
                changes.set_account(&holder(index), &random_account(&mut rng, false));
            }
            accounts += more;
            for _ in 0..wider {
                let (slot, value) = (rng.below(1 << 30) * 2, U256([1 + rng.next(), rng.next(), rng.next(), rng.next()]));
                changes.set_slot(&wide, &sieve_slot(slot), value);
                slots.insert(slot, value);
            }
            let built = store.sieve_stats().built;
            store.commit_stride(&stride_after(&store, 2), &mut changes).unwrap();
            store.checkpoint().unwrap();
            for absent in 0..40u64 {
                poke_absent_slot(&mut store, &wide, &sieve_slot(rng.below(1 << 30) * 2 + 1));
                poke_absent_account(&mut store, &holder((1 << 33) + absent));
                store.prefetch_poll(true).unwrap();
            }
            if store.sieve_stats().built == built && round != 99 {
                continue;
            }
            for (slot, value) in slots.iter() {
                assert_eq!(store.storage(&wide, &sieve_slot(*slot)).unwrap(), *value, "slot {} in round {}", slot, round);
            }
            for index in 0..accounts {
                assert!(store.account(&holder(index)).unwrap().is_some(), "account {} in round {}", index, round);
            }
        }
        let stats = store.sieve_stats();
        assert!(stats.filters == 2 && stats.pages == 0, "{:?}", stats);
        for absent in 0..500u64 {
            assert_eq!(store.storage(&wide, &sieve_slot(absent * 2 + 1)).unwrap(), U256::ZERO);
            assert_eq!(store.poke_account(&holder((1 << 32) + absent)).unwrap().unwrap_or(None), None);
        }
        assert!(store.sieve_stats().answered - stats.answered > 900, "{:?}", store.sieve_stats());
        drop(store);
        remove_files(&path);
    }
}

fn strides_by_four(seed: u64) {
    let mut rng = Rng(0x57a1 + seed);
    let (alone, by_four) = (fresh_prefix(), fresh_prefix());
    let mut config = small_config();
    config.pool_pages = 224;
    config.account_bits = 4;
    config.small_bits = 3;
    config.sieve_bytes = 1 << 18;
    config.sieve_heat = 1;
    let mut stores = [Store::create(&alone, config).unwrap(), Store::create(&by_four, config).unwrap()];
    stores[0].record_relaid(true);
    stores[1].record_relaid(true);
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
        assert_eq!(stores[0].weights(), stores[1].weights());
        let [one, four] = [0, 1].map(|at: usize| {
            let (mut keys, segments) = stores[at].take_relaid();
            keys.sort_unstable();
            (keys, segments)
        });
        assert_eq!(one, four);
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
                stores[1].take_relaid();
                stores[1].record_relaid(true);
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
    config.checkpoint_background = true;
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
    assert_eq!(store.checkpoint_lsn(), lsn);
    assert_eq!(store.storage(&address, &ZERO).unwrap(), U256::ONE);
    drop(store);
    remove_files(&path);
}

#[test]
fn backfill_sieve_tracks_writes_across_overlay_checkpoints_and_discards_a_wiped_extent() {
    let base = fresh_prefix();
    let top = fresh_prefix();
    let mut config = small_config();
    config.pool_pages = 1024;
    config.hot_slot_sets = 1;
    config.sieve_bytes = 1 << 20;
    config.sieve_heat = 1;
    let address = [0x11u8; 20];
    let mut rng = Rng(191);
    let mut model = BTreeMap::new();
    let mut store = Store::create(&base, config).unwrap();
    let first: Vec<_> = (0..1000u64).map(|i| (i * 3, (1 << 50) + i)).collect();
    sieve_commit(&mut store, 1, &address, &mut rng, &first, &mut model);
    let more: Vec<_> = (0..980u64).map(|i| (i * 3 + 1, (1 << 51) + i)).collect();
    sieve_commit(&mut store, 2, &address, &mut rng, &more, &mut model);
    drop(store);
    for wipe in [false, true] {
        let mut model = model.clone();
        let mut store = Store::open_overlay(&base, &top, config).unwrap();
        let mut probe = 2u64;
        while !poke_absent_slot(&mut store, &address, &sieve_slot(probe)) {
            probe += 3;
            assert!(probe < 10000);
        }
        store.prefetch_poll(true).unwrap();
        let mut dirty = ChangeSet::new();
        dirty.set_slot(&address, &sieve_slot(6001), U256::ONE);
        model.insert(6001, 1);
        store.commit(&block_info(3), &mut dirty).unwrap();
        store.sieve_step(1 << 20).unwrap();
        assert_eq!(store.sieve_stats().built, 0);
        if wipe {
            let erase: Vec<_> = model.keys().map(|i| (*i, 0)).collect();
            sieve_commit(&mut store, 4, &address, &mut rng, &erase, &mut model);
            let reborn: Vec<_> = (0..800u64).map(|i| (6000 + i, i + 1)).collect();
            sieve_commit(&mut store, 5, &address, &mut rng, &reborn, &mut model);
        } else {
            let fresh: Vec<_> = (0..64u64).map(|i| (i * 3 + 2, 3000 + i)).collect();
            sieve_commit(&mut store, 4, &address, &mut rng, &fresh, &mut model);
        }
        for _ in 0..5000 {
            store.sieve_step(1 << 20).unwrap();
            if store.sieve_stats().pages > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let stats = store.sieve_stats();
        assert!(stats.pages > 0);
        if wipe {
            assert_eq!(stats.filters, 0);
        } else {
            assert_eq!(stats.filters, 1);
            assert!(stats.pages >= 32);
        }
        sieve_check(&mut store, &address, &model, 7000);
        if !wipe {
            assert!(store.sieve_stats().answered > 1000);
        }
        drop(store);
        remove_files(&top);
    }
    remove_files(&base);
}

#[test]
fn a_scan_read_late_holds_every_slot_of_extents_that_grew_meanwhile() {
    let mut rng = Rng(0x5ca7);
    let mut config = small_config();
    config.pool_pages = 2048;
    config.hot_slot_sets = 1;
    config.hot_account_sets = 1;
    config.sieve_bytes = 1 << 22;
    config.sieve_heat = 1;
    let holders: Vec<[u8; 20]> = (0..6u8).map(|tag| [0x60 + tag; 20]).collect();
    let mut late = [0u64; 3];
    for round in 0..24u64 {
        let path = fresh_prefix();
        let mut store = Store::create(&path, config).unwrap();
        let mut models: Vec<BTreeMap<u64, U256>> = vec![BTreeMap::new(); holders.len()];
        let mut write = |store: &mut Store, rng: &mut Rng, models: &mut [BTreeMap<u64, U256>], count: u64, dropped: u64| {
            let mut changes = ChangeSet::new();
            for (at, holder) in holders.iter().enumerate() {
                changes.set_account(holder, &random_account(rng, false));
                for _ in 0..(count >> at) + 1 {
                    let (slot, value) = (rng.below(1 << 30) * 2, U256([1 + rng.next(), rng.next(), rng.next(), rng.next()]));
                    changes.set_slot(holder, &sieve_slot(slot), value);
                    models[at].insert(slot, value);
                }
                let gone: Vec<u64> = models[at].keys().take((dropped >> at) as usize).copied().collect();
                for slot in gone {
                    changes.set_slot(holder, &sieve_slot(slot), U256::ZERO);
                    models[at].remove(&slot);
                }
            }
            let number = store.head().number + 1;
            store.commit(&block_info(number), &mut changes).unwrap();
        };
        write(&mut store, &mut rng, &mut models, 3000 + 700 * (round % 8), 0);
        store.checkpoint().unwrap();
        for _ in 0..round % 3 * 60 {
            write(&mut store, &mut rng, &mut models, 60, 0);
            if !store.extent_hashed(&keccak::keccak256_20(&holders[0])).unwrap().unwrap().0.settled() {
                break;
            }
        }
        for holder in holders.iter() {
            store.missed_slot(holder);
        }
        let pages = if round % 3 == 0 { 1 << 20 } else { 1 + rng.below(60) };
        let scans = store.sieve_plan(pages).unwrap();
        assert!(!scans.is_empty() && (scans.len() >= 4 || round % 3 != 0));
        let front = store.extent_hashed(&keccak::keccak256_20(&holders[0])).unwrap().unwrap().0;
        for turn in 0..round % 5 * 4 {
            write(&mut store, &mut rng, &mut models, 60 << (round % 6), if round % 2 == 0 { 40 } else { 0 });
            if turn % 2 == 0 {
                store.checkpoint().unwrap();
            }
        }
        let after = store.extent_hashed(&keccak::keccak256_20(&holders[0])).unwrap().unwrap().0;
        late[0] += (!front.settled()) as u64;
        late[1] += (after.size != front.size) as u64;
        let scans = crate::sieve::scan_all(scans, &AtomicBool::new(false)).unwrap();
        late[2] += scans.iter().map(|scan| scan.again.len() as u64).sum::<u64>();
        assert!(store.sieve_settle(scans).unwrap() > 0);
        assert!(store.sieve_stats().filters >= 3 || round % 3 != 0, "{:?}", store.sieve_stats());
        write(&mut store, &mut rng, &mut models, 50, 0);
        for turn in 0..40 {
            if sift(&mut store, pages) == 0 {
                break;
            }
            if turn % 4 == 0 {
                write(&mut store, &mut rng, &mut models, 60, 20);
            }
        }
        for (holder, model) in holders.iter().zip(models.iter()) {
            for (slot, value) in model.iter() {
                assert_eq!(store.storage(holder, &sieve_slot(*slot)).unwrap(), *value, "slot {} in round {}", slot, round);
            }
        }
        loop {
            let scans = store.sieve_plan(1 << 20).unwrap();
            if scans.is_empty() {
                break;
            }
            let scans = crate::sieve::scan_all(scans, &AtomicBool::new(false)).unwrap();
            store.sieve_settle(scans).unwrap();
        }
        let before = store.sieve_stats().answered;
        for absent in 0..500u64 {
            assert_eq!(store.storage(&holders[0], &sieve_slot(absent * 2 + 1)).unwrap(), U256::ZERO);
        }
        assert!(store.sieve_stats().answered - before > 450, "{:?}", store.sieve_stats());
        drop(store);
        remove_files(&path);
    }
    assert!(late[0] >= 3 && late[1] >= 3 && late[2] >= 20, "{:?}", late);
}

#[test]
fn a_scan_that_was_stopped_or_whose_extent_was_laid_anew_leaves_no_filter() {
    let mut rng = Rng(0x5ca8);
    let mut config = small_config();
    config.pool_pages = 4096;
    config.hot_slot_sets = 1;
    config.sieve_bytes = 2400;
    config.sieve_heat = 1;
    let address = [0x71u8; 20];
    for stopped in [false, true] {
        let path = fresh_prefix();
        let mut model = BTreeMap::new();
        let mut store = Store::create(&path, config).unwrap();
        let first: Vec<(u64, u64)> = (0..900u64).map(|slot| (slot * 2, slot + 1)).collect();
        sieve_commit(&mut store, 1, &address, &mut rng, &first, &mut model);
        store.missed_slot(&address);
        let scans = store.sieve_plan(1 << 20).unwrap();
        assert_eq!(scans.len(), 1);
        if !stopped {
            let rebuilds = store.stats().rebuilds;
            let more: Vec<(u64, u64)> = (1000..2400u64).map(|slot| (slot * 2, slot + 1)).collect();
            sieve_commit(&mut store, 2, &address, &mut rng, &more, &mut model);
            assert!(store.stats().rebuilds > rebuilds);
        }
        let scans = crate::sieve::scan_all(scans, &AtomicBool::new(stopped)).unwrap();
        store.sieve_settle(scans).unwrap();
        assert_eq!(store.sieve_stats().filters, 0);
        sieve_check(&mut store, &address, &model, 12_000);
        drop(store);
        remove_files(&path);
    }
}

#[test]
fn a_scan_begun_before_its_extent_was_laid_anew_does_not_go_on_beside_the_next_one() {
    let mut rng = Rng(0x5ca9);
    let mut config = small_config();
    config.pool_pages = 4096;
    config.hot_slot_sets = 1;
    config.sieve_bytes = 1 << 20;
    config.sieve_heat = 1;
    let address = [0x72u8; 20];
    let path = fresh_prefix();
    let mut model = BTreeMap::new();
    let mut store = Store::create(&path, config).unwrap();
    let first: Vec<(u64, u64)> = (0..900u64).map(|slot| (slot * 2, slot + 1)).collect();
    sieve_commit(&mut store, 1, &address, &mut rng, &first, &mut model);
    store.missed_slot(&address);
    let scans = store.sieve_plan(3).unwrap();
    let scans = crate::sieve::scan_all(scans, &AtomicBool::new(false)).unwrap();
    assert!(scans.len() == 1 && !scans[0].covered());
    store.sieve_settle(scans).unwrap();
    let rebuilds = store.stats().rebuilds;
    let more: Vec<(u64, u64)> = (1000..2400u64).map(|slot| (slot * 2, slot + 1)).collect();
    store.sieve.budget = 1;
    sieve_commit(&mut store, 2, &address, &mut rng, &more, &mut model);
    store.sieve.budget = config.sieve_bytes;
    assert!(store.stats().rebuilds > rebuilds);
    let scans = store.sieve_plan(1 << 20).unwrap();
    assert_eq!(scans.len(), 1);
    let scans = crate::sieve::scan_all(scans, &AtomicBool::new(false)).unwrap();
    store.sieve_settle(scans).unwrap();
    while sift(&mut store, 1 << 20) > 0 {}
    assert_eq!(store.sieve_stats().filters, 1);
    sieve_check(&mut store, &address, &model, 12_000);
    drop(store);
    remove_files(&path);
}

#[test]
fn whole_keys_and_words_read_like_their_bytes() {
    let mut rng = Rng(0x3a9e_0001);
    for skip in 0..4usize {
        let size = if skip == 0 { rng.below(15) as u8 } else { (15 + 8 * (8 * skip - 1) + rng.below(8) as usize) as u8 };
        assert_eq!(crate::segment::skip(size), skip);
        let bucket = rng.below(crate::segment::pages(size));
        let head = if skip == 0 { 0 } else { crate::segment::first_head(size, bucket).unwrap() };
        let mut bytes = vec![0u8; PAGE_SIZE];
        page::init(&mut bytes, page::KIND_SLOT, skip, 9);
        for length in 0..33usize {
            let suffix = rng.bytes32();
            let mut value = rng.bytes32();
            value[0] = if length % 7 == 6 { 0 } else { value[0] | 1 };
            assert!(page::insert(&mut bytes, length, &suffix[skip..], &value[..length]));
        }
        for index in 0..page::count(&bytes) {
            assert_eq!(page::whole_key(&bytes, index, head).unwrap(), crate::segment::full_key(size, bucket, page::key_at(&bytes, index)).unwrap());
            let value = page::value_at(&bytes, index);
            assert_eq!(page::word_at(&bytes, index), crate::codec::decode_word(value));
            assert_eq!(page::word_at(&bytes, index).is_none(), value.first() == Some(&0));
        }
        let suffix = rng.bytes32();
        assert!(page::insert(&mut bytes, 33, &suffix[skip..], &[1; 33]));
        assert_eq!(page::word_at(&bytes, 33), None);
    }
}

struct Wide {
    holder: [u8; 32],
    value: AccountValue,
    slots: BTreeMap<[u8; 32], U256>,
    accounts: BTreeMap<[u8; 32], AccountValue>,
    lone: BTreeMap<[u8; 32], ([u8; 32], U256)>,
    in_place: u32,
    moved: u32,
    shrunk: u32,
    global: u32,
    fronts: BTreeSet<(u64, u64)>,
}

fn widening_config() -> Config {
    let mut config = small_config();
    config.pool_pages = 256;
    config.hot_account_sets = 1;
    config.hot_slot_sets = 1;
    config
}

fn wide_new(rng: &mut Rng) -> Wide {
    Wide {
        holder: rng.bytes32(),
        value: random_account(rng, true),
        slots: BTreeMap::new(),
        accounts: BTreeMap::new(),
        lone: BTreeMap::new(),
        in_place: 0,
        moved: 0,
        shrunk: 0,
        global: 0,
        fronts: BTreeSet::new(),
    }
}

fn wide_block(wide: &mut Wide, rng: &mut Rng, changes: &mut ChangeSet, adds: u64, drops: u64) {
    changes.clear();
    changes.set_account_hashed(&wide.holder, &wide.value);
    for _ in 0..adds {
        let slot = rng.bytes32();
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
            let key = rng.bytes32();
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
    match store.extent_hashed(&wide.holder).unwrap() {
        Some((extent, bytes)) if extent.settled() => {
            let pages = extent.buckets();
            assert!(bytes <= crate::store::grow_bytes(pages), "{} bytes in {} pages", bytes, pages);
            assert!(pages == 1 || bytes >= 1024 * pages, "{} bytes in {} pages", bytes, pages);
        }
        Some((extent, _)) => {
            wide.fronts.insert((extent.base, extent.front));
            if extent.from_base == extent.base {
                wide.in_place += 1;
            } else if crate::segment::pages(extent.from_size) < extent.buckets() {
                wide.moved += 1;
            } else {
                wide.shrunk += 1;
            }
        }
        None => assert!(wide.slots.len() < 40),
    }
    let (accounts, small) = store.global_segments();
    wide.global += (!accounts.settled()) as u32 + (!small.settled()) as u32;
}

fn wide_read(store: &mut Store, wide: &Wide, rng: &mut Rng) {
    for (slot, word) in wide.slots.iter() {
        assert_eq!(store.storage_hashed(&wide.holder, slot).unwrap(), *word);
    }
    for _ in 0..40 {
        let absent = rng.bytes32();
        assert_eq!(store.storage_hashed(&wide.holder, &absent).unwrap(), wide.slots.get(&absent).copied().unwrap_or(U256::ZERO));
    }
    let wanted: Vec<([u8; 32], U256)> = wide.slots.iter().map(|entry| (*entry.0, *entry.1)).collect();
    let mut seen: Vec<([u8; 32], U256)> = Vec::new();
    store
        .scan_storage(&wide.holder, &ZERO, None, |slot, value| {
            seen.push((*slot, value));
            true
        })
        .unwrap();
    assert!(seen == wanted);
    assert!(read_slots(store, &wide.holder, &ZERO, None).0 == wanted);
    let low = rng.bytes32();
    let high = rng.bytes32();
    let (low, high) = if low <= high { (low, high) } else { (high, low) };
    let ranged: Vec<([u8; 32], U256)> = wide.slots.range(low..high).map(|entry| (*entry.0, *entry.1)).collect();
    seen.clear();
    store
        .scan_storage(&wide.holder, &low, Some(&high), |slot, value| {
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
        .scan_accounts(&ZERO, None, |key, value| {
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
    let mut got = vec![U256::ZERO; pairs.len()];
    store.get_slots(pairs.as_slice(), got.as_mut_slice()).unwrap();
    assert!(got == words);
    let keys: Vec<[u8; 32]> = wide.accounts.keys().copied().collect();
    let mut out: Vec<Option<AccountValue>> = vec![None; keys.len()];
    store.get_accounts(keys.as_slice(), out.as_mut_slice()).unwrap();
    assert!(out.iter().zip(wide.accounts.values()).all(|(got, value)| *got == Some(*value)));
}

fn wide_asked(store: &mut Store, wide: &Wide) {
    let Some((extent, _)) = store.extent_hashed(&wide.holder).unwrap() else { return };
    let sample: Vec<([u8; 32], U256)> = wide.slots.iter().step_by(wide.slots.len() / 60 + 1).map(|entry| (*entry.0, *entry.1)).collect();
    let mut changes = ChangeSet::new();
    changes.set_account_hashed(&wide.holder, &wide.value);
    for (slot, word) in sample.iter() {
        let _ = store.load_page(extent.base + extent.bucket(slot));
        changes.set_slot_hashed(&wide.holder, slot, *word);
    }
    store.prefetch_changes(&mut changes).unwrap();
    while store.prefetch_poll(true).unwrap() > 0 {}
    let locator = match store.reader().account(&wide.holder) {
        Ok(Some((_, locator))) => locator,
        _ => panic!("the account was asked for and is away"),
    };
    for (slot, word) in sample.iter() {
        assert!(matches!(store.reader().slot(&locator, &wide.holder, slot), Ok(found) if found == *word));
    }
}

fn wide_snapshot(store: &mut Store, wide: &Wide) {
    let (reader, state) = store.snapshot().unwrap();
    for (slot, word) in wide.slots.iter().step_by(3) {
        assert_eq!(reader.slot_hashed(&state, &wide.holder, slot).unwrap(), crate::snapshot::Glance::Ready(*word));
    }
    let wanted: Vec<([u8; 32], U256)> = wide.slots.iter().map(|entry| (*entry.0, *entry.1)).collect();
    let middle = [0x80u8; 32];
    let parts = reader.slots_between(&state, &wide.holder, &[(ZERO, Some(middle)), (middle, None)], 1 << 30).unwrap();
    match parts {
        crate::snapshot::Glance::Ready(parts) => assert!(parts.concat() == wanted),
        crate::snapshot::Glance::Superseded => panic!("a settled checkpoint was superseded"),
    }
    let every: Vec<([u8; 32], AccountValue)> = wide.accounts.iter().map(|entry| (*entry.0, *entry.1)).collect();
    assert!(reader.accounts_between(&state, &ZERO, None, 1 << 30).unwrap() == crate::snapshot::Glance::Ready(every));
    for (key, (slot, word)) in wide.lone.iter().step_by(5) {
        assert_eq!(reader.slot_hashed(&state, key, slot).unwrap(), crate::snapshot::Glance::Ready(*word));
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

fn widening(seed: u64, strides: bool) {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(seed);
    let config = widening_config();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    if strides {
        store.share_strides(4, 8);
    }
    let mut wide = wide_new(&mut rng);
    let mut changes = ChangeSet::new();
    for block in 0..640u64 {
        let adds = wide_adds(&mut rng, block == 0);
        wide_block(&mut wide, &mut rng, &mut changes, adds, 0);
        wide_commit(&mut store, &mut changes, strides, &mut rng);
        wide_note(&mut store, &mut wide);
        wide_read(&mut store, &wide, &mut rng);
        if block % 11 == 10 {
            store.checkpoint().unwrap();
            wide_snapshot(&mut store, &wide);
        }
        if block % 53 == 52 || (block % 5 == 0 && store.extent_hashed(&wide.holder).unwrap().is_some_and(|(extent, _)| !extent.settled() && extent.front * 2 > extent.buckets() / 2 && extent.front * 2 < extent.buckets() * 3 / 2 && extent.buckets() > 12)) {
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
    assert!(wide.slots.len() > 1500);
    assert!(wide.in_place >= 20 && wide.moved >= 5 && wide.global >= 10 && wide.fronts.len() >= 40, "{} {} {} {}", wide.in_place, wide.moved, wide.global, wide.fronts.len());
    while wide.slots.len() > 0 {
        wide_block(&mut wide, &mut rng, &mut changes, 0, 30);
        wide_commit(&mut store, &mut changes, strides, &mut rng);
        wide_note(&mut store, &mut wide);
        wide_read(&mut store, &wide, &mut rng);
        if wide.slots.len() % 7 == 0 {
            store.checkpoint().unwrap();
            wide_snapshot(&mut store, &wide);
        }
    }
    assert!(wide.shrunk >= 3, "{}", wide.shrunk);
    assert!(store.extent_hashed(&wide.holder).unwrap().is_none());
    store.checkpoint().unwrap();
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    wide_read(&mut store, &wide, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn every_key_is_read_while_a_front_moves() {
    widening(0x57e9, false);
}

#[test]
fn every_key_is_read_while_four_threads_write_beside_a_moving_front() {
    widening(0x57ea, true);
}

#[test]
fn a_checkpoint_cut_at_any_stage_while_fronts_move_loses_no_key() {
    for fault in [FAULT_PAGES, FAULT_UNSYNCED, FAULT_RECORD, FAULT_STALE, FAULT_COMMITTED] {
        let prefix = fresh_prefix();
        remove_files(prefix.as_slice());
        let mut rng = Rng(0xc07 + fault as u64);
        let config = widening_config();
        let mut store = Store::create(prefix.as_slice(), config).unwrap();
        let mut wide = wide_new(&mut rng);
        let mut changes = ChangeSet::new();
        let (mut beside, mut apart) = (0u32, 0u32);
        let mut block = 0u64;
        while beside < 6 || apart < 2 {
            assert!(block < 4000);
            let adds = wide_adds(&mut rng, block == 0);
            wide_block(&mut wide, &mut rng, &mut changes, adds, 0);
            wide_commit(&mut store, &mut changes, false, &mut rng);
            block += 1;
            let moving = match store.extent_hashed(&wide.holder).unwrap() {
                Some((extent, _)) if !extent.settled() => Some(extent.from_base == extent.base),
                _ => None,
            };
            if block % 9 == 0 && moving.is_none() {
                store.checkpoint().unwrap();
            }
            match moving {
                Some(true) if rng.below(4) == 0 => beside += 1,
                Some(false) => apart += 1,
                _ => continue,
            }
            assert_eq!(store.checkpoint_interrupted(fault), Err(Error::Injected));
            drop(store);
            store = Store::open(prefix.as_slice(), config).unwrap();
            assert_eq!(store.head().number, block);
            wide_read(&mut store, &wide, &mut rng);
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
fn an_overlay_goes_on_with_the_fronts_of_its_base_and_leaves_the_base_alone() {
    let base = fresh_prefix();
    let top = fresh_prefix();
    remove_files(base.as_slice());
    remove_files(top.as_slice());
    let mut rng = Rng(0x0b1a);
    let config = widening_config();
    let mut store = Store::create(base.as_slice(), config).unwrap();
    let mut wide = wide_new(&mut rng);
    let mut changes = ChangeSet::new();
    let mut block = 0u64;
    loop {
        assert!(block < 2000);
        let adds = wide_adds(&mut rng, block == 0);
        wide_block(&mut wide, &mut rng, &mut changes, adds, 0);
        wide_commit(&mut store, &mut changes, false, &mut rng);
        block += 1;
        let (accounts, small) = store.global_segments();
        let extent = store.extent_hashed(&wide.holder).unwrap();
        if block > 200 && extent.is_some_and(|(extent, _)| !extent.settled() && extent.from_base == extent.base) && (!accounts.settled() || !small.settled()) {
            break;
        }
    }
    store.checkpoint().unwrap();
    drop(store);
    let pages = crate::io::path(base.as_slice(), b".pages");
    let before = std::fs::read(std::str::from_utf8(&pages[0..pages.len() - 1]).unwrap()).unwrap();
    let mut store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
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
            drop(store);
            store = Store::open_overlay(base.as_slice(), top.as_slice(), config).unwrap();
            wide_asked(&mut store, &wide);
            wide_batch(&mut store, &wide);
            wide_read(&mut store, &wide, &mut rng);
        }
    }
    assert!(wide.in_place >= 10 && wide.moved >= 3 && wide.global >= 5, "{} {} {}", wide.in_place, wide.moved, wide.global);
    drop(store);
    let after = std::fs::read(std::str::from_utf8(&pages[0..pages.len() - 1]).unwrap()).unwrap();
    assert!(before == after);
    remove_files(base.as_slice());
    remove_files(top.as_slice());
}

fn full_word(rng: &mut Rng) -> U256 {
    U256([rng.next(), rng.next(), rng.next(), rng.next() | 1 << 63])
}

fn weighed(store: &mut Store, wide: &Wide) -> (u64, bool) {
    let (extent, bytes) = store.extent_hashed(&wide.holder).unwrap().unwrap();
    let mut weight = 0u64;
    for slot in wide.slots.keys() {
        weight += 68 - crate::segment::skip(extent.home(slot).unwrap().1) as u64;
    }
    assert_eq!(bytes, weight);
    (extent.buckets(), !extent.settled() && extent.skip() != extent.older().skip())
}

#[test]
fn a_front_between_sizes_that_skip_different_bytes_keeps_every_key_and_the_weight() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x5c1b);
    let mut config = widening_config();
    config.pool_pages = 4096;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut wide = wide_new(&mut rng);
    wide.accounts.insert(wide.holder, wide.value);
    let mut changes = ChangeSet::new();
    let (mut mixed_up, mut mixed_down, mut most) = (0u32, 0u32, 0u64);
    for block in 0..34u64 {
        changes.clear();
        changes.set_account_hashed(&wide.holder, &wide.value);
        for _ in 0..if block == 0 { 80_000 } else { 700 } {
            let slot = rng.bytes32();
            let word = full_word(&mut rng);
            changes.set_slot_hashed(&wide.holder, &slot, word);
            wide.slots.insert(slot, word);
        }
        store.commit(&block_info(block + 1), &mut changes).unwrap();
        let (pages, mixed) = weighed(&mut store, &wide);
        most = most.max(pages);
        mixed_up += mixed as u32;
        wide_read(&mut store, &wide, &mut rng);
        if mixed && mixed_up % 3 == 1 {
            store.checkpoint().unwrap();
            wide_snapshot(&mut store, &wide);
            drop(store);
            store = Store::open(prefix.as_slice(), config).unwrap();
            wide_batch(&mut store, &wide);
            weighed(&mut store, &wide);
        }
    }
    assert!(most >= 2304 && mixed_up >= 3, "{} pages, {} blocks with two skips", most, mixed_up);
    let mut block = 34u64;
    while wide.slots.len() > 20_000 {
        changes.clear();
        changes.set_account_hashed(&wide.holder, &wide.value);
        let doomed: Vec<[u8; 32]> = wide.slots.keys().step_by(1 + rng.below(5) as usize).take(4000).copied().collect();
        for slot in doomed.iter() {
            changes.set_slot_hashed(&wide.holder, slot, U256::ZERO);
            wide.slots.remove(slot);
        }
        block += 1;
        store.commit(&block_info(block), &mut changes).unwrap();
        let (_, mixed) = weighed(&mut store, &wide);
        mixed_down += mixed as u32;
        wide_read(&mut store, &wide, &mut rng);
        if mixed && mixed_down == 1 {
            drop(store);
            store = Store::open(prefix.as_slice(), config).unwrap();
            weighed(&mut store, &wide);
            wide_read(&mut store, &wide, &mut rng);
        }
    }
    assert!(mixed_down >= 1);
    let (pages, _) = weighed(&mut store, &wide);
    assert!(pages < 2048);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn an_extent_given_up_while_its_front_moves_returns_every_page() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut rng = Rng(0x1eaf);
    let config = widening_config();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut wide = wide_new(&mut rng);
    wide.accounts.insert(wide.holder, wide.value);
    let mut changes = ChangeSet::new();
    changes.set_account_hashed(&wide.holder, &wide.value);
    store.commit(&block_info(1), &mut changes).unwrap();
    store.checkpoint().unwrap();
    let empty = store.allocated_pages().unwrap();
    let (mut beside, mut apart, mut chained) = (0u32, 0u32, 0u32);
    for round in 0..12u64 {
        changes.clear();
        changes.set_account_hashed(&wide.holder, &wide.value);
        for cluster in 0..32u8 {
            for _ in 0..70 {
                let mut slot = rng.bytes32();
                slot[0] = cluster * 8 + 4;
                slot[1] = 0x55;
                slot[2] = round as u8;
                let word = full_word(&mut rng);
                changes.set_slot_hashed(&wide.holder, &slot, word);
                wide.slots.insert(slot, word);
            }
        }
        for _ in 0..300 + round * 150 {
            let slot = rng.bytes32();
            let word = full_word(&mut rng);
            changes.set_slot_hashed(&wide.holder, &slot, word);
            wide.slots.insert(slot, word);
        }
        store.commit(&block_info(store.head().number + 1), &mut changes).unwrap();
        let mut blocks = 0u32;
        loop {
            blocks += 1;
            assert!(blocks < 3000);
            changes.clear();
            changes.set_account_hashed(&wide.holder, &wide.value);
            for _ in 0..2 {
                let slot = rng.bytes32();
                let word = full_word(&mut rng);
                changes.set_slot_hashed(&wide.holder, &slot, word);
                wide.slots.insert(slot, word);
            }
            store.commit(&block_info(store.head().number + 1), &mut changes).unwrap();
            let (extent, _) = store.extent_hashed(&wide.holder).unwrap().unwrap();
            let half = extent.front * 4 > extent.buckets() && extent.front * 4 < extent.buckets() * 3;
            if half && (extent.from_base == extent.base) == (round % 3 != 0) {
                beside += (extent.from_base == extent.base) as u32;
                apart += (extent.from_base != extent.base) as u32;
                break;
            }
        }
        chained += (store.stats().overflow_pages > 0) as u32;
        wide_read(&mut store, &wide, &mut rng);
        if round % 4 == 1 {
            store.checkpoint().unwrap();
        }
        let keep = if round % 2 == 0 { 0 } else { 5 };
        loop {
            changes.clear();
            changes.set_account_hashed(&wide.holder, &wide.value);
            let doomed: Vec<[u8; 32]> = wide.slots.keys().skip(keep).copied().collect();
            for slot in doomed.iter() {
                changes.set_slot_hashed(&wide.holder, slot, U256::ZERO);
                wide.slots.remove(slot);
            }
            store.commit(&block_info(store.head().number + 1), &mut changes).unwrap();
            wide_read(&mut store, &wide, &mut rng);
            if wide.slots.is_empty() {
                break;
            }
            assert!(store.extent_hashed(&wide.holder).unwrap().is_none());
            let last: Vec<[u8; 32]> = wide.slots.keys().copied().collect();
            changes.clear();
            changes.set_account_hashed(&wide.holder, &wide.value);
            for slot in last.iter() {
                changes.set_slot_hashed(&wide.holder, slot, U256::ZERO);
                wide.slots.remove(slot);
            }
            store.commit(&block_info(store.head().number + 1), &mut changes).unwrap();
        }
        store.checkpoint().unwrap();
        assert_eq!(store.allocated_pages().unwrap(), empty, "round {}", round);
    }
    assert!(beside >= 4 && apart >= 2 && chained >= 8, "{} {} {}", beside, apart, chained);
    drop(store);
    remove_files(prefix.as_slice());
}

fn shapes(seed: u64, strides: bool, reopen: u64) -> Vec<(Option<(Segment, u64)>, (Segment, Segment), (u64, u64))> {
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
        seen.push((store.extent_hashed(&wide.holder).unwrap(), store.global_segments(), store.weights()));
        if block % 17 == 16 {
            store.checkpoint().unwrap();
        }
        if reopen > 0 && block % reopen == reopen - 1 {
            drop(store);
            store = Store::open(prefix.as_slice(), config).unwrap();
            let again = (store.extent_hashed(&wide.holder).unwrap(), store.global_segments(), store.weights());
            assert!(seen.last() == Some(&again), "block {}: {:?} became {:?}", block, seen.last(), again);
        }
    }
    wide_read(&mut store, &wide, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
    seen
}

#[test]
fn a_store_opened_again_lays_its_segments_as_one_that_stayed_open() {
    for strides in [false, true] {
        let straight = shapes(0x1a7, strides, 0);
        let reopened = shapes(0x1a7, strides, 5);
        assert!(straight.iter().any(|shape| shape.0.is_some_and(|(extent, _)| !extent.settled())));
        for (block, (one, other)) in straight.iter().zip(reopened.iter()).enumerate() {
            assert!(one == other, "block {}: {:?} and {:?}", block, one, other);
        }
    }
}

#[test]
fn a_store_of_a_format_before_is_refused_whole_and_as_a_base() {
    for magic in [0x3141_5445_4d4c_4f43u64, 0x3241_5445_4d4c_4f43] {
        let before = fresh_prefix();
        let top = fresh_prefix();
        remove_files(before.as_slice());
        remove_files(top.as_slice());
        let name = |prefix: &[u8], suffix: &str| format!("{}{}", std::str::from_utf8(prefix).unwrap(), suffix);
        let mut meta = Vec::new();
        meta.extend_from_slice(magic.to_le_bytes().as_slice());
        meta.resize(24 + 160, 0);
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
        let len = encode_entry(&value, &Locator::inline(), blob.as_slice(), &mut bytes).unwrap();
        let mut alone = [0u8; ACCOUNT_MAX];
        let own = encode_account(&value, &Locator::none(), &mut alone);
        assert!(len == own + blob.len() && bytes[1..own] == alone[1..own] && bytes[0] == alone[0] | LOCATOR_INLINE << 2);
        assert!(bytes[len..].iter().all(|byte| *byte == 0x5a));
        assert_eq!(decode_account(&bytes[0..len]), Some((value, Locator::inline())));
        assert_eq!(inline_blob(&bytes[0..len]), Some(blob.as_slice()));
        assert!(decode_account(&bytes[0..own]).is_none() && inline_blob(&bytes[0..own]).is_none());
        assert!(inline_blob(&alone[0..own]).is_none());
        let mut long = bytes[0..own].to_vec();
        long.resize(own + INLINE_MAX + 1, 7);
        assert!(decode_account(long.as_slice()).is_none() && inline_blob(long.as_slice()).is_none());
        assert_eq!(encode_entry(&value, &Locator::small(), blob.as_slice(), &mut bytes), Some(own));
    }
}

const HOME_SLOTS: [usize; 4] = [0, 3, 9, 80];
const HOME_KINDS: [u8; 4] = [LOCATOR_NONE, LOCATOR_INLINE, LOCATOR_SMALL, LOCATOR_EXTENT];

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
        assert_eq!(store.storage_home(&key).unwrap(), HOME_KINDS[*home], "the home of account {}", index);
        assert_eq!(read_account(store, &key), model.accounts.get(&key).copied());
        assert_eq!(store.account(&address).unwrap(), model.accounts.get(&key).copied());
        let (_, want) = model_storage(model, &key);
        assert_eq!(want.len(), HOME_SLOTS[*home]);
        assert_eq!(read_slots(store, &key, &ZERO, None).0, want);
        let mut scanned: Vec<([u8; 32], U256)> = Vec::new();
        store
            .scan_storage(&key, &ZERO, None, |slot, value| {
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
            let locator = reader.account(&key).unwrap().map_or(Locator::none(), |found| found.1);
            assert_eq!(reader.slot(&locator, &key, &hashed), Ok(word));
        }
    }
    let (seen, total) = scrub_pass(store, model, 64, 1 << 20);
    assert_eq!(total.orphans, 0);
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
            config.account_bits = 0;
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
fn a_storage_moves_between_its_four_homes_and_back_through_rewinds_and_restarts() {
    run_moves(7100, 1);
}

#[test]
fn four_hands_move_a_storage_between_its_homes_as_one_does() {
    run_moves(7200, 4);
}

#[test]
fn a_filter_never_outlives_the_extent_it_was_sown_for() {
    let mut config = small_config();
    config.pool_pages = 512;
    config.hot_account_sets = 1;
    config.hot_slot_sets = 1;
    config.sieve_bytes = 1 << 20;
    config.sieve_heat = 1;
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
                changes.set_slot(&ballast, &sieve_slot(slot), U256::ONE);
            }
            store.commit_stride(&stride_after(&store, 2), &mut changes).unwrap();
            store.checkpoint().unwrap();
        }
        drop(store);
        let mut store = Store::open(&path, config).unwrap();
        store.share_strides(hands, 8);
        let mut slots: BTreeMap<u64, U256> = BTreeMap::new();
        let mut homes = [0u64; 4];
        let mut left = [0u64; 4];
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
            let sown_before = store.sieve_stats().filters > 0;
            let leaving: Vec<u64> = slots.keys().skip(keep).copied().collect();
            for slot in leaving {
                changes.set_slot(&owner, &sieve_slot(slot), U256::ZERO);
                slots.remove(&slot);
            }
            for _ in 0..more {
                let (slot, value) = (rng.below(1 << 30) * 2, U256([1 + rng.next(), rng.next(), rng.next(), rng.next()]));
                changes.set_slot(&owner, &sieve_slot(slot), value);
                slots.insert(slot, value);
            }
            store.commit_stride(&stride_after(&store, 2), &mut changes).unwrap();
            let home = store.storage_home(&key).unwrap();
            homes[home as usize] += 1;
            if sown_before && phase >= 4 {
                left[home as usize] += 1;
            }
            let sown = store.sieve_stats();
            assert!(home == LOCATOR_EXTENT || sown.filters == 0, "a filter is left for home {} in round {}: {:?}", home, round, sown);
            store.checkpoint().unwrap();
            for pass in 0..2 {
                for (slot, value) in slots.iter() {
                    assert_eq!(store.storage(&owner, &sieve_slot(*slot)).unwrap(), *value, "slot {} in round {} pass {}", slot, round, pass);
                }
                for _ in 0..1200 {
                    assert_eq!(store.storage(&ballast, &sieve_slot(rng.below(40000))).unwrap(), U256::ONE);
                }
                for _ in 0..40 {
                    let absent = sieve_slot(rng.below(1 << 30) * 2 + 1);
                    poke_absent_slot(&mut store, &owner, &absent);
                    store.prefetch_poll(true).unwrap();
                    assert_eq!(store.storage(&owner, &absent).unwrap(), U256::ZERO);
                }
                sift(&mut store, 64);
            }
        }
        let stats = store.sieve_stats();
        assert!(homes.iter().all(|seen| *seen >= 12), "{:?}", homes);
        assert!(left[LOCATOR_NONE as usize] >= 2 && left[LOCATOR_INLINE as usize] >= 2 && left[LOCATOR_SMALL as usize] >= 2, "{:?}", left);
        assert!(stats.built >= 12 && stats.dropped >= 12 && stats.answered > 100, "{:?}", stats);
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
    config.account_bits = 0;
    let mut store = Store::create(&path, config).unwrap();
    let (first, second) = ([0x46u8; 20], [0x47u8; 20]);
    let mut changes = ChangeSet::new();
    let mut rng = Rng(0x51de);
    changes.set_account(&first, &random_account(&mut rng, true));
    changes.set_account(&second, &random_account(&mut rng, true));
    store.commit(&block_info(1), &mut changes).unwrap();
    let mut number = 1u64;
    let key = keccak::keccak256_20(&first);

    let mut lens = vec![1usize; 6];
    let coded = put_sized(&mut store, &mut number, &first, false, &lens);
    assert_eq!(coded, 6 * 35);
    widen(&mut lens, coded, 224);
    assert_eq!(put_sized(&mut store, &mut number, &first, false, &lens), 224);
    assert_eq!(store.storage_home(&key).unwrap(), LOCATOR_INLINE);
    lens[5] += 1;
    assert_eq!(put_sized(&mut store, &mut number, &first, false, &lens), 225);
    assert_eq!(store.storage_home(&key).unwrap(), LOCATOR_SMALL);
    lens[5] -= 1;
    assert_eq!(put_sized(&mut store, &mut number, &first, false, &lens), 224);
    assert_eq!(store.storage_home(&key).unwrap(), LOCATOR_INLINE);

    lens.resize(40, 1);
    let coded = 224 + 34 * 35;
    widen(&mut lens, coded, 1536);
    assert_eq!(put_sized(&mut store, &mut number, &first, false, &lens), 1536);
    assert_eq!(store.storage_home(&key).unwrap(), LOCATOR_SMALL);
    lens[39] += 1;
    assert_eq!(put_sized(&mut store, &mut number, &first, false, &lens), 1537);
    assert_eq!(store.storage_home(&key).unwrap(), LOCATOR_EXTENT);
    lens[39] -= 1;
    assert_eq!(put_sized(&mut store, &mut number, &first, false, &lens), 1536);
    assert_eq!(store.storage_home(&key).unwrap(), LOCATOR_EXTENT);
    for len in lens.iter_mut().skip(4) {
        *len = 0;
    }
    assert!(put_sized(&mut store, &mut number, &first, false, &lens) <= 224);
    assert_eq!(store.storage_home(&key).unwrap(), LOCATOR_INLINE);

    let key = keccak::keccak256_20(&second);
    let mut lens = vec![1usize; 64];
    let coded = put_sized(&mut store, &mut number, &second, true, &lens);
    assert!(coded + 35 <= 1536, "{} bytes for the first 64 slots", coded);
    if coded <= 224 {
        widen(&mut lens, coded, 300);
        assert_eq!(put_sized(&mut store, &mut number, &second, true, &lens), 300);
    }
    assert_eq!(store.storage_home(&key).unwrap(), LOCATOR_SMALL);
    lens.push(1);
    assert!(put_sized(&mut store, &mut number, &second, true, &lens) <= 1536);
    assert_eq!(store.storage_home(&key).unwrap(), LOCATOR_EXTENT);

    drop(store);
    let mut store = Store::open(&path, config).unwrap();
    assert_eq!(store.storage_home(&keccak::keccak256_20(&first)).unwrap(), LOCATOR_INLINE);
    assert_eq!(store.storage_home(&key).unwrap(), LOCATOR_EXTENT);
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
                config.account_bits = 0;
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
fn a_storage_that_outgrows_its_account_has_the_page_of_its_next_home_asked_for() {
    for (tag, added, home) in [(7401u32, 1usize, LOCATOR_INLINE), (7402, 2, LOCATOR_SMALL)] {
        let path = prefix(tag);
        remove_files(path.as_slice());
        let mut rng = Rng(tag as u64);
        let mut config = small_config();
        config.account_bits = 4;
        config.small_bits = 6;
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
        assert!(accounts.iter().all(|account| store.storage_home(account).unwrap() == LOCATOR_INLINE));
        store.checkpoint().unwrap();
        drop(store);
        let mut store = Store::open(path.as_slice(), config).unwrap();
        let (account_pages, small_pages) = store.global_segments();
        let mut wanted: BTreeSet<u64> = accounts.iter().map(|account| account_pages.page_of(account).unwrap()).collect();
        if home == LOCATOR_SMALL {
            wanted.extend(accounts.iter().map(|account| small_pages.page_of(account).unwrap()));
        }
        changes.clear();
        for account in accounts.iter() {
            changes.set_account_hashed(account, &random_account(&mut rng, true));
            for _ in 0..added {
                changes.set_slot_hashed(account, &rng.bytes32(), U256::ONE);
            }
        }
        let cold = store.stats();
        store.prefetch_changes(&mut changes).unwrap();
        while store.prefetch_poll(true).unwrap() > 0 {}
        let before = store.stats();
        assert_eq!(before.page_reads - cold.page_reads, wanted.len() as u64);
        store.commit(&block_info(2), &mut changes).unwrap();
        let after = store.stats();
        assert_eq!((after.page_misses, after.page_waits, after.page_reads), (before.page_misses, before.page_waits, before.page_reads));
        assert!(accounts.iter().all(|account| store.storage_home(account).unwrap() == home));
        drop(store);
        remove_files(path.as_slice());
    }
}

#[test]
fn a_sealed_page_with_a_broken_directory_is_a_store_error() {
    let mut path = fresh_prefix();
    path.push(0);
    let fd = sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o600).unwrap();
    let mut pool = crate::pool::Pool::new(bare_table(fd), 8, 8, PageBacking::Base, false).unwrap();
    for id in 1..=3 {
        let mut bytes = [0; PAGE_SIZE];
        page::init(&mut bytes, page::KIND_ACCOUNT, 0, id);
        assert!(page::insert(&mut bytes, 0, &[1; 32], b"first"));
        assert!(page::insert(&mut bytes, 1, &[2; 32], b"second"));
        let first = page::entry_start(&bytes, 0) as u16;
        let second = page::entry_start(&bytes, 1) as u16;
        let (left, right) = match id {
            1 => (u16::MAX, second),
            2 => (second, first),
            _ => (first, first),
        };
        crate::codec::put_u16(&mut bytes, page::HEADER, left);
        crate::codec::put_u16(&mut bytes, page::HEADER + 2, right);
        page::seal(&mut bytes);
        assert!(page::verify(&bytes, id));
        pool.shared().lay(id, id, 1, 0).unwrap();
        crate::io::write_all(fd, &bytes, id * PAGE_SIZE as u64).unwrap();
        let result = pool.fetch(id).map(|frame| page::search(pool.page(frame), &[1; 32]));
        assert_eq!(result, Err(Error::Corrupt(crate::io::CORRUPT_PAGE)));
    }
    drop(pool);
    let _ = sys::file::close(fd);
    let _ = sys::file::unlinkat(AT_FDCWD, path.as_slice(), 0);
}

#[test]
fn pages_read_together_are_the_pages_read_alone_and_leave_the_pool_as_it_was() {
    let mut path = prefix(1813);
    path.push(0);
    let fd = sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o600).unwrap();
    let mut pool = crate::pool::Pool::new(bare_table(fd), 512, 8, PageBacking::Base, false).unwrap();
    for page in 1..=400u64 {
        let frame = pool.create(page).unwrap();
        crate::page::init(pool.raw_mut(frame), crate::page::KIND_SLOT, 0, page);
        assert!(crate::page::insert(pool.raw_mut(frame), 0, &[page as u8; 32], &[page as u8; 8]));
        crate::page::seal(pool.raw_mut(frame));
    }
    let (epoch, frozen) = pool.freeze_dirty();
    for (page, _) in frozen.by_page().unwrap().iter() {
        let frame = pool.fetch(*page).unwrap();
        crate::io::write_all(fd, pool.page(frame), page * PAGE_SIZE as u64).unwrap();
        pool.shared().lay(*page, *page, 1, 0).unwrap();
    }
    frozen.close();
    pool.thawed();
    pool.clean_before(epoch);
    let mut rng = Rng(1813);
    let mut ids: Vec<u64> = (1..=400).collect();
    for round in 0..40u64 {
        for page in 1..=400u64 {
            if rng.below(3) == 0 {
                pool.discard(page).unwrap();
            }
        }
        let written = 1 + rng.below(400);
        let frame = pool.fetch(written).unwrap();
        crate::page::set_lsn(pool.page_mut(frame), 2 + round);
        crate::page::seal(pool.page_mut(frame));
        for at in 0..256usize {
            let other = at + rng.below((ids.len() - at) as u64) as usize;
            ids.swap(at, other);
        }
        let mut before = Vec::new();
        pool.resident(&mut before);
        let count = 1 + rng.below(256) as usize;
        let mut together = vec![0u8; count * PAGE_SIZE];
        assert!(pool.read_each(&ids[..count], &mut together).unwrap());
        let mut after = Vec::new();
        pool.resident(&mut after);
        before.sort_unstable();
        after.sort_unstable();
        assert_eq!(before, after);
        for (id, bytes) in ids[..count].iter().zip(together.chunks_exact(PAGE_SIZE)) {
            let mut alone = vec![0u8; PAGE_SIZE];
            assert!(pool.read_run(*id, 1, &mut alone).unwrap());
            assert!(bytes == alone, "page {id}");
        }
    }
    pool.discard(7).unwrap();
    assert_eq!(sys::file::pwrite(fd, &[0xffu8; 64], 7 * PAGE_SIZE as u64 + 2048), Ok(64));
    assert!(!pool.read_each(&[6, 7, 8], &mut vec![0u8; 3 * PAGE_SIZE]).unwrap());
    drop(pool);
    let _ = sys::file::close(fd);
    let _ = sys::file::unlinkat(AT_FDCWD, path.as_slice(), 0);
}

#[test]
fn neighbouring_pages_are_written_in_runs() {
    use crate::store::run_of;
    assert_eq!(run_of(&[5, 6, 7, 9, 10], 64), 3);
    assert_eq!(run_of(&[5, 6, 7, 8, 9], 4), 4);
    assert_eq!(run_of(&[9], 64), 1);
    assert_eq!(run_of(&[u64::MAX - 1, u64::MAX], 64), 2);
    assert_eq!(run_of(&[4, 6], 64), 1);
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
    for (round, slots) in [0..300u64, 300..420, 420..600].into_iter().enumerate() {
        for owners in (0..200u64).step_by(20) {
            changes.clear();
            for owner in owners..owners + 20 {
                if round == 0 {
                    changes.set_account(&address(owner), &random_account(&mut rng, true));
                }
                for slot in slots.clone() {
                    let value = rng.word();
                    held.insert((owner, slot), value);
                    changes.set_slot(&address(owner), &sieve_slot(slot), value);
                }
            }
            let end = stride_after(&store, 5);
            store.commit_stride(&end, &mut changes).unwrap();
            store.checkpoint().unwrap();
        }
        let after = store.stats();
        if round > 0 {
            assert!(after.rebuilds >= 100 && after.page_reads > 1000, "{} rebuilds, {} reads", after.rebuilds, after.page_reads);
        }
        drop(store);
        store = Store::open(&path, config).unwrap();
        store.share_strides(4, 16);
    }
    for ((owner, slot), value) in held {
        assert_eq!(store.storage(&address(owner), &sieve_slot(slot)).unwrap(), value);
    }
    drop(store);
    remove_files(&path);
}

#[test]
fn a_front_asks_for_the_overflow_pages_before_it_reaches_them() {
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
    let (mut read, mut alone, mut steps, mut chained) = (0, 0, 0, 0);
    for round in 0..60u64 {
        for _ in 0..1500 {
            let (slot, value) = (rng.below(1 << 40), rng.word());
            held.insert(slot, value);
            changes.set_slot(&address, &sieve_slot(slot), value);
        }
        let end = stride_after(&store, 5);
        let before = store.stats();
        store.commit_stride(&end, &mut changes).unwrap();
        let after = store.stats();
        if round >= 20 {
            read += after.page_reads - before.page_reads;
            alone += after.page_misses - before.page_misses;
            steps += after.front_steps - before.front_steps;
            chained += after.overflow_pages - before.overflow_pages;
        }
        changes.clear();
        store.checkpoint().unwrap();
        if round % 2 == 1 {
            drop(store);
            store = Store::open(&path, config).unwrap();
            store.share_strides(4, 16);
        }
    }
    assert!(steps > 1000 && read > 2000, "{} steps, {} read", steps, read);
    assert_eq!(alone, 0, "of {} pages read, {} were read alone", read, alone);
    for (slot, value) in held {
        assert_eq!(store.storage(&address, &sieve_slot(slot)).unwrap(), value);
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

fn commit_some(store: &mut Store, rng: &mut Rng, model: &mut Model, universe: &Universe, number: &mut u64, blocks: u64) {
    let mut changes = ChangeSet::new();
    let end = *number + blocks;
    while *number < end {
        build_block(rng, model, universe, &mut changes, 20);
        store.commit(&block_info(*number), &mut changes).unwrap();
        *number += 1;
    }
}

fn whole_audit(store: &Store) -> crate::map::Audit {
    let audit = store.audit();
    assert_eq!(audit.twice, 0, "{:?}", audit);
    assert_eq!(audit.named + audit.free + audit.quarantined + audit.granted, audit.slots - 1, "{:?}", audit);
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
        let (epoch, _, records, end) = store.generation();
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
            2 => {
                let name = crate::io::path(prefix.as_slice(), b".gen0");
                let fd = sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
                sys::file::ftruncate(fd, end + 70).unwrap();
                sys::file::close(fd).unwrap();
            }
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
        assert_eq!((store.lsn(), store.checkpoint_lsn()), (22, 8), "case {}", case);
        assert_eq!(store.generation().3, end);
        check(&mut store, &model, &universe, &mut rng);
        commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 5);
        store.checkpoint().unwrap();
        whole_audit(&store);
        drop(store);
        let mut store = Store::open(prefix.as_slice(), config).unwrap();
        assert!(!store.fell_back());
        assert_eq!(store.checkpoint_lsn(), 27);
        check(&mut store, &model, &universe, &mut rng);
        drop(store);
        remove_files(prefix.as_slice());
    }
}

#[test]
fn code_index_entries_written_before_a_crash_are_not_written_twice() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let name = crate::io::path(prefix.as_slice(), b".cidx");
    let entries: Vec<(u64, u64)> = (0u64..40).map(|entry| (entry * 0x9e37_79b9 + 1, entry * 64)).collect();
    let mut index = crate::cidx::IndexFile::open(name.as_slice(), true).unwrap().unwrap();
    index.persist(0, 640, &entries[..10]).unwrap();
    let header = file_bytes(prefix.as_slice(), b".cidx")[..64].to_vec();
    index.persist(0, 1920, &entries[10..30]).unwrap();
    drop(index);
    overwrite(prefix.as_slice(), b".cidx", 0, header.as_slice());
    let mut index = crate::cidx::IndexFile::open(name.as_slice(), true).unwrap().unwrap();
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
            starts.push(store.generation().3);
            store.checkpoint().unwrap();
        }
        let (epoch, _, records, _) = store.generation();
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
            let (_, _, records, end) = store.generation();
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
    assert_eq!(store.checkpoint(), Err(Error::Full));
    assert!(files == [file_bytes(prefix.as_slice(), b".pages"), file_bytes(prefix.as_slice(), b".gen0"), file_bytes(prefix.as_slice(), b".tab0")]);
    assert_eq!(store.checkpoint(), Err(Error::Poisoned));
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    assert_eq!((store.lsn(), store.checkpoint_lsn()), (20, 10));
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
        assert_eq!(after.checkpoint_syncs - before.checkpoint_syncs, 2);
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
    assert_eq!((store.lsn(), store.checkpoint_lsn()), (48, 36));
    check(&mut store, &model, &universe, &mut rng);
    whole_audit(&store);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_reader_of_the_checkpoint_before_still_reads_what_that_checkpoint_held() {
    use crate::snapshot::Glance;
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
            seen.lock().unwrap().push(Arc::new(state.settle()));
        }
    })));
    for block in 2..=6u64 {
        store.commit(&block_info(block), &mut fleet_block(block, 1)).unwrap();
        store.checkpoint().unwrap();
        let states = states.lock().unwrap();
        assert_eq!(states.len() as u64, block);
        let newest = &states[block as usize - 1];
        let before = &states[block as usize - 2];
        assert_eq!(code.slot(newest, &[0x11u8; 20], &sieve_slot(1)).unwrap(), Glance::Ready(U256::from_u64(42 + block)));
        assert_eq!(code.slot(before, &[0x11u8; 20], &sieve_slot(1)).unwrap(), Glance::Ready(U256::from_u64(41 + block)));
        match code.account(before, &[0x11u8; 20]).unwrap() {
            Glance::Ready(Some(account)) => assert_eq!(account.balance, U256::from_u64(999 + block)),
            _ => panic!("the account of the checkpoint before is gone"),
        }
        if block > 2 {
            match code.slot(&states[block as usize - 3], &[0x11u8; 20], &sieve_slot(1)).unwrap() {
                Glance::Ready(value) => assert_eq!(value, U256::from_u64(40 + block)),
                Glance::Superseded => {}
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
    assert_eq!(code.account(&states[7], &one).unwrap(), Glance::Ready(Some(holding(7))));
    assert_eq!(code.account(&states[7], &other).unwrap(), Glance::Ready(Some(holding(8))));
    assert_eq!(code.account(&states[8], &one).unwrap(), Glance::Ready(Some(holding(9))));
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
    config.checkpoint_background = true;
    config.checkpoint_pace = Pace { bytes_per_second: 64 << 10, depth: 1 };
    let universe = universe(89, 300);
    let mut rng = Rng(2500);
    let mut model = empty_model();
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut number = 1u64;
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 30);
    store.checkpoint_background().unwrap();
    let lens = store.lend().unwrap();
    drop(lens);
    assert_eq!(store.recall(), Ok(()));
    assert_eq!(store.stats().background_checkpoints, 0);
    commit_some(&mut store, &mut rng, &mut model, &universe, &mut number, 3);
    store.checkpoint_settle().unwrap();
    assert_eq!(store.stats().background_checkpoints, 1);
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    let mut store = Store::open(prefix.as_slice(), config).unwrap();
    check(&mut store, &model, &universe, &mut rng);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn a_checkpoint_spreads_its_writes_over_a_share_of_the_interval_until_someone_waits() {
    let prefix = fresh_prefix();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.pool_pages = 512;
    config.checkpoint_background = true;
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
        store.checkpoint_background().unwrap();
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
fn scrub_builds_filters_without_a_second_read_and_streamed_filters_survive_reopen() {
    let prefix = fresh_prefix();
    let mut rng = Rng(0x5ee7);
    let mut config = small_config();
    config.pool_pages = 1024;
    config.hot_slot_sets = 1;
    config.sieve_bytes = 1 << 20;
    config.sieve_heat = 1;
    config.sieve_stream = true;
    let mut store = Store::create(&prefix, config).unwrap();
    let address = [0x51; 20];
    let mut model = BTreeMap::new();
    let first: Vec<(u64, u64)> = (0..1800u64).map(|id| (id * 4, id + 1)).collect();
    sieve_commit(&mut store, 1, &address, &mut rng, &first, &mut model);
    store.missed_slot(&address);
    assert_eq!(sift(&mut store, 1), 1);
    assert_eq!(store.save_sieve().unwrap(), 0);
    assert_eq!(store.sieve_stats().scan_interrupted, 1);
    drop(store);

    let mut store = Store::open(&prefix, config).unwrap();
    let image = crate::sieve::read_saved_image(&prefix, store.lsn(), &store.head().hash).unwrap().unwrap();
    assert_eq!(store.restore_sieve(image), 0);
    store.missed_slot(&address);
    assert!(sift(&mut store, 1 << 20) > 0);
    let dedicated = store.sieve_stats();
    assert_eq!(dedicated.scan_used, 1);
    assert!(dedicated.read_pages > 0);
    drop(store);
    let mut store = Store::open(&prefix, config).unwrap();
    store.sieve_use_scrub(true);
    store.missed_slot(&address);
    let mut found = 0u64;
    for _ in 0..500 {
        assert_eq!(store.sieve_step(1024).unwrap(), 0);
        let step = store.scrub_step(8, 4, |_, _, _, _| {}).unwrap();
        found += step.slots;
        if store.sieve_stats().scan_scrubbed == 1 {
            break;
        }
    }
    assert!(found >= first.len() as u64);
    assert_eq!(store.sieve_stats().scan_scrubbed, 1);
    assert_eq!(store.sieve_stats().read_pages, 0);

    store.sieve_step(0).unwrap();
    store.sieve.finish_copy();
    let late: Vec<(u64, u64)> = (0..100u64).map(|id| (id * 4 + 1, id + 5000)).collect();
    sieve_commit(&mut store, 2, &address, &mut rng, &late, &mut model);
    let dropped = model.clone();
    let deletes: Vec<(u64, u64)> = late.iter().map(|(key, _)| (*key, 0)).collect();
    sieve_commit(&mut store, 3, &address, &mut rng, &deletes, &mut model);
    let lsn = store.lsn();
    let head = store.head().hash;
    let began = sys::time::monotonic_nanos();
    assert_eq!(store.sieve.save(&prefix, lsn, &head).unwrap(), 1);
    let legacy_close = sys::time::monotonic_nanos() - began;
    let began = sys::time::monotonic_nanos();
    assert_eq!(store.save_sieve().unwrap(), 1);
    let close = sys::time::monotonic_nanos() - began;
    assert!(crate::sieve::read_saved_image(&prefix, lsn - 1, &head).unwrap().is_none());
    drop(store);

    let mut store = Store::open(&prefix, config).unwrap();
    let began = sys::time::monotonic_nanos();
    let image = crate::sieve::read_image(&prefix).unwrap().unwrap();
    let legacy_open = sys::time::monotonic_nanos() - began;
    assert_eq!(image.filters.len(), 1);
    let began = sys::time::monotonic_nanos();
    let image = crate::sieve::read_saved_image(&prefix, lsn, &head).unwrap().unwrap();
    let open = sys::time::monotonic_nanos() - began;
    assert_eq!(store.restore_sieve(image), 1);
    println!("sieve dedicated_pages={} scrub_filter_pages={} scrub_slots={} old_read_us={} read_us={} old_save_us={} save_us={}",
        dedicated.read_pages, store.sieve_stats().read_pages, found, legacy_open / 1000, open / 1000, legacy_close / 1000, close / 1000);
    sieve_check(&mut store, &address, &model, 7200);
    assert!(store.sieve_stats().answered > 3000);
    store.unwind().unwrap();
    sieve_check(&mut store, &address, &dropped, 7200);
    assert_eq!(store.save_sieve().unwrap(), 1);
    drop(store);
    let key = keccak::keccak256(&address);
    let file = crate::sieve::filter_path(&prefix, &key);
    let fd = sys::file::openat(AT_FDCWD, &file, O_RDWR | O_CLOEXEC, 0).unwrap();
    sys::file::ftruncate(fd, 1).unwrap();
    sys::file::close(fd).unwrap();
    let store = Store::open(&prefix, config).unwrap();
    let damaged = crate::sieve::read_saved_image(&prefix, store.lsn(), &store.head().hash).unwrap().unwrap();
    assert!(damaged.filters.is_empty());
    drop(store);
    sys::file::unlinkat(AT_FDCWD, &file, 0).unwrap();
    remove_files(&prefix);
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
    let keys = [[1u8; 32], [2u8; 32]];
    let mut short_accounts = [None; 1];
    assert_eq!(store.get_accounts(&keys, &mut short_accounts), Err(Error::InvalidChange));
    let slot_keys = [([1u8; 32], [3u8; 32]), ([2u8; 32], [4u8; 32])];
    let mut short_slots = [U256::ZERO; 1];
    assert_eq!(store.get_slots(&slot_keys, &mut short_slots), Err(Error::InvalidChange));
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

    let bad_page = store.global_segments().0.page_of(&acc_key).unwrap();
    let lens = store.lend().unwrap();
    lens.index.corrupt_table_slot(bad_page, u32::MAX - 1);
    assert_eq!(lens.reader().account(&acc_key), Err(crate::view::Miss::Corrupt));
    assert_eq!(lens.account(0, &address), crate::lens::Glance::Away);
    assert_eq!(lens.slot(0, &address, &slot), crate::lens::Glance::Away);
    drop(lens);
    assert!(matches!(store.recall(), Err(Error::Corrupt(_))));

    assert!(store.is_faulted());
    assert!(store.lend().is_none());
    assert!(matches!(store.account(&address), Err(Error::Corrupt(_))));
    assert!(matches!(store.storage(&address, &slot), Err(Error::Corrupt(_))));
    assert!(matches!(store.account_hashed(&acc_key), Err(Error::Corrupt(_))));
    assert!(matches!(store.storage_hashed(&acc_key, &slot_key), Err(Error::Corrupt(_))));
    assert!(matches!(snap.account(&snap_state, &address), Err(Error::Corrupt(_))));
    let mut next = ChangeSet::new();
    next.set_slot(&address, &slot, U256::from_u64(99));
    let b2 = BlockInfo { number: 2, hash: [2u8; 32], parent_hash: [1u8; 32] };
    assert!(matches!(store.commit(&b2, &mut next), Err(Error::Corrupt(_))));
    assert!(matches!(store.checkpoint(), Err(Error::Corrupt(_))));
    assert!(matches!(store.save_values(), Err(Error::Corrupt(_))));
    assert!(matches!(store.save_sieve(), Err(Error::Corrupt(_))));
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
fn fault_on_keeper_with_a_page_too_few_stops_frontier_saves() {
    use crate::frontier::{Basket, Frontier, TAG_HASH};
    use crate::io::CORRUPT_FRONTIER;

    let capacity = Frontier::bytes_for(2);
    let mut frontier = Frontier::new(capacity, PageBacking::Base).unwrap();
    let trie = frontier.create(2).unwrap();
    frontier.set(trie, 2, 3, TAG_HASH, &[0x5au8; 32]);
    let basket = Basket::new(4, 1);
    frontier.keep_with_extra_left(&[0], Arc::clone(&basket), 1);
    assert_eq!(frontier.keep_some(0, 0, true), 0);
    assert!(frontier.is_faulted());
    assert!(matches!(frontier.check_fault(), Err(Error::Corrupt(CORRUPT_FRONTIER))));
    let snap = crate::io::path(prefix(1902).as_slice(), b".frontier");
    let _ = sys::file::unlinkat(AT_FDCWD, snap.as_slice(), 0);
    assert_eq!(frontier.save(snap.as_slice(), 1), Err(Error::Corrupt(CORRUPT_FRONTIER)));
    assert_eq!(frontier.create(0), Err(Error::Corrupt(CORRUPT_FRONTIER)));
    assert!(sys::file::openat(AT_FDCWD, snap.as_slice(), O_RDONLY | O_CLOEXEC, 0).is_err());
}
