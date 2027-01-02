use crate::{Arena, CodeLog, Error, Importer, Pagefile, Range, Sizes, Totals, finalize, open_pages};
use coil::codec::Home;
use coil::page;
use coil::roster::ACCOUNTS;
use coil::view::Answer;
use coil::wal;
use coil::{AccountValue, BlockInfo, ChangeSet, Config, Leaves, EMPTY_CODE_HASH, EMPTY_STORAGE_ROOT, Store};
use std::collections::BTreeMap;
use sysraw::PageBacking;
use sys::numbers::AT_FDCWD;
use u256::U256;

const ZERO: [u8; 32] = [0u8; 32];
const LARGE_SLOTS: u64 = 9000;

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

    fn ranged(&mut self, bound: u64) -> U256 {
        let len = 1 + self.below(bound) as usize;
        self.word(len)
    }

    fn word(&mut self, len: usize) -> U256 {
        let mut bytes = self.bytes32();
        if bytes[32 - len] == 0 {
            bytes[32 - len] = 1;
        }
        U256::from_be_slice(&bytes[32 - len..32])
    }
}

#[derive(Clone)]
struct Model {
    accounts: BTreeMap<[u8; 32], AccountValue>,
    slots: BTreeMap<([u8; 32], [u8; 32]), U256>,
    codes: Vec<([u8; 32], Vec<u8>)>,
    large: [u8; 32],
}

fn prefix(tag: u32) -> Vec<u8> {
    format!("/tmp/import-test-{}-{}", sys::thread::getpid(), tag).into_bytes()
}

fn remove_files(prefix: &[u8]) {
    for suffix in [".pages", ".tab0", ".tab1", ".gen0", ".gen1", ".meta", ".code", ".cidx"] {
        let name = coil::io::path(prefix, suffix.as_bytes());
        let _ = sys::file::unlinkat(AT_FDCWD, name.as_slice(), 0);
    }
    let mut seq = 1u64;
    while seq < 64 {
        wal::remove_segment(prefix, seq);
        seq += 1;
    }
}

fn config() -> Config {
    let mut config = Config::new();
    config.pool_pages = 8192;
    config.ring_entries = 32;
    config.backing = PageBacking::Base;
    config.group_pages = 4;
    config.filter_pages = 2;
    config.hot_account_sets = 16;
    config.hot_slot_sets = 16;
    config.undo_blocks = 4;
    config.wal_segment_bytes = 1 << 20;
    config.checkpoint_dirty_pages = 0;
    config.checkpoint_blocks = 0;
    config
}

fn slot_count(index: usize) -> u64 {
    match index % 16 {
        0 | 1 | 2 | 3 | 4 | 5 => 0,
        6 | 7 => 1 + (index as u64 % 20),
        8 => 64,
        9 => 65,
        10 => 33,
        11 => 300,
        12 => 16,
        13 => if index == 13 { LARGE_SLOTS } else { 2000 },
        _ => 5,
    }
}

fn model(seed: u64, total: usize) -> Model {
    let mut rng = Rng(seed);
    let mut out = Model { accounts: BTreeMap::new(), slots: BTreeMap::new(), codes: Vec::new(), large: ZERO };
    let mut index = 0usize;
    while index < total {
        let mut key = rng.bytes32();
        if index % 5 == 0 {
            key[0] = 0x6a;
            key[1] = 0x11;
        }
        let count = slot_count(index);
        let mut value = AccountValue::empty();
        value.nonce = rng.below(1 << 20);
        value.balance = rng.ranged(20);
        if index % 3 == 0 {
            value.code_hash = rng.bytes32();
            if index % 9 == 0 {
                let mut code = Vec::new();
                code.resize(1 + rng.below(3000) as usize, (index % 251) as u8);
                out.codes.push((value.code_hash, code));
            }
        }
        if count > 0 {
            value.storage_root = rng.bytes32();
        }
        if count == LARGE_SLOTS {
            out.large = key;
        }
        out.accounts.insert(key, value);
        let wide = index % 16 == 10;
        let mut slot = 0u64;
        while slot < count {
            let len = if wide { 32 } else { 1 + rng.below(32) as usize };
            let random = rng.bytes32();
            let common = slot % 2 == 0 && slot < 40;
            let slot_key = if common { *coil::store::code_key(((index as u64 * 13 + slot * 7) % 254) as u8).unwrap() } else { random };
            out.slots.insert((key, slot_key), rng.word(len));
            slot += 1;
        }
        index += 1;
    }
    out
}

fn storage_of(model: &Model, key: &[u8; 32]) -> Vec<([u8; 32], U256)> {
    let mut out = Vec::new();
    for ((_, slot), value) in model.slots.range((*key, ZERO)..=(*key, [0xffu8; 32])) {
        out.push((*slot, *value));
    }
    out
}

fn feed_parts(importers: &mut [Importer], storage: u32, slots: &[([u8; 32], U256)]) {
    for part in 0..4u64 {
        let worker = &mut importers[(part % 2) as usize];
        worker.begin_part(storage, Range::of(part, 2).unwrap()).unwrap();
        for (slot, value) in slots.iter().filter(|(slot, _)| (slot[0] >> 6) as u64 == part) {
            worker.slot(slot, &value.to_be_bytes()).unwrap();
        }
        worker.finish_part().unwrap();
    }
}

struct Bulk {
    totals: Totals,
    written: u64,
}

fn bulk(prefix: &[u8], model: &Model, bits: u8, head: &BlockInfo, zeros: bool) -> Bulk {
    remove_files(prefix);
    let pages = open_pages(prefix, Pagefile::Fresh).unwrap();
    let arena = Arena::new(1, 1);
    let mut importers = Vec::new();
    importers.push(Importer::new(&arena, &pages, Sizes { window_pages: 7, chunk_pages: 64, group_pages: 3, filter_pages: 2 }).unwrap());
    importers.push(Importer::new(&arena, &pages, Sizes { window_pages: 3, chunk_pages: 16, group_pages: 3, filter_pages: 2 }).unwrap());
    for (turn, shard) in [2u64, 0, 3, 1].into_iter().filter(|shard| *shard < 1 << bits).enumerate() {
        let owner = turn % 2;
        importers[owner].begin_shard(Range::of(shard, bits).unwrap()).unwrap();
        for (key, value) in model.accounts.iter() {
            if bits > 0 && (key[0] >> (8 - bits)) as u64 != shard {
                continue;
            }
            let slots = storage_of(model, key);
            if *key == model.large {
                let storage = arena.storage();
                feed_parts(importers.as_mut_slice(), storage, slots.as_slice());
                importers[owner].account_at(key, value, Home::Stored(storage)).unwrap();
                continue;
            }
            if slots.len() > 0 {
                importers[owner].begin_storage().unwrap();
                if zeros {
                    importers[owner].slot(&ZERO, &ZERO).unwrap();
                }
                for (slot, word) in slots.iter() {
                    importers[owner].slot(slot, &word.to_be_bytes()).unwrap();
                }
                if zeros {
                    importers[owner].slot(&[0xffu8; 32], &ZERO).unwrap();
                }
            }
            importers[owner].account(key, value).unwrap();
        }
        importers[owner].finish_shard().unwrap();
    }
    let (mut done, mut groups) = (Bulk { totals: Totals::default(), written: 0 }, Vec::new());
    for importer in importers.iter_mut() {
        groups.extend(importer.take_groups().unwrap());
        done.totals.add(&importer.totals);
        done.written += importer.written_pages();
    }
    drop(importers);
    let mut sink = CodeLog::create(prefix).unwrap();
    for (hash, code) in model.codes.iter() {
        sink.put(hash, code.as_slice()).unwrap();
    }
    let code_len = sink.sync().unwrap();
    finalize(prefix, &pages, head, groups, code_len).unwrap();
    sys::file::close(pages.fd).unwrap();
    done
}

fn is_packed(store: &mut Store, key: &[u8; 32]) -> Option<bool> {
    match store.storage_home(key).unwrap() {
        Home::Empty => None,
        home => Some(home == Home::Inline),
    }
}

fn reference(prefix: &[u8], model: &Model, head: &BlockInfo) -> Store {
    remove_files(prefix);
    let mut store = Store::create(prefix, config()).unwrap();
    let keys: Vec<[u8; 32]> = model.accounts.keys().copied().collect();
    let mut number = head.number - (keys.len() as u64 + 39) / 40;
    let mut at = 0usize;
    let mut changes = ChangeSet::new();
    while at < keys.len() {
        changes.clear();
        let end = if at + 40 < keys.len() { at + 40 } else { keys.len() };
        if at == 0 {
            for (hash, code) in model.codes.iter() {
                changes.add_code(hash, code.as_slice());
            }
        }
        while at < end {
            let key = keys[at];
            changes.set_account_hashed(&key, &model.accounts[&key]);
            for (slot, value) in storage_of(model, &key) {
                changes.set_slot_hashed(&key, &slot, value);
            }
            at += 1;
        }
        number += 1;
        let block = if at == keys.len() { *head } else { BlockInfo { number, hash: [number as u8; 32], parent_hash: ZERO } };
        store.commit(&block, &mut changes).unwrap();
        store.checkpoint().unwrap();
    }
    store
}

fn dump(store: &mut Store) -> (Vec<([u8; 32], AccountValue)>, Vec<([u8; 32], [u8; 32], U256)>) {
    let mut accounts = Vec::new();
    store
        .scan_accounts(&ZERO, None, &mut |key, value| {
            accounts.push((*key, *value));
            true
        })
        .unwrap();
    let mut slots = Vec::new();
    for (key, _) in accounts.iter() {
        store
            .scan_storage(key, &ZERO, None, &mut |slot, value| {
                slots.push((*key, *slot, value));
                true
            })
            .unwrap();
    }
    (accounts, slots)
}

fn expect(model: &Model) -> (Vec<([u8; 32], AccountValue)>, Vec<([u8; 32], [u8; 32], U256)>) {
    let accounts = model.accounts.iter().map(|(key, value)| (*key, *value)).collect();
    let slots = model.slots.iter().map(|((key, slot), value)| (*key, *slot, *value)).collect();
    (accounts, slots)
}

fn points(store: &mut Store, model: &Model, seed: u64) {
    let mut rng = Rng(seed);
    let keys: Vec<[u8; 32]> = model.accounts.keys().copied().collect();
    let slots: Vec<([u8; 32], [u8; 32])> = model.slots.keys().copied().collect();
    let mut round = 0;
    while round < 2000 {
        let key = keys[rng.below(keys.len() as u64) as usize];
        assert_eq!(store.account_hashed(&key).unwrap(), Some(model.accounts[&key]));
        let (account, slot) = slots[rng.below(slots.len() as u64) as usize];
        assert_eq!(store.storage_hashed(&account, &slot).unwrap(), model.slots[&(account, slot)]);
        let absent = rng.bytes32();
        assert_eq!(store.account_hashed(&absent).unwrap(), None);
        assert_eq!(store.storage_hashed(&account, &absent).unwrap(), U256::ZERO);
        round += 1;
    }
    let mut out = Vec::new();
    for (hash, code) in model.codes.iter() {
        assert!(store.code(hash, &mut out).unwrap());
        assert_eq!(&out, code);
    }
    assert!(!store.code(&EMPTY_CODE_HASH, &mut out).unwrap());
}

fn mutate(model: &mut Model, changes: &mut ChangeSet, seed: u64) {
    let mut rng = Rng(seed);
    let keys: Vec<[u8; 32]> = model.accounts.keys().copied().collect();
    let mut index = 0usize;
    while index < keys.len() {
        let key = keys[index];
        let slots = storage_of(model, &key);
        match index % 7 {
            0 => {
                let mut at = 3usize;
                while at < slots.len() {
                    changes.set_slot_hashed(&key, &slots[at].0, U256::ZERO);
                    model.slots.remove(&(key, slots[at].0));
                    at += 1;
                }
            }
            1 => {
                let mut added = 0;
                while added < 100 {
                    let slot = rng.bytes32();
                    let value = rng.ranged(32);
                    changes.set_slot_hashed(&key, &slot, value);
                    model.slots.insert((key, slot), value);
                    added += 1;
                }
            }
            2 => {
                changes.delete_account_hashed(&key);
                model.accounts.remove(&key);
                for (slot, _) in slots.iter() {
                    model.slots.remove(&(key, *slot));
                }
            }
            3 => {
                let mut value = model.accounts[&key];
                value.nonce += 1;
                value.balance = rng.word(9);
                changes.set_account_hashed(&key, &value);
                model.accounts.insert(key, value);
            }
            _ => {}
        }
        index += 1;
    }
    let mut fresh = 0;
    while fresh < 60 {
        let key = rng.bytes32();
        let mut value = AccountValue::empty();
        value.nonce = fresh;
        value.storage_root = rng.bytes32();
        changes.set_account_hashed(&key, &value);
        model.accounts.insert(key, value);
        let mut slot = 0;
        while slot < 10 + fresh * 3 {
            let slot_key = rng.bytes32();
            let word = rng.ranged(32);
            changes.set_slot_hashed(&key, &slot_key, word);
            model.slots.insert((key, slot_key), word);
            slot += 1;
        }
        fresh += 1;
    }
}

fn head() -> BlockInfo {
    BlockInfo { number: 72131931, hash: [0x5a; 32], parent_hash: [0x4b; 32] }
}

#[test]
fn bulk_import_equals_changeset_path() {
    let mut model = model(0x1234_5678, 640);
    let bulk_prefix = prefix(1);
    let reference_prefix = prefix(2);
    let Bulk { totals, written } = bulk(bulk_prefix.as_slice(), &model, 2, &head(), false);
    assert_eq!(totals.accounts, model.accounts.len() as u64);
    assert_eq!(totals.slots, model.slots.len() as u64);
    let mut imported = Store::open(bulk_prefix.as_slice(), config()).unwrap();
    let mut normal = reference(reference_prefix.as_slice(), &model, &head());
    let mut homes = [0u64; 2];
    for key in model.accounts.keys() {
        let home = is_packed(&mut imported, key);
        assert_eq!(home, is_packed(&mut normal, key));
        homes[home.unwrap_or(true) as usize] += 1;
    }
    assert!(homes[0] > 20 && homes[1] > 20);
    assert_eq!(imported.head(), head());
    assert_eq!(imported.head(), normal.head());
    assert!(written > 250 && imported.allocated_pages() == written, "{} {}", written, imported.allocated_pages());
    assert!(imported.allocated_pages() * 10 < normal.allocated_pages() * 11);
    let Home::Stored(large) = imported.storage_home(&model.large).unwrap() else { panic!("so many slots are a storage of their own") };
    for storage in [ACCOUNTS, large] {
        assert!(imported.roster().groups(storage).count() > 8 && imported.roster().groups(storage).all(|group| group.len() <= 4));
    }
    scrubbed(&mut imported);
    let wanted = expect(&model);
    let got = dump(&mut imported);
    assert!(got == wanted);
    assert!(dump(&mut normal) == wanted);
    points(&mut imported, &model, 77);
    let mut changes = ChangeSet::new();
    let mut round = 0u64;
    while round < 3 {
        changes.clear();
        let mut twin = ChangeSet::new();
        let mut copy = model.clone();
        mutate(&mut copy, &mut twin, 900 + round);
        mutate(&mut model, &mut changes, 900 + round);
        let block = BlockInfo { number: head().number + 1 + round, hash: [round as u8 + 1; 32], parent_hash: imported.head().hash };
        imported.commit(&block, &mut changes).unwrap();
        normal.commit(&block, &mut twin).unwrap();
        imported.checkpoint().unwrap();
        normal.checkpoint().unwrap();
        drop(imported);
        imported = Store::open(bulk_prefix.as_slice(), config()).unwrap();
        assert_eq!(imported.head(), block);
        let wanted = expect(&model);
        assert!(dump(&mut imported) == wanted);
        assert!(dump(&mut normal) == wanted);
        points(&mut imported, &model, 78 + round);
        round += 1;
    }
    drop(imported);
    drop(normal);
    remove_files(bulk_prefix.as_slice());
    remove_files(reference_prefix.as_slice());
}

#[test]
fn zero_slots_are_dropped_and_wal_replays_after_import() {
    let mut model = model(0xfeed_beef, 200);
    let bulk_prefix = prefix(3);
    let totals = bulk(bulk_prefix.as_slice(), &model, 0, &head(), true).totals;
    assert_eq!(totals.slots, model.slots.len() as u64);
    let mut imported = Store::open(bulk_prefix.as_slice(), config()).unwrap();
    assert!(dump(&mut imported) == expect(&model));
    let mut changes = ChangeSet::new();
    mutate(&mut model, &mut changes, 5);
    let block = BlockInfo { number: head().number + 1, hash: [9; 32], parent_hash: head().hash };
    imported.commit(&block, &mut changes).unwrap();
    imported.sync().unwrap();
    drop(imported);
    let mut replayed = Store::open(bulk_prefix.as_slice(), config()).unwrap();
    assert_eq!(replayed.head(), block);
    assert!(dump(&mut replayed) == expect(&model));
    assert_eq!(replayed.unwind().unwrap(), block);
    assert_eq!(replayed.head().number, head().number);
    drop(replayed);
    remove_files(bulk_prefix.as_slice());
}

#[test]
fn rejects_unsorted_and_foreign_input() {
    let test_prefix = prefix(4);
    remove_files(test_prefix.as_slice());
    let pages = open_pages(test_prefix.as_slice(), Pagefile::Fresh).unwrap();
    let arena = Arena::new(1, 1);
    let mut importer = Importer::new(&arena, &pages, Sizes { window_pages: 4, chunk_pages: 16, group_pages: 48, filter_pages: 16 }).unwrap();
    let value = AccountValue::empty();
    let mut low = [0u8; 32];
    low[0] = 0x10;
    let mut high = [0u8; 32];
    high[0] = 0x20;
    let mut foreign = [0u8; 32];
    foreign[0] = 0x90;
    assert_eq!(importer.account(&low, &value), Err(Error::State));
    assert_eq!(importer.slot(&low, &high), Err(Error::State));
    importer.begin_shard(Range::of(0, 1).unwrap()).unwrap();
    importer.account(&high, &value).unwrap();
    assert_eq!(importer.account(&high, &value), Err(Error::Order));
    assert_eq!(importer.account(&low, &value), Err(Error::Order));
    assert_eq!(importer.account(&foreign, &value), Err(Error::Range));
    assert_eq!(importer.account_at(&foreign, &value, Home::Inline), Err(Error::State));
    importer.begin_storage().unwrap();
    importer.slot(&high, &high).unwrap();
    assert_eq!(importer.slot(&low, &high), Err(Error::Order));
    assert_eq!(importer.finish_shard(), Err(Error::State));
    assert!(Range::of(2, 1).is_none() && Range::of(0, 33).is_none() && Range::of(0, 0) == Some(Range::WHOLE));
    drop(importer);
    sys::file::close(pages.fd).unwrap();
    remove_files(test_prefix.as_slice());
    let _ = EMPTY_STORAGE_ROOT;
}

fn denied(store: &mut Store, account: &[u8; 32], slots: &[[u8; 32]]) -> usize {
    let home = store.storage_home(account).unwrap();
    let Home::Stored(storage) = home else { panic!("so many slots are a storage of their own") };
    let filters: Vec<u64> = store.roster().groups(storage).filter(|group| group.len() >= 16).map(|group| group.filter() as u64).collect();
    assert!(!filters.is_empty() && !filters.contains(&0));
    store.bring(filters.as_slice()).unwrap();
    slots.iter().filter(|slot| store.reader().slot(home, account, slot) == Ok(Answer::Denied)).count()
}

fn scrubbed(store: &mut Store) {
    while store.scrub_passes() == 0 {
        store.scrub_step(64, 16, |_, _, _, _| {}).unwrap();
    }
}

fn filled_evenly(seed: u64, prefixes: u64) -> (Vec<u64>, Vec<usize>) {
    let path = prefix(5 + seed as u32);
    remove_files(path.as_slice());
    let pages = open_pages(path.as_slice(), Pagefile::Fresh).unwrap();
    let arena = Arena::new(1, 1);
    let mut importer = Importer::new(&arena, &pages, Sizes { window_pages: 64, chunk_pages: 1 << 14, group_pages: 48, filter_pages: 16 }).unwrap();
    let mut rng = Rng(seed);
    let mut slots: Vec<[u8; 32]> = (0..60_000u64).map(|at| {
        let mut key = rng.bytes32();
        if at % 8 < prefixes {
            key[..5].fill(0x9c);
        }
        key
    }).collect();
    slots.sort();
    importer.begin_shard(Range::WHOLE).unwrap();
    importer.begin_storage().unwrap();
    slots.iter().for_each(|slot| importer.slot(slot, &[0xee; 32]).unwrap());
    importer.account(&[7; 32], &AccountValue::empty()).unwrap();
    importer.finish_shard().unwrap();
    let groups = importer.take_groups().unwrap();
    drop(importer);
    let fills: Vec<u64> = groups.iter().filter(|(storage, _)| *storage != ACCOUNTS).flat_map(|(_, group)| group.leaves()).map(|leaf| pages.live().fill(leaf.page as u64) as u64).collect();
    let many = groups.iter().filter(|(storage, _)| *storage != ACCOUNTS).map(|(_, group)| group.len()).collect();
    finalize(path.as_slice(), &pages, &head(), groups, CodeLog::create(path.as_slice()).unwrap().sync().unwrap()).unwrap();
    sys::file::close(pages.fd).unwrap();
    let mut store = Store::open(path.as_slice(), config()).unwrap();
    let strays: Vec<[u8; 32]> = (0..4_000).map(|at| if at % 8 < prefixes { [&slots[0][..5], &rng.bytes32()[5..]].concat().try_into().unwrap() } else { rng.bytes32() }).collect();
    assert!(denied(&mut store, &[7; 32], strays.as_slice()) * 100 >= strays.len() * 90);
    assert_eq!(denied(&mut store, &[7; 32], slots.as_slice()), 0);
    slots.iter().for_each(|slot| assert_eq!(store.storage_hashed(&[7; 32], slot).unwrap(), U256::from_be_bytes(&[0xee; 32])));
    scrubbed(&mut store);
    drop(store);
    remove_files(path.as_slice());
    (fills, many)
}

#[test]
fn an_import_fills_its_pages_and_groups_whatever_the_keys_are() {
    let (fills, many) = filled_evenly(1, 0);
    assert!(fills.iter().sum::<u64>() * 100 >= fills.len() as u64 * page::CAPACITY as u64 * 94, "{} bytes in {} pages", fills.iter().sum::<u64>(), fills.len());
    assert!(many.len() > 10 && many.iter().all(|pages| (24..=48).contains(pages)), "{:?}", many);
    let (fills, many) = filled_evenly(2, 7);
    assert!(fills.iter().sum::<u64>() * 100 >= fills.len() as u64 * page::CAPACITY as u64 * 90, "{} bytes in {} pages", fills.iter().sum::<u64>(), fills.len());
    assert!(many.iter().all(|pages| *pages <= 48), "{:?}", many);
}

#[test]
fn accounts_with_one_key_head_are_imported_with_their_storages() {
    let path = prefix(9);
    remove_files(path.as_slice());
    let pages = open_pages(path.as_slice(), Pagefile::Fresh).unwrap();
    let arena = Arena::new(1, 1);
    let mut importer = Importer::new(&arena, &pages, Sizes { window_pages: 4, chunk_pages: 16, group_pages: 48, filter_pages: 16 }).unwrap();
    let mut rng = Rng(9);
    let mut model = Model { accounts: BTreeMap::new(), slots: BTreeMap::new(), codes: Vec::new(), large: ZERO };
    for _ in 0..12 {
        let mut key = rng.bytes32();
        key[..8].fill(0x77);
        model.accounts.insert(key, AccountValue { nonce: 1, ..AccountValue::empty() });
        (0..21).for_each(|_| drop(model.slots.insert((key, rng.bytes32()), rng.word(32))));
    }
    importer.begin_shard(Range::WHOLE).unwrap();
    for (key, value) in model.accounts.iter() {
        importer.begin_storage().unwrap();
        storage_of(&model, key).iter().for_each(|(slot, word)| importer.slot(slot, &word.to_be_bytes()).unwrap());
        importer.account(key, value).unwrap();
    }
    importer.finish_shard().unwrap();
    let groups = importer.take_groups().unwrap();
    drop(importer);
    finalize(path.as_slice(), &pages, &head(), groups, CodeLog::create(path.as_slice()).unwrap().sync().unwrap()).unwrap();
    sys::file::close(pages.fd).unwrap();
    let mut store = Store::open(path.as_slice(), config()).unwrap();
    assert!(dump(&mut store) == expect(&model));
    assert_eq!(model.accounts.keys().filter(|key| is_packed(&mut store, key) == Some(true)).count(), 1);
    drop(store);
    remove_files(path.as_slice());
}
