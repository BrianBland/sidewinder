use crate::state::{Config, Error, RootState, Stats};
use crate::subtrie::{combine, nibble_at, subtrie_ref, Fold, NODE_BRANCH, TAG_BRANCH, TAG_EMPTY, TAG_HASH};
use coil::io::path;
use coil::store::{BlockInfo, Store};
use coil::{AccountValue, ChangeSet};
use std::collections::{BTreeMap, BTreeSet};
use sys::numbers::{AT_FDCWD, O_CLOEXEC, O_RDWR};
use sysraw::PageBacking;
use trie::{HashBuilder, EMPTY_ROOT};
use u256::U256;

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
        let mut full = [0u8; 32];
        full[32 - len..32].copy_from_slice(&bytes[32 - len..32]);
        U256::from_be_bytes(&full)
    }

    fn key(&mut self, clustered: bool) -> [u8; 32] {
        let mut key = self.bytes32();
        if clustered {
            let shape = self.below(4);
            key[0] = 0xab;
            if shape >= 1 {
                key[1] = 0xc0 | (key[1] & 0x01);
            }
            if shape >= 2 {
                key[1] = 0xcd;
                key[2] = 0x70 | (key[2] & 0x03);
            }
            if shape >= 3 {
                key[2] = 0x7e;
                key[3] = key[3] & 0x1f;
            }
        }
        key
    }

    fn account(&mut self) -> AccountValue {
        let mut value = AccountValue::empty();
        value.nonce = self.below(1 << 20);
        value.balance = self.word();
        if self.below(3) == 0 {
            value.code_hash = self.bytes32();
        }
        value.storage_root = self.bytes32();
        value
    }
}

fn prefix(tag: u32) -> Vec<u8> {
    format!("/tmp/rootd-test-{}-{}", sys::thread::getpid(), tag).into_bytes()
}

fn remove_files(prefix: &[u8]) {
    for suffix in [".pages", ".dwb", ".journal", ".meta", ".code", ".frontier", ".rootd", ".fpages", ".fstate", ".fjournal"] {
        let name = path(prefix, suffix.as_bytes());
        let _ = sys::file::unlinkat(AT_FDCWD, name.as_slice(), 0);
    }
    let mut seq = 1u64;
    while seq < 4096 {
        coil::wal::remove_segment(prefix, seq);
        seq += 1;
    }
}

fn store_config() -> coil::Config {
    let mut config = coil::Config::new();
    config.pool_pages = 8192;
    config.ring_entries = 32;
    config.backing = PageBacking::Base;
    config.account_bits = 1;
    config.small_bits = 0;
    config.hot_account_sets = 16;
    config.hot_slot_sets = 16;
    config.undo_blocks = 4;
    config.wal_segment_bytes = 1 << 20;
    config.checkpoint_dirty_pages = 2048;
    config.checkpoint_blocks = 5;
    config
}

fn root_config(account_leaves: u64, storage_leaves: u64) -> Config {
    let mut config = Config::new();
    config.account_leaves = account_leaves;
    config.storage_leaves = storage_leaves;
    config.arena_bytes = 256 << 20;
    config.backing = PageBacking::Base;
    config
}

struct Model {
    accounts: BTreeMap<[u8; 32], AccountValue>,
    slots: BTreeMap<([u8; 32], [u8; 32]), U256>,
}

fn oracle_storage_root(model: &Model, account: &[u8; 32], builder: &mut HashBuilder) -> [u8; 32] {
    builder.reset();
    let mut leaf = Vec::new();
    for ((_, slot), value) in model.slots.range((*account, [0u8; 32])..=(*account, [0xffu8; 32])) {
        let bytes = value.to_be_bytes();
        let mut skip = 0usize;
        while skip < 31 && bytes[skip] == 0 {
            skip += 1;
        }
        leaf.clear();
        rlp::encode_bytes(&mut leaf, &bytes[skip..32]);
        builder.add_leaf(slot.as_slice(), leaf.as_slice()).unwrap();
    }
    builder.root()
}

fn oracle_root(model: &Model) -> ([u8; 32], BTreeMap<[u8; 32], [u8; 32]>) {
    let mut storage = HashBuilder::new();
    let mut top = HashBuilder::new();
    let mut roots = BTreeMap::new();
    let mut leaf = Vec::new();
    for (key, value) in model.accounts.iter() {
        let storage_root = oracle_storage_root(model, key, &mut storage);
        roots.insert(*key, storage_root);
        let balance = value.balance.to_be_bytes();
        let mut skip = 0usize;
        while skip < 32 && balance[skip] == 0 {
            skip += 1;
        }
        leaf.clear();
        let marker = rlp::begin_list(&mut leaf);
        rlp::encode_u64(&mut leaf, value.nonce);
        rlp::encode_bytes(&mut leaf, &balance[skip..32]);
        rlp::encode_bytes(&mut leaf, storage_root.as_slice());
        rlp::encode_bytes(&mut leaf, value.code_hash.as_slice());
        rlp::end_list(&mut leaf, marker);
        top.add_leaf(key.as_slice(), leaf.as_slice()).unwrap();
    }
    (top.root(), roots)
}

struct Harness {
    prefix: Vec<u8>,
    store: Store,
    state: RootState,
    model: Model,
    rng: Rng,
    block: u64,
    config: Config,
    heavy: Vec<[u8; 32]>,
    max_account_depth: usize,
    max_storage_depth: usize,
    saw_storage_untrack: bool,
    fills: u64,
    collapses: u64,
    apply_reads: u64,
}

impl Harness {
    fn new(tag: u32, seed: u64, account_leaves: u64, storage_leaves: u64) -> Harness {
        Harness::with_config(tag, seed, root_config(account_leaves, storage_leaves))
    }

    fn with_config(tag: u32, seed: u64, config: Config) -> Harness {
        let prefix = prefix(tag);
        remove_files(prefix.as_slice());
        let mut store = Store::create(prefix.as_slice(), store_config()).unwrap();
        let state = RootState::build(&mut store, config, 0).unwrap();
        assert!(state.root() == EMPTY_ROOT);
        Harness {
            prefix,
            store,
            state,
            model: Model { accounts: BTreeMap::new(), slots: BTreeMap::new() },
            rng: Rng(seed),
            block: 0,
            config,
            heavy: Vec::new(),
            max_account_depth: 0,
            max_storage_depth: 0,
            saw_storage_untrack: false,
            fills: 0,
            collapses: 0,
            apply_reads: 0,
        }
    }

    fn existing(&mut self, keys: &Vec<[u8; 32]>) -> Option<[u8; 32]> {
        if keys.len() == 0 {
            return None;
        }
        Some(keys[self.rng.below(keys.len() as u64) as usize])
    }

    fn block(&mut self, creates: u64, updates: u64, deletes: u64, slot_ops: u64, heavy_grow: u64, heavy_shrink: u64) {
        let mut changes = self.changes(creates, updates, deletes, slot_ops, heavy_grow, heavy_shrink);
        self.commit(&mut changes);
    }

    fn changes(&mut self, creates: u64, updates: u64, deletes: u64, slot_ops: u64, heavy_grow: u64, heavy_shrink: u64) -> ChangeSet {
        let keys: Vec<[u8; 32]> = self.model.accounts.keys().cloned().collect();
        let mut changes = ChangeSet::new();
        let mut deleted: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut touched: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut index = 0u64;
        while index < creates {
            let clustered = self.rng.below(3) == 0;
            let key = self.rng.key(clustered);
            let value = self.rng.account();
            changes.set_account_hashed(&key, &value);
            self.model.accounts.insert(key, value);
            touched.insert(key);
            if self.heavy.len() < 3 {
                self.heavy.push(key);
            }
            index += 1;
        }
        index = 0;
        while index < updates {
            if let Some(key) = self.existing(&keys) {
                if !deleted.contains(&key) {
                    let value = self.rng.account();
                    changes.set_account_hashed(&key, &value);
                    self.model.accounts.insert(key, value);
                    touched.insert(key);
                }
            }
            index += 1;
        }
        index = 0;
        while index < deletes {
            if let Some(key) = self.existing(&keys) {
                if !touched.contains(&key) && !deleted.contains(&key) && !self.heavy.contains(&key) {
                    changes.delete_account_hashed(&key);
                    self.model.accounts.remove(&key);
                    let doomed: Vec<([u8; 32], [u8; 32])> =
                        self.model.slots.range((key, [0u8; 32])..=(key, [0xffu8; 32])).map(|(pair, _)| *pair).collect();
                    for pair in doomed.iter() {
                        self.model.slots.remove(pair);
                    }
                    deleted.insert(key);
                }
            }
            index += 1;
        }
        index = 0;
        while index < slot_ops + heavy_grow + heavy_shrink {
            let heavy = index >= slot_ops && self.heavy.len() > 0;
            let account = if heavy {
                Some(self.heavy[self.rng.below(self.heavy.len() as u64) as usize])
            } else {
                self.existing(&keys)
            };
            index += 1;
            let account = match account {
                Some(account) => account,
                None => continue,
            };
            if deleted.contains(&account) || !self.model.accounts.contains_key(&account) {
                continue;
            }
            let shrink = if heavy { index > slot_ops + heavy_grow } else { self.rng.below(3) == 0 };
            if shrink {
                let from = (account, self.rng.bytes32());
                let found = self.model.slots.range(from..=(account, [0xffu8; 32])).next().map(|(pair, _)| *pair);
                match found {
                    Some(pair) => {
                        if self.rng.below(4) == 0 {
                            let value = self.rng.word();
                            changes.set_slot_hashed(&account, &pair.1, value);
                            self.model.slots.insert(pair, value);
                        } else {
                            changes.set_slot_hashed(&account, &pair.1, U256::ZERO);
                            self.model.slots.remove(&pair);
                        }
                    }
                    None => {
                        let missing = self.rng.bytes32();
                        if !self.model.slots.contains_key(&(account, missing)) {
                            changes.set_slot_hashed(&account, &missing, U256::ZERO);
                        }
                    }
                }
            } else {
                let clustered = self.rng.below(3) == 0;
                let slot = self.rng.key(clustered);
                let value = self.rng.word();
                changes.set_slot_hashed(&account, &slot, value);
                self.model.slots.insert((account, slot), value);
            }
        }
        changes
    }

    fn commit(&mut self, changes: &mut ChangeSet) {
        self.block += 1;
        let reads = self.store.reads_completed();
        let root = self.state.apply(&mut self.store, changes, self.block).unwrap();
        self.apply_reads = self.store.reads_completed() - reads;
        let mut hash = [0u8; 32];
        hash[0..8].copy_from_slice(&self.block.to_le_bytes());
        let info = BlockInfo { number: self.block, hash, parent_hash: [0u8; 32] };
        self.store.commit(&info, changes).unwrap();
        let (expected, roots) = oracle_root(&self.model);
        assert!(root == expected, "block {} root mismatch", self.block);
        let tracked = self.state.account_trie();
        assert!(tracked.count == self.model.accounts.len() as u64);
        if tracked.depth > self.max_account_depth {
            self.max_account_depth = tracked.depth;
        }
        let mut index = 0usize;
        while index < self.heavy.len() {
            let key = self.heavy[index];
            index += 1;
            match self.state.storage_trie(&key) {
                Some(trie) => {
                    let count = self.model.slots.range((key, [0u8; 32])..=(key, [0xffu8; 32])).count();
                    assert!(trie.count == count as u64);
                    if trie.depth > self.max_storage_depth {
                        self.max_storage_depth = trie.depth;
                    }
                }
                None => {
                    if self.max_storage_depth > 0 {
                        self.saw_storage_untrack = true;
                    }
                }
            }
            if let Some(expected_root) = roots.get(&key) {
                let stored = self.store.account_hashed(&key).unwrap().unwrap();
                assert!(stored.storage_root == *expected_root);
            }
        }
    }

    fn rebuild_matches(&mut self) {
        let fresh = RootState::build(&mut self.store, self.config, self.block).unwrap();
        assert!(fresh.root() == self.state.root());
        assert!(fresh.account_trie().count == self.state.account_trie().count);
    }

    fn reload(&mut self) {
        self.state.save(self.prefix.as_slice()).unwrap();
        snapshot_mode(self.prefix.as_slice(), 0o444);
        let loaded = RootState::load(self.prefix.as_slice(), self.config).unwrap();
        snapshot_mode(self.prefix.as_slice(), 0o644);
        assert!(loaded.root() == self.state.root());
        assert!(loaded.block() == self.block);
        assert!(loaded.account_trie() == self.state.account_trie());
        assert!(loaded.tracked_storage_tries() == self.state.tracked_storage_tries());
        self.absorb_stats();
        self.state = loaded;
    }

    fn absorb_stats(&mut self) {
        let stats = self.state.stats();
        self.fills += stats.fills;
        self.collapses += stats.collapses;
        self.state.reset_stats();
    }

    fn drain(&mut self) {
        while self.model.accounts.len() > 0 {
            let keys: Vec<[u8; 32]> = self.model.accounts.keys().cloned().collect();
            let mut changes = ChangeSet::new();
            let mut taken = 0usize;
            let stride = 1 + self.rng.below(3) as usize;
            let mut index = self.rng.below(stride as u64) as usize;
            while index < keys.len() && taken < 400 {
                let key = keys[index];
                changes.delete_account_hashed(&key);
                self.model.accounts.remove(&key);
                let doomed: Vec<([u8; 32], [u8; 32])> =
                    self.model.slots.range((key, [0u8; 32])..=(key, [0xffu8; 32])).map(|(pair, _)| *pair).collect();
                for pair in doomed.iter() {
                    self.model.slots.remove(pair);
                }
                taken += 1;
                index += stride;
            }
            self.commit(&mut changes);
        }
        assert!(self.state.root() == EMPTY_ROOT);
        assert!(self.state.account_trie().depth == 0);
        assert!(self.state.tracked_storage_tries() == 0);
    }

    fn state_pages(&self) -> usize {
        self.state.frontier_pages()
    }

    fn finish(self) {
        let prefix = self.prefix.clone();
        drop(self.store);
        remove_files(prefix.as_slice());
    }
}

fn lifecycle(tag: u32, seed: u64, account_leaves: u64, storage_leaves: u64, peak: u64, storage_peak: u64) {
    let mut harness = Harness::new(tag, seed, account_leaves, storage_leaves);
    let mut changes = ChangeSet::new();
    let lone = harness.rng.key(false);
    let value = harness.rng.account();
    changes.set_account_hashed(&lone, &value);
    harness.model.accounts.insert(lone, value);
    harness.commit(&mut changes);
    changes.clear();
    let slot = harness.rng.key(false);
    changes.set_slot_hashed(&lone, &slot, U256::from_u64(7));
    harness.model.slots.insert((lone, slot), U256::from_u64(7));
    harness.commit(&mut changes);
    changes.clear();
    changes.set_slot_hashed(&lone, &slot, U256::ZERO);
    harness.model.slots.remove(&(lone, slot));
    harness.commit(&mut changes);
    harness.heavy.push(lone);
    let grow_blocks = 24u64;
    let mut round = 0u64;
    while round < grow_blocks {
        harness.block(peak / grow_blocks + 1, 6, 2, 30, storage_peak / grow_blocks + 1, 0);
        if round % 7 == 3 {
            harness.reload();
        }
        if round % 11 == 5 {
            harness.rebuild_matches();
        }
        round += 1;
    }
    harness.rebuild_matches();
    round = 0;
    while round < 30 {
        harness.block(3, 6, peak / 40 + 1, 20, 0, storage_peak / 16 + 1);
        if round % 9 == 4 {
            harness.reload();
        }
        round += 1;
    }
    harness.rebuild_matches();
    round = 0;
    while round < 6 {
        harness.block(peak / 12 + 1, 4, 4, 20, storage_peak / 8 + 1, 0);
        round += 1;
    }
    harness.reload();
    harness.drain();
    harness.rebuild_matches();
    harness.block(5, 0, 0, 3, 4, 0);
    harness.reload();
    harness.block(40, 3, 1, 10, 40, 0);
    harness.rebuild_matches();
    harness.absorb_stats();
    assert!(harness.max_account_depth >= 2);
    assert!(harness.max_storage_depth >= 2);
    assert!(harness.saw_storage_untrack);
    assert!(harness.fills > 4 && harness.collapses > 4);
    harness.finish();
}

#[test]
fn lifecycle_dense_frontier() {
    let mut seed = 0u32;
    while seed < 6 {
        lifecycle(100 + seed, 0x51de_0001 + ((seed as u64) << 32), 1, 1, 700, 2600);
        seed += 1;
    }
}

#[test]
fn lifecycle_sparse_frontier() {
    let mut seed = 0u32;
    while seed < 4 {
        lifecycle(200 + seed, 0x51de_0002 + ((seed as u64) << 32), 2, 3, 1400, 5200);
        seed += 1;
    }
}

#[test]
fn memoised_slots_reuse_leaf_nodes_and_reach_the_same_roots_as_rescanning() {
    let mut runs: Vec<Stats> = Vec::new();
    for memo_leaves in [0usize, 1 << 16] {
        let mut config = root_config(1, 1);
        config.memo_leaves = memo_leaves;
        let mut harness = Harness::with_config(80 + runs.len() as u32, 0x3e30_0001, config);
        let mut round = 0u64;
        while round < 8 {
            harness.block(120, 4, 0, 40, 300, 0);
            round += 1;
        }
        harness.state.reset_stats();
        round = 0;
        while round < 40 {
            harness.block(2, 30, 1, 60, 40, 10);
            round += 1;
        }
        runs.push(harness.state.stats());
        harness.rebuild_matches();
        harness.finish();
    }
    let (plain, memo) = (runs[0], runs[1]);
    assert_eq!(plain.slots_refreshed, memo.slots_refreshed);
    assert_eq!(plain.memo_hits, 0);
    assert!(memo.memo_hits * 2 > memo.slots_refreshed);
    assert!(memo.leaves_scanned * 2 < plain.leaves_scanned);
    assert!(memo.leaves_hashed * 3 < plain.leaves_hashed);
}

#[test]
fn parallel_lanes_reach_the_serial_roots_with_identical_work() {
    let mut roots: Vec<Vec<[u8; 32]>> = Vec::new();
    let mut runs: Vec<Stats> = Vec::new();
    for lanes in [0usize, 4] {
        let mut config = root_config(1, 1);
        config.root_lanes = lanes;
        let mut harness = Harness::with_config(82 + runs.len() as u32, 0x3e30_0002, config);
        let mut seen: Vec<[u8; 32]> = Vec::new();
        let mut round = 0u64;
        while round < 6 {
            harness.block(120, 4, 0, 40, 300, 0);
            seen.push(harness.state.root());
            round += 1;
        }
        harness.state.reset_stats();
        round = 0;
        while round < 30 {
            harness.block(2, 30, 1, 60, 40, 10);
            seen.push(harness.state.root());
            round += 1;
        }
        round = 0;
        while round < 6 {
            harness.block(0, 2, 0, 10, 500, 60);
            seen.push(harness.state.root());
            round += 1;
        }
        runs.push(harness.state.stats());
        roots.push(seen);
        harness.rebuild_matches();
        harness.finish();
    }
    assert!(roots[0] == roots[1]);
    let (serial, lanes) = (runs[0], runs[1]);
    assert!(serial.storage_tries > 60);
    assert_eq!(serial.slots_refreshed, lanes.slots_refreshed);
    assert_eq!(serial.leaves_hashed, lanes.leaves_hashed);
    assert_eq!(serial.nodes_hashed, lanes.nodes_hashed);
    assert_eq!(serial.memo_hits, lanes.memo_hits);
    assert_eq!(serial.account_lanes, 0);
    assert!(lanes.account_lanes > 0);
    assert_eq!(serial.storage_lanes, 0);
    assert!(lanes.storage_lanes > 0);
}

#[test]
fn hinted_touches_load_every_page_the_root_reads() {
    let mut reads: Vec<u64> = Vec::new();
    for hinted in [false, true] {
        let mut harness = Harness::with_config(84 + reads.len() as u32, 0x3e30_0004, root_config(1, 8));
        let mut round = 0u64;
        while round < 6 {
            harness.block(200, 4, 0, 40, 400, 0);
            round += 1;
        }
        assert!(harness.state.account_trie().depth > 0);
        harness.store.checkpoint().unwrap();
        let prefix = harness.prefix.clone();
        harness.store = Store::open(prefix.as_slice(), store_config()).unwrap();
        let mut changes = harness.changes(2, 30, 0, 60, 40, 10);
        if hinted {
            let mut touches: Vec<([u8; 32], Option<[u8; 32]>)> = Vec::new();
            for change in changes.accounts.iter() {
                touches.push((change.key, None));
            }
            for change in changes.slots.iter() {
                touches.push((change.account_key, Some(change.slot_key)));
            }
            harness.state.hint(&mut harness.store, touches.as_slice());
            while harness.store.prefetch_poll(true).unwrap() > 0 {}
            assert!(harness.state.stats().hinted_ranges > 0);
        }
        harness.commit(&mut changes);
        reads.push(harness.apply_reads);
        harness.finish();
    }
    assert!(reads[0] > 0);
    assert_eq!(reads[1], 0);
}

#[test]
fn lifecycle_three_levels() {
    let mut harness = Harness::new(3, 0x51de_0003, 1, 1);
    let mut round = 0u64;
    while round < 12 {
        harness.block(400, 20, 5, 40, 1300, 0);
        round += 1;
    }
    assert!(harness.max_account_depth >= 3);
    assert!(harness.max_storage_depth >= 3);
    harness.reload();
    harness.rebuild_matches();
    round = 0;
    while round < 10 {
        harness.block(2, 10, 430, 30, 0, 1500);
        round += 1;
    }
    harness.drain();
    harness.finish();
}

fn chain_keys(shared_nibbles: usize, count: usize, rng: &mut Rng) -> Vec<[u8; 32]> {
    let mut keys = Vec::new();
    let mut index = 0usize;
    while index < count {
        let mut key = rng.bytes32();
        let mut position = 0usize;
        while position < shared_nibbles {
            if position % 2 == 0 {
                key[position / 2] = (key[position / 2] & 0x0f) | 0x50;
            } else {
                key[position / 2] = (key[position / 2] & 0xf0) | 0x05;
            }
            position += 1;
        }
        keys.push(key);
        index += 1;
    }
    keys
}

#[test]
fn collapse_across_frontier_boundary() {
    let mut shared = 1usize;
    while shared <= 5 {
        let mut harness = Harness::new(10 + shared as u32, 0x51de_0100 + shared as u64, 1, 1);
        let keys = chain_keys(shared, 300, &mut Rng(77 + shared as u64));
        let owner = keys[0];
        let mut changes = ChangeSet::new();
        let mut index = 0usize;
        while index < keys.len() {
            let value = harness.rng.account();
            changes.set_account_hashed(&keys[index], &value);
            harness.model.accounts.insert(keys[index], value);
            changes.set_slot_hashed(&owner, &keys[index], U256::from_u64(index as u64 + 1));
            harness.model.slots.insert((owner, keys[index]), U256::from_u64(index as u64 + 1));
            index += 1;
        }
        harness.heavy.push(owner);
        harness.commit(&mut changes);
        assert!(harness.state.account_trie().depth == 2);
        assert!(harness.state.storage_trie(&owner).unwrap().depth == 2);
        let before = harness.state.stats();
        let mut left = keys.len();
        while left > 1 {
            let step = if left > 40 { 23 } else if left > 4 { 3 } else { 1 };
            changes.clear();
            let mut taken = 0usize;
            while taken < step && left > 1 {
                left -= 1;
                let key = keys[left];
                changes.delete_account_hashed(&key);
                harness.model.accounts.remove(&key);
                changes.set_slot_hashed(&owner, &key, U256::ZERO);
                harness.model.slots.remove(&(owner, key));
                taken += 1;
            }
            harness.commit(&mut changes);
            changes.clear();
            let fresh = harness.rng.account();
            changes.set_account_hashed(&owner, &fresh);
            harness.model.accounts.insert(owner, fresh);
            changes.set_slot_hashed(&owner, &keys[0], U256::from_u64(left as u64 + 1000));
            harness.model.slots.insert((owner, keys[0]), U256::from_u64(left as u64 + 1000));
            harness.commit(&mut changes);
        }
        let after = harness.state.stats();
        assert!(after.chain_recomputes > before.chain_recomputes || shared < 3);
        harness.rebuild_matches();
        harness.drain();
        harness.finish();
        shared += 1;
    }
}

#[test]
fn single_survivor_under_deep_frontier() {
    let mut harness = Harness::new(30, 0x51de_0200, 1, 1);
    let mut rng = Rng(4242);
    let mut keys = Vec::new();
    let mut index = 0usize;
    while index < 280 {
        keys.push(rng.bytes32());
        index += 1;
    }
    let mut changes = ChangeSet::new();
    index = 0;
    while index < keys.len() {
        let value = harness.rng.account();
        changes.set_account_hashed(&keys[index], &value);
        harness.model.accounts.insert(keys[index], value);
        index += 1;
    }
    harness.commit(&mut changes);
    assert!(harness.state.account_trie().depth == 2);
    changes.clear();
    index = 0;
    while index < keys.len() {
        let same_top = nibble_at(&keys[index], 0) == nibble_at(&keys[0], 0);
        if !same_top || index % 2 == 1 {
            if harness.model.accounts.remove(&keys[index]).is_some() {
                changes.delete_account_hashed(&keys[index]);
            }
        }
        index += 1;
    }
    harness.commit(&mut changes);
    changes.clear();
    index = 1;
    while index < keys.len() {
        if harness.model.accounts.remove(&keys[index]).is_some() {
            changes.delete_account_hashed(&keys[index]);
        }
        index += 1;
    }
    harness.commit(&mut changes);
    assert!(harness.state.account_trie().count == 1);
    assert!(harness.state.stats().chain_recomputes > 0);
    harness.rebuild_matches();
    harness.finish();
}

#[test]
fn plain_changes_patch_storage_roots() {
    let mut harness = Harness::new(40, 0x51de_0300, 1, 1);
    let mut changes = ChangeSet::new();
    let mut addresses = Vec::new();
    let mut index = 0u8;
    while index < 40 {
        let mut address = [0u8; 20];
        address[0] = index;
        address[19] = 0x5a;
        let value = harness.rng.account();
        changes.set_account(&address, &value);
        harness.model.accounts.insert(keccak::keccak256_20(&address), value);
        addresses.push(address);
        index += 1;
    }
    harness.commit(&mut changes);
    let mut round = 0u64;
    while round < 6 {
        changes.clear();
        let mut pick = 0usize;
        while pick < addresses.len() {
            let address = addresses[pick];
            let account_key = keccak::keccak256_20(&address);
            let mut slot = [0u8; 32];
            slot[31] = round as u8;
            slot[0] = pick as u8;
            let value = harness.rng.word();
            changes.set_slot(&address, &slot, value);
            harness.model.slots.insert((account_key, keccak::keccak256_32(&slot)), value);
            pick += 3;
        }
        harness.commit(&mut changes);
        let (_, roots) = oracle_root(&harness.model);
        pick = 0;
        while pick < addresses.len() {
            let stored = harness.store.account(&addresses[pick]).unwrap().unwrap();
            assert!(stored.storage_root == roots[&keccak::keccak256_20(&addresses[pick])]);
            pick += 1;
        }
        round += 1;
    }
    harness.finish();
}

#[test]
fn invalid_changes_poison() {
    let mut harness = Harness::new(50, 0x51de_0400, 1, 1);
    let mut changes = ChangeSet::new();
    let key = harness.rng.bytes32();
    let slot = harness.rng.bytes32();
    changes.set_slot_hashed(&key, &slot, U256::ZERO);
    assert!(harness.state.apply(&mut harness.store, &mut changes, 1) == Ok(EMPTY_ROOT));
    changes.clear();
    changes.set_slot_hashed(&key, &slot, U256::ONE);
    assert!(harness.state.apply(&mut harness.store, &mut changes, 1) == Err(Error::OrphanStorage));
    assert!(harness.state.apply(&mut harness.store, &mut changes, 1) == Err(Error::Poisoned));
    let mut fresh = RootState::build(&mut harness.store, harness.config, 0).unwrap();
    changes.clear();
    changes.delete_account_hashed(&key);
    changes.set_slot_hashed(&key, &slot, U256::ONE);
    assert!(fresh.apply(&mut harness.store, &mut changes, 1) == Err(Error::InvalidChange));
    harness.finish();
}

#[test]
fn corrupt_snapshot_rejected() {
    let mut harness = Harness::new(60, 0x51de_0500, 1, 1);
    harness.block(300, 0, 0, 0, 80, 0);
    harness.state.save(harness.prefix.as_slice()).unwrap();
    let name = path(harness.prefix.as_slice(), b".rootd".as_slice());
    let fd = sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
    let mut byte = [0u8; 1];
    assert!(sys::file::pread(fd, byte.as_mut_slice(), 130).unwrap() == 1);
    byte[0] ^= 0x10;
    assert!(sys::file::pwrite(fd, byte.as_slice(), 130).unwrap() == 1);
    sys::file::close(fd).unwrap();
    assert!(RootState::load(harness.prefix.as_slice(), harness.config).is_err());
    byte[0] ^= 0x10;
    let fd = sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
    assert!(sys::file::pwrite(fd, byte.as_slice(), 130).unwrap() == 1);
    sys::file::close(fd).unwrap();
    let loaded = RootState::load(harness.prefix.as_slice(), harness.config).unwrap();
    assert!(loaded.root() == harness.state.root());
    harness.finish();
}

#[test]
fn level_refs_compose_to_builder_root() {
    let mut rng = Rng(0x51de_0600);
    let mut fold = Fold::new();
    let mut round = 0usize;
    while round < 40 {
        let count = 2 + rng.below(60) as usize;
        let mut leaves: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
        while leaves.len() < count {
            let mut value = Vec::new();
            rlp::encode_bytes(&mut value, &rng.bytes32()[0..1 + rng.below(31) as usize]);
            leaves.insert(rng.bytes32(), value);
        }
        let mut builder = HashBuilder::new();
        for (key, value) in leaves.iter() {
            builder.add_leaf(key.as_slice(), value.as_slice()).unwrap();
        }
        let expected = builder.root();
        let mut tags = [TAG_EMPTY; 16];
        let mut refs = [0u8; 512];
        let mut present = 0usize;
        let mut nibble = 0usize;
        while nibble < 16 {
            let mut keys = Vec::new();
            let mut values: Vec<&[u8]> = Vec::new();
            for (key, value) in leaves.iter() {
                if nibble_at(key, 0) as usize == nibble {
                    keys.push(*key);
                    values.push(value.as_slice());
                }
            }
            if let Some(sub) = subtrie_ref(&mut fold, 1, keys.as_slice(), values.as_slice()).unwrap() {
                let hash = sub.node.as_hash().unwrap();
                refs[nibble * 32..nibble * 32 + 32].copy_from_slice(hash.as_slice());
                tags[nibble] = if sub.branch { TAG_BRANCH } else { TAG_HASH };
                present += 1;
            }
            nibble += 1;
        }
        if present >= 2 {
            let mut node = Vec::new();
            let (kind, _) = combine(tags.as_slice(), refs.as_slice(), &mut node);
            assert!(kind == NODE_BRANCH);
            assert!(keccak::keccak256(node.as_slice()) == expected);
        }
        round += 1;
    }
}

fn snapshot_mode(prefix: &[u8], mode: u32) {
    for suffix in [".rootd", ".frontier"] {
        let mut name = prefix.to_vec();
        name.extend_from_slice(suffix.as_bytes());
        name.push(0);
        let fd = sys::file::openat(sys::numbers::AT_FDCWD, name.as_slice(), sys::numbers::O_RDONLY | sys::numbers::O_CLOEXEC, 0).unwrap();
        sysraw::file::fchmod(fd, mode).unwrap();
        sys::file::close(fd).unwrap();
    }
}

fn truncate_tail(prefix: &[u8], suffix: &[u8]) {
    let name = path(prefix, suffix);
    let fd = sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CLOEXEC, 0).unwrap();
    let len = sysraw::file::size(fd).unwrap();
    sys::file::ftruncate(fd, len - 1).unwrap();
    sys::file::close(fd).unwrap();
}

#[test]
fn persisted_frontier_resumes_after_crashes() {
    let mut harness = Harness::new(70, 0x51de_0700, 1, 1);
    let saved = prefix(71);
    remove_files(saved.as_slice());
    harness.block(6000, 0, 0, 0, 80, 0);
    assert!(harness.state.account_trie().depth >= 3);
    let full = harness.state.persist(saved.as_slice()).unwrap();
    assert!(full == harness.state_pages());
    let mut persisted_root = harness.state.root();
    let mut round = 0u32;
    while round < 9 {
        harness.block(12, 30, 4, 50, 2, 1);
        let root = harness.state.root();
        let block = harness.state.block();
        let fault = (round % 3) as u8;
        let written = if fault == 0 {
            harness.state.persist(saved.as_slice()).unwrap()
        } else {
            harness.state.persist_interrupted(saved.as_slice(), fault).unwrap()
        };
        assert!(written > 0 && written <= harness.state_pages());
        let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
        assert!(resumed.root() == root && resumed.block() == block);
        assert!(resumed.account_trie() == harness.state.account_trie());
        assert!(resumed.tracked_storage_tries() == harness.state.tracked_storage_tries());
        harness.state = resumed;
        persisted_root = root;
        round += 1;
    }
    harness.rebuild_matches();
    harness.block(0, 1, 0, 0, 0, 0);
    let small = harness.state.persist(saved.as_slice()).unwrap();
    assert!(small > 0 && small * 4 < harness.state_pages() && small <= 3 * (harness.state.account_trie().depth + 1));
    persisted_root = harness.state.root();
    harness.block(12, 30, 4, 50, 2, 1);
    harness.state.persist_interrupted(saved.as_slice(), 3).unwrap();
    harness.state = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(harness.state.root() == persisted_root);
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn torn_journal_resumes_at_the_previous_persist() {
    let mut harness = Harness::new(74, 0x51de_0740, 1, 1);
    let saved = prefix(75);
    remove_files(saved.as_slice());
    harness.block(4000, 0, 0, 0, 60, 0);
    harness.state.persist(saved.as_slice()).unwrap();
    let persisted_root = harness.state.root();
    harness.block(12, 30, 4, 50, 2, 1);
    harness.state.persist_interrupted(saved.as_slice(), 1).unwrap();
    truncate_tail(saved.as_slice(), b".fjournal".as_slice());
    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(resumed.root() == persisted_root);
    assert!(resumed.root() != harness.state.root());
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn background_persist_captures_the_block_it_began_at() {
    let mut harness = Harness::new(72, 0x51de_0720, 1, 1);
    let saved = prefix(73);
    remove_files(saved.as_slice());
    harness.block(4000, 0, 0, 0, 60, 0);
    harness.state.persist(saved.as_slice()).unwrap();
    let mut round = 0u32;
    while round < 4 {
        if round % 2 == 0 {
            harness.block(3000, 60, 8, 80, 40, 1);
        } else {
            harness.block(12, 30, 4, 50, 2, 1);
        }
        let root = harness.state.root();
        let block = harness.state.block();
        let trie = harness.state.account_trie();
        let job = harness.state.persist_begin(saved.as_slice()).unwrap();
        harness.block(10, 25, 3, 40, 2, 1);
        harness.block(10, 25, 3, 40, 2, 1);
        assert!(harness.state.root() != root);
        assert!(job.run().unwrap() == job.pages() && job.pages() > 0);
        harness.state.recycle(job.into_image());
        let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
        assert!(resumed.root() == root && resumed.block() == block && resumed.account_trie() == trie);
        round += 1;
    }
    let job = harness.state.persist_begin(saved.as_slice()).unwrap();
    job.run().unwrap();
    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(resumed.root() == harness.state.root() && resumed.block() == harness.state.block());
    assert!(resumed.account_trie() == harness.state.account_trie());
    assert!(resumed.tracked_storage_tries() == harness.state.tracked_storage_tries());
    harness.state = resumed;
    harness.rebuild_matches();
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn paced_persist_holds_its_rate_until_hurried_and_resumes_at_its_block() {
    let mut harness = Harness::new(76, 0x51de_0760, 1, 1);
    let saved = prefix(77);
    remove_files(saved.as_slice());
    harness.block(4000, 0, 0, 0, 60, 0);
    harness.state.persist(saved.as_slice()).unwrap();
    harness.block(3000, 60, 8, 80, 40, 1);
    let job = harness.state.persist_begin(saved.as_slice()).unwrap();
    let bytes = 2 * (job.pages() * coil::frontier::PAGE) as u64;
    let rate = bytes * 4;
    let began = sys::time::monotonic_nanos();
    job.run_paced(rate, &std::sync::atomic::AtomicBool::new(false)).unwrap();
    assert!(sys::time::monotonic_nanos() - began >= 240_000_000);
    harness.state.recycle(job.into_image());
    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(resumed.root() == harness.state.root());
    harness.block(3000, 60, 8, 80, 40, 1);
    let job = harness.state.persist_begin(saved.as_slice()).unwrap();
    let hurry = std::sync::atomic::AtomicBool::new(false);
    let began = sys::time::monotonic_nanos();
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| job.run_paced(bytes / 600, &hurry).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!writer.is_finished());
        hurry.store(true, std::sync::atomic::Ordering::Release);
    });
    assert!(sys::time::monotonic_nanos() - began < 60_000_000_000);
    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(resumed.root() == harness.state.root() && resumed.block() == harness.state.block());
    harness.state = resumed;
    harness.rebuild_matches();
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn lane_split_copies_and_hashes_every_page_like_a_serial_pass() {
    let page = coil::frontier::PAGE;
    let mut rng = 0x1a4e_5eedu64;
    let mut arena: Vec<u8> = Vec::new();
    arena.resize(64 * page, 0u8);
    let mut index = 0usize;
    while index < arena.len() {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        arena[index] = (rng >> 56) as u8;
        index += 1;
    }
    let pages: Vec<u32> = vec![63, 0, 17, 18, 5, 40, 41, 2, 33, 9, 60, 1, 22, 50, 7, 31, 12, 44, 3, 58, 26, 37, 11, 48, 19, 55, 6, 29, 14, 61, 35, 24, 52, 8, 46, 21, 39];
    let mut lanes = 1usize;
    while lanes <= 9 {
        let mut data: Vec<u8> = Vec::new();
        data.resize(pages.len() * page, 0xeeu8);
        let mut fresh: Vec<u64> = Vec::new();
        fresh.resize(pages.len(), 0u64);
        crate::state::copy_and_hash(arena.as_slice(), pages.as_slice(), data.as_mut_slice(), fresh.as_mut_slice(), lanes);
        let mut at = 0usize;
        while at < pages.len() {
            let id = pages[at] as usize;
            let source = &arena[id * page..id * page + page];
            assert!(&data[at * page..at * page + page] == source);
            assert!(fresh[at] == coil::frontier::page_hash(id, source));
            at += 1;
        }
        lanes += 1;
    }
}
