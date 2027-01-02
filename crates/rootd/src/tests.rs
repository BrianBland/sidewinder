use crate::fans::Fans;
use crate::fill::Owner;
use crate::lanes::{Lane, Write};
use crate::lookout::{Lookout, Older, Trodden, Twig};
use roots::fan::Fan;
use roots::leaf::{Leaf, LeafValue};
use crate::image::Images;
use crate::state::{Config, Error, RootState, Stats};
use crate::strip::{CellRef, Strip};
use crate::subtrie::{combine, encode_account_leaf, encode_slot_leaf, nibble_at, prefix_end, prefix_of, prefix_start, NODE_BRANCH, TAG_BRANCH, TAG_EMPTY, TAG_HASH};
use coil::Leaves as _;
use coil::frontier::Place;
use coil::io::path;
use coil::page::PAGE_SIZE;
use coil::codec::Home;
use coil::store::{BlockInfo, Store};
use coil::{AccountValue, ChangeSet};
use std::collections::{BTreeMap, BTreeSet};
use sys::numbers::AT_FDCWD;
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
    for suffix in [".pages", ".tab0", ".tab1", ".gen0", ".gen1", ".meta", ".code", ".cidx", ".tops0", ".tops1"] {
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
    config.group_pages = 4;
    config.hot_account_sets = 16;
    config.hot_slot_sets = 16;
    config.undo_blocks = 16;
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

type Leaves = BTreeMap<[u8; 32], Vec<u8>>;

fn probes(leaves: &Leaves, rng: &mut Rng) -> Vec<[u8; 32]> {
    let mut probes = vec![rng.bytes32(), [0u8; 32], [0xffu8; 32]];
    let keys: Vec<[u8; 32]> = leaves.keys().copied().collect();
    if keys.is_empty() {
        return probes;
    }
    for _ in 0..6 {
        let known = keys[rng.below(keys.len() as u64) as usize];
        let mut near = known;
        let reach = if rng.below(2) == 0 { 24 } else { 256 };
        let bit = rng.below(reach) as usize;
        near[bit / 8] ^= 0x80 >> (bit % 8);
        probes.push(known);
        probes.push(near);
    }
    probes
}

fn plain_trie(leaves: &Leaves, probes: &[[u8; 32]]) -> HashBuilder {
    let targets: Vec<&[u8]> = probes.iter().map(|key| key.as_slice()).collect();
    let mut plain = HashBuilder::new();
    plain.set_proof_targets(targets.as_slice()).unwrap();
    for (key, value) in leaves.iter() {
        plain.add_leaf(key.as_slice(), value.as_slice()).unwrap();
    }
    plain
}

fn check_trie(lookout: &Lookout, place: Option<Place>, root: &[u8; 32], leaves: &Leaves, rng: &mut Rng, seen: &mut [u64; 4]) {
    let probes = probes(leaves, rng);
    let mut plain = plain_trie(leaves, &probes);
    assert!(plain.root() == *root);
    let mut trodden = Trodden::new();
    for key in probes {
        let climb = lookout.climb(place, root, &key, &mut trodden).unwrap();
        let mut nodes = climb.nodes;
        if let Some(hang) = climb.hang {
            let start = prefix_start(hang.prefix, hang.depth);
            let end = prefix_end(hang.prefix, hang.depth);
            let under: Vec<([u8; 32], Vec<u8>)> =
                leaves.range(start..).take_while(|(key, _)| end.is_none_or(|end| **key < end)).map(|(key, value)| (*key, value.clone())).collect();
            seen[2] += (hang.from < hang.depth) as u64;
            let twig = Twig::grow(under.clone(), hang.from);
            assert!(hang.holds(&twig));
            twig.collect(&key, &mut nodes);
            if let Some((_, short)) = under.split_last() {
                assert!(!hang.holds(&Twig::grow(short.to_vec(), hang.from)));
            }
        }
        seen[3] += nodes.iter().any(|node| node[0] < 0xf8 && node.len() > 33 && trie::decode_node(node).is_ok_and(|node| matches!(node, trie::Node::Extension { .. }))) as u64;
        let mut expected: Vec<&[u8]> = Vec::new();
        assert!(plain.proof().proof_for(key.as_slice(), &mut expected));
        let views: Vec<&[u8]> = nodes.iter().map(|node| node.as_slice()).collect();
        assert!(views == expected);
        let value = trie::verify_proof(root, key.as_slice(), views.as_slice()).unwrap();
        assert!(value == leaves.get(&key).map(|value| value.as_slice()));
        seen[value.is_some() as usize] += 1;
    }
}

#[test]
fn twigs_with_inlined_nodes_prove_like_the_plain_trie() {
    let mut rng = Rng(0x7716);
    let mut inlined = 0u64;
    for _ in 0..400 {
        let base = rng.bytes32();
        let mut leaves: Leaves = BTreeMap::new();
        for _ in 0..1 + rng.below(20) {
            let mut key = base;
            let keep = 24 + rng.below(8) as usize;
            key[keep..].copy_from_slice(&rng.bytes32()[keep..]);
            let mut value: Vec<u8> = Vec::new();
            encode_slot_leaf(&mut value, U256::from_u64(1 + rng.below(0xffff)));
            leaves.insert(key, value);
        }
        let probes = probes(&leaves, &mut rng);
        let mut plain = plain_trie(&leaves, &probes);
        let twig = Twig::grow(leaves.iter().map(|(key, value)| (*key, value.clone())).collect(), 0);
        assert!(twig.root() == Some(plain.root()));
        for key in probes {
            let mut nodes: Vec<Vec<u8>> = Vec::new();
            twig.collect(&key, &mut nodes);
            let mut expected: Vec<&[u8]> = Vec::new();
            assert!(plain.proof().proof_for(key.as_slice(), &mut expected));
            assert!(nodes == expected);
            for node in nodes.iter() {
                if let trie::Node::Branch { children, .. } = trie::decode_node(node).unwrap() {
                    inlined += children.iter().filter(|child| matches!(child, trie::ChildRef::Inline(_))).count() as u64;
                }
            }
        }
    }
    assert!(inlined > 1000);
}

struct Past {
    block: u64,
    root: [u8; 32],
    accounts: BTreeMap<[u8; 32], AccountValue>,
    slots: BTreeMap<([u8; 32], [u8; 32]), U256>,
    heavy: Vec<[u8; 32]>,
}

fn leaves_of(model: &Model, roots: &BTreeMap<[u8; 32], [u8; 32]>, some: &[[u8; 32]]) -> (Leaves, Vec<([u8; 32], Leaves)>) {
    let mut accounts: Leaves = BTreeMap::new();
    for (key, value) in model.accounts.iter() {
        let mut leaf = Vec::new();
        encode_account_leaf(&mut leaf, &AccountValue { storage_root: roots[key], ..*value });
        accounts.insert(*key, leaf);
    }
    let mut storages: Vec<([u8; 32], Leaves)> = Vec::new();
    for key in some.iter().filter(|key| roots.contains_key(*key)) {
        let mut slots: Leaves = BTreeMap::new();
        for ((_, slot), value) in model.slots.range((*key, [0u8; 32])..=(*key, [0xffu8; 32])) {
            let mut leaf = Vec::new();
            encode_slot_leaf(&mut leaf, *value);
            slots.insert(*slot, leaf);
        }
        storages.push((*key, slots));
    }
    (accounts, storages)
}

type Known = BTreeMap<([u8; 32], usize, usize), (u8, [u8; 32])>;

struct Logged {
    block: u64,
    depths: BTreeMap<[u8; 32], usize>,
    olds: Known,
}

const ACCOUNTS: [u8; 32] = [0u8; 32];

fn top_of(leaves: &[([u8; 32], Vec<u8>)], level: usize) -> (u8, [u8; 32]) {
    let twig = Twig::grow(leaves.to_vec(), level);
    let (Some(first), Some(last)) = (leaves.first(), leaves.last()) else { return (0, [0u8; 32]) };
    crate::subtrie::ref_entry(&twig.top(), leaves.len() > 1 && roots::leaf::shared_nibbles(&first.0, &last.0) == level)
}

fn tops_of(leaves: &Leaves, level: usize) -> BTreeMap<usize, (u8, [u8; 32])> {
    let all: Vec<([u8; 32], Vec<u8>)> = leaves.iter().map(|(key, value)| (*key, value.clone())).collect();
    all.chunk_by(|left, right| prefix_of(&left.0, level) == prefix_of(&right.0, level)).map(|some| (prefix_of(&some[0].0, level), top_of(some, level))).collect()
}

fn lacks(roots: &RootState, state: crate::TrieState, level: usize, index: usize) -> bool {
    level > roots.arena.frontier.known(state.id) && roots.arena.tops(state.id).chunk_missing(level, index).is_some()
}

struct Harness {
    logs: Option<Vec<Logged>>,
    older: [u64; 7],
    lookout: Lookout,
    proofs: [u64; 4],
    dice: Rng,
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
    refused: u64,
    apply_reads: u64,
    apply_misses: u64,
    grown: u64,
    paced: bool,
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
            logs: None,
            older: [0; 7],
            lookout: state.lookout(),
            proofs: [0; 4],
            dice: Rng(seed ^ 0x00d1_ce00),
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
            refused: 0,
            apply_reads: 0,
            apply_misses: 0,
            grown: 0,
            paced: false,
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
        let (reads, misses) = (self.store.reads_completed(), self.store.stats().page_misses);
        let depths = self.depths();
        let version = self.lookout.version();
        let root = self.state.apply(&mut self.store, changes, self.block).unwrap();
        self.log(depths, version);
        self.apply_reads = self.store.reads_completed() - reads;
        self.apply_misses = self.store.stats().page_misses - misses;
        let mut hash = [0u8; 32];
        hash[0..8].copy_from_slice(&self.block.to_le_bytes());
        let info = BlockInfo { number: self.block, hash, parent_hash: [0u8; 32] };
        self.store.commit(&info, changes).unwrap();
        let (expected, roots) = oracle_root(&self.model);
        assert!(root == expected, "block {} root mismatch", self.block);
        if !self.paced || self.dice.below(3) == 0 {
            self.advance();
            assert!(self.state.root() == expected);
        }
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
        if self.block % 4 == 0 || self.model.accounts.len() < 100 {
            self.check_proofs(&root, &roots);
        }
    }

    fn depths(&self) -> BTreeMap<[u8; 32], usize> {
        let mut depths = BTreeMap::from([(ACCOUNTS, self.state.account_trie().depth)]);
        depths.extend(self.heavy.iter().map(|key| (*key, self.depth_of(key))));
        depths
    }

    fn keep_logs(&mut self) {
        self.logs = Some(Vec::new());
        self.state.keep_olds();
    }

    fn log(&mut self, depths: BTreeMap<[u8; 32], usize>, version: u64) {
        let taken = self.state.take_olds();
        assert!(taken.version == self.lookout.version());
        let Some(logs) = self.logs.as_mut() else {
            assert!(taken.version == 0 && taken.list.is_empty());
            return;
        };
        assert!(taken.version > version);
        let mut olds: Known = BTreeMap::new();
        for old in taken.list {
            olds.entry((old.trie, old.level as usize, old.prefix as usize)).or_insert((old.tag, old.bytes));
        }
        logs.push(Logged { block: self.block, depths, olds });
    }

    fn check_older(&mut self, past: &[Past]) {
        let Some(logs) = self.logs.take() else { return };
        let first = logs.first().map_or(self.block, |log| log.block - 1);
        let Some(then) = past.get(self.dice.below(past.len() as u64) as usize).filter(|then| then.block >= first) else {
            self.logs = Some(logs);
            return;
        };
        let since: Vec<&Logged> = logs.iter().filter(|log| log.block > then.block).collect();
        assert!(since.iter().enumerate().all(|(at, log)| log.block == then.block + 1 + at as u64) && since.len() as u64 == self.block - then.block);
        let model = Model { accounts: then.accounts.clone(), slots: then.slots.clone() };
        let (root, roots) = oracle_root(&model);
        assert!(root == then.root);
        let (accounts, storages) = leaves_of(&model, &roots, &then.heavy);
        self.check_older_trie(&since, &ACCOUNTS, &root, &accounts);
        for (key, slots) in storages.iter() {
            self.check_older_trie(&since, key, &roots[key], slots);
        }
        self.logs = Some(logs);
    }

    fn check_older_trie(&mut self, since: &[&Logged], trie: &[u8; 32], root: &[u8; 32], leaves: &Leaves) {
        let state = if *trie == ACCOUNTS { self.state.account_trie() } else { self.state.storage_trie(trie).unwrap_or(crate::TrieState::untracked()) };
        let place = if *trie == ACCOUNTS { self.lookout.accounts() } else { self.lookout.storage(trie) };
        assert!(place.map_or(0, |place| place.depth) == state.depth);
        let least = since.iter().map(|log| log.depths.get(trie).copied().unwrap_or(0)).min().unwrap_or(state.depth).min(state.depth);
        let old = |level: usize, prefix: usize| since.iter().find_map(|log| log.olds.get(&(*trie, level, prefix)).copied());
        let entries = self.state.entries(state);
        let mut chained = BTreeSet::new();
        for level in (0..least).rev() {
            let tops = tops_of(leaves, level);
            let below = tops_of(leaves, level + 1);
            for prefix in tops.keys() {
                let kids: Vec<u8> = below.range(prefix * 16..prefix * 16 + 16).map(|(_, top)| top.0).collect();
                if kids.len() == 1 && kids[0] != crate::subtrie::TAG_BRANCH {
                    chained.insert((level, *prefix));
                }
            }
            if level % 2 == 0 {
                continue;
            }
            let from = (0..level).map(|above| 1usize << (4 * above)).sum::<usize>();
            for prefix in 0..1usize << (4 * level) {
                let kept = old(level, prefix);
                if kept.is_none() && self.lacks(state, level, prefix) {
                    self.older[6] += 1;
                    continue;
                }
                self.older[0] += kept.is_some() as u64;
                assert!(kept.unwrap_or(entries[from + prefix]) == tops.get(&prefix).copied().unwrap_or((0, [0u8; 32])), "level {} prefix {:x} {} blocks back", level, prefix, since.len());
            }
        }
        let probes = probes(leaves, &mut self.dice);
        let mut plain = plain_trie(leaves, &probes);
        assert!(plain.root() == *root);
        let mut spans = Older::new();
        for key in probes {
            let mut most = 0;
            let climb = self.lookout.climb_older::<(), _>(place, root, &key, &mut spans, |level, from, count| {
                most = level;
                Ok((from..from + count).filter_map(|prefix| old(level, prefix).map(|(tag, bytes)| (prefix, tag, bytes))).collect())
            });
            let (climb, sure) = climb.unwrap();
            let mut nodes = climb.nodes;
            self.older[1] += sure as u64;
            self.older[2] += (!sure && most >= least) as u64;
            if let Some(hang) = climb.hang {
                if !sure {
                    let near = |level: usize, prefix: usize| level < hang.depth + 2 && level >= hang.depth && prefix >> (4 * (level - hang.depth)) == hang.prefix;
                    assert!(most >= least || chained.iter().any(|(level, prefix)| near(*level, *prefix)), "level {} of at least {} does not fit", most, least);
                }
                let start = prefix_start(hang.prefix, hang.depth);
                let end = prefix_end(hang.prefix, hang.depth);
                let under: Vec<([u8; 32], Vec<u8>)> = leaves.range(start..).take_while(|(key, _)| end.is_none_or(|end| **key < end)).map(|(key, value)| (*key, value.clone())).collect();
                let twig = Twig::grow(under, hang.from);
                assert!(hang.holds(&twig));
                twig.collect(&key, &mut nodes);
                self.older[3] += (hang.depth >= 1) as u64;
                self.older[4] += (hang.depth >= 3) as u64;
            } else {
                self.older[5] += !nodes.is_empty() as u64;
            }
            let mut expected: Vec<&[u8]> = Vec::new();
            assert!(plain.proof().proof_for(key.as_slice(), &mut expected));
            assert!(nodes == expected);
        }
    }

    fn check_proofs(&mut self, root: &[u8; 32], roots: &BTreeMap<[u8; 32], [u8; 32]>) {
        let probed: Vec<[u8; 32]> = self.heavy.iter().take(3).chain(self.model.accounts.keys().next()).copied().collect();
        let (accounts, storages) = leaves_of(&self.model, roots, &probed);
        check_trie(&self.lookout, self.lookout.accounts(), root, &accounts, &mut self.dice, &mut self.proofs);
        for (key, slots) in storages.iter() {
            let root = &roots[key];
            let place = self.lookout.storage(key);
            assert!(place.is_some() == self.state.storage_trie(key).is_some_and(|state| state.depth > 0));
            if let Some(place) = &place {
                assert!(self.lookout.root(place) == *root);
            }
            check_trie(&self.lookout, place, root, slots, &mut self.dice, &mut self.proofs);
        }
    }

    fn advance(&mut self) {
        let version = self.lookout.version();
        let left = self.state.advance(&mut self.store, 0).unwrap();
        assert!(left == (!self.state.hollow.is_empty() || !self.state.waiting.is_empty()));
        assert!(self.lookout.version() == version && self.state.uneven.is_empty());
    }

    fn owners(&self) -> Vec<Owner> {
        std::iter::once(None).chain(self.model.accounts.keys().map(|key| Some(*key))).collect()
    }

    fn missing(&self) -> usize {
        self.owners().iter().map(|owner| self.state.state_of(owner)).filter(|state| state.depth > 0).map(|state| self.state.arena.frontier.missing(state.id)).sum()
    }

    fn lacks(&self, state: crate::TrieState, level: usize, index: usize) -> bool {
        lacks(&self.state, state, level, index)
    }

    fn fill_all(&mut self) {
        let version = self.lookout.version();
        assert!(!self.state.advance(&mut self.store, u64::MAX).unwrap());
        assert!(self.missing() == 0 && self.state.hollow.is_empty() && self.state.waiting.is_empty() && self.lookout.version() == version);
    }

    fn hollow(&mut self, owner: Owner, known: usize) {
        let state = self.state.state_of(&owner);
        assert!(known < state.depth && known <= self.state.arena.frontier.known(state.id));
        self.state.arena.frontier.know(state.id, known);
        for level in known + 1..=state.depth {
            for index in 0..1usize << (4 * level) {
                let bytes = [self.dice.next() as u8; 32];
                self.state.arena.put(state.id, &Write { level, index, tag: TAG_HASH, bytes });
            }
        }
        self.state.note_shape(&owner);
    }

    fn hollow_all(&mut self) {
        for owner in self.owners() {
            let state = self.state.state_of(&owner);
            if state.depth == 0 {
                continue;
            }
            match owner {
                Some(key) if self.dice.below(4) == 0 => {
                    self.state.storage.remove(&key);
                    self.state.arena.release(state);
                    self.state.uneven.remove(&owner);
                    self.state.hollow.remove(&owner);
                    self.state.deep.remove(&key);
                }
                _ => {
                    let most = (self.state.arena.frontier.known(state.id) + 1).min(state.depth);
                    let known = self.dice.below(most as u64) as usize;
                    self.hollow(owner, known);
                }
            }
        }
    }

    fn same_tops(&self, fresh: &RootState, built: crate::TrieState, kept: crate::TrieState) {
        assert!(built.count == kept.count);
        if built.depth != kept.depth || kept.depth == 0 {
            return;
        }
        assert!(fresh.arena.root_at(built.id) == self.state.arena.root_at(kept.id));
        for level in 1..=kept.depth {
            for index in 0..1usize << (4 * level) {
                if !self.lacks(kept, level, index) && !lacks(fresh, built, level, index) {
                    let (left, right) = (fresh.arena.read(built.id, level, index), self.state.arena.read(kept.id, level, index));
                    assert!(left == right, "level {} index {:x}: {:?} and {:?}", level, index, (left.tag, left.bytes), (right.tag, right.bytes));
                }
            }
        }
    }

    fn holds_no_lost_tops(&self) {
        let (accounts, storage) = (self.state.account_trie(), &self.state.storage);
        let storages = (0..storage.capacity()).filter_map(|at| storage.at(at)).map(|(_, trie)| trie.depth);
        let held: usize = storages.chain(Some(accounts.depth).filter(|depth| *depth > 0)).map(coil::Frontier::bytes_for).sum();
        let free: usize = self.state.arena.free.iter().enumerate().map(|(depth, list)| list.len() * coil::Frontier::bytes_for(depth)).sum();
        assert!(held + free == self.state.arena_used());
        let deep = (0..storage.capacity()).filter_map(|at| storage.at(at)).filter(|(_, trie)| trie.depth >= 3).count();
        assert!(deep == self.state.deep.len());
    }

    fn rebuild_matches(&mut self) {
        self.holds_no_lost_tops();
        let fresh = RootState::build(&mut self.store, self.config, self.block).unwrap();
        assert!(fresh.root() == self.state.root());
        self.same_tops(&fresh, fresh.account_trie(), self.state.account_trie());
        for key in self.model.accounts.keys() {
            if let (Some(rebuilt), Some(kept)) = (fresh.storage_trie(key), self.state.storage_trie(key)) {
                self.same_tops(&fresh, rebuilt, kept);
            }
        }
    }

    fn reload(&mut self) {
        save(&mut self.state, &self.prefix);
        let loaded = load(&self.prefix, self.config).unwrap();
        self.check_loaded(&loaded);
        self.adopt(loaded);
    }

    fn check_loaded(&self, loaded: &RootState) {
        assert!((loaded.root(), loaded.block()) == (self.state.root(), self.state.block()));
        let (accounts, kept) = (loaded.account_trie(), self.state.account_trie());
        assert!((accounts.depth, accounts.count) == (kept.depth, kept.count));
        assert!(accounts.depth == 0 || loaded.arena.frontier.known(accounts.id) == self.state.arena.frontier.known(kept.id).min(accounts.depth - 1));
        for owner in self.model.accounts.keys() {
            let kept = self.state.storage_trie(owner).filter(|trie| trie.depth >= 3);
            let Some(found) = loaded.storage_trie(owner) else {
                assert!(kept.is_none_or(|trie| !loaded.arena.fits(trie.depth)));
                continue;
            };
            let kept = kept.unwrap();
            assert!((found.depth, found.count) == (kept.depth, kept.count));
            assert!(loaded.arena.frontier.known(found.id) == self.state.arena.frontier.known(kept.id).min(found.depth - 2));
            self.same_tops(loaded, found, kept);
        }
    }

    fn adopt(&mut self, state: RootState) {
        self.absorb_stats();
        self.lookout = state.lookout();
        self.state = state;
        if self.logs.is_some() {
            self.state.keep_olds();
        }
    }

    fn absorb_stats(&mut self) {
        let stats = self.state.stats();
        self.fills += stats.fills;
        self.collapses += stats.collapses;
        self.refused += stats.refused;
        self.grown += stats.grows;
        self.state.reset_stats();
    }

    fn slots_of(&self, account: &[u8; 32]) -> Vec<[u8; 32]> {
        self.model.slots.range((*account, [0u8; 32])..=(*account, [0xffu8; 32])).map(|(pair, _)| pair.1).collect()
    }

    fn grow_storage(&mut self, account: &[u8; 32], count: usize) {
        let mut changes = ChangeSet::new();
        if !self.model.accounts.contains_key(account) {
            let value = self.rng.account();
            changes.set_account_hashed(account, &value);
            self.model.accounts.insert(*account, value);
        }
        let mut index = 0usize;
        while index < count {
            let slot = self.rng.key(false);
            let value = self.rng.word();
            changes.set_slot_hashed(account, &slot, value);
            self.model.slots.insert((*account, slot), value);
            index += 1;
        }
        self.commit(&mut changes);
    }

    fn clear_storage(&mut self, account: &[u8; 32]) {
        let mut changes = ChangeSet::new();
        for slot in self.slots_of(account) {
            changes.set_slot_hashed(account, &slot, U256::ZERO);
            self.model.slots.remove(&(*account, slot));
        }
        self.commit(&mut changes);
    }

    fn depth_of(&self, account: &[u8; 32]) -> usize {
        self.state.storage_trie(account).map_or(0, |trie| trie.depth)
    }

    fn remember(&self) -> Past {
        Past { block: self.block, root: self.state.root(), accounts: self.model.accounts.clone(), slots: self.model.slots.clone(), heavy: self.heavy.clone() }
    }

    fn return_to(&mut self, past: &mut Vec<Past>, block: u64) {
        while self.store.head().number > block {
            self.store.unwind().unwrap();
        }
        while past.last().is_some_and(|last| last.block > block) {
            past.pop();
        }
        let last = past.last().unwrap();
        assert!(last.block == block && self.state.block() == block && self.state.root() == last.root);
        self.model = Model { accounts: last.accounts.clone(), slots: last.slots.clone() };
        self.heavy = last.heavy.clone();
        self.block = block;
        assert!(self.state.take_olds().list.is_empty());
        if let Some(logs) = self.logs.as_mut() {
            logs.retain(|log| log.block <= block);
        }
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
        self.advance();
        assert!(self.state.root() == EMPTY_ROOT);
        assert!(self.state.account_trie().depth == 0);
        assert!(self.state.tracked_storage_tries() == 0);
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
    assert!(harness.fills > 4 && harness.collapses > 2, "{} {}", harness.fills, harness.collapses);
    assert!(harness.proofs[0] > 100 && harness.proofs[1] > 100);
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
fn cells_with_kept_children_reach_the_same_roots_as_whole_scans() {
    let mut runs: Vec<Stats> = Vec::new();
    for memo_bytes in [0usize, 24 << 20] {
        let mut config = root_config(16, 16);
        config.memo_bytes = memo_bytes;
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
    assert!(memo.leaves_scanned * 3 < plain.leaves_scanned * 2 && memo.leaves_hashed * 3 < plain.leaves_hashed * 2, "{:?} {:?}", (memo.leaves_scanned, memo.leaves_hashed), (plain.leaves_scanned, plain.leaves_hashed));
}

#[test]
fn parallel_lanes_reach_the_serial_roots_with_the_same_work() {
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
    for (one, other) in [(serial.leaves_hashed, lanes.leaves_hashed), (serial.nodes_hashed, lanes.nodes_hashed), (serial.memo_hits, lanes.memo_hits)] {
        assert!(one.abs_diff(other) * 200 < one);
    }
    assert_eq!(serial.account_lanes, 0);
    assert!(lanes.account_lanes > 0);
    assert_eq!(serial.storage_lanes, 0);
    assert!(lanes.storage_lanes > 0);
}

#[test]
fn a_cold_root_asks_ahead_for_every_page_it_scans() {
    let mut config = root_config(1, 8);
    config.root_lanes = 4;
    config.memo_bytes = 0;
    let mut harness = Harness::with_config(88, 0x3e30_0008, config);
    for _ in 0..12 {
        harness.block(60, 4, 0, 40, 3000, 0);
    }
    harness.store.checkpoint().unwrap();
    let prefix = harness.prefix.clone();
    harness.store = Store::open(prefix.as_slice(), store_config()).unwrap();
    let mut changes = harness.changes(2, 30, 0, 60, 3000, 300);
    harness.commit(&mut changes);
    assert!(harness.apply_reads > 200);
    assert_eq!(harness.apply_misses, 0);
    harness.finish();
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

#[test]
fn a_top_that_finds_no_room_waits_for_a_freed_one_or_a_larger_arena() {
    let mut config = root_config(1, 1);
    config.arena_bytes = 20_000;
    let two = coil::Frontier::bytes_for(2);
    let one = coil::Frontier::bytes_for(1);
    assert!(two <= config.arena_bytes / 2 && two > (config.arena_bytes - two) / 2 && 3 * one <= (config.arena_bytes - two) / 2);
    let mut harness = Harness::with_config(64, 0x51de_0600, config);
    let saved = prefix(65);
    remove_files(saved.as_slice());
    let first = harness.rng.key(false);
    let second = harness.rng.key(false);
    let third = harness.rng.key(false);
    harness.heavy = vec![first, second, third];
    harness.grow_storage(&first, 300);
    assert!(harness.depth_of(&first) == 2 && harness.state.arena_used() == two);
    harness.grow_storage(&second, 300);
    assert!(harness.depth_of(&second) == 1 && harness.state.stats().refused == 1);
    harness.grow_storage(&second, 1);
    assert!(harness.depth_of(&second) == 1 && harness.state.stats().refused == 2);
    assert!(harness.state.storage_trie(&second).unwrap().count == 301 && harness.state.arena_used() == two + one);
    harness.clear_storage(&first);
    assert!(harness.state.storage_trie(&first).is_none());
    harness.grow_storage(&third, 300);
    assert!(harness.depth_of(&third) == 2 && harness.state.arena_used() == two + one);
    harness.grow_storage(&second, 1);
    assert!(harness.depth_of(&second) == 1);
    harness.grow_storage(&first, 20);
    assert!(harness.depth_of(&first) == 1 && harness.state.arena_used() == two + 2 * one);
    let mut more = 0;
    while harness.state.arena.fits(1) {
        more += 1;
        let fresh = harness.rng.key(false);
        harness.grow_storage(&fresh, 20);
    }
    let refused = harness.state.stats().refused;
    let fourth = harness.rng.key(false);
    harness.grow_storage(&fourth, 20);
    assert!(more > 0 && harness.state.storage_trie(&fourth).is_none() && harness.state.stats().refused == refused + 1);
    assert!(harness.state.arena_used() <= harness.state.arena_limit());
    save(&mut harness.state, &saved);
    let mut wide = config;
    wide.arena_bytes = 1 << 20;
    wide.storage_leaves = 4;
    let resumed = load(&saved, wide).unwrap();
    assert!(resumed.arena_limit() == 1 << 20 && resumed.tracked_storage_tries() == 0);
    harness.adopt(resumed);
    harness.config = wide;
    harness.grow_storage(&fourth, 282);
    assert!(harness.depth_of(&fourth) == 1 && harness.state.storage_trie(&fourth).unwrap().count == 302);
    harness.grow_storage(&second, 1000);
    assert!(harness.depth_of(&second) == 2 && harness.state.stats().refused == 0);
    harness.grow_storage(&first, 1);
    assert!(harness.depth_of(&first) == 0 && harness.state.storage_trie(&first).is_none());
    harness.grow_storage(&third, 1);
    assert!(harness.depth_of(&third) == 1 && harness.state.storage_trie(&third).unwrap().count == 301);
    harness.rebuild_matches();
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn a_trie_grows_after_the_block_and_gets_its_new_cells_when_a_block_needs_them() {
    let mut config = root_config(1, 1);
    config.root_lanes = 2;
    let three = coil::Frontier::bytes_for(3);
    let mut harness = Harness::with_config(66, 0x51de_0700, config);
    let saved = prefix(67);
    remove_files(saved.as_slice());
    let (first, second) = (harness.rng.key(false), harness.rng.key(false));
    harness.heavy = vec![first, second];
    harness.grow_storage(&first, 300);
    assert!(harness.depth_of(&first) == 2 && harness.missing() == 1);
    let used = harness.state.arena_used();
    harness.paced = true;
    while harness.state.uneven.is_empty() {
        harness.grow_storage(&first, 3900);
    }
    assert!(harness.depth_of(&first) == 2 && harness.state.arena_used() == used);
    harness.advance();
    let id = harness.state.storage_trie(&first).unwrap().id;
    assert!(harness.depth_of(&first) == 3 && harness.state.arena_used() == used + three);
    assert!(harness.state.arena.frontier.known(id) == 2 && harness.state.arena.frontier.missing(id) == 256);
    harness.rebuild_matches();
    harness.grow_storage(&first, 1);
    assert!(harness.state.arena.frontier.known(id) == 2 && harness.state.arena.frontier.missing(id) == 255);
    harness.fill_all();
    assert!(harness.state.arena.frontier.known(id) == 3);
    harness.rebuild_matches();
    harness.paced = false;
    harness.hollow(Some(first), 1);
    harness.hollow(Some(first), 1);
    assert!(harness.missing() == 16);
    let mut past: Vec<Past> = vec![harness.remember()];
    let mut met: BTreeSet<u8> = BTreeSet::new();
    while met.len() < 9 {
        let slots = harness.slots_of(&first);
        let slot = slots[harness.rng.below(slots.len() as u64) as usize];
        let (mut changes, value) = (ChangeSet::new(), harness.rng.word());
        changes.set_slot_hashed(&first, &slot, value);
        harness.model.slots.insert((first, slot), value);
        harness.absorb_stats();
        let fills = harness.fills;
        harness.commit(&mut changes);
        harness.absorb_stats();
        let fresh = met.insert(slot[0] >> 4);
        assert!(harness.fills - fills == fresh as u64 && harness.missing() == 16 - met.len());
        harness.rebuild_matches();
        past.push(harness.remember());
    }
    let missing = harness.missing();
    save(&mut harness.state, &saved);
    harness.adopt(load(&saved, harness.config).unwrap());
    assert!(missing == 7 && harness.missing() == 16 && harness.state.hollow.contains(&Some(first)));
    let target = harness.block - 3;
    let mut changes = ChangeSet::new();
    harness.store.undo_changes(3, &mut changes).unwrap();
    let root = harness.state.apply(&mut harness.store, &mut changes, target).unwrap();
    assert!(root == past.iter().find(|entry| entry.block == target).unwrap().root);
    harness.return_to(&mut past, target);
    assert!((13..16).contains(&harness.missing()));
    harness.rebuild_matches();
    harness.clear_storage(&first);
    assert!(harness.state.storage_trie(&first).is_none() && harness.state.hollow.is_empty());
    harness.grow_storage(&second, 4200);
    assert!(harness.depth_of(&second) == 3 && harness.state.arena_used() == three);
    harness.grow_storage(&second, 1);
    harness.rebuild_matches();
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn a_growth_waits_for_the_block_to_be_committed() {
    let mut harness = Harness::with_config(64_000, 0x51de_0701, root_config(1, 1));
    let heavy = harness.rng.key(false);
    harness.heavy = vec![heavy];
    harness.grow_storage(&heavy, 200);
    let (depth, root) = (harness.depth_of(&heavy), harness.state.root());
    let model = harness.remember();
    let mut changes = ChangeSet::new();
    for _ in 0..4000 {
        changes.set_slot_hashed(&heavy, &harness.rng.key(false), U256::from_u64(5));
    }
    let tried = harness.state.apply(&mut harness.store, &mut changes, harness.block + 1).unwrap();
    assert!(tried != root);
    assert!(!harness.state.advance(&mut harness.store, u64::MAX).unwrap());
    assert!(harness.depth_of(&heavy) == depth && harness.state.uneven.contains_key(&Some(heavy)));
    let mut back = ChangeSet::new();
    for slot in changes.slots.iter() {
        let value = model.slots.get(&(heavy, slot.slot_key)).copied().unwrap_or(U256::ZERO);
        back.set_slot_hashed(&heavy, &slot.slot_key, value);
    }
    back.set_account_hashed(&heavy, &model.accounts[&heavy]);
    assert!(harness.state.apply(&mut harness.store, &mut back, harness.block).unwrap() == root);
    assert!(harness.state.uneven.is_empty());
    harness.advance();
    assert!(harness.depth_of(&heavy) == depth);
    harness.rebuild_matches();
    harness.finish();
}

#[test]
fn a_deletion_that_leaves_one_missing_chunk_brings_it() {
    for lanes in [0usize, 3] {
        let mut config = root_config(1, 1);
        config.root_lanes = lanes;
        let mut harness = Harness::with_config(64_010 + lanes as u32, 0x51de_0702, config);
        let heavy = harness.rng.key(false);
        harness.heavy = vec![heavy];
        harness.grow_storage(&heavy, 4200);
        let mut changes = ChangeSet::new();
        for slot in harness.slots_of(&heavy).into_iter().filter(|slot| slot[0] == 0x35) {
            changes.set_slot_hashed(&heavy, &slot, U256::ZERO);
            harness.model.slots.remove(&(heavy, slot));
        }
        for near in [0x7a, 0x7c] {
            let mut slot = harness.rng.key(false);
            (slot[0], slot[1]) = (0x35, near);
            changes.set_slot_hashed(&heavy, &slot, U256::from_u64(near as u64));
            harness.model.slots.insert((heavy, slot), U256::from_u64(near as u64));
        }
        harness.commit(&mut changes);
        assert!(harness.depth_of(&heavy) == 3);
        harness.fill_all();
        harness.hollow(Some(heavy), 2);
        let mut changes = ChangeSet::new();
        for slot in harness.slots_of(&heavy).into_iter().filter(|slot| slot[0] != 0x35 && slot[0] >> 4 == 3) {
            changes.set_slot_hashed(&heavy, &slot, U256::ZERO);
            harness.model.slots.remove(&(heavy, slot));
        }
        harness.absorb_stats();
        let fills = harness.fills;
        harness.commit(&mut changes);
        harness.absorb_stats();
        assert!(harness.fills - fills == 16 && harness.missing() == 240);
        harness.rebuild_matches();
        harness.finish();
    }
}

#[test]
fn a_written_place_asks_for_every_page_of_its_missing_chunk() {
    let mut harness = Harness::with_config(64_030, 0x51de_0704, root_config(1, 1));
    let (address, place) = ([0x51; 20], U256::from_u64(700));
    let (heavy, slot) = (keccak::keccak256(&address), keccak::keccak256(&place.to_be_bytes()));
    harness.heavy = vec![heavy];
    harness.grow_storage(&heavy, 4200);
    harness.fill_all();
    let mut asked = Vec::new();
    for (known, value) in [(3usize, 6u64), (1, 7)] {
        if known < 3 {
            harness.hollow(Some(heavy), known);
        }
        harness.store.checkpoint().unwrap();
        let prefix = harness.prefix.clone();
        harness.store = Store::open(prefix.as_slice(), store_config()).unwrap();
        let before = harness.store.reads_completed();
        let mut foresight = crate::Foresight::default();
        foresight.written(&harness.state, &mut harness.store, &[(address, Some(place.0))]).unwrap();
        while foresight.is_shut() {
            harness.store.prefetch_poll(true).unwrap();
            foresight.go_on(&harness.state, &mut harness.store).unwrap();
        }
        while harness.store.reads_inflight() > 0 {
            harness.store.prefetch_poll(true).unwrap();
        }
        asked.push(harness.store.reads_completed() - before);
        let (mut changes, value) = (ChangeSet::new(), U256::from_u64(value));
        changes.set_slot_hashed(&heavy, &slot, value);
        harness.model.slots.insert((heavy, slot), value);
        let before = harness.store.reads_completed();
        harness.block += 1;
        let root = harness.state.apply(&mut harness.store, &mut changes, harness.block).unwrap();
        assert!(harness.store.reads_completed() == before);
        commit_block(&mut harness.store, harness.block, &mut changes);
        assert!(root == oracle_root(&harness.model).0);
    }
    assert!(asked[0] >= 1 && asked[0] < 4 && asked[1] > 4, "{:?}", asked);
    harness.finish();
}

#[test]
fn a_missing_chunk_of_a_storage_kept_in_its_account_comes_from_there() {
    let mut harness = Harness::with_config(64_040, 0x51de_0705, root_config(1, 1));
    let heavy = harness.rng.key(false);
    harness.heavy = vec![heavy];
    harness.grow_storage(&heavy, 300);
    harness.fill_all();
    let mut changes = ChangeSet::new();
    for slot in harness.slots_of(&heavy).into_iter().skip(12) {
        changes.set_slot_hashed(&heavy, &slot, U256::ZERO);
        harness.model.slots.remove(&(heavy, slot));
    }
    for value in [0u64, 1] {
        if value > 0 {
            harness.hollow(Some(heavy), 1);
            changes.clear();
            let slot = harness.slots_of(&heavy)[3];
            changes.set_slot_hashed(&heavy, &slot, U256::from_u64(value));
            harness.model.slots.insert((heavy, slot), U256::from_u64(value));
        }
        harness.block += 1;
        let root = harness.state.apply(&mut harness.store, &mut changes, harness.block).unwrap();
        commit_block(&mut harness.store, harness.block, &mut changes);
        assert!(root == oracle_root(&harness.model).0 && harness.depth_of(&heavy) == 2);
        assert!(matches!(harness.store.reader().home(&heavy).unwrap(), Home::Inline));
    }
    assert!(harness.missing() == 15);
    harness.advance();
    assert!(harness.depth_of(&heavy) < 2);
    harness.rebuild_matches();
    harness.finish();
}

#[test]
fn a_chunk_that_does_not_fit_its_reference_is_refused() {
    let mut harness = Harness::with_config(64_020, 0x51de_0703, root_config(1, 1));
    let heavy = harness.rng.key(false);
    harness.heavy = vec![heavy];
    harness.grow_storage(&heavy, 4200);
    harness.grow_storage(&heavy, 1);
    harness.hollow(Some(heavy), 1);
    let id = harness.state.storage_trie(&heavy).unwrap().id;
    let slot = harness.slots_of(&heavy)[0];
    let chunk = (slot[0] >> 4) as usize;
    let kept = harness.state.arena.read(id, 1, chunk);
    harness.state.arena.put(id, &Write { bytes: [7u8; 32], ..kept });
    let mut changes = ChangeSet::new();
    changes.set_slot_hashed(&heavy, &slot, U256::from_u64(9));
    assert_eq!(harness.state.apply(&mut harness.store, &mut changes, harness.block + 1), Err(Error::RootMismatch));
    assert_eq!(harness.state.apply(&mut harness.store, &mut changes, harness.block + 1), Err(Error::Poisoned));
    harness.finish();
}

fn tight_arena_in_any_order(tag: u32, seed: u64, paced: bool, seen: &mut [u64; 12]) {
    let shapes: [(u64, u64); 5] = [(1, 1), (2, 3), (1, 8), (32, 256), (4, 2)];
    let mut config = root_config(1, 1);
    config.arena_bytes = 40_000;
    config.root_lanes = 1 + (seed >> 32) as usize % 3;
    let mut harness = Harness::with_config(tag, seed, config);
    harness.paced = paced;
    harness.keep_logs();
    let saved = prefix(tag + 1);
    remove_files(saved.as_slice());
    let mut dice = Rng(seed ^ 0x7ea5_e000);
    harness.block(40, 0, 0, 20, 30, 0);
    save(&mut harness.state, &saved);
    let mut saved_block = harness.block;
    let mut past: Vec<Past> = vec![harness.remember()];
    let mut growing = true;
    let mut wide = false;
    for _ in 0..260 {
        harness.check_older(&past);
        let mut choice = dice.below(20);
        if harness.block - saved_block >= 11 {
            choice = 12;
        }
        if choice < 12 {
            if dice.below(12) == 0 {
                growing = !growing;
            }
            if choice < 10 {
                let (creates, deletes, grow, shrink) = if growing { (dice.below(260), dice.below(12), dice.below(240), dice.below(20)) } else { (dice.below(8), dice.below(200), dice.below(20), dice.below(260)) };
                let slot_ops = dice.below(120);
                harness.block(creates, dice.below(30), deletes, slot_ops, grow, shrink);
            } else {
                let fresh = harness.rng.key(false);
                let count = 20 + dice.below(280);
                harness.grow_storage(&fresh, count as usize);
                let depth = harness.depth_of(&fresh);
                if depth < crate::subtrie::depth_for(count, harness.config.storage_leaves) {
                    seen[2] += (depth == 0) as u64;
                    assert!(!wide || paced);
                }
            }
            past.push(harness.remember());
            if past.len() > 40 {
                past.remove(0);
            }
            assert!(harness.state.arena_used() <= harness.state.arena_limit());
            let tracked = harness.state.account_trie();
            let wanted = crate::subtrie::depth_for(tracked.count, harness.config.account_leaves);
            if tracked.depth < wanted {
                seen[0] += 1;
                assert!(!wide || paced);
            }
            for key in harness.heavy.clone().iter() {
                let count = harness.slots_of(key).len() as u64;
                let depth = harness.depth_of(key);
                if depth < crate::subtrie::depth_for(count, harness.config.storage_leaves) {
                    seen[1] += 1;
                    assert!(!wide || paced || depth == 0);
                }
            }
            continue;
        }
        if choice == 12 || choice == 13 {
            seen[10] += (harness.missing() > 0) as u64;
            save(&mut harness.state, &saved);
            let resumed = load(&saved, harness.config).unwrap();
            harness.check_loaded(&resumed);
            harness.adopt(resumed);
            saved_block = harness.block;
            seen[3] += 1;
            continue;
        }
        if choice >= 14 && choice <= 17 {
            seen[11] += (harness.missing() > 0) as u64;
        }
        if choice == 14 || choice == 15 {
            if choice == 14 {
                save_and_crash(&mut harness.state, &saved, &mut dice);
            }
            let resumed = load(&saved, harness.config).unwrap();
            assert!(resumed.block() == saved_block);
            harness.adopt(resumed);
            harness.return_to(&mut past, saved_block);
            seen[4] += 1;
            continue;
        }
        if choice == 16 || choice == 17 {
            let most = (harness.store.unwindable_blocks() as u64).min(11).min(harness.block - past[0].block);
            if most == 0 {
                continue;
            }
            let back = 1 + dice.below(most);
            let target = harness.block - back;
            let mut changes = ChangeSet::new();
            harness.store.undo_changes(back as usize, &mut changes).unwrap();
            let root = harness.state.apply(&mut harness.store, &mut changes, target).unwrap();
            assert!(root == past.iter().find(|entry| entry.block == target).unwrap().root);
            if saved_block > target || dice.below(2) == 0 {
                save(&mut harness.state, &saved);
                saved_block = target;
                if dice.below(2) == 0 {
                    let resumed = load(&saved, harness.config).unwrap();
                    harness.adopt(resumed);
                }
            }
            harness.return_to(&mut past, target);
            seen[5] += 1;
            continue;
        }
        if choice == 18 {
            save(&mut harness.state, &saved);
            saved_block = harness.block;
            let mut next = harness.config;
            wide = !wide && dice.below(3) > 0;
            let used = harness.state.arena_used();
            next.arena_bytes = if wide { 64 << 20 } else { used.max(4_096) + [0usize, 700, 4_000, 30_000][dice.below(4) as usize] };
            (next.account_leaves, next.storage_leaves) = shapes[dice.below(if wide { 5 } else { 3 }) as usize];
            let resumed = load(&saved, next).unwrap();
            assert!(resumed.root() == harness.state.root() && resumed.arena_used() <= used);
            harness.adopt(resumed);
            harness.config = next;
            if wide {
                let keys = harness.heavy.clone();
                for key in keys.iter() {
                    let mut rounds = 0u32;
                    loop {
                        harness.grow_storage(key, 1);
                        past.push(harness.remember());
                        harness.advance();
                        rounds += 1;
                        let count = harness.slots_of(key).len() as u64;
                        if harness.depth_of(key) >= crate::subtrie::depth_for(count, next.storage_leaves) {
                            break;
                        }
                        assert!(paced && rounds < 9);
                    }
                }
                let mut rounds = 0u32;
                loop {
                    let tracked = harness.state.account_trie();
                    if tracked.depth >= crate::subtrie::depth_for(tracked.count, next.account_leaves) {
                        break;
                    }
                    assert!(paced && rounds < 9);
                    harness.block(1, 0, 0, 0, 0, 0);
                    past.push(harness.remember());
                    harness.advance();
                    rounds += 1;
                }
                save(&mut harness.state, &saved);
                saved_block = harness.block;
            }
            seen[6] += 1;
            continue;
        }
        harness.rebuild_matches();
        harness.hollow_all();
        seen[9] += (harness.missing() > 0) as u64;
        harness.check_older(&past[past.len() - 1..]);
        harness.block(1, 0, 0, 2, 0, 0);
        past.push(harness.remember());
        harness.check_older(&past[past.len() - 2..past.len() - 1]);
    }
    harness.absorb_stats();
    assert!(harness.older.iter().enumerate().all(|(at, count)| at >= 4 || *count > 10), "{:?} {:?}", harness.older, seen);
    seen[7] += harness.refused;
    seen[8] += harness.grown;
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn five_levels_read_as_they_were_in_older_blocks() {
    let mut config = root_config(1, 1);
    config.root_lanes = 2;
    let mut harness = Harness::with_config(68, 0x51de_0701, config);
    let first = harness.rng.key(false);
    harness.heavy = vec![first];
    harness.keep_logs();
    harness.grow_storage(&first, 60_000);
    let mut past: Vec<Past> = vec![harness.remember()];
    for round in 0..9 {
        if round == 2 {
            harness.grow_storage(&first, 6_000);
        } else {
            harness.block(3, 2, 0, 0, 40, 40);
        }
        past.push(harness.remember());
    }
    assert!(harness.depth_of(&first) == 4);
    for _ in 0..12 {
        harness.check_older(&past);
    }
    assert!(harness.older[2] > 0 && harness.older[4] > 20 && harness.older[6] == 0, "{:?}", harness.older);
    for known in [2, 1, 0] {
        harness.hollow(Some(first), known);
        harness.keep_logs();
        past = vec![harness.remember()];
        for _ in 0..3 {
            harness.check_older(&past);
            harness.block(0, 2, 0, 0, 2, 1);
            past.push(harness.remember());
        }
    }
    harness.check_older(&past);
    assert!(harness.older[6] > 1000, "{:?}", harness.older);
    harness.finish();
}

#[test]
fn older_blocks_prove_what_is_not_there_from_the_top_alone() {
    let mut harness = Harness::with_config(69, 0x51de_0702, root_config(1, 1));
    let keys = [harness.rng.key(false), harness.rng.key(false)];
    harness.heavy = keys.to_vec();
    harness.keep_logs();
    let mut past: Vec<Past> = Vec::new();
    for round in 0..12 {
        let mut changes = harness.changes(20, 0, 0, 0, 0, 0);
        for (key, mask) in keys.iter().zip([0x7fu8, 0x0f]) {
            let value = harness.rng.account();
            changes.set_account_hashed(key, &value);
            harness.model.accounts.insert(*key, value);
            for _ in 0..if round == 0 { 400 } else { 5 } {
                let mut slot = harness.rng.key(false);
                slot[0] &= mask;
                let value = harness.rng.word();
                changes.set_slot_hashed(key, &slot, value);
                harness.model.slots.insert((*key, slot), value);
            }
        }
        harness.commit(&mut changes);
        harness.fill_all();
        past.push(harness.remember());
        harness.check_older(&past);
    }
    assert!(harness.depth_of(&keys[0]) == 2 && harness.depth_of(&keys[1]) == 2);
    assert!(harness.older[5] > 50, "{:?}", harness.older);
    harness.finish();
}

fn any_order(seeds: std::ops::Range<u32>, least: u64) {
    let mut seen = [0u64; 12];
    for seed in seeds {
        tight_arena_in_any_order(500 + 2 * seed, 0x7167_0003 + ((seed as u64) << 32), seed % 2 == 1, &mut seen);
    }
    assert!(seen.iter().all(|count| *count >= least), "{:?}", seen);
}

#[test]
fn growth_refusals_saves_crashes_and_rewinds_meet_in_any_order() {
    any_order(0..4, 6);
}

#[test]
fn growth_refusals_saves_crashes_and_rewinds_meet_in_any_order_from_other_seeds() {
    any_order(4..8, 4);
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
        assert!(harness.proofs[2] > 20 && harness.proofs[3] > 20);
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
fn level_refs_compose_to_builder_root() {
    let mut rng = Rng(0x51de_0600);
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
            if let Some(sub) = reference_subtrie(1, keys.as_slice(), values.as_slice()) {
                let hash = sub.node.as_hash().unwrap();
                refs[nibble * 32..nibble * 32 + 32].copy_from_slice(hash.as_slice());
                tags[nibble] = if sub.branch { TAG_BRANCH } else { TAG_HASH };
                present += 1;
            }
            nibble += 1;
        }
        if present >= 2 {
            let mut node = Vec::new();
            let kind = combine(&tags, &refs, &mut node);
            assert!(kind == Some(NODE_BRANCH));
            assert!(keccak::keccak256(node.as_slice()) == expected);
        }
        round += 1;
    }
}

const SAVE_FILES: [&[u8]; 2] = [b".tops0", b".tops1"];

fn hash_of(block: u64) -> [u8; 32] {
    [block as u8 ^ 0x5a; 32]
}

fn save(state: &mut RootState, prefix: &[u8]) {
    state.save(prefix, &hash_of(state.block())).unwrap();
}

fn load(prefix: &[u8], config: Config) -> Option<RootState> {
    let image = Images::open(prefix).unwrap().1?;
    let state = RootState::resume(&image, config).unwrap();
    assert!((state.block(), hash_of(state.block())) == (image.block(), *image.hash()) && state.arena_used() as u64 <= image.arena_used());
    Some(state)
}

fn file_bytes(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let name = [prefix, suffix].concat();
    std::fs::read(std::str::from_utf8(&name).unwrap()).unwrap_or_default()
}

fn write_file(prefix: &[u8], suffix: &[u8], bytes: &[u8]) {
    let name = [prefix, suffix].concat();
    std::fs::write(std::str::from_utf8(&name).unwrap(), bytes).unwrap();
}

fn torn(before: &[u8], after: &[u8], dice: &mut Rng) -> Vec<u8> {
    let pages = after.len().div_ceil(PAGE_SIZE);
    let cut = dice.below(pages as u64) as usize;
    let kind = dice.below(4);
    let mut out = if dice.below(2) == 0 { after.to_vec() } else { [after, &vec![0u8; before.len().saturating_sub(after.len())]].concat() };
    for (page, bytes) in out.chunks_mut(PAGE_SIZE).enumerate() {
        let arrived = match kind {
            0 => page < cut,
            1 => page > 0,
            2 => page != cut,
            _ => dice.below(2) == 0,
        };
        if !arrived || page >= pages {
            bytes.iter_mut().enumerate().for_each(|(at, byte)| *byte = before.get(page * PAGE_SIZE + at).copied().unwrap_or(0));
        }
    }
    out
}

fn save_and_crash(state: &mut RootState, prefix: &[u8], dice: &mut Rng) {
    let before = SAVE_FILES.map(|suffix| file_bytes(prefix, suffix));
    save(state, prefix);
    let mut written = 0;
    for (suffix, before) in SAVE_FILES.into_iter().zip(&before) {
        let after = file_bytes(prefix, suffix);
        if after == *before {
            continue;
        }
        written += 1;
        loop {
            let torn = torn(before, &after, dice);
            if torn != after {
                write_file(prefix, suffix, &torn);
                break;
            }
        }
    }
    assert!(written == 1);
}

#[test]
fn a_save_cut_short_anywhere_leaves_the_one_before_and_two_damaged_ones_leave_none() {
    let saved = prefix(91);
    remove_files(&saved);
    let mut harness = Harness::new(90, 0x51de_0900, 1, 1);
    let mut dice = Rng(0x7ea5);
    harness.block(4000, 0, 0, 0, 6000, 0);
    assert!(load(&saved, harness.config).is_none());
    for _ in 0..12 {
        save_and_crash(&mut harness.state, &saved, &mut dice);
        assert!(load(&saved, harness.config).is_none());
    }
    save(&mut harness.state, &saved);
    let mut past: Vec<Past> = vec![harness.remember()];
    for round in 0..40u64 {
        harness.block(12, 30, 4, 50, 2, 1);
        past.push(harness.remember());
        let held = (past[0].block, past[0].root);
        save_and_crash(&mut harness.state, &saved, &mut dice);
        let resumed = load(&saved, harness.config).unwrap();
        assert!((resumed.block(), resumed.root()) == held);
        if round % 4 == 0 {
            harness.adopt(resumed);
            harness.return_to(&mut past, held.0);
        } else {
            save(&mut harness.state, &saved);
            let resumed = load(&saved, harness.config).unwrap();
            harness.check_loaded(&resumed);
            past.drain(..past.len() - 1);
        }
    }
    harness.rebuild_matches();
    let whole = SAVE_FILES.map(|suffix| file_bytes(&saved, suffix));
    for (at, bytes) in whole.iter().enumerate() {
        for bit in [3, 100, 8 * 20, 8 * 40, 8 * 70, 8 * 97, 8 * (bytes.len() / 2), 8 * bytes.len() - 1] {
            let mut bytes = bytes.clone();
            bytes[bit / 8] ^= 1 << (bit % 8);
            write_file(&saved, SAVE_FILES[at], &bytes);
            write_file(&saved, SAVE_FILES[1 - at], &[]);
            assert!(load(&saved, harness.config).is_none());
        }
        write_file(&saved, SAVE_FILES[at], bytes);
        write_file(&saved, SAVE_FILES[1 - at], &whole[1 - at][..whole[1 - at].len() - 1]);
        assert!(load(&saved, harness.config).is_some());
        write_file(&saved, SAVE_FILES[1 - at], &whole[1 - at]);
    }
    write_file(&saved, SAVE_FILES[1], &[]);
    let root_at = whole[0].windows(32).position(|bytes| bytes == harness.state.root()).unwrap();
    for (at, longer) in [(0, 0), (root_at, 0), (0, 1)] {
        let mut bytes = [whole[0].as_slice(), &[0u8; 1][..longer]].concat();
        bytes[root_at] ^= u8::from(at == root_at);
        let sum = coil::codec::wide_sum(&bytes[8..]);
        coil::codec::put_u64(&mut bytes, 0, sum);
        write_file(&saved, SAVE_FILES[0], &bytes);
        let image = Images::open(&saved).unwrap().1.unwrap();
        assert!(RootState::resume(&image, harness.config).is_ok() == (at == 0 && longer == 0));
    }
    remove_files(&saved);
    assert!(Images::open(&[saved.as_slice(), b"/no-directory"].concat()).unwrap().1.is_none());
    write_file(&saved, b"", &[]);
    assert!(Images::open(&[saved.as_slice(), b"/under-a-file"].concat()).is_err());
    std::fs::remove_file(std::str::from_utf8(&saved).unwrap()).unwrap();
    harness.finish();
}

#[test]
fn what_no_block_asks_for_comes_in_small_portions() {
    let mut harness = Harness::new(174, 0x51de_0920, 1, 1);
    let doomed = harness.rng.key(false);
    harness.grow_storage(&doomed, 5000);
    for _ in 0..150 {
        let fresh = harness.rng.key(false);
        harness.grow_storage(&fresh, 200);
    }
    harness.reload();
    assert!(harness.depth_of(&doomed) == 3 && harness.state.tracked_storage_tries() == 1);
    let mut changes = ChangeSet::new();
    changes.delete_account_hashed(&doomed);
    harness.model.accounts.remove(&doomed);
    harness.model.slots.retain(|(owner, _), _| *owner != doomed);
    harness.commit(&mut changes);
    harness.block(0, 60, 0, 60, 0, 0);
    assert!(harness.state.waiting.len() > 20 && harness.state.tracked_storage_tries() > 20, "{} {}", harness.state.waiting.len(), harness.state.tracked_storage_tries());
    let mut portions = 0;
    while harness.state.advance(&mut harness.store, 1).unwrap() {
        portions += 1;
        assert!(portions < 1000);
    }
    assert!(portions > 20 && harness.missing() == 0);
    let fresh = RootState::build(&mut harness.store, harness.config, harness.block).unwrap();
    assert!(harness.state.tracked_storage_tries() == fresh.tracked_storage_tries() && fresh.tracked_storage_tries() >= 150);
    harness.rebuild_matches();
    harness.finish();
}

#[test]
fn a_saved_top_without_room_in_a_smaller_arena_is_left_out() {
    let mut config = root_config(1, 1);
    config.arena_bytes = 1 << 20;
    let mut harness = Harness::with_config(62, 0x51de_0620, config);
    let deep = harness.rng.key(false);
    harness.grow_storage(&deep, 5000);
    assert!(harness.depth_of(&deep) == 3);
    harness.config.arena_bytes = coil::Frontier::bytes_for(3);
    harness.reload();
    assert!(harness.state.storage_trie(&deep).is_none() && harness.state.arena_used() < harness.state.arena_limit());
    harness.grow_storage(&deep, 1);
    harness.rebuild_matches();
    harness.reload();
    harness.clear_storage(&deep);
    harness.finish();
}

#[test]
fn frontier_steps_back_over_blocks_the_store_still_holds() {
    let mut harness = Harness::new(86, 0x0bac_0001, 1, 2);
    let saved = prefix(87);
    remove_files(saved.as_slice());
    harness.block(900, 0, 0, 0, 120, 0);
    let mut past: Vec<([u8; 32], BTreeMap<[u8; 32], AccountValue>, BTreeMap<([u8; 32], [u8; 32]), U256>)> = Vec::new();
    for depth in [1usize, 2, 5, 11, 3, 8] {
        past.clear();
        for round in 0..12u64 {
            past.push((harness.state.root(), harness.model.accounts.clone(), harness.model.slots.clone()));
            harness.block(10, 12, 9, 40, 12 * (round % 3), 9 * (round % 2));
        }
        let mut changes = ChangeSet::new();
        let (root, accounts, slots) = past.swap_remove(12 - depth);
        let target = harness.block - depth as u64;
        harness.store.undo_changes(depth, &mut changes).unwrap();
        assert!(harness.state.apply(&mut harness.store, &mut changes, target).unwrap() == root, "{} blocks back", depth);
        save(&mut harness.state, &saved);
        assert!(harness.store.head().number == target + depth as u64);
        while harness.store.head().number > target {
            harness.store.unwind().unwrap();
        }
        let resumed = load(&saved, harness.config).unwrap();
        harness.adopt(resumed);
        assert!(harness.state.block() == target && harness.state.root() == root);
        harness.model = Model { accounts, slots };
        harness.block = target;
        harness.rebuild_matches();
    }
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn a_save_writes_a_small_burst_each_time_it_is_its_turn() {
    let saved = prefix(77);
    remove_files(&saved);
    let mut harness = Harness::new(76, 0x51de_0760, 1, 1);
    harness.block(70_000, 0, 0, 0, 0, 0);
    save(&mut harness.state, &saved);
    let mut images = Images::open(&saved).unwrap().0;
    for round in 0..4 {
        let held = harness.block;
        harness.block(300, 60, 8, 80, 40, 1);
        let image = harness.state.image(&hash_of(harness.block)).unwrap();
        let (burst, whole) = (crate::image::PIECES_AT_ONCE * 4096, image.len());
        let file = String::from_utf8([saved.as_slice(), SAVE_FILES[1 - round % 2]].concat()).unwrap();
        let turns = std::cell::Cell::new(0);
        images.write(image, &|| {
            let written = std::fs::metadata(&file).unwrap().len() as usize;
            assert!(round > 0 || written == (turns.get() * burst).min(whole.next_multiple_of(4096)));
            assert!(Images::open(&saved).unwrap().1.unwrap().block() == held || turns.get() * burst >= whole);
            turns.set(turns.get() + 1);
        }).unwrap();
        assert!(turns.get() == whole.div_ceil(burst) + 1 && turns.get() > 3);
        harness.check_loaded(&load(&saved, harness.config).unwrap());
    }
    remove_files(&saved);
    harness.finish();
}

fn copy_changes(changes: &ChangeSet) -> ChangeSet {
    let mut copy = ChangeSet::new();
    for change in changes.accounts.iter() {
        match change.value {
            Some(value) => copy.set_account_hashed(&change.key, &value),
            None => copy.delete_account_hashed(&change.key),
        }
    }
    for change in changes.slots.iter() {
        copy.set_slot_hashed(&change.account_key, &change.slot_key, change.value);
    }
    copy
}

fn reference_subtrie(depth: usize, keys: &[[u8; 32]], values: &[&[u8]]) -> Option<CellRef> {
    let (first, last) = (keys.first()?, keys.last()?);
    let mut builder = HashBuilder::new();
    for (key, value) in keys.iter().zip(values) {
        builder.add_leaf(key.as_slice(), value).unwrap();
    }
    Some(CellRef { node: builder.finish_subtrie(depth).unwrap(), branch: nibble_at(first, depth) != nibble_at(last, depth) })
}

fn same_ref(left: &trie::NodeRef, right: &trie::NodeRef) -> bool {
    left.as_hash() == right.as_hash() && left.inline_node() == right.inline_node()
}

fn near_key(rng: &mut Rng, base: &[u8; 32], shared: usize) -> [u8; 32] {
    let mut key = rng.bytes32();
    let mut position = 0usize;
    while position < shared {
        let nibble = nibble_at(base, position);
        if position % 2 == 0 {
            key[position / 2] = (key[position / 2] & 0x0f) | (nibble << 4);
        } else {
            key[position / 2] = (key[position / 2] & 0xf0) | nibble;
        }
        position += 1;
    }
    key
}

#[test]
fn many_ranges_in_one_strip_get_the_nodes_they_get_alone() {
    let mut rng = Rng(0xce11_0002);
    let mut alone: Strip<U256> = Strip::new();
    let mut strip: Strip<U256> = Strip::new();
    let mut cells: Vec<(usize, Vec<Leaf<U256>>)> = Vec::new();
    while cells.len() < 60 {
        let (depth, base) = (rng.below(4) as usize, rng.bytes32());
        let keys: BTreeSet<[u8; 32]> = (0..rng.below(30)).map(|_| near_key(&mut rng, &base, depth)).collect();
        cells.push((depth, keys.iter().map(|key| Leaf { key: *key, value: rng.word() }).collect()));
    }
    for (depth, cell) in cells.iter() {
        cell.iter().for_each(|leaf| strip.push(*leaf));
        strip.close(*depth);
    }
    assert!(strip.hash());
    for (at, (depth, cell)) in cells.iter().enumerate() {
        alone.clear();
        cell.iter().for_each(|leaf| alone.push(*leaf));
        alone.close(*depth);
        assert!(alone.hash());
        let (own, found) = (alone.root(0).unwrap(), strip.root(at).unwrap());
        assert!(same_ref(&own.node, &found.node) && own.branch == found.branch, "cell {}", at);
    }
}

fn strip_ranges_match<V: LeafValue>(rng: &mut Rng, value: impl Fn(&mut Rng) -> V, encode: impl Fn(&mut Vec<u8>, &V)) {
    let mut strip = Strip::new();
    for _ in 0..40 {
        strip.clear();
        let mut ranges: Vec<(usize, BTreeMap<[u8; 32], V>)> = Vec::new();
        for _ in 0..rng.below(12) {
            let depth = rng.below(9) as usize;
            let base = rng.bytes32();
            let wanted = [0, 1, 2, 3, 20, 200][rng.below(6) as usize];
            let mut model: BTreeMap<[u8; 32], V> = BTreeMap::new();
            for _ in 0..wanted {
                let near = match model.keys().next() {
                    Some(key) if rng.below(3) == 0 => *key,
                    _ => base,
                };
                let shared = depth + if rng.below(8) == 0 { rng.below(64 - depth as u64) as usize } else { rng.below(4) as usize };
                let key = near_key(rng, &near, shared);
                let held = value(rng);
                model.insert(key, held);
            }
            for (key, held) in model.iter() {
                strip.push(Leaf { key: *key, value: *held });
            }
            assert_eq!(strip.close(depth), model.len());
            for (key, held) in model.iter().take(3) {
                strip.push(Leaf { key: *key, value: *held });
            }
            strip.drop_open();
            ranges.push((depth, model));
        }
        assert!(strip.hash());
        for (index, (depth, model)) in ranges.iter().enumerate() {
            let keys: Vec<[u8; 32]> = model.keys().copied().collect();
            let mut encoded: Vec<Vec<u8>> = Vec::new();
            for held in model.values() {
                let mut out = Vec::new();
                encode(&mut out, held);
                encoded.push(out);
            }
            let values: Vec<&[u8]> = encoded.iter().map(|held| held.as_slice()).collect();
            let found = strip.root(index).unwrap();
            match reference_subtrie(*depth, keys.as_slice(), values.as_slice()) {
                Some(sub) => assert!(same_ref(&sub.node, &found.node) && sub.branch == found.branch, "depth {} of {} leaves", depth, keys.len()),
                None => assert!(found.node.is_empty()),
            }
        }
    }
}

#[test]
fn ranges_of_a_strip_match_the_reference_subtrie() {
    let mut rng = Rng(0x57f1_0001);
    strip_ranges_match(&mut rng, |rng| rng.word(), |out, value| crate::subtrie::encode_slot_leaf(out, *value));
    let account = |rng: &mut Rng| {
        let mut value = rng.account();
        value.nonce = rng.next() >> rng.below(64);
        if rng.below(8) == 0 {
            value.balance = U256::ZERO;
        }
        value
    };
    strip_ranges_match(&mut rng, account, |out, value| crate::subtrie::encode_account_leaf(out, value));
}

fn plant_leaves(state: &mut RootState, depth: usize, leaves: &Leaves, skew: usize) -> crate::Planting {
    let mut planting = state.plant(depth).unwrap().unwrap();
    let mut keys: Vec<[u8; 32]> = Vec::new();
    let mut values: Vec<&[u8]> = Vec::new();
    let mut planted = 0usize;
    let mut open: Option<usize> = None;
    for (key, value) in leaves.iter() {
        let prefix = prefix_of(key, depth);
        if open.is_some() && open != Some(prefix) {
            let sub = reference_subtrie(depth, keys.as_slice(), values.as_slice()).unwrap();
            if planted != skew {
                assert!(state.plant_cell(&mut planting, prefix_of(&keys[0], depth), &sub.node, sub.branch, keys.len() as u64));
                assert!(!state.plant_cell(&mut planting, prefix_of(&keys[0], depth), &sub.node, sub.branch, keys.len() as u64));
            }
            planted += 1;
            keys.clear();
            values.clear();
        }
        open = Some(prefix);
        keys.push(*key);
        values.push(value.as_slice());
    }
    if keys.len() > 0 {
        let sub = reference_subtrie(depth, keys.as_slice(), values.as_slice()).unwrap();
        assert!(state.plant_cell(&mut planting, prefix_of(&keys[0], depth), &sub.node, sub.branch, keys.len() as u64));
    }
    planting
}

#[test]
fn cells_planted_from_proved_ranges_stand_in_for_a_scan_of_the_store() {
    let mut harness = Harness::new(2400, 0x51de_2400, 1, 2);
    let mut round = 0u64;
    while round < 12 {
        harness.block(60, 4, 1, 30, 220, 0);
        round += 1;
    }
    let (expected, roots) = oracle_root(&harness.model);
    let heavy = harness.heavy.clone();
    let (accounts, storages) = leaves_of(&harness.model, &roots, heavy.as_slice());
    let mut planted = RootState::empty(harness.config).unwrap();
    let mut tracked = 0usize;
    for (key, slots) in storages.iter() {
        let depth = crate::subtrie::depth_for(slots.len() as u64, harness.config.storage_leaves);
        if depth == 0 {
            continue;
        }
        let planting = plant_leaves(&mut planted, depth, slots, usize::MAX);
        assert!(planted.plant_storage(&mut harness.store, key, planting).unwrap() == roots[key]);
        tracked += 1;
    }
    assert!(tracked >= 1);
    let depth = crate::subtrie::depth_for(accounts.len() as u64, harness.config.account_leaves);
    assert!(depth >= 2);
    let wrong = plant_leaves(&mut planted, depth, &accounts, 3);
    let mut other = RootState::empty(harness.config).unwrap();
    let skewed = plant_leaves(&mut other, depth, &accounts, 3);
    assert!(other.plant_accounts(&mut harness.store, skewed, harness.block).unwrap() != expected);
    planted.plant_drop(wrong);
    let planting = plant_leaves(&mut planted, depth, &accounts, usize::MAX);
    assert!(planted.plant_accounts(&mut harness.store, planting, harness.block).unwrap() == expected);
    assert!(planted.account_trie().count == harness.model.accounts.len() as u64);
    assert!(planted.plant(crate::subtrie::MAX_DEPTH + 1).unwrap().is_none());
    harness.adopt(planted);
    harness.rebuild_matches();
    round = 0;
    while round < 10 {
        harness.block(20, 8, 6, 40, 60, 30);
        round += 1;
    }
    harness.rebuild_matches();
    harness.reload();
    harness.block(5, 5, 5, 20, 10, 10);
    harness.finish();
}

#[test]
fn a_fault_in_the_arena_stops_roots_saves_and_readers() {
    let mut harness = Harness::new(9100, 0x51de_0910, 1, 1);
    harness.block(200, 0, 0, 0, 20, 0);
    let (root, lookout, key) = (harness.state.root(), harness.state.lookout(), [0x33u8; 32]);
    let _ = harness.state.arena.frontier.cells(999).get(0, 0);
    assert!(harness.state.arena.frontier.is_faulted());
    assert!(lookout.accounts().is_none());
    assert!(lookout.climb(None, &root, &key, &mut crate::lookout::Trodden::new()).is_none());
    let mut changes = ChangeSet::new();
    changes.set_account_hashed(&key, &harness.rng.account());
    assert_eq!(harness.state.apply(&mut harness.store, &mut changes, harness.block + 1), Err(Error::Corrupt));
    assert_eq!(harness.state.warm_storage(&mut harness.store, &key), Err(Error::Corrupt));
    assert_eq!(harness.state.image(&hash_of(harness.block)).err(), Some(Error::Corrupt));
    harness.finish();
}

#[test]
fn dead_lane_returns_poisoned() {
    let harness = Harness::new(96, 0x51de_0960, 1, 1);
    let mut pool = crate::pool::Pool::new(2);
    pool.mark_broken();
    let mut lane = Lane::new();
    let result = pool.run(&mut lane, &|_| Ok(crate::lanes::Done::default()));
    assert!(matches!(result, Err(crate::Error::Poisoned)));
    harness.finish();
}

fn near_keys(rng: &mut Rng, count: usize) -> Vec<[u8; 32]> {
    let (mut keys, close) = (BTreeSet::from([rng.bytes32()]), rng.below(2) == 0);
    while keys.len() < count {
        let mut key = rng.bytes32();
        if rng.below(4) > 0 {
            let near = *keys.iter().nth(rng.below(keys.len() as u64) as usize).unwrap();
            let shared = (64 - rng.below(if close { 8 } else { 64 }) as usize).min(63);
            key[..shared / 2].copy_from_slice(&near[..shared / 2]);
            if shared % 2 == 1 {
                key[shared / 2] = near[shared / 2] & 0xf0 | key[shared / 2] & 0x0f;
            }
        }
        keys.insert(key);
    }
    keys.into_iter().collect()
}

fn same_cells<V: LeafValue, W: crate::subtries::Value>(depth: usize, keys: &[[u8; 32]], value: impl Fn(usize) -> (V, W), fast: &mut crate::subtries::Subtries) {
    let mut slow = crate::strip::Strip::new();
    fast.open(depth);
    let mut at = 0usize;
    for cell in 0..1usize << (4 * depth) {
        while let Some(key) = keys.get(at).filter(|key| crate::subtrie::prefix_of(key, depth) == cell) {
            let (left, right) = value(at);
            slow.push(Leaf { key: *key, value: left });
            fast.leaf(key, &right);
            at += 1;
        }
        slow.close(depth);
        fast.close();
    }
    assert!(at == keys.len() && slow.hash() && fast.hash());
    let cells = fast.take();
    assert!(cells.len() == 1 << (4 * depth));
    for (cell, found) in cells.iter().enumerate() {
        let wanted = slow.root(cell).unwrap();
        let entry = crate::subtrie::ref_entry(&wanted.node, wanted.branch);
        assert!(crate::subtrie::ref_entry(&found.node, found.branch) == entry, "depth {} cell {} of {} keys", depth, cell, keys.len());
    }
}

#[test]
fn subtries_hashed_while_the_leaves_stream_by_are_those_of_the_strip() {
    let mut rng = Rng(0x5ab7_0001);
    let mut fast = crate::subtries::Subtries::new();
    let mut packed = 0usize;
    for round in 0..3000usize {
        let depth = rng.below(4) as usize;
        let count = 1 + rng.below(if round % 500 == 0 { 9000 } else { 60 }) as usize;
        let keys = near_keys(&mut rng, count);
        if round % 2 == 0 {
            let small = rng.below(2) == 0;
            let words: Vec<U256> = keys.iter().map(|_| if small { U256::from_u64(rng.below(300)) } else { rng.word() }).collect();
            packed += keys.windows(2).filter(|pair| small && pair[0][..29] == pair[1][..29]).count();
            same_cells(depth, &keys, |at| (words[at], crate::subtries::Word(words[at].to_be_bytes())), &mut fast);
        } else {
            let accounts: Vec<AccountValue> = keys.iter().map(|_| rng.account()).collect();
            same_cells(depth, &keys, |at| (accounts[at], crate::subtries::Account(accounts[at])), &mut fast);
        }
    }
    let mut keys: Vec<[u8; 32]> = (0..40_000).map(|_| rng.key(false)).collect();
    keys.sort_unstable();
    for depth in [0, 1] {
        let words: Vec<U256> = keys.iter().map(|_| if rng.below(4) == 0 { U256::from_u64(rng.below(300)) } else { rng.word() }).collect();
        same_cells(depth, &keys, |at| (words[at], crate::subtries::Word(words[at].to_be_bytes())), &mut fast);
    }
    assert!(fast.room_held() < 1 << 21);
    let unsorted = [[2u8; 32], [1u8; 32]];
    fast.open(0);
    unsorted.iter().for_each(|key| fast.leaf(key, &crate::subtries::Word([1u8; 32])));
    fast.close();
    assert!(!fast.hash());
    assert!(packed > 100, "{packed} pairs of leaves shorter than a hash");
}

fn built(harness: &mut Harness, lanes: usize) -> Result<RootState, Error> {
    let config = Config { root_lanes: lanes, ..harness.config };
    RootState::build(&mut harness.store, config, harness.block)
}

#[test]
fn tops_built_from_the_pages_are_those_made_block_by_block_with_dirty_and_frozen_pages_beside() {
    let mut harness = Harness::new(3700, 0x51de_3700, 2, 2);
    let (mut levels, mut larges) = (0usize, 0usize);
    for round in 0..8u32 {
        for _ in 0..3 {
            harness.block(300, 20, 4, 500, 700, 40);
        }
        match round % 4 {
            0 => {}
            1 => harness.store.checkpoint().unwrap(),
            2 => {
                let reading = harness.store.lull().read();
                harness.store.checkpoint_background(0).unwrap();
                harness.block(40, 20, 4, 90, 40, 10);
                assert!(harness.store.checkpointing() && harness.store.dirty_pages() > 0);
                harness.rebuild_matches();
                drop(reading);
                harness.store.checkpoint_settle().unwrap();
            }
            _ => {
                harness.store.checkpoint().unwrap();
                harness.store = Store::open(harness.prefix.as_slice(), tight_store_config(64)).unwrap();
                let misses = harness.store.stats().page_misses;
                harness.rebuild_matches();
                assert!(harness.store.stats().page_misses == misses);
                harness.store.checkpoint().unwrap();
                harness.store = Store::open(harness.prefix.as_slice(), store_config()).unwrap();
            }
        }
        harness.rebuild_matches();
        let one = built(&mut harness, 1).unwrap();
        let many = built(&mut harness, 7).unwrap();
        for key in harness.model.accounts.keys() {
            let (left, right) = (one.storage_trie(key), many.storage_trie(key));
            assert!(left.is_some() == right.is_some());
            let (Some(left), Some(right)) = (left, right) else { continue };
            assert!((left.depth, left.count) == (right.depth, right.count) && one.entries(left) == many.entries(right));
            levels = levels.max(left.depth);
            larges += (left.count > 600) as usize;
        }
        assert!(one.entries(one.account_trie()) == many.entries(many.account_trie()));
    }
    assert!(levels >= 2 && larges >= 8, "deepest {} larges {}", levels, larges);
    let top = [harness.prefix.as_slice(), b"-top"].concat();
    harness.store.checkpoint().unwrap();
    harness.store = Store::open_overlay(harness.prefix.as_slice(), top.as_slice(), store_config()).unwrap();
    for _ in 0..2 {
        harness.block(40, 20, 4, 90, 40, 10);
        harness.rebuild_matches();
        harness.store.checkpoint().unwrap();
    }
    harness.store = Store::open_overlay(harness.prefix.as_slice(), top.as_slice(), tight_store_config(64)).unwrap();
    harness.rebuild_matches();
    remove_files(top.as_slice());
    harness.finish();
}

fn widened(seed: u32) -> Harness {
    let mut harness = Harness::new(seed, 0x51de_0000 + seed as u64, 2, 2);
    for _ in 0..4 {
        harness.block(300, 0, 0, 500, 900, 0);
    }
    let owner = *harness.model.accounts.keys().find(|key| !harness.heavy.contains(key)).unwrap();
    let mut changes = ChangeSet::new();
    for _ in 0..100 {
        let (slot, value) = (harness.rng.bytes32(), harness.rng.word());
        changes.set_slot_hashed(&owner, &slot, value);
        harness.model.slots.insert((owner, slot), value);
    }
    harness.commit(&mut changes);
    harness
}

#[test]
fn a_wrong_storage_root_stops_the_build() {
    let mut harness = widened(3710);
    let pages = |key: &[u8; 32]| match harness.store.reader().home(key).unwrap() {
        Home::Empty => 0,
        Home::Inline => 1,
        Home::Stored(storage) => 1 + harness.store.roster().between(storage, 0, u64::MAX).count(),
    };
    let of = |low: usize, high: usize| *harness.model.accounts.keys().find(|key| (low..high).contains(&pages(key))).unwrap();
    for key in [of(0, 1), of(1, 2), of(2, 6), of(8, 1000)] {
        let (value, _) = harness.store.reader().account(&key).unwrap().unwrap();
        let mut changes = ChangeSet::new();
        changes.set_account_hashed(&key, &AccountValue { storage_root: [7u8; 32], ..value });
        harness.block += 1;
        commit_block(&mut harness.store, harness.block, &mut changes);
        assert_eq!(built(&mut harness, 3).err(), Some(Error::RootMismatch));
        changes.clear();
        changes.set_account_hashed(&key, &value);
        harness.block += 1;
        commit_block(&mut harness.store, harness.block, &mut changes);
        assert!(built(&mut harness, 3).unwrap().root() == harness.state.root());
    }
    harness.finish();
}

#[test]
fn a_damaged_page_stops_the_build() {
    let mut harness = widened(3711);
    harness.store.checkpoint().unwrap();
    let pages: Vec<u64> = harness.store.roster().each_storage().flat_map(|(storage, _)| harness.store.roster().between(storage, 0, u64::MAX)).map(|place| place.page()).collect();
    for at in [0, pages.len() / 2, pages.len() - 1] {
        harness.store = Store::open(harness.prefix.as_slice(), tight_store_config(64)).unwrap();
        let (_, offset) = harness.store.shared().place(pages[at]).unwrap();
        let name = path(harness.prefix.as_slice(), b".pages");
        let file = sys::file::openat(AT_FDCWD, name.as_slice(), sys::numbers::O_RDWR, 0).unwrap();
        let mut byte = [0u8; 1];
        sys::file::pread(file, &mut byte, offset + 2000).unwrap();
        sys::file::pwrite(file, &[byte[0] ^ 1], offset + 2000).unwrap();
        assert!(matches!(built(&mut harness, 3).err(), Some(Error::Store(coil::Error::Corrupt(_)))));
        sys::file::pwrite(file, &byte, offset + 2000).unwrap();
        sys::file::close(file).unwrap();
        assert!(built(&mut harness, 3).unwrap().root() == harness.state.root());
    }
    harness.finish();
}

struct BadScan<'a> {
    store: &'a mut Store,
    depth: usize,
}

impl coil::Leaves for BadScan<'_> {
    fn read(&self, work: &mut dyn FnMut(&coil::view::StoreRead<'_>)) -> Result<(), coil::Error> {
        self.store.read(work)
    }
    fn ask(&mut self, pages: &[u64]) -> Result<(), coil::Error> {
        self.store.ask(pages)
    }
    fn bring(&mut self, pages: &[u64]) -> Result<(), coil::Error> {
        self.store.bring(pages)
    }
    fn prefetch_poll(&mut self, wait: bool) -> Result<usize, coil::Error> {
        self.store.prefetch_poll(wait)
    }
    fn reads_inflight(&self) -> u32 {
        self.store.reads_inflight()
    }
    fn landings(&self) -> u64 {
        self.store.landings()
    }
    fn range_gaps(&self, _account_key: Option<&[u8; 32]>, _start: &[u8; 32], _end: Option<&[u8; 32]>, _limit: u64) -> Result<Vec<u64>, coil::Error> {
        Ok(Vec::new())
    }
    fn scan_accounts(&mut self, _start: &[u8; 32], _end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], &AccountValue) -> bool) -> Result<(), coil::Error> {
        let value = AccountValue { nonce: 1, balance: U256::from_u64(1), storage_root: coil::EMPTY_STORAGE_ROOT, code_hash: coil::EMPTY_CODE_HASH };
        let byte = self.depth / 2;
        let bit = if self.depth % 2 == 0 { 0x10u8 } else { 0x01u8 };
        for i in 0..18u8 {
            let mut key = [0u8; 32];
            if i % 2 == 1 {
                key[byte] = bit;
            }
            if !visit(&key, &value) {
                break;
            }
        }
        Ok(())
    }
}

#[test]
fn impossible_strip_returns_error_from_apply() {
    let mut cfg = root_config(1, 1);
    cfg.memo_bytes = 0;
    cfg.root_lanes = 1;
    let mut harness = Harness::with_config(97, 0x51de_0970, cfg);
    harness.block(40, 0, 0, 0, 0, 0);
    let depth = harness.state.accounts.depth;
    assert!(depth >= 1);
    let mut changes = ChangeSet::new();
    let key = [0x00u8; 32];
    changes.set_account_hashed(&key, &AccountValue { nonce: 2, balance: U256::from_u64(2), storage_root: coil::EMPTY_STORAGE_ROOT, code_hash: coil::EMPTY_CODE_HASH });
    harness.store.checkpoint().unwrap();
    let prefix = harness.prefix.clone();
    harness.store = Store::open(prefix.as_slice(), tight_store_config(32)).unwrap();
    let mut bad = BadScan { store: &mut harness.store, depth };
    let out = harness.state.apply(&mut bad, &mut changes, harness.block + 1);
    assert_eq!(out, Err(Error::Corrupt));
    assert!(harness.state.workers.is_broken());
    harness.finish();
}

#[test]
fn fans_keep_what_was_used_last() {
    let none = Fans::new(0);
    none.put([1u8; 32], Fan::blank());
    assert!(!none.holds(&[1u8; 32]) && none.get(&[1u8; 32]).is_none());
    let fans = Fans::new(4 * 700);
    let fan = |leaves: u32| Fan { counts: [leaves; 16], ..Fan::blank() };
    (1..=4u8).for_each(|at| fans.put([at; 32], fan(at as u32)));
    assert!((1..=4u8).all(|at| fans.get(&[at; 32]).is_some_and(|fan| fan.leaves() == at as u64 * 16)));
    assert!(fans.get(&[1u8; 32]).is_some());
    fans.put([5u8; 32], fan(5));
    assert!(fans.holds(&[1u8; 32]) && !fans.holds(&[2u8; 32]) && fans.holds(&[5u8; 32]));
    fans.put([1u8; 32], fan(9));
    assert!(fans.get(&[1u8; 32]).is_some_and(|fan| fan.leaves() == 144) && fans.holds(&[3u8; 32]));
    fans.remove(&[1u8; 32]);
    assert!(!fans.holds(&[1u8; 32]));
    fans.put([6u8; 32], fan(6));
    assert!((3..=6u8).all(|at| fans.holds(&[at; 32])));
}

#[test]
fn impossible_climb_returns_error_from_apply() {
    let mut cfg = root_config(1, 1);
    cfg.memo_bytes = 0;
    cfg.root_lanes = 2;
    let mut harness = Harness::with_config(99, 0x51de_0990, cfg);
    harness.block(200, 0, 0, 0, 0, 0);
    harness.fill_all();
    harness.state.accounts.depth = crate::subtrie::MAX_DEPTH + 1;
    let mut changes = ChangeSet::new();
    for i in 0..80u8 {
        let mut key = [0u8; 32];
        key[0] = i;
        key[1] = i.wrapping_mul(7);
        changes.set_account_hashed(&key, &AccountValue { nonce: i as u64 + 1, balance: U256::from_u64(i as u64 + 1), storage_root: coil::EMPTY_STORAGE_ROOT, code_hash: coil::EMPTY_CODE_HASH });
    }
    let out = harness.state.apply(&mut harness.store, &mut changes, harness.block + 1);
    assert_eq!(out, Err(Error::Corrupt));
    harness.finish();
}

struct Blind<'a> {
    store: std::cell::RefCell<&'a mut Store>,
    dice: std::cell::RefCell<&'a mut Rng>,
    forgets: Option<(Vec<u8>, usize)>,
}

impl<'a> Blind<'a> {
    fn over(store: &'a mut Store, dice: &'a mut Rng) -> Blind<'a> {
        Blind { store: std::cell::RefCell::new(store), dice: std::cell::RefCell::new(dice), forgets: None }
    }
}

impl coil::Leaves for Blind<'_> {
    fn read(&self, work: &mut dyn FnMut(&coil::view::StoreRead<'_>)) -> Result<(), coil::Error> {
        if let Some((prefix, pool)) = self.forgets.as_ref().filter(|_| self.dice.borrow_mut().below(32) == 0) {
            **self.store.borrow_mut() = Store::open(prefix.as_slice(), tight_store_config(*pool))?;
        }
        self.store.borrow().read(work)
    }
    fn ask(&mut self, pages: &[u64]) -> Result<(), coil::Error> {
        self.store.get_mut().ask(pages)
    }
    fn bring(&mut self, pages: &[u64]) -> Result<(), coil::Error> {
        self.store.get_mut().bring(pages)
    }
    fn prefetch_poll(&mut self, wait: bool) -> Result<usize, coil::Error> {
        self.store.get_mut().prefetch_poll(wait)
    }
    fn reads_inflight(&self) -> u32 {
        self.store.borrow().reads_inflight()
    }
    fn landings(&self) -> u64 {
        self.store.borrow().landings()
    }
    fn range_gaps(&self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<Vec<u64>, coil::Error> {
        if self.dice.borrow_mut().below(4) != 0 {
            return Ok(Vec::new());
        }
        self.store.borrow().range_gaps(account_key, start, end, limit)
    }
}

#[test]
fn a_page_that_left_after_the_look_costs_a_read_and_no_root() {
    let mut missed = 0u64;
    for (tag, lanes) in [(140u32, 1usize), (141, 4)] {
        let mut config = root_config(1, 4);
        config.root_lanes = lanes;
        let mut harness = Harness::with_config(tag, 0x51de_0a00 + lanes as u64, config);
        let mut dice = Rng(0xb11d ^ tag as u64);
        for _ in 0..4 {
            harness.block(60, 4, 0, 300, 600, 0);
        }
        for _ in 0..12 {
            harness.block(2, 10, 0, 300, 60, 20);
            harness.store.checkpoint().unwrap();
            let prefix = harness.prefix.clone();
            harness.store = Store::open(prefix.as_slice(), store_config()).unwrap();
            let mut changes = harness.changes(2, 30, 1, 300, 100, 30);
            harness.block += 1;
            let before = harness.store.stats().page_reads;
            let root = harness.state.apply(&mut Blind::over(&mut harness.store, &mut dice), &mut changes, harness.block).unwrap();
            missed += harness.store.stats().page_reads - before;
            let mut hash = [0u8; 32];
            hash[0..8].copy_from_slice(&harness.block.to_le_bytes());
            let info = BlockInfo { number: harness.block, hash, parent_hash: [0u8; 32] };
            harness.store.commit(&info, &mut changes).unwrap();
            assert!(root == oracle_root(&harness.model).0, "block {} with {} lanes", harness.block, lanes);
        }
        harness.finish();
    }
    assert!(missed > 100, "{} reads", missed);
}

fn tight_store_config(pool_pages: usize) -> coil::Config {
    let mut config = store_config();
    config.pool_pages = pool_pages;
    config.checkpoint_dirty_pages = (pool_pages / 3).max(16);
    config.checkpoint_blocks = 1;
    config
}

fn commit_block(store: &mut Store, block: u64, changes: &mut ChangeSet) {
    let mut hash = [0u8; 32];
    hash[0..8].copy_from_slice(&block.to_le_bytes());
    let info = BlockInfo { number: block, hash, parent_hash: [0u8; 32] };
    store.commit(&info, changes).unwrap();
}

#[test]
fn roots_and_early_accounts_survive_page_misses() {
    let mut total_storage = 0u64;
    let mut total_accounts = 0u64;
    for (offset, lanes) in [(0u32, 1usize), (10, 4)] {
        let mut config = root_config(1, 4);
        config.root_lanes = lanes;
        let mut harness = Harness::with_config(3500 + offset, 0x51de_3500 + lanes as u64, config);
        let mut dice = Rng(0xb11d_0100 ^ lanes as u64);
        for _ in 0..6 {
            harness.block(110, 4, 0, 140, 450, 0);
        }
        assert!(harness.state.account_trie().depth >= 2);
        for _ in 0..18 {
            harness.store.checkpoint().unwrap();
            let prefix = harness.prefix.clone();
            harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
            let mut changes = harness.changes(4, 72, 2, 160, 120, 20);
            changes.seal().unwrap();
            let before_batch = harness.state.batch_misses;
            harness.block += 1;
            let mut blind = Blind { forgets: Some((harness.prefix.clone(), 256)), ..Blind::over(&mut harness.store, &mut dice) };
            let root = harness.state.apply(&mut blind, &mut changes, harness.block).unwrap();
            let after_batch = harness.state.batch_misses;
            total_storage += after_batch.storage - before_batch.storage;
            total_accounts += after_batch.accounts - before_batch.accounts;
            commit_block(&mut harness.store, harness.block, &mut changes);
            let (expected, _) = oracle_root(&harness.model);
            assert!(root == expected, "block {} lanes {}", harness.block, lanes);
        }
        harness.finish();
    }
    assert!(total_storage > 20, "storage batch misses {}", total_storage);
    assert!(total_accounts > 10, "account batch misses {}", total_accounts);
}

#[test]
fn missing_chunks_come_through_a_small_pool_and_misses() {
    let (mut fills, mut reads, mut untracked) = (0u64, 0u64, 0usize);
    for (offset, lanes) in [(0u32, 1usize), (10, 4)] {
        let mut config = root_config(1, 1);
        config.root_lanes = lanes;
        let mut harness = Harness::with_config(3520 + offset, 0x51de_3520 + lanes as u64, config);
        let mut dice = Rng(0xb11d_0200 ^ lanes as u64);
        let heavy = harness.rng.key(false);
        harness.heavy = vec![heavy];
        harness.grow_storage(&heavy, 4200);
        harness.block(280, 0, 0, 900, 0, 0);
        assert!(harness.depth_of(&heavy) == 3 && harness.state.account_trie().depth >= 2);
        for round in 0..24 {
            let tracked = harness.state.tracked_storage_tries();
            harness.hollow_all();
            untracked += tracked - harness.state.tracked_storage_tries();
            harness.store.checkpoint().unwrap();
            let prefix = harness.prefix.clone();
            let pool_pages = if round % 5 == 0 { 64 } else { 192 };
            harness.store = Store::open(prefix.as_slice(), tight_store_config(pool_pages)).unwrap();
            let mut changes = harness.changes(2, 4, 1, 12, 8, 2);
            harness.block += 1;
            let before = harness.store.reads_completed();
            let root = harness.state.apply(&mut Blind::over(&mut harness.store, &mut dice), &mut changes, harness.block).unwrap();
            reads += harness.store.reads_completed() - before;
            commit_block(&mut harness.store, harness.block, &mut changes);
            assert!(root == oracle_root(&harness.model).0);
            harness.advance();
            harness.rebuild_matches();
        }
        harness.absorb_stats();
        fills += harness.fills;
        harness.finish();
    }
    assert!(fills > 200 && reads > 100 && untracked > 15, "{} fills, {} reads, {} untracked", fills, reads, untracked);
}

#[test]
fn blocks_after_a_rebuild_get_their_roots_with_a_small_pool_and_misses() {
    let mut follow_storage = 0u64;
    let mut follow_accounts = 0u64;
    for (offset, lanes) in [(0u32, 1usize), (10, 4)] {
        let mut config = root_config(1, 4);
        config.root_lanes = lanes;
        let mut harness = Harness::with_config(3540 + offset, 0x51de_3540 + lanes as u64, config);
        let mut dice = Rng(0xb11d_0300 ^ lanes as u64);
        for _ in 0..6 {
            harness.block(100, 4, 0, 300, 450, 0);
        }
        let (expected, _) = oracle_root(&harness.model);
        let expected_acct_depth = harness.state.account_trie().depth;
        assert!(expected_acct_depth >= 2);
        harness.store.checkpoint().unwrap();
        let prefix = harness.prefix.clone();
        harness.store = Store::open(prefix.as_slice(), tight_store_config(32)).unwrap();
        let built = RootState::build(&mut harness.store, config, harness.block).unwrap();
        assert!(built.root() == expected);
        assert!(built.account_trie().depth == expected_acct_depth);
        assert!(built.account_trie().count == harness.model.accounts.len() as u64);
        let mut accounts = RootState::empty(config).unwrap();
        assert!(accounts.build_accounts(&mut harness.store, harness.block).unwrap() == expected);
        assert!(accounts.entries(accounts.account_trie()) == built.entries(built.account_trie()));
        assert!(accounts.tracked_storage_tries() == 0 && built.tracked_storage_tries() > 0);

        harness.adopt(built);
        harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
        harness.block(2, 10, 0, 260, 60, 10);
        harness.store.checkpoint().unwrap();
        harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
        let mut changes = harness.changes(4, 72, 2, 280, 120, 20);
        harness.block += 1;
        let before_batch = harness.state.batch_misses;
        let root = harness.state.apply(&mut Blind::over(&mut harness.store, &mut dice), &mut changes, harness.block).unwrap();
        let after_batch = harness.state.batch_misses;
        follow_storage += after_batch.storage - before_batch.storage;
        follow_accounts += after_batch.accounts - before_batch.accounts;
        commit_block(&mut harness.store, harness.block, &mut changes);
        assert!(root == oracle_root(&harness.model).0);
        harness.finish();
    }
    assert!(follow_storage > 5, "post-build storage batch misses {}", follow_storage);
    assert!(follow_accounts > 5, "post-build account batch misses {}", follow_accounts);
}

#[test]
fn a_block_that_needs_more_pages_than_the_pool_holds_gets_its_root_or_an_error() {
    let (mut right, mut full) = (0u32, 0u32);
    for (lanes, pool_pages) in [(1usize, 64usize), (1, 256), (4, 64), (4, 256)] {
        let mut config = root_config(1, 4);
        config.root_lanes = lanes;
        let mut harness = Harness::with_config(3600, 0x51de_3560 + lanes as u64, config);
        for _ in 0..5 {
            harness.block(2500, 4, 0, 300, 500, 0);
        }
        harness.store.checkpoint().unwrap();
        harness.store = Store::open(harness.prefix.as_slice(), coil::Config { checkpoint_dirty_pages: 0, checkpoint_blocks: 0, ..tight_store_config(pool_pages) }).unwrap();
        for _ in 0..12 {
            let mut changes = harness.changes(2, 20, 0, 60, 20, 4);
            harness.block += 1;
            let info = BlockInfo { number: harness.block, hash: [harness.block as u8; 32], parent_hash: [0u8; 32] };
            let root = harness.state.apply(&mut harness.store, &mut changes, harness.block);
            match root.and_then(|root| harness.store.commit(&info, &mut changes).map_err(Error::Store).map(|_| root)) {
                Ok(root) => {
                    assert!(root == oracle_root(&harness.model).0);
                    right += 1;
                }
                Err(error) => {
                    assert_eq!(error, Error::Store(coil::Error::PoolFull));
                    full += 1;
                    break;
                }
            }
        }
    }
    assert!(right >= 5 && full >= 1, "{} right, {} full", right, full);
}

#[test]
fn reverts_under_page_misses_return_to_the_prior_root() {
    let mut revert_storage = 0u64;
    let mut revert_accounts = 0u64;
    let mut total_reads = 0u64;
    for (offset, lanes) in [(0u32, 1usize), (10, 4)] {
        let mut config = root_config(1, 4);
        config.root_lanes = lanes;
        let mut harness = Harness::with_config(3560 + offset, 0x51de_3560 + lanes as u64, config);
        let mut dice = Rng(0xb11d_0400 ^ lanes as u64);
        for _ in 0..5 {
            harness.block(1500, 4, 0, 300, 500, 0);
        }
        assert!(harness.state.account_trie().depth >= 2);
        for round in 0..6u64 {
            harness.block(2, 10, 0, 260, 60, 10);
            let prior_accounts = harness.model.accounts.clone();
            let prior_slots = harness.model.slots.clone();
            let prior_root = harness.state.root();
            let prior_block = harness.block;
            let mut changes = harness.changes(4, 72, 2, 280, 120, 20);
            changes.seal().unwrap();
            let mut inverse = ChangeSet::new();
            for change in changes.accounts.iter() {
                match prior_accounts.get(&change.key) {
                    Some(value) => inverse.set_account_hashed(&change.key, value),
                    None => inverse.delete_account_hashed(&change.key),
                }
                if change.value.is_none() {
                    for ((account, slot), value) in prior_slots.range((change.key, [0u8; 32])..=(change.key, [0xffu8; 32])) {
                        inverse.set_slot_hashed(account, slot, *value);
                    }
                }
            }
            for change in changes.slots.iter() {
                let value = prior_slots.get(&(change.account_key, change.slot_key)).copied().unwrap_or(U256::ZERO);
                inverse.set_slot_hashed(&change.account_key, &change.slot_key, value);
            }
            let mut replay = copy_changes(&changes);
            let forward_model = Model { accounts: harness.model.accounts.clone(), slots: harness.model.slots.clone() };
            harness.store.checkpoint().unwrap();
            let prefix = harness.prefix.clone();
            harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
            harness.block += 1;
            let after_root = harness.state.apply(&mut Blind::over(&mut harness.store, &mut dice), &mut changes, harness.block).unwrap();
            commit_block(&mut harness.store, harness.block, &mut changes);
            assert!(after_root == oracle_root(&forward_model).0 && after_root != prior_root);

            harness.store.checkpoint().unwrap();
            harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
            let before_reads = harness.store.stats().page_reads;
            let before_batch = harness.state.batch_misses;
            let reverted = if round % 2 == 0 {
                let mut undo = ChangeSet::new();
                harness.store.undo_changes(1, &mut undo).unwrap();
                let root = harness.state.apply(&mut Blind::over(&mut harness.store, &mut dice), &mut undo, prior_block).unwrap();
                harness.store.unwind().unwrap();
                harness.block = prior_block;
                root
            } else {
                harness.block += 1;
                let root = harness.state.apply(&mut Blind::over(&mut harness.store, &mut dice), &mut inverse, harness.block).unwrap();
                commit_block(&mut harness.store, harness.block, &mut inverse);
                root
            };
            let after_batch = harness.state.batch_misses;
            revert_storage += after_batch.storage - before_batch.storage;
            revert_accounts += after_batch.accounts - before_batch.accounts;
            total_reads += harness.store.stats().page_reads - before_reads;
            assert!(reverted == prior_root, "revert round {} lanes {}", round, lanes);

            harness.block += 1;
            let again = harness.state.apply(&mut Blind::over(&mut harness.store, &mut dice), &mut replay, harness.block).unwrap();
            commit_block(&mut harness.store, harness.block, &mut replay);
            assert!(again == after_root);
            harness.model = forward_model;
        }
        harness.finish();
    }
    assert!(revert_storage > 20, "revert storage batch misses {}", revert_storage);
    assert!(revert_accounts > 5, "revert account batch misses {}", revert_accounts);
    assert!(total_reads > 100, "revert store reads {}", total_reads);
}

#[test]
fn lookout_and_proofs_stay_exact_while_pages_leave() {
    let mut batch_misses = 0u64;
    let mut proof_reads = 0u64;
    let mut older_checked = 0u64;
    for (offset, lanes) in [(0u32, 1usize), (10, 4)] {
        let mut config = root_config(1, 4);
        config.root_lanes = lanes;
        let mut harness = Harness::with_config(3580 + offset, 0x51de_3580 + lanes as u64, config);
        harness.keep_logs();
        let mut dice = Rng(0xb11d_0500 ^ lanes as u64);
        for _ in 0..4 {
            harness.block(80, 4, 0, 300, 500, 0);
        }
        assert!(harness.state.account_trie().depth >= 2);
        let mut past: Vec<Past> = vec![harness.remember()];
        let prefix = harness.prefix.clone();
        for _ in 0..6u64 {
            harness.store.checkpoint().unwrap();
            harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
            harness.block(2, 10, 0, 260, 60, 10);
            harness.store.checkpoint().unwrap();
            harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
            let mut changes = harness.changes(4, 72, 2, 280, 120, 20);
            let depths = harness.depths();
            let version = harness.lookout.version();
            harness.block += 1;
            let before_batch = harness.state.batch_misses;
            let root = harness.state.apply(&mut Blind::over(&mut harness.store, &mut dice), &mut changes, harness.block).unwrap();
            let after_batch = harness.state.batch_misses;
            batch_misses += (after_batch.storage - before_batch.storage) + after_batch.accounts - before_batch.accounts;
            harness.log(depths, version);
            commit_block(&mut harness.store, harness.block, &mut changes);
            let (expected, roots) = oracle_root(&harness.model);
            assert!(root == expected);
            past.push(harness.remember());

            harness.store.checkpoint().unwrap();
            harness.store = Store::open(prefix.as_slice(), tight_store_config(32)).unwrap();
            let before_reads = harness.store.stats().page_reads;
            let mut trodden = Trodden::new();
            let account_place = harness.lookout.accounts();
            for key in harness.model.accounts.keys().take(12) {
                let climb = harness.lookout.climb(account_place, &root, key, &mut trodden).unwrap();
                let mut nodes = climb.nodes;
                if let Some(hang) = climb.hang {
                    let start = prefix_start(hang.prefix, hang.depth);
                    let end = prefix_end(hang.prefix, hang.depth);
                    let mut under: Vec<([u8; 32], Vec<u8>)> = Vec::new();
                    harness.store.scan_accounts(&start, end.as_ref(), &mut |k, v| {
                        let mut encoded = Vec::new();
                        crate::subtrie::encode_account_leaf(&mut encoded, v);
                        under.push((*k, encoded));
                        true
                    }).unwrap();
                    let twig = Twig::grow(under, hang.from);
                    assert!(hang.holds(&twig));
                    twig.collect(key, &mut nodes);
                }
                let views: Vec<&[u8]> = nodes.iter().map(|node| node.as_slice()).collect();
                let verified = trie::verify_proof(&root, key.as_slice(), views.as_slice()).unwrap();
                assert!(verified.is_some());
            }
            for owner in harness.heavy.iter().take(2) {
                let Some(sroot) = roots.get(owner) else { continue };
                let splace = harness.lookout.storage(owner);
                let mut strodden = Trodden::new();
                for slot in harness.slots_of(owner).into_iter().take(8) {
                    let climb = harness.lookout.climb(splace, sroot, &slot, &mut strodden).unwrap();
                    let mut nodes = climb.nodes;
                    if let Some(hang) = climb.hang {
                        let start = prefix_start(hang.prefix, hang.depth);
                        let end = prefix_end(hang.prefix, hang.depth);
                        let mut under: Vec<([u8; 32], Vec<u8>)> = Vec::new();
                        harness.store.scan_storage(owner, &start, end.as_ref(), &mut |k, v| {
                            let mut encoded = Vec::new();
                            crate::subtrie::encode_slot_leaf(&mut encoded, v);
                            under.push((*k, encoded));
                            true
                        }).unwrap();
                        let twig = Twig::grow(under, hang.from);
                        assert!(hang.holds(&twig));
                        twig.collect(&slot, &mut nodes);
                    }
                    let views: Vec<&[u8]> = nodes.iter().map(|node| node.as_slice()).collect();
                    let verified = trie::verify_proof(sroot, slot.as_slice(), views.as_slice()).unwrap();
                    assert!(verified.is_some());
                }
            }
            proof_reads += harness.store.stats().page_reads - before_reads;
            harness.check_proofs(&root, &roots);
        }
        harness.check_older(&past[0..1]);
        harness.check_older(&past[past.len() / 2..past.len() / 2 + 1]);
        assert!(harness.older[0] > 0 && harness.older[1] > 0);
        older_checked += harness.older[0] + harness.older[1];
        assert!(harness.proofs[0] > 0 && harness.proofs[1] > 0);
        harness.finish();
    }
    assert!(batch_misses > 20, "lookout block batch misses {}", batch_misses);
    assert!(proof_reads > 30, "proof scan store misses {}", proof_reads);
    assert!(older_checked > 0, "older proofs checked {}", older_checked);
}
