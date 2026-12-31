use crate::cell::CellHasher;
use crate::lanes::merge_storage;
use crate::lookout::{Lookout, Older, Trodden, Twig};
use crate::memo::{Leaf, LeafValue};
use crate::state::{Config, Error, RootState, Stats};
use crate::strip::Strip;
use crate::subtrie::{combine, encode_account_leaf, encode_slot_leaf, nibble_at, prefix_end, prefix_start, subtrie_ref, Fold, NODE_BRANCH, TAG_BRANCH, TAG_EMPTY, TAG_HASH};
use coil::frontier::Place;
use coil::io::path;
use coil::store::{BlockInfo, Store};
use coil::changes::SlotChange;
use coil::{AccountValue, ChangeSet};
use std::collections::{BTreeMap, BTreeSet};
use sys::numbers::{AT_FDCWD, O_CLOEXEC, O_RDWR};
use sysraw::PageBacking;
use trie::{HashBuilder, ProofNodes, SparseTrie, EMPTY_ROOT};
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
    for suffix in [".pages", ".tab0", ".tab1", ".gen0", ".gen1", ".meta", ".code", ".cidx", ".frontier", ".rootd", ".fpages", ".fpages1", ".fstate", ".fstate1", ".fjournal", ".fpatch"] {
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

fn check_trie(lookout: &Lookout, place: Option<Place>, root: &[u8; 32], leaves: &Leaves, rng: &mut Rng, seen: &mut [u64; 4]) {
    let mut plain = SparseTrie::new();
    for (key, value) in leaves.iter() {
        plain.insert(key.as_slice(), value.as_slice()).unwrap();
    }
    assert!(plain.root() == *root);
    let mut trodden = Trodden::new();
    for key in probes(leaves, rng) {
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
        let mut proof = ProofNodes::new();
        plain.prove(&[key.as_slice()], &mut proof).unwrap();
        let mut expected: Vec<&[u8]> = Vec::new();
        assert!(proof.proof_for(key.as_slice(), &mut expected));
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
        let mut plain = SparseTrie::new();
        for (key, value) in leaves.iter() {
            plain.insert(key.as_slice(), value.as_slice()).unwrap();
        }
        let twig = Twig::grow(leaves.iter().map(|(key, value)| (*key, value.clone())).collect(), 0);
        assert!(twig.root() == Some(plain.root()));
        for key in probes(&leaves, &mut rng) {
            let mut nodes: Vec<Vec<u8>> = Vec::new();
            twig.collect(&key, &mut nodes);
            let mut proof = ProofNodes::new();
            plain.prove(&[key.as_slice()], &mut proof).unwrap();
            let mut expected: Vec<&[u8]> = Vec::new();
            assert!(proof.proof_for(key.as_slice(), &mut expected));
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
    crate::lanes::ref_entry(&twig.top(), leaves.len() > 1 && crate::memo::shared_nibbles(&first.0, &last.0) == level)
}

fn tops_of(leaves: &Leaves, level: usize) -> BTreeMap<usize, (u8, [u8; 32])> {
    let all: Vec<([u8; 32], Vec<u8>)> = leaves.iter().map(|(key, value)| (*key, value.clone())).collect();
    all.chunk_by(|left, right| crate::subtrie::prefix_of(&left.0, level) == crate::subtrie::prefix_of(&right.0, level)).map(|some| (crate::subtrie::prefix_of(&some[0].0, level), top_of(some, level))).collect()
}

struct Harness {
    logs: Option<Vec<Logged>>,
    older: [u64; 6],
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
    sliced: u64,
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
            older: [0; 6],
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
            sliced: 0,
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
        if self.paced && self.state.growing() > 0 {
            match self.dice.below(8) {
                0 => {}
                1 => self.advance(u64::MAX),
                _ => self.advance(0),
            }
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
            if !crate::is_kept(level, state.depth) {
                continue;
            }
            let from = (0..level).map(|above| 1usize << (4 * above)).sum::<usize>();
            for prefix in 0..1usize << (4 * level) {
                let kept = old(level, prefix);
                self.older[0] += kept.is_some() as u64;
                assert!(kept.unwrap_or(entries[from + prefix]) == tops.get(&prefix).copied().unwrap_or((0, [0u8; 32])), "level {} prefix {:x} {} blocks back", level, prefix, since.len());
            }
        }
        let mut plain = SparseTrie::new();
        for (key, value) in leaves.iter() {
            plain.insert(key.as_slice(), value.as_slice()).unwrap();
        }
        assert!(plain.root() == *root);
        let mut spans = Older::new();
        for key in probes(leaves, &mut self.dice) {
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
            let mut proof = ProofNodes::new();
            plain.prove(&[key.as_slice()], &mut proof).unwrap();
            let mut expected: Vec<&[u8]> = Vec::new();
            assert!(proof.proof_for(key.as_slice(), &mut expected));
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

    fn advance(&mut self, budget: u64) {
        let (before, version) = (self.state.growing(), self.lookout.version());
        let left = self.state.advance(&mut self.store, budget).unwrap();
        assert!((self.lookout.version() > version) == (before > 0 && self.logs.is_some()));
        assert!(left <= before && (budget != u64::MAX || left == 0));
        self.sliced += (left > 0) as u64;
    }

    fn rebuild_matches(&mut self) {
        let mut config = self.config;
        config.grow_beside = false;
        let fresh = RootState::build(&mut self.store, config, self.block).unwrap();
        assert!(fresh.root() == self.state.root());
        assert!(fresh.account_trie().count == self.state.account_trie().count);
        if fresh.account_trie().depth == self.state.account_trie().depth {
            assert!(fresh.entries(fresh.account_trie()) == self.state.entries(self.state.account_trie()));
        }
        for key in self.heavy.iter() {
            if let (Some(rebuilt), Some(kept)) = (fresh.storage_trie(key), self.state.storage_trie(key)) {
                assert!(rebuilt.count == kept.count);
                if rebuilt.depth == kept.depth {
                    let (left, right) = (fresh.entries(rebuilt), self.state.entries(kept));
                    let differ: Vec<usize> = (0..left.len()).filter(|at| left[*at] != right[*at]).collect();
                    assert!(differ.len() == 0, "{} entries differ, first at {}: {:?} and {:?}", differ.len(), differ[0], left[differ[0]], right[differ[0]]);
                }
            }
        }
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
        self.adopt(loaded);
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
fn memoised_slots_reuse_leaf_nodes_and_reach_the_same_roots_as_rescanning() {
    let mut runs: Vec<Stats> = Vec::new();
    for memo_bytes in [0usize, 24 << 20] {
        let mut config = root_config(1, 1);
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
    assert!(memo.leaves_scanned * 2 < plain.leaves_scanned);
    assert!(memo.leaves_hashed * 3 < plain.leaves_hashed);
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
            let settled = harness.store.stats().settle_nanos;
            harness.state.hint(&mut harness.store, touches.as_slice());
            assert!(harness.state.unreached() > 0);
            while harness.store.reads_inflight() > 0 {
                harness.store.prefetch_poll(true).unwrap();
                harness.state.hint(&mut harness.store, &[]);
            }
            assert_eq!(harness.state.unreached(), 0);
            assert_eq!(harness.store.stats().settle_nanos, settled);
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
fn a_hint_reads_nothing_for_cells_that_two_blocks_in_a_row_left_in_memory() {
    let mut harness = Harness::with_config(486, 0x3e30_0005, root_config(1, 8));
    for _ in 0..6 {
        harness.block(200, 4, 0, 40, 400, 0);
    }
    let mut changes = harness.changes(0, 0, 0, 0, 90, 0);
    let slots: Vec<([u8; 32], [u8; 32])> = changes.slots.iter().map(|change| (change.account_key, change.slot_key)).collect();
    let touches: Vec<([u8; 32], Option<[u8; 32]>)> = slots.iter().map(|(account, slot)| (*account, Some(*slot))).collect();
    harness.commit(&mut changes);
    for round in 1..3 {
        let mut again = ChangeSet::new();
        for (account, slot) in slots.iter() {
            again.set_slot_hashed(account, slot, U256::from_u64(round));
            harness.model.slots.insert((*account, *slot), U256::from_u64(round));
        }
        harness.commit(&mut again);
    }
    let before = harness.state.stats().hinted_ranges;
    harness.state.hint(&mut harness.store, touches.as_slice());
    assert_eq!(harness.state.stats().hinted_ranges, before);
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
    harness.state.persist(saved.as_slice()).unwrap();
    let mut full = config;
    full.arena_bytes = harness.state.arena_used();
    let resumed = RootState::resume(saved.as_slice(), full).unwrap();
    harness.adopt(resumed);
    let fourth = harness.rng.key(false);
    harness.grow_storage(&fourth, 300);
    harness.grow_storage(&fourth, 1);
    assert!(harness.state.storage_trie(&fourth).is_none() && harness.state.stats().refused == 2 && harness.state.arena_used() == full.arena_bytes);
    harness.grow_storage(&second, 1);
    assert!(harness.depth_of(&second) == 1);
    harness.state.persist(saved.as_slice()).unwrap();
    let mut wide = config;
    wide.arena_bytes = 1 << 20;
    wide.storage_leaves = 4;
    let resumed = RootState::resume(saved.as_slice(), wide).unwrap();
    assert!(resumed.arena_limit() == 1 << 20 && resumed.storage_trie(&second).unwrap().depth == 1);
    harness.adopt(resumed);
    harness.config = wide;
    harness.grow_storage(&fourth, 1);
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
fn a_trie_grows_beside_its_old_top_while_blocks_saves_and_rewinds_go_on() {
    let mut config = root_config(1, 1);
    config.grow_beside = true;
    config.grow_leaves = 1;
    config.root_lanes = 2;
    let three = coil::Frontier::bytes_for(3);
    let mut harness = Harness::with_config(66, 0x51de_0700, config);
    let saved = prefix(67);
    remove_files(saved.as_slice());
    let first = harness.rng.key(false);
    let second = harness.rng.key(false);
    let third = harness.rng.key(false);
    harness.heavy = vec![first, second, third];
    harness.grow_storage(&first, 300);
    assert!(harness.depth_of(&first) == 2 && harness.state.growing() == 0);
    harness.state.persist(saved.as_slice()).unwrap();
    let pages = harness.state_pages();
    let used = harness.state.arena_used();
    harness.grow_storage(&first, 3900);
    assert!(harness.depth_of(&first) == 2 && harness.state.growing() == 1);
    assert!(harness.state.arena_used() == used + three && harness.state_pages() >= pages + 35);
    assert!(harness.state.unsaved_pages() < 12, "{}", harness.state.unsaved_pages());
    let mut past: Vec<Past> = vec![harness.remember()];
    let mut slices = 0u64;
    while harness.state.growing() > 0 {
        harness.advance(0);
        slices += 1;
        if harness.state.growing() == 0 {
            break;
        }
        assert!(harness.depth_of(&first) == 2 && harness.state.stats().grows == 0);
        if slices % 3 == 0 {
            harness.grow_storage(&first, 2);
            past.push(harness.remember());
        }
        if slices % 9 == 0 {
            let slots = harness.slots_of(&first);
            let mut changes = ChangeSet::new();
            for slot in slots.iter().step_by(701) {
                let value = harness.rng.word();
                changes.set_slot_hashed(&first, slot, value);
                harness.model.slots.insert((first, *slot), value);
            }
            changes.set_slot_hashed(&first, &slots[slices as usize], U256::ZERO);
            harness.model.slots.remove(&(first, slots[slices as usize]));
            harness.commit(&mut changes);
            past.push(harness.remember());
        }
        if slices == 60 {
            let target = harness.block - 3;
            let mut changes = ChangeSet::new();
            harness.store.undo_changes(3, &mut changes).unwrap();
            let root = harness.state.apply(&mut harness.store, &mut changes, target).unwrap();
            assert!(root == past.iter().find(|entry| entry.block == target).unwrap().root);
            assert!(harness.state.advance(&mut harness.store, u64::MAX).unwrap() == 1);
            harness.return_to(&mut past, target);
        }
    }
    assert!(slices >= 128 && harness.sliced == slices - 1, "{} {}", slices, harness.sliced);
    assert!(harness.depth_of(&first) == 3 && harness.state.stats().grows == 1 && harness.state.stats().fills == 1);
    assert!(harness.state.arena_used() == used + three);
    harness.grow_storage(&first, 1);
    harness.rebuild_matches();
    harness.grow_storage(&second, 300);
    assert!(harness.depth_of(&second) == 2 && harness.state.arena_used() == used + three);
    harness.grow_storage(&second, 3900);
    assert!(harness.state.growing() == 1 && harness.state.arena_used() == used + 2 * three);
    for _ in 0..40 {
        harness.advance(0);
    }
    assert!(harness.state.growing() == 1);
    harness.state.persist(saved.as_slice()).unwrap();
    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(resumed.root() == harness.state.root() && resumed.growing() == 0 && resumed.arena_used() == used + 2 * three);
    assert!(resumed.storage_trie(&second) == harness.state.storage_trie(&second));
    harness.adopt(resumed);
    harness.advance(u64::MAX);
    assert!(harness.depth_of(&second) == 2);
    harness.grow_storage(&second, 1);
    assert!(harness.state.growing() == 1 && harness.state.arena_used() == used + 2 * three);
    harness.advance(u64::MAX);
    assert!(harness.depth_of(&second) == 3 && harness.state.growing() == 0);
    harness.grow_storage(&second, 1);
    harness.grow_storage(&third, 4200);
    assert!(harness.depth_of(&third) == 3 && harness.state.arena_used() == used + 3 * three);
    harness.clear_storage(&third);
    harness.grow_storage(&third, 300);
    assert!(harness.depth_of(&third) == 2 && harness.state.arena_used() == used + 3 * three);
    harness.grow_storage(&third, 3900);
    assert!(harness.state.growing() == 1 && harness.state.arena_used() == used + 3 * three);
    for _ in 0..10 {
        harness.advance(0);
    }
    harness.clear_storage(&third);
    assert!(harness.state.growing() == 0 && harness.state.storage_trie(&third).is_none());
    harness.advance(u64::MAX);
    harness.grow_storage(&third, 4200);
    assert!(harness.depth_of(&third) == 3 && harness.state.arena_used() == used + 3 * three);
    harness.rebuild_matches();
    remove_files(saved.as_slice());
    harness.finish();
}

fn tight_arena_in_any_order(tag: u32, seed: u64, beside: bool, seen: &mut [u64; 13]) {
    let shapes: [(u64, u64); 5] = [(1, 1), (2, 3), (1, 8), (32, 256), (4, 2)];
    let mut config = root_config(1, 1);
    config.arena_bytes = 40_000;
    config.grow_beside = beside;
    config.grow_leaves = 1;
    config.root_lanes = 1 + (seed >> 32) as usize % 3;
    (config.save_chunk_pages, config.save_buffer_pages) = [(256usize, 16_384usize), (1, 2), (2, 6)][(seed >> 32) as usize / 3 % 3];
    let mut harness = Harness::with_config(tag, seed, config);
    harness.paced = true;
    harness.keep_logs();
    let saved = prefix(tag + 1);
    remove_files(saved.as_slice());
    let mut dice = Rng(seed ^ 0x7ea5_e000);
    harness.block(40, 0, 0, 20, 30, 0);
    harness.state.persist(saved.as_slice()).unwrap();
    let mut saved_block = harness.block;
    let mut past: Vec<Past> = vec![harness.remember()];
    let mut growing = true;
    let mut wide = false;
    let mut open: Option<(std::thread::JoinHandle<(Result<usize, Error>, crate::state::PersistJob)>, u64, [u8; 32], u8)> = None;
    let mut step = 0u32;
    while step < 260 || open.is_some() {
        step += 1;
        harness.check_older(&past);
        let mut choice = dice.below(20);
        if harness.block - saved_block >= 11 {
            choice = 12;
        }
        if let Some((handle, block, root, fault)) = open.take() {
            harness.state.persist_step(dice.below(4) as usize);
            if choice < 12 && dice.below(3) > 0 {
                open = Some((handle, block, root, fault));
            } else {
                harness.state.persist_hand_over();
                let (result, job) = handle.join().unwrap();
                assert!(result.unwrap() == job.pages() && job.most_held() <= (harness.config.save_buffer_pages / harness.config.save_chunk_pages).max(2));
                if fault == 0 {
                    harness.state.persist_settle(job).unwrap();
                    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
                    assert!(resumed.root() == root && resumed.block() == block && resumed.growing() == 0);
                    saved_block = block;
                    if dice.below(3) == 0 {
                        harness.adopt(resumed);
                        harness.return_to(&mut past, saved_block);
                    }
                    seen[12] += (harness.block > block) as u64;
                } else {
                    drop(job);
                    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
                    assert!(resumed.block() == saved_block);
                    harness.adopt(resumed);
                    harness.return_to(&mut past, saved_block);
                    seen[4] += 1;
                }
                continue;
            }
        }
        if (choice == 12 || choice == 13) && dice.below(2) == 0 {
            let fault = if dice.below(4) == 0 { 1 + dice.below(3) as u8 } else { 0 };
            seen[10] += (harness.state.growing() > 0) as u64;
            let mut job = harness.state.persist_begin(saved.as_slice()).unwrap();
            let handle = std::thread::spawn(move || {
                let result = job.run_with(fault, 0, &std::sync::atomic::AtomicBool::new(false), &coil::Lull::new(), || {});
                (result, job)
            });
            open = Some((handle, harness.block, harness.state.root(), fault));
            continue;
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
                    assert!(!wide || (beside && depth > 0));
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
                assert!(!wide || beside);
            }
            for key in harness.heavy.clone().iter() {
                let count = harness.slots_of(key).len() as u64;
                let depth = harness.depth_of(key);
                if depth < crate::subtrie::depth_for(count, harness.config.storage_leaves) {
                    seen[1] += 1;
                    assert!(!wide || beside);
                }
            }
            continue;
        }
        if choice == 12 || choice == 13 {
            seen[10] += (harness.state.growing() > 0) as u64;
            harness.state.persist(saved.as_slice()).unwrap();
            let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
            assert!(resumed.root() == harness.state.root() && resumed.block() == harness.block);
            assert!(resumed.account_trie() == harness.state.account_trie() && resumed.tracked_storage_tries() == harness.state.tracked_storage_tries());
            assert!(resumed.growing() == 0 && resumed.arena_used() == harness.state.arena_used());
            if harness.state.growing() == 0 || dice.below(2) == 0 {
                harness.adopt(resumed);
            }
            saved_block = harness.block;
            seen[3] += 1;
            continue;
        }
        if choice >= 14 && choice <= 17 {
            seen[11] += (harness.state.growing() > 0) as u64;
        }
        if choice == 14 || choice == 15 {
            if choice == 14 {
                harness.state.persist_interrupted(saved.as_slice(), 1 + dice.below(3) as u8).unwrap();
            }
            let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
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
                harness.state.persist(saved.as_slice()).unwrap();
                saved_block = target;
                if dice.below(2) == 0 {
                    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
                    harness.adopt(resumed);
                }
            }
            harness.return_to(&mut past, target);
            seen[5] += 1;
            continue;
        }
        if choice == 18 {
            harness.state.persist(saved.as_slice()).unwrap();
            saved_block = harness.block;
            let mut next = harness.config;
            wide = !wide && dice.below(3) > 0;
            let used = harness.state.arena_used();
            next.arena_bytes = if wide { 64 << 20 } else { used + [0usize, 700, 4_000, 30_000][dice.below(4) as usize] };
            (next.account_leaves, next.storage_leaves) = shapes[dice.below(if wide { 5 } else { 3 }) as usize];
            let resumed = RootState::resume(saved.as_slice(), next).unwrap();
            assert!(resumed.root() == harness.state.root() && resumed.arena_used() == used);
            harness.adopt(resumed);
            harness.config = next;
            if wide {
                let keys = harness.heavy.clone();
                for key in keys.iter() {
                    let mut rounds = 0u32;
                    loop {
                        harness.grow_storage(key, 1);
                        past.push(harness.remember());
                        harness.advance(u64::MAX);
                        rounds += 1;
                        let count = harness.slots_of(key).len() as u64;
                        if harness.depth_of(key) >= crate::subtrie::depth_for(count, next.storage_leaves) {
                            break;
                        }
                        assert!(beside && rounds < 9);
                    }
                }
                let mut rounds = 0u32;
                loop {
                    let tracked = harness.state.account_trie();
                    if tracked.depth >= crate::subtrie::depth_for(tracked.count, next.account_leaves) {
                        break;
                    }
                    assert!(beside && rounds < 9);
                    harness.block(1, 0, 0, 0, 0, 0);
                    past.push(harness.remember());
                    harness.advance(u64::MAX);
                    rounds += 1;
                }
                harness.state.persist(saved.as_slice()).unwrap();
                saved_block = harness.block;
            }
            seen[6] += 1;
            continue;
        }
        harness.rebuild_matches();
    }
    harness.absorb_stats();
    assert!(harness.older.iter().enumerate().all(|(at, count)| at >= 4 || *count > 20), "{:?}", harness.older);
    seen[7] += harness.refused;
    seen[8] += harness.grown;
    seen[9] += harness.sliced;
    assert!(beside || harness.grown + harness.sliced == 0);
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
    assert!(harness.older[2] > 0 && harness.older[4] > 20, "{:?}", harness.older);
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
        past.push(harness.remember());
        harness.check_older(&past);
    }
    assert!(harness.depth_of(&keys[0]) == 2 && harness.depth_of(&keys[1]) == 2);
    assert!(harness.older[5] > 50, "{:?}", harness.older);
    harness.finish();
}

fn any_order(seeds: std::ops::Range<u32>, least: u64) {
    let mut seen = [0u64; 13];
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
            let (kind, _) = combine(&tags, &refs, &mut node);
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

fn file_bytes(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let name = path(prefix, suffix);
    let fd = match sys::file::openat(AT_FDCWD, name.as_slice(), sys::numbers::O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(_) => return Vec::new(),
    };
    let mut bytes: Vec<u8> = Vec::new();
    bytes.resize(sysraw::file::size(fd).unwrap() as usize, 0u8);
    let mut at = 0usize;
    while at < bytes.len() {
        at += sys::file::pread(fd, &mut bytes[at..], at as u64).unwrap();
    }
    sys::file::close(fd).unwrap();
    bytes
}

fn pages_changed(before: &[u8], after: &[u8]) -> Vec<usize> {
    let page = coil::frontier::PAGE;
    let blank = [0u8; coil::frontier::PAGE];
    let image = |bytes: &[u8], index: usize| -> Vec<u8> {
        let mut out = blank.to_vec();
        if index * page < bytes.len() {
            let end = (index * page + page).min(bytes.len());
            out[0..end - index * page].copy_from_slice(&bytes[index * page..end]);
        }
        out
    };
    let pages = (before.len().max(after.len()) + page - 1) / page;
    (0..pages).filter(|index| image(before, *index) != image(after, *index)).collect()
}

fn saves_survive_crashes(tag: u32, chunk: usize, buffer: usize) {
    let mut config = root_config(1, 1);
    config.save_chunk_pages = chunk;
    config.save_buffer_pages = buffer;
    let mut harness = Harness::with_config(tag, 0x51de_0700, config);
    let saved = prefix(tag + 1);
    remove_files(saved.as_slice());
    harness.block(6000, 0, 0, 0, 80, 0);
    assert!(harness.state.account_trie().depth >= 3);
    let full = harness.state.persist(saved.as_slice()).unwrap();
    assert!(full == harness.state_pages());
    assert!(file_bytes(saved.as_slice(), b".fpages").len() == full * coil::frontier::PAGE && file_bytes(saved.as_slice(), b".fpages1").len() == 0);
    let mut past: Vec<Past> = vec![harness.remember()];
    let mut saved_block = harness.block;
    let mut round = 0u32;
    while round < 16 {
        harness.block(12, 30, 4, 50, 2, 1);
        past.push(harness.remember());
        let root = harness.state.root();
        let fault = (round % 4) as u8;
        let slots: Vec<usize> = (0..harness.state_pages()).map(|page| harness.state.slot_of(page)).collect();
        let before = [file_bytes(saved.as_slice(), b".fpages"), file_bytes(saved.as_slice(), b".fpages1")];
        let written = if fault == 0 {
            harness.state.persist(saved.as_slice()).unwrap()
        } else {
            harness.state.persist_interrupted(saved.as_slice(), fault).unwrap()
        };
        assert!(written > 0 && written <= harness.state_pages());
        let mut changed = 0usize;
        for (file, suffix) in [b".fpages".as_slice(), b".fpages1".as_slice()].into_iter().enumerate() {
            for page in pages_changed(before[file].as_slice(), file_bytes(saved.as_slice(), suffix).as_slice()) {
                assert!(slots.get(page).copied().unwrap_or(0) != file);
                changed += 1;
            }
        }
        assert!(changed > 0 && changed <= written && (fault != 2 || changed <= written / 2));
        let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
        if fault == 0 {
            assert!(resumed.root() == root && resumed.block() == harness.block);
            assert!(resumed.account_trie() == harness.state.account_trie());
            assert!(resumed.tracked_storage_tries() == harness.state.tracked_storage_tries());
            saved_block = harness.block;
            if round % 8 == 0 {
                harness.adopt(resumed);
            }
        } else {
            assert!(resumed.block() == saved_block && resumed.root() != root);
            harness.adopt(resumed);
            harness.return_to(&mut past, saved_block);
        }
        round += 1;
    }
    harness.rebuild_matches();
    harness.block(0, 1, 0, 0, 0, 0);
    let small = harness.state.persist(saved.as_slice()).unwrap();
    assert!(small > 0 && small * 4 < harness.state_pages() && small <= 3 * (harness.state.account_trie().depth + 1));
    assert!(file_bytes(saved.as_slice(), b".fjournal").len() == 0);
    assert!(RootState::persisted_block(saved.as_slice()) == Ok(Some(harness.block)));
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn a_save_writes_each_page_once_and_a_crash_at_any_point_leaves_the_save_before_it() {
    saves_survive_crashes(70, 256, 16_384);
    saves_survive_crashes(170, 1, 2);
    saves_survive_crashes(172, 5, 15);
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
        harness.state.persist(saved.as_slice()).unwrap();
        assert!(harness.store.head().number == target + depth as u64);
        while harness.store.head().number > target {
            harness.store.unwind().unwrap();
        }
        let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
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
fn a_first_save_cut_short_leaves_nothing_and_a_later_one_leaves_the_first() {
    let saved = prefix(91);
    remove_files(saved.as_slice());
    let mut harness = Harness::new(90, 0x51de_0900, 1, 1);
    harness.block(4000, 0, 0, 0, 60, 0);
    let job = harness.state.persist_begin(saved.as_slice()).unwrap();
    assert!(RootState::has_persisted(saved.as_slice()) == Ok(false));
    drop(job);
    assert!(harness.state.persist_begin(saved.as_slice()).is_err());
    assert!(harness.state.persist(saved.as_slice()).is_err());
    harness.finish();
    for fault in [1u8, 2, 3] {
        let mut twin = Harness::new(92, 0x51de_0900, 1, 1);
        twin.block(4000, 0, 0, 0, 60, 0);
        twin.state.persist_interrupted(saved.as_slice(), fault).unwrap();
        assert!(RootState::has_persisted(saved.as_slice()) == Ok(false));
        assert!(RootState::persisted_block(saved.as_slice()) == Ok(None));
        assert!(RootState::resume(saved.as_slice(), twin.config).is_err());
        twin.finish();
    }
    let mut harness = Harness::new(90, 0x51de_0900, 1, 1);
    harness.block(4000, 0, 0, 0, 60, 0);
    let mut job = harness.state.persist_begin(saved.as_slice()).unwrap();
    assert!(harness.state.persisting() && harness.state.persist_step(3) == harness.state_pages() - 3);
    harness.state.persist_hand_over();
    assert!(job.run().unwrap() == harness.state_pages());
    harness.state.persist_settle(job).unwrap();
    assert!(!harness.state.persisting());
    let first = (harness.state.root(), harness.state.block());
    assert!(RootState::persisted_block(saved.as_slice()) == Ok(Some(first.1)));
    harness.block(12, 30, 4, 50, 2, 1);
    harness.state.persist(saved.as_slice()).unwrap();
    assert!(RootState::persisted_block(saved.as_slice()) == Ok(Some(harness.block)));
    let tear = |suffix: &[u8]| {
        let torn = path(saved.as_slice(), suffix);
        let fd = sys::file::openat(AT_FDCWD, torn.as_slice(), O_RDWR | O_CLOEXEC, 0o644).unwrap();
        sys::file::pwrite(fd, &[7u8; 100], 0).unwrap();
        sys::file::close(fd).unwrap();
    };
    assert!(coil::codec::checksum(b"the state file a save ends with") == 0x8f9c_d2f5_b70e_528a);
    for (suffix, epoch, block) in [(b".fstate".as_slice(), 1u64, first.1), (b".fstate1".as_slice(), 2, harness.block)] {
        let held = file_bytes(saved.as_slice(), suffix);
        let word = |at: usize| u64::from_le_bytes(held[at..at + 8].try_into().unwrap());
        assert!(word(0) == 0x3344_544f_4f52_5753 && word(8) == block && word(held.len() - 32) == epoch);
        assert!(word(held.len() - 8) == coil::codec::checksum(&held[0..held.len() - 8]));
    }
    tear(b".fstate1".as_slice());
    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(resumed.root() == first.0 && resumed.block() == first.1);
    tear(b".fstate".as_slice());
    assert!(RootState::has_persisted(saved.as_slice()) == Ok(false));
    assert!(RootState::resume(saved.as_slice(), harness.config).is_err());
    remove_files(saved.as_slice());
    assert!(RootState::has_persisted([saved.as_slice(), b"/no-directory".as_slice()].concat().as_slice()) == Ok(false));
    let blocker = path(saved.as_slice(), b"".as_slice());
    let fd = sys::file::openat(AT_FDCWD, blocker.as_slice(), O_RDWR | sys::numbers::O_CREAT | O_CLOEXEC, 0o644).unwrap();
    sys::file::close(fd).unwrap();
    assert!(RootState::has_persisted([saved.as_slice(), b"/under-a-file".as_slice()].concat().as_slice()).is_err());
    sys::file::unlinkat(AT_FDCWD, blocker.as_slice(), 0).unwrap();
    harness.finish();
}

#[test]
fn a_state_built_anew_saves_over_an_older_save_without_losing_it_first() {
    let saved = prefix(175);
    remove_files(saved.as_slice());
    let mut harness = Harness::new(174, 0x51de_0920, 1, 1);
    harness.block(4000, 0, 0, 0, 60, 0);
    harness.state.persist(saved.as_slice()).unwrap();
    harness.block(900, 30, 4, 50, 40, 1);
    harness.state.persist(saved.as_slice()).unwrap();
    let mut held = (harness.state.root(), harness.block);
    for fault in [1u8, 2, 3, 0, 2, 0] {
        harness.block(700, 30, 300, 50, 20, 10);
        let mut fresh = RootState::build(&mut harness.store, harness.config, harness.block).unwrap();
        assert!(fresh.root() == harness.state.root());
        if fault == 0 {
            assert!(fresh.persist(saved.as_slice()).unwrap() == fresh.frontier_pages());
            held = (fresh.root(), harness.block);
        } else {
            fresh.persist_interrupted(saved.as_slice(), fault).unwrap();
        }
        let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
        assert!(resumed.root() == held.0 && resumed.block() == held.1);
        if fault == 0 {
            harness.adopt(fresh);
            harness.block(12, 30, 4, 50, 2, 1);
            harness.state.persist(saved.as_slice()).unwrap();
            held = (harness.state.root(), harness.block);
            let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
            assert!(resumed.root() == held.0 && resumed.block() == held.1);
        }
    }
    harness.rebuild_matches();
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn a_store_saved_with_a_journal_is_taken_over_where_it_stands() {
    let mut harness = Harness::new(74, 0x51de_0740, 1, 1);
    let saved = prefix(75);
    remove_files(saved.as_slice());
    harness.block(4000, 0, 0, 0, 60, 0);
    assert!(harness.state.persist_journaled(saved.as_slice(), 0).unwrap() == 0);
    let mut past: Vec<Past> = vec![harness.remember()];
    let mut saved_block = harness.block;
    for step in 0..8u32 {
        harness.block(12, 30, 4, 50, 2, 1);
        past.push(harness.remember());
        let root = harness.state.root();
        let kept = match step {
            0 => {
                harness.state.persist_journaled(saved.as_slice(), 3).unwrap();
                false
            }
            1 => {
                harness.state.persist_journaled(saved.as_slice(), 1).unwrap();
                truncate_tail(saved.as_slice(), b".fjournal".as_slice());
                false
            }
            2 => {
                assert!(harness.state.persist_journaled(saved.as_slice(), 1).unwrap() > 0);
                assert!(file_bytes(saved.as_slice(), b".fjournal").len() > 0);
                true
            }
            3 | 4 | 5 => {
                harness.state.persist_interrupted(saved.as_slice(), (step - 2) as u8).unwrap();
                false
            }
            _ => {
                harness.state.persist(saved.as_slice()).unwrap();
                true
            }
        };
        let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
        if kept {
            assert!(resumed.root() == root && resumed.block() == harness.block);
            saved_block = harness.block;
        } else {
            assert!(resumed.block() == saved_block && resumed.root() != root);
        }
        assert!(step != 2 || file_bytes(saved.as_slice(), b".fjournal").len() == 0);
        harness.adopt(resumed);
        harness.return_to(&mut past, saved_block);
    }
    assert!(file_bytes(saved.as_slice(), b".fstate1").len() > 0 && file_bytes(saved.as_slice(), b".fpages1").len() > 0);
    harness.rebuild_matches();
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
        let mut job = harness.state.persist_begin(saved.as_slice()).unwrap();
        harness.block(10, 25, 3, 40, 2, 1);
        harness.block(10, 25, 3, 40, 2, 1);
        assert!(harness.state.root() != root);
        harness.state.persist_hand_over();
        assert!(job.run().unwrap() == job.pages() && job.pages() > 0);
        harness.state.persist_settle(job).unwrap();
        let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
        assert!(resumed.root() == root && resumed.block() == block && resumed.account_trie() == trie);
        round += 1;
    }
    let mut job = harness.state.persist_begin(saved.as_slice()).unwrap();
    harness.state.persist_hand_over();
    job.run().unwrap();
    harness.state.persist_settle(job).unwrap();
    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(resumed.root() == harness.state.root() && resumed.block() == harness.state.block());
    assert!(resumed.account_trie() == harness.state.account_trie());
    assert!(resumed.tracked_storage_tries() == harness.state.tracked_storage_tries());
    harness.adopt(resumed);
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
    let mut job = harness.state.persist_begin(saved.as_slice()).unwrap();
    let bytes = (job.pages() * coil::frontier::PAGE) as u64;
    let rate = bytes * 4;
    harness.state.persist_hand_over();
    let began = sys::time::monotonic_nanos();
    job.run_paced(rate, &std::sync::atomic::AtomicBool::new(false), &coil::Lull::new()).unwrap();
    assert!(sys::time::monotonic_nanos() - began >= 240_000_000);
    harness.state.persist_settle(job).unwrap();
    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(resumed.root() == harness.state.root());
    harness.block(3000, 60, 8, 80, 40, 1);
    let mut job = harness.state.persist_begin(saved.as_slice()).unwrap();
    let hurry = std::sync::atomic::AtomicBool::new(false);
    harness.state.persist_hand_over();
    let began = sys::time::monotonic_nanos();
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| job.run_paced(bytes / 600, &hurry, &coil::Lull::new()).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!writer.is_finished());
        hurry.store(true, std::sync::atomic::Ordering::Release);
    });
    assert!(sys::time::monotonic_nanos() - began < 60_000_000_000);
    harness.state.persist_settle(job).unwrap();
    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(resumed.root() == harness.state.root() && resumed.block() == harness.state.block());
    harness.adopt(resumed);
    harness.rebuild_matches();
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn a_save_does_not_count_before_what_it_waits_for_is_done() {
    let mut harness = Harness::new(190, 0x51de_0761, 1, 1);
    let saved = prefix(191);
    remove_files(saved.as_slice());
    harness.block(4000, 0, 0, 0, 60, 0);
    harness.state.persist(saved.as_slice()).unwrap();
    let before = (harness.state.block(), harness.state.root());
    harness.block(3000, 60, 8, 80, 40, 1);
    let mut job = harness.state.persist_begin(saved.as_slice()).unwrap();
    harness.state.persist_hand_over();
    let config = harness.config;
    let mut meanwhile = None;
    let found = |state: RootState| (state.block(), state.root());
    job.run_then(0, &std::sync::atomic::AtomicBool::new(false), &coil::Lull::new(), || meanwhile = Some(found(RootState::resume(saved.as_slice(), config).unwrap()))).unwrap();
    assert!(meanwhile == Some(before));
    harness.state.persist_settle(job).unwrap();
    assert!(found(RootState::resume(saved.as_slice(), config).unwrap()) == (harness.state.block(), harness.state.root()));
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn a_save_whose_queue_is_full_is_written_though_a_read_is_going_on() {
    let mut config = root_config(1, 1);
    config.save_chunk_pages = 1;
    config.save_buffer_pages = 2;
    let mut harness = Harness::with_config(178, 0x51de_0940, config);
    let saved = prefix(179);
    remove_files(saved.as_slice());
    harness.block(4000, 0, 0, 0, 60, 0);
    harness.state.persist(saved.as_slice()).unwrap();
    harness.block(3000, 60, 8, 80, 40, 1);
    let held = (harness.state.root(), harness.block);
    let mut job = harness.state.persist_begin(saved.as_slice()).unwrap();
    let pages = job.pages();
    assert!(pages > 8);
    let lull = coil::Lull::new();
    let reading = lull.read();
    let hurry = std::sync::atomic::AtomicBool::new(false);
    let finished = std::sync::atomic::AtomicBool::new(false);
    let late = std::sync::atomic::AtomicBool::new(false);
    let order = std::sync::atomic::Ordering::SeqCst;
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| job.run_paced(0, &hurry, &lull));
        scope.spawn(|| {
            let began = sys::time::monotonic_nanos();
            while !finished.load(order) {
                if sys::time::monotonic_nanos() - began > 10_000_000_000 {
                    late.store(true, order);
                    hurry.store(true, order);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        harness.block(12, 30, 4, 50, 2, 1);
        harness.state.persist_hand_over();
        finished.store(true, order);
        hurry.store(true, order);
        assert!(writer.join().unwrap().unwrap() == pages);
    });
    drop(reading);
    assert!(!late.load(order) && job.most_held() == 2 && job.waited_nanos() > 0 && job.kept_early() > 0);
    harness.state.persist_settle(job).unwrap();
    let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
    assert!(resumed.root() == held.0 && resumed.block() == held.1 && resumed.root() != harness.state.root());
    remove_files(saved.as_slice());
    harness.finish();
}

#[test]
fn a_save_whose_state_is_gone_before_its_pages_are_handed_over_fails_and_leaves_the_save_before() {
    for (tag, chunk, buffer, handed) in [(180u32, 1usize, 2usize, 0usize), (182, 4, 64, 9), (184, 256, 16_384, 0)] {
        let mut config = root_config(1, 1);
        config.save_chunk_pages = chunk;
        config.save_buffer_pages = buffer;
        let mut harness = Harness::with_config(tag, 0x51de_0960, config);
        let saved = prefix(tag + 1);
        remove_files(saved.as_slice());
        harness.block(4000, 0, 0, 0, 60, 0);
        harness.state.persist(saved.as_slice()).unwrap();
        let held = (harness.state.root(), harness.block);
        harness.block(3000, 60, 8, 80, 40, 1);
        let mut job = harness.state.persist_begin(saved.as_slice()).unwrap();
        assert!(job.pages() > 16);
        assert!(harness.state.persist_step(handed) > 0);
        let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
        harness.adopt(resumed);
        let basket = job.basket();
        let finished = std::sync::atomic::AtomicBool::new(false);
        let late = std::sync::atomic::AtomicBool::new(false);
        let order = std::sync::atomic::Ordering::SeqCst;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let began = sys::time::monotonic_nanos();
                while !finished.load(order) {
                    if sys::time::monotonic_nanos() - began > 10_000_000_000 {
                        late.store(true, order);
                        basket.drop_all();
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            });
            let result = job.run();
            finished.store(true, order);
            assert!(result.is_err());
        });
        assert!(!late.load(order));
        let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
        assert!(resumed.root() == held.0 && resumed.block() == held.1);
        drop(job);
        remove_files(saved.as_slice());
        harness.finish();
    }
}

#[test]
fn a_persist_waits_for_reads_to_end_unless_it_is_hurried() {
    let mut harness = Harness::new(78, 0x51de_0780, 1, 1);
    let saved = prefix(79);
    remove_files(saved.as_slice());
    harness.block(2000, 0, 0, 0, 60, 0);
    harness.state.persist(saved.as_slice()).unwrap();
    for hurried in [false, true] {
        harness.block(1000, 60, 8, 80, 40, 1);
        let mut job = harness.state.persist_begin(saved.as_slice()).unwrap();
        let pages = job.pages();
        harness.state.persist_hand_over();
        let hurry = std::sync::atomic::AtomicBool::new(false);
        let lull = coil::Lull::new();
        let reading = lull.read();
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| job.run_paced(0, &hurry, &lull).unwrap());
            std::thread::sleep(std::time::Duration::from_millis(60));
            assert!(!writer.is_finished());
            let held = RootState::persisted_block(saved.as_slice()).unwrap().unwrap();
            assert!(held < harness.state.block());
            if hurried {
                hurry.store(true, std::sync::atomic::Ordering::Release);
                assert!(writer.join().unwrap() == pages);
                drop(reading);
            } else {
                drop(reading);
                assert!(writer.join().unwrap() == pages);
            }
        });
        harness.state.persist_settle(job).unwrap();
        let resumed = RootState::resume(saved.as_slice(), harness.config).unwrap();
        assert!(resumed.root() == harness.state.root() && resumed.block() == harness.state.block());
    }
    remove_files(saved.as_slice());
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

struct Split {
    feeds: usize,
    folds: bool,
    noise: bool,
    lossy: bool,
    near: bool,
}

fn split_feeds(store: &mut Store, changes: &ChangeSet, rng: &mut Rng, split: &Split) -> Vec<ChangeSet> {
    let feeds = split.feeds;
    let mut parts: Vec<ChangeSet> = Vec::new();
    while parts.len() < feeds {
        parts.push(ChangeSet::new());
    }
    let mut placed: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut deleted: BTreeSet<[u8; 32]> = BTreeSet::new();
    for change in changes.accounts.iter() {
        let part = rng.below(feeds as u64) as usize;
        placed.insert(change.key, part);
        if change.value.is_none() {
            deleted.insert(change.key);
        }
        if split.noise && part > 0 && rng.below(3) == 0 {
            let early = rng.below(part as u64) as usize;
            let junk = rng.account();
            parts[early].set_account_hashed(&change.key, &junk);
        }
        let exists = store.account_hashed(&change.key).unwrap().is_some();
        if (split.lossy || split.near) && exists && rng.below(6) == 0 {
            if let Some(value) = change.value {
                if split.near || rng.below(2) == 0 {
                    let mut near = value;
                    match rng.below(3) {
                        0 => near.nonce ^= 1 << rng.below(8),
                        1 => near.balance = rng.word(),
                        _ => near.code_hash = rng.bytes32(),
                    }
                    parts[part].set_account_hashed(&change.key, &near);
                }
            }
            continue;
        }
        match change.value {
            Some(value) => parts[part].set_account_hashed(&change.key, &value),
            None => parts[part].delete_account_hashed(&change.key),
        }
    }
    for change in changes.slots.iter() {
        let low = match placed.get(&change.account_key) {
            Some(part) => *part,
            None => 0,
        };
        let part = low + rng.below((feeds - low) as u64) as usize;
        if split.noise && part > low && !deleted.contains(&change.account_key) && rng.below(3) == 0 {
            let early = low + rng.below((part - low) as u64) as usize;
            let junk = if rng.below(2) == 0 { U256::ZERO } else { rng.word() };
            parts[early].set_slot_hashed(&change.account_key, &change.slot_key, junk);
        }
        if split.lossy && rng.below(6) == 0 {
            continue;
        }
        parts[part].set_slot_hashed(&change.account_key, &change.slot_key, change.value);
    }
    if split.noise {
        let mut temp = 0u64;
        while temp < 3 {
            let key = rng.bytes32();
            let born = rng.below(feeds as u64) as usize;
            let dies = born + rng.below((feeds - born) as u64) as usize;
            let value = rng.account();
            parts[born].set_account_hashed(&key, &value);
            if dies > born {
                parts[born].set_slot_hashed(&key, &rng.bytes32(), rng.word());
            }
            parts[dies].delete_account_hashed(&key);
            temp += 1;
        }
    }
    parts
}

fn stream_commit(harness: &mut Harness, changes: &mut ChangeSet, rng: &mut Rng, split: &Split) {
    changes.seal().unwrap();
    let parts = split_feeds(&mut harness.store, changes, rng, split);
    for mut part in parts.into_iter() {
        harness.state.feed(&mut harness.store, &mut part).unwrap();
        if split.folds && rng.below(2) == 0 {
            harness.state.fold(&mut harness.store).unwrap();
        }
    }
    assert!(harness.state.streaming());
    harness.commit(changes);
    assert!(!harness.state.streaming());
}

fn same_accounts(left: &ChangeSet, right: &ChangeSet) -> bool {
    if left.accounts.len() != right.accounts.len() {
        return false;
    }
    let mut index = 0usize;
    while index < left.accounts.len() {
        let (a, b) = (&left.accounts[index], &right.accounts[index]);
        if a.key != b.key || a.value != b.value {
            return false;
        }
        index += 1;
    }
    true
}

fn streamed_lockstep(tag: u32, seed: u64, config: Config, split: Split) -> crate::StreamStats {
    let mut plain = Harness::with_config(tag, seed, config);
    let mut stream_config = config;
    stream_config.stream_fold = split.folds;
    let mut streamed = Harness::with_config(tag + 1, seed, stream_config);
    let mut rng = Rng(seed ^ 0x5157_0000);
    let schedule: [(u64, u64, u64, u64, u64, u64, u64); 4] =
        [(14, 70, 6, 2, 30, 260, 0), (10, 3, 6, 30, 20, 0, 160), (4, 60, 4, 4, 20, 200, 0), (16, 2, 10, 50, 10, 0, 300)];
    for (rounds, creates, updates, deletes, slot_ops, grow, shrink) in schedule.iter() {
        let mut round = 0u64;
        while round < *rounds {
            let mut left = plain.changes(*creates, *updates, *deletes, *slot_ops, *grow, *shrink);
            let mut right = streamed.changes(*creates, *updates, *deletes, *slot_ops, *grow, *shrink);
            plain.commit(&mut left);
            stream_commit(&mut streamed, &mut right, &mut rng, &split);
            assert!(plain.state.root() == streamed.state.root());
            assert!(same_accounts(&left, &right));
            round += 1;
        }
    }
    assert!(plain.max_account_depth >= 2 && plain.max_storage_depth >= 1);
    streamed.rebuild_matches();
    let stats = streamed.state.stream_stats();
    streamed.drain();
    plain.finish();
    streamed.finish();
    stats
}

#[test]
fn streamed_feeds_reach_the_applied_roots_and_changes() {
    let stats = streamed_lockstep(300, 0x57e4_0001, root_config(1, 1), Split { feeds: 5, folds: false, noise: false, lossy: false, near: false });
    assert!(stats.feeds > 100 && stats.reconciled == 0);
}

#[test]
fn streamed_folds_with_rewrites_and_temporaries_reach_the_applied_roots() {
    let mut config = root_config(1, 1);
    config.memo_bytes = 0;
    let stats = streamed_lockstep(302, 0x57e4_0002, config, Split { feeds: 6, folds: true, noise: true, lossy: false, near: false });
    assert!(stats.folds > stats.feeds && stats.regrown > 0);
}

#[test]
fn streamed_lanes_reconcile_lost_feeds_to_the_applied_roots() {
    let mut config = root_config(1, 8);
    config.root_lanes = 4;
    let stats = streamed_lockstep(304, 0x57e4_0003, config, Split { feeds: 4, folds: true, noise: true, lossy: true, near: false });
    assert!(stats.reconciled > 10);
}

#[test]
fn streamed_near_miss_account_feeds_are_reconciled() {
    let stats = streamed_lockstep(310, 0x57e4_0006, root_config(1, 1), Split { feeds: 3, folds: true, noise: false, lossy: false, near: true });
    assert!(stats.reconciled > 10);
}

#[test]
fn streamed_blocks_revert_and_abandon_to_the_prior_root_exactly() {
    let mut config = root_config(1, 1);
    config.stream_fold = true;
    let mut harness = Harness::with_config(306, 0x57e4_0004, config);
    let mut rng = Rng(0x57e4_1004);
    let mut round = 0u64;
    while round < 8 {
        harness.block(90, 4, 0, 30, 220, 0);
        round += 1;
    }
    let split = Split { feeds: 5, folds: true, noise: true, lossy: false, near: false };
    round = 0;
    while round < 14 {
        let accounts = harness.model.accounts.clone();
        let slots = harness.model.slots.clone();
        let prior = harness.state.root();
        let mut changes = harness.changes(6, 12, 4, 40, 60, 30);
        changes.seal().unwrap();
        let mut revert = ChangeSet::new();
        for change in changes.accounts.iter() {
            match accounts.get(&change.key) {
                Some(value) => revert.set_account_hashed(&change.key, value),
                None => revert.delete_account_hashed(&change.key),
            }
            if change.value.is_none() {
                for ((account, slot), value) in slots.range((change.key, [0u8; 32])..=(change.key, [0xffu8; 32])) {
                    revert.set_slot_hashed(account, slot, *value);
                }
            }
        }
        for change in changes.slots.iter() {
            let value = match slots.get(&(change.account_key, change.slot_key)) {
                Some(value) => *value,
                None => U256::ZERO,
            };
            revert.set_slot_hashed(&change.account_key, &change.slot_key, value);
        }
        let mut again = copy_changes(&changes);
        let forward_accounts = harness.model.accounts.clone();
        let forward_slots = harness.model.slots.clone();
        stream_commit(&mut harness, &mut changes, &mut rng, &split);
        let after = harness.state.root();
        assert!(after != prior);
        harness.model = Model { accounts: accounts.clone(), slots: slots.clone() };
        if round % 2 == 0 {
            harness.commit(&mut revert);
        } else {
            stream_commit(&mut harness, &mut revert, &mut rng, &split);
        }
        assert!(harness.state.root() == prior);
        let mut junk = harness.changes(5, 10, 3, 30, 40, 20);
        junk.seal().unwrap();
        let parts = split_feeds(&mut harness.store, &junk, &mut rng, &split);
        for mut part in parts.into_iter() {
            harness.state.feed(&mut harness.store, &mut part).unwrap();
        }
        assert!(harness.state.root() != prior);
        assert!(harness.state.abandon(&mut harness.store).unwrap() == prior);
        assert!(!harness.state.streaming());
        harness.model = Model { accounts: forward_accounts, slots: forward_slots };
        if round % 3 == 0 {
            harness.commit(&mut again);
        } else {
            stream_commit(&mut harness, &mut again, &mut rng, &split);
        }
        assert!(harness.state.root() == after);
        round += 1;
    }
    harness.rebuild_matches();
    harness.drain();
    harness.finish();
}

fn same_ref(left: &trie::NodeRef, right: &trie::NodeRef) -> bool {
    left.as_hash() == right.as_hash() && left.inline_node() == right.inline_node()
}

fn cell_key(rng: &mut Rng, base: &[u8; 32], shared: usize) -> [u8; 32] {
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
fn cells_hashed_a_window_at_a_time_get_the_nodes_they_get_alone() {
    let mut rng = Rng(0xce11_0002);
    let mut alone = CellHasher::new();
    let mut refs: Vec<crate::cell::CellRef> = Vec::new();
    for window in [1usize, 40, 1000] {
        let mut hasher = CellHasher::new();
        hasher.window = window;
        let mut depths: Vec<usize> = Vec::new();
        let mut cells: Vec<Vec<Leaf<U256>>> = Vec::new();
        while cells.len() < 60 {
            let (depth, base) = (rng.below(4) as usize, rng.bytes32());
            let keys: BTreeSet<[u8; 32]> = (0..rng.below(30)).map(|_| cell_key(&mut rng, &base, depth)).collect();
            cells.push(keys.iter().map(|key| Leaf::fresh(*key, rng.word())).collect());
            depths.push(depth);
        }
        for round in 0..3 {
            let mut copies: Vec<Vec<Leaf<U256>>> = cells.iter().map(|cell| cell.to_vec()).collect();
            assert!(hasher.hash_cells(cells.as_mut_slice(), depths.as_slice(), &mut refs));
            assert!(refs.len() == cells.len());
            for (at, copy) in copies.iter_mut().enumerate() {
                let mut own: Vec<crate::cell::CellRef> = Vec::new();
                assert!(alone.hash_cells(std::slice::from_mut(copy), &depths[at..at + 1], &mut own));
                assert!(same_ref(&own[0].node, &refs[at].node) && own[0].branch == refs[at].branch, "window {} round {} cell {}", window, round, at);
                for (mine, other) in cells[at].iter().zip(copy.iter()) {
                    assert!(mine.clean && other.clean && same_ref(&mine.node, &other.node) && same_ref(&mine.split, &other.split));
                }
            }
            for cell in cells.iter_mut() {
                for at in 0..cell.len() {
                    if rng.below(8) == 0 {
                        cell[at] = Leaf::fresh(cell[at].key, rng.word());
                    }
                }
            }
        }
    }
}

#[test]
fn incremental_cells_match_the_reference_subtrie_and_rehash_only_dirty_paths() {
    let mut rng = Rng(0xce11_0001);
    let mut fold = Fold::new();
    let mut hasher = CellHasher::new();
    let mut full = CellHasher::new();
    let mut refs: Vec<crate::cell::CellRef> = Vec::new();
    let mut full_refs: Vec<crate::cell::CellRef> = Vec::new();
    let mut spent = 0u64;
    let mut rescan = 0u64;
    let mut edits = 0u64;
    for depth in [0usize, 1, 3] {
        let base = rng.bytes32();
        let mut model: BTreeMap<[u8; 32], U256> = BTreeMap::new();
        let mut leaves: Vec<Leaf<U256>> = Vec::new();
        let mut round = 0u64;
        while round < 400 {
            let ops = if round % 50 == 0 { 120 } else { 1 + rng.below(4) };
            let mut batch: BTreeMap<[u8; 32], U256> = BTreeMap::new();
            let mut op = 0u64;
            while op < ops {
                let pick = rng.below(4);
                if pick == 0 && model.len() > 0 {
                    let probe = cell_key(&mut rng, &base, depth);
                    let found = model.range(probe..).next().map(|(key, _)| *key);
                    if let Some(key) = found {
                        batch.insert(key, U256::ZERO);
                    }
                } else if pick == 1 && model.len() > 0 {
                    let probe = cell_key(&mut rng, &base, depth);
                    let found = model.range(probe..).next().map(|(key, _)| *key);
                    if let Some(key) = found {
                        batch.insert(key, rng.word());
                    }
                } else {
                    let shared = depth + rng.below(5) as usize;
                    let neighbour = match model.keys().next() {
                        Some(key) if pick == 2 => *key,
                        _ => base,
                    };
                    batch.insert(cell_key(&mut rng, &neighbour, shared), rng.word());
                }
                op += 1;
            }
            let mut slots: Vec<SlotChange> = Vec::new();
            for (key, value) in batch.iter() {
                slots.push(SlotChange { account_key: base, slot_key: *key, address: [0u8; 20], slot: [0u8; 32], plain: false, value: *value });
                if value.is_zero() {
                    model.remove(key);
                } else {
                    model.insert(*key, *value);
                }
            }
            leaves = merge_storage(leaves.as_slice(), slots.as_slice(), 0, slots.len()).unwrap();
            let before = hasher.leaves_hashed + hasher.nodes_hashed;
            let mut cells = vec![leaves];
            assert!(hasher.hash_cells(cells.as_mut_slice(), &[depth], &mut refs));
            leaves = cells.pop().unwrap();
            let cost = hasher.leaves_hashed + hasher.nodes_hashed - before;
            let mut fresh: Vec<Leaf<U256>> = leaves.iter().map(|leaf| Leaf::fresh(leaf.key, leaf.value)).collect();
            let full_before = full.leaves_hashed + full.nodes_hashed;
            let mut fresh_cells = vec![std::mem::take(&mut fresh)];
            assert!(full.hash_cells(fresh_cells.as_mut_slice(), &[depth], &mut full_refs));
            let full_cost = full.leaves_hashed + full.nodes_hashed - full_before;
            assert!(leaves.len() == model.len());
            let keys: Vec<[u8; 32]> = model.keys().copied().collect();
            let mut encoded: Vec<Vec<u8>> = Vec::new();
            for value in model.values() {
                let mut out = Vec::new();
                crate::subtrie::encode_slot_leaf(&mut out, *value);
                encoded.push(out);
            }
            let values: Vec<&[u8]> = encoded.iter().map(|value| value.as_slice()).collect();
            match subtrie_ref(&mut fold, depth, keys.as_slice(), values.as_slice()).unwrap() {
                Some(sub) => {
                    assert!(same_ref(&sub.node, &refs[0].node), "depth {} round {}", depth, round);
                    assert!(sub.branch == refs[0].branch);
                }
                None => assert!(refs[0].node.is_empty()),
            }
            assert!(same_ref(&full_refs[0].node, &refs[0].node));
            if ops < 8 && model.len() > 60 {
                spent += cost;
                rescan += full_cost;
                edits += slots.len() as u64;
            }
            round += 1;
        }
    }
    assert!(edits > 500);
    assert!(spent * 8 < rescan);
    assert!(spent < edits * 5);
}

fn strip_ranges_match<V: LeafValue>(rng: &mut Rng, value: impl Fn(&mut Rng) -> V, encode: impl Fn(&mut Vec<u8>, &V)) {
    let mut fold = Fold::new();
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
                let key = cell_key(rng, &near, shared);
                let held = value(rng);
                model.insert(key, held);
            }
            for (key, held) in model.iter() {
                strip.push(key, *held);
            }
            assert_eq!(strip.close(depth), model.len());
            for (key, held) in model.iter().take(3) {
                strip.push(key, *held);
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
            match subtrie_ref(&mut fold, *depth, keys.as_slice(), values.as_slice()).unwrap() {
                Some(sub) => assert!(same_ref(&sub.node, &found.node) && sub.branch == found.branch, "depth {} of {} leaves", depth, keys.len()),
                None => assert!(found.node.is_empty()),
            }
            let kept: Vec<[u8; 32]> = strip.leaves(index).unwrap().iter().map(|leaf| leaf.key).collect();
            assert!(kept == keys);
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

#[test]
fn streamed_wipe_and_recreate_is_rejected_only_when_storage_existed() {
    let mut harness = Harness::new(308, 0x57e4_0005, 1, 1);
    harness.block(40, 0, 0, 0, 60, 0);
    let owner = harness.heavy[0];
    assert!(harness.store.account_hashed(&owner).unwrap().unwrap().storage_root != coil::EMPTY_STORAGE_ROOT);
    let bare = harness.rng.bytes32();
    let first = harness.rng.account();
    let mut changes = ChangeSet::new();
    changes.set_account_hashed(&bare, &first);
    harness.model.accounts.insert(bare, first);
    harness.commit(&mut changes);
    let again = harness.rng.account();
    let mut gone = ChangeSet::new();
    gone.delete_account_hashed(&bare);
    harness.state.feed(&mut harness.store, &mut gone).unwrap();
    let mut back = ChangeSet::new();
    back.set_account_hashed(&bare, &again);
    harness.state.feed(&mut harness.store, &mut back).unwrap();
    let mut truth = ChangeSet::new();
    truth.set_account_hashed(&bare, &again);
    harness.model.accounts.insert(bare, again);
    harness.commit(&mut truth);
    let value = harness.rng.account();
    let mut wipe = ChangeSet::new();
    wipe.delete_account_hashed(&owner);
    harness.state.feed(&mut harness.store, &mut wipe).unwrap();
    let mut recreate = ChangeSet::new();
    recreate.set_account_hashed(&owner, &value);
    harness.state.feed(&mut harness.store, &mut recreate).unwrap();
    let mut truth = ChangeSet::new();
    truth.set_account_hashed(&owner, &value);
    assert!(harness.state.apply(&mut harness.store, &mut truth, harness.block + 1) == Err(Error::InvalidChange));
    harness.finish();
}

fn plant_leaves(state: &mut RootState, fold: &mut Fold, depth: usize, leaves: &Leaves, skew: usize) -> crate::state::Planting {
    let mut planting = state.plant(depth).unwrap().unwrap();
    let mut keys: Vec<[u8; 32]> = Vec::new();
    let mut values: Vec<&[u8]> = Vec::new();
    let mut planted = 0usize;
    let mut open: Option<usize> = None;
    for (key, value) in leaves.iter() {
        let prefix = crate::subtrie::prefix_of(key, depth);
        if open.is_some() && open != Some(prefix) {
            let sub = subtrie_ref(fold, depth, keys.as_slice(), values.as_slice()).unwrap().unwrap();
            if planted != skew {
                assert!(state.plant_cell(&mut planting, sub.prefix, &sub.node, sub.branch, sub.leaves));
                assert!(!state.plant_cell(&mut planting, sub.prefix, &sub.node, sub.branch, sub.leaves));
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
        let sub = subtrie_ref(fold, depth, keys.as_slice(), values.as_slice()).unwrap().unwrap();
        assert!(state.plant_cell(&mut planting, sub.prefix, &sub.node, sub.branch, sub.leaves));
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
    let mut fold = Fold::new();
    let mut planted = RootState::empty(harness.config).unwrap();
    let mut tracked = 0usize;
    for (key, slots) in storages.iter() {
        let depth = crate::subtrie::depth_for(slots.len() as u64, harness.config.storage_leaves);
        if depth == 0 {
            continue;
        }
        let planting = plant_leaves(&mut planted, &mut fold, depth, slots, usize::MAX);
        assert!(planted.plant_storage(&mut harness.store, key, planting).unwrap() == roots[key]);
        tracked += 1;
    }
    assert!(tracked >= 1);
    let depth = crate::subtrie::depth_for(accounts.len() as u64, harness.config.account_leaves);
    assert!(depth >= 2);
    let wrong = plant_leaves(&mut planted, &mut fold, depth, &accounts, 3);
    let mut other = RootState::empty(harness.config).unwrap();
    let skewed = plant_leaves(&mut other, &mut fold, depth, &accounts, 3);
    assert!(other.plant_accounts(&mut harness.store, skewed, harness.block).unwrap() != expected);
    planted.plant_drop(wrong);
    let planting = plant_leaves(&mut planted, &mut fold, depth, &accounts, usize::MAX);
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
fn sparse_saves_resume_across_torn_frames_and_compaction() {
    let mut config = root_config(1, 1);
    let saved = prefix(195);
    remove_files(&saved);
    let mut harness = Harness::with_config(194, 0x5a9e_0700, config);
    harness.block(6000, 0, 0, 0, 80, 0);
    harness.state.persist(&saved).unwrap();
    let pages = [file_bytes(&saved, b".fpages"), file_bytes(&saved, b".fpages1")];
    let mut held = (harness.block, harness.state.root());
    config.save_journal_bytes = 1 << 20;
    harness.adopt(RootState::resume(&saved, config).unwrap());

    harness.block(6, 3, 2, 10, 2, 1);
    let block = harness.block;
    let root = harness.state.root();
    let mut job = harness.state.persist_begin(&saved).unwrap();
    let mut seen = None;
    harness.block(12, 10, 3, 40, 4, 1);
    harness.state.persist_hand_over();
    job.run_then(0, &std::sync::atomic::AtomicBool::new(false), &coil::Lull::new(), || {
        let old = RootState::resume(&saved, config).unwrap();
        seen = Some((old.block(), old.root()));
    }).unwrap();
    assert!(seen == Some(held));
    assert!(job.page_bytes() < (job.pages() * coil::frontier::PAGE / 2) as u64);
    harness.state.persist_settle(job).unwrap();
    held = (block, root);
    assert!(pages == [file_bytes(&saved, b".fpages"), file_bytes(&saved, b".fpages1")]);

    let current = harness.state.root();
    let tip = harness.store.head();
    let mut record = Vec::new();
    assert!(harness.store.record_back(0, &mut record).unwrap());
    for fault in [1, 2, 3, 4] {
        harness.state.persist_interrupted(&saved, fault).unwrap();
        let prior = RootState::resume(&saved, config).unwrap();
        assert!((prior.block(), prior.root()) == held);
        harness.adopt(prior);
        harness.store.unwind().unwrap();
        let mut changes = ChangeSet::new();
        assert!(coil::record::collect(&record, &mut changes).is_some());
        assert_eq!(harness.state.apply(&mut harness.store, &mut changes, harness.block).unwrap(), current);
        harness.store.commit(&tip, &mut changes).unwrap();
    }
    harness.state.persist(&saved).unwrap();
    let patched = (harness.state.block(), harness.state.root());
    config.save_journal_bytes = 0;
    harness.adopt(RootState::resume(&saved, config).unwrap());
    assert!(harness.state.persist_interrupted(&saved, 3).unwrap() > 0);
    let prior = RootState::resume(&saved, config).unwrap();
    assert!((prior.block(), prior.root()) == patched);
    harness.adopt(prior);
    assert!(harness.state.persist(&saved).unwrap() > 0);
    let bytes = file_bytes(&saved, b".fpatch");
    assert!(!bytes.is_empty());
    let old_patch = path(&saved, b".fpatch");
    sys::file::unlinkat(sys::numbers::AT_FDCWD, &old_patch, 0).unwrap();
    harness.adopt(RootState::resume(&saved, config).unwrap());
    harness.rebuild_matches();
    remove_files(&saved);
    harness.finish();
}

#[test]
fn fault_on_unknown_trie_and_short_keeper_stops_rootd_root_commit_save_and_read() {
    let mut harness = Harness::new(91, 0x51de_0910, 1, 1);
    let saved = prefix(92);
    let untouched = prefix(93);
    remove_files(&saved);
    remove_files(&untouched);
    harness.block(200, 0, 0, 0, 20, 0);
    harness.state.save(&saved).unwrap();
    let rootd_before = file_bytes(&saved, b".rootd");
    let frontier_before = file_bytes(&saved, b".frontier");
    let root_before = harness.state.root();
    let lookout = harness.state.lookout();
    let some_key = [0x33u8; 32];

    let _ = harness.state.frontier().get(999, 0, 0);
    assert!(harness.state.frontier().is_faulted());
    assert!(lookout.accounts().is_none());
    assert!(lookout.climb(None, &root_before, &some_key, &mut crate::lookout::Trodden::new()).is_none());
    let mut changes = ChangeSet::new();
    changes.set_account_hashed(&some_key, &coil::AccountValue { nonce: 1, balance: U256::from_u64(1), storage_root: coil::EMPTY_STORAGE_ROOT, code_hash: coil::EMPTY_CODE_HASH });
    assert_eq!(harness.state.apply(&mut harness.store, &mut changes, harness.block + 1), Err(crate::Error::Corrupt));
    assert_eq!(harness.state.warm_storage(&mut harness.store, &some_key), Err(crate::Error::Corrupt));
    assert_eq!(harness.state.save(&saved), Err(crate::Error::Corrupt));
    assert_eq!(harness.state.save(&untouched), Err(crate::Error::Corrupt));
    assert_eq!(harness.state.persist(&untouched), Err(crate::Error::Corrupt));
    assert_eq!(file_bytes(&saved, b".rootd"), rootd_before);
    assert_eq!(file_bytes(&saved, b".frontier"), frontier_before);
    assert!(file_bytes(&untouched, b".rootd").is_empty());
    assert!(file_bytes(&untouched, b".frontier").is_empty());
    assert!(file_bytes(&untouched, b".fstate").is_empty());
    remove_files(&saved);
    remove_files(&untouched);
    harness.finish();

    let mut second = Harness::new(94, 0x51de_0940, 1, 1);
    let saved2 = prefix(95);
    remove_files(&saved2);
    second.block(200, 0, 0, 0, 20, 0);
    let basket = coil::frontier::Basket::new(4, 1);
    second.state.frontier_mut().keep(&[u32::MAX], std::sync::Arc::clone(&basket));
    assert!(second.state.frontier().is_faulted());
    let mut changes = ChangeSet::new();
    changes.set_account_hashed(&some_key, &coil::AccountValue { nonce: 2, balance: U256::from_u64(2), storage_root: coil::EMPTY_STORAGE_ROOT, code_hash: coil::EMPTY_CODE_HASH });
    assert_eq!(second.state.apply(&mut second.store, &mut changes, second.block + 1), Err(crate::Error::Corrupt));
    assert_eq!(second.state.warm_storage(&mut second.store, &some_key), Err(crate::Error::Corrupt));
    assert_eq!(second.state.save(&saved2), Err(crate::Error::Corrupt));
    assert_eq!(second.state.persist(&saved2), Err(crate::Error::Corrupt));
    assert!(file_bytes(&saved2, b".rootd").is_empty());
    assert!(file_bytes(&saved2, b".frontier").is_empty());
    assert!(file_bytes(&saved2, b".fstate").is_empty());
    remove_files(&saved2);
    second.finish();
}

#[test]
fn dead_lane_returns_poisoned() {
    let harness = Harness::new(96, 0x51de_0960, 1, 1);
    let mut pool = crate::pool::Pool::new(2);
    pool.mark_broken();
    let mut lane = crate::lanes::Lane::new();
    let shelf = crate::memo::Shelf::new(0);
    let batch = crate::lanes::Batch::Storage { readers: &[], shelf: &shelf, slots: &[], work: &[], packs: &[], beside: None };
    let mut result = Ok(Vec::new());
    coil::Leaves::read(&harness.store, &mut |reads| {
        result = pool.run(&mut lane, reads, &batch);
    }).unwrap();
    assert!(matches!(result, Err(crate::Error::Poisoned)));
    harness.finish();
}

struct BadScan<'a> {
    store: &'a mut Store,
    depth: usize,
}

impl coil::Leaves for BadScan<'_> {
    fn account_hashed(&mut self, key: &[u8; 32]) -> Result<Option<AccountValue>, coil::Error> {
        self.store.account_hashed(key)
    }
    fn storage_hashed(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, coil::Error> {
        self.store.storage_hashed(account_key, slot_key)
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
    fn scan_storage(&mut self, account_key: &[u8; 32], start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], U256) -> bool) -> Result<(), coil::Error> {
        self.store.scan_storage(account_key, start, end, visit)
    }
    fn read(&self, work: &mut dyn FnMut(&coil::view::StoreRead<'_>)) -> Result<(), coil::Error> {
        self.store.read(work)
    }
    fn range_resident(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<bool, coil::Error> {
        self.store.range_resident(account_key, start, end, limit)
    }
    fn reach_range(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<coil::view::Reach, coil::Error> {
        self.store.reach_range(account_key, start, end, limit)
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
    let mut bad = BadScan { store: &mut harness.store, depth };
    let out = harness.state.apply(&mut bad, &mut changes, harness.block + 1);
    assert_eq!(out, Err(Error::Corrupt));
    assert!(harness.state.lane_mut().accounts.is_broken());
    harness.finish();
}

#[test]
fn impossible_cell_returns_error_from_apply() {
    let mut cfg = root_config(1, 1);
    cfg.memo_bytes = 1 << 20;
    cfg.root_lanes = 1;
    let mut harness = Harness::with_config(98, 0x51de_0980, cfg);
    harness.block(40, 0, 0, 0, 0, 0);
    assert!(harness.state.accounts.depth >= 1);
    let depth = harness.state.accounts.depth;
    let id = harness.state.accounts.id;
    let key = harness.state.memo_key_for(id, depth, 0);
    let val = AccountValue { nonce: 1, balance: U256::from_u64(1), storage_root: coil::EMPTY_STORAGE_ROOT, code_hash: coil::EMPTY_CODE_HASH };
    harness.state.account_shelf().put(key, vec![Leaf::fresh([0x00u8; 32], val), Leaf::fresh([0xffu8; 32], val)]);
    let mut changes = ChangeSet::new();
    changes.set_account_hashed(&[0x00u8; 32], &AccountValue { nonce: 2, balance: U256::from_u64(2), storage_root: coil::EMPTY_STORAGE_ROOT, code_hash: coil::EMPTY_CODE_HASH });
    let out = harness.state.apply(&mut harness.store, &mut changes, harness.block + 1);
    assert_eq!(out, Err(Error::Corrupt));
    assert!(harness.state.lane_mut().cells.is_broken());
    harness.finish();
}

#[test]
fn impossible_climb_returns_error_from_apply() {
    let mut cfg = root_config(1, 1);
    cfg.memo_bytes = 0;
    cfg.root_lanes = 2;
    let mut harness = Harness::with_config(99, 0x51de_0990, cfg);
    harness.block(200, 0, 0, 0, 0, 0);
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
    store: &'a mut Store,
    dice: &'a mut Rng,
}

impl coil::Leaves for Blind<'_> {
    fn account_hashed(&mut self, key: &[u8; 32]) -> Result<Option<AccountValue>, coil::Error> {
        self.store.account_hashed(key)
    }
    fn storage_hashed(&mut self, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Result<U256, coil::Error> {
        self.store.storage_hashed(account_key, slot_key)
    }
    fn scan_accounts(&mut self, start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], &AccountValue) -> bool) -> Result<(), coil::Error> {
        self.store.scan_accounts(start, end, visit)
    }
    fn scan_storage(&mut self, account_key: &[u8; 32], start: &[u8; 32], end: Option<&[u8; 32]>, visit: &mut dyn FnMut(&[u8; 32], U256) -> bool) -> Result<(), coil::Error> {
        self.store.scan_storage(account_key, start, end, visit)
    }
    fn read(&self, work: &mut dyn FnMut(&coil::view::StoreRead<'_>)) -> Result<(), coil::Error> {
        self.store.read(work)
    }
    fn range_resident(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<bool, coil::Error> {
        if self.dice.below(2) == 0 {
            return Ok(true);
        }
        self.store.range_resident(account_key, start, end, limit)
    }
    fn reach_range(&mut self, account_key: Option<&[u8; 32]>, start: &[u8; 32], end: Option<&[u8; 32]>, limit: u64) -> Result<coil::view::Reach, coil::Error> {
        if self.dice.below(2) == 0 {
            return Ok(coil::view::Reach::Whole);
        }
        self.store.reach_range(account_key, start, end, limit)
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
            let before = harness.store.stats().page_misses;
            let root = harness.state.apply(&mut Blind { store: &mut harness.store, dice: &mut dice }, &mut changes, harness.block).unwrap();
            missed += harness.store.stats().page_misses - before;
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
fn streamed_roots_and_early_accounts_survive_page_misses() {
    let mut total_storage = 0u64;
    let mut total_early = 0u64;
    let mut total_accounts = 0u64;
    let mut total_reads = 0u64;
    for (offset, lanes) in [(0u32, 1usize), (10, 4)] {
        let mut config = root_config(1, 4);
        config.root_lanes = lanes;
        config.stream_fold = true;
        let mut harness = Harness::with_config(3500 + offset, 0x51de_3500 + lanes as u64, config);
        let mut dice = Rng(0xb11d_0100 ^ lanes as u64);
        for _ in 0..6 {
            harness.block(110, 4, 0, 140, 450, 0);
        }
        assert!(harness.state.account_trie().depth >= 2);
        let split_fold = Split { feeds: 4, folds: true, noise: true, lossy: true, near: false };
        let split_batch = Split { feeds: 4, folds: false, noise: true, lossy: true, near: false };
        for round in 0..18u64 {
            harness.store.checkpoint().unwrap();
            let prefix = harness.prefix.clone();
            harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
            let mut changes = harness.changes(4, 72, 2, 160, 120, 20);
            changes.seal().unwrap();
            let before_batch = harness.state.batch_misses();
            harness.block += 1;
            let root = if round % 3 == 0 {
                let mut touches: Vec<([u8; 32], Option<[u8; 32]>)> = Vec::new();
                for change in changes.accounts.iter() {
                    touches.push((change.key, None));
                }
                for change in changes.slots.iter() {
                    touches.push((change.account_key, Some(change.slot_key)));
                }
                let mut blind = Blind { store: &mut harness.store, dice: &mut dice };
                harness.state.hint(&mut blind, touches.as_slice());
                let root = harness.state.apply(&mut blind, &mut changes, harness.block).unwrap();
                total_reads += harness.store.stats().page_misses;
                root
            } else {
                let use_fold = round % 3 == 1;
                harness.state.config.stream_fold = use_fold;
                let parts = split_feeds(&mut harness.store, &changes, &mut harness.rng, if use_fold { &split_fold } else { &split_batch });
                for mut part in parts.into_iter() {
                    harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
                    let mut blind = Blind { store: &mut harness.store, dice: &mut dice };
                    harness.state.feed(&mut blind, &mut part).unwrap();
                    total_reads += harness.store.stats().page_misses;
                }
                assert!(harness.state.streaming());
                harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
                let mut blind = Blind { store: &mut harness.store, dice: &mut dice };
                let root = harness.state.apply(&mut blind, &mut changes, harness.block).unwrap();
                total_reads += harness.store.stats().page_misses;
                assert!(!harness.state.streaming());
                root
            };
            let after_batch = harness.state.batch_misses();
            total_storage += after_batch.storage - before_batch.storage;
            total_early += after_batch.early - before_batch.early;
            total_accounts += after_batch.accounts - before_batch.accounts;
            commit_block(&mut harness.store, harness.block, &mut changes);
            let (expected, _) = oracle_root(&harness.model);
            assert!(root == expected, "stream/early block {} lanes {}", harness.block, lanes);
        }
        let stats = harness.state.stream_stats();
        assert!(stats.feeds > 0 && stats.folds > 0 && stats.reconciled > 0);
        harness.finish();
    }
    assert!(total_storage > 20, "storage batch misses {}", total_storage);
    assert!(total_early > 10, "early account batch misses {}", total_early);
    assert!(total_accounts > 10, "late account batch misses {}", total_accounts);
    assert!(total_reads > 100, "store reads {}", total_reads);
}

#[test]
fn growing_a_trie_in_slices_survives_page_misses() {
    let mut total_split = 0u64;
    let mut total_reads = 0u64;
    for (offset, lanes) in [(0u32, 1usize), (10, 4)] {
        let mut config = root_config(1, 1);
        config.grow_beside = true;
        config.grow_leaves = 1;
        config.root_lanes = lanes;
        let mut harness = Harness::with_config(3520 + offset, 0x51de_3520 + lanes as u64, config);
        let mut dice = Rng(0xb11d_0200 ^ lanes as u64);
        let heavy = harness.rng.key(false);
        harness.heavy = vec![heavy];
        harness.grow_storage(&heavy, 300);
        assert!(harness.depth_of(&heavy) == 2 && harness.state.growing() == 0);
        harness.grow_storage(&heavy, 3900);
        assert!(harness.depth_of(&heavy) == 2 && harness.state.growing() == 1);
        let mut steps = 0u64;
        while harness.state.growing() > 0 {
            if steps % 3 == 0 {
                harness.store.checkpoint().unwrap();
                let prefix = harness.prefix.clone();
                harness.store = Store::open(prefix.as_slice(), tight_store_config(192)).unwrap();
            }
            let before_split = harness.state.batch_misses().split;
            if steps % 5 == 0 {
                let prefix = harness.prefix.clone();
                harness.store = Store::open(prefix.as_slice(), tight_store_config(32)).unwrap();
                harness.state.advance(&mut harness.store, 0).unwrap();
                total_reads += harness.store.stats().page_misses;
                harness.store = Store::open(prefix.as_slice(), tight_store_config(192)).unwrap();
            } else {
                let before_reads = harness.store.stats().page_misses;
                let budget = if steps > 45 { u64::MAX } else { 0 };
                let mut blind = Blind { store: &mut harness.store, dice: &mut dice };
                harness.state.advance_leaves(&mut blind, budget).unwrap();
                total_reads += harness.store.stats().page_misses - before_reads;
            }
            total_split += harness.state.batch_misses().split - before_split;
            if harness.state.growing() > 0 && steps % 6 == 0 {
                let mut changes = harness.changes(2, 4, 0, 12, 8, 2);
                harness.block += 1;
                let mut blind = Blind { store: &mut harness.store, dice: &mut dice };
                let root = harness.state.apply(&mut blind, &mut changes, harness.block).unwrap();
                commit_block(&mut harness.store, harness.block, &mut changes);
                assert!(root == oracle_root(&harness.model).0);
            }
            steps += 1;
        }
        assert!(harness.depth_of(&heavy) == 3 && harness.state.stats().grows >= 1);
        assert!(harness.state.root() == oracle_root(&harness.model).0);
        harness.block(280, 0, 0, 0, 0, 0);
        while harness.state.growing() > 0 {
            harness.store.checkpoint().unwrap();
            let prefix = harness.prefix.clone();
            harness.store = Store::open(prefix.as_slice(), tight_store_config(192)).unwrap();
            let before_split = harness.state.batch_misses().split;
            let mut blind = Blind { store: &mut harness.store, dice: &mut dice };
            harness.state.advance_leaves(&mut blind, 0).unwrap();
            total_split += harness.state.batch_misses().split - before_split;
            total_reads += harness.store.stats().page_misses;
        }
        assert!(harness.state.account_trie().depth >= 2);
        assert!(harness.state.root() == oracle_root(&harness.model).0);
        harness.rebuild_matches();
        harness.finish();
    }
    assert!(total_split > 25, "split batch misses {}", total_split);
    assert!(total_reads > 50, "store reads {}", total_reads);
}

#[test]
fn building_roots_survives_small_pool_and_misses() {
    let mut build_reads = 0u64;
    let mut follow_storage = 0u64;
    let mut follow_accounts = 0u64;
    for (offset, lanes) in [(0u32, 1usize), (10, 4)] {
        let mut config = root_config(1, 4);
        config.root_lanes = lanes;
        config.eager_storage = true;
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
        let before = harness.store.stats().page_misses;
        let built = RootState::build(&mut Blind { store: &mut harness.store, dice: &mut dice }, config, harness.block).unwrap();
        build_reads += harness.store.stats().page_misses - before;
        assert!(built.root() == expected);
        assert!(built.account_trie().depth == expected_acct_depth);
        assert!(built.account_trie().count == harness.model.accounts.len() as u64);

        harness.store = Store::open(prefix.as_slice(), tight_store_config(32)).unwrap();
        let before = harness.store.stats().page_misses;
        let mut split_built = RootState::empty(config).unwrap();
        let mut mid = [0u8; 32];
        mid[0] = 0x80;
        let mut blind = Blind { store: &mut harness.store, dice: &mut dice };
        let left = split_built.build_storage_range(&mut blind, &[0u8; 32], Some(&mid)).unwrap();
        let right = split_built.build_storage_range(&mut blind, &mid, None).unwrap();
        let acct_root = split_built.build_accounts(&mut blind, harness.block).unwrap();
        build_reads += harness.store.stats().page_misses - before;
        assert!(acct_root == expected && left.tries + right.tries > 0 && left.tracked + right.tracked > 0);
        assert!(split_built.entries(split_built.account_trie()) == built.entries(built.account_trie()));

        harness.adopt(split_built);
        harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
        harness.block(2, 10, 0, 260, 60, 10);
        harness.store.checkpoint().unwrap();
        harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
        let mut changes = harness.changes(4, 72, 2, 280, 120, 20);
        harness.block += 1;
        let before_batch = harness.state.batch_misses();
        let root = harness.state.apply(&mut Blind { store: &mut harness.store, dice: &mut dice }, &mut changes, harness.block).unwrap();
        let after_batch = harness.state.batch_misses();
        follow_storage += after_batch.storage - before_batch.storage;
        follow_accounts += (after_batch.early - before_batch.early) + (after_batch.accounts - before_batch.accounts);
        commit_block(&mut harness.store, harness.block, &mut changes);
        assert!(root == oracle_root(&harness.model).0);
        harness.finish();
    }
    assert!(build_reads > 100, "build store misses {}", build_reads);
    assert!(follow_storage > 5, "post-build storage batch misses {}", follow_storage);
    assert!(follow_accounts > 5, "post-build account batch misses {}", follow_accounts);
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
        for _ in 0..4 {
            harness.block(80, 4, 0, 300, 500, 0);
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
            let after_root = harness.state.apply(&mut Blind { store: &mut harness.store, dice: &mut dice }, &mut changes, harness.block).unwrap();
            commit_block(&mut harness.store, harness.block, &mut changes);
            assert!(after_root == oracle_root(&forward_model).0 && after_root != prior_root);

            harness.store.checkpoint().unwrap();
            harness.store = Store::open(prefix.as_slice(), tight_store_config(256)).unwrap();
            let before_reads = harness.store.stats().page_misses;
            let before_batch = harness.state.batch_misses();
            let reverted = if round % 2 == 0 {
                let mut undo = ChangeSet::new();
                harness.store.undo_changes(1, &mut undo).unwrap();
                let root = harness.state.apply(&mut Blind { store: &mut harness.store, dice: &mut dice }, &mut undo, prior_block).unwrap();
                harness.store.unwind().unwrap();
                harness.block = prior_block;
                root
            } else {
                harness.block += 1;
                let root = harness.state.apply(&mut Blind { store: &mut harness.store, dice: &mut dice }, &mut inverse, harness.block).unwrap();
                commit_block(&mut harness.store, harness.block, &mut inverse);
                root
            };
            let after_batch = harness.state.batch_misses();
            revert_storage += after_batch.storage - before_batch.storage;
            revert_accounts += (after_batch.early - before_batch.early) + (after_batch.accounts - before_batch.accounts);
            total_reads += harness.store.stats().page_misses - before_reads;
            assert!(reverted == prior_root, "revert round {} lanes {}", round, lanes);

            harness.block += 1;
            let again = harness.state.apply(&mut Blind { store: &mut harness.store, dice: &mut dice }, &mut replay, harness.block).unwrap();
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
        config.grow_beside = true;
        config.grow_leaves = 1;
        let mut harness = Harness::with_config(3580 + offset, 0x51de_3580 + lanes as u64, config);
        harness.keep_logs();
        let mut dice = Rng(0xb11d_0500 ^ lanes as u64);
        for _ in 0..4 {
            harness.block(80, 4, 0, 300, 500, 0);
        }
        harness.advance(u64::MAX);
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
            let before_batch = harness.state.batch_misses();
            let root = harness.state.apply(&mut Blind { store: &mut harness.store, dice: &mut dice }, &mut changes, harness.block).unwrap();
            let after_batch = harness.state.batch_misses();
            batch_misses += (after_batch.storage - before_batch.storage) + (after_batch.early - before_batch.early) + (after_batch.accounts - before_batch.accounts);
            harness.log(depths, version);
            commit_block(&mut harness.store, harness.block, &mut changes);
            let (expected, roots) = oracle_root(&harness.model);
            assert!(root == expected);
            past.push(harness.remember());

            harness.store.checkpoint().unwrap();
            harness.store = Store::open(prefix.as_slice(), tight_store_config(32)).unwrap();
            let before_reads = harness.store.stats().page_misses;
            let mut trodden = Trodden::new();
            let account_place = harness.lookout.accounts();
            for key in harness.model.accounts.keys().take(12) {
                let climb = harness.lookout.climb(account_place, &root, key, &mut trodden).unwrap();
                let mut nodes = climb.nodes;
                if let Some(hang) = climb.hang {
                    let start = prefix_start(hang.prefix, hang.depth);
                    let end = prefix_end(hang.prefix, hang.depth);
                    let mut under: Vec<([u8; 32], Vec<u8>)> = Vec::new();
                    harness.store.scan_accounts(&start, end.as_ref(), |k, v| {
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
                        harness.store.scan_storage(owner, &start, end.as_ref(), |k, v| {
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
            proof_reads += harness.store.stats().page_misses - before_reads;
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
