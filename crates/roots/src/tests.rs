use crate::lanes::{Climb, Desk, FrontierRead, Write};
use crate::leaf::{Leaf, shared_nibbles};
use crate::strip::Strip;
use crate::subtrie::{
    NODE_BRANCH, NODE_EMPTY, TAG_BRANCH, TAG_EMPTY, TAG_HASH, combine, depth_for, encode_account_leaf, encode_slot_leaf, next_depth, nibble_at, prefix_end, prefix_of, prefix_start, root_of_ref,
};
use crate::table::{Table, TrieState};
use record::account::AccountValue;
use record::snapshot::Place;
use std::collections::BTreeMap;
use u256::U256;

#[test]
fn table_grows_and_replaces_states() {
    let mut table = Table::new();
    let early = table.rows();
    let mut known: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let mut state = 0x9e37_79b9u64;
    for step in 1..2000u64 {
        state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        let mut key = [0u8; 32];
        key[0] = (state >> 40) as u8 & 3;
        key[8..16].copy_from_slice(&((state >> 45) % (step / 4 + 1)).to_le_bytes());
        if (state >> 60) < 5 {
            assert_eq!(table.remove(&key).map(|s| s.count), known.remove(&key));
        } else {
            let id = known.get(&key).filter(|_| step % 3 > 0).map_or(step, |packed| packed >> 12 & 0xffff_ffff);
            let packed = step << 44 | id << 12 | 3;
            table.put(&key, TrieState { depth: 3, id: id as u32, count: packed }, Place::unpack(packed).unwrap());
            known.insert(key, packed);
        }
        let mut cur = std::sync::Arc::clone(&early);
        while let Some(next) = cur.next() {
            cur = std::sync::Arc::clone(next);
        }
        assert_eq!(cur.place(&key).map(|p| p.pack()), known.get(&key).copied());
        assert_eq!(table.len(), known.len());
    }
    for (key, packed) in known.iter() {
        let state = TrieState { depth: 3, id: (packed >> 12) as u32, count: *packed };
        assert_eq!(table.get(key), Some(state));
    }
}

#[test]
fn leaves_with_one_key_break_the_strip() {
    let mut strip: Strip<U256> = Strip::new();
    strip.push(Leaf { key: [0x10u8; 32], value: U256::ONE });
    strip.push(Leaf { key: [0x10u8; 32], value: U256::ONE });
    strip.close(0);
    assert!(strip.is_broken() && !strip.hash() && strip.root(0).is_none());
}

#[test]
fn subtrie_edge_cases() {
    assert_eq!(nibble_at(&[0xabu8; 32], 0), 0xa);
    assert_eq!(nibble_at(&[0xabu8; 32], 1), 0xb);
    assert_eq!(nibble_at(&[0xabu8; 32], 63), 0xb);
    assert_eq!(prefix_of(&prefix_start(0x123, 3), 3), 0x123);
    assert_eq!(prefix_end(0xfff, 3), None);
    assert_eq!(prefix_end(0xffe, 3), Some(prefix_start(0xfff, 3)));
    assert_eq!(prefix_end(0, 20), None);
    assert_eq!(depth_for(0, 8), 0);
    assert_eq!(next_depth(2, 0, 8), 0);
    assert_eq!(shared_nibbles(&[0u8; 32], &[0u8; 32]), 64);
    assert_eq!(root_of_ref(TAG_EMPTY, &[0u8; 32]), trie::EMPTY_ROOT);
    assert_eq!(root_of_ref(TAG_HASH, &[7u8; 32]), [7u8; 32]);
    let mut buf = Vec::new();
    encode_account_leaf(&mut buf, &AccountValue::empty());
    assert!(!buf.is_empty());
    let mut node = Vec::new();
    assert_eq!(combine(&[TAG_EMPTY; 16], &[0u8; 512], &mut node), Some(NODE_EMPTY));
    let mut tags = [TAG_EMPTY; 16];
    tags[0] = TAG_BRANCH;
    tags[1] = TAG_HASH;
    assert_eq!(combine(&tags, &[1u8; 512], &mut node), Some(NODE_BRANCH));
}

#[test]
fn lookout_rung_and_twig_edge_cases() {
    use crate::lookout::{Rung, StepChild, Twig, step_child, write_span_old, write_span_rung};

    assert!(Rung::of(&[0u8; 15], &[0u8; 512]).is_none());
    assert!(Rung::of(&[0u8; 16], &[0u8; 511]).is_none());
    assert!(matches!(step_child(&[0u8; 16], &[0u8; 512], 16), StepChild::Bad));
    let mut tags = [0u8; 16];
    let mut refs = [0u8; 512];
    assert!(!write_span_rung(&mut tags, &mut refs, 1, &[0u8; 16], &[0u8; 512]));
    assert!(!write_span_old(&mut tags, &mut refs, 10, 5, 1, &[0u8; 32]));
    assert!(!write_span_old(&mut tags, &mut refs, 0, 16, 1, &[0u8; 32]));

    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];
    assert!(Twig::grow(vec![(key_a, vec![1])], 65).root().is_none());
    assert!(Twig::grow(vec![(key_a, vec![1]), (key_a, vec![2])], 0).root().is_none());
    assert!(Twig::grow(vec![(key_b, vec![1]), (key_a, vec![2])], 0).root().is_none());
    let good = Twig::grow(vec![(key_a, vec![1]), (key_b, vec![2])], 0);
    assert!(good.root().is_some());
    let mut proof = Vec::new();
    good.collect(&key_a, &mut proof);
    assert!(!proof.is_empty());
}

#[test]
fn an_image_names_what_it_holds_and_nothing_else_is_read() {
    use crate::image::{Entry, Head};

    let head = Head { number: 7, block: 1 << 40, hash: [1; 32], root: [2; 32], arena: 99 };
    let bytes = head.encode();
    assert_eq!(Head::decode(&bytes), Some(head));
    assert!((8..16).all(|at| {
        let mut other = bytes;
        other[at] ^= 1;
        Head::decode(&other).is_none()
    }));
    let entry = Entry { owner: [3; 32], depth: 5, levels: 4, count: u64::MAX };
    assert_eq!(Entry::decode(&entry.encode()), Some(entry));
    let empty = Entry { depth: 0, levels: 0, ..entry };
    assert_eq!(Entry::decode(&empty.encode()), Some(empty));
    for (depth, levels) in [(5, 6), (9, 1), (5, 0), (0, 1)] {
        assert!(Entry::decode(&Entry { depth, levels, ..entry }.encode()).is_none());
    }
}

struct SeedRng(u64);

impl SeedRng {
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
        for chunk in out.chunks_exact_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }

    fn key_at(&mut self, base: &[u8; 32], shared: usize) -> [u8; 32] {
        let mut key = self.bytes32();
        let mut pos = 0usize;
        while pos < shared && pos < 64 {
            let nibble = nibble_at(base, pos);
            if pos % 2 == 0 {
                key[pos / 2] = (key[pos / 2] & 0x0f) | (nibble << 4);
            } else {
                key[pos / 2] = (key[pos / 2] & 0xf0) | nibble;
            }
            pos += 1;
        }
        key
    }

    fn storage_value(&mut self) -> U256 {
        match self.below(5) {
            0 => U256::from_u64(1 + self.below(127)),
            1 => U256::from_u64(128 + self.below(1 << 20)),
            2 => U256::from_u64(self.next().max(1)),
            _ => {
                let len = 1 + self.below(32) as usize;
                let mut full = [0u8; 32];
                let raw = self.bytes32();
                full[32 - len..32].copy_from_slice(&raw[32 - len..32]);
                if full[32 - len] == 0 {
                    full[32 - len] = 1;
                }
                U256::from_be_bytes(&full)
            }
        }
    }

    fn account_value(&mut self) -> AccountValue {
        let mut value = AccountValue::empty();
        value.nonce = match self.below(4) {
            0 => 0,
            1 => self.below(128),
            2 => self.below(1 << 24),
            _ => self.next(),
        };
        value.balance = if self.below(5) == 0 { U256::ZERO } else { self.storage_value() };
        if self.below(2) == 0 {
            value.storage_root = self.bytes32();
        }
        if self.below(2) == 0 {
            value.code_hash = self.bytes32();
        }
        value
    }
}

fn same_node(left: &trie::NodeRef, right: &trie::NodeRef) -> bool {
    left.as_hash() == right.as_hash() && left.inline_node() == right.inline_node()
}

fn reference_subtrie(depth: usize, keys: &[[u8; 32]], encoded: &[Vec<u8>]) -> (trie::NodeRef, bool) {
    if keys.is_empty() {
        return (trie::NodeRef::empty(), false);
    }
    let mut builder = trie::HashBuilder::new();
    for (key, value) in keys.iter().zip(encoded.iter()) {
        builder.add_leaf(key.as_slice(), value.as_slice()).unwrap();
    }
    let node = builder.finish_subtrie(depth).unwrap();
    let branch = keys.len() > 1 && shared_nibbles(&keys[0], &keys[keys.len() - 1]) == depth;
    (node, branch)
}

fn encoded_leaves<V: crate::leaf::LeafValue>(leaves: &[Leaf<V>], encode_val: &mut impl FnMut(&mut Vec<u8>, &V)) -> (Vec<[u8; 32]>, Vec<Vec<u8>>) {
    let encode = |leaf: &Leaf<V>| {
        let mut out = Vec::new();
        encode_val(&mut out, &leaf.value);
        out
    };
    (leaves.iter().map(|leaf| leaf.key).collect(), leaves.iter().map(encode).collect())
}

fn check_hashers_kind<V: crate::leaf::LeafValue>(
    seeds: u64,
    seed_salt: u64,
    mut make_val: impl FnMut(&mut SeedRng) -> V,
    mut encode_val: impl FnMut(&mut Vec<u8>, &V),
) {
    let mut strip: Strip<V> = Strip::new();
    for seed in 0..seeds {
        let mut rng = SeedRng(seed_salt ^ seed.wrapping_mul(0x517c_c1b7_2722_0a95));
        for depth in 0..=crate::subtrie::MAX_DEPTH {
            let mut cells: Vec<Vec<Leaf<V>>> = Vec::new();
            for count in 0..=40usize {
                let base = rng.bytes32();
                let mut entries: BTreeMap<[u8; 32], V> = BTreeMap::new();
                let mut tries = 0usize;
                while entries.len() < count && tries < count * 8 + 8 {
                    let extra = if rng.below(3) == 0 { rng.below(6) as usize } else { 0 };
                    let key = rng.key_at(&base, depth + extra);
                    entries.entry(key).or_insert_with(|| make_val(&mut rng));
                    tries += 1;
                }
                cells.push(entries.iter().map(|(key, value)| Leaf { key: *key, value: *value }).collect());
            }
            strip.clear();
            for cell in cells.iter() {
                cell.iter().for_each(|leaf| strip.push(*leaf));
                assert_eq!(strip.close(depth), cell.len());
            }
            assert!(strip.hash());
            for (idx, cell) in cells.iter().enumerate() {
                let (keys, encoded) = encoded_leaves(cell.as_slice(), &mut encode_val);
                let (want_node, want_branch) = reference_subtrie(depth, keys.as_slice(), encoded.as_slice());
                let found = strip.root(idx).unwrap();
                assert!(same_node(&found.node, &want_node), "seed={} depth={} leaves={}", seed, depth, keys.len());
                assert_eq!(found.branch, want_branch);
            }
        }
    }
}

#[test]
fn randomized_hashers_match_trie_hash_builder() {
    check_hashers_kind(80, 0x570f_a9e1, |rng| rng.storage_value(), |out, v| encode_slot_leaf(out, *v));
    check_hashers_kind(80, 0xacc0_1234, |rng| rng.account_value(), |out, v| encode_account_leaf(out, v));
}

struct Blank;

impl FrontierRead for Blank {
    fn get(&self, _level: usize, _index: usize) -> (u8, [u8; 32]) {
        (TAG_EMPTY, [0u8; 32])
    }

    fn children(&self, _level: usize, _index: usize, tags: &mut [u8; 16], refs: &mut [u8; 512]) {
        tags.fill(TAG_EMPTY);
        refs.fill(0);
    }

    fn is_missing(&self, _level: usize, _index: usize) -> bool {
        false
    }
}

#[test]
fn a_lone_cell_asks_for_its_leaves_to_be_hung_higher() {
    let write = |level, index, tag| Write { level, index, tag, bytes: [7u8; 32] };
    assert!(Climb::new(Blank, 1, 2, 0, Vec::new()).is_none() && Climb::new(Blank, 9, 9, 0, Vec::new()).is_none());
    let mut climbs = vec![Climb::new(Blank, 2, 2, 0, vec![write(2, 0x35, TAG_HASH)]).unwrap()];
    let mut desk = Desk::new();
    assert!(desk.climb(&mut climbs, 1));
    let hang = climbs[0].hangs.pop().unwrap();
    assert!((hang.cell, hang.base) == (0x35, 1));
    assert!(climbs[0].place(hang.at, &trie::NodeRef::hash(&[9u8; 32])) && !climbs[0].place(9, &trie::NodeRef::empty()));
    assert!(desk.climb(&mut climbs, 0));
    let hang = climbs[0].hangs.pop().unwrap();
    assert!((hang.cell, hang.base) == (0x35, 0) && climbs[0].hangs.is_empty());
    let (writes, top) = climbs.pop().unwrap().into_writes();
    assert!((writes.len(), top) == (3, 2) && writes[1].bytes == [9u8; 32]);
}
