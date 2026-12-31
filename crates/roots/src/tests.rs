use crate::cell::{CellHasher, CellRef};
use crate::memo::{Leaf, Memo, Seen, SmallMemo, shared_nibbles};
use crate::sheets::{Sheets, ROWS};
use crate::spill::{RUN_PAGES, due_nanos, next_run, next_scatter, next_stream, padded_len};
use crate::strip::Strip;
use crate::subtrie::{
    Fold, NODE_BRANCH, NODE_EMPTY, TAG_BRANCH, TAG_EMPTY, TAG_HASH, combine, depth_for, encode_account_leaf, encode_slot_leaf, next_depth, nibble_at, prefix_end, prefix_of, prefix_start, root_of_ref,
    subtrie_ref,
};
use crate::table::{LINE, Table, TrieState, line_of};
use record::account::AccountValue;
use record::snapshot::Place;
use std::collections::BTreeMap;
use u256::U256;

#[test]
fn sheets_cow_and_bounds() {
    let mut sheets = Sheets::new(8);
    let mut known: Vec<u64> = Vec::new();
    let mut state = 0x9e37_79b9u64;
    for round in 0..20u64 {
        let lent = sheets.clone();
        let held = known.clone();
        for _ in 0..100 {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(round);
            let row = (state >> 33) as usize % (known.len() + 90);
            if known.len() <= row {
                known.resize(row + 1, 0);
            }
            known[row] = state;
            sheets.write(row, &state.to_le_bytes());
        }
        for (sheets, known) in [(&lent, &held), (&sheets, &known)] {
            let mut bytes = vec![7u8];
            sheets.append_to(&mut bytes);
            let expected: Vec<u8> = known.iter().flat_map(|word| word.to_le_bytes()).collect();
            assert_eq!((sheets.rows(), sheets.len()), (known.len(), expected.len()));
            assert_eq!(&bytes[1..], expected.as_slice());
        }
    }
    assert!(sheets.rows() > ROWS);
    assert_eq!(sheets.row(ROWS + 3), known[ROWS + 3].to_le_bytes());
    assert_eq!(sheets.row(usize::MAX), &[]);
}

#[test]
fn table_grows_and_replaces_lines() {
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
    let lines = table.lines();
    for (key, packed) in known.iter() {
        let state = TrieState { depth: 3, id: (packed >> 12) as u32, count: *packed };
        assert_eq!(table.get(key), Some(state));
        assert_eq!(lines.row(state.id as usize), line_of(key, &state));
    }
}

#[test]
fn memo_evicts_and_seen_marks() {
    let mut memo: SmallMemo<U256> = SmallMemo::new(2048);
    for i in 0u8..40 {
        let key = [i; 32];
        memo.put(key, vec![Leaf::fresh(key, U256::from_u64(i as u64 + 1))]);
    }
    assert!(memo.bytes() <= 2048);
    assert!(memo.evictions > 0);
    memo.trim();
    memo.clear();
    assert_eq!(memo.bytes(), 0);
    let seen = Seen::new();
    assert!(!seen.again(42));
    assert!(seen.again(42));
}

#[test]
fn strip_and_cell_match_fold() {
    let keys = [[0x10u8; 32], [0x12u8; 32], [0x1fu8; 32], [0x20u8; 32]];
    let values = [U256::from_u64(1), U256::from_u64(999), U256::from_u64(1 << 40), U256::from_u64(7)];
    let mut strip: Strip<U256> = Strip::new();
    for (k, v) in keys.iter().zip(values.iter()) {
        strip.push(k, *v);
    }
    assert_eq!(strip.close(0), keys.len());
    assert!(strip.hash());
    let from_strip = strip.root(0).unwrap();

    let mut hasher = CellHasher::new();
    let mut cells = vec![keys.iter().zip(values.iter()).map(|(k, v)| Leaf::fresh(*k, *v)).collect()];
    let mut out: Vec<CellRef> = Vec::new();
    assert!(hasher.hash_cells(&mut cells, &[0], &mut out));

    let mut fold = Fold::new();
    let encoded: Vec<Vec<u8>> = values.iter().map(|v| {
        let mut buf = Vec::new();
        encode_slot_leaf(&mut buf, *v);
        buf
    }).collect();
    let refs: Vec<&[u8]> = encoded.iter().map(|b| b.as_slice()).collect();
    let from_fold = subtrie_ref(&mut fold, 0, &keys, &refs).unwrap().unwrap();
    assert_eq!(from_strip.node.as_hash(), from_fold.node.as_hash());
    assert_eq!(out[0].node.as_hash(), from_fold.node.as_hash());
    assert_eq!(from_strip.branch, from_fold.branch);
    assert_eq!(out[0].branch, from_fold.branch);

    let mut dup_strip: Strip<U256> = Strip::new();
    dup_strip.push(&keys[0], values[0]);
    dup_strip.push(&keys[0], values[0]);
    dup_strip.close(0);
    dup_strip.hash();

    let mut dup_cells = vec![vec![Leaf::fresh(keys[0], values[0]), Leaf::fresh(keys[0], values[0])]];
    assert!(hasher.hash_cells(&mut dup_cells, &[0], &mut out));
}

#[test]
fn subtrie_and_spill_edge_cases() {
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
    assert_eq!(combine(&[TAG_EMPTY; 16], &[0u8; 512], &mut node), (NODE_EMPTY, 0));
    let mut tags = [TAG_EMPTY; 16];
    tags[0] = TAG_BRANCH;
    tags[1] = TAG_HASH;
    assert_eq!(combine(&tags, &[1u8; 512], &mut node).0, NODE_BRANCH);

    assert_eq!(padded_len(0, 4096), Some(0));
    assert_eq!(padded_len(1, 4096), Some(4096));
    assert_eq!(padded_len(1, 0), None);
    assert_eq!(due_nanos(1000, 0), None);
    assert_eq!(due_nanos(1000, 1000), Some(1_000_000_000));
    assert_eq!(next_stream(0, 100, 4096), Some((0, 100)));
    assert_eq!(next_stream(100, 100, 4096), None);
    let pages = [10u32, 11, 12, 20];
    let targets = [0u8, 0, 1, 1];
    assert_eq!(next_run(&pages, &targets, 0), Some((0, 2, 10, 0)));
    assert_eq!(next_run(&pages, &targets, 2), Some((2, 3, 12, 1)));
    assert_eq!(next_scatter(RUN_PAGES + 5, 0, &|i| i + 100), Some((0, RUN_PAGES, 100)));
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
fn state_parsers_and_growth_edge_cases() {
    use crate::state::{
        encode_sidecar_fixed, parse_journal_layout, parse_resume_layout, parse_sidecar_len, Growth, JOURNAL_HEADER, JOURNAL_MAGIC, SIDECAR_MAGIC,
    };

    let fixed = encode_sidecar_fixed(SIDECAR_MAGIC, 1, &[0u8; 32], 1, 8, 0, 0, 0, 1 << 31, 0, 0, 0);
    assert!(parse_sidecar_len(&fixed, 128).is_none());
    let good_fixed = encode_sidecar_fixed(SIDECAR_MAGIC, 1, &[0u8; 32], 1, 8, 0, 0, 0, 2, 1, 0, 0);
    assert_eq!(parse_sidecar_len(&good_fixed, 120 + 2 * 48 + 8 + 8), Some(120 + 2 * 48 + 8 + 8));

    let mut bad_journal = vec![0u8; JOURNAL_HEADER];
    bad_journal[0..8].copy_from_slice(&JOURNAL_MAGIC.to_le_bytes());
    bad_journal[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(parse_journal_layout(&bad_journal).is_none());
    assert!(parse_resume_layout(&good_fixed).is_none());

    assert!(Growth::new(None, 0, 1, 8).is_none());
    let mut g = Growth::new(None, 0, 1, 1).unwrap();
    assert_eq!(g.cells(), 16);
    assert_eq!(g.next(4, true), Some((0, 4)));
    assert!(g.mark_range(0, 4));
    assert_eq!(g.left, 12);
    assert!(g.unmark(2));
    assert_eq!(g.left, 13);
    assert!(!g.unmark(1000));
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

fn check_hashers_kind<V: crate::memo::LeafValue>(
    seeds: u64,
    seed_salt: u64,
    mut make_val: impl FnMut(&mut SeedRng) -> V,
    mut encode_val: impl FnMut(&mut Vec<u8>, &V),
) {
    let mut strip: Strip<V> = Strip::new();
    let mut hasher = CellHasher::new();
    let mut out: Vec<CellRef> = Vec::new();
    for seed in 0..seeds {
        let mut rng = SeedRng(seed_salt ^ seed.wrapping_mul(0x517c_c1b7_2722_0a95));
        for depth in 0..=crate::subtrie::MAX_DEPTH {
            strip.clear();
            let mut batch_cells: Vec<Vec<Leaf<V>>> = Vec::new();
            let mut batch_depths: Vec<usize> = Vec::new();
            let mut expected: Vec<(Vec<[u8; 32]>, trie::NodeRef, bool)> = Vec::new();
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
                let keys: Vec<[u8; 32]> = entries.keys().copied().collect();
                let vals: Vec<V> = entries.values().copied().collect();
                let mut encoded: Vec<Vec<u8>> = Vec::with_capacity(vals.len());
                for val in vals.iter() {
                    let mut buf = Vec::new();
                    encode_val(&mut buf, val);
                    encoded.push(buf);
                }
                let (want_node, want_branch) = reference_subtrie(depth, keys.as_slice(), encoded.as_slice());
                for (key, val) in keys.iter().zip(vals.iter()) {
                    strip.push(key, *val);
                }
                assert_eq!(strip.close(depth), keys.len());
                batch_cells.push(keys.iter().zip(vals.iter()).map(|(k, v)| Leaf::fresh(*k, *v)).collect());
                batch_depths.push(depth);
                expected.push((keys, want_node, want_branch));
            }
            assert!(strip.hash());
            assert!(hasher.hash_cells(batch_cells.as_mut_slice(), batch_depths.as_slice(), &mut out));
            assert_eq!(out.len(), expected.len());
            for (idx, (keys, want_node, want_branch)) in expected.iter().enumerate() {
                let from_strip = strip.root(idx).unwrap();
                let from_cell = out[idx];
                assert!(same_node(&from_strip.node, want_node), "strip mismatch seed={} depth={} leaves={}", seed, depth, keys.len());
                assert_eq!(from_strip.branch, *want_branch);
                assert!(same_node(&from_cell.node, want_node), "cell mismatch seed={} depth={} leaves={}", seed, depth, keys.len());
                assert_eq!(from_cell.branch, *want_branch);
                let kept = strip.leaves(idx).unwrap();
                assert_eq!(kept.len(), keys.len());
                for (leaf, key) in kept.iter().zip(keys.iter()) {
                    assert_eq!(leaf.key, *key);
                }
            }
            for cell in batch_cells.iter_mut() {
                if !cell.is_empty() {
                    let pick = rng.below(cell.len() as u64) as usize;
                    cell[pick] = Leaf::fresh(cell[pick].key, make_val(&mut rng));
                }
            }
            assert!(hasher.hash_cells(batch_cells.as_mut_slice(), batch_depths.as_slice(), &mut out));
            for (idx, cell) in batch_cells.iter().enumerate() {
                let keys: Vec<[u8; 32]> = cell.iter().map(|leaf| leaf.key).collect();
                let mut encoded: Vec<Vec<u8>> = Vec::with_capacity(cell.len());
                for leaf in cell.iter() {
                    let mut buf = Vec::new();
                    encode_val(&mut buf, &leaf.value);
                    encoded.push(buf);
                }
                let (want_node, want_branch) = reference_subtrie(depth, keys.as_slice(), encoded.as_slice());
                assert!(same_node(&out[idx].node, &want_node), "incremental cell mismatch seed={} depth={} leaves={}", seed, depth, keys.len());
                assert_eq!(out[idx].branch, want_branch);
            }
        }
    }
}

#[test]
fn randomized_hashers_match_trie_hash_builder() {
    check_hashers_kind(80, 0x570f_a9e1, |rng| rng.storage_value(), |out, v| encode_slot_leaf(out, *v));
    check_hashers_kind(80, 0xacc0_1234, |rng| rng.account_value(), |out, v| encode_account_leaf(out, v));
}

#[test]
fn hash_jobs_rejects_out_of_range_inputs() {
    use crate::lanes::{Climb, FrontierRead, Write, hash_jobs};

    struct EmptyReader;
    impl FrontierRead for EmptyReader {
        fn get(&self, _level: usize, _index: usize) -> (u8, [u8; 32]) {
            (TAG_EMPTY, [0u8; 32])
        }
        fn children(&self, _level: usize, _index: usize, tags: &mut [u8; 16], refs: &mut [u8; 512]) {
            tags.fill(TAG_EMPTY);
            refs.fill(0);
        }
    }

    let climb = Climb::cells(Some(EmptyReader), 1, 0, vec![Write { level: 1, index: 0, tag: TAG_EMPTY, bytes: [0u8; 32] }]).unwrap();
    let mut climbs = vec![climb];
    assert!(!hash_jobs(&[1u8; 4], &[(0, 0, TAG_HASH, 10, 32)], climbs.as_mut_slice()));
    assert!(climbs[0].error.is_some());

    let climb2 = Climb::cells(Some(EmptyReader), 1, 0, vec![]).unwrap();
    let mut climbs2 = vec![climb2];
    assert!(!hash_jobs(&[1u8; 40], &[(0, 5, TAG_HASH, 0, 32)], climbs2.as_mut_slice()));
    assert!(climbs2[0].error.is_some());

    let climb3 = Climb::cells(Some(EmptyReader), 1, 0, vec![]).unwrap();
    let mut climbs3 = vec![climb3];
    assert!(!hash_jobs(&[1u8; 40], &[(9, 0, TAG_HASH, 0, 32)], climbs3.as_mut_slice()));
}
