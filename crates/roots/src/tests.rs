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
    strip.hash();
    let from_strip = strip.root(0);

    let mut hasher = CellHasher::new();
    let mut cells = vec![keys.iter().zip(values.iter()).map(|(k, v)| Leaf::fresh(*k, *v)).collect()];
    let mut out: Vec<CellRef> = Vec::new();
    hasher.hash_cells(&mut cells, &[0], &mut out);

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
    hasher.hash_cells(&mut dup_cells, &[0], &mut out);
}

#[test]
fn subtrie_and_spill_edge_cases() {
    assert_eq!(nibble_at(&[0xabu8; 32], 0), 0xa);
    assert_eq!(nibble_at(&[0xabu8; 32], 1), 0xb);
    assert_eq!(nibble_at(&[0xabu8; 32], 100), 0);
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
