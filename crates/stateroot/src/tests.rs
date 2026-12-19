use crate::{combine_root, encode_storage_leaf, Error, SHARD_COUNT, SHARD_DEPTH};
use keccak::keccak256;
use trie::{HashBuilder, NodeRef, EMPTY_ROOT};

fn sorted_keys(count: u64, emptied: u8, thinned: u8) -> Vec<[u8; 32]> {
    let mut keys: Vec<[u8; 32]> = Vec::new();
    let mut thinned_seen = false;
    let mut counter = 0u64;
    while counter < count {
        let key = keccak256(&counter.to_be_bytes());
        counter += 1;
        if emptied != thinned {
            if key[0] == emptied {
                continue;
            }
            if key[0] == thinned {
                if thinned_seen {
                    continue;
                }
                thinned_seen = true;
            }
        }
        keys.push(key);
    }
    keys.sort();
    keys
}

fn value_of(key: &[u8; 32], short: bool) -> Vec<u8> {
    let mut word = keccak256(key);
    if short {
        let mut index = 0;
        while index < 31 {
            word[index] = 0;
            index += 1;
        }
        word[31] |= 1;
    }
    let mut out: Vec<u8> = Vec::new();
    encode_storage_leaf(&mut out, &word);
    out
}

fn unsharded(keys: &[[u8; 32]], short: bool) -> [u8; 32] {
    let mut builder = HashBuilder::new();
    let mut index = 0;
    while index < keys.len() {
        builder.add_leaf(&keys[index], value_of(&keys[index], short).as_slice()).unwrap();
        index += 1;
    }
    builder.root()
}

fn sharded(keys: &[[u8; 32]], short: bool) -> Result<[u8; 32], Error> {
    let mut refs: Vec<NodeRef> = Vec::new();
    let mut builder = HashBuilder::new();
    let mut index = 0;
    let mut shard = 0;
    while shard < SHARD_COUNT {
        builder.reset();
        while index < keys.len() && keys[index][0] as usize == shard {
            builder.add_leaf(&keys[index], value_of(&keys[index], short).as_slice()).unwrap();
            index += 1;
        }
        refs.push(builder.finish_subtrie(SHARD_DEPTH).unwrap());
        shard += 1;
    }
    assert!(index == keys.len());
    combine_root(refs.as_slice())
}

#[test]
fn sharded_matches_unsharded_dense() {
    let keys = sorted_keys(20000, 0, 0);
    assert!(sharded(&keys, false) == Ok(unsharded(&keys, false)));
    assert!(sharded(&keys, true) == Ok(unsharded(&keys, true)));
}

#[test]
fn sharded_matches_unsharded_small_shards() {
    let keys = sorted_keys(1500, 0, 0);
    assert!(sharded(&keys, false) == Ok(unsharded(&keys, false)));
}

#[test]
fn sharded_matches_unsharded_with_empty_and_single_leaf_shards() {
    let keys = sorted_keys(20000, 0x37, 0x38);
    let mut in_emptied = 0;
    let mut in_thinned = 0;
    let mut index = 0;
    while index < keys.len() {
        if keys[index][0] == 0x37 {
            in_emptied += 1;
        }
        if keys[index][0] == 0x38 {
            in_thinned += 1;
        }
        index += 1;
    }
    assert!(in_emptied == 0 && in_thinned == 1);
    assert!(sharded(&keys, false) == Ok(unsharded(&keys, false)));
    assert!(sharded(&keys, true) == Ok(unsharded(&keys, true)));
}

#[test]
fn sparse_shards_are_refused_and_empty_is_empty_root() {
    let keys = sorted_keys(40, 0, 0);
    assert!(sharded(&keys, false) == Err(Error::Sparse));
    let none: Vec<[u8; 32]> = Vec::new();
    assert!(sharded(&none, false) == Ok(EMPTY_ROOT));
    assert!(combine_root(&[NodeRef::empty(); 16]) == Err(Error::ShardCount));
}
