use crate::group::{hash, WAYS};
use crate::{keccak256, RATE};

const CHUNK: usize = 64;

fn blocks_of(input: &[u8]) -> usize {
    input.len() / RATE + 1
}

fn hash_chunk(inputs: &[&[u8]], out: &mut [[u8; 32]]) {
    let count = inputs.len();
    let mut order = [0usize; CHUNK];
    let mut keys = [0usize; CHUNK];
    let mut index = 0;
    while index < count {
        let key = blocks_of(inputs[index]);
        let mut slot = index;
        while slot > 0 && keys[slot - 1] > key {
            keys[slot] = keys[slot - 1];
            order[slot] = order[slot - 1];
            slot -= 1;
        }
        keys[slot] = key;
        order[slot] = index;
        index += 1;
    }
    let empty: &[u8] = &[];
    let mut at = 0;
    while count - at >= 2 {
        let take = if count - at < WAYS { count - at } else { WAYS };
        let mut group: [&[u8]; WAYS] = [empty; WAYS];
        let mut hashes = [[0u8; 32]; WAYS];
        let mut way = 0;
        while way < take {
            group[way] = inputs[order[at + way]];
            way += 1;
        }
        hash(&group, &mut hashes);
        way = 0;
        while way < take {
            out[order[at + way]] = hashes[way];
            way += 1;
        }
        at += take;
    }
    if at < count {
        out[order[at]] = keccak256(inputs[order[at]]);
    }
}

pub fn keccak256_many(inputs: &[&[u8]], out: &mut [[u8; 32]]) {
    let count = inputs.len();
    if WAYS == 1 {
        let mut index = 0;
        while index < count {
            out[index] = keccak256(inputs[index]);
            index += 1;
        }
        return;
    }
    let mut at = 0;
    while at < count {
        let end = if count - at < CHUNK { count } else { at + CHUNK };
        hash_chunk(&inputs[at..end], &mut out[at..end]);
        at = end;
    }
}
