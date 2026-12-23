use crate::group::{hash, hash_padded, WAYS};
use crate::plain::keccak256_padded;
use crate::{keccak256, DOMAIN_BYTE, RATE};

const CHUNK: usize = 64;

fn hash_chunk<const PADDED: bool>(inputs: &[&[u8]], out: &mut [[u8; 32]]) {
    let count = inputs.len();
    let mut order = [0usize; CHUNK];
    let mut keys = [0usize; CHUNK];
    let mut index = 0;
    while index < count {
        let key = inputs[index].len() / RATE;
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
        if PADDED {
            hash_padded(&group, &mut hashes);
        } else {
            hash(&group, &mut hashes);
        }
        way = 0;
        while way < take {
            out[order[at + way]] = hashes[way];
            way += 1;
        }
        at += take;
    }
    if at < count {
        let input = inputs[order[at]];
        out[order[at]] = if PADDED { keccak256_padded(input) } else { keccak256(input) };
    }
}

fn hash_all<const PADDED: bool>(inputs: &[&[u8]], out: &mut [[u8; 32]]) {
    let count = inputs.len();
    if WAYS == 1 {
        let mut index = 0;
        while index < count {
            out[index] = if PADDED { keccak256_padded(inputs[index]) } else { keccak256(inputs[index]) };
            index += 1;
        }
        return;
    }
    let mut at = 0;
    while at < count {
        let end = if count - at < CHUNK { count } else { at + CHUNK };
        hash_chunk::<PADDED>(&inputs[at..end], &mut out[at..end]);
        at = end;
    }
}

pub fn keccak256_many(inputs: &[&[u8]], out: &mut [[u8; 32]]) {
    hash_all::<false>(inputs, out);
}

pub fn keccak256_many_padded(inputs: &[&[u8]], out: &mut [[u8; 32]]) {
    hash_all::<true>(inputs, out);
}

pub fn pad(message: &mut [u8], length: usize) -> usize {
    let end = (length / RATE + 1) * RATE;
    message[length..end].fill(0);
    message[length] = DOMAIN_BYTE;
    message[end - 1] |= 0x80;
    end
}
