use crate::vectors::{
    ABC_DIGEST, CASES, EMPTY_DIGEST, FIXED_32_CASES, FIXED_64_CASES, MESSAGE, MILLION_A_DIGEST,
};
use crate::{compress, compress_blocks, sha256, sha256_32, sha256_64, state_to_bytes, Sha256, INITIAL_STATE};

fn chunked_digest(data: &[u8], chunk_bytes: usize) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let total = data.len();
    let mut position: usize = 0;
    while position < total {
        let mut end = position + chunk_bytes;
        if end > total {
            end = total;
        }
        hasher.update(&data[position..end]);
        position = end;
    }
    hasher.finalize()
}

#[test]
fn one_shot_matches_hashlib_for_every_prefix_length() {
    let message = MESSAGE.as_slice();
    let mut index: usize = 0;
    while index < CASES.len() {
        let (length, expected) = CASES[index];
        assert!(sha256(&message[0..length]) == expected);
        index += 1;
    }
}

#[test]
fn incremental_matches_hashlib_for_every_chunking() {
    let message = MESSAGE.as_slice();
    let chunk_sizes: [usize; 10] = [1, 2, 3, 7, 31, 55, 63, 64, 65, 129];
    let mut index: usize = 0;
    while index < CASES.len() {
        let (length, expected) = CASES[index];
        let mut choice: usize = 0;
        while choice < chunk_sizes.len() {
            assert!(chunked_digest(&message[0..length], chunk_sizes[choice]) == expected);
            choice += 1;
        }
        index += 1;
    }
}

#[test]
fn incremental_with_empty_updates_matches_hashlib() {
    let message = MESSAGE.as_slice();
    let mut index: usize = 0;
    while index < CASES.len() {
        let (length, expected) = CASES[index];
        let split = length / 3;
        let mut hasher = Sha256::new();
        hasher.update(&message[0..0]);
        hasher.update(&message[0..split]);
        hasher.update(&message[split..split]);
        hasher.update(&message[split..length]);
        hasher.update(&message[length..length]);
        assert!(hasher.finalize() == expected);
        index += 1;
    }
}

#[test]
fn midstate_resume_matches_hashlib() {
    let message = MESSAGE.as_slice();
    let mut index: usize = 0;
    while index < CASES.len() {
        let (length, expected) = CASES[index];
        if length >= 128 {
            let mut state = INITIAL_STATE;
            let consumed = compress_blocks(&mut state, &message[0..128]);
            assert!(consumed == 128);
            let mut hasher = Sha256::from_midstate(state, 2);
            hasher.update(&message[128..length]);
            assert!(hasher.finalize() == expected);
        }
        index += 1;
    }
}

#[test]
fn fixed_32_matches_hashlib() {
    let mut index: usize = 0;
    while index < FIXED_32_CASES.len() {
        let (offset, expected) = FIXED_32_CASES[index];
        let mut input = [0u8; 32];
        let mut byte: usize = 0;
        while byte < 32 {
            input[byte] = MESSAGE[offset + byte];
            byte += 1;
        }
        assert!(sha256_32(&input) == expected);
        index += 1;
    }
}

#[test]
fn fixed_64_matches_hashlib() {
    let mut index: usize = 0;
    while index < FIXED_64_CASES.len() {
        let (offset, expected) = FIXED_64_CASES[index];
        let mut input = [0u8; 64];
        let mut byte: usize = 0;
        while byte < 64 {
            input[byte] = MESSAGE[offset + byte];
            byte += 1;
        }
        assert!(sha256_64(&input) == expected);
        index += 1;
    }
}

#[test]
fn single_padded_block_compression_matches_hashlib() {
    let mut block = [0u8; 64];
    block[0] = 0x80;
    let mut state = INITIAL_STATE;
    compress(&mut state, &block);
    assert!(state_to_bytes(&state) == EMPTY_DIGEST);

    let mut abc_block = [0u8; 64];
    abc_block[0] = 0x61;
    abc_block[1] = 0x62;
    abc_block[2] = 0x63;
    abc_block[3] = 0x80;
    abc_block[63] = 24;
    let mut abc_state = INITIAL_STATE;
    compress(&mut abc_state, &abc_block);
    assert!(state_to_bytes(&abc_state) == ABC_DIGEST);
}

#[test]
fn million_letter_a_matches_hashlib() {
    let chunk = [0x61u8; 1000];
    let mut hasher = Sha256::new();
    let mut round: usize = 0;
    while round < 1000 {
        hasher.update(chunk.as_slice());
        round += 1;
    }
    assert!(hasher.finalize() == MILLION_A_DIGEST);
}

#[test]
fn sixteen_pairs_at_once_give_the_digests_of_one_by_one() {
    let mut blocks = [[0u8; 64]; crate::PAIR_LANES];
    let mut round: usize = 0;
    while round < 64 {
        let mut lane: usize = 0;
        while lane < blocks.len() {
            let mut index: usize = 0;
            while index < 64 {
                blocks[lane][index] = MESSAGE[(round * 131 + lane * 67 + index) % MESSAGE.len()] ^ (round * lane) as u8;
                index += 1;
            }
            lane += 1;
        }
        let digests = crate::sha256_64_many(core::array::from_fn(|lane| &blocks[lane]));
        lane = 0;
        while lane < blocks.len() {
            assert!(digests[lane] == sha256(blocks[lane].as_slice()), "round {} lane {}", round, lane);
            lane += 1;
        }
        round += 1;
    }
}
