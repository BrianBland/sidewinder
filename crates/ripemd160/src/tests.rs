use crate::vectors::{ABC_DIGEST, CASES, MESSAGE, TEN_THOUSAND_A_DIGEST, PRECOMPILE_CASES};
use crate::{compress, ripemd160, ripemd160_precompile_output, INITIAL_STATE};

#[test]
fn digest_matches_hashlib_for_every_prefix_length() {
    let message = MESSAGE.as_slice();
    let mut index: usize = 0;
    while index < CASES.len() {
        let (length, expected) = CASES[index];
        assert!(ripemd160(&message[0..length]) == expected);
        index += 1;
    }
}

#[test]
fn precompile_output_is_left_padded_digest() {
    let message = MESSAGE.as_slice();
    let mut index: usize = 0;
    while index < PRECOMPILE_CASES.len() {
        let (length, expected) = PRECOMPILE_CASES[index];
        assert!(ripemd160_precompile_output(&message[0..length]) == expected);
        index += 1;
    }
}

#[test]
fn single_padded_block_compression_matches_hashlib() {
    let mut block = [0u8; 64];
    block[0] = 0x61;
    block[1] = 0x62;
    block[2] = 0x63;
    block[3] = 0x80;
    block[56] = 24;
    let mut state = INITIAL_STATE;
    compress(&mut state, &block);
    let mut index: usize = 0;
    while index < 5 {
        let word = state[index].to_le_bytes();
        assert!(word[0] == ABC_DIGEST[index * 4]);
        assert!(word[1] == ABC_DIGEST[index * 4 + 1]);
        assert!(word[2] == ABC_DIGEST[index * 4 + 2]);
        assert!(word[3] == ABC_DIGEST[index * 4 + 3]);
        index += 1;
    }
}

#[test]
fn ten_thousand_letter_a_matches_hashlib() {
    let input = [0x61u8; 10000];
    assert!(ripemd160(input.as_slice()) == TEN_THOUSAND_A_DIGEST);
}
