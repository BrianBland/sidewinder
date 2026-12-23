use crate::vectors::{BLOCK_128, BLOCK_256, CTR_128, CTR_256};
use crate::{Aes128, Aes128Ctr, Aes256, Aes256Ctr};

fn same(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for index in 0..left.len() {
        difference |= left[index] ^ right[index];
    }
    difference == 0
}

fn copy_of(data: &[u8]) -> Vec<u8> {
    let mut copy = Vec::new();
    for index in 0..data.len() {
        copy.push(data[index]);
    }
    copy
}

#[test]
fn aes128_blocks_match_openssl() {
    for case in BLOCK_128 {
        let mut block = case.1;
        Aes128::new(&case.0).encrypt_block(&mut block);
        assert!(same(&block, &case.2));
    }
}

#[test]
fn aes256_blocks_match_openssl() {
    for case in BLOCK_256 {
        let mut block = case.1;
        Aes256::new(&case.0).encrypt_block(&mut block);
        assert!(same(&block, &case.2));
    }
}

#[test]
fn four_block_batches_match_single_block_vectors() {
    let mut start = 0;
    while start + 4 <= BLOCK_128.len() {
        let key = BLOCK_128[start].0;
        let cipher = Aes128::new(&key);
        let mut batch = [0u8; 64];
        for block in 0..4 {
            for index in 0..16 {
                batch[16 * block + index] = BLOCK_128[start + block].1[index];
            }
        }
        cipher.encrypt_four_blocks(&mut batch);
        for block in 0..4 {
            let mut alone = BLOCK_128[start + block].1;
            cipher.encrypt_block(&mut alone);
            assert!(same(&batch[16 * block..16 * block + 16], &alone));
        }
        assert!(same(&batch[0..16], &BLOCK_128[start].2));
        start += 4;
    }
    let key = BLOCK_256[0].0;
    let cipher = Aes256::new(&key);
    let mut batch = [0u8; 64];
    for index in 0..16 {
        batch[48 + index] = BLOCK_256[0].1[index];
    }
    cipher.encrypt_four_blocks(&mut batch);
    assert!(same(&batch[48..64], &BLOCK_256[0].2));
}

#[test]
fn aes128_counter_mode_matches_openssl() {
    for case in CTR_128 {
        let mut data = copy_of(case.2);
        let mut stream = Aes128Ctr::new(&case.0, &case.1);
        stream.apply_keystream(&mut data);
        assert!(same(&data, case.3));
    }
}

#[test]
fn aes256_counter_mode_matches_openssl() {
    for case in CTR_256 {
        let mut data = copy_of(case.2);
        let mut stream = Aes256Ctr::new(&case.0, &case.1);
        stream.apply_keystream(&mut data);
        assert!(same(&data, case.3));
    }
}

#[test]
fn counter_mode_streams_across_uneven_calls() {
    let steps = [1usize, 2, 3, 5, 7, 11, 13, 16, 17, 31, 64, 65];
    for case in CTR_128 {
        let mut data = copy_of(case.2);
        let mut stream = Aes128Ctr::new(&case.0, &case.1);
        let length = data.len();
        let mut at = 0;
        let mut turn = 0;
        while at < length {
            let mut step = steps[turn % steps.len()];
            if step > length - at {
                step = length - at;
            }
            stream.apply_keystream(&mut data[at..at + step]);
            at += step;
            turn += 1;
        }
        assert!(same(&data, case.3));
    }
    for case in CTR_256 {
        let mut data = copy_of(case.2);
        let mut stream = Aes256Ctr::new(&case.0, &case.1);
        let length = data.len();
        let mut at = 0;
        while at < length {
            let mut step = 37;
            if step > length - at {
                step = length - at;
            }
            stream.apply_keystream(&mut data[at..at + step]);
            at += step;
        }
        assert!(same(&data, case.3));
    }
}

fn counter_after(iv: &[u8; 16], blocks: u64) -> [u8; 16] {
    let mut counter = *iv;
    let mut carry = blocks;
    let mut index = 16;
    while index > 0 && carry > 0 {
        index -= 1;
        let sum = counter[index] as u64 + (carry & 0xff);
        counter[index] = (sum & 0xff) as u8;
        carry = (carry >> 8) + (sum >> 8);
    }
    counter
}

fn check_long_stream(iv: &[u8; 16], length: usize, first: usize) {
    let key = BLOCK_256[0].0;
    let cipher = Aes256::new(&key);
    let mut data = Vec::new();
    for index in 0..length {
        data.push((index % 251) as u8);
    }
    let mut stream = Aes256Ctr::new(&key, iv);
    stream.apply_keystream(&mut data[..first]);
    stream.apply_keystream(&mut data[first..]);
    let mut expected = Vec::new();
    let mut block = 0u64;
    while expected.len() < length {
        let mut pad = counter_after(iv, block);
        cipher.encrypt_block(&mut pad);
        for offset in 0..16 {
            let index = expected.len();
            if index < length {
                expected.push((index % 251) as u8 ^ pad[offset]);
            }
        }
        block += 1;
    }
    assert!(same(&data, &expected));
}

#[test]
fn long_streams_equal_one_encrypted_counter_per_block() {
    let plain = [7u8; 16];
    let mut half = [0xffu8; 16];
    half[7] = 3;
    half[15] = 0xf1;
    let mut full = [0xffu8; 16];
    full[15] = 0xe9;
    for length in [16usize, 128, 255, 256, 400, 640, 1000] {
        for first in [0usize, 5, 16] {
            check_long_stream(&plain, length, first);
            check_long_stream(&half, length, first);
            check_long_stream(&full, length, first);
        }
    }
}
