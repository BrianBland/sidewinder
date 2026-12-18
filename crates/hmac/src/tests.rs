use crate::vectors::{
    CASES, HKDF_CASES, HKDF_LONG_INFO_BYTES, HKDF_LONG_KEY_BYTES, HKDF_LONG_OUTPUT_BYTES, HKDF_LONG_OUTPUT_SHA256,
    HKDF_LONG_OUTPUT_TAIL, HKDF_LONG_SALT_BYTES, HKDF_OUTPUT_BYTES, INFO_MATERIAL, KEY_MATERIAL, MESSAGE_MATERIAL,
};
use crate::{hkdf, hkdf_expand, hkdf_extract, hmac_sha256, HmacSha256, HmacSha256Key, HKDF_MAX_OUTPUT_BYTES};

#[test]
fn one_shot_matches_python_hmac() {
    let keys = KEY_MATERIAL.as_slice();
    let messages = MESSAGE_MATERIAL.as_slice();
    let mut index: usize = 0;
    while index < CASES.len() {
        let (key_length, message_length, expected) = CASES[index];
        assert!(hmac_sha256(&keys[0..key_length], &messages[0..message_length]) == expected);
        index += 1;
    }
}

#[test]
fn incremental_matches_python_hmac_for_every_chunking() {
    let keys = KEY_MATERIAL.as_slice();
    let messages = MESSAGE_MATERIAL.as_slice();
    let chunk_sizes: [usize; 6] = [1, 5, 32, 63, 64, 65];
    let mut index: usize = 0;
    while index < CASES.len() {
        let (key_length, message_length, expected) = CASES[index];
        let mut choice: usize = 0;
        while choice < chunk_sizes.len() {
            let mut running = HmacSha256::new(&keys[0..key_length]);
            let mut position: usize = 0;
            while position < message_length {
                let mut end = position + chunk_sizes[choice];
                if end > message_length {
                    end = message_length;
                }
                running.update(&messages[position..end]);
                position = end;
            }
            assert!(running.finalize() == expected);
            choice += 1;
        }
        index += 1;
    }
}

#[test]
fn prepared_key_is_reusable_across_messages() {
    let keys = KEY_MATERIAL.as_slice();
    let messages = MESSAGE_MATERIAL.as_slice();
    let mut index: usize = 0;
    while index < CASES.len() {
        let (key_length, _, _) = CASES[index];
        let prepared = HmacSha256Key::new(&keys[0..key_length]);
        let mut other: usize = 0;
        while other < CASES.len() {
            let (other_key_length, message_length, expected) = CASES[other];
            if other_key_length == key_length {
                assert!(prepared.mac(&messages[0..message_length]) == expected);
            }
            other += 1;
        }
        index += 21;
    }
}

#[test]
fn hkdf_matches_reference_for_every_output_length() {
    let salts = KEY_MATERIAL.as_slice();
    let keys = MESSAGE_MATERIAL.as_slice();
    let infos = INFO_MATERIAL.as_slice();
    let mut index: usize = 0;
    while index < HKDF_CASES.len() {
        let (salt_length, key_length, info_length, expected_key, expected_output) = HKDF_CASES[index];
        let pseudorandom_key = hkdf_extract(&salts[0..salt_length], &keys[0..key_length]);
        assert!(pseudorandom_key == expected_key);

        let mut length: usize = 0;
        while length <= HKDF_OUTPUT_BYTES {
            let mut expanded = [0xa5u8; 100];
            let mut combined = [0xa5u8; 100];
            assert!(hkdf_expand(pseudorandom_key.as_slice(), &infos[0..info_length], &mut expanded[0..length]));
            assert!(hkdf(
                &salts[0..salt_length],
                &keys[0..key_length],
                &infos[0..info_length],
                &mut combined[0..length]
            ));
            let mut byte: usize = 0;
            while byte < 100 {
                let wanted = if byte < length { expected_output[byte] } else { 0xa5 };
                assert!(expanded[byte] == wanted);
                assert!(combined[byte] == wanted);
                byte += 1;
            }
            length += 1;
        }
        index += 1;
    }
}

#[test]
fn hkdf_maximum_output_matches_reference_and_longer_is_refused() {
    let salts = KEY_MATERIAL.as_slice();
    let keys = MESSAGE_MATERIAL.as_slice();
    let infos = INFO_MATERIAL.as_slice();
    assert!(HKDF_LONG_OUTPUT_BYTES == HKDF_MAX_OUTPUT_BYTES);

    let mut output = [0u8; 8161];
    assert!(hkdf(
        &salts[0..HKDF_LONG_SALT_BYTES],
        &keys[0..HKDF_LONG_KEY_BYTES],
        &infos[0..HKDF_LONG_INFO_BYTES],
        &mut output[0..HKDF_LONG_OUTPUT_BYTES]
    ));
    assert!(output[8160] == 0);
    assert!(sha256::sha256(&output[0..HKDF_LONG_OUTPUT_BYTES]) == HKDF_LONG_OUTPUT_SHA256);
    let mut byte: usize = 0;
    while byte < 32 {
        assert!(output[HKDF_LONG_OUTPUT_BYTES - 32 + byte] == HKDF_LONG_OUTPUT_TAIL[byte]);
        byte += 1;
    }

    let mut refused = [0x5au8; 8161];
    let pseudorandom_key = hkdf_extract(&salts[0..HKDF_LONG_SALT_BYTES], &keys[0..HKDF_LONG_KEY_BYTES]);
    assert!(!hkdf_expand(pseudorandom_key.as_slice(), &infos[0..HKDF_LONG_INFO_BYTES], &mut refused[0..8161]));
    assert!(!hkdf(
        &salts[0..HKDF_LONG_SALT_BYTES],
        &keys[0..HKDF_LONG_KEY_BYTES],
        &infos[0..HKDF_LONG_INFO_BYTES],
        &mut refused[0..8161]
    ));
    byte = 0;
    while byte < 8161 {
        assert!(refused[byte] == 0x5a);
        byte += 1;
    }
}
