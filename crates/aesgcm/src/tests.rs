use crate::vectors::{DISCV5_CASES, NIST_CASES, SHAPE_CASES};
use crate::{open, open_in_place, seal, seal_in_place, Aes128Gcm};

type Case = ([u8; 16], [u8; 12], &'static [u8], &'static [u8], &'static [u8], [u8; 16]);

fn same(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

fn seal_matches(cases: &[Case]) {
    let mut index: usize = 0;
    while index < cases.len() {
        let (key, nonce, plaintext, aad, ciphertext, tag) = cases[index];
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(plaintext);
        let produced = seal_in_place(&key, &nonce, aad, data.as_mut_slice()).unwrap();
        assert!(same(data.as_slice(), ciphertext));
        assert!(produced == tag);
        let mut appended: Vec<u8> = Vec::new();
        appended.push(0xa5);
        assert!(seal(&key, &nonce, aad, plaintext, &mut appended));
        assert!(appended.len() == 1 + ciphertext.len() + 16);
        assert!(appended[0] == 0xa5);
        assert!(same(&appended.as_slice()[1..1 + ciphertext.len()], ciphertext));
        assert!(same(&appended.as_slice()[1 + ciphertext.len()..], tag.as_slice()));
        index += 1;
    }
}

fn open_matches(cases: &[Case]) {
    let mut index: usize = 0;
    while index < cases.len() {
        let (key, nonce, plaintext, aad, ciphertext, tag) = cases[index];
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(ciphertext);
        assert!(open_in_place(&key, &nonce, aad, data.as_mut_slice(), &tag).is_ok());
        assert!(same(data.as_slice(), plaintext));
        let mut sealed: Vec<u8> = Vec::new();
        sealed.extend_from_slice(ciphertext);
        sealed.extend_from_slice(tag.as_slice());
        let mut opened: Vec<u8> = Vec::new();
        assert!(open(&key, &nonce, aad, sealed.as_slice(), &mut opened).is_ok());
        assert!(same(opened.as_slice(), plaintext));
        index += 1;
    }
}

#[test]
fn seal_matches_nist_cavs() {
    seal_matches(NIST_CASES);
}

#[test]
fn open_matches_nist_cavs() {
    open_matches(NIST_CASES);
}

#[test]
fn seal_and_open_match_discv5_spec_vector() {
    seal_matches(DISCV5_CASES);
    open_matches(DISCV5_CASES);
}

#[test]
fn seal_matches_reference_across_block_boundaries() {
    seal_matches(SHAPE_CASES);
}

#[test]
fn open_matches_reference_across_block_boundaries() {
    open_matches(SHAPE_CASES);
}

#[test]
fn open_rejects_every_single_bit_corruption_and_leaves_data_untouched() {
    let picks: [usize; 4] = [0, 20, 40, 74];
    let mut pick: usize = 0;
    while pick < picks.len() {
        let (key, nonce, _, aad, ciphertext, tag) = NIST_CASES[picks[pick]];
        let cipher = Aes128Gcm::new(&key);
        let mut bit: usize = 0;
        while bit < 128 {
            let mut bad_tag = tag;
            bad_tag[bit / 8] ^= 1u8 << (bit % 8);
            let mut data: Vec<u8> = Vec::new();
            data.extend_from_slice(ciphertext);
            assert!(cipher.open_in_place(&nonce, aad, data.as_mut_slice(), &bad_tag).is_err());
            assert!(same(data.as_slice(), ciphertext));
            bit += 1;
        }
        bit = 0;
        while bit < 8 * ciphertext.len() {
            let mut data: Vec<u8> = Vec::new();
            data.extend_from_slice(ciphertext);
            data[bit / 8] ^= 1u8 << (bit % 8);
            assert!(cipher.open_in_place(&nonce, aad, data.as_mut_slice(), &tag).is_err());
            bit += 1;
        }
        bit = 0;
        while bit < 8 * aad.len() {
            let mut bad_aad: Vec<u8> = Vec::new();
            bad_aad.extend_from_slice(aad);
            bad_aad[bit / 8] ^= 1u8 << (bit % 8);
            let mut data: Vec<u8> = Vec::new();
            data.extend_from_slice(ciphertext);
            assert!(cipher.open_in_place(&nonce, bad_aad.as_slice(), data.as_mut_slice(), &tag).is_err());
            bit += 1;
        }
        bit = 0;
        while bit < 96 {
            let mut bad_nonce = nonce;
            bad_nonce[bit / 8] ^= 1u8 << (bit % 8);
            let mut data: Vec<u8> = Vec::new();
            data.extend_from_slice(ciphertext);
            assert!(cipher.open_in_place(&bad_nonce, aad, data.as_mut_slice(), &tag).is_err());
            bit += 1;
        }
        pick += 1;
    }
}

#[test]
fn open_rejects_truncated_sealed_input() {
    let (key, nonce, _, aad, ciphertext, tag) = NIST_CASES[30];
    let mut sealed: Vec<u8> = Vec::new();
    sealed.extend_from_slice(ciphertext);
    sealed.extend_from_slice(tag.as_slice());
    let mut length: usize = 0;
    while length < sealed.len() {
        let mut opened: Vec<u8> = Vec::new();
        assert!(open(&key, &nonce, aad, &sealed.as_slice()[0..length], &mut opened).is_err());
        assert!(opened.len() == 0);
        length += 1;
    }
}

#[test]
fn moving_bytes_between_aad_and_ciphertext_changes_the_tag() {
    let (key, nonce, _, aad, ciphertext, tag) = NIST_CASES[40];
    assert!(aad.len() >= 16 && ciphertext.len() >= 1);
    let mut joined_aad: Vec<u8> = Vec::new();
    joined_aad.extend_from_slice(aad);
    joined_aad.push(ciphertext[0]);
    let mut data: Vec<u8> = Vec::new();
    data.extend_from_slice(&ciphertext[1..]);
    assert!(open_in_place(&key, &nonce, joined_aad.as_slice(), data.as_mut_slice(), &tag).is_err());
}
