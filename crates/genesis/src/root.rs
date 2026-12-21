use std::cmp::Ordering;
use trie::{HashBuilder, EMPTY_ROOT};

use crate::Account;

fn compare_keys(left: &[u8; 32], right: &[u8; 32]) -> Ordering {
    let mut index: usize = 0;
    while index < 32 {
        if left[index] < right[index] {
            return Ordering::Less;
        }
        if left[index] > right[index] {
            return Ordering::Greater;
        }
        index += 1;
    }
    Ordering::Equal
}

fn root_of(leaves: &mut Vec<([u8; 32], Vec<u8>)>) -> [u8; 32] {
    if leaves.len() == 0 {
        return EMPTY_ROOT;
    }
    leaves.as_mut_slice().sort_unstable_by(|left, right| compare_keys(&left.0, &right.0));
    let mut builder = HashBuilder::new();
    let mut index: usize = 0;
    while index < leaves.len() {
        if builder.add_leaf(leaves[index].0.as_slice(), leaves[index].1.as_slice()).is_err() {
            return [0u8; 32];
        }
        index += 1;
    }
    builder.root()
}

fn is_zero(word: &[u8; 32]) -> bool {
    let mut index: usize = 0;
    while index < 32 {
        if word[index] != 0 {
            return false;
        }
        index += 1;
    }
    true
}

pub fn storage_root(slots: &[([u8; 32], [u8; 32])]) -> [u8; 32] {
    let mut leaves: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(slots.len());
    let mut index: usize = 0;
    while index < slots.len() {
        if !is_zero(&slots[index].1) {
            let mut value: Vec<u8> = Vec::with_capacity(33);
            rlp::encode_be_trimmed(&mut value, slots[index].1.as_slice());
            leaves.push((keccak::keccak256(slots[index].0.as_slice()), value));
        }
        index += 1;
    }
    root_of(&mut leaves)
}

pub fn state_root(accounts: &[Account]) -> [u8; 32] {
    let mut leaves: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(accounts.len());
    let mut index: usize = 0;
    while index < accounts.len() {
        let account = &accounts[index];
        let mut out: Vec<u8> = Vec::with_capacity(112);
        let marker = rlp::begin_list(&mut out);
        rlp::encode_u64(&mut out, account.nonce);
        let balance = account.balance.to_be_bytes();
        rlp::encode_be_trimmed(&mut out, balance.as_slice());
        let storage = storage_root(account.storage.as_slice());
        rlp::encode_bytes(&mut out, storage.as_slice());
        let code_hash = keccak::keccak256(account.code.as_slice());
        rlp::encode_bytes(&mut out, code_hash.as_slice());
        rlp::end_list(&mut out, marker);
        leaves.push((keccak::keccak256(account.address.as_slice()), out));
        index += 1;
    }
    root_of(&mut leaves)
}
