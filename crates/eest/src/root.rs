use std::cmp::Ordering;
use u256::U256;

use evm::{Log, B256};
use trie::{HashBuilder, EMPTY_ROOT};

use crate::state::{MemoryState, StateAccount};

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

fn sort_leaves(leaves: &mut Vec<([u8; 32], Vec<u8>)>) {
    leaves.as_mut_slice().sort_unstable_by(|left, right| compare_keys(&left.0, &right.0));
}

fn root_of(leaves: &mut Vec<([u8; 32], Vec<u8>)>) -> B256 {
    if leaves.len() == 0 {
        return EMPTY_ROOT;
    }
    sort_leaves(leaves);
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

pub fn storage_root(slots: &[(U256, U256)]) -> B256 {
    let mut leaves: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(slots.len());
    let mut index: usize = 0;
    while index < slots.len() {
        if !slots[index].1.is_zero() {
            let key = keccak::keccak256_32(&slots[index].0.to_be_bytes());
            let mut value: Vec<u8> = Vec::with_capacity(33);
            let bytes = slots[index].1.to_be_bytes();
            rlp::encode_be_trimmed(&mut value, bytes.as_slice());
            leaves.push((key, value));
        }
        index += 1;
    }
    root_of(&mut leaves)
}

fn account_leaf(account: &StateAccount) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(112);
    let marker = rlp::begin_list(&mut out);
    rlp::encode_u64(&mut out, account.info.nonce);
    let balance = account.info.balance.to_be_bytes();
    rlp::encode_be_trimmed(&mut out, balance.as_slice());
    let storage = storage_root(account.slots.as_slice());
    rlp::encode_bytes(&mut out, storage.as_slice());
    rlp::encode_bytes(&mut out, account.info.code_hash.as_slice());
    rlp::end_list(&mut out, marker);
    out
}

pub fn state_root(state: &MemoryState) -> B256 {
    let mut leaves: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(state.accounts.len());
    let mut index: usize = 0;
    while index < state.accounts.len() {
        let account = &state.accounts[index];
        if account.live {
            leaves.push((keccak::keccak256_20(&account.address), account_leaf(account)));
        }
        index += 1;
    }
    root_of(&mut leaves)
}

pub fn logs_hash(logs: &[Log]) -> B256 {
    let mut out: Vec<u8> = Vec::new();
    let outer = rlp::begin_list(&mut out);
    let mut index: usize = 0;
    while index < logs.len() {
        let log = &logs[index];
        let entry = rlp::begin_list(&mut out);
        rlp::encode_bytes(&mut out, log.address.as_slice());
        let topics = rlp::begin_list(&mut out);
        let mut at: usize = 0;
        while at < log.topic_count {
            rlp::encode_bytes(&mut out, log.topics[at].as_slice());
            at += 1;
        }
        rlp::end_list(&mut out, topics);
        rlp::encode_bytes(&mut out, log.data.as_slice());
        rlp::end_list(&mut out, entry);
        index += 1;
    }
    rlp::end_list(&mut out, outer);
    keccak::keccak256(out.as_slice())
}
