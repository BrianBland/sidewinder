use std::collections::BTreeMap;

use evm::{Log, B256};
use trie::HashBuilder;

use crate::state::{MemoryState, StateAccount};

fn root_of(leaves: BTreeMap<B256, Vec<u8>>) -> B256 {
    let mut builder = HashBuilder::new();
    for (key, value) in &leaves {
        assert!(builder.add_leaf(key, value).is_ok(), "the keys of a map come in order");
    }
    builder.root()
}

fn storage_root(account: &StateAccount) -> B256 {
    let full = account.slots.iter().filter(|(_, value)| !value.is_zero());
    root_of(
        full.map(|(slot, value)| {
            let mut leaf = Vec::new();
            rlp::encode_be_trimmed(&mut leaf, &value.to_be_bytes());
            (keccak::keccak256(&u256::U256(*slot).to_be_bytes()), leaf)
        })
        .collect(),
    )
}

fn account_leaf(account: &StateAccount) -> Vec<u8> {
    let mut out = Vec::new();
    let marker = rlp::begin_list(&mut out);
    rlp::encode_u64(&mut out, account.info.nonce);
    rlp::encode_be_trimmed(&mut out, &account.info.balance.to_be_bytes());
    rlp::encode_bytes(&mut out, &storage_root(account));
    rlp::encode_bytes(&mut out, &account.info.code_hash);
    rlp::end_list(&mut out, marker);
    out
}

pub fn state_root(state: &MemoryState) -> B256 {
    root_of(state.accounts.iter().map(|(address, account)| (keccak::keccak256(address), account_leaf(account))).collect())
}

pub fn logs_hash(logs: &[Log]) -> B256 {
    let mut out = Vec::new();
    let outer = rlp::begin_list(&mut out);
    for log in logs {
        let entry = rlp::begin_list(&mut out);
        rlp::encode_bytes(&mut out, &log.address);
        let topics = rlp::begin_list(&mut out);
        for topic in &log.topics[..log.topic_count] {
            rlp::encode_bytes(&mut out, topic);
        }
        rlp::end_list(&mut out, topics);
        rlp::encode_bytes(&mut out, &log.data);
        rlp::end_list(&mut out, entry);
    }
    rlp::end_list(&mut out, outer);
    keccak::keccak256(&out)
}
