use std::collections::BTreeMap;
use std::collections::BTreeSet;

use evm::AccountDiff;
use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::StateDiff;
use evm::B256;
use u256::U256;

use crate::cumulative::ChangeSink;
use crate::cumulative::Cumulative;
use crate::cumulative::Dropped;

type Slots = BTreeMap<[u8; 32], U256>;
type Model = BTreeMap<Address, (u64, u64, Slots)>;

struct Collected {
    accounts: Model,
    slots_before_account: bool,
}

fn bucket_of(key: &B256, depth: usize) -> usize {
    let mut bucket: usize = 0;
    let mut position: usize = 0;
    while position < depth {
        let byte = key[position / 2];
        bucket = bucket * 16 + if position % 2 == 0 { byte >> 4 } else { byte & 15 } as usize;
        position += 1;
    }
    bucket
}

impl ChangeSink for Collected {
    fn bucket(&self, account_key: &B256, depth: usize) -> usize {
        bucket_of(account_key, depth)
    }

    fn account(&mut self, address: &Address, info: &AccountInfo) {
        self.accounts.insert(*address, (info.nonce, info.balance.low_u64(), Slots::new()));
    }

    fn slot(&mut self, address: &Address, slot: &U256, value: &U256) {
        match self.accounts.get_mut(address) {
            Some((_, _, slots)) => {
                slots.insert(slot.to_be_bytes(), *value);
            }
            None => self.slots_before_account = true,
        }
    }

    fn code(&mut self, _hash: &B256, _code: &Bytecode) {}
}

struct Draw {
    state: u64,
}

impl Draw {
    fn next(&mut self, bound: u64) -> u64 {
        self.state = self.state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        let mixed = (self.state ^ (self.state >> 31)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (mixed ^ (mixed >> 32)) % bound
    }
}

fn address_of(index: u64) -> Address {
    let digest = keccak::keccak256(&index.to_be_bytes());
    let mut address = [0u8; 20];
    address.copy_from_slice(&digest[0..20]);
    address
}

fn random_delta(draw: &mut Draw, accounts: u64) -> StateDiff {
    let mut chosen: BTreeSet<u64> = BTreeSet::new();
    let wanted = 1 + draw.next(5);
    while (chosen.len() as u64) < wanted {
        chosen.insert(draw.next(accounts));
    }
    let mut diffs: Vec<AccountDiff> = Vec::new();
    for index in chosen.iter() {
        let mut slots: BTreeMap<u64, u64> = BTreeMap::new();
        for _ in 0..draw.next(4) {
            slots.insert(draw.next(6), draw.next(1000));
        }
        diffs.push(AccountDiff {
            address: address_of(*index),
            info: AccountInfo { nonce: draw.next(100), balance: U256::from_u64(draw.next(1 << 40)), code_hash: evm::KECCAK_EMPTY },
            storage: slots.iter().map(|(slot, value)| (U256::from_u64(*slot), U256::from_u64(*value))).collect(),
            storage_wiped: false,
        });
    }
    StateDiff { accounts: diffs, destroyed: Vec::new(), code: Vec::new() }
}

fn merge(model: &mut Model, delta: &StateDiff) -> BTreeSet<Address> {
    let mut touched: BTreeSet<Address> = BTreeSet::new();
    for account in delta.accounts.iter() {
        let entry = model.entry(account.address).or_insert((0, 0, Slots::new()));
        entry.0 = account.info.nonce;
        entry.1 = account.info.balance.low_u64();
        for (slot, value) in account.storage.iter() {
            entry.2.insert(slot.to_be_bytes(), *value);
        }
        touched.insert(account.address);
    }
    touched
}

fn neighbourhood(model: &Model, touched: &BTreeSet<Address>, depth: usize) -> Model {
    let buckets: BTreeSet<usize> = touched.iter().map(|address| bucket_of(&keccak::keccak256(address), depth)).collect();
    model.iter().filter(|(address, _)| buckets.contains(&bucket_of(&keccak::keccak256(*address), depth))).map(|(address, entry)| (*address, entry.clone())).collect()
}

fn overlay_of(state: &Cumulative) -> Model {
    state
        .writes()
        .iter()
        .map(|write| {
            let slots = write.storage.iter().map(|(slot, value)| (slot.to_be_bytes(), *value)).collect();
            (write.address, (write.nonce.unwrap(), write.balance.unwrap().low_u64(), slots))
        })
        .collect()
}

fn diff_of(state: &Cumulative) -> Model {
    let mut model = Model::new();
    let whole = state.diff();
    let _ = merge(&mut model, whole);
    assert!(model.len() == whole.accounts.len());
    model
}

fn collected() -> Collected {
    Collected { accounts: Model::new(), slots_before_account: false }
}

#[test]
fn a_reseal_carries_every_earlier_write_of_the_buckets_it_touches() {
    let mut draw = Draw { state: 7 };
    let mut crowded: usize = 0;
    let mut dropped_accounts: usize = 0;
    let mut dropped_slots: usize = 0;
    for round in 0..60u64 {
        let mut model = Model::new();
        let first = random_delta(&mut draw, 90);
        let _ = merge(&mut model, &first);
        let mut state = Cumulative::new(first);
        for step in 0..25u64 {
            let depth = if (round + step) % 9 == 8 { 2 } else { 1 };
            let before = model.clone();
            let delta = random_delta(&mut draw, 90);
            let touched = merge(&mut model, &delta);
            assert!(state.absorb(delta));
            let expected = neighbourhood(&model, &touched, depth);
            let mut sink = collected();
            state.write_recent(depth, &mut sink);
            assert!(!sink.slots_before_account);
            assert!(sink.accounts == expected);
            if expected.len() > touched.len() {
                crowded += 1;
            }
            if draw.next(3) == 0 {
                let mut sink = collected();
                let dropped = state.undo_recent(depth, &mut sink);
                assert!(sink.accounts == neighbourhood(&before, &touched, depth));
                let mut lost: BTreeSet<(Address, Option<[u8; 32]>)> = BTreeSet::new();
                for (address, (_, _, slots)) in model.iter() {
                    let kept = before.get(address);
                    if kept.is_none() {
                        lost.insert((*address, None));
                        dropped_accounts += 1;
                    }
                    for slot in slots.keys() {
                        if kept.map(|(_, _, kept)| kept.contains_key(slot)) != Some(true) {
                            lost.insert((*address, Some(*slot)));
                            dropped_slots += 1;
                        }
                    }
                }
                let reported: BTreeSet<(Address, Option<[u8; 32]>)> = dropped
                    .iter()
                    .map(|entry| match entry {
                        Dropped::Account(address) => (*address, None),
                        Dropped::Slot(address, slot) => (*address, Some(slot.to_be_bytes())),
                    })
                    .collect();
                assert!(reported == lost);
                model = before;
            }
            assert!(diff_of(&state) == model);
            assert!(overlay_of(&state) == model);
        }
    }
    assert!(crowded > 1000 && dropped_accounts > 100 && dropped_slots > 300);
}
