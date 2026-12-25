use chainspec::ChainConfig;
use evm::{intrinsic_gas, Address, BlockEnv, Env, InMemoryDb, Journal, Spec, TxEnv};
use u256::U256;

use crate::vectors::{TxVector, BLOCKS, CHAIN_ID, PRESTATE, TXS, TX_GAS_LIMIT};
use crate::{sigs, BaseNatives, NativeHost, NativeRequest, NativeStatus};

const MODE_CALL: u8 = 0;
const MODE_STATIC: u8 = 1;

fn nibble(byte: u8) -> u8 {
    if byte >= b'a' {
        byte - b'a' + 10
    } else {
        byte - b'0'
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() / 2);
    let mut index: usize = 0;
    while index + 1 < bytes.len() {
        out.push((nibble(bytes[index]) << 4) | nibble(bytes[index + 1]));
        index += 2;
    }
    out
}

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

fn prestate_db() -> InMemoryDb {
    let mut db = InMemoryDb::new();
    let mut index: usize = 0;
    while index < PRESTATE.len() {
        let account = &PRESTATE[index];
        db.set_account(&account.address, U256::ZERO, 0);
        if account.code.len() != 0 {
            db.set_code(&account.address, account.code);
        }
        let mut slot: usize = 0;
        while slot < account.storage.len() {
            let entry = &account.storage[slot];
            db.set_storage(&account.address, U256::from_be_bytes(&entry.0), U256::from_be_bytes(&entry.1));
            slot += 1;
        }
        index += 1;
    }
    db
}

fn env_for(block: usize, origin: &Address) -> Env {
    let entry = &BLOCKS[block];
    Env {
        chain_id: CHAIN_ID,
        block: BlockEnv {
            number: entry.0,
            coinbase: entry.2,
            timestamp: entry.1,
            gas_limit: 40_000_000,
            basefee: U256::ZERO,
            prevrandao: [0u8; 32],
            blob_basefee: U256::ZERO,
            slot_number: 0,
        },
        tx: TxEnv { origin: *origin, gas_price: U256::ZERO, blob_hashes: Vec::new() },
    }
}

fn settled_gas(standard: u64, floor: u64, native_gas: u64, refund_counter: i64) -> u64 {
    let mut used = standard + native_gas;
    let mut refund: u64 = 0;
    if refund_counter > 0 {
        refund = refund_counter as u64;
    }
    if refund > used / 5 {
        refund = used / 5;
    }
    used -= refund;
    if used < floor {
        used = floor;
    }
    used
}

struct Observed {
    success: bool,
    output: Vec<u8>,
    gas: u64,
    logs: Vec<evm::Log>,
}

fn run_vector(journal: &mut Journal<InMemoryDb>, config: &ChainConfig, spec: &Spec, vector: &TxVector) -> u8 {
    let observed = execute_vector(journal, config, spec, vector);
    problems_of(&observed, vector)
}

fn problems_of(observed: &Observed, vector: &TxVector) -> u8 {
    let mut problems: u8 = 0;
    if observed.success != vector.success {
        problems |= 1;
    }
    let expected_output = unhex(vector.output);
    if !same(observed.output.as_slice(), expected_output.as_slice()) {
        problems |= 2;
    }
    if vector.mode == MODE_CALL && observed.gas != vector.gas_used {
        problems |= 4;
    }
    let logs = &observed.logs;
    if observed.success {
        if logs.len() != vector.logs.len() {
            problems |= 8;
        } else {
            let mut at: usize = 0;
            while at < logs.len() {
                let expected = &vector.logs[at];
                let data = unhex(expected.data);
                if logs[at].address != expected.address || !same(logs[at].data.as_slice(), data.as_slice()) {
                    problems |= 8;
                }
                if logs[at].topic_count != expected.topics.len() {
                    problems |= 8;
                } else {
                    let mut topic: usize = 0;
                    while topic < expected.topics.len() {
                        let wanted = unhex(expected.topics[topic]);
                        if !same(&logs[at].topics[topic], wanted.as_slice()) {
                            problems |= 8;
                        }
                        topic += 1;
                    }
                }
                at += 1;
            }
        }
    }
    problems
}

fn execute_vector(journal: &mut Journal<InMemoryDb>, config: &ChainConfig, spec: &Spec, vector: &TxVector) -> Observed {
    let env = env_for(vector.block, &vector.from);
    let natives = BaseNatives::for_chain(config, env.block.timestamp);
    let input = unhex(vector.input);
    let intrinsic = intrinsic_gas(spec, input.as_slice(), false, 0, 0, 0);
    let checkpoint = journal.checkpoint();
    let _ = journal.warm_address(&vector.from);
    let _ = journal.warm_address(&env.block.coinbase);
    let warm = natives.warm_addresses();
    let mut index: usize = 0;
    while index < warm.len() {
        let _ = journal.warm_address(&warm[index]);
        index += 1;
    }
    let request = if vector.mode == MODE_CALL {
        let _ = journal.warm_address(&vector.to);
        NativeRequest {
            target: vector.to,
            storage_address: vector.to,
            caller: vector.from,
            value: U256::from_u64(vector.value),
            is_static: false,
            gas_limit: TX_GAS_LIMIT - intrinsic.standard,
        }
    } else if vector.mode == MODE_STATIC {
        NativeRequest {
            target: vector.to,
            storage_address: vector.to,
            caller: vector.probe,
            value: U256::ZERO,
            is_static: true,
            gas_limit: TX_GAS_LIMIT / 2,
        }
    } else {
        NativeRequest {
            target: vector.to,
            storage_address: vector.probe,
            caller: vector.from,
            value: U256::ZERO,
            is_static: false,
            gas_limit: TX_GAS_LIMIT / 2,
        }
    };
    let outcome = natives.execute(journal, &env, &request, input.as_slice());
    let success = match outcome.status {
        NativeStatus::Success => true,
        _ => false,
    };
    let native_gas = match outcome.status {
        NativeStatus::OutOfGas => request.gas_limit,
        NativeStatus::Fatal => request.gas_limit,
        _ => outcome.gas_used,
    };
    let gas = settled_gas(intrinsic.standard, intrinsic.floor, native_gas, outcome.gas_refund);
    if !success {
        journal.revert(checkpoint);
    }
    let logs = journal.take_logs();
    journal.end_tx();
    Observed { success, output: outcome.output, gas, logs }
}

fn perturbations(base: U256, predicates: &[evm::Predicate]) -> Vec<U256> {
    let mut candidates: Vec<U256> = vec![
        U256::ZERO,
        U256::ONE,
        U256::MAX,
        base.add(U256::ONE),
        base.sub(U256::ONE),
        base.add(base),
        base.add(U256::from_u64(1_000_000_007)),
        base.shr_bits(1),
        base.add(U256([0, 1, 0, 0])),
    ];
    for predicate in predicates.iter() {
        if predicate.same {
            continue;
        }
        let edge = predicate.operand.sub(predicate.offset);
        candidates.push(edge.sub(U256::ONE));
        candidates.push(edge);
        candidates.push(edge.add(U256::ONE));
        let zero = U256::ZERO.sub(predicate.offset);
        candidates.push(zero);
        candidates.push(zero.add(U256::ONE));
    }
    candidates.retain(|candidate| *candidate != base && predicates.iter().all(|predicate| predicate.holds_for(*candidate)));
    candidates.sort_by(|left, right| left.0.cmp(&right.0));
    candidates.dedup();
    candidates
}

#[test]
fn traced_slot_symbols_reproduce_every_outcome_for_any_base_their_predicates_admit() {
    let config = &chainspec::BASE_MAINNET;
    let spec = Spec::base_current();
    let mut db = prestate_db();
    let mut failures: Vec<(usize, u8)> = Vec::new();
    let mut checked: usize = 0;
    let mut moved: usize = 0;
    let mut index: usize = 0;
    while index < TXS.len() {
        let vector = &TXS[index];
        let mut traced = Journal::new(db);
        traced.set_tracing(true);
        let observed = execute_vector(&mut traced, config, &spec, vector);
        if problems_of(&observed, vector) != 0 {
            failures.push((index, 16));
        }
        let mut symbols: Vec<(evm::Symbol, Vec<evm::Predicate>, U256, bool)> = Vec::new();
        for (at, symbol) in traced.symbols().iter().enumerate() {
            let account = traced.account(symbol.account);
            if symbol.pinned || account.storage_cleared {
                continue;
            }
            let id = (at + 1) as u32;
            let slot = &account.slots[symbol.slot];
            let predicates: Vec<evm::Predicate> = traced.predicates().iter().filter(|p| p.symbol == id).copied().collect();
            symbols.push((*symbol, predicates, slot.present, slot.tag == id));
        }
        let diff = traced.finalize();
        db = traced.into_db();
        for (symbol, predicates, present, symbolic) in symbols.iter() {
            if *symbolic && *present != symbol.value {
                moved += 1;
            }
            for candidate in perturbations(symbol.value, predicates.as_slice()) {
                db.set_storage(&symbol.address, symbol.key, candidate);
                let mut probe = Journal::new(db);
                let seen = execute_vector(&mut probe, config, &spec, vector);
                let account = probe.load_account(&symbol.address);
                let (after, _) = probe.sload(account, symbol.key);
                let expected = if *symbolic { candidate.add(present.sub(symbol.value)) } else { *present };
                let mut problems: u8 = 0;
                if seen.success != observed.success || seen.output != observed.output {
                    problems |= 1;
                }
                if seen.gas != observed.gas {
                    problems |= 2;
                }
                if seen.logs != observed.logs {
                    problems |= 4;
                }
                if after != expected {
                    problems |= 8;
                }
                if problems != 0 {
                    failures.push((index, problems));
                }
                checked += 1;
                db = probe.into_db();
                db.set_storage(&symbol.address, symbol.key, symbol.value);
            }
        }
        db.apply(&diff);
        index += 1;
    }
    assert_eq!(failures, Vec::new());
    assert!(moved > 20, "moved {}", moved);
    assert!(checked > 200, "checked {}", checked);
}

#[test]
fn node_simulation_vectors_match() {
    let config = &chainspec::BASE_MAINNET;
    let spec = Spec::base_current();
    let mut journal = Journal::new(prestate_db());
    let mut failures: Vec<(usize, u8)> = Vec::new();
    let mut index: usize = 0;
    while index < TXS.len() {
        let problems = run_vector(&mut journal, config, &spec, &TXS[index]);
        if problems != 0 {
            failures.push((index, problems));
        }
        index += 1;
    }
    assert_eq!(failures, Vec::new());
}

fn selector_of_signature(signature: &str) -> u32 {
    let hash = keccak::keccak256(signature.as_bytes());
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
}

fn check_signatures(entries: &[(&str, &str, u32)]) -> usize {
    let mut wrong: usize = 0;
    let mut index: usize = 0;
    while index < entries.len() {
        if selector_of_signature(entries[index].1) != entries[index].2 {
            wrong += 1;
        }
        index += 1;
    }
    wrong
}

#[test]
fn generated_selectors_match_keccak_of_signatures() {
    let mut wrong: usize = 0;
    wrong += check_signatures(&sigs::activation::SIGNATURES);
    wrong += check_signatures(&sigs::ib20::SIGNATURES);
    wrong += check_signatures(&sigs::asset::SIGNATURES);
    wrong += check_signatures(&sigs::stablecoin::SIGNATURES);
    wrong += check_signatures(&sigs::factory::SIGNATURES);
    wrong += check_signatures(&sigs::policy::SIGNATURES);
    wrong += check_signatures(&sigs::nonce::SIGNATURES);
    wrong += check_signatures(&sigs::txcontext::SIGNATURES);
    assert_eq!(wrong, 0);
}

fn namespace_root(namespace: &str) -> [u64; 4] {
    let inner = U256::from_be_bytes(&keccak::keccak256(namespace.as_bytes())).sub(U256::ONE);
    let outer = U256::from_be_bytes(&keccak::keccak256(&inner.to_be_bytes()));
    outer.and(U256::from_u64(0xff).not()).0
}

#[test]
fn generated_roots_follow_erc7201() {
    assert_eq!(namespace_root(sigs::ACTIVATION_ROOT_NAMESPACE), sigs::ACTIVATION_ROOT);
    assert_eq!(namespace_root(sigs::POLICY_ROOT_NAMESPACE), sigs::POLICY_ROOT);
    assert_eq!(namespace_root(sigs::NONCE_ROOT_NAMESPACE), sigs::NONCE_ROOT);
    assert_eq!(namespace_root(sigs::B20_ROOT_NAMESPACE), sigs::B20_ROOT);
    assert_eq!(namespace_root(sigs::STABLECOIN_ROOT_NAMESPACE), sigs::STABLECOIN_ROOT);
    assert_eq!(namespace_root(sigs::ASSET_ROOT_NAMESPACE), sigs::ASSET_ROOT);
}

#[test]
fn mainnet_token_address_is_native_but_not_prewarmed() {
    let config = chainspec::chain_config_by_id(8453).unwrap();
    let natives = BaseNatives::for_chain(config, 1797616762);
    let mut token: Address = [0u8; 20];
    token.copy_from_slice(unhex("b2000000000000000000002d0ba3164cc74f58b7").as_slice());
    assert!(evm::NativeSet::contains(&natives, &token));
    assert!(!evm::NativeSet::prewarmed(&natives, &token));
    assert!(evm::NativeSet::prewarmed(&natives, &crate::factory::ADDRESS));
}
