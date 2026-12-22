use crate::vectors::*;
use crate::{
    apply_authorization, authorization_digest, intrinsic_gas, Address, AuthOutcome, Authorization, BlockEnv, Database,
    Env, ExitStatus, Fork, FrameResult, IdentityOnly, InMemoryDb, Journal, Machine, Message, NoNatives, RecoverAuthority, Spec, TxEnv, B256,
    FIELD_CODE, KECCAK_EMPTY,
};
use u256::U256;

fn hex_digit(byte: u8) -> u8 {
    if byte >= 0x30 && byte <= 0x39 {
        byte - 0x30
    } else {
        byte - 0x61 + 10
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() / 2);
    let mut index: usize = 0;
    while index + 1 < bytes.len() {
        out.push((hex_digit(bytes[index]) << 4) | hex_digit(bytes[index + 1]));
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

pub fn vector_env(mode: u8) -> Env {
    let gas_price = if mode == MODE_CALL { ENV_CALL_GAS_PRICE } else { ENV_SIM_GAS_PRICE };
    Env {
        chain_id: ENV_CHAIN_ID,
        block: BlockEnv {
            number: ENV_NUMBER,
            coinbase: ENV_COINBASE,
            timestamp: ENV_TIMESTAMP,
            gas_limit: ENV_GAS_LIMIT,
            basefee: U256::from_u64(ENV_BASEFEE),
            prevrandao: ENV_PREVRANDAO,
            blob_basefee: U256::from_u64(ENV_BLOB_BASEFEE),
        },
        tx: TxEnv { origin: ENV_CALLER, gas_price: U256::from_u64(gas_price), blob_hashes: Vec::new() },
    }
}

pub type AccountVector = ([u8; 20], [u64; 4], u64, &'static str, &'static [([u64; 4], [u64; 4])]);
pub type LogVector = ([u8; 20], &'static [[u8; 32]], &'static str);
pub type AccessVector = ([u8; 20], &'static [[u64; 4]]);
pub type CallVector = (
    bool,
    [u8; 20],
    [u64; 4],
    &'static str,
    u64,
    u8,
    &'static str,
    u64,
    &'static [LogVector],
    &'static [AccessVector],
);
pub type CaseVector = (&'static str, u8, &'static [AccountVector], &'static [CallVector]);

pub fn vector_db(accounts: &[AccountVector]) -> InMemoryDb {
    let mut db = InMemoryDb::new();
    let mut index: usize = 0;
    while index < accounts.len() {
        let entry = &accounts[index];
        let code = unhex(entry.3);
        let balance = U256(entry.1);
        if !balance.is_zero() || entry.2 != 0 || code.len() != 0 || entry.4.len() != 0 {
            db.set_account(&entry.0, balance, entry.2);
            if code.len() != 0 {
                db.set_code(&entry.0, code.as_slice());
            }
            let mut at: usize = 0;
            while at < entry.4.len() {
                db.set_storage(&entry.0, U256(entry.4[at].0), U256(entry.4[at].1));
                at += 1;
            }
        }
        index += 1;
    }
    index = 0;
    while index < BLOCK_HASHES.len() {
        db.set_block_hash(BLOCK_HASHES[index].0, BLOCK_HASHES[index].1);
        index += 1;
    }
    db
}

fn status_code(status: ExitStatus) -> u8 {
    match status {
        ExitStatus::Success => STATUS_SUCCESS,
        ExitStatus::Revert => STATUS_REVERT,
        ExitStatus::Halt(_) => STATUS_HALT,
    }
}

fn stub_precompiles(spec: &Spec) -> IdentityOnly {
    if spec.eip7702_delegation {
        IdentityOnly { warm_low_addresses: 0x11, warm_p256: spec.eip7939_clz }
    } else {
        IdentityOnly { warm_low_addresses: 0x0a, warm_p256: false }
    }
}

fn settled_gas(gas_limit: u64, gas_left: u64, refund_counter: i64, floor: u64) -> u64 {
    let mut used = gas_limit - gas_left;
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

pub fn run_call<D: Database>(
    machine: &mut Machine,
    journal: &mut Journal<D>,
    env: &Env,
    mode: u8,
    call: &CallVector,
) -> (bool, FrameResult) {
    let spec = *machine.spec();
    let precompiles = stub_precompiles(&spec);
    let natives = NoNatives;
    let input = unhex(call.3);
    let mut listed_slots: u64 = 0;
    let mut listed: usize = 0;
    while listed < call.9.len() {
        let entry = &call.9[listed];
        let _ = journal.warm_address(&entry.0);
        let mut at: usize = 0;
        while at < entry.1.len() {
            journal.warm_slot(&entry.0, U256(entry.1[at]));
            listed_slots += 1;
            at += 1;
        }
        listed += 1;
    }
    let intrinsic = intrinsic_gas(&spec, input.as_slice(), call.0, call.9.len() as u64, listed_slots, 0);
    if !call.0 {
        let caller = journal.load_account(&ENV_CALLER);
        let nonce = journal.nonce(caller);
        journal.set_nonce(caller, nonce + 1);
    }
    let message = Message {
        caller: ENV_CALLER,
        to: if call.0 { None } else { Some(call.1) },
        value: U256(call.2),
        input: input.as_slice(),
        gas_limit: call.4 - intrinsic.standard,
    };
    let result = machine.transact(journal, env, &precompiles, &natives, &message);
    let mut matches = true;
    if status_code(result.status) != call.5 {
        matches = false;
    }
    let expected_output = unhex(call.6);
    if !same(result.output.as_slice(), expected_output.as_slice()) {
        matches = false;
    }
    let logs = journal.take_logs();
    if mode == MODE_SIM {
        if settled_gas(call.4, result.gas_left, result.gas_refund, intrinsic.floor) != call.7 {
            matches = false;
        }
        if logs.len() != call.8.len() {
            matches = false;
        } else {
            let mut index: usize = 0;
            while index < logs.len() {
                let expected = &call.8[index];
                let data = unhex(expected.2);
                if logs[index].address != expected.0 || !same(logs[index].data.as_slice(), data.as_slice()) {
                    matches = false;
                }
                let topics = logs[index].topics();
                if topics.len() != expected.1.len() {
                    matches = false;
                } else {
                    let mut at: usize = 0;
                    while at < topics.len() {
                        if topics[at] != expected.1[at] {
                            matches = false;
                        }
                        at += 1;
                    }
                }
                index += 1;
            }
        }
    }
    (matches, result)
}

fn run_case_shared_journal(case: &CaseVector, spec: &Spec) -> bool {
    let env = vector_env(case.1);
    let mut machine = Machine::new(*spec);
    let mut journal = Journal::new(vector_db(case.2));
    let mut matches = true;
    let mut index: usize = 0;
    while index < case.3.len() {
        if !run_call(&mut machine, &mut journal, &env, case.1, &case.3[index]).0 {
            matches = false;
        }
        journal.end_tx();
        index += 1;
    }
    matches
}

fn run_case_committed_diffs(case: &CaseVector, spec: &Spec) -> bool {
    let env = vector_env(case.1);
    let mut machine = Machine::new(*spec);
    let mut db = vector_db(case.2);
    let mut matches = true;
    let mut index: usize = 0;
    while index < case.3.len() {
        let mut journal = Journal::new(db);
        if !run_call(&mut machine, &mut journal, &env, case.1, &case.3[index]).0 {
            matches = false;
        }
        let diff = journal.finalize();
        db = journal.into_db();
        db.apply(&diff);
        index += 1;
    }
    matches
}

fn count_mismatches(cases: &[CaseVector], spec: &Spec, committed: bool) -> usize {
    let mut failures: usize = 0;
    let mut index: usize = 0;
    while index < cases.len() {
        let matches = if committed {
            run_case_committed_diffs(&cases[index], spec)
        } else {
            run_case_shared_journal(&cases[index], spec)
        };
        if !matches {
            eprintln!("mismatch {}", cases[index].0);
            failures += 1;
        }
        index += 1;
    }
    failures
}

#[test]
fn base_oracle_vectors_with_shared_journal() {
    assert!(CASES.len() > 300);
    assert_eq!(count_mismatches(CASES, &Spec::base_current(), false), 0);
}

#[test]
fn base_oracle_vectors_with_committed_diffs() {
    assert_eq!(count_mismatches(CASES, &Spec::base_current(), true), 0);
}

#[test]
fn prague_oracle_vectors() {
    assert!(PRAGUE_CASES.len() > 5);
    assert_eq!(count_mismatches(PRAGUE_CASES, &Spec::prague(), false), 0);
    assert_eq!(count_mismatches(PRAGUE_CASES, &Spec::prague(), true), 0);
}

#[test]
fn cancun_oracle_vectors() {
    assert!(CANCUN_CASES.len() > 4);
    assert_eq!(count_mismatches(CANCUN_CASES, &Spec::cancun(), false), 0);
    assert_eq!(count_mismatches(CANCUN_CASES, &Spec::cancun(), true), 0);
}

#[test]
fn fork_rules_change_oracle_outcomes() {
    assert!(count_mismatches(PRAGUE_CASES, &Spec::osaka(), false) > 0);
    assert!(count_mismatches(CASES, &Spec::prague(), false) > 0);
    assert!(count_mismatches(CASES, &Spec::cancun(), false) > 0);
}

#[test]
fn empty_code_hash_matches_keccak_of_nothing() {
    let digest = keccak::keccak256(&[]);
    assert!(same(digest.as_slice(), KECCAK_EMPTY.as_slice()));
}

struct VectorRecoverer {
    digest: B256,
    y_parity: u8,
    r: U256,
    s: U256,
    authority: Address,
}

impl RecoverAuthority for VectorRecoverer {
    fn recover(&self, digest: &B256, y_parity: u8, r: &U256, s: &U256) -> Option<Address> {
        if *digest == self.digest && y_parity == self.y_parity && *r == self.r && *s == self.s {
            Some(self.authority)
        } else {
            None
        }
    }
}

fn run_authorized_transaction(
    journal: &mut Journal<InMemoryDb>,
    env: &Env,
    authorization: &Authorization,
    recoverer: &VectorRecoverer,
) -> u64 {
    let spec = Spec::base_current();
    let precompiles = stub_precompiles(&spec);
    let natives = NoNatives;
    let intrinsic = intrinsic_gas(&spec, &[], false, 0, 0, 1);
    let caller = journal.load_account(&ENV_CALLER);
    let nonce = journal.nonce(caller);
    journal.set_nonce(caller, nonce + 1);
    let mut refund: i64 = 0;
    match apply_authorization(journal, env.chain_id, authorization, recoverer) {
        AuthOutcome::Applied { authority, refund: amount } => {
            assert!(authority == recoverer.authority);
            refund = amount as i64;
        }
        AuthOutcome::Invalid => {}
    }
    let message = Message {
        caller: ENV_CALLER,
        to: Some(AUTH_TARGET),
        value: U256::ZERO,
        input: &[],
        gas_limit: AUTH_GAS - intrinsic.standard,
    };
    let mut machine = Machine::new(spec);
    let result = machine.transact(journal, env, &precompiles, &natives, &message);
    assert!(result.status == ExitStatus::Success);
    let used = settled_gas(AUTH_GAS, result.gas_left, result.gas_refund + refund, intrinsic.floor);
    journal.end_tx();
    used
}

#[test]
fn authorization_vectors_match_base_node() {
    let target_code = unhex(AUTH_TARGET_CODE);
    let env = vector_env(MODE_SIM);
    let mut index: usize = 0;
    while index < AUTH_CASES.len() {
        let case = &AUTH_CASES[index];
        let tuple = &case.1;
        let authority = case.3;
        let mut db = InMemoryDb::new();
        db.set_account(&ENV_CALLER, U256::from_u64(1_000_000_000), 0);
        db.set_account(&AUTH_TARGET, U256::ZERO, 1);
        db.set_code(&AUTH_TARGET, target_code.as_slice());
        let authority_code = unhex((case.4).1);
        if (case.4).0 != 0 || authority_code.len() != 0 {
            db.set_account(&authority, U256::from_u64((case.4).0), 0);
            db.set_code(&authority, authority_code.as_slice());
        }
        let digest = authorization_digest(U256::from_u64(tuple.0), &tuple.1, tuple.2);
        assert!(same(digest.as_slice(), case.2.as_slice()));
        let authorization = Authorization {
            chain_id: U256::from_u64(tuple.0),
            address: tuple.1,
            nonce: tuple.2,
            y_parity: tuple.3,
            r: U256(tuple.4),
            s: U256(tuple.5),
        };
        let recoverer =
            VectorRecoverer { digest: case.2, y_parity: tuple.3, r: U256(tuple.4), s: U256(tuple.5), authority };
        let mut journal = Journal::new(db);
        let expected = &case.5;
        let first = run_authorized_transaction(&mut journal, &env, &authorization, &recoverer);
        if first != expected.0 {
            eprintln!("first gas mismatch {} {} {}", case.0, first, expected.0);
        }
        assert_eq!(first, expected.0);
        let account = journal.load_account(&authority);
        let code_now = journal.code(account);
        let code_after = unhex(expected.1);
        assert!(same(code_now.bytes(), code_after.as_slice()));
        let replay = run_authorized_transaction(&mut journal, &env, &authorization, &recoverer);
        if replay != expected.2 {
            eprintln!("replay gas mismatch {} {} {}", case.0, replay, expected.2);
        }
        assert_eq!(replay, expected.2);
        index += 1;
    }
    assert!(AUTH_CASES.len() >= 8);
}

fn find_case(name: &str) -> &'static CaseVector {
    let mut index: usize = 0;
    while index < CASES.len() {
        if same(CASES[index].0.as_bytes(), name.as_bytes()) {
            return &CASES[index];
        }
        index += 1;
    }
    &CASES[0]
}

#[test]
fn read_set_records_first_observation_of_database_values() {
    let case = find_case("sload_cold_then_warm");
    assert!(same(case.0.as_bytes(), "sload_cold_then_warm".as_bytes()));
    let env = vector_env(case.1);
    let mut machine = Machine::new(Spec::base_current());
    let mut journal = Journal::new(vector_db(case.2));
    assert!(run_call(&mut machine, &mut journal, &env, case.1, &case.3[0]).0);
    let reference = vector_db(case.2);
    let reads = journal.take_read_set();
    let mut storage_reads_of_target: usize = 0;
    let mut index: usize = 0;
    while index < reads.storage.len() {
        let read = &reads.storage[index];
        assert!(read.value == reference.storage_value(&read.address, read.slot));
        let mut earlier: usize = 0;
        while earlier < index {
            assert!(!(reads.storage[earlier].address == read.address && reads.storage[earlier].slot == read.slot));
            earlier += 1;
        }
        if !read.value.is_zero() {
            storage_reads_of_target += 1;
        }
        index += 1;
    }
    assert_eq!(reads.storage.len(), 2);
    assert_eq!(storage_reads_of_target, 2);
    let mut executed_code_reads: usize = 0;
    index = 0;
    while index < reads.accounts.len() {
        let read = &reads.accounts[index];
        assert!(read.info == reference.account_info(&read.address));
        let mut earlier: usize = 0;
        while earlier < index {
            assert!(reads.accounts[earlier].address != read.address);
            earlier += 1;
        }
        if (read.fields & FIELD_CODE) != 0 {
            executed_code_reads += 1;
        }
        index += 1;
    }
    assert_eq!(executed_code_reads, 2);
}

#[test]
fn thawed_code_keeps_bytes_and_every_analysis_entry() {
    let code = unhex("6080604052348015600f57600080fd5b5060043610603c5760003560e01c80633fb5c1cb1460415780638381f58a14605357005b600080fd5b6051604c36600460a0565b600055565b005b605b60005481565b60405190815260200160405180910390f35b5b5b5b");
    let original = crate::Bytecode::new(code.as_slice());
    let cancun = crate::opcode::build_table(&Spec::cancun());
    let osaka = crate::opcode::build_table(&Spec::osaka());
    assert!(!original.analyzed());
    let plain = original.script(&cancun, Fork::Cancun).1;
    let image = original.freeze();
    let thawed = crate::Bytecode::thaw(&image);
    assert!(thawed.analyzed());
    assert!(same(thawed.bytes(), code.as_slice()));
    assert_eq!(thawed.padded().len(), original.padded().len());
    let thawed_plain = thawed.script(&cancun, Fork::Cancun).1;
    let mut pc: usize = 0;
    while pc < code.len() + 8 {
        assert_eq!(thawed_plain.lookup(pc), plain.lookup(pc));
        pc += 1;
    }
    let clz = original.script(&osaka, Fork::Osaka).1;
    let both = crate::Bytecode::thaw(&original.freeze());
    let thawed_clz = both.script(&cancun, Fork::Osaka).1;
    pc = 0;
    while pc < code.len() + 8 {
        assert_eq!(thawed_clz.lookup(pc), clz.lookup(pc));
        pc += 1;
    }
}

fn cache_inputs(count: usize, seed: u64) -> Vec<Vec<u8>> {
    let mut state = seed;
    let mut inputs = Vec::with_capacity(count);
    let mut index = 0usize;
    while index < count {
        let len = if index % 3 == 0 { 32 } else { 64 };
        let mut input = vec![0u8; len];
        let mut at = 0usize;
        while at < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            input[at] = state as u8;
            at += 1;
        }
        if index % 7 == 0 && len == 64 {
            input[32..64].fill(0);
        }
        inputs.push(input);
        index += 1;
    }
    inputs
}

#[test]
fn cached_keccak_matches_direct_hashing_under_eviction_and_threads() {
    let inputs = cache_inputs(90_000, 0x6b65_6363_616b);
    for input in inputs.iter() {
        assert!(crate::kcache::keccak_cached(input.as_slice()) == keccak::keccak256(input.as_slice()));
    }
    let short = [0x5au8; 32];
    let mut padded = [0u8; 64];
    padded[0..32].copy_from_slice(&short);
    assert!(crate::kcache::keccak_cached(&short) == keccak::keccak256(&short));
    assert!(crate::kcache::keccak_cached(&padded) == keccak::keccak256(&padded));
    assert!(crate::kcache::keccak_cached(&short) == keccak::keccak256(&short));
    let odd = [7u8; 40];
    assert!(crate::kcache::keccak_cached(&odd) == keccak::keccak256(&odd));
    let shared = &inputs;
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        let mut lane = 0u64;
        while lane < 4 {
            workers.push(scope.spawn(move || {
                let mut state = 0x9e37_79b9 ^ (lane + 1) * 0x1000_0001;
                let mut round = 0usize;
                let mut wrong = 0usize;
                while round < 25_000 {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let input = &shared[(state % shared.len() as u64) as usize];
                    if crate::kcache::keccak_cached(input.as_slice()) != keccak::keccak256(input.as_slice()) {
                        wrong += 1;
                    }
                    round += 1;
                }
                wrong
            }));
            lane += 1;
        }
        for worker in workers {
            assert_eq!(worker.join().unwrap(), 0);
        }
    });
}

type StoreSeen = [bool; 6];

fn store_seen(state: crate::SstoreState, value: U256) -> StoreSeen {
    [
        state.original == state.present,
        state.present == value,
        state.original == value,
        state.original.is_zero(),
        state.present.is_zero(),
        value.is_zero(),
    ]
}

const SCRIPT_OWNER: crate::Address = [0x5c; 20];

fn script_keys() -> [U256; 5] {
    [U256::from_u64(1), U256::from_u64(2), U256::from_u64(3), U256::from_u64(4), U256::from_u64(5)]
}

fn script_db(bases: &[U256; 5]) -> crate::InMemoryDb {
    let mut db = crate::InMemoryDb::new();
    db.set_account(&SCRIPT_OWNER, U256::ZERO, 1);
    let keys = script_keys();
    for at in 0..5 {
        db.set_storage(&SCRIPT_OWNER, keys[at], bases[at]);
    }
    db
}

fn run_script(journal: &mut crate::Journal<crate::InMemoryDb>) -> (Vec<StoreSeen>, U256, [U256; 5]) {
    let keys = script_keys();
    let account = journal.load_account(&SCRIPT_OWNER);
    let mut seen: Vec<StoreSeen> = Vec::new();
    let (a, _, ta) = journal.sload_traced(account, keys[0]);
    seen.push(store_seen(journal.trace_store(account, keys[0], a.sub(U256::from_u64(3)), ta), a.sub(U256::from_u64(3))));
    let (a, _, ta) = journal.sload_traced(account, keys[0]);
    seen.push(store_seen(journal.trace_store(account, keys[0], a.add(U256::from_u64(5)), ta), a.add(U256::from_u64(5))));
    let (b, _, tb) = journal.sload_traced(account, keys[1]);
    let seven = U256::from_u64(7);
    let nine = U256::from_u64(9);
    seen.push(store_seen(journal.trace_store(account, keys[1], seven, crate::TAG_CONCRETE), seven));
    seen.push(store_seen(journal.trace_store(account, keys[1], nine, crate::TAG_CONCRETE), nine));
    seen.push(store_seen(journal.trace_store(account, keys[1], b.add(U256::ONE), tb), b.add(U256::ONE)));
    let (c, _, tc) = journal.sload_traced(account, keys[2]);
    let checkpoint = journal.checkpoint();
    let six = U256::from_u64(6);
    seen.push(store_seen(journal.trace_store(account, keys[2], six, crate::TAG_CONCRETE), six));
    journal.revert(checkpoint);
    let (c, _, tc) = journal.sload_traced(account, keys[2]);
    seen.push(store_seen(journal.trace_store(account, keys[2], c.sub(U256::ONE), tc), c.sub(U256::ONE)));
    let (_, _, _) = journal.sload_traced(account, keys[3]);
    let four = U256::from_u64(4);
    seen.push(store_seen(journal.trace_store(account, keys[3], six, crate::TAG_CONCRETE), six));
    seen.push(store_seen(journal.sstore(account, keys[3], four), four));
    let (e, _) = journal.sload(account, keys[4]);
    let (e, _, te) = journal.sload_traced(account, keys[4]);
    seen.push(store_seen(journal.trace_store(account, keys[4], e.add(U256::ONE), te), e.add(U256::ONE)));
    let mut finals = [U256::ZERO; 5];
    for at in 0..5 {
        let position = journal.held_slot(account, keys[at]).unwrap();
        finals[at] = journal.account(account).slots[position].present;
    }
    (seen, e, finals)
}

fn admitted(base: U256, predicates: &[crate::Predicate]) -> Vec<U256> {
    let mut candidates: Vec<U256> = vec![
        U256::ZERO,
        U256::ONE,
        U256::MAX,
        base.add(U256::ONE),
        base.sub(U256::ONE),
        base.add(base),
        base.add(U256([0, 1, 0, 0])),
    ];
    for at in 0..12u64 {
        candidates.push(U256::from_u64(at));
    }
    for predicate in predicates.iter() {
        let edge = predicate.operand.sub(predicate.offset);
        candidates.push(edge.sub(U256::ONE));
        candidates.push(edge);
        candidates.push(edge.add(U256::ONE));
        candidates.push(U256::ZERO.sub(predicate.offset));
    }
    candidates.retain(|candidate| *candidate != base && predicates.iter().all(|predicate| predicate.holds_for(*candidate)));
    candidates.sort_by(|left, right| left.0.cmp(&right.0));
    candidates.dedup();
    candidates
}

#[test]
fn traced_storage_symbols_keep_every_sstore_comparison_and_final_value_for_admitted_bases() {
    let bases: [[U256; 5]; 5] = [
        [U256::from_u64(10), U256::from_u64(5), U256::from_u64(4), U256::from_u64(8), U256::from_u64(3)],
        [U256::from_u64(3), U256::from_u64(7), U256::from_u64(1), U256::from_u64(4), U256::ZERO],
        [U256::ZERO, U256::ZERO, U256::ZERO, U256::ZERO, U256::ZERO],
        [U256::MAX, U256::from_u64(9), U256::MAX, U256::ONE, U256::MAX],
        [U256::from_u64(2), U256::from_u64(8), U256::from_u64(2), U256::ZERO, U256::from_u64(6)],
    ];
    let mut checked: usize = 0;
    let mut failures: Vec<(usize, usize, U256)> = Vec::new();
    for (row, base) in bases.iter().enumerate() {
        let mut traced = crate::Journal::new(script_db(base));
        traced.set_tracing(true);
        let (seen, read, finals) = run_script(&mut traced);
        assert!(traced.symbols()[3].pinned);
        assert_eq!(traced.symbols().len(), 4);
        for (at, symbol) in traced.symbols().iter().enumerate() {
            if symbol.pinned {
                continue;
            }
            let id = (at + 1) as u32;
            let slot = &traced.account(symbol.account).slots[symbol.slot];
            let symbolic = slot.tag == id;
            let predicates: Vec<crate::Predicate> = traced.predicates().iter().filter(|p| p.symbol == id).copied().collect();
            let which = script_keys().iter().position(|key| *key == symbol.key).unwrap();
            for candidate in admitted(symbol.value, predicates.as_slice()) {
                let mut moved = *base;
                moved[which] = candidate;
                let mut plain = crate::Journal::new(script_db(&moved));
                let (again, read_again, after) = run_script(&mut plain);
                let mut expected = finals;
                if symbolic {
                    expected[which] = candidate.add(finals[which].sub(symbol.value));
                }
                if again != seen || read_again != read || after != expected {
                    failures.push((row, which, candidate));
                }
                checked += 1;
            }
        }
    }
    assert_eq!(failures, Vec::new());
    assert!(checked > 60, "checked {}", checked);
}

const OLD_CONTRACT: Address = [0x11; 20];
const OLD_HEIR: Address = [0x22; 20];

fn run_on(spec: Spec, code: &[u8]) -> (FrameResult, crate::StateDiff) {
    let mut db = InMemoryDb::new();
    db.set_account(&ENV_CALLER, U256::from_u64(1_000_000), 0);
    db.set_account(&OLD_CONTRACT, U256::from_u64(9), 1);
    let _ = db.set_code(&OLD_CONTRACT, code);
    db.set_storage(&OLD_CONTRACT, U256::ONE, U256::from_u64(5));
    let mut machine = Machine::new(spec);
    let mut journal = Journal::new(db);
    let precompiles = stub_precompiles(&spec);
    let message = Message { caller: ENV_CALLER, to: Some(OLD_CONTRACT), value: U256::ZERO, input: &[], gas_limit: 200_000 };
    let result = machine.transact(&mut journal, &vector_env(MODE_SIM), &precompiles, &NoNatives, &message);
    let diff = journal.finalize();
    (result, diff)
}

#[test]
fn opcodes_stop_old_forks_only_where_they_execute() {
    let shown = [0x61, 0x5f, 0x5e, 0x50, 0x60, 0x0b, 0x60, 0x00, 0x60, 0x00, 0x39, 0x60, 0x0b, 0x60, 0x00, 0xf3];
    let mut run = 0usize;
    for spec in [Spec::merge(), Spec::shanghai(), Spec::cancun()] {
        let (result, _) = run_on(spec, shown.as_slice());
        assert_eq!(result.status, ExitStatus::Success);
        assert!(result.output.as_slice() == &shown[0..0x0b]);
        for (op, first) in [(0x5fu8, Fork::Shanghai), (0x4a, Fork::Cancun), (0x5e, Fork::Cancun), (0x5c, Fork::Cancun)] {
            let code = [0x60, 0x00, 0x60, 0x00, 0x60, 0x00, op, 0x00];
            let (result, _) = run_on(spec, code.as_slice());
            let known = spec.fork == Fork::Cancun || spec.fork == first;
            assert_eq!(result.status == ExitStatus::Success, known, "{:?} {:02x}", spec.fork, op);
            run += 1;
        }
    }
    assert_eq!(run, 12);
}

#[test]
fn selfdestruct_removes_an_old_contract_before_cancun() {
    let mut code: Vec<u8> = Vec::new();
    code.push(0x73);
    code.extend_from_slice(OLD_HEIR.as_slice());
    code.push(0xff);
    for (spec, removed) in [(Spec::merge(), true), (Spec::shanghai(), true), (Spec::cancun(), false)] {
        let (result, diff) = run_on(spec, code.as_slice());
        assert_eq!(result.status, ExitStatus::Success);
        assert_eq!(diff.destroyed.contains(&OLD_CONTRACT), removed);
        let heir = diff.accounts.iter().find(|account| account.address == OLD_HEIR);
        assert!(heir.is_some_and(|account| account.info.balance == U256::from_u64(9)));
    }
}

#[derive(PartialEq, Eq, Debug)]
pub(crate) struct EngineOut {
    pub(crate) status: ExitStatus,
    gas_left: u64,
    refund: i64,
    output: Vec<u8>,
    slots: Vec<(U256, U256)>,
}

pub(crate) fn run_engine_once(spec: Spec, code: &[u8], input: &[u8], gas_limit: u64, mode: u8) -> EngineOut {
    let mut db = InMemoryDb::new();
    let caller: Address = [0x11; 20];
    let target: Address = [0x22; 20];
    db.set_account(&caller, U256::from_u64(1_000_000_000), 1);
    db.set_account(&target, U256::from_u64(1_000_000), 1);
    db.set_code(&target, code);
    db.set_storage(&target, U256::from_u64(1), U256::from_u64(42));
    db.set_storage(&target, U256::from_u64(2), U256::MAX);
    let env = Env {
        chain_id: 1,
        block: BlockEnv {
            number: 100,
            coinbase: [0x33; 20],
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            basefee: U256::from_u64(7),
            prevrandao: [0x44; 32],
            blob_basefee: U256::from_u64(1),
        },
        tx: TxEnv { origin: caller, gas_price: U256::from_u64(10), blob_hashes: Vec::new() },
    };
    let table = crate::opcode::build_table(&spec);
    if mode == 2 {
        let acc = db.basic(&target).unwrap();
        let bc = db.code_by_hash(&acc.code_hash);
        let _ = bc.program(&table, spec.fork);
        let mut machine = Machine::new(spec);
        let mut j = Journal::new(db);
        let msg = Message { caller, to: Some(target), value: U256::ZERO, input, gas_limit };
        let pre = IdentityOnly { warm_low_addresses: 9, warm_p256: false };
        let res = machine.transact(&mut j, &env, &pre, &NoNatives, &msg);
        let diff = j.finalize();
        let mut slots: Vec<(U256, U256)> = Vec::new();
        for a in &diff.accounts {
            if a.address == target {
                for (k, v) in &a.storage {
                    slots.push((*k, *v));
                }
            }
        }
        return EngineOut { status: res.status, gas_left: res.gas_left, refund: res.gas_refund, output: res.output, slots };
    }
    let mut journal = Journal::new(db);
    let _ = journal.warm_address(&caller);
    let (target_account, _) = journal.warm_address(&target);
    let bc = journal.code(target_account);
    let cp = journal.checkpoint();
    let mut memory: Vec<u8> = Vec::new();
    memory.extend_from_slice(input);
    let mut frame = crate::host::Frame {
        code: bc,
        pc: 0,
        gas: gas_limit,
        refund: 0,
        sp: 0,
        stack_base: 0,
        memory_base: memory.len(),
        address: target,
        account: target_account,
        caller,
        value: U256::ZERO,
        input_offset: 0,
        input_len: input.len(),
        is_static: false,
        is_create: false,
        depth: 0,
        checkpoint: cp,
        return_offset: 0,
        return_len: 0,
    };
    let mut stack = [U256::ZERO; 1024];
    let mut ghost = crate::runahead::Ghost::new();
    let mut backdrop = crate::runahead::Backdrop { parents: &[], below: &[], ghost: &mut ghost, stalled: false };
    let pre = IdentityOnly { warm_low_addresses: 9, warm_p256: false };
    let step = if mode == 0 {
        crate::interpreter::run_plain(
            &mut frame,
            &mut stack,
            &mut memory,
            &[],
            &mut journal,
            &env,
            &spec,
            &table,
            &pre,
            &NoNatives,
            &mut backdrop,
        )
    } else {
        let bc_ref = std::rc::Rc::clone(&frame.code);
        let (_, blocks, prog) = bc_ref.program(&table, spec.fork);
        if frame.pc >= bc_ref.len() {
            crate::host::Step::Stop
        } else if let Some(rank) = blocks.rank(frame.pc) {
            crate::exec::run_program(
                &mut frame,
                &mut stack,
                &mut memory,
                &[],
                &mut journal,
                &env,
                &spec,
                &table,
                &pre,
                &NoNatives,
                &mut backdrop,
                prog,
                blocks,
                bc_ref.bytes(),
                (prog.block_ips[rank as usize] as usize) - 1,
            )
        } else {
            crate::host::Step::Stop
        }
    };
    let (status, gas_left, refund, output) = match step {
        crate::host::Step::Stop => (ExitStatus::Success, frame.gas, frame.refund, Vec::new()),
        crate::host::Step::Return { offset, len } => {
            let mut out = Vec::with_capacity(len);
            out.extend_from_slice(&memory[offset..offset + len]);
            (ExitStatus::Success, frame.gas, frame.refund, out)
        }
        crate::host::Step::Revert { offset, len } => {
            journal.revert(cp);
            let mut out = Vec::with_capacity(len);
            out.extend_from_slice(&memory[offset..offset + len]);
            (ExitStatus::Revert, frame.gas, 0, out)
        }
        crate::host::Step::Halt(reason) => {
            journal.revert(cp);
            (ExitStatus::Halt(reason), 0, 0, Vec::new())
        }
        _ => {
            journal.revert(cp);
            (ExitStatus::Halt(crate::HaltReason::InvalidOpcode), 0, 0, Vec::new())
        }
    };
    let diff = journal.finalize();
    let mut slots: Vec<(U256, U256)> = Vec::new();
    for a in &diff.accounts {
        if a.address == target {
            for (k, v) in &a.storage {
                slots.push((*k, *v));
            }
        }
    }
    EngineOut { status, gas_left, refund, output, slots }
}

fn assert_all_engines_match(spec: Spec, code: &[u8], input: &[u8], gas_limit: u64, label: &str) {
    let plain = run_engine_once(spec, code, input, gas_limit, 0);
    let predec = run_engine_once(spec, code, input, gas_limit, 1);
    let fast = run_engine_once(spec, code, input, gas_limit, 2);
    assert_eq!(plain, predec, "predec mismatch on {} gas={}", label, gas_limit);
    assert_eq!(plain, fast, "fast mismatch on {} gas={}", label, gas_limit);
}

#[test]
fn fusion_jump_into_middle_of_sequence() {
    let spec = Spec::osaka();
    let cases: &[(&str, &[u8])] = &[
        ("push_jumpdest_add", &[0x60, 0x05, 0x60, 0x07, 0x60, 0x09, 0x56, 0x60, 0x01, 0x5b, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]),
        ("dup_jumpdest_iszero_jumpi", &[0x60, 0x00, 0x60, 0x08, 0x56, 0x00, 0x00, 0x80, 0x5b, 0x15, 0x60, 0x0f, 0x57, 0x00, 0x00, 0x5b, 0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]),
        ("swap_jumpdest_pop", &[0x60, 0x0a, 0x60, 0x0b, 0x60, 0x08, 0x56, 0x90, 0x5b, 0x50, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]),
        ("push_swap_jumpdest_sub", &[0x60, 0x10, 0x60, 0x03, 0x60, 0x0a, 0x56, 0x60, 0x01, 0x90, 0x5b, 0x03, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]),
        ("lt_jumpdest_iszero_jumpi", &[0x60, 0x05, 0x60, 0x09, 0x56, 0x00, 0x00, 0x00, 0x10, 0x5b, 0x15, 0x60, 0x10, 0x57, 0x00, 0x00, 0x5b, 0x60, 0x77, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]),
        ("jump_to_non_jumpdest_inside_fused", &[0x60, 0x01, 0x60, 0x07, 0x56, 0x60, 0x02, 0x01, 0x00]),
    ];
    for &(name, code) in cases {
        assert_all_engines_match(spec, code, &[], 100_000, name);
    }
    let bad = run_engine_once(spec, cases[5].1, &[], 100_000, 2);
    assert_eq!(bad.status, ExitStatus::Halt(crate::HaltReason::InvalidJump));
}

#[test]
fn fusion_push_data_looks_like_opcodes() {
    let spec = Spec::osaka();
    let code_fake_jd: &[u8] = &[
        0x62, 0x5b, 0x56, 0x57,
        0x64, 0x80, 0x15, 0x60, 0x01, 0x57,
        0x01,
        0x60, 0x01,
        0x56,
    ];
    assert_all_engines_match(spec, code_fake_jd, &[], 100_000, "fake_jd_in_push");
    let res = run_engine_once(spec, code_fake_jd, &[], 100_000, 2);
    assert_eq!(res.status, ExitStatus::Halt(crate::HaltReason::InvalidJump));

    let mut code_wide = Vec::new();
    code_wide.push(0x7f);
    let mut k = 0usize;
    while k < 32 {
        code_wide.push(if k % 3 == 0 { 0x5b } else if k % 3 == 1 { 0x56 } else { 0x57 });
        k += 1;
    }
    code_wide.extend_from_slice(&[0x60, 0x01, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    assert_all_engines_match(spec, code_wide.as_slice(), &[], 100_000, "push32_fake_ops");
    let res2 = run_engine_once(spec, code_wide.as_slice(), &[], 100_000, 2);
    assert_eq!(res2.status, ExitStatus::Success);
    assert_eq!(res2.output.len(), 32);

    let zero_padded_jump: &[u8] = &[
        0x6c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        0x56,
        0xfe,
        0x5b,
        0x60, 0x42, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ];
    assert_all_engines_match(spec, zero_padded_jump, &[], 100_000, "zero_padded_push13_jump");
    let res3 = run_engine_once(spec, zero_padded_jump, &[], 100_000, 2);
    assert_eq!(res3.status, ExitStatus::Success);
    assert_eq!(res3.output[31], 0x42);
}

#[test]
fn fusion_code_ends_inside_sequence() {
    let spec = Spec::osaka();
    let cases: &[(&str, &[u8])] = &[
        ("trunc_push2", &[0x61, 0x12]),
        ("trunc_push32", &[0x7f, 0xaa, 0xbb]),
        ("end_after_push", &[0x60, 0x01]),
        ("end_after_push_swap", &[0x60, 0x05, 0x60, 0x01, 0x90]),
        ("end_after_dup_iszero", &[0x60, 0x00, 0x80, 0x15]),
        ("end_after_lt_iszero", &[0x60, 0x01, 0x60, 0x02, 0x10, 0x15]),
        ("end_after_jumpi_fallthrough", &[0x60, 0x00, 0x60, 0x00, 0x57]),
        ("end_after_dup_jumpi_zero_fallthrough", &[0x60, 0x01, 0x80, 0x15, 0x60, 0x00, 0x57]),
        ("end_after_invalid_jumpi_not_taken", &[0x60, 0x00, 0x60, 0xff, 0x57]),
        ("end_after_invalid_jumpi_taken", &[0x60, 0x01, 0x60, 0xff, 0x57]),
        ("end_after_push_wide_jumpi_not_taken", &[0x60, 0x00, 0x68, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x57]),
        ("end_after_push_wide_jumpi_taken", &[0x60, 0x01, 0x68, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x57]),
    ];
    for &(name, code) in cases {
        assert_all_engines_match(spec, code, &[], 100_000, name);
    }
}

#[test]
fn fusion_exact_gas_observers_and_errors() {
    let spec = Spec::osaka();
    let gas_after_fused: &[u8] = &[
        0x60, 0x0a,
        0x60, 0x01, 0x01,
        0x60, 0x02, 0x90, 0x03,
        0x60, 0x00, 0x50,
        0x80, 0x50,
        0x60, 0x07, 0x90, 0x90, 0x90, 0x50,
        0x5a,
        0x60, 0x00, 0x52,
        0x60, 0x20, 0x60, 0x00, 0xf3,
    ];
    for g in [20u64, 40, 60, 80, 100, 100_000] {
        assert_all_engines_match(spec, gas_after_fused, &[], g, "gas_after_fused");
    }

    let sstore_sentry: &[u8] = &[
        0x60, 0x05, 0x60, 0x01, 0x01,
        0x60, 0x01, 0x55,
        0x5a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ];
    for g in [2300u64, 2310, 2311, 2312, 2313, 2314, 2315, 2500, 25_000] {
        assert_all_engines_match(spec, sstore_sentry, &[], g, "sstore_sentry");
    }

    let call_gas: &[u8] = &[
        0x60, 0x05, 0x60, 0x01, 0x01,
        0x60, 0x00, 0x52,
        0x60, 0x20, 0x60, 0x20, 0x60, 0x20, 0x60, 0x00, 0x60, 0x04, 0x5a, 0xfa,
        0x5a, 0x60, 0x40, 0x52,
        0x60, 0x60, 0x60, 0x00, 0xf3,
    ];
    for g in [100u64, 500, 1000, 50_000] {
        let mut db0 = InMemoryDb::new();
        let mut db1 = InMemoryDb::new();
        let caller: Address = [0x11; 20];
        let target: Address = [0x22; 20];
        db0.set_account(&caller, U256::from_u64(1_000_000_000), 1);
        db0.set_account(&target, U256::from_u64(1_000_000), 1);
        db0.set_code(&target, call_gas);
        db1.set_account(&caller, U256::from_u64(1_000_000_000), 1);
        db1.set_account(&target, U256::from_u64(1_000_000), 1);
        db1.set_code(&target, call_gas);
        let table = crate::opcode::build_table(&spec);
        let acc1 = db1.basic(&target).unwrap();
        let _ = db1.code_by_hash(&acc1.code_hash).program(&table, spec.fork);
        let env = Env {
            chain_id: 1,
            block: BlockEnv {
                number: 100,
                coinbase: [0x33; 20],
                timestamp: 1_700_000_000,
                gas_limit: 30_000_000,
                basefee: U256::from_u64(7),
                prevrandao: [0x44; 32],
                blob_basefee: U256::from_u64(1),
            },
            tx: TxEnv { origin: caller, gas_price: U256::from_u64(10), blob_hashes: Vec::new() },
        };
        let pre = IdentityOnly { warm_low_addresses: 9, warm_p256: false };
        let msg = Message { caller, to: Some(target), value: U256::ZERO, input: &[], gas_limit: g };
        let mut m0 = Machine::new(spec);
        let mut j0 = Journal::new(db0);
        let r0 = m0.transact(&mut j0, &env, &pre, &NoNatives, &msg);
        let mut m1 = Machine::new(spec);
        let mut j1 = Journal::new(db1);
        let r1 = m1.transact(&mut j1, &env, &pre, &NoNatives, &msg);
        assert_eq!(r0.status, r1.status, "call_gas status g={}", g);
        assert_eq!(r0.gas_left, r1.gas_left, "call_gas gas_left g={}", g);
        assert_eq!(r0.output, r1.output, "call_gas output g={}", g);
    }

    let underflows: &[(&str, &[u8])] = &[
        ("swap1_swap1_underflow", &[0x60, 0x01, 0x90, 0x90, 0x00]),
        ("swap1_add_underflow", &[0x60, 0x01, 0x90, 0x01, 0x00]),
        ("sub_imm_underflow", &[0x60, 0x01, 0x90, 0x03, 0x00]),
        ("swap_pop_underflow", &[0x60, 0x01, 0x90, 0x50, 0x00]),
        ("dup2_add_underflow", &[0x60, 0x01, 0x81, 0x01, 0x00]),
        ("dup3_iszero_jumpi_underflow", &[0x5b, 0x60, 0x01, 0x60, 0x02, 0x82, 0x15, 0x60, 0x00, 0x57]),
        ("lt_iszero_jumpi_underflow", &[0x5b, 0x60, 0x01, 0x10, 0x15, 0x60, 0x00, 0x57]),
    ];
    for &(name, code) in underflows {
        assert_all_engines_match(spec, code, &[], 100_000, name);
        let res = run_engine_once(spec, code, &[], 100_000, 2);
        assert_eq!(res.status, ExitStatus::Halt(crate::HaltReason::StackUnderflow), "{}", name);
    }

    let overflow_tails: &[(&str, &[u8])] = &[
        ("push_pop_overflow", &[0x60, 0x00, 0x50, 0x00]),
        ("dup_pop_overflow", &[0x80, 0x50, 0x00]),
        ("add_imm_overflow", &[0x60, 0x01, 0x01, 0x00]),
        ("sub_imm_overflow", &[0x60, 0x01, 0x90, 0x03, 0x00]),
        ("mload_imm_overflow", &[0x60, 0x40, 0x51, 0x00]),
        ("dup1_add_overflow", &[0x80, 0x01, 0x00]),
    ];
    for &(name, tail) in overflow_tails {
        let mut code: Vec<u8> = Vec::with_capacity(1032);
        let mut i = 0usize;
        while i < 1024 {
            code.push(0x5f);
            i += 1;
        }
        code.push(0x5b);
        code.extend_from_slice(tail);
        assert_all_engines_match(spec, code.as_slice(), &[], 1_000_000, name);
        let res = run_engine_once(spec, code.as_slice(), &[], 1_000_000, 2);
        assert_eq!(res.status, ExitStatus::Halt(crate::HaltReason::StackOverflow), "{}", name);
    }
}

#[test]
fn fusion_arith_carry_borrow_div_shift_edges() {
    let spec = Spec::osaka();
    let mut code: Vec<u8> = Vec::new();
    code.push(0x7f);
    code.extend_from_slice(&[0xff; 32]);
    code.extend_from_slice(&[0x60, 0x01, 0x01]);
    code.extend_from_slice(&[0x60, 0x01, 0x90, 0x03]);
    code.extend_from_slice(&[0x60, 0x00, 0x03]);
    code.extend_from_slice(&[0x60, 0x07, 0x90, 0x04]);
    code.extend_from_slice(&[0x60, 0x00, 0x90, 0x04]);
    code.extend_from_slice(&[0x60, 0x05, 0x01]);
    code.extend_from_slice(&[0x60, 0x01, 0x90, 0x04]);
    code.extend_from_slice(&[0x60, 0x02, 0x90, 0x04]);
    code.extend_from_slice(&[0x60, 0x01, 0x90, 0x06]);
    code.extend_from_slice(&[0x60, 0x09, 0x01]);
    code.extend_from_slice(&[0x60, 0x08, 0x90, 0x06]);
    code.extend_from_slice(&[0x60, 0x0d, 0x01]);
    code.extend_from_slice(&[0x60, 0x05, 0x90, 0x06]);
    code.extend_from_slice(&[0x60, 0xff, 0x1b]);
    code.extend_from_slice(&[0x60, 0x03, 0x1d]);
    code.extend_from_slice(&[0x61, 0x01, 0x00, 0x1c]);
    code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    assert_all_engines_match(spec, code.as_slice(), &[], 100_000, "arith_edges");

    let mut carry_code: Vec<u8> = Vec::new();
    carry_code.push(0x7f);
    carry_code.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    carry_code.extend_from_slice(&[0x60, 0x01, 0x01]);
    carry_code.extend_from_slice(&[0x60, 0x01, 0x90, 0x03]);
    carry_code.extend_from_slice(&[0x80, 0x01]);
    carry_code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    assert_all_engines_match(spec, carry_code.as_slice(), &[], 100_000, "multi_limb_carry_borrow");
}

#[test]
fn fusion_swap_pop_and_dup_all_depths() {
    let spec = Spec::osaka();
    let mut depth: u8 = 1;
    while depth <= 16 {
        let mut code: Vec<u8> = Vec::new();
        let mut k: u8 = 1;
        while k <= depth + 2 {
            code.push(0x60);
            code.push(k);
            k += 1;
        }
        code.push(0x8f + depth);
        code.push(0x50);
        let mut out_off: u16 = 0;
        let mut rem = depth + 1;
        while rem > 0 {
            code.push(0x61);
            code.push((out_off >> 8) as u8);
            code.push((out_off & 0xff) as u8);
            code.push(0x52);
            out_off += 32;
            rem -= 1;
        }
        code.push(0x61);
        code.push((out_off >> 8) as u8);
        code.push((out_off & 0xff) as u8);
        code.push(0x60);
        code.push(0x00);
        code.push(0xf3);
        assert_all_engines_match(spec, code.as_slice(), &[], 200_000, "swap_pop_depth");
        depth += 1;
    }
    let mut d: u8 = 1;
    while d <= 16 {
        for op in [0x01u8, 0x02, 0x03, 0x16, 0x17, 0x18] {
            let mut code: Vec<u8> = Vec::new();
            let mut k: u8 = 1;
            while k <= d + 1 {
                code.push(0x60);
                code.push(k * 7 + 3);
                k += 1;
            }
            code.push(0x7f + d);
            code.push(op);
            code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
            assert_all_engines_match(spec, code.as_slice(), &[], 200_000, "dup_binop_depth");
        }
        d += 1;
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick(&mut self, bound: usize) -> usize {
        (self.next() as usize) % bound
    }
}

fn gen_random_program(rng: &mut Rng) -> Vec<u8> {
    let mut code: Vec<u8> = Vec::with_capacity(256);
    let mut jds: Vec<usize> = Vec::new();
    let blocks = 2 + rng.pick(6);
    let mut b = 0usize;
    while b < blocks {
        if b > 0 {
            jds.push(code.len());
            code.push(0x5b);
        }
        let ops = 3 + rng.pick(14);
        let mut i = 0usize;
        while i < ops {
            match rng.pick(36) {
                0 => code.push(0x5f),
                1 | 2 => {
                    code.push(0x60);
                    let v = match rng.pick(6) {
                        0 => 0,
                        1 => 1,
                        2 => 2,
                        3 => 0x20,
                        4 => 0x40,
                        _ => (rng.next() & 0xff) as u8,
                    };
                    code.push(v);
                }
                3 => {
                    let n = 1 + rng.pick(8);
                    code.push(0x5f + (n as u8));
                    let mut k = 0usize;
                    while k < n {
                        code.push((rng.next() & 0xff) as u8);
                        k += 1;
                    }
                }
                4 => {
                    let n = 9 + rng.pick(24);
                    code.push(0x5f + (n as u8));
                    let fill = match rng.pick(4) {
                        0 => 0xffu8,
                        1 => 0x5bu8,
                        2 => 0x00u8,
                        _ => 0x80u8,
                    };
                    let mut k = 0usize;
                    while k < n {
                        code.push(if rng.pick(3) == 0 { fill } else { (rng.next() & 0xff) as u8 });
                        k += 1;
                    }
                }
                5..=7 => code.push(0x80 + (rng.pick(6) as u8)),
                8..=10 => code.push(0x90 + (rng.pick(6) as u8)),
                11 => code.push(0x50),
                12 => code.push(0x01),
                13 => code.push(0x02),
                14 => code.push(0x03),
                15 => code.push(0x04),
                16 => code.push(0x05),
                17 => code.push(0x06),
                18 => code.push(0x07),
                19 => code.push(0x08),
                20 => code.push(0x09),
                21 => code.push(0x0b),
                22 => code.push(0x10 + (rng.pick(6) as u8)),
                23 => code.push(0x16 + (rng.pick(4) as u8)),
                24 => code.push(0x1a + (rng.pick(5) as u8)),
                25 => code.push(0x51),
                26 => code.push(0x52),
                27 => code.push(0x53),
                28 => code.push(0x58),
                29 => code.push(0x38),
                30 => code.push(0x35),
                31 => code.push(0x36),
                32 => code.push(0x5a),
                33 => code.push(0x54),
                34 => code.push(0x55),
                _ => code.push(0x20),
            }
            i += 1;
        }
        if !jds.is_empty() && rng.pick(3) != 0 {
            let target = if rng.pick(8) == 0 {
                rng.pick(code.len() + 4)
            } else {
                jds[rng.pick(jds.len())]
            };
            if target < 256 {
                code.push(0x60);
                code.push(target as u8);
            } else {
                code.push(0x61);
                code.push((target >> 8) as u8);
                code.push((target & 0xff) as u8);
            }
            code.push(if rng.pick(4) == 0 { 0x56 } else { 0x57 });
        }
        b += 1;
    }
    if rng.pick(2) == 0 {
        code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    }
    code
}

#[test]
fn differential_random_programs_match_plain_interpreter() {
    let spec = Spec::osaka();
    let mut rng = Rng(0x2026_1222_feed_beef);
    let input = [0x12u8; 64];
    let mut seed = 0usize;
    while seed < 600 {
        let code = gen_random_program(&mut rng);
        for gas in [15u64, 50, 200, 2500, 50_000] {
            let plain = run_engine_once(spec, code.as_slice(), &input, gas, 0);
            let predec = run_engine_once(spec, code.as_slice(), &input, gas, 1);
            let fast = run_engine_once(spec, code.as_slice(), &input, gas, 2);
            assert_eq!(plain, predec, "predec diff seed={} gas={}", seed, gas);
            assert_eq!(plain, fast, "fast diff seed={} gas={}", seed, gas);
        }
        seed += 1;
    }
}
