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
            slot_number: ENV_NUMBER + 1,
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
    let plain = original.script(&cancun, Fork::Cancun).unwrap().1;
    let image = original.freeze();
    let thawed = crate::Bytecode::thaw(&image);
    assert!(thawed.analyzed());
    assert!(same(thawed.bytes(), code.as_slice()));
    assert_eq!(thawed.padded().len(), original.padded().len());
    let thawed_plain = thawed.script(&cancun, Fork::Cancun).unwrap().1;
    let mut pc: usize = 0;
    while pc < code.len() + 8 {
        assert_eq!(thawed_plain.lookup(pc), plain.lookup(pc));
        pc += 1;
    }
    let clz = original.script(&osaka, Fork::Osaka).unwrap().1;
    let both = crate::Bytecode::thaw(&original.freeze());
    let thawed_clz = both.script(&cancun, Fork::Osaka).unwrap().1;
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
        assert!(crate::kcache::keccak_cached(input.as_slice()) == U256::from_be_bytes(&keccak::keccak256(input.as_slice())));
    }
    let short = [0x5au8; 32];
    let mut padded = [0u8; 64];
    padded[0..32].copy_from_slice(&short);
    assert!(crate::kcache::keccak_cached(&short) == U256::from_be_bytes(&keccak::keccak256(&short)));
    assert!(crate::kcache::keccak_cached(&padded) == U256::from_be_bytes(&keccak::keccak256(&padded)));
    assert!(crate::kcache::keccak_cached(&short) == U256::from_be_bytes(&keccak::keccak256(&short)));
    let odd = [7u8; 40];
    assert!(crate::kcache::keccak_cached(&odd) == U256::from_be_bytes(&keccak::keccak256(&odd)));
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
                    if crate::kcache::keccak_cached(input.as_slice()) != U256::from_be_bytes(&keccak::keccak256(input.as_slice())) {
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

#[test]
fn a_store_that_is_given_up_leaves_its_slot_read() {
    let keys = script_keys();
    let mut journal = crate::Journal::new(script_db(&script_keys()));
    journal.set_tracing(true);
    let account = journal.load_account(&SCRIPT_OWNER);
    let checkpoint = journal.checkpoint();
    let _ = journal.sstore(account, keys[0], U256::from_u64(9));
    journal.revert(checkpoint);
    let (value, _, tag) = journal.sload_traced(account, keys[0]);
    assert!(value == keys[0]);
    assert!(!journal.trace_live(tag));
    assert!(journal.symbols().iter().all(|symbol| symbol.pinned));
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

#[test]
fn short_branch_input() {
    assert_eq!(crate::dead_end_reach(&[0x60], usize::MAX, 0), None);
    assert_eq!(crate::dead_end_reach(&[0xfd], usize::MAX, 0), Some(2));
}

#[test]
fn oversized_topic_count() {
    let log = crate::Log { address: [0; 20], topics: [[1; 32]; 4], topic_count: usize::MAX, data: Vec::new() };
    assert_eq!(log.topics(), &log.topics[..]);
}

#[test]
fn missing_block_rank() {
    let code = crate::Bytecode::new(&[0x00]);
    let table = crate::opcode::build_table(&Spec::cancun());
    let (_, analysis) = code.script(&table, Fork::Cancun).unwrap();
    assert_eq!(analysis.block_at(u32::MAX), 0);
    assert_eq!(analysis.holding(usize::MAX), 0);
    assert_eq!(analysis.start_of(u32::MAX), None);
}

#[test]
fn creation_revert_discards_synthetic_slots() {
    let address = [1u8; 20];
    let mut db = InMemoryDb::new();
    db.set_account(&address, U256::ONE, 0);
    db.set_storage(&address, U256::ZERO, U256::ONE);
    let mut journal = Journal::new(db);
    let account = journal.load_account(&address);
    assert!(!journal.has_collision(account, false));
    let mark = journal.checkpoint();
    journal.mark_created(account);
    assert_eq!(journal.sload(account, U256::ZERO), (U256::ZERO, true));
    journal.revert(mark);
    assert_eq!(journal.sload(account, U256::ZERO), (U256::ONE, true));
}

#[test]
fn first_access_after_stamp_rollover_is_cold() {
    let mut journal = Journal::new(InMemoryDb::new());
    let account = journal.load_account(&[2u8; 20]);
    journal.warm_account(account);
    journal.sload(account, U256::ONE);
    journal.renumber(u32::MAX as u64);
    journal.end_tx();
    assert!(journal.warm_account(account));
    assert!(journal.sload(account, U256::ZERO).1);
    assert!(journal.sload(account, U256::ONE).1);
}

#[test]
fn shuffle_rejects_oversized_stack_height() {
    let mut stack = [U256::ZERO; crate::host::STACK_LIMIT];
    assert_eq!(
        crate::amsterdam::shuffle(0xe7, 0, &mut stack, crate::host::STACK_LIMIT + 1),
        Err(crate::HaltReason::StackOverflow)
    );
    assert_eq!(
        crate::amsterdam::shuffle(0xe8, 0, &mut stack, crate::host::STACK_LIMIT + 1),
        Err(crate::HaltReason::StackOverflow)
    );
}

#[test]
fn traced_spent_handles_high_gas_without_overflow() {
    let before = crate::gas::Meter { gas: 1u64 << 63, reserve: crate::gas::Reserve::of(0) };
    let after = crate::gas::Meter { gas: (1u64 << 63) - 3, reserve: crate::gas::Reserve::of(0) };
    assert_eq!(crate::traced::spent(&before, &after, 0), (3, 0));
    let low = crate::gas::Meter { gas: 1, reserve: crate::gas::Reserve::of(0) };
    assert_eq!(crate::traced::spent(&before, &low, 0), ((1u64 << 63) - 1, 0));
}
