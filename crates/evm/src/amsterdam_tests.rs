use u256::U256;

#[cfg(not(feature = "rattle"))]
use crate::chosen::contest::{check_case, single};
use crate::{
    create_address, Address, Authorization, BlockEnv, Env, ExitStatus, FrameResult, IdentityOnly, InMemoryDb, Journal, Log, Machine, Message, NoNatives, Opening, Spec,
    RecoverAuthority, StateDiff, TxEnv, B256,
};
use vectors::MOVES;

#[path = "tests/amsterdam_vectors.rs"]
mod vectors;

pub struct Nobody;

impl RecoverAuthority for Nobody {
    fn recover(&self, _digest: &B256, _y_parity: u8, _r: &U256, _s: &U256) -> Option<Address> {
        None
    }
}

struct Signer(Address);

impl RecoverAuthority for Signer {
    fn recover(&self, _digest: &B256, _y_parity: u8, _r: &U256, _s: &U256) -> Option<Address> {
        Some(self.0)
    }
}

const CALLER: Address = [0x11; 20];
const FIRST: Address = [0xa1; 20];
const SECOND: Address = [0xa2; 20];
const FAR: Address = [0xee; 20];
const SLOT: u64 = 97_920;
const ACCOUNT: u64 = 183_600;
const DELEGATION: u64 = 35_190;

struct Ran {
    result: FrameResult,
    accounts: Vec<Address>,
    slots: Vec<(Address, U256)>,
    logs: Vec<Log>,
    diff: StateDiff,
}

fn word(value: u64) -> U256 {
    U256::from_u64(value)
}

struct Extra<'a> {
    listed: &'a [(Address, u64)],
    authorizations: &'a [Authorization],
    signer: Address,
}

fn run(to: Option<Address>, first: &[u8], second: &[u8], rich: U256, value: u64, gas: (u64, u64)) -> Ran {
    run_with(to, first, second, rich, value, gas, &Extra { listed: &[], authorizations: &[], signer: FAR })
}

fn run_with(to: Option<Address>, first: &[u8], second: &[u8], rich: U256, value: u64, (gas_limit, state_gas): (u64, u64), extra: &Extra) -> Ran {
    let mut db = InMemoryDb::new();
    db.set_account(&CALLER, word(1_000_000), 0);
    db.set_account(&FIRST, word(100), 1);
    db.set_account(&SECOND, rich, 1);
    let _ = db.set_code(&FIRST, first);
    let _ = db.set_code(&SECOND, second);
    let block = BlockEnv {
        number: 1,
        coinbase: [0x33; 20],
        timestamp: 1,
        gas_limit: 30_000_000,
        basefee: word(7),
        prevrandao: [0; 32],
        blob_basefee: word(1),
        slot_number: 9,
    };
    let env = Env { chain_id: 1, block, tx: TxEnv { origin: CALLER, gas_price: word(7), blob_hashes: Vec::new() } };
    let mut machine = Machine::new(Spec::amsterdam());
    let mut journal = Journal::new(db);
    journal.record_touches(true);
    let input = if to.is_none() { first } else { &[] };
    let message = Message { caller: CALLER, to, value: word(value), input, gas_limit };
    let opening = Opening { state_gas, authorizations: extra.authorizations };
    for (address, key) in extra.listed {
        journal.list_slot(address, word(*key));
    }
    let precompiles = IdentityOnly { warm_low_addresses: 17, warm_p256: true };
    let result = machine.open(&mut journal, &env, &precompiles, &NoNatives, &message, &opening, &Signer(extra.signer));
    journal.bury();
    let (accounts, slots) = journal.take_touches();
    let logs = journal.take_logs();
    Ran { result, accounts, slots, logs, diff: journal.finalize() }
}

fn call(target: &Address, value: u8) -> Vec<u8> {
    let mut code = vec![0x5f, 0x5f, 0x5f, 0x5f, 0x60, value, 0x73];
    code.extend_from_slice(target);
    code.extend_from_slice(&[0x5a, 0xf1]);
    code
}

fn about(op: u8, target: &Address) -> Vec<u8> {
    let mut code = vec![0x73];
    code.extend_from_slice(target);
    code.push(op);
    code
}

#[test]
fn every_operand_moves_the_right_words_in_every_engine() {
    assert_eq!(MOVES.len(), 768);
    for (op, operand, moves) in MOVES {
        let needs = moves.map_or(240, |(_, lower)| lower + (*op != 0xe6) as usize);
        for height in [needs - 1, needs, 260] {
            let mut stack: Vec<u64> = (0..height as u64).map(|index| index + 1000).collect();
            let mut code: Vec<u8> = stack.iter().flat_map(|value| [0x61, (value >> 8) as u8, *value as u8]).collect();
            code.extend_from_slice(&[*op, *operand]);
            let top = height - 1;
            match moves {
                Some((_, lower)) if height >= needs && *op == 0xe6 => stack.push(stack[height - lower]),
                Some((upper, lower)) if height >= needs => stack.swap(top - upper, top - lower),
                _ => stack.clear(),
            }
            for index in 0..height + (*op == 0xe6) as usize {
                let at = index * 32;
                code.extend_from_slice(&[0x61, (at >> 8) as u8, at as u8, 0x52]);
            }
            code.extend_from_slice(&[0x59, 0x5f, 0xf3]);
            let expected: Vec<u8> = stack.iter().rev().flat_map(|value| word(*value).to_be_bytes()).collect();
            let ran = run(Some(FIRST), code.as_slice(), &[], word(0), 0, (1_000_000, 0));
            assert_eq!(ran.result.status == ExitStatus::Success, !stack.is_empty(), "{op:x} {operand} {height}");
            assert!(ran.result.output == expected, "{op:x} {operand} {height}");
            #[cfg(not(feature = "rattle"))]
            assert_eq!(check_case(&single(Spec::amsterdam(), code, 1_000_000)).concat(), "", "{op:x} {operand} {height}");
        }
    }
}

#[test]
fn an_operand_past_the_end_reads_as_zero() {
    let mut code: Vec<u8> = (0..160u8).flat_map(|value| [0x60, value]).collect();
    code.push(0xe6);
    assert_eq!(run(Some(FIRST), code.as_slice(), &[], word(0), 0, (100_000, 0)).result.status, ExitStatus::Success);
    code.truncate(144 * 2);
    code.push(0xe6);
    assert_ne!(run(Some(FIRST), code.as_slice(), &[], word(0), 0, (100_000, 0)).result.status, ExitStatus::Success);
}

#[test]
fn what_a_reverted_frame_reached_stays_listed() {
    let mut first = vec![0x60, 1, 0x54];
    first.extend_from_slice(&call(&SECOND, 0));
    let mut second = vec![0x60, 5, 0x54];
    second.extend_from_slice(&about(0x31, &FAR));
    second.extend_from_slice(&[0x5f, 0x5f, 0xfd]);
    let ran = run(Some(FIRST), &first, &second, word(0), 0, (1_000_000, 0));
    assert_eq!(ran.result.status, ExitStatus::Success);
    assert_eq!(ran.accounts, vec![FIRST, SECOND, FAR]);
    assert_eq!(ran.slots, vec![(FIRST, word(1)), (SECOND, word(5))]);
}

#[test]
fn what_could_not_be_paid_for_is_not_listed() {
    for op in [0x31u8, 0x3f, 0x3b] {
        let price = 3 + 3000 + if op == 0x3b { 100 } else { 0 };
        let code = about(op, &FAR);
        assert_eq!(run(Some(FIRST), &code, &[], word(0), 0, (price - 1, 0)).accounts, vec![FIRST]);
        assert_eq!(run(Some(FIRST), &code, &[], word(0), 0, (price, 0)).accounts, vec![FIRST, FAR]);
    }
    let read = [0x60, 1, 0x54];
    assert!(run(Some(FIRST), &read, &[], word(0), 0, (2102, 0)).slots.is_empty());
    assert_eq!(run(Some(FIRST), &read, &[], word(0), 0, (2103, 0)).slots, vec![(FIRST, word(1))]);
    let write = [0x60, 1, 0x60, 1, 0x55];
    assert!(run(Some(FIRST), &write, &[], word(0), 0, (2306, 0)).slots.is_empty());
    assert_eq!(run(Some(FIRST), &write, &[], word(0), 0, (2307, 0)).slots, vec![(FIRST, word(1))]);
    let paid = call(&FAR, 1);
    let before = 4 * 2 + 3 + 3 + 2;
    assert_eq!(run(Some(FIRST), &paid, &[], word(0), 0, (before + 14_299, 0)).accounts, vec![FIRST]);
    assert_eq!(run(Some(FIRST), &paid, &[], word(0), 0, (before + 14_300, 0)).accounts, vec![FIRST, FAR]);
}

#[test]
fn state_gas_comes_back_when_a_frame_fails() {
    let store = [0x60, 1, 0x60, 1, 0x55, 0x00];
    let spent = 3 + 3 + 2100 + 10_000;
    for (reserve, spill) in [(200_000, 0), (SLOT, 0), (SLOT - 1, 1), (0, SLOT)] {
        let ran = run(Some(FIRST), &store, &[], word(0), 0, (500_000, reserve));
        assert_eq!((ran.result.gas_left, ran.result.state_gas_left), (500_000 - spent - spill, reserve.saturating_sub(SLOT)));
        assert_eq!(ran.result.state_gas_used, SLOT as i64);
    }
    let mut first = call(&SECOND, 0);
    first.push(0x00);
    let fails = [0x60, 1, 0x60, 1, 0x55, 0x5f, 0x5f, 0xfd];
    for reserve in [0, 50_000, 200_000] {
        let ran = run(Some(FIRST), &first, &fails, word(0), 0, (500_000, reserve));
        let calling = 4 * 2 + 3 + 3 + 2 + 3000;
        assert_eq!((ran.result.gas_left, ran.result.state_gas_left), (500_000 - calling - spent - 4, reserve));
        assert_eq!(ran.result.state_gas_used, 0);
    }
}

#[test]
fn a_contract_that_ends_in_its_first_transaction_keeps_its_balance() {
    let born = create_address(&CALLER, 0);
    let may_end_itself = [0x60, 1, 0x60, 1, 0x55, 0x30, 0xff];
    let ran = run(None, &may_end_itself, &[], word(0), 7, (1_000_000, 0));
    assert_eq!(ran.result.status, ExitStatus::Success);
    let left = ran.diff.accounts.iter().find(|account| account.address == born).unwrap();
    assert_eq!((left.info.balance, left.info.nonce, left.info.code_hash), (word(7), 0, crate::KECCAK_EMPTY));
    assert!(left.storage.iter().all(|(_, value)| value.is_zero()));
    assert!(!ran.diff.destroyed.contains(&born));
    assert_eq!(ran.logs.len(), 1);
    let ran = run(None, &about(0xff, &FAR), &[], word(0), 7, (1_000_000, 0));
    let heir = ran.diff.accounts.iter().find(|account| account.address == FAR).unwrap();
    assert_eq!((heir.info.balance, ran.logs.len()), (word(7), 2));
    assert!(ran.diff.accounts.iter().all(|account| account.address != born));
}

#[test]
fn a_balance_that_cannot_exist_ends_the_unit() {
    let almost = U256::MAX;
    for code in [call(&SECOND, 1), about(0xff, &SECOND)] {
        let ran = run(Some(FIRST), &code, &[], almost, 0, (1_000_000, 0));
        assert!(ran.result.impossible);
        assert!(!run(Some(FIRST), &code, &[], word(0), 0, (1_000_000, 0)).result.impossible);
    }
    assert!(run(Some(SECOND), &[], &[], almost, 1, (1_000_000, 0)).result.impossible);
    let mut nested = call(&FIRST, 0);
    nested.push(0x00);
    let ran = run(Some(SECOND), &call(&SECOND, 1), &nested, almost, 0, (1_000_000, 0));
    assert!(ran.result.impossible);
}

fn transfer(from: &Address, to: &Address, value: u64) -> Log {
    let mut address = [0xff; 20];
    address[19] = 0xfe;
    let padded = |address: &Address| {
        let mut topic = [0u8; 32];
        topic[12..].copy_from_slice(address);
        topic
    };
    Log {
        address,
        topics: [keccak::keccak256(b"Transfer(address,address,uint256)"), padded(from), padded(to), [0; 32]],
        topic_count: 3,
        data: word(value).to_be_bytes().to_vec(),
    }
}

#[test]
fn every_transfer_of_value_leaves_a_log_unless_its_frame_fails() {
    let mut first = call(&SECOND, 1);
    first.push(0x00);
    let gas = (1_000_000, 0);
    let sent = transfer(&CALLER, &FIRST, 3);
    let inner = transfer(&FIRST, &SECOND, 1);
    let logs = |second: &[u8]| run(Some(FIRST), &first, second, word(5), 3, gas).logs;
    assert_eq!(logs(&[0x00]), [sent.clone(), inner.clone()]);
    assert_eq!(logs(&about(0xff, &FAR)), [sent.clone(), inner, transfer(&SECOND, &FAR, 6)]);
    let mut nested = call(&FAR, 1);
    nested.extend_from_slice(&[0x5f, 0x5f, 0xfd]);
    assert_eq!(logs(&nested), [sent]);
    let mut to_itself = vec![0x34, 0x15, 0x60, 6, 0x57, 0x00, 0x5b];
    to_itself.extend_from_slice(&call(&FIRST, 1));
    let ran = run(Some(FIRST), &to_itself, &[], word(0), 0, gas);
    assert_eq!((ran.result.status, ran.logs), (ExitStatus::Success, Vec::new()));
}

#[test]
fn a_new_account_and_its_code_are_paid_in_state_gas() {
    let gas = (1_000_000, 500_000);
    let spent = |ran: &Ran| (ran.result.status, 1_000_000 - ran.result.gas_left, ran.result.state_gas_used);
    let ends = run(Some(FIRST), &about(0xff, &FAR), &[], word(0), 0, gas);
    assert_eq!(spent(&ends), (ExitStatus::Success, 3 + 5_000 + 3_000 + 9_000, ACCOUNT as i64));
    let known = run(Some(FIRST), &about(0xff, &SECOND), &[], word(1), 0, gas);
    assert_eq!(spent(&known), (ExitStatus::Success, 3 + 5_000 + 3_000, 0));
    let deployed = run(None, &[0x60, 33, 0x5f, 0xf3], &[], word(0), 0, gas);
    assert_eq!(spent(&deployed), (ExitStatus::Success, 3 + 2 + 6 + 12, (ACCOUNT + 33 * 1_530) as i64));
    let mut makes = vec![0x63, 0x5f, 0x5f, 0xfd, 0x00, 0x5f, 0x52, 0x60, 4, 0x60, 28, 0x5f, 0xf0, 0x00];
    let undone = run(Some(FIRST), &makes, &[], word(0), 0, gas);
    let around = 3 + 2 + 3 + 3 + 3 + 3 + 2 + 12_000 + 2;
    assert_eq!(spent(&undone), (ExitStatus::Success, around + 4, 0));
    assert_eq!(undone.result.state_gas_left, 500_000);
    makes[3] = 0xf3;
    assert_eq!(spent(&run(Some(FIRST), &makes, &[], word(0), 0, gas)), (ExitStatus::Success, around + 4, ACCOUNT as i64));
}

fn pointer(to: &Address) -> Vec<u8> {
    let mut code = vec![0xef, 1, 0];
    code.extend_from_slice(to);
    code
}

#[test]
fn a_delegate_costs_what_its_warmth_says() {
    for (delegate, cost) in [(CALLER, 100), (FAR, 3_000)] {
        let ran = run(Some(FIRST), &pointer(&delegate), &[], word(0), 0, (10_000, 0));
        assert_eq!((ran.result.status, ran.result.gas_left), (ExitStatus::Success, 10_000 - cost));
        assert_eq!(ran.accounts.contains(&delegate), true);
    }
}

#[test]
fn an_authority_pays_once_for_its_account_and_once_for_its_code() {
    let signed = |nonce: u64| Authorization { chain_id: U256::ONE, address: SECOND, nonce, y_parity: 0, r: U256::ONE, s: U256::ONE };
    let twice = [signed(0), signed(1)];
    let spent = |to: Address, value: u64, signer: Address, authorizations: &[Authorization]| {
        let ran = run_with(Some(to), &[], &[], word(0), value, (1_000_000, 500_000), &Extra { listed: &[], authorizations, signer });
        assert_eq!(ran.result.status, ExitStatus::Success);
        (1_000_000 - ran.result.gas_left, ran.result.state_gas_used as u64)
    };
    assert_eq!(spent(FIRST, 0, FAR, &twice[..1]), (9_000, ACCOUNT + DELEGATION));
    assert_eq!(spent(FIRST, 0, FAR, &twice), (9_000, ACCOUNT + DELEGATION));
    assert_eq!(spent(FIRST, 0, FAR, &[signed(5)]), (0, 0));
    assert_eq!(spent(FIRST, 0, FIRST, &[signed(1)]), (9_000 + 3_000, DELEGATION));
    assert_eq!(spent(FIRST, 1, FIRST, &[signed(1)]), (3_000, DELEGATION));
}

#[test]
fn a_listed_slot_is_warm_and_counts_only_when_used() {
    let listed = [(FIRST, 1), (FIRST, 2), (FAR, 3)];
    let extra = Extra { listed: &listed, authorizations: &[], signer: FAR };
    let twice = [0x60, 1, 0x54, 0x60, 1, 0x54, 0x00];
    let ran = run_with(Some(FIRST), &twice, &[], word(0), 0, (1_000, 0), &extra);
    assert_eq!((ran.result.status, ran.result.gas_left), (ExitStatus::Success, 1_000 - 2 * 103));
    assert_eq!((ran.accounts, ran.slots), (vec![FIRST], vec![(FIRST, word(1))]));
}

#[test]
fn a_contract_that_ends_in_its_first_transaction_keeps_no_code() {
    let born = create_address(&FIRST, 1);
    let mut first = vec![0x6a, 0x62, 0x30, 0xff, 0x00, 0x5f, 0x52, 0x60, 3, 0x60, 29, 0xf3];
    first.extend_from_slice(&[0x5f, 0x52, 0x60, 11, 0x60, 21, 0x60, 9, 0xf0, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x85, 0x5a, 0xf1, 0x00]);
    let ran = run(Some(FIRST), &first, &[], word(0), 0, (1_000_000, 1_000_000));
    assert_eq!(ran.result.status, ExitStatus::Success);
    let left = ran.diff.accounts.iter().find(|account| account.address == born).unwrap();
    assert_eq!((left.info.balance, left.info.nonce, left.info.code_hash), (word(9), 0, crate::KECCAK_EMPTY));
}

#[test]
fn touched_slots_come_in_the_order_of_their_numbers() {
    let mut journal = Journal::new(InMemoryDb::new());
    journal.record_touches(true);
    let account = journal.load_account(&FIRST);
    let sorted = [U256([1, 0, 0, 0]), U256([2, 0, 0, 0]), U256([0, 1, 0, 0]), U256([1, 1, 0, 0]), U256([0, 0, 1, 0]), U256([5, 5, 5, 1])];
    for index in [5, 2, 0, 4, 1, 3, 0] {
        journal.note_slot(account, sorted[index], true);
    }
    assert_eq!(journal.take_touches().1, sorted.map(|key| (FIRST, key)));
}
