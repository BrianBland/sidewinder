use crate::speculate;
use crate::Capture;
use crate::system_call;
use crate::take_touched;
use crate::AccountWrite;
use crate::BlockContext;
use crate::Estimate;
use crate::GasUse;
use crate::Room;
use crate::Simulated;
use crate::Simulation;
use crate::Simulator;
use crate::Speculation;
use crate::Touched;
use crate::TxError;
use evm::Address;
use evm::BlockEnv;
use evm::InMemoryDb;
use evm::Journal;
use evm::Machine;
use evm::NoNatives;
use evm::Spec;
use u256::U256;

const SENDER: Address = [0x71; 20];
const OUTER: Address = [0x72; 20];
const INNER: Address = [0x73; 20];
const COINBASE: Address = [0x74; 20];
const SLOT_NUMBER: u64 = 0x1234_5678;
const BASE_FEE: u64 = 50;
const TIP: u64 = 9;
const TX_BASE: u64 = 12_000;
const TO_COLD: u64 = 3_000;
const STATE_OF_A_SLOT: u64 = 97_920;
const STATE_OF_AN_ACCOUNT: u64 = 183_600;

fn number(out: &mut Vec<u8>, value: u64) {
    let bytes = value.to_be_bytes();
    let bytes = &bytes[(value.leading_zeros() / 8) as usize..];
    if bytes.len() == 1 && bytes[0] < 0x80 {
        out.push(bytes[0]);
    } else {
        out.push(0x80 + bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
}

fn sent(gas: u64) -> Vec<u8> {
    let mut fields: Vec<u8> = Vec::new();
    for value in [1, 0, TIP, BASE_FEE + TIP, gas] {
        number(&mut fields, value);
    }
    fields.push(0x94);
    fields.extend_from_slice(&OUTER);
    fields.extend_from_slice(&[0x80, 0x80, 0xc0, 0x80]);
    for word in [[0x51u8; 32], [0x17; 32]] {
        fields.push(0xa0);
        fields.extend_from_slice(&word);
    }
    let mut raw = vec![2, 0xf8, fields.len() as u8];
    raw.extend_from_slice(&fields);
    raw
}

fn context(spec: Spec, coinbase: Address) -> BlockContext {
    let block = BlockEnv {
        number: 1,
        coinbase,
        timestamp: 1,
        gas_limit: 60_000_000,
        basefee: U256::from_u64(BASE_FEE),
        prevrandao: [0; 32],
        blob_basefee: U256::ONE,
        slot_number: SLOT_NUMBER,
    };
    BlockContext::ethereum(1, spec, block)
}

fn state(outer: &[u8], inner: &[u8]) -> InMemoryDb {
    let mut db = InMemoryDb::new();
    db.set_account(&SENDER, U256::from_u64(1 << 60), 0);
    db.set_account(&OUTER, U256::ZERO, 1);
    let _ = db.set_code(&OUTER, outer);
    let _ = db.set_code(&INNER, inner);
    db
}

fn both(context: &BlockContext, raw: &[u8], state: impl Fn() -> InMemoryDb) -> [Speculation; 2] {
    let mut machine = Machine::new(context.spec);
    let (relative, _) = speculate(&mut machine, context, &NoNatives, state(), raw, Some(&SENDER), Capture::Reads);
    let (absolute, _) = speculate(&mut machine, context, &NoNatives, state(), raw, Some(&SENDER), Capture::Absolute);
    [relative, absolute]
}

fn write_of<'s>(speculation: &'s Speculation, address: &Address) -> Option<&'s AccountWrite> {
    speculation.writes.iter().find(|write| write.address == *address)
}

fn word(value: u64) -> U256 {
    U256::from_u64(value)
}

fn outer_code() -> Vec<u8> {
    let mut code = vec![0x4b, 0x5f, 0x55, 0x60, 5, 0x54, 0x50, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73];
    code.extend_from_slice(&INNER);
    code.extend_from_slice(&[0x5a, 0xf1, 0x00]);
    code
}

const INNER_CODE: [u8; 7] = [0x60, 7, 0x54, 0x5f, 0x5f, 0xfd, 0x00];

#[test]
fn a_speculation_has_both_sums_and_lists_what_reverted_frames_touched() {
    let context = context(Spec::amsterdam(), COINBASE);
    let outer = outer_code();
    let [relative, absolute] = both(&context, &sent(1_000_000), || state(&outer, &INNER_CODE));
    let store = 2 + 2 + 2_100 + 10_000;
    let read = 3 + 2_100 + 2;
    let call = 5 * 2 + 3 + 2 + 3_000;
    let inner = 3 + 2_100 + 2 * 2;
    let execution = TX_BASE + TO_COLD + store + read + call + inner;
    let touched = Touched {
        accounts: vec![SENDER, OUTER, INNER, COINBASE],
        slots: vec![(OUTER, U256::ZERO), (OUTER, word(5)), (INNER, word(7))],
    };
    for speculation in [&relative, &absolute] {
        assert!(speculation.result.as_ref().is_ok_and(|outcome| outcome.success));
        assert_eq!((speculation.gas.execution, speculation.gas.state), (execution, STATE_OF_A_SLOT));
        assert_eq!(speculation.gas.charged, execution + STATE_OF_A_SLOT);
        assert_eq!(speculation.touched, touched);
        let stored = write_of(speculation, &OUTER).map(|write| (write.storage[0].key, write.storage[0].value));
        assert_eq!(stored, Some((U256::ZERO, word(SLOT_NUMBER))));
        assert!(write_of(speculation, &INNER).is_none());
    }
    let tip = word(TIP * relative.gas.charged);
    assert!(relative.credits.contains(&(COINBASE, tip)));
    assert!(write_of(&relative, &COINBASE).is_none());
    assert_eq!(write_of(&absolute, &COINBASE).and_then(|write| write.balance), Some(tip));
}

#[test]
fn earlier_forks_list_nothing_and_have_one_sum() {
    let context = context(Spec::osaka(), COINBASE);
    let outer = [0x60, 5, 0x54, 0x50, 0x00];
    for speculation in both(&context, &sent(100_000), || state(&outer, &[])) {
        assert_eq!(speculation.touched, Touched::default());
        assert_eq!((speculation.gas.charged, speculation.gas.execution, speculation.gas.state), (23_105, 23_105, 0));
    }
}

#[test]
fn a_destroyed_coinbase_keeps_its_tip() {
    let child = evm::create_address(&OUTER, 1);
    let context = context(Spec::amsterdam(), child);
    let outer = [0x61, 0x33, 0xff, 0x5f, 0x52, 0x60, 2, 0x60, 30, 0x5f, 0xf0, 0];
    for wealth in [0u64, 7] {
        let state = || {
            let mut db = state(&outer, &[]);
            if wealth != 0 {
                db.set_account(&child, word(wealth), 0);
            }
            db
        };
        let [relative, absolute] = both(&context, &sent(1_000_000), state);
        let tip = word(TIP * relative.gas.charged);
        assert_eq!(relative.gas, absolute.gas);
        assert_eq!(relative.gas.state, if wealth == 0 { STATE_OF_AN_ACCOUNT } else { 0 });
        assert_eq!(relative.touched, absolute.touched);
        assert!(relative.credits.contains(&(child, tip)));
        let written = write_of(&absolute, &child);
        assert_eq!(written.and_then(|write| write.balance), Some(tip));
        assert!(written.is_some_and(|write| write.nonce.is_none() && write.code.is_none() && write.storage.is_empty()));
    }
}

#[test]
fn balances_no_chain_could_hold_end_the_run_without_a_trace() {
    let context = context(Spec::amsterdam(), COINBASE);
    let outer = outer_code();
    let rich = || {
        let mut db = state(&outer, &INNER_CODE);
        db.set_account(&COINBASE, U256::MAX, 0);
        db
    };
    let mut machine = Machine::new(context.spec);
    let (speculation, _) = speculate(&mut machine, &context, &NoNatives, rich(), &sent(1_000_000), Some(&SENDER), Capture::Absolute);
    assert!(matches!(speculation.result, Err(TxError::ImpossibleState)));
    assert!(speculation.writes.is_empty() && speculation.touched == Touched::default());
}

#[test]
fn a_system_call_has_state_gas_of_its_own() {
    let store_and_tell = [0x60, 1, 0x5f, 0x55, 0x5a, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3];
    let mut told = Vec::new();
    for spec in [Spec::amsterdam(), Spec::osaka()] {
        let context = context(spec, COINBASE);
        let mut journal = Journal::new(state(&store_and_tell, &[]));
        journal.record_touches(true);
        let mut machine = Machine::new(spec);
        let output = system_call(&mut machine, &mut journal, &context, &NoNatives, &OUTER, &[]);
        assert_eq!(take_touched(&mut journal).accounts, [OUTER]);
        assert!(matches!(system_call(&mut machine, &mut journal, &context, &NoNatives, &COINBASE, &[]), Err(TxError::SystemCallWithoutCode)));
        assert_eq!(take_touched(&mut journal).accounts, [COINBASE]);
        told.push(output.ok().and_then(|output| output.last_chunk::<8>().map(|tail| u64::from_be_bytes(*tail))));
    }
    assert_eq!(told, [Some(30_000_000 - 12_107), Some(30_000_000 - 22_107)]);
}

#[test]
fn a_block_has_room_for_each_sum_apart() {
    let context = context(Spec::amsterdam(), COINBASE);
    let whole = Room::whole(&context);
    let used = GasUse { charged: 50_000_000, execution: 10_000_000, state: 40_000_000 };
    let left = whole.less(used, 0);
    assert_eq!((left.execution, left.state), (50_000_000, 20_000_000));
    assert_eq!(left.admits(&context.spec, 20_000_000, 0), Ok(()));
    assert_eq!(left.admits(&context.spec, 20_000_001, 0), Err(TxError::StateGasAboveBlockRemainder));
    let full = whole.less(GasUse { charged: 0, execution: 50_000_000, state: 0 }, 0);
    assert_eq!(full.admits(&context.spec, 10_000_000, 0), Ok(()));
    assert_eq!(full.admits(&context.spec, 10_000_001, 0), Err(TxError::GasLimitAboveBlockRemainder));
}

#[test]
fn an_estimate_pays_for_new_state_and_little_more() {
    let context = || context(Spec::amsterdam(), COINBASE);
    let outer = outer_code();
    let call = |to: Address, value: u64| Simulation { from: SENDER, to: Some(to), value: word(value), input: Vec::new(), gas_price: U256::ZERO };
    let mut simulator = Simulator::over(context(), state(&outer, &INNER_CODE), &NoNatives);
    assert_eq!(simulator.gas_cap(), 60_000_000);
    let [spent, _] = both(&context(), &sent(1_000_000), || state(&outer, &INNER_CODE));
    match simulator.run(&call(OUTER, 0), 1_000_000) {
        Ok(Simulated::Success { gas_used, .. }) => assert_eq!(gas_used, spent.gas.charged),
        other => panic!("{:?}", other),
    }
    let enough = match simulator.estimate(&call(OUTER, 0), None) {
        Ok(Estimate::Gas(gas)) => gas,
        other => panic!("{:?}", other),
    };
    assert!(enough > STATE_OF_A_SLOT && enough < spent.gas.charged * 11 / 10);
    let succeeds = |gas: u64| both(&context(), &sent(gas), || state(&outer, &INNER_CODE))[1].result.as_ref().is_ok_and(|outcome| outcome.success);
    assert!(succeeds(enough));
    assert!(!succeeds(spent.gas.charged - STATE_OF_A_SLOT / 2));
    match simulator.estimate(&call([0x99; 20], 5), None) {
        Ok(Estimate::Gas(gas)) => assert!(gas > STATE_OF_AN_ACCOUNT && gas < STATE_OF_AN_ACCOUNT + 40_000),
        other => panic!("{:?}", other),
    }
}

#[test]
fn a_result_holds_only_while_every_field_it_read_is_the_same() {
    let base = context(Spec::prague(), [7; 20]);
    let changed = |change: fn(&mut BlockEnv)| {
        let mut other = base.clone();
        change(&mut other.block);
        other
    };
    let read: [(u8, BlockContext); 4] = [
        (evm::ENV_NUMBER, changed(|block| block.number += 1)),
        (evm::ENV_TIMESTAMP, changed(|block| block.timestamp += 12)),
        (evm::ENV_PREVRANDAO, changed(|block| block.prevrandao[31] ^= 1)),
        (evm::ENV_BLOB_BASEFEE, changed(|block| block.blob_basefee = U256::from_u64(2))),
    ];
    for (field, other) in read.iter() {
        assert!(crate::ContextStamp::of(&base, 0xff).admits(&base));
        assert!(!crate::ContextStamp::of(&base, *field).admits(other), "field {field}");
        assert!(crate::ContextStamp::of(&base, !*field).admits(other), "field {field}");
    }
    let always = [
        changed(|block| block.basefee = U256::from_u64(BASE_FEE + 1)),
        changed(|block| block.coinbase = [8; 20]),
        changed(|block| block.gas_limit += 1),
        changed(|block| block.slot_number += 1),
        context(Spec::amsterdam(), [7; 20]),
    ];
    assert!(always.iter().all(|other| !crate::ContextStamp::of(&base, 0).admits(other)));
}
