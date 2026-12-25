use crate::Estimate;
use crate::Simulated;
use crate::Simulation;
use crate::Simulator;
use crate::TxError;
use crate::TRANSFER_GAS;
use evm::Address;
use evm::BlockEnv;
use evm::InMemoryDb;
use evm::NoNatives;
use u256::U256;

const CALLER: Address = [0x11; 20];
const OUTER: Address = [0xaa; 20];
const INNER: Address = [0xbb; 20];
const WALLET: Address = [0xcc; 20];
const INNER_NEEDS: u64 = 50_000;

fn outer_code() -> Vec<u8> {
    let mut code: Vec<u8> = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73];
    code.extend_from_slice(&INNER);
    code.extend_from_slice(&[0x5a, 0xf1, 0x60, 0x31, 0x57]);
    code.extend_from_slice(&[0x63, 0xde, 0xad, 0xbe, 0xef, 0x60, 0x00, 0x52, 0x60, 0x04, 0x60, 0x1c, 0xfd]);
    code.extend_from_slice(&[0x5b, 0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    code
}

fn inner_code() -> Vec<u8> {
    let needs = INNER_NEEDS.to_be_bytes();
    vec![0x5a, 0x62, needs[5], needs[6], needs[7], 0x10, 0x60, 0x0d, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x00]
}

fn state(balance: u64) -> InMemoryDb {
    let mut db = InMemoryDb::new();
    db.set_account(&CALLER, U256::from_u64(balance), 7);
    db.set_account(&OUTER, U256::ZERO, 1);
    db.set_account(&INNER, U256::ZERO, 1);
    let _ = db.set_code(&OUTER, outer_code().as_slice());
    let _ = db.set_code(&INNER, inner_code().as_slice());
    db
}

fn block() -> BlockEnv {
    BlockEnv {
        number: 40_000_000,
        coinbase: [0x42; 20],
        timestamp: 1_765_000_000,
        gas_limit: 60_000_000,
        basefee: U256::from_u64(1_000_000),
        prevrandao: [0x07; 32],
        blob_basefee: U256::ONE,
        slot_number: 0,
    }
}

fn call(to: Address, gas_price: u64, value: u64) -> Simulation {
    Simulation { from: CALLER, to: Some(to), value: U256::from_u64(value), input: Vec::new(), gas_price: U256::from_u64(gas_price) }
}

fn word(value: u8) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[31] = value;
    out
}

#[test]
fn calls_see_head_state_and_leave_it_untouched() {
    let natives = NoNatives;
    let mut simulator = Simulator::new(&chainspec::BASE_MAINNET, state(1_000_000_000_000), &natives, block()).unwrap();
    let cap = simulator.gas_cap();
    let first = simulator.run(&call(OUTER, 0, 0), cap).unwrap();
    let again = simulator.run(&call(OUTER, 0, 0), cap).unwrap();
    assert!(first == again);
    match first {
        Simulated::Success { output, .. } => assert!(output == word(0x2a)),
        _ => panic!("outer call"),
    }
    match simulator.run(&call(OUTER, 0, 0), 60_000).unwrap() {
        Simulated::Revert { output, .. } => assert!(output == vec![0xde, 0xad, 0xbe, 0xef]),
        _ => panic!("starved inner call"),
    }
    assert!(matches!(simulator.run(&call(OUTER, 0, 0), 20_000), Err(TxError::IntrinsicGasAboveLimit)));
    assert!(matches!(simulator.run(&call(WALLET, 1, 1_000_000_000_000), 21_000), Err(TxError::InsufficientFunds)));
    let db = simulator.into_db();
    let caller = db.account_info(&CALLER).unwrap();
    assert!(caller.nonce == 7 && caller.balance == U256::from_u64(1_000_000_000_000));
}

#[test]
fn estimates_land_within_tolerance_above_the_smallest_passing_limit() {
    let natives = NoNatives;
    let mut simulator = Simulator::new(&chainspec::BASE_MAINNET, state(1_000_000_000_000), &natives, block()).unwrap();
    let request = call(OUTER, 0, 0);
    let used_at_cap = match simulator.run(&request, simulator.gas_cap()).unwrap() {
        Simulated::Success { gas_used, .. } => gas_used,
        _ => panic!("cap"),
    };
    let mut failing: u64 = 21_000;
    let mut passing: u64 = simulator.gas_cap();
    while failing + 1 < passing {
        let middle = (failing + passing) / 2;
        match simulator.run(&request, middle) {
            Ok(Simulated::Success { .. }) => passing = middle,
            _ => failing = middle,
        }
    }
    assert!(used_at_cap < passing);
    let estimate = match simulator.estimate(&request, None).unwrap() {
        Estimate::Gas(gas) => gas,
        _ => panic!("estimate"),
    };
    assert!(estimate >= passing);
    assert!((estimate - passing) * 1000 < estimate * 15);
    assert!(matches!(simulator.run(&request, estimate), Ok(Simulated::Success { .. })));
    assert!(simulator.estimate(&call(WALLET, 0, 5), None).unwrap() == Estimate::Gas(TRANSFER_GAS));
    assert!(simulator.estimate(&request, Some(60_000)).unwrap() == Estimate::Revert(vec![0xde, 0xad, 0xbe, 0xef]));
}

#[test]
fn the_fee_allowance_caps_the_estimate() {
    let natives = NoNatives;
    let mut simulator = Simulator::new(&chainspec::BASE_MAINNET, state(60_000 * 1000 + 5), &natives, block()).unwrap();
    assert!(simulator.estimate(&call(OUTER, 1000, 0), None).unwrap() == Estimate::Revert(vec![0xde, 0xad, 0xbe, 0xef]));
    assert!(simulator.estimate(&call(OUTER, 1000, 60_000_006), None) == Err(TxError::InsufficientFunds));
    let mut funded = Simulator::new(&chainspec::BASE_MAINNET, state(200_000 * 1000), &natives, block()).unwrap();
    assert!(matches!(funded.estimate(&call(OUTER, 1000, 0), None), Ok(Estimate::Gas(_))));
}
