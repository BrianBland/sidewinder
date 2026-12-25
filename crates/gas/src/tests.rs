use crate::vectors::{self, AMSTERDAM_INTRINSIC, BILLS, METERS, SPLITS, TOLLS};
use crate::{
    amsterdam_intrinsic, amsterdam_sstore, grant, intrinsic_gas, memory_cost, settle, word_count, GasUse, Grant, Meter, Reserve, Shape, Spec, SstoreState,
};
use u256::U256;

#[test]
fn memory_boundaries() {
    for &(words, gas) in vectors::MEMORY {
        assert_eq!(memory_cost(words), gas);
    }
}

#[test]
fn partial_words() {
    for &(bytes, words) in vectors::LENGTHS {
        assert_eq!(word_count(bytes), words);
    }
}

#[test]
fn intrinsic_overflow_boundaries() {
    for &(addresses, slots, authorizations, gas) in vectors::INTRINSIC {
        let price = intrinsic_gas(&Spec::prague(), &[], false, addresses, slots, authorizations);
        assert_eq!(price.standard, gas);
    }
}

#[test]
fn state_gas_follows_the_ledger() {
    for (gas, state, steps, rows) in METERS {
        let mut meter = Meter { gas: *gas, reserve: Reserve::of(*state) };
        for ((kind, amount), row) in steps.iter().zip(rows.iter()) {
            match kind {
                0 => meter = meter.charge_state(*amount).unwrap(),
                1 => meter = meter.credit_state(*amount),
                2 => meter = meter.undone(),
                3 => {
                    let child = Meter { gas: amount / 3, reserve: Reserve::of(meter.reserve.left) };
                    let child = child.charge_state(*amount).unwrap_or(child);
                    let succeeded = amount % 2 == 0;
                    meter.reserve.left = 0;
                    meter = meter.absorb(if succeeded { child } else { child.undone() }, succeeded);
                }
                _ => assert!(meter.charge_state(*amount).is_none()),
            }
            let Reserve { left, base, spilled } = meter.reserve;
            assert_eq!((meter.gas, left, base, spilled), *row);
        }
    }
}

#[test]
fn every_kind_of_slot_write_has_its_price() {
    assert_eq!(TOLLS.len(), 54);
    let word = |value: u8| U256::MAX.mul(U256::from_u64(value as u64));
    for (original, present, value, cold, access, write, state, credit, refund) in TOLLS {
        let toll = amsterdam_sstore(&SstoreState { original: word(*original), present: word(*present), cold: *cold }, word(*value));
        assert_eq!((toll.access, toll.write, toll.state, toll.credit, toll.refund), (*access, *write, *state, *credit, *refund));
    }
}

#[test]
fn amsterdam_intrinsic_gas() {
    for (input, is_create, to_self, moves_value, addresses, slots, authorizations, standard, floor) in AMSTERDAM_INTRINSIC {
        let shape = Shape { is_create: *is_create, to_self: *to_self, moves_value: *moves_value, addresses: *addresses, slots: *slots, authorizations: *authorizations };
        let intrinsic = amsterdam_intrinsic(input, &shape);
        assert_eq!((intrinsic.standard, intrinsic.floor), (*standard, *floor));
    }
    let shape = Shape { is_create: false, to_self: false, moves_value: false, addresses: u64::MAX, slots: u64::MAX, authorizations: u64::MAX };
    let intrinsic = amsterdam_intrinsic(&[], &shape);
    assert_eq!((intrinsic.standard, intrinsic.floor), (u64::MAX, u64::MAX));
}

#[test]
fn gas_is_split_and_billed() {
    for (limit, standard, execution, state) in SPLITS {
        assert_eq!(grant(*limit, *standard), Grant { execution: *execution, state: *state });
    }
    for (limit, floor, gas_left, state_left, state_used, refund, charged, execution, state) in BILLS {
        let bill = settle(*limit, *floor, *gas_left, *state_left, *state_used, *refund);
        assert_eq!(bill, GasUse { charged: *charged, execution: *execution, state: *state });
        assert_eq!(GasUse::plain(7).with(bill), GasUse { charged: 7 + charged, execution: 7 + execution, state: *state });
        assert_eq!(bill.of_block(), *execution.max(state));
    }
}
