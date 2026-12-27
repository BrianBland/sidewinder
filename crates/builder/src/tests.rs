use u256::U256;

use crate::build::largest_that;
use crate::pool::effective_tip;
use crate::pool::Pool;
use crate::pool::PoolError;
use std::sync::Arc;

use txpool::Account;
use txpool::Code;
use txpool::Law;
use txpool::Limits;
use txpool::Vetted;

use crate::rejection::RejectReason;
use crate::rejection::RejectionCache;
use crate::rejection::REJECT_REASON_COUNT;
use crate::vectors::BASE_FEE;
use crate::vectors::CANDIDATES;
use crate::vectors::TIP_ORDER;

fn nibble(byte: u8) -> u8 {
    if byte >= b'a' {
        byte - b'a' + 10
    } else {
        byte - b'0'
    }
}

fn unhex(text: &str) -> Vec<u8> {
    unhex_bytes(text.as_bytes())
}

fn unhex_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() / 2);
    let mut index: usize = 0;
    while index + 1 < bytes.len() {
        out.push((nibble(bytes[index]) << 4) | nibble(bytes[index + 1]));
        index += 2;
    }
    out
}

fn address(text: &str) -> [u8; 20] {
    let bytes = unhex(text);
    let mut out = [0u8; 20];
    let mut index: usize = 0;
    while index < 20 {
        out[index] = bytes[index];
        index += 1;
    }
    out
}

fn hash(text: &str) -> [u8; 32] {
    let bytes = unhex(text);
    let mut out = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        out[index] = bytes[index];
        index += 1;
    }
    out
}

fn law() -> Law {
    Law { chain_id: 8453, spec: executor::evm_spec_for(chainspec::Fork::Jovian).unwrap(), most_blobs: 0, cell_proofs: false, gas_limit: 400_000_000, base_fee: BASE_FEE as u128, blob_fee: 0, rollup: true }
}

fn limits(by_arrival: bool) -> Limits {
    Limits { count: usize::MAX, bytes: usize::MAX, blob_count: usize::MAX, blob_bytes: usize::MAX, least_tip: 0, lifetime: 0, keeps_ready: true, by_arrival }
}

fn vetted(index: usize) -> Arc<Vetted> {
    Arc::new(txpool::vet_rollup(unhex_bytes(CANDIDATES[index].0), None, &law()).unwrap())
}

fn first_nonce(index: usize) -> u64 {
    CANDIDATES.iter().filter(|vector| vector.1 == CANDIDATES[index].1).map(|vector| vector.3).min().unwrap()
}

fn filled(order: &[usize], by_arrival: bool) -> txpool::Pool {
    let mut pool = txpool::Pool::new(law(), limits(by_arrival));
    for index in order.iter() {
        let account = Account { nonce: first_nonce(*index), balance: U256::MAX, code: Code::Empty };
        assert!(pool.insert(vetted(*index), Some(account), false).is_ok());
    }
    pool
}

fn by_arrival() -> Vec<usize> {
    let mut order: Vec<usize> = (0..CANDIDATES.len()).collect();
    order.sort_by_key(|index| CANDIDATES[*index].6);
    order
}

fn pop_order(pool: &mut txpool::Pool) -> Vec<u32> {
    let mut order: Vec<u32> = Vec::new();
    while let Some(pick) = pool.best() {
        let hash = pool.tx(pick.entry).unwrap().hash;
        order.push(CANDIDATES.iter().position(|vector| self::hash(vector.2) == hash).unwrap() as u32);
        pool.take(pick.sender);
    }
    pool.rewind();
    order
}

#[test]
fn candidates_carry_the_fields_the_node_reports() {
    let base_fee = U256::from_u64(BASE_FEE);
    let mut index: usize = 0;
    while index < CANDIDATES.len() {
        let vector = &CANDIDATES[index];
        let raw = unhex_bytes(vector.0);
        let tx = vetted(index);
        assert!(tx.sender == address(vector.1));
        assert!(tx.hash == hash(vector.2));
        assert!(tx.nonce == vector.3);
        assert!(tx.gas_limit == vector.4);
        assert!(effective_tip(&tx, base_fee) == Some(U256::from_u128(vector.5)));
        assert!(tx.raw == raw);
        assert!(tx.size == fastlz::flz_compress_len(raw.as_slice()));
        assert!(tx.transfer == types::transfer_of(raw.as_slice()));
        assert!(tx.leaf == Some(types::ordered_leaves(&[raw.as_slice()])[0]));
        index += 1;
    }
}

#[test]
fn fee_cap_below_base_fee_has_no_tip() {
    let tx = vetted(0);
    assert!(effective_tip(&tx, U256::from_u128(tx.fee)) == Some(U256::ZERO));
    assert!(effective_tip(&tx, U256::from_u128(tx.fee + 1)).is_none());
}

#[test]
fn heads_leave_the_pool_by_tip_then_arrival_within_nonce_chains() {
    let mut pool = filled(by_arrival().as_slice(), false);
    assert!(pop_order(&mut pool).as_slice() == TIP_ORDER);
    assert!(pop_order(&mut pool).as_slice() == TIP_ORDER);
}

#[test]
fn insertion_order_reproduces_the_block_order() {
    let all: Vec<usize> = (0..CANDIDATES.len()).collect();
    let mut pool = filled(all.as_slice(), true);
    let order = pop_order(&mut pool);
    assert!(order.len() == CANDIDATES.len());
    let mut index: usize = 0;
    while index < order.len() {
        assert!(order[index] == index as u32);
        index += 1;
    }
    pool.set_order(false);
    assert!(pop_order(&mut pool).len() == CANDIDATES.len());
    pool.set_order(true);
    assert!(pop_order(&mut pool) == order);
}

#[test]
fn a_pool_filled_between_picks_orders_like_one_filled_at_once() {
    let order = by_arrival();
    for split in 1..CANDIDATES.len() {
        let mut pool = filled(&order[..split], false);
        for _ in 0..split / 2 {
            let pick = pool.best().unwrap();
            pool.take(pick.sender);
        }
        for index in order[split..].iter() {
            assert!(pool.insert(vetted(*index), Some(Account { nonce: first_nonce(*index), balance: U256::MAX, code: Code::Empty }), false).is_ok());
        }
        pool.rewind();
        assert!(pop_order(&mut pool).as_slice() == TIP_ORDER);
    }
}

#[test]
fn the_staging_pool_refuses_duplicates_and_truncated_transactions() {
    let mut pool = Pool::new();
    for vector in CANDIDATES.iter() {
        assert!(pool.insert(unhex_bytes(vector.0).as_slice(), vector.6) == Ok(hash(vector.2)));
    }
    let raw = unhex_bytes(CANDIDATES[3].0);
    assert!(pool.insert(raw.as_slice(), 0) == Err(PoolError::Duplicate));
    assert!(pool.insert(&raw[0..raw.len() - 1], 0) == Err(PoolError::Malformed));
    let mut damaged = unhex_bytes(CANDIDATES[3].0);
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    match pool.insert(damaged.as_slice(), 0) {
        Ok(hash) => assert!(hash != self::hash(CANDIDATES[3].2)),
        Err(error) => assert!(error == PoolError::InvalidSignature),
    }
    assert!(pool.len() <= CANDIDATES.len() + 1);
    assert!(pool.arrival(&hash(CANDIDATES[3].2)) == Some(CANDIDATES[3].6));
}

#[test]
fn rejection_cache_keeps_every_entry_across_growth() {
    let mut cache = RejectionCache::new();
    let mut counter: u32 = 0;
    while counter < 5000 {
        let key = keccak::keccak256(&counter.to_be_bytes());
        let reason = if counter % 2 == 0 { RejectReason::NonceTooLow } else { RejectReason::Invalid };
        cache.insert(&key, reason);
        counter += 1;
    }
    assert!(cache.len() == 5000);
    counter = 0;
    while counter < 5000 {
        let key = keccak::keccak256(&counter.to_be_bytes());
        let reason = if counter % 2 == 0 { RejectReason::NonceTooLow } else { RejectReason::Invalid };
        assert!(cache.reason(&key) == Some(reason));
        counter += 1;
    }
    while counter < 10000 {
        assert!(!cache.contains(&keccak::keccak256(&counter.to_be_bytes())));
        counter += 1;
    }
    let first = keccak::keccak256(&0u32.to_be_bytes());
    cache.insert(&first, RejectReason::NativeUnsupported);
    assert!(cache.len() == 5000);
    assert!(cache.reason(&first) == Some(RejectReason::NativeUnsupported));
    cache.clear();
    assert!(cache.len() == 0);
    assert!(!cache.contains(&first));
}

#[test]
fn reason_ordinals_round_trip() {
    let mut ordinal: usize = 0;
    while ordinal < REJECT_REASON_COUNT {
        match RejectReason::from_ordinal(ordinal) {
            Some(reason) => assert!(reason.ordinal() == ordinal),
            None => assert!(false),
        }
        ordinal += 1;
    }
    assert!(RejectReason::from_ordinal(REJECT_REASON_COUNT).is_none());
}

#[test]
fn the_room_for_data_is_the_largest_size_that_still_fits() {
    assert_eq!(largest_that(|_| false), None);
    assert_eq!(largest_that(|size| size == 0), Some(0));
    assert_eq!(largest_that(|_| true), Some(u32::MAX));
    for most in [1u32, 2, 99, 100, 777, 65_536, u32::MAX - 1] {
        assert_eq!(largest_that(|size| size <= most), Some(most));
    }
}
