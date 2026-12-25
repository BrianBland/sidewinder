use std::sync::Arc;

use evm::Address;
use evm::Spec;
use types::TxType;
use u256::U256;

use crate::law::Law;
use crate::pool::Account;
use crate::pool::Cause;
use crate::pool::Code;
use crate::pool::Limits;
use crate::pool::Pool;
use crate::refusal::Refusal;
use crate::vetted::Vetted;

pub(crate) fn law() -> Law {
    Law { chain_id: 1, spec: Spec::osaka(), most_blobs: 6, cell_proofs: true, gas_limit: 60_000_000, base_fee: 100, blob_fee: 10 }
}

pub(crate) fn limits(count: usize, blob_count: usize) -> Limits {
    Limits { count, bytes: 1 << 30, blob_count, blob_bytes: 1 << 30, least_tip: 1 }
}

pub(crate) fn made(tag: u64, who: u8, nonce: u64, fee: u128, tip: u128, blobs: usize, cost: u64, authorities: &[u8]) -> Arc<Vetted> {
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&tag.to_le_bytes());
    Arc::new(Vetted {
        raw: vec![0u8; 100],
        hash,
        sender: [who; 20],
        kind: if blobs > 0 { TxType::Eip4844 } else if authorities.is_empty() { TxType::Eip1559 } else { TxType::Eip7702 },
        nonce,
        gas_limit: 21_000,
        least_gas: 21_000,
        fee,
        tip,
        blob_fee: if blobs > 0 { fee } else { 0 },
        blobs,
        cost: U256::from_u64(cost),
        leaf: None,
        authorities: authorities.iter().map(|who| [*who; 20]).collect::<Vec<Address>>(),
        sidecar: None,
    })
}

fn rich(nonce: u64) -> Option<Account> {
    Some(Account { nonce, balance: U256::from_u64(1_000), code: Code::Empty })
}

fn causes(pool: &mut Pool) -> Vec<(u64, Cause)> {
    pool.take_departed().iter().map(|gone| (u64::from_le_bytes(gone.tx.hash[..8].try_into().unwrap()), gone.cause)).collect()
}

#[test]
fn a_chain_is_ready_up_to_its_first_gap() {
    let mut pool = Pool::new(law(), limits(100, 100));
    assert!(pool.insert(made(1, 1, 5, 200, 10, 0, 10, &[]), rich(5), false).is_ok());
    assert!(pool.insert(made(2, 1, 7, 200, 10, 0, 10, &[]), None, false).is_ok());
    assert!(pool.next_nonce(&[1; 20]) == Some(6));
    assert!(pool.insert(made(3, 1, 6, 200, 10, 0, 10, &[]), None, false).is_ok());
    assert!(pool.next_nonce(&[1; 20]) == Some(8));
    assert!(pool.insert(made(4, 1, 4, 200, 10, 0, 10, &[]), None, false).err() == Some(Refusal::NonceTooLow));
    assert!(pool.insert(made(5, 1, 69, 200, 10, 0, 10, &[]), None, false).err() == Some(Refusal::NonceTooHigh));
    assert!(pool.insert(made(6, 1, 68, 200, 10, 0, 10, &[]), None, false).is_ok());
    assert!(pool.insert(made(6, 1, 68, 200, 10, 0, 10, &[]), None, false).err() == Some(Refusal::Known));
    assert!(pool.insert(made(7, 2, 0, 200, 10, 0, 10, &[]), None, false).err() == Some(Refusal::StateMissing));
    assert!(pool.insert(made(8, 1, 8, 200, 0, 0, 10, &[]), None, false).err() == Some(Refusal::TipTooLow));
    assert!(pool.insert(made(8, 1, 8, 200, 0, 0, 10, &[]), None, true).err() == Some(Refusal::TipTooLow));
}

#[test]
fn a_replacement_pays_a_tenth_more_and_twice_for_blobs() {
    let mut pool = Pool::new(law(), limits(100, 100));
    assert!(pool.insert(made(1, 1, 0, 200, 10, 0, 10, &[]), rich(0), false).is_ok());
    assert!(pool.insert(made(2, 1, 0, 219, 20, 0, 10, &[]), None, false).err() == Some(Refusal::ReplacementTooCheap));
    assert!(pool.insert(made(2, 1, 0, 300, 10, 0, 10, &[]), None, false).err() == Some(Refusal::ReplacementTooCheap));
    assert!(pool.insert(made(2, 1, 0, 220, 11, 0, 10, &[]), None, false).unwrap().unwrap().hash[0] == 1);
    assert!(causes(&mut pool) == [(1, Cause::Replaced)]);
    assert!(pool.insert(made(3, 1, 1, 500, 100, 2, 10, &[]), None, false).err() == Some(Refusal::OtherKind));
    assert!(pool.insert(made(4, 2, 0, 200, 10, 1, 10, &[]), rich(0), false).is_ok());
    assert!(pool.insert(made(5, 2, 0, 399, 20, 1, 10, &[]), None, false).err() == Some(Refusal::ReplacementTooCheap));
    assert!(pool.insert(made(5, 2, 0, 400, 19, 1, 10, &[]), None, false).err() == Some(Refusal::ReplacementTooCheap));
    assert!(pool.insert(made(5, 2, 0, 400, 20, 1, 10, &[]), None, false).is_ok());
    assert!(pool.insert(made(6, 2, 2, 400, 20, 1, 10, &[]), None, false).err() == Some(Refusal::NonceGap));
    assert!(pool.insert(made(7, 2, 1, 400, 20, 0, 10, &[]), None, false).err() == Some(Refusal::OtherKind));
}

#[test]
fn a_sender_covers_all_its_transactions() {
    let mut pool = Pool::new(law(), limits(100, 100));
    assert!(pool.insert(made(1, 1, 0, 200, 10, 0, 600, &[]), rich(0), false).is_ok());
    assert!(pool.insert(made(2, 1, 1, 200, 10, 0, 401, &[]), None, false).err() == Some(Refusal::Funds));
    assert!(pool.insert(made(2, 1, 1, 200, 10, 0, 400, &[]), None, false).is_ok());
    assert!(pool.insert(made(3, 1, 0, 220, 11, 0, 601, &[]), None, false).err() == Some(Refusal::Funds));
    assert!(pool.insert(made(3, 1, 0, 220, 11, 0, 500, &[]), None, false).is_ok());
    assert!(pool.insert(made(4, 1, 2, 200, 10, 0, 100, &[]), None, false).is_ok());
    let _ = pool.take_departed();
    let poorer = Account { nonce: 1, balance: U256::from_u64(450), code: Code::Empty };
    let mut included = [0u8; 32];
    included[0] = 3;
    pool.follow(law(), 1, &[included], &[([1; 20], poorer)], Vec::new());
    assert!(causes(&mut pool) == [(3, Cause::Included), (4, Cause::Unfunded)]);
    assert!(pool.next_nonce(&[1; 20]) == Some(2));
}

#[test]
fn delegated_accounts_have_one_transaction_in_flight() {
    let mut pool = Pool::new(law(), limits(100, 100));
    let delegated = Some(Account { nonce: 3, balance: U256::from_u64(1_000), code: Code::Delegated });
    assert!(pool.insert(made(1, 1, 4, 200, 10, 0, 10, &[]), delegated, false).err() == Some(Refusal::InFlight));
    assert!(pool.insert(made(1, 1, 3, 200, 10, 0, 10, &[]), delegated, false).is_ok());
    assert!(pool.insert(made(2, 1, 4, 200, 10, 0, 10, &[]), None, false).err() == Some(Refusal::InFlight));
    assert!(pool.insert(made(3, 1, 3, 300, 20, 0, 10, &[]), None, false).is_ok());
    assert!(pool.insert(made(4, 2, 0, 200, 10, 0, 10, &[1, 9]), rich(0), false).is_ok());
    assert!(pool.insert(made(5, 9, 1, 200, 10, 0, 10, &[]), rich(0), false).err() == Some(Refusal::InFlight));
    assert!(pool.insert(made(5, 9, 0, 200, 10, 0, 10, &[]), rich(0), false).is_ok());
    assert!(pool.insert(made(6, 9, 1, 200, 10, 0, 10, &[]), None, false).err() == Some(Refusal::InFlight));
    assert!(pool.insert(made(7, 3, 0, 200, 10, 0, 10, &[]), rich(0), false).is_ok());
    assert!(pool.insert(made(8, 3, 1, 200, 10, 0, 10, &[]), None, false).is_ok());
    assert!(pool.insert(made(9, 4, 0, 200, 10, 0, 10, &[3]), rich(0), false).err() == Some(Refusal::AuthorityInFlight));
    assert!(pool.insert(made(9, 3, 2, 200, 10, 0, 10, &[3]), None, false).err() == Some(Refusal::AuthorityInFlight));
    let contract = Some(Account { nonce: 1, balance: U256::from_u64(1_000), code: Code::Contract });
    assert!(pool.insert(made(10, 5, 1, 200, 10, 0, 10, &[]), contract, false).err() == Some(Refusal::SenderHasCode));
    pool.follow(law(), 1, &[], &[([3; 20], Account { nonce: 0, balance: U256::from_u64(1_000), code: Code::Delegated })], Vec::new());
    assert!(causes(&mut pool).contains(&(8, Cause::Unlawful)));
}

#[test]
fn a_full_pool_drops_what_earns_least() {
    let mut pool = Pool::new(law(), limits(20, 20));
    for who in 0..20u8 {
        assert!(pool.insert(made(who as u64, who, 0, 1_000, 10 + who as u128, 0, 10, &[]), rich(0), false).is_ok());
    }
    assert!(pool.insert(made(30, 30, 0, 1_000, 9, 0, 10, &[]), rich(0), false).err() == Some(Refusal::PoolFull));
    assert!(causes(&mut pool) == [(30, Cause::Evicted), (0, Cause::Evicted)]);
    assert!(pool.insert(made(31, 31, 0, 1_000, 10, 0, 10, &[]), rich(0), false).err() == Some(Refusal::PoolFull));
    assert!(causes(&mut pool).is_empty());
    assert!(pool.insert(made(32, 32, 1, 1_000, 500, 0, 10, &[]), rich(0), false).err() == Some(Refusal::PoolFull));
    assert!(pool.insert(made(33, 33, 0, 1_000, 11, 0, 10, &[]), rich(0), false).is_ok());
    assert!(pool.insert(made(34, 19, 1, 104, 50, 0, 10, &[]), None, false).err() == Some(Refusal::PoolFull));
    assert!(pool.insert(made(35, 19, 1, 1_000, 50, 0, 10, &[]), None, false).is_ok());
    assert!(causes(&mut pool) == [(33, Cause::Evicted), (1, Cause::Evicted)]);
}

#[test]
fn a_reorg_brings_transactions_back() {
    let mut pool = Pool::new(law(), limits(100, 100));
    assert!(pool.insert(made(1, 1, 2, 200, 10, 1, 10, &[]), rich(2), false).is_ok());
    let before = Account { nonce: 0, balance: U256::from_u64(1_000), code: Code::Empty };
    let back = vec![(made(2, 1, 0, 200, 10, 1, 10, &[]), None), (made(3, 1, 1, 200, 10, 1, 10, &[]), None)];
    pool.follow(law(), 2, &[], &[([1; 20], before)], back);
    assert!(pool.next_nonce(&[1; 20]) == Some(3));
    let mut again = Pool::new(law(), limits(100, 100));
    assert!(again.insert(made(1, 1, 2, 200, 10, 1, 10, &[]), rich(2), false).is_ok());
    again.follow(law(), 2, &[], &[([1; 20], before)], vec![(made(2, 1, 0, 200, 10, 1, 10, &[]), None)]);
    assert!(causes(&mut again) == [(1, Cause::Gapped)]);
}
