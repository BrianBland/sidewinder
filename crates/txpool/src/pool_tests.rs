use std::sync::Arc;

use u256::U256;

use crate::heap::bin_of;
use crate::heap::Bins;
use crate::heap::REACH;
use crate::model::law;
use crate::model::made;
use crate::model::Dice;
use crate::pool::Account;
use crate::pool::Cause;
use crate::pool::Code;
use crate::pool::Limits;
use crate::pool::Pool;
use crate::refusal::Refusal;

pub(crate) fn limits(count: usize, blob_count: usize) -> Limits {
    Limits { count, bytes: 1 << 30, blob_count, blob_bytes: 1 << 30, least_tip: 1, lifetime: 0, keeps_ready: true, by_arrival: false }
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
    assert!(causes(&mut pool) == [(3, Cause::Included)]);
    assert!(pool.next_nonce(&[1; 20]) == Some(3));
    assert!(pool.counts().pending == 1 && pool.counts().queued == 1);
    let richer = Account { nonce: 1, balance: U256::from_u64(500), code: Code::Empty };
    pool.follow(law(), 2, &[], &[([1; 20], richer)], Vec::new());
    assert!(pool.counts().pending == 2 && pool.counts().queued == 0);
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
    assert!(causes(&mut pool) == [(30, Cause::Evicted)]);
    assert!(pool.insert(made(31, 31, 0, 1_000, 10, 0, 10, &[]), rich(0), false).err() == Some(Refusal::PoolFull));
    assert!(causes(&mut pool) == [(31, Cause::Evicted)]);
    assert!(pool.insert(made(32, 32, 1, 1_000, 500, 0, 10, &[]), rich(0), false).err() == Some(Refusal::PoolFull));
    assert!(causes(&mut pool) == [(32, Cause::Evicted)]);
    assert!(pool.insert(made(33, 33, 0, 1_000, 11, 0, 10, &[]), rich(0), false).is_ok());
    assert!(causes(&mut pool) == [(0, Cause::Evicted)]);
    assert!(pool.insert(made(34, 19, 1, 104, 50, 0, 10, &[]), None, false).err() == Some(Refusal::PoolFull));
    assert!(causes(&mut pool) == [(34, Cause::Evicted)]);
    assert!(pool.insert(made(35, 19, 1, 1_000, 50, 0, 10, &[]), None, false).is_ok());
    assert!(causes(&mut pool) == [(33, Cause::Evicted)]);
    let mut dearer = law();
    dearer.base_fee = 990;
    pool.follow(dearer, 1, &[], &[], Vec::new());
    assert!(pool.insert(made(36, 36, 0, 1_011, 500, 0, 10, &[]), rich(0), false).is_ok());
    assert!(causes(&mut pool) == [(35, Cause::Evicted)]);
    assert!(pool.insert(made(37, 37, 0, 999, 500, 0, 10, &[]), rich(0), false).err() == Some(Refusal::PoolFull));
    assert!(pool.sound());
}

#[test]
fn the_best_head_follows_the_base_fee() {
    let mut pool = Pool::new(law(), limits(100, 100));
    assert!(pool.insert(made(1, 1, 0, 300, 50, 0, 10, &[]), rich(0), false).is_ok());
    assert!(pool.insert(made(2, 2, 0, 160, 80, 0, 10, &[]), rich(0), false).is_ok());
    assert!(pool.insert(made(3, 2, 1, 900, 90, 0, 10, &[]), None, false).is_ok());
    assert!(pool.insert(made(4, 3, 0, 120, 120, 0, 10, &[]), rich(0), false).is_ok());
    let order = |pool: &mut Pool| -> Vec<u8> {
        let mut seen = Vec::new();
        while let Some(pick) = pool.best() {
            seen.push(pool.tx(pick.entry).unwrap().hash[0]);
            pool.take(pick.sender);
        }
        pool.rewind();
        seen
    };
    assert!(order(&mut pool) == [2, 3, 1, 4]);
    let mut dearer = law();
    dearer.base_fee = 115;
    pool.follow(dearer, 1, &[], &[], Vec::new());
    assert!(order(&mut pool) == [1, 2, 3, 4]);
    dearer.base_fee = 130;
    pool.follow(dearer, 2, &[], &[], Vec::new());
    assert!(order(&mut pool) == [1, 2, 3]);
    dearer.base_fee = 161;
    pool.follow(dearer, 3, &[], &[], Vec::new());
    assert!(order(&mut pool) == [1]);
    dearer.base_fee = 100;
    pool.follow(dearer, 4, &[], &[], Vec::new());
    assert!(order(&mut pool) == [2, 3, 1, 4]);
    let first = pool.best().unwrap();
    pool.pass(first.sender);
    assert!(order(&mut pool) == [1, 4]);
    let first = pool.best().unwrap();
    pool.keep_out(first.sender);
    assert!(order(&mut pool) == [1, 4]);
    assert!(pool.let_in() == 1);
    assert!(order(&mut pool) == [2, 3, 1, 4]);
    assert!(pool.sound());
}

#[test]
fn a_kept_sender_stays_in_line_when_better_heads_fill_it() {
    let mut pool = Pool::new(law(), limits(100, 100));
    for (nonce, tip) in [(0, 1), (1, 1), (2, 90)] {
        let account = if nonce == 0 { rich(0) } else { None };
        assert!(pool.insert(made(5 * nonce + 5, 1, nonce, 200, tip, 0, 10, &[]), account, false).is_ok());
    }
    for who in 2..6u8 {
        assert!(pool.insert(made(5 * who as u64 + 100, who, 0, 200, 50, 0, 10, &[]), rich(0), false).is_ok());
    }
    let gas = pool.lines(1, &[])[0].txs[0].gas_limit;
    let mut told = |most: u64, kept: &[([u8; 20], usize)]| pool.lines(most * gas, kept).iter().map(|line| (line.sender[0], line.txs.len())).collect::<Vec<_>>();
    assert_eq!(told(3, &[]), [(2, 1), (3, 1), (4, 1)]);
    assert_eq!(told(3, &[([1; 20], 3)]), [(1, 3)]);
    assert_eq!(told(4, &[([1; 20], 1)]), [(1, 1), (2, 1), (3, 1), (4, 1)]);
    assert_eq!(told(4, &[([1; 20], 2)]), [(1, 3), (2, 1)]);
    assert_eq!(told(4, &[([1; 20], 9), ([7; 20], 1)]), [(1, 3), (2, 1)]);
    assert_eq!(told(9, &[([1; 20], 1)]), [(1, 3), (2, 1), (3, 1), (4, 1), (5, 1)]);
}

#[test]
fn old_transactions_leave_by_time() {
    let mut pool = Pool::new(law(), Limits { lifetime: 100, keeps_ready: false, ..limits(100, 100) });
    assert!(pool.insert(made(1, 1, 0, 200, 10, 0, 10, &[]), rich(0), false).is_ok());
    pool.advance(law(), 1, 60, &[], &[], Vec::new());
    assert!(pool.insert(made(2, 2, 3, 200, 10, 0, 10, &[]), rich(0), false).is_ok());
    pool.advance(law(), 2, 99, &[], &[], Vec::new());
    assert!(causes(&mut pool).is_empty());
    pool.advance(law(), 3, 100, &[], &[], Vec::new());
    assert!(causes(&mut pool) == [(1, Cause::Old)]);
    pool.advance(law(), 4, 160, &[], &[], Vec::new());
    assert!(causes(&mut pool) == [(2, Cause::Old)]);
    let mut kind = Pool::new(law(), Limits { lifetime: 100, ..limits(100, 100) });
    assert!(kind.insert(made(1, 1, 0, 200, 10, 0, 10, &[]), rich(0), false).is_ok());
    assert!(kind.insert(made(2, 2, 3, 200, 10, 0, 10, &[]), rich(0), false).is_ok());
    kind.advance(law(), 1, 500, &[], &[], Vec::new());
    assert!(causes(&mut kind) == [(2, Cause::Old)]);
    assert!(kind.sound());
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

#[test]
fn bins_give_the_best_head_that_fits_among_the_first_of_each_bin() {
    let mut dice = Dice::seeded(11);
    let mut cut_short = 0;
    for round in 0..16 {
        let mut bins = Bins::new();
        let mut plain: Vec<Option<(u128, u64, u32, u32)>> = vec![None; 600];
        let (gas_from, gas_step, size_from, size_step, kinds) = [(21_000u32, 9_000u32, 100u32, 37u32, 1u64), (21_000, 9_000, 100, 37, 3), (21_000, 9_000, 100, 37, 40), (140_000, 8_000, 130, 8, 15)][round % 4];
        let rooms = if round % 4 == 3 { 15 } else { 40 };
        let mut seq = 0;
        for step in 0..2_000 {
            let who = dice.below(600) as u32;
            if dice.below(6) == 0 {
                assert_eq!(bins.remove(who), plain[who as usize].take().is_some());
            } else {
                seq += 1;
                let key = dice.below(1_000) as u128;
                let gas = gas_from + dice.below(kinds) as u32 * gas_step;
                let size = size_from + dice.below(kinds) as u32 * size_step;
                let own = if dice.below(8) == 0 { u64::MAX - seq } else { seq };
                bins.put(who, key, own, gas, size);
                plain[who as usize] = Some((key, own, gas, size));
            }
            let (gas, size) = match dice.below(3) {
                0 => (u32::MAX, u32::MAX),
                1 => (gas_from + dice.below(rooms) as u32 * gas_step, u32::MAX),
                _ => (gas_from + dice.below(rooms) as u32 * gas_step, size_from + dice.below(rooms) as u32 * size_step),
            };
            let fits = |who: u32| plain[who as usize].is_some_and(|(_, _, own_gas, own_size)| own_gas <= gas && own_size <= size);
            let found = bins.top_fit(gas, size, fits).map(|slot| (slot.key, slot.seq, slot.who));
            assert_eq!(found, bins.top_fit(gas, size, fits).map(|slot| (slot.key, slot.seq, slot.who)));
            let mut all: Vec<(u16, std::cmp::Reverse<u128>, u64, u32)> = Vec::new();
            for (who, held) in plain.iter().enumerate() {
                if let Some((key, seq, own_gas, own_size)) = held {
                    all.push((bin_of(*own_gas, *own_size), std::cmp::Reverse(*key), *seq, who as u32));
                }
            }
            all.sort();
            let mut wanted: Option<(std::cmp::Reverse<u128>, u64, u32)> = None;
            let mut at = 0;
            while at < all.len() {
                let mut end = at;
                while end < all.len() && all[end].0 == all[at].0 {
                    end += 1;
                }
                for (turn, (_, key, seq, who)) in all[at..end].iter().enumerate() {
                    if fits(*who) {
                        if turn >= REACH {
                            cut_short += 1;
                        } else if wanted.is_none_or(|best| (*key, *seq, *who) < best) {
                            wanted = Some((*key, *seq, *who));
                        }
                        break;
                    }
                }
                at = end;
            }
            assert_eq!(found, wanted.map(|(key, seq, who)| (key.0, seq, who)), "round {round} step {step}");
            assert_eq!(bins.len(), all.len());
            assert_eq!(bins.top().map(|slot| (std::cmp::Reverse(slot.key), slot.seq, slot.who)), all.iter().map(|(_, key, seq, who)| (*key, *seq, *who)).min());
            if step % 64 == 0 {
                assert!(bins.sound());
            }
        }
        assert!(bins.sound());
    }
    assert!(cut_short > 100);
}

fn asked(bins: &mut Bins, rooms: &[(u32, u32)], gas: u32) -> Option<u32> {
    bins.top_fit(gas, u32::MAX, |who| rooms[who as usize].0 <= gas).map(|slot| slot.who)
}

#[test]
fn a_bin_that_had_nothing_in_reach_is_asked_again_when_it_changes() {
    let mut bins = Bins::new();
    let mut rooms = vec![(150_000u32, 200u32); 40];
    for who in 0..40u32 {
        bins.put(who, 1_000 - who as u128, who as u64, 150_000, 200);
    }
    assert_eq!(asked(&mut bins, &rooms, 140_000), None);
    rooms[3] = (135_000, 200);
    bins.put(3, 997, 3, 135_000, 200);
    assert_eq!(asked(&mut bins, &rooms, 140_000), Some(3));
    assert_eq!(asked(&mut bins, &rooms, 134_000), None);
    rooms[20] = (133_000, 200);
    bins.put(20, 980, 20, 133_000, 200);
    assert_eq!(asked(&mut bins, &rooms, 134_000), None);
    for who in 0..5u32 {
        assert!(bins.remove(who));
    }
    assert_eq!(asked(&mut bins, &rooms, 134_000), Some(20));
    assert_eq!(asked(&mut bins, &rooms, 132_000), None);
    assert_eq!(asked(&mut bins, &rooms, 140_000), Some(20));
    assert!(bins.sound());
}
