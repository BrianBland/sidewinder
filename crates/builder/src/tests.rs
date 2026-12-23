use u256::U256;

use crate::pool::effective_tip;
use crate::pool::Pool;
use crate::pool::PoolError;
use crate::pool::ScanContext;
use crate::pool::ScanCounters;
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

fn filled_pool() -> Pool {
    let mut pool = Pool::new();
    let mut index: usize = 0;
    while index < CANDIDATES.len() {
        let raw = unhex_bytes(CANDIDATES[index].0);
        let id = pool.insert(raw.as_slice(), CANDIDATES[index].6);
        assert!(id == Ok(index as u32));
        index += 1;
    }
    pool
}

fn pop_order(pool: &mut Pool, by_tip: bool) -> Vec<u32> {
    let context = ScanContext {
        visible_until: 0xffff_ffff_ffff_ffff,
        base_fee: U256::from_u64(BASE_FEE),
        chain_id: 8453,
        gas_limit_cap: Some(executor::TX_GAS_LIMIT_CAP),
        by_tip,
    };
    let mut counters = ScanCounters { rejected: [0u32; REJECT_REASON_COUNT], not_visible: 0, considered: 0 };
    pool.reset_scan();
    let mut chain: usize = 0;
    while chain < pool.chain_count() {
        let first = pool.chain(chain).members[0];
        pool.expected[chain] = pool.candidate(first).nonce;
        chain += 1;
    }
    chain = 0;
    while chain < pool.chain_count() {
        pool.schedule(chain, &context, &mut counters);
        chain += 1;
    }
    let mut order: Vec<u32> = Vec::new();
    loop {
        let head = match pool.pop_head(by_tip) {
            Some(head) => head,
            None => break,
        };
        order.push(head.candidate);
        let chain = head.chain as usize;
        pool.expected[chain] = pool.candidate(head.candidate).nonce + 1;
        pool.cursor[chain] += 1;
        pool.schedule(chain, &context, &mut counters);
    }
    let mut rejected: u32 = 0;
    let mut ordinal: usize = 0;
    while ordinal < REJECT_REASON_COUNT {
        rejected += counters.rejected[ordinal];
        ordinal += 1;
    }
    assert!(rejected as usize + order.len() == pool.len());
    order
}

#[test]
fn candidates_carry_the_fields_the_node_reports() {
    let pool = filled_pool();
    let base_fee = U256::from_u64(BASE_FEE);
    let mut index: usize = 0;
    while index < CANDIDATES.len() {
        let vector = &CANDIDATES[index];
        let candidate = pool.candidate(index as u32);
        assert!(candidate.sender == address(vector.1));
        assert!(candidate.hash == hash(vector.2));
        assert!(candidate.nonce == vector.3);
        assert!(candidate.gas_limit == vector.4);
        assert!(effective_tip(candidate, base_fee) == Some(U256::from_u128(vector.5)));
        assert!(pool.raw(index as u32) == unhex_bytes(vector.0).as_slice());
        assert!(pool.find(&candidate.hash) == Some(index as u32));
        assert!(candidate.fastlz_size == fastlz::flz_compress_len(pool.raw(index as u32)));
        assert!(candidate.transfer == types::transfer_of(pool.raw(index as u32)));
        assert!(candidate.leaf == Some(types::ordered_leaves(&[pool.raw(index as u32)])[0]));
        index += 1;
    }
}

#[test]
fn fee_cap_below_base_fee_has_no_tip() {
    let pool = filled_pool();
    let candidate = pool.candidate(0);
    assert!(effective_tip(candidate, candidate.max_fee) == Some(U256::ZERO));
    assert!(effective_tip(candidate, candidate.max_fee.add(U256::ONE)).is_none());
}

#[test]
fn heads_leave_the_pool_by_tip_then_arrival_within_nonce_chains() {
    let mut pool = filled_pool();
    let order = pop_order(&mut pool, true);
    assert!(order.as_slice() == TIP_ORDER);
}

#[test]
fn insertion_order_reproduces_the_block_order() {
    let mut pool = filled_pool();
    let order = pop_order(&mut pool, false);
    assert!(order.len() == CANDIDATES.len());
    let mut index: usize = 0;
    while index < order.len() {
        assert!(order[index] == index as u32);
        index += 1;
    }
}

#[test]
fn a_pool_filled_between_scans_orders_like_one_filled_at_once() {
    for split in 1..CANDIDATES.len() {
        let mut pool = Pool::new();
        for (index, vector) in CANDIDATES.iter().enumerate() {
            if index == split {
                let _ = pop_order(&mut pool, true);
                let _ = pool.reopen();
                let _ = pop_order(&mut pool, false);
                pool.mark_scanned();
                pool.forget_rejections();
            }
            assert!(pool.insert(unhex_bytes(vector.0).as_slice(), vector.6) == Ok(index as u32));
        }
        assert!(pop_order(&mut pool, false).len() == CANDIDATES.len());
        assert!(pop_order(&mut pool, true).as_slice() == TIP_ORDER);
    }
}

#[test]
fn reverse_insertion_still_orders_each_chain_by_nonce() {
    let mut pool = Pool::new();
    let mut index = CANDIDATES.len();
    while index > 0 {
        index -= 1;
        let raw = unhex_bytes(CANDIDATES[index].0);
        let _ = pool.insert_recovered(raw.as_slice(), &address(CANDIDATES[index].1), CANDIDATES[index].6);
    }
    let mut members_seen: usize = 0;
    let mut longest: usize = 0;
    let mut chain: usize = 0;
    while chain < pool.chain_count() {
        let members = &pool.chain(chain).members;
        if members.len() > longest {
            longest = members.len();
        }
        let mut at: usize = 0;
        while at < members.len() {
            let candidate = pool.candidate(members[at]);
            let vector = &CANDIDATES[CANDIDATES.len() - 1 - members[at] as usize];
            assert!(candidate.sender == pool.chain(chain).sender);
            assert!(candidate.nonce == vector.3 && candidate.hash == hash(vector.2));
            if at > 0 {
                assert!(pool.candidate(members[at - 1]).nonce < candidate.nonce);
            }
            at += 1;
        }
        members_seen += members.len();
        chain += 1;
    }
    assert!(members_seen == CANDIDATES.len());
    assert!(longest > 1);
    let order = pop_order(&mut pool, true);
    assert!(order.len() == TIP_ORDER.len());
}

#[test]
fn pool_refuses_duplicates_and_truncated_transactions() {
    let mut pool = filled_pool();
    let raw = unhex_bytes(CANDIDATES[3].0);
    assert!(pool.insert(raw.as_slice(), 0) == Err(PoolError::Duplicate));
    assert!(pool.insert(&raw[0..raw.len() - 1], 0) == Err(PoolError::Malformed));
    let mut damaged = unhex_bytes(CANDIDATES[3].0);
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    match pool.insert(damaged.as_slice(), 0) {
        Ok(id) => assert!(pool.candidate(id).sender != address(CANDIDATES[3].1)),
        Err(error) => assert!(error == PoolError::InvalidSignature),
    }
    assert!(pool.len() <= CANDIDATES.len() + 1);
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
