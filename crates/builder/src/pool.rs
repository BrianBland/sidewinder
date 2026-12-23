use keyed::HashMap;
use std::collections::hash_map::Entry;

use evm::Address;
use evm::B256;
use executor::recover_sender;
use types::Transfer;
use types::TxType;
use u256::U256;

use crate::rejection::RejectReason;
use crate::rejection::RejectionCache;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PoolError {
    Malformed,
    UnsupportedType,
    InvalidSignature,
    Duplicate,
}

pub struct Candidate {
    pub raw_at: usize,
    pub raw_len: usize,
    pub hash: B256,
    pub sender: Address,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee: U256,
    pub max_priority_fee: U256,
    pub fee_market: bool,
    pub chain_id: Option<u64>,
    pub fastlz_size: u32,
    pub transfer: Option<Transfer>,
    pub leaf: Option<B256>,
    pub arrival: u64,
    pub chain: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ticket {
    pub hash: B256,
    pub sender: Address,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee: U256,
    pub max_priority_fee: U256,
    pub fee_market: bool,
    pub chain_id: Option<u64>,
    pub fastlz_size: u32,
    pub transfer: Option<Transfer>,
    pub leaf: Option<B256>,
}

const LEAST_HASHED: usize = 32;

impl Ticket {
    pub fn of(raw: &[u8], hash: &B256, sender: &Address) -> Result<Ticket, PoolError> {
        let tx = match types::decode(raw) {
            Ok(tx) => tx,
            Err(_) => return Err(PoolError::Malformed),
        };
        if tx.is_deposit() || tx.tx_type == TxType::Eip4844 {
            return Err(PoolError::UnsupportedType);
        }
        Ok(Ticket {
            hash: *hash,
            sender: *sender,
            nonce: tx.nonce,
            gas_limit: tx.gas_limit,
            max_fee: tx.max_fee_per_gas,
            max_priority_fee: tx.max_priority_fee_per_gas,
            fee_market: tx.uses_fee_market(),
            chain_id: tx.chain_id,
            fastlz_size: fastlz::flz_compress_len(raw),
            transfer: types::transfer_of(raw),
            leaf: if raw.len() < LEAST_HASHED { None } else { types::ordered_leaves(&[raw]).pop() },
        })
    }
}

pub struct Chain {
    pub sender: Address,
    pub members: Vec<u32>,
}

#[derive(Clone, Copy)]
pub(crate) struct Head {
    pub tip: U256,
    pub arrival: u64,
    pub candidate: u32,
    pub chain: u32,
}

pub(crate) struct ScanContext {
    pub visible_until: u64,
    pub base_fee: U256,
    pub chain_id: u64,
    pub gas_limit_cap: Option<u64>,
    pub by_tip: bool,
}

pub(crate) struct ScanCounters {
    pub rejected: [u32; crate::rejection::REJECT_REASON_COUNT],
    pub not_visible: u32,
    pub considered: u32,
}

pub struct Pool {
    arena: Vec<u8>,
    candidates: Vec<Candidate>,
    chains: Vec<Chain>,
    chain_of: HashMap<Address, u32>,
    by_hash: HashMap<B256, u32>,
    rejections: RejectionCache,
    pub(crate) cursor: Vec<u32>,
    pub(crate) expected: Vec<u64>,
    pub(crate) heap: Vec<Head>,
    pub(crate) deferred: Vec<u32>,
    scanned: usize,
    marks: Vec<u32>,
    epoch: u32,
}

pub fn effective_tip(candidate: &Candidate, base_fee: U256) -> Option<U256> {
    if candidate.max_fee.lt(base_fee) {
        return None;
    }
    let headroom = candidate.max_fee.sub(base_fee);
    if candidate.fee_market && candidate.max_priority_fee.lt(headroom) {
        return Some(candidate.max_priority_fee);
    }
    Some(headroom)
}

fn ranks_before(left: &Head, right: &Head, by_tip: bool) -> bool {
    if by_tip {
        if left.tip.gt(right.tip) {
            return true;
        }
        if left.tip.lt(right.tip) {
            return false;
        }
        if left.arrival != right.arrival {
            return left.arrival < right.arrival;
        }
    }
    left.candidate < right.candidate
}

impl Pool {
    pub fn new() -> Pool {
        Pool {
            arena: Vec::new(),
            candidates: Vec::new(),
            chains: Vec::new(),
            chain_of: HashMap::default(),
            by_hash: HashMap::default(),
            rejections: RejectionCache::new(),
            cursor: Vec::new(),
            expected: Vec::new(),
            heap: Vec::new(),
            deferred: Vec::new(),
            scanned: 0,
            marks: Vec::new(),
            epoch: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    pub fn candidate(&self, id: u32) -> &Candidate {
        &self.candidates[id as usize]
    }

    pub fn raw(&self, id: u32) -> &[u8] {
        let candidate = &self.candidates[id as usize];
        &self.arena[candidate.raw_at..candidate.raw_at + candidate.raw_len]
    }

    pub fn chain_count(&self) -> usize {
        self.chains.len()
    }

    pub fn chain(&self, index: usize) -> &Chain {
        &self.chains[index]
    }

    pub fn chain_index(&self, sender: &Address) -> Option<u32> {
        match self.chain_of.get(sender) {
            Some(index) => Some(*index),
            None => None,
        }
    }

    pub fn find(&self, hash: &B256) -> Option<u32> {
        match self.by_hash.get(hash) {
            Some(id) => Some(*id),
            None => None,
        }
    }

    pub fn forget_rejections(&mut self) {
        self.rejections = RejectionCache::new();
    }

    pub fn rejections(&self) -> &RejectionCache {
        &self.rejections
    }

    pub fn rejections_mut(&mut self) -> &mut RejectionCache {
        &mut self.rejections
    }

    pub fn insert(&mut self, raw: &[u8], arrival: u64) -> Result<u32, PoolError> {
        let tx = match types::decode(raw) {
            Ok(tx) => tx,
            Err(_) => return Err(PoolError::Malformed),
        };
        if tx.is_deposit() || tx.tx_type == TxType::Eip4844 {
            return Err(PoolError::UnsupportedType);
        }
        let sender = match recover_sender(&tx) {
            Some(sender) => sender,
            None => return Err(PoolError::InvalidSignature),
        };
        self.insert_recovered(raw, &sender, arrival)
    }

    pub fn insert_recovered(&mut self, raw: &[u8], sender: &Address, arrival: u64) -> Result<u32, PoolError> {
        self.insert_vetted(raw, &Ticket::of(raw, &keccak::keccak256(raw), sender)?, arrival)
    }

    pub fn insert_vetted(&mut self, raw: &[u8], ticket: &Ticket, arrival: u64) -> Result<u32, PoolError> {
        let id = self.candidates.len() as u32;
        match self.by_hash.entry(ticket.hash) {
            Entry::Occupied(_) => return Err(PoolError::Duplicate),
            Entry::Vacant(place) => place.insert(id),
        };
        let chain = *self.chain_of.entry(ticket.sender).or_insert(self.chains.len() as u32);
        if chain as usize == self.chains.len() {
            self.chains.push(Chain { sender: ticket.sender, members: Vec::new() });
        }
        let raw_at = self.arena.len();
        self.arena.extend_from_slice(raw);
        self.candidates.push(Candidate {
            raw_at,
            raw_len: raw.len(),
            hash: ticket.hash,
            sender: ticket.sender,
            nonce: ticket.nonce,
            gas_limit: ticket.gas_limit,
            max_fee: ticket.max_fee,
            max_priority_fee: ticket.max_priority_fee,
            fee_market: ticket.fee_market,
            chain_id: ticket.chain_id,
            fastlz_size: ticket.fastlz_size,
            transfer: ticket.transfer,
            leaf: ticket.leaf,
            arrival,
            chain,
        });
        let members = &mut self.chains[chain as usize].members;
        members.push(id);
        let mut at = members.len() - 1;
        while at > 0 && self.candidates[members[at - 1] as usize].nonce > ticket.nonce {
            members[at] = members[at - 1];
            at -= 1;
        }
        members[at] = id;
        Ok(id)
    }

    pub(crate) fn reset_scan(&mut self) {
        self.cursor.clear();
        self.expected.clear();
        self.heap.clear();
        self.deferred.clear();
        let mut index: usize = 0;
        while index < self.chains.len() {
            self.cursor.push(0);
            self.expected.push(0);
            index += 1;
        }
    }

    pub(crate) fn mark_scanned(&mut self) {
        self.scanned = self.candidates.len();
    }

    pub fn unscanned(&self) -> usize {
        self.candidates.len() - self.scanned
    }

    pub fn deferred_chains(&self) -> usize {
        self.deferred.len()
    }

    fn touch(&mut self, chain: u32, touched: &mut Vec<u32>) {
        if self.marks[chain as usize] != self.epoch {
            self.marks[chain as usize] = self.epoch;
            touched.push(chain);
        }
    }

    pub(crate) fn reopen(&mut self) -> Vec<u32> {
        while self.cursor.len() < self.chains.len() {
            self.cursor.push(0);
            self.expected.push(0);
        }
        while self.marks.len() < self.chains.len() {
            self.marks.push(0);
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            let mut index: usize = 0;
            while index < self.marks.len() {
                self.marks[index] = 0;
                index += 1;
            }
            self.epoch = 1;
        }
        let mut touched: Vec<u32> = Vec::new();
        let mut index = self.scanned;
        while index < self.candidates.len() {
            let chain = self.candidates[index].chain;
            self.touch(chain, &mut touched);
            index += 1;
        }
        let deferred = std::mem::take(&mut self.deferred);
        index = 0;
        while index < deferred.len() {
            self.touch(deferred[index], &mut touched);
            index += 1;
        }
        let heads = std::mem::take(&mut self.heap);
        index = 0;
        while index < heads.len() {
            self.touch(heads[index].chain, &mut touched);
            index += 1;
        }
        touched
    }

    pub(crate) fn resume_chain(&mut self, chain: usize, nonce: u64) {
        self.expected[chain] = nonce;
        let members = &self.chains[chain].members;
        let mut low: usize = 0;
        let mut high: usize = members.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if self.candidates[members[middle] as usize].nonce < nonce {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        self.cursor[chain] = low as u32;
    }

    pub(crate) fn head_of(&self, chain: usize) -> Option<u32> {
        let position = self.cursor[chain] as usize;
        if position < self.chains[chain].members.len() {
            Some(self.chains[chain].members[position])
        } else {
            None
        }
    }

    fn reject(&mut self, id: u32, reason: RejectReason, counters: &mut ScanCounters) {
        counters.rejected[reason.ordinal()] += 1;
        if reason.is_permanent() {
            let hash = self.candidates[id as usize].hash;
            self.rejections.insert(&hash, reason);
        }
    }

    pub(crate) fn reject_head(
        &mut self,
        chain: usize,
        reason: RejectReason,
        context: &ScanContext,
        counters: &mut ScanCounters,
    ) {
        match self.head_of(chain) {
            Some(id) => {
                self.reject(id, reason, counters);
                self.cursor[chain] += 1;
                self.drop_tail(chain, context, counters);
            }
            None => {}
        }
    }

    pub(crate) fn drop_tail(&mut self, chain: usize, context: &ScanContext, counters: &mut ScanCounters) {
        loop {
            let id = match self.head_of(chain) {
                Some(id) => id,
                None => return,
            };
            if self.candidates[id as usize].arrival > context.visible_until {
                counters.not_visible += 1;
            } else {
                counters.considered += 1;
                counters.rejected[RejectReason::ChainDropped.ordinal()] += 1;
            }
            self.cursor[chain] += 1;
        }
    }

    pub(crate) fn count_tail(&self, chain: usize, context: &ScanContext) -> (u32, u32) {
        let members = &self.chains[chain].members;
        let mut position = self.cursor[chain] as usize;
        let mut visible: u32 = 0;
        let mut hidden: u32 = 0;
        while position < members.len() {
            if self.candidates[members[position] as usize].arrival > context.visible_until {
                hidden += 1;
            } else {
                visible += 1;
            }
            position += 1;
        }
        (visible, hidden)
    }

    fn static_rejection(&self, id: u32, context: &ScanContext) -> Option<RejectReason> {
        let candidate = &self.candidates[id as usize];
        match candidate.chain_id {
            Some(chain_id) => {
                if chain_id != context.chain_id {
                    return Some(RejectReason::ChainIdMismatch);
                }
            }
            None => {}
        }
        match context.gas_limit_cap {
            Some(cap) => {
                if candidate.gas_limit > cap {
                    return Some(RejectReason::GasLimitAboveCap);
                }
            }
            None => {}
        }
        if candidate.fee_market && candidate.max_fee.lt(candidate.max_priority_fee) {
            return Some(RejectReason::TipAboveFeeCap);
        }
        None
    }

    pub(crate) fn schedule(&mut self, chain: usize, context: &ScanContext, counters: &mut ScanCounters) {
        loop {
            let id = match self.head_of(chain) {
                Some(id) => id,
                None => return,
            };
            let index = id as usize;
            if self.candidates[index].arrival > context.visible_until {
                counters.not_visible += 1;
                self.cursor[chain] += 1;
                continue;
            }
            counters.considered += 1;
            if self.rejections.contains(&self.candidates[index].hash) {
                counters.rejected[RejectReason::Cached.ordinal()] += 1;
                self.cursor[chain] += 1;
                continue;
            }
            let nonce = self.candidates[index].nonce;
            let expected = self.expected[chain];
            if nonce < expected {
                self.reject(id, RejectReason::NonceTooLow, counters);
                self.cursor[chain] += 1;
                continue;
            }
            if nonce > expected {
                self.reject_head(chain, RejectReason::NonceGap, context, counters);
                return;
            }
            match self.static_rejection(id, context) {
                Some(reason) => {
                    self.reject_head(chain, reason, context, counters);
                    return;
                }
                None => {}
            }
            let tip = match effective_tip(&self.candidates[index], context.base_fee) {
                Some(tip) => tip,
                None => {
                    self.reject_head(chain, RejectReason::FeeCapBelowBaseFee, context, counters);
                    return;
                }
            };
            let head = Head {
                tip: if context.by_tip { tip } else { U256::ZERO },
                arrival: self.candidates[index].arrival,
                candidate: id,
                chain: chain as u32,
            };
            self.push_head(head, context.by_tip);
            return;
        }
    }

    fn push_head(&mut self, head: Head, by_tip: bool) {
        heap_push(&mut self.heap, head, by_tip);
    }

    pub(crate) fn pop_head(&mut self, by_tip: bool) -> Option<Head> {
        heap_pop(&mut self.heap, by_tip)
    }

    fn peek(&self, chain: usize, start: usize, expected: u64, context: &ScanContext) -> Option<(Head, usize)> {
        let members = &self.chains[chain].members;
        let mut position = start;
        while position < members.len() {
            let id = members[position];
            let candidate = &self.candidates[id as usize];
            if candidate.arrival > context.visible_until
                || self.rejections.contains(&candidate.hash)
                || candidate.nonce < expected
            {
                position += 1;
                continue;
            }
            if candidate.nonce > expected {
                return None;
            }
            match self.static_rejection(id, context) {
                Some(_) => return None,
                None => {}
            }
            let tip = match effective_tip(candidate, context.base_fee) {
                Some(tip) => tip,
                None => return None,
            };
            let head = Head {
                tip: if context.by_tip { tip } else { U256::ZERO },
                arrival: candidate.arrival,
                candidate: id,
                chain: chain as u32,
            };
            return Some((head, position));
        }
        None
    }

    pub(crate) fn plan(&self, context: &ScanContext, gas_budget: u64) -> Vec<u32> {
        let mut plan: Vec<u32> = Vec::new();
        let mut heap: Vec<Head> = Vec::with_capacity(self.heap.len());
        let mut index: usize = 0;
        while index < self.heap.len() {
            heap.push(self.heap[index]);
            index += 1;
        }
        let mut cursor: Vec<u32> = Vec::with_capacity(self.cursor.len());
        index = 0;
        while index < self.cursor.len() {
            cursor.push(self.cursor[index]);
            index += 1;
        }
        let mut gas: u64 = 0;
        loop {
            let head = match heap_pop(&mut heap, context.by_tip) {
                Some(head) => head,
                None => break,
            };
            let candidate = &self.candidates[head.candidate as usize];
            gas = gas.saturating_add(candidate.gas_limit);
            if gas > gas_budget {
                break;
            }
            plan.push(head.candidate);
            let chain = head.chain as usize;
            match self.peek(chain, cursor[chain] as usize + 1, candidate.nonce + 1, context) {
                Some((next, position)) => {
                    cursor[chain] = position as u32;
                    heap_push(&mut heap, next, context.by_tip);
                }
                None => {}
            }
        }
        plan
    }
}

fn heap_push(heap: &mut Vec<Head>, head: Head, by_tip: bool) {
    heap.push(head);
    let mut at = heap.len() - 1;
    while at > 0 {
        let parent = (at - 1) / 2;
        if !ranks_before(&heap[at], &heap[parent], by_tip) {
            break;
        }
        let moved = heap[parent];
        heap[parent] = heap[at];
        heap[at] = moved;
        at = parent;
    }
}

fn heap_pop(heap: &mut Vec<Head>, by_tip: bool) -> Option<Head> {
    let count = heap.len();
    if count == 0 {
        return None;
    }
    let best = heap[0];
    let last = heap[count - 1];
    let _ = heap.pop();
    let remaining = count - 1;
    if remaining == 0 {
        return Some(best);
    }
    heap[0] = last;
    let mut at: usize = 0;
    loop {
        let left = 2 * at + 1;
        if left >= remaining {
            break;
        }
        let right = left + 1;
        let mut child = left;
        if right < remaining && ranks_before(&heap[right], &heap[left], by_tip) {
            child = right;
        }
        if !ranks_before(&heap[child], &heap[at], by_tip) {
            break;
        }
        let moved = heap[child];
        heap[child] = heap[at];
        heap[at] = moved;
        at = child;
    }
    Some(best)
}
