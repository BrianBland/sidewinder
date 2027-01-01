use std::sync::Arc;

use evm::Address;
use evm::B256;
use evm::Spec;
use types::TxType;
use u256::U256;

use txpool::Account;
use txpool::Cause;
use txpool::Code;
use txpool::Limits;
use txpool::Pool;
use txpool::Law;
use txpool::Refusal;
use txpool::Vetted;

#[cfg(test)]
#[path = "poolmodel_tests.rs"]
mod tests;

pub struct Dice {
    state: u64,
    tape: Option<Vec<u8>>,
    at: usize,
}

impl Dice {
    pub fn seeded(seed: u64) -> Dice {
        Dice { state: seed, tape: None, at: 0 }
    }

    pub fn taped(tape: &[u8]) -> Dice {
        Dice { state: 0, tape: Some(tape.to_vec()), at: 0 }
    }

    pub fn spent(&self) -> bool {
        self.tape.as_ref().is_some_and(|tape| self.at >= tape.len())
    }

    pub fn next(&mut self) -> u64 {
        if let Some(tape) = &self.tape {
            let low = tape.get(self.at).copied().unwrap_or(0) as u64;
            let high = tape.get(self.at + 1).copied().unwrap_or(0) as u64;
            self.at += 2;
            return (low | high << 8) << 8;
        }
        self.state = self.state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        let mixed = (self.state ^ self.state >> 33).wrapping_mul(0xff51_afd7_ed55_8ccd);
        mixed ^ mixed >> 33
    }

    pub fn below(&mut self, most: u64) -> u64 {
        (self.next() >> 8) % most
    }
}

pub fn law() -> Law {
    Law { chain_id: 1, spec: Spec::osaka(), most_blobs: 6, gas_limit: 60_000_000, base_fee: 100, blob_fee: 10, rollup: false }
}


pub fn made(tag: u64, who: u8, nonce: u64, fee: u128, tip: u128, blobs: usize, cost: u64, authorities: &[u8]) -> Arc<Vetted> {
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&tag.to_le_bytes());
    Arc::new(Vetted {
        raw: vec![0u8; 100],
        hash,
        sender: [who; 20],
        kind: if blobs > 0 { TxType::Eip4844 } else if authorities.is_empty() { TxType::Eip1559 } else { TxType::Eip7702 },
        nonce,
        gas_limit: 21_000 + (tag % 5) * 20_000,
        least_gas: 21_000,
        fee,
        tip,
        blob_fee: if blobs > 0 { fee } else { 0 },
        blobs,
        cost: U256::from_u64(cost),
        leaf: None,
        authorities: authorities.iter().map(|who| [*who; 20]).collect::<Vec<Address>>(),
        sidecar: None,
        size: 130 + (tag % 3) as u32 * 50,
        transfer: None,
    })
}


#[derive(Clone)]
struct Held {
    tx: Arc<Vetted>,
    cost: U256,
    seq: u64,
    born: u64,
    rank: u64,
}

pub const WHO: usize = 10;

#[derive(Clone)]
pub struct Slow {
    held: Vec<Held>,
    pub accounts: Vec<Account>,
    clock: u64,
    ranks: u64,
    pub now: u64,
    pub base_fee: u128,
    pub blob_fee: u128,
    most: [usize; 2],
    limits: Limits,
    taken: [usize; WHO],
    away: [bool; WHO],
    kept: [bool; WHO],
    deferred: Vec<u8>,
    shifted: Vec<(u8, Account)>,
}

fn bump(old: u128, new: u128, percent: u128) -> bool {
    new > old && new * 100 + 99 >= old * percent
}

impl Slow {
    pub fn new(limits: Limits, balance: u64) -> Slow {
        let accounts: Vec<Account> = (0..WHO).map(|_| Account { nonce: 100, balance: U256::from_u64(balance), code: Code::Empty }).collect();
        Slow { held: Vec::new(), accounts, clock: 0, ranks: 0, now: 0, base_fee: 100, blob_fee: 10, most: [limits.count, limits.blob_count], limits, taken: [0; WHO], away: [false; WHO], kept: [false; WHO], deferred: Vec::new(), shifted: Vec::new() }
    }

    fn chain(&self, who: u8) -> Vec<&Held> {
        let mut chain: Vec<&Held> = self.held.iter().filter(|held| held.tx.sender[0] == who).collect();
        chain.sort_by_key(|held| held.tx.nonce);
        chain
    }

    fn gapless(&self, who: u8) -> usize {
        let mut next = self.accounts[who as usize].nonce;
        let mut count = 0;
        for held in self.chain(who) {
            if held.tx.nonce != next {
                break;
            }
            next += 1;
            count += 1;
        }
        count
    }

    fn ready(&self, who: u8) -> usize {
        let account = self.accounts[who as usize];
        let mut sum = U256::ZERO;
        let mut count = 0;
        for (at, held) in self.chain(who).iter().enumerate() {
            if held.tx.nonce != account.nonce + at as u64 {
                break;
            }
            sum = sum.add(held.cost);
            if account.balance.lt(sum) {
                break;
            }
            count += 1;
        }
        count
    }

    fn worth_of(&self, tx: &Vetted) -> i128 {
        let tip = std::cmp::min(tx.fee as i128 - self.base_fee as i128, tx.tip as i128);
        if tx.blobs == 0 {
            tip
        } else {
            let spare = tx.blob_fee as i128 - self.blob_fee as i128;
            if spare < 0 || tip < 0 { std::cmp::min(spare, tip) } else { tip * 21_000 / tx.blobs as i128 }
        }
    }

    fn tail_worth(&self, who: u8) -> i128 {
        let chain = self.chain(who);
        if self.ready(who) < chain.len() {
            return i128::MIN;
        }
        chain.iter().map(|held| self.worth_of(&held.tx)).min().unwrap_or(i128::MAX)
    }

    fn size(&self, blob: bool) -> usize {
        self.held.iter().filter(|held| (held.tx.blobs > 0) == blob).count()
    }

    pub fn holds(&self, hash: &B256) -> bool {
        self.held.iter().any(|held| held.tx.hash == *hash)
    }

    fn drop_hash(&mut self, hash: &B256) {
        self.held.retain(|held| held.tx.hash != *hash);
    }

    fn drop_last(&mut self, who: u8) {
        if let Some(hash) = self.chain(who).last().map(|held| held.tx.hash) {
            self.drop_hash(&hash);
        }
    }

    fn reap(&mut self) {
        for who in 0..WHO as u8 {
            let ready = self.ready(who);
            if self.taken[who as usize] > ready {
                self.taken[who as usize] = ready;
            }
            if self.chain(who).is_empty() {
                self.kept[who as usize] = false;
                self.away[who as usize] = false;
                self.taken[who as usize] = 0;
            }
        }
    }

    fn shed(&mut self) {
        for blob in [false, true] {
            while self.size(blob) > self.most[blob as usize] {
                let worst = (0..WHO as u8)
                    .filter_map(|who| self.chain(who).last().filter(|held| (held.tx.blobs > 0) == blob).map(|held| (self.tail_worth(who), std::cmp::Reverse(held.seq), held.tx.hash)))
                    .min()
                    .unwrap();
                self.drop_hash(&worst.2);
                self.reap();
            }
        }
    }

    fn named(&self, who: u8) -> bool {
        self.held.iter().any(|held| held.tx.authorities.contains(&[who; 20]))
    }

    fn place(&mut self, tx: &Arc<Vetted>, cost: U256) -> Result<(), Refusal> {
        let who = tx.sender[0];
        let blob = tx.blobs > 0;
        let account = self.accounts[who as usize];
        if self.holds(&tx.hash) {
            return Err(Refusal::Known);
        }
        if account.code == Code::Contract {
            return Err(Refusal::SenderHasCode);
        }
        if tx.nonce < account.nonce {
            return Err(Refusal::NonceTooLow);
        }
        if tx.nonce >= account.nonce + 64 {
            return Err(Refusal::NonceTooHigh);
        }
        let chain: Vec<Held> = self.chain(who).into_iter().cloned().collect();
        if chain.iter().any(|other| (other.tx.blobs > 0) != blob) {
            return Err(Refusal::OtherKind);
        }
        let old = chain.iter().find(|other| other.tx.nonce == tx.nonce);
        if old.is_none() {
            if (account.code == Code::Delegated || self.named(who)) && (!chain.is_empty() || tx.nonce != account.nonce) {
                return Err(Refusal::InFlight);
            }
            if blob && tx.nonce != account.nonce + self.gapless(who) as u64 {
                return Err(Refusal::NonceGap);
            }
        }
        for authority in tx.authorities.iter() {
            let own = authority[0] == who && old.is_none();
            if self.chain(authority[0]).len() + own as usize > 1 {
                return Err(Refusal::AuthorityInFlight);
            }
        }
        if let Some(old) = old {
            let percent = if blob { 200 } else { 110 };
            if !bump(old.tx.fee, tx.fee, percent) || !bump(old.tx.tip, tx.tip, percent) || (blob && !bump(old.tx.blob_fee, tx.blob_fee, percent)) {
                return Err(Refusal::ReplacementTooCheap);
            }
        }
        let sum = chain.iter().filter(|other| other.tx.nonce != tx.nonce).fold(cost, |sum, other| sum.add(other.cost));
        if account.balance.lt(sum) {
            return Err(Refusal::Funds);
        }
        if let Some(old) = old {
            let hash = old.tx.hash;
            self.held.retain(|held| held.tx.hash != hash);
        }
        self.clock += 1;
        self.ranks += 1;
        self.held.push(Held { tx: tx.clone(), cost, seq: self.clock, born: self.now, rank: self.ranks });
        Ok(())
    }

    pub fn insert(&mut self, tx: &Arc<Vetted>, cost: U256) -> Result<(), Refusal> {
        if tx.tip < self.limits.least_tip {
            return Err(Refusal::TipTooLow);
        }
        self.place(tx, cost)?;
        self.reap();
        self.shed();
        if !self.holds(&tx.hash) {
            return Err(Refusal::PoolFull);
        }
        Ok(())
    }

    pub fn remove(&mut self, hash: &B256) {
        self.drop_hash(hash);
        self.reap();
    }

    pub fn reserve(&mut self, hash: &B256, cost: U256) {
        for held in self.held.iter_mut() {
            if held.tx.hash == *hash {
                held.cost = cost;
            }
        }
        self.reap();
    }

    pub fn rewind(&mut self) {
        self.taken = [0; WHO];
        self.away = [false; WHO];
        self.deferred.clear();
        while let Some((who, account)) = self.shifted.pop() {
            if !self.chain(who).is_empty() {
                self.refresh(who, account);
                self.mend(who);
            }
        }
        self.reap();
    }

    pub fn defer(&mut self, who: u8) {
        if !self.away[who as usize] {
            self.away[who as usize] = true;
            self.deferred.push(who);
        }
    }

    pub fn resume(&mut self) {
        for who in std::mem::take(&mut self.deferred) {
            self.away[who as usize] = false;
        }
    }

    pub fn shift(&mut self, who: u8, account: Account) {
        if self.chain(who).is_empty() {
            return;
        }
        self.shifted.push((who, self.accounts[who as usize]));
        self.refresh(who, account);
        self.mend(who);
        self.reap();
    }

    fn refresh(&mut self, who: u8, account: Account) {
        self.accounts[who as usize] = account;
        self.held.retain(|held| held.tx.sender[0] != who || (account.code != Code::Contract && held.tx.nonce >= account.nonce));
        while account.code == Code::Delegated && self.chain(who).len() > 1 {
            self.drop_last(who);
        }
    }

    fn mend(&mut self, who: u8) {
        while self.chain(who).last().is_some_and(|held| held.tx.blobs > 0) && self.gapless(who) < self.chain(who).len() {
            self.drop_last(who);
        }
    }

    pub fn follow(&mut self, included: &[Arc<Vetted>], touched: &[(u8, Account)], returned: &[Arc<Vetted>], base_fee: u128, blob_fee: u128, now: u64) {
        self.rewind();
        self.now = self.now.max(now);
        for tx in included.iter() {
            self.drop_hash(&tx.hash);
        }
        for (who, account) in touched.iter() {
            self.refresh(*who, *account);
        }
        self.base_fee = base_fee;
        self.blob_fee = blob_fee;
        for tx in returned {
            let _ = self.place(tx, tx.cost);
        }
        for who in touched.iter().map(|(who, _)| *who).chain(returned.iter().map(|tx| tx.sender[0])) {
            self.mend(who);
        }
        self.reap();
        while self.limits.lifetime != 0 {
            let Some(oldest) = self.held.iter().min_by_key(|held| held.rank).cloned() else { break };
            if oldest.born + self.limits.lifetime > self.now {
                break;
            }
            let who = oldest.tx.sender[0];
            let at = self.chain(who).iter().position(|held| held.tx.hash == oldest.tx.hash).unwrap_or(0);
            if self.limits.keeps_ready && at < self.ready(who) {
                self.ranks += 1;
                let (rank, now) = (self.ranks, self.now);
                for held in self.held.iter_mut() {
                    if held.tx.hash == oldest.tx.hash {
                        held.rank = rank;
                        held.born = now;
                    }
                }
                continue;
            }
            self.drop_hash(&oldest.tx.hash);
            self.reap();
        }
        self.shed();
    }

    pub fn best(&mut self) -> Option<Arc<Vetted>> {
        self.best_within(u64::MAX, u32::MAX)
    }

    pub fn best_within(&mut self, gas: u64, size: u32) -> Option<Arc<Vetted>> {
        loop {
            let mut found: Option<(i128, std::cmp::Reverse<u64>, Arc<Vetted>)> = None;
            for who in 0..WHO as u8 {
                if self.away[who as usize] || self.kept[who as usize] || self.taken[who as usize] >= self.ready(who) {
                    continue;
                }
                let chain = self.chain(who);
                let head = chain[self.taken[who as usize]];
                if head.tx.gas_limit > gas || head.tx.size > size {
                    continue;
                }
                let pays = head.tx.fee >= self.base_fee;
                if !self.limits.by_arrival && !pays {
                    continue;
                }
                let pay = if self.limits.by_arrival { 0 } else { std::cmp::min(head.tx.tip as i128, head.tx.fee as i128 - self.base_fee as i128) };
                if found.as_ref().is_none_or(|best| (pay, std::cmp::Reverse(head.seq)) > (best.0, best.1)) {
                    found = Some((pay, std::cmp::Reverse(head.seq), head.tx.clone()));
                }
            }
            let (_, _, tx) = found?;
            if (self.limits.by_arrival && tx.fee < self.base_fee) || (tx.blobs > 0 && tx.blob_fee < self.blob_fee) {
                self.away[tx.sender[0] as usize] = true;
                continue;
            }
            return Some(tx);
        }
    }

    pub fn take(&mut self, who: u8) {
        self.taken[who as usize] += 1;
    }

    pub fn pass(&mut self, who: u8) {
        self.away[who as usize] = true;
    }

    pub fn recall(&mut self, who: u8) {
        self.away[who as usize] = false;
    }

    pub fn keep_out(&mut self, who: u8) {
        if !self.chain(who).is_empty() {
            self.kept[who as usize] = true;
        }
    }

    pub fn let_in(&mut self) {
        self.kept = [false; WHO];
    }

    pub fn hashes(&self) -> Vec<B256> {
        self.held.iter().map(|held| held.tx.hash).collect()
    }

    pub fn next_picks(&self, most: usize) -> Vec<B256> {
        let mut copy = self.clone();
        let mut picks: Vec<B256> = Vec::new();
        while picks.len() < most {
            let Some(tx) = copy.best() else { break };
            picks.push(tx.hash);
            copy.take(tx.sender[0]);
        }
        picks
    }
}

pub fn next_picks(pool: &mut Pool, most: usize) -> Vec<B256> {
    let mark = pool.mark();
    let mut picks: Vec<B256> = Vec::new();
    while picks.len() < most {
        let Some(pick) = pool.best() else { break };
        let Some(tx) = pool.tx(pick.entry) else { break };
        picks.push(tx.hash);
        pool.take(pick.sender);
    }
    pool.rewind_to(mark);
    picks
}

pub fn compare(pool: &mut Pool, slow: &Slow, step: u64) -> Result<(), String> {
    if !pool.sound() {
        return Err(format!("step {step}: the pool's indexes are broken"));
    }
    let (count, bytes, blob_count, _) = pool.size();
    if count != slow.size(false) || blob_count != slow.size(true) || bytes != 100 * count {
        return Err(format!("step {step}: sizes {count} {blob_count} instead of {} {}", slow.size(false), slow.size(true)));
    }
    for held in slow.held.iter() {
        if !pool.get(&held.tx.hash).is_some_and(|seen| Arc::ptr_eq(&seen.tx, &held.tx)) {
            return Err(format!("step {step}: a transaction is missing"));
        }
    }
    let mut pending = 0;
    for who in 0..WHO as u8 {
        let chain = slow.chain(who);
        let ready = slow.ready(who);
        pending += ready;
        let next = slow.accounts[who as usize].nonce + slow.gapless(who) as u64;
        if pool.next_nonce(&[who; 20]) != if chain.is_empty() { None } else { Some(next) } {
            return Err(format!("step {step}: next nonce of {who}"));
        }
        let own = pool.of(&[who; 20]);
        for (at, held) in chain.iter().enumerate() {
            if !own.get(at).is_some_and(|(seen, runs)| seen.tx.hash == held.tx.hash && *runs == (at < ready)) {
                return Err(format!("step {step}: transaction {at} of {who} is ready or not"));
            }
        }
    }
    if pool.counts().pending != pending {
        return Err(format!("step {step}: {} pending instead of {pending}", pool.counts().pending));
    }
    let wanted = slow.next_picks(50);
    let got = next_picks(pool, 50);
    if got != wanted {
        let at = got.iter().zip(wanted.iter()).position(|(left, right)| left != right).unwrap_or(got.len().min(wanted.len()));
        return Err(format!("step {step}: pick {at} differs, {} picks instead of {}", got.len(), wanted.len()));
    }
    if !pool.sound() {
        return Err(format!("step {step}: picking broke the indexes"));
    }
    Ok(())
}

fn account(dice: &mut Dice, nonce: u64) -> Account {
    let code = match dice.below(24) {
        0 => Code::Contract,
        1 | 2 => Code::Delegated,
        _ => Code::Empty,
    };
    Account { nonce, balance: U256::from_u64(dice.below(900)), code }
}

struct Block {
    txs: Vec<Arc<Vetted>>,
    before: Vec<Account>,
    base_fee: u128,
}

pub fn run(seed: u64, steps: u64) -> Result<(), String> {
    play(Dice::seeded(seed), seed, steps).map(|_| ())
}

pub fn replay(tape: &[u8]) -> Result<u64, String> {
    play(Dice::taped(tape), 0, u64::MAX)
}

fn play(mut dice: Dice, seed: u64, steps: u64) -> Result<u64, String> {
    if WHO > txpool::REACH {
        return Err("more senders than a bin is searched for".to_string());
    }
    let most = [6 + dice.below(24) as usize, 3 + dice.below(8) as usize];
    let limits = Limits { count: most[0], bytes: 1 << 30, blob_count: most[1], blob_bytes: 1 << 30, least_tip: 1, lifetime: [0, 40, 400][dice.below(3) as usize], keeps_ready: dice.below(2) == 0, by_arrival: dice.below(4) == 0 };
    let mut slow = Slow::new(limits, 900);
    let mut pool = Pool::new(law(), limits);
    let mut blocks: Vec<Block> = Vec::new();
    let mut kept: Vec<Arc<Vetted>> = Vec::new();
    let mut height = 0;
    let mut step = 0;
    while step < steps && !dice.spent() {
        let turn = dice.below(80);
        if turn < 60 {
            let who = dice.below(WHO as u64) as u8;
            let account = slow.accounts[who as usize];
            let ahead = match dice.below(40) {
                0 => 60 + dice.below(8),
                1..=5 => 1 + dice.below(4),
                6..=12 => 0,
                _ => slow.chain(who).len() as u64,
            };
            let nonce = (account.nonce + ahead).saturating_sub((dice.below(30) == 0) as u64);
            let blobs = if who % 3 == 2 || dice.below(40) == 0 { 1 + dice.below(3) as usize } else { 0 };
            let named: Vec<u8> = if blobs == 0 && dice.below(9) == 0 { (0..1 + dice.below(2)).map(|_| dice.below(WHO as u64) as u8).collect() } else { Vec::new() };
            let tx = match dice.below(20) {
                0 if !kept.is_empty() => kept[dice.below(kept.len() as u64) as usize].clone(),
                _ => made(step + 1, who, nonce, 40 + [0, 60, 120, 480][dice.below(4) as usize] + dice.below(60) as u128, dice.below(80) as u128 + 10 * dice.below(8) as u128, blobs, dice.below(300), &named),
            };
            let cost = tx.cost.add(U256::from_u64(dice.below(3)));
            let expected = slow.insert(&tx, cost);
            let fast = pool.admit(tx.clone(), cost, Some(slow.accounts[tx.sender[0] as usize]), false).map(|_| ());
            if fast != expected {
                return Err(format!("seed {seed} step {step}: {fast:?} instead of {expected:?}"));
            }
        } else if turn < 70 {
            match dice.below(8) {
                0 => {
                    pool.rewind();
                    slow.rewind();
                }
                1 => {
                    pool.let_in();
                    slow.let_in();
                }
                2 => {
                    let who = dice.below(WHO as u64) as u8;
                    match dice.below(5) {
                        0 => {
                            pool.resume();
                            slow.resume();
                        }
                        1 => {
                            let base_fee = 60 + dice.below(120) as u128;
                            pool.set_base_fee(base_fee);
                            slow.base_fee = base_fee;
                        }
                        2 => {
                            let nonce = slow.accounts[who as usize].nonce + dice.below(2);
                            let moved = account(&mut dice, nonce);
                            pool.shift(&[who; 20], moved);
                            slow.shift(who, moved);
                        }
                        _ => {
                            if let Some(sender) = pool.sender_of(&[who; 20]) {
                                pool.recall(sender);
                                slow.recall(who);
                            }
                        }
                    }
                }
                3 => {
                    let hashes = slow.hashes();
                    if !hashes.is_empty() {
                        let hash = hashes[dice.below(hashes.len() as u64) as usize];
                        if dice.below(2) == 0 {
                            pool.remove(&hash, Cause::Invalid);
                            slow.remove(&hash);
                        } else {
                            let cost = U256::from_u64(dice.below(500));
                            pool.reserve(&hash, cost);
                            slow.reserve(&hash, cost);
                        }
                    }
                }
                _ => {
                    for _ in 0..1 + dice.below(6) {
                        let (gas, size) = if dice.below(4) == 0 { (21_000 + dice.below(5) * 20_000, 130 + dice.below(3) as u32 * 50) } else { (u64::MAX, u32::MAX) };
                        let wanted = slow.best_within(gas, size);
                        let Some(pick) = pool.best_within(gas, size) else {
                            if wanted.is_some() {
                                return Err(format!("seed {seed} step {step}: the pool offers nothing"));
                            }
                            break;
                        };
                        if wanted.as_ref().map(|tx| tx.hash) != pool.tx(pick.entry).map(|tx| tx.hash) {
                            return Err(format!("seed {seed} step {step}: another head is offered"));
                        }
                        let who = pool.tx(pick.entry).map_or(0, |tx| tx.sender[0]);
                        match dice.below(8) {
                            0 => {
                                pool.pass(pick.sender);
                                slow.pass(who);
                            }
                            1 => {
                                pool.keep_out(pick.sender);
                                slow.keep_out(who);
                            }
                            2 => {
                                pool.defer(pick.sender);
                                slow.defer(who);
                            }
                            _ => {
                                pool.take(pick.sender);
                                slow.take(who);
                            }
                        }
                    }
                }
            }
        } else {
            let mut undone: Vec<Block> = Vec::new();
            if turn >= 78 {
                for _ in 0..1 + dice.below(3) {
                    undone.extend(blocks.pop());
                }
            }
            let mut touched: Vec<u8> = Vec::new();
            let mut state = slow.accounts.clone();
            if let Some(first) = undone.last() {
                for (who, before) in first.before.iter().enumerate() {
                    if *before != state[who] {
                        touched.push(who as u8);
                    }
                }
                state = first.before.clone();
            }
            let base = undone.last().map_or(slow.base_fee, |block| block.base_fee);
            let returned: Vec<Arc<Vetted>> = undone.iter().rev().flat_map(|block| block.txs.iter().cloned()).collect();
            let mut included: Vec<Arc<Vetted>> = Vec::new();
            for _ in 0..if undone.is_empty() { 1 } else { dice.below(4) } {
                let mut block = Block { txs: Vec::new(), before: state.clone(), base_fee: base };
                for _ in 0..dice.below(5) {
                    let who = dice.below(WHO as u64) as u8;
                    let nonce = state[who as usize].nonce;
                    let known = slow.held.iter().map(|held| &held.tx).chain(returned.iter()).find(|tx| tx.sender[0] == who && tx.nonce == nonce).cloned();
                    let tx = match known {
                        Some(tx) if dice.below(4) != 0 => tx,
                        _ => made(1 << 40 | step << 8 | block.txs.len() as u64 | (blocks.len() as u64) << 50, who, nonce, 500, 50, (who % 3 == 2) as usize, 1, &[]),
                    };
                    state[who as usize] = account(&mut dice, nonce + 1);
                    block.txs.push(tx.clone());
                    included.push(tx);
                    if !touched.contains(&who) {
                        touched.push(who);
                    }
                }
                if dice.below(3) == 0 {
                    let who = dice.below(WHO as u64) as u8;
                    state[who as usize] = account(&mut dice, state[who as usize].nonce);
                    if !touched.contains(&who) {
                        touched.push(who);
                    }
                }
                blocks.push(block);
            }
            let returned: Vec<Arc<Vetted>> = returned.into_iter().filter(|tx| !included.iter().any(|other| other.hash == tx.hash)).collect();
            kept.extend(included.iter().chain(returned.iter()).cloned());
            if kept.len() > 64 {
                kept.drain(..32);
            }
            let base_fee = 60 + dice.below(120) as u128;
            let blob_fee = if dice.below(4) == 0 { 10 + dice.below(200) as u128 } else { slow.blob_fee };
            let now = slow.now + dice.below(20);
            height += 1;
            let accounts: Vec<(u8, Account)> = touched.iter().map(|who| (*who, state[*who as usize])).collect();
            slow.follow(included.as_slice(), accounts.as_slice(), returned.as_slice(), base_fee, blob_fee, now);
            let shown: Vec<(Address, Account)> = accounts.iter().map(|(who, account)| ([*who; 20], *account)).collect();
            let hashes: Vec<[u8; 32]> = included.iter().map(|tx| tx.hash).collect();
            let mut law = law();
            law.base_fee = base_fee;
            law.blob_fee = blob_fee;
            let back = returned.iter().map(|tx| (tx.clone(), Some(state[tx.sender[0] as usize]))).collect();
            pool.advance(law, height, now, hashes.as_slice(), shown.as_slice(), back);
        }
        compare(&mut pool, &slow, step).map_err(|error| format!("seed {seed} {error}"))?;
        let _ = pool.take_departed();
        step += 1;
    }
    Ok(step)
}

#[test]
fn the_pool_does_what_a_slow_one_does() {
    let rounds: u64 = std::env::var("POOL_ROUNDS").ok().and_then(|text| text.parse().ok()).unwrap_or(24);
    let first: u64 = std::env::var("POOL_SEED").ok().and_then(|text| text.parse().ok()).unwrap_or(1);
    let steps: u64 = std::env::var("POOL_STEPS").ok().and_then(|text| text.parse().ok()).unwrap_or(3_000);
    for seed in first..first + rounds {
        if let Err(error) = run(seed, steps) {
            panic!("{error}");
        }
    }
}

#[test]
fn a_tape_of_bytes_plays_the_same_game() {
    let mut dice = Dice::seeded(3);
    for _ in 0..200 {
        let tape: Vec<u8> = (0..2048).map(|_| dice.below(256) as u8).collect();
        match replay(tape.as_slice()) {
            Ok(steps) => assert!(steps > 20),
            Err(error) => panic!("{error}"),
        }
    }
    assert_eq!(replay(&[]), Ok(0));
}
