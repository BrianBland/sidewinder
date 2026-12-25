use std::sync::Arc;

use evm::Address;
use u256::U256;

use crate::pool::Account;
use crate::pool::Code;
use crate::pool::Pool;
use crate::pool_tests::law;
use crate::pool_tests::limits;
use crate::pool_tests::made;
use crate::refusal::Refusal;
use crate::vetted::Vetted;

struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        let mixed = (self.0 ^ self.0 >> 33).wrapping_mul(0xff51_afd7_ed55_8ccd);
        mixed ^ mixed >> 33
    }

    fn below(&mut self, most: u64) -> u64 {
        (self.next() >> 8) % most
    }
}

#[derive(Clone)]
struct Slow {
    held: Vec<(Arc<Vetted>, u64, u64)>,
    accounts: Vec<Account>,
    clock: u64,
    height: u64,
    base_fee: u128,
    floors: [Option<i128>; 2],
    most: [usize; 2],
}

const WHO: usize = 10;

impl Slow {
    fn chain(&self, who: u8) -> Vec<&(Arc<Vetted>, u64, u64)> {
        let mut chain: Vec<&(Arc<Vetted>, u64, u64)> = self.held.iter().filter(|held| held.0.sender[0] == who).collect();
        chain.sort_by_key(|held| held.0.nonce);
        chain
    }

    fn worth_of(&self, tx: &Vetted) -> i128 {
        let tip = std::cmp::min(tx.fee as i128 - self.base_fee as i128, tx.tip as i128);
        if tx.blobs == 0 {
            tip
        } else {
            let spare = tx.blob_fee as i128 - 10;
            if spare < 0 || tip < 0 { std::cmp::min(spare, tip) } else { tip * 21_000 / tx.blobs as i128 }
        }
    }

    fn tail_worth(&self, who: u8) -> i128 {
        let mut expected = self.accounts[who as usize].nonce;
        let mut worth = i128::MAX;
        for held in self.chain(who) {
            if held.0.nonce != expected {
                return i128::MIN;
            }
            expected += 1;
            worth = worth.min(self.worth_of(&held.0));
        }
        worth
    }

    fn size(&self, blob: bool) -> usize {
        self.held.iter().filter(|held| (held.0.blobs > 0) == blob).count()
    }

    fn evict(&mut self, blob: bool) {
        let mut floor = i128::MIN;
        while self.size(blob) > self.most[blob as usize] * 95 / 100 {
            let worst = (0..WHO as u8)
                .filter_map(|who| self.chain(who).last().filter(|held| (held.0.blobs > 0) == blob).map(|held| (self.tail_worth(who), std::cmp::Reverse(held.1), held.0.hash)))
                .min()
                .unwrap();
            floor = floor.max(worst.0);
            self.held.retain(|held| held.0.hash != worst.2);
        }
        self.floors[blob as usize] = Some(floor);
    }

    fn named(&self, who: u8) -> bool {
        self.held.iter().any(|held| held.0.authorities.contains(&[who; 20]))
    }

    fn insert(&mut self, tx: &Arc<Vetted>, usual: bool) -> Result<(), Refusal> {
        let who = tx.sender[0];
        let blob = tx.blobs > 0;
        let account = self.accounts[who as usize];
        if usual && tx.tip == 0 {
            return Err(Refusal::TipTooLow);
        }
        if self.held.iter().any(|held| held.0.hash == tx.hash) {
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
        let chain: Vec<Arc<Vetted>> = self.chain(who).into_iter().map(|held| held.0.clone()).collect();
        if chain.iter().any(|other| (other.blobs > 0) != blob) {
            return Err(Refusal::OtherKind);
        }
        let old = chain.iter().find(|other| other.nonce == tx.nonce);
        let mut next = account.nonce;
        while chain.iter().any(|other| other.nonce == next) {
            next += 1;
        }
        if old.is_none() {
            if (account.code == Code::Delegated || self.named(who)) && (!chain.is_empty() || tx.nonce != account.nonce) {
                return Err(Refusal::InFlight);
            }
            if blob && tx.nonce != next {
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
            let enough = |old: u128, new: u128| new > old && new >= old * percent / 100;
            if !enough(old.fee, tx.fee) || !enough(old.tip, tx.tip) || (blob && !enough(old.blob_fee, tx.blob_fee)) {
                return Err(Refusal::ReplacementTooCheap);
            }
        }
        let cost = chain.iter().filter(|other| other.nonce != tx.nonce).fold(tx.cost, |sum, other| sum.add(other.cost));
        if account.balance.lt(cost) {
            return Err(Refusal::Funds);
        }
        if let (true, None, Some(floor)) = (usual, old, self.floors[blob as usize]) {
            let mut worth = self.worth_of(tx);
            for nonce in account.nonce..tx.nonce {
                worth = worth.min(chain.iter().find(|other| other.nonce == nonce).map_or(i128::MIN, |other| self.worth_of(other)));
            }
            if worth <= floor {
                return Err(Refusal::PoolFull);
            }
        }
        if let Some(old) = old {
            let hash = old.hash;
            self.held.retain(|held| held.0.hash != hash);
        }
        self.clock += 1;
        self.held.push((tx.clone(), self.clock, self.height));
        if usual && self.size(blob) > self.most[blob as usize] {
            self.evict(blob);
            if !self.held.iter().any(|held| held.0.hash == tx.hash) {
                return Err(Refusal::PoolFull);
            }
        }
        Ok(())
    }

    fn drop_last(&mut self, who: u8) {
        if let Some(hash) = self.chain(who).last().map(|held| held.0.hash) {
            self.held.retain(|held| held.0.hash != hash);
        }
    }

    fn follow(&mut self, included: &[Arc<Vetted>], touched: &[(u8, Account)], returned: &[Arc<Vetted>], base_fee: u128) {
        self.held.retain(|held| !included.iter().any(|tx| tx.hash == held.0.hash));
        for (who, account) in touched.iter() {
            self.accounts[*who as usize] = *account;
            self.held.retain(|held| held.0.sender[0] != *who || (account.code != Code::Contract && held.0.nonce >= account.nonce));
            while account.balance.lt(self.chain(*who).iter().fold(U256::ZERO, |sum, held| sum.add(held.0.cost))) {
                self.drop_last(*who);
            }
            while account.code == Code::Delegated && self.chain(*who).len() > 1 {
                self.drop_last(*who);
            }
        }
        self.base_fee = base_fee;
        self.height += 1;
        for tx in returned {
            let _ = self.insert(tx, false);
        }
        for (who, _) in touched.iter() {
            while self.chain(*who).last().is_some_and(|held| held.0.blobs > 0) && self.tail_worth(*who) == i128::MIN {
                self.drop_last(*who);
            }
        }
        if self.height % 32 == 0 {
            let old: Vec<[u8; 32]> = (0..WHO as u8)
                .flat_map(|who| {
                    let chain = self.chain(who);
                    let mut next = self.accounts[who as usize].nonce;
                    let mut lost = Vec::new();
                    for held in chain {
                        if held.0.nonce == next {
                            next += 1;
                        } else if held.2 + 900 <= self.height {
                            lost.push(held.0.hash);
                        }
                    }
                    lost
                })
                .collect();
            self.held.retain(|held| !old.contains(&held.0.hash));
        }
        for blob in [false, true] {
            if self.size(blob) > self.most[blob as usize] {
                self.evict(blob);
            }
            self.floors[blob as usize] = None;
        }
    }
}

struct Block {
    txs: Vec<Arc<Vetted>>,
    before: Vec<Account>,
    base_fee: u128,
}

fn compare(pool: &Pool, slow: &Slow, step: u64) {
    let (count, bytes, blob_count, _) = pool.size();
    assert!(count == slow.size(false) && blob_count == slow.size(true) && bytes == 100 * count, "step {step}: sizes");
    for (tx, _, _) in slow.held.iter() {
        assert!(pool.get(&tx.hash).is_some_and(|seen| Arc::ptr_eq(&seen.tx, tx)), "step {step}: a transaction is missing");
    }
    for who in 0..WHO as u8 {
        let chain = slow.chain(who);
        let mut next = slow.accounts[who as usize].nonce;
        for held in chain.iter() {
            next += (held.0.nonce == next) as u64;
        }
        assert!(pool.next_nonce(&[who; 20]).is_none_or(|known| known == next && !chain.is_empty()), "step {step}: next nonce");
        assert!(pool.next_nonce(&[who; 20]).is_some() || chain.is_empty(), "step {step}: a sender is missing");
    }
    let mut gas = 0;
    let mut shown = 0;
    for line in pool.lines(u64::MAX) {
        for (at, tx) in line.txs.iter().enumerate() {
            assert!(tx.nonce == line.account.nonce + at as u64 && tx.fee >= slow.base_fee && (tx.blobs == 0 || tx.blob_fee >= 10), "step {step}: lines");
            gas += tx.gas_limit;
            shown += 1;
        }
    }
    let payable = (0..WHO as u8)
        .map(|who| {
            let mut next = slow.accounts[who as usize].nonce;
            for held in slow.chain(who) {
                if held.0.nonce != next || held.0.fee < slow.base_fee || (held.0.blobs > 0 && held.0.blob_fee < 10) {
                    break;
                }
                next += 1;
            }
            next - slow.accounts[who as usize].nonce
        })
        .sum::<u64>();
    assert!(shown == payable && gas == 21_000 * payable, "step {step}: lines are not whole");
    let worths = |most: u64| {
        let mut out: Vec<i128> = Vec::new();
        for line in pool.lines(most) {
            out.extend(line.txs.iter().scan(i128::MAX, |worst, tx| {
                *worst = (*worst).min(crate::vetted::earns(tx.fee, tx.tip, slow.base_fee));
                Some(*worst)
            }));
        }
        out.sort_unstable_by(|left, right| right.cmp(left));
        out
    };
    let few = step % 7;
    assert!(worths(21_000 * few)[..] == worths(u64::MAX)[..few.min(payable) as usize], "step {step}: the best do not come first");
}

fn account(dice: &mut Dice, nonce: u64) -> Account {
    let code = match dice.below(24) {
        0 => Code::Contract,
        1 | 2 => Code::Delegated,
        _ => Code::Empty,
    };
    Account { nonce, balance: U256::from_u64(dice.below(900)), code }
}

fn run(seed: u64, steps: u64) {
    let mut dice = Dice(seed);
    let most = [6 + dice.below(24) as usize, 3 + dice.below(8) as usize];
    let accounts: Vec<Account> = (0..WHO).map(|_| Account { nonce: 100, balance: U256::from_u64(900), code: Code::Empty }).collect();
    let mut slow = Slow { held: Vec::new(), accounts, clock: 0, height: 0, base_fee: 100, floors: [None; 2], most };
    let mut pool = Pool::new(law(), limits(most[0], most[1]));
    let mut blocks: Vec<Block> = Vec::new();
    let mut kept: Vec<Arc<Vetted>> = Vec::new();
    for step in 0..steps {
        let turn = dice.below(64);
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
                _ => made(step + 1, who, nonce, 60 + (120 << dice.below(3)) + dice.below(60) as u128, dice.below(80) as u128 + 10 * dice.below(8) as u128, blobs, dice.below(300), &named),
            };
            let expected = slow.insert(&tx, true);
            let fast = pool.insert(tx.clone(), Some(slow.accounts[tx.sender[0] as usize]), false).map(|_| ());
            assert!(fast == expected, "seed {seed} step {step}: {fast:?} instead of {expected:?}");
        } else {
            let mut undone: Vec<Block> = Vec::new();
            if turn == 63 {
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
                    let known = slow.held.iter().map(|held| &held.0).chain(returned.iter()).find(|tx| tx.sender[0] == who && tx.nonce == nonce).cloned();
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
            let accounts: Vec<(u8, Account)> = touched.iter().map(|who| (*who, state[*who as usize])).collect();
            slow.follow(included.as_slice(), accounts.as_slice(), returned.as_slice(), base_fee);
            let shown: Vec<(Address, Account)> = accounts.iter().map(|(who, account)| ([*who; 20], *account)).collect();
            let hashes: Vec<[u8; 32]> = included.iter().map(|tx| tx.hash).collect();
            let mut law = law();
            law.base_fee = base_fee;
            let back = returned.iter().map(|tx| (tx.clone(), Some(state[tx.sender[0] as usize]))).collect();
            pool.follow(law, slow.height, hashes.as_slice(), shown.as_slice(), back);
            compare(&pool, &slow, step);
        }
        if step % 16 == 0 {
            compare(&pool, &slow, step);
        }
        let _ = pool.take_departed();
    }
}

#[test]
fn the_pool_does_what_a_slow_one_does() {
    let rounds: u64 = std::env::var("POOL_ROUNDS").ok().and_then(|text| text.parse().ok()).unwrap_or(24);
    let first: u64 = std::env::var("POOL_SEED").ok().and_then(|text| text.parse().ok()).unwrap_or(1);
    for seed in first..first + rounds {
        run(seed, 4_000);
    }
}
