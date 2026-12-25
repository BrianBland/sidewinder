use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::Arc;

use evm::Address;
use evm::B256;
use keyed::HashMap;
use u256::U256;

use crate::law::Law;
use crate::refusal::Refusal;
use crate::vetted::earns;
use crate::vetted::lawful;
use crate::vetted::Vetted;

pub const WINDOW: u64 = 64;
const LEAST_GAS: u64 = 21_000;
const OLDEST_GAPPED: u64 = 900;
const SWEEP: u64 = 32;
const PLAIN_BUMP: u128 = 110;
const BLOB_BUMP: u128 = 200;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Code {
    Empty,
    Delegated,
    Contract,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Account {
    pub nonce: u64,
    pub balance: U256,
    pub code: Code,
}

pub trait Accounts {
    fn account(&mut self, address: &Address) -> Option<Account>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub count: usize,
    pub bytes: usize,
    pub blob_count: usize,
    pub blob_bytes: usize,
    pub least_tip: u128,
}

impl Limits {
    pub fn usual() -> Limits {
        Limits { count: 65_536, bytes: 268_435_456, blob_count: 4_096, blob_bytes: 1_073_741_824, least_tip: 1_000_000 }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cause {
    Included,
    Replaced,
    Evicted,
    Stale,
    Unfunded,
    Unlawful,
    Gapped,
    Old,
}

pub struct Departed {
    pub tx: Arc<Vetted>,
    pub cause: Cause,
}

#[derive(Clone)]
pub struct Seen {
    pub tx: Arc<Vetted>,
    pub local: bool,
    arrival: u64,
    height: u64,
}

struct Chain {
    account: Account,
    cost: U256,
    blob: bool,
    held: Vec<Seen>,
}

#[derive(Clone, Copy, Default)]
struct Side {
    count: usize,
    bytes: usize,
    floor: Option<i128>,
}

pub struct Line {
    pub sender: Address,
    pub account: Account,
    pub txs: Vec<Arc<Vetted>>,
}

struct Tail {
    worth: i128,
    arrival: u64,
    sender: Address,
}

impl PartialEq for Tail {
    fn eq(&self, other: &Tail) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Tail {}

impl PartialOrd for Tail {
    fn partial_cmp(&self, other: &Tail) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Tail {
    fn cmp(&self, other: &Tail) -> Ordering {
        other.worth.cmp(&self.worth).then(self.arrival.cmp(&other.arrival))
    }
}

pub struct Pool {
    law: Law,
    limits: Limits,
    height: u64,
    clock: u64,
    chains: HashMap<Address, Chain>,
    places: HashMap<B256, (Address, u64)>,
    named: HashMap<Address, u32>,
    sides: [Side; 2],
    departed: Vec<Departed>,
}

fn bumped(old: u128, new: u128, percent: u128) -> bool {
    new > old && new >= old * percent / 100
}

fn replaces(old: &Vetted, new: &Vetted) -> bool {
    let percent = if old.is_blob() { BLOB_BUMP } else { PLAIN_BUMP };
    bumped(old.fee, new.fee, percent) && bumped(old.tip, new.tip, percent) && (!old.is_blob() || bumped(old.blob_fee, new.blob_fee, percent))
}

impl Chain {
    fn at(&self, nonce: u64) -> Result<usize, usize> {
        self.held.binary_search_by(|seen| seen.tx.nonce.cmp(&nonce))
    }

    fn ready(&self) -> usize {
        self.held.iter().enumerate().take_while(|(index, seen)| seen.tx.nonce == self.account.nonce.wrapping_add(*index as u64)).count()
    }

    fn worth_through(&self, last: usize, law: &Law) -> i128 {
        if last >= self.ready() {
            return i128::MIN;
        }
        self.held[..=last].iter().map(|seen| seen.tx.worth(law)).min().unwrap_or(i128::MIN)
    }
}

impl Pool {
    pub fn new(law: Law, limits: Limits) -> Pool {
        Pool {
            law,
            limits,
            height: 0,
            clock: 0,
            chains: HashMap::default(),
            places: HashMap::default(),
            named: HashMap::default(),
            sides: [Side::default(); 2],
            departed: Vec::new(),
        }
    }

    pub fn law(&self) -> &Law {
        &self.law
    }

    pub fn holds(&self, hash: &B256) -> bool {
        self.places.contains_key(hash)
    }

    pub fn account(&self, sender: &Address) -> Option<Account> {
        self.chains.get(sender).map(|chain| chain.account)
    }

    pub fn get(&self, hash: &B256) -> Option<&Seen> {
        let (sender, nonce) = self.places.get(hash)?;
        let chain = self.chains.get(sender)?;
        chain.at(*nonce).ok().map(|at| &chain.held[at])
    }

    pub fn senders(&self) -> Vec<Address> {
        self.chains.keys().copied().collect()
    }

    pub fn next_nonce(&self, sender: &Address) -> Option<u64> {
        self.chains.get(sender).map(|chain| chain.account.nonce + chain.ready() as u64)
    }

    pub fn take_departed(&mut self) -> Vec<Departed> {
        std::mem::take(&mut self.departed)
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn size(&self) -> (usize, usize, usize, usize) {
        (self.sides[0].count, self.sides[0].bytes, self.sides[1].count, self.sides[1].bytes)
    }

    fn count(&mut self, tx: &Vetted) {
        let side = &mut self.sides[tx.is_blob() as usize];
        side.count += 1;
        side.bytes += tx.bytes();
        self.places.insert(tx.hash, (tx.sender, tx.nonce));
        for authority in tx.authorities.iter() {
            *self.named.entry(*authority).or_insert(0) += 1;
        }
    }

    fn forget(&mut self, seen: Seen, cause: Cause) {
        let tx = seen.tx;
        let side = &mut self.sides[tx.is_blob() as usize];
        side.count -= 1;
        side.bytes -= tx.bytes();
        self.places.remove(&tx.hash);
        for authority in tx.authorities.iter() {
            let left = self.named.get(authority).copied().unwrap_or(0);
            if left <= 1 {
                self.named.remove(authority);
            } else {
                self.named.insert(*authority, left - 1);
            }
        }
        self.departed.push(Departed { tx, cause });
    }

    fn held_by(&self, address: &Address) -> usize {
        self.chains.get(address).map_or(0, |chain| chain.held.len())
    }

    fn over(&self, blob: bool, share: usize) -> bool {
        let side = &self.sides[blob as usize];
        let (count, bytes) = if blob { (self.limits.blob_count, self.limits.blob_bytes) } else { (self.limits.count, self.limits.bytes) };
        side.count > count / 100 * share + count % 100 * share / 100 || side.bytes > bytes / 100 * share
    }

    pub fn insert(&mut self, tx: Arc<Vetted>, account: Option<Account>, local: bool) -> Result<Option<Arc<Vetted>>, Refusal> {
        let hash = tx.hash;
        let blob = tx.is_blob();
        if tx.tip < self.limits.least_tip {
            return Err(Refusal::TipTooLow);
        }
        let old = self.place(tx, account, local, true)?;
        if self.over(blob, 100) {
            self.evict(blob);
            if !self.holds(&hash) {
                return Err(Refusal::PoolFull);
            }
        }
        Ok(old)
    }

    fn place(&mut self, tx: Arc<Vetted>, account: Option<Account>, local: bool, bounded: bool) -> Result<Option<Arc<Vetted>>, Refusal> {
        if self.holds(&tx.hash) {
            return Err(Refusal::Known);
        }
        let blob = tx.is_blob();
        let account = match self.chains.get(&tx.sender) {
            Some(chain) => chain.account,
            None => account.ok_or(Refusal::StateMissing)?,
        };
        if account.code == Code::Contract {
            return Err(Refusal::SenderHasCode);
        }
        if tx.nonce < account.nonce {
            return Err(Refusal::NonceTooLow);
        }
        if tx.nonce - account.nonce >= WINDOW {
            return Err(Refusal::NonceTooHigh);
        }
        let named = self.named.contains_key(&tx.sender);
        let empty = Chain { account, cost: U256::ZERO, blob, held: Vec::new() };
        let chain = self.chains.get(&tx.sender).unwrap_or(&empty);
        if !chain.held.is_empty() && chain.blob != blob {
            return Err(Refusal::OtherKind);
        }
        let spot = chain.at(tx.nonce);
        let old = spot.ok().map(|at| &chain.held[at].tx);
        if old.is_none() {
            let next = account.nonce + chain.ready() as u64;
            if (account.code == Code::Delegated || named) && !(chain.held.is_empty() && tx.nonce == account.nonce) {
                return Err(Refusal::InFlight);
            }
            if blob && tx.nonce != next {
                return Err(Refusal::NonceGap);
            }
        }
        let after = chain.held.len() + old.is_none() as usize;
        if tx.authorities.iter().any(|authority| if *authority == tx.sender { after > 1 } else { self.held_by(authority) > 1 }) {
            return Err(Refusal::AuthorityInFlight);
        }
        if old.is_some_and(|old| !replaces(old, &tx)) {
            return Err(Refusal::ReplacementTooCheap);
        }
        let others = chain.cost.sub(old.map_or(U256::ZERO, |old| old.cost));
        let (cost, over) = others.overflowing_add(tx.cost);
        if over || account.balance.lt(cost) {
            return Err(Refusal::Funds);
        }
        if let (true, None, Some(floor)) = (bounded, old, self.sides[blob as usize].floor) {
            let before = if tx.nonce == account.nonce { i128::MAX } else if tx.nonce > account.nonce + chain.ready() as u64 { i128::MIN } else { chain.worth_through((tx.nonce - account.nonce) as usize - 1, &self.law) };
            if before.min(tx.worth(&self.law)) <= floor {
                return Err(Refusal::PoolFull);
            }
        }
        self.clock += 1;
        let seen = Seen { tx: tx.clone(), local, arrival: self.clock, height: self.height };
        let chain = self.chains.entry(tx.sender).or_insert(empty);
        chain.cost = cost;
        chain.blob = blob;
        let gone = match spot {
            Ok(at) => Some(std::mem::replace(&mut chain.held[at], seen)),
            Err(at) => {
                chain.held.insert(at, seen);
                None
            }
        };
        let old = gone.as_ref().map(|seen| seen.tx.clone());
        if let Some(gone) = gone {
            self.forget(gone, Cause::Replaced);
        }
        self.count(&tx);
        Ok(old)
    }

    fn cut(&mut self, sender: &Address, at: usize, cause: Cause) {
        let Some(chain) = self.chains.get_mut(sender) else { return };
        let seen = chain.held.remove(at);
        chain.cost = chain.cost.sub(seen.tx.cost);
        if chain.held.is_empty() {
            self.chains.remove(sender);
        }
        self.forget(seen, cause);
    }

    fn evict(&mut self, blob: bool) {
        let mut tails: BinaryHeap<Tail> = BinaryHeap::with_capacity(self.chains.len());
        let tail = |sender: &Address, chain: &Chain, law: &Law| {
            let last = chain.held.len() - 1;
            Tail { worth: chain.worth_through(last, law), arrival: chain.held[last].arrival, sender: *sender }
        };
        for (sender, chain) in self.chains.iter() {
            if chain.blob == blob {
                tails.push(tail(sender, chain, &self.law));
            }
        }
        let mut floor = i128::MIN;
        while self.over(blob, 95) {
            let Some(worst) = tails.pop() else { break };
            floor = floor.max(worst.worth);
            let last = self.held_by(&worst.sender) - 1;
            self.cut(&worst.sender, last, Cause::Evicted);
            if let Some(chain) = self.chains.get(&worst.sender) {
                tails.push(tail(&worst.sender, chain, &self.law));
            }
        }
        self.sides[blob as usize].floor = Some(floor);
    }

    fn refresh(&mut self, sender: &Address, account: Account) {
        let Some(chain) = self.chains.get_mut(sender) else { return };
        chain.account = account;
        if account.code == Code::Contract {
            while self.held_by(sender) > 0 {
                self.cut(sender, 0, Cause::Unlawful);
            }
            return;
        }
        while self.chains.get(sender).is_some_and(|chain| chain.held[0].tx.nonce < account.nonce) {
            self.cut(sender, 0, Cause::Stale);
        }
        while self.chains.get(sender).is_some_and(|chain| account.balance.lt(chain.cost)) {
            self.cut(sender, self.held_by(sender) - 1, Cause::Unfunded);
        }
        while account.code == Code::Delegated && self.held_by(sender) > 1 {
            self.cut(sender, self.held_by(sender) - 1, Cause::Unlawful);
        }
    }

    fn mend(&mut self, sender: &Address) {
        while self.chains.get(sender).is_some_and(|chain| chain.blob && chain.ready() < chain.held.len()) {
            self.cut(sender, self.held_by(sender) - 1, Cause::Gapped);
        }
    }

    pub fn follow(&mut self, law: Law, height: u64, included: &[B256], touched: &[(Address, Account)], returned: Vec<(Arc<Vetted>, Option<Account>)>) {
        for hash in included.iter() {
            if let Some((sender, nonce)) = self.places.get(hash).copied() {
                if let Some(at) = self.chains.get(&sender).and_then(|chain| chain.at(nonce).ok()) {
                    self.cut(&sender, at, Cause::Included);
                }
            }
        }
        for (address, account) in touched.iter() {
            self.refresh(address, *account);
        }
        let changed = !self.law.same_rules(&law);
        self.law = law;
        self.height = height;
        if changed {
            self.apply_rules();
        }
        for (tx, account) in returned {
            let _ = self.place(tx, account, false, false);
        }
        for (address, _) in touched.iter() {
            self.mend(address);
        }
        if changed {
            let senders: Vec<Address> = self.chains.keys().copied().collect();
            for sender in senders.iter() {
                self.mend(sender);
            }
        }
        if height % SWEEP == 0 {
            self.sweep();
        }
        for blob in [false, true] {
            if self.over(blob, 100) {
                self.evict(blob);
            }
            self.sides[blob as usize].floor = None;
        }
    }

    fn apply_rules(&mut self) {
        let mut lost: Vec<(Address, u64)> = Vec::new();
        for (sender, chain) in self.chains.iter() {
            for seen in chain.held.iter() {
                if lawful(seen.tx.raw.as_slice(), sender, seen.tx.sidecar.as_deref(), &self.law).is_err() {
                    lost.push((*sender, seen.tx.nonce));
                }
            }
        }
        self.drop_all(lost, Cause::Unlawful);
    }

    fn drop_all(&mut self, lost: Vec<(Address, u64)>, cause: Cause) {
        for (sender, nonce) in lost {
            if let Some(at) = self.chains.get(&sender).and_then(|chain| chain.at(nonce).ok()) {
                self.cut(&sender, at, cause);
            }
        }
    }

    fn sweep(&mut self) {
        let mut lost: Vec<(Address, u64)> = Vec::new();
        for (sender, chain) in self.chains.iter() {
            for seen in chain.held[chain.ready()..].iter() {
                if seen.height + OLDEST_GAPPED <= self.height {
                    lost.push((*sender, seen.tx.nonce));
                }
            }
        }
        self.drop_all(lost, Cause::Old);
    }

    pub fn lines(&self, most_gas: u64) -> Vec<Line> {
        let mut order: Vec<(i128, u64, Address, u32)> = Vec::with_capacity(self.places.len());
        for (sender, chain) in self.chains.iter() {
            let mut worst = i128::MAX;
            for (at, seen) in chain.held.iter().enumerate() {
                if seen.tx.nonce != chain.account.nonce + at as u64 || !seen.tx.pays(self.law.base_fee, self.law.blob_fee) {
                    break;
                }
                worst = worst.min(earns(seen.tx.fee, seen.tx.tip, self.law.base_fee));
                order.push((worst, chain.held[0].arrival, *sender, at as u32));
            }
        }
        let better = |left: &(i128, u64, Address, u32), right: &(i128, u64, Address, u32)| right.0.cmp(&left.0).then(left.1.cmp(&right.1)).then(left.3.cmp(&right.3));
        let most = (most_gas / LEAST_GAS + 1) as usize;
        if order.len() > most {
            order.select_nth_unstable_by(most, better);
            order.truncate(most);
        }
        order.sort_unstable_by(better);
        let mut lines: Vec<Line> = Vec::new();
        let mut spots: HashMap<Address, usize> = HashMap::default();
        let mut gas: u64 = 0;
        for (_, _, sender, at) in order {
            if gas >= most_gas {
                break;
            }
            let chain = &self.chains[&sender];
            let tx = chain.held[at as usize].tx.clone();
            gas += tx.gas_limit;
            match spots.get(&sender) {
                Some(spot) => lines[*spot].txs.push(tx),
                None => {
                    spots.insert(sender, lines.len());
                    lines.push(Line { sender, account: chain.account, txs: vec![tx] });
                }
            }
        }
        lines
    }

    pub fn each(&self, mut visit: impl FnMut(&Seen, bool)) {
        for chain in self.chains.values() {
            let ready = chain.ready();
            for (at, seen) in chain.held.iter().enumerate() {
                visit(seen, at < ready);
            }
        }
    }

    pub fn of(&self, sender: &Address) -> Vec<(Seen, bool)> {
        match self.chains.get(sender) {
            Some(chain) => {
                let ready = chain.ready();
                chain.held.iter().enumerate().map(|(at, seen)| (seen.clone(), at < ready)).collect()
            }
            None => Vec::new(),
        }
    }
}
