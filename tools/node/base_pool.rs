use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use chainspec::{ChainConfig, Feature, Fork};
use evm::{Address, B256};
use txpool::{Account, Code, Law, Limits, Pool, Refusal, Vetted};
use u256::U256;

pub const PATIENCE_NS: u64 = 2_000_000_000;
pub const MOST_WAITING: usize = 16_384;
pub const USUAL_COUNT: usize = 262_144;
pub const USUAL_BYTES: usize = 536_870_912;
pub const USUAL_LIFETIME: u64 = 10_800;

pub fn limits(count: usize, bytes: usize, least_tip: u128, lifetime: u64) -> Limits {
    Limits { count, bytes, blob_count: 0, blob_bytes: 0, least_tip, lifetime, keeps_ready: false, by_arrival: false }
}

pub fn account_of(value: Option<&coil::AccountValue>) -> Account {
    match value {
        Some(value) => Account { nonce: value.nonce, balance: value.balance, code: if value.code_hash == coil::EMPTY_CODE_HASH { Code::Empty } else { Code::Delegated } },
        None => Account { nonce: 0, balance: U256::ZERO, code: Code::Empty },
    }
}

pub fn account_from(info: &evm::AccountInfo) -> Account {
    Account { nonce: info.nonce, balance: info.balance, code: if info.code_hash == evm::KECCAK_EMPTY { Code::Empty } else { Code::Delegated } }
}

pub fn law_for(chain: &ChainConfig, timestamp: u64, gas_limit: u64, base_fee: u64) -> Law {
    let spec = executor::evm_spec_for(chain.fork_at(timestamp)).or(executor::evm_spec_for(Fork::Jovian)).unwrap_or_else(|| crate::halt::stop("the rules of this fork are not known"));
    Law { chain_id: chain.chain_id, spec, most_blobs: 0, cell_proofs: false, gas_limit, base_fee: base_fee as u128, blob_fee: 0, rollup: true }
}

pub type Asker = Option<(u64, usize)>;

struct Waiting {
    tx: Arc<Vetted>,
    asker: Asker,
    since: u64,
}

pub enum Offer {
    Taken,
    Refused(Refusal),
    Waits,
}

pub struct Rollup {
    pub pool: Pool,
    pub session: Option<[u8; 8]>,
    pub arrivals: u64,
    pub accepted: u64,
    pub refused: u64,
    pub timed_out: u64,
    pub doubted: Vec<Address>,
    law: Arc<Mutex<Law>>,
    waiting: VecDeque<Waiting>,
    read_at: u64,
    info: Option<l1fee::L1BlockInfo>,
    fork: Fork,
    started: std::time::Instant,
    da_tx: Option<u64>,
    da_block: Option<u64>,
}

impl Rollup {
    pub fn new(law: Arc<Mutex<Law>>, limits: Limits, fork: Fork) -> Rollup {
        let mut pool = Pool::new(*law.lock().unwrap_or_else(|poisoned| poisoned.into_inner()), limits);
        pool.set_quiet(true);
        Rollup { pool, session: None, arrivals: 0, accepted: 0, refused: 0, timed_out: 0, doubted: Vec::new(), law, waiting: VecDeque::new(), read_at: 0, info: None, fork, started: std::time::Instant::now(), da_tx: None, da_block: None }
    }

    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    pub fn da(&self) -> (Option<u64>, Option<u64>) {
        (self.da_tx, self.da_block)
    }

    pub fn set_da(&mut self, most_tx: u64, most_block: u64) {
        let (tx, block) = (Some(most_tx).filter(|most| *most != 0), Some(most_block).filter(|most| *most != 0));
        if tx != self.da_tx {
            self.pool.let_in();
        }
        self.da_tx = tx;
        self.da_block = block;
    }

    pub fn system(&mut self, first: &[u8], fork: Fork) {
        self.fork = fork;
        self.info = match types::decode(first) {
            Ok(tx) if tx.is_deposit() => l1fee::parse_l1_info(tx.input()).ok(),
            _ => None,
        };
    }

    fn reserve(&self, tx: &Vetted) -> U256 {
        let info = match &self.info {
            Some(info) => info,
            None => return tx.cost,
        };
        let mut more = U256::from_be_bytes(&l1fee::l1_data_fee_from_fastlz_size(info, tx.raw.as_slice(), tx.size));
        if self.fork.has(Feature::OperatorFee) {
            more = more.add(U256::from_u128(l1fee::operator_fee_charge(info, tx.raw.as_slice(), tx.gas_limit, self.fork)));
        }
        let (cost, over) = tx.cost.overflowing_add(more);
        if over {
            U256::MAX
        } else {
            cost
        }
    }

    fn place(&mut self, tx: Arc<Vetted>, account: Option<Account>) -> Offer {
        let reserve = self.reserve(&tx);
        match self.pool.admit(tx, reserve, account, false) {
            Ok(_) => {
                self.arrivals += 1;
                self.accepted += 1;
                Offer::Taken
            }
            Err(refusal) => {
                self.refused += 1;
                Offer::Refused(refusal)
            }
        }
    }

    pub fn offer(&mut self, store: &mut coil::Store, tx: Arc<Vetted>, asker: Asker, now: u64) -> Offer {
        if self.pool.sender_of(&tx.sender).is_some() {
            return self.place(tx, None);
        }
        match store.poke_account(&tx.sender) {
            Ok(Some(value)) => self.place(tx, Some(account_of(value.as_ref()))),
            Ok(None) if self.waiting.len() < MOST_WAITING => {
                self.waiting.push_back(Waiting { tx, asker, since: now });
                Offer::Waits
            }
            _ => {
                self.refused += 1;
                Offer::Refused(Refusal::StateMissing)
            }
        }
    }

    pub fn offer_now(&mut self, store: &mut coil::Store, tx: Arc<Vetted>) -> Result<(), Refusal> {
        let account = if self.pool.sender_of(&tx.sender).is_some() {
            None
        } else {
            match store.account(&tx.sender) {
                Ok(value) => Some(account_of(value.as_ref())),
                Err(_) => return Err(Refusal::StateMissing),
            }
        };
        match self.place(tx, account) {
            Offer::Refused(refusal) => Err(refusal),
            _ => Ok(()),
        }
    }

    pub fn usher(&mut self, store: &mut coil::Store, now: u64, mut tell: impl FnMut(Asker, &B256, Option<Refusal>)) -> usize {
        if self.waiting.is_empty() {
            return 0;
        }
        let reads = store.reads_completed();
        let oldest = self.waiting.front().map(|waiting| waiting.since).unwrap_or(now);
        if reads == self.read_at && now.saturating_sub(oldest) < PATIENCE_NS {
            return 0;
        }
        self.read_at = reads;
        let mut entered = 0;
        let mut left = self.waiting.len();
        while left > 0 {
            left -= 1;
            let Some(waiting) = self.waiting.pop_front() else { break };
            let account = if self.pool.sender_of(&waiting.tx.sender).is_some() {
                None
            } else {
                match store.poke_account(&waiting.tx.sender) {
                    Ok(Some(value)) => Some(account_of(value.as_ref())),
                    Ok(None) if now.saturating_sub(waiting.since) < PATIENCE_NS => {
                        self.waiting.push_back(waiting);
                        continue;
                    }
                    _ => {
                        self.refused += 1;
                        self.timed_out += 1;
                        tell(waiting.asker, &waiting.tx.hash, Some(Refusal::StateMissing));
                        continue;
                    }
                }
            };
            let hash = waiting.tx.hash;
            match self.place(waiting.tx, account) {
                Offer::Refused(refusal) => tell(waiting.asker, &hash, Some(refusal)),
                _ => {
                    entered += 1;
                    tell(waiting.asker, &hash, None);
                }
            }
        }
        entered
    }

    pub fn set_law(&mut self, law: Law) {
        *self.law.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = law;
    }

    pub fn landed(&mut self, store: &mut coil::Store, law: Law, height: u64, included: &[B256], mut touched: Vec<(Address, Account)>) {
        let mut doubted = std::mem::take(&mut self.doubted);
        doubted.sort_unstable();
        doubted.dedup();
        for address in doubted.iter() {
            match store.poke_account(address) {
                Ok(Some(value)) => touched.push((*address, account_of(value.as_ref()))),
                Ok(None) => self.doubted.push(*address),
                Err(_) => {}
            }
        }
        self.set_law(law);
        self.pool.advance(law, height, self.started.elapsed().as_secs(), included, touched.as_slice(), Vec::new());
        self.session = None;
    }

    pub fn unwound(&mut self, store: &mut coil::Store, law: Law, height: u64, block: &types::Bundle) {
        let mut seen: keyed::HashSet<Address> = keyed::HashSet::default();
        let mut touched: Vec<(Address, Account)> = Vec::new();
        let mut returned: Vec<(Arc<Vetted>, Option<Account>)> = Vec::new();
        let mut fresh = |store: &mut coil::Store, pool: &Pool, address: &Address, always: bool, touched: &mut Vec<(Address, Account)>| -> Option<Account> {
            if !always && pool.sender_of(address).is_none() {
                return None;
            }
            let account = store.account(address).ok().map(|value| account_of(value.as_ref()))?;
            if seen.insert(*address) {
                touched.push((*address, account));
            }
            Some(account)
        };
        for raw in block.iter() {
            if raw.first().is_none_or(|kind| *kind == types::DEPOSIT_TX_TYPE) {
                if let Ok(tx) = types::decode(raw) {
                    fresh(store, &self.pool, &tx.from, false, &mut touched);
                    if let Some(to) = tx.to {
                        fresh(store, &self.pool, &to, false, &mut touched);
                    }
                }
                continue;
            }
            let Ok(tx) = txpool::vet_rollup(raw.to_vec(), None, &law) else { continue };
            if let Ok(decoded) = types::decode(raw) {
                if let Some(to) = decoded.to {
                    fresh(store, &self.pool, &to, false, &mut touched);
                }
            }
            let account = fresh(store, &self.pool, &tx.sender, true, &mut touched);
            returned.push((Arc::new(tx), account));
        }
        let reserves: Vec<(B256, U256)> = returned.iter().map(|(tx, _)| (tx.hash, self.reserve(tx))).collect();
        self.set_law(law);
        self.pool.advance(law, height, self.started.elapsed().as_secs(), &[], touched.as_slice(), returned);
        for (hash, reserve) in reserves.iter() {
            let _ = self.pool.reserve(hash, *reserve);
        }
        self.session = None;
    }

    pub fn listed(&self, sender: Option<&Address>) -> Vec<(Arc<Vetted>, bool)> {
        match sender {
            Some(sender) => self.pool.of(sender).into_iter().map(|(seen, ready)| (seen.tx, ready)).collect(),
            None => {
                let mut out: Vec<(Arc<Vetted>, bool)> = Vec::with_capacity(self.pool.len());
                self.pool.each(|seen, ready| out.push((seen.tx.clone(), ready)));
                out
            }
        }
    }
}

#[cfg(engine_fixtures)]
impl Rollup {
    pub fn fill(&mut self, count: usize) -> usize {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut word = state;
            word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            word ^ (word >> 31)
        };
        let rich = Account { nonce: 0, balance: U256::MAX.div(U256::from_u64(2)), code: Code::Empty };
        let mut entered = 0;
        let mut sender: u64 = 0;
        while entered < count {
            let mut address = [0u8; 20];
            address[..8].copy_from_slice(&next().to_le_bytes());
            address[8..16].copy_from_slice(&next().to_le_bytes());
            address[16..].copy_from_slice(&sender.to_le_bytes()[..4]);
            let gap = (sender % 4 == 3) as u64;
            let fee = 1 + (next() % 1000) as u128;
            let tip = 1 + (next() % fee as u64) as u128;
            for nonce in 0..4u64 {
                if entered == count {
                    break;
                }
                let mut raw = vec![0u8; 110];
                for chunk in raw.chunks_mut(8) {
                    let word = next().to_le_bytes();
                    chunk.copy_from_slice(&word[..chunk.len()]);
                }
                raw[0] = 2;
                let mut hash = [0u8; 32];
                for chunk in hash.chunks_mut(8) {
                    chunk.copy_from_slice(&next().to_le_bytes());
                }
                let tx = Vetted {
                    raw,
                    hash,
                    sender: address,
                    kind: types::TxType::Eip1559,
                    nonce: nonce + gap,
                    gas_limit: 21_000,
                    least_gas: 21_000,
                    fee,
                    tip,
                    blob_fee: 0,
                    blobs: 0,
                    cost: U256::from_u128(fee).mul(U256::from_u64(21_000)).add(U256::from_u64(1)),
                    leaf: None,
                    authorities: Vec::new(),
                    sidecar: None,
                    size: 110,
                    transfer: None,
                };
                if matches!(self.place(Arc::new(tx), Some(rich)), Offer::Taken) {
                    entered += 1;
                }
            }
            sender += 1;
            if sender as usize > count {
                break;
            }
        }
        entered
    }
}
