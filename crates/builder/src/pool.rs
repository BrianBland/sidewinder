use std::sync::Arc;

use evm::Address;
use evm::Database;
use evm::B256;
use executor::recover_sender;
use executor::TxError;
use keyed::HashMap;
use txpool::Account;
use txpool::Cause;
use txpool::Code;
use txpool::Law;
use txpool::Limits;
use txpool::Refusal;
use txpool::Vetted;
use types::TxType;
use u256::U256;

use crate::rejection::RejectReason;
use crate::rejection::REJECT_REASON_COUNT;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PoolError {
    Malformed,
    UnsupportedType,
    InvalidSignature,
    Duplicate,
}

pub struct Scene {
    pub law: Law,
    pub height: u64,
    pub visible_until: u64,
    pub by_arrival: bool,
}

pub struct Counters {
    pub rejected: [u32; REJECT_REASON_COUNT],
    pub not_visible: u32,
    pub passed: u32,
}

impl Counters {
    pub fn new() -> Counters {
        Counters { rejected: [0u32; REJECT_REASON_COUNT], not_visible: 0, passed: 0 }
    }
}

pub trait Source {
    fn open<D: Database>(&mut self, db: &mut D, scene: &Scene, counters: &mut Counters) -> &mut txpool::Pool;
    fn reopen<D: Database>(&mut self, db: &mut D, scene: &Scene, counters: &mut Counters) -> &mut txpool::Pool;
}

impl Source for txpool::Pool {
    fn open<D: Database>(&mut self, _db: &mut D, _scene: &Scene, _counters: &mut Counters) -> &mut txpool::Pool {
        self
    }

    fn reopen<D: Database>(&mut self, _db: &mut D, _scene: &Scene, _counters: &mut Counters) -> &mut txpool::Pool {
        self
    }
}

pub fn effective_tip(tx: &Vetted, base_fee: U256) -> Option<U256> {
    txpool::pay(tx.tip, tx.fee, base_fee.low_u128()).map(U256::from_u128)
}

pub fn reason_of(refusal: Refusal) -> RejectReason {
    match refusal {
        Refusal::Rule(TxError::ChainIdMismatch) => RejectReason::ChainIdMismatch,
        Refusal::Rule(TxError::GasLimitAboveCap) | Refusal::Rule(TxError::IntrinsicGasAboveCap) => RejectReason::GasLimitAboveCap,
        Refusal::Rule(TxError::TipAboveFeeCap) => RejectReason::TipAboveFeeCap,
        Refusal::Rule(TxError::IntrinsicGasAboveLimit) | Refusal::Rule(TxError::FloorGasAboveLimit) => RejectReason::IntrinsicGas,
        Refusal::Rule(TxError::InitcodeTooLarge) => RejectReason::InitcodeTooLarge,
        Refusal::AboveBlockGas => RejectReason::BlockGasLimit,
        Refusal::Known => RejectReason::Cached,
        Refusal::NonceTooLow => RejectReason::NonceTooLow,
        Refusal::NonceTooHigh | Refusal::NonceGap => RejectReason::NonceGap,
        Refusal::SenderHasCode | Refusal::InFlight | Refusal::AuthorityInFlight => RejectReason::SenderHasCode,
        Refusal::Funds => RejectReason::InsufficientFunds,
        Refusal::StateMissing => RejectReason::StateUnavailable,
        _ => RejectReason::Invalid,
    }
}

struct Waiting {
    raw: Vec<u8>,
    hash: B256,
    sender: Address,
    arrival: u64,
}

pub struct Pool {
    inner: txpool::Pool,
    waiting: Vec<Waiting>,
    arrivals: HashMap<B256, u64>,
    refused: HashMap<B256, RejectReason>,
    seen: usize,
}

fn wide() -> Limits {
    Limits { count: usize::MAX, bytes: usize::MAX, blob_count: usize::MAX, blob_bytes: usize::MAX, least_tip: 0, lifetime: 0, keeps_ready: true, by_arrival: false }
}

fn nobody() -> Law {
    Law { chain_id: 0, spec: evm::Spec::osaka(), most_blobs: 0, cell_proofs: false, gas_limit: 0, base_fee: 0, blob_fee: 0, rollup: true }
}

fn seen_by<D: Database>(db: &mut D, sender: &Address) -> Account {
    let nonce = match db.basic(sender) {
        Some(info) => info.nonce,
        None => 0,
    };
    Account { nonce, balance: U256::MAX, code: Code::Empty }
}

impl Pool {
    pub fn new() -> Pool {
        Pool { inner: txpool::Pool::new(nobody(), wide()), waiting: Vec::new(), arrivals: HashMap::default(), refused: HashMap::default(), seen: 0 }
    }

    pub fn len(&self) -> usize {
        self.inner.len() + self.waiting.len()
    }

    pub fn inner(&self) -> &txpool::Pool {
        &self.inner
    }

    pub fn live(&mut self) -> &mut txpool::Pool {
        &mut self.inner
    }

    pub fn holds(&self, hash: &B256) -> bool {
        self.inner.holds(hash) || self.waiting.iter().any(|waiting| waiting.hash == *hash)
    }

    pub fn get(&self, hash: &B256) -> Option<Arc<Vetted>> {
        self.inner.get(hash).map(|seen| seen.tx)
    }

    pub fn arrival(&self, hash: &B256) -> Option<u64> {
        self.arrivals.get(hash).copied()
    }

    pub fn refused(&self, hash: &B256) -> Option<RejectReason> {
        self.refused.get(hash).copied()
    }

    pub fn unseen(&self) -> usize {
        self.arrivals.len() - self.seen
    }

    pub fn deferred(&self) -> usize {
        self.inner.deferred()
    }

    pub fn insert(&mut self, raw: &[u8], arrival: u64) -> Result<B256, PoolError> {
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
        self.stage(raw, &sender, arrival)
    }

    pub fn insert_recovered(&mut self, raw: &[u8], sender: &Address, arrival: u64) -> Result<B256, PoolError> {
        let tx = match types::decode(raw) {
            Ok(tx) => tx,
            Err(_) => return Err(PoolError::Malformed),
        };
        if tx.is_deposit() || tx.tx_type == TxType::Eip4844 {
            return Err(PoolError::UnsupportedType);
        }
        self.stage(raw, sender, arrival)
    }

    fn stage(&mut self, raw: &[u8], sender: &Address, arrival: u64) -> Result<B256, PoolError> {
        let hash = keccak::keccak256(raw);
        if self.arrivals.contains_key(&hash) {
            return Err(PoolError::Duplicate);
        }
        self.arrivals.insert(hash, arrival);
        self.waiting.push(Waiting { raw: raw.to_vec(), hash, sender: *sender, arrival });
        Ok(hash)
    }

    fn admit<D: Database>(&mut self, db: &mut D, scene: &Scene, counters: &mut Counters) {
        self.seen = self.arrivals.len();
        let mut waiting = std::mem::take(&mut self.waiting);
        if !scene.by_arrival {
            waiting.sort_by_key(|waiting| waiting.arrival);
        }
        for held in waiting {
            if held.arrival > scene.visible_until {
                counters.not_visible += 1;
                self.waiting.push(held);
                continue;
            }
            let account = if self.inner.account(&held.sender).is_some() { None } else { Some(seen_by(db, &held.sender)) };
            let refusal = match txpool::vet_rollup(held.raw.clone(), Some(held.sender), &scene.law) {
                Ok(tx) => self.inner.insert(Arc::new(tx), account, false).err(),
                Err(refusal) => Some(refusal),
            };
            if let Some(refusal) = refusal {
                let reason = reason_of(refusal);
                counters.rejected[reason.ordinal()] += 1;
                if matches!(refusal, Refusal::NonceTooHigh | Refusal::NonceGap | Refusal::InFlight | Refusal::AuthorityInFlight | Refusal::AboveBlockGas) {
                    self.waiting.push(held);
                } else {
                    self.refused.insert(held.hash, reason);
                }
            }
        }
    }
}

impl Source for Pool {
    fn open<D: Database>(&mut self, db: &mut D, scene: &Scene, counters: &mut Counters) -> &mut txpool::Pool {
        let mut touched: Vec<(Address, Account)> = Vec::new();
        for sender in self.inner.senders() {
            let now = seen_by(db, &sender);
            if self.inner.account(&sender) != Some(now) {
                touched.push((sender, now));
            }
        }
        self.inner.follow(scene.law, scene.height, &[], touched.as_slice(), Vec::new());
        for gone in self.inner.take_departed() {
            if gone.cause == Cause::Stale {
                counters.rejected[RejectReason::NonceTooLow.ordinal()] += 1;
                self.refused.insert(gone.tx.hash, RejectReason::NonceTooLow);
            }
        }
        self.admit(db, scene, counters);
        &mut self.inner
    }

    fn reopen<D: Database>(&mut self, db: &mut D, scene: &Scene, counters: &mut Counters) -> &mut txpool::Pool {
        self.admit(db, scene, counters);
        &mut self.inner
    }
}
