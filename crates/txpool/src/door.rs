use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::time::Duration;

use evm::Address;
use evm::B256;
use keyed::lawful::HashMap;
use keyed::lawful::HashSet;

use crate::law::Law;
use crate::packed::Packed;
use crate::pool::Account;
use crate::pool::Accounts;
use crate::pool::Cause;
use crate::pool::Limits;
use crate::pool::Line;
use crate::pool::Pool;
use crate::refusal::Fault;
use crate::refusal::Refusal;
use crate::shelf::Found;
use crate::shelf::Shelf;
use crate::sidecar::verify;
use crate::sidecar::Cells;
use crate::sidecar::Sidecar;
use crate::vetted::unpack;
use crate::vetted::vet;
use crate::vetted::Draft;
use crate::vetted::Vetted;

const MOST_WAITING: usize = 8_192;
const MOST_WAITING_BYTES: usize = 268_435_456;
const PLAIN_TURN: usize = 256;
const BLOB_TURN: usize = 8;
const MOST_REFUSED: usize = 32_768;
const MOST_MINED: usize = 32_768;
const BLOB: u8 = 3;

pub type Ear = Box<dyn Fn(&[Note]) + Send + Sync>;
pub type Complaints = Box<dyn Fn(u64, Fault) + Send + Sync>;

pub struct Arrival {
    pub peer: u64,
    pub raw: Vec<u8>,
    pub cells: Option<Cells>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Note {
    pub hash: B256,
    pub kind: u8,
    pub size: u32,
    pub columns: u128,
    pub origin: u64,
    pub local: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Status {
    pub pending: u64,
    pub queued: u64,
    pub blob_txs: u64,
    pub bytes: u64,
    pub blob_bytes: u64,
    pub blobs: u64,
    pub resting: u64,
    pub waiting: u64,
    pub accepted: u64,
    pub refused: u64,
    pub replaced: u64,
    pub evicted: u64,
    pub included: u64,
    pub dropped: u64,
    pub changes: u64,
}

pub struct Step {
    pub law: Law,
    pub height: u64,
    pub head: B256,
    pub finalized: u64,
    pub included: Vec<B256>,
    pub touched: Vec<Address>,
    pub returned: Vec<Vec<u8>>,
}

#[derive(Default)]
struct Inbox {
    waiting: VecDeque<(Arrival, Option<B256>)>,
    bytes: usize,
}

#[derive(Default)]
struct Ring {
    order: VecDeque<B256>,
    set: HashSet<B256>,
}

impl Ring {
    fn put(&mut self, hash: B256, most: usize) {
        if self.set.insert(hash) {
            self.order.push_back(hash);
        }
        while self.order.len() > most {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
    }

    fn clear(&mut self) {
        self.order.clear();
        self.set.clear();
    }
}

#[derive(Default)]
struct Memory {
    coming: HashSet<B256>,
    refused: Ring,
    passing: Ring,
    mined: Ring,
}

struct Queue {
    inbox: Mutex<Inbox>,
    bell: Condvar,
}

struct Inner {
    pool: Mutex<Pool>,
    shelf: Mutex<Shelf>,
    law: Mutex<Law>,
    head: Mutex<B256>,
    kzg: kzg::Cells,
    plain: Queue,
    blobs: Queue,
    memory: Mutex<Memory>,
    ears: Mutex<Vec<Arc<Ear>>>,
    complaints: Mutex<Vec<Arc<Complaints>>>,
    custody: Mutex<u128>,
    started: std::time::Instant,
    epoch: AtomicU64,
    follows: AtomicBool,
    closed: AtomicBool,
    accepted: AtomicU64,
    refused: AtomicU64,
    replaced: AtomicU64,
    evicted: AtomicU64,
    included: AtomicU64,
    dropped: AtomicU64,
    changes: AtomicU64,
}

#[derive(Clone)]
pub struct Door {
    inner: Arc<Inner>,
}

fn held<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn note(tx: &Arc<Vetted>, origin: u64, local: bool) -> Note {
    let columns = tx.sidecar.as_ref().map_or(u128::MAX, |sidecar| sidecar.columns);
    let packed = Packed::new(tx.clone());
    Note { hash: tx.hash, kind: packed.kind(), size: packed.whole_len() as u32, columns, origin, local }
}

pub(crate) fn hash_of(raw: &[u8]) -> Option<B256> {
    if raw.first() != Some(&BLOB) {
        return if raw.is_empty() { None } else { Some(types::tx_hash(raw)) };
    }
    let list = rlp::decode_header(raw, 1).ok()?;
    let inner = rlp::decode_header(raw, list.payload_offset).ok()?;
    if raw.get(list.payload_offset).is_none_or(|byte| *byte < 0xc0) || inner.end() > raw.len() {
        return None;
    }
    let body = raw.get(list.payload_offset..inner.end())?;
    let mut plain: Vec<u8> = Vec::with_capacity(body.len().saturating_add(1));
    plain.push(BLOB);
    plain.extend_from_slice(body);
    Some(types::tx_hash(plain.as_slice()))
}

fn weight(arrival: &Arrival) -> usize {
    arrival.raw.len().saturating_add(arrival.cells.as_ref().map_or(0, |cells| cells.cells.len()))
}

impl Queue {
    fn new() -> Queue {
        Queue { inbox: Mutex::new(Inbox::default()), bell: Condvar::new() }
    }

    fn push(&self, arrival: Arrival, hash: Option<B256>) -> bool {
        let size = weight(&arrival);
        let mut inbox = held(&self.inbox);
        if inbox.waiting.len() >= MOST_WAITING || inbox.bytes.saturating_add(size) > MOST_WAITING_BYTES {
            return false;
        }
        inbox.bytes = inbox.bytes.saturating_add(size);
        inbox.waiting.push_back((arrival, hash));
        drop(inbox);
        self.bell.notify_one();
        true
    }

    fn take(&self, most: usize, wait: Duration) -> Vec<(Arrival, Option<B256>)> {
        let mut inbox = held(&self.inbox);
        if inbox.waiting.is_empty() && !wait.is_zero() {
            inbox = match self.bell.wait_timeout(inbox, wait) {
                Ok((inbox, _)) => inbox,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        let mut taken: Vec<(Arrival, Option<B256>)> = Vec::with_capacity(inbox.waiting.len().min(most));
        while taken.len() < most {
            let Some(next) = inbox.waiting.pop_front() else { break };
            inbox.bytes = inbox.bytes.saturating_sub(weight(&next.0));
            taken.push(next);
        }
        taken
    }

    fn len(&self) -> usize {
        held(&self.inbox).waiting.len()
    }
}

impl Door {
    pub fn new(law: Law, limits: Limits) -> Door {
        Door {
            inner: Arc::new(Inner {
                pool: Mutex::new(Pool::new(law, limits)),
                shelf: Mutex::new(Shelf::new()),
                law: Mutex::new(law),
                head: Mutex::new([0; 32]),
                kzg: kzg::Cells::new(),
                plain: Queue::new(),
                blobs: Queue::new(),
                memory: Mutex::new(Memory::default()),
                ears: Mutex::new(Vec::new()),
                complaints: Mutex::new(Vec::new()),
                custody: Mutex::new(0),
                started: std::time::Instant::now(),
                epoch: AtomicU64::new(0),
                follows: AtomicBool::new(false),
                closed: AtomicBool::new(false),
                accepted: AtomicU64::new(0),
                refused: AtomicU64::new(0),
                replaced: AtomicU64::new(0),
                evicted: AtomicU64::new(0),
                included: AtomicU64::new(0),
                dropped: AtomicU64::new(0),
                changes: AtomicU64::new(0),
            }),
        }
    }

    pub fn offer(&self, arrivals: Vec<Arrival>) -> usize {
        if !self.follows() {
            return 0;
        }
        let mut taken: usize = 0;
        for arrival in arrivals {
            let hash = hash_of(arrival.raw.as_slice());
            if let Some(hash) = hash {
                if self.wanted(&[hash]).first() != Some(&true) || !held(&self.inner.memory).coming.insert(hash) {
                    taken = taken.wrapping_add(1);
                    continue;
                }
            }
            let queue = if arrival.raw.first() == Some(&BLOB) { &self.inner.blobs } else { &self.inner.plain };
            if queue.push(arrival, hash) {
                taken = taken.wrapping_add(1);
            } else if let Some(hash) = hash {
                held(&self.inner.memory).coming.remove(&hash);
            }
        }
        taken
    }

    fn wanted(&self, hashes: &[B256]) -> Vec<bool> {
        let mut out: Vec<bool> = {
            let memory = held(&self.inner.memory);
            hashes.iter().map(|hash| !(memory.coming.contains(hash) || memory.refused.set.contains(hash) || memory.passing.set.contains(hash) || memory.mined.set.contains(hash))).collect()
        };
        let pool = held(&self.inner.pool);
        for (wanted, hash) in out.iter_mut().zip(hashes.iter()) {
            *wanted = *wanted && !pool.holds(hash);
        }
        out
    }

    pub fn wants(&self, hashes: &[B256]) -> Vec<bool> {
        self.wanted(hashes)
    }

    pub fn raw(&self, hash: &B256) -> Option<Packed> {
        self.get(hash).map(Packed::new)
    }

    pub fn get(&self, hash: &B256) -> Option<Arc<Vetted>> {
        held(&self.inner.pool).get(hash).map(|seen| seen.tx)
    }

    pub fn cells(&self, hash: &B256, mask: u128) -> Option<(u128, Vec<u8>)> {
        let sidecar = self.get(hash)?.sidecar.clone()?;
        if sidecar.version == 0 {
            return None;
        }
        let found = sidecar.columns & mask;
        let mut out: Vec<u8> = Vec::with_capacity(sidecar.count().saturating_mul(found.count_ones() as usize).saturating_mul(kzg::cells::BYTES_PER_CELL));
        for index in 0..sidecar.count() {
            for column in 0..kzg::cells::COLUMNS {
                if found >> column & 1 == 1 {
                    out.extend_from_slice(sidecar.cell(index, column)?);
                }
            }
        }
        Some((found, out))
    }

    pub fn blobs(&self, hashes: &[B256]) -> Vec<Option<Found>> {
        let shelf = held(&self.inner.shelf);
        hashes.iter().map(|hash| shelf.find(hash)).collect()
    }

    pub fn known(&self, most: usize) -> Vec<Note> {
        let mut all: Vec<(i128, Arc<Vetted>, bool)> = Vec::new();
        {
            let pool = held(&self.inner.pool);
            let law = *pool.law();
            pool.each(|seen, ready| {
                if ready {
                    all.push((seen.tx.worth(&law), seen.tx.clone(), seen.local));
                }
            });
        }
        all.sort_unstable_by(|left, right| right.0.cmp(&left.0).then(left.1.hash.cmp(&right.1.hash)));
        all.iter().take(most).map(|(_, tx, local)| note(tx, 0, *local)).collect()
    }

    pub fn listen(&self, ear: Ear) {
        held(&self.inner.ears).push(Arc::new(ear));
    }

    pub fn complain(&self, ear: Complaints) {
        held(&self.inner.complaints).push(Arc::new(ear));
    }

    pub fn custody(&self) -> u128 {
        *held(&self.inner.custody)
    }

    pub fn set_custody(&self, columns: u128) {
        *held(&self.inner.custody) = columns;
    }

    pub fn follows(&self) -> bool {
        self.inner.follows.load(Ordering::Acquire)
    }

    pub fn set_follows(&self, follows: bool) {
        self.inner.follows.store(follows, Ordering::Release);
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.plain.bell.notify_all();
        self.inner.blobs.bell.notify_all();
    }

    pub fn closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    pub fn changes(&self) -> u64 {
        self.inner.changes.load(Ordering::Acquire)
    }

    pub fn law(&self) -> Law {
        *held(&self.inner.law)
    }

    pub fn next_nonce(&self, sender: &Address) -> Option<u64> {
        held(&self.inner.pool).next_nonce(sender)
    }

    pub fn lines(&self, most_gas: u64, kept: &[(Address, usize)]) -> (u64, B256, Vec<Line>) {
        let changes = self.changes();
        let mut pool = held(&self.inner.pool);
        (changes, *held(&self.inner.head), pool.lines(most_gas, kept))
    }

    pub fn of(&self, sender: &Address) -> Vec<(Arc<Vetted>, bool)> {
        held(&self.inner.pool).of(sender).into_iter().map(|(seen, ready)| (seen.tx, ready)).collect()
    }

    pub fn all(&self) -> Vec<(Arc<Vetted>, bool)> {
        let mut out: Vec<(Arc<Vetted>, bool)> = Vec::new();
        held(&self.inner.pool).each(|seen, ready| out.push((seen.tx.clone(), ready)));
        out
    }

    pub fn senders(&self) -> Vec<Address> {
        held(&self.inner.pool).senders()
    }

    pub fn status(&self) -> Status {
        let mut status = Status { waiting: self.inner.plain.len().wrapping_add(self.inner.blobs.len()) as u64, ..Status::default() };
        {
            let pool = held(&self.inner.pool);
            let (_, bytes, blob_txs, blob_bytes) = pool.size();
            pool.each(|_, ready| if ready { status.pending = status.pending.wrapping_add(1) } else { status.queued = status.queued.wrapping_add(1) });
            (status.bytes, status.blob_txs, status.blob_bytes) = (bytes as u64, blob_txs as u64, blob_bytes as u64);
        }
        let (blobs, resting) = held(&self.inner.shelf).sizes();
        (status.blobs, status.resting) = (blobs as u64, resting as u64);
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        status.accepted = load(&self.inner.accepted);
        status.refused = load(&self.inner.refused);
        status.replaced = load(&self.inner.replaced);
        status.evicted = load(&self.inner.evicted);
        status.included = load(&self.inner.included);
        status.dropped = load(&self.inner.dropped);
        status.changes = self.changes();
        status
    }

    pub fn submit(&self, accounts: &mut dyn Accounts, raw: Vec<u8>) -> Result<B256, Refusal> {
        let mut results = self.admit(accounts, vec![(Arrival { peer: 0, raw, cells: None }, None)], true);
        results.pop().unwrap_or(Err(Refusal::Malformed))
    }

    pub fn serve_plain(&self, accounts: &mut dyn Accounts, wait: Duration) -> usize {
        let taken = self.inner.plain.take(PLAIN_TURN, wait);
        self.admit(accounts, taken, false).len()
    }

    pub fn serve_blobs(&self, accounts: &mut dyn Accounts, wait: Duration) -> usize {
        let taken = self.inner.blobs.take(BLOB_TURN, wait);
        self.admit(accounts, taken, false).len()
    }

    fn unpack_all(&self, arrivals: Vec<Arrival>, law: &Law) -> Vec<Result<Draft, Refusal>> {
        let mut drafts: Vec<Result<Draft, Refusal>> = arrivals.into_iter().map(|arrival| unpack(arrival.raw, arrival.cells.as_ref(), law, &self.inner.kzg)).collect();
        let mut carrying: Vec<&mut Sidecar> = drafts.iter_mut().filter_map(|draft| draft.as_mut().ok().and_then(|draft| draft.sidecar.as_mut())).collect();
        if carrying.is_empty() {
            return drafts;
        }
        let mut judged = verify(carrying.as_mut_slice(), &self.inner.kzg).into_iter();
        for draft in drafts.iter_mut() {
            if draft.as_ref().is_ok_and(|draft| draft.sidecar.is_some()) && judged.next() != Some(true) {
                *draft = Err(Refusal::SidecarProof);
            }
        }
        drafts
    }

    fn admit(&self, accounts: &mut dyn Accounts, taken: Vec<(Arrival, Option<B256>)>, local: bool) -> Vec<Result<B256, Refusal>> {
        if taken.is_empty() {
            return Vec::new();
        }
        let law = self.law();
        let origins: Vec<(u64, Option<B256>)> = taken.iter().map(|(arrival, hash)| (arrival.peer, *hash)).collect();
        let vetted: Vec<Result<Arc<Vetted>, Refusal>> =
            vet(self.unpack_all(taken.into_iter().map(|(arrival, _)| arrival).collect(), &law), &law).into_iter().map(|tx| tx.map(Arc::new)).collect();
        let mut found: HashMap<Address, Option<Account>> = HashMap::default();
        let results = loop {
            let epoch = self.inner.epoch.load(Ordering::SeqCst);
            let missing: Vec<Address> = {
                let pool = held(&self.inner.pool);
                vetted.iter().flatten().filter(|tx| pool.account(&tx.sender).is_none()).map(|tx| tx.sender).collect()
            };
            found.clear();
            for sender in missing {
                if !found.contains_key(&sender) {
                    found.insert(sender, accounts.account(&sender));
                }
            }
            let mut pool = held(&self.inner.pool);
            if self.inner.epoch.load(Ordering::SeqCst) != epoch || !pool.law().same_rules(&law) {
                if !pool.law().same_rules(&law) {
                    break vetted.iter().map(|tx| Err(tx.as_ref().err().copied().unwrap_or(Refusal::StateMissing))).collect();
                }
                continue;
            }
            let mut results: Vec<Result<B256, Refusal>> = Vec::with_capacity(vetted.len());
            for tx in vetted.iter() {
                results.push(match tx {
                    Ok(tx) => pool.insert(tx.clone(), found.get(&tx.sender).copied().flatten(), local).map(|_| tx.hash),
                    Err(refusal) => Err(*refusal),
                });
            }
            for (result, tx) in results.iter_mut().zip(vetted.iter()) {
                if result.is_ok_and(|hash| !pool.holds(&hash)) && tx.is_ok() {
                    *result = Err(Refusal::PoolFull);
                }
            }
            self.settle(&mut pool, vetted.iter().flatten());
            break results;
        };
        self.remember(&origins, &vetted, &results);
        self.tell(&origins, &vetted, &results, local);
        results
    }

    fn settle<'a>(&self, pool: &mut Pool, added: impl Iterator<Item = &'a Arc<Vetted>>) {
        let height = pool.height();
        let departed = pool.take_departed();
        let mut shelf = held(&self.inner.shelf);
        for gone in departed {
            let counter = match gone.cause {
                Cause::Included => &self.inner.included,
                Cause::Replaced => &self.inner.replaced,
                Cause::Evicted => &self.inner.evicted,
                _ => &self.inner.dropped,
            };
            counter.fetch_add(1, Ordering::Relaxed);
            if matches!(gone.cause, Cause::Included | Cause::Stale) {
                shelf.rest(gone.tx, height);
            } else {
                shelf.remove(&gone.tx);
            }
        }
        for tx in added {
            if tx.sidecar.is_some() && pool.holds(&tx.hash) {
                shelf.add(tx);
                let _ = shelf.wake(&tx.hash);
            }
        }
        self.inner.changes.fetch_add(1, Ordering::AcqRel);
    }

    fn remember(&self, origins: &[(u64, Option<B256>)], vetted: &[Result<Arc<Vetted>, Refusal>], results: &[Result<B256, Refusal>]) {
        let mut memory = held(&self.inner.memory);
        for (((_, coming), tx), result) in origins.iter().zip(vetted.iter()).zip(results.iter()) {
            if let Some(hash) = coming {
                memory.coming.remove(hash);
            }
            let counter = if result.is_ok() { &self.inner.accepted } else { &self.inner.refused };
            counter.fetch_add(1, Ordering::Relaxed);
            let Err(refusal) = result else { continue };
            let hash = coming.or_else(|| tx.as_ref().ok().map(|tx| tx.hash));
            let bodily = matches!(refusal, Refusal::NoSidecar | Refusal::SidecarShape | Refusal::SidecarProof | Refusal::SidecarVersion | Refusal::Known);
            if let (Some(hash), false) = (hash, bodily) {
                if refusal.lasting() {
                    memory.refused.put(hash, MOST_REFUSED);
                } else {
                    memory.passing.put(hash, MOST_REFUSED);
                }
            }
        }
    }

    fn tell(&self, origins: &[(u64, Option<B256>)], vetted: &[Result<Arc<Vetted>, Refusal>], results: &[Result<B256, Refusal>], local: bool) {
        let complaints: Vec<Arc<Complaints>> = held(&self.inner.complaints).clone();
        let ears: Vec<Arc<Ear>> = held(&self.inner.ears).clone();
        let mut notes: Vec<Note> = Vec::new();
        for (((peer, _), tx), result) in origins.iter().zip(vetted.iter()).zip(results.iter()) {
            match (result, tx) {
                (Ok(_), Ok(tx)) if !ears.is_empty() => notes.push(note(tx, *peer, local)),
                (Err(refusal), _) if *peer != 0 => {
                    if let Some(fault) = refusal.fault() {
                        complaints.iter().for_each(|complaint| complaint(*peer, fault));
                    }
                }
                _ => {}
            }
        }
        if !notes.is_empty() {
            ears.iter().for_each(|ear| ear(notes.as_slice()));
        }
    }

    pub fn follow(&self, accounts: &mut dyn Accounts, step: Step) {
        self.inner.epoch.fetch_add(1, Ordering::SeqCst);
        *held(&self.inner.law) = step.law;
        let mut back: Vec<Arc<Vetted>> = Vec::new();
        if !step.returned.is_empty() {
            let again: HashSet<B256> = step.included.iter().copied().collect();
            let mut plain: Vec<Result<Draft, Refusal>> = Vec::new();
            let mut order: Vec<Option<Arc<Vetted>>> = Vec::new();
            {
                let shelf = held(&self.inner.shelf);
                for raw in step.returned.iter() {
                    let hash = types::tx_hash(raw.as_slice());
                    if again.contains(&hash) {
                        continue;
                    }
                    if raw.first() == Some(&BLOB) {
                        if let Some(tx) = shelf.resting(&hash) {
                            order.push(Some(tx.clone()));
                        }
                    } else {
                        plain.push(Ok(Draft { raw: raw.clone(), sidecar: None }));
                        order.push(None);
                    }
                }
            }
            let mut vetted = vet(plain, &step.law).into_iter();
            for tx in order {
                match tx {
                    Some(tx) => back.push(tx),
                    None => {
                        if let Some(Ok(tx)) = vetted.next() {
                            back.push(Arc::new(tx));
                        }
                    }
                }
            }
        }
        let watched: Vec<Address> = {
            let pool = held(&self.inner.pool);
            let mut seen: HashSet<Address> = HashSet::default();
            step.touched.iter().filter(|address| pool.account(address).is_some()).chain(back.iter().map(|tx| &tx.sender)).filter(|address| seen.insert(**address)).copied().collect()
        };
        let touched: Vec<(Address, Account)> = watched.iter().filter_map(|address| accounts.account(address).map(|account| (*address, account))).collect();
        let fresh: HashMap<Address, Account> = touched.iter().copied().collect();
        let has_other_rules;
        let returned = back.iter().map(|tx| (tx.clone(), fresh.get(&tx.sender).copied())).collect();
        {
            let mut pool = held(&self.inner.pool);
            has_other_rules = !pool.law().same_rules(&step.law);
            pool.advance(step.law, step.height, self.inner.started.elapsed().as_secs(), step.included.as_slice(), touched.as_slice(), returned);
            *held(&self.inner.head) = step.head;
            self.settle(&mut pool, back.iter());
        }
        held(&self.inner.shelf).finalize(step.height, step.finalized);
        let mut memory = held(&self.inner.memory);
        memory.passing.clear();
        if has_other_rules {
            memory.refused.clear();
        }
        for tx in back.iter() {
            memory.mined.set.remove(&tx.hash);
        }
        for hash in step.included {
            memory.mined.put(hash, MOST_MINED);
        }
    }
}
