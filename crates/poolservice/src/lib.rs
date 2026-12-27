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
use txpool::door;
use txpool::door::Answer;
use txpool::door::Checked;
use txpool::door::Left;
use txpool::door::Origin;
use txpool::Account;
use txpool::Accounts;
use txpool::Arrival;
use txpool::Fault;
use txpool::Found;
use txpool::Inbox;
use txpool::Law;
use txpool::Limits;
use txpool::Line;
use txpool::Memory;
use txpool::Note;
use txpool::Packed;
use txpool::Pool;
use txpool::Refusal;
use txpool::Shelf;
use txpool::Status;
use txpool::Step;
use txpool::Vetted;

#[cfg(test)]
mod signing;
#[cfg(test)]
mod tests;

pub type Ear = Box<dyn Fn(&[Note]) + Send + Sync>;
pub type Complaints = Box<dyn Fn(u64, Fault) + Send + Sync>;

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

impl Queue {
    fn new() -> Queue {
        Queue { inbox: Mutex::new(Inbox::new()), bell: Condvar::new() }
    }

    fn push(&self, arrival: Arrival, hash: Option<B256>) -> bool {
        let pushed = held(&self.inbox).push(arrival, hash);
        if pushed {
            self.bell.notify_one();
        }
        pushed
    }

    fn take(&self, most: usize, wait: Duration) -> Vec<(Arrival, Option<B256>)> {
        let mut inbox = held(&self.inbox);
        if inbox.is_empty() && !wait.is_zero() {
            inbox = match self.bell.wait_timeout(inbox, wait) {
                Ok((inbox, _)) => inbox,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        inbox.take(most)
    }

    fn len(&self) -> usize {
        held(&self.inbox).len()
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
                memory: Mutex::new(Memory::new()),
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
            let hash = door::hash_of(arrival.raw.as_slice());
            if let Some(hash) = hash {
                if self.wanted(&[hash]).first() != Some(&true) || !held(&self.inner.memory).expect(hash) {
                    taken = taken.wrapping_add(1);
                    continue;
                }
            }
            let queue = if arrival.raw.first() == Some(&door::BLOB) { &self.inner.blobs } else { &self.inner.plain };
            if queue.push(arrival, hash) {
                taken = taken.wrapping_add(1);
            } else if let Some(hash) = hash {
                held(&self.inner.memory).give_up(&hash);
            }
        }
        taken
    }

    fn wanted(&self, hashes: &[B256]) -> Vec<bool> {
        let mut out: Vec<bool> = {
            let memory = held(&self.inner.memory);
            hashes.iter().map(|hash| !memory.knows(hash)).collect()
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
        door::cells_of(&*self.get(hash)?, mask)
    }

    pub fn blobs(&self, hashes: &[B256]) -> Vec<Option<Found>> {
        let shelf = held(&self.inner.shelf);
        hashes.iter().map(|hash| shelf.find(hash)).collect()
    }

    pub fn known(&self, most: usize) -> Vec<Note> {
        let ready = door::ready(&held(&self.inner.pool));
        door::known(ready, most)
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
        let waiting = self.inner.plain.len().wrapping_add(self.inner.blobs.len());
        let mut status = door::status(&held(&self.inner.pool), waiting);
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
        let taken = self.inner.plain.take(door::PLAIN_TURN, wait);
        self.admit(accounts, taken, false).len()
    }

    pub fn serve_blobs(&self, accounts: &mut dyn Accounts, wait: Duration) -> usize {
        let taken = self.inner.blobs.take(door::BLOB_TURN, wait);
        self.admit(accounts, taken, false).len()
    }

    fn admit(&self, accounts: &mut dyn Accounts, taken: Vec<(Arrival, Option<B256>)>, local: bool) -> Vec<Answer> {
        if taken.is_empty() {
            return Vec::new();
        }
        let law = self.law();
        let origins: Vec<Origin> = taken.iter().map(|(arrival, hash)| (arrival.peer, *hash)).collect();
        let vetted: Vec<Checked> = door::vet_all(taken.into_iter().map(|(arrival, _)| arrival).collect(), &law, &self.inner.kzg);
        let mut found: HashMap<Address, Option<Account>> = HashMap::default();
        let results = loop {
            let epoch = self.inner.epoch.load(Ordering::SeqCst);
            let missing = door::missing(&held(&self.inner.pool), vetted.as_slice());
            door::look_up(|address| accounts.account(address), missing, &mut found);
            let mut pool = held(&self.inner.pool);
            if self.inner.epoch.load(Ordering::SeqCst) != epoch || !pool.law().same_rules(&law) {
                if !pool.law().same_rules(&law) {
                    break door::turned_away(vetted.as_slice());
                }
                continue;
            }
            let results = door::enter(&mut pool, vetted.as_slice(), &found, local);
            self.settle(&mut pool, vetted.iter().flatten());
            break results;
        };
        let (accepted, refused) = held(&self.inner.memory).remember(origins.as_slice(), vetted.as_slice(), results.as_slice());
        if accepted != 0 {
            self.inner.accepted.fetch_add(accepted, Ordering::Relaxed);
        }
        if refused != 0 {
            self.inner.refused.fetch_add(refused, Ordering::Relaxed);
        }
        self.tell(origins.as_slice(), vetted.as_slice(), results.as_slice(), local);
        results
    }

    fn settle<'a>(&self, pool: &mut Pool, added: impl Iterator<Item = &'a Arc<Vetted>>) {
        let mut shelf = held(&self.inner.shelf);
        let left: Left = door::settle(pool, &mut shelf, added);
        if left.included != 0 {
            self.inner.included.fetch_add(left.included, Ordering::Relaxed);
        }
        if left.replaced != 0 {
            self.inner.replaced.fetch_add(left.replaced, Ordering::Relaxed);
        }
        if left.evicted != 0 {
            self.inner.evicted.fetch_add(left.evicted, Ordering::Relaxed);
        }
        if left.dropped != 0 {
            self.inner.dropped.fetch_add(left.dropped, Ordering::Relaxed);
        }
        self.inner.changes.fetch_add(1, Ordering::AcqRel);
    }

    fn tell(&self, origins: &[Origin], vetted: &[Checked], results: &[Answer], local: bool) {
        let complaints: Vec<Arc<Complaints>> = held(&self.inner.complaints).clone();
        let ears: Vec<Arc<Ear>> = held(&self.inner.ears).clone();
        let notes = door::tell(origins, vetted, results, local, !ears.is_empty(), |peer, fault| {
            complaints.iter().for_each(|complaint| complaint(peer, fault));
        });
        if !notes.is_empty() {
            ears.iter().for_each(|ear| ear(notes.as_slice()));
        }
    }

    pub fn follow(&self, accounts: &mut dyn Accounts, step: Step) {
        self.inner.epoch.fetch_add(1, Ordering::SeqCst);
        *held(&self.inner.law) = step.law;
        let back: Vec<Arc<Vetted>> = if step.returned.is_empty() {
            Vec::new()
        } else {
            let again = door::included(&step);
            let returned = door::sort_returned(&held(&self.inner.shelf), &step, &again);
            door::join_returned(returned, &step.law)
        };
        let watched = door::watched(&held(&self.inner.pool), step.touched.as_slice(), back.as_slice());
        let touched = door::accounts_of(|address| accounts.account(address), watched.as_slice());
        let returned = door::returning(touched.as_slice(), back.as_slice());
        let has_other_rules;
        {
            let mut pool = held(&self.inner.pool);
            has_other_rules = door::advance(&mut pool, &step, self.inner.started.elapsed().as_secs(), touched.as_slice(), returned);
            *held(&self.inner.head) = step.head;
            self.settle(&mut pool, back.iter());
        }
        held(&self.inner.shelf).finalize(step.height, step.finalized);
        held(&self.inner.memory).turn(has_other_rules, back.as_slice(), step.included);
    }
}
