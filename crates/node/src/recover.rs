use keyed::HashMap;
use std::sync::mpsc::channel;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::sync::Mutex;
use std::thread::JoinHandle;

use evm::Address;

use crate::sync::transactions_of;

type Job = (u64, u64, usize, usize, Arc<Vec<u8>>);
type Done = (u64, u64, usize, Option<Vec<Address>>);

const CHUNK: usize = 8;

struct Assembly {
    ticket: u64,
    left: usize,
    senders: Vec<Address>,
    failed: bool,
}

fn chunk_senders(body: &[u8], start: usize, end: usize) -> Option<Vec<Address>> {
    let transactions = match transactions_of(body) {
        Some(transactions) => transactions,
        None => return None,
    };
    if start > end || end > transactions.len() {
        return None;
    }
    let recovered = executor::recover_senders(&transactions[start..end]);
    let mut senders: Vec<Address> = Vec::with_capacity(recovered.len());
    let mut index = 0usize;
    while index < recovered.len() {
        match recovered[index] {
            Some(sender) => senders.push(sender),
            None => return None,
        }
        index += 1;
    }
    Some(senders)
}

pub fn senders_of(body: &[u8]) -> Option<Vec<Address>> {
    match transactions_of(body) {
        Some(transactions) => chunk_senders(body, 0, transactions.len()),
        None => None,
    }
}

fn work(inbox: Arc<Mutex<Receiver<Job>>>, outbox: Sender<Done>) {
    loop {
        let job = match inbox.lock() {
            Ok(guard) => guard.recv(),
            Err(_) => return,
        };
        match job {
            Ok((number, ticket, start, end, body)) => {
                if outbox.send((number, ticket, start, chunk_senders(body.as_slice(), start, end))).is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

pub struct Recovery {
    jobs: Option<Sender<Job>>,
    results: Receiver<Done>,
    pending: HashMap<u64, Assembly>,
    ready: HashMap<u64, Option<Vec<Address>>>,
    workers: Vec<JoinHandle<()>>,
    tickets: u64,
    pub hits: u64,
    pub misses: u64,
    pub late: u64,
}

impl Recovery {
    pub fn new(threads: usize) -> Recovery {
        let (jobs, inbox) = channel::<Job>();
        let (outbox, results) = channel::<Done>();
        let inbox = Arc::new(Mutex::new(inbox));
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let mut spawned = 0usize;
        while spawned < threads {
            let inbox = Arc::clone(&inbox);
            let outbox = outbox.clone();
            workers.push(std::thread::spawn(move || work(inbox, outbox)));
            spawned += 1;
        }
        Recovery {
            jobs: if threads == 0 { None } else { Some(jobs) },
            results,
            pending: HashMap::default(),
            ready: HashMap::default(),
            workers,
            tickets: 0,
            hits: 0,
            misses: 0,
            late: 0,
        }
    }

    pub fn waiting(&self) -> usize {
        self.pending.len() + self.ready.len()
    }

    pub fn forget(&mut self, number: u64) {
        self.pending.remove(&number);
        self.ready.remove(&number);
    }

    pub fn submit(&mut self, number: u64, body: &[u8]) {
        if self.pending.contains_key(&number) || self.ready.contains_key(&number) {
            return;
        }
        self.tickets += 1;
        let ticket = self.tickets;
        let jobs = match &self.jobs {
            Some(jobs) => jobs,
            None => return,
        };
        let count = match transactions_of(body) {
            Some(transactions) => transactions.len(),
            None => {
                self.ready.insert(number, None);
                return;
            }
        };
        if count == 0 {
            self.ready.insert(number, Some(Vec::new()));
            return;
        }
        let threads = if self.workers.len() == 0 { 1 } else { self.workers.len() };
        let even = (count + threads - 1) / threads;
        let least = if even > CHUNK { even } else { CHUNK };
        let lanes = secp256k1::RECOVER_LANES;
        let size = (least + lanes - 1) / lanes * lanes;
        let shared = Arc::new(body.to_vec());
        let mut senders: Vec<Address> = Vec::with_capacity(count);
        senders.resize(count, [0u8; 20]);
        let mut left = 0usize;
        let mut start = 0usize;
        while start < count {
            let end = if start + size < count { start + size } else { count };
            if jobs.send((number, ticket, start, end, Arc::clone(&shared))).is_err() {
                return;
            }
            left += 1;
            start = end;
        }
        self.pending.insert(number, Assembly { ticket, left, senders, failed: false });
    }

    fn merge(&mut self, done: Done) {
        let (number, ticket, start, found) = done;
        let finished = match self.pending.get_mut(&number) {
            Some(assembly) => {
                if assembly.ticket != ticket {
                    return;
                }
                assembly.left -= 1;
                match found {
                    Some(list) => {
                        let mut index = 0usize;
                        while index < list.len() && start + index < assembly.senders.len() {
                            assembly.senders[start + index] = list[index];
                            index += 1;
                        }
                    }
                    None => assembly.failed = true,
                }
                assembly.left == 0
            }
            None => false,
        };
        if finished {
            match self.pending.remove(&number) {
                Some(assembly) => {
                    self.ready.insert(number, if assembly.failed { None } else { Some(assembly.senders) });
                }
                None => {}
            }
        }
    }

    fn drain(&mut self) {
        while let Ok(done) = self.results.try_recv() {
            self.merge(done);
        }
    }

    pub fn peek(&mut self, number: u64) -> Option<Vec<Address>> {
        self.drain();
        match self.ready.get(&number) {
            Some(Some(senders)) => Some(senders.clone()),
            _ => None,
        }
    }

    pub fn take_ready(&mut self, number: u64) -> Option<Vec<Address>> {
        self.drain();
        match self.pending.remove(&number) {
            Some(_) => {
                self.late += 1;
                None
            }
            None => self.take(number),
        }
    }

    pub fn take(&mut self, number: u64) -> Option<Vec<Address>> {
        while self.pending.contains_key(&number) {
            let done = match self.results.recv() {
                Ok(done) => done,
                Err(_) => break,
            };
            self.merge(done);
        }
        let taken = match self.ready.remove(&number) {
            Some(senders) => senders,
            None => None,
        };
        match taken {
            Some(_) => self.hits += 1,
            None => self.misses += 1,
        }
        taken
    }
}

impl Drop for Recovery {
    fn drop(&mut self) {
        self.jobs = None;
        while let Some(worker) = self.workers.pop() {
            let _ = worker.join();
        }
    }
}
