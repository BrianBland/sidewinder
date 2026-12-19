use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::mpsc::channel;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::sync::Mutex;
use std::thread::JoinHandle;

use evm::Address;

use crate::sync::transactions_of;

type Job = (u64, Vec<u8>);
type Done = (u64, Option<Vec<Address>>);

pub fn senders_of(body: &[u8]) -> Option<Vec<Address>> {
    let transactions = match transactions_of(body) {
        Some(transactions) => transactions,
        None => return None,
    };
    let recovered = executor::recover_senders(transactions.as_slice());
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

fn work(inbox: Arc<Mutex<Receiver<Job>>>, outbox: Sender<Done>) {
    loop {
        let job = match inbox.lock() {
            Ok(guard) => guard.recv(),
            Err(_) => return,
        };
        match job {
            Ok((number, body)) => {
                if outbox.send((number, senders_of(body.as_slice()))).is_err() {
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
    pending: HashSet<u64>,
    ready: HashMap<u64, Option<Vec<Address>>>,
    workers: Vec<JoinHandle<()>>,
    pub hits: u64,
    pub misses: u64,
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
            pending: HashSet::new(),
            ready: HashMap::new(),
            workers,
            hits: 0,
            misses: 0,
        }
    }

    pub fn submit(&mut self, number: u64, body: &[u8]) {
        let sent = match &self.jobs {
            Some(jobs) => jobs.send((number, body.to_vec())).is_ok(),
            None => false,
        };
        if sent {
            self.pending.insert(number);
        }
    }

    pub fn peek(&mut self, number: u64) -> Option<Vec<Address>> {
        while let Ok(done) = self.results.try_recv() {
            self.pending.remove(&done.0);
            self.ready.insert(done.0, done.1);
        }
        match self.ready.get(&number) {
            Some(Some(senders)) => Some(senders.clone()),
            _ => None,
        }
    }

    pub fn take(&mut self, number: u64) -> Option<Vec<Address>> {
        while self.pending.contains(&number) {
            let done = match self.results.recv() {
                Ok(done) => done,
                Err(_) => break,
            };
            self.pending.remove(&done.0);
            self.ready.insert(done.0, done.1);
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
