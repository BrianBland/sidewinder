use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use executor::Roll;
use sys::Errno;

use crate::bell::Bell;
use crate::feed::feed;
use crate::feed::Node;
use crate::feed::Reader;
use crate::feed::Writer;
use crate::recovery::Admitted;
use crate::track::Alarm;
use crate::track::Publisher;
use crate::track::Track;

pub enum Job {
    Transaction { admitted: Admitted, client: u64, part: usize },
    Call { client: u64, part: usize, id: Vec<u8>, silent: bool, request: rpc::Request<'static>, roll: Option<Arc<Roll>> },
    Served { id: [u8; 8], track: Arc<Track>, count: u32, transactions: usize, arrived: u64, claimed: u64, rendered: u64 },
}

pub enum Note {
    Opened { id: [u8; 8], track: Arc<Track> },
    Cleared,
    Answer { client: u64, part: usize, body: Arc<Vec<u8>> },
    Verdict { client: u64, part: usize, hash: [u8; 32], refusal: Option<&'static str> },
}

pub struct Asked {
    sent: AtomicU64,
    taken: AtomicU64,
}

impl Asked {
    pub fn waiting(&self) -> bool {
        self.sent.load(Ordering::Acquire) != self.taken.load(Ordering::Acquire)
    }
}

pub struct Ends {
    pub(crate) jobs: Writer<Job>,
    pub(crate) notes: Reader<Note>,
    pub(crate) engine_bell: Arc<Bell>,
    pub(crate) front_bell: Arc<Bell>,
    pub(crate) stopped: Arc<AtomicBool>,
    pub(crate) asked: Arc<Asked>,
    pub(crate) alarm: Alarm,
}

pub struct Inbox {
    jobs: Reader<Job>,
    bell: Arc<Bell>,
    asked: Arc<Asked>,
}

pub struct Outbox {
    notes: Writer<Note>,
    unrung: bool,
    bell: Arc<Bell>,
    stopped: Arc<AtomicBool>,
    alarm: Alarm,
}

pub fn link(alarm: Alarm) -> Result<(Ends, Inbox, Outbox), Errno> {
    let engine_bell = Arc::new(Bell::new()?);
    let front_bell = Arc::new(Bell::new()?);
    let stopped = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(Asked { sent: AtomicU64::new(0), taken: AtomicU64::new(0) });
    let (jobs_in, jobs_out) = feed();
    let (notes_in, notes_out) = feed();
    Ok((
        Ends { jobs: jobs_in, notes: notes_out, engine_bell: engine_bell.clone(), front_bell: front_bell.clone(), stopped: stopped.clone(), asked: asked.clone(), alarm: alarm.clone() },
        Inbox { jobs: jobs_out, bell: engine_bell, asked },
        Outbox { notes: notes_in, unrung: false, bell: front_bell, stopped, alarm },
    ))
}

impl Ends {
    pub(crate) fn call(&mut self, job: Job) {
        self.asked.sent.fetch_add(1, Ordering::AcqRel);
        self.jobs.push(job);
        self.engine_bell.ring();
        (self.alarm)();
    }
}

impl Inbox {
    pub fn asked(&self) -> Arc<Asked> {
        self.asked.clone()
    }

    pub fn wait(&self, timeout_millis: i32) {
        self.bell.wait(timeout_millis);
    }

    pub fn next(&mut self) -> Option<Arc<Node<Job>>> {
        let node = self.jobs.advance()?;
        if let Some(Job::Call { .. }) = node.value() {
            self.asked.taken.fetch_add(1, Ordering::AcqRel);
        }
        Some(node)
    }
}

impl Outbox {
    pub fn open(&mut self, id: [u8; 8]) -> Publisher {
        let publisher = Publisher::new(self.bell.clone(), self.alarm.clone());
        self.notes.push(Note::Opened { id, track: publisher.track().clone() });
        publisher
    }

    pub fn clear(&mut self) {
        self.notes.push(Note::Cleared);
    }

    pub fn answer(&mut self, client: u64, part: usize, body: Vec<u8>) {
        self.notes.push(Note::Answer { client, part, body: Arc::new(body) });
        self.unrung = false;
        self.bell.ring();
    }

    pub fn verdict(&mut self, client: u64, part: usize, hash: [u8; 32], refusal: Option<&'static str>) {
        self.notes.push(Note::Verdict { client, part, hash, refusal });
        self.unrung = true;
    }

    pub fn flush(&mut self) {
        if self.unrung {
            self.unrung = false;
            self.bell.ring();
        }
    }
}

impl Drop for Outbox {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        self.bell.ring();
    }
}
