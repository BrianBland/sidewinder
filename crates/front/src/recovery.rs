use std::sync::mpsc::Receiver;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::sync::OnceLock;

use crate::bell::Bell;

pub type Admission = Result<[u8; 20], String>;

pub trait Intake: Send + Sync + 'static {
    fn admit(&self, raws: &[&[u8]], known: &[Option<[u8; 20]>]) -> Vec<Admission>;
}

pub(crate) struct Slice {
    pub(crate) raws: Vec<Vec<u8>>,
    pub(crate) hashes: Vec<[u8; 32]>,
    pub(crate) known: Vec<Option<[u8; 20]>>,
    pub(crate) admitted: OnceLock<Vec<Admission>>,
}

impl Slice {
    pub(crate) fn admit<I: Intake>(&self, intake: &I) {
        let raws: Vec<&[u8]> = self.raws.iter().map(|raw| raw.as_slice()).collect();
        let _ = self.admitted.set(intake.admit(raws.as_slice(), self.known.as_slice()));
    }
}

pub(crate) struct Helpers {
    queues: Vec<Sender<Arc<Slice>>>,
    turn: usize,
}

fn assist<I: Intake>(slices: Receiver<Arc<Slice>>, intake: Arc<I>, bell: Arc<Bell>) {
    loop {
        match slices.recv() {
            Ok(slice) => {
                slice.admit(&*intake);
                bell.ring();
            }
            Err(_) => return,
        }
    }
}

impl Helpers {
    pub(crate) fn new<I: Intake>(count: usize, intake: &Arc<I>, bell: &Arc<Bell>) -> Helpers {
        let mut queues: Vec<Sender<Arc<Slice>>> = Vec::with_capacity(count);
        let mut index: usize = 0;
        while index < count {
            let (sender, receiver) = std::sync::mpsc::channel::<Arc<Slice>>();
            let intake = intake.clone();
            let bell = bell.clone();
            let spawned = std::thread::Builder::new().name(format!("recover{}", index)).spawn(move || assist(receiver, intake, bell));
            if spawned.is_ok() {
                queues.push(sender);
            }
            index += 1;
        }
        Helpers { queues, turn: 0 }
    }

    pub(crate) fn give(&mut self, slice: &Arc<Slice>) -> bool {
        if self.queues.is_empty() {
            return false;
        }
        self.turn = (self.turn + 1) % self.queues.len();
        self.queues[self.turn].send(slice.clone()).is_ok()
    }
}
