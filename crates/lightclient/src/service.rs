use beacon::follow::Confirmed;
use clnet::reactor::clock;
use clnet::reactor::Wires;
use sys::Errno;

use crate::blobs::BlobFault;
use crate::blobs::JobReport;
use crate::node::LightClient;
use crate::node::Note;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeadEvent {
    Payload { hash: [u8; 32], header: Vec<u8>, body: Vec<u8>, bal: Vec<u8> },
    Confirmed(Confirmed),
    Revealed(Confirmed),
    Finalized(Confirmed),
}

pub trait HeadSource {
    fn poll(&mut self) -> Option<HeadEvent>;
}

pub trait BlobSource {
    fn blobs(&mut self, slot: u64, beacon_root: &[u8; 32], versioned: &[[u8; 32]]) -> Result<Vec<Vec<u8>>, BlobFault>;
}

pub struct Service {
    wires: Wires<LightClient>,
    events: Vec<HeadEvent>,
    taken: usize,
    report: Option<JobReport>,
}

impl Service {
    pub fn new(node: LightClient, udp: ([u8; 4], u16), tcp: Option<([u8; 4], u16)>) -> Result<Service, Errno> {
        Ok(Service { wires: Wires::new(node, udp, tcp)?, events: Vec::new(), taken: 0, report: None })
    }

    pub fn node(&self) -> &LightClient {
        self.wires.node()
    }

    pub fn step(&mut self, timeout_ms: i32) {
        self.wires.run_once(timeout_ms);
        let mut fresh = self.wires.node_mut().take_heads();
        self.events.append(&mut fresh);
    }

    pub fn take_notes(&mut self) -> Vec<Note> {
        self.wires.node_mut().take_notes()
    }

    pub fn last_report(&self) -> Option<JobReport> {
        self.report
    }

    pub fn shutdown(&mut self) {
        self.wires.node_mut().farewell();
        self.wires.run_once(0);
        self.wires.shutdown();
    }
}

impl HeadSource for Service {
    fn poll(&mut self) -> Option<HeadEvent> {
        if self.taken >= self.events.len() {
            self.events.clear();
            self.taken = 0;
            self.step(20);
        }
        if self.taken < self.events.len() {
            let event = self.events[self.taken].clone();
            self.taken += 1;
            Some(event)
        } else {
            None
        }
    }
}

impl BlobSource for Service {
    fn blobs(&mut self, slot: u64, beacon_root: &[u8; 32], versioned: &[[u8; 32]]) -> Result<Vec<Vec<u8>>, BlobFault> {
        if versioned.is_empty() {
            return Ok(Vec::new());
        }
        self.wires.node_mut().want_blobs(slot, *beacon_root, versioned, clock());
        loop {
            self.step(20);
            if let Some((result, report)) = self.wires.node_mut().take_blobs(clock()) {
                self.report = Some(report);
                return result;
            }
        }
    }
}
