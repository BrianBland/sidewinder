use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::bell::Bell;
use crate::feed::feed;
use crate::feed::Node;
use crate::feed::Reader;
use crate::feed::Writer;
use crate::seal::Seal;

const CLOSED: u64 = 1 << 63;
const FAILED: u64 = 1 << 62;
const WANTED: u64 = 1 << 61;
const COUNT: u64 = 0xffff_ffff;

pub type Alarm = Arc<dyn Fn() + Send + Sync>;

pub struct Track {
    state: AtomicU64,
    origin: Reader<Seal>,
    alarm: Alarm,
}

pub enum Claim {
    Served { seals: Vec<Arc<Node<Seal>>>, count: u32 },
    Waiting,
    Failed,
}

impl Track {
    pub fn closed(&self) -> Option<u32> {
        let seen = self.state.load(Ordering::Acquire);
        if seen & CLOSED != 0 { Some((seen & COUNT) as u32) } else { None }
    }

    fn gather(&self, count: u32) -> Option<Vec<Arc<Node<Seal>>>> {
        let mut reader = self.origin.fork();
        let mut seals: Vec<Arc<Node<Seal>>> = Vec::new();
        let mut index: u32 = 0;
        while index < count {
            let node = reader.advance()?;
            if node.value()?.restart {
                seals.clear();
            }
            seals.push(node);
            index += 1;
        }
        Some(seals)
    }

    pub fn close(&self) -> Option<u32> {
        if self.state.load(Ordering::Acquire) & COUNT == 0 {
            return None;
        }
        let was = self.state.fetch_or(CLOSED, Ordering::AcqRel);
        if was & CLOSED == 0 {
            (self.alarm)();
        }
        Some((was & COUNT) as u32)
    }

    pub fn withdraw(&self) -> bool {
        self.state.fetch_and(!WANTED, Ordering::AcqRel) & COUNT == 0
    }

    pub fn claim(&self) -> Claim {
        let mut seen = self.state.load(Ordering::Acquire);
        loop {
            match self.close() {
                Some(count) => {
                    return match self.gather(count) {
                        Some(seals) => Claim::Served { seals, count },
                        None => Claim::Failed,
                    }
                }
                None => {}
            }
            if seen & FAILED != 0 {
                return Claim::Failed;
            }
            match self.state.compare_exchange(seen, seen | WANTED, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Claim::Waiting,
                Err(now) => seen = now,
            }
        }
    }
}

pub struct Publisher {
    track: Arc<Track>,
    seals: Writer<Seal>,
    bell: Arc<Bell>,
}

impl Publisher {
    pub fn new(bell: Arc<Bell>, alarm: Alarm) -> Publisher {
        let (seals, origin) = feed();
        Publisher { track: Arc::new(Track { state: AtomicU64::new(0), origin, alarm }), seals, bell }
    }

    pub fn track(&self) -> &Arc<Track> {
        &self.track
    }

    pub fn publish(&mut self, seal: Seal) -> bool {
        let mut seen = self.track.state.load(Ordering::Acquire);
        if seen & (CLOSED | FAILED) != 0 {
            return false;
        }
        self.seals.push(seal);
        loop {
            if seen & (CLOSED | FAILED) != 0 {
                return false;
            }
            let wanted = seen & WANTED != 0;
            let next = ((seen & COUNT) + 1) | if wanted { CLOSED } else { 0 };
            match self.track.state.compare_exchange(seen, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    if wanted {
                        self.bell.ring();
                    }
                    return true;
                }
                Err(now) => seen = now,
            }
        }
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        let was = self.track.state.fetch_or(FAILED, Ordering::AcqRel);
        if was & WANTED != 0 {
            self.bell.ring();
        }
    }
}
