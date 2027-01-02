use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use coil::scrub::Part;
use coil::Store;
use u256::U256;

use crate::verify::StorageRoot;

pub type ScrubItem = ([u8; 32], [u8; 32], Vec<([u8; 32], U256)>, coil::scrub::Part);

pub struct ScrubFinding {
    pub account_key: [u8; 32],
    pub stored: [u8; 32],
    pub computed: [u8; 32],
    pub slots: u64,
}

pub struct Scrubber {
    jobs: Option<Sender<Vec<ScrubItem>>>,
    findings: Receiver<ScrubFinding>,
    inflight: Arc<AtomicUsize>,
    worker: Option<std::thread::JoinHandle<()>>,
    began: u64,
    pub steps: u64,
    pub totals: coil::scrub::ScrubStep,
}

struct Hasher {
    root: StorageRoot,
    broken: bool,
    big: Option<([u8; 32], u64)>,
}

impl Hasher {
    fn item(&mut self, account_key: &[u8; 32], stored: &[u8; 32], slots: &[([u8; 32], U256)], part: Part) -> Option<ScrubFinding> {
        let before = match (part, self.big.take()) {
            (Part::Abort, _) => return None,
            (Part::More | Part::Last, Some((key, before))) if key == *account_key => before,
            (Part::Whole | Part::More | Part::Last, _) => {
                self.root.reset();
                self.broken = false;
                0
            }
        };
        self.broken = self.broken || slots.iter().any(|(slot, value)| self.root.add(slot, value).is_err());
        let seen = before + slots.len() as u64;
        if part == Part::More {
            self.big = Some((*account_key, seen));
            return None;
        }
        let computed = if self.broken { [0u8; 32] } else { self.root.finish().0 };
        if computed == *stored {
            return None;
        }
        Some(ScrubFinding { account_key: *account_key, stored: *stored, computed, slots: seen })
    }
}

impl Scrubber {
    pub fn new() -> Result<Scrubber, coil::Error> {
        let (jobs, work) = channel::<Vec<ScrubItem>>();
        let (report, findings) = channel::<ScrubFinding>();
        let inflight = Arc::new(AtomicUsize::new(0));
        let counter = inflight.clone();
        let worker = std::thread::Builder::new()
            .name("scrub".to_string())
            .spawn(move || {
                let mut hasher = Hasher { root: StorageRoot::new(), broken: false, big: None };
                while let Ok(batch) = work.recv() {
                    for (account_key, stored, slots, part) in batch.iter() {
                        if let Some(finding) = hasher.item(account_key, stored, slots.as_slice(), *part) {
                            let _ = report.send(finding);
                        }
                    }
                    counter.fetch_sub(1, Ordering::Release);
                }
            })
            .map_err(|_| coil::Error::Poisoned)?;
        Ok(Scrubber { jobs: Some(jobs), findings, inflight, worker: Some(worker), began: sys::time::monotonic_nanos(), steps: 0, totals: coil::scrub::ScrubStep::default() })
    }

    pub fn busy(&self, limit: usize) -> bool {
        self.inflight.load(Ordering::Acquire) >= limit
    }

    pub fn is_due(&self, pages: u64, pass_nanos: u64) -> bool {
        let elapsed = sys::time::monotonic_nanos() - self.began;
        u128::from(self.totals.pages) * u128::from(pass_nanos) <= u128::from(pages) * u128::from(elapsed)
    }

    pub fn step(&mut self, store: &mut Store, max_pages: u64, extent_cap: u64) -> Result<coil::scrub::ScrubStep, coil::Error> {
        let mut batch: Vec<ScrubItem> = Vec::new();
        let step = store.scrub_step(max_pages, extent_cap, |key, root, slots, part| batch.push((*key, *root, slots.to_vec(), part)))?;
        self.steps += 1;
        self.totals.pages += step.pages;
        self.totals.accounts += step.accounts;
        self.totals.storage_accounts += step.storage_accounts;
        self.totals.slots += step.slots;
        self.totals.big_started += step.big_started;
        self.totals.big_done += step.big_done;
        self.totals.unstable += step.unstable;
        if !batch.is_empty() {
            self.inflight.fetch_add(1, Ordering::AcqRel);
            self.jobs.as_ref().and_then(|jobs| jobs.send(batch).ok()).ok_or(coil::Error::Poisoned)?;
        }
        Ok(step)
    }

    pub fn findings(&self) -> Vec<ScrubFinding> {
        self.findings.try_iter().collect()
    }

    pub fn drain(&mut self) -> Vec<ScrubFinding> {
        self.finish();
        self.findings()
    }

    fn finish(&mut self) {
        self.jobs = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for Scrubber {
    fn drop(&mut self) {
        self.finish();
    }
}
