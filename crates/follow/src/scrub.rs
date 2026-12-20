use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use coil::{Store, EMPTY_STORAGE_ROOT};
use trie::HashBuilder;
use u256::U256;

pub type ScrubItem = ([u8; 32], [u8; 32], Vec<([u8; 32], U256)>, u8);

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
    pub steps: u64,
    pub totals: coil::scrub::ScrubStep,
}

pub fn add_slots(builder: &mut HashBuilder, leaf: &mut Vec<u8>, slots: &[([u8; 32], U256)]) -> Option<u64> {
    let mut count = 0u64;
    let mut index = 0usize;
    while index < slots.len() {
        let (slot, value) = &slots[index];
        index += 1;
        if value.is_zero() {
            continue;
        }
        crate::verify::slot_leaf(leaf, value);
        if builder.add_leaf(slot.as_slice(), leaf.as_slice()).is_err() {
            return None;
        }
        count += 1;
    }
    Some(count)
}

struct Hasher {
    builder: HashBuilder,
    leaf: Vec<u8>,
    big: Option<([u8; 32], u64, u64, bool)>,
}

impl Hasher {
    fn item(&mut self, account_key: &[u8; 32], stored: &[u8; 32], slots: &[([u8; 32], U256)], part: u8) -> Option<ScrubFinding> {
        if part == coil::scrub::PART_ABORT {
            self.big = None;
            return None;
        }
        let fresh = match self.big {
            Some((key, _, _, _)) => key != *account_key,
            None => true,
        };
        if part == coil::scrub::PART_WHOLE || fresh {
            self.builder.reset();
            self.big = Some((*account_key, 0, 0, false));
        }
        let (key, mut leaves, mut seen, mut broken) = self.big.unwrap();
        match add_slots(&mut self.builder, &mut self.leaf, slots) {
            Some(count) => leaves += count,
            None => broken = true,
        }
        seen += slots.len() as u64;
        if part == coil::scrub::PART_MORE {
            self.big = Some((key, leaves, seen, broken));
            return None;
        }
        self.big = None;
        let computed = if broken { [0u8; 32] } else if leaves == 0 { EMPTY_STORAGE_ROOT } else { self.builder.root() };
        if computed == *stored {
            return None;
        }
        Some(ScrubFinding { account_key: *account_key, stored: *stored, computed, slots: seen })
    }
}

impl Scrubber {
    pub fn new() -> Scrubber {
        let (jobs, work) = channel::<Vec<ScrubItem>>();
        let (report, findings) = channel::<ScrubFinding>();
        let inflight = Arc::new(AtomicUsize::new(0));
        let counter = inflight.clone();
        let worker = std::thread::Builder::new()
            .name("scrub".to_string())
            .spawn(move || {
                let mut hasher = Hasher { builder: HashBuilder::new(), leaf: Vec::with_capacity(34), big: None };
                while let Ok(batch) = work.recv() {
                    for (account_key, stored, slots, part) in batch.iter() {
                        if let Some(finding) = hasher.item(account_key, stored, slots.as_slice(), *part) {
                            let _ = report.send(finding);
                        }
                    }
                    counter.fetch_sub(1, Ordering::Release);
                }
            })
            .expect("scrub thread");
        Scrubber { jobs: Some(jobs), findings, inflight, worker: Some(worker), steps: 0, totals: coil::scrub::ScrubStep::default() }
    }

    pub fn busy(&self, limit: usize) -> bool {
        self.inflight.load(Ordering::Acquire) >= limit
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
        self.totals.orphans += step.orphans;
        if !batch.is_empty() {
            self.inflight.fetch_add(1, Ordering::AcqRel);
            if let Some(jobs) = self.jobs.as_ref() {
                if jobs.send(batch).is_err() {
                    self.inflight.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }
        Ok(step)
    }

    pub fn findings(&mut self) -> Vec<ScrubFinding> {
        let mut out = Vec::new();
        while let Ok(finding) = self.findings.try_recv() {
            out.push(finding);
        }
        out
    }

    pub fn drain(&mut self) -> Vec<ScrubFinding> {
        self.jobs = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.findings()
    }
}

impl Drop for Scrubber {
    fn drop(&mut self) {
        self.jobs = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
