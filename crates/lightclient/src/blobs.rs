use beacon::columns::Column;
use beacon::columns::NEEDED;
use beacon::types::COLUMNS;

pub const JOB_MS: u64 = 20_000;
const MOST_HELPERS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobFault {
    Timeout { held: usize },
    UnknownHash,
    NoBlobs,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobReport {
    pub ms: u64,
    pub helpers: usize,
    pub asks: usize,
    pub refused: usize,
    pub liars: usize,
    pub blobs: usize,
    pub recovered: bool,
}

pub struct Job {
    pub root: [u8; 32],
    pub slot: u64,
    pub versioned: Vec<[u8; 32]>,
    pub commitments: Option<Vec<u8>>,
    pub held: Vec<(Column, u64)>,
    pub waiting: Vec<(usize, u64)>,
    pub failed: Vec<u64>,
    pub helpers: Vec<u64>,
    pub started_ms: u64,
    pub block_asked_ms: u64,
    pub asks: usize,
    pub refused: usize,
    pub liars: usize,
    pub recovered: bool,
    pub result: Option<Result<Vec<Vec<u8>>, BlobFault>>,
}

#[derive(Clone)]
pub struct Helper {
    pub conn: u64,
    pub columns: Vec<u64>,
    pub busy: usize,
    pub speed_ms: u64,
}

fn holds(list: &[u64], value: u64) -> bool {
    let mut index: usize = 0;
    while index < list.len() {
        if list[index] == value {
            return true;
        }
        index += 1;
    }
    false
}

impl Job {
    pub fn new(slot: u64, root: [u8; 32], versioned: &[[u8; 32]], now_ms: u64) -> Job {
        let mut wanted: Vec<[u8; 32]> = Vec::with_capacity(versioned.len());
        wanted.extend_from_slice(versioned);
        Job {
            root: root,
            slot: slot,
            versioned: wanted,
            commitments: None,
            held: Vec::new(),
            waiting: Vec::new(),
            failed: Vec::new(),
            helpers: Vec::new(),
            started_ms: now_ms,
            block_asked_ms: 0,
            asks: 0,
            refused: 0,
            liars: 0,
            recovered: false,
            result: None,
        }
    }

    pub fn report(&self, now_ms: u64) -> JobReport {
        JobReport {
            ms: now_ms.saturating_sub(self.started_ms),
            helpers: self.helpers.len(),
            asks: self.asks,
            refused: self.refused,
            liars: self.liars,
            blobs: self.versioned.len(),
            recovered: self.recovered,
        }
    }

    pub fn has(&self, column: usize) -> bool {
        let mut index: usize = 0;
        while index < self.held.len() {
            if self.held[index].0.index == column {
                return true;
            }
            index += 1;
        }
        false
    }

    fn awaits(&self, column: usize) -> bool {
        let mut index: usize = 0;
        while index < self.waiting.len() {
            if self.waiting[index].0 == column {
                return true;
            }
            index += 1;
        }
        false
    }

    pub fn look_in(&mut self, root: [u8; 32]) {
        self.root = root;
        self.block_asked_ms = 0;
        self.held.clear();
        self.waiting.clear();
        self.failed.clear();
    }

    pub fn fail_helper(&mut self, conn: u64) {
        if !holds(self.failed.as_slice(), conn) {
            self.failed.push(conn);
        }
        self.release(conn);
    }

    pub fn release(&mut self, conn: u64) {
        let mut index: usize = 0;
        while index < self.waiting.len() {
            if self.waiting[index].1 == conn {
                self.waiting.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }

    pub fn accept(&mut self, column: Column, conn: u64) -> bool {
        let mut index: usize = 0;
        while index < self.waiting.len() {
            if self.waiting[index].0 == column.index && self.waiting[index].1 == conn {
                self.waiting.swap_remove(index);
                if !self.has(column.index) {
                    let mut place = self.held.len();
                    while place > 0 && self.held[place - 1].0.index > column.index {
                        place -= 1;
                    }
                    self.held.insert(place, (column, conn));
                }
                return true;
            }
            index += 1;
        }
        false
    }

    pub fn drop_column(&mut self, column: usize) -> Option<u64> {
        let mut index: usize = 0;
        while index < self.held.len() {
            if self.held[index].0.index == column {
                let conn = self.held[index].1;
                self.held.remove(index);
                return Some(conn);
            }
            index += 1;
        }
        None
    }

    pub fn assign(&mut self, helpers: &[Helper]) -> Vec<(u64, Vec<usize>)> {
        let mut plan: Vec<(u64, Vec<usize>)> = Vec::new();
        let covered = self.held.len() + self.waiting.len();
        if covered >= NEEDED {
            return plan;
        }
        let mut missing = NEEDED - covered;
        let mut able: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut index: usize = 0;
        while index < helpers.len() {
            let helper = &helpers[index];
            if helper.busy == 0 && !holds(self.failed.as_slice(), helper.conn) {
                let mut open: Vec<usize> = Vec::new();
                let mut at: usize = 0;
                while at < helper.columns.len() {
                    let column = helper.columns[at] as usize;
                    if column < COLUMNS && !self.has(column) && !self.awaits(column) {
                        open.push(column);
                    }
                    at += 1;
                }
                if !open.is_empty() {
                    able.push((index, open));
                }
            }
            index += 1;
        }
        let mut full: usize = 0;
        index = 0;
        while index < able.len() {
            if able[index].1.len() >= missing {
                full += 1;
            }
            index += 1;
        }
        let split = if full > MOST_HELPERS { MOST_HELPERS } else if full == 0 { 1 } else { full };
        let share = missing.div_ceil(split);
        while missing > 0 && !able.is_empty() {
            let mut best: usize = 0;
            index = 1;
            while index < able.len() {
                let left = able[index].1.len();
                let right = able[best].1.len();
                let wide = left >= missing && right < missing;
                let equal = (left >= missing) == (right >= missing);
                let quicker = helpers[able[index].0].speed_ms < helpers[able[best].0].speed_ms;
                if wide || (equal && left >= missing && quicker) || (equal && left < missing && left > right) {
                    best = index;
                }
                index += 1;
            }
            let (which, open) = able.swap_remove(best);
            let conn = helpers[which].conn;
            let mut asked: Vec<usize> = Vec::new();
            index = 0;
            while index < open.len() && asked.len() < share && missing > 0 {
                if !self.awaits(open[index]) {
                    asked.push(open[index]);
                    self.waiting.push((open[index], conn));
                    missing -= 1;
                }
                index += 1;
            }
            if !asked.is_empty() {
                self.asks += 1;
                if !holds(self.helpers.as_slice(), conn) {
                    self.helpers.push(conn);
                }
                plan.push((conn, asked));
            }
        }
        plan
    }
}
