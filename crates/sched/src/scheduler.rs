#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Ready,
    Executing,
    Executed,
    Settled,
    Aborting,
    Suspended,
    Kept,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Task {
    Execute { tx: u32, incarnation: u32 },
    Validate { tx: u32, incarnation: u32 },
    Wait,
    Done,
}

pub struct Scheduler {
    count: u32,
    execution_index: u32,
    validation_index: u32,
    active: u32,
    status: Vec<Status>,
    incarnation: Vec<u32>,
    dependents: Vec<Vec<u32>>,
    doubted: Vec<bool>,
    checking: Vec<u32>,
    halted: bool,
    resting: bool,
    kept: u32,
    owed: u32,
}

impl Scheduler {
    pub fn new(count: u32) -> Scheduler {
        let mut status: Vec<Status> = Vec::with_capacity(count as usize);
        let mut incarnation: Vec<u32> = Vec::with_capacity(count as usize);
        let mut dependents: Vec<Vec<u32>> = Vec::with_capacity(count as usize);
        let mut index: u32 = 0;
        while index < count {
            status.push(Status::Ready);
            incarnation.push(0);
            dependents.push(Vec::new());
            index += 1;
        }
        Scheduler { count, execution_index: 0, validation_index: 0, active: 0, status, incarnation, dependents, doubted: vec![false; count as usize], checking: vec![0; count as usize], halted: false, resting: false, kept: 0, owed: 0 }
    }

    pub fn hold(&mut self) {
        self.owed = self.count;
    }

    pub fn halt(&mut self) {
        self.halted = true;
    }

    pub fn rest(&mut self) {
        self.resting = true;
    }

    pub fn resume_after(&mut self, renewed: Option<u32>) {
        self.resting = false;
        if let Some(tx) = renewed {
            for reader in tx + 1..self.execution_index.min(self.count) {
                self.doubt(reader);
            }
        }
    }

    pub fn doubt(&mut self, tx: u32) {
        self.doubted[tx as usize] = true;
        self.validation_index = self.validation_index.min(tx);
    }

    pub fn halted(&self) -> bool {
        self.halted
    }

    pub fn preset_executed(&mut self, tx: u32) {
        self.status[tx as usize] = Status::Executed;
        self.doubt(tx);
    }

    pub fn keep(&mut self, tx: u32) {
        self.status[tx as usize] = Status::Kept;
        self.kept += 1;
    }

    pub fn release(&mut self, tx: u32) {
        if self.status[tx as usize] == Status::Kept {
            self.status[tx as usize] = Status::Ready;
            self.kept -= 1;
            if self.execution_index > tx {
                self.execution_index = tx;
            }
        }
    }

    pub fn settle_kept(&mut self, from: u32, to: u32) {
        for tx in from..to {
            self.settle(tx);
            self.kept -= 1;
            self.resume(tx);
        }
    }

    pub fn more(&self) -> bool {
        self.execution_index < self.count || self.validation_index < self.execution_index.min(self.count)
    }

    pub fn stalled(&self) -> bool {
        self.active == 0 && !self.halted && !self.resting && !self.more()
    }

    pub fn status(&self, tx: u32) -> Status {
        self.status[tx as usize]
    }

    pub fn incarnation(&self, tx: u32) -> u32 {
        self.incarnation[tx as usize]
    }

    pub fn staffed(&self) -> bool {
        !self.halted && !self.resting && (self.active > 0 || self.more() || self.kept > 0 || self.owed > 0)
    }

    pub fn doubted(&self, tx: u32) -> bool {
        self.doubted[tx as usize] || self.checking[tx as usize] > 0
    }

    pub fn settle(&mut self, tx: u32) {
        self.status[tx as usize] = Status::Settled;
        self.owed = self.owed.saturating_sub(1);
    }

    pub fn active(&self) -> u32 {
        self.active
    }

    pub fn finished(&self) -> bool {
        self.execution_index >= self.count && self.validation_index >= self.count && self.active == 0 && self.kept == 0 && self.owed == 0
    }

    pub fn next_task(&mut self) -> Task {
        if self.resting && !self.halted {
            return Task::Wait;
        }
        loop {
            if self.validation_index < self.execution_index && self.validation_index < self.count {
                let tx = self.validation_index;
                self.validation_index += 1;
                if self.status[tx as usize] == Status::Executed && self.doubted[tx as usize] {
                    self.active += 1;
                    return self.validate(tx);
                }
            } else if !self.halted && self.execution_index < self.count {
                let tx = self.execution_index;
                self.execution_index += 1;
                if self.status[tx as usize] == Status::Ready {
                    self.active += 1;
                    return self.execute(tx);
                }
            } else if self.active == 0 && ((self.kept == 0 && self.owed == 0) || self.halted) {
                return Task::Done;
            } else {
                return Task::Wait;
            }
        }
    }

    fn validate(&mut self, tx: u32) -> Task {
        self.doubted[tx as usize] = false;
        self.checking[tx as usize] += 1;
        Task::Validate { tx, incarnation: self.incarnation[tx as usize] }
    }

    fn execute(&mut self, tx: u32) -> Task {
        self.status[tx as usize] = Status::Executing;
        self.doubted[tx as usize] = false;
        Task::Execute { tx, incarnation: self.incarnation[tx as usize] }
    }

    pub fn owns(&self, tx: u32, incarnation: u32) -> bool {
        self.status[tx as usize] == Status::Executing && self.incarnation[tx as usize] == incarnation
    }

    pub fn withdraw(&mut self) {
        self.active -= 1;
    }

    pub fn add_dependency(&mut self, tx: u32, incarnation: u32, blocker: u32) -> bool {
        if !self.owns(tx, incarnation) {
            self.withdraw();
            return true;
        }
        if blocker >= tx || matches!(self.status[blocker as usize], Status::Executed | Status::Settled) {
            return false;
        }
        self.status[tx as usize] = Status::Suspended;
        self.dependents[blocker as usize].push(tx);
        self.active -= 1;
        true
    }

    pub fn claim(&mut self, tx: u32, race: bool) -> Option<u32> {
        match self.status[tx as usize] {
            _ if self.halted => return None,
            Status::Ready | Status::Suspended => {}
            Status::Executing if race => self.incarnation[tx as usize] += 1,
            Status::Executed => self.incarnation[tx as usize] += 1,
            _ => return None,
        }
        self.status[tx as usize] = Status::Executing;
        self.active += 1;
        Some(self.incarnation[tx as usize])
    }

    pub fn give_back(&mut self, tx: u32) {
        self.status[tx as usize] = Status::Ready;
        self.incarnation[tx as usize] += 1;
        if self.execution_index > tx {
            self.execution_index = tx;
        }
        self.active -= 1;
    }

    pub fn land(&mut self, tx: u32, readers: &[u32]) {
        self.settle(tx);
        self.resume(tx);
        self.doubt_all(readers);
        self.active -= 1;
    }

    pub fn doubt_all(&mut self, readers: &[u32]) {
        for reader in readers {
            self.doubt(*reader);
        }
    }

    fn resume(&mut self, tx: u32) {
        let waiting = std::mem::replace(&mut self.dependents[tx as usize], Vec::new());
        let mut index: usize = 0;
        while index < waiting.len() {
            let resumed = waiting[index];
            if self.status[resumed as usize] == Status::Suspended {
                self.status[resumed as usize] = Status::Ready;
                self.incarnation[resumed as usize] += 1;
                if resumed < self.execution_index {
                    self.execution_index = resumed;
                }
            }
            index += 1;
        }
    }

    pub fn finish_execution(&mut self, tx: u32, incarnation: u32, overtaken: bool, readers: &[u32]) -> Task {
        self.doubt_all(readers);
        if !self.owns(tx, incarnation) {
            self.withdraw();
            return Task::Wait;
        }
        self.status[tx as usize] = Status::Executed;
        self.resume(tx);
        if overtaken || self.doubted[tx as usize] {
            return self.validate(tx);
        }
        self.active -= 1;
        Task::Wait
    }

    pub fn try_validation_abort(&mut self, tx: u32, incarnation: u32) -> bool {
        if self.status[tx as usize] == Status::Executed && self.incarnation[tx as usize] == incarnation {
            self.status[tx as usize] = Status::Aborting;
            return true;
        }
        false
    }

    pub fn finish_validation(&mut self, tx: u32, aborted: bool) -> Task {
        self.checking[tx as usize] -= 1;
        if aborted {
            self.status[tx as usize] = Status::Ready;
            self.incarnation[tx as usize] += 1;
            if self.execution_index > tx && !self.halted {
                if self.resting {
                    self.execution_index = tx;
                } else {
                    return self.execute(tx);
                }
            }
        }
        self.active -= 1;
        Task::Wait
    }
}
