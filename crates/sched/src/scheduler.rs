#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Ready,
    Executing,
    Executed,
    Settled,
    Aborting,
    Suspended,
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
    halted: bool,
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
        Scheduler { count, execution_index: 0, validation_index: 0, active: 0, status, incarnation, dependents, halted: false }
    }

    pub fn halt(&mut self) {
        self.halted = true;
    }

    pub fn halted(&self) -> bool {
        self.halted
    }

    pub fn preset_executed(&mut self, tx: u32) {
        self.status[tx as usize] = Status::Executed;
    }

    pub fn status(&self, tx: u32) -> Status {
        self.status[tx as usize]
    }

    pub fn incarnation(&self, tx: u32) -> u32 {
        self.incarnation[tx as usize]
    }

    pub fn settle(&mut self, tx: u32) {
        self.status[tx as usize] = Status::Settled;
    }

    pub fn active(&self) -> u32 {
        self.active
    }

    pub fn finished(&self) -> bool {
        self.execution_index >= self.count && self.validation_index >= self.count && self.active == 0
    }

    pub fn next_task(&mut self) -> Task {
        loop {
            if self.validation_index < self.execution_index && self.validation_index < self.count {
                let tx = self.validation_index;
                self.validation_index += 1;
                if self.status[tx as usize] == Status::Executed {
                    self.active += 1;
                    return Task::Validate { tx, incarnation: self.incarnation[tx as usize] };
                }
            } else if !self.halted && self.execution_index < self.count {
                let tx = self.execution_index;
                self.execution_index += 1;
                if self.status[tx as usize] == Status::Ready {
                    self.status[tx as usize] = Status::Executing;
                    self.active += 1;
                    return Task::Execute { tx, incarnation: self.incarnation[tx as usize] };
                }
            } else if self.active == 0 {
                return Task::Done;
            } else {
                return Task::Wait;
            }
        }
    }

    pub fn add_dependency(&mut self, tx: u32, blocker: u32) -> bool {
        if blocker >= tx || matches!(self.status[blocker as usize], Status::Executed | Status::Settled) {
            return false;
        }
        self.status[tx as usize] = Status::Suspended;
        self.dependents[blocker as usize].push(tx);
        self.active -= 1;
        true
    }

    pub fn finish_execution(&mut self, tx: u32, wrote_new_location: bool) -> Task {
        self.status[tx as usize] = Status::Executed;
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
        if self.validation_index > tx {
            if wrote_new_location {
                self.validation_index = tx;
            } else {
                return Task::Validate { tx, incarnation: self.incarnation[tx as usize] };
            }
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
        if aborted {
            self.status[tx as usize] = Status::Ready;
            self.incarnation[tx as usize] += 1;
            if self.validation_index > tx + 1 {
                self.validation_index = tx + 1;
            }
            if self.execution_index > tx && !self.halted {
                self.status[tx as usize] = Status::Executing;
                return Task::Execute { tx, incarnation: self.incarnation[tx as usize] };
            }
        }
        self.active -= 1;
        Task::Wait
    }
}
