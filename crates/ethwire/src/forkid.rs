pub const BASE_MAINNET_CHAIN_ID: u64 = 8453;
pub const BASE_MAINNET_GENESIS_HASH: [u8; 32] = [
    0xf7, 0x12, 0xaa, 0x92, 0x41, 0xcc, 0x24, 0x36, 0x9b, 0x14, 0x3c, 0xf6, 0xdc, 0xe8, 0x5f, 0x09, 0x02, 0xa9, 0x73, 0x1e, 0x70, 0xd6,
    0x68, 0x18, 0xa3, 0xa5, 0x84, 0x5b, 0x29, 0x6c, 0x73, 0xdd,
];
pub const BASE_MAINNET_GENESIS_TIMESTAMP: u64 = 1_686_789_347;
pub const BASE_MAINNET_TIME_FORKS: [u64; 11] = [
    1_704_992_401,
    1_710_374_401,
    1_720_627_201,
    1_726_070_401,
    1_736_445_601,
    1_746_806_401,
    1_764_691_201,
    1_779_991_200,
    1_782_410_400,
    1_790_791_200,
    1_793_901_600,
];
pub const LEGACY_TIMESTAMP_THRESHOLD: u64 = 1_438_269_973;

const POLYNOMIAL: u32 = 0xedb8_8320;

pub fn crc32_append(checksum: u32, data: &[u8]) -> u32 {
    let mut state = !checksum;
    let mut index: usize = 0;
    while index < data.len() {
        state ^= data[index] as u32;
        let mut bit: usize = 0;
        while bit < 8 {
            if (state & 1) == 1 {
                state = (state >> 1) ^ POLYNOMIAL;
            } else {
                state >>= 1;
            }
            bit += 1;
        }
        index += 1;
    }
    !state
}

pub fn crc32(data: &[u8]) -> u32 {
    crc32_append(0, data)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ForkId {
    pub hash: [u8; 4],
    pub next: u64,
}

#[derive(Clone, Copy)]
pub struct Schedule<'a> {
    pub genesis_hash: [u8; 32],
    pub genesis_timestamp: u64,
    pub block_forks: &'a [u64],
    pub time_forks: &'a [u64],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reject {
    RemoteStale,
    LocalIncompatibleOrStale,
}

pub fn base_mainnet() -> Schedule<'static> {
    Schedule {
        genesis_hash: BASE_MAINNET_GENESIS_HASH,
        genesis_timestamp: BASE_MAINNET_GENESIS_TIMESTAMP,
        block_forks: &[],
        time_forks: &BASE_MAINNET_TIME_FORKS,
    }
}

struct Walk<'a> {
    schedule: Schedule<'a>,
    in_time: bool,
    at: usize,
    last: u64,
}

struct Step {
    fork: u64,
    by_time: bool,
}

impl<'a> Walk<'a> {
    fn new(schedule: &Schedule<'a>) -> Walk<'a> {
        Walk { schedule: *schedule, in_time: false, at: 0, last: 0 }
    }

    fn next(&mut self) -> Option<Step> {
        if !self.in_time {
            while self.at < self.schedule.block_forks.len() {
                let fork = self.schedule.block_forks[self.at];
                self.at += 1;
                if fork != self.last {
                    self.last = fork;
                    return Some(Step { fork: fork, by_time: false });
                }
            }
            self.in_time = true;
            self.at = 0;
        }
        while self.at < self.schedule.time_forks.len() {
            let fork = self.schedule.time_forks[self.at];
            self.at += 1;
            if fork > self.schedule.genesis_timestamp && fork != self.last {
                self.last = fork;
                return Some(Step { fork: fork, by_time: true });
            }
        }
        None
    }
}

pub fn fork_id<'a>(schedule: &Schedule<'a>, head_number: u64, head_timestamp: u64) -> ForkId {
    let mut checksum = crc32(&schedule.genesis_hash);
    let mut walk = Walk::new(schedule);
    loop {
        let step = match walk.next() {
            Some(step) => step,
            None => return ForkId { hash: checksum.to_be_bytes(), next: 0 },
        };
        let head = if step.by_time { head_timestamp } else { head_number };
        if head < step.fork {
            return ForkId { hash: checksum.to_be_bytes(), next: step.fork };
        }
        checksum = crc32_append(checksum, &step.fork.to_be_bytes());
    }
}

fn next_has_passed(by_time: bool, head_number: u64, head_timestamp: u64, next: u64) -> bool {
    if by_time {
        return head_timestamp >= next;
    }
    head_number >= next || (next > LEGACY_TIMESTAMP_THRESHOLD && head_timestamp >= next)
}

pub fn validate<'a>(schedule: &Schedule<'a>, head_number: u64, head_timestamp: u64, remote: &ForkId) -> Result<(), Reject> {
    let mut walk = Walk::new(schedule);
    let mut state = crc32(&schedule.genesis_hash);
    let mut behind_us = true;
    let mut any_by_time = false;
    loop {
        let step = walk.next();
        let passed = match &step {
            Some(step) => behind_us && (if step.by_time { head_timestamp } else { head_number }) >= step.fork,
            None => false,
        };
        if state.to_be_bytes() == remote.hash {
            if passed {
                let fork = match &step {
                    Some(step) => step.fork,
                    None => 0,
                };
                if fork == remote.next {
                    return Ok(());
                }
                return Err(Reject::RemoteStale);
            }
            if !behind_us {
                return Ok(());
            }
            let by_time = match &step {
                Some(step) => step.by_time,
                None => any_by_time,
            };
            if remote.next != 0 && next_has_passed(by_time, head_number, head_timestamp, remote.next) {
                return Err(Reject::LocalIncompatibleOrStale);
            }
            return Ok(());
        }
        let step = match step {
            Some(step) => step,
            None => return Err(Reject::LocalIncompatibleOrStale),
        };
        if !passed {
            behind_us = false;
        }
        any_by_time = any_by_time || step.by_time;
        state = crc32_append(state, &step.fork.to_be_bytes());
    }
}
