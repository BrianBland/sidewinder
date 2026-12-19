use std::collections::HashMap;

const SALTS: [u32; 8] = [0x47b6_137b, 0x4497_4d91, 0x8824_ad5b, 0xa2b7_289d, 0x7054_95c7, 0x2df1_424b, 0x9efc_4947, 0x5c6b_fb31];
const BITS_PER_KEY: u64 = 12;
const HEAT_LIMIT: usize = 1 << 16;

pub struct Filter {
    words: Vec<u32>,
    blocks: u64,
}

fn block_of(key: &[u8; 32], blocks: u64) -> usize {
    let head = u64::from_le_bytes([key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15]]);
    ((head as u128 * blocks as u128) >> 64) as usize
}

fn mix_of(key: &[u8; 32]) -> u32 {
    u32::from_le_bytes([key[28], key[29], key[30], key[31]])
}

impl Filter {
    pub fn with_capacity(keys: u64) -> Filter {
        let mut blocks = (keys * BITS_PER_KEY + 255) / 256;
        if blocks == 0 {
            blocks = 1;
        }
        let mut words: Vec<u32> = Vec::new();
        words.resize(blocks as usize * 8, 0u32);
        Filter { words, blocks }
    }

    pub fn bytes(&self) -> usize {
        self.words.len() * 4
    }

    pub fn insert(&mut self, key: &[u8; 32]) {
        let at = block_of(key, self.blocks) * 8;
        let mix = mix_of(key);
        let mut lane = 0usize;
        while lane < 8 {
            self.words[at + lane] |= 1u32 << (mix.wrapping_mul(SALTS[lane]) >> 27);
            lane += 1;
        }
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        let at = block_of(key, self.blocks) * 8;
        let mix = mix_of(key);
        let mut lane = 0usize;
        while lane < 8 {
            if self.words[at + lane] & (1u32 << (mix.wrapping_mul(SALTS[lane]) >> 27)) == 0 {
                return false;
            }
            lane += 1;
        }
        true
    }
}

pub struct Build {
    pub account: [u8; 32],
    pub base: u64,
    pub bits: u8,
    pub bucket: u64,
    pub overflow: Vec<(u64, u64)>,
    pub filter: Filter,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SieveStats {
    pub filters: u64,
    pub bytes: u64,
    pub answered: u64,
    pub built: u64,
    pub dropped: u64,
    pub restarts: u64,
    pub pages: u64,
}

pub struct Sieve {
    pub budget: usize,
    pub answering: bool,
    used: usize,
    filters: HashMap<[u8; 32], Filter>,
    pub building: Option<Build>,
    heat: HashMap<[u8; 32], u32>,
    floor: u32,
    ready: Vec<[u8; 32]>,
    pub stats: SieveStats,
}

impl Sieve {
    pub fn new(budget: usize, floor: u32) -> Sieve {
        Sieve {
            budget,
            answering: true,
            used: 0,
            filters: HashMap::new(),
            building: None,
            heat: HashMap::new(),
            floor: if floor == 0 { 1 } else { floor },
            ready: Vec::new(),
            stats: SieveStats { filters: 0, bytes: 0, answered: 0, built: 0, dropped: 0, restarts: 0, pages: 0 },
        }
    }

    pub fn absent(&mut self, account: &[u8; 32], slot: &[u8; 32]) -> bool {
        if !self.answering {
            return false;
        }
        match self.filters.get(account) {
            Some(filter) => {
                if filter.contains(slot) {
                    false
                } else {
                    self.stats.answered += 1;
                    true
                }
            }
            None => false,
        }
    }

    pub fn insert(&mut self, account: &[u8; 32], slot: &[u8; 32]) {
        if let Some(filter) = self.filters.get_mut(account) {
            filter.insert(slot);
        }
        if let Some(build) = self.building.as_mut() {
            if build.account == *account {
                build.filter.insert(slot);
            }
        }
    }

    pub fn drop_account(&mut self, account: &[u8; 32]) {
        if let Some(filter) = self.filters.remove(account) {
            self.used -= filter.bytes();
            self.stats.dropped += 1;
        }
        let cancel = match &self.building {
            Some(build) => build.account == *account,
            None => false,
        };
        if cancel {
            self.building = None;
        }
    }

    pub fn warm(&mut self, account: &[u8; 32]) {
        if self.budget == 0 || self.filters.contains_key(account) {
            return;
        }
        if self.heat.len() >= HEAT_LIMIT && !self.heat.contains_key(account) {
            self.heat.clear();
            self.ready.clear();
        }
        let heat = self.heat.entry(*account).or_insert(0);
        *heat += 1;
        if *heat == self.floor {
            self.ready.push(*account);
        }
    }

    pub fn hottest(&mut self) -> Option<[u8; 32]> {
        let mut best: Option<(usize, u32)> = None;
        let mut index = 0usize;
        while index < self.ready.len() {
            let account = self.ready[index];
            let heat = match self.heat.get(&account) {
                Some(heat) if *heat >= self.floor && !self.filters.contains_key(&account) => *heat,
                _ => {
                    self.ready.swap_remove(index);
                    continue;
                }
            };
            let better = match best {
                Some((_, top)) => heat > top,
                None => true,
            };
            if better {
                best = Some((index, heat));
            }
            index += 1;
        }
        match best {
            Some((index, _)) => Some(self.ready[index]),
            None => None,
        }
    }

    pub fn forget(&mut self, account: &[u8; 32]) {
        self.heat.remove(account);
    }

    pub fn fits(&self, bytes: usize) -> bool {
        self.used + bytes <= self.budget
    }

    pub fn install(&mut self, build: Build) {
        self.heat.remove(&build.account);
        self.used += build.filter.bytes();
        self.stats.built += 1;
        self.filters.insert(build.account, build.filter);
    }

    pub fn snapshot(&self) -> SieveStats {
        let mut stats = self.stats;
        stats.filters = self.filters.len() as u64;
        stats.bytes = self.used as u64;
        stats
    }
}
