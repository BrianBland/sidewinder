use crate::hash::hash_bytes;
use crate::hash::hash_pair;

pub const FAR_FUTURE_EPOCH: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fork {
    Phase0,
    Altair,
    Bellatrix,
    Capella,
    Deneb,
    Electra,
    Fulu,
    Gloas,
}

impl Fork {
    pub fn rank(self) -> u32 {
        match self {
            Fork::Phase0 => 0,
            Fork::Altair => 1,
            Fork::Bellatrix => 2,
            Fork::Capella => 3,
            Fork::Deneb => 4,
            Fork::Electra => 5,
            Fork::Fulu => 6,
            Fork::Gloas => 7,
        }
    }

    pub fn at_least(self, other: Fork) -> bool {
        self.rank() >= other.rank()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preset {
    pub slots_per_epoch: u64,
    pub epochs_per_period: u64,
    pub committee_size: usize,
    pub committees_per_slot: usize,
    pub withdrawals_per_payload: u64,
    pub timeliness_committee_size: usize,
}

pub const MAINNET_PRESET: Preset = Preset {
    slots_per_epoch: 32,
    epochs_per_period: 256,
    committee_size: 512,
    committees_per_slot: 64,
    withdrawals_per_payload: 16,
    timeliness_committee_size: 512,
};

pub const MINIMAL_PRESET: Preset = Preset {
    slots_per_epoch: 8,
    epochs_per_period: 8,
    committee_size: 32,
    committees_per_slot: 4,
    withdrawals_per_payload: 4,
    timeliness_committee_size: 16,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scheduled {
    pub fork: Fork,
    pub epoch: u64,
    pub version: [u8; 4],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobLimit {
    pub epoch: u64,
    pub blobs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub preset: Preset,
    pub genesis_time: u64,
    pub slot_ms: u64,
    pub genesis_validators_root: [u8; 32],
    pub forks: Vec<Scheduled>,
    pub blob_schedule: Vec<BlobLimit>,
    pub attester_slashings_disabled_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkId {
    pub digest: [u8; 4],
    pub next_version: [u8; 4],
    pub next_epoch: u64,
}

impl ForkId {
    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        let epoch = self.next_epoch.to_le_bytes();
        let mut index: usize = 0;
        while index < 4 {
            out[index] = self.digest[index];
            out[4 + index] = self.next_version[index];
            index += 1;
        }
        index = 0;
        while index < 8 {
            out[8 + index] = epoch[index];
            index += 1;
        }
        out
    }

    pub fn decode(value: &[u8]) -> Option<ForkId> {
        if value.len() != 16 {
            return None;
        }
        let mut epoch = [0u8; 8];
        let mut index: usize = 0;
        while index < 8 {
            epoch[index] = value[8 + index];
            index += 1;
        }
        Some(ForkId {
            digest: [value[0], value[1], value[2], value[3]],
            next_version: [value[4], value[5], value[6], value[7]],
            next_epoch: u64::from_le_bytes(epoch),
        })
    }
}

pub fn over(value: u64, by: u64) -> u64 {
    if by == 0 { 0 } else { value / by }
}

fn schedule(epochs: [u64; 8], versions: [[u8; 4]; 8]) -> Vec<Scheduled> {
    let order = [Fork::Phase0, Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu, Fork::Gloas];
    let mut out: Vec<Scheduled> = Vec::with_capacity(8);
    let mut index: usize = 0;
    while index < 8 {
        out.push(Scheduled { fork: order[index], epoch: epochs[index], version: versions[index] });
        index += 1;
    }
    out
}

fn counted_versions(first: [u8; 4], position: usize, step: u8) -> [[u8; 4]; 8] {
    let mut out = [first; 8];
    let start = match first.get(position) {
        Some(byte) => *byte,
        None => 0,
    };
    let mut index: usize = 0;
    let mut added: u8 = 0;
    while index < 8 {
        if let Some(byte) = out[index].get_mut(position) {
            *byte = start.wrapping_add(added);
        }
        added = added.wrapping_add(step);
        index += 1;
    }
    out
}

fn sepolia_versions() -> [[u8; 4]; 8] {
    let mut out = counted_versions([0x90, 0, 0, 0x6f], 3, 1);
    out[0][3] = 0x69;
    out
}

fn blob_limits(electra: u64, second: u64, third: u64) -> Vec<BlobLimit> {
    let mut out: Vec<BlobLimit> = Vec::with_capacity(3);
    out.push(BlobLimit { epoch: electra, blobs: 9 });
    out.push(BlobLimit { epoch: second, blobs: 15 });
    out.push(BlobLimit { epoch: third, blobs: 21 });
    out
}

impl Network {
    pub fn mainnet() -> Network {
        Network {
            preset: MAINNET_PRESET,
            genesis_time: 1_606_824_023,
            slot_ms: 12_000,
            genesis_validators_root: [
                0x4b, 0x36, 0x3d, 0xb9, 0x4e, 0x28, 0x61, 0x20, 0xd7, 0x6e, 0xb9, 0x05, 0x34, 0x0f, 0xdd, 0x4e, 0x54, 0xbf, 0xe9, 0xf0, 0x6b,
                0xf3, 0x3f, 0xf6, 0xcf, 0x5a, 0xd2, 0x7f, 0x51, 0x1b, 0xfe, 0x95,
            ],
            forks: schedule([0, 74_240, 144_896, 194_048, 269_568, 364_032, 411_392, 505_600], counted_versions([0, 0, 0, 0], 0, 1)),
            blob_schedule: blob_limits(364_032, 412_672, 419_072),
            attester_slashings_disabled_epoch: 501_248,
        }
    }

    pub fn sepolia() -> Network {
        Network {
            preset: MAINNET_PRESET,
            genesis_time: 1_655_733_600,
            slot_ms: 12_000,
            genesis_validators_root: [
                0xd8, 0xea, 0x17, 0x1f, 0x3c, 0x94, 0xae, 0xa2, 0x1e, 0xbc, 0x42, 0xa1, 0xed, 0x61, 0x05, 0x2a, 0xcf, 0x3f, 0x92, 0x09, 0xc0,
                0x0e, 0x4e, 0xfb, 0xaa, 0xdd, 0xac, 0x09, 0xed, 0x9b, 0x80, 0x78,
            ],
            forks: schedule([0, 50, 100, 56_832, 132_608, 222_464, 272_640, 353_024], sepolia_versions()),
            blob_schedule: blob_limits(222_464, 274_176, 275_712),
            attester_slashings_disabled_epoch: 373_880,
        }
    }

    pub fn hoodi() -> Network {
        Network {
            preset: MAINNET_PRESET,
            genesis_time: 1_742_213_400,
            slot_ms: 12_000,
            genesis_validators_root: [
                0x21, 0x2f, 0x13, 0xfc, 0x4d, 0xf0, 0x78, 0xb6, 0xcb, 0x7d, 0xb2, 0x28, 0xf1, 0xc8, 0x30, 0x75, 0x66, 0xdc, 0xec, 0xf9, 0x00,
                0x86, 0x74, 0x01, 0xa9, 0x20, 0x23, 0xd7, 0xba, 0x99, 0xcb, 0x5f,
            ],
            forks: schedule([0, 0, 0, 0, 0, 2_048, 50_688, 143_616], counted_versions([0x10, 0, 0x09, 0x10], 0, 0x10)),
            blob_schedule: blob_limits(2_048, 52_480, 54_016),
            attester_slashings_disabled_epoch: 148_672,
        }
    }

    pub fn epoch_of(&self, slot: u64) -> u64 {
        over(slot, self.preset.slots_per_epoch)
    }

    pub fn period_of(&self, slot: u64) -> u64 {
        over(self.epoch_of(slot), self.preset.epochs_per_period)
    }

    pub fn slots_per_period(&self) -> u64 {
        self.preset.slots_per_epoch.saturating_mul(self.preset.epochs_per_period)
    }

    pub fn slot_at(&self, wall_ms: u64) -> u64 {
        over(wall_ms.saturating_sub(self.genesis_time.saturating_mul(1000)), self.slot_ms)
    }

    pub fn slot_start_ms(&self, slot: u64) -> u64 {
        self.genesis_time.saturating_mul(1000).saturating_add(slot.saturating_mul(self.slot_ms))
    }

    fn scheduled_at(&self, epoch: u64) -> Scheduled {
        let mut found = Scheduled { fork: Fork::Phase0, epoch: 0, version: [0, 0, 0, 0] };
        let mut index: usize = 0;
        while index < self.forks.len() {
            if self.forks[index].epoch <= epoch {
                found = self.forks[index];
            }
            index += 1;
        }
        found
    }

    pub fn fork_at(&self, epoch: u64) -> Fork {
        self.scheduled_at(epoch).fork
    }

    pub fn fork_of_slot(&self, slot: u64) -> Fork {
        self.fork_at(self.epoch_of(slot))
    }

    pub fn fork_epoch(&self, fork: Fork) -> u64 {
        let mut index: usize = 0;
        while index < self.forks.len() {
            if self.forks[index].fork == fork {
                return self.forks[index].epoch;
            }
            index += 1;
        }
        FAR_FUTURE_EPOCH
    }

    pub fn version_at(&self, epoch: u64) -> [u8; 4] {
        self.scheduled_at(epoch).version
    }

    pub fn blob_limit_at(&self, epoch: u64) -> BlobLimit {
        let mut found = BlobLimit { epoch: 0, blobs: 0 };
        let mut index: usize = 0;
        while index < self.blob_schedule.len() {
            if self.blob_schedule[index].epoch <= epoch {
                found = self.blob_schedule[index];
            }
            index += 1;
        }
        found
    }

    pub fn most_blobs(&self) -> u64 {
        let mut most: u64 = 0;
        let mut index: usize = 0;
        while index < self.blob_schedule.len() {
            if self.blob_schedule[index].blobs > most {
                most = self.blob_schedule[index].blobs;
            }
            index += 1;
        }
        most
    }

    pub fn fork_data_root(&self, version: [u8; 4]) -> [u8; 32] {
        let mut left = [0u8; 32];
        let mut index: usize = 0;
        while index < 4 {
            left[index] = version[index];
            index += 1;
        }
        hash_pair(&left, &self.genesis_validators_root)
    }

    pub fn domain(&self, kind: [u8; 4], version: [u8; 4]) -> [u8; 32] {
        let root = self.fork_data_root(version);
        let mut out = [0u8; 32];
        let mut index: usize = 0;
        while index < 4 {
            out[index] = kind[index];
            index += 1;
        }
        index = 0;
        while index < 28 {
            out[4 + index] = root[index];
            index += 1;
        }
        out
    }

    pub fn digest_at(&self, epoch: u64) -> [u8; 4] {
        let base = self.fork_data_root(self.version_at(epoch));
        if !self.fork_at(epoch).at_least(Fork::Fulu) {
            return [base[0], base[1], base[2], base[3]];
        }
        let limit = self.blob_limit_at(epoch);
        let mut plain = [0u8; 16];
        let first = limit.epoch.to_le_bytes();
        let second = limit.blobs.to_le_bytes();
        let mut index: usize = 0;
        while index < 8 {
            plain[index] = first[index];
            plain[8 + index] = second[index];
            index += 1;
        }
        let mask = hash_bytes(plain.as_slice());
        [base[0] ^ mask[0], base[1] ^ mask[1], base[2] ^ mask[2], base[3] ^ mask[3]]
    }

    pub fn change_after(&self, epoch: u64) -> Option<u64> {
        let mut soonest: Option<u64> = None;
        let mut index: usize = 0;
        while index < self.forks.len() + self.blob_schedule.len() {
            let at = if index < self.forks.len() { self.forks[index].epoch } else { self.blob_schedule[index - self.forks.len()].epoch };
            let nearer = match soonest {
                Some(best) => at < best,
                None => true,
            };
            if at > epoch && at != FAR_FUTURE_EPOCH && nearer {
                soonest = Some(at);
            }
            index += 1;
        }
        soonest
    }

    pub fn fork_id_at(&self, epoch: u64) -> ForkId {
        let digest = self.digest_at(epoch);
        match self.change_after(epoch) {
            Some(next) => ForkId { digest: digest, next_version: self.version_at(next), next_epoch: next },
            None => ForkId { digest: digest, next_version: self.version_at(epoch), next_epoch: FAR_FUTURE_EPOCH },
        }
    }

    pub fn next_digest_at(&self, epoch: u64) -> [u8; 4] {
        match self.change_after(epoch) {
            Some(next) => self.digest_at(next),
            None => [0, 0, 0, 0],
        }
    }

    pub fn fork_of_digest(&self, digest: [u8; 4]) -> Option<Fork> {
        let mut index: usize = 0;
        while index < self.forks.len() + self.blob_schedule.len() {
            let epoch = if index < self.forks.len() { self.forks[index].epoch } else { self.blob_schedule[index - self.forks.len()].epoch };
            if epoch != FAR_FUTURE_EPOCH && self.digest_at(epoch) == digest {
                return Some(self.fork_at(epoch));
            }
            index += 1;
        }
        None
    }
}
