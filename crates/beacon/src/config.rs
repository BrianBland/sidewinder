use crate::preset::Preset;
use crate::preset::MAINNET;
use crate::hash::hash_bytes;
use crate::signing;

pub const FAR_FUTURE_EPOCH: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fork {
    Fulu,
    Gloas,
}

impl Fork {
    pub fn is_gloas(self) -> bool {
        self == Fork::Gloas
    }

    pub fn name(self) -> &'static str {
        match self {
            Fork::Fulu => "fulu",
            Fork::Gloas => "gloas",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scheduled {
    pub epoch: u64,
    pub version: [u8; 4],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forks {
    pub genesis: [u8; 4],
    pub capella: [u8; 4],
    pub fulu: Scheduled,
    pub gloas: Scheduled,
}

impl Forks {
    pub fn at(&self, epoch: u64) -> Fork {
        if epoch >= self.gloas.epoch { Fork::Gloas } else { Fork::Fulu }
    }

    pub fn of(&self, fork: Fork) -> Scheduled {
        match fork {
            Fork::Fulu => self.fulu,
            Fork::Gloas => self.gloas,
        }
    }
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
    pub forks: Forks,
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

pub fn blob_limit(limits: &[BlobLimit], epoch: u64) -> BlobLimit {
    let mut found = BlobLimit { epoch: 0, blobs: 0 };
    let mut index: usize = 0;
    while index < limits.len() {
        if limits[index].epoch <= epoch && limits[index].epoch >= found.epoch {
            found = limits[index];
        }
        index += 1;
    }
    found
}

impl Network {
    pub fn mainnet() -> Network {
        Network {
            preset: MAINNET,
            genesis_time: 1_606_824_023,
            slot_ms: 12_000,
            genesis_validators_root: [
                0x4b, 0x36, 0x3d, 0xb9, 0x4e, 0x28, 0x61, 0x20, 0xd7, 0x6e, 0xb9, 0x05, 0x34, 0x0f, 0xdd, 0x4e, 0x54, 0xbf, 0xe9, 0xf0, 0x6b,
                0xf3, 0x3f, 0xf6, 0xcf, 0x5a, 0xd2, 0x7f, 0x51, 0x1b, 0xfe, 0x95,
            ],
            forks: Forks {
                genesis: [0, 0, 0, 0],
                capella: [3, 0, 0, 0],
                fulu: Scheduled { epoch: 411_392, version: [6, 0, 0, 0] },
                gloas: Scheduled { epoch: 505_600, version: [7, 0, 0, 0] },
            },
            blob_schedule: vec![
                BlobLimit { epoch: 364_032, blobs: 9 },
                BlobLimit { epoch: 412_672, blobs: 15 },
                BlobLimit { epoch: 419_072, blobs: 21 },
            ],
            attester_slashings_disabled_epoch: 501_248,
        }
    }

    pub fn sepolia() -> Network {
        Network {
            preset: MAINNET,
            genesis_time: 1_655_733_600,
            slot_ms: 12_000,
            genesis_validators_root: [
                0xd8, 0xea, 0x17, 0x1f, 0x3c, 0x94, 0xae, 0xa2, 0x1e, 0xbc, 0x42, 0xa1, 0xed, 0x61, 0x05, 0x2a, 0xcf, 0x3f, 0x92, 0x09, 0xc0,
                0x0e, 0x4e, 0xfb, 0xaa, 0xdd, 0xac, 0x09, 0xed, 0x9b, 0x80, 0x78,
            ],
            forks: Forks {
                genesis: [0x90, 0, 0, 0x69],
                capella: [0x90, 0, 0, 0x72],
                fulu: Scheduled { epoch: 272_640, version: [0x90, 0, 0, 0x75] },
                gloas: Scheduled { epoch: 353_024, version: [0x90, 0, 0, 0x76] },
            },
            blob_schedule: vec![
                BlobLimit { epoch: 222_464, blobs: 9 },
                BlobLimit { epoch: 274_176, blobs: 15 },
                BlobLimit { epoch: 275_712, blobs: 21 },
            ],
            attester_slashings_disabled_epoch: 373_880,
        }
    }

    pub fn hoodi() -> Network {
        Network {
            preset: MAINNET,
            genesis_time: 1_742_213_400,
            slot_ms: 12_000,
            genesis_validators_root: [
                0x21, 0x2f, 0x13, 0xfc, 0x4d, 0xf0, 0x78, 0xb6, 0xcb, 0x7d, 0xb2, 0x28, 0xf1, 0xc8, 0x30, 0x75, 0x66, 0xdc, 0xec, 0xf9, 0x00,
                0x86, 0x74, 0x01, 0xa9, 0x20, 0x23, 0xd7, 0xba, 0x99, 0xcb, 0x5f,
            ],
            forks: Forks {
                genesis: [0x10, 0, 0x09, 0x10],
                capella: [0x40, 0, 0x09, 0x10],
                fulu: Scheduled { epoch: 50_688, version: [0x70, 0, 0x09, 0x10] },
                gloas: Scheduled { epoch: 143_616, version: [0x80, 0, 0x09, 0x10] },
            },
            blob_schedule: vec![
                BlobLimit { epoch: 2_048, blobs: 9 },
                BlobLimit { epoch: 52_480, blobs: 15 },
                BlobLimit { epoch: 54_016, blobs: 21 },
            ],
            attester_slashings_disabled_epoch: 148_672,
        }
    }

    pub fn epoch_of(&self, slot: u64) -> u64 {
        over(slot, self.preset.slots_per_epoch)
    }

    pub fn period_of(&self, slot: u64) -> u64 {
        over(self.epoch_of(slot), self.preset.epochs_per_sync_committee_period)
    }

    pub fn slots_per_period(&self) -> u64 {
        self.preset.slots_per_epoch.saturating_mul(self.preset.epochs_per_sync_committee_period)
    }

    pub fn slot_at(&self, wall_ms: u64) -> u64 {
        over(wall_ms.saturating_sub(self.genesis_time.saturating_mul(1000)), self.slot_ms)
    }

    pub fn slot_start_ms(&self, slot: u64) -> u64 {
        self.genesis_time.saturating_mul(1000).saturating_add(slot.saturating_mul(self.slot_ms))
    }

    pub fn fork_at(&self, epoch: u64) -> Fork {
        self.forks.at(epoch)
    }

    pub fn fork_of_slot(&self, slot: u64) -> Fork {
        self.fork_at(self.epoch_of(slot))
    }

    pub fn version_at(&self, epoch: u64) -> [u8; 4] {
        self.forks.of(self.fork_at(epoch)).version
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
        signing::fork_data_root(&version, &self.genesis_validators_root)
    }

    pub fn domain(&self, kind: [u8; 4], version: [u8; 4]) -> [u8; 32] {
        signing::domain_of(&kind, &self.fork_data_root(version))
    }

    pub fn digest_at(&self, epoch: u64) -> [u8; 4] {
        let base = self.fork_data_root(self.version_at(epoch));
        let limit = blob_limit(self.blob_schedule.as_slice(), epoch);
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

    fn changes(&self) -> Vec<u64> {
        let mut epochs = vec![self.forks.fulu.epoch, self.forks.gloas.epoch];
        for limit in self.blob_schedule.iter() {
            epochs.push(limit.epoch);
        }
        epochs.retain(|epoch: &u64| *epoch != FAR_FUTURE_EPOCH);
        epochs
    }

    pub fn change_after(&self, epoch: u64) -> Option<u64> {
        let soonest = self.changes().into_iter().filter(|at: &u64| *at > epoch).fold(FAR_FUTURE_EPOCH, |soonest: u64, at: u64| soonest.min(at));
        if soonest == FAR_FUTURE_EPOCH { None } else { Some(soonest) }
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
        for epoch in self.changes() {
            if self.digest_at(epoch) == digest {
                return Some(self.fork_at(epoch));
            }
        }
        None
    }
}
