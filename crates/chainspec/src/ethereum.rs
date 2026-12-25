#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlobParams {
    pub target: u64,
    pub max: u64,
    pub fraction: u64,
}

pub const CANCUN_BLOBS: BlobParams = BlobParams { target: 3, max: 6, fraction: 3_338_477 };
pub const PRAGUE_BLOBS: BlobParams = BlobParams { target: 6, max: 9, fraction: 5_007_716 };
pub const BPO1_BLOBS: BlobParams = BlobParams { target: 10, max: 15, fraction: 8_346_193 };
pub const BPO2_BLOBS: BlobParams = BlobParams { target: 14, max: 21, fraction: 11_684_671 };

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum EthereumFork {
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
    Amsterdam,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EthereumConfig {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub genesis_time: u64,
    pub deposit_contract: [u8; 20],
    pub block_forks: Vec<u64>,
    pub shanghai: Option<u64>,
    pub cancun: Option<u64>,
    pub prague: Option<u64>,
    pub osaka: Option<u64>,
    pub amsterdam: Option<u64>,
    pub blobs: Vec<(u64, BlobParams)>,
}

const DEPOSIT_CONTRACT: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x21, 0x9a, 0xb5, 0x40, 0x35, 0x6c, 0xbb, 0x83, 0x9c, 0xbe, 0x05, 0x30, 0x3d, 0x77, 0x05, 0xfa,
];
const SEPOLIA_DEPOSIT_CONTRACT: [u8; 20] = [
    0x7f, 0x02, 0xc3, 0xe3, 0xc9, 0x8b, 0x13, 0x30, 0x55, 0xb8, 0xb3, 0x48, 0xb2, 0xac, 0x62, 0x56, 0x69, 0xed, 0x29, 0x5d,
];
const MAINNET_GENESIS: [u8; 32] = [
    0xd4, 0xe5, 0x67, 0x40, 0xf8, 0x76, 0xae, 0xf8, 0xc0, 0x10, 0xb8, 0x6a, 0x40, 0xd5, 0xf5, 0x67, 0x45, 0xa1, 0x18, 0xd0, 0x90, 0x6a,
    0x34, 0xe6, 0x9a, 0xec, 0x8c, 0x0d, 0xb1, 0xcb, 0x8f, 0xa3,
];
const SEPOLIA_GENESIS: [u8; 32] = [
    0x25, 0xa5, 0xcc, 0x10, 0x6e, 0xea, 0x71, 0x38, 0xac, 0xab, 0x33, 0x23, 0x1d, 0x71, 0x60, 0xd6, 0x9c, 0xb7, 0x77, 0xee, 0x0c, 0x2c,
    0x55, 0x3f, 0xcd, 0xdf, 0x51, 0x38, 0x99, 0x3e, 0x6d, 0xd9,
];
const HOODI_GENESIS: [u8; 32] = [
    0xbb, 0xe3, 0x12, 0x86, 0x8b, 0x37, 0x6a, 0x30, 0x01, 0x69, 0x2a, 0x64, 0x6d, 0xd2, 0xd7, 0xd1, 0xe4, 0x40, 0x63, 0x80, 0xdf, 0xd8,
    0x6b, 0x98, 0xaa, 0x8a, 0x34, 0xd1, 0x55, 0x7c, 0x97, 0x1b,
];

fn reached(at: Option<u64>, time: u64) -> bool {
    at.is_some_and(|at| at <= time)
}

impl EthereumConfig {
    pub fn mainnet() -> EthereumConfig {
        EthereumConfig {
            chain_id: 1,
            genesis_hash: MAINNET_GENESIS,
            genesis_time: 0,
            deposit_contract: DEPOSIT_CONTRACT,
            block_forks: vec![
                1_150_000, 1_920_000, 2_463_000, 2_675_000, 4_370_000, 7_280_000, 9_069_000, 9_200_000, 12_244_000, 12_965_000, 13_773_000, 15_050_000,
            ],
            shanghai: Some(1_681_338_455),
            cancun: Some(1_710_338_135),
            prague: Some(1_746_612_311),
            osaka: Some(1_764_798_551),
            amsterdam: Some(1_800_974_423),
            blobs: vec![(1_710_338_135, CANCUN_BLOBS), (1_746_612_311, PRAGUE_BLOBS), (1_765_290_071, BPO1_BLOBS), (1_767_747_671, BPO2_BLOBS)],
        }
    }

    pub fn sepolia() -> EthereumConfig {
        EthereumConfig {
            chain_id: 11_155_111,
            genesis_hash: SEPOLIA_GENESIS,
            genesis_time: 1_633_267_481,
            deposit_contract: SEPOLIA_DEPOSIT_CONTRACT,
            block_forks: vec![1_735_371],
            shanghai: Some(1_677_557_088),
            cancun: Some(1_706_655_072),
            prague: Some(1_741_159_776),
            osaka: Some(1_760_427_360),
            amsterdam: Some(1_791_294_816),
            blobs: vec![(1_706_655_072, CANCUN_BLOBS), (1_741_159_776, PRAGUE_BLOBS), (1_761_017_184, BPO1_BLOBS), (1_761_607_008, BPO2_BLOBS)],
        }
    }

    pub fn hoodi() -> EthereumConfig {
        EthereumConfig {
            chain_id: 560_048,
            genesis_hash: HOODI_GENESIS,
            genesis_time: 1_742_212_800,
            deposit_contract: DEPOSIT_CONTRACT,
            block_forks: Vec::new(),
            shanghai: Some(0),
            cancun: Some(0),
            prague: Some(1_742_999_832),
            osaka: Some(1_761_677_592),
            amsterdam: Some(1_797_361_944),
            blobs: vec![(0, CANCUN_BLOBS), (1_742_999_832, PRAGUE_BLOBS), (1_762_365_720, BPO1_BLOBS), (1_762_955_544, BPO2_BLOBS)],
        }
    }

    pub fn by_chain_id(chain_id: u64) -> Option<EthereumConfig> {
        match chain_id {
            1 => Some(EthereumConfig::mainnet()),
            11_155_111 => Some(EthereumConfig::sepolia()),
            560_048 => Some(EthereumConfig::hoodi()),
            _ => None,
        }
    }

    pub fn fork_at(&self, time: u64) -> EthereumFork {
        if reached(self.amsterdam, time) {
            EthereumFork::Amsterdam
        } else if reached(self.osaka, time) {
            EthereumFork::Osaka
        } else if reached(self.prague, time) {
            EthereumFork::Prague
        } else if reached(self.cancun, time) {
            EthereumFork::Cancun
        } else if reached(self.shanghai, time) {
            EthereumFork::Shanghai
        } else {
            EthereumFork::Paris
        }
    }

    pub fn blobs_at(&self, time: u64) -> Option<BlobParams> {
        let mut found: Option<BlobParams> = None;
        for (from, params) in self.blobs.iter() {
            if *from <= time {
                found = Some(*params);
            }
        }
        found
    }

    pub fn time_forks(&self) -> Vec<u64> {
        let mut times: Vec<u64> = [self.shanghai, self.cancun, self.prague, self.osaka, self.amsterdam].iter().flatten().copied().collect();
        for (from, _) in self.blobs.iter() {
            times.push(*from);
        }
        times.sort();
        times.dedup();
        times
    }
}
