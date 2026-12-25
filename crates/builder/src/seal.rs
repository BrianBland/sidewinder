use evm::Address;
use evm::StateDiff;
use evm::B256;
use u256::U256;

pub const EMPTY_OMMERS_HASH: B256 = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45,
    0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];
pub const EMPTY_REQUESTS_HASH: B256 = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41,
    0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealRoots {
    pub state_root: B256,
    pub withdrawals_root: B256,
}

pub trait RootHook {
    fn roots(&mut self, state: &StateDiff) -> Option<SealRoots>;
}

pub struct NoRoots;

impl RootHook for NoRoots {
    fn roots(&mut self, _state: &StateDiff) -> Option<SealRoots> {
        None
    }
}

#[derive(Clone, Copy)]
pub struct BuiltHeader {
    pub parent_hash: B256,
    pub beneficiary: Address,
    pub state_root: B256,
    pub transactions_root: B256,
    pub receipts_root: B256,
    pub logs_bloom: [u8; 256],
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: [u8; 17],
    pub mix_hash: B256,
    pub base_fee: u64,
    pub withdrawals_root: B256,
    pub blob_gas_used: Option<u64>,
    pub parent_beacon_block_root: Option<B256>,
}

impl BuiltHeader {
    pub fn header(&self) -> types::Header<'_> {
        types::Header {
            parent_hash: self.parent_hash,
            ommers_hash: EMPTY_OMMERS_HASH,
            beneficiary: self.beneficiary,
            state_root: self.state_root,
            transactions_root: self.transactions_root,
            receipts_root: self.receipts_root,
            logs_bloom: self.logs_bloom,
            difficulty: U256::ZERO,
            number: self.number,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            timestamp: self.timestamp,
            extra_data: self.extra_data.as_slice(),
            mix_hash: self.mix_hash,
            nonce: [0u8; 8],
            base_fee: Some(U256::from_u64(self.base_fee)),
            withdrawals_root: Some(self.withdrawals_root),
            blob_gas_used: self.blob_gas_used,
            excess_blob_gas: Some(0),
            parent_beacon_block_root: self.parent_beacon_block_root,
            requests_hash: Some(EMPTY_REQUESTS_HASH),
            block_access_list_hash: None,
            slot_number: None,
        }
    }

    pub fn hash(&self) -> B256 {
        self.header().hash()
    }
}
