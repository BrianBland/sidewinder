mod decode;
mod ethereum;
mod root;

#[cfg(test)]
mod sepolia;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use chainspec::ChainConfig;
use u256::U256;

pub use crate::decode::decode;
pub use crate::ethereum::decode_ethereum;
pub use crate::ethereum::EthereumGenesis;
pub use crate::root::state_root;
pub use crate::root::storage_root;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Json,
    MissingConfig,
    MissingField(&'static str),
    BadField(&'static str),
    BadAddress,
    BedrockNotAtGenesis,
}

pub struct Account {
    pub address: [u8; 20],
    pub nonce: u64,
    pub balance: U256,
    pub code: Vec<u8>,
    pub storage: Vec<([u8; 32], [u8; 32])>,
}

pub struct Genesis {
    pub config: ChainConfig,
    pub accounts: Vec<Account>,
    pub nonce: u64,
    pub timestamp: u64,
    pub extra_data: Vec<u8>,
    pub gas_limit: u64,
    pub difficulty: U256,
    pub mix_hash: [u8; 32],
    pub coinbase: [u8; 20],
    pub number: u64,
    pub parent_hash: [u8; 32],
    pub base_fee: Option<U256>,
    pub excess_blob_gas: Option<u64>,
    pub blob_gas_used: Option<u64>,
}

pub const INITIAL_BASE_FEE: u64 = 1_000_000_000;
pub const DEFAULT_GAS_LIMIT: u64 = 5000;

pub(crate) fn ommers_hash() -> [u8; 32] {
    keccak::keccak256(&[0xc0u8])
}

impl Genesis {
    pub fn account(&self, address: &[u8; 20]) -> Option<&Account> {
        let mut index: usize = 0;
        while index < self.accounts.len() {
            if self.accounts[index].address == *address {
                return Some(&self.accounts[index]);
            }
            index += 1;
        }
        None
    }

    pub fn header<'a>(&'a self, state_root: [u8; 32]) -> types::Header<'a> {
        let config = &self.config;
        let shanghai = config.canyon_timestamp <= self.timestamp;
        let cancun = config.ecotone_timestamp <= self.timestamp;
        let prague = config.isthmus_timestamp <= self.timestamp;
        let withdrawals_root = if !shanghai {
            None
        } else if prague {
            match self.account(&chainspec::L2_TO_L1_MESSAGE_PASSER) {
                Some(passer) => Some(storage_root(passer.storage.as_slice())),
                None => Some(trie::EMPTY_ROOT),
            }
        } else {
            Some(trie::EMPTY_ROOT)
        };
        let base_fee = match self.base_fee {
            Some(fee) => Some(fee),
            None => Some(U256::from_u64(INITIAL_BASE_FEE)),
        };
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&self.nonce.to_be_bytes());
        types::Header {
            parent_hash: self.parent_hash,
            ommers_hash: ommers_hash(),
            beneficiary: self.coinbase,
            state_root,
            transactions_root: trie::EMPTY_ROOT,
            receipts_root: trie::EMPTY_ROOT,
            logs_bloom: [0u8; 256],
            difficulty: self.difficulty,
            number: self.number,
            gas_limit: if self.gas_limit == 0 { DEFAULT_GAS_LIMIT } else { self.gas_limit },
            gas_used: 0,
            timestamp: self.timestamp,
            extra_data: self.extra_data.as_slice(),
            mix_hash: self.mix_hash,
            nonce,
            base_fee,
            withdrawals_root,
            blob_gas_used: if cancun { Some(self.blob_gas_used.unwrap_or(0)) } else { None },
            excess_blob_gas: if cancun { Some(self.excess_blob_gas.unwrap_or(0)) } else { None },
            parent_beacon_block_root: if cancun { Some([0u8; 32]) } else { None },
            requests_hash: if prague { Some(sha256::sha256(&[])) } else { None },
            block_access_list_hash: None,
            slot_number: None,
        }
    }

    pub fn encoded_header(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        self.header(state_root(self.accounts.as_slice())).encode(&mut out);
        out
    }

    pub fn hash(&self) -> [u8; 32] {
        keccak::keccak256(self.encoded_header().as_slice())
    }
}
