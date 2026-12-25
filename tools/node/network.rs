use chainspec::{ChainConfig, EthereumConfig};
use u256::U256;

const BLOB_GAS: u64 = 131_072;

#[derive(Clone, Copy)]
pub enum Network {
    Base(&'static ChainConfig),
    Ethereum(&'static EthereumConfig),
}

pub struct BlobFees {
    pub price: U256,
    pub most_gas: u64,
}

impl Network {
    pub fn chain_id(&self) -> u64 {
        match self {
            Network::Base(chain) => chain.chain_id,
            Network::Ethereum(config) => config.chain_id,
        }
    }

    pub fn is_ethereum(&self) -> bool {
        matches!(self, Network::Ethereum(_))
    }

    pub fn has_access_lists(&self, time: u64) -> bool {
        match self {
            Network::Base(_) => false,
            Network::Ethereum(config) => config.amsterdam.is_some_and(|from| from <= time),
        }
    }

    pub fn blob_fees(&self, header: &types::Header) -> Option<BlobFees> {
        match self {
            Network::Base(chain) if !chain.is_active(chainspec::Fork::Ecotone, header.timestamp) => None,
            Network::Base(chain) => Some(BlobFees { price: U256::ONE, most_gas: if chain.is_active(chainspec::Fork::Isthmus, header.timestamp) { 1_179_648 } else { 786_432 } }),
            Network::Ethereum(config) => {
                let params = config.blobs_at(header.timestamp)?;
                Some(BlobFees { price: ethereum::blob_base_fee(header.excess_blob_gas?, params.fraction), most_gas: params.max * BLOB_GAS })
            }
        }
    }

    pub fn next_base_fee(&self, header: &types::Header) -> U256 {
        match self {
            Network::Base(chain) => {
                let fee = header.base_fee.map(|fee| fee.low_u64());
                let fields = chainspec::HeaderFields {
                    timestamp: header.timestamp,
                    gas_limit: header.gas_limit,
                    gas_used: header.gas_used,
                    base_fee_per_gas: fee,
                    blob_gas_used: header.blob_gas_used,
                    extra_data: header.extra_data,
                };
                let next = header.timestamp.saturating_add(chain.block_time.max(1));
                U256::from_u64(chain.next_base_fee(&fields, next).unwrap_or(fee.unwrap_or(0)))
            }
            Network::Ethereum(_) => ethereum::next_base_fee(header).unwrap_or(U256::ZERO),
        }
    }

    pub fn next_blob_price(&self, header: &types::Header) -> U256 {
        match self {
            Network::Base(chain) => {
                let next = header.timestamp.saturating_add(chain.block_time.max(1));
                if chain.is_active(chainspec::Fork::Ecotone, next) { U256::ONE } else { U256::ZERO }
            }
            Network::Ethereum(config) => {
                let Some(params) = config.blobs_at(header.timestamp) else { return U256::ZERO };
                let reserve = config.osaka.is_some_and(|from| from <= header.timestamp);
                ethereum::blob_base_fee(ethereum::next_excess_blob_gas(header, &params, reserve), params.fraction)
            }
        }
    }
}
