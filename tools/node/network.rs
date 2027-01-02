use chainspec::{ChainConfig, EthereumConfig};
use u256::U256;

const BLOB_GAS: u64 = 131_072;

const MOST_GENESIS_BYTES: usize = 64 << 20;
const GZIP_HEADER: usize = 10;

#[derive(Clone, Copy)]
pub enum BaseNetwork {
    Mainnet,
    Sepolia,
}

#[derive(Clone, Copy)]
pub enum EthereumNetwork {
    Mainnet,
    Sepolia,
    Hoodi,
}

#[cfg(not(feature = "rattle"))]
const fn files(network: BaseNetwork) -> (&'static [u8], &'static str) {
    match network {
        BaseNetwork::Mainnet => (include_bytes!("../../fixtures/base-mainnet/genesis.json.gz"), include_str!("../../fixtures/base-mainnet/bootnodes.txt")),
        BaseNetwork::Sepolia => (include_bytes!("../../fixtures/base-sepolia/genesis.json.gz"), include_str!("../../fixtures/base-sepolia/bootnodes.txt")),
    }
}

#[cfg(feature = "rattle")]
const fn files(_: BaseNetwork) -> (&'static [u8], &'static str) {
    (&[], "")
}

impl BaseNetwork {
    pub fn chain(self) -> &'static ChainConfig {
        match self {
            BaseNetwork::Mainnet => &chainspec::BASE_MAINNET,
            BaseNetwork::Sepolia => &chainspec::BASE_SEPOLIA,
        }
    }

    pub fn genesis(self) -> Result<Vec<u8>, String> {
        let (packed, _) = files(self);
        let body = packed.get(GZIP_HEADER..).ok_or("this build of the node has no genesis files inside: name one with --genesis")?;
        let mut text = Vec::new();
        inflate::decompress_raw(body, MOST_GENESIS_BYTES, &mut text).map_err(|error| format!("the genesis file inside the node: {:?}", error))?;
        Ok(text)
    }

    pub fn bootnodes(self) -> impl Iterator<Item = &'static str> {
        files(self).1.split_whitespace()
    }
}

impl EthereumNetwork {
    pub const ALL: [EthereumNetwork; 3] = [EthereumNetwork::Mainnet, EthereumNetwork::Sepolia, EthereumNetwork::Hoodi];

    pub fn of_chain(chain_id: u64) -> Option<EthereumNetwork> {
        EthereumNetwork::ALL.into_iter().find(|network| network.config().chain_id == chain_id)
    }

    pub fn named(name: &str) -> Option<EthereumNetwork> {
        EthereumNetwork::ALL.into_iter().find(|network| network.name() == name)
    }

    pub fn beacon(self) -> beacon::Network {
        match self {
            EthereumNetwork::Mainnet => beacon::Network::mainnet(),
            EthereumNetwork::Sepolia => beacon::Network::sepolia(),
            EthereumNetwork::Hoodi => beacon::Network::hoodi(),
        }
    }

    pub fn beacon_bootnodes(self) -> Vec<discv5::Enr> {
        clnet::bootnodes::parse(match self {
            EthereumNetwork::Mainnet => &clnet::ethereum_bootnodes::MAINNET,
            EthereumNetwork::Sepolia => &clnet::ethereum_bootnodes::SEPOLIA,
            EthereumNetwork::Hoodi => &clnet::ethereum_bootnodes::HOODI,
        })
    }

    pub fn bootnodes(self) -> Vec<discv5::Contact> {
        let known: &[&[u8]] = match self {
            EthereumNetwork::Mainnet => &elnet::networks::MAINNET_BOOTNODES,
            EthereumNetwork::Sepolia => &elnet::networks::SEPOLIA_BOOTNODES,
            EthereumNetwork::Hoodi => &elnet::networks::HOODI_BOOTNODES,
        };
        known.iter().filter_map(|text| discv5::Contact::from_enode_by::<keyops::Native>(text)).collect()
    }

    pub fn config(self) -> EthereumConfig {
        match self {
            EthereumNetwork::Mainnet => EthereumConfig::mainnet(),
            EthereumNetwork::Sepolia => EthereumConfig::sepolia(),
            EthereumNetwork::Hoodi => EthereumConfig::hoodi(),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            EthereumNetwork::Mainnet => "ethereum",
            EthereumNetwork::Sepolia => "sepolia",
            EthereumNetwork::Hoodi => "hoodi",
        }
    }

    pub fn tops_after_the_first_sync(self) -> u64 {
        match self {
            EthereumNetwork::Mainnet => 4000 << 20,
            EthereumNetwork::Sepolia => 1900 << 20,
            EthereumNetwork::Hoodi => 900 << 20,
        }
    }

    pub fn pages_after_the_first_sync(self) -> u64 {
        match self {
            EthereumNetwork::Mainnet => 32_000_000,
            EthereumNetwork::Sepolia => 15_000_000,
            EthereumNetwork::Hoodi => 3_000_000,
        }
    }

    pub fn first_sync_gb(self) -> u64 {
        match self {
            EthereumNetwork::Mainnet => 350,
            EthereumNetwork::Sepolia => 170,
            EthereumNetwork::Hoodi => 40,
        }
    }
}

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

    pub fn natives(&self, time: u64) -> native::BaseNatives {
        match self {
            Network::Base(chain) => native::BaseNatives::for_chain(chain, time),
            Network::Ethereum(_) => native::BaseNatives::new(chainspec::Fork::Bedrock, None),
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
