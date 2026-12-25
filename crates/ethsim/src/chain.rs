use std::sync::Arc;

use chainspec::EthereumConfig;
use ethereum::blob_base_fee;
use ethereum::check_body;
use ethereum::check_header;
use ethereum::execute_block;
use ethereum::next_base_fee;
use ethereum::next_excess_blob_gas;
use ethereum::read_list;
use ethereum::requests_hash;
use ethereum::EthBlock;
use ethereum::Rules;
use ethereum::REQUEST_CONTRACTS;
use evm::Address;
use evm::NoNatives;
use evm::B256;
use executor::Senders;
use executor::BEACON_ROOTS_ADDRESS;
use executor::HISTORY_STORAGE_ADDRESS;
use payload::Withdrawal;
use sched::SharedNatives;
use types::Header;
use u256::U256;

use crate::contracts::word_of;
use crate::contracts::Contract;
use crate::sign::address_of;
use crate::world::World;
use crate::world::FRESH_BALANCE;

const ASKED: [&[u8]; 4] = [&[0x60, 0x03, 0x5f, 0xf3], &[0x00], &[0x00], &[0x60, 0x01, 0x5f, 0xf3]];
const BEACON_ROOTS_CODE: [u8; 5] = [0x5f, 0x35, 0x42, 0x55, 0x00];
const HISTORY_CODE: [u8; 8] = [0x5f, 0x35, 0x60, 0x01, 0x43, 0x03, 0x55, 0x00];

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Era {
    Prague,
    Osaka,
    Amsterdam,
}

impl Era {
    pub const ALL: [Era; 3] = [Era::Prague, Era::Osaka, Era::Amsterdam];

    pub fn time(self) -> u64 {
        match self {
            Era::Prague => 1_750_000_000,
            Era::Osaka => 1_770_000_024,
            Era::Amsterdam => 1_900_000_008,
        }
    }
}

pub fn config_at(era: Era) -> &'static EthereumConfig {
    let mut config = EthereumConfig::mainnet();
    config.amsterdam = if era == Era::Amsterdam { Some(1_900_000_000) } else { None };
    Box::leak(Box::new(config))
}

#[derive(Clone)]
pub struct Chain {
    pub config: &'static EthereumConfig,
    pub world: Arc<World>,
    pub header: Vec<u8>,
    pub hash: B256,
    pub number: u64,
    pub timestamp: u64,
}

pub struct Verdict {
    pub chain: Chain,
    pub gas_used: u64,
    pub paid: U256,
}

impl Chain {
    pub fn begin(era: Era, gas_limit: u64, mut world: World) -> Chain {
        for (address, code) in REQUEST_CONTRACTS.iter().zip(ASKED) {
            world.deploy(address, code);
        }
        world.deploy(&BEACON_ROOTS_ADDRESS, &BEACON_ROOTS_CODE);
        world.deploy(&HISTORY_STORAGE_ADDRESS, &HISTORY_CODE);
        let header = Header {
            parent_hash: [1; 32],
            ommers_hash: payload::EMPTY_OMMERS_HASH,
            beneficiary: [0xcb; 20],
            state_root: world.root(),
            transactions_root: payload::EMPTY_TRIE_ROOT,
            receipts_root: payload::EMPTY_TRIE_ROOT,
            logs_bloom: [0; 256],
            difficulty: U256::ZERO,
            number: 100,
            gas_limit,
            gas_used: gas_limit / 2,
            timestamp: era.time(),
            extra_data: &[],
            mix_hash: [5; 32],
            nonce: [0; 8],
            base_fee: Some(U256::from_u64(1_000_000_000)),
            withdrawals_root: Some(payload::EMPTY_TRIE_ROOT),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some([2; 32]),
            requests_hash: Some(requests_hash(&[])),
            block_access_list_hash: (era == Era::Amsterdam).then(|| keccak::keccak256(&[0xc0])),
            slot_number: (era == Era::Amsterdam).then_some(1_000),
        };
        let mut encoded: Vec<u8> = Vec::new();
        header.encode(&mut encoded);
        let hash = keccak::keccak256(&encoded);
        world.name_block(100, hash);
        Chain { config: config_at(era), world: Arc::new(world), header: encoded, hash, number: 100, timestamp: era.time() }
    }

    pub fn people(count: u32, copies: u8) -> World {
        let mut world = World::default();
        for contract in Contract::ALL {
            for copy in 0..copies {
                world.deploy(&contract.address(copy), &contract.code());
                world.put(&contract.address(copy), U256::ZERO, U256::ONE);
            }
        }
        for who in 0..count {
            let address = address_of(who);
            world.fund(&address, U256::from_u128(FRESH_BALANCE));
            for copy in 0..copies {
                world.put(&Contract::Token.address(copy), Contract::balance_slot(&address), U256::from_u64(1_000_000 + who as u64));
                world.put(&Contract::Pool.address(copy), word_of(&address), U256::ONE);
            }
        }
        world
    }

    pub fn next_fees(&self) -> Option<(u128, u128)> {
        let parent = types::decode_header(&self.header).ok()?;
        let rules = Rules::at(self.config, self.timestamp + 12).ok()?;
        let excess = next_excess_blob_gas(&parent, &rules.blobs, rules.fork >= chainspec::EthereumFork::Osaka);
        Some((next_base_fee(&parent)?.low_u128(), blob_base_fee(excess, rules.blobs.fraction).low_u128()))
    }

    pub fn judge(&self, header: &[u8], transactions: &[&[u8]], senders: &[Address], withdrawals: &[Withdrawal], list: Option<&[u8]>, coinbase: &Address) -> Result<Verdict, String> {
        let decoded = types::decode_header(header).map_err(|error| format!("header {error:?}"))?;
        let block = EthBlock::assemble(decoded, transactions.to_vec(), withdrawals.to_vec());
        let mut encoded: Vec<u8> = Vec::new();
        block.encode(&mut encoded);
        let block = EthBlock::decode(&encoded).map_err(|error| format!("block {error:?}"))?;
        let parent = types::decode_header(&self.header).map_err(|error| format!("parent {error:?}"))?;
        let rules = check_header(self.config, &parent, &self.hash, &block.header).map_err(|error| format!("header check {error:?}"))?;
        check_body(&rules, &block).map_err(|error| format!("body check {error:?}"))?;
        let raw_list = list;
        let list = match raw_list {
            Some(raw) => Some(read_list(&block, raw).map_err(|error| format!("list {error:?}"))?),
            None => None,
        };
        if list.is_some() != rules.has_list() {
            return Err(String::from("a list is missing or one too many"));
        }
        let mut world: Option<World> = None;
        for (name, list, workers) in [("serial", None, 1), ("shared out", list.as_ref(), 3)] {
            let output = execute_block(&rules, &*self.world, &NoNatives, &SharedNatives { natives: &NoNatives }, &block, list, Senders::Known(senders), workers).map_err(|error| format!("{name} {error:?}"))?;
            let listed = match output.list.as_deref().or(raw_list).filter(|_| output.state.is_none()) {
                Some(raw) => Some(read_list(&block, raw).map_err(|error| format!("{name} list {error:?}"))?),
                None => None,
            };
            if output.state.is_some() || listed.is_some() {
                let mut after = (*self.world).clone();
                output.state.iter().for_each(|state| after.apply(state));
                listed.iter().for_each(|list| after.apply_list(list));
                if after.root() != block.header.state_root {
                    return Err(format!("{name}: another state root"));
                }
                world = Some(after);
            }
        }
        let Some(mut world) = world else { return Err(String::from("no state came out")) };
        let hash = keccak::keccak256(header);
        let given: U256 = withdrawals.iter().filter(|withdrawal| withdrawal.address == *coinbase).fold(U256::ZERO, |sum, withdrawal| sum.add(U256::from_u128(withdrawal.amount as u128 * 1_000_000_000)));
        let balance = |world: &World| world.info(coinbase).map_or(U256::ZERO, |info| info.balance);
        let paid = balance(&world).sub(balance(&self.world)).sub(given);
        world.name_block(block.header.number, hash);
        let chain = Chain { config: self.config, world: Arc::new(world), header: header.to_vec(), hash, number: block.header.number, timestamp: block.header.timestamp };
        Ok(Verdict { chain, gas_used: block.header.gas_used, paid })
    }
}
