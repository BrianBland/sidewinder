use std::sync::Arc;

use ethereum::Intent;
use evm::AccountInfo;
use evm::Address;
use evm::FrozenCode;
use evm::B256;
use ethsim::Chain;
use ethsim::Era;
use ethsim::World;
use sched::StateReader;
use txpool::Account;
use txpool::Accounts;
use txpool::Code;
use txpool::Law;
use u256::U256;

use crate::ground::Climbed;
use crate::ground::Ground;
use crate::ground::Lost;

pub(crate) struct Plot(pub Arc<World>);

impl StateReader for Plot {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.0.account(address)
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.0.storage(address, slot)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.0.code(code_hash)
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.0.block_hash(number)
    }

    fn has_storage(&self, address: &Address) -> bool {
        self.0.has_storage(address)
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.0.image(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.0.publish(code_hash, image);
    }
}

impl Ground for Plot {
    fn climb(&self, account: &B256, slots: &[B256]) -> Result<Climbed, Lost> {
        let path = self.0.climb(account, slots);
        Ok(Climbed { storage_root: path.storage_root, nodes: path.nodes, slots: path.slots })
    }
}

pub(crate) struct Ledger(pub Arc<World>);

impl Accounts for Ledger {
    fn account(&mut self, address: &Address) -> Option<Account> {
        let info = self.0.info(address).unwrap_or(AccountInfo::EMPTY);
        let code = match self.0.code_of(address) {
            None | Some([]) => Code::Empty,
            Some(code) if code.starts_with(&[0xef, 0x01, 0x00]) => Code::Delegated,
            Some(_) => Code::Contract,
        };
        Some(Account { nonce: info.nonce, balance: info.balance, code })
    }
}

pub(crate) fn law_after(chain: &Chain) -> Law {
    let (base_fee, blob_fee) = chain.next_fees().unwrap();
    let rules = ethereum::Rules::at(chain.config, chain.timestamp + 12).unwrap();
    Law {
        chain_id: chain.config.chain_id,
        spec: rules.spec,
        most_blobs: rules.blobs.max as usize,
        cell_proofs: rules.fork >= chainspec::EthereumFork::Osaka,
        gas_limit: types::decode_header(&chain.header).unwrap().gas_limit,
        base_fee,
        blob_fee,
        rollup: false,
    }
}

pub(crate) fn intent_after(chain: &Chain, era: Era, salt: u8) -> Intent {
    let parent = types::decode_header(&chain.header).unwrap();
    Intent {
        timestamp: chain.timestamp + 12,
        prev_randao: [salt; 32],
        fee_recipient: [0xfe; 20],
        withdrawals: vec![payload::Withdrawal { index: chain.number, validator_index: 2, address: [0xfe; 20], amount: 9 }, payload::Withdrawal { index: chain.number + 1, validator_index: 3, address: [0xfd; 20], amount: 0 }],
        parent_beacon_block_root: [salt ^ 1; 32],
        slot_number: (era == Era::Amsterdam).then(|| parent.slot_number.unwrap() + 1),
        gas_target: parent.gas_limit,
        extra_data: Vec::new(),
    }
}
