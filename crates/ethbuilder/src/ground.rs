use std::sync::Arc;

use evm::AccountInfo;
use evm::Address;
use evm::FrozenCode;
use evm::B256;
use sched::StateReader;
use u256::U256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lost {
    Moved,
    Damaged,
}

pub struct Climbed {
    pub storage_root: B256,
    pub nodes: Vec<Vec<u8>>,
    pub slots: Vec<Vec<Vec<u8>>>,
}

pub trait Ground: StateReader + Send + Sync {
    fn climb(&self, account: &B256, slots: &[B256]) -> Result<Climbed, Lost>;

    fn busy(&self) -> bool {
        false
    }
}

pub(crate) struct Look<'g, G>(pub &'g G);

impl<G: Ground> StateReader for Look<'_, G> {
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
