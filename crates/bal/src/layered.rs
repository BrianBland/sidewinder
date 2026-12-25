use std::sync::Arc;

use evm::AccountInfo;
use evm::Address;
use evm::FrozenCode;
use evm::B256;
use sched::StateReader;
use u256::U256;

use crate::list::before;
use crate::list::Bal;

pub struct Layered<'s, 'a, S> {
    list: &'s Bal<'a>,
    index: u32,
    base: &'s S,
}

impl<'s, 'a, S> Layered<'s, 'a, S> {
    pub(crate) fn new(list: &'s Bal<'a>, index: u32, base: &'s S) -> Layered<'s, 'a, S> {
        Layered { list, index, base }
    }
}

impl<S: StateReader> StateReader for Layered<'_, '_, S> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        let below = self.base.account(address)?;
        match self.list.place(address) {
            Some(place) => Some(self.list.info_before(&self.list.accounts[place], self.index, below)),
            None => Some(below),
        }
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        if let Some(place) = self.list.place(address) {
            if let Some(at) = self.list.slot_place(&self.list.accounts[place], slot) {
                let values = self.list.slots[at].values.within(self.list.values.as_slice());
                if let Some(value) = before(values, self.index) {
                    return Some(value);
                }
            }
        }
        self.base.storage(address, slot)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        match self.list.code(code_hash) {
            Some(code) => Some(code.to_vec()),
            None => self.base.code(code_hash),
        }
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.base.block_hash(number)
    }

    fn has_storage(&self, address: &Address) -> bool {
        if let Some(place) = self.list.place(address) {
            for slot in self.list.slots_of(&self.list.accounts[place]).iter() {
                if before(slot.values.within(self.list.values.as_slice()), self.index).is_some_and(|value| !value.is_zero()) {
                    return true;
                }
            }
        }
        self.base.has_storage(address)
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.base.image(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.base.publish(code_hash, image);
    }
}
