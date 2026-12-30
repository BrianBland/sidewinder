use std::cell::RefCell;
use std::sync::Arc;

use evm::AccountInfo;
use evm::Address;
use evm::FrozenCode;
use evm::B256;
use keyed::lawful::HashMap;
use sched::StateReader;
use u256::U256;

const PER_ACCOUNT: usize = 160;
const PER_SLOT: usize = 120;

#[derive(Default)]
pub struct Seen {
    accounts: HashMap<Address, Option<AccountInfo>>,
    slots: HashMap<(Address, [u64; 4]), U256>,
}

impl Seen {
    pub fn size(&self) -> usize {
        self.accounts.len().saturating_mul(PER_ACCOUNT).saturating_add(self.slots.len().saturating_mul(PER_SLOT))
    }
}

pub struct Seeing<'s, R> {
    before: &'s Seen,
    base: R,
    fresh: Option<RefCell<Seen>>,
}

impl<'s, R: StateReader> Seeing<'s, R> {
    pub fn keeping(before: &'s Seen, base: R) -> Seeing<'s, R> {
        Seeing { before, base, fresh: Some(RefCell::new(Seen::default())) }
    }

    pub fn through(before: &'s Seen, base: R) -> Seeing<'s, R> {
        Seeing { before, base, fresh: None }
    }

    pub fn into_fresh(self) -> Seen {
        self.fresh.map_or_else(Seen::default, RefCell::into_inner)
    }
}

impl<R: StateReader> StateReader for Seeing<'_, R> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        if let Some(found) = self.before.accounts.get(address) {
            return Some(*found);
        }
        let Some(fresh) = &self.fresh else {
            return self.base.account(address);
        };
        if let Ok(held) = fresh.try_borrow() {
            if let Some(found) = held.accounts.get(address) {
                return Some(*found);
            }
        }
        let found = self.base.account(address)?;
        if let Ok(mut held) = fresh.try_borrow_mut() {
            held.accounts.insert(*address, found);
        }
        Some(found)
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        let place = (*address, slot.0);
        if let Some(found) = self.before.slots.get(&place) {
            return Some(*found);
        }
        let Some(fresh) = &self.fresh else {
            return self.base.storage(address, slot);
        };
        if let Ok(held) = fresh.try_borrow() {
            if let Some(found) = held.slots.get(&place) {
                return Some(*found);
            }
        }
        let found = self.base.storage(address, slot)?;
        if let Ok(mut held) = fresh.try_borrow_mut() {
            held.slots.insert(place, found);
        }
        Some(found)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.base.code(code_hash)
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.base.block_hash(number)
    }

    fn has_storage(&self, address: &Address) -> bool {
        self.base.has_storage(address)
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.base.image(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.base.publish(code_hash, image);
    }

    fn leave(&self) {
        self.base.leave();
    }

    fn expired(&self) -> bool {
        self.base.expired()
    }
}
