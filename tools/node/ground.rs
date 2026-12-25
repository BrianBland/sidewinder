use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ethbuilder::{Climbed, Ground, Lost};
use evm::{AccountInfo, Address, FrozenCode, B256, KECCAK_EMPTY};
use follow::tail::Fault;
use keyed::HashMap;
use sched::StateReader;
use txpool::{Account, Accounts, Code};
use u256::U256;

use crate::rpc_service::{Published, Shared};

const MOST_IMAGE_BYTES: usize = 64 << 20;
const FRESH_VIEWS: usize = 8;
const CLIMBS: usize = 6;
const CLIMB_PAUSE: Duration = Duration::from_micros(300);
const DELEGATION: [u8; 3] = [0xef, 0x01, 0x00];

#[derive(Default)]
pub struct Images {
    held: RwLock<HashMap<B256, Arc<FrozenCode>>>,
    bytes: AtomicUsize,
}

impl Images {
    fn get(&self, hash: &B256) -> Option<Arc<FrozenCode>> {
        self.held.read().ok()?.get(hash).cloned()
    }

    fn put(&self, hash: &B256, image: FrozenCode) {
        let Ok(mut held) = self.held.write() else { return };
        if held.contains_key(hash) {
            return;
        }
        if self.bytes.load(Ordering::Relaxed) > MOST_IMAGE_BYTES {
            held.clear();
            self.bytes.store(0, Ordering::Relaxed);
        }
        self.bytes.fetch_add(image.bytes(), Ordering::Relaxed);
        held.insert(*hash, Arc::new(image));
    }
}

pub struct HeadGround {
    shared: Arc<Shared>,
    view: RwLock<Arc<Published>>,
    images: Arc<Images>,
}

impl HeadGround {
    pub fn new(shared: Arc<Shared>, view: Arc<Published>, images: Arc<Images>) -> HeadGround {
        HeadGround { shared, view: RwLock::new(view), images }
    }

    fn view(&self) -> Arc<Published> {
        Arc::clone(&self.view.read().unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    fn renew(&self, old: &Arc<Published>) -> bool {
        let next = self.shared.published();
        if next.hash != old.hash || Arc::ptr_eq(&next, old) {
            return false;
        }
        *self.view.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = next;
        true
    }

    fn read<T>(&self, read: impl Fn(&Published) -> Result<T, Fault>) -> Result<T, Lost> {
        for _ in 0..FRESH_VIEWS {
            let view = self.view();
            match read(&view) {
                Ok(found) => return Ok(found),
                Err(Fault::Stale) if self.renew(&view) => {}
                Err(Fault::Stale | Fault::Moved) => return Err(Lost::Moved),
                Err(_) => return Err(Lost::Damaged),
            }
        }
        Err(Lost::Moved)
    }
}

impl StateReader for HeadGround {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.read(|view| self.shared.account(view, address)).ok()
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        let slot = slot.to_be_bytes();
        self.read(|view| self.shared.slot(view, address, &slot)).ok()
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.read(|view| self.shared.reader.code(&view.state, code_hash)).ok()
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        let view = self.view();
        let at = number.checked_sub(view.hashes.first)?;
        view.hashes.list.get(at as usize).copied()
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.images.get(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.images.put(code_hash, image);
    }
}

impl Ground for HeadGround {
    fn climb(&self, account: &B256, slots: &[B256]) -> Result<Climbed, Lost> {
        let mut tries = 0;
        let proof = loop {
            let found = self.read(|view| {
                let root = view.header.as_ref().map(|header| header.state_root).ok_or(Fault::Failed)?;
                self.shared.reader.prove_hashed(&view.state, &self.shared.lookout, &root, account, slots, &|| self.shared.checkpoint(), &|| {})
            });
            tries += 1;
            match found {
                Err(Lost::Moved) if tries < CLIMBS => std::thread::sleep(CLIMB_PAUSE),
                found => break found?,
            }
        };
        let storage_root = proof.account.map_or(payload::EMPTY_TRIE_ROOT, |account| account.storage_root);
        Ok(Climbed { storage_root, nodes: proof.nodes, slots: proof.slots.into_iter().map(|slot| slot.nodes).collect() })
    }

    fn busy(&self) -> bool {
        self.shared.block_running.load(Ordering::Relaxed)
    }
}

pub struct Ledger {
    shared: Arc<Shared>,
}

impl Ledger {
    pub fn new(shared: Arc<Shared>) -> Ledger {
        Ledger { shared }
    }

    fn look(&self, view: &Published, address: &Address) -> Result<Account, Fault> {
        let info = self.shared.account(view, address)?.unwrap_or(AccountInfo::EMPTY);
        let code = if info.code_hash == KECCAK_EMPTY {
            Code::Empty
        } else if self.shared.reader.code(&view.state, &info.code_hash)?.starts_with(&DELEGATION) {
            Code::Delegated
        } else {
            Code::Contract
        };
        Ok(Account { nonce: info.nonce, balance: info.balance, code })
    }
}

impl Accounts for Ledger {
    fn account(&mut self, address: &Address) -> Option<Account> {
        for _ in 0..FRESH_VIEWS {
            match self.look(&self.shared.published(), address) {
                Ok(account) => return Some(account),
                Err(Fault::Stale) => {}
                Err(_) => return None,
            }
        }
        None
    }
}
