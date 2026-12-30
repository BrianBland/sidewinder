use std::sync::Arc;

use bal::Bal;
use evm::AccountInfo;
use evm::Address;
use evm::FrozenCode;
use evm::B256;
use executor::AccountWrite;
use keyed::lawful::HashMap;
use sched::StateReader;
use u256::U256;

#[derive(Default)]
struct History {
    balances: Vec<(u32, U256)>,
    nonces: Vec<(u32, u64)>,
    codes: Vec<(u32, B256)>,
    cleared: Vec<u32>,
    slots: HashMap<[u64; 4], Vec<(u32, U256)>>,
}

#[derive(Default)]
pub struct Versions {
    accounts: HashMap<Address, History>,
    codes: HashMap<B256, Vec<u8>>,
    size: usize,
}

fn before<T: Copy>(changes: &[(u32, T)], index: u32) -> Option<(u32, T)> {
    let low = changes.partition_point(|(at, _)| *at < index);
    if low == 0 { None } else { changes.get(low - 1).copied() }
}

fn last_before(marks: &[u32], index: u32) -> Option<u32> {
    let mut found = None;
    for mark in marks.iter() {
        if *mark >= index {
            break;
        }
        found = Some(*mark);
    }
    found
}

const PER_ACCOUNT: usize = 256;
const PER_CHANGE: usize = 96;

impl Versions {
    pub fn new() -> Versions {
        Versions::default()
    }

    pub fn size(&self) -> usize {
        self.size
    }

    fn history(&mut self, address: &Address) -> &mut History {
        if !self.accounts.contains_key(address) {
            self.size = self.size.saturating_add(PER_ACCOUNT);
        }
        self.accounts.entry(*address).or_default()
    }

    pub fn record(&mut self, index: u32, writes: &[AccountWrite], codes: &[(B256, Vec<u8>)]) {
        for write in writes.iter() {
            self.size = self.size.saturating_add(PER_CHANGE.saturating_mul(write.storage.len().saturating_add(1)));
            let history = self.history(&write.address);
            if let Some(balance) = write.balance {
                history.balances.push((index, balance));
            }
            if let Some(nonce) = write.nonce {
                history.nonces.push((index, nonce));
            }
            if let Some(code) = write.code {
                history.codes.push((index, code));
            }
            if write.cleared {
                history.cleared.push(index);
            }
            for slot in write.storage.iter() {
                history.slots.entry(slot.key.0).or_default().push((index, slot.value));
            }
        }
        for (hash, code) in codes.iter() {
            self.size = self.size.saturating_add(code.len());
            self.codes.insert(*hash, code.clone());
        }
    }

    pub fn of_list(list: &Bal) -> Versions {
        let mut versions = Versions::new();
        for entry in list.accounts().iter() {
            if !entry.changes_info() && entry.slots.len() == 0 {
                continue;
            }
            let mut size = PER_CHANGE;
            let history = versions.history(&entry.address);
            history.balances.extend_from_slice(list.balances_of(entry));
            history.nonces.extend_from_slice(list.nonces_of(entry));
            for slot in list.slots_of(entry).iter() {
                let values = list.values_of(slot);
                size = size.saturating_add(PER_CHANGE.saturating_mul(values.len()));
                history.slots.insert(slot.key.0, values.to_vec());
            }
            let mut codes = Vec::new();
            while let Some((index, hash, code)) = list.code_of(entry, codes.len()) {
                history.codes.push((index, hash));
                codes.push((hash, code));
            }
            versions.size = versions.size.saturating_add(size);
            for (hash, code) in codes {
                versions.size = versions.size.saturating_add(code.len());
                versions.codes.insert(hash, code.to_vec());
            }
        }
        versions
    }

    pub fn at<'v, R>(&'v self, index: u32, base: &'v R) -> Past<'v, R> {
        Past { versions: self, index, base }
    }
}

pub struct Past<'v, R> {
    versions: &'v Versions,
    index: u32,
    base: &'v R,
}

impl<R: StateReader> StateReader for Past<'_, R> {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        let below = self.base.account(address)?;
        let Some(history) = self.versions.accounts.get(address) else {
            return Some(below);
        };
        let mut info = below.unwrap_or(AccountInfo::EMPTY);
        let balance = before(history.balances.as_slice(), self.index);
        let nonce = before(history.nonces.as_slice(), self.index);
        let code = before(history.codes.as_slice(), self.index);
        if balance.is_none() && nonce.is_none() && code.is_none() {
            return Some(below);
        }
        if let Some((_, balance)) = balance {
            info.balance = balance;
        }
        if let Some((_, nonce)) = nonce {
            info.nonce = nonce;
        }
        if let Some((_, code)) = code {
            info.code_hash = code;
        }
        Some(if info.is_empty() { None } else { Some(info) })
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        if let Some(history) = self.versions.accounts.get(address) {
            let written = match history.slots.get(&slot.0) {
                Some(values) => before(values.as_slice(), self.index),
                None => None,
            };
            let cleared = last_before(history.cleared.as_slice(), self.index);
            match (written, cleared) {
                (Some((at, _)), Some(cleared)) if at < cleared => return Some(U256::ZERO),
                (Some((_, value)), _) => return Some(value),
                (None, Some(_)) => return Some(U256::ZERO),
                (None, None) => {}
            }
        }
        self.base.storage(address, slot)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        match self.versions.codes.get(code_hash) {
            Some(code) => Some(code.clone()),
            None => self.base.code(code_hash),
        }
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.base.block_hash(number)
    }

    fn has_storage(&self, address: &Address) -> bool {
        if let Some(history) = self.versions.accounts.get(address) {
            let cleared = last_before(history.cleared.as_slice(), self.index);
            for values in history.slots.values() {
                if let Some((at, value)) = before(values.as_slice(), self.index) {
                    if !value.is_zero() && cleared.is_none_or(|cleared| at >= cleared) {
                        return true;
                    }
                }
            }
            if cleared.is_some() {
                return false;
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

    fn leave(&self) {
        self.base.leave();
    }

    fn expired(&self) -> bool {
        self.base.expired()
    }
}
