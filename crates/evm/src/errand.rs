use keyed::HashMap;
use std::hash::BuildHasher;
use u256::U256;

use crate::host::CallKind;
use crate::journal::{Checkpoint, Past, Undone};
use crate::types::{AccountInfo, Address, Env, B256};

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Errand {
    pub kind: CallKind,
    pub address: Address,
    pub caller: Address,
    pub value: U256,
    pub is_static: bool,
    pub target: Address,
    pub amount: U256,
    pub gas_limit: u64,
    pub input: Vec<u8>,
}

impl Errand {
    pub(crate) fn mark(&self, known: &[u8], hashes: &keyed::Keyed) -> u64 {
        let named = hashes.hash_one((&self.address, &self.target, &self.amount.0));
        hashes.hash_one((named, self.kind as u64, known))
    }
}

pub struct Aside {
    pub env: Env,
    pub accounts: HashMap<Address, AccountInfo>,
    pub slots: HashMap<(Address, [u64; 4]), U256>,
    pub codes: HashMap<B256, Vec<u8>>,
    pub transient: Vec<(Address, [u64; 4], U256)>,
}

impl Aside {
    pub(crate) fn of(past: &Past<'_>, since: Option<Checkpoint>, env: &Env) -> Aside {
        let mut aside = Aside {
            env: env.clone(),
            accounts: HashMap::default(),
            slots: HashMap::default(),
            codes: HashMap::default(),
            transient: past.passing(),
        };
        for account in past.accounts() {
            aside.accounts.insert(account.address, account.info);
            for slot in account.slots.iter() {
                if slot.present != slot.db_value {
                    aside.slots.insert((account.address, slot.key.0), slot.present);
                }
            }
            let held = match &account.db_info {
                Some(info) => info.code_hash == account.info.code_hash,
                None => !account.info.has_code(),
            };
            if let (false, Some(code)) = (held, &account.code) {
                aside.codes.insert(account.info.code_hash, code.bytes().to_vec());
            }
        }
        if let Some(checkpoint) = since {
            aside.rewind(past.undone(checkpoint));
        }
        aside
    }

    fn rewind(&mut self, undone: Vec<Undone>) {
        for undone in undone {
            match undone {
                Undone::Slot { address, key, value } => {
                    self.slots.insert((address, key.0), value);
                }
                Undone::Balance { address, value } => {
                    if let Some(info) = self.accounts.get_mut(&address) {
                        info.balance = value;
                    }
                }
                Undone::Nonce { address, value } => {
                    if let Some(info) = self.accounts.get_mut(&address) {
                        info.nonce = value;
                    }
                }
                Undone::Code { address, hash, code } => {
                    if let Some(info) = self.accounts.get_mut(&address) {
                        info.code_hash = hash;
                    }
                    if let Some(code) = code {
                        self.codes.insert(hash, code.bytes().to_vec());
                    }
                }
                Undone::Transient { address, key, value } => {
                    for held in self.transient.iter_mut().filter(|held| held.0 == address && held.1 == key) {
                        held.2 = value;
                    }
                }
                Undone::SlotWarmth { .. } | Undone::AccountWarmth { .. } => {}
            }
        }
    }
}
