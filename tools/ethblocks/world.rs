use keyed::HashMap;

use evm::{AccountInfo, Address, StateDiff, B256, KECCAK_EMPTY};
use json::Value;
use record::account::AccountValue;
use sched::StateReader;
use u256::U256;

#[derive(Clone, Default)]
pub struct Holding {
    pub info: Option<AccountInfo>,
    pub slots: HashMap<[u8; 32], U256>,
}

#[derive(Clone, Default)]
pub struct World {
    pub accounts: HashMap<Address, Holding>,
    pub codes: HashMap<B256, Vec<u8>>,
    pub hashes: HashMap<u64, B256>,
}

pub fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str_raw().expect("a string of hex digits");
    let digits = text.strip_prefix(b"0x").expect("0x");
    let padded: Vec<u8> = if digits.len() % 2 == 1 { [b"0", digits].concat() } else { digits.to_vec() };
    padded.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
}

pub fn word(value: &Value) -> U256 {
    let bytes = unhex(value);
    let from = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
    U256::from_be_slice(&bytes[from..])
}

pub fn number(value: &Value) -> u64 {
    let word = word(value);
    assert!(word.lt(U256::from_u128(1 << 64)));
    word.low_u64()
}

pub fn address(value: &Value) -> Address {
    unhex(value).as_slice().try_into().unwrap()
}

impl World {
    pub fn read(alloc: &Value) -> World {
        let mut world = World::default();
        let mut entries = alloc.iter_object();
        while let Some((name, account)) = entries.next() {
            let code = unhex(&account.get(b"code").unwrap());
            let code_hash = if code.is_empty() { KECCAK_EMPTY } else { keccak::keccak256(&code) };
            let info = AccountInfo { balance: word(&account.get(b"balance").unwrap()), nonce: number(&account.get(b"nonce").unwrap()), code_hash };
            let mut slots: HashMap<[u8; 32], U256> = HashMap::default();
            let mut stored = account.get(b"storage").unwrap().iter_object();
            while let Some((key, value)) = stored.next() {
                slots.insert(word(&key).to_be_bytes(), word(&value));
            }
            slots.retain(|_, value| !value.is_zero());
            world.codes.insert(code_hash, code);
            world.accounts.insert(address(&name), Holding { info: Some(info), slots });
        }
        world
    }

    pub fn root(&self) -> B256 {
        let accounts: Vec<genesis::Account> = self
            .accounts
            .iter()
            .filter_map(|(address, holding)| {
                let info = holding.info?;
                Some(genesis::Account {
                    address: *address,
                    nonce: info.nonce,
                    balance: info.balance,
                    code: if info.code_hash == KECCAK_EMPTY { Vec::new() } else { self.codes[&info.code_hash].clone() },
                    storage: holding.slots.iter().map(|(key, value)| (*key, value.to_be_bytes())).collect(),
                })
            })
            .collect();
        genesis::state_root(&accounts)
    }

    pub fn record(&self, address: &Address) -> Option<AccountValue> {
        let info = self.accounts.get(address)?.info?;
        Some(AccountValue { nonce: info.nonce, balance: info.balance, code_hash: info.code_hash, storage_root: record::account::EMPTY_STORAGE_ROOT })
    }

    fn put(&mut self, address: &Address, key: [u8; 32], value: U256) {
        let slots = &mut self.accounts.entry(*address).or_default().slots;
        if value.is_zero() {
            slots.remove(&key);
        } else {
            slots.insert(key, value);
        }
    }

    pub fn apply(&mut self, diff: &StateDiff) {
        for address in &diff.destroyed {
            self.accounts.remove(address);
        }
        for (hash, code) in &diff.code {
            self.codes.insert(*hash, code.bytes().to_vec());
        }
        for change in &diff.accounts {
            let holding = self.accounts.entry(change.address).or_default();
            holding.info = Some(change.info);
            if change.storage_wiped {
                holding.slots.clear();
            }
            for (key, value) in &change.storage {
                self.put(&change.address, key.to_be_bytes(), *value);
            }
        }
    }

    pub fn follow(&mut self, list: &bal::Bal) {
        let before = self.clone();
        list.changes(|address| before.record(address), self);
    }
}

impl bal::Sink for World {
    fn account(&mut self, address: &Address, value: Option<&AccountValue>) {
        let holding = self.accounts.entry(*address).or_default();
        holding.info = value.map(|value| AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash });
    }

    fn slot(&mut self, address: &Address, key: &U256, value: U256) {
        self.put(address, key.to_be_bytes(), value);
    }

    fn code(&mut self, hash: &B256, code: &[u8]) {
        self.codes.insert(*hash, code.to_vec());
    }
}

impl StateReader for World {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        Some(self.accounts.get(address).and_then(|holding| holding.info))
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        Some(self.accounts.get(address).and_then(|holding| holding.slots.get(&slot.to_be_bytes()).copied()).unwrap_or(U256::ZERO))
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.codes.get(code_hash).cloned()
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        Some(self.hashes.get(&number).copied().unwrap_or([0u8; 32]))
    }

    fn has_storage(&self, address: &Address) -> bool {
        self.accounts.get(address).is_some_and(|holding| !holding.slots.is_empty())
    }
}

impl StateReader for &World {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        <World as StateReader>::account(self, address)
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        <World as StateReader>::storage(self, address, slot)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        <World as StateReader>::code(self, code_hash)
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        <World as StateReader>::block_hash(self, number)
    }

    fn has_storage(&self, address: &Address) -> bool {
        <World as StateReader>::has_storage(self, address)
    }
}
