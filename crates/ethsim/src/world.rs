use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::RwLock;

use bal::Bal;
use bal::Sink;
use evm::AccountInfo;
use evm::Address;
use evm::FrozenCode;
use evm::StateDiff;
use evm::B256;
use evm::KECCAK_EMPTY;
use keccak::keccak256_20;
use keccak::keccak256_32;
use keyed::HashMap;
use record::account::AccountValue;
use sched::StateReader;
use trie::ProofNodes;
use trie::SparseTrie;
use trie::EMPTY_ROOT;
use u256::U256;

pub const FRESH_BALANCE: u128 = 1_000_000_000_000_000_000_000;

#[derive(Clone)]
struct Held {
    info: AccountInfo,
    slots: HashMap<[u64; 4], U256>,
}

struct Tries {
    root: B256,
    accounts: SparseTrie,
    storages: HashMap<B256, (B256, SparseTrie)>,
}

#[derive(Default)]
pub struct World {
    accounts: HashMap<Address, Held>,
    codes: HashMap<B256, Vec<u8>>,
    hashes: HashMap<u64, B256>,
    images: RwLock<HashMap<B256, Arc<FrozenCode>>>,
    tries: OnceLock<Mutex<Tries>>,
}

pub struct Path {
    pub storage_root: B256,
    pub nodes: Vec<Vec<u8>>,
    pub slots: Vec<Vec<Vec<u8>>>,
}

impl Clone for World {
    fn clone(&self) -> World {
        World { accounts: self.accounts.clone(), codes: self.codes.clone(), hashes: self.hashes.clone(), images: RwLock::new(HashMap::default()), tries: OnceLock::new() }
    }
}

fn account_leaf(info: &AccountInfo, storage_root: &B256) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let whole = rlp::begin_list(&mut out);
    rlp::encode_u64(&mut out, info.nonce);
    rlp::encode_be_trimmed(&mut out, &info.balance.to_be_bytes());
    rlp::encode_bytes(&mut out, storage_root);
    rlp::encode_bytes(&mut out, &info.code_hash);
    rlp::end_list(&mut out, whole);
    out
}

fn proof(trie: &mut SparseTrie, key: &B256) -> Vec<Vec<u8>> {
    let mut nodes = ProofNodes::new();
    let mut found: Vec<&[u8]> = Vec::new();
    if trie.prove(&[key.as_slice()], &mut nodes).is_ok() {
        nodes.proof_for(key, &mut found);
    }
    found.into_iter().map(<[u8]>::to_vec).collect()
}

impl World {
    fn held(&mut self, address: &Address) -> &mut Held {
        self.tries = OnceLock::new();
        self.accounts.entry(*address).or_insert_with(|| Held { info: AccountInfo { balance: U256::ZERO, nonce: 0, code_hash: KECCAK_EMPTY }, slots: HashMap::default() })
    }

    pub fn deploy(&mut self, address: &Address, code: &[u8]) {
        let code_hash = if code.is_empty() { KECCAK_EMPTY } else { keccak::keccak256(code) };
        self.codes.insert(code_hash, code.to_vec());
        let held = self.held(address);
        (held.info.nonce, held.info.code_hash) = (1, code_hash);
    }

    pub fn fund(&mut self, address: &Address, balance: U256) {
        self.held(address).info.balance = balance;
    }

    pub fn put(&mut self, address: &Address, slot: U256, value: U256) {
        let slots = &mut self.held(address).slots;
        if value.is_zero() {
            slots.remove(&slot.0);
        } else {
            slots.insert(slot.0, value);
        }
    }

    pub fn name_block(&mut self, number: u64, hash: B256) {
        self.hashes.insert(number, hash);
    }

    pub fn info(&self, address: &Address) -> Option<AccountInfo> {
        self.accounts.get(address).map(|held| held.info)
    }

    pub fn code_of(&self, address: &Address) -> Option<&[u8]> {
        self.codes.get(&self.accounts.get(address)?.info.code_hash).map(Vec::as_slice)
    }

    pub fn each(&self, mut visit: impl FnMut(&Address, &AccountInfo, &[u8], &mut dyn Iterator<Item = (U256, U256)>)) {
        for (address, held) in self.accounts.iter() {
            let code = self.codes.get(&held.info.code_hash).map_or(&[][..], Vec::as_slice);
            visit(address, &held.info, code, &mut held.slots.iter().map(|(slot, value)| (U256(*slot), *value)));
        }
    }

    pub fn apply(&mut self, diff: &StateDiff) {
        self.tries = OnceLock::new();
        for address in diff.destroyed.iter() {
            self.accounts.remove(address);
        }
        for (hash, code) in diff.code.iter() {
            self.codes.insert(*hash, code.bytes().to_vec());
        }
        for change in diff.accounts.iter() {
            let held = self.held(&change.address);
            held.info = change.info;
            if change.storage_wiped {
                held.slots.clear();
            }
            for (slot, value) in change.storage.iter() {
                self.put(&change.address, *slot, *value);
            }
        }
    }

    pub fn apply_list(&mut self, list: &Bal) {
        self.tries = OnceLock::new();
        let before = self.clone();
        let old = |address: &Address| {
            before.info(address).map(|info| AccountValue { nonce: info.nonce, balance: info.balance, code_hash: info.code_hash, storage_root: EMPTY_ROOT })
        };
        list.changes(old, self);
    }

    fn tries(&self) -> &Mutex<Tries> {
        self.tries.get_or_init(|| {
            let mut tries = Tries { root: EMPTY_ROOT, accounts: SparseTrie::new(), storages: HashMap::default() };
            for (address, held) in self.accounts.iter() {
                let key = keccak256_20(address);
                let mut storage = SparseTrie::new();
                for (slot, value) in held.slots.iter() {
                    let mut leaf: Vec<u8> = Vec::new();
                    rlp::encode_be_trimmed(&mut leaf, &value.to_be_bytes());
                    let _ = storage.insert(&keccak256_32(&U256(*slot).to_be_bytes()), &leaf);
                }
                let root = storage.root();
                let _ = tries.accounts.insert(&key, &account_leaf(&held.info, &root));
                tries.storages.insert(key, (root, storage));
            }
            tries.root = tries.accounts.root();
            Mutex::new(tries)
        })
    }

    pub fn root(&self) -> B256 {
        self.tries().lock().map_or([0; 32], |tries| tries.root)
    }

    pub fn climb(&self, account: &B256, slots: &[B256]) -> Path {
        let mut tries = self.tries().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let nodes = proof(&mut tries.accounts, account);
        match tries.storages.get_mut(account) {
            Some((root, trie)) => Path { storage_root: *root, nodes, slots: slots.iter().map(|slot| proof(trie, slot)).collect() },
            None => Path { storage_root: EMPTY_ROOT, nodes, slots: vec![Vec::new(); slots.len()] },
        }
    }
}

impl Sink for World {
    fn account(&mut self, address: &Address, value: Option<&AccountValue>) {
        match value {
            Some(value) => self.held(address).info = AccountInfo { nonce: value.nonce, balance: value.balance, code_hash: value.code_hash },
            None => drop(self.accounts.remove(address)),
        }
    }

    fn slot(&mut self, address: &Address, key: &U256, value: U256) {
        self.put(address, *key, value);
    }

    fn code(&mut self, hash: &B256, code: &[u8]) {
        self.codes.insert(*hash, code.to_vec());
    }
}

impl StateReader for World {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        Some(self.info(address))
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        Some(self.accounts.get(address).and_then(|held| held.slots.get(&slot.0)).copied().unwrap_or(U256::ZERO))
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.codes.get(code_hash).cloned()
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        Some(self.hashes.get(&number).copied().unwrap_or([0; 32]))
    }

    fn has_storage(&self, address: &Address) -> bool {
        self.accounts.get(address).is_some_and(|held| !held.slots.is_empty())
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.images.read().ok()?.get(code_hash).cloned()
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        if let Ok(mut images) = self.images.write() {
            images.insert(*code_hash, Arc::new(image));
        }
    }
}
