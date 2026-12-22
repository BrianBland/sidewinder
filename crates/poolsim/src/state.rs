use std::cell::Cell;
use keyed::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::B256;
use evm::KECCAK_EMPTY;
use u256::U256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccountState {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
}

pub struct Prestate {
    pub number: u64,
    pub accounts: Vec<(Address, Option<AccountState>)>,
    pub storage: Vec<(Address, U256, U256)>,
    pub block_hashes: Vec<(u64, B256)>,
}

impl Prestate {
    pub fn new(number: u64) -> Prestate {
        Prestate { number, accounts: Vec::new(), storage: Vec::new(), block_hashes: Vec::new() }
    }
}

pub struct CodeStore {
    codes: HashMap<B256, Rc<Bytecode>>,
    bytes: HashMap<B256, Arc<Vec<u8>>>,
}

impl CodeStore {
    pub fn new() -> CodeStore {
        CodeStore { codes: HashMap::default(), bytes: HashMap::default() }
    }

    pub fn add(&mut self, code: &[u8]) -> B256 {
        if code.len() == 0 {
            return KECCAK_EMPTY;
        }
        let code_hash = keccak::keccak256(code);
        if !self.codes.contains_key(&code_hash) {
            self.codes.insert(code_hash, Rc::new(Bytecode::new(code)));
            let mut copy: Vec<u8> = Vec::with_capacity(code.len());
            copy.extend_from_slice(code);
            self.bytes.insert(code_hash, Arc::new(copy));
        }
        code_hash
    }

    pub fn bytes(&self, code_hash: &B256) -> Option<Arc<Vec<u8>>> {
        match self.bytes.get(code_hash) {
            Some(code) => Some(Arc::clone(code)),
            None => None,
        }
    }

    pub fn get(&self, code_hash: &B256) -> Option<Rc<Bytecode>> {
        match self.codes.get(code_hash) {
            Some(code) => Some(Rc::clone(code)),
            None => None,
        }
    }
}

pub struct WindowState {
    accounts: HashMap<Address, Option<AccountInfo>>,
    slots: HashMap<(Address, [u64; 4]), U256>,
    block_hashes: HashMap<u64, B256>,
    codes: HashMap<B256, Arc<Vec<u8>>>,
}

impl sched::StateReader for WindowState {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        match self.accounts.get(address) {
            Some(found) => Some(*found),
            None => None,
        }
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        match self.slots.get(&(*address, slot.0)) {
            Some(value) => Some(*value),
            None => None,
        }
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        match self.codes.get(code_hash) {
            Some(code) => Some(code.to_vec()),
            None => None,
        }
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        match self.block_hashes.get(&number) {
            Some(hash) => Some(*hash),
            None => None,
        }
    }
}

pub struct WindowDb {
    state: Arc<WindowState>,
    codes: HashMap<B256, Rc<Bytecode>>,
    empty_code: Rc<Bytecode>,
    misses: Rc<Cell<u32>>,
}

impl WindowDb {
    pub fn merge(first_block: u64, prestates: &[&Prestate], codes: &CodeStore, misses: Rc<Cell<u32>>) -> WindowDb {
        let mut state = WindowState {
            accounts: HashMap::default(),
            slots: HashMap::default(),
            block_hashes: HashMap::default(),
            codes: HashMap::default(),
        };
        let mut rc_codes: HashMap<B256, Rc<Bytecode>> = HashMap::default();
        let mut applied: Vec<bool> = Vec::with_capacity(prestates.len());
        let mut index: usize = 0;
        while index < prestates.len() {
            applied.push(false);
            index += 1;
        }
        loop {
            let mut pick: usize = prestates.len();
            index = 0;
            while index < prestates.len() {
                let number = prestates[index].number;
                if !applied[index] && number >= first_block && (pick == prestates.len() || number < prestates[pick].number)
                {
                    pick = index;
                }
                index += 1;
            }
            if pick == prestates.len() {
                break;
            }
            overlay(&mut state, &mut rc_codes, first_block, prestates[pick], codes);
            applied[pick] = true;
        }
        WindowDb { state: Arc::new(state), codes: rc_codes, empty_code: Rc::new(Bytecode::empty()), misses }
    }

    pub fn shared(&self) -> Arc<WindowState> {
        Arc::clone(&self.state)
    }

    pub fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        match self.state.accounts.get(address) {
            Some(found) => Some(*found),
            None => None,
        }
    }

    pub fn slot(&self, address: &Address, slot: U256) -> Option<U256> {
        match self.state.slots.get(&(*address, slot.0)) {
            Some(value) => Some(*value),
            None => None,
        }
    }

    pub fn account_count(&self) -> usize {
        self.state.accounts.len()
    }

    pub fn slot_count(&self) -> usize {
        self.state.slots.len()
    }

    fn miss(&self) {
        self.misses.set(self.misses.get() + 1);
    }
}

fn overlay(
    window: &mut WindowState,
    rc_codes: &mut HashMap<B256, Rc<Bytecode>>,
    first_block: u64,
    prestate: &Prestate,
    codes: &CodeStore,
) {
    let mut index: usize = 0;
    while index < prestate.accounts.len() {
        let (address, state) = prestate.accounts[index];
        let info = match state {
            Some(state) => {
                if state.code_hash != KECCAK_EMPTY {
                    match codes.get(&state.code_hash) {
                        Some(code) => {
                            rc_codes.insert(state.code_hash, code);
                        }
                        None => {}
                    }
                    match codes.bytes(&state.code_hash) {
                        Some(code) => {
                            window.codes.insert(state.code_hash, code);
                        }
                        None => {}
                    }
                }
                Some(AccountInfo { balance: state.balance, nonce: state.nonce, code_hash: state.code_hash })
            }
            None => None,
        };
        if !window.accounts.contains_key(&address) {
            window.accounts.insert(address, info);
        }
        index += 1;
    }
    index = 0;
    while index < prestate.storage.len() {
        let (address, slot, value) = prestate.storage[index];
        if !window.slots.contains_key(&(address, slot.0)) {
            window.slots.insert((address, slot.0), value);
        }
        index += 1;
    }
    index = 0;
    while index < prestate.block_hashes.len() {
        let (number, hash) = prestate.block_hashes[index];
        if number < first_block {
            window.block_hashes.insert(number, hash);
        }
        index += 1;
    }
}

impl Database for WindowDb {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        match self.state.accounts.get(address) {
            Some(found) => *found,
            None => {
                self.miss();
                None
            }
        }
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        match self.codes.get(code_hash) {
            Some(code) => Rc::clone(code),
            None => {
                if *code_hash != KECCAK_EMPTY {
                    self.miss();
                }
                Rc::clone(&self.empty_code)
            }
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        match self.state.slots.get(&(*address, slot.0)) {
            Some(value) => *value,
            None => {
                self.miss();
                U256::ZERO
            }
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match self.state.block_hashes.get(&number) {
            Some(hash) => *hash,
            None => {
                self.miss();
                [0u8; 32]
            }
        }
    }

    fn has_storage(&mut self, _address: &Address) -> bool {
        false
    }
}
