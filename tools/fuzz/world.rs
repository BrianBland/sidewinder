use evm::{AccountInfo, Address, B256, KECCAK_EMPTY};
use keyed::HashMap;
use u256::U256;

pub const WORDS: &[&[u8]] = &[
    &[0x73, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0],
    &[0x73, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1, 0xc1],
    &[0x5f, 0x5f, 0x5f, 0x5f, 0x5f],
    &[0x5f, 0x5f, 0x5f, 0x5f, 0x60, 1, 0x73],
    &[0x5a, 0xf1],
    &[0x5a, 0xf4],
    &[0x5a, 0xfa],
    &[0x5a, 0xf2],
    &[0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55],
    &[0x33, 0xff],
    &[0x61, 0x33, 0xff, 0x5f, 0x52, 0x5f, 0x60, 2, 0x60, 30, 0x5f, 0xf5],
    &[0x5f, 0x35],
    &[0x36, 0x5f, 0x5f, 0x37],
    &[0x3d, 0x5f, 0x5f, 0x3e, 0x3d, 0x5f, 0xf3],
    &[0x3d, 0x5f, 0x5f, 0x3e, 0x3d, 0x5f, 0xfd],
    &[0x5b, 0x5a, 0x61, 0x10, 0, 0x10, 0x57],
    &[0x5f, 0x5c, 0x60, 1, 0x01, 0x5f, 0x5d],
    &[0x33, 0x31],
    &[0x47],
    &[0x48, 0x3a, 0x42, 0x43, 0x44, 0x45, 0x46],
    &[0x60, 0xff, 0x5f, 0x5f, 0xa1],
    &[0x5e],
    &[0x20],
];

pub const SPECIAL: [Address; 6] = [
    native::ACTIVATION_REGISTRY,
    native::POLICY_REGISTRY,
    native::B20_FACTORY,
    native::NONCE_MANAGER,
    native::TX_CONTEXT,
    chainspec::BASE_TIME,
];

#[derive(Clone)]
pub struct State {
    pub slots: HashMap<(Address, [u64; 4]), U256>,
    pub accounts: HashMap<Address, AccountInfo>,
    pub codes: HashMap<B256, Vec<u8>>,
    pub wild: Option<u8>,
    pub coins: HashMap<B256, U256>,
}

impl State {
    pub fn new() -> State {
        State {
            slots: HashMap::default(),
            accounts: HashMap::default(),
            codes: HashMap::default(),
            wild: None,
            coins: HashMap::default(),
        }
    }

    pub fn put(&mut self, address: Address, balance: u64, nonce: u64, code: &[u8]) {
        self.put_u256(address, U256::from_u64(balance), nonce, code);
    }

    pub fn put_u256(&mut self, address: Address, balance: U256, nonce: u64, code: &[u8]) {
        let code_hash = if code.is_empty() { KECCAK_EMPTY } else { keccak::keccak256(code) };
        if !code.is_empty() {
            self.codes.insert(code_hash, code.to_vec());
        }
        self.accounts.insert(address, AccountInfo { balance, nonce, code_hash });
    }
}

impl sched::StateReader for State {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        Some(self.accounts.get(address).copied())
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        if let Some(value) = self.slots.get(&(*address, slot.0)) {
            return Some(*value);
        }
        if *address == native::ACTIVATION_REGISTRY && (self.wild.is_some() || !self.coins.is_empty()) {
            return Some(U256::from_u64(1));
        }
        let Some(wild) = self.wild else {
            return Some(self.coins.get(&slot.to_be_bytes()).copied().filter(|_| address[0] == 0xb2).unwrap_or(U256::ZERO));
        };
        if address[0] != 0xb2 && !SPECIAL.contains(address) {
            return Some(U256::ZERO);
        }
        let roll = keccak::keccak256(&[address.as_slice(), &slot.to_be_bytes(), &[wild]].concat());
        Some(match roll[0] % 8 {
            0 | 1 => U256::ZERO,
            2 | 3 => U256::from_u64(1),
            4 => U256::from_u64(u64::from_le_bytes(roll[8..16].try_into().unwrap()) >> (roll[1] % 64)),
            5 => U256::from_be_slice(&[roll[2] % 34]),
            6 => U256::from_be_slice(&[0xa0; 20]),
            _ => U256::from_be_slice(&roll),
        })
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.codes.get(code_hash).cloned()
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        Some(keccak::keccak256(&number.to_be_bytes()))
    }
}

pub struct Delayed<'a> {
    pub state: &'a State,
    pub clock: u64,
    pub due: HashMap<Vec<u8>, u64>,
    pub salt: u8,
}

impl<'a> Delayed<'a> {
    pub fn new(state: &'a State, salt: u8) -> Delayed<'a> {
        Delayed { state, clock: 0, due: HashMap::default(), salt }
    }

    fn arrived(&mut self, key: Vec<u8>) -> bool {
        let wait = key.iter().fold(self.salt as u64, |mixed, byte| mixed.wrapping_mul(31).wrapping_add(*byte as u64)) % 7;
        let clock = self.clock;
        *self.due.entry(key).or_insert(clock + wait) <= clock
    }
}

impl<'a> sched::Source for Delayed<'a> {
    fn account(&mut self, address: &Address) -> sched::Fetch<Option<Option<AccountInfo>>> {
        if self.arrived(address.to_vec()) { sched::Fetch::Ready(sched::StateReader::account(self.state, address)) } else { sched::Fetch::Pending(0) }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> sched::Fetch<Option<U256>> {
        let key = [address.as_slice(), &slot.to_be_bytes()].concat();
        if self.arrived(key) { sched::Fetch::Ready(sched::StateReader::storage(self.state, address, slot)) } else { sched::Fetch::Pending(0) }
    }

    fn code(&mut self, code_hash: &B256) -> sched::Fetch<Option<Vec<u8>>> {
        if self.arrived(code_hash.to_vec()) { sched::Fetch::Ready(sched::StateReader::code(self.state, code_hash)) } else { sched::Fetch::Pending(0) }
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        sched::StateReader::block_hash(self.state, number)
    }

    fn progress(&mut self, _wait: bool) -> bool {
        self.clock += 1;
        true
    }
}

pub struct Take<'a>(pub &'a [u8]);

impl<'a> Take<'a> {
    pub fn byte(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else { return 0 };
        self.0 = rest;
        *first
    }

    pub fn piece(&mut self, len: usize) -> &'a [u8] {
        let (piece, rest) = self.0.split_at(len.min(self.0.len()));
        self.0 = rest;
        piece
    }
}

pub fn programs() -> Vec<Vec<u8>> {
    let call = |to: u8, kind: u8| [vec![0x5f, 0x5f, 0x5f, 0x5f], if kind == 0xf1 { vec![0x60, 1] } else { vec![] }, vec![0x73], vec![to; 20], vec![0x5a, kind, 0x50]].concat();
    vec![
        vec![0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55],
        vec![0x5f, 0x35, 0x80, 0x54, 0x60, 1, 0x01, 0x90, 0x55, 0x33, 0x54, 0x33, 0x55],
        vec![0x61, 0x33, 0xff, 0x5f, 0x52, 0x5f, 0x60, 2, 0x60, 30, 0x5f, 0xf5, 0x5f, 0x5f, 0x5f, 0x5f, 0x60, 1, 0x85, 0x5a, 0xf1],
        [call(0xc1, 0xf1), call(0xc1, 0xfa), call(0xc0, 0xf4), vec![0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55]].concat(),
        vec![0x60, 40, 0x5b, 0x80, 0x31, 0x50, 0x80, 0x80, 0x55, 0x60, 1, 0x90, 0x03, 0x80, 0x60, 2, 0x57, 0x00],
        vec![0x36, 0x5f, 0x5f, 0x37, 0x36, 0x5f, 0x20, 0x54, 0x60, 1, 0x01, 0x36, 0x5f, 0x20, 0x55, 0x60, 1, 0x5f, 0x5f, 0xa1],
        vec![0x5f, 0x5c, 0x60, 1, 0x01, 0x5f, 0x5d, 0x5f, 0x54, 0x47, 0x01, 0x5f, 0x55, 0x32, 0xff],
        vec![0x60, 0x80, 0x5f, 0x5f, 0x5e, 0x60, 0x40, 0x5f, 0x60, 0x20, 0x5e, 0x5f, 0x5f, 0xfd],
        vault(),
    ]
}

pub fn vault() -> Vec<u8> {
    let amount = [0x5f, 0x35, 0x60, 0xf8, 0x1c];
    let deposit = [0x80, 0x60, 1, 0x16, 0x60, 20, 0x57, 0x5f, 0x54, 0x01, 0x5f, 0x55, 0x00, 0xfe, 0xfe];
    let withdraw = [0x5b, 0x80, 0x5f, 0x54, 0x10, 0x60, 35, 0x57, 0x5f, 0x54, 0x03, 0x5f, 0x55, 0x00, 0xfe];
    let refuse = [0x5b, 0x50, 0x60, 1, 0x54, 0x60, 1, 0x01, 0x60, 1, 0x55, 0x00];
    [amount.as_slice(), &deposit, &withdraw, &refuse].concat()
}
