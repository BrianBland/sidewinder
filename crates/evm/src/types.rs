use std::cell::OnceCell;
use std::rc::Rc;
use u256::U256;

pub type Address = [u8; 20];
pub type B256 = [u8; 32];

pub const KECCAK_EMPTY: B256 = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6,
    0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

pub const CODE_PADDING: usize = 33;
pub const DELEGATION_LEN: usize = 23;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccountInfo {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
}

impl AccountInfo {
    pub fn empty() -> AccountInfo {
        AccountInfo { balance: U256::ZERO, nonce: 0, code_hash: KECCAK_EMPTY }
    }

    pub fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance.is_zero() && self.code_hash == KECCAK_EMPTY
    }

    pub fn has_code(&self) -> bool {
        self.code_hash != KECCAK_EMPTY
    }
}

pub trait Database {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo>;
    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode>;
    fn storage(&mut self, address: &Address, slot: &U256) -> U256;
    fn block_hash(&mut self, number: u64) -> B256;
    fn has_storage(&mut self, address: &Address) -> bool;
}

pub struct Bytecode {
    padded: Vec<u8>,
    len: usize,
    jumpdests: OnceCell<Vec<u64>>,
}

fn analyze_jumpdests(padded: &[u8], len: usize) -> Vec<u64> {
    let mut table: Vec<u64> = Vec::new();
    table.resize(len / 64 + 1, 0u64);
    let mut pc: usize = 0;
    while pc < len {
        let op = padded[pc];
        if op == 0x5b {
            table[pc / 64] |= 1u64 << ((pc % 64) as u32);
            pc += 1;
        } else if op >= 0x60 && op <= 0x7f {
            pc += ((op - 0x5f) as usize) + 1;
        } else {
            pc += 1;
        }
    }
    table
}

fn table_bit(table: &Vec<u64>, target: usize) -> bool {
    ((table[target / 64] >> ((target % 64) as u32)) & 1) == 1
}

impl Bytecode {
    pub fn new(code: &[u8]) -> Bytecode {
        let len = code.len();
        let mut padded: Vec<u8> = Vec::with_capacity(len + CODE_PADDING);
        padded.extend_from_slice(code);
        padded.resize(len + CODE_PADDING, 0u8);
        Bytecode { padded, len, jumpdests: OnceCell::new() }
    }

    pub fn empty() -> Bytecode {
        Bytecode::new(&[])
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn padded(&self) -> &[u8] {
        self.padded.as_slice()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.padded[0..self.len]
    }

    pub fn is_jumpdest(&self, target: usize) -> bool {
        if target >= self.len {
            return false;
        }
        match self.jumpdests.get() {
            Some(table) => table_bit(table, target),
            None => {
                let table = analyze_jumpdests(self.padded.as_slice(), self.len);
                let hit = table_bit(&table, target);
                let _ = self.jumpdests.set(table);
                hit
            }
        }
    }

    pub fn delegation_target(&self) -> Option<Address> {
        if self.len != DELEGATION_LEN {
            return None;
        }
        if self.padded[0] != 0xef || self.padded[1] != 0x01 || self.padded[2] != 0x00 {
            return None;
        }
        let mut target = [0u8; 20];
        let mut index: usize = 0;
        while index < 20 {
            target[index] = self.padded[3 + index];
            index += 1;
        }
        Some(target)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fork {
    Cancun,
    Prague,
    Osaka,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Spec {
    pub fork: Fork,
    pub eip7702_delegation: bool,
    pub eip7623_calldata_floor: bool,
    pub eip7939_clz: bool,
    pub eip7825_tx_gas_cap: bool,
    pub eip7610_storage_collision: bool,
    pub max_code_size: usize,
    pub max_initcode_size: usize,
}

impl Spec {
    pub fn cancun() -> Spec {
        Spec {
            fork: Fork::Cancun,
            eip7702_delegation: false,
            eip7623_calldata_floor: false,
            eip7939_clz: false,
            eip7825_tx_gas_cap: false,
            eip7610_storage_collision: true,
            max_code_size: 24576,
            max_initcode_size: 49152,
        }
    }

    pub fn prague() -> Spec {
        let mut spec = Spec::cancun();
        spec.fork = Fork::Prague;
        spec.eip7702_delegation = true;
        spec.eip7623_calldata_floor = true;
        spec
    }

    pub fn osaka() -> Spec {
        let mut spec = Spec::prague();
        spec.fork = Fork::Osaka;
        spec.eip7939_clz = true;
        spec.eip7825_tx_gas_cap = true;
        spec
    }

    pub fn base_current() -> Spec {
        let mut spec = Spec::osaka();
        spec.eip7610_storage_collision = false;
        spec
    }
}

#[derive(Clone, Debug)]
pub struct BlockEnv {
    pub number: u64,
    pub coinbase: Address,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub basefee: U256,
    pub prevrandao: B256,
    pub blob_basefee: U256,
}

#[derive(Clone, Debug)]
pub struct TxEnv {
    pub origin: Address,
    pub gas_price: U256,
    pub blob_hashes: Vec<B256>,
}

#[derive(Clone, Debug)]
pub struct Env {
    pub chain_id: u64,
    pub block: BlockEnv,
    pub tx: TxEnv,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    pub address: Address,
    pub topics: [B256; 4],
    pub topic_count: usize,
    pub data: Vec<u8>,
}

impl Log {
    pub fn topics(&self) -> &[B256] {
        &self.topics[0..self.topic_count]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HaltReason {
    OutOfGas,
    InvalidOpcode,
    StackUnderflow,
    StackOverflow,
    InvalidJump,
    WriteProtection,
    ReturnDataOutOfBounds,
    CallDepth,
    InsufficientBalance,
    NonceOverflow,
    CreateCollision,
    InitcodeSizeLimit,
    CodeSizeLimit,
    InvalidCodePrefix,
    PrecompileFailure,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExitStatus {
    Success,
    Revert,
    Halt(HaltReason),
}

pub fn word_to_address(word: U256) -> Address {
    let bytes = word.to_be_bytes();
    let mut address = [0u8; 20];
    let mut index: usize = 0;
    while index < 20 {
        address[index] = bytes[12 + index];
        index += 1;
    }
    address
}

pub fn address_to_word(address: &Address) -> U256 {
    U256::from_be_slice(address.as_slice())
}
