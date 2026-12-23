use std::rc::Rc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use u256::U256;

use crate::analysis::{analyze, without_unknown, Analysis};
use crate::opcode::OpInfo;
use crate::program::{compile, Program};

pub type Address = [u8; 20];
pub type B256 = [u8; 32];

pub const KECCAK_EMPTY: B256 = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6,
    0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

pub const CODE_PADDING: usize = 33;
pub const DELEGATION_LEN: usize = 23;
const IDENTITY_SAMPLES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccountInfo {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
}

impl AccountInfo {
    pub const EMPTY: AccountInfo = AccountInfo { balance: U256::ZERO, nonce: 0, code_hash: KECCAK_EMPTY };

    pub fn empty() -> AccountInfo {
        AccountInfo::EMPTY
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
    fn basic_from_base(&mut self, address: &Address) -> (Option<AccountInfo>, bool) {
        (self.basic(address), false)
    }
    fn storage_from_base(&mut self, address: &Address, slot: &U256) -> (U256, bool) {
        (self.storage(address, slot), false)
    }
    fn stalls(&mut self, _address: &Address, _slot: Option<&U256>) -> bool {
        false
    }
    fn landed(&mut self) -> bool {
        true
    }
    fn glimpse_account(&mut self, _address: &Address) -> Glimpse {
        Glimpse::Pending
    }
    fn glimpse_slot(&mut self, _address: &Address, _slot: &U256) -> Option<U256> {
        None
    }
    fn glimpse_code(&mut self, _code_hash: &B256) -> Option<Rc<Bytecode>> {
        None
    }
    fn foreseen(&mut self, _vision: &Vision) {}
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Glimpse {
    Pending,
    Known { info: Option<AccountInfo>, balance_unknown: bool },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Vision {
    pub work: u32,
    pub guesses: u32,
    pub skips: u32,
    pub ending: Option<VisionEnd>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VisionEnd {
    pub success: bool,
    pub gas_left: u64,
    pub output: Vec<u8>,
}

struct Image {
    padded: Vec<u8>,
    len: usize,
    analysis: OnceLock<Analysis>,
    analysis_clz: OnceLock<Analysis>,
    program: OnceLock<Program>,
    program_clz: OnceLock<Program>,
    merge: OnceLock<Box<Elder>>,
    shanghai: OnceLock<Box<Elder>>,
    identity: OnceLock<u64>,
    heat: AtomicU32,
    native: AtomicU64,
    native_clz: AtomicU64,
}

impl Image {
    fn elder_bytes(&self) -> usize {
        [&self.merge, &self.shanghai].into_iter().filter_map(|elder| elder.get()).map(|elder| elder.padded.len() * 2).sum()
    }

    fn program_bytes(&self) -> usize {
        let elders = [&self.merge, &self.shanghai].into_iter().filter_map(|elder| elder.get()).map(|elder| &elder.program);
        let programs = [&self.program, &self.program_clz].into_iter().chain(elders);
        programs.filter_map(|program| program.get()).map(|program| program.heap_bytes()).sum()
    }
}

struct Elder {
    padded: Vec<u8>,
    analysis: Analysis,
    program: OnceLock<Program>,
    native: AtomicU64,
}

pub struct Bytecode {
    image: Arc<Image>,
}

pub struct FrozenCode {
    image: Arc<Image>,
}

impl FrozenCode {
    pub fn bytes(&self) -> usize {
        self.image.padded.len() * 2 + self.image.elder_bytes() + self.image.program_bytes()
    }

    pub fn delegation_target(&self) -> Option<Address> {
        delegation_of(&self.image.padded[0..self.image.len])
    }
}

impl Bytecode {
    pub fn freeze(&self) -> FrozenCode {
        FrozenCode { image: Arc::clone(&self.image) }
    }

    pub fn thaw(frozen: &FrozenCode) -> Bytecode {
        Bytecode { image: Arc::clone(&frozen.image) }
    }

    pub fn analyzed(&self) -> bool {
        let image = &self.image;
        image.analysis.get().is_some() || image.analysis_clz.get().is_some() || image.shanghai.get().is_some() || image.merge.get().is_some()
    }

    pub fn decoded(&self) -> bool {
        self.image.program.get().is_some() || self.image.program_clz.get().is_some()
    }

    pub fn new(code: &[u8]) -> Bytecode {
        let len = code.len();
        let mut padded: Vec<u8> = Vec::with_capacity(len + CODE_PADDING);
        padded.extend_from_slice(code);
        padded.resize(len + CODE_PADDING, 0u8);
        Bytecode {
            image: Arc::new(Image {
                padded,
                len,
                analysis: OnceLock::new(),
                analysis_clz: OnceLock::new(),
                program: OnceLock::new(),
                program_clz: OnceLock::new(),
                merge: OnceLock::new(),
                shanghai: OnceLock::new(),
                identity: OnceLock::new(),
                heat: AtomicU32::new(0),
                native: AtomicU64::new(0),
                native_clz: AtomicU64::new(0),
            }),
        }
    }

    pub fn empty() -> Bytecode {
        Bytecode::new(&[])
    }

    pub fn len(&self) -> usize {
        self.image.len
    }

    pub fn is_empty(&self) -> bool {
        self.image.len == 0
    }

    pub fn padded(&self) -> &[u8] {
        self.image.padded.as_slice()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.image.padded[0..self.image.len]
    }

    pub(crate) fn script(&self, table: &[OpInfo; 256], fork: Fork) -> (&[u8], &Analysis) {
        let cell = match fork {
            Fork::Osaka => &self.image.analysis_clz,
            Fork::Prague | Fork::Cancun => &self.image.analysis,
            Fork::Shanghai => return self.elder(&self.image.shanghai, table),
            Fork::Merge => return self.elder(&self.image.merge, table),
        };
        (self.image.padded.as_slice(), cell.get_or_init(|| analyze(self.image.padded.as_slice(), self.image.len, table)))
    }

    pub(crate) fn touch(&self) -> u32 {
        self.image.heat.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    pub(crate) fn program_if_ready(&self, fork: Fork) -> Option<(&Analysis, &Program)> {
        match fork {
            Fork::Osaka => Some((self.image.analysis_clz.get()?, self.image.program_clz.get()?)),
            Fork::Prague | Fork::Cancun => Some((self.image.analysis.get()?, self.image.program.get()?)),
            Fork::Shanghai => {
                let elder = self.image.shanghai.get()?;
                Some((&elder.analysis, elder.program.get()?))
            }
            Fork::Merge => {
                let elder = self.image.merge.get()?;
                Some((&elder.analysis, elder.program.get()?))
            }
        }
    }

    pub(crate) fn program(&self, table: &[OpInfo; 256], fork: Fork) -> (&[u8], &Analysis, &Program) {
        match fork {
            Fork::Osaka => {
                let analysis = self.image.analysis_clz.get_or_init(|| analyze(self.image.padded.as_slice(), self.image.len, table));
                let prog = self.image.program_clz.get_or_init(|| compile(self.image.padded.as_slice(), self.image.len, table, analysis));
                (self.image.padded.as_slice(), analysis, prog)
            }
            Fork::Prague | Fork::Cancun => {
                let analysis = self.image.analysis.get_or_init(|| analyze(self.image.padded.as_slice(), self.image.len, table));
                let prog = self.image.program.get_or_init(|| compile(self.image.padded.as_slice(), self.image.len, table, analysis));
                (self.image.padded.as_slice(), analysis, prog)
            }
            Fork::Shanghai => self.elder_program(&self.image.shanghai, table),
            Fork::Merge => self.elder_program(&self.image.merge, table),
        }
    }

    pub(crate) fn native(&self, fork: Fork) -> Option<&AtomicU64> {
        match fork {
            Fork::Osaka => Some(&self.image.native_clz),
            Fork::Prague | Fork::Cancun => Some(&self.image.native),
            Fork::Shanghai => Some(&self.image.shanghai.get()?.native),
            Fork::Merge => Some(&self.image.merge.get()?.native),
        }
    }

    #[cold]
    fn elder<'a>(&'a self, cell: &'a OnceLock<Box<Elder>>, table: &[OpInfo; 256]) -> (&'a [u8], &'a Analysis) {
        let elder = cell.get_or_init(|| {
            let padded = without_unknown(self.image.padded.as_slice(), self.image.len, table);
            let analysis = analyze(padded.as_slice(), self.image.len, table);
            Box::new(Elder { padded, analysis, program: OnceLock::new(), native: AtomicU64::new(0) })
        });
        (elder.padded.as_slice(), &elder.analysis)
    }

    #[cold]
    fn elder_program<'a>(&'a self, cell: &'a OnceLock<Box<Elder>>, table: &[OpInfo; 256]) -> (&'a [u8], &'a Analysis, &'a Program) {
        let elder = cell.get_or_init(|| {
            let padded = without_unknown(self.image.padded.as_slice(), self.image.len, table);
            let analysis = analyze(padded.as_slice(), self.image.len, table);
            Box::new(Elder { padded, analysis, program: OnceLock::new(), native: AtomicU64::new(0) })
        });
        let prog = elder.program.get_or_init(|| compile(elder.padded.as_slice(), self.image.len, table, &elder.analysis));
        (elder.padded.as_slice(), &elder.analysis, prog)
    }

    pub(crate) fn identity(&self) -> u64 {
        *self.image.identity.get_or_init(|| {
            let mut mixed = (self.image.len as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let stride = (self.image.len / IDENTITY_SAMPLES).max(8);
            let mut at: usize = 0;
            while at < self.image.len {
                let window = &self.image.padded[at..at + 8];
                let word = u64::from_le_bytes([window[0], window[1], window[2], window[3], window[4], window[5], window[6], window[7]]);
                mixed = (mixed ^ word).wrapping_mul(0xd6e8_feb8_6659_fd93);
                mixed ^= mixed >> 32;
                at += stride;
            }
            mixed
        })
    }

    pub fn delegation_target(&self) -> Option<Address> {
        delegation_of(&self.image.padded[0..self.image.len])
    }
}

pub fn delegation_of(code: &[u8]) -> Option<Address> {
    if code.len() != DELEGATION_LEN || code[0] != 0xef || code[1] != 0x01 || code[2] != 0x00 {
        return None;
    }
    let mut target = [0u8; 20];
    target.copy_from_slice(&code[3..DELEGATION_LEN]);
    Some(target)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fork {
    Merge,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Spec {
    pub fork: Fork,
    pub eip3651_warm_coinbase: bool,
    pub eip3860_initcode: bool,
    pub eip6780_selfdestruct: bool,
    pub eip7702_delegation: bool,
    pub eip7623_calldata_floor: bool,
    pub eip7939_clz: bool,
    pub eip7825_tx_gas_cap: bool,
    pub eip7610_storage_collision: bool,
    pub max_code_size: usize,
    pub max_initcode_size: usize,
}

impl Spec {
    pub fn merge() -> Spec {
        let mut spec = Spec::shanghai();
        spec.fork = Fork::Merge;
        spec.eip3651_warm_coinbase = false;
        spec.eip3860_initcode = false;
        spec.max_initcode_size = usize::MAX;
        spec
    }

    pub fn shanghai() -> Spec {
        let mut spec = Spec::cancun();
        spec.fork = Fork::Shanghai;
        spec.eip6780_selfdestruct = false;
        spec
    }

    pub fn cancun() -> Spec {
        Spec {
            fork: Fork::Cancun,
            eip3651_warm_coinbase: true,
            eip3860_initcode: true,
            eip6780_selfdestruct: true,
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

#[inline(always)]
pub fn word_to_address(word: U256) -> Address {
    let mut address = [0u8; 20];
    u256::slot::put_address(&mut address, &word);
    address
}

pub fn address_to_word(address: &Address) -> U256 {
    U256::from_be_slice(address.as_slice())
}
