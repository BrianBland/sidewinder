use std::rc::Rc;

use evm::{Address, Bytecode, Database, Env, Journal, Log, B256, ENV_TIMESTAMP};
use u256::U256;

use crate::sigs;

pub const WARM_READ_GAS: u64 = 100;
pub const COLD_SLOAD_EXTRA_GAS: u64 = 2000;
pub const COLD_SLOAD_GAS: u64 = 2100;
pub const COLD_ACCOUNT_EXTRA_GAS: u64 = 2500;
pub const SSTORE_SET_EXTRA_GAS: u64 = 19900;
pub const SSTORE_RESET_EXTRA_GAS: u64 = 2800;
pub const SSTORE_CLEAR_REFUND: i64 = 4800;
pub const SSTORE_SENTRY_GAS: u64 = 2300;
pub const LOG_GAS: u64 = 375;
pub const LOG_TOPIC_GAS: u64 = 375;
pub const LOG_DATA_GAS: u64 = 8;
pub const KECCAK_GAS: u64 = 30;
pub const KECCAK_WORD_GAS: u64 = 6;
pub const CODE_DEPOSIT_BYTE_GAS: u64 = 200;
pub const CREATE_GAS: u64 = 32000;
pub const CALLDATA_WORD_GAS: u64 = 6;
pub const PANIC_ASSERT: u32 = 0x01;
pub const PANIC_UNDER_OVERFLOW: u32 = 0x11;
pub const PANIC_ENUM_CONVERSION: u32 = 0x21;

pub enum Fail {
    Revert(Vec<u8>),
    Panic(u32),
    OutOfGas,
    UnknownSelector([u8; 4]),
    AbiDecode([u8; 4]),
    StaticCallViolation,
    Fatal,
}

pub type Res<T> = Result<T, Fail>;

impl Fail {
    pub fn is_system_error(&self) -> bool {
        match self {
            Fail::OutOfGas => true,
            Fail::Fatal => true,
            Fail::Panic(_) => true,
            _ => false,
        }
    }
}

pub fn selector_bytes(selector: u32) -> [u8; 4] {
    selector.to_be_bytes()
}

pub fn revert_selector(selector: u32) -> Fail {
    let mut out: Vec<u8> = Vec::with_capacity(4);
    out.extend_from_slice(&selector_bytes(selector));
    Fail::Revert(out)
}

pub fn revert_with(selector: u32, words: &[[u8; 32]]) -> Fail {
    let mut out: Vec<u8> = Vec::with_capacity(4 + 32 * words.len());
    out.extend_from_slice(&selector_bytes(selector));
    let mut index: usize = 0;
    while index < words.len() {
        out.extend_from_slice(&words[index]);
        index += 1;
    }
    Fail::Revert(out)
}

pub fn revert_with_payload(selector: u32, payload: &[u8]) -> Fail {
    let mut out: Vec<u8> = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&selector_bytes(selector));
    out.extend_from_slice(payload);
    Fail::Revert(out)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NativeStatus {
    Success,
    Revert,
    OutOfGas,
    Fatal,
}

pub struct NativeOutcome {
    pub status: NativeStatus,
    pub gas_used: u64,
    pub gas_refund: i64,
    pub output: Vec<u8>,
}

pub struct Ctx<'a, D> {
    pub journal: &'a mut Journal<D>,
    pub env: &'a Env,
    pub caller: Address,
    pub value: U256,
    pub is_static: bool,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub gas_refund: i64,
    pub cobalt_storage: bool,
}

impl<'a, D: Database> Ctx<'a, D> {
    pub fn timestamp(&mut self) -> u64 {
        self.journal.note_env(ENV_TIMESTAMP);
        self.env.block.timestamp
    }

    pub fn deduct_gas(&mut self, gas: u64) -> Res<()> {
        if self.gas_limit - self.gas_used < gas {
            return Err(Fail::OutOfGas);
        }
        self.gas_used += gas;
        Ok(())
    }

    pub fn gas_remaining(&self) -> u64 {
        self.gas_limit - self.gas_used
    }

    pub fn sload(&mut self, address: &Address, key: U256) -> Res<U256> {
        let account = self.journal.load_account(address);
        let (value, cold) = self.journal.sload(account, key);
        self.deduct_gas(WARM_READ_GAS)?;
        if cold {
            self.deduct_gas(COLD_SLOAD_EXTRA_GAS)?;
        }
        Ok(value)
    }

    pub fn sload_traced(&mut self, address: &Address, key: U256) -> Res<(U256, u32)> {
        let account = self.journal.load_account(address);
        let (value, cold, tag) = self.journal.sload_traced(account, key);
        self.deduct_gas(WARM_READ_GAS)?;
        if cold {
            self.deduct_gas(COLD_SLOAD_EXTRA_GAS)?;
        }
        Ok((value, tag))
    }

    pub fn sstore(&mut self, address: &Address, key: U256, value: U256) -> Res<()> {
        self.store_tagged(address, key, value, None)
    }

    pub fn sstore_traced(&mut self, address: &Address, key: U256, value: U256, tag: u32) -> Res<()> {
        self.store_tagged(address, key, value, Some(tag))
    }

    fn store_tagged(&mut self, address: &Address, key: U256, value: U256, tag: Option<u32>) -> Res<()> {
        if self.is_static {
            return Err(Fail::StaticCallViolation);
        }
        if self.gas_remaining() <= SSTORE_SENTRY_GAS {
            return Err(Fail::OutOfGas);
        }
        let account = self.journal.load_account(address);
        let state = match tag {
            Some(tag) => self.journal.trace_store(account, key, value, tag),
            None => self.journal.sstore(account, key, value),
        };
        self.deduct_gas(WARM_READ_GAS)?;
        let mut dynamic: u64 = 0;
        if state.cold {
            dynamic += COLD_SLOAD_GAS;
        }
        let changes_present = value != state.present;
        let original_is_present = state.original == state.present;
        if changes_present && original_is_present {
            if state.original.is_zero() {
                dynamic += SSTORE_SET_EXTRA_GAS;
            } else {
                dynamic += SSTORE_RESET_EXTRA_GAS;
            }
        }
        self.deduct_gas(dynamic)?;
        self.gas_refund += sstore_refund(state.original, state.present, value);
        Ok(())
    }

    pub fn tload_unmetered(&mut self, address: &Address, key: U256) -> U256 {
        self.journal.tload(address, key)
    }

    pub fn emit(&mut self, address: &Address, topics: &[B256], data: Vec<u8>) -> Res<()> {
        if self.is_static {
            return Err(Fail::StaticCallViolation);
        }
        let cost = LOG_GAS + LOG_TOPIC_GAS * (topics.len() as u64) + LOG_DATA_GAS.saturating_mul(data.len() as u64);
        self.deduct_gas(cost)?;
        let mut stored = [[0u8; 32]; 4];
        let mut index: usize = 0;
        while index < topics.len() && index < 4 {
            stored[index] = topics[index];
            index += 1;
        }
        self.journal.log(Log { address: *address, topics: stored, topic_count: index, data });
        Ok(())
    }

    pub fn keccak(&mut self, data: &[u8]) -> Res<B256> {
        let words = ((data.len() as u64) + 31) / 32;
        self.deduct_gas(KECCAK_GAS + KECCAK_WORD_GAS * words)?;
        Ok(keccak::keccak256(data))
    }

    pub fn account_code_hash(&mut self, address: &Address) -> Res<B256> {
        let (account, cold) = self.journal.warm_address(address);
        let code_hash = self.journal.code_hash(account);
        self.deduct_gas(WARM_READ_GAS)?;
        if cold {
            self.deduct_gas(COLD_ACCOUNT_EXTRA_GAS)?;
        }
        Ok(code_hash)
    }

    pub fn has_code(&mut self, address: &Address) -> Res<bool> {
        let code_hash = self.account_code_hash(address)?;
        Ok(code_hash != evm::KECCAK_EMPTY)
    }

    pub fn install_marker_code(&mut self, address: &Address) -> Res<()> {
        if self.is_static {
            return Err(Fail::StaticCallViolation);
        }
        self.deduct_gas(CODE_DEPOSIT_BYTE_GAS)?;
        let (account, _) = self.journal.warm_address(address);
        let is_new_code = self.journal.code_hash(account) == evm::KECCAK_EMPTY;
        if is_new_code {
            self.deduct_gas(CREATE_GAS)?;
            self.deduct_gas(KECCAK_GAS + KECCAK_WORD_GAS)?;
        }
        let marker: [u8; 1] = [0xef];
        self.journal.set_code(account, sigs::MARKER_CODE_HASH, Rc::new(Bytecode::new(&marker)));
        Ok(())
    }

    pub fn ensure_writable(&self) -> Res<()> {
        if self.is_static {
            return Err(Fail::StaticCallViolation);
        }
        Ok(())
    }
}

pub fn sstore_refund(original: U256, present: U256, value: U256) -> i64 {
    if value == present {
        return 0;
    }
    if original == present && value.is_zero() {
        return SSTORE_CLEAR_REFUND;
    }
    let mut refund: i64 = 0;
    if !original.is_zero() {
        if present.is_zero() {
            refund -= SSTORE_CLEAR_REFUND;
        } else if value.is_zero() {
            refund += SSTORE_CLEAR_REFUND;
        }
    }
    if original == value {
        if original.is_zero() {
            refund += SSTORE_SET_EXTRA_GAS as i64;
        } else {
            refund += SSTORE_RESET_EXTRA_GAS as i64;
        }
    }
    refund
}

pub fn panic_output(code: u32) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(36);
    out.extend_from_slice(&selector_bytes(sigs::E_PANIC));
    out.extend_from_slice(&U256::from_u64(code as u64).to_be_bytes());
    out
}

pub fn finish<D: Database>(ctx: &Ctx<D>, result: Res<Vec<u8>>) -> NativeOutcome {
    match result {
        Ok(output) => NativeOutcome {
            status: NativeStatus::Success,
            gas_used: ctx.gas_used,
            gas_refund: ctx.gas_refund,
            output,
        },
        Err(fail) => fail_outcome(ctx.gas_used, fail),
    }
}

pub fn fail_outcome(gas_used: u64, fail: Fail) -> NativeOutcome {
    let output: Vec<u8> = match fail {
        Fail::Revert(bytes) => bytes,
        Fail::Panic(code) => panic_output(code),
        Fail::OutOfGas => {
            return NativeOutcome { status: NativeStatus::OutOfGas, gas_used: 0, gas_refund: 0, output: Vec::new() };
        }
        Fail::Fatal => {
            return NativeOutcome { status: NativeStatus::Fatal, gas_used: 0, gas_refund: 0, output: Vec::new() };
        }
        Fail::StaticCallViolation => Vec::new(),
        Fail::UnknownSelector(selector) => {
            let mut out: Vec<u8> = Vec::with_capacity(4);
            out.extend_from_slice(&selector);
            out
        }
        Fail::AbiDecode(selector) => {
            let mut out: Vec<u8> = Vec::with_capacity(4);
            out.extend_from_slice(&selector);
            out
        }
    };
    NativeOutcome { status: NativeStatus::Revert, gas_used, gas_refund: 0, output }
}
