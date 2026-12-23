use std::rc::Rc;
use u256::U256;

use crate::gas::{COLD_ACCOUNT_ACCESS, WARM_ACCESS};
use crate::journal::{Checkpoint, Journal};
use crate::precompile::{NativeSet, PrecompileSet};
use crate::types::{Address, Bytecode, Database, HaltReason};

pub const STACK_LIMIT: usize = 1024;
pub const STACK_ROOM: usize = STACK_LIMIT + 1;
pub const CALL_DEPTH_LIMIT: usize = 1024;

pub struct Frame {
    pub code: Rc<Bytecode>,
    pub pc: usize,
    pub gas: u64,
    pub refund: i64,
    pub sp: usize,
    pub stack_base: usize,
    pub memory_base: usize,
    pub address: Address,
    pub account: usize,
    pub caller: Address,
    pub value: U256,
    pub input_offset: usize,
    pub input_len: usize,
    pub is_static: bool,
    pub is_create: bool,
    pub depth: usize,
    pub checkpoint: Checkpoint,
    pub return_offset: usize,
    pub return_len: usize,
}

impl Frame {
    pub fn idle(code: Rc<Bytecode>) -> Frame {
        Frame {
            code,
            pc: 0,
            gas: 0,
            refund: 0,
            sp: 0,
            stack_base: 0,
            memory_base: 0,
            address: [0u8; 20],
            account: 0,
            caller: [0u8; 20],
            value: U256::ZERO,
            input_offset: 0,
            input_len: 0,
            is_static: false,
            is_create: false,
            depth: 0,
            checkpoint: Checkpoint { undo_len: 0, logs_len: 0 },
            return_offset: 0,
            return_len: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
}

pub struct CallRequest {
    pub kind: CallKind,
    pub gas_limit: u64,
    pub target: Address,
    pub code_address: Address,
    pub value: U256,
    pub input_offset: usize,
    pub input_len: usize,
    pub return_offset: usize,
    pub return_len: usize,
}

pub struct CreateRequest {
    pub gas_limit: u64,
    pub value: U256,
    pub initcode_offset: usize,
    pub initcode_len: usize,
    pub salt: Option<U256>,
}

pub enum Step {
    Stop,
    Return { offset: usize, len: usize },
    Revert { offset: usize, len: usize },
    Halt(HaltReason),
    Call(CallRequest),
    Create(CreateRequest),
    Resume,
}

pub fn copy_padded(memory: &mut Vec<u8>, dest: usize, len: usize, source: &[u8], source_offset: U256) {
    if len == 0 {
        return;
    }
    let source_len = source.len();
    let mut copied: usize = 0;
    if source_offset.fits_u64() && source_offset.low_u64() < (source_len as u64) {
        let start = source_offset.low_u64() as usize;
        let available = source_len - start;
        copied = if available < len { available } else { len };
        memory[dest..dest + copied].copy_from_slice(&source[start..start + copied]);
    }
    if copied < len {
        memory[dest + copied..dest + len].fill(0u8);
    }
}

pub fn copy_padded_within(
    memory: &mut Vec<u8>,
    dest: usize,
    len: usize,
    source_base: usize,
    source_len: usize,
    source_offset: U256,
) {
    if len == 0 {
        return;
    }
    let mut copied: usize = 0;
    if source_offset.fits_u64() && source_offset.low_u64() < (source_len as u64) {
        let start = source_offset.low_u64() as usize;
        let available = source_len - start;
        copied = if available < len { available } else { len };
        let from = source_base + start;
        memory.as_mut_slice().copy_within(from..from + copied, dest);
    }
    if copied < len {
        memory[dest + copied..dest + len].fill(0u8);
    }
}

pub fn access_account<D: Database, P: PrecompileSet, N: NativeSet>(
    journal: &mut Journal<D>,
    precompiles: &P,
    natives: &N,
    address: &Address,
) -> (usize, u64) {
    let account = journal.load_account(address);
    (account, access_held(journal, precompiles, natives, account, address))
}

pub fn access_held<D: Database, P: PrecompileSet, N: NativeSet>(
    journal: &mut Journal<D>,
    precompiles: &P,
    natives: &N,
    account: usize,
    address: &Address,
) -> u64 {
    if journal.warm_account(account) && !precompiles.contains(address) && !natives.prewarmed(address) {
        COLD_ACCOUNT_ACCESS
    } else {
        WARM_ACCESS
    }
}
