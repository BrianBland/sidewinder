use std::rc::Rc;
use u256::U256;

use crate::gas::{memory_cost, COLD_ACCOUNT_ACCESS, MEMORY_LIMIT, WARM_ACCESS};
use crate::journal::{Checkpoint, Journal};
use crate::precompile::{NativeSet, PrecompileSet};
use crate::types::{Address, Bytecode, Database, HaltReason};

pub const STACK_LIMIT: usize = 1024;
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
}

pub fn memory_region(frame: &mut Frame, memory: &mut Vec<u8>, offset: U256, len: U256) -> Option<(usize, usize)> {
    if len.is_zero() {
        return Some((frame.memory_base, 0));
    }
    if !len.fits_u64() || !offset.fits_u64() {
        return None;
    }
    let offset_low = offset.low_u64();
    let len_low = len.low_u64();
    if offset_low > MEMORY_LIMIT || len_low > MEMORY_LIMIT {
        return None;
    }
    let end = offset_low + len_low;
    let current = (memory.len() - frame.memory_base) as u64;
    if end > current {
        let new_words = (end + 31) / 32;
        let cost = memory_cost(new_words) - memory_cost(current / 32);
        if frame.gas < cost {
            return None;
        }
        frame.gas -= cost;
        memory.resize(frame.memory_base + ((new_words * 32) as usize), 0u8);
    }
    Some((frame.memory_base + (offset_low as usize), len_low as usize))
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
    let (account, cold) = journal.warm_address(address);
    if cold && !precompiles.contains(address) && !natives.prewarmed(address) {
        (account, COLD_ACCOUNT_ACCESS)
    } else {
        (account, WARM_ACCESS)
    }
}
