use std::rc::Rc;
use u256::U256;

use crate::gas::{
    sstore_cost, sstore_refund, word_count, CALL_STIPEND, CALL_VALUE, COLD_ACCOUNT_ACCESS, COLD_SLOAD, COPY_WORD,
    EXP_BYTE, INITCODE_WORD, KECCAK_WORD, LOG_DATA_BYTE, NEW_ACCOUNT, SSTORE_SENTRY, WARM_ACCESS,
};
use crate::host::{
    access_account, copy_padded, copy_padded_within, memory_region, CallKind, CallRequest, CreateRequest, Frame, Step,
    STACK_LIMIT,
};
use crate::journal::Journal;
use crate::opcode::OpInfo;
use crate::precompile::{NativeSet, PrecompileSet};
use crate::types::{address_to_word, word_to_address, Database, Env, HaltReason, Log, Spec};

macro_rules! charge {
    ($frame:ident, $amount:expr) => {{
        let amount: u64 = $amount;
        if $frame.gas < amount {
            return Step::Halt(HaltReason::OutOfGas);
        }
        $frame.gas -= amount;
    }};
}

macro_rules! region {
    ($frame:ident, $memory:ident, $offset:expr, $len:expr) => {{
        match memory_region($frame, $memory, $offset, $len) {
            Some(found) => found,
            None => {
                return Step::Halt(HaltReason::OutOfGas);
            }
        }
    }};
}

fn bool_word(flag: bool) -> U256 {
    if flag {
        U256::ONE
    } else {
        U256::ZERO
    }
}

pub fn run<D: Database, P: PrecompileSet, N: NativeSet>(
    frame: &mut Frame,
    stack: &mut [U256],
    memory: &mut Vec<u8>,
    return_data: &[u8],
    journal: &mut Journal<D>,
    env: &Env,
    spec: &Spec,
    table: &[OpInfo; 256],
    precompiles: &P,
    natives: &N,
) -> Step {
    let code_handle = Rc::clone(&frame.code);
    let code: &[u8] = code_handle.padded();
    loop {
        let op = code[frame.pc];
        let info = table[op as usize];
        if !info.valid {
            return Step::Halt(HaltReason::InvalidOpcode);
        }
        let sp = frame.sp;
        let pops = info.pops as usize;
        if sp < pops {
            return Step::Halt(HaltReason::StackUnderflow);
        }
        if sp - pops + (info.pushes as usize) > STACK_LIMIT {
            return Step::Halt(HaltReason::StackOverflow);
        }
        charge!(frame, info.gas as u64);
        frame.pc += 1;
        match op {
            0x00 => {
                return Step::Stop;
            }
            0x01 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = a.add(b);
                frame.sp = sp - 1;
            }
            0x02 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = a.mul(b);
                frame.sp = sp - 1;
            }
            0x03 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = a.sub(b);
                frame.sp = sp - 1;
            }
            0x04 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = a.div(b);
                frame.sp = sp - 1;
            }
            0x05 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = a.sdiv(b);
                frame.sp = sp - 1;
            }
            0x06 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = a.rem(b);
                frame.sp = sp - 1;
            }
            0x07 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = a.smod(b);
                frame.sp = sp - 1;
            }
            0x08 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                let modulus = stack[sp - 3];
                stack[sp - 3] = a.addmod(b, modulus);
                frame.sp = sp - 2;
            }
            0x09 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                let modulus = stack[sp - 3];
                stack[sp - 3] = a.mulmod(b, modulus);
                frame.sp = sp - 2;
            }
            0x0a => {
                let base = stack[sp - 1];
                let exponent = stack[sp - 2];
                let exponent_bytes = ((exponent.bit_len() as u64) + 7) / 8;
                charge!(frame, EXP_BYTE * exponent_bytes);
                stack[sp - 2] = base.exp(exponent);
                frame.sp = sp - 1;
            }
            0x0b => {
                let byte_index = stack[sp - 1];
                let value = stack[sp - 2];
                stack[sp - 2] = value.signextend(byte_index);
                frame.sp = sp - 1;
            }
            0x10 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = bool_word(a.lt(b));
                frame.sp = sp - 1;
            }
            0x11 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = bool_word(a.gt(b));
                frame.sp = sp - 1;
            }
            0x12 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = bool_word(a.slt(b));
                frame.sp = sp - 1;
            }
            0x13 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = bool_word(a.sgt(b));
                frame.sp = sp - 1;
            }
            0x14 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = bool_word(a == b);
                frame.sp = sp - 1;
            }
            0x15 => {
                let a = stack[sp - 1];
                stack[sp - 1] = bool_word(a.is_zero());
            }
            0x16 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = a.and(b);
                frame.sp = sp - 1;
            }
            0x17 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = a.or(b);
                frame.sp = sp - 1;
            }
            0x18 => {
                let a = stack[sp - 1];
                let b = stack[sp - 2];
                stack[sp - 2] = a.xor(b);
                frame.sp = sp - 1;
            }
            0x19 => {
                let a = stack[sp - 1];
                stack[sp - 1] = a.not();
            }
            0x1a => {
                let index = stack[sp - 1];
                let value = stack[sp - 2];
                stack[sp - 2] = value.byte(index);
                frame.sp = sp - 1;
            }
            0x1b => {
                let amount = stack[sp - 1];
                let value = stack[sp - 2];
                stack[sp - 2] = value.shl(amount);
                frame.sp = sp - 1;
            }
            0x1c => {
                let amount = stack[sp - 1];
                let value = stack[sp - 2];
                stack[sp - 2] = value.shr(amount);
                frame.sp = sp - 1;
            }
            0x1d => {
                let amount = stack[sp - 1];
                let value = stack[sp - 2];
                stack[sp - 2] = value.sar(amount);
                frame.sp = sp - 1;
            }
            0x1e => {
                let a = stack[sp - 1];
                stack[sp - 1] = a.clz();
            }
            0x20 => {
                let (start, len) = region!(frame, memory, stack[sp - 1], stack[sp - 2]);
                charge!(frame, KECCAK_WORD * word_count(len as u64));
                let digest = keccak::keccak256(&memory[start..start + len]);
                stack[sp - 2] = U256::from_be_bytes(&digest);
                frame.sp = sp - 1;
            }
            0x30 => {
                stack[sp] = address_to_word(&frame.address);
                frame.sp = sp + 1;
            }
            0x31 => {
                let address = word_to_address(stack[sp - 1]);
                let (account, cost) = access_account(journal, precompiles, natives, &address);
                charge!(frame, cost);
                stack[sp - 1] = journal.balance(account);
            }
            0x32 => {
                stack[sp] = address_to_word(&env.tx.origin);
                frame.sp = sp + 1;
            }
            0x33 => {
                stack[sp] = address_to_word(&frame.caller);
                frame.sp = sp + 1;
            }
            0x34 => {
                stack[sp] = frame.value;
                frame.sp = sp + 1;
            }
            0x35 => {
                let index = stack[sp - 1];
                let mut word = [0u8; 32];
                if index.fits_u64() && index.low_u64() < (frame.input_len as u64) {
                    let offset = index.low_u64() as usize;
                    let available = frame.input_len - offset;
                    let count = if available < 32 { available } else { 32 };
                    let mut at: usize = 0;
                    while at < count {
                        word[at] = memory[frame.input_offset + offset + at];
                        at += 1;
                    }
                }
                stack[sp - 1] = U256::from_be_bytes(&word);
            }
            0x36 => {
                stack[sp] = U256::from_u64(frame.input_len as u64);
                frame.sp = sp + 1;
            }
            0x37 => {
                let source_offset = stack[sp - 2];
                let (start, len) = region!(frame, memory, stack[sp - 1], stack[sp - 3]);
                charge!(frame, COPY_WORD * word_count(len as u64));
                copy_padded_within(memory, start, len, frame.input_offset, frame.input_len, source_offset);
                frame.sp = sp - 3;
            }
            0x38 => {
                stack[sp] = U256::from_u64(code_handle.len() as u64);
                frame.sp = sp + 1;
            }
            0x39 => {
                let source_offset = stack[sp - 2];
                let (start, len) = region!(frame, memory, stack[sp - 1], stack[sp - 3]);
                charge!(frame, COPY_WORD * word_count(len as u64));
                copy_padded(memory, start, len, code_handle.bytes(), source_offset);
                frame.sp = sp - 3;
            }
            0x3a => {
                stack[sp] = env.tx.gas_price;
                frame.sp = sp + 1;
            }
            0x3b => {
                let address = word_to_address(stack[sp - 1]);
                let (account, cost) = access_account(journal, precompiles, natives, &address);
                charge!(frame, cost);
                let target_code = journal.code(account);
                stack[sp - 1] = U256::from_u64(target_code.len() as u64);
            }
            0x3c => {
                let address = word_to_address(stack[sp - 1]);
                let source_offset = stack[sp - 3];
                let (account, cost) = access_account(journal, precompiles, natives, &address);
                charge!(frame, cost);
                let (start, len) = region!(frame, memory, stack[sp - 2], stack[sp - 4]);
                charge!(frame, COPY_WORD * word_count(len as u64));
                let target_code = journal.code(account);
                copy_padded(memory, start, len, target_code.bytes(), source_offset);
                frame.sp = sp - 4;
            }
            0x3d => {
                stack[sp] = U256::from_u64(return_data.len() as u64);
                frame.sp = sp + 1;
            }
            0x3e => {
                let source_offset = stack[sp - 2];
                let requested = stack[sp - 3];
                let available = return_data.len() as u64;
                if !source_offset.fits_u64() || !requested.fits_u64() {
                    return Step::Halt(HaltReason::ReturnDataOutOfBounds);
                }
                if source_offset.low_u64() > available || requested.low_u64() > available - source_offset.low_u64() {
                    return Step::Halt(HaltReason::ReturnDataOutOfBounds);
                }
                let (start, len) = region!(frame, memory, stack[sp - 1], requested);
                charge!(frame, COPY_WORD * word_count(len as u64));
                copy_padded(memory, start, len, return_data, source_offset);
                frame.sp = sp - 3;
            }
            0x3f => {
                let address = word_to_address(stack[sp - 1]);
                let (account, cost) = access_account(journal, precompiles, natives, &address);
                charge!(frame, cost);
                if journal.is_empty(account) {
                    stack[sp - 1] = U256::ZERO;
                } else {
                    let code_hash = journal.code_hash(account);
                    stack[sp - 1] = U256::from_be_bytes(&code_hash);
                }
            }
            0x40 => {
                let requested = stack[sp - 1];
                let current = env.block.number;
                let mut result = U256::ZERO;
                if requested.fits_u64() {
                    let number = requested.low_u64();
                    if number < current && current - number <= 256 {
                        let block_hash = journal.db.block_hash(number);
                        result = U256::from_be_bytes(&block_hash);
                    }
                }
                stack[sp - 1] = result;
            }
            0x41 => {
                stack[sp] = address_to_word(&env.block.coinbase);
                frame.sp = sp + 1;
            }
            0x42 => {
                stack[sp] = U256::from_u64(env.block.timestamp);
                frame.sp = sp + 1;
            }
            0x43 => {
                stack[sp] = U256::from_u64(env.block.number);
                frame.sp = sp + 1;
            }
            0x44 => {
                stack[sp] = U256::from_be_bytes(&env.block.prevrandao);
                frame.sp = sp + 1;
            }
            0x45 => {
                stack[sp] = U256::from_u64(env.block.gas_limit);
                frame.sp = sp + 1;
            }
            0x46 => {
                stack[sp] = U256::from_u64(env.chain_id);
                frame.sp = sp + 1;
            }
            0x47 => {
                stack[sp] = journal.balance(frame.account);
                frame.sp = sp + 1;
            }
            0x48 => {
                stack[sp] = env.block.basefee;
                frame.sp = sp + 1;
            }
            0x49 => {
                let index = stack[sp - 1];
                let mut result = U256::ZERO;
                if index.fits_u64() && index.low_u64() < (env.tx.blob_hashes.len() as u64) {
                    result = U256::from_be_bytes(&env.tx.blob_hashes[index.low_u64() as usize]);
                }
                stack[sp - 1] = result;
            }
            0x4a => {
                stack[sp] = env.block.blob_basefee;
                frame.sp = sp + 1;
            }
            0x50 => {
                frame.sp = sp - 1;
            }
            0x51 => {
                let (start, _) = region!(frame, memory, stack[sp - 1], U256::from_u64(32));
                stack[sp - 1] = U256::from_be_slice(&memory[start..start + 32]);
            }
            0x52 => {
                let value = stack[sp - 2];
                let (start, _) = region!(frame, memory, stack[sp - 1], U256::from_u64(32));
                let bytes = value.to_be_bytes();
                memory[start..start + 32].copy_from_slice(bytes.as_slice());
                frame.sp = sp - 2;
            }
            0x53 => {
                let value = stack[sp - 2];
                let (start, _) = region!(frame, memory, stack[sp - 1], U256::ONE);
                memory[start] = (value.low_u64() & 0xff) as u8;
                frame.sp = sp - 2;
            }
            0x54 => {
                let key = stack[sp - 1];
                let (value, cold) = journal.sload(frame.account, key);
                charge!(frame, if cold { COLD_SLOAD } else { WARM_ACCESS });
                stack[sp - 1] = value;
            }
            0x55 => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                if frame.gas <= SSTORE_SENTRY {
                    return Step::Halt(HaltReason::OutOfGas);
                }
                let key = stack[sp - 1];
                let value = stack[sp - 2];
                let state = journal.sstore(frame.account, key, value);
                charge!(frame, sstore_cost(&state, value));
                frame.refund += sstore_refund(&state, value);
                frame.sp = sp - 2;
            }
            0x56 => {
                let target = stack[sp - 1];
                frame.sp = sp - 1;
                if !target.fits_u64() || !code_handle.is_jumpdest(target.low_u64() as usize) {
                    return Step::Halt(HaltReason::InvalidJump);
                }
                frame.pc = target.low_u64() as usize;
            }
            0x57 => {
                let target = stack[sp - 1];
                let condition = stack[sp - 2];
                frame.sp = sp - 2;
                if !condition.is_zero() {
                    if !target.fits_u64() || !code_handle.is_jumpdest(target.low_u64() as usize) {
                        return Step::Halt(HaltReason::InvalidJump);
                    }
                    frame.pc = target.low_u64() as usize;
                }
            }
            0x58 => {
                stack[sp] = U256::from_u64((frame.pc - 1) as u64);
                frame.sp = sp + 1;
            }
            0x59 => {
                stack[sp] = U256::from_u64((memory.len() - frame.memory_base) as u64);
                frame.sp = sp + 1;
            }
            0x5a => {
                stack[sp] = U256::from_u64(frame.gas);
                frame.sp = sp + 1;
            }
            0x5b => {}
            0x5c => {
                let key = stack[sp - 1];
                stack[sp - 1] = journal.tload(&frame.address, key);
            }
            0x5d => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let key = stack[sp - 1];
                let value = stack[sp - 2];
                journal.tstore(&frame.address, key, value);
                frame.sp = sp - 2;
            }
            0x5e => {
                let dest = stack[sp - 1];
                let source = stack[sp - 2];
                let len = stack[sp - 3];
                let farthest = if dest.gt(source) { dest } else { source };
                let _ = region!(frame, memory, farthest, len);
                if !len.is_zero() {
                    let count = len.low_u64() as usize;
                    charge!(frame, COPY_WORD * word_count(count as u64));
                    let from = frame.memory_base + (source.low_u64() as usize);
                    let to = frame.memory_base + (dest.low_u64() as usize);
                    memory.as_mut_slice().copy_within(from..from + count, to);
                }
                frame.sp = sp - 3;
            }
            0x5f => {
                stack[sp] = U256::ZERO;
                frame.sp = sp + 1;
            }
            0xf0 | 0xf5 => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let value = stack[sp - 1];
                let offset = stack[sp - 2];
                let size = stack[sp - 3];
                let salt = if op == 0xf5 { Some(stack[sp - 4]) } else { None };
                frame.sp = sp - (info.pops as usize);
                if !size.fits_u64() || size.low_u64() > (spec.max_initcode_size as u64) {
                    return Step::Halt(HaltReason::InitcodeSizeLimit);
                }
                let (start, len) = region!(frame, memory, offset, size);
                let words = word_count(len as u64);
                let word_cost = if op == 0xf5 { INITCODE_WORD + KECCAK_WORD } else { INITCODE_WORD };
                charge!(frame, word_cost * words);
                let gas_limit = frame.gas - frame.gas / 64;
                frame.gas -= gas_limit;
                return Step::Create(CreateRequest {
                    gas_limit,
                    value,
                    initcode_offset: start,
                    initcode_len: len,
                    salt,
                });
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let requested = stack[sp - 1];
                let target = word_to_address(stack[sp - 2]);
                let has_value = op == 0xf1 || op == 0xf2;
                let value = if has_value { stack[sp - 3] } else { U256::ZERO };
                let top = if has_value { sp - 3 } else { sp - 2 };
                let input_offset = stack[top - 1];
                let input_size = stack[top - 2];
                let output_offset = stack[top - 3];
                let output_size = stack[top - 4];
                frame.sp = top - 4;
                if op == 0xf1 && frame.is_static && !value.is_zero() {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let (input_start, input_len) = region!(frame, memory, input_offset, input_size);
                let (output_start, output_len) = region!(frame, memory, output_offset, output_size);
                let (account, mut cost) = access_account(journal, precompiles, natives, &target);
                let mut code_address = target;
                if spec.eip7702_delegation {
                    let target_code = journal.code(account);
                    match target_code.delegation_target() {
                        Some(delegate) => {
                            let (_, delegate_cost) = access_account(journal, precompiles, natives, &delegate);
                            cost += delegate_cost;
                            code_address = delegate;
                        }
                        None => {}
                    }
                }
                if !value.is_zero() {
                    cost += CALL_VALUE;
                    if op == 0xf1 && journal.is_empty(account) {
                        cost += NEW_ACCOUNT;
                    }
                }
                charge!(frame, cost);
                let available = frame.gas - frame.gas / 64;
                let mut gas_limit = available;
                if requested.fits_u64() && requested.low_u64() < available {
                    gas_limit = requested.low_u64();
                }
                frame.gas -= gas_limit;
                if !value.is_zero() {
                    gas_limit += CALL_STIPEND;
                }
                let kind = if op == 0xf1 {
                    CallKind::Call
                } else if op == 0xf2 {
                    CallKind::CallCode
                } else if op == 0xf4 {
                    CallKind::DelegateCall
                } else {
                    CallKind::StaticCall
                };
                return Step::Call(CallRequest {
                    kind,
                    gas_limit,
                    target,
                    code_address,
                    value,
                    input_offset: input_start,
                    input_len,
                    return_offset: output_start,
                    return_len: output_len,
                });
            }
            0xf3 => {
                let (start, len) = region!(frame, memory, stack[sp - 1], stack[sp - 2]);
                frame.sp = sp - 2;
                return Step::Return { offset: start, len };
            }
            0xfd => {
                let (start, len) = region!(frame, memory, stack[sp - 1], stack[sp - 2]);
                frame.sp = sp - 2;
                return Step::Revert { offset: start, len };
            }
            0xff => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let beneficiary = word_to_address(stack[sp - 1]);
                frame.sp = sp - 1;
                let (target, access_cost) = access_account(journal, precompiles, natives, &beneficiary);
                let mut cost: u64 = 0;
                if access_cost == COLD_ACCOUNT_ACCESS {
                    cost += COLD_ACCOUNT_ACCESS;
                }
                if !journal.balance(frame.account).is_zero() && journal.is_empty(target) {
                    cost += NEW_ACCOUNT;
                }
                charge!(frame, cost);
                journal.selfdestruct(frame.account, target);
                return Step::Stop;
            }
            _ => {
                if op >= 0x60 && op <= 0x7f {
                    let count = (op - 0x5f) as usize;
                    stack[sp] = U256::from_be_slice(&code[frame.pc..frame.pc + count]);
                    frame.pc += count;
                    frame.sp = sp + 1;
                } else if op >= 0x80 && op <= 0x8f {
                    let depth = (op - 0x7f) as usize;
                    let copied = stack[sp - depth];
                    stack[sp] = copied;
                    frame.sp = sp + 1;
                } else if op >= 0x90 && op <= 0x9f {
                    let depth = (op - 0x8f) as usize;
                    let upper = stack[sp - 1];
                    let lower = stack[sp - 1 - depth];
                    stack[sp - 1] = lower;
                    stack[sp - 1 - depth] = upper;
                } else if op >= 0xa0 && op <= 0xa4 {
                    if frame.is_static {
                        return Step::Halt(HaltReason::WriteProtection);
                    }
                    let topic_count = (op - 0xa0) as usize;
                    let (start, len) = region!(frame, memory, stack[sp - 1], stack[sp - 2]);
                    charge!(frame, LOG_DATA_BYTE * (len as u64));
                    let mut topics = [[0u8; 32]; 4];
                    let mut at: usize = 0;
                    while at < topic_count {
                        topics[at] = stack[sp - 3 - at].to_be_bytes();
                        at += 1;
                    }
                    let mut data: Vec<u8> = Vec::with_capacity(len);
                    data.extend_from_slice(&memory[start..start + len]);
                    journal.log(Log { address: frame.address, topics, topic_count, data });
                    frame.sp = sp - 2 - topic_count;
                } else {
                    return Step::Halt(HaltReason::InvalidOpcode);
                }
            }
        }
    }
}
