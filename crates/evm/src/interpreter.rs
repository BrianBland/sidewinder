use std::rc::Rc;
use std::sync::atomic::AtomicU64;
use u256::{slot, U256};

use crate::analysis::{GAS_MASK, GROWTH_SHIFT, HEIGHT_MASK, JUMPDEST_FLAG, REQUIRED_SHIFT};
use crate::branch::observe;
use crate::desk::Desk;
use crate::flight::{Flight, Script, Touch};
use crate::gas::{
    memory_cost, sstore_cost, sstore_refund, word_count, CALL_STIPEND, CALL_VALUE, COLD_ACCOUNT_ACCESS, COLD_SLOAD,
    COPY_WORD, EXP_BYTE, INITCODE_WORD, KECCAK_WORD, LOG_DATA_BYTE, MEMORY_LIMIT, NEW_ACCOUNT, SSTORE_SENTRY,
    WARM_ACCESS,
};
use crate::host::{
    access_account, access_held, copy_padded, copy_padded_within, CallKind, CallRequest, CreateRequest, Frame, Step, STACK_LIMIT,
};
use crate::journal::{Journal, ENV_BLOB_BASEFEE, ENV_COINBASE, ENV_GAS_LIMIT, ENV_NUMBER, ENV_PREVRANDAO, ENV_TIMESTAMP};
use crate::opcode::OpInfo;
use crate::precompile::{NativeSet, PrecompileSet};
use crate::runahead::{run_ahead, Backdrop, Rules, Stall};
use crate::types::{address_to_word, word_to_address, Address, Database, Env, HaltReason, Log, Spec};

const STACK_MASK: usize = 1023;
const WARM_CALLS: u32 = 32;
const WARM_BACK_JUMPS: u32 = 512;

#[inline]
fn run_fast<D: Database, P: PrecompileSet, N: NativeSet>(
    frame: &mut Frame,
    stack: &mut [U256; 1024],
    memory: &mut Vec<u8>,
    return_data: &[u8],
    journal: &mut Journal<D>,
    env: &Env,
    spec: &Spec,
    table: &[OpInfo; 256],
    precompiles: &P,
    natives: &N,
    backdrop: &mut Backdrop,
    program: &crate::program::Program,
    blocks: &crate::analysis::Analysis,
    code_bytes: &[u8],
    start_ip: usize,
) -> Step {
    #[cfg(all(
        not(feature = "rattle"),
        target_arch = "x86_64",
        target_feature = "avx512vl",
        target_feature = "avx512vbmi",
        target_feature = "avx512vbmi2"
    ))]
    {
        crate::threaded::run_threaded(
            frame,
            stack,
            memory,
            return_data,
            journal,
            env,
            spec,
            table,
            precompiles,
            natives,
            backdrop,
            program,
            blocks,
            code_bytes,
            start_ip,
        )
    }
    #[cfg(any(
        feature = "rattle",
        not(all(
            target_arch = "x86_64",
            target_feature = "avx512vl",
            target_feature = "avx512vbmi",
            target_feature = "avx512vbmi2"
        ))
    ))]
    {
        let _ = code_bytes;
        crate::exec::run_program(
            frame,
            stack,
            memory,
            return_data,
            journal,
            env,
            spec,
            table,
            precompiles,
            natives,
            backdrop,
            program,
            blocks,
            start_ip,
        )
    }
}

macro_rules! charge {
    ($gas:ident, $amount:expr) => {{
        let amount: u64 = $amount;
        if $gas < amount {
            return Step::Halt(HaltReason::OutOfGas);
        }
        $gas -= amount;
    }};
}

macro_rules! region {
    ($gas:ident, $memory:ident, $base:expr, $offset:expr, $len:expr) => {{
        match memory_region($memory, $base, $gas, $offset, $len) {
            Some((start, len, left)) => {
                $gas = left;
                (start, len)
            }
            None => {
                return Step::Halt(HaltReason::OutOfGas);
            }
        }
    }};
}

macro_rules! word_region {
    ($gas:ident, $memory:ident, $base:expr, $offset:expr) => {{
        match memory_word($memory, $base, $gas, $offset) {
            Some((start, left)) => {
                $gas = left;
                start
            }
            None => {
                return Step::Halt(HaltReason::OutOfGas);
            }
        }
    }};
}

macro_rules! enter {
    ($gas:ident, $sp:ident, $info:expr) => {{
        let packed: u64 = $info;
        let cost = packed & GAS_MASK;
        if $gas < cost {
            return Step::Halt(HaltReason::OutOfGas);
        }
        $gas -= cost;
        if $sp < (((packed >> REQUIRED_SHIFT) & HEIGHT_MASK) as usize) {
            return Step::Halt(HaltReason::StackUnderflow);
        }
        if $sp + (((packed >> GROWTH_SHIFT) & HEIGHT_MASK) as usize) > STACK_LIMIT {
            return Step::Halt(HaltReason::StackOverflow);
        }
    }};
}

macro_rules! enter_at {
    ($gas:ident, $sp:ident, $pc:ident, $blocks:ident) => {{
        let entered: u64 = $blocks.lookup($pc);
        enter!($gas, $sp, entered);
        $pc = $pc.wrapping_add((entered >> 63) as usize);
    }};
}

macro_rules! open {
    ($compiled:ident, $opening:ident, $gas:ident, $sp:ident, $pc:ident, $blocks:ident) => {{
        if $compiled {
            $opening = true;
            continue;
        }
        enter_at!($gas, $sp, $pc, $blocks);
    }};
}

macro_rules! jump {
    ($compiled:ident, $opening:ident, $gas:ident, $sp:ident, $pc:ident, $blocks:ident, $target:expr) => {{
        let target: U256 = $target;
        if !target.fits_u64() {
            return Step::Halt(HaltReason::InvalidJump);
        }
        let destination = target.low_u64() as usize;
        let landed: u64 = $blocks.lookup(destination);
        if (landed & JUMPDEST_FLAG) == 0 {
            return Step::Halt(HaltReason::InvalidJump);
        }
        if $compiled {
            $pc = destination;
            $opening = true;
            continue;
        }
        enter!($gas, $sp, landed);
        $pc = destination.wrapping_add(1);
    }};
}

macro_rules! binary {
    ($stack:ident, $sp:ident, $a:ident, $b:ident, $value:expr) => {{
        let $a = peek($stack, $sp, 1);
        let $b = peek($stack, $sp, 2);
        poke($stack, $sp, 2, $value);
        $sp = $sp.wrapping_sub(1);
    }};
}

macro_rules! compare {
    ($stack:ident, $sp:ident, $a:ident, $b:ident, $value:expr) => {{
        let $a = peek($stack, $sp, 1);
        let $b = peek($stack, $sp, 2);
        poke_low($stack, $sp, 2, $value as u64);
        $sp = $sp.wrapping_sub(1);
    }};
}

macro_rules! blend {
    ($stack:ident, $sp:ident, $a:ident, $b:ident, $value:expr) => {{
        let $a = peek($stack, $sp, 1);
        let $b = peek($stack, $sp, 2);
        place!($stack, $sp, 2) = $value;
        $sp = $sp.wrapping_sub(1);
    }};
}

macro_rules! shift {
    ($stack:ident, $sp:ident, $kernel:path, $beyond:expr) => {{
        let amount = peek($stack, $sp, 1);
        let target = &mut place!($stack, $sp, 2);
        if (amount.0[0] >> 8) | amount.0[1] | amount.0[2] | amount.0[3] == 0 {
            $kernel(target, amount.0[0] as u8);
        } else {
            *target = $beyond(*target);
        }
        $sp = $sp.wrapping_sub(1);
    }};
}

macro_rules! unary {
    ($stack:ident, $sp:ident, $a:ident, $value:expr) => {{
        let $a = peek($stack, $sp, 1);
        poke($stack, $sp, 1, $value);
    }};
}

macro_rules! push {
    ($stack:ident, $sp:ident, $value:expr) => {{
        let pushed: U256 = $value;
        poke($stack, $sp, 0, pushed);
        $sp = $sp.wrapping_add(1);
    }};
}

macro_rules! push_low {
    ($stack:ident, $sp:ident, $value:expr) => {{
        let pushed: u64 = $value;
        poke_low($stack, $sp, 0, pushed);
        $sp = $sp.wrapping_add(1);
    }};
}

macro_rules! leave {
    ($frame:ident, $pc:ident, $sp:ident, $gas:ident, $step:expr) => {{
        $frame.pc = $pc;
        $frame.sp = $sp;
        $frame.gas = $gas;
        return $step;
    }};
}

macro_rules! ahead {
    ($frame:ident, $pc:ident, $sp:expr, $gas:expr, $stack:ident, $memory:ident, $return_data:ident, $journal:ident, $env:ident, $spec:ident, $table:ident, $precompiles:ident, $natives:ident, $backdrop:ident) => {
        run_ahead(
            Stall {
                frame: $frame,
                pc: $pc.wrapping_sub(1),
                sp: $sp,
                gas: $gas,
                stack: $stack,
                memory: $memory.as_slice(),
                return_data: $return_data,
            },
            $journal,
            Rules { env: $env, spec: $spec, table: $table, precompiles: $precompiles, natives: $natives },
            $backdrop,
        )
    };
}

macro_rules! reach {
    ($frame:ident, $pc:ident, $sp:expr, $gas:ident, $stack:ident, $memory:ident, $return_data:ident, $journal:ident, $env:ident, $spec:ident, $table:ident, $precompiles:ident, $natives:ident, $backdrop:ident, $address:expr, $owed:expr) => {{
        let address: &Address = $address;
        let mut stalled = false;
        let account = match $journal.held_account(address) {
            Some(account) => account,
            None => {
                if $journal.db.stalls(address, None) {
                    let owed: u64 = $owed;
                    ahead!($frame, $pc, $sp, $gas.saturating_sub(owed), $stack, $memory, $return_data, $journal, $env, $spec, $table, $precompiles, $natives, $backdrop);
                    stalled = !LEARN;
                }
                $journal.fetch_account(address)
            }
        };
        (account, access_held($journal, $precompiles, $natives, account, address), stalled)
    }};
}

#[inline]
fn peek(stack: &[U256; 1024], sp: usize, depth: usize) -> U256 {
    stack[sp.wrapping_sub(depth) & STACK_MASK]
}

#[inline]
fn poke(stack: &mut [U256; 1024], sp: usize, depth: usize, value: U256) {
    slot::put(&mut stack[sp.wrapping_sub(depth) & STACK_MASK], value);
}

#[inline]
fn poke_low(stack: &mut [U256; 1024], sp: usize, depth: usize, value: u64) {
    slot::put_low(&mut stack[sp.wrapping_sub(depth) & STACK_MASK], value);
}

#[inline]
fn window(bytes: &[u8], at: usize) -> &[u8; 32] {
    match bytes[at..at + 32].first_chunk::<32>() {
        Some(window) => window,
        None => &[0u8; 32],
    }
}

macro_rules! place {
    ($stack:ident, $sp:expr, $depth:expr) => {
        $stack[$sp.wrapping_sub($depth) & STACK_MASK]
    };
}

fn grow_memory(memory: &mut Vec<u8>, base: usize, end: u64, gas: u64) -> Option<u64> {
    let current = (memory.len() - base) as u64;
    let new_words = (end + 31) / 32;
    let cost = memory_cost(new_words) - memory_cost(current / 32);
    if gas < cost {
        return None;
    }
    memory.resize(base + ((new_words * 32) as usize), 0u8);
    Some(gas - cost)
}

#[inline]
pub(crate) fn memory_region(memory: &mut Vec<u8>, base: usize, gas: u64, offset: U256, len: U256) -> Option<(usize, usize, u64)> {
    if len.is_zero() {
        return Some((base, 0, gas));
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
    let mut left = gas;
    if end > ((memory.len() - base) as u64) {
        left = match grow_memory(memory, base, end, gas) {
            Some(left) => left,
            None => return None,
        };
    }
    Some((base + (offset_low as usize), len_low as usize, left))
}

#[inline]
pub(crate) fn memory_word(memory: &mut Vec<u8>, base: usize, gas: u64, offset: U256) -> Option<(usize, u64)> {
    if !offset.fits_u64() {
        return None;
    }
    let offset_low = offset.low_u64();
    if offset_low > MEMORY_LIMIT {
        return None;
    }
    let end = offset_low + 32;
    let mut left = gas;
    if end > ((memory.len() - base) as u64) {
        left = match grow_memory(memory, base, end, gas) {
            Some(left) => left,
            None => return None,
        };
    }
    Some((base + (offset_low as usize), left))
}

#[inline]
fn load_be(code: &[u8], at: usize) -> u64 {
    let window = &code[at..at + 8];
    u64::from_be_bytes([window[0], window[1], window[2], window[3], window[4], window[5], window[6], window[7]])
}

#[inline]
fn push_low(code: &[u8], at: usize, count: usize) -> u64 {
    load_be(code, at) >> (((8 - count) * 8) as u32)
}

#[inline]
pub(crate) fn push_small(code: &[u8], at: usize, count: usize) -> U256 {
    U256([push_low(code, at, count), 0, 0, 0])
}

pub(crate) fn push_wide(code: &[u8], at: usize, count: usize) -> U256 {
    let end = at + count;
    let full = count / 8;
    let partial = count % 8;
    let mut limbs = [0u64; 4];
    let mut limb: usize = 0;
    while limb < full {
        limbs[limb] = load_be(code, end - 8 * (limb + 1));
        limb += 1;
    }
    if partial != 0 {
        limbs[full] = load_be(code, at) >> (((8 - partial) * 8) as u32);
    }
    U256(limbs)
}

pub(crate) fn calldata_word(memory: &[u8], input_offset: usize, input_len: usize, index: U256) -> U256 {
    if !index.fits_u64() || index.low_u64() >= (input_len as u64) {
        return U256::ZERO;
    }
    let offset = index.low_u64() as usize;
    let available = input_len - offset;
    let from = input_offset + offset;
    if available >= 32 {
        return U256::from_be_slice(&memory[from..from + 32]);
    }
    let mut word = [0u8; 32];
    word[0..available].copy_from_slice(&memory[from..from + available]);
    U256::from_be_bytes(&word)
}

pub fn run<D: Database, P: PrecompileSet, N: NativeSet, const LEARN: bool>(
    frame: &mut Frame,
    stack: &mut [U256; 1024],
    memory: &mut Vec<u8>,
    return_data: &[u8],
    journal: &mut Journal<D>,
    env: &Env,
    spec: &Spec,
    table: &[OpInfo; 256],
    precompiles: &P,
    natives: &N,
    backdrop: &mut Backdrop,
) -> Step {
    run_inner::<D, P, N, LEARN, true>(frame, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop)
}

#[cfg(test)]
pub(crate) fn run_plain<D: Database, P: PrecompileSet, N: NativeSet>(
    frame: &mut Frame,
    stack: &mut [U256; 1024],
    memory: &mut Vec<u8>,
    return_data: &[u8],
    journal: &mut Journal<D>,
    env: &Env,
    spec: &Spec,
    table: &[OpInfo; 256],
    precompiles: &P,
    natives: &N,
    backdrop: &mut Backdrop,
) -> Step {
    run_inner::<D, P, N, false, false>(frame, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop)
}

fn run_inner<D: Database, P: PrecompileSet, N: NativeSet, const LEARN: bool, const FAST: bool>(
    frame: &mut Frame,
    stack: &mut [U256; 1024],
    memory: &mut Vec<u8>,
    return_data: &[u8],
    journal: &mut Journal<D>,
    env: &Env,
    spec: &Spec,
    table: &[OpInfo; 256],
    precompiles: &P,
    natives: &N,
    backdrop: &mut Backdrop,
) -> Step {
    let code_handle = Rc::clone(&frame.code);
    let (code, blocks) = code_handle.script(table, spec.fork);
    let compiled = N::COMPILES && !LEARN && code_handle.native(spec.fork).is_some();
    if FAST && !compiled && !LEARN {
        if frame.pc >= code_handle.len() {
            return Step::Stop;
        }
        if let Some(rank) = blocks.rank(frame.pc) {
            if let Some((prog_blocks, prog)) = code_handle.program_if_ready(spec.fork) {
                return run_fast(
                    frame,
                    stack,
                    memory,
                    return_data,
                    journal,
                    env,
                    spec,
                    table,
                    precompiles,
                    natives,
                    backdrop,
                    prog,
                    prog_blocks,
                    code_handle.bytes(),
                    (prog.block_ips[rank as usize] as usize) - 1,
                );
            }
            if code_handle.touch() >= WARM_CALLS {
                let (_, prog_blocks, prog) = code_handle.program(table, spec.fork);
                return run_fast(
                    frame,
                    stack,
                    memory,
                    return_data,
                    journal,
                    env,
                    spec,
                    table,
                    precompiles,
                    natives,
                    backdrop,
                    prog,
                    prog_blocks,
                    code_handle.bytes(),
                    (prog.block_ips[rank as usize] as usize) - 1,
                );
            }
        }
    }
    let memory_base = frame.memory_base;
    let mut pc = frame.pc;
    let mut sp = frame.sp;
    let mut gas = frame.gas;
    let compiled = N::COMPILES && !LEARN && code_handle.native(spec.fork).is_some();
    let mut jumps: u32 = 0;
    let spare = AtomicU64::new(0);
    let script = Script {
        handle: code_handle.native(spec.fork).unwrap_or(&spare),
        code,
        len: code_handle.len(),
        blocks,
        clz: spec.eip7939_clz,
    };
    let mut handle: u32 = 0;
    let mut flying: u32 = 0;
    let mut resuming: u32 = 0;
    let mut opening = true;
    loop {
        if N::COMPILES && resuming != 0 {
            handle = natives.ready(&script, resuming);
            flying = resuming;
            resuming = 0;
        }
        let owing = opening;
        if opening {
            opening = false;
            if compiled {
                if let Some(rank) = blocks.rank(pc) {
                    handle = natives.ready(&script, rank + 1);
                    flying = rank + 1;
                }
            }
            if handle == 0 {
                enter_at!(gas, sp, pc, blocks);
            }
        }
        if N::COMPILES && handle != 0 {
            let flight = Flight { handle, cell: flying, sp, stack: &mut *stack };
            let mut desk = Desk { journal: &mut *journal, frame: &mut *frame, memory: &mut *memory, return_data, env, gas, out: U256::ZERO };
            handle = 0;
            if let Some(landing) = natives.fly(flight, &mut desk) {
                pc = landing.pc;
                sp = landing.sp;
                gas = landing.gas;
                resuming = landing.next;
                match landing.touch {
                    Touch::Op => {}
                    Touch::Block => enter_at!(gas, sp, pc, blocks),
                    Touch::Miss => {
                        opening = true;
                        continue;
                    }
                    Touch::BadJump => return Step::Halt(HaltReason::InvalidJump),
                    Touch::Broke => return Step::Halt(HaltReason::OutOfGas),
                }
            } else if owing {
                enter_at!(gas, sp, pc, blocks);
            }
        }
        let op = code[pc];
        pc = pc.wrapping_add(1);
        match op {
            0x00 => leave!(frame, pc, sp, gas, Step::Stop),
            0x01 => binary!(stack, sp, a, b, a.add(b)),
            0x02 => binary!(stack, sp, a, b, a.mul(b)),
            0x03 => binary!(stack, sp, a, b, a.sub(b)),
            0x04 => binary!(stack, sp, a, b, a.div(b)),
            0x05 => binary!(stack, sp, a, b, a.sdiv(b)),
            0x06 => binary!(stack, sp, a, b, a.rem(b)),
            0x07 => binary!(stack, sp, a, b, a.smod(b)),
            0x08 => {
                let a = peek(stack, sp, 1);
                let b = peek(stack, sp, 2);
                let modulus = peek(stack, sp, 3);
                poke(stack, sp, 3, a.addmod(b, modulus));
                sp = sp.wrapping_sub(2);
            }
            0x09 => {
                let a = peek(stack, sp, 1);
                let b = peek(stack, sp, 2);
                let modulus = peek(stack, sp, 3);
                poke(stack, sp, 3, a.mulmod(b, modulus));
                sp = sp.wrapping_sub(2);
            }
            0x0a => {
                let base = peek(stack, sp, 1);
                let exponent = peek(stack, sp, 2);
                let exponent_bytes = ((exponent.bit_len() as u64) + 7) / 8;
                charge!(gas, EXP_BYTE * exponent_bytes);
                poke(stack, sp, 2, base.exp(exponent));
                sp = sp.wrapping_sub(1);
            }
            0x0b => binary!(stack, sp, byte_index, value, value.signextend(byte_index)),
            0x10 => compare!(stack, sp, a, b, a.lt(b)),
            0x11 => compare!(stack, sp, a, b, b.lt(a)),
            0x12 => compare!(stack, sp, a, b, a.slt(b)),
            0x13 => compare!(stack, sp, a, b, a.sgt(b)),
            0x14 => compare!(stack, sp, a, b, a == b),
            0x15 => {
                let target = &mut place!(stack, sp, 1);
                slot::put_low(target, slot::is_zero(target) as u64);
            }
            0x16 => blend!(stack, sp, a, b, a.and(b)),
            0x17 => blend!(stack, sp, a, b, a.or(b)),
            0x18 => blend!(stack, sp, a, b, a.xor(b)),
            0x19 => place!(stack, sp, 1) = place!(stack, sp, 1).not(),
            0x1a => binary!(stack, sp, index, value, value.byte(index)),
            0x1b => shift!(stack, sp, slot::shl, |_| U256::ZERO),
            0x1c => shift!(stack, sp, slot::shr, |_| U256::ZERO),
            0x1d => shift!(stack, sp, slot::sar, |value: U256| value.sar_bits(256)),
            0x1e => {
                if !spec.eip7939_clz {
                    return Step::Halt(HaltReason::InvalidOpcode);
                }
                unary!(stack, sp, a, a.clz());
            }
            0x20 => {
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 2));
                charge!(gas, KECCAK_WORD * word_count(len as u64));
                let digest = crate::kcache::keccak_cached(&memory[start..start + len]);
                poke(stack, sp, 2, U256::from_be_bytes(&digest));
                sp = sp.wrapping_sub(1);
            }
            0x30 => push!(stack, sp, address_to_word(&frame.address)),
            0x31 => {
                let address = word_to_address(peek(stack, sp, 1));
                let (account, cost, stalled) = reach!(frame, pc, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                poke(stack, sp, 1, journal.balance(account));
                if stalled {
                    leave!(frame, pc, sp, gas, Step::Resume);
                }
            }
            0x32 => push!(stack, sp, address_to_word(&env.tx.origin)),
            0x33 => push!(stack, sp, address_to_word(&frame.caller)),
            0x34 => push!(stack, sp, frame.value),
            0x35 => {
                let index = peek(stack, sp, 1);
                poke(stack, sp, 1, calldata_word(memory.as_slice(), frame.input_offset, frame.input_len, index));
            }
            0x36 => push_low!(stack, sp, frame.input_len as u64),
            0x37 => {
                let source_offset = peek(stack, sp, 2);
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 3));
                charge!(gas, COPY_WORD * word_count(len as u64));
                copy_padded_within(memory, start, len, frame.input_offset, frame.input_len, source_offset);
                sp = sp.wrapping_sub(3);
            }
            0x38 => push_low!(stack, sp, code_handle.len() as u64),
            0x39 => {
                let source_offset = peek(stack, sp, 2);
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 3));
                charge!(gas, COPY_WORD * word_count(len as u64));
                copy_padded(memory, start, len, code_handle.bytes(), source_offset);
                sp = sp.wrapping_sub(3);
            }
            0x3a => push!(stack, sp, env.tx.gas_price),
            0x3b => {
                let address = word_to_address(peek(stack, sp, 1));
                let (account, cost, stalled) = reach!(frame, pc, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                let target_code = journal.code(account);
                poke(stack, sp, 1, U256::from_u64(target_code.len() as u64));
                if stalled {
                    leave!(frame, pc, sp, gas, Step::Resume);
                }
            }
            0x3c => {
                let address = word_to_address(peek(stack, sp, 1));
                let source_offset = peek(stack, sp, 3);
                let (account, cost, stalled) = reach!(frame, pc, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 2), peek(stack, sp, 4));
                charge!(gas, COPY_WORD * word_count(len as u64));
                let target_code = journal.code(account);
                copy_padded(memory, start, len, target_code.bytes(), source_offset);
                sp = sp.wrapping_sub(4);
                if stalled {
                    leave!(frame, pc, sp, gas, Step::Resume);
                }
            }
            0x3d => push_low!(stack, sp, return_data.len() as u64),
            0x3e => {
                let source_offset = peek(stack, sp, 2);
                let requested = peek(stack, sp, 3);
                let available = return_data.len() as u64;
                if !source_offset.fits_u64() || !requested.fits_u64() {
                    return Step::Halt(HaltReason::ReturnDataOutOfBounds);
                }
                if source_offset.low_u64() > available || requested.low_u64() > available - source_offset.low_u64() {
                    return Step::Halt(HaltReason::ReturnDataOutOfBounds);
                }
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), requested);
                charge!(gas, COPY_WORD * word_count(len as u64));
                copy_padded(memory, start, len, return_data, source_offset);
                sp = sp.wrapping_sub(3);
            }
            0x3f => {
                let address = word_to_address(peek(stack, sp, 1));
                let (account, cost, stalled) = reach!(frame, pc, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                if journal.is_empty(account) {
                    poke(stack, sp, 1, U256::ZERO);
                } else {
                    let code_hash = journal.code_hash(account);
                    poke(stack, sp, 1, U256::from_be_bytes(&code_hash));
                }
                if stalled {
                    leave!(frame, pc, sp, gas, Step::Resume);
                }
            }
            0x40 => {
                journal.note_env(ENV_NUMBER);
                let requested = peek(stack, sp, 1);
                let current = env.block.number;
                let mut result = U256::ZERO;
                if requested.fits_u64() {
                    let number = requested.low_u64();
                    if number < current && current - number <= 256 {
                        let block_hash = journal.db.block_hash(number);
                        result = U256::from_be_bytes(&block_hash);
                    }
                }
                poke(stack, sp, 1, result);
            }
            0x41 => {
                journal.note_env(ENV_COINBASE);
                push!(stack, sp, address_to_word(&env.block.coinbase));
            }
            0x42 => {
                journal.note_env(ENV_TIMESTAMP);
                push_low!(stack, sp, env.block.timestamp);
            }
            0x43 => {
                journal.note_env(ENV_NUMBER);
                push_low!(stack, sp, env.block.number);
            }
            0x44 => {
                journal.note_env(ENV_PREVRANDAO);
                push!(stack, sp, U256::from_be_bytes(&env.block.prevrandao));
            }
            0x45 => {
                journal.note_env(ENV_GAS_LIMIT);
                push_low!(stack, sp, env.block.gas_limit);
            }
            0x46 => push_low!(stack, sp, env.chain_id),
            0x47 => push!(stack, sp, journal.balance(frame.account)),
            0x48 => push!(stack, sp, env.block.basefee),
            0x49 => {
                let index = peek(stack, sp, 1);
                let mut result = U256::ZERO;
                if index.fits_u64() && index.low_u64() < (env.tx.blob_hashes.len() as u64) {
                    result = U256::from_be_bytes(&env.tx.blob_hashes[index.low_u64() as usize]);
                }
                poke(stack, sp, 1, result);
            }
            0x4a => {
                journal.note_env(ENV_BLOB_BASEFEE);
                push!(stack, sp, env.block.blob_basefee);
            }
            0x50 => {
                sp = sp.wrapping_sub(1);
            }
            0x51 => {
                let start = word_region!(gas, memory, memory_base, peek(stack, sp, 1));
                slot::put_be(&mut place!(stack, sp, 1), window(memory.as_slice(), start));
            }
            0x52 => {
                let start = word_region!(gas, memory, memory_base, peek(stack, sp, 1));
                match memory[start..start + 32].first_chunk_mut::<32>() {
                    Some(bytes) => slot::get_be(&place!(stack, sp, 2), bytes),
                    None => {}
                }
                sp = sp.wrapping_sub(2);
            }
            0x53 => {
                let value = peek(stack, sp, 2);
                let (start, _) = region!(gas, memory, memory_base, peek(stack, sp, 1), U256::ONE);
                memory[start] = (value.low_u64() & 0xff) as u8;
                sp = sp.wrapping_sub(2);
            }
            0x54 => {
                let key = peek(stack, sp, 1);
                let mut stalled = false;
                let slot = match journal.held_slot(frame.account, key) {
                    Some(slot) => slot,
                    None => {
                        if journal.slot_stalls(frame.account, key) {
                            ahead!(frame, pc, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop);
                            stalled = !LEARN;
                        }
                        journal.fetch_slot(frame.account, key)
                    }
                };
                let (value, cold) = journal.sload_at(frame.account, slot);
                charge!(gas, if cold { COLD_SLOAD } else { WARM_ACCESS });
                poke(stack, sp, 1, value);
                if stalled {
                    leave!(frame, pc, sp, gas, Step::Resume);
                }
            }
            0x55 => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                if gas <= SSTORE_SENTRY {
                    return Step::Halt(HaltReason::OutOfGas);
                }
                let key = peek(stack, sp, 1);
                let value = peek(stack, sp, 2);
                let mut stalled = false;
                let slot = match journal.held_slot(frame.account, key) {
                    Some(slot) => slot,
                    None => {
                        if journal.slot_stalls(frame.account, key) {
                            ahead!(frame, pc, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop);
                            stalled = !LEARN;
                        }
                        journal.fetch_slot(frame.account, key)
                    }
                };
                let state = journal.sstore_at(frame.account, slot, value);
                charge!(gas, sstore_cost(&state, value));
                frame.refund += sstore_refund(&state, value);
                sp = sp.wrapping_sub(2);
                if stalled {
                    leave!(frame, pc, sp, gas, Step::Resume);
                }
                open!(compiled, opening, gas, sp, pc, blocks);
            }
            0x56 => {
                let target = peek(stack, sp, 1);
                sp = sp.wrapping_sub(1);
                if FAST && !compiled && !LEARN && target.fits_u64() {
                    let destination = target.low_u64() as usize;
                    if destination < pc {
                        jumps = jumps.wrapping_add(1);
                        if jumps == WARM_BACK_JUMPS {
                            if let Some((rank, landed)) = blocks.rank_and_block(destination) {
                                if (landed & JUMPDEST_FLAG) != 0 {
                                    frame.pc = destination;
                                    frame.sp = sp;
                                    frame.gas = gas;
                                    let (_, prog_blocks, prog) = code_handle.program(table, spec.fork);
                                    return run_fast(
                                        frame,
                                        stack,
                                        memory,
                                        return_data,
                                        journal,
                                        env,
                                        spec,
                                        table,
                                        precompiles,
                                        natives,
                                        backdrop,
                                        prog,
                                        prog_blocks,
                                        code_handle.bytes(),
                                        (prog.block_ips[rank as usize] as usize) - 1,
                                    );
                                }
                            }
                        }
                    }
                }
                jump!(compiled, opening, gas, sp, pc, blocks, target);
            }
            0x57 => {
                let target = peek(stack, sp, 1);
                let condition = peek(stack, sp, 2);
                sp = sp.wrapping_sub(2);
                if LEARN {
                    observe(code_handle.identity(), pc.wrapping_sub(1), !condition.is_zero());
                }
                if condition.is_zero() {
                    open!(compiled, opening, gas, sp, pc, blocks);
                } else {
                    if FAST && !compiled && !LEARN && target.fits_u64() {
                        let destination = target.low_u64() as usize;
                        if destination < pc {
                            jumps = jumps.wrapping_add(1);
                            if jumps == WARM_BACK_JUMPS {
                                if let Some((rank, landed)) = blocks.rank_and_block(destination) {
                                    if (landed & JUMPDEST_FLAG) != 0 {
                                        frame.pc = destination;
                                        frame.sp = sp;
                                        frame.gas = gas;
                                        let (_, prog_blocks, prog) = code_handle.program(table, spec.fork);
                                        return run_fast(
                                            frame,
                                            stack,
                                            memory,
                                            return_data,
                                            journal,
                                            env,
                                            spec,
                                            table,
                                            precompiles,
                                            natives,
                                            backdrop,
                                            prog,
                                            prog_blocks,
                                            code_handle.bytes(),
                                            (prog.block_ips[rank as usize] as usize) - 1,
                                        );
                                    }
                                }
                            }
                        }
                    }
                    jump!(compiled, opening, gas, sp, pc, blocks, target);
                }
            }
            0x58 => push_low!(stack, sp, pc.wrapping_sub(1) as u64),
            0x59 => push_low!(stack, sp, (memory.len() - memory_base) as u64),
            0x5a => {
                push_low!(stack, sp, gas);
                open!(compiled, opening, gas, sp, pc, blocks);
            }
            0x5b => {
                pc = pc.wrapping_sub(1);
                open!(compiled, opening, gas, sp, pc, blocks);
            }
            0x5c => {
                let key = peek(stack, sp, 1);
                poke(stack, sp, 1, journal.tload(&frame.address, key));
            }
            0x5d => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let key = peek(stack, sp, 1);
                let value = peek(stack, sp, 2);
                journal.tstore(&frame.address, key, value);
                sp = sp.wrapping_sub(2);
            }
            0x5e => {
                let dest = peek(stack, sp, 1);
                let source = peek(stack, sp, 2);
                let len = peek(stack, sp, 3);
                let farthest = if dest.gt(source) { dest } else { source };
                let _ = region!(gas, memory, memory_base, farthest, len);
                if !len.is_zero() {
                    let count = len.low_u64() as usize;
                    charge!(gas, COPY_WORD * word_count(count as u64));
                    let from = memory_base + (source.low_u64() as usize);
                    let to = memory_base + (dest.low_u64() as usize);
                    memory.as_mut_slice().copy_within(from..from + count, to);
                }
                sp = sp.wrapping_sub(3);
            }
            0x5f => push_low!(stack, sp, 0),
            0x60 => {
                push_low!(stack, sp, code[pc] as u64);
                pc = pc.wrapping_add(1);
            }
            0x61..=0x67 => {
                let count = (op - 0x5f) as usize;
                push_low!(stack, sp, push_low(code, pc, count));
                pc = pc.wrapping_add(count);
            }
            0x68..=0x7f => {
                let count = (op - 0x5f) as usize;
                slot::put_be_prefix(&mut place!(stack, sp, 0), window(code, pc), count);
                sp = sp.wrapping_add(1);
                pc = pc.wrapping_add(count);
            }
            0x80..=0x8f => {
                let depth = (op - 0x7f) as usize;
                place!(stack, sp, 0) = place!(stack, sp, depth);
                sp = sp.wrapping_add(1);
            }
            0x90..=0x9f => {
                let depth = (op - 0x8e) as usize;
                let upper = peek(stack, sp, 1);
                let lower = peek(stack, sp, depth);
                place!(stack, sp, 1) = lower;
                place!(stack, sp, depth) = upper;
            }
            0xa0..=0xa4 => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let topic_count = (op - 0xa0) as usize;
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 2));
                charge!(gas, LOG_DATA_BYTE * (len as u64));
                let mut topics = [[0u8; 32]; 4];
                let mut at: usize = 0;
                while at < topic_count {
                    topics[at] = peek(stack, sp, 3 + at).to_be_bytes();
                    at += 1;
                }
                let mut data: Vec<u8> = Vec::with_capacity(len);
                data.extend_from_slice(&memory[start..start + len]);
                journal.log(Log { address: frame.address, topics, topic_count, data });
                sp = sp.wrapping_sub(2 + topic_count);
            }
            0xf0 | 0xf5 => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let value = peek(stack, sp, 1);
                let offset = peek(stack, sp, 2);
                let size = peek(stack, sp, 3);
                let salt = if op == 0xf5 { Some(peek(stack, sp, 4)) } else { None };
                sp = sp.wrapping_sub(if op == 0xf5 { 4 } else { 3 });
                if !size.fits_u64() || size.low_u64() > (spec.max_initcode_size as u64) {
                    return Step::Halt(HaltReason::InitcodeSizeLimit);
                }
                let (start, len) = region!(gas, memory, memory_base, offset, size);
                let words = word_count(len as u64);
                let metered = if spec.eip3860_initcode { INITCODE_WORD } else { 0 };
                let word_cost = if op == 0xf5 { metered + KECCAK_WORD } else { metered };
                charge!(gas, word_cost * words);
                let gas_limit = gas - gas / 64;
                gas -= gas_limit;
                leave!(
                    frame,
                    pc,
                    sp,
                    gas,
                    Step::Create(CreateRequest { gas_limit, value, initcode_offset: start, initcode_len: len, salt })
                );
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let requested = peek(stack, sp, 1);
                let target = word_to_address(peek(stack, sp, 2));
                let has_value = op == 0xf1 || op == 0xf2;
                let value = if has_value { peek(stack, sp, 3) } else { U256::ZERO };
                let top = if has_value { sp.wrapping_sub(3) } else { sp.wrapping_sub(2) };
                let input_offset = peek(stack, top, 1);
                let input_size = peek(stack, top, 2);
                let output_offset = peek(stack, top, 3);
                let output_size = peek(stack, top, 4);
                sp = top.wrapping_sub(4);
                if op == 0xf1 && frame.is_static && !value.is_zero() {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let (input_start, input_len) = region!(gas, memory, memory_base, input_offset, input_size);
                let (output_start, output_len) = region!(gas, memory, memory_base, output_offset, output_size);
                let entry = top.wrapping_add(if has_value { 3 } else { 2 });
                let (account, mut cost, _) = reach!(frame, pc, entry, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &target, 0);
                let mut code_address = target;
                if spec.eip7702_delegation {
                    let target_code = journal.code(account);
                    match target_code.delegation_target() {
                        Some(delegate) => {
                            let (_, delegate_cost, _) = reach!(frame, pc, entry, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &delegate, cost - WARM_ACCESS);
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
                charge!(gas, cost);
                let available = gas - gas / 64;
                let mut gas_limit = available;
                if requested.fits_u64() && requested.low_u64() < available {
                    gas_limit = requested.low_u64();
                }
                gas -= gas_limit;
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
                leave!(
                    frame,
                    pc,
                    sp,
                    gas,
                    Step::Call(CallRequest {
                        kind,
                        gas_limit,
                        target,
                        code_address,
                        value,
                        input_offset: input_start,
                        input_len,
                        return_offset: output_start,
                        return_len: output_len,
                    })
                );
            }
            0xf3 => {
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                leave!(frame, pc, sp, gas, Step::Return { offset: start, len });
            }
            0xfd => {
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                leave!(frame, pc, sp, gas, Step::Revert { offset: start, len });
            }
            0xff => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let beneficiary = word_to_address(peek(stack, sp, 1));
                sp = sp.wrapping_sub(1);
                let (target, access_cost) = access_account(journal, precompiles, natives, &beneficiary);
                let mut cost: u64 = 0;
                if access_cost == COLD_ACCOUNT_ACCESS {
                    cost += COLD_ACCOUNT_ACCESS;
                }
                if !journal.balance(frame.account).is_zero() && journal.is_empty(target) {
                    cost += NEW_ACCOUNT;
                }
                charge!(gas, cost);
                journal.selfdestruct(frame.account, target, !spec.eip6780_selfdestruct);
                leave!(frame, pc, sp, gas, Step::Stop);
            }
            _ => {
                return Step::Halt(HaltReason::InvalidOpcode);
            }
        }
    }
}
