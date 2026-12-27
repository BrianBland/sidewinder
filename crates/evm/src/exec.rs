use u256::{slot, U256};

use crate::amsterdam::{act, shuffle, Scene};
use crate::analysis::{Analysis, GAS_MASK, GROWTH_SHIFT, HEIGHT_MASK, JUMPDEST_FLAG, REQUIRED_SHIFT};
use crate::gas::{
    CALL_VALUE, COLD_ACCOUNT_ACCESS, COLD_SLOAD, NEW_ACCOUNT, SSTORE_SENTRY, WARM_ACCESS, call_cap, call_gas,
    copy_cost, create_cost, exp_cost, keccak_cost, log_cost, sstore_cost, sstore_refund,
};
use crate::host::{
    access_account, access_held, copy_padded, copy_padded_within, CallKind, CallRequest, CreateRequest, Frame, Step,
    STACK_LIMIT, STACK_ROOM,
};
use step::memory::{calldata_word, memory_region, memory_word};
use crate::journal::{Journal, ENV_BLOB_BASEFEE, ENV_COINBASE, ENV_GAS_LIMIT, ENV_NUMBER, ENV_PREVRANDAO, ENV_TIMESTAMP};
use crate::opcode::OpInfo;
use crate::precompile::{NativeSet, PrecompileSet};
use crate::program::{
    Program, RawInst, JUMP_DELTA_SHIFT, JUMP_GAS_MASK, JUMP_GROW_SHIFT, JUMP_REQ_SHIFT, OP_ADD_IMM, OP_AND_IMM, OP_BLOCK_ENTER,
    OP_DIV_CONST, OP_DUP_ADD, OP_DUP_AND, OP_DUP_JUMPI_STATIC, OP_DUP_JUMPI_ZERO_STATIC, OP_DUP_MLOAD, OP_DUP_MSTORE,
    OP_DUP_MUL, OP_DUP_OR, OP_DUP_SUB, OP_DUP_XOR, OP_EQ_IMM, OP_EQ_JUMPI_STATIC, OP_GE_JUMPI_STATIC, OP_GT_IMM,
    OP_GT_JUMPI_STATIC, OP_HALT_INVALID_JUMP, OP_JUMPI_INVALID, OP_JUMPI_STATIC, OP_JUMPI_ZERO_STATIC, OP_JUMP_STATIC,
    OP_LE_JUMPI_STATIC, OP_LT_IMM, OP_LT_JUMPI_STATIC, OP_MLOAD_IMM, OP_MOD_CONST, OP_MSTORE_IMM, OP_MUL_IMM,
    OP_NE_JUMPI_STATIC, OP_OR_IMM, OP_POP_N, OP_PUSH0, OP_PUSH_DUP_ADD, OP_PUSH_DUP_MLOAD, OP_PUSH_PAIR32,
    OP_PUSH_SMALL, OP_PUSH_WIDE, OP_RSUB_IMM, OP_SAR_IMM, OP_SET_ZERO, OP_SGE_JUMPI_STATIC, OP_SGT_JUMPI_STATIC,
    OP_SHL_IMM, OP_SHR_IMM, OP_SLE_JUMPI_STATIC, OP_SLT_JUMPI_STATIC, OP_SUB_IMM, OP_SWAP_POP, OP_XOR_IMM,
};
use crate::runahead::{run_ahead, Backdrop, Rules, Stall};
use crate::types::{address_to_word, word_to_address, Address, Database, Env, HaltReason, Log, Spec};

const STACK_MASK: usize = 1023;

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

macro_rules! enter_block {
    ($gas:ident, $sp:ident, $packed:expr) => {{
        let packed: u64 = $packed;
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

macro_rules! take_static {
    ($gas:ident, $sp:ident, $ip:ident, $cur:ident, $packed:expr) => {{
        let packed: u64 = $packed;
        let cost = packed & JUMP_GAS_MASK;
        if $gas < cost {
            return Step::Halt(HaltReason::OutOfGas);
        }
        $gas -= cost;
        if $sp < (((packed >> JUMP_REQ_SHIFT) & HEIGHT_MASK) as usize) {
            return Step::Halt(HaltReason::StackUnderflow);
        }
        if $sp + (((packed >> JUMP_GROW_SHIFT) & HEIGHT_MASK) as usize) > STACK_LIMIT {
            return Step::Halt(HaltReason::StackOverflow);
        }
        $ip = ($cur as isize + ((packed as i64) >> JUMP_DELTA_SHIFT) as isize) as usize;
    }};
}

macro_rules! cond_static {
    ($gas:ident, $sp:ident, $ip:ident, $cur:ident, $insts:ident, $packed:expr, $cond:expr) => {{
        if $cond {
            take_static!($gas, $sp, $ip, $cur, $packed);
        } else {
            enter_block!($gas, $sp, $insts[$ip].imm);
            $ip = $ip.wrapping_add(1);
        }
    }};
}

macro_rules! place {
    ($stack:ident, $sp:expr, $depth:expr) => {
        $stack[$sp.wrapping_sub($depth) & STACK_MASK]
    };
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
    ($frame:ident, $pc:expr, $sp:ident, $gas:ident, $step:expr) => {{
        $frame.pc = $pc;
        $frame.sp = $sp;
        $frame.gas = $gas;
        return $step;
    }};
}

macro_rules! ahead {
    ($frame:ident, $pc_after:expr, $sp:expr, $gas:expr, $stack:ident, $memory:ident, $return_data:ident, $journal:ident, $env:ident, $spec:ident, $table:ident, $precompiles:ident, $natives:ident, $backdrop:ident) => {
        run_ahead(
            Stall {
                frame: $frame,
                pc: ($pc_after as usize).wrapping_sub(1),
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
    ($frame:ident, $pc_after:expr, $sp:expr, $gas:ident, $stack:ident, $memory:ident, $return_data:ident, $journal:ident, $env:ident, $spec:ident, $table:ident, $precompiles:ident, $natives:ident, $backdrop:ident, $address:expr, $owed:expr) => {{
        let address: &Address = $address;
        let mut stalled = false;
        let account = match $journal.held_account(address) {
            Some(account) => account,
            None => {
                if $journal.db.stalls(address, None) {
                    let owed: u64 = $owed;
                    ahead!($frame, $pc_after, $sp, $gas.saturating_sub(owed), $stack, $memory, $return_data, $journal, $env, $spec, $table, $precompiles, $natives, $backdrop);
                    stalled = true;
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

pub type Entry = RawInst;

pub fn assemble(insts: Vec<RawInst>) -> Vec<Entry> {
    insts
}

#[cfg(any(not(test), feature = "rattle"))]
fn steps(program: &Program) -> &[RawInst] {
    program.steps.as_slice()
}

#[cfg(all(test, not(feature = "rattle")))]
fn steps(program: &Program) -> &[RawInst] {
    program.plain.as_slice()
}

pub fn run_program<D: Database, P: PrecompileSet, N: NativeSet>(
    frame: &mut Frame,
    room: &mut [U256; STACK_ROOM],
    memory: &mut Vec<u8>,
    return_data: &[u8],
    journal: &mut Journal<D>,
    env: &Env,
    spec: &Spec,
    table: &[OpInfo; 256],
    precompiles: &P,
    natives: &N,
    backdrop: &mut Backdrop,
    program: &Program,
    blocks: &Analysis,
    code_bytes: &[u8],
    start_ip: usize,
) -> Step {
    let stack = match room[1..].first_chunk_mut::<STACK_LIMIT>() {
        Some(stack) => stack,
        None => return Step::Stop,
    };
    let insts = steps(program);
    let pool = program.pool.as_slice();
    let divisors = program.divisors.as_slice();
    let block_ips = program.block_ips.as_slice();
    let memory_base = frame.memory_base;
    let mut sp = frame.sp;
    let mut gas = frame.gas;
    let mut ip: usize = start_ip;
    loop {
        let cur = ip;
        let inst = insts[cur];
        ip = cur.wrapping_add(1);
        match inst.op {
            OP_BLOCK_ENTER => {
                enter_block!(gas, sp, inst.imm);
            }
            OP_JUMP_STATIC => {
                take_static!(gas, sp, ip, cur, inst.imm);
            }
            OP_JUMPI_STATIC => {
                let cond = !slot::is_zero(&place!(stack, sp, 1));
                sp = sp.wrapping_sub(1);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_JUMPI_ZERO_STATIC => {
                let cond = slot::is_zero(&place!(stack, sp, 1));
                sp = sp.wrapping_sub(1);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_DUP_JUMPI_STATIC => {
                let cond = !slot::is_zero(&place!(stack, sp, inst.aux as usize));
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_DUP_JUMPI_ZERO_STATIC => {
                let cond = slot::is_zero(&place!(stack, sp, inst.aux as usize));
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_LT_JUMPI_STATIC => {
                let cond = peek(stack, sp, 1).lt(peek(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_GT_JUMPI_STATIC => {
                let cond = peek(stack, sp, 2).lt(peek(stack, sp, 1));
                sp = sp.wrapping_sub(2);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_SLT_JUMPI_STATIC => {
                let cond = peek(stack, sp, 1).slt(peek(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_SGT_JUMPI_STATIC => {
                let cond = peek(stack, sp, 1).sgt(peek(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_EQ_JUMPI_STATIC => {
                let cond = peek(stack, sp, 1) == peek(stack, sp, 2);
                sp = sp.wrapping_sub(2);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_GE_JUMPI_STATIC => {
                let cond = !peek(stack, sp, 1).lt(peek(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_LE_JUMPI_STATIC => {
                let cond = !peek(stack, sp, 2).lt(peek(stack, sp, 1));
                sp = sp.wrapping_sub(2);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_SGE_JUMPI_STATIC => {
                let cond = !peek(stack, sp, 1).slt(peek(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_SLE_JUMPI_STATIC => {
                let cond = !peek(stack, sp, 1).sgt(peek(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_NE_JUMPI_STATIC => {
                let cond = peek(stack, sp, 1) != peek(stack, sp, 2);
                sp = sp.wrapping_sub(2);
                cond_static!(gas, sp, ip, cur, insts, inst.imm, cond);
            }
            OP_JUMPI_INVALID => {
                let cond = !slot::is_zero(&place!(stack, sp, 1));
                sp = sp.wrapping_sub(1);
                if cond {
                    return Step::Halt(HaltReason::InvalidJump);
                }
                enter_block!(gas, sp, insts[ip].imm);
                ip = ip.wrapping_add(1);
            }
            OP_HALT_INVALID_JUMP => {
                return Step::Halt(HaltReason::InvalidJump);
            }
            OP_PUSH0 => push_low!(stack, sp, 0),
            OP_PUSH_SMALL => push_low!(stack, sp, inst.imm),
            OP_PUSH_WIDE => {
                place!(stack, sp, 0) = pool[inst.imm as usize];
                sp = sp.wrapping_add(1);
            }
            OP_PUSH_PAIR32 => {
                poke_low(stack, sp, 0, inst.imm & 0xffff_ffff);
                poke_low(stack, sp.wrapping_add(1), 0, inst.imm >> 32);
                sp = sp.wrapping_add(2);
            }
            OP_SWAP_POP => {
                let depth = (inst.aux as usize) + 1;
                if depth > 2 {
                    place!(stack, sp, depth) = place!(stack, sp, 1);
                } else {
                    place!(stack, sp, 2) = place!(stack, sp, 1);
                }
                sp = sp.wrapping_sub(1);
            }
            OP_POP_N => {
                sp = sp.wrapping_sub(inst.imm as usize);
            }
            OP_ADD_IMM => {
                let a = peek(stack, sp, 1);
                poke(stack, sp, 1, a.add_u64(inst.imm));
            }
            OP_SUB_IMM => {
                let a = peek(stack, sp, 1);
                poke(stack, sp, 1, a.sub_u64(inst.imm));
            }
            OP_RSUB_IMM => {
                let a = peek(stack, sp, 1);
                poke(stack, sp, 1, a.rsub_u64(inst.imm));
            }
            OP_MUL_IMM => {
                let a = peek(stack, sp, 1);
                poke(stack, sp, 1, a.mul_u64(inst.imm).0);
            }
            OP_AND_IMM => {
                let low = peek(stack, sp, 1).0[0] & inst.imm;
                poke_low(stack, sp, 1, low);
            }
            OP_OR_IMM => {
                let mut a = peek(stack, sp, 1);
                a.0[0] |= inst.imm;
                poke(stack, sp, 1, a);
            }
            OP_XOR_IMM => {
                let mut a = peek(stack, sp, 1);
                a.0[0] ^= inst.imm;
                poke(stack, sp, 1, a);
            }
            OP_SHL_IMM => {
                if inst.imm < 256 {
                    slot::shl(&mut place!(stack, sp, 1), inst.imm as u8);
                } else {
                    poke_low(stack, sp, 1, 0);
                }
            }
            OP_SHR_IMM => {
                if inst.imm < 256 {
                    slot::shr(&mut place!(stack, sp, 1), inst.imm as u8);
                } else {
                    poke_low(stack, sp, 1, 0);
                }
            }
            OP_SAR_IMM => {
                if inst.imm < 256 {
                    slot::sar(&mut place!(stack, sp, 1), inst.imm as u8);
                } else {
                    place!(stack, sp, 1) = place!(stack, sp, 1).sar_bits(256);
                }
            }
            OP_EQ_IMM => {
                let eq = peek(stack, sp, 1).eq_u64(inst.imm);
                poke_low(stack, sp, 1, eq as u64);
            }
            OP_LT_IMM => {
                let lt = peek(stack, sp, 1).lt_u64(inst.imm);
                poke_low(stack, sp, 1, lt as u64);
            }
            OP_GT_IMM => {
                let gt = peek(stack, sp, 1).gt_u64(inst.imm);
                poke_low(stack, sp, 1, gt as u64);
            }
            OP_DIV_CONST => {
                let a = peek(stack, sp, 1);
                poke(stack, sp, 1, a.div_by(&divisors[inst.imm as usize]));
            }
            OP_MOD_CONST => {
                let a = peek(stack, sp, 1);
                poke(stack, sp, 1, a.rem_by(&divisors[inst.imm as usize]));
            }
            OP_SET_ZERO => {
                poke_low(stack, sp, 1, 0);
            }
            OP_MLOAD_IMM => {
                let start = word_region!(gas, memory, memory_base, U256::from_u64(inst.imm));
                slot::put_be(&mut place!(stack, sp, 0), window(memory.as_slice(), start));
                sp = sp.wrapping_add(1);
            }
            OP_MSTORE_IMM => {
                let start = word_region!(gas, memory, memory_base, U256::from_u64(inst.imm));
                match memory[start..start + 32].first_chunk_mut::<32>() {
                    Some(bytes) => slot::get_be(&place!(stack, sp, 1), bytes),
                    None => {}
                }
                sp = sp.wrapping_sub(1);
            }
            OP_PUSH_DUP_MLOAD => {
                let start = word_region!(gas, memory, memory_base, U256::from_u64(inst.imm));
                poke_low(stack, sp, 0, inst.imm);
                slot::put_be(&mut place!(stack, sp.wrapping_add(1), 0), window(memory.as_slice(), start));
                sp = sp.wrapping_add(2);
            }
            OP_DUP_ADD => {
                let a = peek(stack, sp, inst.aux as usize);
                let b = peek(stack, sp, 1);
                poke(stack, sp, 1, a.add(b));
            }
            OP_DUP_SUB => {
                let a = peek(stack, sp, inst.aux as usize);
                let b = peek(stack, sp, 1);
                poke(stack, sp, 1, a.sub(b));
            }
            OP_DUP_MUL => {
                let a = peek(stack, sp, inst.aux as usize);
                let b = peek(stack, sp, 1);
                poke(stack, sp, 1, a.mul(b));
            }
            OP_DUP_AND => {
                let a = peek(stack, sp, inst.aux as usize);
                let b = peek(stack, sp, 1);
                place!(stack, sp, 1) = a.and(b);
            }
            OP_DUP_OR => {
                let a = peek(stack, sp, inst.aux as usize);
                let b = peek(stack, sp, 1);
                place!(stack, sp, 1) = a.or(b);
            }
            OP_DUP_XOR => {
                let a = peek(stack, sp, inst.aux as usize);
                let b = peek(stack, sp, 1);
                place!(stack, sp, 1) = a.xor(b);
            }
            OP_DUP_MLOAD => {
                let offset = peek(stack, sp, inst.aux as usize);
                let start = word_region!(gas, memory, memory_base, offset);
                slot::put_be(&mut place!(stack, sp, 0), window(memory.as_slice(), start));
                sp = sp.wrapping_add(1);
            }
            OP_DUP_MSTORE => {
                let offset = peek(stack, sp, inst.aux as usize);
                let start = word_region!(gas, memory, memory_base, offset);
                match memory[start..start + 32].first_chunk_mut::<32>() {
                    Some(bytes) => slot::get_be(&place!(stack, sp, 1), bytes),
                    None => {}
                }
                sp = sp.wrapping_sub(1);
            }
            OP_PUSH_DUP_ADD => {
                let a = peek(stack, sp, inst.aux as usize);
                poke(stack, sp, 0, a.add_u64(inst.imm));
                sp = sp.wrapping_add(1);
            }
            0x00 => leave!(frame, inst.pc_after as usize, sp, gas, Step::Stop),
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
                charge!(gas, exp_cost(exponent.bit_len()));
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
                let a = peek(stack, sp, 1);
                poke(stack, sp, 1, a.clz());
            }
            0x20 => {
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 2));
                charge!(gas, keccak_cost(len as u64));
                let digest = crate::kcache::keccak_cached(&memory[start..start + len]);
                poke(stack, sp, 2, digest);
                sp = sp.wrapping_sub(1);
            }
            0x30 => push!(stack, sp, address_to_word(&frame.address)),
            0x31 => {
                let address = word_to_address(peek(stack, sp, 1));
                let (account, cost, stalled) = reach!(frame, inst.pc_after, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                poke(stack, sp, 1, journal.balance(account));
                if stalled {
                    leave!(frame, inst.pc_after as usize, sp, gas, Step::Resume);
                }
                continue;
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
                charge!(gas, copy_cost(len as u64));
                copy_padded_within(memory, start, len, frame.input_offset, frame.input_len, source_offset);
                sp = sp.wrapping_sub(3);
            }
            0x39 => {
                let source_offset = peek(stack, sp, 2);
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 3));
                charge!(gas, copy_cost(len as u64));
                copy_padded(memory, start, len, code_bytes, source_offset);
                sp = sp.wrapping_sub(3);
            }
            0x3a => push!(stack, sp, env.tx.gas_price),
            0x3b => {
                let address = word_to_address(peek(stack, sp, 1));
                let (account, cost, stalled) = reach!(frame, inst.pc_after, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                let target_code = journal.code(account);
                poke(stack, sp, 1, U256::from_u64(target_code.len() as u64));
                if stalled {
                    leave!(frame, inst.pc_after as usize, sp, gas, Step::Resume);
                }
                continue;
            }
            0x3c => {
                let address = word_to_address(peek(stack, sp, 1));
                let source_offset = peek(stack, sp, 3);
                let (account, cost, stalled) = reach!(frame, inst.pc_after, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 2), peek(stack, sp, 4));
                charge!(gas, copy_cost(len as u64));
                let target_code = journal.code(account);
                copy_padded(memory, start, len, target_code.bytes(), source_offset);
                sp = sp.wrapping_sub(4);
                if stalled {
                    leave!(frame, inst.pc_after as usize, sp, gas, Step::Resume);
                }
                continue;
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
                charge!(gas, copy_cost(len as u64));
                copy_padded(memory, start, len, return_data, source_offset);
                sp = sp.wrapping_sub(3);
            }
            0x3f => {
                let address = word_to_address(peek(stack, sp, 1));
                let (account, cost, stalled) = reach!(frame, inst.pc_after, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                if journal.is_empty(account) {
                    poke(stack, sp, 1, U256::ZERO);
                } else {
                    let code_hash = journal.code_hash(account);
                    poke(stack, sp, 1, U256::from_be_bytes(&code_hash));
                }
                if stalled {
                    leave!(frame, inst.pc_after as usize, sp, gas, Step::Resume);
                }
                continue;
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
                continue;
            }
            0x41 => {
                journal.note_env(ENV_COINBASE);
                push!(stack, sp, address_to_word(&env.block.coinbase));
                continue;
            }
            0x42 => {
                journal.note_env(ENV_TIMESTAMP);
                push_low!(stack, sp, env.block.timestamp);
                continue;
            }
            0x43 => {
                journal.note_env(ENV_NUMBER);
                push_low!(stack, sp, env.block.number);
                continue;
            }
            0x44 => {
                journal.note_env(ENV_PREVRANDAO);
                push!(stack, sp, U256::from_be_bytes(&env.block.prevrandao));
                continue;
            }
            0x45 => {
                journal.note_env(ENV_GAS_LIMIT);
                push_low!(stack, sp, env.block.gas_limit);
                continue;
            }
            0x46 => push_low!(stack, sp, env.chain_id),
            0x47 => {
                push!(stack, sp, journal.balance(frame.account));
                continue;
            }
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
                continue;
            }
            0x4b => {
                journal.note_env(ENV_TIMESTAMP);
                poke_low(stack, sp, 0, env.block.slot_number);
                sp = sp.wrapping_add(1);
                continue;
            }
            0xe6..=0xe8 => match shuffle(inst.op, inst.aux, stack, sp) {
                Ok(height) => sp = height,
                Err(reason) => return Step::Halt(reason),
            },
            0xc0..=0xcc => {
                (frame.pc, frame.sp, frame.gas) = (inst.pc_after as usize, sp, gas);
                let scene = Scene { frame, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop };
                if let Some(step) = act::<D, P, N, false>(inst.op, scene) {
                    return step;
                }
                (sp, gas) = (frame.sp, frame.gas);
                continue;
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
                            ahead!(frame, inst.pc_after, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop);
                            stalled = true;
                        }
                        journal.fetch_slot(frame.account, key)
                    }
                };
                let (value, cold) = journal.sload_at(frame.account, slot);
                charge!(gas, if cold { COLD_SLOAD } else { WARM_ACCESS });
                poke(stack, sp, 1, value);
                if stalled {
                    leave!(frame, inst.pc_after as usize, sp, gas, Step::Resume);
                }
                continue;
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
                            ahead!(frame, inst.pc_after, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop);
                            stalled = true;
                        }
                        journal.fetch_slot(frame.account, key)
                    }
                };
                let state = journal.sstore_at(frame.account, slot, value);
                charge!(gas, sstore_cost(&state, value));
                frame.refund += sstore_refund(&state, value);
                sp = sp.wrapping_sub(2);
                if stalled {
                    leave!(frame, inst.pc_after as usize, sp, gas, Step::Resume);
                }
                continue;
            }
            0x56 => {
                let target = peek(stack, sp, 1);
                sp = sp.wrapping_sub(1);
                if !target.fits_u64() {
                    return Step::Halt(HaltReason::InvalidJump);
                }
                let destination = target.low_u64() as usize;
                match blocks.rank_and_block(destination) {
                    Some((rank, landed)) => {
                        if (landed & JUMPDEST_FLAG) == 0 {
                            return Step::Halt(HaltReason::InvalidJump);
                        }
                        enter_block!(gas, sp, landed);
                        ip = block_ips[rank as usize] as usize;
                    }
                    None => return Step::Halt(HaltReason::InvalidJump),
                }
            }
            0x57 => {
                let target = peek(stack, sp, 1);
                let condition = !slot::is_zero(&place!(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                if !condition {
                    enter_block!(gas, sp, insts[ip].imm);
                    ip = ip.wrapping_add(1);
                } else {
                    if !target.fits_u64() {
                        return Step::Halt(HaltReason::InvalidJump);
                    }
                    let destination = target.low_u64() as usize;
                    match blocks.rank_and_block(destination) {
                        Some((rank, landed)) => {
                            if (landed & JUMPDEST_FLAG) == 0 {
                                return Step::Halt(HaltReason::InvalidJump);
                            }
                            enter_block!(gas, sp, landed);
                            ip = block_ips[rank as usize] as usize;
                        }
                        None => return Step::Halt(HaltReason::InvalidJump),
                    }
                }
            }
            0x59 => push_low!(stack, sp, (memory.len() - memory_base) as u64),
            0x5a => {
                push_low!(stack, sp, gas);
            }
            0x5c => {
                let key = peek(stack, sp, 1);
                poke(stack, sp, 1, journal.tload(&frame.address, key));
                continue;
            }
            0x5d => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let key = peek(stack, sp, 1);
                let value = peek(stack, sp, 2);
                journal.tstore(&frame.address, key, value);
                sp = sp.wrapping_sub(2);
                continue;
            }
            0x5e => {
                let dest = peek(stack, sp, 1);
                let source = peek(stack, sp, 2);
                let len = peek(stack, sp, 3);
                let farthest = if dest.gt(source) { dest } else { source };
                let _ = region!(gas, memory, memory_base, farthest, len);
                if !len.is_zero() {
                    let count = len.low_u64() as usize;
                    charge!(gas, copy_cost(count as u64));
                    let from = memory_base + (source.low_u64() as usize);
                    let to = memory_base + (dest.low_u64() as usize);
                    memory.as_mut_slice().copy_within(from..from + count, to);
                }
                sp = sp.wrapping_sub(3);
            }
            0x80..=0x8f => {
                let depth = (inst.op - 0x7f) as usize;
                place!(stack, sp, 0) = place!(stack, sp, depth);
                sp = sp.wrapping_add(1);
            }
            0x90..=0x9f => {
                let depth = (inst.op - 0x8e) as usize;
                let upper = place!(stack, sp, 1);
                let lower = place!(stack, sp, depth);
                place!(stack, sp, 1) = lower;
                place!(stack, sp, depth) = upper;
            }
            0xa0..=0xa4 => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let topic_count = (inst.op - 0xa0) as usize;
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 2));
                charge!(gas, log_cost(len as u64));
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
                continue;
            }
            0xf0 | 0xf5 => {
                if frame.is_static {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let value = peek(stack, sp, 1);
                let offset = peek(stack, sp, 2);
                let size = peek(stack, sp, 3);
                let salt = if inst.op == 0xf5 { Some(peek(stack, sp, 4)) } else { None };
                sp = sp.wrapping_sub(if inst.op == 0xf5 { 4 } else { 3 });
                if !size.fits_u64() || size.low_u64() > (spec.max_initcode_size as u64) {
                    return Step::Halt(HaltReason::InitcodeSizeLimit);
                }
                let (start, len) = region!(gas, memory, memory_base, offset, size);
                charge!(gas, create_cost(len as u64, spec.eip3860_initcode, inst.op == 0xf5));
                let gas_limit = call_cap(gas);
                gas -= gas_limit;
                leave!(
                    frame,
                    inst.pc_after as usize,
                    sp,
                    gas,
                    Step::Create(CreateRequest { gas_limit, value, initcode_offset: start, initcode_len: len, salt })
                );
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let requested = peek(stack, sp, 1);
                let target = word_to_address(peek(stack, sp, 2));
                let has_value = inst.op == 0xf1 || inst.op == 0xf2;
                let value = if has_value { peek(stack, sp, 3) } else { U256::ZERO };
                let top = if has_value { sp.wrapping_sub(3) } else { sp.wrapping_sub(2) };
                let input_offset = peek(stack, top, 1);
                let input_size = peek(stack, top, 2);
                let output_offset = peek(stack, top, 3);
                let output_size = peek(stack, top, 4);
                sp = top.wrapping_sub(4);
                if inst.op == 0xf1 && frame.is_static && !value.is_zero() {
                    return Step::Halt(HaltReason::WriteProtection);
                }
                let (input_start, input_len) = region!(gas, memory, memory_base, input_offset, input_size);
                let (output_start, output_len) = region!(gas, memory, memory_base, output_offset, output_size);
                let entry = top.wrapping_add(if has_value { 3 } else { 2 });
                let (account, mut cost, _) = reach!(frame, inst.pc_after, entry, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &target, 0);
                let mut code_address = target;
                if spec.eip7702_delegation {
                    let target_code = journal.code(account);
                    match target_code.delegation_target() {
                        Some(delegate) => {
                            let (_, delegate_cost, _) = reach!(frame, inst.pc_after, entry, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &delegate, cost - WARM_ACCESS);
                            cost += delegate_cost;
                            code_address = delegate;
                        }
                        None => {}
                    }
                }
                if !value.is_zero() {
                    cost += CALL_VALUE;
                    if inst.op == 0xf1 && journal.is_empty(account) {
                        cost += NEW_ACCOUNT;
                    }
                }
                charge!(gas, cost);
                let (debit, gas_limit) = call_gas(gas, requested.as_u64_saturating(), !value.is_zero());
                gas -= debit;
                let kind = if inst.op == 0xf1 {
                    CallKind::Call
                } else if inst.op == 0xf2 {
                    CallKind::CallCode
                } else if inst.op == 0xf4 {
                    CallKind::DelegateCall
                } else {
                    CallKind::StaticCall
                };
                leave!(
                    frame,
                    inst.pc_after as usize,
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
                    founds: false,
                    })
                );
            }
            0xf3 => {
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                leave!(frame, inst.pc_after as usize, sp, gas, Step::Return { offset: start, len });
            }
            0xfd => {
                let (start, len) = region!(gas, memory, memory_base, peek(stack, sp, 1), peek(stack, sp, 2));
                sp = sp.wrapping_sub(2);
                leave!(frame, inst.pc_after as usize, sp, gas, Step::Revert { offset: start, len });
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
                leave!(frame, inst.pc_after as usize, sp, gas, Step::Stop);
            }
            _ => {
                return Step::Halt(HaltReason::InvalidOpcode);
            }
        }
    }
}
