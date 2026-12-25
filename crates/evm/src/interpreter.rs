use std::rc::Rc;
use std::sync::atomic::AtomicU64;
use u256::{slot, U256};

use crate::amsterdam::{act, is_outer, shuffle, Scene, OPERAND};
use crate::answering::{give, note};
use crate::branch::observe;
use crate::desk::Desk;
use crate::flight::{Flight, Script, Touch};
use crate::gas::{
    CALL_VALUE, COLD_ACCOUNT_ACCESS, NEW_ACCOUNT, WARM_ACCESS, call_cap,
    call_gas, copy_cost, create_cost,
};
use crate::host::{
    access_account, access_held, copy_padded, CallKind, CallRequest, CreateRequest, Frame, Step, STACK_LIMIT, STACK_ROOM,
};
use crate::journal::{Journal, ENV_NUMBER, ENV_TIMESTAMP};
use crate::kcache::keccak_cached;
use crate::looking::{look, Digest};
use crate::opcode::OpInfo;
use crate::precompile::{NativeSet, PrecompileSet};
use crate::engine::run_program;
use crate::runahead::{run_ahead, Backdrop, Rules, Stall};
use step::memory::memory_region;
use step::stack::{peek, poke, poke_low};

use crate::storing::{keep, load, recall, store, Ahead};
use crate::types::{word_to_address, Address, Database, Env, HaltReason, Spec, Bytecode};
use crate::walk::{walk, Ended, Outside, Reached};

#[cfg(not(eager))]
const WARM_CALLS: u32 = 32;
#[cfg(eager)]
const WARM_CALLS: u32 = 1;

macro_rules! charge {
    ($gas:ident, $amount:expr) => {{
        let amount: u64 = $amount;
        if $gas < amount {
            return (Reached::Halt(HaltReason::OutOfGas), 0, 0);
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
                return (Reached::Halt(HaltReason::OutOfGas), 0, 0);
            }
        }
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

#[cfg(all(test, not(feature = "rattle")))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Choice {
    Natural,
    Plain,
    Engine,
}

#[cfg(all(test, not(feature = "rattle")))]
thread_local! {
    pub(crate) static CHOICE: std::cell::Cell<Choice> = const { std::cell::Cell::new(Choice::Natural) };
}

fn warm(code: &Bytecode) -> bool {
    #[cfg(all(test, not(feature = "rattle")))]
    if CHOICE.get() == Choice::Engine {
        return true;
    }
    code.touch() >= WARM_CALLS
}

pub fn run<D: Database, P: PrecompileSet, N: NativeSet, const LEARN: bool>(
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
) -> Step {
    #[cfg(all(test, not(feature = "rattle")))]
    if CHOICE.get() == Choice::Plain {
        return run_inner::<D, P, N, LEARN, false>(frame, room, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop);
    }
    run_inner::<D, P, N, LEARN, true>(frame, room, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop)
}

struct Memo;

impl Digest for Memo {
    #[inline(always)]
    fn digest(input: &[u8]) -> U256 {
        keccak_cached(input)
    }
}

struct Behind<'a, 'b, P, N> {
    frame: &'a Frame,
    pc: usize,
    return_data: &'a [u8],
    env: &'a Env,
    spec: &'a Spec,
    table: &'a [OpInfo; 256],
    precompiles: &'a P,
    natives: &'a N,
    backdrop: &'a mut Backdrop<'b>,
}

impl<'a, 'b, D: Database, P: PrecompileSet, N: NativeSet> Ahead<D> for Behind<'a, 'b, P, N> {
    #[inline(always)]
    fn ahead(&mut self, journal: &mut Journal<D>, stack: &[U256; STACK_LIMIT], sp: usize, memory: &[u8], gas: u64) {
        let Behind { frame, pc, return_data, env, spec, table, precompiles, natives, .. } = *self;
        run_ahead(
            Stall { frame, pc: pc.wrapping_sub(1), sp, gas, stack, memory, return_data },
            journal,
            Rules { env, spec, table, precompiles, natives },
            self.backdrop,
        );
    }
}

pub(crate) struct Around<'a, 'b, D, P, N, const LEARN: bool> {
    pub(crate) frame: &'a mut Frame,
    pub(crate) code: &'a Bytecode,
    pub(crate) return_data: &'a [u8],
    pub(crate) journal: &'a mut Journal<D>,
    pub(crate) env: &'a Env,
    pub(crate) spec: &'a Spec,
    pub(crate) table: &'a [OpInfo; 256],
    pub(crate) precompiles: &'a P,
    pub(crate) natives: &'a N,
    pub(crate) backdrop: &'a mut Backdrop<'b>,
    pub(crate) way: Step,
}

impl<'a, 'b, D: Database, P: PrecompileSet, N: NativeSet, const LEARN: bool> Outside for Around<'a, 'b, D, P, N, LEARN> {
    #[inline(always)]
    fn learn(&self, pc: usize, taken: bool) {
        observe(self.code.identity(), pc, taken);
    }

    #[inline(always)]
    fn reach(
        &mut self,
        op: u8,
        stack: &mut [U256; STACK_LIMIT],
        mut sp: usize,
        pc: usize,
        memory: &mut Vec<u8>,
        mut gas: u64,
    ) -> (Reached, usize, u64) {
        let Around { return_data, code, env, spec, table, precompiles, natives, .. } = *self;
        let frame = &mut *self.frame;
        let journal = &mut *self.journal;
        let backdrop = &mut *self.backdrop;
        let base = frame.memory_base;
        macro_rules! look {
            ($op:expr) => {
                return look::<Memo, D>($op, stack, sp, memory, base, gas, frame, code, return_data, journal, env)
            };
        }
        macro_rules! behind {
            () => {
                Behind { frame, pc, return_data, env, spec, table, precompiles, natives, backdrop }
            };
        }
        match op {
            0x20 => look!(0x20),
            0x30 => look!(0x30),
            0x32 => look!(0x32),
            0x33 => look!(0x33),
            0x34 => look!(0x34),
            0x35 => look!(0x35),
            0x36 => look!(0x36),
            0x37 => look!(0x37),
            0x38 => look!(0x38),
            0x39 => look!(0x39),
            0x3a => look!(0x3a),
            0x3d => look!(0x3d),
            0x3e => look!(0x3e),
            0x41 => look!(0x41),
            0x42 => look!(0x42),
            0x43 => look!(0x43),
            0x44 => look!(0x44),
            0x45 => look!(0x45),
            0x46 => look!(0x46),
            0x48 => look!(0x48),
            0x49 => look!(0x49),
            0x4a => look!(0x4a),
            0x31 => {
                let address = word_to_address(peek(stack, sp, 1));
                let (account, cost, stalled) = reach!(frame, pc, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                poke(stack, sp, 1, journal.balance(account));
                if stalled {
                    return (Reached::Pause, sp, gas);
                }
            }
            0x3b => {
                let address = word_to_address(peek(stack, sp, 1));
                let (account, cost, stalled) = reach!(frame, pc, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                let target_code = journal.code(account);
                poke(stack, sp, 1, U256::from_u64(target_code.len() as u64));
                if stalled {
                    return (Reached::Pause, sp, gas);
                }
            }
            0x3c => {
                let address = word_to_address(peek(stack, sp, 1));
                let source_offset = peek(stack, sp, 3);
                let (account, cost, stalled) = reach!(frame, pc, sp, gas, stack, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, &address, 0);
                charge!(gas, cost);
                let (start, len) = region!(gas, memory, base, peek(stack, sp, 2), peek(stack, sp, 4));
                charge!(gas, copy_cost(len as u64));
                let target_code = journal.code(account);
                copy_padded(memory, start, len, target_code.bytes(), source_offset);
                sp = sp.wrapping_sub(4);
                if stalled {
                    return (Reached::Pause, sp, gas);
                }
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
                    return (Reached::Pause, sp, gas);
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
            0x47 => {
                poke(stack, sp, 0, journal.balance(frame.account));
                sp = sp.wrapping_add(1);
            }
            0x54 => {
                let account = frame.account;
                return load::<D, _, LEARN>(stack, sp, memory, gas, journal, account, &mut behind!());
            }
            0x55 => {
                let (account, is_static) = (frame.account, frame.is_static);
                let mut refund = 0;
                let after = store::<D, _, LEARN>(stack, sp, memory, gas, journal, account, is_static, &mut refund, &mut behind!());
                frame.refund += refund;
                return after;
            }
            0x5c => return recall(stack, sp, gas, journal, &frame.address),
            0x5d => return keep(stack, sp, gas, journal, &frame.address, frame.is_static),
            0xa0..=0xa4 => return note(op, stack, sp, memory, base, gas, journal, &frame.address, frame.is_static),
            0xf0 | 0xf5 => {
                if frame.is_static {
                    return (Reached::Halt(HaltReason::WriteProtection), sp, gas);
                }
                let value = peek(stack, sp, 1);
                let offset = peek(stack, sp, 2);
                let size = peek(stack, sp, 3);
                let salt = if op == 0xf5 { Some(peek(stack, sp, 4)) } else { None };
                sp = sp.wrapping_sub(if op == 0xf5 { 4 } else { 3 });
                if !size.fits_u64() || size.low_u64() > (spec.max_initcode_size as u64) {
                    return (Reached::Halt(HaltReason::InitcodeSizeLimit), sp, gas);
                }
                let (start, len) = region!(gas, memory, base, offset, size);
                charge!(gas, create_cost(len as u64, spec.eip3860_initcode, op == 0xf5));
                let gas_limit = call_cap(gas);
                gas -= gas_limit;
                self.way = Step::Create(CreateRequest { gas_limit, value, initcode_offset: start, initcode_len: len, salt });
                return (Reached::Leave, sp, gas);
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
                    return (Reached::Halt(HaltReason::WriteProtection), sp, gas);
                }
                let (input_start, input_len) = region!(gas, memory, base, input_offset, input_size);
                let (output_start, output_len) = region!(gas, memory, base, output_offset, output_size);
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
                let (debit, gas_limit) = call_gas(gas, requested.as_u64_saturating(), !value.is_zero());
                gas -= debit;
                let kind = if op == 0xf1 {
                    CallKind::Call
                } else if op == 0xf2 {
                    CallKind::CallCode
                } else if op == 0xf4 {
                    CallKind::DelegateCall
                } else {
                    CallKind::StaticCall
                };
                self.way = Step::Call(CallRequest {
                    kind,
                    gas_limit,
                    target,
                    code_address,
                    value: slot::whole(value),
                    input_offset: input_start,
                    input_len,
                    return_offset: output_start,
                    return_len: output_len,
                    founds: false,
                });
                return (Reached::Leave, sp, gas);
            }
            0xf3 => return give(0xf3, stack, sp, memory, base, gas, &mut self.way),
            0xfd => return give(0xfd, stack, sp, memory, base, gas, &mut self.way),
            0xff => {
                if frame.is_static {
                    return (Reached::Halt(HaltReason::WriteProtection), sp, gas);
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
                self.way = Step::Stop;
                return (Reached::Leave, sp, gas);
            }
            0x4b if spec.amsterdam => {
                journal.note_env(ENV_TIMESTAMP);
                poke_low(stack, sp, 0, env.block.slot_number);
                sp = sp.wrapping_add(1);
            }
            OPERAND if spec.amsterdam => {}
            0xe6..=0xe8 if spec.amsterdam => match shuffle(op, code.padded()[pc], stack, sp) {
                Ok(height) => sp = height,
                Err(reason) => return (Reached::Halt(reason), sp, gas),
            },
            _ if spec.amsterdam && is_outer(op) => {
                (frame.pc, frame.sp, frame.gas) = (pc, sp, gas);
                let scene = Scene {
                    frame: &mut *frame,
                    stack: &mut *stack,
                    memory: &mut *memory,
                    return_data,
                    journal: &mut *journal,
                    env,
                    spec,
                    table,
                    precompiles,
                    natives,
                    backdrop: &mut *backdrop,
                };
                let step = act::<D, P, N, LEARN>(op, scene);
                (sp, gas) = (frame.sp, frame.gas);
                if let Some(step) = step {
                    self.way = step;
                    return (Reached::Leave, sp, gas);
                }
            }
            _ => return (Reached::Halt(HaltReason::InvalidOpcode), sp, gas),
        }
        (Reached::On, sp, gas)
    }
}

fn run_inner<D: Database, P: PrecompileSet, N: NativeSet, const LEARN: bool, const FAST: bool>(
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
                return run_program(
                    frame,
                    room,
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
            if warm(&code_handle) {
                let (_, prog_blocks, prog) = code_handle.program(table, spec.fork);
                return run_program(
                    frame,
                    room,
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
    let stack = match room[1..].first_chunk_mut::<STACK_LIMIT>() {
        Some(stack) => stack,
        None => return Step::Stop,
    };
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
        source: code_handle.padded(),
        len: code_handle.len(),
        blocks,
        clz: spec.eip7939_clz,
        amsterdam: spec.amsterdam,
    };
    let mut handle: u32 = 0;
    let mut flying: u32 = 0;
    let mut resuming: u32 = 0;
    let mut opening = true;
    let mut around = Around::<D, P, N, LEARN> {
        frame, code: &code_handle, return_data, journal, env, spec, table, precompiles, natives, backdrop, way: Step::Stop,
    };
    loop {
        if N::COMPILES && resuming != 0 {
            handle = natives.ready(&script, resuming);
            flying = resuming;
            resuming = 0;
        }
        if opening && compiled {
            if let Some(rank) = blocks.rank(pc) {
                handle = natives.ready(&script, rank + 1);
                flying = rank + 1;
            }
        }
        if N::COMPILES && handle != 0 {
            let flight = Flight { handle, cell: flying, sp, stack: &mut *stack };
            let mut desk = Desk {
                journal: &mut *around.journal,
                frame: &mut *around.frame,
                memory: &mut *memory,
                return_data,
                env,
                gas,
                out: U256::ZERO,
            };
            handle = 0;
            if let Some(landing) = natives.fly(flight, &mut desk) {
                pc = landing.pc;
                sp = landing.sp;
                gas = landing.gas;
                resuming = landing.next;
                match landing.touch {
                    Touch::Op => opening = false,
                    Touch::Block => opening = true,
                    Touch::Miss => {
                        opening = true;
                        continue;
                    }
                    Touch::BadJump => return Step::Halt(HaltReason::InvalidJump),
                    Touch::Broke => return Step::Halt(HaltReason::OutOfGas),
                }
            }
        }
        let once = N::COMPILES && resuming != 0;
        let ended = walk::<_, LEARN, FAST>(
            &mut around, code, blocks, spec.eip7939_clz, spec.amsterdam, compiled, opening, once, &mut jumps, stack, memory, memory_base, sp, pc, gas,
        );
        let (leaving, height, next, left) = match ended {
            Ended::Once(height, next, left) => {
                (opening, sp, pc, gas) = (false, height, next, left);
                continue;
            }
            Ended::Open(height, next, left) => {
                (opening, sp, pc, gas) = (true, height, next, left);
                continue;
            }
            Ended::Halt(reason) => return Step::Halt(reason),
            Ended::Stop(height, next, left) => (true, height, next, left),
            Ended::Leave(height, next, left) => (true, height, next, left),
            Ended::Pause(height, next, left) => {
                around.way = Step::Resume;
                (true, height, next, left)
            }
            Ended::Warm(height, next, left) => (false, height, next, left),
        };
        let frame = &mut *around.frame;
        frame.pc = next;
        frame.sp = height;
        frame.gas = left;
        if leaving {
            return around.way;
        }
        if let Some(rank) = blocks.rank(next) {
            let (_, prog_blocks, prog) = code_handle.program(table, spec.fork);
            return run_program(
                frame,
                room,
                memory,
                return_data,
                around.journal,
                env,
                spec,
                table,
                precompiles,
                natives,
                around.backdrop,
                prog,
                prog_blocks,
                code_handle.bytes(),
                (prog.block_ips[rank as usize] as usize) - 1,
            );
        }
        opening = true;
        pc = next;
        sp = height;
        gas = left;
    }
}
