use std::rc::Rc;
use u256::U256;

use crate::amsterdam::{is_outer, moves_of, takes_operand};
use crate::gas::{memory_cost, word_count, Meter, Reserve, CALL_VALUE, COLD_ACCOUNT, COLD_ACCOUNT_ACCESS, NEW_ACCOUNT_STATE, SSTORE_SENTRY, WARM_ACCESS};
use crate::host::{CreateRequest, Frame, Step, CALL_DEPTH_LIMIT, STACK_LIMIT, STACK_ROOM};
use crate::interpreter::Around;
use crate::journal::Journal;
use crate::machine::{birthplace, piece};
use crate::opcode::OpInfo;
use crate::precompile::{NativeSet, PrecompileSet};
use crate::types::{word_to_address, Database, Env, ExitStatus, HaltReason, Spec};
use crate::walk::{walk, Ended};
use crate::watch::{Entered, Fault, FrameKind, Left, Metering, Sight, Stepped, Watch};
use step::stack::peek;

const WIDEST_MEMORY: u64 = 0x1f_ffff_ffe0;
const SELFDESTRUCT: u64 = 5000;
const LOG_BYTE: u64 = 8;

enum Turn {
    On(usize, usize, u64),
    Leave(usize, u64),
    Halt(HaltReason),
}

fn span(offset: U256, len: U256) -> Option<u64> {
    if !len.fits_u64() {
        return None;
    }
    if len.is_zero() {
        return Some(0);
    }
    if !offset.fits_u64() {
        return None;
    }
    offset.low_u64().checked_add(len.low_u64())
}

fn wider(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    let (left, right) = (left?, right?);
    Some(if left > right { left } else { right })
}

fn memory_needed(op: u8, stack: &[U256; STACK_LIMIT], sp: usize) -> Option<u64> {
    let at = |place: usize| peek(stack, sp, place);
    let end = match op {
        0x20 | 0xa0..=0xa4 | 0xf3 | 0xfd => span(at(1), at(2)),
        0x37 | 0x39 | 0x3e => span(at(1), at(3)),
        0x3c => span(at(2), at(4)),
        0x51 | 0x52 => span(at(1), U256::from_u64(32)),
        0x53 => span(at(1), U256::ONE),
        0x5e => wider(span(at(1), at(3)), span(at(2), at(3))),
        0xf0 | 0xf5 => span(at(2), at(3)),
        0xf1 | 0xf2 => wider(span(at(4), at(5)), span(at(6), at(7))),
        0xf4 | 0xfa => wider(span(at(3), at(4)), span(at(5), at(6))),
        _ => Some(0),
    }?;
    if end > u64::MAX - 31 { None } else { Some(end) }
}

struct Accused<'a> {
    op: u8,
    info: OpInfo,
    reason: HaltReason,
    stack: &'a [U256; STACK_LIMIT],
    sp: usize,
    gas: u64,
    memory: usize,
    is_static: bool,
}

fn constant(op: u8, info: OpInfo) -> u64 {
    match op {
        0x31 | 0x3b | 0x3c | 0x3f | 0xf1 | 0xf2 | 0xf4 | 0xfa => WARM_ACCESS,
        0xa0..=0xa4 => 0,
        0xff => SELFDESTRUCT,
        _ => info.gas as u64,
    }
}

fn plainly(reason: HaltReason) -> Fault {
    match reason {
        HaltReason::OutOfGas => Fault::OutOfGas,
        HaltReason::InvalidJump => Fault::InvalidJump,
        HaltReason::WriteProtection => Fault::WriteProtection,
        HaltReason::ReturnDataOutOfBounds => Fault::ReturnDataOutOfBounds,
        reason => Fault::Halt(reason),
    }
}

fn blame(spec: &Spec, accused: &Accused) -> Fault {
    let Accused { op, info, reason, stack, sp, gas, memory, is_static } = *accused;
    if gas < constant(op, info) {
        return Fault::OutOfGas;
    }
    let Some(end) = memory_needed(op, stack, sp) else {
        return Fault::GasOverflow;
    };
    let wide = end > WIDEST_MEMORY;
    let growth = memory_cost(word_count(end)).saturating_sub(memory_cost(memory as u64 / 32));
    let short = |cost: u128| cost.saturating_add(growth) > gas as u128;
    match op {
        0x55 if is_static => Fault::Metering(Metering::WriteProtection),
        0x55 if gas <= SSTORE_SENTRY => Fault::Metering(Metering::Sentry),
        0xf0 | 0xf5 | 0xff if is_static => Fault::Metering(Metering::WriteProtection),
        0xf1 if reason == HaltReason::WriteProtection => Fault::Metering(Metering::WriteProtection),
        _ if wide => Fault::Metering(Metering::Overflow),
        0xf0 | 0xf5 if reason == HaltReason::InitcodeSizeLimit => {
            Fault::Metering(Metering::InitcodeSize { size: peek(stack, sp, 3).low_u64(), limit: spec.max_initcode_size as u64 })
        }
        0xf1 | 0xf2 | 0xf4 | 0xfa => {
            let mut ahead = (COLD_ACCOUNT_ACCESS - WARM_ACCESS) as u128;
            if op == 0xf1 {
                let transfer = if peek(stack, sp, 3).is_zero() { 0 } else { CALL_VALUE };
                ahead = ahead.saturating_add(growth).saturating_add(transfer as u128);
            }
            if spec.eip7702_delegation || (gas as u128) < ahead.saturating_add(WARM_ACCESS as u128) { Fault::Metering(Metering::OutOfGas) } else { Fault::OutOfGas }
        }
        0xff if gas < SELFDESTRUCT + if spec.amsterdam { COLD_ACCOUNT } else { COLD_ACCOUNT_ACCESS } => Fault::Metering(Metering::OutOfGas),
        0xa0..=0xa4 if short(info.gas as u128 + (LOG_BYTE as u128) * peek(stack, sp, 2).low_u64() as u128) => Fault::OutOfGas,
        0x3e if short(info.gas as u128 + 3 * word_count(peek(stack, sp, 3).low_u64()) as u128) => Fault::OutOfGas,
        _ => plainly(reason),
    }
}

fn refused(op: u8, info: OpInfo, sp: usize) -> Option<(HaltReason, Fault)> {
    if !info.valid {
        return Some((HaltReason::InvalidOpcode, Fault::Undefined { op, operand: None }));
    }
    let (pops, pushes) = (info.pops as usize, info.pushes as usize);
    if sp < pops {
        return Some((HaltReason::StackUnderflow, Fault::StackUnderflow { held: sp, needed: pops }));
    }
    let limit = STACK_LIMIT + pops - pushes;
    if sp > limit {
        return Some((HaltReason::StackOverflow, Fault::StackOverflow { held: sp, limit }));
    }
    None
}

fn misplaced(op: u8, operand: u8, reason: HaltReason, sp: usize) -> Fault {
    if reason != HaltReason::StackUnderflow {
        return Fault::Undefined { op, operand: Some(operand) };
    }
    if sp >= STACK_LIMIT {
        return Fault::StackUnderflow { held: sp, needed: STACK_LIMIT };
    }
    let mut needed = sp + 1;
    while needed < STACK_LIMIT && moves_of(op, operand, needed).is_err() {
        needed += 1;
    }
    Fault::StackUnderflow { held: sp, needed }
}

fn founds<D: Database>(journal: &mut Journal<D>, frame: &Frame, request: &CreateRequest, memory: &[u8]) -> Option<bool> {
    if frame.depth >= CALL_DEPTH_LIMIT || frame.account >= journal.account_count() || !journal.covers(frame.account, request.value) {
        return Some(false);
    }
    let nonce = journal.nonce(frame.account);
    if nonce == u64::MAX {
        return Some(false);
    }
    let initcode = piece(memory, request.initcode_offset, request.initcode_len)?;
    let address = birthplace(&frame.address, nonce, request.salt, initcode);
    let account = journal.seat(&address)?;
    Some(journal.is_empty(account))
}

pub fn spent(before: &Meter, after: &Meter, handed: u64) -> (u64, i64) {
    let spilled = after.reserve.spilled as i128 - before.reserve.spilled as i128;
    let state = (before.reserve.left as i128 - after.reserve.left as i128 + spilled)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let execution = before.gas as i128 - after.gas as i128 - spilled - handed as i128;
    let execution = if execution <= 0 {
        0
    } else if execution > u64::MAX as i128 {
        u64::MAX
    } else {
        execution as u64
    };
    (execution, state)
}

pub fn run_traced<D: Database, P: PrecompileSet, N: NativeSet, W: Watch>(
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
    parents: &[Frame],
    watch: &mut W,
) -> Option<(Step, Option<Fault>)> {
    let code_handle = Rc::clone(&frame.code);
    let (code, blocks) = code_handle.script(table, spec.fork)?;
    let source = code_handle.padded();
    let stack = room[1..].first_chunk_mut::<STACK_LIMIT>()?;
    let base = frame.memory_base;
    if memory.len() < base
        || (memory.len() - base) % 32 != 0
        || blocks.span() > code.len() - 33
        || frame.input_offset > base
        || frame.input_len > base - frame.input_offset
        || frame.account >= journal.account_count()
    {
        return None;
    }
    let depth = frame.depth.checked_add(1)?;
    let (address, account, is_static) = (frame.address, frame.account, frame.is_static);
    let mut earlier: i64 = 0;
    for parent in parents {
        earlier = earlier.saturating_add(parent.refund);
    }
    let (mut pc, mut sp, mut gas) = (frame.pc, frame.sp, frame.gas);
    if code_handle.len() == 0 {
        frame.pc = 1;
        return Some((Step::Stop, None));
    }
    let mut around = Around::<D, P, N> {
        frame, code: &code_handle, return_data, journal, env, spec, table, precompiles, natives, way: Step::Stop,
    };
    loop {
        let inside = pc < code_handle.len();
        let op = if inside { *source.get(pc)? } else { 0 };
        let info = table[op as usize];
        let operand = if inside { *source.get(pc.checked_add(1)?)? } else { 0 };
        let before = Meter { gas, reserve: around.frame.reserve };
        let held = memory.len().checked_sub(base)?;
        let stack_slice = stack.get(..sp)?;
        let memory_slice = memory.get(base..)?;
        let sight = Sight {
            pops: info.pops as usize,
            pc,
            op,
            gas,
            state_gas: before.reserve.left,
            depth,
            refund: earlier.saturating_add(around.frame.refund),
            address: &address,
            account,
            stack: stack_slice,
            memory: memory_slice,
            return_data,
            code: code_handle.bytes(),
        };
        if !watch.step(around.journal, &sight) || around.frame.account >= around.journal.account_count() {
            return None;
        }
        let mut fault = None;
        let &code_byte = code.get(pc)?;
        let outer = spec.amsterdam && is_outer(code_byte);
        let fixed = if outer { 0 } else { info.gas as u64 };
        let height = sp;
        let doomed = if op == 0xff && sp > 0 && account < around.journal.account_count() {
            Some((peek(stack, sp, 1), around.journal.balance(account)))
        } else {
            None
        };
        let turn = if let Some((reason, refusal)) = refused(op, info, sp) {
            fault = Some(refusal);
            Turn::Halt(reason)
        } else if gas < fixed {
            Turn::Halt(HaltReason::OutOfGas)
        } else {
            let ended = walk(
                &mut around, code, blocks, spec.eip7939_clz, spec.amsterdam, true, false, true, stack, memory, base, sp, pc, gas - fixed,
            );
            match ended {
                Ended::Open(height, _, left) if code_byte == 0x5b => {
                    Turn::On(height, pc.checked_add(1)?, left)
                }
                Ended::Once(height, next, left) if takes_operand(op) => {
                    Turn::On(height, next.checked_add(1)?, left)
                }
                Ended::Once(height, next, left) | Ended::Open(height, next, left) => Turn::On(height, next, left),
                Ended::Stop(height, _, left) | Ended::Leave(height, _, left) => Turn::Leave(height, left),
                Ended::Halt(reason) => {
                    if takes_operand(op) {
                        fault = Some(misplaced(op, operand, reason, sp));
                    }
                    Turn::Halt(reason)
                }
                Ended::Astray => return None,
            }
        };
        match turn {
            Turn::On(height, next, left) => {
                let after = Meter { gas: left, reserve: around.frame.reserve };
                let (cost, state_cost) = spent(&before, &after, 0);
                watch.stepped(around.journal, &Stepped { cost, state_cost, fault: None });
                if around.frame.account >= around.journal.account_count() {
                    return None;
                }
                (sp, pc, gas) = (height, next, left);
            }
            Turn::Leave(height, left) => {
                let way = if op == 0 { Step::Stop } else { std::mem::replace(&mut around.way, Step::Stop) };
                let frame = &mut *around.frame;
                (frame.pc, frame.sp, frame.gas) = (pc.checked_add(1)?, height, left);
                if let Step::Astray = way {
                    return None;
                }
                if let Step::Halt(reason) = way {
                    let accused = Accused { op, info, reason, stack, sp, gas, memory: held, is_static };
                    let fault = blame(spec, &accused);
                    watch.stepped(around.journal, &Stepped { cost: 0, state_cost: 0, fault: Some(fault) });
                    return Some((way, Some(fault)));
                }
                let mut handed = 0;
                let mut pending = 0;
                if let Step::Create(request) = &way {
                    handed = request.gas_limit;
                    if spec.amsterdam {
                        if founds(around.journal, frame, request, memory)? {
                            if frame.meter().charge_state(NEW_ACCOUNT_STATE).is_none() {
                                watch.stepped(around.journal, &Stepped { cost: 0, state_cost: 0, fault: Some(Fault::OutOfGas) });
                                return Some((way, Some(Fault::OutOfGas)));
                            }
                            pending = NEW_ACCOUNT_STATE as i64;
                        }
                    }
                }
                let (cost, state_cost) = spent(&before, &frame.meter(), handed);
                watch.stepped(around.journal, &Stepped { cost, state_cost: state_cost.saturating_add(pending), fault: None });
                if let Some((heir, value)) = doomed {
                    let entered = Entered {
                        kind: FrameKind::SelfDestruct,
                        depth,
                        from: address,
                        to: word_to_address(heir),
                        input: &[],
                        value,
                        gas: 0,
                        state_gas: 0,
                        native: false,
                        logs: around.journal.logs().len(),
                    };
                    watch.enter(around.journal, &entered);
                    let left = Left { depth, output: &[], gas: 0, reserve: Reserve::of(0), status: ExitStatus::Success, fault: None, may_end_itself: false };
                    watch.leave(around.journal, &left);
                }
                return Some((way, None));
            }
            Turn::Halt(reason) => {
                let fault = match fault {
                    Some(fault) => fault,
                    None => blame(spec, &Accused { op, info, reason, stack, sp: height, gas, memory: held, is_static }),
                };
                watch.stepped(around.journal, &Stepped { cost: 0, state_cost: 0, fault: Some(fault) });
                return Some((Step::Halt(reason), Some(fault)));
            }
        }
    }
}
