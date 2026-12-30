use std::rc::Rc;
use u256::U256;

use crate::amsterdam::{is_outer, moves_of, shuffle};
use crate::control::land;
use crate::gas::{memory_cost, word_count, Meter, Reserve, CALL_VALUE, COLD_ACCOUNT, COLD_ACCOUNT_ACCESS, NEW_ACCOUNT_STATE, SSTORE_SENTRY, WARM_ACCESS};
use crate::host::{CreateRequest, Frame, Step, CALL_DEPTH_LIMIT, STACK_LIMIT, STACK_ROOM};
use crate::interpreter::Around;
use crate::journal::Journal;
use crate::machine::{create2_address, create_address};
use crate::opcode::OpInfo;
use crate::precompile::{NativeSet, PrecompileSet};
use crate::runahead::Backdrop;
use crate::types::{word_to_address, Address, Database, Env, ExitStatus, HaltReason, Spec};
use crate::walk::{Outside, Reached};
use crate::watch::{Entered, Fault, FrameKind, Left, Metering, Sight, Stepped, Watch};
use step::stack::{peek, poke_low};
use step::step;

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
    let address = create_target(&frame.address, nonce, request, memory)?;
    let account = match journal.held_account(&address) {
        Some(account) => account,
        None => {
            if journal.account_count() >= u32::MAX as usize {
                return None;
            }
            journal.fetch_account(&address)
        }
    };
    Some(journal.is_empty(account))
}

pub fn create_target(creator: &Address, nonce: u64, request: &CreateRequest, memory: &[u8]) -> Option<Address> {
    match request.salt {
        Some(salt) => {
            let end = request.initcode_offset.checked_add(request.initcode_len)?;
            let initcode = memory.get(request.initcode_offset..end)?;
            Some(create2_address(creator, salt, &keccak::keccak256(initcode)))
        }
        None => Some(create_address(creator, nonce)),
    }
}

pub(crate) fn spent(before: &Meter, after: &Meter, handed: u64) -> (u64, i64) {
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
    backdrop: &mut Backdrop,
    watch: &mut W,
) -> (Step, Option<Fault>) {
    let code_handle = Rc::clone(&frame.code);
    let Some((code, blocks)) = code_handle.script(table, spec.fork) else {
        return (Step::Astray, None);
    };
    let source = code_handle.padded();
    let Some(stack) = room[1..].first_chunk_mut::<STACK_LIMIT>() else {
        return (Step::Stop, None);
    };
    let base = frame.memory_base;
    if memory.len() < base
        || (memory.len() - base) % 32 != 0
        || frame.input_offset > base
        || frame.input_len > base - frame.input_offset
        || frame.account >= journal.account_count()
    {
        return (Step::Astray, None);
    }
    let Some(depth) = frame.depth.checked_add(1) else {
        return (Step::Astray, None);
    };
    let (address, account, is_static) = (frame.address, frame.account, frame.is_static);
    let mut earlier: i64 = 0;
    for parent in backdrop.parents {
        earlier = earlier.saturating_add(parent.refund);
    }
    let (mut pc, mut sp, mut gas) = (frame.pc, frame.sp, frame.gas);
    if code_handle.len() == 0 {
        frame.pc = 1;
        return (Step::Stop, None);
    }
    let mut around = Around::<D, P, N, true> {
        frame, code: &code_handle, return_data, journal, env, spec, table, precompiles, natives, backdrop, way: Step::Stop,
    };
    loop {
        let inside = pc < code_handle.len();
        let op = if inside {
            let Some(&byte) = source.get(pc) else {
                return (Step::Astray, None);
            };
            byte
        } else {
            0
        };
        let info = table[op as usize];
        let operand = if inside {
            let Some(next) = pc.checked_add(1) else {
                return (Step::Astray, None);
            };
            let Some(&byte) = source.get(next) else {
                return (Step::Astray, None);
            };
            byte
        } else {
            0
        };
        let before = Meter { gas, reserve: around.frame.reserve };
        let Some(held) = memory.len().checked_sub(base) else {
            return (Step::Astray, None);
        };
        let Some(stack_slice) = stack.get(..sp) else {
            return (Step::Astray, None);
        };
        let Some(memory_slice) = memory.get(base..) else {
            return (Step::Astray, None);
        };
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
            return (Step::Astray, None);
        }
        let mut fault = None;
        let code_byte = if inside {
            let Some(&byte) = code.get(pc) else {
                return (Step::Astray, None);
            };
            byte
        } else {
            0
        };
        let outer = spec.amsterdam && inside && is_outer(code_byte);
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
            let left = gas - fixed;
            let Some(next_pc) = pc.checked_add(1) else {
                return (Step::Astray, None);
            };
            match op {
                0x00 => Turn::Leave(sp, left),
                0x56 | 0x57 => {
                    let Some(below) = sp.checked_sub(info.pops as usize) else {
                        return (Step::Astray, None);
                    };
                    if op == 0x57 && peek(stack, sp, 2).is_zero() {
                        Turn::On(below, next_pc, left)
                    } else {
                        match land(blocks, peek(stack, sp, 1)) {
                            Some((target, _)) => Turn::On(below, target, left),
                            None => Turn::Halt(HaltReason::InvalidJump),
                        }
                    }
                }
                0x5a => {
                    let Some(next_sp) = sp.checked_add(1) else {
                        return (Step::Astray, None);
                    };
                    poke_low(stack, sp, 0, left);
                    Turn::On(next_sp, next_pc, left)
                }
                0x5b => Turn::On(sp, next_pc, left),
                0xe6..=0xe8 => {
                    let Some(after_operand) = next_pc.checked_add(1) else {
                        return (Step::Astray, None);
                    };
                    match shuffle(op, operand, stack, sp) {
                        Ok(height) => Turn::On(height, after_operand, left),
                        Err(reason) => {
                            fault = Some(misplaced(op, operand, reason, sp));
                            Turn::Halt(reason)
                        }
                    }
                }
                0x01..=0x0b | 0x10..=0x1e | 0x50..=0x53 | 0x58 | 0x59 | 0x5e..=0x9f => {
                    if memory.len() < base || (memory.len() - base) % 32 != 0 || next_pc.checked_add(32).is_none_or(|end| end > code.len()) {
                        Turn::Halt(HaltReason::OutOfGas)
                    } else {
                        match step(op, code, stack, sp, next_pc, memory, base, left) {
                            Some((height, next, left)) => Turn::On(height, next, left),
                            None => Turn::Halt(HaltReason::OutOfGas),
                        }
                    }
                }
                _ => {
                    let reached = if matches!(code_byte, 0x0c | 0x4b | 0xc0..=0xcc | 0xe6..=0xe8) {
                        around.reach_later(code_byte, stack, sp, next_pc, memory, left)
                    } else {
                        around.reach(code_byte, stack, sp, next_pc, memory, left)
                    };
                    match reached {
                        (Reached::On | Reached::Pause, height, left) => Turn::On(height, next_pc, left),
                        (Reached::Leave, height, left) => Turn::Leave(height, left),
                        (Reached::Halt(reason), _, _) => Turn::Halt(reason),
                    }
                }
            }
        };
        match turn {
            Turn::On(height, next, left) => {
                let after = Meter { gas: left, reserve: around.frame.reserve };
                let (cost, state_cost) = spent(&before, &after, 0);
                watch.stepped(around.journal, &Stepped { cost, state_cost, fault: None });
                if around.frame.account >= around.journal.account_count() {
                    return (Step::Astray, None);
                }
                (sp, pc, gas) = (height, next, left);
            }
            Turn::Leave(height, left) => {
                let way = if op == 0 { Step::Stop } else { std::mem::replace(&mut around.way, Step::Stop) };
                let Some(next_pc) = pc.checked_add(1) else {
                    return (Step::Astray, None);
                };
                let frame = &mut *around.frame;
                (frame.pc, frame.sp, frame.gas) = (next_pc, height, left);
                if let Step::Astray = way {
                    return (way, None);
                }
                if let Step::Halt(reason) = way {
                    let accused = Accused { op, info, reason, stack, sp, gas, memory: held, is_static };
                    let fault = blame(spec, &accused);
                    watch.stepped(around.journal, &Stepped { cost: 0, state_cost: 0, fault: Some(fault) });
                    return (way, Some(fault));
                }
                let mut handed = 0;
                let mut pending = 0;
                if let Step::Create(request) = &way {
                    handed = request.gas_limit;
                    if spec.amsterdam {
                        match founds(around.journal, frame, request, memory) {
                            Some(true) => {
                                if frame.meter().charge_state(NEW_ACCOUNT_STATE).is_none() {
                                    watch.stepped(around.journal, &Stepped { cost: 0, state_cost: 0, fault: Some(Fault::OutOfGas) });
                                    return (way, Some(Fault::OutOfGas));
                                }
                                pending = NEW_ACCOUNT_STATE as i64;
                            }
                            Some(false) => {}
                            None => return (Step::Astray, None),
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
                return (way, None);
            }
            Turn::Halt(reason) => {
                let fault = match fault {
                    Some(fault) => fault,
                    None => blame(spec, &Accused { op, info, reason, stack, sp: height, gas, memory: held, is_static }),
                };
                watch.stepped(around.journal, &Stepped { cost: 0, state_cost: 0, fault: Some(fault) });
                return (Step::Halt(reason), Some(fault));
            }
        }
    }
}
