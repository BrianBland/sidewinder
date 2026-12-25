use u256::{slot, U256};

use crate::gas::{
    amsterdam_sstore, call_gas, copy_cost, create_cost, Meter, ACCOUNT_WRITE, CODE_COPY, COLD_ACCOUNT, COLD_SLOAD,
    CREATE_ACCESS, NEW_ACCOUNT_STATE, SSTORE_SENTRY, VALUE_CALL, WARM_ACCESS,
};
use crate::host::{access_held, copy_padded, CallKind, CallRequest, CreateRequest, Frame, Step, STACK_LIMIT};
use crate::journal::Journal;
use crate::opcode::OpInfo;
use crate::precompile::{NativeSet, PrecompileSet};
use crate::runahead::{run_ahead, Backdrop, Rules, Stall};
use crate::types::{address_to_word, word_to_address, Address, Database, Env, HaltReason, Log, Spec};
use step::memory::memory_region;
use step::stack::{peek, poke, poke_low};

pub const OPERAND: u8 = 0x0c;
pub const FIRST_OUTER: u8 = 0xc0;
const OUTER: [u8; 13] = [0x31, 0x3b, 0x3c, 0x3f, 0x54, 0x55, 0xf0, 0xf5, 0xf1, 0xf2, 0xf4, 0xfa, 0xff];
const LAST_OUTER: u8 = FIRST_OUTER + OUTER.len() as u8 - 1;
const INVALID: u8 = 0xfe;

const LOG_ADDRESS: Address = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
];
const TRANSFER_TOPIC: [u8; 32] = [
    0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa, 0x95, 0x2b, 0xa7, 0xf1,
    0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef,
];

#[inline(always)]
pub fn is_outer(op: u8) -> bool {
    matches!(op, FIRST_OUTER..=LAST_OUTER)
}

#[inline]
pub fn plain_of(op: u8) -> u8 {
    if is_outer(op) { OUTER[(op - FIRST_OUTER) as usize] } else { op }
}

fn outer_of(op: u8) -> Option<u8> {
    OUTER.iter().position(|plain| *plain == op).map(|at| FIRST_OUTER + at as u8)
}

#[inline(always)]
pub fn takes_operand(op: u8) -> bool {
    matches!(op, 0xe6..=0xe8)
}

#[inline]
pub fn single(operand: u8) -> Option<usize> {
    if operand > 90 && operand < 128 { None } else { Some(operand.wrapping_add(145) as usize) }
}

#[inline]
pub fn pair(operand: u8) -> Option<(usize, usize)> {
    if operand > 81 && operand < 128 {
        return None;
    }
    let mixed = operand ^ 143;
    let (high, low) = ((mixed / 16) as usize, (mixed % 16) as usize);
    Some(if high < low { (high + 1, low + 1) } else { (low + 1, 29 - high) })
}

#[inline]
fn lawful(op: u8, operand: u8) -> bool {
    if op == 0xe8 { pair(operand).is_some() } else { single(operand).is_some() }
}

pub fn rendered(padded: &[u8], len: usize, table: &[OpInfo; 256]) -> Vec<u8> {
    let mut out: Vec<u8> = padded.to_vec();
    let mut pc: usize = 0;
    while pc < len {
        let op = padded[pc];
        if !table[op as usize].valid {
            out[pc] = INVALID;
        } else if let Some(outer) = outer_of(op) {
            out[pc] = outer;
        } else if takes_operand(op) {
            if !lawful(op, padded[pc + 1]) {
                out[pc] = INVALID;
            } else if pc + 1 < len {
                pc += 1;
                out[pc] = OPERAND;
            }
        } else if op >= 0x60 && op <= 0x7f {
            pc += (op - 0x5f) as usize;
        }
        pc += 1;
    }
    out
}

pub fn reading_table(table: &[OpInfo; 256]) -> [OpInfo; 256] {
    let mut reading = *table;
    reading[OPERAND as usize] = OpInfo { gas: 0, pops: 0, pushes: 0, valid: true };
    reading
}

pub fn moves_of(op: u8, operand: u8, sp: usize) -> Result<(usize, usize), HaltReason> {
    let moves = if op == 0xe8 { pair(operand) } else { single(operand).map(|depth| (0, depth)) };
    let (upper, lower) = match moves {
        Some(moves) => moves,
        None => return Err(HaltReason::InvalidOpcode),
    };
    if sp < lower + (op != 0xe6) as usize {
        return Err(HaltReason::StackUnderflow);
    }
    if op == 0xe6 && sp >= STACK_LIMIT {
        return Err(HaltReason::StackOverflow);
    }
    Ok((upper, lower))
}

pub fn shuffle(op: u8, operand: u8, stack: &mut [U256; STACK_LIMIT], sp: usize) -> Result<usize, HaltReason> {
    let (upper, lower) = moves_of(op, operand, sp)?;
    if op == 0xe6 {
        let copied = stack[sp - lower];
        slot::put(&mut stack[sp], copied);
        return Ok(sp + 1);
    }
    stack.swap(sp - 1 - upper, sp - 1 - lower);
    Ok(sp)
}

pub fn transfer_log(from: &Address, to: &Address, value: U256) -> Log {
    Log {
        address: LOG_ADDRESS,
        topics: [TRANSFER_TOPIC, address_to_word(from).to_be_bytes(), address_to_word(to).to_be_bytes(), [0u8; 32]],
        topic_count: 3,
        data: value.to_be_bytes().to_vec(),
    }
}

pub fn overflows<D: Database>(journal: &Journal<D>, heir: usize, value: U256) -> bool {
    let held = journal.account(heir).info.balance;
    held.add(value).lt(held)
}

impl Frame {
    #[inline(always)]
    pub fn meter(&self) -> Meter {
        Meter { gas: self.gas, reserve: self.reserve }
    }

    #[inline(always)]
    pub fn put_meter(&mut self, meter: Meter) {
        self.gas = meter.gas;
        self.reserve = meter.reserve;
    }

    #[inline(always)]
    fn pay(&mut self, amount: u64) -> Result<(), Step> {
        if self.gas < amount {
            return Err(Step::Halt(HaltReason::OutOfGas));
        }
        self.gas -= amount;
        Ok(())
    }

    #[inline(always)]
    pub fn pay_state(&mut self, amount: u64) -> Result<(), Step> {
        match self.meter().charge_state(amount) {
            Some(meter) => {
                self.put_meter(meter);
                Ok(())
            }
            None => Err(Step::Halt(HaltReason::OutOfGas)),
        }
    }
}

impl Frame {
    pub fn read_slot<D: Database>(&mut self, journal: &mut Journal<D>, place: usize, key: U256) -> Result<U256, Step> {
        let (value, cold) = journal.sload_at(self.account, place);
        self.pay(if cold { COLD_SLOAD } else { WARM_ACCESS })?;
        journal.note_slot(self.account, key, cold);
        Ok(value)
    }

    pub fn write_slot<D: Database>(&mut self, journal: &mut Journal<D>, place: usize, key: U256, value: U256) -> Result<(), Step> {
        let state = journal.sstore_at(self.account, place, value);
        journal.note_slot(self.account, key, state.cold);
        let toll = amsterdam_sstore(&state, value);
        self.refund += toll.refund;
        if toll.credit != 0 {
            self.put_meter(self.meter().credit_state(toll.credit));
        }
        self.pay(toll.access + toll.write)?;
        self.pay_state(toll.state)
    }
}

pub struct Scene<'a, 'b, D, P, N> {
    pub frame: &'a mut Frame,
    pub stack: &'a mut [U256; STACK_LIMIT],
    pub memory: &'a mut Vec<u8>,
    pub return_data: &'a [u8],
    pub journal: &'a mut Journal<D>,
    pub env: &'a Env,
    pub spec: &'a Spec,
    pub table: &'a [OpInfo; 256],
    pub precompiles: &'a P,
    pub natives: &'a N,
    pub backdrop: &'a mut Backdrop<'b>,
}

impl<'a, 'b, D: Database, P: PrecompileSet, N: NativeSet> Scene<'a, 'b, D, P, N> {
    #[cold]
    fn ahead(&mut self, owed: u64) {
        run_ahead(
            Stall {
                frame: self.frame,
                pc: self.frame.pc.wrapping_sub(1),
                sp: self.frame.sp,
                gas: self.frame.gas.saturating_sub(owed),
                stack: self.stack,
                memory: self.memory.as_slice(),
                return_data: self.return_data,
            },
            self.journal,
            Rules { env: self.env, spec: self.spec, table: self.table, precompiles: self.precompiles, natives: self.natives },
            self.backdrop,
        )
    }

    fn reach(&mut self, address: &Address, owed: u64) -> (usize, u64, bool) {
        let mut stalled = false;
        let account = match self.journal.held_account(address) {
            Some(account) => account,
            None => {
                if self.journal.db.stalls(address, None) {
                    self.ahead(owed);
                    stalled = true;
                }
                self.journal.fetch_account(address)
            }
        };
        let cost = access_held(self.journal, self.precompiles, self.natives, account, address);
        (account, if cost == WARM_ACCESS { WARM_ACCESS } else { COLD_ACCOUNT }, stalled)
    }

    fn reach_slot(&mut self, key: U256) -> (usize, bool) {
        let mut stalled = false;
        let slot = match self.journal.held_slot(self.frame.account, key) {
            Some(slot) => slot,
            None => {
                if self.journal.slot_stalls(self.frame.account, key) {
                    self.ahead(0);
                    stalled = true;
                }
                self.journal.fetch_slot(self.frame.account, key)
            }
        };
        (slot, stalled)
    }

    fn region(&mut self, offset: U256, len: U256) -> Result<(usize, usize), Step> {
        match memory_region(self.memory, self.frame.memory_base, self.frame.gas, offset, len) {
            Some((start, len, left)) => {
                self.frame.gas = left;
                Ok((start, len))
            }
            None => Err(Step::Halt(HaltReason::OutOfGas)),
        }
    }

    fn look(&mut self, extra: u64) -> Result<(usize, bool), Step> {
        let address = word_to_address(peek(self.stack, self.frame.sp, 1));
        let (account, cost, stalled) = self.reach(&address, 0);
        self.frame.pay(cost + extra)?;
        Ok((account, stalled))
    }

    fn act(&mut self, op: u8) -> Result<bool, Step> {
        let sp = self.frame.sp;
        match op {
            0x31 => {
                let (account, stalled) = self.look(0)?;
                self.journal.note_account(account);
                poke(self.stack, sp, 1, self.journal.balance(account));
                Ok(stalled)
            }
            0x3b => {
                let (account, stalled) = self.look(CODE_COPY)?;
                self.journal.note_account(account);
                poke_low(self.stack, sp, 1, self.journal.code(account).len() as u64);
                Ok(stalled)
            }
            0x3c => {
                let (account, stalled) = self.look(CODE_COPY)?;
                let (start, len) = self.region(peek(self.stack, sp, 2), peek(self.stack, sp, 4))?;
                self.frame.pay(copy_cost(len as u64))?;
                self.journal.note_account(account);
                let code = self.journal.code(account);
                copy_padded(self.memory, start, len, code.bytes(), peek(self.stack, sp, 3));
                self.frame.sp = sp - 4;
                Ok(stalled)
            }
            0x3f => {
                let (account, stalled) = self.look(0)?;
                self.journal.note_account(account);
                if self.journal.is_empty(account) {
                    poke_low(self.stack, sp, 1, 0);
                } else {
                    poke(self.stack, sp, 1, U256::from_be_bytes(&self.journal.code_hash(account)));
                }
                Ok(stalled)
            }
            0x54 => {
                let key = peek(self.stack, sp, 1);
                let (place, stalled) = self.reach_slot(key);
                let value = self.frame.read_slot(self.journal, place, key)?;
                poke(self.stack, sp, 1, value);
                Ok(stalled)
            }
            0x55 => self.store(),
            0xf0 | 0xf5 => self.create(op),
            0xf1 | 0xf2 | 0xf4 | 0xfa => self.call(op),
            _ => self.end(),
        }
    }

    fn store(&mut self) -> Result<bool, Step> {
        if self.frame.is_static {
            return Err(Step::Halt(HaltReason::WriteProtection));
        }
        if self.frame.gas <= SSTORE_SENTRY {
            return Err(Step::Halt(HaltReason::OutOfGas));
        }
        let sp = self.frame.sp;
        let (key, value) = (peek(self.stack, sp, 1), peek(self.stack, sp, 2));
        let (place, stalled) = self.reach_slot(key);
        self.frame.write_slot(self.journal, place, key, value)?;
        self.frame.sp = sp - 2;
        Ok(stalled)
    }

    fn create(&mut self, op: u8) -> Result<bool, Step> {
        if self.frame.is_static {
            return Err(Step::Halt(HaltReason::WriteProtection));
        }
        let sp = self.frame.sp;
        let size = peek(self.stack, sp, 3);
        if !size.fits_u64() || size.low_u64() > self.spec.max_initcode_size as u64 {
            return Err(Step::Halt(HaltReason::InitcodeSizeLimit));
        }
        let (start, len) = self.region(peek(self.stack, sp, 2), size)?;
        self.frame.pay(CREATE_ACCESS + create_cost(len as u64, true, op == 0xf5))?;
        let salt = if op == 0xf5 { Some(peek(self.stack, sp, 4)) } else { None };
        self.frame.sp = sp - if op == 0xf5 { 4 } else { 3 };
        let value = peek(self.stack, sp, 1);
        Err(Step::Create(CreateRequest { gas_limit: 0, value, initcode_offset: start, initcode_len: len, salt }))
    }

    fn call(&mut self, op: u8) -> Result<bool, Step> {
        let sp = self.frame.sp;
        let requested = peek(self.stack, sp, 1);
        let target = word_to_address(peek(self.stack, sp, 2));
        let has_value = op == 0xf1 || op == 0xf2;
        let value = if has_value { peek(self.stack, sp, 3) } else { U256::ZERO };
        let top = if has_value { sp - 3 } else { sp - 2 };
        let moves = !value.is_zero();
        if op == 0xf1 && self.frame.is_static && moves {
            return Err(Step::Halt(HaltReason::WriteProtection));
        }
        let (input_offset, input_len) = self.region(peek(self.stack, top, 1), peek(self.stack, top, 2))?;
        let (return_offset, return_len) = self.region(peek(self.stack, top, 3), peek(self.stack, top, 4))?;
        let (account, access, _) = self.reach(&target, 0);
        let mut cost = access + if moves { VALUE_CALL } else { 0 };
        if self.frame.gas < cost {
            return Err(Step::Halt(HaltReason::OutOfGas));
        }
        self.journal.note_account(account);
        let mut code_address = target;
        if let Some(delegate) = self.journal.code(account).delegation_target() {
            let (place, access, _) = self.reach(&delegate, cost - WARM_ACCESS);
            cost += access;
            if self.frame.gas < cost {
                return Err(Step::Halt(HaltReason::OutOfGas));
            }
            self.journal.note_account(place);
            code_address = delegate;
        }
        self.frame.pay(cost)?;
        let founds = op == 0xf1 && moves && self.journal.is_empty(account);
        if founds {
            self.frame.pay_state(NEW_ACCOUNT_STATE)?;
        }
        let (debit, gas_limit) = call_gas(self.frame.gas, requested.as_u64_saturating(), moves);
        self.frame.gas -= debit;
        self.frame.sp = top - 4;
        let kind = match op {
            0xf1 => CallKind::Call,
            0xf2 => CallKind::CallCode,
            0xf4 => CallKind::DelegateCall,
            _ => CallKind::StaticCall,
        };
        Err(Step::Call(CallRequest {
            kind,
            gas_limit,
            target,
            code_address,
            value: slot::whole(value),
            input_offset,
            input_len,
            return_offset,
            return_len,
            founds,
        }))
    }

    fn end(&mut self) -> Result<bool, Step> {
        if self.frame.is_static {
            return Err(Step::Halt(HaltReason::WriteProtection));
        }
        let sp = self.frame.sp;
        let heir = word_to_address(peek(self.stack, sp, 1));
        let (account, access, _) = self.reach(&heir, 0);
        self.frame.pay(5000 + if access == COLD_ACCOUNT { COLD_ACCOUNT } else { 0 })?;
        self.journal.note_account(account);
        let own = self.frame.account;
        let balance = self.journal.balance(own);
        if !balance.is_zero() && self.journal.is_empty(account) {
            self.frame.pay(ACCOUNT_WRITE)?;
            self.frame.pay_state(NEW_ACCOUNT_STATE)?;
        }
        if account != own && !balance.is_zero() {
            if overflows(self.journal, account, balance) {
                return Err(Step::Astray);
            }
            self.journal.log(transfer_log(&self.frame.address, &heir, balance));
        }
        self.journal.bequeath(own, account);
        self.frame.sp = sp - 1;
        Err(Step::Stop)
    }
}

#[inline(never)]
pub fn act<D: Database, P: PrecompileSet, N: NativeSet, const LEARN: bool>(outer: u8, mut scene: Scene<'_, '_, D, P, N>) -> Option<Step> {
    let op = plain_of(outer);
    if scene.frame.sp < scene.table[op as usize].pops as usize {
        return Some(Step::Halt(HaltReason::StackUnderflow));
    }
    match scene.act(op) {
        Ok(stalled) => if stalled && !LEARN { Some(Step::Resume) } else { None },
        Err(step) => Some(step),
    }
}
