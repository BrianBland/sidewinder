use std::rc::Rc;
use u256::U256;

use crate::amsterdam::{overflows, transfer_log};
use crate::auth::{apply_authorization, authorization_digest, well_formed, AuthOutcome, Authorization, RecoverAuthority};
use crate::gas::{
    call_cap, Meter, Reserve, ACCOUNT_WRITE, CODE_BYTE_STATE, CODE_DEPOSIT_BYTE, COLD_ACCOUNT, DELEGATION_STATE, KECCAK_WORD,
    NEW_ACCOUNT_STATE, WARM_ACCESS,
};
use crate::host::{access_account, CallKind, CallRequest, CreateRequest, Frame, Step, Surveyed, CALL_DEPTH_LIMIT, STACK_LIMIT};
use crate::interpreter::run;
use crate::journal::{Checkpoint, Journal};
use crate::opcode::{build_table, OpInfo};
use crate::precompile::{NativeCall, NativeSet, PrecompileResult, PrecompileSet, PrecompileStatus};
use crate::errand::Errand;
use crate::runahead::{Backdrop, Ghost};
use crate::traced::{create_target, run_traced};
use crate::types::{address_to_word, Address, Bytecode, Database, Env, ExitStatus, HaltReason, Spec, B256};
use crate::watch::{Entered, Fault, FrameKind, Left, Unwatched, Watch};

pub struct Message<'a> {
    pub caller: Address,
    pub to: Option<Address>,
    pub value: U256,
    pub input: &'a [u8],
    pub gas_limit: u64,
}

pub struct Opening<'a> {
    pub state_gas: u64,
    pub authorizations: &'a [Authorization],
}

pub struct FrameResult {
    pub status: ExitStatus,
    pub gas_left: u64,
    pub gas_refund: i64,
    pub output: Vec<u8>,
    pub created_address: Option<Address>,
    pub state_gas_left: u64,
    pub state_gas_used: i64,
    pub impossible: bool,
}

struct Outcome {
    status: ExitStatus,
    gas_left: u64,
    reserve: Reserve,
    refund: i64,
    created: Option<Address>,
}

struct Parent {
    address: Address,
    account: usize,
    caller: Address,
    value: U256,
    is_static: bool,
    child_depth: usize,
    child_stack_base: usize,
    state_gas: u64,
}

enum Begin {
    Started,
    Broke,
    Astray,
    Finished(Outcome),
}

#[cfg(feature = "rattle")]
mod slots {
    use u256::U256;

    use crate::host::STACK_ROOM;

    pub type Slot = U256;

    pub fn slot(word: U256) -> Slot {
        word
    }

    pub fn words(slots: &[Slot]) -> &[U256] {
        slots
    }

    pub fn room(slots: &mut [Slot]) -> Option<&mut [U256; STACK_ROOM]> {
        slots.first_chunk_mut::<STACK_ROOM>()
    }
}

#[cfg(not(feature = "rattle"))]
mod slots {
    use u256::U256;

    use crate::host::STACK_ROOM;

    #[repr(C, align(32))]
    #[derive(Clone, Copy)]
    pub struct Slot(U256);

    pub fn slot(word: U256) -> Slot {
        Slot(word)
    }

    pub fn words(slots: &[Slot]) -> &[U256] {
        unsafe { core::slice::from_raw_parts(slots.as_ptr().cast(), slots.len()) }
    }

    pub fn room(slots: &mut [Slot]) -> Option<&mut [U256; STACK_ROOM]> {
        let room = slots.first_chunk_mut::<STACK_ROOM>()?;
        Some(unsafe { &mut *(room as *mut [Slot; STACK_ROOM]).cast() })
    }
}

use slots::{room, slot, words, Slot};

pub struct Machine {
    spec: Spec,
    table: [OpInfo; 256],
    stack: Vec<Slot>,
    memory: Vec<u8>,
    return_data: Vec<u8>,
    frames: Vec<Frame>,
    open: usize,
    ghost: Ghost,
    astray: bool,
}

pub fn create_address(sender: &Address, nonce: u64) -> Address {
    let nonce_bytes = nonce.to_be_bytes();
    let mut skip: usize = 0;
    while skip < 8 && nonce_bytes[skip] == 0 {
        skip += 1;
    }
    let nonce_len = 8 - skip;
    let mut encoded = [0u8; 32];
    let mut at: usize = 1;
    encoded[at] = 0x94;
    at += 1;
    let mut index: usize = 0;
    while index < 20 {
        encoded[at] = sender[index];
        at += 1;
        index += 1;
    }
    if nonce == 0 {
        encoded[at] = 0x80;
        at += 1;
    } else if nonce < 0x80 {
        encoded[at] = nonce as u8;
        at += 1;
    } else {
        encoded[at] = 0x80 + (nonce_len as u8);
        at += 1;
        index = skip;
        while index < 8 {
            encoded[at] = nonce_bytes[index];
            at += 1;
            index += 1;
        }
    }
    encoded[0] = 0xc0 + ((at - 1) as u8);
    let digest = keccak::keccak256(&encoded[0..at]);
    digest_to_address(&digest)
}

pub fn create2_address(sender: &Address, salt: U256, initcode_hash: &B256) -> Address {
    let mut preimage = [0u8; 85];
    preimage[0] = 0xff;
    let mut index: usize = 0;
    while index < 20 {
        preimage[1 + index] = sender[index];
        index += 1;
    }
    let salt_bytes = salt.to_be_bytes();
    index = 0;
    while index < 32 {
        preimage[21 + index] = salt_bytes[index];
        preimage[53 + index] = initcode_hash[index];
        index += 1;
    }
    let digest = keccak::keccak256(preimage.as_slice());
    digest_to_address(&digest)
}

fn digest_to_address(digest: &B256) -> Address {
    let mut address = [0u8; 20];
    let mut index: usize = 0;
    while index < 20 {
        address[index] = digest[12 + index];
        index += 1;
    }
    address
}

fn soft_failure(gas_limit: u64, state_gas: u64, reason: HaltReason) -> Begin {
    Begin::Finished(Outcome {
        status: ExitStatus::Halt(reason),
        gas_left: gas_limit,
        reserve: Reserve::of(state_gas),
        refund: 0,
        created: None,
    })
}

fn dropped() -> Outcome {
    Outcome { status: ExitStatus::Halt(HaltReason::OutOfGas), gas_left: 0, reserve: Reserve::of(0), refund: 0, created: None }
}

struct Known(Option<Address>);

impl RecoverAuthority for Known {
    fn recover(&self, _digest: &B256, _y_parity: u8, _r: &U256, _s: &U256) -> Option<Address> {
        self.0
    }
}

struct Authority {
    address: Address,
    delegated: bool,
    paid: bool,
}

fn empower<D: Database, R: RecoverAuthority>(
    journal: &mut Journal<D>,
    env: &Env,
    message: &Message,
    authorizations: &[Authorization],
    recoverer: &R,
    meter: &mut Meter,
) -> bool {
    let mut met: Vec<Authority> = Vec::new();
    for authorization in authorizations {
        if !well_formed(env.chain_id, authorization) {
            continue;
        }
        let digest = authorization_digest(authorization.chain_id, &authorization.address, authorization.nonce);
        let Some(address) = recoverer.recover(&digest, authorization.y_parity, &authorization.r, &authorization.s) else {
            continue;
        };
        let (account, _) = journal.warm_address(&address);
        journal.note_account(account);
        let place = match met.iter().position(|authority| authority.address == address) {
            Some(place) => place,
            None => {
                let delegated = journal.code(account).delegation_target().is_some();
                let paid = address == message.caller || (message.to == Some(address) && !message.value.is_zero());
                met.push(Authority { address, delegated, paid });
                met.len() - 1
            }
        };
        let AuthOutcome::Applied { refund, .. } = apply_authorization(journal, env.chain_id, authorization, &Known(Some(address))) else {
            continue;
        };
        let authority = &mut met[place];
        let mut state = if refund == 0 { NEW_ACCOUNT_STATE } else { 0 };
        if !authority.delegated && authorization.address != [0u8; 20] {
            authority.delegated = true;
            state += DELEGATION_STATE;
        }
        let execution = if authority.paid { 0 } else { ACCOUNT_WRITE };
        authority.paid = true;
        if meter.gas < execution {
            return false;
        }
        meter.gas -= execution;
        match meter.charge_state(state) {
            Some(after) => *meter = after,
            None => return false,
        }
    }
    true
}

fn parent_of(frame: &Frame) -> Parent {
    Parent {
        address: frame.address,
        account: frame.account,
        caller: frame.caller,
        value: frame.value,
        is_static: frame.is_static,
        child_depth: frame.depth + 1,
        child_stack_base: frame.stack_base + frame.sp + 1,
        state_gas: frame.reserve.left,
    }
}

impl Machine {
    pub fn new(spec: Spec) -> Machine {
        Machine {
            spec,
            table: build_table(&spec),
            stack: Vec::new(),
            memory: Vec::new(),
            return_data: Vec::new(),
            frames: Vec::new(),
            open: 0,
            ghost: Ghost::new(),
            astray: false,
        }
    }

    pub fn spec(&self) -> &Spec {
        &self.spec
    }

    fn enter(&mut self, code: Rc<Bytecode>) -> &mut Frame {
        let at = self.open;
        self.open += 1;
        if at < self.frames.len() {
            self.frames[at].code = code;
        } else {
            self.frames.push(Frame::idle(code));
        }
        &mut self.frames[at]
    }

    fn set_return_data(&mut self, offset: usize, len: usize) {
        self.return_data.clear();
        self.return_data.extend_from_slice(&self.memory[offset..offset + len]);
    }

    fn finish_precompile<D: Database>(
        &mut self,
        journal: &mut Journal<D>,
        checkpoint: Checkpoint,
        result: PrecompileResult,
        gas_limit: u64,
        state_gas: u64,
    ) -> Outcome {
        let reserve = Reserve::of(state_gas);
        let mut status = result.status;
        if status == PrecompileStatus::Success && result.gas_used > gas_limit {
            status = PrecompileStatus::OutOfGas;
        }
        if status == PrecompileStatus::Revert && result.gas_used > gas_limit {
            status = PrecompileStatus::OutOfGas;
        }
        match status {
            PrecompileStatus::Success => {
                self.return_data.extend_from_slice(result.output.as_slice());
                Outcome {
                    status: ExitStatus::Success,
                    gas_left: gas_limit - result.gas_used,
                    reserve,
                    refund: 0,
                    created: None,
                }
            }
            PrecompileStatus::Revert => {
                journal.revert(checkpoint);
                self.return_data.extend_from_slice(result.output.as_slice());
                Outcome { status: ExitStatus::Revert, gas_left: gas_limit - result.gas_used, reserve, refund: 0, created: None }
            }
            PrecompileStatus::OutOfGas => {
                journal.revert(checkpoint);
                Outcome { status: ExitStatus::Halt(HaltReason::OutOfGas), gas_left: 0, reserve, refund: 0, created: None }
            }
            PrecompileStatus::Failure => {
                journal.revert(checkpoint);
                Outcome {
                    status: ExitStatus::Halt(HaltReason::PrecompileFailure),
                    gas_left: 0,
                    reserve,
                    refund: 0,
                    created: None,
                }
            }
        }
    }

    fn begin_call<D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        parent: &Parent,
        request: &CallRequest,
    ) -> Begin {
        self.return_data.clear();
        if parent.child_depth > CALL_DEPTH_LIMIT {
            return soft_failure(request.gas_limit, parent.state_gas, HaltReason::CallDepth);
        }
        let moves_value = request.kind == CallKind::Call || request.kind == CallKind::CallCode;
        if moves_value && !request.value.is_zero() {
            if !journal.covers(parent.account, request.value) {
                return soft_failure(request.gas_limit, parent.state_gas, HaltReason::InsufficientBalance);
            }
        }
        let checkpoint = journal.checkpoint();
        let target_account = journal.load_account(&request.target);
        let mut address = parent.address;
        let mut account = parent.account;
        let mut caller = parent.address;
        let mut value = request.value;
        let mut is_static = parent.is_static;
        match request.kind {
            CallKind::Call => {
                address = request.target;
                account = target_account;
                if self.spec.amsterdam && !request.value.is_zero() && target_account != parent.account {
                    if overflows(journal, target_account, request.value) {
                        return Begin::Astray;
                    }
                    journal.log(transfer_log(&parent.address, &request.target, request.value));
                }
                let _ = journal.transfer(parent.account, target_account, request.value);
            }
            CallKind::StaticCall => {
                address = request.target;
                account = target_account;
                value = U256::ZERO;
                is_static = true;
                journal.touch(target_account);
            }
            CallKind::CallCode => {}
            CallKind::DelegateCall => {
                caller = parent.caller;
                value = parent.value;
            }
        }
        let input_end = request.input_offset + request.input_len;
        if precompiles.contains(&request.target) {
            let result = precompiles.run(
                &request.target,
                &self.memory[request.input_offset..input_end],
                request.gas_limit,
                &self.spec,
            );
            return Begin::Finished(self.finish_precompile(journal, checkpoint, result, request.gas_limit, parent.state_gas));
        }
        if !self.spec.amsterdam && natives.contains(&request.target) {
            let call = NativeCall { target: request.target, address, caller, value, is_static, gas_limit: request.gas_limit };
            let native =
                natives.run_native(journal, env, &self.spec, &call, &self.memory[request.input_offset..input_end]);
            let refund = native.gas_refund;
            let result = PrecompileResult { status: native.status, gas_used: native.gas_used, output: native.output };
            let mut outcome = self.finish_precompile(journal, checkpoint, result, request.gas_limit, parent.state_gas);
            if outcome.status == ExitStatus::Success {
                outcome.refund = refund;
            }
            return Begin::Finished(outcome);
        }
        let code_account = journal.load_account(&request.code_address);
        let code = journal.code(code_account);
        if code.is_empty() {
            return Begin::Finished(Outcome {
                status: ExitStatus::Success,
                gas_left: request.gas_limit,
                reserve: Reserve::of(parent.state_gas),
                refund: 0,
                created: None,
            });
        }
        let memory_base = self.memory.len();
        let frame = self.enter(code);
        frame.pc = 0;
        frame.gas = request.gas_limit;
        frame.reserve = Reserve::of(parent.state_gas);
        frame.founds = request.founds;
        frame.refund = 0;
        frame.sp = 0;
        frame.stack_base = parent.child_stack_base;
        frame.memory_base = memory_base;
        frame.address = address;
        frame.account = account;
        frame.caller = caller;
        frame.value = value;
        frame.input_offset = request.input_offset;
        frame.input_len = request.input_len;
        frame.is_static = is_static;
        frame.is_create = false;
        frame.depth = parent.child_depth;
        frame.checkpoint = checkpoint;
        frame.return_offset = request.return_offset;
        frame.return_len = request.return_len;
        frame.surveyed.set(Surveyed::NEVER);
        Begin::Started
    }

    fn begin_create<D: Database>(
        &mut self,
        journal: &mut Journal<D>,
        parent: &Parent,
        request: &CreateRequest,
    ) -> Begin {
        self.return_data.clear();
        if parent.child_depth > CALL_DEPTH_LIMIT {
            return soft_failure(request.gas_limit, 0, HaltReason::CallDepth);
        }
        if !journal.covers(parent.account, request.value) {
            return soft_failure(request.gas_limit, 0, HaltReason::InsufficientBalance);
        }
        let nonce = journal.nonce(parent.account);
        if nonce == 0xffff_ffff_ffff_ffff {
            return soft_failure(request.gas_limit, 0, HaltReason::NonceOverflow);
        }
        let initcode_end = request.initcode_offset + request.initcode_len;
        let initcode = Bytecode::new(&self.memory[request.initcode_offset..initcode_end]);
        journal.set_nonce(parent.account, nonce + 1);
        let address = match request.salt {
            Some(salt) => {
                let initcode_hash = keccak::keccak256(initcode.bytes());
                create2_address(&parent.address, salt, &initcode_hash)
            }
            None => create_address(&parent.address, nonce),
        };
        let (account, _) = journal.warm_address(&address);
        if journal.has_collision(account, self.spec.eip7610_storage_collision) {
            return Begin::Finished(Outcome {
                status: ExitStatus::Halt(HaltReason::CreateCollision),
                gas_left: 0,
                reserve: Reserve::of(0),
                refund: 0,
                created: None,
            });
        }
        self.launch(journal, parent, Rc::new(initcode), address, account, request.value, request.gas_limit, false);
        Begin::Started
    }

    fn launch<D: Database>(
        &mut self,
        journal: &mut Journal<D>,
        parent: &Parent,
        initcode: Rc<Bytecode>,
        address: Address,
        account: usize,
        value: U256,
        gas_limit: u64,
        founds: bool,
    ) {
        let checkpoint = journal.checkpoint();
        journal.mark_created(account);
        if self.spec.amsterdam && !value.is_zero() {
            journal.log(transfer_log(&parent.address, &address, value));
        }
        let _ = journal.transfer(parent.account, account, value);
        let memory_base = self.memory.len();
        let frame = self.enter(initcode);
        frame.pc = 0;
        frame.gas = gas_limit;
        frame.reserve = Reserve::of(parent.state_gas);
        frame.founds = founds;
        frame.refund = 0;
        frame.sp = 0;
        frame.stack_base = parent.child_stack_base;
        frame.memory_base = memory_base;
        frame.address = address;
        frame.account = account;
        frame.caller = parent.address;
        frame.value = value;
        frame.input_offset = 0;
        frame.input_len = 0;
        frame.is_static = false;
        frame.is_create = true;
        frame.depth = parent.child_depth;
        frame.checkpoint = checkpoint;
        frame.return_offset = 0;
        frame.return_len = 0;
        frame.surveyed.set(Surveyed::NEVER);
    }

    fn begin_create_amsterdam<D: Database>(&mut self, journal: &mut Journal<D>, at: usize, request: &CreateRequest) -> Begin {
        self.return_data.clear();
        let mut parent = parent_of(&self.frames[at]);
        if parent.child_depth > CALL_DEPTH_LIMIT {
            return soft_failure(0, parent.state_gas, HaltReason::CallDepth);
        }
        if !journal.covers(parent.account, request.value) {
            return soft_failure(0, parent.state_gas, HaltReason::InsufficientBalance);
        }
        let nonce = journal.nonce(parent.account);
        if nonce == u64::MAX {
            return soft_failure(0, parent.state_gas, HaltReason::NonceOverflow);
        }
        let initcode_end = request.initcode_offset + request.initcode_len;
        let initcode = Bytecode::new(&self.memory[request.initcode_offset..initcode_end]);
        let address = match request.salt {
            Some(salt) => create2_address(&parent.address, salt, &keccak::keccak256(initcode.bytes())),
            None => create_address(&parent.address, nonce),
        };
        let (account, _) = journal.warm_address(&address);
        journal.note_account(account);
        let founds = journal.is_empty(account);
        let creator = &mut self.frames[at];
        if founds && creator.pay_state(NEW_ACCOUNT_STATE).is_err() {
            return Begin::Broke;
        }
        parent.state_gas = creator.reserve.left;
        let gas_limit = call_cap(creator.gas);
        creator.gas -= gas_limit;
        journal.set_nonce(parent.account, nonce + 1);
        if journal.has_collision(account, self.spec.eip7610_storage_collision) {
            return soft_failure(0, parent.state_gas, HaltReason::CreateCollision);
        }
        if account != parent.account && overflows(journal, account, request.value) {
            return Begin::Astray;
        }
        self.launch(journal, &parent, Rc::new(initcode), address, account, request.value, gas_limit, founds);
        Begin::Started
    }

    fn abort<D: Database>(&mut self, journal: &mut Journal<D>, at: usize, reason: HaltReason) -> Outcome {
        journal.revert(self.frames[at].checkpoint);
        self.return_data.clear();
        self.memory.truncate(self.frames[at].memory_base);
        let reserve = Reserve::of(self.frames[at].reserve.base);
        Outcome { status: ExitStatus::Halt(reason), gas_left: 0, reserve, refund: 0, created: None }
    }

    fn finish<D: Database>(&mut self, journal: &mut Journal<D>, at: usize, step: &Step) -> Outcome {
        let frame = &self.frames[at];
        let memory_base = frame.memory_base;
        let gas = frame.gas;
        let reserve = frame.reserve;
        let refund = frame.refund;
        let mut offset = memory_base;
        let mut len: usize = 0;
        let mut reverted = false;
        match step {
            Step::Stop => {}
            Step::Return { offset: start, len: size } => {
                offset = *start;
                len = *size;
            }
            Step::Revert { offset: start, len: size } => {
                offset = *start;
                len = *size;
                reverted = true;
            }
            Step::Halt(reason) => {
                return self.abort(journal, at, *reason);
            }
            Step::Call(_) => {
                return self.abort(journal, at, HaltReason::InvalidOpcode);
            }
            Step::Create(_) | Step::Resume | Step::Astray => {
                return self.abort(journal, at, HaltReason::InvalidOpcode);
            }
        }
        if reverted {
            journal.revert(self.frames[at].checkpoint);
            self.set_return_data(offset, len);
            self.memory.truncate(memory_base);
            let Meter { gas, reserve } = Meter { gas, reserve }.undone();
            return Outcome { status: ExitStatus::Revert, gas_left: gas, reserve, refund: 0, created: None };
        }
        if !self.frames[at].is_create {
            self.set_return_data(offset, len);
            self.memory.truncate(memory_base);
            return Outcome { status: ExitStatus::Success, gas_left: gas, reserve, refund, created: None };
        }
        if len > self.spec.max_code_size {
            return self.abort(journal, at, HaltReason::CodeSizeLimit);
        }
        if len > 0 && self.memory[offset] == 0xef {
            return self.abort(journal, at, HaltReason::InvalidCodePrefix);
        }
        let deposit = if self.spec.amsterdam { KECCAK_WORD * (len as u64).div_ceil(32) } else { CODE_DEPOSIT_BYTE * (len as u64) };
        if gas < deposit {
            return self.abort(journal, at, HaltReason::OutOfGas);
        }
        let mut meter = Meter { gas: gas - deposit, reserve };
        if self.spec.amsterdam {
            meter = match meter.charge_state(CODE_BYTE_STATE * (len as u64)) {
                Some(meter) => meter,
                None => return self.abort(journal, at, HaltReason::OutOfGas),
            };
        }
        if len > 0 {
            let code_hash = keccak::keccak256(&self.memory[offset..offset + len]);
            let code = Rc::new(Bytecode::new(&self.memory[offset..offset + len]));
            journal.set_code(self.frames[at].account, code_hash, code);
        }
        self.return_data.clear();
        self.memory.truncate(memory_base);
        let created = Some(self.frames[at].address);
        Outcome { status: ExitStatus::Success, gas_left: meter.gas, reserve: meter.reserve, refund, created }
    }

    fn deliver(
        &mut self,
        at: usize,
        was_create: bool,
        return_offset: usize,
        return_len: usize,
        founds: bool,
        outcome: &Outcome,
    ) {
        let parent = &mut self.frames[at];
        let succeeded = outcome.status == ExitStatus::Success;
        if self.spec.amsterdam {
            parent.reserve.left = 0;
            let mut meter = parent.meter().absorb(Meter { gas: outcome.gas_left, reserve: outcome.reserve }, succeeded);
            if founds && !succeeded {
                meter = meter.credit_state(NEW_ACCOUNT_STATE);
            }
            parent.put_meter(meter);
        } else {
            parent.gas += outcome.gas_left;
        }
        if succeeded {
            parent.refund += outcome.refund;
        }
        let mut pushed = U256::ZERO;
        if was_create {
            if succeeded {
                match outcome.created {
                    Some(address) => {
                        pushed = address_to_word(&address);
                    }
                    None => {}
                }
            }
        } else {
            if succeeded {
                pushed = U256::ONE;
            }
            if succeeded || outcome.status == ExitStatus::Revert {
                let available = self.return_data.len();
                let count = if available < return_len { available } else { return_len };
                if count > 0 {
                    self.memory[return_offset..return_offset + count].copy_from_slice(&self.return_data[0..count]);
                }
            }
        }
        self.stack[parent.stack_base + parent.sp] = slot(pushed);
        parent.sp += 1;
    }

    fn result<D: Database>(&self, journal: &mut Journal<D>, outcome: Outcome) -> FrameResult {
        let mut output: Vec<u8> = Vec::new();
        let mut deployed = false;
        if outcome.status == ExitStatus::Success {
            match outcome.created {
                Some(address) => {
                    let account = journal.load_account(&address);
                    let code = journal.code(account);
                    output.extend_from_slice(code.bytes());
                    deployed = true;
                }
                None => {}
            }
        }
        if !deployed {
            output.extend_from_slice(self.return_data.as_slice());
        }
        FrameResult {
            status: outcome.status,
            gas_left: outcome.gas_left,
            gas_refund: outcome.refund,
            output,
            created_address: outcome.created,
            state_gas_left: 0,
            state_gas_used: 0,
            impossible: self.astray,
        }
    }

    pub fn transact<D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
    ) -> FrameResult {
        self.transact_watched(journal, env, precompiles, natives, message, &mut Unwatched)
    }

    pub fn transact_watched<D: Database, P: PrecompileSet, N: NativeSet, W: Watch>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
        watch: &mut W,
    ) -> FrameResult {
        if self.spec.amsterdam {
            let opening = Opening { state_gas: 0, authorizations: &[] };
            let result = self.open_watched(journal, env, precompiles, natives, message, &opening, &Known(None), watch);
            journal.bury();
            return result;
        }
        self.clear(message.input);
        let (caller_account, _) = journal.warm_address(&message.caller);
        if self.spec.eip3651_warm_coinbase {
            let _ = journal.warm_address(&env.block.coinbase);
        }
        let parent = Parent {
            address: message.caller,
            account: caller_account,
            caller: [0u8; 20],
            value: U256::ZERO,
            is_static: false,
            child_depth: 0,
            child_stack_base: 1,
            state_gas: 0,
        };
        let begin = match message.to {
            Some(to) => {
                let (to_account, _) = journal.warm_address(&to);
                let mut code_address = to;
                if self.spec.eip7702_delegation {
                    let code = journal.code(to_account);
                    match code.delegation_target() {
                        Some(delegate) => {
                            let _ = journal.warm_address(&delegate);
                            code_address = delegate;
                        }
                        None => {}
                    }
                }
                let request = CallRequest {
                    kind: CallKind::Call,
                    gas_limit: message.gas_limit,
                    target: to,
                    code_address,
                    value: message.value,
                    input_offset: 0,
                    input_len: message.input.len(),
                    return_offset: 0,
                    return_len: 0,
                    founds: false,
                };
                let logs = if W::FRAMES { journal.logs().len() } else { 0 };
                let begin = self.begin_call(journal, env, precompiles, natives, &parent, &request);
                if W::FRAMES {
                    let native = precompiles.contains(&to) || natives.prewarmed(&to);
                    self.tell_call(watch, journal, &parent, &request, native, logs, &begin);
                }
                begin
            }
            None => {
                let request = CreateRequest {
                    gas_limit: message.gas_limit,
                    value: message.value,
                    initcode_offset: 0,
                    initcode_len: message.input.len(),
                    salt: None,
                };
                let target = if W::FRAMES { create_address(&message.caller, journal.nonce(caller_account)) } else { [0u8; 20] };
                let logs = if W::FRAMES { journal.logs().len() } else { 0 };
                let begin = self.begin_create(journal, &parent, &request);
                if W::FRAMES {
                    self.tell_create(watch, journal, &parent, &request, target, message.gas_limit, logs, &begin);
                }
                begin
            }
        };
        let outcome = match begin {
            Begin::Finished(outcome) => outcome,
            Begin::Started => self.drive(journal, env, precompiles, natives, watch),
            Begin::Broke | Begin::Astray => dropped(),
        };
        self.result(journal, outcome)
    }

    pub fn open<D: Database, P: PrecompileSet, N: NativeSet, R: RecoverAuthority>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
        opening: &Opening,
        recoverer: &R,
    ) -> FrameResult {
        self.open_watched(journal, env, precompiles, natives, message, opening, recoverer, &mut Unwatched)
    }

    pub fn open_watched<D: Database, P: PrecompileSet, N: NativeSet, R: RecoverAuthority, W: Watch>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
        opening: &Opening,
        recoverer: &R,
        watch: &mut W,
    ) -> FrameResult {
        self.clear(message.input);
        let (caller, _) = journal.warm_address(&message.caller);
        let nonce = journal.nonce(caller);
        let target = match message.to {
            Some(to) => to,
            None => create_address(&message.caller, nonce),
        };
        if message.to.is_none() {
            journal.set_nonce(caller, nonce.saturating_add(1));
        }
        let start = journal.checkpoint();
        let mut meter = Meter { gas: message.gas_limit, reserve: Reserve::of(opening.state_gas) };
        let mut kept: u64 = 0;
        let begin = match empower(journal, env, message, opening.authorizations, recoverer, &mut meter) {
            true => {
                kept = meter.reserve.spilled;
                meter.reserve = Reserve::of(meter.reserve.left);
                self.dispatch(journal, env, precompiles, natives, message, caller, &target, &mut meter, watch)
            }
            false => Err(HaltReason::OutOfGas),
        };
        let mut outcome = match begin {
            Ok(Begin::Started) => {
                self.frames[0].put_meter(meter);
                self.drive(journal, env, precompiles, natives, watch)
            }
            Ok(Begin::Finished(outcome)) => {
                let after = Meter { gas: outcome.gas_left, reserve: meter.reserve };
                let after = match outcome.status {
                    ExitStatus::Success => after,
                    ExitStatus::Revert => after.undone(),
                    ExitStatus::Halt(_) => Meter { gas: outcome.gas_left, reserve: Reserve::of(after.reserve.base) },
                };
                Outcome { gas_left: after.gas, reserve: after.reserve, ..outcome }
            }
            Ok(Begin::Broke) | Ok(Begin::Astray) => {
                self.astray = true;
                dropped()
            }
            Err(reason) => {
                journal.revert(start);
                kept = 0;
                if W::FRAMES {
                    self.tell_refused(watch, journal, message, &target, &meter, reason);
                }
                Outcome { status: ExitStatus::Halt(reason), reserve: Reserve::of(opening.state_gas), ..dropped() }
            }
        };
        if outcome.status != ExitStatus::Success {
            outcome.refund = 0;
        }
        let Reserve { left, spilled, .. } = outcome.reserve;
        let mut result = self.result(journal, outcome);
        result.state_gas_left = left;
        result.state_gas_used = (opening.state_gas as i64).wrapping_sub(left as i64).wrapping_add((spilled + kept) as i64);
        result
    }

    fn dispatch<D: Database, P: PrecompileSet, N: NativeSet, W: Watch>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
        caller: usize,
        target: &Address,
        meter: &mut Meter,
        watch: &mut W,
    ) -> Result<Begin, HaltReason> {
        let _ = journal.warm_address(&env.block.coinbase);
        let (account, _) = journal.warm_address(target);
        journal.note_account(account);
        let creates = message.to.is_none();
        if creates && journal.has_collision(account, self.spec.eip7610_storage_collision) {
            return Err(HaltReason::CreateCollision);
        }
        if (creates || !message.value.is_zero()) && journal.is_empty(account) {
            *meter = meter.charge_state(NEW_ACCOUNT_STATE).ok_or(HaltReason::OutOfGas)?;
        }
        let mut parent = Parent {
            address: message.caller,
            account: caller,
            caller: [0u8; 20],
            value: U256::ZERO,
            is_static: false,
            child_depth: 0,
            child_stack_base: 1,
            state_gas: meter.reserve.left,
        };
        if creates {
            if !journal.covers(caller, message.value) {
                return Err(HaltReason::InsufficientBalance);
            }
            if overflows(journal, account, message.value) {
                return Ok(Begin::Astray);
            }
            let initcode = Rc::new(Bytecode::new(message.input));
            let logs = if W::FRAMES { journal.logs().len() } else { 0 };
            self.launch(journal, &parent, initcode, *target, account, message.value, meter.gas, false);
            if W::FRAMES {
                let request =
                    CreateRequest { gas_limit: meter.gas, value: message.value, initcode_offset: 0, initcode_len: message.input.len(), salt: None };
                self.tell_create(watch, journal, &parent, &request, *target, meter.gas, logs, &Begin::Started);
            }
            return Ok(Begin::Started);
        }
        let mut code_address = *target;
        if let Some(delegate) = journal.code(account).delegation_target() {
            let (place, cost) = access_account(journal, precompiles, natives, &delegate);
            let cost = if cost == WARM_ACCESS { WARM_ACCESS } else { COLD_ACCOUNT };
            meter.gas = meter.gas.checked_sub(cost).ok_or(HaltReason::OutOfGas)?;
            journal.note_account(place);
            code_address = delegate;
        }
        parent.state_gas = meter.reserve.left;
        let request = CallRequest {
            kind: CallKind::Call,
            gas_limit: meter.gas,
            target: *target,
            code_address,
            value: message.value,
            input_offset: 0,
            input_len: message.input.len(),
            return_offset: 0,
            return_len: 0,
            founds: false,
        };
        let logs = if W::FRAMES { journal.logs().len() } else { 0 };
        let begin = self.begin_call(journal, env, precompiles, natives, &parent, &request);
        if W::FRAMES {
            let native = precompiles.contains(target);
            self.tell_call(watch, journal, &parent, &request, native, logs, &begin);
        }
        Ok(begin)
    }

    pub fn scout<'e, D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        errands: impl Iterator<Item = &'e Errand>,
    ) -> ExitStatus {
        let mut last = ExitStatus::Success;
        for errand in errands {
            last = self.run_errand(journal, env, precompiles, natives, errand);
        }
        last
    }

    fn run_errand<D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        errand: &Errand,
    ) -> ExitStatus {
        self.clear(errand.input.as_slice());
        let account = journal.load_account(&errand.address);
        let parent = Parent {
            address: errand.address,
            account,
            caller: errand.caller,
            value: errand.value,
            is_static: errand.is_static,
            child_depth: 0,
            child_stack_base: 1,
            state_gas: 0,
        };
        let target = journal.load_account(&errand.target);
        let delegate = if self.spec.eip7702_delegation { journal.code(target).delegation_target() } else { None };
        let request = CallRequest {
            kind: errand.kind,
            gas_limit: errand.gas_limit,
            target: errand.target,
            code_address: delegate.unwrap_or(errand.target),
            value: errand.amount,
            input_offset: 0,
            input_len: errand.input.len(),
            return_offset: 0,
            return_len: 0,
            founds: false,
        };
        match self.begin_call(journal, env, precompiles, natives, &parent, &request) {
            Begin::Finished(outcome) => outcome.status,
            Begin::Started => self.drive(journal, env, precompiles, natives, &mut Unwatched).status,
            Begin::Broke | Begin::Astray => dropped().status,
        }
    }

    fn clear(&mut self, input: &[u8]) {
        self.memory.clear();
        self.return_data.clear();
        self.open = 0;
        self.astray = false;
        self.ghost.renew();
        self.memory.extend_from_slice(input);
    }

    fn tell_call<D: Database, W: Watch>(
        &self,
        watch: &mut W,
        journal: &mut Journal<D>,
        parent: &Parent,
        request: &CallRequest,
        native: bool,
        logs: usize,
        begin: &Begin,
    ) {
        let kind = match request.kind {
            CallKind::Call => FrameKind::Call,
            CallKind::CallCode => FrameKind::CallCode,
            CallKind::DelegateCall => FrameKind::DelegateCall,
            CallKind::StaticCall => FrameKind::StaticCall,
        };
        let entered = Entered {
            kind,
            depth: parent.child_depth,
            from: parent.address,
            to: request.target,
            input: &self.memory[request.input_offset..request.input_offset + request.input_len],
            value: if request.kind == CallKind::DelegateCall { parent.value } else { request.value },
            gas: request.gas_limit,
            state_gas: parent.state_gas,
            native,
            logs,
        };
        watch.enter(journal, &entered);
        if let Begin::Finished(outcome) = begin {
            self.tell_left(watch, journal, parent.child_depth, outcome, None, false);
        }
    }

    fn tell_create<D: Database, W: Watch>(
        &self,
        watch: &mut W,
        journal: &mut Journal<D>,
        parent: &Parent,
        request: &CreateRequest,
        target: Address,
        gas: u64,
        logs: usize,
        begin: &Begin,
    ) {
        let entered = Entered {
            kind: if request.salt.is_some() { FrameKind::Create2 } else { FrameKind::Create },
            depth: parent.child_depth,
            from: parent.address,
            to: target,
            input: &self.memory[request.initcode_offset..request.initcode_offset + request.initcode_len],
            value: request.value,
            gas,
            state_gas: parent.state_gas,
            native: false,
            logs,
        };
        watch.enter(journal, &entered);
        if let Begin::Finished(outcome) = begin {
            self.tell_left(watch, journal, parent.child_depth, outcome, None, false);
        }
    }

    fn tell_created<D: Database, W: Watch>(
        &self,
        watch: &mut W,
        journal: &mut Journal<D>,
        at: usize,
        request: &CreateRequest,
        target: Address,
        logs: usize,
        before: &Meter,
        begin: &Begin,
    ) {
        let frame = &self.frames[at];
        let mut gas = request.gas_limit;
        if self.spec.amsterdam {
            match begin {
                Begin::Astray => return,
                Begin::Finished(Outcome { status: ExitStatus::Halt(HaltReason::CreateCollision), .. }) | Begin::Started => {}
                Begin::Finished(_) | Begin::Broke => {
                    watch.unfounded(&target);
                    return;
                }
            }
            let after = frame.meter();
            gas = (before.gas - after.gas).saturating_sub(after.reserve.spilled.saturating_sub(before.reserve.spilled));
        }
        self.tell_create(watch, journal, &parent_of(frame), request, target, gas, logs, begin);
    }

    fn tell_refused<D: Database, W: Watch>(
        &self,
        watch: &mut W,
        journal: &mut Journal<D>,
        message: &Message,
        target: &Address,
        meter: &Meter,
        reason: HaltReason,
    ) {
        let entered = Entered {
            kind: if message.to.is_none() { FrameKind::Create } else { FrameKind::Call },
            depth: 0,
            from: message.caller,
            to: *target,
            input: message.input,
            value: message.value,
            gas: meter.gas,
            state_gas: meter.reserve.left,
            native: false,
            logs: journal.logs().len(),
        };
        watch.enter(journal, &entered);
        let outcome = Outcome { status: ExitStatus::Halt(reason), ..dropped() };
        self.tell_left(watch, journal, 0, &outcome, None, false);
    }

    fn tell_left<D: Database, W: Watch>(
        &self,
        watch: &mut W,
        journal: &mut Journal<D>,
        depth: usize,
        outcome: &Outcome,
        verdict: Option<Fault>,
        may_end_itself: bool,
    ) {
        let fault = match (outcome.status, verdict) {
            (ExitStatus::Halt(_), Some(fault)) => Some(fault),
            (ExitStatus::Halt(reason), None) => Some(match reason {
                HaltReason::OutOfGas => Fault::OutOfGas,
                HaltReason::CallDepth => Fault::CallDepth,
                HaltReason::InsufficientBalance => Fault::InsufficientBalance,
                HaltReason::NonceOverflow => Fault::NonceOverflow,
                HaltReason::CreateCollision => Fault::Collision,
                HaltReason::PrecompileFailure => Fault::Precompile,
                reason => Fault::Halt(reason),
            }),
            _ => None,
        };
        let deployed = match outcome.created {
            Some(address) => {
                let account = journal.load_account(&address);
                Some(journal.code(account))
            }
            None => None,
        };
        let output = match &deployed {
            Some(code) => code.bytes(),
            None => self.return_data.as_slice(),
        };
        let left = Left { depth, output, gas: outcome.gas_left, reserve: outcome.reserve, status: outcome.status, fault, may_end_itself };
        watch.leave(journal, &left);
    }

    fn verdict(&self, at: usize, step: &Step, fault: Option<Fault>) -> Option<Fault> {
        let (offset, len) = match step {
            Step::Halt(reason) => return Some(fault.unwrap_or(Fault::Halt(*reason))),
            Step::Return { offset, len } if self.frames[at].is_create => (*offset, *len),
            _ => return None,
        };
        if len > 0 && self.memory[offset] == 0xef {
            return Some(Fault::CodePrefix);
        }
        let deposit = if self.spec.amsterdam { 0 } else { CODE_DEPOSIT_BYTE * (len as u64) };
        if len > self.spec.max_code_size && deposit <= self.frames[at].gas {
            return Some(Fault::CodeSize { size: len as u64, limit: self.spec.max_code_size as u64 });
        }
        Some(Fault::CodeDeposit)
    }

    fn close<D: Database, W: Watch>(
        &mut self,
        journal: &mut Journal<D>,
        at: usize,
        step: &Step,
        watch: &mut W,
        fault: Option<Fault>,
    ) -> Option<Outcome> {
        let verdict = if W::FRAMES { self.verdict(at, step, fault) } else { None };
        let outcome = self.finish(journal, at, step);
        if W::FRAMES {
            let frame = &self.frames[at];
            let may_end_itself = matches!(step, Step::Stop) && frame.pc > 0 && frame.pc <= frame.code.len() && frame.code.bytes()[frame.pc - 1] == 0xff;
            self.tell_left(watch, journal, frame.depth, &outcome, verdict, may_end_itself);
        }
        if at == 0 {
            return Some(outcome);
        }
        let child = &self.frames[at];
        let (was_create, return_offset, return_len, founds) = (child.is_create, child.return_offset, child.return_len, child.founds);
        self.open = at;
        self.deliver(at - 1, was_create, return_offset, return_len, founds, &outcome);
        None
    }

    fn drive<D: Database, P: PrecompileSet, N: NativeSet, W: Watch>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        watch: &mut W,
    ) -> Outcome {
        let mut learning = false;
        let mut fault = None;
        loop {
            let at = self.open - 1;
            let (parents, rest) = self.frames.split_at_mut(at);
            let current = &mut rest[0];
            let base = current.stack_base;
            if self.stack.len() < base + STACK_LIMIT {
                self.stack.resize(base + STACK_LIMIT, slot(U256::ZERO));
            }
            let (below, rest) = self.stack.split_at_mut(base - 1);
            let mut backdrop = Backdrop { parents, below: words(below), ghost: &mut self.ghost, stalled: learning };
            let step = match room(rest) {
                Some(room) => {
                    if W::STEPS {
                        let (step, reason) = run_traced(
                            current,
                            room,
                            &mut self.memory,
                            self.return_data.as_slice(),
                            journal,
                            env,
                            &self.spec,
                            &self.table,
                            precompiles,
                            natives,
                            &mut backdrop,
                            watch,
                        );
                        fault = reason;
                        step
                    } else if learning {
                        run::<D, P, N, true>(
                            current,
                            room,
                            &mut self.memory,
                            self.return_data.as_slice(),
                            journal,
                            env,
                            &self.spec,
                            &self.table,
                            precompiles,
                            natives,
                            &mut backdrop,
                        )
                    } else {
                        run::<D, P, N, false>(
                            current,
                            room,
                            &mut self.memory,
                            self.return_data.as_slice(),
                            journal,
                            env,
                            &self.spec,
                            &self.table,
                            precompiles,
                            natives,
                            &mut backdrop,
                        )
                    }
                }
                None => Step::Halt(HaltReason::StackOverflow),
            };
            learning = backdrop.stalled;
            if journal.db.quits() {
                return dropped();
            }
            match &step {
                Step::Resume => {}
                Step::Call(request) => {
                    let parent = parent_of(&self.frames[at]);
                    let logs = if W::FRAMES { journal.logs().len() } else { 0 };
                    let begin = self.begin_call(journal, env, precompiles, natives, &parent, request);
                    if W::FRAMES {
                        let native =
                            precompiles.contains(&request.target) || (!self.spec.amsterdam && natives.prewarmed(&request.target));
                        self.tell_call(watch, journal, &parent, request, native, logs, &begin);
                    }
                    match begin {
                        Begin::Finished(outcome) => {
                            self.deliver(at, false, request.return_offset, request.return_len, request.founds, &outcome);
                        }
                        Begin::Started => {}
                        Begin::Broke | Begin::Astray => {
                            self.astray = true;
                            return dropped();
                        }
                    }
                }
                Step::Create(request) => {
                    let mut told = None;
                    if W::FRAMES {
                        let frame = &self.frames[at];
                        let target = create_target(&frame.address, journal.nonce(frame.account), request, &self.memory);
                        told = Some((target, journal.logs().len(), frame.meter()));
                    }
                    let begin = if self.spec.amsterdam {
                        self.begin_create_amsterdam(journal, at, request)
                    } else {
                        let parent = parent_of(&self.frames[at]);
                        self.begin_create(journal, &parent, request)
                    };
                    if let Some((target, logs, before)) = told {
                        self.tell_created(watch, journal, at, request, target, logs, &before, &begin);
                    }
                    match begin {
                        Begin::Finished(outcome) => self.deliver(at, true, 0, 0, false, &outcome),
                        Begin::Started => {}
                        Begin::Broke => {
                            if let Some(outcome) = self.close(journal, at, &Step::Halt(HaltReason::OutOfGas), watch, Some(Fault::OutOfGas)) {
                                return outcome;
                            }
                        }
                        Begin::Astray => {
                            self.astray = true;
                            return dropped();
                        }
                    }
                }
                Step::Astray => {
                    self.astray = true;
                    return dropped();
                }
                finished => {
                    if let Some(outcome) = self.close(journal, at, finished, watch, fault) {
                        return outcome;
                    }
                }
            }
        }
    }
}

pub fn transact_call<D: Database, P: PrecompileSet, N: NativeSet>(
    journal: &mut Journal<D>,
    env: &Env,
    spec: &Spec,
    precompiles: &P,
    natives: &N,
    message: &Message,
) -> FrameResult {
    let mut machine = Machine::new(*spec);
    machine.transact(journal, env, precompiles, natives, message)
}
