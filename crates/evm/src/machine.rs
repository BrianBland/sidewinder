use std::rc::Rc;
use u256::U256;

use crate::gas::CODE_DEPOSIT_BYTE;
use crate::host::{CallKind, CallRequest, CreateRequest, Frame, Step, Surveyed, CALL_DEPTH_LIMIT, STACK_LIMIT};
use crate::interpreter::run;
use crate::journal::{Checkpoint, Journal};
use crate::opcode::{build_table, OpInfo};
use crate::precompile::{NativeCall, NativeSet, PrecompileResult, PrecompileSet, PrecompileStatus};
use crate::errand::Errand;
use crate::runahead::{Backdrop, Ghost};
use crate::types::{address_to_word, Address, Bytecode, Database, Env, ExitStatus, HaltReason, Spec, B256};

pub struct Message<'a> {
    pub caller: Address,
    pub to: Option<Address>,
    pub value: U256,
    pub input: &'a [u8],
    pub gas_limit: u64,
}

pub struct FrameResult {
    pub status: ExitStatus,
    pub gas_left: u64,
    pub gas_refund: i64,
    pub output: Vec<u8>,
    pub created_address: Option<Address>,
}

struct Outcome {
    status: ExitStatus,
    gas_left: u64,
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
}

enum Begin {
    Started,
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

fn soft_failure(gas_limit: u64, reason: HaltReason) -> Begin {
    Begin::Finished(Outcome { status: ExitStatus::Halt(reason), gas_left: gas_limit, refund: 0, created: None })
}

fn dropped() -> Outcome {
    Outcome { status: ExitStatus::Halt(HaltReason::OutOfGas), gas_left: 0, refund: 0, created: None }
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
    ) -> Outcome {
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
                    refund: 0,
                    created: None,
                }
            }
            PrecompileStatus::Revert => {
                journal.revert(checkpoint);
                self.return_data.extend_from_slice(result.output.as_slice());
                Outcome { status: ExitStatus::Revert, gas_left: gas_limit - result.gas_used, refund: 0, created: None }
            }
            PrecompileStatus::OutOfGas => {
                journal.revert(checkpoint);
                Outcome { status: ExitStatus::Halt(HaltReason::OutOfGas), gas_left: 0, refund: 0, created: None }
            }
            PrecompileStatus::Failure => {
                journal.revert(checkpoint);
                Outcome {
                    status: ExitStatus::Halt(HaltReason::PrecompileFailure),
                    gas_left: 0,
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
            return soft_failure(request.gas_limit, HaltReason::CallDepth);
        }
        let moves_value = request.kind == CallKind::Call || request.kind == CallKind::CallCode;
        if moves_value && !request.value.is_zero() {
            if !journal.covers(parent.account, request.value) {
                return soft_failure(request.gas_limit, HaltReason::InsufficientBalance);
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
            return Begin::Finished(self.finish_precompile(journal, checkpoint, result, request.gas_limit));
        }
        if natives.contains(&request.target) {
            let call = NativeCall { target: request.target, address, caller, value, is_static, gas_limit: request.gas_limit };
            let native =
                natives.run_native(journal, env, &self.spec, &call, &self.memory[request.input_offset..input_end]);
            let refund = native.gas_refund;
            let result = PrecompileResult { status: native.status, gas_used: native.gas_used, output: native.output };
            let mut outcome = self.finish_precompile(journal, checkpoint, result, request.gas_limit);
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
                refund: 0,
                created: None,
            });
        }
        let memory_base = self.memory.len();
        let frame = self.enter(code);
        frame.pc = 0;
        frame.gas = request.gas_limit;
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
            return soft_failure(request.gas_limit, HaltReason::CallDepth);
        }
        if !journal.covers(parent.account, request.value) {
            return soft_failure(request.gas_limit, HaltReason::InsufficientBalance);
        }
        let nonce = journal.nonce(parent.account);
        if nonce == 0xffff_ffff_ffff_ffff {
            return soft_failure(request.gas_limit, HaltReason::NonceOverflow);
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
                refund: 0,
                created: None,
            });
        }
        let checkpoint = journal.checkpoint();
        journal.mark_created(account);
        let _ = journal.transfer(parent.account, account, request.value);
        let memory_base = self.memory.len();
        let frame = self.enter(Rc::new(initcode));
        frame.pc = 0;
        frame.gas = request.gas_limit;
        frame.refund = 0;
        frame.sp = 0;
        frame.stack_base = parent.child_stack_base;
        frame.memory_base = memory_base;
        frame.address = address;
        frame.account = account;
        frame.caller = parent.address;
        frame.value = request.value;
        frame.input_offset = 0;
        frame.input_len = 0;
        frame.is_static = false;
        frame.is_create = true;
        frame.depth = parent.child_depth;
        frame.checkpoint = checkpoint;
        frame.return_offset = 0;
        frame.return_len = 0;
        frame.surveyed.set(Surveyed::NEVER);
        Begin::Started
    }

    fn abort<D: Database>(&mut self, journal: &mut Journal<D>, at: usize, reason: HaltReason) -> Outcome {
        journal.revert(self.frames[at].checkpoint);
        self.return_data.clear();
        self.memory.truncate(self.frames[at].memory_base);
        Outcome { status: ExitStatus::Halt(reason), gas_left: 0, refund: 0, created: None }
    }

    fn finish<D: Database>(&mut self, journal: &mut Journal<D>, at: usize, step: &Step) -> Outcome {
        let frame = &self.frames[at];
        let memory_base = frame.memory_base;
        let gas = frame.gas;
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
            Step::Create(_) | Step::Resume => {
                return self.abort(journal, at, HaltReason::InvalidOpcode);
            }
        }
        if reverted {
            journal.revert(self.frames[at].checkpoint);
            self.set_return_data(offset, len);
            self.memory.truncate(memory_base);
            return Outcome { status: ExitStatus::Revert, gas_left: gas, refund: 0, created: None };
        }
        if !self.frames[at].is_create {
            self.set_return_data(offset, len);
            self.memory.truncate(memory_base);
            return Outcome { status: ExitStatus::Success, gas_left: gas, refund, created: None };
        }
        if len > self.spec.max_code_size {
            return self.abort(journal, at, HaltReason::CodeSizeLimit);
        }
        if len > 0 && self.memory[offset] == 0xef {
            return self.abort(journal, at, HaltReason::InvalidCodePrefix);
        }
        let deposit = CODE_DEPOSIT_BYTE * (len as u64);
        if gas < deposit {
            return self.abort(journal, at, HaltReason::OutOfGas);
        }
        if len > 0 {
            let code_hash = keccak::keccak256(&self.memory[offset..offset + len]);
            let code = Rc::new(Bytecode::new(&self.memory[offset..offset + len]));
            journal.set_code(self.frames[at].account, code_hash, code);
        }
        self.return_data.clear();
        self.memory.truncate(memory_base);
        Outcome { status: ExitStatus::Success, gas_left: gas - deposit, refund, created: Some(self.frames[at].address) }
    }

    fn deliver(
        &mut self,
        at: usize,
        was_create: bool,
        return_offset: usize,
        return_len: usize,
        outcome: &Outcome,
    ) {
        let parent = &mut self.frames[at];
        parent.gas += outcome.gas_left;
        let succeeded = outcome.status == ExitStatus::Success;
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
                };
                self.begin_call(journal, env, precompiles, natives, &parent, &request)
            }
            None => {
                let request = CreateRequest {
                    gas_limit: message.gas_limit,
                    value: message.value,
                    initcode_offset: 0,
                    initcode_len: message.input.len(),
                    salt: None,
                };
                self.begin_create(journal, &parent, &request)
            }
        };
        let outcome = match begin {
            Begin::Finished(outcome) => outcome,
            Begin::Started => self.drive(journal, env, precompiles, natives),
        };
        self.result(journal, outcome)
    }

    pub fn scout<D: Database, P: PrecompileSet, N: NativeSet>(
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
        };
        match self.begin_call(journal, env, precompiles, natives, &parent, &request) {
            Begin::Finished(outcome) => outcome.status,
            Begin::Started => self.drive(journal, env, precompiles, natives).status,
        }
    }

    fn clear(&mut self, input: &[u8]) {
        self.memory.clear();
        self.return_data.clear();
        self.open = 0;
        self.ghost.renew();
        self.memory.extend_from_slice(input);
    }

    fn drive<D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
    ) -> Outcome {
        let mut learning = false;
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
                    if learning {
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
                    if let Begin::Finished(outcome) = self.begin_call(journal, env, precompiles, natives, &parent, request) {
                        self.deliver(at, false, request.return_offset, request.return_len, &outcome);
                    }
                }
                Step::Create(request) => {
                    let parent = parent_of(&self.frames[at]);
                    if let Begin::Finished(outcome) = self.begin_create(journal, &parent, request) {
                        self.deliver(at, true, 0, 0, &outcome);
                    }
                }
                finished => {
                    let outcome = self.finish(journal, at, finished);
                    if at == 0 {
                        return outcome;
                    }
                    let child = &self.frames[at];
                    let (was_create, return_offset, return_len) = (child.is_create, child.return_offset, child.return_len);
                    self.open = at;
                    self.deliver(at - 1, was_create, return_offset, return_len, &outcome);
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
