use std::rc::Rc;
use u256::U256;

use crate::gas::CODE_DEPOSIT_BYTE;
use crate::host::{CallKind, CallRequest, CreateRequest, Frame, Step, CALL_DEPTH_LIMIT, STACK_LIMIT};
use crate::interpreter::run;
use crate::journal::{Checkpoint, Journal};
use crate::opcode::{build_table, OpInfo};
use crate::precompile::{NativeCall, NativeSet, PrecompileResult, PrecompileSet, PrecompileStatus};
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
    Started(Frame),
    Finished(Outcome),
}

#[cfg(not(feature = "rattle"))]
#[repr(C, align(32))]
#[derive(Clone, Copy)]
struct AlignedWord(U256);

pub struct Machine {
    spec: Spec,
    table: [OpInfo; 256],
    #[cfg(feature = "rattle")]
    stack: Vec<U256>,
    #[cfg(not(feature = "rattle"))]
    stack: Vec<AlignedWord>,
    memory: Vec<u8>,
    return_data: Vec<u8>,
    frames: Vec<Frame>,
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

fn parent_of(frame: &Frame) -> Parent {
    #[cfg(feature = "rattle")]
    let child_stack_base = frame.stack_base + frame.sp;
    #[cfg(not(feature = "rattle"))]
    let child_stack_base = frame.stack_base + frame.sp + 1;
    Parent {
        address: frame.address,
        account: frame.account,
        caller: frame.caller,
        value: frame.value,
        is_static: frame.is_static,
        child_depth: frame.depth + 1,
        child_stack_base,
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
            ghost: Ghost::new(),
        }
    }

    pub fn spec(&self) -> &Spec {
        &self.spec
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
        Begin::Started(Frame {
            code,
            pc: 0,
            gas: request.gas_limit,
            refund: 0,
            sp: 0,
            stack_base: parent.child_stack_base,
            memory_base: self.memory.len(),
            address,
            account,
            caller,
            value,
            input_offset: request.input_offset,
            input_len: request.input_len,
            is_static,
            is_create: false,
            depth: parent.child_depth,
            checkpoint,
            return_offset: request.return_offset,
            return_len: request.return_len,
        })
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
        Begin::Started(Frame {
            code: Rc::new(initcode),
            pc: 0,
            gas: request.gas_limit,
            refund: 0,
            sp: 0,
            stack_base: parent.child_stack_base,
            memory_base: self.memory.len(),
            address,
            account,
            caller: parent.address,
            value: request.value,
            input_offset: 0,
            input_len: 0,
            is_static: false,
            is_create: true,
            depth: parent.child_depth,
            checkpoint,
            return_offset: 0,
            return_len: 0,
        })
    }

    fn abort<D: Database>(&mut self, journal: &mut Journal<D>, frame: &Frame, reason: HaltReason) -> Outcome {
        journal.revert(frame.checkpoint);
        self.return_data.clear();
        self.memory.truncate(frame.memory_base);
        Outcome { status: ExitStatus::Halt(reason), gas_left: 0, refund: 0, created: None }
    }

    fn finish<D: Database>(&mut self, journal: &mut Journal<D>, frame: &mut Frame, step: Step) -> Outcome {
        let mut offset = frame.memory_base;
        let mut len: usize = 0;
        let mut reverted = false;
        match step {
            Step::Stop => {}
            Step::Return { offset: start, len: size } => {
                offset = start;
                len = size;
            }
            Step::Revert { offset: start, len: size } => {
                offset = start;
                len = size;
                reverted = true;
            }
            Step::Halt(reason) => {
                return self.abort(journal, frame, reason);
            }
            Step::Call(_) => {
                return self.abort(journal, frame, HaltReason::InvalidOpcode);
            }
            Step::Create(_) | Step::Resume => {
                return self.abort(journal, frame, HaltReason::InvalidOpcode);
            }
        }
        if reverted {
            journal.revert(frame.checkpoint);
            self.set_return_data(offset, len);
            self.memory.truncate(frame.memory_base);
            return Outcome { status: ExitStatus::Revert, gas_left: frame.gas, refund: 0, created: None };
        }
        if !frame.is_create {
            self.set_return_data(offset, len);
            self.memory.truncate(frame.memory_base);
            return Outcome { status: ExitStatus::Success, gas_left: frame.gas, refund: frame.refund, created: None };
        }
        if len > self.spec.max_code_size {
            return self.abort(journal, frame, HaltReason::CodeSizeLimit);
        }
        if len > 0 && self.memory[offset] == 0xef {
            return self.abort(journal, frame, HaltReason::InvalidCodePrefix);
        }
        let deposit = CODE_DEPOSIT_BYTE * (len as u64);
        if frame.gas < deposit {
            return self.abort(journal, frame, HaltReason::OutOfGas);
        }
        frame.gas -= deposit;
        if len > 0 {
            let code_hash = keccak::keccak256(&self.memory[offset..offset + len]);
            let code = Rc::new(Bytecode::new(&self.memory[offset..offset + len]));
            journal.set_code(frame.account, code_hash, code);
        }
        self.return_data.clear();
        self.memory.truncate(frame.memory_base);
        Outcome { status: ExitStatus::Success, gas_left: frame.gas, refund: frame.refund, created: Some(frame.address) }
    }

    fn deliver(
        &mut self,
        parent: &mut Frame,
        was_create: bool,
        return_offset: usize,
        return_len: usize,
        outcome: &Outcome,
    ) {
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
        #[cfg(feature = "rattle")]
        {
            self.stack[parent.stack_base + parent.sp] = pushed;
        }
        #[cfg(not(feature = "rattle"))]
        {
            self.stack[parent.stack_base + parent.sp] = AlignedWord(pushed);
        }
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
        self.memory.clear();
        self.return_data.clear();
        self.frames.clear();
        self.memory.extend_from_slice(message.input);
        let (caller_account, _) = journal.warm_address(&message.caller);
        if self.spec.eip3651_warm_coinbase {
            let _ = journal.warm_address(&env.block.coinbase);
        }
        #[cfg(feature = "rattle")]
        let root_stack_base: usize = 0;
        #[cfg(not(feature = "rattle"))]
        let root_stack_base: usize = 1;
        let parent = Parent {
            address: message.caller,
            account: caller_account,
            caller: [0u8; 20],
            value: U256::ZERO,
            is_static: false,
            child_depth: 0,
            child_stack_base: root_stack_base,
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
                if message.input.len() > self.spec.max_initcode_size {
                    Begin::Finished(Outcome {
                        status: ExitStatus::Halt(HaltReason::InitcodeSizeLimit),
                        gas_left: 0,
                        refund: 0,
                        created: None,
                    })
                } else {
                    let request = CreateRequest {
                        gas_limit: message.gas_limit,
                        value: message.value,
                        initcode_offset: 0,
                        initcode_len: message.input.len(),
                        salt: None,
                    };
                    self.begin_create(journal, &parent, &request)
                }
            }
        };
        let mut current = match begin {
            Begin::Started(frame) => frame,
            Begin::Finished(outcome) => {
                return self.result(journal, outcome);
            }
        };
        let mut learning = false;
        loop {
            let base = current.stack_base;
            #[cfg(feature = "rattle")]
            let step = {
                if self.stack.len() < base + STACK_LIMIT {
                    self.stack.resize(base + STACK_LIMIT, U256::ZERO);
                }
                let (below, window) = self.stack.split_at_mut(base);
                let mut backdrop =
                    Backdrop { parents: self.frames.as_slice(), below, ghost: &mut self.ghost, stalled: learning };
                let step = match window[0..STACK_LIMIT].first_chunk_mut::<1024>() {
                    Some(stack) => {
                        if learning {
                            run::<D, P, N, true>(
                                &mut current,
                                stack,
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
                                &mut current,
                                stack,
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
                step
            };
            #[cfg(not(feature = "rattle"))]
            let step = {
                if self.stack.len() < base + STACK_LIMIT {
                    self.stack.resize(base + STACK_LIMIT, AlignedWord(U256::ZERO));
                }
                let (below_raw, rest) = self.stack.split_at_mut(base - 1);
                let below: &[U256] =
                    unsafe { core::slice::from_raw_parts(below_raw.as_ptr().cast::<U256>(), below_raw.len()) };
                let stack: &mut [U256; 1024] = unsafe { &mut *(rest.as_mut_ptr().add(1).cast::<[U256; 1024]>()) };
                let mut backdrop =
                    Backdrop { parents: self.frames.as_slice(), below, ghost: &mut self.ghost, stalled: learning };
                let step = if learning {
                    run::<D, P, N, true>(
                        &mut current,
                        stack,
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
                        &mut current,
                        stack,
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
                };
                learning = backdrop.stalled;
                step
            };
            match step {
                Step::Resume => {}
                Step::Call(request) => {
                    let parent = parent_of(&current);
                    match self.begin_call(journal, env, precompiles, natives, &parent, &request) {
                        Begin::Started(child) => {
                            self.frames.push(current);
                            current = child;
                        }
                        Begin::Finished(outcome) => {
                            self.deliver(&mut current, false, request.return_offset, request.return_len, &outcome);
                        }
                    }
                }
                Step::Create(request) => {
                    let parent = parent_of(&current);
                    match self.begin_create(journal, &parent, &request) {
                        Begin::Started(child) => {
                            self.frames.push(current);
                            current = child;
                        }
                        Begin::Finished(outcome) => {
                            self.deliver(&mut current, true, 0, 0, &outcome);
                        }
                    }
                }
                finished => {
                    let outcome = self.finish(journal, &mut current, finished);
                    match self.frames.pop() {
                        None => {
                            return self.result(journal, outcome);
                        }
                        Some(parent_frame) => {
                            let child = current;
                            current = parent_frame;
                            self.deliver(&mut current, child.is_create, child.return_offset, child.return_len, &outcome);
                        }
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
