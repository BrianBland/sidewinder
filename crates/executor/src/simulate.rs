use chainspec::ChainConfig;
use evm::intrinsic_gas;
use evm::Address;
use evm::BlockEnv;
use evm::Database;
use evm::Env;
use evm::ExitStatus;
use evm::HaltReason;
use evm::Journal;
use evm::Log;
use evm::Machine;
use evm::Message;
use evm::NativeSet;
use evm::Opening;
use evm::TxEnv;
use evm::Unwatched;
use evm::Watch;
use evm::B256;
use gas::amsterdam_intrinsic;
use gas::grant;
use gas::settle;
use gas::GasUse;
use gas::Shape;
use gas::TX_MAX_TOTAL_GAS;
use precompiles::BasePrecompiles;
use u256::U256;

pub use crate::validity::TRANSFER_GAS;
use crate::transaction::checked_add;
use crate::transaction::evm_spec_for;
use crate::transaction::times_gas;
use crate::transaction::BlockContext;
use crate::transaction::SignatureRecoverer;
use crate::transaction::TxError;
use crate::transaction::TX_GAS_LIMIT_CAP;

use crate::speculative::AccountWrite;
use crate::watching::written;

const CALL_STIPEND: u64 = 2_300;

pub struct Simulation {
    pub from: Address,
    pub to: Option<Address>,
    pub value: U256,
    pub input: Vec<u8>,
    pub gas_price: U256,
}

#[derive(Default)]
pub struct Kept {
    pub success: bool,
    pub gas: GasUse,
    pub output: Vec<u8>,
    pub logs: Vec<Log>,
    pub writes: Vec<AccountWrite>,
    pub codes: Vec<(B256, Vec<u8>)>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Simulated {
    Success { gas_used: u64, refund: u64, output: Vec<u8> },
    Revert { gas_used: u64, output: Vec<u8> },
    Halt { reason: HaltReason },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Estimate {
    Gas(u64),
    Revert(Vec<u8>),
    Halt { reason: HaltReason, limit: u64 },
}

pub struct Simulator<'a, D, N> {
    context: BlockContext,
    natives: &'a N,
    machine: Machine,
    journal: Journal<D>,
}

fn charged(gas_limit: u64, gas_left: u64, refund_counter: i64, floor: u64) -> (u64, u64) {
    let used = gas_limit - gas_left;
    let mut refund: u64 = if refund_counter > 0 { refund_counter as u64 } else { 0 };
    if refund > used / 5 {
        refund = used / 5;
    }
    let settled = used - refund;
    if settled < floor {
        (floor, 0)
    } else {
        (settled, refund)
    }
}

pub fn most_call_gas(context: &BlockContext) -> u64 {
    let limit = context.block.gas_limit;
    if context.spec.eip7825_tx_gas_cap && limit > TX_GAS_LIMIT_CAP {
        TX_GAS_LIMIT_CAP
    } else if context.spec.amsterdam && limit > TX_MAX_TOTAL_GAS {
        TX_MAX_TOTAL_GAS
    } else {
        limit
    }
}

impl<'a, D: Database, N: NativeSet> Simulator<'a, D, N> {
    pub fn new(config: &ChainConfig, db: D, natives: &'a N, block: BlockEnv) -> Result<Simulator<'a, D, N>, TxError> {
        let fork = config.fork_at(block.timestamp);
        let spec = match evm_spec_for(fork) {
            Some(spec) => spec,
            None => return Err(TxError::UnsupportedFork),
        };
        let context = BlockContext { chain_id: config.chain_id, fork, spec, block, precompiles: BasePrecompiles::new(fork), l1_info: None, ethereum: false };
        Ok(Simulator::over(context, db, natives))
    }

    pub fn over(context: BlockContext, db: D, natives: &'a N) -> Simulator<'a, D, N> {
        let machine = Machine::new(context.spec);
        Simulator { context, natives, machine, journal: Journal::new(db) }
    }

    pub fn without_memo(mut self) -> Simulator<'a, D, N> {
        self.context.precompiles = self.context.precompiles.without_memo();
        self
    }

    pub fn into_db(self) -> D {
        self.journal.into_db()
    }

    pub fn gas_cap(&self) -> u64 {
        most_call_gas(&self.context)
    }

    pub fn run(&mut self, call: &Simulation, gas_limit: u64) -> Result<Simulated, TxError> {
        self.execute(call, gas_limit, &[], None, &mut Unwatched, None)
    }

    pub fn journal(&mut self) -> &mut Journal<D> {
        &mut self.journal
    }

    pub fn run_kept<W: Watch>(&mut self, call: &Simulation, gas_limit: u64, list: &[(Address, Vec<U256>)], watch: &mut W) -> Result<Kept, TxError> {
        let mut kept = Kept::default();
        let ran = self.execute(call, gas_limit, &[], None, watch, Some((list, &mut kept)))?;
        match ran {
            Simulated::Success { output, .. } => {
                kept.success = true;
                kept.output = output;
            }
            Simulated::Revert { output, .. } => kept.output = output,
            Simulated::Halt { .. } => {}
        }
        Ok(kept)
    }

    fn keep(&mut self, call: &Simulation, gas_limit: u64, sender: usize, gas: GasUse, kept: &mut Kept) {
        let base_fee = self.context.block.basefee;
        let unspent = call.gas_price.mul_u64(gas_limit - gas.charged).0;
        self.journal.credit(sender, unspent);
        if base_fee.lt(call.gas_price) {
            let coinbase = self.journal.load_account(&self.context.block.coinbase);
            self.journal.credit(coinbase, call.gas_price.sub(base_fee).mul_u64(gas.charged).0);
        }
        kept.gas = gas;
        kept.logs = self.journal.take_logs();
        self.journal.end_tx();
        let (writes, codes) = written(&self.journal);
        kept.writes = writes;
        kept.codes = codes;
    }

    pub fn run_assuming(&mut self, call: &Simulation, gas_limit: u64, assume: &[(Address, U256, U256)], writes: &mut Vec<(Address, U256, U256, U256)>) -> Result<Simulated, TxError> {
        self.execute(call, gas_limit, assume, Some(writes), &mut Unwatched, None)
    }

    fn execute<W: Watch>(
        &mut self,
        call: &Simulation,
        gas_limit: u64,
        assume: &[(Address, U256, U256)],
        writes: Option<&mut Vec<(Address, U256, U256, U256)>>,
        watch: &mut W,
        kept: Option<(&[(Address, Vec<U256>)], &mut Kept)>,
    ) -> Result<Simulated, TxError> {
        let input = call.input.as_slice();
        let create = call.to.is_none();
        let amsterdam = self.context.spec.amsterdam;
        let list: &[(Address, Vec<U256>)] = match &kept {
            Some((list, _)) => list,
            None => &[],
        };
        let addresses = list.len() as u64;
        let slots = list.iter().map(|(_, keys)| keys.len() as u64).sum();
        let intrinsic = if amsterdam {
            let shape = Shape { is_create: create, to_self: call.to == Some(call.from), moves_value: !call.value.is_zero(), addresses, slots, authorizations: 0 };
            amsterdam_intrinsic(input, &shape)
        } else {
            intrinsic_gas(&self.context.spec, input, create, addresses, slots, 0)
        };
        if gas_limit < intrinsic.standard || gas_limit < intrinsic.floor {
            return Err(TxError::IntrinsicGasAboveLimit);
        }
        if create && input.len() > self.context.spec.max_initcode_size {
            return Err(TxError::InitcodeTooLarge);
        }
        let gas_cost = match times_gas(call.gas_price, gas_limit) {
            Some(cost) => cost,
            None => return Err(TxError::InsufficientFunds),
        };
        let required = match checked_add(gas_cost, call.value) {
            Some(cost) => cost,
            None => return Err(TxError::InsufficientFunds),
        };
        let start = self.journal.checkpoint();
        for (address, key, value) in assume.iter() {
            let account = self.journal.load_account(address);
            let _ = self.journal.sstore(account, *key, *value);
        }
        let own = self.journal.checkpoint();
        let sender = self.journal.load_account(&call.from);
        if !self.journal.covers(sender, required) {
            self.journal.revert(start);
            self.journal.end_tx();
            return Err(TxError::InsufficientFunds);
        }
        let nonce = self.journal.nonce(sender);
        if nonce == 0xffff_ffff_ffff_ffff {
            self.journal.revert(start);
            self.journal.end_tx();
            return Err(TxError::NonceOverflow);
        }
        self.journal.touch(sender);
        self.journal.debit(sender, gas_cost);
        if !create {
            self.journal.set_nonce(sender, nonce + 1);
        }
        for (address, keys) in list.iter() {
            let _ = self.journal.warm_address(address);
            for key in keys.iter() {
                if amsterdam {
                    self.journal.list_slot(address, *key);
                } else {
                    self.journal.warm_slot(address, *key);
                }
            }
        }
        let env = Env {
            chain_id: self.context.chain_id,
            block: self.context.block.clone(),
            tx: TxEnv { origin: call.from, gas_price: call.gas_price, blob_hashes: Vec::new() },
        };
        let mut message = Message { caller: call.from, to: call.to, value: call.value, input, gas_limit: gas_limit - intrinsic.standard };
        let result = if amsterdam {
            let grant = grant(gas_limit, intrinsic.standard);
            message.gas_limit = grant.execution;
            let opening = Opening { state_gas: grant.state, authorizations: &[] };
            self.machine.open_watched(&mut self.journal, &env, &self.context.precompiles, self.natives, &message, &opening, &SignatureRecoverer, watch)
        } else {
            self.machine.transact_watched(&mut self.journal, &env, &self.context.precompiles, self.natives, &message, watch)
        };
        let spent = |refund: i64| {
            if amsterdam {
                let of = |refund: i64| settle(gas_limit, intrinsic.floor, result.gas_left, result.state_gas_left, result.state_gas_used, refund).charged;
                let used = of(refund);
                (used, of(0) - used)
            } else {
                charged(gas_limit, result.gas_left, refund, intrinsic.floor)
            }
        };
        if let Some(writes) = writes {
            self.journal.written_since(own, writes);
        }
        if let Some((_, kept)) = kept {
            let refund = if result.status == ExitStatus::Success { result.gas_refund } else { 0 };
            let gas = if amsterdam {
                watch.settled(result.gas_left + result.state_gas_left, result.gas_refund);
                settle(gas_limit, intrinsic.floor, result.gas_left, result.state_gas_left, result.state_gas_used, result.gas_refund)
            } else {
                GasUse::plain(charged(gas_limit, result.gas_left, refund, intrinsic.floor).0)
            };
            self.keep(call, gas_limit, sender, gas, kept);
        } else {
            self.journal.revert(start);
            self.journal.end_tx();
        }
        Ok(match result.status {
            ExitStatus::Success => {
                let (gas_used, refund) = spent(result.gas_refund);
                Simulated::Success { gas_used, refund, output: result.output }
            }
            ExitStatus::Revert => {
                let (gas_used, _) = spent(0);
                Simulated::Revert { gas_used, output: result.output }
            }
            ExitStatus::Halt(reason) => Simulated::Halt { reason },
        })
    }

    fn succeeds(&mut self, call: &Simulation, gas_limit: u64) -> Result<bool, TxError> {
        match self.run(call, gas_limit) {
            Ok(Simulated::Success { .. }) => Ok(true),
            Ok(_) => Ok(false),
            Err(TxError::IntrinsicGasAboveLimit) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn plain_transfer(&mut self, call: &Simulation) -> bool {
        match call.to {
            Some(to) if call.input.is_empty() => {
                let account = self.journal.load_account(&to);
                let empty = self.journal.code(account).is_empty();
                self.journal.end_tx();
                empty
            }
            _ => false,
        }
    }

    pub fn estimate(&mut self, call: &Simulation, requested: Option<u64>) -> Result<Estimate, TxError> {
        let cap = self.gas_cap();
        let mut highest = match requested {
            Some(gas) if gas < cap => gas,
            _ => cap,
        };
        if !call.gas_price.is_zero() {
            let sender = self.journal.load_account(&call.from);
            let balance = self.journal.balance(sender);
            self.journal.end_tx();
            if balance.lt(call.value) {
                return Err(TxError::InsufficientFunds);
            }
            let (allowance, _) = balance.sub(call.value).div_rem(call.gas_price);
            if allowance.lt(U256::from_u64(highest)) {
                highest = allowance.low_u64();
            }
        }
        if !self.context.spec.amsterdam && self.plain_transfer(call) && highest >= TRANSFER_GAS && self.succeeds(call, TRANSFER_GAS)? {
            return Ok(Estimate::Gas(TRANSFER_GAS));
        }
        let (gas_used, refund) = match self.run(call, highest)? {
            Simulated::Success { gas_used, refund, output: _ } => (gas_used, refund),
            Simulated::Revert { gas_used: _, output } => return Ok(Estimate::Revert(output)),
            Simulated::Halt { reason } => return Ok(Estimate::Halt { reason, limit: highest }),
        };
        let mut lowest = gas_used - 1;
        let optimistic = (gas_used + refund + CALL_STIPEND) * 64 / 63;
        if optimistic < highest {
            if self.succeeds(call, optimistic)? {
                highest = optimistic;
            } else {
                lowest = optimistic;
            }
        }
        let mut middle = (highest + lowest) / 2;
        if gas_used * 3 < middle {
            middle = gas_used * 3;
        }
        while lowest + 1 < highest {
            if (highest - lowest) * 1000 < highest * 15 {
                break;
            }
            if self.succeeds(call, middle)? {
                highest = middle;
            } else {
                lowest = middle;
            }
            middle = (highest + lowest) / 2;
        }
        Ok(Estimate::Gas(highest))
    }
}
