use chainspec::ChainConfig;
use evm::Address;
use evm::Database;
use evm::Env;
use evm::FrameResult;
use evm::Journal;
use evm::Machine;
use evm::Message;
use evm::NativeSet;
use evm::Opening;
use evm::PrecompileSet;
use evm::Watch;
use evm::B256;
use gas::GasUse;
use types::Transaction;
use types::TxType;

use crate::block::begin_block;
use crate::block::BlockInput;
use crate::capturing::capture_writes;
use crate::ethereum::execute_ethereum;
use crate::ethereum::Room;
use crate::listing::apply_authorizations;
use crate::listing::warm_access_list;
use crate::paying::Limits;
use crate::running::run_transaction;
use crate::speculative::AccountWrite;
use crate::transaction::BlockContext;
use crate::transaction::SignatureRecoverer;
use crate::transaction::TxError;
use crate::transaction::TxOutcome;

pub trait Driver {
    fn transact<D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
    ) -> FrameResult;

    fn open<D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
        opening: &Opening,
    ) -> FrameResult;

    #[inline(always)]
    fn granted(&mut self, _refund: i64) {}
}

impl Driver for Machine {
    #[inline(always)]
    fn transact<D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
    ) -> FrameResult {
        Machine::transact(self, journal, env, precompiles, natives, message)
    }

    #[inline(always)]
    fn open<D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
        opening: &Opening,
    ) -> FrameResult {
        Machine::open(self, journal, env, precompiles, natives, message, opening, &SignatureRecoverer)
    }
}

pub struct Watched<'a, W> {
    pub machine: &'a mut Machine,
    pub watch: &'a mut W,
}

impl<W: Watch> Driver for Watched<'_, W> {
    fn transact<D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
    ) -> FrameResult {
        self.machine.transact_watched(journal, env, precompiles, natives, message, self.watch)
    }

    fn open<D: Database, P: PrecompileSet, N: NativeSet>(
        &mut self,
        journal: &mut Journal<D>,
        env: &Env,
        precompiles: &P,
        natives: &N,
        message: &Message,
        opening: &Opening,
    ) -> FrameResult {
        let result = self.machine.open_watched(journal, env, precompiles, natives, message, opening, &SignatureRecoverer, self.watch);
        self.watch.settled(result.gas_left + result.state_gas_left, result.gas_refund);
        result
    }

    fn granted(&mut self, refund: i64) {
        self.watch.granted(refund);
    }
}

fn refund_ahead<D: Database>(journal: &mut Journal<D>, context: &BlockContext, tx: &Transaction, sender: &Address) -> i64 {
    let start = journal.checkpoint();
    let account = journal.load_account(sender);
    let nonce = journal.nonce(account);
    journal.set_nonce(account, nonce.saturating_add(1));
    warm_access_list(journal, tx);
    let refund = apply_authorizations(journal, context.chain_id, tx);
    journal.revert(start);
    refund as i64
}

pub fn run_unit<D: Database, N: NativeSet, W: Watch>(
    machine: &mut Machine,
    journal: &mut Journal<D>,
    context: &BlockContext,
    natives: &N,
    tx: &Transaction,
    sender: &Address,
    watch: &mut W,
) -> Result<(TxOutcome, GasUse), TxError> {
    if context.ethereum {
        let mut driver = Watched { machine, watch };
        let ran = execute_ethereum(&mut driver, journal, context, natives, tx, sender, &Room::whole(context), true);
        return ran.map(|(outcome, gas, _)| (outcome, gas));
    }
    if W::STEPS && tx.tx_type == TxType::Eip7702 {
        let refund = refund_ahead(journal, context, tx, sender);
        watch.granted(refund);
    }
    let mut driver = Watched { machine, watch };
    let limits = Limits { gas: context.block.gas_limit, footprint: u64::MAX, size: None };
    let (outcome, _) = run_transaction(&mut driver, journal, context, natives, tx, sender, limits, false)?;
    let gas = GasUse::plain(outcome.gas_used);
    Ok((outcome, gas))
}

pub fn written<D: Database>(journal: &Journal<D>) -> (Vec<AccountWrite>, Vec<(B256, Vec<u8>)>) {
    let mut codes = Vec::new();
    let writes = capture_writes(journal, &mut codes, None);
    (writes, codes)
}

pub fn open_base_block<D: Database, N: NativeSet>(
    machine: &mut Machine,
    journal: &mut Journal<D>,
    context: &BlockContext,
    natives: &N,
    config: &ChainConfig,
    block: &BlockInput,
) {
    begin_block(machine, journal, context, natives, config, block);
}
