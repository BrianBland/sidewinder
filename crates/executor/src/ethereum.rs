use evm::intrinsic_gas;
use evm::Address;
use evm::Database;
use evm::Env;
use evm::ExitStatus;
use evm::Fork;
use evm::Journal;
use evm::Machine;
use evm::Message;
use evm::NativeSet;
use evm::Spec;
use evm::TxEnv;
use evm::B256;
use types::Transaction;
use types::TxType;
use u256::U256;

use crate::fees::compute_required;
use crate::fees::compute_upfront_debit;
use crate::fees::times_gas;
use crate::listing::apply_authorizations;
use crate::listing::warm_access_list;
use crate::paying::settle_gas;
use crate::transaction::BlockContext;
use crate::transaction::TxOutcome;
use crate::transaction::TX_GAS_LIMIT_CAP;
use crate::validity::sender_fault;
use crate::validity::TxError;

pub const GAS_PER_BLOB: u64 = 131_072;
pub const MOST_BLOBS_OF_ONE: usize = 6;
const VERSIONED_HASH_KZG: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct GasUse {
    pub charged: u64,
    pub execution: u64,
    pub state: u64,
}

impl GasUse {
    pub fn plain(gas: u64) -> GasUse {
        GasUse { charged: gas, execution: gas, state: 0 }
    }

    pub fn with(self, more: GasUse) -> GasUse {
        GasUse {
            charged: self.charged.saturating_add(more.charged),
            execution: self.execution.saturating_add(more.execution),
            state: self.state.saturating_add(more.state),
        }
    }

    pub fn of_block(&self) -> u64 {
        self.execution.max(self.state)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Touched {
    pub accounts: Vec<Address>,
    pub slots: Vec<(Address, U256)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Room {
    pub execution: u64,
    pub state: u64,
    pub blobs: u64,
}

impl Room {
    pub fn whole(context: &BlockContext) -> Room {
        Room { execution: context.block.gas_limit, state: context.block.gas_limit, blobs: u64::MAX }
    }

    pub fn admits(&self, spec: &Spec, gas_limit: u64, blob_gas: u64) -> Result<(), TxError> {
        let execution = if spec.amsterdam { gas_limit.min(TX_GAS_LIMIT_CAP) } else { gas_limit };
        if execution > self.execution {
            return Err(TxError::GasLimitAboveBlockRemainder);
        }
        if spec.amsterdam && gas_limit > self.state {
            return Err(TxError::StateGasAboveBlockRemainder);
        }
        if blob_gas > self.blobs {
            return Err(TxError::BlobGasAboveBlockRemainder);
        }
        Ok(())
    }

    pub fn less(self, gas: GasUse, blob_gas: u64) -> Room {
        Room {
            execution: self.execution.saturating_sub(gas.execution),
            state: self.state.saturating_sub(gas.state),
            blobs: self.blobs.saturating_sub(blob_gas),
        }
    }
}

pub fn blob_gas_of(tx: &Transaction) -> u64 {
    tx.blob_versioned_hash_count as u64 * GAS_PER_BLOB
}

fn blobs_of(context: &BlockContext, tx: &Transaction) -> Result<Vec<B256>, TxError> {
    if tx.tx_type != TxType::Eip4844 {
        return Ok(Vec::new());
    }
    let count = tx.blob_versioned_hash_count;
    if tx.is_create() {
        return Err(TxError::BlobCreate);
    }
    if count == 0 {
        return Err(TxError::NoBlobs);
    }
    if matches!(context.spec.fork, Fork::Osaka | Fork::Amsterdam) && count > MOST_BLOBS_OF_ONE {
        return Err(TxError::TooManyBlobs);
    }
    let hashes: Vec<B256> = (0..count).filter_map(|index| tx.blob_versioned_hash(index)).collect();
    if hashes.iter().any(|hash| hash[0] != VERSIONED_HASH_KZG) {
        return Err(TxError::BlobVersion);
    }
    if tx.max_fee_per_blob_gas.lt(context.block.blob_basefee) {
        return Err(TxError::BlobFeeBelowBaseFee);
    }
    Ok(hashes)
}

fn type_exists(fork: Fork, tx_type: TxType) -> bool {
    match tx_type {
        TxType::Deposit => false,
        TxType::Eip4844 => !matches!(fork, Fork::Merge | Fork::Shanghai),
        TxType::Eip7702 => matches!(fork, Fork::Prague | Fork::Osaka | Fork::Amsterdam),
        _ => true,
    }
}

pub fn execute_ethereum<D: Database, N: NativeSet>(
    machine: &mut Machine,
    journal: &mut Journal<D>,
    context: &BlockContext,
    natives: &N,
    tx: &Transaction,
    sender: &Address,
    room: &Room,
    pays_coinbase: bool,
) -> Result<(TxOutcome, GasUse, U256), TxError> {
    let spec = &context.spec;
    let base_fee = context.block.basefee;
    let input = tx.input();
    if !type_exists(spec.fork, tx.tx_type) {
        return Err(TxError::UnsupportedType);
    }
    if tx.chain_id.is_some_and(|id| id != context.chain_id) {
        return Err(TxError::ChainIdMismatch);
    }
    if tx.tx_type == TxType::Eip7702 {
        if tx.is_create() {
            return Err(TxError::AuthorizationCreate);
        }
        if tx.authorization_count == 0 {
            return Err(TxError::EmptyAuthorizationList);
        }
    }
    let blob_hashes = blobs_of(context, tx)?;
    let blob_gas = blob_gas_of(tx);
    if spec.eip7825_tx_gas_cap && tx.gas_limit > TX_GAS_LIMIT_CAP {
        return Err(TxError::GasLimitAboveCap);
    }
    if spec.eip3860_initcode && tx.is_create() && input.len() > spec.max_initcode_size {
        return Err(TxError::InitcodeTooLarge);
    }
    let intrinsic = intrinsic_gas(
        spec,
        input,
        tx.is_create(),
        tx.access_list_addresses as u64,
        tx.access_list_storage_keys as u64,
        tx.authorization_count as u64,
    );
    if intrinsic.standard > tx.gas_limit {
        return Err(TxError::IntrinsicGasAboveLimit);
    }
    if intrinsic.floor > tx.gas_limit {
        return Err(TxError::FloorGasAboveLimit);
    }
    room.admits(spec, tx.gas_limit, blob_gas)?;
    if tx.uses_fee_market() && tx.max_fee_per_gas.lt(tx.max_priority_fee_per_gas) {
        return Err(TxError::TipAboveFeeCap);
    }
    let gas_price = tx.effective_gas_price(base_fee).ok_or(TxError::FeeCapBelowBaseFee)?;
    let most_for_blobs = times_gas(tx.max_fee_per_blob_gas, blob_gas).ok_or(TxError::InsufficientFunds)?;
    let paid_for_blobs = times_gas(context.block.blob_basefee, blob_gas).ok_or(TxError::InsufficientFunds)?;
    let needed = compute_required(most_for_blobs, U256::ZERO, tx.max_fee_per_gas, tx.gas_limit, tx.value).ok_or(TxError::InsufficientFunds)?;
    let upfront = compute_upfront_debit(paid_for_blobs, gas_price, tx.gas_limit).ok_or(TxError::InsufficientFunds)?;
    let start = journal.checkpoint();
    let account = journal.load_account(sender);
    let nonce = journal.nonce(account);
    if let Some(fault) = sender_fault(tx.nonce, nonce, journal.code(account).bytes()) {
        return Err(fault);
    }
    if !journal.covers(account, needed.required) {
        return Err(TxError::InsufficientFunds);
    }
    journal.debit(account, upfront);
    if !tx.is_create() {
        journal.set_nonce(account, nonce + 1);
    }
    warm_access_list(journal, tx);
    let given_back = if tx.tx_type == TxType::Eip7702 { apply_authorizations(journal, context.chain_id, tx) } else { 0 };
    let env = Env { chain_id: context.chain_id, block: context.block.clone(), tx: TxEnv { origin: *sender, gas_price, blob_hashes } };
    let message = Message { caller: *sender, to: tx.to, value: tx.value, input, gas_limit: tx.gas_limit - intrinsic.standard };
    let result = machine.transact(journal, &env, &context.precompiles, natives, &message);
    let success = result.status == ExitStatus::Success;
    let refund = given_back as i64 + if success { result.gas_refund } else { 0 };
    let gas = GasUse::plain(settle_gas(tx.gas_limit, result.gas_left, refund, intrinsic.floor));
    let tip = gas_price.sub(base_fee).mul_u64(gas.charged).0;
    let unspent = gas_price.mul_u64(tx.gas_limit - gas.charged).0;
    let paid = pay(journal, sender, unspent) && (!pays_coinbase || pay(journal, &context.block.coinbase, tip));
    if !paid {
        journal.revert(start);
        let _ = journal.take_logs();
        journal.end_tx();
        return Err(TxError::ImpossibleState);
    }
    let burned = journal.held_account(&context.block.coinbase).is_some_and(|coinbase| journal.account(coinbase).destroyed);
    let logs = journal.take_logs();
    journal.end_tx();
    let outcome = TxOutcome {
        success,
        gas_used: gas.charged,
        da_footprint: 0,
        logs: if success { logs } else { Vec::new() },
        deposit_nonce: None,
        deposit_receipt_version: None,
        created_address: if success { result.created_address } else { None },
        output: result.output,
    };
    Ok((outcome, gas, if burned { U256::ZERO } else { tip }))
}

fn pay<D: Database>(journal: &mut Journal<D>, address: &Address, amount: U256) -> bool {
    let account = journal.load_account(address);
    let (_, overflowed) = journal.account(account).info.balance.overflowing_add(amount);
    if !overflowed {
        journal.credit(account, amount);
    }
    !overflowed
}

pub fn take_touched<D: Database>(journal: &mut Journal<D>) -> Touched {
    let mut touched = Touched::default();
    for index in 0..journal.account_count() {
        let account = journal.account(index);
        touched.accounts.push(account.address);
        touched.slots.extend(account.slots.iter().map(|slot| (account.address, slot.key)));
    }
    touched.accounts.sort();
    touched.slots.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| if left.1.lt(right.1) { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater }));
    touched
}
