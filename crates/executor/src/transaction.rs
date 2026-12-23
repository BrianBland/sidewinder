use chainspec::EvmSpec;
use chainspec::Feature;
use chainspec::Fork;
use evm::apply_authorization;
use evm::intrinsic_gas;
use evm::Address;
use evm::AuthOutcome;
use evm::Authorization;
use evm::BlockEnv;
use evm::Database;
use evm::Env;
use evm::ExitStatus;
use evm::Journal;
use evm::Log;
use evm::Machine;
use evm::Message;
use evm::NativeSet;
use evm::RecoverAuthority;
use evm::Spec;
use evm::TxEnv;
use evm::B256;
use l1fee::L1BlockInfo;
use precompiles::BasePrecompiles;
use types::Transaction;
use types::TxType;
use u256::U256;

pub const TX_GAS_LIMIT_CAP: u64 = 16_777_216;
pub const DEPOSIT_RECEIPT_VERSION: u64 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TxError {
    Malformed,
    UnsupportedFork,
    UnsupportedType,
    InvalidSignature,
    ChainIdMismatch,
    GasLimitAboveBlockRemainder,
    GasLimitAboveCap,
    DaFootprintAboveBlockRemainder,
    FeeCapBelowBaseFee,
    TipAboveFeeCap,
    IntrinsicGasAboveLimit,
    InitcodeTooLarge,
    NonceMismatch,
    NonceOverflow,
    SenderHasCode,
    InsufficientFunds,
    EmptyAuthorizationList,
    AuthorizationCreate,
    MissingL1Info,
}

pub struct SignatureRecoverer;

impl RecoverAuthority for SignatureRecoverer {
    fn recover(&self, digest: &B256, y_parity: u8, r: &U256, s: &U256) -> Option<Address> {
        let r_bytes = r.to_be_bytes();
        let s_bytes = s.to_be_bytes();
        secp256k1::recover_address(digest, &r_bytes, &s_bytes, y_parity)
    }
}

pub fn recover_sender(tx: &Transaction) -> Option<Address> {
    if tx.is_deposit() {
        return Some(tx.from);
    }
    let digest = match tx.signing_hash() {
        Some(digest) => digest,
        None => return None,
    };
    let signature = match tx.signature() {
        Some(signature) => signature,
        None => return None,
    };
    if !secp256k1::is_low_s(&signature.s) {
        return None;
    }
    secp256k1::recover_address(&digest, &signature.r, &signature.s, signature.recovery_id)
}

pub fn recover_senders(raws: &[&[u8]]) -> Vec<Option<Address>> {
    let mut out: Vec<Option<Address>> = Vec::with_capacity(raws.len());
    let mut inputs: Vec<secp256k1::RecoverInput> = Vec::with_capacity(raws.len());
    let mut slots: Vec<usize> = Vec::with_capacity(raws.len());
    let mut index = 0usize;
    while index < raws.len() {
        out.push(None);
        match types::decode(raws[index]) {
            Ok(tx) => {
                if tx.is_deposit() {
                    out[index] = Some(tx.from);
                } else {
                    match (tx.signing_hash(), tx.signature()) {
                        (Some(digest), Some(signature)) => {
                            if secp256k1::is_low_s(&signature.s) {
                                inputs.push(secp256k1::RecoverInput {
                                    msg_hash: digest,
                                    r: signature.r,
                                    s: signature.s,
                                    recid: signature.recovery_id,
                                });
                                slots.push(index);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Err(_) => {}
        }
        index += 1;
    }
    let recovered = secp256k1::recover_many(inputs.as_slice());
    let mut at = 0usize;
    while at < slots.len() {
        out[slots[at]] = recovered[at];
        at += 1;
    }
    out
}

pub fn evm_spec_for(fork: Fork) -> Option<Spec> {
    let mut spec = match fork.evm_spec() {
        EvmSpec::Merge => Spec::merge(),
        EvmSpec::Shanghai => Spec::shanghai(),
        EvmSpec::Cancun => Spec::cancun(),
        EvmSpec::Prague => Spec::prague(),
        EvmSpec::Osaka => Spec::osaka(),
    };
    spec.eip7610_storage_collision = false;
    spec.eip7825_tx_gas_cap = fork.has(Feature::TransactionGasLimitCap);
    Some(spec)
}

#[derive(Clone)]
pub struct BlockContext {
    pub chain_id: u64,
    pub fork: Fork,
    pub spec: Spec,
    pub block: BlockEnv,
    pub precompiles: BasePrecompiles,
    pub l1_info: Option<L1BlockInfo>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FeeCredits {
    pub tip: U256,
    pub l1: U256,
    pub base: U256,
    pub operator: U256,
}

impl FeeCredits {
    pub fn none() -> FeeCredits {
        FeeCredits { tip: U256::ZERO, l1: U256::ZERO, base: U256::ZERO, operator: U256::ZERO }
    }
}

#[derive(Clone)]
pub struct TxOutcome {
    pub success: bool,
    pub gas_used: u64,
    pub da_footprint: u64,
    pub logs: Vec<Log>,
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
    pub created_address: Option<Address>,
    pub output: Vec<u8>,
}

pub(crate) fn times_gas(price: U256, gas: u64) -> Option<U256> {
    let (product, carry) = price.mul_u64(gas);
    if carry != 0 {
        None
    } else {
        Some(product)
    }
}

pub(crate) fn checked_add(left: U256, right: U256) -> Option<U256> {
    let (sum, overflowed) = left.overflowing_add(right);
    if overflowed {
        None
    } else {
        Some(sum)
    }
}

fn settle_gas(gas_limit: u64, gas_left: u64, refund_counter: i64, floor: u64) -> u64 {
    let mut used = gas_limit - gas_left;
    let mut refund: u64 = 0;
    if refund_counter > 0 {
        refund = refund_counter as u64;
    }
    if refund > used / 5 {
        refund = used / 5;
    }
    used -= refund;
    if used < floor {
        used = floor;
    }
    used
}

fn warm_access_list<D: Database>(journal: &mut Journal<D>, tx: &Transaction) {
    let mut cursor = tx.access_list();
    loop {
        let entry = match cursor.next() {
            Some(entry) => entry,
            None => break,
        };
        let _ = journal.warm_address(&entry.address);
        let count = entry.storage_key_count();
        let mut index: usize = 0;
        while index < count {
            let key = entry.storage_key(index);
            journal.warm_slot(&entry.address, U256::from_be_bytes(&key));
            index += 1;
        }
    }
}

fn apply_authorizations<D: Database>(journal: &mut Journal<D>, chain_id: u64, tx: &Transaction) -> i64 {
    let mut refund: i64 = 0;
    let recoverer = SignatureRecoverer;
    let mut cursor = tx.authorizations();
    loop {
        let item = match cursor.next() {
            Some(item) => item,
            None => break,
        };
        let authorization = Authorization {
            chain_id: item.chain_id,
            address: item.address,
            nonce: item.nonce,
            y_parity: item.y_parity,
            r: U256::from_be_bytes(&item.r),
            s: U256::from_be_bytes(&item.s),
        };
        match apply_authorization(journal, chain_id, &authorization, &recoverer) {
            AuthOutcome::Applied { authority: _, refund: amount } => {
                refund += amount as i64;
            }
            AuthOutcome::Invalid => {}
        }
    }
    refund
}

fn env_for(context: &BlockContext, origin: &Address, gas_price: U256) -> Env {
    Env {
        chain_id: context.chain_id,
        block: context.block.clone(),
        tx: TxEnv { origin: *origin, gas_price, blob_hashes: Vec::new() },
    }
}

fn receipt_version(fork: Fork) -> Option<u64> {
    if fork.has(Feature::DepositReceiptVersion) {
        Some(DEPOSIT_RECEIPT_VERSION)
    } else {
        None
    }
}

fn failed_deposit(gas_limit: u64, nonce: u64, version: Option<u64>) -> TxOutcome {
    TxOutcome {
        success: false,
        gas_used: gas_limit,
        da_footprint: 0,
        logs: Vec::new(),
        deposit_nonce: Some(nonce),
        deposit_receipt_version: version,
        created_address: None,
        output: Vec::new(),
    }
}

fn execute_deposit<D: Database, N: NativeSet>(
    machine: &mut Machine,
    journal: &mut Journal<D>,
    context: &BlockContext,
    natives: &N,
    tx: &Transaction,
) -> TxOutcome {
    let sender = tx.from;
    let mint = U256::from_u128(tx.mint);
    let sender_account = journal.load_account(&sender);
    let nonce = journal.nonce(sender_account);
    let start = journal.checkpoint();
    let input = tx.input();
    let intrinsic = intrinsic_gas(
        &context.spec,
        input,
        tx.is_create(),
        tx.access_list_addresses as u64,
        tx.access_list_storage_keys as u64,
        0,
    );
    let mut valid = !tx.is_system_tx;
    if tx.gas_limit < intrinsic.standard || tx.gas_limit < intrinsic.floor {
        valid = false;
    }
    if tx.is_create() && input.len() > context.spec.max_initcode_size {
        valid = false;
    }
    let mut halted = !valid;
    let mut success = false;
    let mut gas_used = tx.gas_limit;
    let mut created_address: Option<Address> = None;
    let mut output: Vec<u8> = Vec::new();
    if valid {
        let (credited, overflowed) = journal.balance(sender_account).overflowing_add(mint);
        let balance = if overflowed { U256([0xffff_ffff_ffff_ffff; 4]) } else { credited };
        journal.touch(sender_account);
        journal.set_balance(sender_account, balance);
        if !tx.is_create() {
            journal.set_nonce(sender_account, nonce + 1);
        }
        warm_access_list(journal, tx);
        let env = env_for(context, &sender, U256::ZERO);
        let message = Message {
            caller: sender,
            to: tx.to,
            value: tx.value,
            input,
            gas_limit: tx.gas_limit - intrinsic.standard,
        };
        let result = machine.transact(journal, &env, &context.precompiles, natives, &message);
        match result.status {
            ExitStatus::Halt(_) => {
                halted = true;
            }
            ExitStatus::Success => {
                success = true;
                gas_used = settle_gas(tx.gas_limit, result.gas_left, result.gas_refund, intrinsic.floor);
                created_address = result.created_address;
                output = result.output;
            }
            ExitStatus::Revert => {
                gas_used = settle_gas(tx.gas_limit, result.gas_left, 0, intrinsic.floor);
                output = result.output;
            }
        }
    }
    if halted {
        journal.revert(start);
        let _ = journal.take_logs();
        let account = journal.load_account(&sender);
        journal.set_nonce(account, nonce + 1);
        journal.add_balance(account, mint);
        journal.end_tx();
        return failed_deposit(tx.gas_limit, nonce, receipt_version(context.fork));
    }
    let logs = journal.take_logs();
    journal.end_tx();
    TxOutcome {
        success,
        gas_used,
        da_footprint: 0,
        logs,
        deposit_nonce: Some(nonce),
        deposit_receipt_version: receipt_version(context.fork),
        created_address,
        output,
    }
}

pub fn execute_transaction<D: Database, N: NativeSet>(
    machine: &mut Machine,
    journal: &mut Journal<D>,
    context: &BlockContext,
    natives: &N,
    tx: &Transaction,
    sender: &Address,
    block_gas_remaining: u64,
    block_da_footprint_remaining: u64,
) -> Result<TxOutcome, TxError> {
    match execute_with_fees(
        machine,
        journal,
        context,
        natives,
        tx,
        sender,
        block_gas_remaining,
        block_da_footprint_remaining,
        false,
        None,
    ) {
        Ok((outcome, _)) => Ok(outcome),
        Err(error) => Err(error),
    }
}

pub fn credit_fees<D: Database>(journal: &mut Journal<D>, coinbase: &Address, fees: &FeeCredits) {
    credit(journal, coinbase, fees.tip);
    credit(journal, &chainspec::L1_FEE_VAULT, fees.l1);
    credit(journal, &chainspec::BASE_FEE_VAULT, fees.base);
    credit(journal, &chainspec::OPERATOR_FEE_VAULT, fees.operator);
}

pub fn credit_fees_commit<D: Database>(journal: &mut Journal<D>, coinbase: &Address, fees: &FeeCredits) {
    credit_commit(journal, coinbase, fees.tip);
    credit_commit(journal, &chainspec::L1_FEE_VAULT, fees.l1);
    credit_commit(journal, &chainspec::BASE_FEE_VAULT, fees.base);
    credit_commit(journal, &chainspec::OPERATOR_FEE_VAULT, fees.operator);
}

fn credit_commit<D: Database>(journal: &mut Journal<D>, address: &Address, amount: U256) {
    let account = journal.load_account_commit(address, None);
    journal.commit_credit(account, amount);
}

pub fn execute_with_fees<D: Database, N: NativeSet>(
    machine: &mut Machine,
    journal: &mut Journal<D>,
    context: &BlockContext,
    natives: &N,
    tx: &Transaction,
    sender: &Address,
    block_gas_remaining: u64,
    block_da_footprint_remaining: u64,
    defer_fee_credits: bool,
    known_size: Option<u32>,
) -> Result<(TxOutcome, Option<FeeCredits>), TxError> {
    if tx.gas_limit > block_gas_remaining {
        return Err(TxError::GasLimitAboveBlockRemainder);
    }
    if tx.is_deposit() {
        return Ok((execute_deposit(machine, journal, context, natives, tx), None));
    }
    match tx.tx_type {
        TxType::Eip4844 => return Err(TxError::UnsupportedType),
        TxType::Eip7702 => {
            if !context.spec.eip7702_delegation {
                return Err(TxError::UnsupportedType);
            }
            if tx.is_create() {
                return Err(TxError::AuthorizationCreate);
            }
            if tx.authorization_count == 0 {
                return Err(TxError::EmptyAuthorizationList);
            }
        }
        _ => {}
    }
    match tx.chain_id {
        Some(chain_id) => {
            if chain_id != context.chain_id {
                return Err(TxError::ChainIdMismatch);
            }
        }
        None => {}
    }
    if context.spec.eip7825_tx_gas_cap && tx.gas_limit > TX_GAS_LIMIT_CAP {
        return Err(TxError::GasLimitAboveCap);
    }
    let base_fee = context.block.basefee;
    let gas_price = match tx.effective_gas_price(base_fee) {
        Some(price) => price,
        None => return Err(TxError::FeeCapBelowBaseFee),
    };
    if tx.uses_fee_market() && tx.max_fee_per_gas.lt(tx.max_priority_fee_per_gas) {
        return Err(TxError::TipAboveFeeCap);
    }
    let input = tx.input();
    let intrinsic = intrinsic_gas(
        &context.spec,
        input,
        tx.is_create(),
        tx.access_list_addresses as u64,
        tx.access_list_storage_keys as u64,
        tx.authorization_count as u64,
    );
    if tx.gas_limit < intrinsic.standard || tx.gas_limit < intrinsic.floor {
        return Err(TxError::IntrinsicGasAboveLimit);
    }
    if tx.is_create() && input.len() > context.spec.max_initcode_size {
        return Err(TxError::InitcodeTooLarge);
    }
    let info = match &context.l1_info {
        Some(info) => info,
        None => return Err(TxError::MissingL1Info),
    };
    let size = if context.fork.has(Feature::FastLzL1Fees) { Some(known_size.unwrap_or_else(|| l1fee::fastlz_size(tx.raw))) } else { None };
    let mut da_footprint: u64 = 0;
    if let (true, Some(size)) = (context.fork.has(Feature::DaFootprint), size) {
        da_footprint = l1fee::da_footprint_from_fastlz_size(size, info.da_footprint_gas_scalar);
        if da_footprint > block_da_footprint_remaining {
            return Err(TxError::DaFootprintAboveBlockRemainder);
        }
    }
    let sender_account = journal.load_account(sender);
    let nonce = journal.nonce(sender_account);
    if nonce != tx.nonce {
        return Err(TxError::NonceMismatch);
    }
    if nonce == 0xffff_ffff_ffff_ffff {
        return Err(TxError::NonceOverflow);
    }
    let sender_code = journal.code(sender_account);
    if !sender_code.is_empty() {
        match sender_code.delegation_target() {
            Some(_) => {}
            None => return Err(TxError::SenderHasCode),
        }
    }
    let l1_cost = U256::from_be_bytes(&match size {
        Some(size) => l1fee::l1_data_fee_from_fastlz_size(info, tx.raw, size),
        None => l1fee::l1_data_fee(info, tx.raw, context.fork),
    });
    let operator_charge = if context.fork.has(Feature::OperatorFee) {
        U256::from_u128(l1fee::operator_fee_charge(info, tx.raw, tx.gas_limit, context.fork))
    } else {
        U256::ZERO
    };
    let additional_cost = match checked_add(l1_cost, operator_charge) {
        Some(cost) => cost,
        None => return Err(TxError::InsufficientFunds),
    };
    let max_gas_cost = match times_gas(tx.max_fee_per_gas, tx.gas_limit) {
        Some(cost) => cost,
        None => return Err(TxError::InsufficientFunds),
    };
    let max_spend = match checked_add(max_gas_cost, tx.value) {
        Some(cost) => cost,
        None => return Err(TxError::InsufficientFunds),
    };
    let required = match checked_add(additional_cost, max_spend) {
        Some(cost) => cost,
        None => return Err(TxError::InsufficientFunds),
    };
    if !journal.covers(sender_account, required) {
        return Err(TxError::InsufficientFunds);
    }
    let gas_cost = match times_gas(gas_price, tx.gas_limit) {
        Some(cost) => cost,
        None => return Err(TxError::InsufficientFunds),
    };
    journal.touch(sender_account);
    journal.debit(sender_account, additional_cost.add(gas_cost));
    if !tx.is_create() {
        journal.set_nonce(sender_account, nonce + 1);
    }
    warm_access_list(journal, tx);
    let mut refund_counter: i64 = 0;
    if tx.tx_type == TxType::Eip7702 {
        refund_counter += apply_authorizations(journal, context.chain_id, tx);
    }
    let env = env_for(context, sender, gas_price);
    let message =
        Message { caller: *sender, to: tx.to, value: tx.value, input, gas_limit: tx.gas_limit - intrinsic.standard };
    let result = machine.transact(journal, &env, &context.precompiles, natives, &message);
    let success = result.status == ExitStatus::Success;
    if success {
        refund_counter += result.gas_refund;
    }
    let gas_used = settle_gas(tx.gas_limit, result.gas_left, refund_counter, intrinsic.floor);
    let mut reimbursement = match times_gas(gas_price, tx.gas_limit - gas_used) {
        Some(amount) => amount,
        None => U256::ZERO,
    };
    if context.fork.has(Feature::OperatorFee) {
        let refund = l1fee::operator_fee_refund(info, tx.gas_limit, gas_used, context.fork);
        reimbursement = reimbursement.add(U256::from_u128(refund));
    }
    let sender_account = journal.load_account(sender);
    journal.credit(sender_account, reimbursement);
    let tip = gas_price.sub(base_fee);
    let tip_amount = match times_gas(tip, gas_used) {
        Some(amount) => amount,
        None => U256::ZERO,
    };
    let base_fee_amount = match times_gas(base_fee, gas_used) {
        Some(amount) => amount,
        None => U256::ZERO,
    };
    let operator_amount = if context.fork.has(Feature::OperatorFee) {
        U256::from_u128(l1fee::operator_fee(info, gas_used, context.fork))
    } else {
        U256::ZERO
    };
    let fees = FeeCredits { tip: tip_amount, l1: l1_cost, base: base_fee_amount, operator: operator_amount };
    let deferred = if defer_fee_credits {
        Some(fees)
    } else {
        credit_fees(journal, &context.block.coinbase, &fees);
        None
    };
    let logs = if success { journal.take_logs() } else { Vec::new() };
    if !success {
        let _ = journal.take_logs();
    }
    journal.end_tx();
    Ok((
        TxOutcome {
            success,
            gas_used,
            da_footprint,
            logs,
            deposit_nonce: None,
            deposit_receipt_version: None,
            created_address: result.created_address,
            output: result.output,
        },
        deferred,
    ))
}

fn credit<D: Database>(journal: &mut Journal<D>, address: &Address, amount: U256) {
    let account = journal.load_account(address);
    journal.touch(account);
    journal.add_balance(account, amount);
}
