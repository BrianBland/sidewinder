use chainspec::Fork;
use evm::Address;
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

use crate::ending::conclude;
use crate::ending::fail_deposit;
use crate::ending::failed_deposit;
use crate::ending::open_deposit;
use crate::ending::Ran;
use crate::listing::apply_authorizations;
use crate::listing::warm_access_list;
pub use crate::paying::credit_fees;
use crate::paying::admit;
use crate::paying::receipt_version;
use crate::paying::settle_gas;
use crate::paying::Limits;
use crate::validity::deposit_terms;
use crate::validity::signature_in_range;
pub use crate::validity::evm_spec_for;
pub use crate::validity::TxError;
pub use crate::validity::TX_GAS_LIMIT_CAP;

pub const DEPOSIT_RECEIPT_VERSION: u64 = 1;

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
    if !signature_in_range(&signature.r, &signature.s) {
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
                            if signature_in_range(&signature.r, &signature.s) {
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

#[derive(Clone)]
pub struct BlockContext {
    pub chain_id: u64,
    pub fork: Fork,
    pub spec: Spec,
    pub block: BlockEnv,
    pub precompiles: BasePrecompiles,
    pub l1_info: Option<L1BlockInfo>,
}

pub use crate::fees::FeeCredits;
pub(crate) use crate::fees::checked_add;
pub(crate) use crate::fees::times_gas;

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

fn env_for(context: &BlockContext, origin: &Address, gas_price: U256) -> Env {
    Env {
        chain_id: context.chain_id,
        block: context.block.clone(),
        tx: TxEnv { origin: *origin, gas_price, blob_hashes: Vec::new() },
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
    let terms = deposit_terms(&context.spec, tx, input);
    let mut halted = terms.is_none();
    let mut success = false;
    let mut gas_used = tx.gas_limit;
    let mut created_address: Option<Address> = None;
    let mut output: Vec<u8> = Vec::new();
    if let Some(intrinsic) = terms {
        open_deposit(journal, sender_account, mint, if tx.is_create() { None } else { Some(nonce + 1) });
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
        fail_deposit(journal, start, &sender, nonce, mint);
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

pub fn credit_fees_commit<D: Database>(journal: &mut Journal<D>, coinbase: &Address, fees: &FeeCredits) {
    for entry in crate::fees::vault_credits(*coinbase, fees) {
        credit_commit(journal, &entry.recipient, entry.amount);
    }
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
    if tx.is_deposit() {
        if tx.gas_limit > block_gas_remaining {
            return Err(TxError::GasLimitAboveBlockRemainder);
        }
        return Ok((execute_deposit(machine, journal, context, natives, tx), None));
    }
    let base_fee = context.block.basefee;
    let input = tx.input();
    let limits = Limits { gas: block_gas_remaining, footprint: block_da_footprint_remaining, size: known_size };
    let paid =
        admit(journal, context.fork, &context.spec, context.chain_id, base_fee, context.l1_info.as_ref(), limits, tx, input, sender)?;
    let info = match &context.l1_info {
        Some(info) => info,
        None => return Err(TxError::MissingL1Info),
    };
    warm_access_list(journal, tx);
    let mut refund_counter: i64 = 0;
    if tx.tx_type == TxType::Eip7702 {
        refund_counter += apply_authorizations(journal, context.chain_id, tx) as i64;
    }
    let env = env_for(context, sender, paid.gas_price);
    let message =
        Message { caller: *sender, to: tx.to, value: tx.value, input, gas_limit: tx.gas_limit - paid.intrinsic.standard };
    let result = machine.transact(journal, &env, &context.precompiles, natives, &message);
    let success = result.status == ExitStatus::Success;
    if success {
        refund_counter += result.gas_refund;
    }
    let ran = Ran { success, gas_left: result.gas_left, refund: refund_counter };
    let (gas_used, logs, deferred) =
        conclude(journal, context.fork, info, base_fee, &context.block.coinbase, tx, sender, paid, ran, defer_fee_credits);
    Ok((
        TxOutcome {
            success,
            gas_used,
            da_footprint: paid.da_footprint,
            logs,
            deposit_nonce: None,
            deposit_receipt_version: None,
            created_address: result.created_address,
            output: result.output,
        },
        deferred,
    ))
}
