use chainspec::Fork;
use evm::Address;
use evm::BlockEnv;
use evm::Database;
use evm::Journal;
use evm::Log;
use evm::Machine;
use evm::NativeSet;
use evm::RecoverAuthority;
use evm::Spec;
use evm::B256;
use l1fee::L1BlockInfo;
use precompiles::BasePrecompiles;
use types::Transaction;
use u256::U256;

pub use crate::paying::credit_fees;
use crate::paying::Limits;
use crate::running::run_transaction;
use crate::running::sender_of;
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
    sender_of(tx, &SignatureRecoverer)
}

pub fn rollup_standing(spec: &Spec, chain_id: u64, most_gas: u64, tx: &Transaction) -> Result<evm::IntrinsicGas, TxError> {
    crate::validity::terms_of(spec, chain_id, U256::ZERO, most_gas, tx, tx.input()).map(|terms| terms.intrinsic)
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
    pub ethereum: bool,
}

impl BlockContext {
    pub fn ethereum(chain_id: u64, spec: Spec, block: BlockEnv) -> BlockContext {
        BlockContext {
            chain_id,
            fork: Fork::Bedrock,
            spec,
            block,
            precompiles: BasePrecompiles::ethereum(spec.fork),
            l1_info: None,
            ethereum: true,
        }
    }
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
    run_transaction(
        machine,
        journal,
        context,
        natives,
        tx,
        sender,
        Limits { gas: block_gas_remaining, footprint: block_da_footprint_remaining, size: known_size },
        defer_fee_credits,
    )
}
