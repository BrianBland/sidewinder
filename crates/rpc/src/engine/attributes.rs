use json::Value;
use json::Writer;
use payload::Withdrawal;
use std::sync::Arc;
use types::Bundle;

use crate::params::{arguments, array, data_into, fixed, flag, list, maybe, defaulted, number, object, quantity, Wrong};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ForkchoiceState {
    pub head_block_hash: [u8; 32],
    pub safe_block_hash: [u8; 32],
    pub finalized_block_hash: [u8; 32],
}

#[derive(Clone)]
pub struct PayloadAttributes {
    pub timestamp: u64,
    pub prev_randao: [u8; 32],
    pub suggested_fee_recipient: [u8; 20],
    pub withdrawals: Option<Vec<Withdrawal>>,
    pub parent_beacon_block_root: Option<[u8; 32]>,
    pub transactions: Bundle,
    pub no_tx_pool: bool,
    pub gas_limit: Option<u64>,
    pub eip1559_params: Option<[u8; 8]>,
    pub min_base_fee: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AttributeForks {
    pub canyon: bool,
    pub ecotone: bool,
    pub holocene: bool,
    pub jovian: bool,
}

pub fn check_attributes(attributes: &PayloadAttributes, forks: AttributeForks) -> Result<(), &'static str> {
    if attributes.gas_limit.is_none() {
        return Err("gasLimit parameter is required");
    }
    match &attributes.withdrawals {
        Some(_) if !forks.canyon => return Err("invalid withdrawals: withdrawals before canyon"),
        Some(list) if !list.is_empty() => return Err("invalid withdrawals: withdrawals must be empty"),
        None if forks.canyon => return Err("invalid withdrawals: missing withdrawals after canyon"),
        _ => {}
    }
    match attributes.parent_beacon_block_root {
        Some(_) if !forks.ecotone => return Err("invalid parent beacon block root: present before ecotone"),
        None if forks.ecotone => return Err("invalid parent beacon block root: missing after ecotone"),
        _ => {}
    }
    match attributes.eip1559_params {
        Some(params) => {
            if !forks.holocene {
                return Err("eip1559Params not supported prior to holocene");
            }
            let denominator = u32::from_be_bytes([params[0], params[1], params[2], params[3]]);
            let elasticity = u32::from_be_bytes([params[4], params[5], params[6], params[7]]);
            if denominator == 0 && elasticity != 0 {
                return Err("eip1559Params cannot have a zero denominator unless elasticity is also zero");
            }
        }
        None if forks.holocene => return Err("eip1559Params required after holocene"),
        None => {}
    }
    match attributes.min_base_fee {
        Some(_) if !forks.jovian => return Err("minBaseFee not supported prior to jovian"),
        None if forks.jovian => return Err("minBaseFee required after jovian"),
        _ => {}
    }
    Ok(())
}

pub struct ForkchoiceUpdatedRequest {
    pub state: ForkchoiceState,
    pub attributes: Option<PayloadAttributes>,
}

pub fn forkchoice_state(value: Option<Value>) -> Result<ForkchoiceState, Wrong> {
    let state = object(value)?;
    Ok(ForkchoiceState {
        head_block_hash: fixed(state.get(b"headBlockHash"))?,
        safe_block_hash: fixed(state.get(b"safeBlockHash"))?,
        finalized_block_hash: fixed(state.get(b"finalizedBlockHash"))?,
    })
}

fn withdrawal(value: Option<Value>) -> Result<Withdrawal, Wrong> {
    let withdrawal = object(value)?;
    Ok(Withdrawal {
        index: quantity(withdrawal.get(b"index"))?,
        validator_index: quantity(withdrawal.get(b"validatorIndex"))?,
        address: fixed(withdrawal.get(b"address"))?,
        amount: quantity(withdrawal.get(b"amount"))?,
    })
}

pub fn withdrawals(value: Option<Value>) -> Result<Vec<Withdrawal>, Wrong> {
    list(value, usize::MAX, withdrawal)
}

pub fn transactions(value: Option<Value>) -> Result<Bundle, Wrong> {
    let listed = array(value, usize::MAX)?;
    let mut bytes: Vec<u8> = Vec::with_capacity(listed.raw().len() / 2);
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(listed.len());
    let mut items = listed.iter_array();
    while let Some(item) = items.next() {
        let start = bytes.len();
        data_into(Some(item), &mut bytes)?;
        spans.push((start, bytes.len()));
    }
    Ok(Bundle::new(Arc::new(bytes), spans))
}

pub fn payload_attributes(value: Option<Value>) -> Result<PayloadAttributes, Wrong> {
    let asked = object(value)?;
    Ok(PayloadAttributes {
        timestamp: quantity(asked.get(b"timestamp"))?,
        prev_randao: fixed(asked.get(b"prevRandao"))?,
        suggested_fee_recipient: fixed(asked.get(b"suggestedFeeRecipient"))?,
        withdrawals: maybe(asked.get(b"withdrawals"), withdrawals)?,
        parent_beacon_block_root: maybe(asked.get(b"parentBeaconBlockRoot"), fixed)?,
        transactions: defaulted(asked.get(b"transactions"), transactions, types::Bundle::default())?,
        no_tx_pool: defaulted(asked.get(b"noTxPool"), flag, false)?,
        gas_limit: maybe(asked.get(b"gasLimit"), quantity)?,
        eip1559_params: maybe(asked.get(b"eip1559Params"), fixed)?,
        min_base_fee: maybe(asked.get(b"minBaseFee"), number)?,
    })
}

pub fn decode_forkchoice_updated(params: Option<Value>) -> Result<ForkchoiceUpdatedRequest, Wrong> {
    let [state, asked] = arguments(params, 1)?;
    Ok(ForkchoiceUpdatedRequest { state: forkchoice_state(state)?, attributes: maybe(asked, payload_attributes)? })
}

pub fn write_withdrawal(writer: &mut Writer, withdrawal: &Withdrawal) {
    writer.begin_object();
    writer.quantity_field(b"index", withdrawal.index);
    writer.quantity_field(b"validatorIndex", withdrawal.validator_index);
    writer.hex_field(b"address", withdrawal.address.as_slice());
    writer.quantity_field(b"amount", withdrawal.amount);
    writer.end_object();
}

pub fn put_withdrawal(out: &mut Vec<u8>, withdrawal: &Withdrawal) {
    let entry = rlp::begin_list(out);
    rlp::encode_u64(out, withdrawal.index);
    rlp::encode_u64(out, withdrawal.validator_index);
    rlp::encode_bytes(out, withdrawal.address.as_slice());
    rlp::encode_u64(out, withdrawal.amount);
    rlp::end_list(out, entry);
}

pub fn payload_id(parent: &[u8; 32], attributes: &PayloadAttributes, version: u8) -> [u8; 8] {
    let mut hasher = sha256::Sha256::new();
    hasher.update(parent.as_slice());
    hasher.update(attributes.timestamp.to_be_bytes().as_slice());
    hasher.update(attributes.prev_randao.as_slice());
    hasher.update(attributes.suggested_fee_recipient.as_slice());
    if let Some(withdrawals) = &attributes.withdrawals {
        let mut listed: Vec<u8> = Vec::new();
        for withdrawal in withdrawals.iter() {
            put_withdrawal(&mut listed, withdrawal);
        }
        let mut header: Vec<u8> = Vec::new();
        rlp::encode_list_header(&mut header, listed.len());
        hasher.update(header.as_slice());
        hasher.update(listed.as_slice());
    }
    if let Some(root) = attributes.parent_beacon_block_root {
        hasher.update(root.as_slice());
    }
    if attributes.no_tx_pool || !attributes.transactions.is_empty() {
        hasher.update(&[attributes.no_tx_pool as u8]);
        hasher.update((attributes.transactions.len() as u64).to_be_bytes().as_slice());
        for transaction in attributes.transactions.iter() {
            hasher.update(keccak::keccak256(transaction).as_slice());
        }
    }
    if let Some(limit) = attributes.gas_limit {
        hasher.update(limit.to_be_bytes().as_slice());
    }
    if let Some(params) = attributes.eip1559_params {
        hasher.update(params.as_slice());
    }
    if let Some(fee) = attributes.min_base_fee {
        hasher.update(fee.to_be_bytes().as_slice());
    }
    let digest = hasher.finalize();
    [version, digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]]
}
