use crate::error::Error;
use crate::field;
use crate::field::ByteList;
use json::Kind;
use json::Value;
use json::Writer;
use payload::Withdrawal;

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
    pub transactions: Option<ByteList>,
    pub no_tx_pool: Option<bool>,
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

pub fn check_attributes(attributes: &PayloadAttributes, forks: AttributeForks) -> Result<(), &'static [u8]> {
    if attributes.gas_limit.is_none() {
        return Err(b"gasLimit parameter is required");
    }
    match &attributes.withdrawals {
        Some(_) if !forks.canyon => return Err(b"invalid withdrawals: withdrawals before canyon"),
        Some(list) if !list.is_empty() => return Err(b"invalid withdrawals: withdrawals must be empty"),
        None if forks.canyon => return Err(b"invalid withdrawals: missing withdrawals after canyon"),
        _ => {}
    }
    match attributes.parent_beacon_block_root {
        Some(_) if !forks.ecotone => return Err(b"invalid parent beacon block root: present before ecotone"),
        None if forks.ecotone => return Err(b"invalid parent beacon block root: missing after ecotone"),
        _ => {}
    }
    match attributes.eip1559_params {
        Some(params) => {
            if !forks.holocene {
                return Err(b"eip1559Params not supported prior to holocene");
            }
            let denominator = u32::from_be_bytes([params[0], params[1], params[2], params[3]]);
            let elasticity = u32::from_be_bytes([params[4], params[5], params[6], params[7]]);
            if denominator == 0 && elasticity != 0 {
                return Err(b"eip1559Params cannot have a zero denominator unless elasticity is also zero");
            }
        }
        None if forks.holocene => return Err(b"eip1559Params required after holocene"),
        None => {}
    }
    match attributes.min_base_fee {
        Some(_) if !forks.jovian => return Err(b"minBaseFee not supported prior to jovian"),
        None if forks.jovian => return Err(b"minBaseFee required after jovian"),
        _ => {}
    }
    Ok(())
}

pub struct ForkchoiceUpdatedRequest {
    pub state: ForkchoiceState,
    pub attributes: Option<PayloadAttributes>,
}

pub fn decode_forkchoice_state(value: Value) -> Result<ForkchoiceState, Error> {
    field::object(value)?;
    Ok(ForkchoiceState {
        head_block_hash: field::fixed::<32>(field::member(value, b"headBlockHash")?)?,
        safe_block_hash: field::fixed::<32>(field::member(value, b"safeBlockHash")?)?,
        finalized_block_hash: field::fixed::<32>(field::member(value, b"finalizedBlockHash")?)?,
    })
}

pub fn write_forkchoice_state(writer: &mut Writer, state: &ForkchoiceState) {
    writer.begin_object();
    writer.key(b"headBlockHash");
    writer.hex_bytes(state.head_block_hash.as_slice());
    writer.key(b"safeBlockHash");
    writer.hex_bytes(state.safe_block_hash.as_slice());
    writer.key(b"finalizedBlockHash");
    writer.hex_bytes(state.finalized_block_hash.as_slice());
    writer.end_object();
}

pub fn decode_withdrawal(value: Value) -> Result<Withdrawal, Error> {
    field::object(value)?;
    Ok(Withdrawal {
        index: field::quantity(field::member(value, b"index")?)?,
        validator_index: field::quantity(field::member(value, b"validatorIndex")?)?,
        address: field::fixed::<20>(field::member(value, b"address")?)?,
        amount: field::quantity(field::member(value, b"amount")?)?,
    })
}

pub fn write_withdrawal(writer: &mut Writer, withdrawal: &Withdrawal) {
    writer.begin_object();
    writer.key(b"index");
    writer.quantity_u64(withdrawal.index);
    writer.key(b"validatorIndex");
    writer.quantity_u64(withdrawal.validator_index);
    writer.key(b"address");
    writer.hex_bytes(withdrawal.address.as_slice());
    writer.key(b"amount");
    writer.quantity_u64(withdrawal.amount);
    writer.end_object();
}

fn decode_withdrawals(value: Value) -> Result<Vec<Withdrawal>, Error> {
    if value.kind() != Kind::Array {
        return Err(Error::ExpectedArray);
    }
    let mut withdrawals: Vec<Withdrawal> = Vec::with_capacity(value.len());
    let mut cursor = value.iter_array();
    loop {
        match cursor.next() {
            Some(item) => withdrawals.push(decode_withdrawal(item)?),
            None => break,
        }
    }
    Ok(withdrawals)
}

fn number_or_quantity(value: Value) -> Result<u64, Error> {
    if value.kind() == Kind::Number {
        return match value.as_u64() {
            Some(number) => Ok(number),
            None => Err(Error::BadNumber),
        };
    }
    field::quantity(value)
}

pub fn decode_payload_attributes(value: Value) -> Result<PayloadAttributes, Error> {
    field::object(value)?;
    let withdrawals = match field::optional(value, b"withdrawals") {
        Some(list) => Some(decode_withdrawals(list)?),
        None => None,
    };
    let parent_beacon_block_root = match field::optional(value, b"parentBeaconBlockRoot") {
        Some(root) => Some(field::fixed::<32>(root)?),
        None => None,
    };
    let transactions = match field::optional(value, b"transactions") {
        Some(list) => Some(ByteList::decode(list)?),
        None => None,
    };
    let no_tx_pool = match field::optional(value, b"noTxPool") {
        Some(flag) => Some(field::boolean(flag)?),
        None => None,
    };
    let gas_limit = match field::optional(value, b"gasLimit") {
        Some(limit) => Some(field::quantity(limit)?),
        None => None,
    };
    let eip1559_params = match field::optional(value, b"eip1559Params") {
        Some(params) => Some(field::fixed::<8>(params)?),
        None => None,
    };
    let min_base_fee = match field::optional(value, b"minBaseFee") {
        Some(fee) => Some(number_or_quantity(fee)?),
        None => None,
    };
    Ok(PayloadAttributes {
        timestamp: field::quantity(field::member(value, b"timestamp")?)?,
        prev_randao: field::fixed::<32>(field::member(value, b"prevRandao")?)?,
        suggested_fee_recipient: field::fixed::<20>(field::member(value, b"suggestedFeeRecipient")?)?,
        withdrawals,
        parent_beacon_block_root,
        transactions,
        no_tx_pool,
        gas_limit,
        eip1559_params,
        min_base_fee,
    })
}

pub fn write_payload_attributes(writer: &mut Writer, attributes: &PayloadAttributes) {
    writer.begin_object();
    writer.key(b"timestamp");
    writer.quantity_u64(attributes.timestamp);
    writer.key(b"prevRandao");
    writer.hex_bytes(attributes.prev_randao.as_slice());
    writer.key(b"suggestedFeeRecipient");
    writer.hex_bytes(attributes.suggested_fee_recipient.as_slice());
    match &attributes.withdrawals {
        Some(withdrawals) => {
            writer.key(b"withdrawals");
            writer.begin_array();
            let mut index: usize = 0;
            while index < withdrawals.len() {
                write_withdrawal(writer, &withdrawals[index]);
                index += 1;
            }
            writer.end_array();
        }
        None => {}
    }
    match attributes.parent_beacon_block_root {
        Some(root) => {
            writer.key(b"parentBeaconBlockRoot");
            writer.hex_bytes(root.as_slice());
        }
        None => {}
    }
    match &attributes.transactions {
        Some(transactions) => {
            writer.key(b"transactions");
            transactions.write(writer);
        }
        None => {}
    }
    match attributes.no_tx_pool {
        Some(flag) => {
            writer.key(b"noTxPool");
            writer.boolean(flag);
        }
        None => {}
    }
    match attributes.gas_limit {
        Some(limit) => {
            writer.key(b"gasLimit");
            writer.quantity_u64(limit);
        }
        None => {}
    }
    match attributes.eip1559_params {
        Some(params) => {
            writer.key(b"eip1559Params");
            writer.hex_bytes(params.as_slice());
        }
        None => {}
    }
    match attributes.min_base_fee {
        Some(fee) => {
            writer.key(b"minBaseFee");
            writer.number_u64(fee);
        }
        None => {}
    }
    writer.end_object();
}

pub fn decode_forkchoice_updated(params: Value) -> Result<ForkchoiceUpdatedRequest, Error> {
    let params = field::params(params, 1, 2)?;
    let state = decode_forkchoice_state(field::element(params, 0)?)?;
    let attributes = match params.index(1) {
        Some(value) => {
            if value.is_null() {
                None
            } else {
                Some(decode_payload_attributes(value)?)
            }
        }
        None => None,
    };
    Ok(ForkchoiceUpdatedRequest { state, attributes })
}

pub fn write_forkchoice_updated_params(writer: &mut Writer, state: &ForkchoiceState, attributes: Option<&PayloadAttributes>) {
    writer.begin_array();
    write_forkchoice_state(writer, state);
    match attributes {
        Some(attributes) => write_payload_attributes(writer, attributes),
        None => writer.null(),
    }
    writer.end_array();
}

fn withdrawals_rlp(withdrawals: &[Withdrawal]) -> Vec<u8> {
    let mut items: Vec<u8> = Vec::new();
    let mut index: usize = 0;
    while index < withdrawals.len() {
        let withdrawal = withdrawals[index];
        let mut body: Vec<u8> = Vec::with_capacity(48);
        rlp::encode_u64(&mut body, withdrawal.index);
        rlp::encode_u64(&mut body, withdrawal.validator_index);
        rlp::encode_bytes(&mut body, withdrawal.address.as_slice());
        rlp::encode_u64(&mut body, withdrawal.amount);
        rlp::encode_list_header(&mut items, body.len());
        items.extend_from_slice(body.as_slice());
        index += 1;
    }
    let mut out: Vec<u8> = Vec::with_capacity(items.len() + 9);
    rlp::encode_list_header(&mut out, items.len());
    out.extend_from_slice(items.as_slice());
    out
}

pub fn payload_id(parent: &[u8; 32], attributes: &PayloadAttributes, version: u8) -> [u8; 8] {
    let mut hasher = sha256::Sha256::new();
    hasher.update(parent.as_slice());
    hasher.update(attributes.timestamp.to_be_bytes().as_slice());
    hasher.update(attributes.prev_randao.as_slice());
    hasher.update(attributes.suggested_fee_recipient.as_slice());
    match &attributes.withdrawals {
        Some(withdrawals) => hasher.update(withdrawals_rlp(withdrawals.as_slice()).as_slice()),
        None => {}
    }
    match attributes.parent_beacon_block_root {
        Some(root) => hasher.update(root.as_slice()),
        None => {}
    }
    let no_tx_pool = match attributes.no_tx_pool {
        Some(flag) => flag,
        None => false,
    };
    let transaction_count = match &attributes.transactions {
        Some(transactions) => transactions.len(),
        None => 0,
    };
    if no_tx_pool || transaction_count > 0 {
        let flag: [u8; 1] = if no_tx_pool { [1] } else { [0] };
        hasher.update(flag.as_slice());
        hasher.update((transaction_count as u64).to_be_bytes().as_slice());
        match &attributes.transactions {
            Some(transactions) => {
                let mut index: usize = 0;
                while index < transactions.len() {
                    match transactions.get(index) {
                        Some(transaction) => hasher.update(keccak::keccak256(transaction).as_slice()),
                        None => {}
                    }
                    index += 1;
                }
            }
            None => {}
        }
    }
    match attributes.gas_limit {
        Some(limit) => hasher.update(limit.to_be_bytes().as_slice()),
        None => {}
    }
    match attributes.eip1559_params {
        Some(params) => hasher.update(params.as_slice()),
        None => {}
    }
    match attributes.min_base_fee {
        Some(fee) => hasher.update(fee.to_be_bytes().as_slice()),
        None => {}
    }
    let digest = hasher.finalize();
    let mut id = [0u8; 8];
    id[0] = version;
    let mut index: usize = 1;
    while index < 8 {
        id[index] = digest[index];
        index += 1;
    }
    id
}
