use crate::query::ProofKey;
use json::Writer;
use types::{Header, Transaction, TxType};
use u256::U256;

pub struct Placement {
    pub block_hash: [u8; 32],
    pub block_number: u64,
    pub index: u64,
    pub timestamp: u64,
    pub timestamp_millis: Option<u64>,
    pub base_fee: u64,
}

pub fn timestamp_millis(timestamp: u64, transactions: &[&[u8]]) -> Option<u64> {
    let tx = types::decode(transactions.get(1)?).ok()?;
    if !tx.is_deposit() || tx.to != Some(chainspec::BASE_TIME) {
        return None;
    }
    let part = chainspec::decode_base_time_calldata(part_of(tx.raw, &tx.input)).ok()?;
    Some(timestamp.saturating_mul(1000).saturating_add(part as u64))
}

fn write_block_time(writer: &mut Writer, placement: &Placement) {
    writer.quantity_field(b"blockTimestamp", placement.timestamp);
    writer.quantity_if(b"blockTimestampMs", placement.timestamp_millis);
}

pub struct DepositFacts {
    pub nonce: u64,
    pub receipt_version: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OpReceiptFacts {
    pub l1_gas_price: U256,
    pub l1_gas_used: u128,
    pub l1_fee: U256,
    pub l1_fee_scalar: Option<u64>,
    pub l1_base_fee_scalar: u64,
    pub l1_blob_base_fee: Option<U256>,
    pub l1_blob_base_fee_scalar: Option<u64>,
    pub operator_fee_scalar: Option<u64>,
    pub operator_fee_constant: Option<u64>,
    pub da_footprint_gas_scalar: Option<u64>,
}

pub struct ReceiptFacts<'a> {
    pub type_byte: u8,
    pub success: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub logs: &'a [evm::Log],
    pub first_log_index: u64,
    pub bloom: &'a [u8; 256],
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
    pub effective_gas_price: U256,
    pub blob_gas_used: Option<u64>,
    pub blob_gas_price: Option<U256>,
    pub from: [u8; 20],
    pub to: Option<[u8; 20]>,
    pub contract_address: Option<[u8; 20]>,
    pub transaction_hash: [u8; 32],
    pub op: Option<OpReceiptFacts>,
}

pub fn op_receipt_facts(info: &l1fee::L1BlockInfo, raw: &[u8], fork: chainspec::Fork) -> (Option<u64>, OpReceiptFacts) {
    let l1_gas_price = U256::from_be_bytes(&info.base_fee);
    let l1_gas_used = l1fee::l1_gas_used(info, raw, fork);
    let l1_fee = U256::from_be_bytes(&l1fee::l1_data_fee(info, raw, fork));
    let ecotone = fork.has(chainspec::Feature::BlobAwareL1Fees) && info.version != l1fee::L1InfoVersion::Bedrock;
    let (l1_fee_scalar, l1_base_fee_scalar, l1_blob_base_fee, l1_blob_base_fee_scalar) = if !ecotone {
        let scalar = U256::from_be_bytes(&info.l1_fee_scalar).low_u64();
        (Some(scalar), scalar, None, None)
    } else {
        (None, info.base_fee_scalar as u64, Some(U256::from_be_bytes(&info.blob_base_fee)), Some(info.blob_base_fee_scalar as u64))
    };
    let operator_fee_scalar = if info.operator_fee_scalar != 0 { Some(info.operator_fee_scalar as u64) } else { None };
    let operator_fee_constant = if info.operator_fee_constant != 0 { Some(info.operator_fee_constant) } else { None };
    let jovian = fork.has(chainspec::Feature::ScaledOperatorFees) || info.version == l1fee::L1InfoVersion::Jovian;
    let (blob_gas_used, da_footprint_gas_scalar) = if jovian {
        (Some(l1fee::da_footprint(raw, info.da_footprint_gas_scalar)), Some(info.da_footprint_gas_scalar as u64))
    } else {
        (None, None)
    };
    (
        blob_gas_used,
        OpReceiptFacts {
            l1_gas_price,
            l1_gas_used,
            l1_fee,
            l1_fee_scalar,
            l1_base_fee_scalar,
            l1_blob_base_fee,
            l1_blob_base_fee_scalar,
            operator_fee_scalar,
            operator_fee_constant,
            da_footprint_gas_scalar,
        },
    )
}

pub(crate) fn write_l1_fee_scalar(writer: &mut Writer, scalar: u64) {
    let text = format!("{}.{:06}", scalar / 1_000_000, scalar % 1_000_000);
    writer.string(text.trim_end_matches('0').trim_end_matches('.').as_bytes());
}

pub enum Body<'a> {
    Hashes(&'a [[u8; 32]]),
    Full(&'a [u8]),
}

pub struct SlotFacts<'a> {
    pub key: ProofKey,
    pub value: [u8; 32],
    pub nodes: &'a [Vec<u8>],
}

pub struct ProofFacts<'a> {
    pub address: [u8; 20],
    pub nodes: &'a [Vec<u8>],
    pub balance: [u8; 32],
    pub nonce: u64,
    pub code_hash: [u8; 32],
    pub storage_hash: [u8; 32],
}

fn write_nodes(writer: &mut Writer, nodes: &[Vec<u8>]) {
    writer.begin_array();
    for item in nodes.iter() {
        writer.hex_bytes(item.as_slice());
    }
    writer.end_array();
}

pub fn write_proof(writer: &mut Writer, facts: &ProofFacts, slots: &[SlotFacts]) {
    writer.begin_object();
    writer.hex_field(b"address", facts.address.as_slice());
    writer.key(b"accountProof");
    write_nodes(writer, facts.nodes);
    writer.word_field(b"balance", &facts.balance);
    writer.hex_field(b"codeHash", facts.code_hash.as_slice());
    writer.quantity_field(b"nonce", facts.nonce);
    writer.hex_field(b"storageHash", facts.storage_hash.as_slice());
    writer.key(b"storageProof");
    writer.begin_array();
    for slot in slots.iter() {
        writer.begin_object();
        writer.key(b"key");
        if slot.key.full {
            writer.hex_bytes(slot.key.slot.as_slice());
        } else {
            writer.quantity_word(&slot.key.slot);
        }
        writer.word_field(b"value", &slot.value);
        writer.key(b"proof");
        write_nodes(writer, slot.nodes);
        writer.end_object();
    }
    writer.end_array();
    writer.end_object();
}

fn address_or_null(writer: &mut Writer, name: &[u8], address: &Option<[u8; 20]>) {
    writer.key(name);
    match address {
        Some(address) => writer.hex_bytes(address.as_slice()),
        None => writer.null(),
    }
}

pub fn write_header_fields(writer: &mut Writer, header: &Header, hash: &[u8; 32], timestamp_millis: Option<u64>) {
    writer.hex_field(b"hash", hash.as_slice());
    writer.hex_field(b"parentHash", header.parent_hash.as_slice());
    writer.hex_field(b"sha3Uncles", header.ommers_hash.as_slice());
    writer.hex_field(b"miner", header.beneficiary.as_slice());
    writer.hex_field(b"stateRoot", header.state_root.as_slice());
    writer.hex_field(b"transactionsRoot", header.transactions_root.as_slice());
    writer.hex_field(b"receiptsRoot", header.receipts_root.as_slice());
    writer.hex_field(b"logsBloom", header.logs_bloom.as_slice());
    writer.word_field(b"difficulty", &header.difficulty.to_be_bytes());
    writer.quantity_field(b"number", header.number);
    writer.quantity_field(b"gasLimit", header.gas_limit);
    writer.quantity_field(b"gasUsed", header.gas_used);
    writer.quantity_field(b"timestamp", header.timestamp);
    writer.hex_field(b"extraData", header.extra_data);
    writer.hex_field(b"mixHash", header.mix_hash.as_slice());
    writer.hex_field(b"nonce", header.nonce.as_slice());
    writer.word_if(b"baseFeePerGas", header.base_fee.map(|value| value.to_be_bytes()));
    writer.hash_if(b"withdrawalsRoot", header.withdrawals_root);
    writer.quantity_if(b"blobGasUsed", header.blob_gas_used);
    writer.quantity_if(b"excessBlobGas", header.excess_blob_gas);
    writer.hash_if(b"parentBeaconBlockRoot", header.parent_beacon_block_root);
    writer.hash_if(b"requestsHash", header.requests_hash);
    writer.hash_if(b"blockAccessListHash", header.block_access_list_hash);
    writer.quantity_if(b"slotNumber", header.slot_number);
    writer.quantity_if(b"timestampMs", timestamp_millis);
}

fn part_of<'a>(raw: &'a [u8], span: &types::Span) -> &'a [u8] {
    match span.offset.checked_add(span.len) {
        Some(end) => raw.get(span.offset..end).unwrap_or_default(),
        None => &[],
    }
}

fn listed_entry<'a>(entry: &rlp::Rlp<'a>) -> Option<([u8; 20], rlp::ListCursor<'a>)> {
    let mut fields = entry.items().ok()?;
    let address = fields.next()?.ok()?.as_address().ok()?;
    let keys = fields.next()?.ok()?.items().ok()?;
    Some((address, keys))
}

fn write_access_list(writer: &mut Writer, tx: &Transaction) {
    writer.key(b"accessList");
    writer.begin_array();
    let listed = part_of(tx.raw, &tx.access_list);
    let mut at: usize = 0;
    while at < listed.len() {
        let Ok((entry, end)) = rlp::decode_prefix(listed, at) else { break };
        let Some((address, mut keys)) = listed_entry(&entry) else { break };
        if end <= at {
            break;
        }
        at = end;
        writer.begin_object();
        writer.hex_field(b"address", address.as_slice());
        writer.key(b"storageKeys");
        writer.begin_array();
        while let Some(Ok(key)) = keys.next() {
            let Ok(key) = key.as_hash() else { break };
            writer.hex_bytes(key.as_slice());
        }
        writer.end_array();
        writer.end_object();
    }
    writer.end_array();
}

fn write_authorization_list(writer: &mut Writer, tx: &Transaction) {
    writer.key(b"authorizationList");
    writer.begin_array();
    if tx.authorization_list.offset.checked_add(tx.authorization_list.len).is_some() {
        let mut items = tx.authorizations();
        while let Some(item) = items.next() {
            writer.begin_object();
            writer.word_field(b"chainId", &item.chain_id.to_be_bytes());
            writer.hex_field(b"address", item.address.as_slice());
            writer.quantity_field(b"nonce", item.nonce);
            writer.quantity_field(b"yParity", item.y_parity as u64);
            writer.word_field(b"r", &item.r);
            writer.word_field(b"s", &item.s);
            writer.end_object();
        }
    }
    writer.end_array();
}

fn write_placement(writer: &mut Writer, placement: Option<&Placement>) {
    match placement {
        Some(placement) => {
            writer.hex_field(b"blockHash", placement.block_hash.as_slice());
            writer.quantity_field(b"blockNumber", placement.block_number);
            writer.quantity_field(b"transactionIndex", placement.index);
            write_block_time(writer, placement);
        }
        None => {
            writer.key(b"blockHash");
            writer.null();
            writer.key(b"blockNumber");
            writer.null();
            writer.key(b"transactionIndex");
            writer.null();
        }
    }
}

fn effective_price(tx: &Transaction, base_fee: u64) -> U256 {
    match tx.tx_type {
        TxType::Legacy | TxType::Eip2930 => tx.max_fee_per_gas,
        TxType::Deposit => U256::ZERO,
        TxType::Eip1559 | TxType::Eip4844 | TxType::Eip7702 => {
            let base = U256::from_u64(base_fee);
            if tx.max_fee_per_gas.lt(base) {
                return tx.max_fee_per_gas;
            }
            let room = tx.max_fee_per_gas.sub(base);
            if room.lt(tx.max_priority_fee_per_gas) {
                tx.max_fee_per_gas
            } else {
                base.add(tx.max_priority_fee_per_gas)
            }
        }
    }
}

pub fn effective_gas_price(raw: &[u8], base_fee: u64) -> Option<U256> {
    Some(effective_price(&types::decode(raw).ok()?, base_fee))
}

fn write_deposit(writer: &mut Writer, tx: &Transaction, hash: &[u8; 32], placement: Option<&Placement>, deposit: &DepositFacts) {
    writer.quantity_field(b"type", 0x7e);
    writer.hex_field(b"sourceHash", tx.source_hash.as_slice());
    writer.hex_field(b"from", tx.from.as_slice());
    address_or_null(writer, b"to", &tx.to);
    writer.word_field(b"mint", &U256::from_u128(tx.mint).to_be_bytes());
    writer.word_field(b"value", &tx.value.to_be_bytes());
    writer.quantity_field(b"gas", tx.gas_limit);
    if tx.is_system_tx {
        writer.key(b"isSystemTx");
        writer.boolean(true);
    }
    writer.hex_field(b"input", part_of(tx.raw, &tx.input));
    writer.hex_field(b"hash", hash.as_slice());
    writer.quantity_field(b"r", 0);
    writer.quantity_field(b"s", 0);
    writer.quantity_field(b"yParity", 0);
    writer.quantity_field(b"v", 0);
    write_placement(writer, placement);
    writer.quantity_if(b"depositReceiptVersion", deposit.receipt_version);
    writer.quantity_field(b"gasPrice", 0);
    writer.quantity_field(b"nonce", deposit.nonce);
}

pub fn write_transaction_named(
    writer: &mut Writer,
    raw: &[u8],
    hash: &[u8; 32],
    sender: &[u8; 20],
    placement: Option<&Placement>,
    deposit: Option<&DepositFacts>,
) -> bool {
    let Ok(tx) = types::decode(raw) else { return false };
    writer.begin_object();
    if tx.tx_type == TxType::Deposit {
        write_deposit(writer, &tx, hash, placement, deposit.unwrap_or(&DepositFacts { nonce: 0, receipt_version: None }));
        writer.end_object();
        return true;
    }
    let signature = tx.signature;
    writer.quantity_field(b"type", tx.tx_type.type_byte() as u64);
    writer.quantity_if(b"chainId", tx.chain_id);
    writer.quantity_field(b"nonce", tx.nonce);
    writer.quantity_field(b"gas", tx.gas_limit);
    let typed_fees = tx.tx_type != TxType::Legacy && tx.tx_type != TxType::Eip2930;
    if typed_fees {
        writer.word_field(b"maxFeePerGas", &tx.max_fee_per_gas.to_be_bytes());
        writer.word_field(b"maxPriorityFeePerGas", &tx.max_priority_fee_per_gas.to_be_bytes());
    } else {
        writer.word_field(b"gasPrice", &tx.max_fee_per_gas.to_be_bytes());
    }
    if tx.tx_type == TxType::Eip4844 {
        writer.word_field(b"maxFeePerBlobGas", &tx.max_fee_per_blob_gas.to_be_bytes());
    }
    address_or_null(writer, b"to", &tx.to);
    writer.word_field(b"value", &tx.value.to_be_bytes());
    if tx.tx_type != TxType::Legacy {
        write_access_list(writer, &tx);
    }
    if tx.tx_type == TxType::Eip4844 {
        writer.key(b"blobVersionedHashes");
        writer.begin_array();
        for index in 0..tx.blob_versioned_hash_count {
            if let Some(hash) = tx.blob_versioned_hash(index) {
                writer.hex_bytes(hash.as_slice());
            }
        }
        writer.end_array();
    }
    if tx.tx_type == TxType::Eip7702 {
        write_authorization_list(writer, &tx);
    }
    writer.hex_field(b"input", part_of(tx.raw, &tx.input));
    writer.word_field(b"r", &signature.r);
    writer.word_field(b"s", &signature.s);
    if tx.tx_type == TxType::Legacy {
        let v = match tx.chain_id {
            Some(chain_id) => chain_id.wrapping_mul(2).wrapping_add(35).wrapping_add(signature.recovery_id as u64),
            None => 27 + signature.recovery_id as u64,
        };
        writer.quantity_field(b"v", v);
    } else {
        writer.quantity_field(b"yParity", signature.recovery_id as u64);
        writer.quantity_field(b"v", signature.recovery_id as u64);
    }
    writer.hex_field(b"hash", hash.as_slice());
    write_placement(writer, placement);
    writer.hex_field(b"from", sender.as_slice());
    if typed_fees {
        let price = match placement {
            Some(placement) => effective_price(&tx, placement.base_fee),
            None => tx.max_fee_per_gas,
        };
        writer.word_field(b"gasPrice", &price.to_be_bytes());
    }
    writer.end_object();
    true
}

pub fn write_header(writer: &mut Writer, header: &Header, hash: &[u8; 32], timestamp_millis: Option<u64>) {
    writer.begin_object();
    write_header_fields(writer, header, hash, timestamp_millis);
    writer.end_object();
}

pub fn write_block(writer: &mut Writer, header: &Header, hash: &[u8; 32], size: u64, timestamp_millis: Option<u64>, body: Body, withdrawals: &[u8]) {
    writer.begin_object();
    write_header_fields(writer, header, hash, timestamp_millis);
    writer.quantity_field(b"size", size);
    writer.key(b"uncles");
    writer.begin_array();
    writer.end_array();
    writer.key(b"transactions");
    match body {
        Body::Hashes(hashes) => {
            writer.begin_array();
            for item in hashes.iter() {
                writer.hex_bytes(item.as_slice());
            }
            writer.end_array();
        }
        Body::Full(rendered) => writer.raw(rendered),
    }
    if header.withdrawals_root.is_some() {
        writer.key(b"withdrawals");
        crate::ethereum::write_withdrawals(writer, withdrawals);
    }
    writer.end_object();
}

pub fn write_log(writer: &mut Writer, log: &evm::Log, placement: &Placement, transaction_hash: &[u8; 32], log_index: u64, removed: bool) {
    writer.begin_object();
    writer.hex_field(b"address", log.address.as_slice());
    writer.key(b"topics");
    writer.begin_array();
    for topic in log.topics().iter() {
        writer.hex_bytes(topic.as_slice());
    }
    writer.end_array();
    writer.hex_field(b"data", log.data.as_slice());
    writer.hex_field(b"blockHash", placement.block_hash.as_slice());
    writer.quantity_field(b"blockNumber", placement.block_number);
    write_block_time(writer, placement);
    writer.hex_field(b"transactionHash", transaction_hash.as_slice());
    writer.quantity_field(b"transactionIndex", placement.index);
    writer.quantity_field(b"logIndex", log_index);
    writer.key(b"removed");
    writer.boolean(removed);
    writer.end_object();
}

pub fn write_receipt(writer: &mut Writer, facts: &ReceiptFacts, placement: &Placement) {
    writer.begin_object();
    writer.quantity_field(b"type", facts.type_byte as u64);
    writer.quantity_field(b"status", if facts.success { 1 } else { 0 });
    writer.quantity_field(b"cumulativeGasUsed", facts.cumulative_gas_used);
    writer.key(b"logs");
    writer.begin_array();
    for (index, log) in facts.logs.iter().enumerate() {
        write_log(writer, log, placement, &facts.transaction_hash, facts.first_log_index.wrapping_add(index as u64), false);
    }
    writer.end_array();
    writer.quantity_if(b"depositNonce", facts.deposit_nonce);
    writer.quantity_if(b"depositReceiptVersion", facts.deposit_receipt_version);
    writer.hex_field(b"logsBloom", facts.bloom.as_slice());
    writer.hex_field(b"transactionHash", facts.transaction_hash.as_slice());
    writer.quantity_field(b"transactionIndex", placement.index);
    writer.hex_field(b"blockHash", placement.block_hash.as_slice());
    writer.quantity_field(b"blockNumber", placement.block_number);
    writer.quantity_field(b"gasUsed", facts.gas_used);
    writer.word_field(b"effectiveGasPrice", &facts.effective_gas_price.to_be_bytes());
    writer.quantity_if(b"blobGasUsed", facts.blob_gas_used);
    writer.word_if(b"blobGasPrice", facts.blob_gas_price.map(|value| value.to_be_bytes()));
    writer.hex_field(b"from", facts.from.as_slice());
    address_or_null(writer, b"to", &facts.to);
    address_or_null(writer, b"contractAddress", &facts.contract_address);
    if let Some(op) = facts.op {
        writer.word_field(b"l1GasPrice", &op.l1_gas_price.to_be_bytes());
        writer.word_field(b"l1GasUsed", &U256::from_u128(op.l1_gas_used).to_be_bytes());
        writer.word_field(b"l1Fee", &op.l1_fee.to_be_bytes());
        if let Some(scalar) = op.l1_fee_scalar {
            writer.key(b"l1FeeScalar");
            write_l1_fee_scalar(writer, scalar);
        }
        writer.quantity_field(b"l1BaseFeeScalar", op.l1_base_fee_scalar);
        writer.word_if(b"l1BlobBaseFee", op.l1_blob_base_fee.map(|value| value.to_be_bytes()));
        writer.quantity_if(b"l1BlobBaseFeeScalar", op.l1_blob_base_fee_scalar);
        writer.quantity_if(b"operatorFeeScalar", op.operator_fee_scalar);
        writer.quantity_if(b"operatorFeeConstant", op.operator_fee_constant);
        writer.quantity_if(b"daFootprintGasScalar", op.da_footprint_gas_scalar);
    }
    writer.end_object();
}

fn list_len(payload: usize) -> usize {
    payload.saturating_add(rlp::encoded_len_list_header(payload))
}

pub fn block_size(header: &[u8], transactions: &[&[u8]], withdrawals: usize) -> u64 {
    let mut body: usize = 0;
    for raw in transactions.iter() {
        let length = match raw.first() {
            Some(first) if *first >= 0xc0 => raw.len(),
            _ => rlp::encoded_len_bytes(raw),
        };
        body = body.saturating_add(length);
    }
    list_len(header.len().saturating_add(list_len(body)).saturating_add(1).saturating_add(withdrawals)) as u64
}
