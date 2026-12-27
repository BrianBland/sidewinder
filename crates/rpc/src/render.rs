use crate::eth::ProofKey;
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
    let raw: &[u8] = if transactions.len() > 1 { transactions[1] } else { return None };
    let tx = match types::decode(raw) {
        Ok(tx) => tx,
        Err(_) => return None,
    };
    if !tx.is_deposit() || tx.to != Some(chainspec::BASE_TIME) {
        return None;
    }
    match chainspec::decode_base_time_calldata(part_of(tx.raw, &tx.input)) {
        Ok(part) => Some(timestamp.saturating_mul(1000).saturating_add(part as u64)),
        Err(_) => None,
    }
}

fn write_block_time(writer: &mut Writer, placement: &Placement) {
    field_u64(writer, b"blockTimestamp", placement.timestamp);
    if let Some(millis) = placement.timestamp_millis {
        field_u64(writer, b"blockTimestampMs", millis);
    }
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
    let whole = scalar / 1_000_000;
    let frac = scalar % 1_000_000;
    let mut text = [0u8; 32];
    let mut first: usize = 20;
    let mut rest = whole;
    while first > 0 {
        first -= 1;
        text[first] = b'0' + (rest % 10) as u8;
        rest = rest / 10;
        if rest == 0 {
            break;
        }
    }
    let mut len: usize = 20;
    if frac != 0 {
        text[20] = b'.';
        let mut rem = frac;
        let mut pos: usize = 27;
        while pos > 21 {
            pos -= 1;
            text[pos] = b'0' + (rem % 10) as u8;
            rem = rem / 10;
        }
        len = 27;
        while len > 21 && text[len - 1] == b'0' {
            len -= 1;
        }
    }
    writer.string(&text[first..len]);
}

pub enum Body<'a> {
    Hashes(&'a [[u8; 32]]),
    Full(&'a [u8]),
}

pub fn write_quantity_word(writer: &mut Writer, word: &[u8; 32]) {
    let mut digits = [0u8; 64];
    let _ = hex::encode_to_slice(word.as_slice(), &mut digits);
    let mut first: usize = 0;
    while first < 63 && digits[first] == b'0' {
        first += 1;
    }
    let mut quoted = [0u8; 68];
    quoted[0] = b'"';
    quoted[1] = b'0';
    quoted[2] = b'x';
    let mut count: usize = 3;
    while first < 64 {
        quoted[count] = digits[first];
        count += 1;
        first += 1;
    }
    quoted[count] = b'"';
    writer.raw(&quoted[0..count + 1]);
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
    let mut index: usize = 0;
    while index < nodes.len() {
        writer.hex_bytes(nodes[index].as_slice());
        index += 1;
    }
    writer.end_array();
}

pub fn write_proof(writer: &mut Writer, facts: &ProofFacts, slots: &[SlotFacts]) {
    writer.begin_object();
    field_hex(writer, b"address", facts.address.as_slice());
    writer.key(b"accountProof");
    write_nodes(writer, facts.nodes);
    writer.key(b"balance");
    write_quantity_word(writer, &facts.balance);
    field_hex(writer, b"codeHash", facts.code_hash.as_slice());
    field_u64(writer, b"nonce", facts.nonce);
    field_hex(writer, b"storageHash", facts.storage_hash.as_slice());
    writer.key(b"storageProof");
    writer.begin_array();
    let mut index: usize = 0;
    while index < slots.len() {
        let slot = &slots[index];
        writer.begin_object();
        writer.key(b"key");
        if slot.key.full {
            writer.hex_bytes(slot.key.slot.as_slice());
        } else {
            write_quantity_word(writer, &slot.key.slot);
        }
        writer.key(b"value");
        write_quantity_word(writer, &slot.value);
        writer.key(b"proof");
        write_nodes(writer, slot.nodes);
        writer.end_object();
        index += 1;
    }
    writer.end_array();
    writer.end_object();
}

fn quantity_u256(writer: &mut Writer, value: U256) {
    write_quantity_word(writer, &value.to_be_bytes());
}

fn quantity_u128(writer: &mut Writer, value: u128) {
    let mut word = [0u8; 32];
    word[16..32].copy_from_slice(&value.to_be_bytes());
    write_quantity_word(writer, &word);
}

fn field_hex(writer: &mut Writer, name: &[u8], bytes: &[u8]) {
    writer.key(name);
    writer.hex_bytes(bytes);
}

fn field_u64(writer: &mut Writer, name: &[u8], value: u64) {
    writer.key(name);
    writer.quantity_u64(value);
}

fn field_word(writer: &mut Writer, name: &[u8], value: U256) {
    writer.key(name);
    quantity_u256(writer, value);
}

fn field_address_or_null(writer: &mut Writer, name: &[u8], address: &Option<[u8; 20]>) {
    writer.key(name);
    match address {
        Some(address) => writer.hex_bytes(address.as_slice()),
        None => writer.null(),
    }
}

pub fn write_header_fields(writer: &mut Writer, header: &Header, hash: &[u8; 32]) {
    field_hex(writer, b"hash", hash.as_slice());
    field_hex(writer, b"parentHash", header.parent_hash.as_slice());
    field_hex(writer, b"sha3Uncles", header.ommers_hash.as_slice());
    field_hex(writer, b"miner", header.beneficiary.as_slice());
    field_hex(writer, b"stateRoot", header.state_root.as_slice());
    field_hex(writer, b"transactionsRoot", header.transactions_root.as_slice());
    field_hex(writer, b"receiptsRoot", header.receipts_root.as_slice());
    field_hex(writer, b"logsBloom", header.logs_bloom.as_slice());
    field_word(writer, b"difficulty", header.difficulty);
    field_u64(writer, b"number", header.number);
    field_u64(writer, b"gasLimit", header.gas_limit);
    field_u64(writer, b"gasUsed", header.gas_used);
    field_u64(writer, b"timestamp", header.timestamp);
    field_hex(writer, b"extraData", header.extra_data);
    field_hex(writer, b"mixHash", header.mix_hash.as_slice());
    field_hex(writer, b"nonce", header.nonce.as_slice());
    if let Some(base_fee) = header.base_fee {
        field_word(writer, b"baseFeePerGas", base_fee);
    }
    if let Some(root) = header.withdrawals_root {
        field_hex(writer, b"withdrawalsRoot", root.as_slice());
    }
    if let Some(used) = header.blob_gas_used {
        field_u64(writer, b"blobGasUsed", used);
    }
    if let Some(excess) = header.excess_blob_gas {
        field_u64(writer, b"excessBlobGas", excess);
    }
    if let Some(root) = header.parent_beacon_block_root {
        field_hex(writer, b"parentBeaconBlockRoot", root.as_slice());
    }
    if let Some(hash) = header.requests_hash {
        field_hex(writer, b"requestsHash", hash.as_slice());
    }
    if let Some(hash) = header.block_access_list_hash {
        field_hex(writer, b"blockAccessListHash", hash.as_slice());
    }
    if let Some(slot) = header.slot_number {
        field_u64(writer, b"slotNumber", slot);
    }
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
        field_hex(writer, b"address", address.as_slice());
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
    if tx.authorization_list.offset.checked_add(tx.authorization_list.len).is_none() {
        writer.end_array();
        return;
    }
    let mut cursor = tx.authorizations();
    loop {
        match cursor.next() {
            Some(item) => {
                writer.begin_object();
                field_word(writer, b"chainId", item.chain_id);
                field_hex(writer, b"address", item.address.as_slice());
                field_u64(writer, b"nonce", item.nonce);
                field_u64(writer, b"yParity", item.y_parity as u64);
                field_word(writer, b"r", U256::from_be_bytes(&item.r));
                field_word(writer, b"s", U256::from_be_bytes(&item.s));
                writer.end_object();
            }
            None => break,
        }
    }
    writer.end_array();
}

fn write_placement(writer: &mut Writer, placement: Option<&Placement>) {
    match placement {
        Some(placement) => {
            field_hex(writer, b"blockHash", placement.block_hash.as_slice());
            field_u64(writer, b"blockNumber", placement.block_number);
            field_u64(writer, b"transactionIndex", placement.index);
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
        TxType::Legacy => tx.max_fee_per_gas,
        TxType::Eip2930 => tx.max_fee_per_gas,
        TxType::Deposit => U256::ZERO,
        _ => {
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
    match types::decode(raw) {
        Ok(tx) => Some(effective_price(&tx, base_fee)),
        Err(_) => None,
    }
}

fn write_deposit(writer: &mut Writer, tx: &Transaction, hash: &[u8; 32], placement: Option<&Placement>, deposit: &DepositFacts) {
    field_u64(writer, b"type", 0x7e);
    field_hex(writer, b"sourceHash", tx.source_hash.as_slice());
    field_hex(writer, b"from", tx.from.as_slice());
    field_address_or_null(writer, b"to", &tx.to);
    writer.key(b"mint");
    quantity_u128(writer, tx.mint);
    field_word(writer, b"value", tx.value);
    field_u64(writer, b"gas", tx.gas_limit);
    if tx.is_system_tx {
        writer.key(b"isSystemTx");
        writer.boolean(true);
    }
    field_hex(writer, b"input", part_of(tx.raw, &tx.input));
    field_hex(writer, b"hash", hash.as_slice());
    field_u64(writer, b"r", 0);
    field_u64(writer, b"s", 0);
    field_u64(writer, b"yParity", 0);
    field_u64(writer, b"v", 0);
    write_placement(writer, placement);
    if let Some(version) = deposit.receipt_version {
        field_u64(writer, b"depositReceiptVersion", version);
    }
    field_u64(writer, b"gasPrice", 0);
    field_u64(writer, b"nonce", deposit.nonce);
}

pub fn write_transaction(writer: &mut Writer, raw: &[u8], sender: &[u8; 20], placement: Option<&Placement>, deposit: Option<&DepositFacts>) -> bool {
    write_transaction_named(writer, raw, &keccak::keccak256(raw), sender, placement, deposit)
}

pub fn write_transaction_named(
    writer: &mut Writer,
    raw: &[u8],
    hash: &[u8; 32],
    sender: &[u8; 20],
    placement: Option<&Placement>,
    deposit: Option<&DepositFacts>,
) -> bool {
    let tx = match types::decode(raw) {
        Ok(tx) => tx,
        Err(_) => return false,
    };
    writer.begin_object();
    if tx.tx_type == TxType::Deposit {
        let facts = match deposit {
            Some(facts) => DepositFacts { nonce: facts.nonce, receipt_version: facts.receipt_version },
            None => DepositFacts { nonce: 0, receipt_version: None },
        };
        write_deposit(writer, &tx, hash, placement, &facts);
        writer.end_object();
        return true;
    }
    let signature = tx.signature;
    field_u64(writer, b"type", tx.tx_type.type_byte() as u64);
    if let Some(chain_id) = tx.chain_id {
        field_u64(writer, b"chainId", chain_id);
    }
    field_u64(writer, b"nonce", tx.nonce);
    field_u64(writer, b"gas", tx.gas_limit);
    let typed_fees = tx.tx_type != TxType::Legacy && tx.tx_type != TxType::Eip2930;
    if typed_fees {
        field_word(writer, b"maxFeePerGas", tx.max_fee_per_gas);
        field_word(writer, b"maxPriorityFeePerGas", tx.max_priority_fee_per_gas);
    } else {
        field_word(writer, b"gasPrice", tx.max_fee_per_gas);
    }
    if tx.tx_type == TxType::Eip4844 {
        field_word(writer, b"maxFeePerBlobGas", tx.max_fee_per_blob_gas);
    }
    field_address_or_null(writer, b"to", &tx.to);
    field_word(writer, b"value", tx.value);
    if tx.tx_type != TxType::Legacy {
        write_access_list(writer, &tx);
    }
    if tx.tx_type == TxType::Eip4844 {
        writer.key(b"blobVersionedHashes");
        writer.begin_array();
        let mut index: usize = 0;
        while index < tx.blob_versioned_hash_count {
            if let Some(hash) = tx.blob_versioned_hash(index) {
                writer.hex_bytes(hash.as_slice());
            }
            index += 1;
        }
        writer.end_array();
    }
    if tx.tx_type == TxType::Eip7702 {
        write_authorization_list(writer, &tx);
    }
    field_hex(writer, b"input", part_of(tx.raw, &tx.input));
    field_word(writer, b"r", U256::from_be_bytes(&signature.r));
    field_word(writer, b"s", U256::from_be_bytes(&signature.s));
    if tx.tx_type == TxType::Legacy {
        let v = match tx.chain_id {
            Some(chain_id) => chain_id.wrapping_mul(2).wrapping_add(35).wrapping_add(signature.recovery_id as u64),
            None => 27 + signature.recovery_id as u64,
        };
        field_u64(writer, b"v", v);
    } else {
        field_u64(writer, b"yParity", signature.recovery_id as u64);
        field_u64(writer, b"v", signature.recovery_id as u64);
    }
    field_hex(writer, b"hash", hash.as_slice());
    write_placement(writer, placement);
    field_hex(writer, b"from", sender.as_slice());
    if typed_fees {
        let price = match placement {
            Some(placement) => effective_price(&tx, placement.base_fee),
            None => tx.max_fee_per_gas,
        };
        field_word(writer, b"gasPrice", price);
    }
    writer.end_object();
    true
}

pub fn write_header(writer: &mut Writer, header: &Header, hash: &[u8; 32], timestamp_millis: Option<u64>) {
    writer.begin_object();
    write_header_fields(writer, header, hash);
    if let Some(millis) = timestamp_millis {
        field_u64(writer, b"timestampMs", millis);
    }
    writer.end_object();
}

pub fn write_block(writer: &mut Writer, header: &Header, hash: &[u8; 32], size: u64, timestamp_millis: Option<u64>, body: Body, withdrawals: &[u8]) {
    writer.begin_object();
    write_header_fields(writer, header, hash);
    if let Some(millis) = timestamp_millis {
        field_u64(writer, b"timestampMs", millis);
    }
    field_u64(writer, b"size", size);
    writer.key(b"uncles");
    writer.begin_array();
    writer.end_array();
    writer.key(b"transactions");
    match body {
        Body::Hashes(hashes) => {
            writer.begin_array();
            let mut index: usize = 0;
            while index < hashes.len() {
                writer.hex_bytes(hashes[index].as_slice());
                index += 1;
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

pub fn write_log_with_removed(writer: &mut Writer, log: &evm::Log, placement: &Placement, transaction_hash: &[u8; 32], log_index: u64, removed: bool) {
    writer.begin_object();
    field_hex(writer, b"address", log.address.as_slice());
    writer.key(b"topics");
    writer.begin_array();
    let count = if log.topic_count < log.topics.len() { log.topic_count } else { log.topics.len() };
    let mut topic: usize = 0;
    while topic < count {
        writer.hex_bytes(log.topics[topic].as_slice());
        topic += 1;
    }
    writer.end_array();
    field_hex(writer, b"data", log.data.as_slice());
    field_hex(writer, b"blockHash", placement.block_hash.as_slice());
    field_u64(writer, b"blockNumber", placement.block_number);
    write_block_time(writer, placement);
    field_hex(writer, b"transactionHash", transaction_hash.as_slice());
    field_u64(writer, b"transactionIndex", placement.index);
    field_u64(writer, b"logIndex", log_index);
    writer.key(b"removed");
    writer.boolean(removed);
    writer.end_object();
}

pub fn write_log(writer: &mut Writer, log: &evm::Log, placement: &Placement, transaction_hash: &[u8; 32], log_index: u64) {
    write_log_with_removed(writer, log, placement, transaction_hash, log_index, false);
}

pub fn write_receipt(writer: &mut Writer, facts: &ReceiptFacts, placement: &Placement) {
    writer.begin_object();
    field_u64(writer, b"type", facts.type_byte as u64);
    field_u64(writer, b"status", if facts.success { 1 } else { 0 });
    field_u64(writer, b"cumulativeGasUsed", facts.cumulative_gas_used);
    writer.key(b"logs");
    writer.begin_array();
    let mut index: usize = 0;
    while index < facts.logs.len() {
        write_log(writer, &facts.logs[index], placement, &facts.transaction_hash, facts.first_log_index.wrapping_add(index as u64));
        index += 1;
    }
    writer.end_array();
    if let Some(nonce) = facts.deposit_nonce {
        field_u64(writer, b"depositNonce", nonce);
    }
    if let Some(version) = facts.deposit_receipt_version {
        field_u64(writer, b"depositReceiptVersion", version);
    }
    field_hex(writer, b"logsBloom", facts.bloom.as_slice());
    field_hex(writer, b"transactionHash", facts.transaction_hash.as_slice());
    field_u64(writer, b"transactionIndex", placement.index);
    field_hex(writer, b"blockHash", placement.block_hash.as_slice());
    field_u64(writer, b"blockNumber", placement.block_number);
    field_u64(writer, b"gasUsed", facts.gas_used);
    field_word(writer, b"effectiveGasPrice", facts.effective_gas_price);
    if let Some(blob_gas_used) = facts.blob_gas_used {
        field_u64(writer, b"blobGasUsed", blob_gas_used);
    }
    if let Some(price) = facts.blob_gas_price {
        field_word(writer, b"blobGasPrice", price);
    }
    field_hex(writer, b"from", facts.from.as_slice());
    field_address_or_null(writer, b"to", &facts.to);
    field_address_or_null(writer, b"contractAddress", &facts.contract_address);
    if let Some(op) = facts.op {
        field_word(writer, b"l1GasPrice", op.l1_gas_price);
        writer.key(b"l1GasUsed");
        quantity_u128(writer, op.l1_gas_used);
        field_word(writer, b"l1Fee", op.l1_fee);
        if let Some(scalar) = op.l1_fee_scalar {
            writer.key(b"l1FeeScalar");
            write_l1_fee_scalar(writer, scalar);
        }
        field_u64(writer, b"l1BaseFeeScalar", op.l1_base_fee_scalar);
        if let Some(blob_base_fee) = op.l1_blob_base_fee {
            field_word(writer, b"l1BlobBaseFee", blob_base_fee);
        }
        if let Some(blob_scalar) = op.l1_blob_base_fee_scalar {
            field_u64(writer, b"l1BlobBaseFeeScalar", blob_scalar);
        }
        if let Some(op_scalar) = op.operator_fee_scalar {
            field_u64(writer, b"operatorFeeScalar", op_scalar);
        }
        if let Some(op_const) = op.operator_fee_constant {
            field_u64(writer, b"operatorFeeConstant", op_const);
        }
        if let Some(da_scalar) = op.da_footprint_gas_scalar {
            field_u64(writer, b"daFootprintGasScalar", da_scalar);
        }
    }
    writer.end_object();
}

pub fn create_address(sender: &[u8; 20], nonce: u64) -> [u8; 20] {
    let mut out: Vec<u8> = Vec::with_capacity(32);
    let marker = rlp::begin_list(&mut out);
    rlp::encode_bytes(&mut out, sender.as_slice());
    rlp::encode_u64(&mut out, nonce);
    rlp::end_list(&mut out, marker);
    let digest = keccak::keccak256(out.as_slice());
    let mut address = [0u8; 20];
    address.copy_from_slice(&digest[12..32]);
    address
}

fn list_header_len(payload: usize) -> usize {
    if payload < 56 {
        return 1;
    }
    let mut bytes: usize = 0;
    let mut rest = payload;
    while rest > 0 {
        bytes = bytes.wrapping_add(1);
        rest >>= 8;
    }
    bytes.wrapping_add(1)
}

fn string_len(len: usize, first: u8) -> usize {
    if len == 1 && first < 0x80 {
        return 1;
    }
    list_header_len(len).wrapping_add(len)
}

pub fn block_size(header: &[u8], transactions: &[&[u8]], withdrawals: usize) -> u64 {
    let mut body: usize = 0;
    let mut index: usize = 0;
    while index < transactions.len() {
        let raw = transactions[index];
        if raw.len() > 0 && raw[0] >= 0xc0 {
            body = body.wrapping_add(raw.len());
        } else if raw.len() > 0 {
            body = body.wrapping_add(string_len(raw.len(), raw[0]));
        } else {
            body = body.wrapping_add(1);
        }
        index += 1;
    }
    let payload = header.len().wrapping_add(list_header_len(body)).wrapping_add(body).wrapping_add(1).wrapping_add(withdrawals);
    list_header_len(payload).wrapping_add(payload) as u64
}
