pub const DEPOSIT_EVENT_SIGNATURE: &[u8] = b"TransactionDeposited(address,address,uint256,bytes)";
pub const DEPOSIT_TX_TYPE: u8 = 0x7e;
pub const USER_DEPOSIT_SOURCE_DOMAIN: u8 = 0;
pub const L1_INFO_DEPOSIT_SOURCE_DOMAIN: u8 = 1;
pub const UPGRADE_DEPOSIT_SOURCE_DOMAIN: u8 = 2;
pub const BASE_TIME_DEPOSIT_SOURCE_DOMAIN: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DepositError {
    UnexpectedTopicsLen,
    InvalidSelector,
    IncompleteOpaqueData,
    UnalignedData,
    FromDecode,
    ToDecode,
    InvalidOpaqueDataOffset,
    OpaqueContentOverflow,
    OpaqueDataPaddingOverflow,
    InvalidOpaqueDataLength,
    InvalidOpaqueDataPadding,
    InvalidVersion,
    UnexpectedOpaqueDataLen,
}

pub struct DepositTx<'a> {
    pub source_hash: [u8; 32],
    pub from: [u8; 20],
    pub to: Option<[u8; 20]>,
    pub mint: u128,
    pub value: [u8; 32],
    pub gas_limit: u64,
    pub is_system_transaction: bool,
    pub input: &'a [u8],
}

pub fn encode_deposit_tx(tx: &DepositTx) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(tx.input.len() + 128);
    out.push(DEPOSIT_TX_TYPE);
    let list = rlp::begin_list(&mut out);
    rlp::encode_bytes(&mut out, tx.source_hash.as_slice());
    rlp::encode_bytes(&mut out, tx.from.as_slice());
    match tx.to {
        Some(to) => rlp::encode_bytes(&mut out, to.as_slice()),
        None => rlp::encode_bytes(&mut out, &[]),
    }
    rlp::encode_be_trimmed(&mut out, tx.mint.to_be_bytes().as_slice());
    rlp::encode_be_trimmed(&mut out, tx.value.as_slice());
    rlp::encode_u64(&mut out, tx.gas_limit);
    rlp::encode_bool(&mut out, tx.is_system_transaction);
    rlp::encode_bytes(&mut out, tx.input);
    rlp::end_list(&mut out, list);
    out
}

fn domain_hash(domain: u8, inner: &[u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; 64];
    preimage[31] = domain;
    let mut index = 0;
    while index < 32 {
        preimage[32 + index] = inner[index];
        index += 1;
    }
    keccak::keccak256_64(&preimage)
}

fn block_scoped_source_hash(domain: u8, l1_block_hash: &[u8; 32], index_in_block: u64) -> [u8; 32] {
    let mut preimage = [0u8; 64];
    let mut index = 0;
    while index < 32 {
        preimage[index] = l1_block_hash[index];
        index += 1;
    }
    let number = index_in_block.to_be_bytes();
    index = 0;
    while index < 8 {
        preimage[56 + index] = number[index];
        index += 1;
    }
    let inner = keccak::keccak256_64(&preimage);
    domain_hash(domain, &inner)
}

pub fn user_deposit_source_hash(l1_block_hash: &[u8; 32], log_index: u64) -> [u8; 32] {
    block_scoped_source_hash(USER_DEPOSIT_SOURCE_DOMAIN, l1_block_hash, log_index)
}

pub fn l1_info_deposit_source_hash(l1_block_hash: &[u8; 32], sequence_number: u64) -> [u8; 32] {
    block_scoped_source_hash(L1_INFO_DEPOSIT_SOURCE_DOMAIN, l1_block_hash, sequence_number)
}

pub fn upgrade_deposit_source_hash(intent: &[u8]) -> [u8; 32] {
    let inner = keccak::keccak256(intent);
    domain_hash(UPGRADE_DEPOSIT_SOURCE_DOMAIN, &inner)
}

pub fn base_time_deposit_source_hash(l2_block_number: u64) -> [u8; 32] {
    let preimage = chainspec::base_time_source_hash_preimage(l2_block_number);
    let inner = keccak::keccak256_32(&preimage);
    domain_hash(BASE_TIME_DEPOSIT_SOURCE_DOMAIN, &inner)
}

pub fn deposit_event_topic() -> [u8; 32] {
    keccak::keccak256(DEPOSIT_EVENT_SIGNATURE)
}

fn topic_address(topic: &[u8; 32]) -> Option<[u8; 20]> {
    let mut index = 0;
    while index < 12 {
        if topic[index] != 0 {
            return None;
        }
        index += 1;
    }
    let mut address = [0u8; 20];
    index = 0;
    while index < 20 {
        address[index] = topic[12 + index];
        index += 1;
    }
    Some(address)
}

fn word_as_u64(data: &[u8], at: usize) -> Option<u64> {
    let mut index = 0;
    while index < 24 {
        if data[at + index] != 0 {
            return None;
        }
        index += 1;
    }
    let mut value = 0u64;
    while index < 32 {
        value = (value << 8) | (data[at + index] as u64);
        index += 1;
    }
    Some(value)
}

pub fn decode_deposit_log(
    l1_block_hash: &[u8; 32],
    log_index: u64,
    topics: &[[u8; 32]],
    data: &[u8],
    event_topic: &[u8; 32],
) -> Result<Vec<u8>, DepositError> {
    if topics.len() != 4 {
        return Err(DepositError::UnexpectedTopicsLen);
    }
    if topics[0] != *event_topic {
        return Err(DepositError::InvalidSelector);
    }
    if data.len() < 64 {
        return Err(DepositError::IncompleteOpaqueData);
    }
    if data.len() % 32 != 0 {
        return Err(DepositError::UnalignedData);
    }
    let from = match topic_address(&topics[1]) {
        Some(address) => address,
        None => return Err(DepositError::FromDecode),
    };
    let to = match topic_address(&topics[2]) {
        Some(address) => address,
        None => return Err(DepositError::ToDecode),
    };
    match word_as_u64(data, 0) {
        Some(32) => {}
        _ => return Err(DepositError::InvalidOpaqueDataOffset),
    }
    let content_len = match word_as_u64(data, 32) {
        Some(length) => length,
        None => return Err(DepositError::OpaqueContentOverflow),
    };
    let padded_len = (content_len.saturating_add(31) / 32).saturating_mul(32);
    let padding_end = match 64u64.checked_add(padded_len) {
        Some(end) => end,
        None => return Err(DepositError::OpaqueDataPaddingOverflow),
    };
    let available = (data.len() - 64) as u64;
    if content_len > available {
        return Err(DepositError::InvalidOpaqueDataLength);
    }
    let content_len = content_len as usize;
    let opaque = &data[64..64 + content_len];
    if content_len % 32 != 0 {
        if padding_end > data.len() as u64 {
            return Err(DepositError::InvalidOpaqueDataPadding);
        }
        let mut index = 64 + content_len;
        while index < padding_end as usize {
            if data[index] != 0 {
                return Err(DepositError::InvalidOpaqueDataPadding);
            }
            index += 1;
        }
    }
    let mut index = 0;
    while index < 32 {
        if topics[3][index] != 0 {
            return Err(DepositError::InvalidVersion);
        }
        index += 1;
    }
    if opaque.len() < 32 + 32 + 8 + 1 {
        return Err(DepositError::UnexpectedOpaqueDataLen);
    }
    let mut mint = 0u128;
    index = 16;
    while index < 32 {
        mint = (mint << 8) | (opaque[index] as u128);
        index += 1;
    }
    let mut value = [0u8; 32];
    index = 0;
    while index < 32 {
        value[index] = opaque[32 + index];
        index += 1;
    }
    let mut gas_limit = 0u64;
    index = 64;
    while index < 72 {
        gas_limit = (gas_limit << 8) | (opaque[index] as u64);
        index += 1;
    }
    let tx = DepositTx {
        source_hash: user_deposit_source_hash(l1_block_hash, log_index),
        from: from,
        to: if opaque[72] == 0 { Some(to) } else { None },
        mint: mint,
        value: value,
        gas_limit: gas_limit,
        is_system_transaction: false,
        input: &opaque[73..],
    };
    Ok(encode_deposit_tx(&tx))
}

pub fn derive_deposits<'a>(l1_block_hash: &[u8; 32], receipts: &[types::Receipt<'a>], deposit_contract: &[u8; 20]) -> Result<Vec<Vec<u8>>, DepositError> {
    let event_topic = deposit_event_topic();
    let mut deposits: Vec<Vec<u8>> = Vec::new();
    let mut global_index = 0u64;
    let mut receipt_index = 0;
    while receipt_index < receipts.len() {
        let receipt = &receipts[receipt_index];
        receipt_index += 1;
        if !receipt.success {
            continue;
        }
        let mut log_position = 0;
        while log_position < receipt.logs.len() {
            let log = &receipt.logs[log_position];
            log_position += 1;
            let current_index = global_index;
            global_index += 1;
            if log.topics.is_empty() || log.topics[0] != event_topic {
                continue;
            }
            if log.address != *deposit_contract {
                continue;
            }
            deposits.push(decode_deposit_log(l1_block_hash, current_index, log.topics, log.data, &event_topic)?);
        }
    }
    Ok(deposits)
}
