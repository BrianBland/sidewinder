use rlp::Rlp;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Malformed,
    HeaderNumber,
    HeaderLink,
    AnchorMismatch,
    TransactionsRoot,
    OmmersHash,
    Withdrawals,
    ReceiptsRoot,
    TooManyItems,
    UnknownRequest,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HeaderInfo {
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub ommers_hash: [u8; 32],
    pub transactions_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub number: u64,
    pub timestamp: u64,
}

const HEADER_MIN_FIELDS: usize = 15;
const HEADER_MAX_FIELDS: usize = 21;

fn hash_field<'a>(item: &Rlp<'a>) -> Result<[u8; 32], Fault> {
    match item.as_hash() {
        Ok(hash) => Ok(hash),
        Err(_) => Err(Fault::Malformed),
    }
}

fn number_field<'a>(item: &Rlp<'a>) -> Result<u64, Fault> {
    match item.as_u64() {
        Ok(value) => Ok(value),
        Err(_) => Err(Fault::Malformed),
    }
}

pub fn parse_header(raw: &[u8]) -> Result<HeaderInfo, Fault> {
    let item = match rlp::decode_exact(raw) {
        Ok(item) => item,
        Err(_) => return Err(Fault::Malformed),
    };
    let mut fields = match item.items() {
        Ok(fields) => fields,
        Err(_) => return Err(Fault::Malformed),
    };
    let mut info = HeaderInfo {
        hash: keccak::keccak256(raw),
        parent_hash: [0u8; 32],
        ommers_hash: [0u8; 32],
        transactions_root: [0u8; 32],
        receipts_root: [0u8; 32],
        number: 0,
        timestamp: 0,
    };
    let mut index: usize = 0;
    loop {
        let field = match fields.next() {
            None => break,
            Some(Err(_)) => return Err(Fault::Malformed),
            Some(Ok(field)) => field,
        };
        if field.is_list() {
            return Err(Fault::Malformed);
        }
        if index == 0 {
            info.parent_hash = hash_field(&field)?;
        } else if index == 1 {
            info.ommers_hash = hash_field(&field)?;
        } else if index == 4 {
            info.transactions_root = hash_field(&field)?;
        } else if index == 5 {
            info.receipts_root = hash_field(&field)?;
        } else if index == 8 {
            info.number = number_field(&field)?;
        } else if index == 11 {
            info.timestamp = number_field(&field)?;
        }
        index += 1;
    }
    if index < HEADER_MIN_FIELDS || index > HEADER_MAX_FIELDS {
        return Err(Fault::Malformed);
    }
    Ok(info)
}

pub fn validate_body<'a>(header: &HeaderInfo, body: &Rlp<'a>) -> Result<usize, Fault> {
    let decoded = match ethwire::message::decode_block_body(body) {
        Ok(decoded) => decoded,
        Err(_) => return Err(Fault::Malformed),
    };
    if keccak::keccak256(decoded.ommers.raw()) != header.ommers_hash {
        return Err(Fault::OmmersHash);
    }
    match decoded.withdrawals {
        Some(list) => {
            if list.payload().len() != 0 {
                return Err(Fault::Withdrawals);
            }
        }
        None => {}
    }
    let mut envelopes: Vec<&[u8]> = Vec::new();
    let mut cursor = decoded.transactions;
    loop {
        match cursor.next() {
            None => break,
            Some(Err(_)) => return Err(Fault::Malformed),
            Some(Ok(envelope)) => envelopes.push(envelope),
        }
    }
    if types::ordered_trie_root(envelopes.as_slice()) != header.transactions_root {
        return Err(Fault::TransactionsRoot);
    }
    Ok(envelopes.len())
}

fn add_log_to_bloom<'a>(members: &mut Vec<&'a [u8]>, log: &Rlp<'a>) -> Result<(), Fault> {
    let mut fields = match log.items() {
        Ok(fields) => fields,
        Err(_) => return Err(Fault::Malformed),
    };
    let address = match fields.next() {
        Some(Ok(item)) => match item.as_bytes() {
            Ok(bytes) => bytes,
            Err(_) => return Err(Fault::Malformed),
        },
        _ => return Err(Fault::Malformed),
    };
    if address.len() != 20 {
        return Err(Fault::Malformed);
    }
    members.push(address);
    let mut topics = match fields.next() {
        Some(Ok(item)) => match item.items() {
            Ok(topics) => topics,
            Err(_) => return Err(Fault::Malformed),
        },
        _ => return Err(Fault::Malformed),
    };
    loop {
        match topics.next() {
            None => break,
            Some(Err(_)) => return Err(Fault::Malformed),
            Some(Ok(topic)) => {
                let bytes = match topic.as_bytes() {
                    Ok(bytes) => bytes,
                    Err(_) => return Err(Fault::Malformed),
                };
                if bytes.len() != 32 {
                    return Err(Fault::Malformed);
                }
                members.push(bytes);
            }
        }
    }
    match fields.next() {
        Some(Ok(item)) => {
            if item.is_list() {
                return Err(Fault::Malformed);
            }
        }
        _ => return Err(Fault::Malformed),
    }
    match fields.next() {
        None => Ok(()),
        _ => Err(Fault::Malformed),
    }
}

fn logs_bloom<'a>(logs: &Rlp<'a>) -> Result<[u8; 256], Fault> {
    let mut members: Vec<&'a [u8]> = Vec::new();
    let mut cursor = match logs.items() {
        Ok(cursor) => cursor,
        Err(_) => return Err(Fault::Malformed),
    };
    loop {
        match cursor.next() {
            None => {
                let mut bloom = [0u8; 256];
                types::bloom_add_many(&mut bloom, members.as_slice());
                return Ok(bloom);
            }
            Some(Err(_)) => return Err(Fault::Malformed),
            Some(Ok(log)) => add_log_to_bloom(&mut members, &log)?,
        }
    }
}

fn put_bloomed_receipt<'a>(receipt: &ethwire::message::Receipt<'a>, bloom: &[u8], trailing: &[u8], out: &mut Vec<u8>) {
    let mut payload: Vec<u8> = Vec::with_capacity(300 + receipt.logs.raw().len() + trailing.len());
    rlp::encode_bytes(&mut payload, receipt.status_or_state);
    rlp::encode_u64(&mut payload, receipt.cumulative_gas_used);
    rlp::encode_bytes(&mut payload, bloom);
    payload.extend_from_slice(receipt.logs.raw());
    payload.extend_from_slice(trailing);
    if receipt.tx_type != 0 {
        out.push(receipt.tx_type);
    }
    rlp::encode_list_header(out, payload.len());
    out.extend_from_slice(payload.as_slice());
}

fn put_compact_receipt<'a>(receipt: &ethwire::message::Receipt<'a>, out: &mut Vec<u8>) {
    let mut payload: Vec<u8> = Vec::with_capacity(32 + receipt.logs.raw().len() + receipt.trailing.len());
    rlp::encode_u64(&mut payload, receipt.tx_type as u64);
    rlp::encode_bytes(&mut payload, receipt.status_or_state);
    rlp::encode_u64(&mut payload, receipt.cumulative_gas_used);
    payload.extend_from_slice(receipt.logs.raw());
    payload.extend_from_slice(receipt.trailing);
    rlp::encode_list_header(out, payload.len());
    out.extend_from_slice(payload.as_slice());
}

pub struct ReceiptEncodings {
    pub count: usize,
    pub root: [u8; 32],
    pub compact: Vec<u8>,
    pub legacy: Vec<u8>,
}

pub fn encode_receipts<'a>(block: &Rlp<'a>, version: u64) -> Result<ReceiptEncodings, Fault> {
    let mut cursor = match ethwire::message::ReceiptCursor::over(block, version) {
        Ok(cursor) => cursor,
        Err(_) => return Err(Fault::Malformed),
    };
    let mut consensus: Vec<u8> = Vec::with_capacity(block.raw().len() * 2);
    let mut ends: Vec<usize> = Vec::new();
    let mut compact_payload: Vec<u8> = Vec::with_capacity(block.raw().len());
    let mut legacy_payload: Vec<u8> = Vec::with_capacity(block.raw().len() * 2);
    loop {
        let receipt = match cursor.next() {
            None => break,
            Some(Err(_)) => return Err(Fault::Malformed),
            Some(Ok(receipt)) => receipt,
        };
        let computed = logs_bloom(&receipt.logs)?;
        let bloom = match receipt.bloom {
            Some(bloom) => bloom,
            None => computed.as_slice(),
        };
        let start = consensus.len();
        if receipt.deposit_receipt_version().is_some() || receipt.trailing.len() == 0 {
            put_bloomed_receipt(&receipt, bloom, receipt.trailing, &mut consensus);
            ethwire::message::put_transaction(&mut legacy_payload, &consensus[start..]);
        } else {
            put_bloomed_receipt(&receipt, bloom, &[], &mut consensus);
            let mut noted: Vec<u8> = Vec::with_capacity(consensus.len() - start + receipt.trailing.len());
            put_bloomed_receipt(&receipt, bloom, receipt.trailing, &mut noted);
            ethwire::message::put_transaction(&mut legacy_payload, noted.as_slice());
        }
        ends.push(consensus.len());
        put_compact_receipt(&receipt, &mut compact_payload);
    }
    let all = consensus.as_slice();
    let mut items: Vec<&[u8]> = Vec::with_capacity(ends.len());
    let mut start: usize = 0;
    let mut index: usize = 0;
    while index < ends.len() {
        items.push(&all[start..ends[index]]);
        start = ends[index];
        index += 1;
    }
    let root = types::ordered_trie_root(items.as_slice());
    let mut compact: Vec<u8> = Vec::with_capacity(compact_payload.len() + 4);
    rlp::encode_list_header(&mut compact, compact_payload.len());
    compact.extend_from_slice(compact_payload.as_slice());
    let mut legacy: Vec<u8> = Vec::with_capacity(legacy_payload.len() + 4);
    rlp::encode_list_header(&mut legacy, legacy_payload.len());
    legacy.extend_from_slice(legacy_payload.as_slice());
    Ok(ReceiptEncodings { count: ends.len(), root: root, compact: compact, legacy: legacy })
}

pub fn validate_receipts<'a>(header: &HeaderInfo, block: &Rlp<'a>, version: u64) -> Result<ReceiptEncodings, Fault> {
    let encodings = encode_receipts(block, version)?;
    if encodings.root != header.receipts_root {
        return Err(Fault::ReceiptsRoot);
    }
    Ok(encodings)
}
