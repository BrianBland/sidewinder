use crate::batch::BatchError;
use crate::config::MAX_SPAN_BATCH_ELEMENTS;
use crate::varint::read_uvarint;

pub const LEGACY_TX_TYPE: u8 = 0x00;
pub const EIP2930_TX_TYPE: u8 = 0x01;
pub const EIP1559_TX_TYPE: u8 = 0x02;
pub const EIP7702_TX_TYPE: u8 = 0x04;
pub const BASE_TX_TYPE: u8 = 0x79;
pub const DEPOSIT_TX_TYPE: u8 = 0x7e;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpanBatchElement {
    pub epoch_num: u64,
    pub timestamp: u64,
    pub transactions: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpanBatch {
    pub parent_check: [u8; 20],
    pub l1_origin_check: [u8; 20],
    pub batches: Vec<SpanBatchElement>,
}

impl SpanBatch {
    pub fn starting_timestamp(&self) -> u64 {
        self.batches[0].timestamp
    }

    pub fn final_timestamp(&self) -> u64 {
        self.batches[self.batches.len() - 1].timestamp
    }

    pub fn starting_epoch_num(&self) -> u64 {
        self.batches[0].epoch_num
    }

    pub fn final_epoch_num(&self) -> u64 {
        self.batches[self.batches.len() - 1].epoch_num
    }

    pub fn check_origin_hash(&self, hash: &[u8; 32]) -> bool {
        prefix_matches(&self.l1_origin_check, hash)
    }

    pub fn check_parent_hash(&self, hash: &[u8; 32]) -> bool {
        prefix_matches(&self.parent_check, hash)
    }
}

fn prefix_matches(check: &[u8; 20], hash: &[u8; 32]) -> bool {
    let mut index = 0;
    while index < 20 {
        if check[index] != hash[index] {
            return false;
        }
        index += 1;
    }
    true
}

pub struct Bits<'a> {
    bytes: &'a [u8],
}

impl<'a> Bits<'a> {
    pub fn decode(input: &'a [u8], at: usize, bit_length: usize) -> Result<(Bits<'a>, usize), BatchError> {
        let byte_length = bit_length / 8 + if bit_length % 8 != 0 { 1 } else { 0 };
        if input.len() - at < byte_length {
            return Err(BatchError::BitfieldTooShort);
        }
        let bits = Bits { bytes: &input[at..at + byte_length] };
        if bits.bit_len() > bit_length {
            return Err(BatchError::BitfieldTooLong);
        }
        Ok((bits, at + byte_length))
    }

    pub fn get(&self, index: usize) -> Option<bool> {
        let byte_index = index / 8;
        if byte_index >= self.bytes.len() {
            return None;
        }
        let byte = self.bytes[self.bytes.len() - byte_index - 1];
        Some(byte & (1u8 << (index % 8)) != 0)
    }

    pub fn bit_len(&self) -> usize {
        let mut index = 0;
        while index < self.bytes.len() {
            let byte = self.bytes[index];
            if byte != 0 {
                let top = 8 - (byte.leading_zeros() as usize);
                return top + (self.bytes.len() - index - 1) * 8;
            }
            index += 1;
        }
        0
    }

    pub fn count_ones(&self) -> u64 {
        let mut total = 0u64;
        let mut index = 0;
        while index < self.bytes.len() {
            total += self.bytes[index].count_ones() as u64;
            index += 1;
        }
        total
    }
}

struct TxData<'a> {
    tx_type: u8,
    list: &'a [u8],
}

fn read_tx_data<'a>(input: &'a [u8], at: usize) -> Result<(TxData<'a>, usize), BatchError> {
    if at >= input.len() {
        return Err(BatchError::InvalidTransactionData);
    }
    let first = input[at];
    let mut tx_type = LEGACY_TX_TYPE;
    let mut start = at;
    if first <= 0x7f {
        tx_type = first;
        start = at + 1;
    }
    let header = match rlp::decode_header(input, start) {
        Ok(header) => header,
        Err(_) => return Err(BatchError::InvalidTransactionData),
    };
    if !header.list {
        return Err(BatchError::InvalidTransactionData);
    }
    let end = header.end();
    if end - start > MAX_SPAN_BATCH_ELEMENTS as usize {
        return Err(BatchError::TooBigSpanBatchSize);
    }
    match tx_type {
        LEGACY_TX_TYPE | EIP2930_TX_TYPE | EIP1559_TX_TYPE | EIP7702_TX_TYPE | BASE_TX_TYPE | DEPOSIT_TX_TYPE => {}
        _ => return Err(BatchError::InvalidTransactionType),
    }
    Ok((TxData { tx_type: if first <= 0x7f { first } else { 0xff }, list: &input[start..end] }, end))
}

fn next_field<'a>(fields: &mut rlp::ListCursor<'a>) -> Result<rlp::Rlp<'a>, BatchError> {
    match fields.next() {
        Some(Ok(field)) => Ok(field),
        _ => Err(BatchError::InvalidTransactionData),
    }
}

fn next_word<'a>(fields: &mut rlp::ListCursor<'a>) -> Result<[u8; 32], BatchError> {
    let field = next_field(fields)?;
    match field.as_u256_bytes() {
        Ok(word) => Ok(word),
        Err(_) => Err(BatchError::InvalidTransactionData),
    }
}

fn next_string<'a>(fields: &mut rlp::ListCursor<'a>) -> Result<&'a [u8], BatchError> {
    let field = next_field(fields)?;
    match field.as_bytes() {
        Ok(bytes) => Ok(bytes),
        Err(_) => Err(BatchError::InvalidTransactionData),
    }
}

fn validate_access_list<'a>(item: &rlp::Rlp<'a>) -> Result<(), BatchError> {
    let mut entries = match item.items() {
        Ok(cursor) => cursor,
        Err(_) => return Err(BatchError::InvalidTransactionData),
    };
    loop {
        let entry = match entries.next() {
            None => break,
            Some(Ok(entry)) => entry,
            Some(Err(_)) => return Err(BatchError::InvalidTransactionData),
        };
        let mut parts = match entry.items() {
            Ok(cursor) => cursor,
            Err(_) => return Err(BatchError::InvalidTransactionData),
        };
        let address = next_field(&mut parts)?;
        if address.as_address().is_err() {
            return Err(BatchError::InvalidTransactionData);
        }
        let keys = next_field(&mut parts)?;
        if !parts.is_done() {
            return Err(BatchError::InvalidTransactionData);
        }
        let mut key_cursor = match keys.items() {
            Ok(cursor) => cursor,
            Err(_) => return Err(BatchError::InvalidTransactionData),
        };
        loop {
            match key_cursor.next() {
                None => break,
                Some(Ok(key)) => {
                    if key.as_hash().is_err() {
                        return Err(BatchError::InvalidTransactionData);
                    }
                }
                Some(Err(_)) => return Err(BatchError::InvalidTransactionData),
            }
        }
    }
    Ok(())
}

fn validate_authorization_list<'a>(item: &rlp::Rlp<'a>) -> Result<(), BatchError> {
    let mut entries = match item.items() {
        Ok(cursor) => cursor,
        Err(_) => return Err(BatchError::InvalidTransactionData),
    };
    loop {
        let entry = match entries.next() {
            None => break,
            Some(Ok(entry)) => entry,
            Some(Err(_)) => return Err(BatchError::InvalidTransactionData),
        };
        let mut parts = match entry.items() {
            Ok(cursor) => cursor,
            Err(_) => return Err(BatchError::InvalidTransactionData),
        };
        next_word(&mut parts)?;
        let address = next_field(&mut parts)?;
        if address.as_address().is_err() {
            return Err(BatchError::InvalidTransactionData);
        }
        let nonce = next_field(&mut parts)?;
        if nonce.as_u64().is_err() {
            return Err(BatchError::InvalidTransactionData);
        }
        let parity = next_field(&mut parts)?;
        match parity.as_u64() {
            Ok(value) => {
                if value > 0xff {
                    return Err(BatchError::InvalidTransactionData);
                }
            }
            Err(_) => return Err(BatchError::InvalidTransactionData),
        }
        next_word(&mut parts)?;
        next_word(&mut parts)?;
        if !parts.is_done() {
            return Err(BatchError::InvalidTransactionData);
        }
    }
    Ok(())
}

pub struct TxParts<'a> {
    pub nonce: u64,
    pub gas: u64,
    pub to: Option<&'a [u8]>,
    pub chain_id: u64,
    pub y_parity: bool,
    pub r: &'a [u8],
    pub s: &'a [u8],
    pub protected: bool,
}

fn put_to(out: &mut Vec<u8>, to: Option<&[u8]>) {
    match to {
        Some(address) => rlp::encode_bytes(out, address),
        None => rlp::encode_bytes(out, &[]),
    }
}

fn put_signature(out: &mut Vec<u8>, parts: &TxParts) {
    rlp::encode_u64(out, if parts.y_parity { 1 } else { 0 });
    rlp::encode_be_trimmed(out, parts.r);
    rlp::encode_be_trimmed(out, parts.s);
}

fn build_tx(data: &TxData, parts: &TxParts) -> Result<Vec<u8>, BatchError> {
    let item = match rlp::decode_exact(data.list) {
        Ok(item) => item,
        Err(_) => return Err(BatchError::InvalidTransactionData),
    };
    let mut fields = match item.items() {
        Ok(cursor) => cursor,
        Err(_) => return Err(BatchError::InvalidTransactionData),
    };
    let mut out: Vec<u8> = Vec::with_capacity(data.list.len() + 160);
    match data.tx_type {
        0xff => {
            let value = next_word(&mut fields)?;
            let gas_price = next_word(&mut fields)?;
            let input = next_string(&mut fields)?;
            if !fields.is_done() {
                return Err(BatchError::InvalidTransactionData);
            }
            let list = rlp::begin_list(&mut out);
            rlp::encode_u64(&mut out, parts.nonce);
            rlp::encode_be_trimmed(&mut out, &gas_price[16..]);
            rlp::encode_u64(&mut out, parts.gas);
            put_to(&mut out, parts.to);
            rlp::encode_be_trimmed(&mut out, value.as_slice());
            rlp::encode_bytes(&mut out, input);
            let parity = if parts.y_parity { 1u128 } else { 0u128 };
            let v = if parts.protected { (parts.chain_id as u128) * 2 + 35 + parity } else { 27 + parity };
            rlp::encode_be_trimmed(&mut out, v.to_be_bytes().as_slice());
            rlp::encode_be_trimmed(&mut out, parts.r);
            rlp::encode_be_trimmed(&mut out, parts.s);
            rlp::end_list(&mut out, list);
        }
        EIP2930_TX_TYPE => {
            let value = next_word(&mut fields)?;
            let gas_price = next_word(&mut fields)?;
            let input = next_string(&mut fields)?;
            let access_list = next_field(&mut fields)?;
            validate_access_list(&access_list)?;
            if !fields.is_done() {
                return Err(BatchError::InvalidTransactionData);
            }
            out.push(EIP2930_TX_TYPE);
            let list = rlp::begin_list(&mut out);
            rlp::encode_u64(&mut out, parts.chain_id);
            rlp::encode_u64(&mut out, parts.nonce);
            rlp::encode_be_trimmed(&mut out, &gas_price[16..]);
            rlp::encode_u64(&mut out, parts.gas);
            put_to(&mut out, parts.to);
            rlp::encode_be_trimmed(&mut out, value.as_slice());
            rlp::encode_bytes(&mut out, input);
            out.extend_from_slice(access_list.raw());
            put_signature(&mut out, parts);
            rlp::end_list(&mut out, list);
        }
        EIP1559_TX_TYPE => {
            let value = next_word(&mut fields)?;
            let max_priority_fee = next_word(&mut fields)?;
            let max_fee = next_word(&mut fields)?;
            let input = next_string(&mut fields)?;
            let access_list = next_field(&mut fields)?;
            validate_access_list(&access_list)?;
            if !fields.is_done() {
                return Err(BatchError::InvalidTransactionData);
            }
            out.push(EIP1559_TX_TYPE);
            let list = rlp::begin_list(&mut out);
            rlp::encode_u64(&mut out, parts.chain_id);
            rlp::encode_u64(&mut out, parts.nonce);
            rlp::encode_be_trimmed(&mut out, &max_priority_fee[16..]);
            rlp::encode_be_trimmed(&mut out, &max_fee[16..]);
            rlp::encode_u64(&mut out, parts.gas);
            put_to(&mut out, parts.to);
            rlp::encode_be_trimmed(&mut out, value.as_slice());
            rlp::encode_bytes(&mut out, input);
            out.extend_from_slice(access_list.raw());
            put_signature(&mut out, parts);
            rlp::end_list(&mut out, list);
        }
        EIP7702_TX_TYPE => {
            let value = next_word(&mut fields)?;
            let max_priority_fee = next_word(&mut fields)?;
            let max_fee = next_word(&mut fields)?;
            let input = next_string(&mut fields)?;
            let access_list = next_field(&mut fields)?;
            validate_access_list(&access_list)?;
            let authorization_list = next_field(&mut fields)?;
            validate_authorization_list(&authorization_list)?;
            if !fields.is_done() {
                return Err(BatchError::InvalidTransactionData);
            }
            let to = match parts.to {
                Some(address) => address,
                None => return Err(BatchError::InvalidTransactionData),
            };
            out.push(EIP7702_TX_TYPE);
            let list = rlp::begin_list(&mut out);
            rlp::encode_u64(&mut out, parts.chain_id);
            rlp::encode_u64(&mut out, parts.nonce);
            rlp::encode_be_trimmed(&mut out, &max_priority_fee[16..]);
            rlp::encode_be_trimmed(&mut out, &max_fee[16..]);
            rlp::encode_u64(&mut out, parts.gas);
            rlp::encode_bytes(&mut out, to);
            rlp::encode_be_trimmed(&mut out, value.as_slice());
            rlp::encode_bytes(&mut out, input);
            out.extend_from_slice(access_list.raw());
            out.extend_from_slice(authorization_list.raw());
            put_signature(&mut out, parts);
            rlp::end_list(&mut out, list);
        }
        BASE_TX_TYPE => return Err(BatchError::BaseTransactionUnsupported),
        _ => return Err(BatchError::InvalidTransactionType),
    }
    Ok(out)
}

pub fn decode_span_batch(input: &[u8], block_time: u64, genesis_time: u64, chain_id: u64) -> Result<SpanBatch, BatchError> {
    let (rel_timestamp, at) = match read_uvarint(input, 0) {
        Some(read) => read,
        None => return Err(BatchError::RelativeTimestamp),
    };
    let (l1_origin_num, at) = match read_uvarint(input, at) {
        Some(read) => read,
        None => return Err(BatchError::L1OriginNumber),
    };
    if input.len() - at < 20 {
        return Err(BatchError::ParentCheck);
    }
    let mut parent_check = [0u8; 20];
    let mut index = 0;
    while index < 20 {
        parent_check[index] = input[at + index];
        index += 1;
    }
    let at = at + 20;
    if input.len() - at < 20 {
        return Err(BatchError::L1OriginCheck);
    }
    let mut l1_origin_check = [0u8; 20];
    index = 0;
    while index < 20 {
        l1_origin_check[index] = input[at + index];
        index += 1;
    }
    let at = at + 20;
    let (block_count, at) = match read_uvarint(input, at) {
        Some(read) => read,
        None => return Err(BatchError::BlockCount),
    };
    if block_count > MAX_SPAN_BATCH_ELEMENTS {
        return Err(BatchError::TooBigSpanBatchSize);
    }
    if block_count == 0 {
        return Err(BatchError::EmptySpanBatch);
    }
    let block_count = block_count as usize;
    let (origin_bits, mut at) = Bits::decode(input, at, block_count)?;
    let mut block_tx_counts: Vec<u64> = Vec::new();
    let mut total_tx_count = 0u64;
    let mut block = 0;
    while block < block_count {
        let (count, next) = match read_uvarint(input, at) {
            Some(read) => read,
            None => return Err(BatchError::BlockTxCounts),
        };
        if count > MAX_SPAN_BATCH_ELEMENTS {
            return Err(BatchError::TooBigSpanBatchSize);
        }
        block_tx_counts.push(count);
        total_tx_count = match total_tx_count.checked_add(count) {
            Some(total) => total,
            None => return Err(BatchError::TooBigSpanBatchSize),
        };
        at = next;
        block += 1;
    }
    if total_tx_count > MAX_SPAN_BATCH_ELEMENTS {
        return Err(BatchError::TooBigSpanBatchSize);
    }
    let total = total_tx_count as usize;
    let (creation_bits, at) = Bits::decode(input, at, total)?;
    let (y_parity_bits, at) = Bits::decode(input, at, total)?;
    let signatures_start = at;
    if (input.len() - at) / 64 < total {
        return Err(BatchError::InvalidTransactionData);
    }
    let at = at + total * 64;
    let creation_count = creation_bits.count_ones();
    let to_count = (total_tx_count - creation_count) as usize;
    let tos_start = at;
    if (input.len() - at) / 20 < to_count {
        return Err(BatchError::InvalidTransactionData);
    }
    let mut at = at + to_count * 20;
    let mut tx_datas: Vec<TxData> = Vec::new();
    let mut legacy_count = 0usize;
    let mut base_count = 0usize;
    let mut tx = 0;
    while tx < total {
        let (data, next) = read_tx_data(input, at)?;
        if data.tx_type == 0xff || data.tx_type == LEGACY_TX_TYPE {
            legacy_count += 1;
        }
        if data.tx_type == BASE_TX_TYPE {
            base_count += 1;
        }
        tx_datas.push(data);
        at = next;
        tx += 1;
    }
    let mut nonces: Vec<u64> = Vec::new();
    tx = 0;
    while tx < total {
        let (nonce, next) = match read_uvarint(input, at) {
            Some(read) => read,
            None => return Err(BatchError::TxNonces),
        };
        nonces.push(nonce);
        at = next;
        tx += 1;
    }
    let mut gases: Vec<u64> = Vec::new();
    tx = 0;
    while tx < total {
        let (gas, next) = match read_uvarint(input, at) {
            Some(read) => read,
            None => return Err(BatchError::TxGases),
        };
        gases.push(gas);
        at = next;
        tx += 1;
    }
    let (protected_bits, _) = Bits::decode(input, at, legacy_count)?;
    if base_count != 0 {
        return Err(BatchError::BaseTransactionUnsupported);
    }
    let mut origin_nums: Vec<u64> = Vec::new();
    origin_nums.resize(block_count, 0u64);
    let mut origin = l1_origin_num;
    block = block_count;
    while block > 0 {
        block -= 1;
        origin_nums[block] = origin;
        let advanced = match origin_bits.get(block) {
            Some(bit) => bit,
            None => return Err(BatchError::L1OriginCheck),
        };
        if advanced && block > 0 {
            origin = match origin.checked_sub(1) {
                Some(previous) => previous,
                None => return Err(BatchError::L1OriginUnderflow),
            };
        }
    }
    let mut transactions: Vec<Vec<u8>> = Vec::new();
    let mut to_index = 0usize;
    let mut legacy_index = 0usize;
    tx = 0;
    while tx < total {
        let is_creation = match creation_bits.get(tx) {
            Some(bit) => bit,
            None => return Err(BatchError::InvalidTransactionData),
        };
        let to = if is_creation {
            None
        } else {
            if to_index >= to_count {
                return Err(BatchError::InvalidTransactionData);
            }
            let start = tos_start + to_index * 20;
            to_index += 1;
            Some(&input[start..start + 20])
        };
        let data = &tx_datas[tx];
        let protected = if data.tx_type == 0xff {
            legacy_index += 1;
            match protected_bits.get(legacy_index - 1) {
                Some(bit) => bit,
                None => false,
            }
        } else {
            true
        };
        let signature = signatures_start + tx * 64;
        let parts = TxParts {
            nonce: nonces[tx],
            gas: gases[tx],
            to: to,
            chain_id: chain_id,
            y_parity: match y_parity_bits.get(tx) {
                Some(bit) => bit,
                None => return Err(BatchError::InvalidTransactionData),
            },
            r: &input[signature..signature + 32],
            s: &input[signature + 32..signature + 64],
            protected: protected,
        };
        transactions.push(build_tx(data, &parts)?);
        tx += 1;
    }
    let mut batches: Vec<SpanBatchElement> = Vec::new();
    let mut tx_cursor = 0usize;
    block = 0;
    while block < block_count {
        let count = block_tx_counts[block] as usize;
        let mut block_txs: Vec<Vec<u8>> = Vec::with_capacity(count);
        let mut taken = 0;
        while taken < count {
            block_txs.push(transactions[tx_cursor].clone());
            tx_cursor += 1;
            taken += 1;
        }
        let offset = match block_time.checked_mul(block as u64) {
            Some(offset) => offset,
            None => return Err(BatchError::TimestampOverflow),
        };
        let timestamp = match genesis_time.checked_add(rel_timestamp) {
            Some(base) => match base.checked_add(offset) {
                Some(timestamp) => timestamp,
                None => return Err(BatchError::TimestampOverflow),
            },
            None => return Err(BatchError::TimestampOverflow),
        };
        batches.push(SpanBatchElement { epoch_num: origin_nums[block], timestamp: timestamp, transactions: block_txs });
        block += 1;
    }
    Ok(SpanBatch { parent_check: parent_check, l1_origin_check: l1_origin_check, batches: batches })
}
