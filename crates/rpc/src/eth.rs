use json::{Kind, Value};
use jsonrpc::Call;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockTag {
    Number(u64),
    Latest,
    Pending,
    Earliest,
    Safe,
    Finalized,
    Hash([u8; 32]),
}

pub fn params<'a>(call: &Call<'a>, least: usize, most: usize) -> Result<Value<'a>, i32> {
    let params = match call.params {
        Some(params) => params,
        None => return Err(jsonrpc::INVALID_PARAMS),
    };
    if params.kind() != Kind::Array || params.len() < least || params.len() > most {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    Ok(params)
}

pub fn fixed<const N: usize>(value: Option<Value>) -> Result<[u8; N], i32> {
    let raw = match value {
        Some(value) => match value.as_str_raw() {
            Some(raw) => raw,
            None => return Err(jsonrpc::INVALID_PARAMS),
        },
        None => return Err(jsonrpc::INVALID_PARAMS),
    };
    if !hex::has_prefix(raw) {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    match hex::decode_into_array::<N>(&raw[2..]) {
        Ok(bytes) => Ok(bytes),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

pub fn word_param(value: Option<Value>) -> Result<[u8; 32], i32> {
    let raw = match value {
        Some(value) => match value.as_str_raw() {
            Some(raw) => raw,
            None => return Err(jsonrpc::INVALID_PARAMS),
        },
        None => return Err(jsonrpc::INVALID_PARAMS),
    };
    if !hex::has_prefix(raw) {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let digits = &raw[2..];
    if digits.len() == 0 || digits.len() > 64 {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let mut padded = [b'0'; 64];
    let shift = 64 - digits.len();
    let mut index: usize = 0;
    while index < digits.len() {
        padded[shift + index] = digits[index];
        index += 1;
    }
    let mut word = [0u8; 32];
    match hex::decode_to_slice(&padded, &mut word) {
        Ok(()) => Ok(word),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

pub fn tag_param(value: Option<Value>) -> Result<BlockTag, i32> {
    let value = match value {
        Some(value) => value,
        None => return Ok(BlockTag::Latest),
    };
    if value.is_null() {
        return Ok(BlockTag::Latest);
    }
    if value.kind() == Kind::Object {
        if let Some(number) = value.get(b"blockNumber") {
            return match number.kind() {
                Kind::Object => Err(jsonrpc::INVALID_PARAMS),
                _ => tag_param(Some(number)),
            };
        }
        if let Some(hash) = value.get(b"blockHash") {
            return Ok(BlockTag::Hash(fixed::<32>(Some(hash))?));
        }
        return Err(jsonrpc::INVALID_PARAMS);
    }
    if value.str_equals(b"latest") {
        return Ok(BlockTag::Latest);
    }
    if value.str_equals(b"pending") {
        return Ok(BlockTag::Pending);
    }
    if value.str_equals(b"earliest") {
        return Ok(BlockTag::Earliest);
    }
    if value.str_equals(b"safe") {
        return Ok(BlockTag::Safe);
    }
    if value.str_equals(b"finalized") {
        return Ok(BlockTag::Finalized);
    }
    let raw = match value.as_str_raw() {
        Some(raw) => raw,
        None => return Err(jsonrpc::INVALID_PARAMS),
    };
    match hex::decode_quantity_u64(raw) {
        Ok(number) => Ok(BlockTag::Number(number)),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn flag(value: Option<Value>) -> Result<bool, i32> {
    match value {
        Some(value) => match value.as_bool() {
            Some(flag) => Ok(flag),
            None => Err(jsonrpc::INVALID_PARAMS),
        },
        None => Err(jsonrpc::INVALID_PARAMS),
    }
}

pub fn block_by_number(call: &Call) -> Result<(BlockTag, bool), i32> {
    let params = params(call, 2, 2)?;
    Ok((tag_param(params.index(0))?, flag(params.index(1))?))
}

pub fn block_by_hash(call: &Call) -> Result<([u8; 32], bool), i32> {
    let params = params(call, 2, 2)?;
    Ok((fixed::<32>(params.index(0))?, flag(params.index(1))?))
}

pub fn account_at(call: &Call) -> Result<([u8; 20], BlockTag), i32> {
    let params = params(call, 1, 2)?;
    Ok((fixed::<20>(params.index(0))?, tag_param(params.index(1))?))
}

pub fn address_only(call: &Call) -> Result<[u8; 20], i32> {
    let params = params(call, 1, 1)?;
    fixed::<20>(params.index(0))
}

pub fn storage_at(call: &Call) -> Result<([u8; 20], [u8; 32], BlockTag), i32> {
    let params = params(call, 2, 3)?;
    Ok((fixed::<20>(params.index(0))?, word_param(params.index(1))?, tag_param(params.index(2))?))
}

pub const MAX_PROOF_KEYS: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProofKey {
    pub slot: [u8; 32],
    pub full: bool,
}

fn proof_key(value: Value) -> Result<ProofKey, i32> {
    let raw = match value.as_str_raw() {
        Some(raw) => raw,
        None => return Err(jsonrpc::INVALID_PARAMS),
    };
    let digits = if hex::has_prefix(raw) { &raw[2..] } else { raw };
    if digits.len() > 64 {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let mut padded = [b'0'; 64];
    padded[64 - digits.len()..64].copy_from_slice(digits);
    let mut slot = [0u8; 32];
    match hex::decode_to_slice(&padded, &mut slot) {
        Ok(()) => Ok(ProofKey { slot, full: digits.len() > 62 }),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

pub fn proof_at(call: &Call) -> Result<([u8; 20], Vec<ProofKey>, BlockTag), i32> {
    let params = params(call, 2, 3)?;
    let address = fixed::<20>(params.index(0))?;
    let list = match params.index(1) {
        Some(list) if list.kind() == Kind::Array && list.len() <= MAX_PROOF_KEYS => list,
        _ => return Err(jsonrpc::INVALID_PARAMS),
    };
    let mut keys: Vec<ProofKey> = Vec::with_capacity(list.len());
    let mut cursor = list.iter_array();
    loop {
        match cursor.next() {
            Some(item) => keys.push(proof_key(item)?),
            None => break,
        }
    }
    Ok((address, keys, block_id(params.index(2))?))
}

pub fn transaction_hash(call: &Call) -> Result<[u8; 32], i32> {
    let params = params(call, 1, 1)?;
    fixed::<32>(params.index(0))
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CallRequest {
    pub from: Option<[u8; 20]>,
    pub to: Option<[u8; 20]>,
    pub gas: Option<u64>,
    pub gas_price: Option<[u8; 32]>,
    pub max_fee_per_gas: Option<[u8; 32]>,
    pub max_priority_fee_per_gas: Option<[u8; 32]>,
    pub value: [u8; 32],
    pub input: Vec<u8>,
}

fn optional_word(object: Value, key: &[u8]) -> Result<Option<[u8; 32]>, i32> {
    match object.get(key) {
        Some(value) if !value.is_null() => Ok(Some(word_param(Some(value))?)),
        _ => Ok(None),
    }
}

fn optional_address(object: Value, key: &[u8]) -> Result<Option<[u8; 20]>, i32> {
    match object.get(key) {
        Some(value) if !value.is_null() => Ok(Some(fixed::<20>(Some(value))?)),
        _ => Ok(None),
    }
}

fn call_input(object: Value) -> Result<Vec<u8>, i32> {
    let input = object.get(b"input");
    let data = object.get(b"data");
    let chosen = match (input, data) {
        (Some(input), _) if !input.is_null() => Some(input),
        (_, Some(data)) if !data.is_null() => Some(data),
        _ => None,
    };
    let raw = match chosen {
        Some(value) => match value.as_str_raw() {
            Some(raw) => raw,
            None => return Err(jsonrpc::INVALID_PARAMS),
        },
        None => return Ok(Vec::new()),
    };
    if !hex::has_prefix(raw) {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    match hex::decode(&raw[2..]) {
        Ok(bytes) => Ok(bytes),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

pub const MAX_FILTER_ADDRESSES: usize = 256;
pub const MAX_FILTER_TOPICS: usize = 256;
pub const MAX_FEE_HISTORY_PERCENTILES: usize = 100;
pub const PERCENTILE_SCALE: u32 = 10_000;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LogFilter {
    pub block_hash: Option<[u8; 32]>,
    pub from_block: Option<BlockTag>,
    pub to_block: Option<BlockTag>,
    pub addresses: Vec<[u8; 20]>,
    pub topics: Vec<Vec<[u8; 32]>>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SubscriptionKind {
    NewHeads,
    Logs(LogFilter),
    Unsupported,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FeeHistoryRequest {
    pub block_count: u64,
    pub newest_block: BlockTag,
    pub reward_percentiles: Vec<u32>,
    pub has_percentiles: bool,
}

pub fn quantity_u64(value: Option<Value>) -> Result<u64, i32> {
    let raw = match value {
        Some(value) => match value.as_str_raw() {
            Some(raw) => raw,
            None => return Err(jsonrpc::INVALID_PARAMS),
        },
        None => return Err(jsonrpc::INVALID_PARAMS),
    };
    match hex::decode_quantity_u64(raw) {
        Ok(number) => Ok(number),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

pub fn quantity_or_u64(value: Option<Value>) -> Result<u64, i32> {
    let value = match value {
        Some(value) => value,
        None => return Err(jsonrpc::INVALID_PARAMS),
    };
    if let Some(number) = value.as_u64() {
        return Ok(number);
    }
    quantity_u64(Some(value))
}

fn parse_percentile_scaled(raw: &[u8]) -> Result<u32, i32> {
    if raw.len() == 0 {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    if raw[0] == b'-' {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let mut index: usize = 0;
    let mut whole: u32 = 0;
    let mut whole_digits: usize = 0;
    while index < raw.len() && raw[index] >= b'0' && raw[index] <= b'9' {
        if whole_digits >= 4 {
            return Err(jsonrpc::INVALID_PARAMS);
        }
        whole = whole.wrapping_mul(10).wrapping_add((raw[index] - b'0') as u32);
        whole_digits += 1;
        index += 1;
    }
    if whole_digits == 0 {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let mut frac: u32 = 0;
    let mut scale: u32 = PERCENTILE_SCALE;
    if index < raw.len() && raw[index] == b'.' {
        index += 1;
        let mut any = false;
        while index < raw.len() && raw[index] >= b'0' && raw[index] <= b'9' {
            if scale > 1 {
                scale = scale / 10;
                frac = frac.wrapping_add(((raw[index] - b'0') as u32).wrapping_mul(scale));
            }
            any = true;
            index += 1;
        }
        if !any {
            return Err(jsonrpc::INVALID_PARAMS);
        }
    }
    if index != raw.len() {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let total = whole.wrapping_mul(PERCENTILE_SCALE).wrapping_add(frac);
    if total > 100 * PERCENTILE_SCALE {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    Ok(total)
}

pub fn block_tag_only(call: &Call) -> Result<BlockTag, i32> {
    let params = params(call, 1, 1)?;
    tag_param(params.index(0))
}

pub fn block_hash_only(call: &Call) -> Result<[u8; 32], i32> {
    let params = params(call, 1, 1)?;
    fixed::<32>(params.index(0))
}

pub fn tx_by_block_number_and_index(call: &Call) -> Result<(BlockTag, u64), i32> {
    let params = params(call, 2, 2)?;
    Ok((tag_param(params.index(0))?, quantity_u64(params.index(1))?))
}

pub fn tx_by_block_hash_and_index(call: &Call) -> Result<([u8; 32], u64), i32> {
    let params = params(call, 2, 2)?;
    Ok((fixed::<32>(params.index(0))?, quantity_u64(params.index(1))?))
}

pub fn block_id_only(call: &Call) -> Result<BlockTag, i32> {
    let params = params(call, 1, 1)?;
    block_id(params.index(0))
}

pub fn block_id(value: Option<Value>) -> Result<BlockTag, i32> {
    if let Some(value) = value {
        if let Some(raw) = value.as_str_raw() {
            if raw.len() == 66 && hex::has_prefix(raw) {
                return Ok(BlockTag::Hash(fixed::<32>(Some(value))?));
            }
        }
    }
    tag_param(value)
}

fn log_criteria(object: Value) -> Result<(Vec<[u8; 20]>, Vec<Vec<[u8; 32]>>), i32> {
    let mut addresses: Vec<[u8; 20]> = Vec::new();
    if let Some(value) = object.get(b"address") {
        if !value.is_null() {
            if value.kind() == Kind::Array {
                if value.len() > MAX_FILTER_ADDRESSES {
                    return Err(jsonrpc::INVALID_PARAMS);
                }
                let mut cursor = value.iter_array();
                loop {
                    match cursor.next() {
                        Some(item) => addresses.push(fixed::<20>(Some(item))?),
                        None => break,
                    }
                }
            } else {
                addresses.push(fixed::<20>(Some(value))?);
            }
        }
    }
    let mut topics: Vec<Vec<[u8; 32]>> = Vec::new();
    if let Some(value) = object.get(b"topics") {
        if !value.is_null() {
            if value.kind() != Kind::Array || value.len() > 4 {
                return Err(jsonrpc::INVALID_PARAMS);
            }
            let mut cursor = value.iter_array();
            loop {
                match cursor.next() {
                    Some(entry) => {
                        let mut slot: Vec<[u8; 32]> = Vec::new();
                        if entry.is_null() {
                        } else if entry.kind() == Kind::Array {
                            if entry.len() > MAX_FILTER_TOPICS {
                                return Err(jsonrpc::INVALID_PARAMS);
                            }
                            let mut inner = entry.iter_array();
                            loop {
                                match inner.next() {
                                    Some(topic) => slot.push(fixed::<32>(Some(topic))?),
                                    None => break,
                                }
                            }
                        } else {
                            slot.push(fixed::<32>(Some(entry))?);
                        }
                        topics.push(slot);
                    }
                    None => break,
                }
            }
        }
    }
    Ok((addresses, topics))
}

pub fn log_filter(call: &Call) -> Result<LogFilter, i32> {
    let params = params(call, 1, 1)?;
    let object = match params.index(0) {
        Some(object) if object.kind() == Kind::Object => object,
        _ => return Err(jsonrpc::INVALID_PARAMS),
    };
    let block_hash = match object.get(b"blockHash") {
        Some(value) if !value.is_null() => Some(fixed::<32>(Some(value))?),
        _ => None,
    };
    let from_block = match object.get(b"fromBlock") {
        Some(value) if !value.is_null() => Some(tag_param(Some(value))?),
        _ => None,
    };
    let to_block = match object.get(b"toBlock") {
        Some(value) if !value.is_null() => Some(tag_param(Some(value))?),
        _ => None,
    };
    if block_hash.is_some() && (from_block.is_some() || to_block.is_some()) {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let (addresses, topics) = log_criteria(object)?;
    Ok(LogFilter { block_hash, from_block, to_block, addresses, topics })
}

pub fn new_filter(call: &Call) -> Result<LogFilter, i32> {
    let filter = log_filter(call)?;
    if filter.block_hash.is_some() {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    Ok(filter)
}

pub fn subscribe(call: &Call) -> Result<SubscriptionKind, i32> {
    let params = params(call, 1, 2)?;
    let kind = match params.index(0) {
        Some(value) if value.kind() == Kind::String => value,
        _ => return Err(jsonrpc::INVALID_PARAMS),
    };
    if kind.str_equals(b"newHeads") {
        if let Some(extra) = params.index(1) {
            if !extra.is_null() {
                return Err(jsonrpc::INVALID_PARAMS);
            }
        }
        return Ok(SubscriptionKind::NewHeads);
    }
    if kind.str_equals(b"logs") {
        let (addresses, topics) = match params.index(1) {
            None => (Vec::new(), Vec::new()),
            Some(value) if value.is_null() => (Vec::new(), Vec::new()),
            Some(value) if value.kind() == Kind::Object => log_criteria(value)?,
            _ => return Err(jsonrpc::INVALID_PARAMS),
        };
        return Ok(SubscriptionKind::Logs(LogFilter { block_hash: None, from_block: None, to_block: None, addresses, topics }));
    }
    Ok(SubscriptionKind::Unsupported)
}

pub fn id_param(call: &Call) -> Result<Vec<u8>, i32> {
    let params = params(call, 1, 1)?;
    let value = match params.index(0) {
        Some(value) if value.kind() == Kind::String => value,
        _ => return Err(jsonrpc::INVALID_PARAMS),
    };
    let mut text: Vec<u8> = Vec::new();
    if !value.unescape_into(&mut text) || text.is_empty() || text.len() > 128 {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    Ok(text)
}

pub fn fee_history(call: &Call) -> Result<FeeHistoryRequest, i32> {
    let params = params(call, 2, 3)?;
    let block_count = quantity_or_u64(params.index(0))?;
    let newest_block = match params.index(1) {
        Some(value) if !value.is_null() => tag_param(Some(value))?,
        _ => return Err(jsonrpc::INVALID_PARAMS),
    };
    let mut reward_percentiles: Vec<u32> = Vec::new();
    let mut has_percentiles = false;
    if let Some(value) = params.index(2) {
        if !value.is_null() {
            if value.kind() != Kind::Array || value.len() > MAX_FEE_HISTORY_PERCENTILES {
                return Err(jsonrpc::INVALID_PARAMS);
            }
            has_percentiles = true;
            let mut previous: u32 = 0;
            let mut first = true;
            let mut cursor = value.iter_array();
            loop {
                match cursor.next() {
                    Some(item) => {
                        let raw = match item.as_number_raw() {
                            Some(raw) => raw,
                            None => return Err(jsonrpc::INVALID_PARAMS),
                        };
                        let parsed = parse_percentile_scaled(raw)?;
                        if !first && parsed < previous {
                            return Err(jsonrpc::INVALID_PARAMS);
                        }
                        previous = parsed;
                        first = false;
                        reward_percentiles.push(parsed);
                    }
                    None => break,
                }
            }
        }
    }
    Ok(FeeHistoryRequest { block_count, newest_block, reward_percentiles, has_percentiles })
}

pub struct BloomProbe {
    groups: Vec<Vec<[u16; 3]>>,
}

impl BloomProbe {
    pub fn new(filter: &LogFilter) -> BloomProbe {
        let mut groups: Vec<Vec<[u16; 3]>> = Vec::new();
        if !filter.addresses.is_empty() {
            let mut group: Vec<[u16; 3]> = Vec::with_capacity(filter.addresses.len());
            let mut index: usize = 0;
            while index < filter.addresses.len() {
                group.push(types::bloom_bits(filter.addresses[index].as_slice()));
                index += 1;
            }
            groups.push(group);
        }
        let mut position: usize = 0;
        while position < filter.topics.len() {
            let options = &filter.topics[position];
            if !options.is_empty() {
                let mut group: Vec<[u16; 3]> = Vec::with_capacity(options.len());
                let mut index: usize = 0;
                while index < options.len() {
                    group.push(types::bloom_bits(options[index].as_slice()));
                    index += 1;
                }
                groups.push(group);
            }
            position += 1;
        }
        BloomProbe { groups }
    }

    pub fn may_match(&self, bloom: &[u8; 256]) -> bool {
        let mut position: usize = 0;
        while position < self.groups.len() {
            let group = &self.groups[position];
            let mut index: usize = 0;
            while index < group.len() && !types::bloom_has(bloom, &group[index]) {
                index += 1;
            }
            if index == group.len() {
                return false;
            }
            position += 1;
        }
        true
    }
}

pub fn log_matches_filter(log: &evm::Log, filter: &LogFilter) -> bool {
    if !filter.addresses.is_empty() {
        let mut matched = false;
        let mut index: usize = 0;
        while index < filter.addresses.len() {
            if log.address == filter.addresses[index] {
                matched = true;
                break;
            }
            index += 1;
        }
        if !matched {
            return false;
        }
    }
    if log.topic_count < filter.topics.len() {
        let mut pos = log.topic_count;
        while pos < filter.topics.len() {
            if !filter.topics[pos].is_empty() {
                return false;
            }
            pos += 1;
        }
    }
    let mut pos: usize = 0;
    while pos < filter.topics.len() && pos < log.topic_count {
        let options = &filter.topics[pos];
        if !options.is_empty() {
            let Some(topic) = log.topics.get(pos) else { return false };
            let mut matched = false;
            let mut index: usize = 0;
            while index < options.len() {
                if *topic == options[index] {
                    matched = true;
                    break;
                }
                index += 1;
            }
            if !matched {
                return false;
            }
        }
        pos += 1;
    }
    true
}

pub fn call_object(value: Option<Value>) -> Result<CallRequest, i32> {
    let object = match value {
        Some(object) if object.kind() == Kind::Object => object,
        _ => return Err(jsonrpc::INVALID_PARAMS),
    };
    let gas = match object.get(b"gas") {
        Some(value) if !value.is_null() => match value.as_str_raw() {
            Some(raw) => match hex::decode_quantity_u64(raw) {
                Ok(gas) => Some(gas),
                Err(_) => return Err(jsonrpc::INVALID_PARAMS),
            },
            None => return Err(jsonrpc::INVALID_PARAMS),
        },
        _ => None,
    };
    Ok(CallRequest {
        from: optional_address(object, b"from")?,
        to: optional_address(object, b"to")?,
        gas,
        gas_price: optional_word(object, b"gasPrice")?,
        max_fee_per_gas: optional_word(object, b"maxFeePerGas")?,
        max_priority_fee_per_gas: optional_word(object, b"maxPriorityFeePerGas")?,
        value: optional_word(object, b"value")?.unwrap_or([0u8; 32]),
        input: call_input(object)?,
    })
}

pub fn call_at(call: &Call) -> Result<(CallRequest, BlockTag), i32> {
    let params = params(call, 1, 3)?;
    if let Some(overrides) = params.index(2) {
        if !overrides.is_null() {
            return Err(jsonrpc::INVALID_PARAMS);
        }
    }
    Ok((call_object(params.index(0))?, tag_param(params.index(1))?))
}
