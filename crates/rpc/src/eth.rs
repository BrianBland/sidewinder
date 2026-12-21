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
}

fn params<'a>(call: &Call<'a>, least: usize, most: usize) -> Result<Value<'a>, i32> {
    let params = match call.params {
        Some(params) => params,
        None => return Err(jsonrpc::INVALID_PARAMS),
    };
    if params.kind() != Kind::Array || params.len() < least || params.len() > most {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    Ok(params)
}

fn fixed<const N: usize>(value: Option<Value>) -> Result<[u8; N], i32> {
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
            return tag_param(Some(number));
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

pub fn storage_at(call: &Call) -> Result<([u8; 20], [u8; 32], BlockTag), i32> {
    let params = params(call, 2, 3)?;
    Ok((fixed::<20>(params.index(0))?, word_param(params.index(1))?, tag_param(params.index(2))?))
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

pub fn call_at(call: &Call) -> Result<(CallRequest, BlockTag), i32> {
    let params = params(call, 1, 3)?;
    if let Some(overrides) = params.index(2) {
        if !overrides.is_null() {
            return Err(jsonrpc::INVALID_PARAMS);
        }
    }
    let object = match params.index(0) {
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
    let request = CallRequest {
        from: optional_address(object, b"from")?,
        to: optional_address(object, b"to")?,
        gas,
        gas_price: optional_word(object, b"gasPrice")?,
        max_fee_per_gas: optional_word(object, b"maxFeePerGas")?,
        max_priority_fee_per_gas: optional_word(object, b"maxPriorityFeePerGas")?,
        value: optional_word(object, b"value")?.unwrap_or([0u8; 32]),
        input: call_input(object)?,
    };
    Ok((request, tag_param(params.index(1))?))
}
