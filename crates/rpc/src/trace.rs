use json::Kind;
use json::Value;
use jsonrpc::Call;

use crate::eth::block_id;
use crate::eth::call_object;
use crate::eth::fixed;
use crate::eth::params;
use crate::eth::quantity_or_u64;
use crate::eth::word_param;
use crate::eth::BlockTag;
use crate::eth::CallRequest;
use crate::eth::MAX_FILTER_ADDRESSES;

pub const MOST_CALLS_IN_ONE: usize = 256;
const MOST_LISTED: usize = 4096;
const LONGEST_PATH: usize = 1024;

pub type AccessList = Vec<([u8; 20], Vec<[u8; 32]>)>;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TraceFilter {
    pub from_block: Option<BlockTag>,
    pub to_block: Option<BlockTag>,
    pub from: Vec<[u8; 20]>,
    pub to: Vec<[u8; 20]>,
    pub both: bool,
    pub after: u64,
    pub count: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TraceRequest {
    Transaction { hash: [u8; 32], options: Vec<u8> },
    Block { tag: BlockTag, options: Vec<u8> },
    RawBlock { raw: Vec<u8>, options: Vec<u8> },
    Call { request: CallRequest, list: AccessList, tag: BlockTag, options: Vec<u8> },
    FramesOfBlock(BlockTag),
    FramesOfTransaction { hash: [u8; 32], path: Option<Vec<u64>> },
    ParityCalls { calls: Vec<(CallRequest, AccessList, Vec<u8>)>, tag: BlockTag, many: bool },
    ReplayTransaction { hash: [u8; 32], kinds: Vec<u8> },
    ReplayBlock { tag: BlockTag, kinds: Vec<u8> },
    Filter(TraceFilter),
    AccessList { request: CallRequest, list: AccessList, tag: BlockTag },
}

fn options_at(params: &Value, at: usize) -> Result<Vec<u8>, i32> {
    match params.index(at) {
        None => Ok(b"null".to_vec()),
        Some(value) if value.is_null() || value.kind() == Kind::Object => Ok(value.raw().to_vec()),
        Some(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn kinds_of(value: Option<Value>) -> Result<Vec<u8>, i32> {
    match value {
        Some(value) if value.kind() == Kind::Array => Ok(value.raw().to_vec()),
        _ => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn list_of(value: Option<Value>) -> Result<AccessList, i32> {
    let mut list: AccessList = Vec::new();
    let held = match value {
        Some(object) => match object.get(b"accessList") {
            Some(held) if !held.is_null() => held,
            _ => return Ok(list),
        },
        None => return Ok(list),
    };
    if held.kind() != Kind::Array {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let mut size: usize = 0;
    let mut entries = held.iter_array();
    while let Some(entry) = entries.next() {
        if entry.kind() != Kind::Object {
            return Err(jsonrpc::INVALID_PARAMS);
        }
        let address = fixed::<20>(entry.get(b"address"))?;
        let mut keys: Vec<[u8; 32]> = Vec::new();
        if let Some(held) = entry.get(b"storageKeys") {
            if held.kind() != Kind::Array {
                return Err(jsonrpc::INVALID_PARAMS);
            }
            let mut items = held.iter_array();
            while let Some(item) = items.next() {
                keys.push(word_param(Some(item))?);
                size += 1;
                if size > MOST_LISTED {
                    return Err(jsonrpc::INVALID_PARAMS);
                }
            }
        }
        list.push((address, keys));
        size += 1;
        if size > MOST_LISTED {
            return Err(jsonrpc::INVALID_PARAMS);
        }
    }
    Ok(list)
}

pub fn transaction(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 1, 2)?;
    Ok(TraceRequest::Transaction { hash: fixed::<32>(params.index(0))?, options: options_at(&params, 1)? })
}

pub fn block_by_number(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 1, 2)?;
    Ok(TraceRequest::Block { tag: block_id(params.index(0))?, options: options_at(&params, 1)? })
}

pub fn block_by_hash(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 1, 2)?;
    Ok(TraceRequest::Block { tag: BlockTag::Hash(fixed::<32>(params.index(0))?), options: options_at(&params, 1)? })
}

pub fn raw_block(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 1, 2)?;
    let text = match params.index(0).and_then(|value| value.as_str_raw()) {
        Some(text) if hex::has_prefix(text) => text,
        _ => return Err(jsonrpc::INVALID_PARAMS),
    };
    match hex::decode(&text[2..]) {
        Ok(raw) => Ok(TraceRequest::RawBlock { raw, options: options_at(&params, 1)? }),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

pub fn call_at(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 1, 3)?;
    let object = params.index(0);
    Ok(TraceRequest::Call { request: call_object(object)?, list: list_of(object)?, tag: block_id(params.index(1))?, options: options_at(&params, 2)? })
}

pub fn frames_of_block(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 1, 1)?;
    Ok(TraceRequest::FramesOfBlock(block_id(params.index(0))?))
}

pub fn frames_of_transaction(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 1, 1)?;
    Ok(TraceRequest::FramesOfTransaction { hash: fixed::<32>(params.index(0))?, path: None })
}

pub fn frame_of_transaction(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 2, 2)?;
    let hash = fixed::<32>(params.index(0))?;
    let steps = match params.index(1) {
        Some(steps) if steps.kind() == Kind::Array && steps.len() <= LONGEST_PATH => steps,
        _ => return Err(jsonrpc::INVALID_PARAMS),
    };
    let mut path: Vec<u64> = Vec::with_capacity(steps.len());
    let mut items = steps.iter_array();
    while let Some(item) = items.next() {
        path.push(quantity_or_u64(Some(item))?);
    }
    Ok(TraceRequest::FramesOfTransaction { hash, path: Some(path) })
}

pub fn parity_call(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 2, 3)?;
    let object = params.index(0);
    let mut calls: Vec<(CallRequest, AccessList, Vec<u8>)> = Vec::with_capacity(1);
    calls.push((call_object(object)?, list_of(object)?, kinds_of(params.index(1))?));
    Ok(TraceRequest::ParityCalls { calls, tag: block_id(params.index(2))?, many: false })
}

pub fn parity_calls(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 1, 2)?;
    let entries = match params.index(0) {
        Some(entries) if entries.kind() == Kind::Array && entries.len() <= MOST_CALLS_IN_ONE => entries,
        _ => return Err(jsonrpc::INVALID_PARAMS),
    };
    let mut calls: Vec<(CallRequest, AccessList, Vec<u8>)> = Vec::with_capacity(entries.len());
    let mut items = entries.iter_array();
    while let Some(item) = items.next() {
        if item.kind() != Kind::Array || item.len() != 2 {
            return Err(jsonrpc::INVALID_PARAMS);
        }
        let object = item.index(0);
        calls.push((call_object(object)?, list_of(object)?, kinds_of(item.index(1))?));
    }
    Ok(TraceRequest::ParityCalls { calls, tag: block_id(params.index(1))?, many: true })
}

pub fn replay_transaction(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 2, 2)?;
    Ok(TraceRequest::ReplayTransaction { hash: fixed::<32>(params.index(0))?, kinds: kinds_of(params.index(1))? })
}

pub fn replay_block(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 2, 2)?;
    Ok(TraceRequest::ReplayBlock { tag: block_id(params.index(0))?, kinds: kinds_of(params.index(1))? })
}

fn addresses_at(object: &Value, name: &[u8]) -> Result<Vec<[u8; 20]>, i32> {
    let mut addresses: Vec<[u8; 20]> = Vec::new();
    let held = match object.get(name) {
        Some(held) if !held.is_null() => held,
        _ => return Ok(addresses),
    };
    if held.kind() != Kind::Array || held.len() > MAX_FILTER_ADDRESSES {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let mut items = held.iter_array();
    while let Some(item) = items.next() {
        addresses.push(fixed::<20>(Some(item))?);
    }
    Ok(addresses)
}

fn number_at(object: &Value, name: &[u8]) -> Result<Option<u64>, i32> {
    match object.get(name) {
        Some(value) if !value.is_null() => Ok(Some(quantity_or_u64(Some(value))?)),
        _ => Ok(None),
    }
}

fn tag_at(object: &Value, name: &[u8]) -> Result<Option<BlockTag>, i32> {
    match object.get(name) {
        Some(value) if !value.is_null() => Ok(Some(block_id(Some(value))?)),
        _ => Ok(None),
    }
}

pub fn filter(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 1, 1)?;
    let object = match params.index(0) {
        Some(object) if object.kind() == Kind::Object => object,
        _ => return Err(jsonrpc::INVALID_PARAMS),
    };
    let both = match object.get(b"mode") {
        None => false,
        Some(mode) if mode.is_null() || mode.str_equals(b"union") => false,
        Some(mode) if mode.str_equals(b"intersection") => true,
        Some(_) => return Err(jsonrpc::INVALID_PARAMS),
    };
    Ok(TraceRequest::Filter(TraceFilter {
        from_block: tag_at(&object, b"fromBlock")?,
        to_block: tag_at(&object, b"toBlock")?,
        from: addresses_at(&object, b"fromAddress")?,
        to: addresses_at(&object, b"toAddress")?,
        both,
        after: number_at(&object, b"after")?.unwrap_or(0),
        count: number_at(&object, b"count")?,
    }))
}

pub fn access_list(call: &Call) -> Result<TraceRequest, i32> {
    let params = params(call, 1, 2)?;
    let object = params.index(0);
    Ok(TraceRequest::AccessList { request: call_object(object)?, list: list_of(object)?, tag: block_id(params.index(1))? })
}
