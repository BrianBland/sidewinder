use json::Value;

use crate::params::{arguments, data, fixed, Wrong};
use crate::query::{access_list, block_id, call_object, options, AccessList, BlockTag, CallRequest};

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TraceRequest {
    Transaction { hash: [u8; 32], options: Vec<u8> },
    Block { tag: BlockTag, options: Vec<u8> },
    RawBlock { raw: Vec<u8>, options: Vec<u8> },
    Call { request: CallRequest, list: AccessList, tag: BlockTag, options: Vec<u8> },
    AccessList { request: CallRequest, list: AccessList, tag: BlockTag },
}

pub fn decode(method: &[u8], params: Option<Value>) -> Result<TraceRequest, Wrong> {
    Ok(match method {
        b"eth_createAccessList" => {
            let [call, at] = arguments(params, 1)?;
            TraceRequest::AccessList { request: call_object(call)?, list: access_list(call)?, tag: block_id(at)? }
        }
        b"debug_traceTransaction" => {
            let [hash, chosen] = arguments(params, 1)?;
            TraceRequest::Transaction { hash: fixed(hash)?, options: options(chosen)? }
        }
        b"debug_traceBlockByNumber" => {
            let [at, chosen] = arguments(params, 1)?;
            TraceRequest::Block { tag: block_id(at)?, options: options(chosen)? }
        }
        b"debug_traceBlockByHash" => {
            let [hash, chosen] = arguments(params, 1)?;
            TraceRequest::Block { tag: BlockTag::Hash(fixed(hash)?), options: options(chosen)? }
        }
        b"debug_traceBlock" => {
            let [raw, chosen] = arguments(params, 1)?;
            TraceRequest::RawBlock { raw: data(raw)?, options: options(chosen)? }
        }
        b"debug_traceCall" => {
            let [call, at, chosen] = arguments(params, 1)?;
            TraceRequest::Call { request: call_object(call)?, list: access_list(call)?, tag: block_id(at)?, options: options(chosen)? }
        }
        _ => return Err(Wrong::Method),
    })
}
