use json::Value;

use crate::engine::{self, EnvelopeVersion, Era, EthereumForkchoice, EthereumPayload, ForkchoiceUpdatedRequest, NewPayloadRequest, Version, MOST_BLOB_HASHES, MOST_BODIES};
use crate::params::{arguments, array, data, fixed, flag, list, number, quantity, word, Wrong};
use crate::query::{self, block_id, call_object, name, proof_key, tag, BlockTag, CallRequest, FeeHistoryRequest, LogFilter, ProofKey, SubscriptionKind, MAX_PROOF_KEYS};
use crate::trace::{self, TraceRequest};
use http::Scope;

pub enum Request {
    ChainId,
    BlockNumber,
    ForkchoiceUpdated(ForkchoiceUpdatedRequest),
    GetPayload { version: EnvelopeVersion, id: [u8; 8] },
    GetEthereumPayload,
    NewPayload(NewPayloadRequest),
    SendRawTransaction(Vec<u8>),
    Blocks(BlockRequest),
    Balance { address: [u8; 20], tag: BlockTag },
    TransactionCount { address: [u8; 20], tag: BlockTag },
    Code { address: [u8; 20], tag: BlockTag },
    StorageAt { address: [u8; 20], slot: [u8; 32], tag: BlockTag },
    Proof { address: [u8; 20], keys: Vec<ProofKey>, tag: BlockTag },
    Call { request: CallRequest, tag: BlockTag },
    EstimateGas { request: CallRequest, tag: BlockTag },
    GasPrice,
    MaxPriorityFeePerGas,
    Syncing,
    Subscribe(SubscriptionKind),
    Unsubscribe(Vec<u8>),
    NewFilter(LogFilter),
    NewBlockFilter,
    GetFilterChanges(Vec<u8>),
    GetFilterLogs(Vec<u8>),
    UninstallFilter(Vec<u8>),
    NetVersion,
    NewEthereumPayload(EthereumPayload),
    EthereumForkchoice(EthereumForkchoice),
    GetBlobs { hashes: Option<Vec<[u8; 32]>>, wanted: BlobsWanted },
    Pool(PoolRequest),
    Trace(TraceRequest),
    SetMaxDaSize { transaction: u64, block: u64 },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BlockRequest {
    Block { tag: BlockTag, full: bool },
    TransactionReceipt([u8; 32]),
    TransactionByHash([u8; 32]),
    GetLogs(LogFilter),
    FeeHistory(FeeHistoryRequest),
    BlockTransactionCount(BlockTag),
    TransactionByIndex { tag: BlockTag, index: u64 },
    BlockReceipts(BlockTag),
    BaseFee,
    BlobBaseFee,
    Header(BlockTag),
    BlockAccessList(BlockTag),
    UncleCount(BlockTag),
    RawHeader(BlockTag),
    RawBlock(BlockTag),
    RawTransaction([u8; 32]),
    RawReceipts(BlockTag),
    RawBlockAccessList(BlockTag),
    PayloadBodiesByHash { hashes: Option<Vec<[u8; 32]>>, lists: bool },
    PayloadBodiesByRange { start: u64, count: u64, lists: bool },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PoolRequest {
    Status,
    Content,
    ContentFrom([u8; 20]),
    Inspect,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlobsWanted {
    Proof,
    AllWithCellProofs,
    SomeWithCellProofs,
    Cells(u128),
}

pub fn decode(scope: Scope, method: &[u8], params: Option<Value>) -> Result<Request, Wrong> {
    let none = |request: Request| arguments::<0>(params, 0).map(|_| request);
    let one = || arguments::<1>(params, 1).map(|[value]| value);
    match method {
        b"eth_chainId" => none(Request::ChainId),
        b"eth_blockNumber" => none(Request::BlockNumber),
        b"eth_gasPrice" => none(Request::GasPrice),
        b"eth_maxPriorityFeePerGas" => none(Request::MaxPriorityFeePerGas),
        b"eth_syncing" => none(Request::Syncing),
        b"eth_newBlockFilter" => none(Request::NewBlockFilter),
        b"net_version" => none(Request::NetVersion),
        b"txpool_status" => none(Request::Pool(PoolRequest::Status)),
        b"txpool_content" => none(Request::Pool(PoolRequest::Content)),
        b"txpool_inspect" => none(Request::Pool(PoolRequest::Inspect)),
        b"txpool_contentFrom" => Ok(Request::Pool(PoolRequest::ContentFrom(fixed(one()?)?))),
        b"eth_sendRawTransaction" => {
            let raw = data(one()?)?;
            if raw.is_empty() { Err(Wrong::Params) } else { Ok(Request::SendRawTransaction(raw)) }
        }
        b"eth_getBlockByNumber" => {
            let [at, full] = arguments(params, 2)?;
            Ok(Request::Blocks(BlockRequest::Block { tag: tag(at)?, full: flag(full)? }))
        }
        b"eth_getBlockByHash" => {
            let [hash, full] = arguments(params, 2)?;
            Ok(Request::Blocks(BlockRequest::Block { tag: BlockTag::Hash(fixed(hash)?), full: flag(full)? }))
        }
        b"eth_getBalance" => {
            let [address, at] = arguments(params, 1)?;
            Ok(Request::Balance { address: fixed(address)?, tag: tag(at)? })
        }
        b"eth_getTransactionCount" => {
            let [address, at] = arguments(params, 1)?;
            Ok(Request::TransactionCount { address: fixed(address)?, tag: tag(at)? })
        }
        b"eth_getCode" => {
            let [address, at] = arguments(params, 1)?;
            Ok(Request::Code { address: fixed(address)?, tag: tag(at)? })
        }
        b"eth_getStorageAt" => {
            let [address, slot, at] = arguments(params, 2)?;
            Ok(Request::StorageAt { address: fixed(address)?, slot: word(slot)?, tag: tag(at)? })
        }
        b"eth_getProof" => {
            let [address, keys, at] = arguments(params, 2)?;
            Ok(Request::Proof { address: fixed(address)?, keys: list(keys, MAX_PROOF_KEYS, proof_key)?, tag: block_id(at)? })
        }
        b"eth_call" | b"eth_estimateGas" => {
            let [call, at, overrides] = arguments(params, 1)?;
            if overrides.is_some_and(|overrides| !overrides.is_null()) {
                return Err(Wrong::Params);
            }
            let (request, tag) = (call_object(call)?, tag(at)?);
            Ok(if method == b"eth_call" { Request::Call { request, tag } } else { Request::EstimateGas { request, tag } })
        }
        b"eth_getTransactionReceipt" => Ok(Request::Blocks(BlockRequest::TransactionReceipt(fixed(one()?)?))),
        b"eth_getTransactionByHash" => Ok(Request::Blocks(BlockRequest::TransactionByHash(fixed(one()?)?))),
        b"eth_getLogs" => Ok(Request::Blocks(BlockRequest::GetLogs(query::log_filter(one()?)?))),
        b"eth_feeHistory" => {
            let [count, newest, percentiles] = arguments(params, 2)?;
            Ok(Request::Blocks(BlockRequest::FeeHistory(query::fee_history(count, newest, percentiles)?)))
        }
        b"eth_getBlockTransactionCountByNumber" => Ok(Request::Blocks(BlockRequest::BlockTransactionCount(tag(one()?)?))),
        b"eth_getBlockTransactionCountByHash" => Ok(Request::Blocks(BlockRequest::BlockTransactionCount(BlockTag::Hash(fixed(one()?)?)))),
        b"eth_getTransactionByBlockNumberAndIndex" => {
            let [at, index] = arguments(params, 2)?;
            Ok(Request::Blocks(BlockRequest::TransactionByIndex { tag: tag(at)?, index: quantity(index)? }))
        }
        b"eth_getTransactionByBlockHashAndIndex" => {
            let [hash, index] = arguments(params, 2)?;
            Ok(Request::Blocks(BlockRequest::TransactionByIndex { tag: BlockTag::Hash(fixed(hash)?), index: quantity(index)? }))
        }
        b"eth_getBlockReceipts" => Ok(Request::Blocks(BlockRequest::BlockReceipts(block_id(one()?)?))),
        b"eth_subscribe" => {
            let [kind, wanted] = arguments(params, 1)?;
            Ok(Request::Subscribe(query::subscription(kind, wanted)?))
        }
        b"eth_unsubscribe" => Ok(Request::Unsubscribe(name(one()?)?)),
        b"eth_newFilter" => Ok(Request::NewFilter(query::new_filter(one()?)?)),
        b"eth_getFilterChanges" => Ok(Request::GetFilterChanges(name(one()?)?)),
        b"eth_getFilterLogs" => Ok(Request::GetFilterLogs(name(one()?)?)),
        b"eth_uninstallFilter" => Ok(Request::UninstallFilter(name(one()?)?)),
        _ => match (scope, scope.is_engine() && method.starts_with(b"engine_")) {
            (Scope::Engine, true) => base_engine(method, params),
            (Scope::EthereumEngine, true) => ethereum_engine(method, params),
            (Scope::Ethereum | Scope::EthereumEngine, _) => ethereum(method, params),
            (Scope::Public | Scope::Engine, _) => base(method, params),
        },
    }
}

fn base(method: &[u8], params: Option<Value>) -> Result<Request, Wrong> {
    if method != b"miner_setMaxDASize" {
        return Ok(Request::Trace(trace::decode(method, params)?));
    }
    let [transaction, block] = arguments(params, 2)?;
    Ok(Request::SetMaxDaSize { transaction: number(transaction)?, block: number(block)? })
}

fn ethereum(method: &[u8], params: Option<Value>) -> Result<Request, Wrong> {
    let none = |request: Request| arguments::<0>(params, 0).map(|_| request);
    let one = || arguments::<1>(params, 1).map(|[value]| value);
    Ok(match method {
        b"eth_baseFee" => none(Request::Blocks(BlockRequest::BaseFee))?,
        b"eth_blobBaseFee" => none(Request::Blocks(BlockRequest::BlobBaseFee))?,
        b"eth_getHeaderByNumber" => Request::Blocks(BlockRequest::Header(tag(one()?)?)),
        b"eth_getHeaderByHash" => Request::Blocks(BlockRequest::Header(BlockTag::Hash(fixed(one()?)?))),
        b"eth_getBlockAccessList" => Request::Blocks(BlockRequest::BlockAccessList(block_id(one()?)?)),
        b"eth_getUncleCountByBlockHash" => Request::Blocks(BlockRequest::UncleCount(BlockTag::Hash(fixed(one()?)?))),
        b"eth_getUncleCountByBlockNumber" => Request::Blocks(BlockRequest::UncleCount(tag(one()?)?)),
        b"eth_getRawTransactionByHash" | b"debug_getRawTransaction" => Request::Blocks(BlockRequest::RawTransaction(fixed(one()?)?)),
        b"debug_getRawHeader" => Request::Blocks(BlockRequest::RawHeader(block_id(one()?)?)),
        b"debug_getRawBlock" => Request::Blocks(BlockRequest::RawBlock(block_id(one()?)?)),
        b"debug_getRawReceipts" => Request::Blocks(BlockRequest::RawReceipts(block_id(one()?)?)),
        b"debug_getRawBlockAccessList" => Request::Blocks(BlockRequest::RawBlockAccessList(block_id(one()?)?)),
        _ => Request::Trace(trace::decode(method, params)?),
    })
}

fn payload(version: EnvelopeVersion, params: Option<Value>) -> Result<Request, Wrong> {
    let [id] = arguments(params, 1)?;
    Ok(Request::GetPayload { version, id: fixed(id)? })
}

fn base_engine(method: &[u8], params: Option<Value>) -> Result<Request, Wrong> {
    match method {
        b"engine_forkchoiceUpdatedV3" => Ok(Request::ForkchoiceUpdated(engine::decode_forkchoice_updated(params)?)),
        b"engine_getPayloadV3" => payload(EnvelopeVersion::V3, params),
        b"engine_getPayloadV4" => payload(EnvelopeVersion::V4, params),
        b"engine_getPayloadV5" => payload(EnvelopeVersion::V5, params),
        b"engine_newPayloadV3" => Ok(Request::NewPayload(engine::decode_new_payload(params, Version::V3)?)),
        b"engine_newPayloadV4" => Ok(Request::NewPayload(engine::decode_new_payload(params, Version::V4)?)),
        _ => Err(Wrong::Method),
    }
}

fn hashes(value: Option<Value>, most: usize) -> Result<Option<Vec<[u8; 32]>>, Wrong> {
    if array(value, usize::MAX)?.len() > most { Ok(None) } else { Ok(Some(list(value, most, fixed)?)) }
}

fn blobs(wanted: BlobsWanted, params: Option<Value>) -> Result<Request, Wrong> {
    let [listed] = arguments(params, 1)?;
    Ok(Request::GetBlobs { hashes: hashes(listed, MOST_BLOB_HASHES)?, wanted })
}

fn bodies(method: &[u8], params: Option<Value>) -> Result<Request, Wrong> {
    let lists = method.ends_with(b"V2");
    if method.starts_with(b"engine_getPayloadBodiesByHash") {
        let [listed] = arguments(params, 1)?;
        return Ok(Request::Blocks(BlockRequest::PayloadBodiesByHash { hashes: hashes(listed, MOST_BODIES)?, lists }));
    }
    let [start, count] = arguments(params, 2)?;
    let (start, count) = (quantity(start)?, quantity(count)?);
    if start == 0 || count == 0 { Err(Wrong::Params) } else { Ok(Request::Blocks(BlockRequest::PayloadBodiesByRange { start, count, lists })) }
}

fn ethereum_engine(method: &[u8], params: Option<Value>) -> Result<Request, Wrong> {
    match method {
        b"engine_forkchoiceUpdatedV3" => Ok(Request::EthereumForkchoice(engine::decode_ethereum_forkchoice(params, Era::Prague)?)),
        b"engine_forkchoiceUpdatedV4" => Ok(Request::EthereumForkchoice(engine::decode_ethereum_forkchoice(params, Era::Amsterdam)?)),
        b"engine_getPayloadV3" | b"engine_getPayloadV4" | b"engine_getPayloadV5" | b"engine_getPayloadV6" => {
            let [id] = arguments(params, 1)?;
            let _: [u8; 8] = fixed(id)?;
            Ok(Request::GetEthereumPayload)
        }
        b"engine_newPayloadV4" => Ok(Request::NewEthereumPayload(engine::decode_ethereum_payload(params, Era::Prague)?)),
        b"engine_newPayloadV5" => Ok(Request::NewEthereumPayload(engine::decode_ethereum_payload(params, Era::Amsterdam)?)),
        b"engine_getPayloadBodiesByHashV1" | b"engine_getPayloadBodiesByHashV2" | b"engine_getPayloadBodiesByRangeV1" | b"engine_getPayloadBodiesByRangeV2" => bodies(method, params),
        b"engine_getBlobsV1" => blobs(BlobsWanted::Proof, params),
        b"engine_getBlobsV2" => blobs(BlobsWanted::AllWithCellProofs, params),
        b"engine_getBlobsV3" => blobs(BlobsWanted::SomeWithCellProofs, params),
        b"engine_getBlobsV4" => {
            let [listed, columns] = arguments(params, 2)?;
            Ok(Request::GetBlobs { hashes: hashes(listed, MOST_BLOB_HASHES)?, wanted: BlobsWanted::Cells(engine::columns(columns)?) })
        }
        _ => Err(Wrong::Method),
    }
}
