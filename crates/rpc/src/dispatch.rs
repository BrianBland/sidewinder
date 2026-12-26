use engine::ClientVersion;
use engine::Envelope;
use engine::EnvelopeVersion;
use engine::Era;
use engine::BlobsWanted;
use engine::EthereumForkchoice;
use engine::EthereumPayload;
use engine::ForkchoiceUpdatedRequest;
use engine::NewPayloadRequest;
use engine::PayloadStatus;
use json::Document;
use json::Kind;
use json::Value;
use json::Writer;
use jsonrpc::Method;
use jsonrpc::Namespace;
use payload::Version;

use crate::eth;
use crate::eth::BlockTag;
use crate::eth::CallRequest;
use crate::eth::FeeHistoryRequest;
use crate::eth::LogFilter;
use crate::eth::ProofKey;
use crate::eth::SubscriptionKind;
use crate::trace;
use crate::trace::TraceRequest;

pub const MAX_BATCH_CALLS: usize = 1024;
pub const PUBLIC_MAX_BATCH_CALLS: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    Public,
    Engine,
    Ethereum,
    EthereumEngine,
}

impl Scope {
    fn is_engine(self) -> bool {
        self == Scope::Engine || self == Scope::EthereumEngine
    }

    fn is_ethereum(self) -> bool {
        self == Scope::Ethereum || self == Scope::EthereumEngine
    }
}

pub enum Request<'a> {
    ClientVersion,
    ChainId,
    BlockNumber,
    ExchangeCapabilities { offered: usize },
    GetClientVersion(ClientVersion<'a>),
    ForkchoiceUpdated(ForkchoiceUpdatedRequest),
    GetPayload { version: EnvelopeVersion, id: [u8; 8] },
    NewPayload(NewPayloadRequest),
    SendRawTransaction(Vec<u8>),
    BlockByNumber { tag: BlockTag, full: bool },
    BlockByHash { hash: [u8; 32], full: bool },
    Balance { address: [u8; 20], tag: BlockTag },
    TransactionCount { address: [u8; 20], tag: BlockTag },
    Code { address: [u8; 20], tag: BlockTag },
    StorageAt { address: [u8; 20], slot: [u8; 32], tag: BlockTag },
    Proof { address: [u8; 20], keys: Vec<ProofKey>, tag: BlockTag },
    Call { request: CallRequest, tag: BlockTag },
    EstimateGas { request: CallRequest, tag: BlockTag },
    TransactionReceipt([u8; 32]),
    TransactionByHash([u8; 32]),
    GetLogs(LogFilter),
    FeeHistory(FeeHistoryRequest),
    BlockTransactionCountByNumber(BlockTag),
    BlockTransactionCountByHash([u8; 32]),
    TransactionByBlockNumberAndIndex { tag: BlockTag, index: u64 },
    TransactionByBlockHashAndIndex { hash: [u8; 32], index: u64 },
    BlockReceipts(BlockTag),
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
    BaseFee,
    BlobBaseFee,
    HeaderByNumber(BlockTag),
    HeaderByHash([u8; 32]),
    BlockAccessList(BlockTag),
    UncleCount(BlockTag),
    RawHeader(BlockTag),
    RawBlock(BlockTag),
    RawTransaction([u8; 32]),
    RawReceipts(BlockTag),
    RawBlockAccessList(BlockTag),
    NewEthereumPayload(EthereumPayload),
    EthereumForkchoice(EthereumForkchoice),
    PayloadBodiesByHash { hashes: Option<Vec<[u8; 32]>>, lists: bool },
    PayloadBodiesByRange { start: u64, count: u64, lists: bool },
    GetBlobs { wanted: BlobsWanted, version: u8 },
    PoolStatus,
    PoolContent,
    PoolContentFrom([u8; 20]),
    PoolInspect,
    Trace(TraceRequest),
    SetMaxDaSize { transaction: u64, block: u64 },
}

#[derive(Clone, Copy)]
pub enum Reply<'a> {
    ClientVersion(&'a [u8]),
    ChainId(u64),
    BlockNumber(u64),
    Capabilities,
    EthereumCapabilities,
    ClientVersions(ClientVersion<'a>),
    ForkchoiceUpdated { status: PayloadStatus<'a>, payload_id: Option<[u8; 8]> },
    PayloadStatus(PayloadStatus<'a>),
    Payload(Envelope<'a>),
    TransactionHash([u8; 32]),
    Word([u8; 32]),
    Data(&'a [u8]),
    Json(&'a [u8]),
    Text(&'a [u8]),
    Flag(bool),
    Quantity(u64),
    Reverted(&'a [u8]),
    Null,
    Error { code: i32, message: &'a [u8] },
}

pub trait Handler {
    fn handle<'a>(&'a mut self, request: &Request) -> Reply<'a>;
}

fn without_params<'a>(call: &jsonrpc::Call<'a>, request: Request<'a>) -> Result<Request<'a>, i32> {
    match call.params {
        None => Ok(request),
        Some(params) => {
            if params.kind() == Kind::Array && params.len() == 0 {
                return Ok(request);
            }
            Err(jsonrpc::INVALID_PARAMS)
        }
    }
}

fn positional<'a>(call: &jsonrpc::Call<'a>) -> Result<Value<'a>, i32> {
    match call.params {
        Some(params) => Ok(params),
        None => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn get_payload<'a>(call: &jsonrpc::Call<'a>, version: EnvelopeVersion) -> Result<Request<'a>, i32> {
    match engine::decode_get_payload(positional(call)?) {
        Ok(id) => Ok(Request::GetPayload { version, id }),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn new_payload<'a>(call: &jsonrpc::Call<'a>, version: Version) -> Result<Request<'a>, i32> {
    match engine::decode_new_payload(positional(call)?, version) {
        Ok(request) => Ok(Request::NewPayload(request)),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn send_raw_transaction<'a>(call: &jsonrpc::Call<'a>) -> Result<Request<'a>, i32> {
    let params = positional(call)?;
    if params.kind() != Kind::Array || params.len() != 1 {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let text = match params.index(0) {
        Some(value) => match value.as_str_raw() {
            Some(text) => text,
            None => return Err(jsonrpc::INVALID_PARAMS),
        },
        None => return Err(jsonrpc::INVALID_PARAMS),
    };
    if !hex::has_prefix(text) || text.len() <= 2 {
        return Err(jsonrpc::INVALID_PARAMS);
    }
    let mut raw: Vec<u8> = Vec::new();
    match hex::decode_into(text, &mut raw) {
        Ok(()) => Ok(Request::SendRawTransaction(raw)),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn ethereum_payload<'a>(call: &jsonrpc::Call<'a>, era: Era) -> Result<Request<'a>, i32> {
    match engine::decode_ethereum_payload(positional(call)?, era) {
        Ok(payload) => Ok(Request::NewEthereumPayload(payload)),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn ethereum_forkchoice<'a>(call: &jsonrpc::Call<'a>, era: Era) -> Result<Request<'a>, i32> {
    match engine::decode_ethereum_forkchoice(positional(call)?, era) {
        Ok(update) => Ok(Request::EthereumForkchoice(update)),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn bodies_by_hash<'a>(call: &jsonrpc::Call<'a>, lists: bool) -> Result<Request<'a>, i32> {
    match engine::decode_bodies_by_hash(positional(call)?) {
        Ok(hashes) => Ok(Request::PayloadBodiesByHash { hashes, lists }),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn bodies_by_range<'a>(call: &jsonrpc::Call<'a>, lists: bool) -> Result<Request<'a>, i32> {
    match engine::decode_bodies_by_range(positional(call)?) {
        Ok((start, count)) => Ok(Request::PayloadBodiesByRange { start, count, lists }),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn get_blobs<'a>(call: &jsonrpc::Call<'a>, version: u8) -> Result<Request<'a>, i32> {
    match engine::decode_get_blobs(positional(call)?, version == 4) {
        Ok(wanted) => Ok(Request::GetBlobs { wanted, version }),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

pub fn decode_request<'a>(scope: Scope, call: &jsonrpc::Call<'a>) -> Result<Request<'a>, i32> {
    let method = match Method::from_value(call.method) {
        Some(method) => method,
        None => return Err(jsonrpc::METHOD_NOT_FOUND),
    };
    if method.namespace() == Namespace::Engine && !scope.is_engine() {
        return Err(jsonrpc::METHOD_NOT_FOUND);
    }
    if method.only_on_ethereum() && !scope.is_ethereum() {
        return Err(jsonrpc::METHOD_NOT_FOUND);
    }
    if method.only_on_rollup() && scope.is_ethereum() {
        return Err(jsonrpc::METHOD_NOT_FOUND);
    }
    match method {
        Method::Web3ClientVersion => without_params(call, Request::ClientVersion),
        Method::EthChainId => without_params(call, Request::ChainId),
        Method::EthBlockNumber => without_params(call, Request::BlockNumber),
        Method::EthSendRawTransaction => send_raw_transaction(call),
        Method::EthGetBlockByNumber => {
            let (tag, full) = eth::block_by_number(call)?;
            Ok(Request::BlockByNumber { tag, full })
        }
        Method::EthGetBlockByHash => {
            let (hash, full) = eth::block_by_hash(call)?;
            Ok(Request::BlockByHash { hash, full })
        }
        Method::EthGetBalance => {
            let (address, tag) = eth::account_at(call)?;
            Ok(Request::Balance { address, tag })
        }
        Method::EthGetTransactionCount => {
            let (address, tag) = eth::account_at(call)?;
            Ok(Request::TransactionCount { address, tag })
        }
        Method::EthGetCode => {
            let (address, tag) = eth::account_at(call)?;
            Ok(Request::Code { address, tag })
        }
        Method::EthGetStorageAt => {
            let (address, slot, tag) = eth::storage_at(call)?;
            Ok(Request::StorageAt { address, slot, tag })
        }
        Method::EthGetProof => {
            let (address, keys, tag) = eth::proof_at(call)?;
            Ok(Request::Proof { address, keys, tag })
        }
        Method::EthCall => {
            let (request, tag) = eth::call_at(call)?;
            Ok(Request::Call { request, tag })
        }
        Method::EthEstimateGas => {
            let (request, tag) = eth::call_at(call)?;
            Ok(Request::EstimateGas { request, tag })
        }
        Method::EthGetTransactionReceipt => Ok(Request::TransactionReceipt(eth::transaction_hash(call)?)),
        Method::EthGetTransactionByHash => Ok(Request::TransactionByHash(eth::transaction_hash(call)?)),
        Method::EthGetLogs => Ok(Request::GetLogs(eth::log_filter(call)?)),
        Method::EthFeeHistory => Ok(Request::FeeHistory(eth::fee_history(call)?)),
        Method::EthGetBlockTransactionCountByNumber => Ok(Request::BlockTransactionCountByNumber(eth::block_tag_only(call)?)),
        Method::EthGetBlockTransactionCountByHash => Ok(Request::BlockTransactionCountByHash(eth::block_hash_only(call)?)),
        Method::EthGetTransactionByBlockNumberAndIndex => {
            let (tag, index) = eth::tx_by_block_number_and_index(call)?;
            Ok(Request::TransactionByBlockNumberAndIndex { tag, index })
        }
        Method::EthGetTransactionByBlockHashAndIndex => {
            let (hash, index) = eth::tx_by_block_hash_and_index(call)?;
            Ok(Request::TransactionByBlockHashAndIndex { hash, index })
        }
        Method::EthGetBlockReceipts => Ok(Request::BlockReceipts(eth::block_id_only(call)?)),
        Method::EthGasPrice => without_params(call, Request::GasPrice),
        Method::EthMaxPriorityFeePerGas => without_params(call, Request::MaxPriorityFeePerGas),
        Method::EthSyncing => without_params(call, Request::Syncing),
        Method::EthSubscribe => Ok(Request::Subscribe(eth::subscribe(call)?)),
        Method::EthUnsubscribe => Ok(Request::Unsubscribe(eth::id_param(call)?)),
        Method::EthNewFilter => Ok(Request::NewFilter(eth::new_filter(call)?)),
        Method::EthNewBlockFilter => without_params(call, Request::NewBlockFilter),
        Method::EthGetFilterChanges => Ok(Request::GetFilterChanges(eth::id_param(call)?)),
        Method::EthGetFilterLogs => Ok(Request::GetFilterLogs(eth::id_param(call)?)),
        Method::EthUninstallFilter => Ok(Request::UninstallFilter(eth::id_param(call)?)),
        Method::NetVersion => without_params(call, Request::NetVersion),
        Method::EngineExchangeCapabilities => match engine::decode_exchange_capabilities(positional(call)?) {
            Ok(offered) => Ok(Request::ExchangeCapabilities { offered }),
            Err(_) => Err(jsonrpc::INVALID_PARAMS),
        },
        Method::EngineGetClientVersionV1 => match engine::decode_client_version(positional(call)?) {
            Ok(version) => Ok(Request::GetClientVersion(version)),
            Err(_) => Err(jsonrpc::INVALID_PARAMS),
        },
        Method::EngineForkchoiceUpdatedV3 if scope.is_ethereum() => ethereum_forkchoice(call, Era::Prague),
        Method::EngineForkchoiceUpdatedV3 => match engine::decode_forkchoice_updated(positional(call)?) {
            Ok(request) => Ok(Request::ForkchoiceUpdated(request)),
            Err(_) => Err(jsonrpc::INVALID_PARAMS),
        },
        Method::EngineGetPayloadV3 => get_payload(call, EnvelopeVersion::V3),
        Method::EngineGetPayloadV4 => get_payload(call, EnvelopeVersion::V4),
        Method::EngineGetPayloadV5 => get_payload(call, EnvelopeVersion::V5),
        Method::EngineNewPayloadV3 if scope.is_ethereum() => Err(jsonrpc::METHOD_NOT_FOUND),
        Method::EngineNewPayloadV3 => new_payload(call, Version::V3),
        Method::EngineNewPayloadV4 if scope.is_ethereum() => ethereum_payload(call, Era::Prague),
        Method::EngineNewPayloadV4 => new_payload(call, Version::V4),
        Method::EthBaseFee => without_params(call, Request::BaseFee),
        Method::EthBlobBaseFee => without_params(call, Request::BlobBaseFee),
        Method::EthGetHeaderByNumber => Ok(Request::HeaderByNumber(eth::block_tag_only(call)?)),
        Method::EthGetHeaderByHash => Ok(Request::HeaderByHash(eth::block_hash_only(call)?)),
        Method::EthGetBlockAccessList => Ok(Request::BlockAccessList(eth::block_id_only(call)?)),
        Method::DebugGetRawHeader => Ok(Request::RawHeader(eth::block_id_only(call)?)),
        Method::DebugGetRawBlock => Ok(Request::RawBlock(eth::block_id_only(call)?)),
        Method::EthGetUncleCountByBlockHash => Ok(Request::UncleCount(BlockTag::Hash(eth::block_hash_only(call)?))),
        Method::EthGetUncleCountByBlockNumber => Ok(Request::UncleCount(eth::block_tag_only(call)?)),
        Method::EthGetRawTransactionByHash | Method::DebugGetRawTransaction => Ok(Request::RawTransaction(eth::transaction_hash(call)?)),
        Method::DebugGetRawReceipts => Ok(Request::RawReceipts(eth::block_id_only(call)?)),
        Method::DebugGetRawBlockAccessList => Ok(Request::RawBlockAccessList(eth::block_id_only(call)?)),
        Method::EngineForkchoiceUpdatedV4 => ethereum_forkchoice(call, Era::Amsterdam),
        Method::EngineGetPayloadV6 => get_payload(call, EnvelopeVersion::V6),
        Method::EngineNewPayloadV5 => ethereum_payload(call, Era::Amsterdam),
        Method::EngineGetPayloadBodiesByHashV1 => bodies_by_hash(call, false),
        Method::EngineGetPayloadBodiesByHashV2 => bodies_by_hash(call, true),
        Method::EngineGetPayloadBodiesByRangeV1 => bodies_by_range(call, false),
        Method::EngineGetPayloadBodiesByRangeV2 => bodies_by_range(call, true),
        Method::EngineGetBlobsV1 => get_blobs(call, 1),
        Method::EngineGetBlobsV2 => get_blobs(call, 2),
        Method::EngineGetBlobsV3 => get_blobs(call, 3),
        Method::EngineGetBlobsV4 => get_blobs(call, 4),
        Method::TxpoolStatus => without_params(call, Request::PoolStatus),
        Method::TxpoolContent => without_params(call, Request::PoolContent),
        Method::TxpoolContentFrom => Ok(Request::PoolContentFrom(eth::address_only(call)?)),
        Method::TxpoolInspect => without_params(call, Request::PoolInspect),
        Method::MinerSetMaxDaSize => {
            let params = eth::params(call, 2, 2)?;
            Ok(Request::SetMaxDaSize { transaction: eth::quantity_or_u64(params.index(0))?, block: eth::quantity_or_u64(params.index(1))? })
        }
        Method::EthCreateAccessList => Ok(Request::Trace(trace::access_list(call)?)),
        Method::DebugTraceTransaction => Ok(Request::Trace(trace::transaction(call)?)),
        Method::DebugTraceBlockByNumber => Ok(Request::Trace(trace::block_by_number(call)?)),
        Method::DebugTraceBlockByHash => Ok(Request::Trace(trace::block_by_hash(call)?)),
        Method::DebugTraceBlock => Ok(Request::Trace(trace::raw_block(call)?)),
        Method::DebugTraceCall => Ok(Request::Trace(trace::call_at(call)?)),
        Method::TraceBlock => Ok(Request::Trace(trace::frames_of_block(call)?)),
        Method::TraceTransaction => Ok(Request::Trace(trace::frames_of_transaction(call)?)),
        Method::TraceGet => Ok(Request::Trace(trace::frame_of_transaction(call)?)),
        Method::TraceCall => Ok(Request::Trace(trace::parity_call(call)?)),
        Method::TraceCallMany => Ok(Request::Trace(trace::parity_calls(call)?)),
        Method::TraceReplayTransaction => Ok(Request::Trace(trace::replay_transaction(call)?)),
        Method::TraceReplayBlockTransactions => Ok(Request::Trace(trace::replay_block(call)?)),
        Method::TraceFilter => Ok(Request::Trace(trace::filter(call)?)),
    }
}

pub fn write_reply(writer: &mut Writer, id: &[u8], reply: &Reply) {
    match *reply {
        Reply::Error { code, message } => {
            jsonrpc::write_error(writer, id, code, message);
            return;
        }
        Reply::Reverted(data) => {
            if data.is_empty() {
                jsonrpc::write_error(writer, id, 3, b"execution reverted");
            } else {
                jsonrpc::write_error_data(writer, id, 3, b"execution reverted", data);
            }
            return;
        }
        _ => {}
    }
    jsonrpc::begin_result(writer, id);
    match *reply {
        Reply::ClientVersion(text) => writer.string(text),
        Reply::ChainId(chain_id) => writer.quantity_u64(chain_id),
        Reply::BlockNumber(number) => writer.quantity_u64(number),
        Reply::Capabilities => engine::write_capabilities(writer),
        Reply::EthereumCapabilities => engine::write_ethereum_capabilities(writer),
        Reply::ClientVersions(version) => engine::write_client_versions(writer, &version),
        Reply::ForkchoiceUpdated { status, payload_id } => {
            engine::write_forkchoice_updated_result(writer, &status, payload_id)
        }
        Reply::PayloadStatus(status) => engine::write_payload_status(writer, &status),
        Reply::Payload(envelope) => engine::write_envelope(writer, &envelope),
        Reply::TransactionHash(hash) => writer.hex_bytes(hash.as_slice()),
        Reply::Word(word) => crate::render::write_quantity_word(writer, &word),
        Reply::Data(bytes) => writer.hex_bytes(bytes),
        Reply::Json(rendered) => writer.raw(rendered),
        Reply::Text(text) => writer.string(text),
        Reply::Flag(value) => writer.boolean(value),
        Reply::Quantity(value) => writer.quantity_u64(value),
        Reply::Reverted(_) => writer.null(),
        Reply::Null => writer.null(),
        Reply::Error { code: _, message: _ } => writer.null(),
    }
    jsonrpc::end_result(writer);
}

pub enum Call {
    Settled(Vec<u8>),
    Open { id: Vec<u8>, silent: bool, request: Request<'static> },
}

pub struct Calls {
    pub batch: bool,
    pub calls: Vec<Call>,
}

fn detached(request: Request) -> Request<'static> {
    match request {
        Request::ClientVersion => Request::ClientVersion,
        Request::ChainId => Request::ChainId,
        Request::BlockNumber => Request::BlockNumber,
        Request::ExchangeCapabilities { offered } => Request::ExchangeCapabilities { offered },
        Request::GetClientVersion(version) => Request::GetClientVersion(ClientVersion { code: b"", name: b"", version: b"", commit: version.commit }),
        Request::ForkchoiceUpdated(update) => Request::ForkchoiceUpdated(update),
        Request::GetPayload { version, id } => Request::GetPayload { version, id },
        Request::NewPayload(submitted) => Request::NewPayload(submitted),
        Request::SendRawTransaction(raw) => Request::SendRawTransaction(raw),
        Request::BlockByNumber { tag, full } => Request::BlockByNumber { tag, full },
        Request::BlockByHash { hash, full } => Request::BlockByHash { hash, full },
        Request::Balance { address, tag } => Request::Balance { address, tag },
        Request::TransactionCount { address, tag } => Request::TransactionCount { address, tag },
        Request::Code { address, tag } => Request::Code { address, tag },
        Request::StorageAt { address, slot, tag } => Request::StorageAt { address, slot, tag },
        Request::Proof { address, keys, tag } => Request::Proof { address, keys, tag },
        Request::Call { request, tag } => Request::Call { request, tag },
        Request::EstimateGas { request, tag } => Request::EstimateGas { request, tag },
        Request::TransactionReceipt(hash) => Request::TransactionReceipt(hash),
        Request::TransactionByHash(hash) => Request::TransactionByHash(hash),
        Request::GetLogs(filter) => Request::GetLogs(filter),
        Request::FeeHistory(request) => Request::FeeHistory(request),
        Request::BlockTransactionCountByNumber(tag) => Request::BlockTransactionCountByNumber(tag),
        Request::BlockTransactionCountByHash(hash) => Request::BlockTransactionCountByHash(hash),
        Request::TransactionByBlockNumberAndIndex { tag, index } => Request::TransactionByBlockNumberAndIndex { tag, index },
        Request::TransactionByBlockHashAndIndex { hash, index } => Request::TransactionByBlockHashAndIndex { hash, index },
        Request::BlockReceipts(tag) => Request::BlockReceipts(tag),
        Request::GasPrice => Request::GasPrice,
        Request::MaxPriorityFeePerGas => Request::MaxPriorityFeePerGas,
        Request::Syncing => Request::Syncing,
        Request::Subscribe(kind) => Request::Subscribe(kind),
        Request::Unsubscribe(id) => Request::Unsubscribe(id),
        Request::NewFilter(filter) => Request::NewFilter(filter),
        Request::NewBlockFilter => Request::NewBlockFilter,
        Request::GetFilterChanges(id) => Request::GetFilterChanges(id),
        Request::GetFilterLogs(id) => Request::GetFilterLogs(id),
        Request::UninstallFilter(id) => Request::UninstallFilter(id),
        Request::NetVersion => Request::NetVersion,
        Request::BaseFee => Request::BaseFee,
        Request::BlobBaseFee => Request::BlobBaseFee,
        Request::HeaderByNumber(tag) => Request::HeaderByNumber(tag),
        Request::HeaderByHash(hash) => Request::HeaderByHash(hash),
        Request::BlockAccessList(tag) => Request::BlockAccessList(tag),
        Request::UncleCount(tag) => Request::UncleCount(tag),
        Request::RawHeader(tag) => Request::RawHeader(tag),
        Request::RawBlock(tag) => Request::RawBlock(tag),
        Request::RawTransaction(hash) => Request::RawTransaction(hash),
        Request::RawReceipts(tag) => Request::RawReceipts(tag),
        Request::RawBlockAccessList(tag) => Request::RawBlockAccessList(tag),
        Request::NewEthereumPayload(payload) => Request::NewEthereumPayload(payload),
        Request::EthereumForkchoice(update) => Request::EthereumForkchoice(update),
        Request::PayloadBodiesByHash { hashes, lists } => Request::PayloadBodiesByHash { hashes, lists },
        Request::PayloadBodiesByRange { start, count, lists } => Request::PayloadBodiesByRange { start, count, lists },
        Request::GetBlobs { wanted, version } => Request::GetBlobs { wanted, version },
        Request::PoolStatus => Request::PoolStatus,
        Request::PoolContent => Request::PoolContent,
        Request::PoolContentFrom(address) => Request::PoolContentFrom(address),
        Request::PoolInspect => Request::PoolInspect,
        Request::SetMaxDaSize { transaction, block } => Request::SetMaxDaSize { transaction, block },
        Request::Trace(request) => Request::Trace(request),
    }
}

pub fn render_reply(id: &[u8], silent: bool, reply: &Reply) -> Vec<u8> {
    if silent {
        return Vec::new();
    }
    let mut writer = Writer::new();
    write_reply(&mut writer, id, reply);
    writer.into_bytes()
}

fn decode_call(scope: Scope, value: Value) -> Call {
    let call = match jsonrpc::parse_call(value) {
        Ok(call) => call,
        Err(fault) => {
            let mut writer = Writer::new();
            jsonrpc::write_fault(&mut writer, &fault);
            return Call::Settled(writer.into_bytes());
        }
    };
    let id = call.id.raw_or_null();
    let silent = call.id.is_notification();
    match decode_request(scope, &call) {
        Ok(Request::ExchangeCapabilities { offered: _ }) => {
            let known = if scope.is_ethereum() { Reply::EthereumCapabilities } else { Reply::Capabilities };
            Call::Settled(render_reply(id, silent, &known))
        }
        Ok(request) => Call::Open { id: id.to_vec(), silent, request: detached(request) },
        Err(code) => Call::Settled(render_reply(id, silent, &Reply::Error { code, message: jsonrpc::message_for(code) })),
    }
}

fn refusal(code: i32) -> Calls {
    let mut writer = Writer::new();
    jsonrpc::write_error(&mut writer, jsonrpc::NULL_ID, code, jsonrpc::message_for(code));
    let mut calls: Vec<Call> = Vec::with_capacity(1);
    calls.push(Call::Settled(writer.into_bytes()));
    Calls { batch: false, calls }
}

pub fn decode_body(scope: Scope, body: &[u8]) -> Calls {
    decode_body_with_limit(scope, body, MAX_BATCH_CALLS)
}

pub fn decode_body_with_limit(scope: Scope, body: &[u8], max_batch_calls: usize) -> Calls {
    let document = match Document::parse_with_max_depth(body, 64) {
        Ok(document) => document,
        Err(_) => return refusal(jsonrpc::PARSE_ERROR),
    };
    let root = document.root();
    if root.kind() != Kind::Array {
        let mut calls: Vec<Call> = Vec::with_capacity(1);
        calls.push(decode_call(scope, root));
        return Calls { batch: false, calls };
    }
    let limit = if max_batch_calls == 0 || max_batch_calls > MAX_BATCH_CALLS { MAX_BATCH_CALLS } else { max_batch_calls };
    if root.len() == 0 || root.len() > limit {
        return refusal(jsonrpc::INVALID_REQUEST);
    }
    let mut calls: Vec<Call> = Vec::with_capacity(root.len());
    let mut cursor = root.iter_array();
    loop {
        match cursor.next() {
            Some(value) => calls.push(decode_call(scope, value)),
            None => break,
        }
    }
    Calls { batch: true, calls }
}

pub fn join_replies(batch: bool, replies: &[Vec<u8>], out: &mut Vec<u8>) {
    if !batch {
        for reply in replies.iter() {
            out.extend_from_slice(reply.as_slice());
        }
        return;
    }
    let mut answered: usize = 0;
    for reply in replies.iter() {
        if reply.is_empty() {
            continue;
        }
        out.push(if answered == 0 { b'[' } else { b',' });
        out.extend_from_slice(reply.as_slice());
        answered += 1;
    }
    if answered > 0 {
        out.push(b']');
    }
}

pub fn handle_body<H: Handler>(handler: &mut H, scope: Scope, body: &[u8], out: &mut Vec<u8>) {
    let decoded = decode_body(scope, body);
    let mut replies: Vec<Vec<u8>> = Vec::with_capacity(decoded.calls.len());
    for call in decoded.calls {
        match call {
            Call::Settled(reply) => replies.push(reply),
            Call::Open { id, silent, request } => replies.push(render_reply(id.as_slice(), silent, &handler.handle(&request))),
        }
    }
    join_replies(decoded.batch, replies.as_slice(), out);
}
