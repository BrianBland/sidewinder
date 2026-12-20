use engine::ClientVersion;
use engine::Envelope;
use engine::EnvelopeVersion;
use engine::ForkchoiceUpdatedRequest;
use engine::NewPayloadRequest;
use engine::PayloadStatus;
use json::Document;
use json::Kind;
use json::Value;
use json::Writer;
use jsonrpc::Call;
use jsonrpc::Method;
use jsonrpc::Namespace;
use payload::Version;

pub const MAX_BATCH_CALLS: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    Public,
    Engine,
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
}

#[derive(Clone, Copy)]
pub enum Reply<'a> {
    ClientVersion(&'a [u8]),
    ChainId(u64),
    BlockNumber(u64),
    Capabilities,
    ClientVersions(ClientVersion<'a>),
    ForkchoiceUpdated { status: PayloadStatus<'a>, payload_id: Option<[u8; 8]> },
    PayloadStatus(PayloadStatus<'a>),
    Payload(Envelope<'a>),
    TransactionHash([u8; 32]),
    Error { code: i32, message: &'a [u8] },
}

pub trait Handler {
    fn handle<'a>(&'a mut self, request: &Request) -> Reply<'a>;
}

fn without_params<'a>(call: &Call<'a>, request: Request<'a>) -> Result<Request<'a>, i32> {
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

fn positional<'a>(call: &Call<'a>) -> Result<Value<'a>, i32> {
    match call.params {
        Some(params) => Ok(params),
        None => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn get_payload<'a>(call: &Call<'a>, version: EnvelopeVersion) -> Result<Request<'a>, i32> {
    match engine::decode_get_payload(positional(call)?) {
        Ok(id) => Ok(Request::GetPayload { version, id }),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn new_payload<'a>(call: &Call<'a>, version: Version) -> Result<Request<'a>, i32> {
    match engine::decode_new_payload(positional(call)?, version) {
        Ok(request) => Ok(Request::NewPayload(request)),
        Err(_) => Err(jsonrpc::INVALID_PARAMS),
    }
}

fn send_raw_transaction<'a>(call: &Call<'a>) -> Result<Request<'a>, i32> {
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

pub fn decode_request<'a>(scope: Scope, call: &Call<'a>) -> Result<Request<'a>, i32> {
    let method = match Method::from_value(call.method) {
        Some(method) => method,
        None => return Err(jsonrpc::METHOD_NOT_FOUND),
    };
    if method.namespace() == Namespace::Engine && scope != Scope::Engine {
        return Err(jsonrpc::METHOD_NOT_FOUND);
    }
    match method {
        Method::Web3ClientVersion => without_params(call, Request::ClientVersion),
        Method::EthChainId => without_params(call, Request::ChainId),
        Method::EthBlockNumber => without_params(call, Request::BlockNumber),
        Method::EthSendRawTransaction => send_raw_transaction(call),
        Method::EngineExchangeCapabilities => match engine::decode_exchange_capabilities(positional(call)?) {
            Ok(offered) => Ok(Request::ExchangeCapabilities { offered }),
            Err(_) => Err(jsonrpc::INVALID_PARAMS),
        },
        Method::EngineGetClientVersionV1 => match engine::decode_client_version(positional(call)?) {
            Ok(version) => Ok(Request::GetClientVersion(version)),
            Err(_) => Err(jsonrpc::INVALID_PARAMS),
        },
        Method::EngineForkchoiceUpdatedV3 => match engine::decode_forkchoice_updated(positional(call)?) {
            Ok(request) => Ok(Request::ForkchoiceUpdated(request)),
            Err(_) => Err(jsonrpc::INVALID_PARAMS),
        },
        Method::EngineGetPayloadV3 => get_payload(call, EnvelopeVersion::V3),
        Method::EngineGetPayloadV4 => get_payload(call, EnvelopeVersion::V4),
        Method::EngineGetPayloadV5 => get_payload(call, EnvelopeVersion::V5),
        Method::EngineNewPayloadV3 => new_payload(call, Version::V3),
        Method::EngineNewPayloadV4 => new_payload(call, Version::V4),
    }
}

pub fn write_reply(writer: &mut Writer, id: &[u8], reply: &Reply) {
    match *reply {
        Reply::Error { code, message } => {
            jsonrpc::write_error(writer, id, code, message);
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
        Reply::ClientVersions(version) => engine::write_client_versions(writer, &version),
        Reply::ForkchoiceUpdated { status, payload_id } => {
            engine::write_forkchoice_updated_result(writer, &status, payload_id)
        }
        Reply::PayloadStatus(status) => engine::write_payload_status(writer, &status),
        Reply::Payload(envelope) => engine::write_envelope(writer, &envelope),
        Reply::TransactionHash(hash) => writer.hex_bytes(hash.as_slice()),
        Reply::Error { code: _, message: _ } => writer.null(),
    }
    jsonrpc::end_result(writer);
}

fn serve_call<H: Handler>(handler: &mut H, scope: Scope, value: Value, writer: &mut Writer) -> bool {
    let call = match jsonrpc::parse_call(value) {
        Ok(call) => call,
        Err(fault) => {
            jsonrpc::write_fault(writer, &fault);
            return true;
        }
    };
    let id = call.id.raw_or_null();
    let silent = call.id.is_notification();
    match decode_request(scope, &call) {
        Ok(request) => {
            let reply = match request {
                Request::ExchangeCapabilities { offered: _ } => Reply::Capabilities,
                _ => handler.handle(&request),
            };
            if silent {
                return false;
            }
            write_reply(writer, id, &reply);
            true
        }
        Err(code) => {
            if silent {
                return false;
            }
            jsonrpc::write_error(writer, id, code, jsonrpc::message_for(code));
            true
        }
    }
}

pub fn handle_body<H: Handler>(handler: &mut H, scope: Scope, body: &[u8], out: &mut Vec<u8>) {
    let document = match Document::parse_with_max_depth(body, 64) {
        Ok(document) => document,
        Err(_) => {
            let mut writer = Writer::new();
            jsonrpc::write_error(&mut writer, jsonrpc::NULL_ID, jsonrpc::PARSE_ERROR, jsonrpc::message_for(jsonrpc::PARSE_ERROR));
            out.extend_from_slice(writer.as_slice());
            return;
        }
    };
    let root = document.root();
    let mut writer = Writer::new();
    if root.kind() != Kind::Array {
        if serve_call(handler, scope, root, &mut writer) {
            out.extend_from_slice(writer.as_slice());
        }
        return;
    }
    if root.len() == 0 || root.len() > MAX_BATCH_CALLS {
        jsonrpc::write_error(
            &mut writer,
            jsonrpc::NULL_ID,
            jsonrpc::INVALID_REQUEST,
            jsonrpc::message_for(jsonrpc::INVALID_REQUEST),
        );
        out.extend_from_slice(writer.as_slice());
        return;
    }
    let mut answered: usize = 0;
    writer.begin_array();
    let mut cursor = root.iter_array();
    loop {
        match cursor.next() {
            Some(value) => {
                if serve_call(handler, scope, value, &mut writer) {
                    answered += 1;
                }
            }
            None => break,
        }
    }
    writer.end_array();
    if answered > 0 {
        out.extend_from_slice(writer.as_slice());
    }
}
