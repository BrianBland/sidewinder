use fuzz_engine::Digest;
use rpc::engine;
use rpc::{Answer, Request};

pub const WORDS: &[&[u8]] = &[
    b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"",
    b"\",\"params\":[",
    b"\"engine_newPayloadV4\"",
    b"\"engine_newPayloadV3\"",
    b"\"engine_forkchoiceUpdatedV3\"",
    b"\"engine_getPayloadV4\"",
    b"\"engine_forkchoiceUpdatedV4\"",
    b"\"engine_getPayloadV5\"",
    b"\"engine_getPayloadV6\"",
    b"\"engine_getBlobsV1\"",
    b"\"engine_getBlobsV2\"",
    b"\"engine_getBlobsV3\"",
    b"\"engine_getBlobsV4\"",
    b"\"txpool_contentFrom\"",
    b"\"slotNumber\"",
    b"\"targetGasLimit\"",
    b"\"engine_exchangeCapabilities\"",
    b"\"engine_getClientVersionV1\"",
    b"\"eth_call\"",
    b"\"eth_estimateGas\"",
    b"\"eth_sendRawTransaction\"",
    b"\"eth_getBlockByNumber\"",
    b"\"eth_getBlockByHash\"",
    b"\"eth_getStorageAt\"",
    b"\"eth_getProof\"",
    b"\"eth_getTransactionReceipt\"",
    b"\"eth_getLogs\"",
    b"\"eth_feeHistory\"",
    b"\"eth_getBlockTransactionCountByNumber\"",
    b"\"eth_getBlockTransactionCountByHash\"",
    b"\"eth_getTransactionByBlockNumberAndIndex\"",
    b"\"eth_getTransactionByBlockHashAndIndex\"",
    b"\"eth_getBlockReceipts\"",
    b"\"eth_subscribe\"",
    b"\"eth_unsubscribe\"",
    b"\"eth_newFilter\"",
    b"\"eth_newBlockFilter\"",
    b"\"eth_getFilterChanges\"",
    b"\"eth_getFilterLogs\"",
    b"\"eth_uninstallFilter\"",
    b"\"newHeads\"",
    b"\"logs\"",
    b"Upgrade: websocket\r\n",
    b"Connection: Upgrade\r\n",
    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
    b"Sec-WebSocket-Version: 13\r\n",
    b"\"fromBlock\"",
    b"\"toBlock\"",
    b"\"blockHash\"",
    b"\"address\"",
    b"\"topics\"",
    b"\"safe\"",
    b"\"finalized\"",
    b"\"net_version\"",
    b"OPTIONS / HTTP/1.1\r\n",
    b"Origin: https://app.example\r\n",
    b"\"latest\"",
    b"\"pending\"",
    b"\"0x\"",
    b"\"0x0\"",
    b"0xffffffffffffffff",
    b"\\u0000",
    b"\\ud800",
    b"\\\"",
    b"null",
    b"true",
    b"[]",
    b"{}",
    b"1e999",
    b"-0",
    b"\"transactions\":[",
    b"\"withdrawals\":[",
    b"POST / HTTP/1.1\r\n",
    b"Content-Length: ",
    b"Transfer-Encoding: chunked\r\n",
    b"Connection: close\r\n",
    b"Expect: 100-continue\r\n",
    b"\r\n\r\n",
    b"0\r\n\r\n",
];

struct Answers {
    digest: Digest,
}

fn payload_json(version: payload::Version, ssz: &[u8]) -> Option<Vec<u8>> {
    let envelope = match version {
        payload::Version::V4 => engine::EnvelopeVersion::V4,
        _ => engine::EnvelopeVersion::V3,
    };
    let mut writer = json::Writer::new();
    match engine::write_base_envelope(&mut writer, envelope, ssz, [0; 32], [0; 32]) {
        Err(payload::Error::BaseFeeOverflow) => return None,
        written => written.unwrap(),
    }
    let document = json::Document::parse(writer.as_slice()).unwrap();
    Some(document.root().get(b"executionPayload").unwrap().raw().to_vec())
}

impl Answers {
    fn payload(&mut self, request: &engine::NewPayloadRequest) {
        self.digest.text(&request.check_block_hash());
        if let Ok(payload) = request.payload() {
            self.digest.bytes(&payload.transactions_root());
            for index in 0..payload.transaction_count() {
                if let Some(raw) = payload.transaction(index) {
                    self.digest.word(types::decode(raw).is_ok() as u64);
                }
            }
            if payload.extra_data().len() > 32 {
                return;
            }
            if let Some(text) = payload_json(payload.version(), payload.raw()) {
                let text = json::Document::parse(&text).unwrap();
                assert_eq!(engine::decode_execution_payload(Some(text.root()), payload.version()).unwrap(), payload.raw());
            }
        }
    }

    fn answer(&mut self, request: Request) -> Answer {
        match request {
            Request::NewPayload(request) => {
                self.payload(&request);
                Answer::Flag(true)
            }
            Request::ForkchoiceUpdated(request) => {
                self.digest.bytes(&request.state.head_block_hash);
                let id = request.attributes.as_ref().map(|attributes| engine::payload_id(&request.state.head_block_hash, attributes, 3));
                self.digest.text(&id);
                Answer::Quantity(1)
            }
            Request::EthereumForkchoice(update) => {
                self.digest.bytes(&update.state.head_block_hash);
                self.digest.text(&update.wants_payload);
                Answer::Quantity(1)
            }
            Request::GetBlobs { hashes, wanted } => {
                assert!(hashes.as_ref().is_none_or(|hashes| hashes.len() <= 128));
                self.digest.text(&(hashes, wanted));
                Answer::Null
            }
            Request::SendRawTransaction(raw) => {
                self.digest.bytes(&raw);
                Answer::Word(types::tx_hash(&raw))
            }
            Request::Call { request, tag } | Request::EstimateGas { request, tag } => {
                self.digest.text(&(request, tag));
                Answer::Data(vec![1, 2])
            }
            Request::StorageAt { address, slot, tag } => {
                self.digest.text(&(address, slot, tag));
                Answer::Word(slot)
            }
            Request::Proof { address, keys, tag } => {
                self.digest.text(&(address, &keys, tag));
                Answer::Quantity(keys.len() as u64)
            }
            Request::Blocks(asked) => {
                self.digest.text(&asked);
                if let rpc::BlockRequest::GetLogs(filter) = &asked {
                    let mut bloom = [0u8; 256];
                    if let Some(address) = filter.addresses.first() {
                        types::bloom_add(&mut bloom, address.as_slice());
                    }
                    self.digest.word(rpc::BloomProbe::new(filter).may_match(&bloom) as u64);
                }
                Answer::Json(b"[]".to_vec())
            }
            Request::Pool(asked) => {
                self.digest.text(&asked);
                Answer::Null
            }
            Request::Trace(asked) => {
                self.digest.text(&asked);
                Answer::Null
            }
            Request::Subscribe(kind) => {
                self.digest.text(&kind);
                Answer::Text(b"0x1".to_vec())
            }
            Request::Unsubscribe(id) | Request::GetFilterChanges(id) | Request::GetFilterLogs(id) | Request::UninstallFilter(id) => {
                self.digest.bytes(&id);
                Answer::Flag(true)
            }
            Request::NewFilter(filter) => {
                self.digest.text(&filter);
                Answer::Text(b"0x2".to_vec())
            }
            _ => Answer::Refused(rpc::Refusal::new(-32000, "no \"such\"\n thing\x01")),
        }
    }
}

impl http::Desk for Answers {
    fn submit(&mut self, _client: u64, scope: http::Scope, _transport: http::Transport, body: &[u8]) -> http::Submitted {
        http::Submitted::Now(rpc::decode_body(scope, body, 0).answered(http::DEFAULT_MAX_RESPONSE_BYTES, |request| self.answer(request)))
    }
}

pub fn rpc_body(input: &[u8]) -> u64 {
    let Some((kind, body)) = input.split_first() else { return 0 };
    let mut answers = Answers { digest: Digest::new() };
    let scope = [http::Scope::Engine, http::Scope::Public, http::Scope::EthereumEngine, http::Scope::Ethereum][(kind & 3) as usize];
    let chunks = rpc::decode_body(scope, body, 0).answered(http::DEFAULT_MAX_RESPONSE_BYTES, |request| answers.answer(request));
    let out: Vec<u8> = chunks.iter().flat_map(|chunk| chunk.bytes().iter().copied()).collect();
    if !out.is_empty() {
        assert!(json::Document::parse(&out).is_ok());
    }
    let mut digest = answers.digest;
    digest.bytes(&out);
    digest.finish()
}

pub fn http_connection(input: &[u8]) -> u64 {
    let Some((kind, data)) = input.split_first() else { return 0 };
    let cors = match (kind & 2 != 0, kind & 4 != 0) {
        (true, _) => http::Cors::from_origin(b"https://app.example").unwrap(),
        (false, true) => http::Cors::Any,
        (false, false) => http::Cors::Off,
    };
    let mut policy = if kind & 1 == 0 {
        http::Policy { service: http::Service::Rpc(cors), scope: http::Scope::Engine, ..http::Policy::public(http::DEFAULT_LIMITS) }
    } else {
        http::Policy::engine([7; 32], http::PUBLIC_LIMITS)
    };
    if kind & 8 != 0 {
        policy.max_response_bytes = 256;
    }
    let mut whole = Answers { digest: Digest::new() };
    let mut parts = Answers { digest: Digest::new() };
    let mut once = http::Connection::new(0);
    let mut piecewise = http::Connection::new(0);
    once.receive(&mut whole, &policy, 1_700_000_000, data);
    for part in data.chunks(1 + (*kind as usize >> 1)) {
        piecewise.receive(&mut parts, &policy, 1_700_000_000, part);
    }
    assert_eq!(once.pending(), piecewise.pending());
    let mut digest = whole.digest;
    digest.word(parts.digest.finish());
    digest.bytes(once.pending());
    digest.word(once.finished() as u64);
    if let Ok(Some(response)) = http::parse_response(data, &http::DEFAULT_LIMITS) {
        digest.word(response.status as u64);
    }
    digest.finish()
}

pub fn ws_frames(input: &[u8]) -> u64 {
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut digest = Digest::new();
    let max_payload = if kind & 1 == 0 { 1024 } else { 65536 };
    let mut pos: usize = 0;
    while pos < data.len() {
        match http::ws::parse_frame(&data[pos..], max_payload) {
            http::ws::FrameStep::NeedMore => {
                digest.word(1);
                break;
            }
            http::ws::FrameStep::Error(code) => {
                digest.word(2);
                digest.word(code as u64);
                break;
            }
            http::ws::FrameStep::Frame(frame) => {
                assert!(frame.payload_start <= frame.total_len && pos + frame.total_len <= data.len());
                let short = http::ws::parse_frame(&data[pos..pos + frame.total_len - 1], max_payload);
                assert!(matches!(short, http::ws::FrameStep::NeedMore));
                let payload = http::ws::unmask(&data[pos + frame.payload_start..pos + frame.total_len], frame.mask);
                digest.word(frame.fin as u64);
                digest.text(&frame.opcode);
                digest.word(http::ws::is_valid_utf8(&payload) as u64);
                digest.word(http::ws::close_code(&payload) as u64);
                digest.bytes(&payload);
                pos += frame.total_len;
            }
        }
    }
    let upgrade = b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    let mut policy = http::Policy::public(http::Limits { max_body_bytes: max_payload, ..http::PUBLIC_LIMITS });
    if kind & 4 != 0 {
        policy.max_response_bytes = 256;
    }
    let mut whole = Answers { digest: Digest::new() };
    let mut parts = Answers { digest: Digest::new() };
    let mut once = http::Connection::new(0);
    let mut piecewise = http::Connection::new(0);
    once.receive(&mut whole, &policy, 1_700_000_000, upgrade);
    once.receive(&mut whole, &policy, 1_700_000_000, data);
    piecewise.receive(&mut parts, &policy, 1_700_000_000, upgrade);
    for chunk in data.chunks(1 + ((*kind as usize) >> 3)) {
        piecewise.receive(&mut parts, &policy, 1_700_000_000, chunk);
    }
    assert_eq!(once.pending(), piecewise.pending());
    assert_eq!(once.finished(), piecewise.finished());
    digest.word(whole.digest.finish());
    digest.word(parts.digest.finish());
    digest.bytes(once.pending());
    digest.finish()
}

fn ws_mask(fin: bool, opcode: u8, payload: &[u8], key: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0f));
    if payload.len() < 126 {
        out.push(0x80 | payload.len() as u8);
    } else if payload.len() <= 65535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&key);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ key[i & 3]);
    }
    out
}

pub fn ws_seeds() -> Vec<Vec<u8>> {
    let key = [0x37, 0xfa, 0x21, 0x3d];
    let req = call("eth_chainId", "[]");
    let mid = req.len() / 2;
    let mut frag = ws_mask(false, 1, &req[..mid], key);
    frag.extend_from_slice(&ws_mask(true, 9, b"ping", key));
    frag.extend_from_slice(&ws_mask(true, 0, &req[mid..], key));
    let mut seeds = vec![
        [vec![0], vec![0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f]].concat(),
        [vec![2], vec![0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58]].concat(),
        [vec![2], ws_mask(true, 1, &req, key)].concat(),
        [vec![2], ws_mask(true, 2, &call("eth_subscribe", "[\"newHeads\"]"), key)].concat(),
        [vec![2], frag].concat(),
        [vec![2], ws_mask(true, 9, b"hello", key)].concat(),
        [vec![2], ws_mask(true, 10, b"pong", key)].concat(),
        [vec![2], ws_mask(true, 8, &1000u16.to_be_bytes(), key)].concat(),
        [vec![2], ws_mask(true, 8, &[], key)].concat(),
        [vec![2], ws_mask(true, 8, &[0x03], key)].concat(),
        [vec![2], ws_mask(true, 8, &[0x03, 0xed], key)].concat(),
        [vec![2], ws_mask(true, 1, &[0xff, 0xfe], key)].concat(),
        [vec![2], vec![0x81, 0xfe, 0x00, 0x7d, 1, 2, 3, 4]].concat(),
        [vec![2], vec![0x81, 0xff, 0x80, 0, 0, 0, 0, 1, 0, 0]].concat(),
        [vec![3], ws_mask(true, 2, &vec![0xaa; 300], key)].concat(),
    ];
    seeds.push([vec![6], ws_mask(true, 1, &call("eth_subscribe", "[\"logs\",{}]"), key), ws_mask(true, 8, &1000u16.to_be_bytes(), key)].concat());
    seeds
}

fn walk(value: json::Value, depth: usize, digest: &mut Digest) {
    digest.bytes(value.raw());
    digest.text(&(value.as_bool(), value.as_u64(), value.as_number_raw(), value.len(), value.is_null()));
    let mut text = Vec::new();
    if value.unescape_into(&mut text) {
        digest.bytes(&text);
        assert!(value.str_equals(&text));
    }
    if depth == 0 {
        return;
    }
    let mut items = value.iter_array();
    while let Some(item) = items.next() {
        walk(item, depth - 1, digest);
    }
    let mut fields = value.iter_object();
    while let Some((key, item)) = fields.next() {
        let mut name = Vec::new();
        if key.unescape_into(&mut name) {
            assert!(value.get(&name).is_some());
        }
        walk(item, depth - 1, digest);
    }
}

pub fn json_document(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    match json::Document::parse(input) {
        Ok(document) => walk(document.root(), 6, &mut digest),
        Err(error) => digest.text(&error),
    }
    digest.finish()
}

const TOKEN: &[u8] = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3MDAwMDAwMDB9.q7vdxvYJozZ6UoScEnMgFSivYb-nzMGBXN-k-GD5t_8";

pub fn jwt_token(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    digest.text(&http::jwt::parse_secret(input));
    if let Some(token) = http::jwt::bearer_token(input) {
        digest.word(http::jwt::validate(&[7; 32], token, 1_700_000_000).is_ok() as u64);
    }
    digest.word(http::jwt::validate(&[7; 32], input, 1_700_000_000).is_ok() as u64);
    digest.finish()
}

pub fn jwt_seeds() -> Vec<Vec<u8>> {
    let mut token = Vec::new();
        vec![token.clone(), [b"Bearer ".to_vec(), token].concat(), [b"0x".to_vec(), vec![b'a'; 64]].concat()]
}

fn call(method: &str, params: &str) -> Vec<u8> {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{method}\",\"params\":{params}}}").into_bytes()
}

pub fn rpc_seeds() -> Vec<Vec<u8>> {
    let hash = format!("\"0x{}\"", "ab".repeat(32));
    let address = format!("\"0x{}\"", "cd".repeat(20));
    let mut bodies = Vec::new();
    for (kind, version) in [(2u8, "engine_newPayloadV3"), (3, "engine_newPayloadV4")] {
        let plain = crate::chain::sample_envelope(kind);
        let version_of = payload::Version::from_topic_index(kind).unwrap();
        let envelope = payload::Envelope::decode(version_of, &plain).unwrap();
        let block = String::from_utf8(payload_json(version_of, envelope.payload.raw()).unwrap()).unwrap();
        bodies.push(call(version, &if kind == 2 { format!("[{block},[],{hash}]") } else { format!("[{block},[],{hash},[]]") }));
    }
    bodies.push(call(
        "engine_forkchoiceUpdatedV3",
        &format!("[{{\"headBlockHash\":{hash},\"safeBlockHash\":{hash},\"finalizedBlockHash\":{hash}}},{{\"timestamp\":\"0x5\",\"prevRandao\":{hash},\"suggestedFeeRecipient\":{address},\"withdrawals\":[],\"parentBeaconBlockRoot\":{hash},\"transactions\":[\"0x7e01\"],\"noTxPool\":true,\"gasLimit\":\"0x1c9c380\",\"eip1559Params\":\"0x0000000000000000\",\"minBaseFee\":\"0x1\"}}]"),
    ));
    bodies.push(call("engine_getPayloadV4", "[\"0x0102030405060708\"]"));
    let state = format!("{{\"headBlockHash\":{hash},\"safeBlockHash\":{hash},\"finalizedBlockHash\":{hash}}}");
    let given = format!("{{\"index\":\"0x1\",\"validatorIndex\":\"0x2\",\"address\":{address},\"amount\":\"0x3\"}}");
    let attributes = format!("\"timestamp\":\"0x5\",\"prevRandao\":{hash},\"suggestedFeeRecipient\":{address},\"withdrawals\":[{given}],\"parentBeaconBlockRoot\":{hash}");
    let columns = format!("\"0x{}\"", "0f".repeat(16));
    bodies.push(call("engine_forkchoiceUpdatedV3", &format!("[{state},{{{attributes}}}]")));
    bodies.push(call("engine_forkchoiceUpdatedV4", &format!("[{state},{{{attributes},\"slotNumber\":\"0x9\",\"targetGasLimit\":\"0x3938700\"}},{columns}]")));
    bodies.push(call("engine_forkchoiceUpdatedV4", &format!("[{state},null,null]")));
    for version in ["V1", "V2", "V3"] {
        bodies.push(call(&format!("engine_getBlobs{version}"), &format!("[[{hash},{hash}]]")));
    }
    bodies.push(call("engine_getBlobsV4", &format!("[[{hash}],{columns}]")));
    bodies.push(call("engine_getPayloadV6", "[\"0x0102030405060708\"]"));
    bodies.push(call("txpool_status", "[]"));
    bodies.push(call("txpool_contentFrom", &format!("[{address}]")));
    bodies.push(call("engine_exchangeCapabilities", "[[\"engine_newPayloadV4\"]]"));
    bodies.push(call("engine_getClientVersionV1", "[{\"code\":\"RH\",\"name\":\"x\",\"version\":\"1\",\"commit\":\"0x01020304\"}]"));
    bodies.push(call("eth_call", &format!("[{{\"from\":{address},\"to\":{address},\"gas\":\"0x5208\",\"value\":\"0x1\",\"data\":\"0x01\"}},\"latest\"]")));
    bodies.push(call("eth_sendRawTransaction", "[\"0x02c0\"]"));
    bodies.push(call("eth_getBlockByNumber", "[\"0x10\",true]"));
    bodies.push(call("eth_getStorageAt", &format!("[{address},\"0x0\",{{\"blockHash\":{hash},\"requireCanonical\":true}}]")));
    bodies.push(call("eth_getProof", &format!("[{address},[\"0x\",\"0x1\",{hash}],\"latest\"]")));
    bodies.push(call("eth_getLogs", &format!("[{{\"fromBlock\":\"0x1\",\"toBlock\":\"latest\",\"address\":[{address}],\"topics\":[{hash},null,[{hash}]]}}]")));
    bodies.push(call("eth_getLogs", &format!("[{{\"blockHash\":{hash}}}]")));
    bodies.push(call("eth_feeHistory", "[\"0x4\",\"latest\",[10,25.5,99.95]]"));
    bodies.push(call("eth_feeHistory", "[5,\"safe\",null]"));
    bodies.push(call("eth_getBlockTransactionCountByNumber", "[\"finalized\"]"));
    bodies.push(call("eth_getBlockTransactionCountByHash", &format!("[{hash}]")));
    bodies.push(call("eth_getTransactionByBlockNumberAndIndex", "[\"0x10\",\"0x0\"]"));
    bodies.push(call("eth_getTransactionByBlockHashAndIndex", &format!("[{hash},\"0x1\"]")));
    bodies.push(call("eth_getBlockReceipts", &format!("[{hash}]")));
    bodies.push(call("eth_getBlockReceipts", "[\"safe\"]"));
    bodies.push(call("eth_subscribe", "[\"newHeads\"]"));
    bodies.push(call("eth_subscribe", &format!("[\"logs\",{{\"address\":{address},\"topics\":[{hash}]}}]")));
    bodies.push(call("eth_unsubscribe", "[\"0x01\"]"));
    bodies.push(call("eth_newFilter", &format!("[{{\"fromBlock\":\"0x1\",\"toBlock\":\"latest\",\"address\":{address}}}]")));
    bodies.push(call("eth_newBlockFilter", "[]"));
    bodies.push(call("eth_getFilterChanges", "[\"0x01\"]"));
    bodies.push(call("eth_getFilterLogs", "[\"0x01\"]"));
    bodies.push(call("eth_uninstallFilter", "[\"0x01\"]"));
    bodies.push([b"[".to_vec(), call("eth_chainId", "[]"), b",".to_vec(), call("eth_blockNumber", "[]"), b"]".to_vec()].concat());
    bodies.push(b"{\"id\":\"\\u0041\\ud83d\\ude00\",\"method\":\"net_version\",\"jsonrpc\":\"2.0\"}".to_vec());
    bodies.iter().flat_map(|body| [b' ', b'"'].map(|kind| [vec![kind], body.clone()].concat())).collect()
}

pub fn http_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for body in rpc_seeds().into_iter().skip(3) {
        let body = &body[1..];
        let head = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
        seeds.push([vec![40], head.clone().into_bytes(), body.to_vec(), head.into_bytes(), body.to_vec()].concat());
    }
    let mut token = Vec::new();
        let body = call("eth_chainId", "[]");
    let head = [b"POST / HTTP/1.1\r\nAuthorization: Bearer ".to_vec(), token, format!("\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes()].concat();
    seeds.push([vec![41], head, body.clone()].concat());
    seeds.push([vec![40], format!("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n", body.len()).into_bytes(), body, b"\r\n0\r\n\r\n".to_vec()].concat());
    for lines in [http::DEFAULT_LIMITS.max_headers - 1, http::DEFAULT_LIMITS.max_headers] {
        seeds.push([b"\x28GET / HTTP/1.1\r\n".to_vec(), b"A: b\r\n".repeat(lines), b"\r\n".to_vec()].concat());
    }
    seeds.push(b"\x28GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n".to_vec());
    seeds.push(b"\x2aOPTIONS / HTTP/1.1\r\nHost: a\r\nOrigin: https://app.example\r\n\r\n".to_vec());
    seeds.push(b"\x2cOPTIONS / HTTP/1.1\r\nHost: a\r\nOrigin: https://other.example\r\n\r\n".to_vec());
    seeds.push(b"\x28HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec());
    seeds.push(b"\x28GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58".to_vec());
    seeds
}
