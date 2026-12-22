use fuzz_engine::Digest;

pub const WORDS: &[&[u8]] = &[
    b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"",
    b"\",\"params\":[",
    b"\"engine_newPayloadV4\"",
    b"\"engine_newPayloadV3\"",
    b"\"engine_forkchoiceUpdatedV3\"",
    b"\"engine_getPayloadV4\"",
    b"\"engine_exchangeCapabilities\"",
    b"\"engine_getClientVersionV1\"",
    b"\"eth_call\"",
    b"\"eth_estimateGas\"",
    b"\"eth_sendRawTransaction\"",
    b"\"eth_getBlockByNumber\"",
    b"\"eth_getBlockByHash\"",
    b"\"eth_getStorageAt\"",
    b"\"eth_getTransactionReceipt\"",
    b"\"eth_getLogs\"",
    b"\"eth_feeHistory\"",
    b"\"eth_getBlockTransactionCountByNumber\"",
    b"\"eth_getBlockTransactionCountByHash\"",
    b"\"eth_getTransactionByBlockNumberAndIndex\"",
    b"\"eth_getTransactionByBlockHashAndIndex\"",
    b"\"eth_getBlockReceipts\"",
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
            let mut writer = json::Writer::new();
            engine::write_execution_payload(&mut writer, &payload);
            let text = json::Document::parse(writer.as_slice()).unwrap();
            let mut again = Vec::new();
            engine::decode_execution_payload(text.root(), payload.version(), &mut again).unwrap();
            assert_eq!(again, payload.raw());
        }
    }
}

impl rpc::Handler for Answers {
    fn handle<'a>(&'a mut self, request: &rpc::Request) -> rpc::Reply<'a> {
        match request {
            rpc::Request::NewPayload(request) => {
                self.payload(request);
                rpc::Reply::Flag(true)
            }
            rpc::Request::ForkchoiceUpdated(request) => {
                self.digest.bytes(&request.state.head_block_hash);
                if let Some(attributes) = &request.attributes {
                    self.digest.bytes(&engine::payload_id(&request.state.head_block_hash, attributes, 3));
                }
                rpc::Reply::Quantity(1)
            }
            rpc::Request::SendRawTransaction(raw) => {
                self.digest.bytes(raw);
                rpc::Reply::Word(types::tx_hash(raw))
            }
            rpc::Request::Call { request, tag } | rpc::Request::EstimateGas { request, tag } => {
                self.digest.text(request);
                self.digest.text(tag);
                rpc::Reply::Data(b"\x01\x02")
            }
            rpc::Request::GetClientVersion(version) => {
                self.digest.bytes(version.name);
                rpc::Reply::ClientVersion(b"fuzz")
            }
            rpc::Request::StorageAt { address, slot, tag } => {
                self.digest.bytes(address);
                self.digest.bytes(slot);
                self.digest.text(tag);
                rpc::Reply::Word(*slot)
            }
            rpc::Request::BlockByNumber { tag, full } => {
                self.digest.text(&(tag, full));
                rpc::Reply::Null
            }
            rpc::Request::GetLogs(filter) => {
                self.digest.text(filter);
                let mut bloom = [0u8; 256];
                if let Some(addr) = filter.addresses.first() {
                    types::bloom_add(&mut bloom, addr.as_slice());
                }
                self.digest.word(rpc::BloomProbe::new(filter).may_match(&bloom) as u64);
                rpc::Reply::Json(b"[]")
            }
            rpc::Request::FeeHistory(req) => {
                self.digest.text(req);
                rpc::Reply::Json(b"{\"oldestBlock\":\"0x0\",\"baseFeePerGas\":[],\"gasUsedRatio\":[]}")
            }
            rpc::Request::BlockTransactionCountByNumber(tag) => {
                self.digest.text(tag);
                rpc::Reply::Quantity(0)
            }
            rpc::Request::BlockTransactionCountByHash(hash) => {
                self.digest.bytes(hash);
                rpc::Reply::Null
            }
            rpc::Request::TransactionByBlockNumberAndIndex { tag, index } => {
                self.digest.text(&(tag, index));
                rpc::Reply::Null
            }
            rpc::Request::TransactionByBlockHashAndIndex { hash, index } => {
                self.digest.bytes(hash);
                self.digest.word(*index);
                rpc::Reply::Null
            }
            rpc::Request::BlockReceipts(block_ref) => {
                self.digest.text(block_ref);
                rpc::Reply::Json(b"[]")
            }
            rpc::Request::ExchangeCapabilities { .. } => rpc::Reply::Capabilities,
            _ => rpc::Reply::Error { code: -32000, message: b"no \"such\"\n thing\x01" },
        }
    }
}

pub fn rpc_body(input: &[u8]) -> u64 {
    let Some((kind, body)) = input.split_first() else { return 0 };
    let mut answers = Answers { digest: Digest::new() };
    let mut out = Vec::new();
    let scope = if kind & 1 == 0 { rpc::Scope::Engine } else { rpc::Scope::Public };
    rpc::handle_body(&mut answers, scope, body, &mut out);
    if !out.is_empty() {
        assert!(json::Document::parse(&out).is_ok());
    }
    let mut digest = answers.digest;
    digest.bytes(&out);
    digest.finish()
}

pub fn http_connection(input: &[u8]) -> u64 {
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut policy = if kind & 1 == 0 {
        rpc::Policy::engine(None, http::DEFAULT_LIMITS)
    } else {
        rpc::Policy::engine(Some([7; 32]), rpc::PUBLIC_LIMITS)
    };
    if kind & 2 != 0 {
        policy.cors = rpc::Cors::from_origin(b"https://app.example").unwrap();
    } else if kind & 4 != 0 {
        policy.cors = rpc::Cors::Any;
    }
    if kind & 8 != 0 {
        policy.max_response_bytes = 256;
    }
    let mut whole = Answers { digest: Digest::new() };
    let mut parts = Answers { digest: Digest::new() };
    let mut once = rpc::Connection::new();
    let mut piecewise = rpc::Connection::new();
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

pub fn jwt_token(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    digest.text(&jwt::parse_secret(input));
    if let Some(token) = jwt::bearer_token(input) {
        digest.word(jwt::validate(&[7; 32], token, 1_700_000_000).is_ok() as u64);
    }
    digest.word(jwt::validate(&[7; 32], input, 1_700_000_000).is_ok() as u64);
    digest.finish()
}

pub fn jwt_seeds() -> Vec<Vec<u8>> {
    let mut token = Vec::new();
    jwt::mint(&[7; 32], 1_700_000_000, &mut token);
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
        let mut writer = json::Writer::new();
        engine::write_execution_payload(&mut writer, &envelope.payload);
        let block = String::from_utf8(writer.as_slice().to_vec()).unwrap();
        bodies.push(call(version, &if kind == 2 { format!("[{block},[],{hash}]") } else { format!("[{block},[],{hash},[]]") }));
    }
    bodies.push(call(
        "engine_forkchoiceUpdatedV3",
        &format!("[{{\"headBlockHash\":{hash},\"safeBlockHash\":{hash},\"finalizedBlockHash\":{hash}}},{{\"timestamp\":\"0x5\",\"prevRandao\":{hash},\"suggestedFeeRecipient\":{address},\"withdrawals\":[],\"parentBeaconBlockRoot\":{hash},\"transactions\":[\"0x7e01\"],\"noTxPool\":true,\"gasLimit\":\"0x1c9c380\",\"eip1559Params\":\"0x0000000000000000\",\"minBaseFee\":\"0x1\"}}]"),
    ));
    bodies.push(call("engine_getPayloadV4", "[\"0x0102030405060708\"]"));
    bodies.push(call("engine_exchangeCapabilities", "[[\"engine_newPayloadV4\"]]"));
    bodies.push(call("engine_getClientVersionV1", "[{\"code\":\"RH\",\"name\":\"x\",\"version\":\"1\",\"commit\":\"0x01020304\"}]"));
    bodies.push(call("eth_call", &format!("[{{\"from\":{address},\"to\":{address},\"gas\":\"0x5208\",\"value\":\"0x1\",\"data\":\"0x01\"}},\"latest\"]")));
    bodies.push(call("eth_sendRawTransaction", "[\"0x02c0\"]"));
    bodies.push(call("eth_getBlockByNumber", "[\"0x10\",true]"));
    bodies.push(call("eth_getStorageAt", &format!("[{address},\"0x0\",{{\"blockHash\":{hash},\"requireCanonical\":true}}]")));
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
    bodies.push([b"[".to_vec(), call("eth_chainId", "[]"), b",".to_vec(), call("eth_blockNumber", "[]"), b"]".to_vec()].concat());
    bodies.push(b"{\"id\":\"\\u0041\\ud83d\\ude00\",\"method\":\"net_version\",\"jsonrpc\":\"2.0\"}".to_vec());
    bodies.iter().map(|body| [vec![b' '], body.clone()].concat()).collect()
}

pub fn http_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for body in rpc_seeds().into_iter().skip(3) {
        let body = &body[1..];
        let head = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
        seeds.push([vec![40], head.clone().into_bytes(), body.to_vec(), head.into_bytes(), body.to_vec()].concat());
    }
    let mut token = Vec::new();
    jwt::mint(&[7; 32], 1_700_000_000, &mut token);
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
    seeds
}
