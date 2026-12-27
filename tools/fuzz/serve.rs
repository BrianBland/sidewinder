use fuzz_engine::Digest;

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
            rpc::Request::EthereumForkchoice(update) => {
                self.digest.bytes(&update.state.head_block_hash);
                if let Some(Some(attributes)) = &update.attributes {
                    self.digest.bytes(&engine::ethereum_payload_id(&update.state.head_block_hash, attributes, 3));
                    self.digest.text(attributes);
                }
                rpc::Reply::Quantity(1)
            }
            rpc::Request::GetBlobs { wanted, version } => {
                assert!(wanted.hashes.as_ref().is_none_or(|hashes| hashes.len() <= 128));
                self.digest.text(&(&wanted.hashes, wanted.columns, version));
                rpc::Reply::Null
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
            rpc::Request::Proof { address, keys, tag } => {
                self.digest.bytes(address);
                self.digest.text(&(keys, tag));
                rpc::Reply::Quantity(keys.len() as u64)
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
            rpc::Request::Subscribe(kind) => {
                self.digest.text(kind);
                rpc::Reply::Text(b"0x1")
            }
            rpc::Request::Unsubscribe(id)
            | rpc::Request::GetFilterChanges(id)
            | rpc::Request::GetFilterLogs(id)
            | rpc::Request::UninstallFilter(id) => {
                self.digest.bytes(id);
                rpc::Reply::Flag(true)
            }
            rpc::Request::NewFilter(filter) => {
                self.digest.text(filter);
                rpc::Reply::Text(b"0x2")
            }
            rpc::Request::NewBlockFilter => rpc::Reply::Text(b"0x3"),
            rpc::Request::ExchangeCapabilities { .. } => rpc::Reply::Capabilities,
            _ => rpc::Reply::Error { code: -32000, message: b"no \"such\"\n thing\x01" },
        }
    }
}

pub fn rpc_body(input: &[u8]) -> u64 {
    let Some((kind, body)) = input.split_first() else { return 0 };
    let mut answers = Answers { digest: Digest::new() };
    let mut out = Vec::new();
    let scope = [rpc::Scope::Engine, rpc::Scope::Public, rpc::Scope::EthereumEngine, rpc::Scope::Ethereum][(kind & 3) as usize];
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
    once.receive_for(&mut rpc::Direct { handler: &mut whole }, &policy, 1_700_000_000, data);
    for part in data.chunks(1 + (*kind as usize >> 1)) {
        piecewise.receive_for(&mut rpc::Direct { handler: &mut parts }, &policy, 1_700_000_000, part);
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

fn download(data: &[u8], at_once: usize, most: usize) -> (Result<(), http::Error>, Option<u16>, bool, Vec<u8>) {
    let mut download = http::Download::new(http::Limits { max_body_bytes: most, ..http::DEFAULT_LIMITS });
    let mut body = Vec::new();
    for part in data.chunks(at_once) {
        if let Err(fault) = download.receive(part, &mut body) {
            return (Err(fault), None, false, Vec::new());
        }
    }
    (Ok(()), download.status(), download.is_done(), body)
}

pub fn downloads(input: &[u8]) -> u64 {
    let Some((kind, data)) = input.split_first() else { return 0 };
    let most = if kind & 1 == 0 { 1 << 20 } else { 40 };
    let whole = download(data, usize::MAX, most);
    assert!(whole == download(data, 1 + (*kind as usize >> 1), most) && whole.3.len() <= most.min(data.len()));
    if let Ok(Some(response)) = http::parse_response(data, &http::DEFAULT_LIMITS) {
        if response.status >= 200 && response.body.len() <= most {
            assert!(whole.0.is_ok() && whole.2 && whole.3 == response.body.of(data) && whole.1 == Some(response.status));
        }
    }
    let mut digest = Digest::new();
    digest.word(whole.0.is_ok() as u64 | (whole.2 as u64) << 1 | (whole.1.unwrap_or(0) as u64) << 2);
    digest.bytes(&whole.3);
    digest.finish()
}

pub fn download_seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = [
        b"\x04HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;a=b\r\nWiki\r\n5\r\npedia\r\n0\r\nA: b\r\n\r\n".as_slice(),
        b"\x0bHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nWikipedia",
        b"\x08HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nuntil the end",
        b"\x02HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n",
    ]
    .iter()
    .map(|seed| seed.to_vec())
    .collect();
    seeds.push([b"\x81HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(), b"1\r\nx\r\n".repeat(39), b"0\r\n\r\n".to_vec()].concat());
    seeds
}

fn hear(data: &[u8], at_once: usize) -> (Result<(), tls::Error>, Vec<u8>, Vec<u8>) {
    let mut client = tls::Client::without_identity_check(b"localhost", &[1; 32], &[2; 32], &[3; 32]);
    client.send(b"GET / HTTP/1.1\r\n\r\n");
    let (mut plain, mut outcome) = (Vec::new(), Ok(()));
    for part in data.chunks(at_once) {
        outcome = client.receive(part, &mut plain);
        if outcome.is_err() {
            break;
        }
    }
    (outcome, plain, client.take_output())
}

pub fn tls_server(input: &[u8]) -> u64 {
    let Some((cut, data)) = input.split_first() else { return 0 };
    let whole = hear(data, usize::MAX);
    assert!(whole == hear(data, 1 + *cut as usize));
    let mut digest = Digest::new();
    digest.word(whole.0.is_ok() as u64);
    digest.bytes(&whole.1);
    digest.bytes(&whole.2);
    digest.finish()
}

pub fn tls_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for recorded in [crate::tls_vectors::OPENSSL_CHACHA_WITH_NEW_KEYS.as_slice(), &crate::tls_vectors::OPENSSL_AES_WITH_REQUEST] {
        seeds.push([&[60], recorded].concat());
        seeds.push([&[9], &recorded[..133]].concat());
    }
    seeds
}

pub fn ws_frames(input: &[u8]) -> u64 {
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut digest = Digest::new();
    let max_payload = if kind & 1 == 0 { 1024 } else { 65536 };
    let require_mask = kind & 2 != 0;
    let mut pos: usize = 0;
    while pos < data.len() {
        match rpc::ws::parse_frame(&data[pos..], max_payload, require_mask) {
            rpc::ws::FrameStep::NeedMore => {
                digest.word(1);
                break;
            }
            rpc::ws::FrameStep::Error(code) => {
                digest.word(2);
                digest.word(code as u64);
                break;
            }
            rpc::ws::FrameStep::Frame(frame) => {
                assert!(frame.payload_start <= frame.payload_end);
                assert!(frame.payload_end == frame.total_len);
                assert!(pos + frame.total_len <= data.len());
                if frame.total_len > 0 {
                    assert!(matches!(
                        rpc::ws::parse_frame(&data[pos..pos + frame.total_len - 1], max_payload, require_mask),
                        rpc::ws::FrameStep::NeedMore
                    ));
                }
                let mut payload = Vec::new();
                rpc::ws::unmask_into(&data[pos + frame.payload_start..pos + frame.payload_end], frame.mask, &mut payload);
                digest.word(frame.fin as u64);
                digest.word(frame.opcode as u64);
                digest.word(rpc::ws::is_valid_utf8(&payload) as u64);
                if frame.opcode == rpc::ws::OPCODE_CLOSE && payload.len() >= 2 {
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    digest.word(rpc::ws::is_valid_close_code(code) as u64);
                }
                let mut reencoded = Vec::new();
                rpc::ws::write_frame_head(&mut reencoded, frame.fin, frame.opcode, payload.len());
                reencoded.extend_from_slice(&payload);
                match rpc::ws::parse_frame(&reencoded, max_payload.max(payload.len()), false) {
                    rpc::ws::FrameStep::Frame(again) => {
                        assert_eq!(again.fin, frame.fin);
                        assert_eq!(again.opcode, frame.opcode);
                        assert_eq!(&reencoded[again.payload_start..again.payload_end], payload.as_slice());
                    }
                    other => panic!("reencoded frame failed: {:?}", other),
                }
                digest.bytes(&payload);
                pos += frame.total_len;
            }
        }
    }
    let upgrade = b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    let mut policy = rpc::Policy::public(http::Limits { max_body_bytes: max_payload, ..rpc::PUBLIC_LIMITS });
    if kind & 4 != 0 {
        policy.max_response_bytes = 256;
    }
    let mut whole = Answers { digest: Digest::new() };
    let mut parts = Answers { digest: Digest::new() };
    let mut once = rpc::Connection::new();
    let mut piecewise = rpc::Connection::new();
    once.receive_for(&mut rpc::Direct { handler: &mut whole }, &policy, 1_700_000_000, upgrade);
    once.receive_for(&mut rpc::Direct { handler: &mut whole }, &policy, 1_700_000_000, data);
    piecewise.receive_for(&mut rpc::Direct { handler: &mut parts }, &policy, 1_700_000_000, upgrade);
    for chunk in data.chunks(1 + ((*kind as usize) >> 3)) {
        piecewise.receive_for(&mut rpc::Direct { handler: &mut parts }, &policy, 1_700_000_000, chunk);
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
    seeds.push(b"\x28GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58".to_vec());
    seeds
}
