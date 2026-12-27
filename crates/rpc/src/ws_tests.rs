use crate::ws;
use crate::{Chunk, Connection, Cors, Desk, Handler, Policy, Reply, Request, Scope, Submitted, SubscriptionKind};

struct Echo {
    calls: usize,
    last_ws: bool,
}

impl Handler for Echo {
    fn handle<'a>(&'a mut self, request: &Request) -> Reply<'a> {
        self.calls += 1;
        match request {
            Request::ChainId => Reply::ChainId(8453),
            Request::BlockNumber => Reply::BlockNumber(42),
            Request::ClientVersion => Reply::ClientVersion(b"sidewinder/ws-test"),
            Request::Subscribe(SubscriptionKind::NewHeads) => Reply::Text(b"0xsub1"),
            Request::Subscribe(SubscriptionKind::Logs(_)) => Reply::Text(b"0xsub2"),
            Request::Subscribe(SubscriptionKind::Unsupported) => Reply::Error { code: -32602, message: b"unsupported subscription" },
            Request::Unsubscribe(_) => Reply::Flag(true),
            Request::NewFilter(_) => Reply::Text(b"0xf1"),
            Request::NewBlockFilter => Reply::Text(b"0xf2"),
            Request::GetFilterChanges(_) => Reply::Json(b"[]"),
            Request::GetFilterLogs(_) => Reply::Json(b"[]"),
            Request::UninstallFilter(_) => Reply::Flag(true),
            _ => Reply::Error { code: jsonrpc::METHOD_NOT_FOUND, message: jsonrpc::message_for(jsonrpc::METHOD_NOT_FOUND) },
        }
    }
}

impl Desk for Echo {
    fn submit(&mut self, _client: u64, scope: Scope, body: &[u8]) -> Submitted {
        let mut out: Vec<u8> = Vec::new();
        crate::handle_body(self, scope, body, &mut out);
        let mut chunks: Vec<Chunk> = Vec::with_capacity(1);
        chunks.push(Chunk::Owned(out));
        Submitted::Now(chunks)
    }

    fn submit_transport(&mut self, client: u64, scope: Scope, websocket: bool, body: &[u8]) -> Submitted {
        self.last_ws = websocket;
        self.submit(client, scope, body)
    }
}

fn drain_all(connection: &mut Connection) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    while !connection.pending().is_empty() {
        let count = connection.pending().len();
        out.extend_from_slice(connection.pending());
        connection.advance(count);
    }
    out
}

fn masked_frame(fin: bool, opcode: u8, payload: &[u8], key: [u8; 4]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(14 + payload.len());
    out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0f));
    if payload.len() < 126 {
        out.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= 65535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&key);
    let mut index: usize = 0;
    while index < payload.len() {
        out.push(payload[index] ^ key[index & 3]);
        index += 1;
    }
    out
}

fn upgrade_request(path: &[u8], host: &[u8], origin: Option<&[u8]>) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"GET ");
    out.extend_from_slice(path);
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host);
    out.extend_from_slice(b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n");
    if let Some(origin) = origin {
        out.extend_from_slice(b"Origin: ");
        out.extend_from_slice(origin);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn parse_server_frame(bytes: &[u8]) -> (u8, Vec<u8>, usize) {
    match ws::parse_frame(bytes, 64 * 1024 * 1024, false) {
        ws::FrameStep::Frame(frame) => {
            assert!(frame.fin);
            assert!(frame.mask.is_none());
            let mut payload: Vec<u8> = Vec::new();
            payload.extend_from_slice(&bytes[frame.payload_start..frame.payload_end]);
            (frame.opcode, payload, frame.total_len)
        }
        other => panic!("unexpected server frame {:?}", other),
    }
}

#[test]
fn upgrade_cors_origin_and_protocol_errors_behave_per_spec() {
    let mut policy = Policy::public(http::DEFAULT_LIMITS);
    let mut desk = Echo { calls: 0, last_ws: false };

    let mut conn = Connection::numbered(1);
    conn.receive_for(&mut desk, &policy, 0, upgrade_request(b"/custom/ws?x=1", b"127.0.0.1:8545", None).as_slice());
    assert!(conn.is_websocket());
    let head = drain_all(&mut conn);
    let parsed = http::parse_response(head.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(parsed.status == 101);
    assert!(parsed.headers.value(head.as_slice(), b"sec-websocket-accept") == Some(b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    let mut foreign = Connection::numbered(2);
    foreign.receive_for(&mut desk, &policy, 0, upgrade_request(b"/", b"127.0.0.1:8545", Some(b"https://evil.example")).as_slice());
    assert!(!foreign.is_websocket());
    let refused = drain_all(&mut foreign);
    assert!(http::parse_response(refused.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap().status == 403);

    let mut same = Connection::numbered(3);
    same.receive_for(&mut desk, &policy, 0, upgrade_request(b"/", b"127.0.0.1:8545", Some(b"http://127.0.0.1:8545")).as_slice());
    assert!(same.is_websocket());

    policy.cors = Cors::from_origin(b"https://app.example").unwrap();
    let mut allowed = Connection::numbered(4);
    allowed.receive_for(&mut desk, &policy, 0, upgrade_request(b"/", b"127.0.0.1:8545", Some(b"https://app.example")).as_slice());
    assert!(allowed.is_websocket());
    let mut denied = Connection::numbered(5);
    denied.receive_for(&mut desk, &policy, 0, upgrade_request(b"/", b"127.0.0.1:8545", Some(b"https://other.example")).as_slice());
    assert!(!denied.is_websocket());

    policy.cors = Cors::Any;
    let mut any = Connection::numbered(6);
    any.receive_for(&mut desk, &policy, 0, upgrade_request(b"/", b"127.0.0.1:8545", Some(b"https://anything.example")).as_slice());
    assert!(any.is_websocket());

    let mut bad_ver = Connection::numbered(7);
    bad_ver.receive_for(
        &mut desk,
        &policy,
        0,
        b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n",
    );
    assert!(!bad_ver.is_websocket());
    let resp = drain_all(&mut bad_ver);
    let parsed = http::parse_response(resp.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(parsed.status == 426 && parsed.headers.value(resp.as_slice(), b"sec-websocket-version") == Some(b"13"));
}

#[test]
fn websocket_connection_handles_fragmentation_ping_binary_batch_and_close() {
    let policy = Policy::public(http::DEFAULT_LIMITS);
    let mut desk = Echo { calls: 0, last_ws: false };
    let mut conn = Connection::numbered(10);
    let mut wire = upgrade_request(b"/ws", b"127.0.0.1:8545", None);
    let batch = b"[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]},{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_blockNumber\",\"params\":[]}]";
    let split = batch.len() / 2;
    wire.extend_from_slice(masked_frame(false, ws::OPCODE_TEXT, &batch[0..split], [1, 2, 3, 4]).as_slice());
    wire.extend_from_slice(masked_frame(true, ws::OPCODE_PING, b"ping-mid", [5, 6, 7, 8]).as_slice());
    wire.extend_from_slice(masked_frame(true, ws::OPCODE_CONTINUATION, &batch[split..], [9, 10, 11, 12]).as_slice());
    wire.extend_from_slice(masked_frame(true, ws::OPCODE_BINARY, b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"web3_clientVersion\",\"params\":[]}", [4, 3, 2, 1]).as_slice());
    wire.extend_from_slice(masked_frame(true, ws::OPCODE_CLOSE, &[0x03, 0xe8], [7, 7, 7, 7]).as_slice());

    for chunk in wire.chunks(3) {
        conn.receive_for(&mut desk, &policy, 0, chunk);
    }
    assert!(desk.last_ws);
    assert!(desk.calls == 3);
    let out = drain_all(&mut conn);
    assert!(conn.finished());
    let http_resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(http_resp.status == 101);
    let mut pos = http_resp.total_len;

    let (op1, p1, n1) = parse_server_frame(&out[pos..]);
    assert!(op1 == ws::OPCODE_PONG && p1.as_slice() == b"ping-mid");
    pos += n1;

    let (op2, p2, n2) = parse_server_frame(&out[pos..]);
    assert!(op2 == ws::OPCODE_TEXT);
    let doc = json::Document::parse(p2.as_slice()).unwrap();
    assert!(doc.root().len() == 2);
    pos += n2;

    let (op3, p3, n3) = parse_server_frame(&out[pos..]);
    assert!(op3 == ws::OPCODE_TEXT);
    let doc3 = json::Document::parse(p3.as_slice()).unwrap();
    assert!(jsonrpc::parse_response(doc3.root()).is_some());
    pos += n3;

    let (op4, p4, n4) = parse_server_frame(&out[pos..]);
    assert!(op4 == ws::OPCODE_CLOSE && p4.as_slice() == &[0x03, 0xe8]);
    assert!(pos + n4 == out.len());
}

#[test]
fn websocket_connection_closes_with_exact_error_codes() {
    let mut limits = http::DEFAULT_LIMITS;
    limits.max_body_bytes = 32;
    let policy = Policy::public(limits);
    let mut desk = Echo { calls: 0, last_ws: false };

    let cases: [(&[u8], u16); 5] = [
        (&[0x81, 0x02, b'{', b'}'], ws::CLOSE_PROTOCOL_ERROR),
        (&[0x80, 0x82, 0, 0, 0, 0, b'{', b'}'], ws::CLOSE_PROTOCOL_ERROR),
        (&[0x81, 0x82, 0, 0, 0, 0, 0xff, 0xfe], ws::CLOSE_INVALID_DATA),
        (&[0x88, 0x81, 0, 0, 0, 0, 0x03], ws::CLOSE_PROTOCOL_ERROR),
        (&[0x88, 0x82, 0, 0, 0, 0, 0x03, 0xed], ws::CLOSE_PROTOCOL_ERROR),
    ];
    let mut index: usize = 0;
    while index < cases.len() {
        let (bad_frame, expected_code) = cases[index];
        let mut conn = Connection::numbered(100 + index as u64);
        conn.receive_for(&mut desk, &policy, 0, upgrade_request(b"/", b"localhost", None).as_slice());
        let _ = drain_all(&mut conn);
        conn.receive_for(&mut desk, &policy, 0, bad_frame);
        let out = drain_all(&mut conn);
        let (op, payload, _) = parse_server_frame(out.as_slice());
        assert!(op == ws::OPCODE_CLOSE && payload == expected_code.to_be_bytes());
        assert!(conn.finished());
        index += 1;
    }

    let mut conn = Connection::numbered(200);
    conn.receive_for(&mut desk, &policy, 0, upgrade_request(b"/", b"localhost", None).as_slice());
    let _ = drain_all(&mut conn);
    conn.receive_for(&mut desk, &policy, 0, masked_frame(false, ws::OPCODE_TEXT, &[b'a'; 20], [1, 2, 3, 4]).as_slice());
    conn.receive_for(&mut desk, &policy, 0, masked_frame(true, ws::OPCODE_CONTINUATION, &[b'b'; 20], [1, 2, 3, 4]).as_slice());
    let out = drain_all(&mut conn);
    let (op, payload, _) = parse_server_frame(out.as_slice());
    assert!(op == ws::OPCODE_CLOSE && payload == ws::CLOSE_MESSAGE_TOO_BIG.to_be_bytes());
    assert!(conn.finished());
}

#[test]
fn subscribe_and_filter_requests_decode_and_reject_invalid_params() {
    let valid_cases: &[&[u8]] = &[
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_subscribe\",\"params\":[\"newHeads\"]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_subscribe\",\"params\":[\"logs\",{}]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_subscribe\",\"params\":[\"logs\",{\"address\":\"0x1111111111111111111111111111111111111111\",\"topics\":[null,\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"]}]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"eth_unsubscribe\",\"params\":[\"0x01\"]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"eth_newFilter\",\"params\":[{\"fromBlock\":\"0x1\",\"toBlock\":\"latest\"}]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"eth_newBlockFilter\",\"params\":[]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_getFilterChanges\",\"params\":[\"0x01\"]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"eth_getFilterLogs\",\"params\":[\"0x01\"]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"eth_uninstallFilter\",\"params\":[\"0x01\"]}",
    ];
    let mut index: usize = 0;
    while index < valid_cases.len() {
        let doc = json::Document::parse(valid_cases[index]).unwrap();
        let call = jsonrpc::parse_call(doc.root()).unwrap();
        assert!(crate::decode_request(Scope::Public, &call).is_ok());
        index += 1;
    }

    let invalid_cases: &[&[u8]] = &[
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_subscribe\",\"params\":[]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_subscribe\",\"params\":[\"newHeads\",{}]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_subscribe\",\"params\":[\"logs\",123]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"eth_unsubscribe\",\"params\":[123]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"eth_newFilter\",\"params\":[{\"blockHash\":\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"eth_newBlockFilter\",\"params\":[1]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_getFilterChanges\",\"params\":[\"\"]}",
    ];
    index = 0;
    while index < invalid_cases.len() {
        let doc = json::Document::parse(invalid_cases[index]).unwrap();
        let call = jsonrpc::parse_call(doc.root()).unwrap();
        assert!(crate::decode_request(Scope::Public, &call).is_err());
        index += 1;
    }
}
