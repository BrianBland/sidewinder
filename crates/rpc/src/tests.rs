use crate::vectors::{BLOCK_NUMBER, CHAIN_ID, CLIENT_NAME, EXCHANGES, NOW, SECRET};
use crate::{Connection, Handler, Policy, Reply, Request, Scope};
use engine::{ClientVersion, Envelope, PayloadStatus, Status};
use payload::{Payload, Version};

struct Node {
    stored: Vec<u8>,
    stored_version: Version,
    stored_root: [u8; 32],
    stored_id: Option<[u8; 8]>,
    calls: usize,
}

impl Node {
    fn new() -> Node {
        Node { stored: Vec::new(), stored_version: Version::V3, stored_root: [0u8; 32], stored_id: None, calls: 0 }
    }
}

fn failure(code: i32) -> Reply<'static> {
    Reply::Error { code, message: engine::message_for(code) }
}

impl Handler for Node {
    fn handle<'a>(&'a mut self, request: &Request) -> Reply<'a> {
        self.calls += 1;
        match request {
            Request::ClientVersion => Reply::ClientVersion(CLIENT_NAME),
            Request::ChainId => Reply::ChainId(CHAIN_ID),
            Request::BlockNumber => Reply::BlockNumber(BLOCK_NUMBER),
            Request::ExchangeCapabilities { offered: _ } => Reply::Capabilities,
            Request::GetClientVersion(_) => Reply::ClientVersions(ClientVersion {
                code: b"SW",
                name: b"sidewinder",
                version: b"0.0.0",
                commit: [0xde, 0xad, 0xbe, 0xef],
            }),
            Request::ForkchoiceUpdated(update) => {
                let head = update.state.head_block_hash;
                let payload_id = match &update.attributes {
                    Some(attributes) => Some(engine::payload_id(&head, attributes, 3)),
                    None => None,
                };
                Reply::ForkchoiceUpdated {
                    status: PayloadStatus { status: Status::Valid, latest_valid_hash: Some(head), validation_error: None },
                    payload_id,
                }
            }
            Request::NewPayload(new_payload) => {
                if new_payload.check_block_hash().is_err() {
                    return Reply::PayloadStatus(PayloadStatus {
                        status: Status::Invalid,
                        latest_valid_hash: None,
                        validation_error: Some(b"block hash mismatch"),
                    });
                }
                let block_hash = new_payload.payload().unwrap().block_hash();
                let mut id = [0u8; 8];
                let mut index: usize = 0;
                while index < 8 {
                    id[index] = block_hash[index];
                    index += 1;
                }
                self.stored.clear();
                self.stored.extend_from_slice(new_payload.ssz.as_slice());
                self.stored_version = new_payload.version;
                self.stored_root = new_payload.parent_beacon_block_root;
                self.stored_id = Some(id);
                Reply::PayloadStatus(PayloadStatus {
                    status: Status::Valid,
                    latest_valid_hash: Some(block_hash),
                    validation_error: None,
                })
            }
            Request::Call { request, tag: _ } => {
                if request.input.is_empty() {
                    Reply::Reverted(b"\x08\xc3\x79\xa0")
                } else {
                    Reply::Data(b"\x01\x02")
                }
            }
            Request::EstimateGas { request, tag: _ } => Reply::Quantity(request.gas.unwrap_or(21000)),
            Request::SendRawTransaction(raw) => {
                let mut hash = [0u8; 32];
                let mut index: usize = 0;
                while index < 32 {
                    hash[index] = raw[index % raw.len()] ^ (raw.len() as u8);
                    index += 1;
                }
                Reply::TransactionHash(hash)
            }
            Request::Syncing => Reply::Flag(false),
            Request::GasPrice => Reply::Word([0x11u8; 32]),
            Request::NetVersion => Reply::Text(b"8453"),
            Request::BlockByNumber { tag: _, full: _ } => Reply::Json(b"{\"number\":\"0x1\"}"),
            Request::BlockByHash { hash: _, full: _ } => Reply::Null,
            Request::Balance { address: _, tag: _ } => Reply::Word([0u8; 32]),
            Request::TransactionCount { address: _, tag: _ } => Reply::Word([0u8; 32]),
            Request::Code { address: _, tag: _ } => Reply::Data(b"\x60\x00"),
            Request::StorageAt { address: _, slot: _, tag: _ } => Reply::Word([0u8; 32]),
            Request::Proof { address: _, keys: _, tag: _ } => Reply::Null,
            Request::TransactionReceipt(_) => Reply::Null,
            Request::TransactionByHash(_) => Reply::Null,
            Request::GetLogs(_) => Reply::Json(b"[]"),
            Request::FeeHistory(_) => Reply::Json(b"{\"oldestBlock\":\"0x0\",\"baseFeePerGas\":[],\"gasUsedRatio\":[]}"),
            Request::BlockTransactionCountByNumber(_) => Reply::Quantity(0),
            Request::BlockTransactionCountByHash(_) => Reply::Null,
            Request::TransactionByBlockNumberAndIndex { tag: _, index: _ } => Reply::Null,
            Request::TransactionByBlockHashAndIndex { hash: _, index: _ } => Reply::Null,
            Request::BlockReceipts(_) => Reply::Json(b"[]"),
            Request::MaxPriorityFeePerGas => Reply::Word([0u8; 32]),
            Request::Subscribe(_) => Reply::Text(b"0x1"),
            Request::Unsubscribe(_) => Reply::Flag(true),
            Request::NewFilter(_) => Reply::Text(b"0x2"),
            Request::NewBlockFilter => Reply::Text(b"0x3"),
            Request::GetFilterChanges(_) => Reply::Json(b"[]"),
            Request::GetFilterLogs(_) => Reply::Json(b"[]"),
            Request::UninstallFilter(_) => Reply::Flag(true),
            Request::GetPayload { version, id } => {
                if self.stored_id != Some(*id) {
                    return failure(engine::UNKNOWN_PAYLOAD);
                }
                if version.payload_version() != self.stored_version {
                    return failure(engine::UNSUPPORTED_FORK);
                }
                Reply::Payload(Envelope {
                    version: *version,
                    payload: Payload::decode(self.stored_version, self.stored.as_slice()).unwrap(),
                    block_value: [0u8; 32],
                    should_override_builder: false,
                    parent_beacon_block_root: self.stored_root,
                    execution_requests: &[],
                })
            }
            _ => Reply::Null,
        }
    }
}

fn policy(scope: u8) -> Policy {
    if scope == 1 {
        return Policy::engine(Some(SECRET), http::DEFAULT_LIMITS);
    }
    Policy::public(http::DEFAULT_LIMITS)
}

fn drain(connection: &mut Connection, out: &mut Vec<u8>) {
    let pending = connection.pending().len();
    out.extend_from_slice(connection.pending());
    connection.advance(pending);
}

#[test]
fn exchanges_match_python_built_expectations() {
    let mut node = Node::new();
    let mut index: usize = 0;
    while index < EXCHANGES.len() {
        let (scope, wire, status, body, closes) = EXCHANGES[index];
        let mut connection = Connection::new();
        connection.receive_for(&mut crate::Direct { handler: &mut node }, &policy(scope), NOW, wire);
        let mut out: Vec<u8> = Vec::new();
        drain(&mut connection, &mut out);
        let response = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
        assert!(response.total_len == out.len());
        assert!(response.status == status);
        assert!(response.body.of(out.as_slice()) == body);
        assert!(response.keep_alive == !closes);
        assert!(connection.finished() == closes);
        assert!(connection.buffered() == 0 || closes);
        if status == 200 {
            assert!(response.headers.value(out.as_slice(), b"content-type") == Some(b"application/json".as_slice()));
        }
        index += 1;
    }
    assert!(node.calls > 0);
}

fn replay(scope: u8, chunk: usize) -> (Vec<u8>, Vec<u8>) {
    let mut separate_node = Node::new();
    let mut expected: Vec<u8> = Vec::new();
    let mut stream: Vec<u8> = Vec::new();
    let mut index: usize = 0;
    while index < EXCHANGES.len() {
        let (row_scope, wire, _, _, closes) = EXCHANGES[index];
        if row_scope == scope && !closes {
            let mut connection = Connection::new();
            connection.receive_for(&mut crate::Direct { handler: &mut separate_node }, &policy(scope), NOW, wire);
            drain(&mut connection, &mut expected);
            stream.extend_from_slice(wire);
        }
        index += 1;
    }
    let mut pipelined_node = Node::new();
    let mut connection = Connection::new();
    let mut seen: Vec<u8> = Vec::new();
    let mut position: usize = 0;
    while position < stream.len() {
        let mut end = position + chunk;
        if end > stream.len() {
            end = stream.len();
        }
        connection.receive_for(&mut crate::Direct { handler: &mut pipelined_node }, &policy(scope), NOW, &stream[position..end]);
        let pending = connection.pending().len();
        if pending > 0 {
            let part = if pending > 3 { pending / 3 } else { pending };
            seen.extend_from_slice(&connection.pending()[0..part]);
            connection.advance(part);
        }
        position = end;
    }
    drain(&mut connection, &mut seen);
    assert!(connection.buffered() == 0);
    assert!(!connection.finished());
    (expected, seen)
}

#[test]
fn pipelined_and_fragmented_delivery_gives_the_same_bytes() {
    let chunks: [usize; 4] = [1, 7, 997, 1 << 20];
    let mut choice: usize = 0;
    while choice < chunks.len() {
        let (expected, seen) = replay(1, chunks[choice]);
        assert!(expected.len() > 0 && expected == seen);
        choice += 1;
    }
    let (expected, seen) = replay(0, 13);
    assert!(expected.len() > 0 && expected == seen);
}

#[test]
fn nothing_is_processed_after_a_close() {
    let mut node = Node::new();
    let mut closing: Vec<u8> = Vec::new();
    let mut following: Vec<u8> = Vec::new();
    let mut index: usize = 0;
    while index < EXCHANGES.len() {
        let (scope, wire, status, _, closes) = EXCHANGES[index];
        if scope == 1 && closes && status == 200 {
            closing.extend_from_slice(wire);
        }
        if scope == 1 && !closes && status == 200 && following.len() == 0 {
            following.extend_from_slice(wire);
        }
        index += 1;
    }
    assert!(closing.len() > 0 && following.len() > 0);
    let mut connection = Connection::new();
    let mut stream: Vec<u8> = Vec::new();
    stream.extend_from_slice(closing.as_slice());
    stream.extend_from_slice(following.as_slice());
    connection.receive_for(&mut crate::Direct { handler: &mut node }, &policy(1), NOW, stream.as_slice());
    assert!(node.calls == 1);
    connection.receive_for(&mut crate::Direct { handler: &mut node }, &policy(1), NOW, following.as_slice());
    assert!(node.calls == 1);
    let mut out: Vec<u8> = Vec::new();
    drain(&mut connection, &mut out);
    let response = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(response.total_len == out.len());
    assert!(connection.finished());
}

#[test]
fn engine_scope_without_secret_needs_no_token_and_time_gates_tokens() {
    let mut node = Node::new();
    let (_, wire, _, body, _) = EXCHANGES[0];
    let open = Policy::engine(None, http::DEFAULT_LIMITS);
    let mut connection = Connection::new();
    connection.receive_for(&mut crate::Direct { handler: &mut node }, &open, 0, wire);
    let response = http::parse_response(connection.pending(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(response.status == 200 && response.body.of(connection.pending()) == body);
    let mut late = Connection::new();
    late.receive_for(&mut crate::Direct { handler: &mut node }, &policy(1), NOW + 3600, wire);
    let denied = http::parse_response(late.pending(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(denied.status == 401);
    assert!(node.calls == 1);
}

#[test]
fn oversized_bodies_are_refused_before_buffering() {
    let mut node = Node::new();
    let limits = http::Limits { max_head_bytes: 1024, max_headers: 16, max_body_bytes: 64 };
    let small = Policy::public(limits);
    let mut connection = Connection::new();
    connection.receive_for(&mut crate::Direct { handler: &mut node }, &small, NOW, b"POST / HTTP/1.1\r\nContent-Length: 65\r\n\r\n");
    let response = http::parse_response(connection.pending(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(response.status == 413);
    assert!(!response.keep_alive);
    assert!(node.calls == 0);
}

fn public_call(node: &mut Node, body: &[u8]) -> Vec<u8> {
    let mut wire: Vec<u8> = Vec::new();
    let headers: [(&[u8], &[u8]); 1] = [(b"Content-Type", b"application/json")];
    http::write_request(&mut wire, b"POST", b"/", b"127.0.0.1", &headers, body);
    let mut connection = Connection::new();
    connection.receive_for(&mut crate::Direct { handler: node }, &policy(0), NOW, wire.as_slice());
    let response = http::parse_response(connection.pending(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(response.status == 200);
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(response.body.of(connection.pending()));
    out
}

#[test]
fn send_raw_transaction_decodes_hex_and_returns_the_hash() {
    let mut node = Node::new();
    let accepted = public_call(&mut node, b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_sendRawTransaction\",\"params\":[\"0x02f8a1\"]}");
    let mut expected: Vec<u8> = Vec::new();
    expected.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x");
    let digits: [&[u8]; 3] = [b"01", b"fb", b"a2"];
    let mut index: usize = 0;
    while index < 32 {
        expected.extend_from_slice(digits[index % 3]);
        index += 1;
    }
    expected.extend_from_slice(b"\"}");
    assert!(accepted == expected);
    assert!(node.calls == 1);
    let refused: [&[u8]; 5] = [
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[\"0x02g8\"]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[\"02f8\"]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[\"0x\"]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[]}",
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[\"0x02\",\"0x03\"]}",
    ];
    let mut case: usize = 0;
    while case < refused.len() {
        let body = public_call(&mut node, refused[case]);
        let text = core::str::from_utf8(body.as_slice()).unwrap();
        assert!(text.contains("-32602"));
        case += 1;
    }
    assert!(node.calls == 1);
}

#[test]
fn call_results_render_as_data_and_reverts_carry_their_output() {
    let mut node = Node::new();
    let data_call = b"{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"eth_call\",\"params\":[{\"to\":\"0x279bda655b17bfc4b36f62cd52eefa9381d204db\",\"data\":\"0xee2bb32b\"},\"latest\"]}";
    assert!(public_call(&mut node, data_call).as_slice() == b"{\"jsonrpc\":\"2.0\",\"id\":8,\"result\":\"0x0102\"}");
    let reverting = b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"eth_call\",\"params\":[{\"to\":\"0x279bda655b17bfc4b36f62cd52eefa9381d204db\"}]}";
    assert!(public_call(&mut node, reverting).as_slice() == b"{\"jsonrpc\":\"2.0\",\"id\":9,\"error\":{\"code\":3,\"message\":\"execution reverted\",\"data\":\"0x08c379a0\"}}");
    let estimate = b"{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"eth_estimateGas\",\"params\":[{\"gas\":\"0x10\"}]}";
    assert!(public_call(&mut node, estimate).as_slice() == b"{\"jsonrpc\":\"2.0\",\"id\":10,\"result\":\"0x10\"}");
    assert!(node.calls == 3);
}

struct Bulky {
    served: usize,
    size: usize,
}

impl crate::Desk for Bulky {
    fn submit(&mut self, _client: u64, _scope: Scope, _body: &[u8]) -> crate::Submitted {
        let filler = self.served as u8;
        self.served += 1;
        crate::Submitted::Now(vec![crate::Chunk::Owned(vec![filler; self.size])])
    }
}

#[test]
fn replies_wait_while_the_client_does_not_read_and_then_all_arrive_in_order() {
    let mut request: Vec<u8> = Vec::new();
    http::write_request(&mut request, b"POST", b"/", b"127.0.0.1", &[], b"{}");
    let total: usize = 41;
    let mut stream: Vec<u8> = Vec::new();
    for _ in 0..total {
        stream.extend_from_slice(request.as_slice());
    }
    let mut desk = Bulky { served: 0, size: crate::UNSENT_LIMIT / 4 };
    let mut connection = Connection::new();
    connection.receive_for(&mut desk, &policy(0), NOW, stream.as_slice());
    assert!(desk.served == 4 && !connection.reads());
    assert!(!connection.resume(&mut desk, &policy(0), NOW) && desk.served == 4);
    let limits = http::Limits { max_head_bytes: 16 * 1024, max_headers: 16, max_body_bytes: desk.size };
    let mut received: usize = 0;
    loop {
        let mut out: Vec<u8> = Vec::new();
        while !connection.pending().is_empty() {
            drain(&mut connection, &mut out);
        }
        let mut position: usize = 0;
        while position < out.len() {
            let response = http::parse_response(&out[position..], &limits).unwrap().unwrap();
            let body = response.body.of(&out[position..]);
            assert!(body.len() == desk.size && body[0] == received as u8 && body[desk.size - 1] == received as u8);
            position += response.total_len;
            received += 1;
        }
        if !connection.resume(&mut desk, &policy(0), NOW) {
            break;
        }
    }
    assert!(received == total && desk.served == total && connection.reads() && connection.buffered() == 0);
}

#[test]
fn a_slow_reader_never_makes_the_connection_keep_what_was_already_sent() {
    let mut request: Vec<u8> = Vec::new();
    http::write_request(&mut request, b"POST", b"/", b"127.0.0.1", &[], b"{}");
    let mut desk = Bulky { served: 0, size: 100 };
    let mut connection = Connection::new();
    let mut sent: usize = 0;
    for _ in 0..200 {
        connection.receive_for(&mut desk, &policy(0), NOW, request.as_slice());
    }
    let behind = connection.retained();
    for _ in 0..20_000 {
        connection.receive_for(&mut desk, &policy(0), NOW, request.as_slice());
        let mut left = behind / 200;
        while left > 0 {
            let count = left.min(connection.pending().len());
            connection.advance(count);
            sent += count;
            left -= count;
        }
    }
    assert!(sent > 2_000_000 && connection.retained() < behind + 128 * 1024);
}

#[test]
fn cors_is_off_by_default_and_handles_preflight_when_configured() {
    let mut node = Node::new();
    let options = b"OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://app.example\r\n\r\n";
    let mut out = Vec::new();
    let off = Policy::public(crate::PUBLIC_LIMITS);
    assert!(matches!(crate::handle_http(&mut node, &off, NOW, options, &mut out), crate::Step::Replied { .. }));
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 405);
    assert!(resp.headers.value(out.as_slice(), b"access-control-allow-origin").is_none());

    let mut post_req = Vec::new();
    let headers: [(&[u8], &[u8]); 2] = [(b"Content-Type", b"application/json"), (b"Origin", b"https://app.example")];
    http::write_request(&mut post_req, b"POST", b"/", b"127.0.0.1", &headers, b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}");
    out.clear();
    let _ = crate::handle_http(&mut node, &off, NOW, post_req.as_slice(), &mut out);
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 200);
    assert!(resp.headers.value(out.as_slice(), b"access-control-allow-origin").is_none());

    let mut exact = Policy::public(crate::PUBLIC_LIMITS);
    exact.cors = crate::Cors::from_origin(b"https://app.example").unwrap();
    out.clear();
    let _ = crate::handle_http(&mut node, &exact, NOW, options, &mut out);
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 200);
    assert!(resp.headers.value(out.as_slice(), b"access-control-allow-origin") == Some(b"https://app.example".as_slice()));
    assert!(resp.headers.value(out.as_slice(), b"vary") == Some(b"Origin".as_slice()));

    let bad_options = b"OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\n\r\n";
    out.clear();
    let _ = crate::handle_http(&mut node, &exact, NOW, bad_options, &mut out);
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 403);
    assert!(resp.headers.value(out.as_slice(), b"access-control-allow-origin").is_none());

    out.clear();
    let _ = crate::handle_http(&mut node, &exact, NOW, post_req.as_slice(), &mut out);
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 200);
    assert!(resp.headers.value(out.as_slice(), b"access-control-allow-origin") == Some(b"https://app.example".as_slice()));
}

#[test]
fn response_size_and_batch_limits_are_enforced() {
    let mut node = Node::new();
    let mut capped = Policy::public(crate::PUBLIC_LIMITS);
    capped.max_response_bytes = 20;
    let mut req = Vec::new();
    http::write_request(&mut req, b"POST", b"/", b"127.0.0.1", &[], b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"web3_clientVersion\",\"params\":[]}");
    let mut out = Vec::new();
    let _ = crate::handle_http(&mut node, &capped, NOW, req.as_slice(), &mut out);
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 200);
    let body = resp.body.of(out.as_slice());
    let doc = json::Document::parse(body).unwrap();
    assert!(doc.root().get(b"error").unwrap().get(b"code").unwrap().as_number_raw() == Some(b"-32005".as_slice()));

    let mut batch = Vec::new();
    batch.push(b'[');
    let mut i: usize = 0;
    while i < 5 {
        if i > 0 {
            batch.push(b',');
        }
        batch.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}");
        i += 1;
    }
    batch.push(b']');
    let ok = crate::decode_body_with_limit(Scope::Public, batch.as_slice(), 5);
    assert!(ok.batch && ok.calls.len() == 5);
    let too_many = crate::decode_body_with_limit(Scope::Public, batch.as_slice(), 4);
    assert!(!too_many.batch && too_many.calls.len() == 1);
}
