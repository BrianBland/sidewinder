use super::vectors::{BLOCK_NUMBER, CHAIN_ID, EXCHANGES, NOW, SECRET};
use crate::engine::{payload_id, write_base_envelope, PayloadStatus, Status, Version};
use http::{Connection, Cors, Desk, Policy, Scope, Service, Submitted, Transport, DEFAULT_MAX_RESPONSE_BYTES};
use crate::{decode_body, Answer, Refusal, Request};

struct Node {
    stored: Option<([u8; 32], crate::engine::NewPayloadRequest)>,
    calls: usize,
}

impl Node {
    fn new() -> Node {
        Node { stored: None, calls: 0 }
    }

    fn handle(&mut self, request: Request) -> Answer {
        self.calls += 1;
        let valid = |hash: [u8; 32]| PayloadStatus { status: Status::Valid, latest_valid_hash: Some(hash), validation_error: None };
        match request {
            Request::ChainId => Answer::Quantity(CHAIN_ID),
            Request::BlockNumber => Answer::Quantity(BLOCK_NUMBER),
            Request::ForkchoiceUpdated(update) => {
                let head = update.state.head_block_hash;
                Answer::Forkchoice(valid(head), update.attributes.map(|attributes| payload_id(&head, &attributes, 3)))
            }
            Request::NewPayload(told) => {
                if told.check_block_hash().is_err() {
                    let status = PayloadStatus { status: Status::Invalid, latest_valid_hash: None, validation_error: Some("block hash mismatch".to_string()) };
                    return Answer::Payload(status);
                }
                let hash = told.payload().unwrap().block_hash();
                self.stored = Some((hash, told));
                Answer::Payload(valid(hash))
            }
            Request::GetPayload { version, id } => match &self.stored {
                Some((hash, told)) if hash[..8] == id => {
                    if version.payload_version() != told.version {
                        return Answer::Refused(Refusal::of(crate::UNSUPPORTED_FORK));
                    }
                    let mut writer = json::Writer::new();
                    write_base_envelope(&mut writer, version, told.ssz.as_slice(), [0; 32], told.parent_beacon_block_root).unwrap();
                    Answer::Json(writer.into_bytes())
                }
                _ => Answer::Refused(Refusal::of(crate::UNKNOWN_PAYLOAD)),
            },
            Request::Call { request, .. } if request.input.is_empty() => Answer::Reverted(b"\x08\xc3\x79\xa0".to_vec()),
            Request::Call { .. } => Answer::Data(b"\x01\x02".to_vec()),
            Request::EstimateGas { request, .. } => Answer::Quantity(request.gas.unwrap_or(21000)),
            Request::SendRawTransaction(raw) => Answer::Data(raw),
            _ => Answer::Null,
        }
    }
}

impl Desk for Node {
    fn submit(&mut self, _client: u64, scope: Scope, _transport: Transport, body: &[u8]) -> Submitted {
        Submitted::Now(decode_body(scope, body, 0).answered(DEFAULT_MAX_RESPONSE_BYTES, |request| self.handle(request)))
    }
}

fn policy(scope: u8) -> Policy {
    if scope == 1 {
        return Policy::engine(SECRET, http::DEFAULT_LIMITS);
    }
    Policy::public(http::DEFAULT_LIMITS)
}

fn answered(node: &mut Node, policy: &Policy, wire: &[u8], out: &mut Vec<u8>) {
    let mut connection = Connection::new(0);
    connection.receive(node, policy, NOW, wire);
    drain(&mut connection, out);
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
        let mut connection = Connection::new(0);
        connection.receive(&mut node, &policy(scope), NOW, wire);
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
            let mut connection = Connection::new(0);
            connection.receive(&mut separate_node, &policy(scope), NOW, wire);
            drain(&mut connection, &mut expected);
            stream.extend_from_slice(wire);
        }
        index += 1;
    }
    let mut pipelined_node = Node::new();
    let mut connection = Connection::new(0);
    let mut seen: Vec<u8> = Vec::new();
    let mut position: usize = 0;
    while position < stream.len() {
        let mut end = position + chunk;
        if end > stream.len() {
            end = stream.len();
        }
        connection.receive(&mut pipelined_node, &policy(scope), NOW, &stream[position..end]);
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
    let mut connection = Connection::new(0);
    let mut stream: Vec<u8> = Vec::new();
    stream.extend_from_slice(closing.as_slice());
    stream.extend_from_slice(following.as_slice());
    connection.receive(&mut node, &policy(1), NOW, stream.as_slice());
    assert!(node.calls == 1);
    connection.receive(&mut node, &policy(1), NOW, following.as_slice());
    assert!(node.calls == 1);
    let mut out: Vec<u8> = Vec::new();
    drain(&mut connection, &mut out);
    let response = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(response.total_len == out.len());
    assert!(connection.finished());
}

#[test]
fn a_token_is_good_only_near_the_time_it_was_made() {
    let mut node = Node::new();
    let (_, wire, _, body, _) = EXCHANGES[0];
    let mut connection = Connection::new(0);
    connection.receive(&mut node, &policy(1), NOW, wire);
    let response = http::parse_response(connection.pending(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(response.status == 200 && response.body.of(connection.pending()) == body);
    let mut late = Connection::new(0);
    late.receive(&mut node, &policy(1), NOW + 3600, wire);
    let denied = http::parse_response(late.pending(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(denied.status == 401);
    assert!(node.calls == 1);
}

#[test]
fn oversized_bodies_are_refused_before_buffering() {
    let mut node = Node::new();
    let limits = http::Limits { max_head_bytes: 1024, max_headers: 16, max_body_bytes: 64 };
    let small = Policy::public(limits);
    let mut connection = Connection::new(0);
    connection.receive(&mut node, &small, NOW, b"POST / HTTP/1.1\r\nContent-Length: 65\r\n\r\n");
    let response = http::parse_response(connection.pending(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(response.status == 413);
    assert!(!response.keep_alive);
    assert!(node.calls == 0);
}

fn public_call(node: &mut Node, body: &[u8]) -> Vec<u8> {
    let mut wire: Vec<u8> = Vec::new();
    let headers: [(&[u8], &[u8]); 1] = [(b"Content-Type", b"application/json")];
    http::write_request(&mut wire, b"POST", b"/", b"127.0.0.1", &headers, body);
    let mut connection = Connection::new(0);
    connection.receive(node, &policy(0), NOW, wire.as_slice());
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
    assert!(accepted == b"{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x02f8a1\"}");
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

impl http::Desk for Bulky {
    fn submit(&mut self, _client: u64, _scope: Scope, _transport: Transport, _body: &[u8]) -> http::Submitted {
        let filler = self.served as u8;
        self.served += 1;
        http::Submitted::Now(vec![http::Chunk::Owned(vec![filler; self.size])])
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
    let mut desk = Bulky { served: 0, size: http::UNSENT_LIMIT / 4 };
    let mut connection = Connection::new(0);
    connection.receive(&mut desk, &policy(0), NOW, stream.as_slice());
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
    let mut connection = Connection::new(0);
    let mut sent: usize = 0;
    for _ in 0..200 {
        connection.receive(&mut desk, &policy(0), NOW, request.as_slice());
    }
    let behind = connection.held_bytes();
    for _ in 0..20_000 {
        connection.receive(&mut desk, &policy(0), NOW, request.as_slice());
        let mut left = behind / 200;
        while left > 0 {
            let count = left.min(connection.pending().len());
            connection.advance(count);
            sent += count;
            left -= count;
        }
    }
    assert!(sent > 2_000_000 && connection.held_bytes() < behind + 128 * 1024);
}

#[test]
fn cors_is_off_by_default_and_handles_preflight_when_configured() {
    let mut node = Node::new();
    let options = b"OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://app.example\r\n\r\n";
    let mut out = Vec::new();
    let off = Policy::public(http::PUBLIC_LIMITS);
    answered(&mut node, &off, options, &mut out);
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 405);
    assert!(resp.headers.value(out.as_slice(), b"access-control-allow-origin").is_none());

    let mut post_req = Vec::new();
    let headers: [(&[u8], &[u8]); 2] = [(b"Content-Type", b"application/json"), (b"Origin", b"https://app.example")];
    http::write_request(&mut post_req, b"POST", b"/", b"127.0.0.1", &headers, b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}");
    out.clear();
    answered(&mut node, &off, post_req.as_slice(), &mut out);
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 200);
    assert!(resp.headers.value(out.as_slice(), b"access-control-allow-origin").is_none());

    let mut exact = Policy::public(http::PUBLIC_LIMITS);
    exact.service = Service::Rpc(Cors::from_origin(b"https://app.example").unwrap());
    out.clear();
    answered(&mut node, &exact, options, &mut out);
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 200);
    assert!(resp.headers.value(out.as_slice(), b"access-control-allow-origin") == Some(b"https://app.example".as_slice()));
    assert!(resp.headers.value(out.as_slice(), b"vary") == Some(b"Origin".as_slice()));

    let bad_options = b"OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\n\r\n";
    out.clear();
    answered(&mut node, &exact, bad_options, &mut out);
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 403);
    assert!(resp.headers.value(out.as_slice(), b"access-control-allow-origin").is_none());

    out.clear();
    answered(&mut node, &exact, post_req.as_slice(), &mut out);
    let resp = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(resp.status == 200);
    assert!(resp.headers.value(out.as_slice(), b"access-control-allow-origin") == Some(b"https://app.example".as_slice()));
}
