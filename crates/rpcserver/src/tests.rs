use crate::Server;
use rpc::{Handler, Policy, Reply, Request, Scope};
use sys::numbers::{AF_INET, SHUT_WR, SOCK_CLOEXEC, SOCK_STREAM};

const CHAIN_ID: u64 = 8453;
const BLOCK_NUMBER: u64 = 71_990_000;
const NAME: &[u8] = b"sidewinder/loop-test";

struct Fixed {
    calls: usize,
}

impl Handler for Fixed {
    fn handle<'a>(&'a mut self, request: &Request) -> Reply<'a> {
        self.calls += 1;
        match request {
            Request::ChainId => Reply::ChainId(CHAIN_ID),
            Request::BlockNumber => Reply::BlockNumber(BLOCK_NUMBER),
            Request::ClientVersion => Reply::ClientVersion(NAME),
            _ => Reply::Error { code: jsonrpc::INTERNAL_ERROR, message: jsonrpc::message_for(jsonrpc::INTERNAL_ERROR) },
        }
    }
}

fn connect(port: u16) -> i32 {
    let client = sys::net::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0).unwrap();
    sys::net::connect(client, &sys::net::sockaddr_in([127, 0, 0, 1], port)).unwrap();
    client
}

fn post(target: &mut Vec<u8>, method: &[u8], id: u64, authorization: Option<&[u8]>) {
    let mut body = json::Writer::new();
    jsonrpc::begin_request(&mut body, id, method);
    body.begin_array();
    body.end_array();
    jsonrpc::end_request(&mut body);
    let mut bearer: Vec<u8> = Vec::new();
    let mut headers: Vec<(&[u8], &[u8])> = Vec::new();
    headers.push((b"Content-Type".as_slice(), b"application/json".as_slice()));
    match authorization {
        Some(token) => {
            bearer.extend_from_slice(b"Bearer ");
            bearer.extend_from_slice(token);
        }
        None => {}
    }
    if bearer.len() > 0 {
        headers.push((b"Authorization".as_slice(), bearer.as_slice()));
    }
    http::write_request(target, b"POST", b"/", b"127.0.0.1", headers.as_slice(), body.as_slice());
}

fn pump(server: &mut Server, handler: &mut Fixed, rounds: usize) {
    let mut round: usize = 0;
    while round < rounds {
        server.poll_once(handler, 20).unwrap();
        round += 1;
    }
}

fn read_responses(server: &mut Server, handler: &mut Fixed, client: i32, wanted: usize) -> Vec<(u16, Vec<u8>)> {
    let mut received: Vec<u8> = Vec::new();
    let mut responses: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut buffer = [0u8; 4096];
    while responses.len() < wanted {
        pump(server, handler, 2);
        let count = sys::file::read(client, &mut buffer).unwrap();
        assert!(count > 0);
        received.extend_from_slice(&buffer[0..count]);
        loop {
            match http::parse_response(received.as_slice(), &http::DEFAULT_LIMITS).unwrap() {
                Some(response) => {
                    let mut body: Vec<u8> = Vec::new();
                    body.extend_from_slice(response.body.of(received.as_slice()));
                    responses.push((response.status, body));
                    let mut rest: Vec<u8> = Vec::new();
                    rest.extend_from_slice(&received[response.total_len..]);
                    received = rest;
                }
                None => break,
            }
        }
    }
    assert!(received.len() == 0);
    responses
}

fn quantity_result(body: &[u8], id: u64) -> u64 {
    let document = json::Document::parse(body).unwrap();
    let response = jsonrpc::parse_response(document.root()).unwrap();
    let mut expected_id = json::Writer::new();
    expected_id.number_u64(id);
    assert!(response.id == expected_id.as_slice());
    match response.outcome {
        jsonrpc::Outcome::Result(value) => {
            let text = value.as_str_raw().unwrap();
            let mut number: u64 = 0;
            let mut index: usize = 2;
            while index < text.len() {
                let digit = text[index];
                let nibble = if digit <= b'9' { digit - b'0' } else { digit - b'a' + 10 };
                number = number * 16 + nibble as u64;
                index += 1;
            }
            number
        }
        jsonrpc::Outcome::Error { code: _, message: _ } => u64::MAX,
    }
}

fn error_code(body: &[u8]) -> i64 {
    let document = json::Document::parse(body).unwrap();
    match jsonrpc::parse_response(document.root()).unwrap().outcome {
        jsonrpc::Outcome::Result(_) => 0,
        jsonrpc::Outcome::Error { code, message: _ } => code,
    }
}

#[test]
fn two_ports_serve_over_loopback_with_auth_only_on_the_engine_port() {
    let mut secret = [0u8; 32];
    sys::file::fill_random(&mut secret).unwrap();
    let mut server = Server::new(8);
    let mut handler = Fixed { calls: 0 };
    let engine_policy = Policy::engine(Some(secret), http::DEFAULT_LIMITS);
    let public_policy = Policy::public(http::DEFAULT_LIMITS);
    let engine = server.listen([127, 0, 0, 1], 0, engine_policy).unwrap();
    let public = server.listen([127, 0, 0, 1], 0, public_policy).unwrap();
    let engine_port = server.port(engine).unwrap();
    let public_port = server.port(public).unwrap();
    assert!(engine_port != 0 && public_port != 0 && engine_port != public_port);

    let public_client = connect(public_port);
    let engine_client = connect(engine_port);
    let mut pipelined: Vec<u8> = Vec::new();
    post(&mut pipelined, b"eth_chainId", 1, None);
    post(&mut pipelined, b"eth_blockNumber", 2, None);
    post(&mut pipelined, b"engine_getPayloadV5", 3, None);
    assert!(sys::file::write(public_client, pipelined.as_slice()).unwrap() == pipelined.len());
    let replies = read_responses(&mut server, &mut handler, public_client, 3);
    assert!(replies[0].0 == 200 && quantity_result(replies[0].1.as_slice(), 1) == CHAIN_ID);
    assert!(replies[1].0 == 200 && quantity_result(replies[1].1.as_slice(), 2) == BLOCK_NUMBER);
    assert!(replies[2].0 == 200 && error_code(replies[2].1.as_slice()) == jsonrpc::METHOD_NOT_FOUND as i64);
    assert!(server.connection_count() == 2);

    let mut unauthenticated: Vec<u8> = Vec::new();
    post(&mut unauthenticated, b"eth_chainId", 4, None);
    assert!(sys::file::write(engine_client, unauthenticated.as_slice()).unwrap() == unauthenticated.len());
    let denied = read_responses(&mut server, &mut handler, engine_client, 1);
    assert!(denied[0].0 == 401);
    assert!(handler.calls == 2);

    let mut token: Vec<u8> = Vec::new();
    jwt::mint(&secret, sys::time::realtime_nanos() / 1_000_000_000, &mut token);
    let mut authenticated: Vec<u8> = Vec::new();
    post(&mut authenticated, b"eth_chainId", 5, Some(token.as_slice()));
    let half = authenticated.len() / 2;
    assert!(sys::file::write(engine_client, &authenticated[0..half]).unwrap() == half);
    pump(&mut server, &mut handler, 2);
    assert!(handler.calls == 2);
    assert!(sys::file::write(engine_client, &authenticated[half..]).unwrap() == authenticated.len() - half);
    let allowed = read_responses(&mut server, &mut handler, engine_client, 1);
    assert!(allowed[0].0 == 200 && quantity_result(allowed[0].1.as_slice(), 5) == CHAIN_ID);

    let mut stale: Vec<u8> = Vec::new();
    jwt::mint(&secret, sys::time::realtime_nanos() / 1_000_000_000 - 600, &mut stale);
    let mut expired: Vec<u8> = Vec::new();
    post(&mut expired, b"eth_chainId", 6, Some(stale.as_slice()));
    assert!(sys::file::write(engine_client, expired.as_slice()).unwrap() == expired.len());
    let refused = read_responses(&mut server, &mut handler, engine_client, 1);
    assert!(refused[0].0 == 401);

    sys::net::shutdown(public_client, SHUT_WR).unwrap();
    pump(&mut server, &mut handler, 3);
    assert!(server.connection_count() == 1);
    let mut buffer = [0u8; 16];
    assert!(sys::file::read(public_client, &mut buffer).unwrap() == 0);
    sys::file::close(public_client).unwrap();
    sys::file::close(engine_client).unwrap();
    pump(&mut server, &mut handler, 3);
    assert!(server.connection_count() == 0);
    server.shutdown();
    assert!(handler.calls == 3);
}

fn answers(server: &mut Server, handler: &mut Fixed, client: i32) -> bool {
    let mut request: Vec<u8> = Vec::new();
    post(&mut request, b"web3_clientVersion", 9, None);
    if sys::file::write(client, request.as_slice()).is_err() {
        return false;
    }
    let replies = read_responses(server, handler, client, 1);
    let document = json::Document::parse(replies[0].1.as_slice()).unwrap();
    match jsonrpc::parse_response(document.root()).unwrap().outcome {
        jsonrpc::Outcome::Result(value) => value.str_equals(NAME),
        jsonrpc::Outcome::Error { code: _, message: _ } => false,
    }
}

#[test]
fn a_new_client_takes_the_place_of_the_quietest_one() {
    let mut server = Server::new(3);
    let mut handler = Fixed { calls: 0 };
    let policy = Policy::public(http::DEFAULT_LIMITS);
    let endpoint = server.listen([127, 0, 0, 1], 0, policy).unwrap();
    let port = server.port(endpoint).unwrap();
    let mut clients: Vec<i32> = Vec::new();
    while clients.len() < 3 {
        clients.push(connect(port));
        pump(&mut server, &mut handler, 2);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    poll_for(&mut server, &mut handler, 250);
    assert!(answers(&mut server, &mut handler, clients[0]));
    clients.push(connect(port));
    pump(&mut server, &mut handler, 2);
    assert!(server.connection_count() == 3);
    let mut buffer = [0u8; 16];
    assert!(sys::file::read(clients[1], &mut buffer).unwrap() == 0);
    assert!(answers(&mut server, &mut handler, clients[0]));
    assert!(answers(&mut server, &mut handler, clients[2]));
    assert!(answers(&mut server, &mut handler, clients[3]));
    server.shutdown();
}

#[test]
fn a_crowd_on_one_port_leaves_the_other_port_its_share() {
    let mut server = Server::new(8);
    let mut handler = Fixed { calls: 0 };
    let policy = Policy::public(http::DEFAULT_LIMITS);
    let quiet = server.listen([127, 0, 0, 1], 0, policy).unwrap();
    let quiet_port = server.port(quiet).unwrap();
    let crowded = server.listen([127, 0, 0, 1], 0, policy).unwrap();
    let crowded_port = server.port(crowded).unwrap();
    let own = connect(quiet_port);
    pump(&mut server, &mut handler, 2);
    let mut crowd: Vec<i32> = Vec::new();
    while crowd.len() < 50 {
        let client = connect(crowded_port);
        assert!(sys::file::write(client, b"POST / HTTP/1.1\r\n").unwrap() == 17);
        crowd.push(client);
        pump(&mut server, &mut handler, 1);
        assert!(server.connection_count() <= 5);
    }
    assert!(answers(&mut server, &mut handler, own));
    let late = connect(quiet_port);
    assert!(answers(&mut server, &mut handler, late));
    server.shutdown();
}

#[test]
fn a_client_whose_answer_is_being_worked_on_keeps_its_place() {
    let mut server = Server::new(1);
    let mut desk = Later { waiting: Vec::new(), submitted: 0, released: false };
    let policy = Policy::public(http::DEFAULT_LIMITS);
    let endpoint = server.listen([127, 0, 0, 1], 0, policy).unwrap();
    let port = server.port(endpoint).unwrap();
    let first = connect(port);
    let mut request: Vec<u8> = Vec::new();
    post(&mut request, b"web3_clientVersion", 9, None);
    assert!(sys::file::write(first, request.as_slice()).unwrap() == request.len());
    let mut round = 0;
    while round < 4 {
        server.poll_desk(&mut desk, 20).unwrap();
        round += 1;
    }
    assert!(desk.submitted == 1);
    let second = connect(port);
    server.poll_desk(&mut desk, 20).unwrap();
    let mut buffer = [0u8; 256];
    assert!(sys::file::read(second, &mut buffer).unwrap() == 0);
    desk.released = true;
    server.poll_desk(&mut desk, 20).unwrap();
    assert!(sys::file::read(first, &mut buffer).unwrap() > 0);
    server.shutdown();
}

struct Later {
    waiting: Vec<u64>,
    submitted: usize,
    released: bool,
}

impl rpc::Desk for Later {
    fn submit(&mut self, client: u64, _scope: Scope, _body: &[u8]) -> rpc::Submitted {
        self.submitted += 1;
        self.waiting.push(client);
        rpc::Submitted::Later
    }

    fn settle(&mut self) -> Option<(u64, Vec<rpc::Chunk>)> {
        if !self.released {
            return None;
        }
        let client = self.waiting.pop()?;
        self.released = false;
        Some((client, vec![rpc::Chunk::Owned(b"{}".to_vec())]))
    }

    fn work(&mut self) -> bool {
        self.released
    }
}

#[test]
fn a_client_that_keeps_sending_is_held_back_until_its_answer_is_out() {
    let mut server = Server::new(4);
    let policy = Policy::public(http::DEFAULT_LIMITS);
    let endpoint = server.listen([127, 0, 0, 1], 0, policy).unwrap();
    let port = server.port(endpoint).unwrap();
    let client = connect(port);
    let mut desk = Later { waiting: Vec::new(), submitted: 0, released: false };
    let mut request: Vec<u8> = Vec::new();
    post(&mut request, b"eth_chainId", 1, None);
    let mut burst: Vec<u8> = Vec::new();
    while burst.len() < 1 << 20 {
        burst.extend_from_slice(request.as_slice());
    }
    let offered: usize = 256;
    let mut accepted: usize = 0;
    let mut stuck: usize = 0;
    while accepted < offered * burst.len() && stuck < 50 {
        let from = accepted % burst.len();
        match sys::net::send(client, &burst[from..], sys::numbers::MSG_DONTWAIT) {
            Ok(count) => {
                accepted += count;
                stuck = 0;
            }
            Err(errno) => {
                assert!(errno.0 == sys::numbers::EAGAIN);
                stuck += 1;
            }
        }
        server.poll_desk(&mut desk, 0).unwrap();
    }
    assert!(accepted < offered * burst.len() && desk.submitted == 1);
    desk.released = true;
    server.poll_desk(&mut desk, 0).unwrap();
    assert!(desk.submitted == 2 && desk.waiting.len() == 1);
    let mut buffer = [0u8; 4096];
    let count = sys::file::read(client, &mut buffer).unwrap();
    let response = http::parse_response(&buffer[0..count], &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(response.status == 200 && response.total_len == count);
    sys::file::close(client).unwrap();
    server.shutdown();
}

struct Relay {
    line: Vec<u64>,
    answered: Vec<u64>,
}

impl rpc::Desk for Relay {
    fn submit(&mut self, client: u64, _scope: Scope, _body: &[u8]) -> rpc::Submitted {
        self.line.push(client);
        rpc::Submitted::Later
    }

    fn settle(&mut self) -> Option<(u64, Vec<rpc::Chunk>)> {
        Some((self.answered.pop()?, vec![rpc::Chunk::Owned(b"{}".to_vec())]))
    }

    fn work(&mut self) -> bool {
        self.answered.append(&mut self.line);
        !self.answered.is_empty()
    }
}

#[test]
fn requests_queued_behind_an_answer_are_worked_on_in_the_same_poll() {
    let mut server = Server::new(4);
    let policy = Policy::public(http::DEFAULT_LIMITS);
    let endpoint = server.listen([127, 0, 0, 1], 0, policy).unwrap();
    let client = connect(server.port(endpoint).unwrap());
    let mut desk = Relay { line: Vec::new(), answered: Vec::new() };
    server.poll_desk(&mut desk, 1000).unwrap();
    let mut burst: Vec<u8> = Vec::new();
    for id in 0..5 {
        post(&mut burst, b"eth_chainId", id, None);
    }
    assert!(sys::net::send(client, burst.as_slice(), 0).unwrap() == burst.len());
    server.poll_desk(&mut desk, 1000).unwrap();
    let mut buffer = [0u8; 4096];
    let count = sys::file::read(client, &mut buffer).unwrap();
    let mut position: usize = 0;
    let mut answers: usize = 0;
    while position < count {
        position += http::parse_response(&buffer[position..count], &http::DEFAULT_LIMITS).unwrap().unwrap().total_len;
        answers += 1;
    }
    assert!(answers == 5 && desk.line.is_empty());
    sys::file::close(client).unwrap();
    server.shutdown();
}

fn poll_for<H: Handler>(server: &mut Server, handler: &mut H, millis: u64) {
    let until = sys::time::monotonic_nanos() + millis * 1_000_000;
    while sys::time::monotonic_nanos() < until {
        server.poll_once(handler, 5).unwrap();
    }
}

fn answered(server: &mut Server, handler: &mut Fixed, client: i32) -> bool {
    let mut request: Vec<u8> = Vec::new();
    post(&mut request, b"eth_chainId", 9, None);
    if sys::net::send(client, request.as_slice(), 0) != Ok(request.len()) {
        return false;
    }
    poll_for(server, handler, 20);
    let mut buffer = [0u8; 1024];
    match sys::file::read(client, &mut buffer) {
        Ok(count) if count > 0 => http::parse_response(&buffer[0..count], &http::DEFAULT_LIMITS).unwrap().unwrap().status == 200,
        _ => false,
    }
}

#[test]
fn clients_that_stall_or_drip_are_closed_and_busy_ones_stay() {
    let mut server = Server::new(8);
    let endpoint = server.listen([127, 0, 0, 1], 0, Policy::public(rpc::PUBLIC_LIMITS)).unwrap();
    server.set_patience(endpoint, 200);
    let port = server.port(endpoint).unwrap();
    let mut handler = Fixed { calls: 0 };
    let silent = connect(port);
    let dripping = connect(port);
    let busy = connect(port);
    poll_for(&mut server, &mut handler, 20);
    assert!(server.connection_count() == 3);
    let mut rounds: usize = 0;
    while rounds < 12 {
        let _ = sys::net::send(dripping, b"P", 0);
        assert!(answered(&mut server, &mut handler, busy));
        rounds += 1;
    }
    assert!(server.connection_count() == 1);
    assert!(answered(&mut server, &mut handler, busy));
    for client in [silent, dripping, busy] {
        let _ = sys::file::close(client);
    }
    server.shutdown();
}

#[test]
fn an_endpoint_without_patience_keeps_silent_clients() {
    let mut server = Server::new(8);
    let patient = server.listen([127, 0, 0, 1], 0, Policy::engine(None, http::DEFAULT_LIMITS)).unwrap();
    let strict = server.listen([127, 0, 0, 1], 0, Policy::public(rpc::PUBLIC_LIMITS)).unwrap();
    server.set_patience(strict, 30);
    let mut handler = Fixed { calls: 0 };
    let kept = connect(server.port(patient).unwrap());
    let closed = connect(server.port(strict).unwrap());
    poll_for(&mut server, &mut handler, 10);
    assert!(server.connection_count() == 2);
    poll_for(&mut server, &mut handler, 100);
    assert!(server.connection_count() == 1);
    assert!(answered(&mut server, &mut handler, kept));
    let _ = sys::file::close(kept);
    let _ = sys::file::close(closed);
    server.shutdown();
}

#[test]
fn the_largest_holder_is_closed_when_memory_runs_out() {
    let mut server = Server::new(8);
    server.set_memory_limit(300_000);
    let endpoint = server.listen([127, 0, 0, 1], 0, Policy::public(rpc::PUBLIC_LIMITS)).unwrap();
    let port = server.port(endpoint).unwrap();
    let mut handler = Fixed { calls: 0 };
    let small = connect(port);
    let large = connect(port);
    for (client, bytes) in [(small, 100_000usize), (large, 250_000)] {
        let mut partial = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000000\r\n\r\n".to_vec();
        partial.resize(partial.len() + bytes, b' ');
        let mut sent: usize = 0;
        while sent < partial.len() {
            if let Ok(count) = sys::net::send(client, &partial[sent..], 0) {
                sent += count;
            }
            server.poll_once(&mut handler, 1).unwrap();
        }
    }
    poll_for(&mut server, &mut handler, 20);
    assert!(server.connection_count() == 1);
    let mut buffer = [0u8; 16];
    assert!(matches!(sys::file::read(large, &mut buffer), Ok(0)) || matches!(sys::file::read(large, &mut buffer), Err(errno) if errno.0 != 11));
    let _ = sys::file::close(small);
    let _ = sys::file::close(large);
    server.shutdown();
}

#[test]
fn a_full_server_gives_the_place_of_its_longest_silent_client_to_a_new_one() {
    let mut server = Server::new(3);
    let endpoint = server.listen([127, 0, 0, 1], 0, Policy::public(rpc::PUBLIC_LIMITS)).unwrap();
    server.set_patience(endpoint, 60_000);
    let port = server.port(endpoint).unwrap();
    let mut handler = Fixed { calls: 0 };
    let first = connect(port);
    poll_for(&mut server, &mut handler, 60);
    let second = connect(port);
    let third = connect(port);
    let early = connect(port);
    poll_for(&mut server, &mut handler, 20);
    assert!(server.connection_count() == 3 && !answered(&mut server, &mut handler, early));
    poll_for(&mut server, &mut handler, 250);
    let late = connect(port);
    poll_for(&mut server, &mut handler, 20);
    assert!(server.connection_count() == 3);
    assert!(!answered(&mut server, &mut handler, first));
    for client in [second, third, late] {
        assert!(answered(&mut server, &mut handler, client));
    }
    for client in [first, second, third, early, late] {
        let _ = sys::file::close(client);
    }
    server.shutdown();
}

#[test]
fn unfinished_requests_together_hold_no_more_than_one_large_one() {
    let mut server = Server::new(8);
    let mut limits = http::DEFAULT_LIMITS;
    limits.max_body_bytes = 8 << 20;
    let policy = Policy::public(limits);
    let port = {
        let endpoint = server.listen([127, 0, 0, 1], 0, policy).unwrap();
        server.port(endpoint).unwrap()
    };
    let mut handler = Fixed { calls: 0 };
    let small = connect(port);
    let mut clients: Vec<i32> = Vec::new();
    while clients.len() < 4 {
        clients.push(connect(port));
    }
    pump(&mut server, &mut handler, 5);
    assert!(server.connection_count() == 5);
    let head = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 8000000\r\n\r\n";
    let filler = [b' '; 65536];
    let mut index: usize = 0;
    while index < clients.len() {
        assert!(sys::net::send(clients[index], head, 0).unwrap() == head.len());
        let mut sent: usize = 0;
        while sent < 7_000_000 {
            match sys::net::send(clients[index], &filler, sys::numbers::MSG_DONTWAIT) {
                Ok(count) => sent += count,
                Err(errno) => {
                    if errno.0 != sys::numbers::EAGAIN {
                        break;
                    }
                }
            }
            server.poll_once(&mut handler, 0).unwrap();
        }
        index += 1;
    }
    pump(&mut server, &mut handler, 5);
    assert!(server.connection_count() == 4);
    let mut request: Vec<u8> = Vec::new();
    post(&mut request, b"eth_chainId", 7, None);
    assert!(sys::net::send(small, request.as_slice(), 0).unwrap() == request.len());
    let replies = read_responses(&mut server, &mut handler, small, 1);
    assert!(quantity_result(replies[0].1.as_slice(), 7) == CHAIN_ID);
    sys::file::close(small).unwrap();
    for client in clients {
        sys::file::close(client).unwrap();
    }
    server.shutdown();
}
