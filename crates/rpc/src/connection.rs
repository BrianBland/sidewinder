use crate::dispatch::handle_body;
use crate::dispatch::Handler;
use crate::dispatch::Scope;

#[derive(Clone, Copy)]
pub struct Policy {
    pub scope: Scope,
    pub secret: Option<[u8; 32]>,
    pub limits: http::Limits,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    NeedMore,
    Replied { consumed: usize, close: bool },
}

const JSON_TYPE: &[u8] = b"application/json";
const TEXT_TYPE: &[u8] = b"text/plain";

fn authorized(policy: &Policy, now_seconds: u64, input: &[u8], request: &http::Request) -> bool {
    let secret = match policy.secret {
        Some(secret) => secret,
        None => return true,
    };
    let header = match request.headers.value(input, b"authorization") {
        Some(header) => header,
        None => return false,
    };
    let token = match jwt::bearer_token(header) {
        Some(token) => token,
        None => return false,
    };
    jwt::validate(&secret, token, now_seconds).is_ok()
}

pub fn handle_http<H: Handler>(handler: &mut H, policy: &Policy, now_seconds: u64, input: &[u8], out: &mut Vec<u8>) -> Step {
    let request = match http::parse_request(input, &policy.limits) {
        Ok(Some(request)) => request,
        Ok(None) => return Step::NeedMore,
        Err(error) => {
            let status = http::status_for_error(error);
            http::write_response(out, status, TEXT_TYPE, http::reason_phrase(status), false);
            return Step::Replied { consumed: input.len(), close: true };
        }
    };
    let keep_alive = request.keep_alive;
    let step = Step::Replied { consumed: request.total_len, close: !keep_alive };
    if request.method != http::Method::Post {
        http::write_response(out, 405, TEXT_TYPE, http::reason_phrase(405), keep_alive);
        return step;
    }
    if !authorized(policy, now_seconds, input, &request) {
        http::write_response(out, 401, TEXT_TYPE, http::reason_phrase(401), keep_alive);
        return step;
    }
    let mut body: Vec<u8> = Vec::new();
    handle_body(handler, policy.scope, request.body.of(input), &mut body);
    http::write_response(out, 200, JSON_TYPE, body.as_slice(), keep_alive);
    step
}

pub struct Connection {
    inbound: Vec<u8>,
    outbound: Vec<u8>,
    sent: usize,
    closing: bool,
}

impl Connection {
    pub fn new() -> Connection {
        Connection { inbound: Vec::new(), outbound: Vec::new(), sent: 0, closing: false }
    }

    pub fn receive<H: Handler>(&mut self, handler: &mut H, policy: &Policy, now_seconds: u64, data: &[u8]) {
        if self.closing {
            return;
        }
        self.inbound.extend_from_slice(data);
        let mut position: usize = 0;
        while !self.closing && position < self.inbound.len() {
            match handle_http(handler, policy, now_seconds, &self.inbound[position..], &mut self.outbound) {
                Step::NeedMore => break,
                Step::Replied { consumed, close } => {
                    position += consumed;
                    if close {
                        self.closing = true;
                    }
                }
            }
        }
        if position > 0 {
            let mut rest: Vec<u8> = Vec::with_capacity(self.inbound.len() - position);
            rest.extend_from_slice(&self.inbound[position..]);
            self.inbound = rest;
        }
    }

    pub fn pending(&self) -> &[u8] {
        &self.outbound[self.sent..]
    }

    pub fn advance(&mut self, count: usize) {
        self.sent += count;
        if self.sent >= self.outbound.len() {
            self.outbound.clear();
            self.sent = 0;
        }
    }

    pub fn buffered(&self) -> usize {
        self.inbound.len()
    }

    pub fn finished(&self) -> bool {
        self.closing && self.sent >= self.outbound.len()
    }
}
