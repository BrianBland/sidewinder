use std::collections::VecDeque;
use std::sync::Arc;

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

pub enum Chunk {
    Owned(Vec<u8>),
    Shared(Arc<Vec<u8>>),
}

impl Chunk {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Chunk::Owned(bytes) => bytes.as_slice(),
            Chunk::Shared(bytes) => bytes.as_slice(),
        }
    }
}

pub enum Submitted {
    Now(Vec<Chunk>),
    Later,
}

pub trait Desk {
    fn submit(&mut self, client: u64, scope: Scope, body: &[u8]) -> Submitted;

    fn settle(&mut self) -> Option<(u64, Vec<Chunk>)> {
        None
    }

    fn work(&mut self) -> bool {
        false
    }

    fn bell(&self) -> Option<i32> {
        None
    }
}

pub struct Direct<'a, H> {
    pub handler: &'a mut H,
}

impl<'a, H: Handler> Desk for Direct<'a, H> {
    fn submit(&mut self, _client: u64, scope: Scope, body: &[u8]) -> Submitted {
        let mut out: Vec<u8> = Vec::new();
        handle_body(self.handler, scope, body, &mut out);
        let mut chunks: Vec<Chunk> = Vec::with_capacity(1);
        chunks.push(Chunk::Owned(out));
        Submitted::Now(chunks)
    }
}

enum Opened {
    NeedMore,
    Refused { consumed: usize, close: bool },
    Body { start: usize, end: usize, consumed: usize, keep_alive: bool },
}

fn open_http(policy: &Policy, now_seconds: u64, input: &[u8], out: &mut Vec<u8>) -> Opened {
    let request = match http::parse_request(input, &policy.limits) {
        Ok(Some(request)) => request,
        Ok(None) => return Opened::NeedMore,
        Err(error) => {
            let status = http::status_for_error(error);
            http::write_response(out, status, TEXT_TYPE, http::reason_phrase(status), false);
            return Opened::Refused { consumed: input.len(), close: true };
        }
    };
    let keep_alive = request.keep_alive;
    let refused = Opened::Refused { consumed: request.total_len, close: !keep_alive };
    if request.method != http::Method::Post {
        http::write_response(out, 405, TEXT_TYPE, http::reason_phrase(405), keep_alive);
        return refused;
    }
    if !authorized(policy, now_seconds, input, &request) {
        http::write_response(out, 401, TEXT_TYPE, http::reason_phrase(401), keep_alive);
        return refused;
    }
    Opened::Body { start: request.body.start, end: request.body.end, consumed: request.total_len, keep_alive }
}

pub fn handle_http<H: Handler>(handler: &mut H, policy: &Policy, now_seconds: u64, input: &[u8], out: &mut Vec<u8>) -> Step {
    match open_http(policy, now_seconds, input, out) {
        Opened::NeedMore => Step::NeedMore,
        Opened::Refused { consumed, close } => Step::Replied { consumed, close },
        Opened::Body { start, end, consumed, keep_alive } => {
            let mut body: Vec<u8> = Vec::new();
            handle_body(handler, policy.scope, &input[start..end], &mut body);
            http::write_response(out, 200, JSON_TYPE, body.as_slice(), keep_alive);
            Step::Replied { consumed, close: !keep_alive }
        }
    }
}

const COPY_LIMIT: usize = 16 * 1024;
const JOINED_LIMIT: usize = 4 * COPY_LIMIT;
pub const UNSENT_LIMIT: usize = 4 * 1024 * 1024;

pub struct Connection {
    client: u64,
    inbound: Vec<u8>,
    outbound: VecDeque<Chunk>,
    sent: usize,
    unsent: usize,
    held: bool,
    awaiting: Option<bool>,
    closing: bool,
}

impl Connection {
    pub fn new() -> Connection {
        Connection::numbered(0)
    }

    pub fn numbered(client: u64) -> Connection {
        Connection { client, inbound: Vec::new(), outbound: VecDeque::new(), sent: 0, unsent: 0, held: false, awaiting: None, closing: false }
    }

    pub fn client(&self) -> u64 {
        self.client
    }

    fn enqueue(&mut self, chunk: Chunk) {
        if chunk.bytes().is_empty() {
            return;
        }
        self.unsent += chunk.bytes().len();
        if chunk.bytes().len() <= COPY_LIMIT {
            if let Some(Chunk::Owned(last)) = self.outbound.back_mut() {
                if last.len() < JOINED_LIMIT {
                    last.extend_from_slice(chunk.bytes());
                    return;
                }
            }
        }
        self.outbound.push_back(chunk);
    }

    fn reply(&mut self, body: Vec<Chunk>, keep_alive: bool) {
        let mut length: usize = 0;
        for chunk in body.iter() {
            length += chunk.bytes().len();
        }
        let mut head: Vec<u8> = Vec::with_capacity(256);
        http::write_response_head(&mut head, 200, JSON_TYPE, length, keep_alive);
        self.enqueue(Chunk::Owned(head));
        for chunk in body {
            self.enqueue(chunk);
        }
        if !keep_alive {
            self.closing = true;
        }
    }

    fn advance_input<D: Desk>(&mut self, desk: &mut D, policy: &Policy, now_seconds: u64) {
        let mut position: usize = 0;
        self.held = false;
        while !self.closing && self.awaiting.is_none() && position < self.inbound.len() {
            if self.unsent >= UNSENT_LIMIT {
                self.held = true;
                break;
            }
            let mut refusal: Vec<u8> = Vec::new();
            match open_http(policy, now_seconds, &self.inbound[position..], &mut refusal) {
                Opened::NeedMore => break,
                Opened::Refused { consumed, close } => {
                    self.enqueue(Chunk::Owned(refusal));
                    position += consumed;
                    if close {
                        self.closing = true;
                    }
                }
                Opened::Body { start, end, consumed, keep_alive } => {
                    let submitted = desk.submit(self.client, policy.scope, &self.inbound[position + start..position + end]);
                    position += consumed;
                    match submitted {
                        Submitted::Now(body) => self.reply(body, keep_alive),
                        Submitted::Later => self.awaiting = Some(keep_alive),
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

    pub fn receive_for<D: Desk>(&mut self, desk: &mut D, policy: &Policy, now_seconds: u64, data: &[u8]) {
        if self.closing {
            return;
        }
        self.inbound.extend_from_slice(data);
        if self.awaiting.is_none() {
            self.advance_input(desk, policy, now_seconds);
        }
    }

    pub fn receive<H: Handler>(&mut self, handler: &mut H, policy: &Policy, now_seconds: u64, data: &[u8]) {
        self.receive_for(&mut Direct { handler }, policy, now_seconds, data);
    }

    pub fn fulfil<D: Desk>(&mut self, desk: &mut D, policy: &Policy, now_seconds: u64, body: Vec<Chunk>) {
        if let Some(keep_alive) = self.awaiting.take() {
            self.reply(body, keep_alive);
            self.advance_input(desk, policy, now_seconds);
        }
    }

    pub fn reads(&self) -> bool {
        self.closing || (self.awaiting.is_none() && self.unsent < UNSENT_LIMIT)
    }

    pub fn resume<D: Desk>(&mut self, desk: &mut D, policy: &Policy, now_seconds: u64) -> bool {
        if !self.held || self.unsent >= UNSENT_LIMIT {
            return false;
        }
        self.advance_input(desk, policy, now_seconds);
        true
    }

    pub fn awaiting(&self) -> bool {
        self.awaiting.is_some()
    }

    pub fn pending(&self) -> &[u8] {
        match self.outbound.front() {
            Some(chunk) => &chunk.bytes()[self.sent..],
            None => &[],
        }
    }

    pub fn advance(&mut self, count: usize) {
        self.sent += count;
        self.unsent -= count;
        let done = match self.outbound.front() {
            Some(chunk) => self.sent >= chunk.bytes().len(),
            None => true,
        };
        if done {
            let _ = self.outbound.pop_front();
            self.sent = 0;
        }
    }

    pub fn buffered(&self) -> usize {
        self.inbound.len()
    }

    pub fn finished(&self) -> bool {
        self.closing && self.outbound.is_empty()
    }

    #[cfg(test)]
    pub fn retained(&self) -> usize {
        self.outbound.iter().map(|chunk| chunk.bytes().len()).sum()
    }
}
