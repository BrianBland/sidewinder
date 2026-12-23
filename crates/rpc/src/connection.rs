use std::collections::VecDeque;
use std::sync::Arc;

use crate::dispatch::handle_body;
use crate::dispatch::Handler;
use crate::dispatch::Scope;

const PUBLIC_HEAD_BYTES: usize = 16 * 1024;
const PUBLIC_BODY_BYTES: usize = 5 * 1024 * 1024;

pub const PUBLIC_LIMITS: http::Limits = http::Limits {
    max_head_bytes: PUBLIC_HEAD_BYTES,
    max_headers: http::MAX_HEADERS,
    max_body_bytes: PUBLIC_BODY_BYTES,
};

pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cors {
    Off,
    Any,
    Origin { bytes: [u8; 256], len: usize },
}

impl Cors {
    pub fn from_origin(origin: &[u8]) -> Option<Cors> {
        if origin.is_empty() {
            return Some(Cors::Off);
        }
        if origin == b"*" {
            return Some(Cors::Any);
        }
        if origin.len() > 256 {
            return None;
        }
        let mut index: usize = 0;
        while index < origin.len() {
            let byte = origin[index];
            if byte < 0x21 || byte >= 0x7f {
                return None;
            }
            index += 1;
        }
        let mut bytes = [0u8; 256];
        bytes[0..origin.len()].copy_from_slice(origin);
        Some(Cors::Origin { bytes, len: origin.len() })
    }

    pub fn allow_header(&self) -> Option<&[u8]> {
        match self {
            Cors::Off => None,
            Cors::Any => Some(b"*"),
            Cors::Origin { bytes, len } => Some(&bytes[0..*len]),
        }
    }

    fn matches(&self, origin: Option<&[u8]>) -> bool {
        match self {
            Cors::Off => false,
            Cors::Any => true,
            Cors::Origin { bytes, len } => match origin {
                Some(got) => got == &bytes[0..*len],
                None => false,
            },
        }
    }
}

#[derive(Clone, Copy)]
struct Page {
    path: &'static [u8],
    content_type: &'static [u8],
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub scope: Scope,
    pub secret: Option<[u8; 32]>,
    pub limits: http::Limits,
    pub cors: Cors,
    pub max_response_bytes: usize,
    page: Option<Page>,
}

impl Policy {
    pub fn public(limits: http::Limits) -> Policy {
        Policy { scope: Scope::Public, secret: None, limits, cors: Cors::Off, max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES, page: None }
    }

    pub fn engine(secret: Option<[u8; 32]>, limits: http::Limits) -> Policy {
        Policy { scope: Scope::Engine, secret, limits, cors: Cors::Off, max_response_bytes: 0, page: None }
    }

    pub fn page(path: &'static [u8], content_type: &'static [u8], limits: http::Limits) -> Policy {
        Policy { scope: Scope::Public, secret: None, limits, cors: Cors::Off, max_response_bytes: 0, page: Some(Page { path, content_type }) }
    }

    fn content_type(&self) -> &'static [u8] {
        match &self.page {
            Some(page) => page.content_type,
            None => JSON_TYPE,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    NeedMore,
    Replied { consumed: usize, close: bool },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Share {
    Hidden,
    Origin,
    Preflight,
}

const JSON_TYPE: &[u8] = b"application/json";
const TEXT_TYPE: &[u8] = b"text/plain";
const RESPONSE_TOO_LARGE_BODY: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32005,\"message\":\"response too large\"}}";

fn write_head(policy: &Policy, out: &mut Vec<u8>, status: u16, content_type: &[u8], content_length: usize, keep_alive: bool, share: Share) {
    let mut extra: [(&[u8], &[u8]); 4] = [(&[], &[]); 4];
    let mut count: usize = 0;
    if share != Share::Hidden {
        if let Some(origin) = policy.cors.allow_header() {
            extra[count] = (b"Access-Control-Allow-Origin", origin);
            count += 1;
        }
        if policy.cors != Cors::Any {
            extra[count] = (b"Vary", b"Origin");
            count += 1;
        }
    }
    if share == Share::Preflight {
        extra[count] = (b"Access-Control-Allow-Methods", b"POST, OPTIONS");
        extra[count + 1] = (b"Access-Control-Allow-Headers", b"Content-Type");
        count += 2;
    }
    http::write_response_head_with_headers(out, status, content_type, &extra[0..count], content_length, keep_alive);
}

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

fn path_of(target: &[u8]) -> &[u8] {
    let mut end: usize = 0;
    while end < target.len() && target[end] != b'?' {
        end += 1;
    }
    &target[0..end]
}

enum Opened {
    NeedMore,
    Refused { consumed: usize, close: bool },
    Body { start: usize, end: usize, consumed: usize, keep_alive: bool, share: Share },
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
    if let Some(page) = &policy.page {
        if request.method != http::Method::Get || path_of(request.target.of(input)) != page.path {
            http::write_response(out, 404, TEXT_TYPE, http::reason_phrase(404), keep_alive);
            return refused;
        }
        return Opened::Body { start: request.body.start, end: request.body.end, consumed: request.total_len, keep_alive, share: Share::Hidden };
    }
    let shared = policy.cors.matches(request.headers.value(input, b"origin"));
    if request.method == http::Method::Options && policy.cors != Cors::Off {
        if shared {
            write_head(policy, out, 200, b"", 0, keep_alive, Share::Preflight);
        } else {
            http::write_response(out, 403, TEXT_TYPE, http::reason_phrase(403), keep_alive);
        }
        return refused;
    }
    if request.method != http::Method::Post {
        http::write_response(out, 405, TEXT_TYPE, http::reason_phrase(405), keep_alive);
        return refused;
    }
    if !authorized(policy, now_seconds, input, &request) {
        http::write_response(out, 401, TEXT_TYPE, http::reason_phrase(401), keep_alive);
        return refused;
    }
    Opened::Body { start: request.body.start, end: request.body.end, consumed: request.total_len, keep_alive, share: if shared { Share::Origin } else { Share::Hidden } }
}

pub fn handle_http<H: Handler>(handler: &mut H, policy: &Policy, now_seconds: u64, input: &[u8], out: &mut Vec<u8>) -> Step {
    match open_http(policy, now_seconds, input, out) {
        Opened::NeedMore => Step::NeedMore,
        Opened::Refused { consumed, close } => Step::Replied { consumed, close },
        Opened::Body { start, end, consumed, keep_alive, share } => {
            let mut body: Vec<u8> = Vec::new();
            handle_body(handler, policy.scope, &input[start..end], &mut body);
            let payload = if policy.max_response_bytes > 0 && body.len() > policy.max_response_bytes {
                RESPONSE_TOO_LARGE_BODY
            } else {
                body.as_slice()
            };
            write_head(policy, out, 200, policy.content_type(), payload.len(), keep_alive, share);
            out.extend_from_slice(payload);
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
    awaiting: Option<(bool, Share)>,
    closing: bool,
    submitted: usize,
    served: u64,
}

impl Connection {
    pub fn new() -> Connection {
        Connection::numbered(0)
    }

    pub fn numbered(client: u64) -> Connection {
        Connection { client, inbound: Vec::new(), outbound: VecDeque::new(), sent: 0, unsent: 0, held: false, awaiting: None, closing: false, submitted: 0, served: 0 }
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

    fn reply(&mut self, policy: &Policy, body: Vec<Chunk>, keep_alive: bool, share: Share) {
        let mut length: usize = 0;
        for chunk in body.iter() {
            length += chunk.bytes().len();
        }
        let fits = policy.max_response_bytes == 0 || length <= policy.max_response_bytes;
        let mut head: Vec<u8> = Vec::with_capacity(256);
        write_head(policy, &mut head, 200, policy.content_type(), if fits { length } else { RESPONSE_TOO_LARGE_BODY.len() }, keep_alive, share);
        if !fits {
            head.extend_from_slice(RESPONSE_TOO_LARGE_BODY);
        }
        self.enqueue(Chunk::Owned(head));
        if fits {
            for chunk in body {
                self.enqueue(chunk);
            }
        }
        if !keep_alive {
            self.closing = true;
        }
        self.served += 1;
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
                    self.served += 1;
                    position += consumed;
                    if close {
                        self.closing = true;
                    }
                }
                Opened::Body { start, end, consumed, keep_alive, share } => {
                    self.submitted = end - start;
                    let submitted = desk.submit(self.client, policy.scope, &self.inbound[position + start..position + end]);
                    position += consumed;
                    match submitted {
                        Submitted::Now(body) => self.reply(policy, body, keep_alive, share),
                        Submitted::Later => self.awaiting = Some((keep_alive, share)),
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
        if let Some((keep_alive, share)) = self.awaiting.take() {
            self.reply(policy, body, keep_alive, share);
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

    pub fn served(&self) -> u64 {
        self.served
    }

    pub fn held_bytes(&self) -> usize {
        let working = if self.awaiting.is_some() { self.submitted } else { 0 };
        self.inbound.len() + self.unsent + working
    }

    pub fn finished(&self) -> bool {
        self.closing && self.outbound.is_empty()
    }

    #[cfg(test)]
    pub fn retained(&self) -> usize {
        self.outbound.iter().map(|chunk| chunk.bytes().len()).sum()
    }
}
