use std::collections::VecDeque;
use std::sync::Arc;

use crate::dispatch::handle_body;
use crate::dispatch::Handler;
use crate::dispatch::Scope;
use crate::ws;

const PUBLIC_HEAD_BYTES: usize = 16 * 1024;
const PUBLIC_BODY_BYTES: usize = 5 * 1024 * 1024;

pub const PUBLIC_LIMITS: http::Limits = http::Limits {
    max_head_bytes: PUBLIC_HEAD_BYTES,
    max_headers: http::MAX_HEADERS,
    max_body_bytes: PUBLIC_BODY_BYTES,
};

pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_WS_OUTBOUND_BYTES: usize = 4 * 1024 * 1024;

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

    pub fn matches_origin(&self, origin: &[u8]) -> bool {
        self.matches(Some(origin))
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
    pub allow_websocket: bool,
    pub ws_outbound_limit: usize,
    page: Option<Page>,
}

impl Policy {
    pub fn public(limits: http::Limits) -> Policy {
        Policy {
            scope: Scope::Public,
            secret: None,
            limits,
            cors: Cors::Off,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            allow_websocket: true,
            ws_outbound_limit: DEFAULT_WS_OUTBOUND_BYTES,
            page: None,
        }
    }

    pub fn engine(secret: Option<[u8; 32]>, limits: http::Limits) -> Policy {
        Policy {
            scope: Scope::Engine,
            secret,
            limits,
            cors: Cors::Off,
            max_response_bytes: 0,
            allow_websocket: false,
            ws_outbound_limit: 0,
            page: None,
        }
    }

    pub fn page(path: &'static [u8], content_type: &'static [u8], limits: http::Limits) -> Policy {
        Policy {
            scope: Scope::Public,
            secret: None,
            limits,
            cors: Cors::Off,
            max_response_bytes: 0,
            allow_websocket: false,
            ws_outbound_limit: 0,
            page: Some(Page { path, content_type }),
        }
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

    fn submit_transport(&mut self, client: u64, scope: Scope, _websocket: bool, body: &[u8]) -> Submitted {
        self.submit(client, scope, body)
    }

    fn settle(&mut self) -> Option<(u64, Vec<Chunk>)> {
        None
    }

    fn push(&mut self) -> Option<(u64, Vec<Chunk>)> {
        None
    }

    fn work(&mut self) -> bool {
        false
    }

    fn bell(&self) -> Option<i32> {
        None
    }

    fn closed(&mut self, _client: u64) {}

    fn slow_reader_dropped(&mut self, _client: u64) {}

    fn drop_slow_client(&mut self) -> Option<u64> {
        None
    }

    fn has_subscriptions(&self, _client: u64) -> bool {
        false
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
    Upgrade { consumed: usize, accept: [u8; 28] },
    Body { start: usize, end: usize, consumed: usize, keep_alive: bool, share: Share },
}

fn open_ws_upgrade(policy: &Policy, now_seconds: u64, input: &[u8], request: &http::Request, out: &mut Vec<u8>) -> Opened {
    let close_refused = Opened::Refused { consumed: request.total_len, close: true };
    if request.version != http::Version::Http11 {
        http::write_response(out, 426, TEXT_TYPE, http::reason_phrase(426), false);
        return close_refused;
    }
    if request.body.len() != 0 {
        http::write_response(out, 400, TEXT_TYPE, http::reason_phrase(400), false);
        return close_refused;
    }
    if request.headers.count(input, b"host") != 1 {
        http::write_response(out, 400, TEXT_TYPE, http::reason_phrase(400), false);
        return close_refused;
    }
    let host = match request.headers.value(input, b"host") {
        Some(host) => host,
        None => {
            http::write_response(out, 400, TEXT_TYPE, http::reason_phrase(400), false);
            return close_refused;
        }
    };
    if !request.headers.any_has_token(input, b"upgrade", b"websocket")
        || !request.headers.any_has_token(input, b"connection", b"upgrade")
    {
        http::write_response(out, 400, TEXT_TYPE, http::reason_phrase(400), false);
        return close_refused;
    }
    let version_ok = request.headers.count(input, b"sec-websocket-version") == 1
        && request.headers.value(input, b"sec-websocket-version") == Some(b"13");
    if !version_ok {
        let extra: [(&[u8], &[u8]); 1] = [(b"Sec-WebSocket-Version", b"13")];
        let body = http::reason_phrase(426);
        http::write_response_head_with_headers(out, 426, TEXT_TYPE, &extra, body.len(), false);
        out.extend_from_slice(body);
        return close_refused;
    }
    let key = match request.headers.value(input, b"sec-websocket-key") {
        Some(key) if request.headers.count(input, b"sec-websocket-key") == 1 && ws::is_valid_ws_key(key) => key,
        _ => {
            http::write_response(out, 400, TEXT_TYPE, http::reason_phrase(400), false);
            return close_refused;
        }
    };
    if request.headers.count(input, b"origin") > 1 {
        http::write_response(out, 400, TEXT_TYPE, http::reason_phrase(400), false);
        return close_refused;
    }
    if !ws::origin_allowed(policy.cors, host, request.headers.value(input, b"origin")) {
        http::write_response(out, 403, TEXT_TYPE, http::reason_phrase(403), false);
        return close_refused;
    }
    if !authorized(policy, now_seconds, input, request) {
        http::write_response(out, 401, TEXT_TYPE, http::reason_phrase(401), false);
        return close_refused;
    }
    Opened::Upgrade { consumed: request.total_len, accept: ws::accept_key(key) }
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
    if policy.allow_websocket && request.method == http::Method::Get {
        let ws_attempt = request.headers.find(input, b"upgrade").is_some()
            || request.headers.find(input, b"sec-websocket-key").is_some()
            || request.headers.find(input, b"sec-websocket-version").is_some();
        if ws_attempt {
            return open_ws_upgrade(policy, now_seconds, input, &request, out);
        }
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
        Opened::Upgrade { consumed, accept: _ } => {
            http::write_response(out, 426, TEXT_TYPE, http::reason_phrase(426), false);
            Step::Replied { consumed, close: true }
        }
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
    drained: u64,
    client_frames: u64,
    outbound_has_data: bool,
    websocket: bool,
    ws_close_sent: bool,
    ws_frag_opcode: Option<u8>,
    ws_frag_buf: Vec<u8>,
}

impl Connection {
    pub fn new() -> Connection {
        Connection::numbered(0)
    }

    pub fn numbered(client: u64) -> Connection {
        Connection {
            client,
            inbound: Vec::new(),
            outbound: VecDeque::new(),
            sent: 0,
            unsent: 0,
            held: false,
            awaiting: None,
            closing: false,
            submitted: 0,
            served: 0,
            drained: 0,
            client_frames: 0,
            outbound_has_data: false,
            websocket: false,
            ws_close_sent: false,
            ws_frag_opcode: None,
            ws_frag_buf: Vec::new(),
        }
    }

    pub fn client(&self) -> u64 {
        self.client
    }

    pub fn is_websocket(&self) -> bool {
        self.websocket
    }

    fn enqueue_raw(&mut self, chunk: Chunk, counts_as_data: bool) {
        if chunk.bytes().is_empty() {
            return;
        }
        if counts_as_data {
            self.outbound_has_data = true;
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

    fn enqueue(&mut self, chunk: Chunk) {
        self.enqueue_raw(chunk, true);
    }

    pub fn ping_ws(&mut self) {
        if !self.websocket || self.closing {
            return;
        }
        let mut frame: Vec<u8> = Vec::with_capacity(2);
        ws::write_control_frame(&mut frame, ws::OPCODE_PING, &[]);
        self.enqueue_raw(Chunk::Owned(frame), false);
    }

    fn enqueue_ws_text(&mut self, body: Vec<Chunk>, length: usize) {
        let mut head: Vec<u8> = Vec::with_capacity(10);
        ws::write_frame_head(&mut head, true, ws::OPCODE_TEXT, length);
        self.enqueue(Chunk::Owned(head));
        for chunk in body {
            self.enqueue(chunk);
        }
    }

    fn reply_ws(&mut self, policy: &Policy, body: Vec<Chunk>) {
        let mut length: usize = 0;
        for chunk in body.iter() {
            length += chunk.bytes().len();
        }
        if length == 0 {
            self.served += 1;
            return;
        }
        let fits = policy.max_response_bytes == 0 || length <= policy.max_response_bytes;
        if fits {
            self.enqueue_ws_text(body, length);
        } else {
            let mut frame: Vec<u8> = Vec::with_capacity(10 + RESPONSE_TOO_LARGE_BODY.len());
            ws::write_frame_head(&mut frame, true, ws::OPCODE_TEXT, RESPONSE_TOO_LARGE_BODY.len());
            frame.extend_from_slice(RESPONSE_TOO_LARGE_BODY);
            self.enqueue(Chunk::Owned(frame));
        }
        self.served += 1;
    }

    pub fn push_ws(&mut self, policy: &Policy, body: Vec<Chunk>) -> bool {
        if !self.websocket || self.closing {
            return true;
        }
        let mut length: usize = 0;
        for chunk in body.iter() {
            length += chunk.bytes().len();
        }
        if length == 0 {
            return true;
        }
        if policy.max_response_bytes > 0 && length > policy.max_response_bytes {
            return true;
        }
        let frame_bytes = ws::frame_header_len(length).saturating_add(length);
        if policy.ws_outbound_limit > 0 && self.unsent.saturating_add(frame_bytes) > policy.ws_outbound_limit {
            return false;
        }
        self.enqueue_ws_text(body, length);
        true
    }

    fn close_ws(&mut self, code: u16) {
        if !self.ws_close_sent {
            let mut frame: Vec<u8> = Vec::with_capacity(4);
            ws::write_close_frame(&mut frame, code);
            self.enqueue(Chunk::Owned(frame));
            self.ws_close_sent = true;
        }
        self.closing = true;
        self.ws_frag_opcode = None;
        self.ws_frag_buf.clear();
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

    fn advance_ws<D: Desk>(&mut self, desk: &mut D, policy: &Policy, position: &mut usize) {
        let max_body = policy.limits.max_body_bytes;
        while !self.closing && self.awaiting.is_none() && *position < self.inbound.len() {
            if self.unsent >= UNSENT_LIMIT {
                self.held = true;
                break;
            }
            let remaining = max_body.saturating_sub(self.ws_frag_buf.len());
            let frame = match ws::parse_frame(&self.inbound[*position..], remaining, true) {
                ws::FrameStep::NeedMore => break,
                ws::FrameStep::Error(code) => {
                    self.close_ws(code);
                    *position = self.inbound.len();
                    break;
                }
                ws::FrameStep::Frame(frame) => frame,
            };
            let start = *position + frame.payload_start;
            let end = *position + frame.payload_end;
            *position += frame.total_len;
            self.client_frames += 1;
            if frame.opcode == ws::OPCODE_PING {
                let mut payload: Vec<u8> = Vec::with_capacity(end - start);
                ws::unmask_into(&self.inbound[start..end], frame.mask, &mut payload);
                let mut pong: Vec<u8> = Vec::with_capacity(2 + payload.len());
                ws::write_control_frame(&mut pong, ws::OPCODE_PONG, payload.as_slice());
                self.enqueue(Chunk::Owned(pong));
                self.served += 1;
                continue;
            }
            if frame.opcode == ws::OPCODE_PONG {
                self.served += 1;
                continue;
            }
            if frame.opcode == ws::OPCODE_CLOSE {
                let mut payload: Vec<u8> = Vec::with_capacity(end - start);
                ws::unmask_into(&self.inbound[start..end], frame.mask, &mut payload);
                if payload.len() == 1 {
                    self.close_ws(ws::CLOSE_PROTOCOL_ERROR);
                } else if payload.len() >= 2 {
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    if !ws::is_valid_close_code(code) {
                        self.close_ws(ws::CLOSE_PROTOCOL_ERROR);
                    } else if !ws::is_valid_utf8(&payload[2..]) {
                        self.close_ws(ws::CLOSE_INVALID_DATA);
                    } else {
                        self.close_ws(code);
                    }
                } else {
                    self.close_ws(ws::CLOSE_NORMAL);
                }
                *position = self.inbound.len();
                break;
            }
            if frame.opcode == ws::OPCODE_CONTINUATION {
                if self.ws_frag_opcode.is_none() {
                    self.close_ws(ws::CLOSE_PROTOCOL_ERROR);
                    *position = self.inbound.len();
                    break;
                }
            } else if self.ws_frag_opcode.is_some() {
                self.close_ws(ws::CLOSE_PROTOCOL_ERROR);
                *position = self.inbound.len();
                break;
            }
            if !frame.fin {
                if frame.opcode != ws::OPCODE_CONTINUATION {
                    self.ws_frag_opcode = Some(frame.opcode);
                }
                ws::unmask_into(&self.inbound[start..end], frame.mask, &mut self.ws_frag_buf);
                continue;
            }
            let message_opcode = match self.ws_frag_opcode.take() {
                Some(opcode) => opcode,
                None => frame.opcode,
            };
            let message = if self.ws_frag_buf.is_empty() {
                let mut unmasked: Vec<u8> = Vec::with_capacity(end - start);
                ws::unmask_into(&self.inbound[start..end], frame.mask, &mut unmasked);
                unmasked
            } else {
                ws::unmask_into(&self.inbound[start..end], frame.mask, &mut self.ws_frag_buf);
                std::mem::take(&mut self.ws_frag_buf)
            };
            if message_opcode == ws::OPCODE_TEXT && !ws::is_valid_utf8(message.as_slice()) {
                self.close_ws(ws::CLOSE_INVALID_DATA);
                *position = self.inbound.len();
                break;
            }
            self.submitted = message.len();
            match desk.submit_transport(self.client, policy.scope, true, message.as_slice()) {
                Submitted::Now(body) => self.reply_ws(policy, body),
                Submitted::Later => self.awaiting = Some((true, Share::Hidden)),
            }
        }
    }

    fn advance_input<D: Desk>(&mut self, desk: &mut D, policy: &Policy, now_seconds: u64) {
        let mut position: usize = 0;
        self.held = false;
        while !self.closing && self.awaiting.is_none() && position < self.inbound.len() {
            if self.websocket {
                self.advance_ws(desk, policy, &mut position);
                break;
            }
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
                Opened::Upgrade { consumed, accept } => {
                    let mut head: Vec<u8> = Vec::with_capacity(160);
                    let headers: [(&[u8], &[u8]); 3] = [
                        (b"Upgrade", b"websocket"),
                        (b"Connection", b"Upgrade"),
                        (b"Sec-WebSocket-Accept", accept.as_slice()),
                    ];
                    http::write_upgrade_response(&mut head, &headers);
                    self.enqueue(Chunk::Owned(head));
                    self.websocket = true;
                    self.served += 1;
                    position += consumed;
                }
                Opened::Body { start, end, consumed, keep_alive, share } => {
                    self.submitted = end - start;
                    let submitted = desk.submit_transport(self.client, policy.scope, false, &self.inbound[position + start..position + end]);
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
            if self.websocket {
                self.reply_ws(policy, body);
            } else {
                self.reply(policy, body, keep_alive, share);
            }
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
            if self.outbound.is_empty() && self.outbound_has_data {
                self.drained += 1;
                self.outbound_has_data = false;
            }
        }
    }

    pub fn buffered(&self) -> usize {
        self.inbound.len() + self.ws_frag_buf.len()
    }

    pub fn served(&self) -> u64 {
        self.served
    }

    pub fn drained(&self) -> u64 {
        self.drained
    }

    pub fn client_frames(&self) -> u64 {
        self.client_frames
    }

    pub fn held_bytes(&self) -> usize {
        let working = if self.awaiting.is_some() { self.submitted } else { 0 };
        self.inbound.len() + self.ws_frag_buf.len() + self.unsent + working
    }

    pub fn finished(&self) -> bool {
        self.closing && self.outbound.is_empty()
    }

    #[cfg(test)]
    pub fn retained(&self) -> usize {
        self.outbound.iter().map(|chunk| chunk.bytes().len()).sum()
    }
}
