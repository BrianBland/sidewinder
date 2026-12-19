use crate::head;
use crate::head::Error;
use crate::head::HeadEnd;
use crate::head::Headers;
use crate::head::Limits;
use crate::head::Span;
use crate::head::Version;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Options,
    Other,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub method: Method,
    pub method_name: Span,
    pub target: Span,
    pub version: Version,
    pub headers: Headers,
    pub keep_alive: bool,
    pub body: Span,
    pub total_len: usize,
}

fn same(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

fn classify(name: &[u8]) -> Method {
    if same(name, b"POST") {
        return Method::Post;
    }
    if same(name, b"GET") {
        return Method::Get;
    }
    if same(name, b"OPTIONS") {
        return Method::Options;
    }
    if same(name, b"HEAD") {
        return Method::Head;
    }
    if same(name, b"PUT") {
        return Method::Put;
    }
    if same(name, b"DELETE") {
        return Method::Delete;
    }
    Method::Other
}

pub fn parse_request(input: &[u8], limits: &Limits) -> Result<Option<Request>, Error> {
    let head_end = match head::find_head_end(input, limits.max_head_bytes) {
        HeadEnd::Complete(end) => end,
        HeadEnd::Incomplete => return Ok(None),
        HeadEnd::TooLarge => return Err(Error::HeadTooLarge),
    };
    let line_end = head::line_end(input, 0, head_end);
    let mut method_end: usize = 0;
    while method_end < line_end && head::is_token_byte(input[method_end]) {
        method_end += 1;
    }
    if method_end == 0 || method_end >= line_end || input[method_end] != b' ' {
        return Err(Error::BadRequestLine);
    }
    let target_start = method_end + 1;
    let mut target_end = target_start;
    while target_end < line_end && input[target_end] > 0x20 && input[target_end] != 0x7f {
        target_end += 1;
    }
    if target_end == target_start || target_end >= line_end || input[target_end] != b' ' {
        return Err(Error::BadRequestLine);
    }
    let version = head::parse_version(&input[target_end + 1..line_end])?;
    let headers = head::parse_header_lines(input, line_end + 2, head_end, limits.max_headers)?;
    let framing = head::framing(input, &headers, version)?;
    let content_length = match framing.content_length {
        Some(length) => length,
        None => 0,
    };
    if content_length > limits.max_body_bytes {
        return Err(Error::BodyTooLarge);
    }
    if input.len() - head_end < content_length {
        return Ok(None);
    }
    let method_name = Span { start: 0, end: method_end };
    Ok(Some(Request {
        method: classify(method_name.of(input)),
        method_name,
        target: Span { start: target_start, end: target_end },
        version,
        headers,
        keep_alive: framing.keep_alive,
        body: Span { start: head_end, end: head_end + content_length },
        total_len: head_end + content_length,
    }))
}

pub fn write_request(out: &mut Vec<u8>, method: &[u8], target: &[u8], host: &[u8], headers: &[(&[u8], &[u8])], body: &[u8]) {
    out.extend_from_slice(method);
    out.push(b' ');
    out.extend_from_slice(target);
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host);
    out.extend_from_slice(b"\r\n");
    let mut index: usize = 0;
    while index < headers.len() {
        let (name, value) = headers[index];
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
        index += 1;
    }
    out.extend_from_slice(b"Content-Length: ");
    head::put_decimal(out, body.len());
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
}
