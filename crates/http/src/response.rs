use crate::head;
use crate::head::Error;
use crate::head::HeadEnd;
use crate::head::Headers;
use crate::head::Limits;
use crate::head::Span;
use crate::head::Version;

#[derive(Clone, Copy)]
pub struct Response {
    pub version: Version,
    pub status: u16,
    pub reason: Span,
    pub headers: Headers,
    pub keep_alive: bool,
    pub body: Span,
    pub total_len: usize,
}

pub fn reason_phrase(status: u16) -> &'static [u8] {
    match status {
        101 => b"Switching Protocols",
        200 => b"OK",
        204 => b"No Content",
        400 => b"Bad Request",
        401 => b"Unauthorized",
        403 => b"Forbidden",
        404 => b"Not Found",
        405 => b"Method Not Allowed",
        413 => b"Content Too Large",
        415 => b"Unsupported Media Type",
        426 => b"Upgrade Required",
        431 => b"Request Header Fields Too Large",
        500 => b"Internal Server Error",
        501 => b"Not Implemented",
        503 => b"Service Unavailable",
        505 => b"HTTP Version Not Supported",
        _ => b"Unknown",
    }
}

pub fn status_for_error(error: Error) -> u16 {
    match error {
        Error::HeadTooLarge => 431,
        Error::TooManyHeaders => 431,
        Error::BodyTooLarge => 413,
        Error::UnsupportedTransferEncoding => 501,
        Error::BadVersion => 505,
        _ => 400,
    }
}

pub fn write_response_head_with_headers(
    out: &mut Vec<u8>,
    status: u16,
    content_type: &[u8],
    extra_headers: &[(&[u8], &[u8])],
    content_length: usize,
    keep_alive: bool,
) {
    out.extend_from_slice(b"HTTP/1.1 ");
    head::put_decimal(out, status as usize);
    out.push(b' ');
    out.extend_from_slice(reason_phrase(status));
    out.extend_from_slice(b"\r\n");
    if content_type.len() > 0 {
        out.extend_from_slice(b"Content-Type: ");
        out.extend_from_slice(content_type);
        out.extend_from_slice(b"\r\n");
    }
    let mut index: usize = 0;
    while index < extra_headers.len() {
        let (name, value) = extra_headers[index];
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
        index += 1;
    }
    out.extend_from_slice(b"Content-Length: ");
    head::put_decimal(out, content_length);
    out.extend_from_slice(b"\r\n");
    if !keep_alive {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

pub fn write_response_head(out: &mut Vec<u8>, status: u16, content_type: &[u8], content_length: usize, keep_alive: bool) {
    write_response_head_with_headers(out, status, content_type, &[], content_length, keep_alive);
}

pub fn write_response(out: &mut Vec<u8>, status: u16, content_type: &[u8], body: &[u8], keep_alive: bool) {
    write_response_head(out, status, content_type, body.len(), keep_alive);
    out.extend_from_slice(body);
}

pub fn write_upgrade_response(out: &mut Vec<u8>, extra_headers: &[(&[u8], &[u8])]) {
    out.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    let mut index: usize = 0;
    while index < extra_headers.len() {
        let (name, value) = extra_headers[index];
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
        index += 1;
    }
    out.extend_from_slice(b"\r\n");
}

pub fn parse_response(input: &[u8], limits: &Limits) -> Result<Option<Response>, Error> {
    let head_end = match head::find_head_end(input, limits.max_head_bytes) {
        HeadEnd::Complete(end) => end,
        HeadEnd::Incomplete => return Ok(None),
        HeadEnd::TooLarge => return Err(Error::HeadTooLarge),
    };
    let line_end = head::line_end(input, 0, head_end);
    if line_end < 12 || input[8] != b' ' {
        return Err(Error::BadStatusLine);
    }
    let version = head::parse_version(&input[0..8])?;
    let mut status: u16 = 0;
    let mut index: usize = 9;
    while index < 12 {
        let byte = input[index];
        if byte < b'0' || byte > b'9' {
            return Err(Error::BadStatusLine);
        }
        status = status * 10 + (byte - b'0') as u16;
        index += 1;
    }
    let mut reason = Span { start: line_end, end: line_end };
    if line_end > 12 {
        if input[12] != b' ' {
            return Err(Error::BadStatusLine);
        }
        reason = Span { start: 13, end: line_end };
    }
    let headers = head::parse_header_lines(input, line_end + 2, head_end, limits.max_headers)?;
    let framing = head::framing(input, &headers, version)?;
    let bodiless = status < 200 || status == 204 || status == 304;
    let content_length = match framing.content_length {
        Some(length) => {
            if bodiless {
                0
            } else {
                length
            }
        }
        None => {
            if !bodiless {
                return Err(Error::MissingContentLength);
            }
            0
        }
    };
    if content_length > limits.max_body_bytes {
        return Err(Error::BodyTooLarge);
    }
    if input.len() - head_end < content_length {
        return Ok(None);
    }
    Ok(Some(Response {
        version,
        status,
        reason,
        headers,
        keep_alive: framing.keep_alive,
        body: Span { start: head_end, end: head_end + content_length },
        total_len: head_end + content_length,
    }))
}
