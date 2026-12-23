pub const MAX_HEADERS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    HeadTooLarge,
    BadRequestLine,
    BadStatusLine,
    BadVersion,
    BadHeader,
    TooManyHeaders,
    BadContentLength,
    ConflictingContentLength,
    MissingContentLength,
    BodyTooLarge,
    UnsupportedTransferEncoding,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Version {
    Http10,
    Http11,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn of<'a>(&self, input: &'a [u8]) -> &'a [u8] {
        &input[self.start..self.end]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub name: Span,
    pub value: Span,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub max_head_bytes: usize,
    pub max_headers: usize,
    pub max_body_bytes: usize,
}

pub const DEFAULT_LIMITS: Limits = Limits {
    max_head_bytes: 16 * 1024,
    max_headers: MAX_HEADERS,
    max_body_bytes: 256 * 1024 * 1024,
};

#[derive(Clone, Copy)]
pub struct Headers {
    count: usize,
    entries: [Header; MAX_HEADERS],
}

fn lower(byte: u8) -> u8 {
    if byte >= b'A' && byte <= b'Z' {
        return byte + 32;
    }
    byte
}

pub fn equals_ignore_case(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < left.len() {
        if lower(left[index]) != lower(right[index]) {
            return false;
        }
        index += 1;
    }
    true
}

fn is_space(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

pub fn has_token(list: &[u8], token: &[u8]) -> bool {
    let mut position: usize = 0;
    while position <= list.len() {
        let mut end = position;
        while end < list.len() && list[end] != b',' {
            end += 1;
        }
        let mut start = position;
        while start < end && is_space(list[start]) {
            start += 1;
        }
        let mut stop = end;
        while stop > start && is_space(list[stop - 1]) {
            stop -= 1;
        }
        if equals_ignore_case(&list[start..stop], token) {
            return true;
        }
        position = end + 1;
    }
    false
}

pub fn is_token_byte(byte: u8) -> bool {
    if byte >= b'0' && byte <= b'9' {
        return true;
    }
    if byte >= b'a' && byte <= b'z' {
        return true;
    }
    if byte >= b'A' && byte <= b'Z' {
        return true;
    }
    byte == b'!'
        || byte == b'#'
        || byte == b'$'
        || byte == b'%'
        || byte == b'&'
        || byte == b'\''
        || byte == b'*'
        || byte == b'+'
        || byte == b'-'
        || byte == b'.'
        || byte == b'^'
        || byte == b'_'
        || byte == b'`'
        || byte == b'|'
        || byte == b'~'
}

impl Headers {
    pub fn empty() -> Headers {
        let blank = Header { name: Span { start: 0, end: 0 }, value: Span { start: 0, end: 0 } };
        Headers { count: 0, entries: [blank; MAX_HEADERS] }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn get(&self, index: usize) -> Option<Header> {
        if index >= self.count {
            return None;
        }
        Some(self.entries[index])
    }

    pub fn find(&self, input: &[u8], name: &[u8]) -> Option<Span> {
        let mut index: usize = 0;
        while index < self.count {
            let entry = self.entries[index];
            if equals_ignore_case(entry.name.of(input), name) {
                return Some(entry.value);
            }
            index += 1;
        }
        None
    }

    pub fn value<'a>(&self, input: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
        match self.find(input, name) {
            Some(span) => Some(span.of(input)),
            None => None,
        }
    }

    pub fn count(&self, input: &[u8], name: &[u8]) -> usize {
        let mut found: usize = 0;
        let mut index: usize = 0;
        while index < self.count {
            let entry = self.entries[index];
            if equals_ignore_case(entry.name.of(input), name) {
                found += 1;
            }
            index += 1;
        }
        found
    }

    pub fn any_has_token(&self, input: &[u8], name: &[u8], token: &[u8]) -> bool {
        let mut index: usize = 0;
        while index < self.count {
            let entry = self.entries[index];
            if equals_ignore_case(entry.name.of(input), name) && has_token(entry.value.of(input), token) {
                return true;
            }
            index += 1;
        }
        false
    }

    fn push(&mut self, header: Header, limit: usize) -> Result<(), Error> {
        if self.count >= MAX_HEADERS || self.count >= limit {
            return Err(Error::TooManyHeaders);
        }
        self.entries[self.count] = header;
        self.count += 1;
        Ok(())
    }
}

pub enum HeadEnd {
    Complete(usize),
    Incomplete,
    TooLarge,
}

pub fn find_head_end(input: &[u8], max_head_bytes: usize) -> HeadEnd {
    let mut scan_end = input.len();
    if scan_end > max_head_bytes {
        scan_end = max_head_bytes;
    }
    let mut index: usize = 0;
    while index + 4 <= scan_end {
        if input[index] == b'\r' && input[index + 1] == b'\n' && input[index + 2] == b'\r' && input[index + 3] == b'\n' {
            return HeadEnd::Complete(index + 4);
        }
        index += 1;
    }
    if input.len() >= max_head_bytes {
        return HeadEnd::TooLarge;
    }
    HeadEnd::Incomplete
}

pub fn line_end(input: &[u8], start: usize, head_end: usize) -> usize {
    let mut index = start;
    while index + 1 < head_end {
        if input[index] == b'\r' && input[index + 1] == b'\n' {
            return index;
        }
        index += 1;
    }
    head_end
}

pub fn parse_version(text: &[u8]) -> Result<Version, Error> {
    if text.len() != 8 {
        return Err(Error::BadVersion);
    }
    let prefix = b"HTTP/1.";
    let mut index: usize = 0;
    while index < 7 {
        if text[index] != prefix[index] {
            return Err(Error::BadVersion);
        }
        index += 1;
    }
    if text[7] == b'1' {
        return Ok(Version::Http11);
    }
    if text[7] == b'0' {
        return Ok(Version::Http10);
    }
    Err(Error::BadVersion)
}

pub fn parse_header_lines(input: &[u8], start: usize, head_end: usize, max_headers: usize) -> Result<Headers, Error> {
    let mut headers = Headers::empty();
    let mut position = start;
    while position + 2 < head_end {
        let end = line_end(input, position, head_end);
        let mut colon = position;
        while colon < end && is_token_byte(input[colon]) {
            colon += 1;
        }
        if colon == position || colon >= end || input[colon] != b':' {
            return Err(Error::BadHeader);
        }
        let mut value_start = colon + 1;
        while value_start < end && is_space(input[value_start]) {
            value_start += 1;
        }
        let mut value_end = end;
        while value_end > value_start && is_space(input[value_end - 1]) {
            value_end -= 1;
        }
        let mut index = value_start;
        while index < value_end {
            let byte = input[index];
            if (byte < 0x20 && byte != b'\t') || byte == 0x7f {
                return Err(Error::BadHeader);
            }
            index += 1;
        }
        let header = Header {
            name: Span { start: position, end: colon },
            value: Span { start: value_start, end: value_end },
        };
        headers.push(header, max_headers)?;
        position = end + 2;
    }
    Ok(headers)
}

pub struct Framing {
    pub content_length: Option<usize>,
    pub keep_alive: bool,
}

fn parse_decimal(text: &[u8]) -> Option<usize> {
    if text.len() == 0 || text.len() > 18 {
        return None;
    }
    let mut value: usize = 0;
    let mut index: usize = 0;
    while index < text.len() {
        let byte = text[index];
        if byte < b'0' || byte > b'9' {
            return None;
        }
        value = value * 10 + (byte - b'0') as usize;
        index += 1;
    }
    Some(value)
}

pub fn framing(input: &[u8], headers: &Headers, version: Version) -> Result<Framing, Error> {
    let mut content_length: Option<usize> = None;
    let mut index: usize = 0;
    while index < headers.len() {
        let entry = headers.entries[index];
        let name = entry.name.of(input);
        if equals_ignore_case(name, b"transfer-encoding") {
            return Err(Error::UnsupportedTransferEncoding);
        }
        if equals_ignore_case(name, b"content-length") {
            let parsed = match parse_decimal(entry.value.of(input)) {
                Some(parsed) => parsed,
                None => return Err(Error::BadContentLength),
            };
            match content_length {
                Some(previous) => {
                    if previous != parsed {
                        return Err(Error::ConflictingContentLength);
                    }
                }
                None => {}
            }
            content_length = Some(parsed);
        }
        index += 1;
    }
    let keep_alive = match version {
        Version::Http11 => !headers.any_has_token(input, b"connection", b"close"),
        Version::Http10 => headers.any_has_token(input, b"connection", b"keep-alive"),
    };
    Ok(Framing { content_length, keep_alive })
}

pub fn put_decimal(out: &mut Vec<u8>, value: usize) {
    let mut digits = [0u8; 20];
    let mut count: usize = 0;
    let mut rest = value;
    loop {
        digits[count] = b'0' + (rest % 10) as u8;
        count += 1;
        rest = rest / 10;
        if rest == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}
