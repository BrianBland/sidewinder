use crate::write::INVALID_REQUEST;
use crate::write::NULL_ID;
use json::Kind;
use json::Value;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Id<'a> {
    Absent,
    Present(&'a [u8]),
}

impl<'a> Id<'a> {
    pub fn raw_or_null(&self) -> &'a [u8] {
        match *self {
            Id::Present(raw) => raw,
            Id::Absent => NULL_ID,
        }
    }

    pub fn is_notification(&self) -> bool {
        match *self {
            Id::Present(_) => false,
            Id::Absent => true,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Call<'a> {
    pub id: Id<'a>,
    pub method: Value<'a>,
    pub params: Option<Value<'a>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fault<'a> {
    pub id: &'a [u8],
    pub code: i32,
}

fn read_id<'a>(object: Value<'a>) -> Option<Id<'a>> {
    match object.get(b"id") {
        None => Some(Id::Absent),
        Some(id) => {
            let kind = id.kind();
            if kind == Kind::Number || kind == Kind::String || kind == Kind::Null {
                return Some(Id::Present(id.raw()));
            }
            None
        }
    }
}

pub fn parse_call<'a>(value: Value<'a>) -> Result<Call<'a>, Fault<'a>> {
    if value.kind() != Kind::Object {
        return Err(Fault { id: NULL_ID, code: INVALID_REQUEST });
    }
    let id = match read_id(value) {
        Some(id) => id,
        None => return Err(Fault { id: NULL_ID, code: INVALID_REQUEST }),
    };
    let fault = Fault { id: id.raw_or_null(), code: INVALID_REQUEST };
    match value.get(b"jsonrpc") {
        Some(version) => {
            if !version.str_equals(b"2.0") {
                return Err(fault);
            }
        }
        None => return Err(fault),
    }
    let method = match value.get(b"method") {
        Some(method) => method,
        None => return Err(fault),
    };
    if method.kind() != Kind::String {
        return Err(fault);
    }
    let params = match value.get(b"params") {
        None => None,
        Some(params) => {
            let kind = params.kind();
            if kind == Kind::Null {
                None
            } else if kind == Kind::Array || kind == Kind::Object {
                Some(params)
            } else {
                return Err(fault);
            }
        }
    };
    Ok(Call { id, method, params })
}

#[derive(Clone, Copy)]
pub enum Outcome<'a> {
    Result(Value<'a>),
    Error { code: i64, message: Value<'a> },
}

#[derive(Clone, Copy)]
pub struct Response<'a> {
    pub id: &'a [u8],
    pub outcome: Outcome<'a>,
}

fn signed(raw: &[u8]) -> Option<i64> {
    let mut index: usize = 0;
    let negative = raw.len() > 0 && raw[0] == b'-';
    if negative {
        index = 1;
    }
    if index >= raw.len() || raw.len() - index > 18 {
        return None;
    }
    let mut value: i64 = 0;
    while index < raw.len() {
        let byte = raw[index];
        if byte < b'0' || byte > b'9' {
            return None;
        }
        value = value.wrapping_mul(10).wrapping_add((byte - b'0') as i64);
        index += 1;
    }
    if negative {
        return Some(value.wrapping_neg());
    }
    Some(value)
}

pub fn parse_response<'a>(value: Value<'a>) -> Option<Response<'a>> {
    if value.kind() != Kind::Object {
        return None;
    }
    let version = value.get(b"jsonrpc")?;
    if !version.str_equals(b"2.0") {
        return None;
    }
    let id = match read_id(value)? {
        Id::Present(raw) => raw,
        Id::Absent => return None,
    };
    match value.get(b"error") {
        Some(error) => {
            if value.get(b"result").is_some() {
                return None;
            }
            let code = signed(error.get(b"code")?.as_number_raw()?)?;
            let message = error.get(b"message")?;
            if message.kind() != Kind::String {
                return None;
            }
            Some(Response { id, outcome: Outcome::Error { code, message } })
        }
        None => {
            let result = value.get(b"result")?;
            Some(Response { id, outcome: Outcome::Result(result) })
        }
    }
}
