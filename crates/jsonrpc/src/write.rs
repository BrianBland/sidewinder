use crate::call::Fault;
use json::Writer;

pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL_ERROR: i32 = -32603;
pub const SERVER_ERROR: i32 = -32000;

pub const NULL_ID: &[u8] = b"null";

pub fn message_for(code: i32) -> &'static [u8] {
    if code == PARSE_ERROR {
        return b"Parse error";
    }
    if code == INVALID_REQUEST {
        return b"Invalid Request";
    }
    if code == METHOD_NOT_FOUND {
        return b"Method not found";
    }
    if code == INVALID_PARAMS {
        return b"Invalid params";
    }
    if code == INTERNAL_ERROR {
        return b"Internal error";
    }
    b"Server error"
}

fn open(writer: &mut Writer, id: &[u8]) {
    writer.begin_object();
    writer.key(b"jsonrpc");
    writer.string(b"2.0");
    writer.key(b"id");
    writer.raw(id);
}

pub fn begin_result(writer: &mut Writer, id: &[u8]) {
    open(writer, id);
    writer.key(b"result");
}

pub fn end_result(writer: &mut Writer) {
    writer.end_object();
}

fn signed_decimal(value: i32) -> ([u8; 11], usize) {
    let mut digits = [0u8; 11];
    let mut count: usize = 0;
    let negative = value < 0;
    let mut rest: u32 = if negative { (value as u32).wrapping_neg() } else { value as u32 };
    loop {
        digits[count] = b'0' + (rest % 10) as u8;
        count += 1;
        rest = rest / 10;
        if rest == 0 {
            break;
        }
    }
    if negative {
        digits[count] = b'-';
        count += 1;
    }
    let mut out = [0u8; 11];
    let mut index: usize = 0;
    while index < count {
        out[index] = digits[count - 1 - index];
        index += 1;
    }
    (out, count)
}

pub fn write_error(writer: &mut Writer, id: &[u8], code: i32, message: &[u8]) {
    open(writer, id);
    writer.key(b"error");
    writer.begin_object();
    writer.key(b"code");
    let (digits, count) = signed_decimal(code);
    writer.raw(&digits[0..count]);
    writer.key(b"message");
    writer.string(message);
    writer.end_object();
    writer.end_object();
}

pub fn write_error_data(writer: &mut Writer, id: &[u8], code: i32, message: &[u8], data: &[u8]) {
    open(writer, id);
    writer.key(b"error");
    writer.begin_object();
    writer.key(b"code");
    let (digits, count) = signed_decimal(code);
    writer.raw(&digits[0..count]);
    writer.key(b"message");
    writer.string(message);
    writer.key(b"data");
    writer.hex_bytes(data);
    writer.end_object();
    writer.end_object();
}

pub fn write_fault(writer: &mut Writer, fault: &Fault) {
    write_error(writer, fault.id, fault.code, message_for(fault.code));
}

pub fn begin_request(writer: &mut Writer, id: u64, method: &[u8]) {
    writer.begin_object();
    writer.key(b"jsonrpc");
    writer.string(b"2.0");
    writer.key(b"id");
    writer.number_u64(id);
    writer.key(b"method");
    writer.string(method);
    writer.key(b"params");
}

pub fn end_request(writer: &mut Writer) {
    writer.end_object();
}
