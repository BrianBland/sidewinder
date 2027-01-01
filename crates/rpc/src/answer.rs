use json::Writer;

use crate::engine::{write_status, PayloadStatus};
use http::Chunk;

pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL_ERROR: i32 = -32603;
pub const SERVER_ERROR: i32 = -32000;
pub const NOT_FOUND: i32 = -32001;
pub const LIMIT_EXCEEDED: i32 = -32005;
pub const PRUNED: i32 = 4444;
pub const UNKNOWN_PAYLOAD: i32 = -38001;
pub const INVALID_FORKCHOICE_STATE: i32 = -38002;
pub const INVALID_PAYLOAD_ATTRIBUTES: i32 = -38003;
pub const TOO_LARGE_REQUEST: i32 = -38004;
pub const UNSUPPORTED_FORK: i32 = -38005;
pub const TOO_DEEP_REORG: i32 = -38006;
const REVERTED: i32 = 3;

pub const NULL_ID: &[u8] = b"null";

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Refusal {
    pub code: i32,
    pub message: String,
}

impl Refusal {
    pub fn new(code: i32, message: &str) -> Refusal {
        Refusal { code, message: String::from(message) }
    }

    pub fn of(code: i32) -> Refusal {
        Refusal::new(code, match code {
            PARSE_ERROR => "Parse error",
            INVALID_REQUEST => "Invalid Request",
            METHOD_NOT_FOUND => "Method not found",
            INVALID_PARAMS => "Invalid params",
            INTERNAL_ERROR => "Internal error",
            PRUNED => "pruned history unavailable",
            UNKNOWN_PAYLOAD => "Unknown payload",
            INVALID_FORKCHOICE_STATE => "Invalid forkchoice state",
            INVALID_PAYLOAD_ATTRIBUTES => "Invalid payload attributes",
            TOO_LARGE_REQUEST => "Too large request",
            UNSUPPORTED_FORK => "Unsupported fork",
            TOO_DEEP_REORG => "Too deep reorg",
            _ => "Server error",
        })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Answer {
    Null,
    Flag(bool),
    Quantity(u64),
    Word([u8; 32]),
    Data(Vec<u8>),
    Text(Vec<u8>),
    Json(Vec<u8>),
    Parts(Vec<Chunk>),
    Payload(PayloadStatus),
    Forkchoice(PayloadStatus, Option<[u8; 8]>),
    Reverted(Vec<u8>),
    Refused(Refusal),
}

impl From<Refusal> for Answer {
    fn from(refusal: Refusal) -> Answer {
        Answer::Refused(refusal)
    }
}

impl From<Result<Answer, Refusal>> for Answer {
    fn from(answer: Result<Answer, Refusal>) -> Answer {
        answer.unwrap_or_else(Answer::Refused)
    }
}

fn write_error(writer: &mut Writer, code: i32, message: &[u8], data: &[u8]) {
    writer.key(b"error");
    writer.begin_object();
    writer.key(b"code");
    writer.number_i64(code as i64);
    writer.key(b"message");
    writer.string(message);
    if !data.is_empty() {
        writer.hex_field(b"data", data);
    }
    writer.end_object();
}

pub fn render(id: &[u8], answer: Answer) -> Vec<Chunk> {
    let mut writer = Writer::new();
    writer.begin_object();
    writer.key(b"jsonrpc");
    writer.string(b"2.0");
    writer.key(b"id");
    writer.raw(id);
    let mut text: Vec<Chunk> = Vec::new();
    if !matches!(answer, Answer::Refused(_) | Answer::Reverted(_)) {
        writer.key(b"result");
    }
    match answer {
        Answer::Refused(refusal) => write_error(&mut writer, refusal.code, refusal.message.as_bytes(), &[]),
        Answer::Reverted(data) => write_error(&mut writer, REVERTED, b"execution reverted", data.as_slice()),
        Answer::Null => writer.null(),
        Answer::Flag(value) => writer.boolean(value),
        Answer::Quantity(value) => writer.quantity_u64(value),
        Answer::Word(word) => writer.quantity_word(&word),
        Answer::Data(bytes) => writer.hex_bytes(bytes.as_slice()),
        Answer::Text(bytes) => writer.string(bytes.as_slice()),
        Answer::Json(bytes) => text.push(Chunk::Owned(bytes)),
        Answer::Parts(parts) => text = parts,
        Answer::Payload(status) => write_status(&mut writer, &status),
        Answer::Forkchoice(status, id) => {
            writer.begin_object();
            writer.key(b"payloadStatus");
            write_status(&mut writer, &status);
            writer.key(b"payloadId");
            match id {
                Some(id) => writer.hex_bytes(id.as_slice()),
                None => writer.null(),
            }
            writer.end_object();
        }
    }
    let mut chunks: Vec<Chunk> = Vec::with_capacity(text.len().saturating_add(2));
    if text.is_empty() {
        writer.end_object();
        chunks.push(Chunk::Owned(writer.into_bytes()));
        return chunks;
    }
    chunks.push(Chunk::Owned(writer.into_bytes()));
    for part in text {
        chunks.push(part);
    }
    chunks.push(Chunk::Owned(b"}".to_vec()));
    chunks
}

pub fn length(chunks: &[Chunk]) -> usize {
    chunks.iter().fold(0usize, |total, chunk| total.saturating_add(chunk.bytes().len()))
}

pub fn join(mut answers: Vec<Vec<Chunk>>, batch: bool) -> Vec<Chunk> {
    if !batch {
        return answers.pop().unwrap_or_default();
    }
    let mut out: Vec<u8> = Vec::with_capacity(answers.iter().fold(2usize, |total, answer| total.saturating_add(length(answer)).saturating_add(1)));
    for answer in answers.iter().filter(|answer| !answer.is_empty()) {
        out.push(if out.is_empty() { b'[' } else { b',' });
        for chunk in answer.iter() {
            out.extend_from_slice(chunk.bytes());
        }
    }
    let mut chunks: Vec<Chunk> = Vec::with_capacity(1);
    if !out.is_empty() {
        out.push(b']');
        chunks.push(Chunk::Owned(out));
    }
    chunks
}
