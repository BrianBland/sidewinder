use crate::endpoint::Ip;
use crate::enr::Enr;
use rlp::ListCursor;
use rlp::Rlp;

pub const TYPE_PING: u8 = 1;
pub const TYPE_PONG: u8 = 2;
pub const TYPE_FINDNODE: u8 = 3;
pub const TYPE_NODES: u8 = 4;
pub const TYPE_TALKREQ: u8 = 5;
pub const TYPE_TALKRESP: u8 = 6;
pub const MAX_REQUEST_ID_BYTES: usize = 8;
pub const MAX_DISTANCE: u16 = 256;
pub const MAX_DISTANCES: usize = 257;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MessageError {
    Empty,
    UnknownType,
    Rlp,
    Shape,
    RequestId,
    Address,
    Port,
    Distance,
    Record,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RequestId {
    length: u8,
    bytes: [u8; 8],
}

impl RequestId {
    pub fn from_slice(bytes: &[u8]) -> Option<RequestId> {
        if bytes.len() > MAX_REQUEST_ID_BYTES {
            return None;
        }
        let mut stored = [0u8; 8];
        let mut index: usize = 0;
        while index < bytes.len() {
            stored[index] = bytes[index];
            index += 1;
        }
        Some(RequestId { length: bytes.len() as u8, bytes: stored })
    }

    pub fn from_u64(value: u64) -> RequestId {
        RequestId { length: 8, bytes: value.to_be_bytes() }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes.as_slice()[0..self.length as usize]
    }
}

pub enum Message {
    Ping { id: RequestId, enr_seq: u64 },
    Pong { id: RequestId, enr_seq: u64, ip: Ip, port: u16 },
    FindNode { id: RequestId, distances: Vec<u16> },
    Nodes { id: RequestId, total: u64, records: Vec<Enr> },
    TalkRequest { id: RequestId, protocol: Vec<u8>, payload: Vec<u8> },
    TalkResponse { id: RequestId, payload: Vec<u8> },
}

fn next_item<'a>(cursor: &mut ListCursor<'a>) -> Result<Rlp<'a>, MessageError> {
    match cursor.next() {
        Some(Ok(item)) => Ok(item),
        Some(Err(_)) => Err(MessageError::Rlp),
        None => Err(MessageError::Shape),
    }
}

fn next_bytes<'a>(cursor: &mut ListCursor<'a>) -> Result<&'a [u8], MessageError> {
    let item = next_item(cursor)?;
    match item.as_bytes() {
        Ok(bytes) => Ok(bytes),
        Err(_) => Err(MessageError::Shape),
    }
}

fn next_u64<'a>(cursor: &mut ListCursor<'a>) -> Result<u64, MessageError> {
    let item = next_item(cursor)?;
    match item.as_u64() {
        Ok(value) => Ok(value),
        Err(_) => Err(MessageError::Shape),
    }
}

fn finish<'a>(cursor: &ListCursor<'a>) -> Result<(), MessageError> {
    if cursor.is_done() {
        Ok(())
    } else {
        Err(MessageError::Shape)
    }
}

fn owned(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    out.extend_from_slice(bytes);
    out
}

pub fn encode_nodes_raw(id: &RequestId, total: u64, records: &[&[u8]], out: &mut Vec<u8>) {
    out.push(TYPE_NODES);
    let outer = rlp::begin_list(out);
    rlp::encode_bytes(out, id.as_slice());
    rlp::encode_u64(out, total);
    let inner = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < records.len() {
        out.extend_from_slice(records[index]);
        index += 1;
    }
    rlp::end_list(out, inner);
    rlp::end_list(out, outer);
}

impl Message {
    pub fn request_id(&self) -> RequestId {
        match self {
            Message::Ping { id, .. } => *id,
            Message::Pong { id, .. } => *id,
            Message::FindNode { id, .. } => *id,
            Message::Nodes { id, .. } => *id,
            Message::TalkRequest { id, .. } => *id,
            Message::TalkResponse { id, .. } => *id,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Message::Ping { id, enr_seq } => {
                out.push(TYPE_PING);
                let list = rlp::begin_list(out);
                rlp::encode_bytes(out, id.as_slice());
                rlp::encode_u64(out, *enr_seq);
                rlp::end_list(out, list);
            }
            Message::Pong { id, enr_seq, ip, port } => {
                out.push(TYPE_PONG);
                let list = rlp::begin_list(out);
                rlp::encode_bytes(out, id.as_slice());
                rlp::encode_u64(out, *enr_seq);
                let mut address: Vec<u8> = Vec::with_capacity(16);
                ip.append_to(&mut address);
                rlp::encode_bytes(out, address.as_slice());
                rlp::encode_u64(out, *port as u64);
                rlp::end_list(out, list);
            }
            Message::FindNode { id, distances } => {
                out.push(TYPE_FINDNODE);
                let list = rlp::begin_list(out);
                rlp::encode_bytes(out, id.as_slice());
                let inner = rlp::begin_list(out);
                let mut index: usize = 0;
                while index < distances.len() {
                    rlp::encode_u64(out, distances[index] as u64);
                    index += 1;
                }
                rlp::end_list(out, inner);
                rlp::end_list(out, list);
            }
            Message::Nodes { id, total, records } => {
                let mut raws: Vec<&[u8]> = Vec::with_capacity(records.len());
                let mut index: usize = 0;
                while index < records.len() {
                    raws.push(records[index].raw());
                    index += 1;
                }
                encode_nodes_raw(id, *total, raws.as_slice(), out);
            }
            Message::TalkRequest { id, protocol, payload } => {
                out.push(TYPE_TALKREQ);
                let list = rlp::begin_list(out);
                rlp::encode_bytes(out, id.as_slice());
                rlp::encode_bytes(out, protocol.as_slice());
                rlp::encode_bytes(out, payload.as_slice());
                rlp::end_list(out, list);
            }
            Message::TalkResponse { id, payload } => {
                out.push(TYPE_TALKRESP);
                let list = rlp::begin_list(out);
                rlp::encode_bytes(out, id.as_slice());
                rlp::encode_bytes(out, payload.as_slice());
                rlp::end_list(out, list);
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Message, MessageError> {
        if bytes.len() == 0 {
            return Err(MessageError::Empty);
        }
        let kind = bytes[0];
        if kind < TYPE_PING || kind > TYPE_TALKRESP {
            return Err(MessageError::UnknownType);
        }
        let body = match rlp::decode_exact(&bytes[1..]) {
            Ok(item) => item,
            Err(_) => return Err(MessageError::Rlp),
        };
        let mut cursor = match body.items() {
            Ok(items) => items,
            Err(_) => return Err(MessageError::Shape),
        };
        let id = match RequestId::from_slice(next_bytes(&mut cursor)?) {
            Some(value) => value,
            None => return Err(MessageError::RequestId),
        };
        if kind == TYPE_PING {
            let enr_seq = next_u64(&mut cursor)?;
            finish(&cursor)?;
            return Ok(Message::Ping { id: id, enr_seq: enr_seq });
        }
        if kind == TYPE_PONG {
            let enr_seq = next_u64(&mut cursor)?;
            let ip = match Ip::from_slice(next_bytes(&mut cursor)?) {
                Some(address) => address,
                None => return Err(MessageError::Address),
            };
            let port = next_u64(&mut cursor)?;
            if port > 0xffff {
                return Err(MessageError::Port);
            }
            finish(&cursor)?;
            return Ok(Message::Pong { id: id, enr_seq: enr_seq, ip: ip, port: port as u16 });
        }
        if kind == TYPE_FINDNODE {
            let list = next_item(&mut cursor)?;
            let mut inner = match list.items() {
                Ok(items) => items,
                Err(_) => return Err(MessageError::Shape),
            };
            let mut distances: Vec<u16> = Vec::new();
            while !inner.is_done() {
                let distance = next_u64(&mut inner)?;
                if distance > MAX_DISTANCE as u64 || distances.len() >= MAX_DISTANCES {
                    return Err(MessageError::Distance);
                }
                distances.push(distance as u16);
            }
            finish(&cursor)?;
            return Ok(Message::FindNode { id: id, distances: distances });
        }
        if kind == TYPE_NODES {
            let total = next_u64(&mut cursor)?;
            let list = next_item(&mut cursor)?;
            let mut inner = match list.items() {
                Ok(items) => items,
                Err(_) => return Err(MessageError::Shape),
            };
            let mut records: Vec<Enr> = Vec::new();
            while !inner.is_done() {
                let item = next_item(&mut inner)?;
                match Enr::decode(item.raw()) {
                    Ok(record) => records.push(record),
                    Err(_) => return Err(MessageError::Record),
                }
            }
            finish(&cursor)?;
            return Ok(Message::Nodes { id: id, total: total, records: records });
        }
        if kind == TYPE_TALKREQ {
            let protocol = owned(next_bytes(&mut cursor)?);
            let payload = owned(next_bytes(&mut cursor)?);
            finish(&cursor)?;
            return Ok(Message::TalkRequest { id: id, protocol: protocol, payload: payload });
        }
        let payload = owned(next_bytes(&mut cursor)?);
        finish(&cursor)?;
        Ok(Message::TalkResponse { id: id, payload: payload })
    }
}
