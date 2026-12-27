use crate::frame::FrameCodec;
use crate::handshake::Secrets;
use crate::Error;
use rlp::ListCursor;
use rlp::Rlp;

pub const HELLO: u64 = 0;
pub const DISCONNECT: u64 = 1;
pub const PING: u64 = 2;
pub const PONG: u64 = 3;
pub const PROTOCOL_VERSION: u64 = 5;
pub const RESERVED_MESSAGE_IDS: u64 = 16;
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub const MOST_GROWTH: usize = 22;

pub const DISCONNECT_REQUESTED: u8 = 0x00;
pub const DISCONNECT_TCP_ERROR: u8 = 0x01;
pub const DISCONNECT_PROTOCOL_BREACH: u8 = 0x02;
pub const DISCONNECT_USELESS_PEER: u8 = 0x03;
pub const DISCONNECT_TOO_MANY_PEERS: u8 = 0x04;
pub const DISCONNECT_ALREADY_CONNECTED: u8 = 0x05;
pub const DISCONNECT_INCOMPATIBLE_VERSION: u8 = 0x06;
pub const DISCONNECT_CLIENT_QUITTING: u8 = 0x08;
pub const DISCONNECT_SUBPROTOCOL: u8 = 0x10;

fn rlp_error(error: rlp::Error) -> Error {
    Error::Rlp(error)
}

fn required<'a>(cursor: &mut ListCursor<'a>) -> Result<Rlp<'a>, Error> {
    match cursor.next() {
        None => Err(Error::MissingField),
        Some(Err(error)) => Err(Error::Rlp(error)),
        Some(Ok(item)) => Ok(item),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Capability<'a> {
    pub name: &'a [u8],
    pub version: u64,
}

#[derive(Clone, Copy)]
pub struct CapabilityCursor<'a> {
    payload: &'a [u8],
    at: usize,
}

fn decode_capability<'a>(item: &Rlp<'a>) -> Result<Capability<'a>, Error> {
    let mut fields = item.items().map_err(rlp_error)?;
    let name = required(&mut fields)?.as_bytes().map_err(rlp_error)?;
    let version = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    Ok(Capability { name: name, version: version })
}

impl<'a> CapabilityCursor<'a> {
    pub fn next(&mut self) -> Option<Result<Capability<'a>, Error>> {
        if self.at >= self.payload.len() {
            return None;
        }
        match rlp::decode_prefix(self.payload, self.at) {
            Ok((item, end)) => {
                self.at = end;
                Some(decode_capability(&item))
            }
            Err(error) => {
                self.at = self.payload.len();
                Some(Err(Error::Rlp(error)))
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Hello<'a> {
    pub protocol_version: u64,
    pub client_id: &'a [u8],
    pub capabilities: CapabilityCursor<'a>,
    pub listen_port: u64,
    pub node_key: [u8; 64],
}

pub fn encode_hello<'a>(client_id: &[u8], capabilities: &[Capability<'a>], listen_port: u16, node_key: &[u8; 64], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, PROTOCOL_VERSION);
    rlp::encode_bytes(out, client_id);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < capabilities.len() {
        let entry = rlp::begin_list(out);
        rlp::encode_bytes(out, capabilities[index].name);
        rlp::encode_u64(out, capabilities[index].version);
        rlp::end_list(out, entry);
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::encode_u64(out, listen_port as u64);
    rlp::encode_bytes(out, node_key);
    rlp::end_list(out, marker);
}

pub fn decode_hello<'a>(data: &'a [u8]) -> Result<Hello<'a>, Error> {
    let (list, _) = rlp::decode_prefix(data, 0).map_err(rlp_error)?;
    let mut fields = list.items().map_err(rlp_error)?;
    let protocol_version = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let client_id = required(&mut fields)?.as_bytes().map_err(rlp_error)?;
    let capability_list = required(&mut fields)?;
    if !capability_list.is_list() {
        return Err(Error::Rlp(rlp::Error::ExpectedList));
    }
    let capabilities = CapabilityCursor { payload: capability_list.payload(), at: 0 };
    let mut check = capabilities;
    loop {
        match check.next() {
            None => break,
            Some(Err(error)) => return Err(error),
            Some(Ok(_)) => {}
        }
    }
    let listen_port = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let key_bytes = required(&mut fields)?.as_bytes().map_err(rlp_error)?;
    if key_bytes.len() != 64 {
        return Err(Error::InvalidKey);
    }
    let mut node_key = [0u8; 64];
    node_key.copy_from_slice(key_bytes);
    Ok(Hello { protocol_version: protocol_version, client_id: client_id, capabilities: capabilities, listen_port: listen_port, node_key: node_key })
}

pub fn encode_disconnect(reason: u8, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, reason as u64);
    rlp::end_list(out, marker);
}

pub fn decode_disconnect(data: &[u8]) -> Result<u8, Error> {
    if data.len() == 0 {
        return Err(Error::InvalidDisconnect);
    }
    let (item, _) = rlp::decode_prefix(data, 0).map_err(rlp_error)?;
    let reason = if item.is_list() {
        let mut fields = item.items().map_err(rlp_error)?;
        required(&mut fields)?.as_u64().map_err(rlp_error)?
    } else {
        item.as_u64().map_err(rlp_error)?
    };
    if reason > 0xff {
        return Err(Error::InvalidDisconnect);
    }
    Ok(reason as u8)
}

#[derive(Clone, Copy)]
pub struct LocalCapability<'a> {
    pub name: &'a [u8],
    pub version: u64,
    pub message_count: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SharedCapability {
    pub local_index: usize,
    pub version: u64,
    pub offset: u64,
    pub message_count: u64,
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

fn sorts_before(left: &[u8], right: &[u8]) -> bool {
    let mut index: usize = 0;
    while index < left.len() && index < right.len() {
        if left[index] != right[index] {
            return left[index] < right[index];
        }
        index += 1;
    }
    left.len() < right.len()
}

fn name_at<'a>(local: &[LocalCapability<'a>], index: usize) -> Option<&'a [u8]> {
    match local.get(index) {
        Some(entry) => Some(entry.name),
        None => None,
    }
}

pub fn negotiate<'a, 'b>(local: &[LocalCapability<'a>], remote: CapabilityCursor<'b>, out: &mut Vec<SharedCapability>) {
    out.clear();
    let mut index: usize = 0;
    while index < local.len() {
        let mut cursor = remote;
        let mut offered = false;
        loop {
            match cursor.next() {
                Some(Ok(capability)) => {
                    if capability.version == local[index].version && same(capability.name, local[index].name) {
                        offered = true;
                        break;
                    }
                }
                Some(Err(_)) => break,
                None => break,
            }
        }
        if offered {
            let mut existing: usize = 0;
            let mut found = false;
            while existing < out.len() {
                let held = match name_at(local, out[existing].local_index) {
                    Some(name) => same(name, local[index].name),
                    None => false,
                };
                if held {
                    found = true;
                    if local[index].version > out[existing].version {
                        out[existing].local_index = index;
                        out[existing].version = local[index].version;
                        out[existing].message_count = local[index].message_count;
                    }
                }
                existing += 1;
            }
            if !found {
                let mut slot = out.len();
                while slot > 0 {
                    let earlier = match name_at(local, out[slot - 1].local_index) {
                        Some(name) => sorts_before(local[index].name, name),
                        None => false,
                    };
                    if !earlier {
                        break;
                    }
                    slot -= 1;
                }
                out.insert(
                    slot,
                    SharedCapability { local_index: index, version: local[index].version, offset: 0, message_count: local[index].message_count },
                );
            }
        }
        index += 1;
    }
    let mut offset = RESERVED_MESSAGE_IDS;
    let mut position: usize = 0;
    while position < out.len() {
        out[position].offset = offset;
        offset = offset.saturating_add(out[position].message_count);
        position += 1;
    }
}

pub fn route(shared: &[SharedCapability], message_id: u64) -> Option<(usize, u64)> {
    let mut index: usize = 0;
    while index < shared.len() {
        let first = shared[index].offset;
        if message_id >= first && message_id - first < shared[index].message_count {
            return Some((index, message_id - first));
        }
        index += 1;
    }
    None
}

pub fn split_message(payload: &[u8]) -> Result<(u64, &[u8]), Error> {
    if payload.len() == 0 {
        return Err(Error::InvalidMessageId);
    }
    let first = payload[0];
    if first == 0x80 {
        Ok((0, &payload[1..]))
    } else if first < 0x80 && first != 0 {
        Ok((first as u64, &payload[1..]))
    } else {
        Err(Error::InvalidMessageId)
    }
}

pub struct Session {
    codec: FrameCodec,
    compression: bool,
    scratch: Vec<u8>,
}

impl Session {
    pub fn new(secrets: &Secrets) -> Session {
        Session { codec: FrameCodec::new(secrets), compression: false, scratch: Vec::new() }
    }

    pub fn enable_compression(&mut self) {
        self.compression = true;
    }

    pub fn compression(&self) -> bool {
        self.compression
    }

    pub fn write_message(&mut self, message_id: u64, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if message_id >= 0x80 {
            return Err(Error::InvalidMessageId);
        }
        if data.len() > MAX_MESSAGE_BYTES {
            return Err(Error::MessageTooLarge);
        }
        let start = self.codec.begin_frame(out);
        rlp::encode_u64(out, message_id);
        if self.compression {
            match snappy::compress(data, &mut self.scratch) {
                Ok(_) => {}
                Err(error) => {
                    out.truncate(start);
                    return Err(Error::Snappy(error));
                }
            }
            out.extend_from_slice(self.scratch.as_slice());
        } else {
            out.extend_from_slice(data);
        }
        self.codec.finish_frame(out, start)
    }

    pub fn write_packed(&mut self, message_id: u64, packed: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if message_id >= 0x80 {
            return Err(Error::InvalidMessageId);
        }
        match snappy::decompressed_len(packed) {
            Ok(len) => {
                if len > MAX_MESSAGE_BYTES {
                    return Err(Error::MessageTooLarge);
                }
            }
            Err(error) => return Err(Error::Snappy(error)),
        }
        let start = self.codec.begin_frame(out);
        rlp::encode_u64(out, message_id);
        if self.compression {
            out.extend_from_slice(packed);
        } else {
            match snappy::decompress(packed, MAX_MESSAGE_BYTES, &mut self.scratch) {
                Ok(_) => {}
                Err(error) => {
                    out.truncate(start);
                    return Err(Error::Snappy(error));
                }
            }
            out.extend_from_slice(self.scratch.as_slice());
        }
        self.codec.finish_frame(out, start)
    }

    pub fn read_header(&mut self, header: &mut [u8; 32]) -> Result<usize, Error> {
        self.codec.read_header(header)
    }

    pub fn read_body(&mut self, body: &mut [u8], payload_len: usize, data: &mut Vec<u8>) -> Result<u64, Error> {
        self.codec.read_body(body, payload_len)?;
        let payload = match body.get(0..payload_len) {
            Some(payload) => payload,
            None => return Err(Error::InvalidFrameHeader),
        };
        let (message_id, encoded) = split_message(payload)?;
        if self.compression {
            let most = encoded.len().saturating_mul(MOST_GROWTH);
            match snappy::decompress(encoded, if most < MAX_MESSAGE_BYTES { most } else { MAX_MESSAGE_BYTES }, data) {
                Ok(_) => {}
                Err(error) => return Err(Error::Snappy(error)),
            }
        } else {
            data.clear();
            data.extend_from_slice(encoded);
        }
        Ok(message_id)
    }
}
