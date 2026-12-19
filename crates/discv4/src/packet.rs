use keccak::keccak256;
use rlp::ListCursor;
use rlp::Rlp;

pub const MAX_PACKET_BYTES: usize = 1280;
pub const HASH_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 65;
pub const HEAD_BYTES: usize = HASH_BYTES + SIGNATURE_BYTES;
pub const MAX_NEIGHBORS_PER_PACKET: usize = 12;
pub const PROTOCOL_VERSION: u64 = 4;

pub const PING: u8 = 1;
pub const PONG: u8 = 2;
pub const FIND_NODE: u8 = 3;
pub const NEIGHBORS: u8 = 4;
pub const ENR_REQUEST: u8 = 5;
pub const ENR_RESPONSE: u8 = 6;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    TooShort,
    TooLarge,
    HashMismatch,
    InvalidSignature,
    UnknownType(u8),
    Rlp(rlp::Error),
    MissingField,
    InvalidAddress,
    InvalidPort,
    InvalidKey,
    InvalidSecret,
}

fn rlp_error(error: rlp::Error) -> Error {
    Error::Rlp(error)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Endpoint {
    pub ip: [u8; 16],
    pub ip_len: u8,
    pub udp: u16,
    pub tcp: u16,
}

impl Endpoint {
    pub fn v4(ip: [u8; 4], udp: u16, tcp: u16) -> Endpoint {
        let mut bytes = [0u8; 16];
        bytes[0] = ip[0];
        bytes[1] = ip[1];
        bytes[2] = ip[2];
        bytes[3] = ip[3];
        Endpoint { ip: bytes, ip_len: 4, udp: udp, tcp: tcp }
    }

    pub fn v6(ip: [u8; 16], udp: u16, tcp: u16) -> Endpoint {
        Endpoint { ip: ip, ip_len: 16, udp: udp, tcp: tcp }
    }

    pub fn from_ip_slice(ip: &[u8], udp: u16, tcp: u16) -> Option<Endpoint> {
        if ip.len() != 4 && ip.len() != 16 {
            return None;
        }
        let mut bytes = [0u8; 16];
        let mut i: usize = 0;
        while i < ip.len() {
            bytes[i] = ip[i];
            i += 1;
        }
        Some(Endpoint { ip: bytes, ip_len: ip.len() as u8, udp: udp, tcp: tcp })
    }

    pub fn ip_bytes(&self) -> &[u8] {
        &self.ip[0..(self.ip_len as usize)]
    }

    pub fn same_udp_address(&self, other: &Endpoint) -> bool {
        self.ip_len == other.ip_len && self.ip == other.ip && self.udp == other.udp
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Node {
    pub endpoint: Endpoint,
    pub key: [u8; 64],
}

impl Node {
    pub fn id(&self) -> [u8; 32] {
        keccak::keccak256_64(&self.key)
    }
}

#[derive(Clone, Copy)]
pub struct NodeCursor<'a> {
    payload: &'a [u8],
    at: usize,
}

impl<'a> NodeCursor<'a> {
    pub fn next(&mut self) -> Option<Result<Node, Error>> {
        if self.at >= self.payload.len() {
            return None;
        }
        match rlp::decode_prefix(self.payload, self.at) {
            Ok((item, end)) => {
                self.at = end;
                Some(decode_node(&item))
            }
            Err(error) => {
                self.at = self.payload.len();
                Some(Err(Error::Rlp(error)))
            }
        }
    }
}

#[derive(Clone, Copy)]
pub enum Message<'a> {
    Ping { version: u64, from: Endpoint, to: Endpoint, expiration: u64, enr_sequence: Option<u64> },
    Pong { to: Endpoint, ping_hash: [u8; 32], expiration: u64, enr_sequence: Option<u64> },
    FindNode { target: [u8; 64], expiration: u64 },
    Neighbors { nodes: NodeCursor<'a>, expiration: u64 },
    EnrRequest { expiration: u64 },
    EnrResponse { request_hash: [u8; 32], record: &'a [u8] },
}

#[derive(Clone, Copy)]
pub struct Packet<'a> {
    pub hash: [u8; 32],
    pub sender: [u8; 64],
    pub message: Message<'a>,
}

fn required<'a>(cursor: &mut ListCursor<'a>) -> Result<Rlp<'a>, Error> {
    match cursor.next() {
        None => Err(Error::MissingField),
        Some(Err(error)) => Err(Error::Rlp(error)),
        Some(Ok(item)) => Ok(item),
    }
}

fn optional_u64<'a>(cursor: &mut ListCursor<'a>) -> Result<Option<u64>, Error> {
    match cursor.next() {
        None => Ok(None),
        Some(Err(error)) => Err(Error::Rlp(error)),
        Some(Ok(item)) => {
            if item.is_list() {
                return Ok(None);
            }
            match item.as_u64() {
                Ok(value) => Ok(Some(value)),
                Err(_) => Ok(None),
            }
        }
    }
}

fn port_of<'a>(item: &Rlp<'a>) -> Result<u16, Error> {
    let value = item.as_u64().map_err(rlp_error)?;
    if value > 0xffff {
        return Err(Error::InvalidPort);
    }
    Ok(value as u16)
}

fn endpoint_fields<'a>(cursor: &mut ListCursor<'a>) -> Result<Endpoint, Error> {
    let ip_item = required(cursor)?;
    let ip = ip_item.as_bytes().map_err(rlp_error)?;
    let udp = port_of(&required(cursor)?)?;
    let tcp = port_of(&required(cursor)?)?;
    match Endpoint::from_ip_slice(ip, udp, tcp) {
        Some(endpoint) => Ok(endpoint),
        None => Err(Error::InvalidAddress),
    }
}

fn decode_endpoint<'a>(item: &Rlp<'a>) -> Result<Endpoint, Error> {
    let mut cursor = item.items().map_err(rlp_error)?;
    endpoint_fields(&mut cursor)
}

fn decode_node<'a>(item: &Rlp<'a>) -> Result<Node, Error> {
    let mut cursor = item.items().map_err(rlp_error)?;
    let endpoint = endpoint_fields(&mut cursor)?;
    let key_item = required(&mut cursor)?;
    let key_bytes = key_item.as_bytes().map_err(rlp_error)?;
    if key_bytes.len() != 64 {
        return Err(Error::InvalidKey);
    }
    let mut key = [0u8; 64];
    key.copy_from_slice(key_bytes);
    Ok(Node { endpoint: endpoint, key: key })
}

fn hash_of<'a>(item: &Rlp<'a>) -> Result<[u8; 32], Error> {
    item.as_hash().map_err(rlp_error)
}

pub fn decode<'a>(datagram: &'a [u8]) -> Result<Packet<'a>, Error> {
    if datagram.len() > MAX_PACKET_BYTES {
        return Err(Error::TooLarge);
    }
    if datagram.len() < HEAD_BYTES + 2 {
        return Err(Error::TooShort);
    }
    let signed = &datagram[HASH_BYTES..];
    let hash = keccak256(signed);
    if hash.as_slice() != &datagram[0..HASH_BYTES] {
        return Err(Error::HashMismatch);
    }
    let typed = &datagram[HEAD_BYTES..];
    let digest = keccak256(typed);
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&datagram[HASH_BYTES..HASH_BYTES + 32]);
    s.copy_from_slice(&datagram[HASH_BYTES + 32..HASH_BYTES + 64]);
    let recovery_id = datagram[HASH_BYTES + 64];
    let sender = match secp256k1::recover_pubkey(&digest, &r, &s, recovery_id) {
        Some(key) => key,
        None => return Err(Error::InvalidSignature),
    };
    let kind = typed[0];
    let (body, _) = rlp::decode_prefix(typed, 1).map_err(rlp_error)?;
    let mut fields = body.items().map_err(rlp_error)?;
    let message = match kind {
        PING => {
            let version = required(&mut fields)?.as_u64().map_err(rlp_error)?;
            let from = decode_endpoint(&required(&mut fields)?)?;
            let to = decode_endpoint(&required(&mut fields)?)?;
            let expiration = required(&mut fields)?.as_u64().map_err(rlp_error)?;
            let enr_sequence = optional_u64(&mut fields)?;
            Message::Ping { version: version, from: from, to: to, expiration: expiration, enr_sequence: enr_sequence }
        }
        PONG => {
            let to = decode_endpoint(&required(&mut fields)?)?;
            let ping_hash = hash_of(&required(&mut fields)?)?;
            let expiration = required(&mut fields)?.as_u64().map_err(rlp_error)?;
            let enr_sequence = optional_u64(&mut fields)?;
            Message::Pong { to: to, ping_hash: ping_hash, expiration: expiration, enr_sequence: enr_sequence }
        }
        FIND_NODE => {
            let target_item = required(&mut fields)?;
            let target_bytes = target_item.as_bytes().map_err(rlp_error)?;
            if target_bytes.len() != 64 {
                return Err(Error::InvalidKey);
            }
            let mut target = [0u8; 64];
            target.copy_from_slice(target_bytes);
            let expiration = required(&mut fields)?.as_u64().map_err(rlp_error)?;
            Message::FindNode { target: target, expiration: expiration }
        }
        NEIGHBORS => {
            let list = required(&mut fields)?;
            if !list.is_list() {
                return Err(Error::Rlp(rlp::Error::ExpectedList));
            }
            let nodes = NodeCursor { payload: list.payload(), at: 0 };
            let mut check = nodes;
            loop {
                match check.next() {
                    None => break,
                    Some(Err(error)) => return Err(error),
                    Some(Ok(_)) => {}
                }
            }
            let expiration = required(&mut fields)?.as_u64().map_err(rlp_error)?;
            Message::Neighbors { nodes: nodes, expiration: expiration }
        }
        ENR_REQUEST => {
            let expiration = required(&mut fields)?.as_u64().map_err(rlp_error)?;
            Message::EnrRequest { expiration: expiration }
        }
        ENR_RESPONSE => {
            let request_hash = hash_of(&required(&mut fields)?)?;
            let record = required(&mut fields)?;
            if !record.is_list() {
                return Err(Error::Rlp(rlp::Error::ExpectedList));
            }
            Message::EnrResponse { request_hash: request_hash, record: record.raw() }
        }
        other => return Err(Error::UnknownType(other)),
    };
    Ok(Packet { hash: hash, sender: sender, message: message })
}

fn begin(out: &mut Vec<u8>, kind: u8) -> rlp::ListMarker {
    out.clear();
    let mut i: usize = 0;
    while i < HEAD_BYTES {
        out.push(0);
        i += 1;
    }
    out.push(kind);
    rlp::begin_list(out)
}

fn seal(secret: &[u8; 32], out: &mut Vec<u8>, marker: rlp::ListMarker) -> Result<[u8; 32], Error> {
    rlp::end_list(out, marker);
    if out.len() > MAX_PACKET_BYTES {
        return Err(Error::TooLarge);
    }
    let digest = keccak256(&out.as_slice()[HEAD_BYTES..]);
    let (signature, recovery_id) = match secp256k1::sign_recoverable(secret, &digest) {
        Some(signed) => signed,
        None => return Err(Error::InvalidSecret),
    };
    let bytes = out.as_mut_slice();
    bytes[HASH_BYTES..HASH_BYTES + 64].copy_from_slice(&signature);
    bytes[HASH_BYTES + 64] = recovery_id;
    let hash = keccak256(&bytes[HASH_BYTES..]);
    bytes[0..HASH_BYTES].copy_from_slice(&hash);
    Ok(hash)
}

fn put_endpoint_fields(out: &mut Vec<u8>, endpoint: &Endpoint) {
    rlp::encode_bytes(out, endpoint.ip_bytes());
    rlp::encode_u64(out, endpoint.udp as u64);
    rlp::encode_u64(out, endpoint.tcp as u64);
}

fn put_endpoint(out: &mut Vec<u8>, endpoint: &Endpoint) {
    let marker = rlp::begin_list(out);
    put_endpoint_fields(out, endpoint);
    rlp::end_list(out, marker);
}

pub fn encode_ping(
    secret: &[u8; 32],
    from: &Endpoint,
    to: &Endpoint,
    expiration: u64,
    enr_sequence: Option<u64>,
    out: &mut Vec<u8>,
) -> Result<[u8; 32], Error> {
    let marker = begin(out, PING);
    rlp::encode_u64(out, PROTOCOL_VERSION);
    put_endpoint(out, from);
    put_endpoint(out, to);
    rlp::encode_u64(out, expiration);
    match enr_sequence {
        Some(sequence) => rlp::encode_u64(out, sequence),
        None => {}
    }
    seal(secret, out, marker)
}

pub fn encode_pong(
    secret: &[u8; 32],
    to: &Endpoint,
    ping_hash: &[u8; 32],
    expiration: u64,
    enr_sequence: Option<u64>,
    out: &mut Vec<u8>,
) -> Result<[u8; 32], Error> {
    let marker = begin(out, PONG);
    put_endpoint(out, to);
    rlp::encode_bytes(out, ping_hash);
    rlp::encode_u64(out, expiration);
    match enr_sequence {
        Some(sequence) => rlp::encode_u64(out, sequence),
        None => {}
    }
    seal(secret, out, marker)
}

pub fn encode_find_node(secret: &[u8; 32], target: &[u8; 64], expiration: u64, out: &mut Vec<u8>) -> Result<[u8; 32], Error> {
    let marker = begin(out, FIND_NODE);
    rlp::encode_bytes(out, target);
    rlp::encode_u64(out, expiration);
    seal(secret, out, marker)
}

pub fn encode_neighbors(secret: &[u8; 32], nodes: &[Node], expiration: u64, out: &mut Vec<u8>) -> Result<[u8; 32], Error> {
    let marker = begin(out, NEIGHBORS);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < nodes.len() {
        let entry = rlp::begin_list(out);
        put_endpoint_fields(out, &nodes[index].endpoint);
        rlp::encode_bytes(out, &nodes[index].key);
        rlp::end_list(out, entry);
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::encode_u64(out, expiration);
    seal(secret, out, marker)
}

pub fn encode_enr_request(secret: &[u8; 32], expiration: u64, out: &mut Vec<u8>) -> Result<[u8; 32], Error> {
    let marker = begin(out, ENR_REQUEST);
    rlp::encode_u64(out, expiration);
    seal(secret, out, marker)
}

pub fn encode_enr_response(
    secret: &[u8; 32],
    request_hash: &[u8; 32],
    record: &[u8],
    out: &mut Vec<u8>,
) -> Result<[u8; 32], Error> {
    let marker = begin(out, ENR_RESPONSE);
    rlp::encode_bytes(out, request_hash);
    out.extend_from_slice(record);
    seal(secret, out, marker)
}
