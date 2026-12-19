use discv5::Enr;
use discv5::EnrError;
use multiaddr::PeerId;

pub const OPSTACK_KEY: &[u8] = b"opstack";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpStack {
    pub chain_id: u64,
    pub version: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dialable {
    pub node_id: [u8; 32],
    pub peer: PeerId,
    pub ip: [u8; 4],
    pub port: u16,
}

pub fn decode_opstack(value: &[u8]) -> Option<OpStack> {
    let (chain_id, next) = match protobuf::read_varint(value, 0) {
        Ok(found) => found,
        Err(_) => return None,
    };
    let (version, _) = match protobuf::read_varint(value, next) {
        Ok(found) => found,
        Err(_) => return None,
    };
    Some(OpStack { chain_id: chain_id, version: version })
}

pub fn encode_opstack(chain_id: u64, out: &mut Vec<u8>) {
    protobuf::put_varint(out, chain_id);
    protobuf::put_varint(out, 0);
}

pub fn opstack(record: &Enr) -> Option<OpStack> {
    match record.get_bytes(OPSTACK_KEY) {
        Some(value) => decode_opstack(value),
        None => None,
    }
}

pub fn is_chain(record: &Enr, chain_id: u64) -> bool {
    match opstack(record) {
        Some(found) => found.chain_id == chain_id && found.version == 0,
        None => false,
    }
}

pub fn peer_id(record: &Enr) -> Option<PeerId> {
    match secp256k1::compress_pubkey(record.public_key()) {
        Some(compressed) => Some(PeerId::from_secp256k1(&compressed)),
        None => None,
    }
}

pub fn dialable(record: &Enr, chain_id: u64) -> Option<Dialable> {
    if !is_chain(record, chain_id) {
        return None;
    }
    let ip = match record.ip4() {
        Some(ip) => ip,
        None => return None,
    };
    let port = match record.tcp4() {
        Some(port) => port,
        None => return None,
    };
    if port == 0 {
        return None;
    }
    let peer = match peer_id(record) {
        Some(peer) => peer,
        None => return None,
    };
    Some(Dialable { node_id: *record.node_id(), peer: peer, ip: ip, port: port })
}

pub fn sign_local(
    secret: &[u8; 32],
    seq: u64,
    chain_id: u64,
    address: Option<([u8; 4], u16, u16)>,
) -> Result<Enr, EnrError> {
    let mut opstack_plain: Vec<u8> = Vec::new();
    encode_opstack(chain_id, &mut opstack_plain);
    let mut opstack_value: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut opstack_value, opstack_plain.as_slice());
    match address {
        None => Enr::sign(secret, seq, &[(OPSTACK_KEY, opstack_value.as_slice())]),
        Some((ip, udp, tcp)) => {
            let mut ip_value: Vec<u8> = Vec::new();
            rlp::encode_bytes(&mut ip_value, ip.as_slice());
            let mut udp_value: Vec<u8> = Vec::new();
            rlp::encode_u64(&mut udp_value, udp as u64);
            let mut tcp_value: Vec<u8> = Vec::new();
            rlp::encode_u64(&mut tcp_value, tcp as u64);
            let ip_key: &[u8] = b"ip";
            let udp_key: &[u8] = b"udp";
            let tcp_key: &[u8] = b"tcp";
            Enr::sign(
                secret,
                seq,
                &[
                    (ip_key, ip_value.as_slice()),
                    (OPSTACK_KEY, opstack_value.as_slice()),
                    (tcp_key, tcp_value.as_slice()),
                    (udp_key, udp_value.as_slice()),
                ],
            )
        }
    }
}
