use discv5::Enr;
use discv5::EnrError;
use keyops::KeyOps;
use multiaddr::PeerId;

pub const OPSTACK_KEY: &[u8] = b"opstack";
pub const FORK_KEY: &[u8] = b"eth2";
pub const NEXT_FORK_KEY: &[u8] = b"nfd";
pub const CUSTODY_KEY: &[u8] = b"cgc";
pub const ATTESTATION_KEY: &[u8] = b"attnets";
pub const SYNC_KEY: &[u8] = b"syncnets";
pub const ALL_SYNC_NETS: u8 = 15;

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

pub fn peer_id<K: KeyOps>(record: &Enr) -> Option<PeerId> {
    match K::compress(record.public_key()) {
        Some(compressed) => Some(PeerId::from_secp256k1(&compressed)),
        None => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chain {
    OpStack(u64),
    Beacon(BeaconChain),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeaconChain {
    pub fork_id: [u8; 16],
    pub next_digest: [u8; 4],
    pub custody: u64,
    pub attnets: [u8; 8],
}

pub fn weight(record: &Enr) -> u64 {
    match record.get_bytes(CUSTODY_KEY) {
        Some(value) => {
            let mut total: u64 = 0;
            let mut index: usize = 0;
            while index < value.len() && index < 8 {
                total = total << 8 | value[index] as u64;
                index += 1;
            }
            total
        }
        None => 0,
    }
}

pub fn att_nets(record: &Enr) -> u64 {
    match record.get_bytes(ATTESTATION_KEY) {
        Some(value) if value.len() == 8 => {
            let mut bits: u64 = 0;
            let mut index: usize = 0;
            while index < 8 {
                bits |= (value[index] as u64) << (8 * index);
                index += 1;
            }
            bits
        }
        _ => 0,
    }
}

pub fn sync_nets(record: &Enr) -> u8 {
    match record.get_bytes(SYNC_KEY) {
        Some(value) if value.len() == 1 => value[0] & ALL_SYNC_NETS,
        _ => 0,
    }
}

fn is_on(record: &Enr, chain: &Chain) -> bool {
    match chain {
        Chain::OpStack(chain_id) => is_chain(record, *chain_id),
        Chain::Beacon(beacon) => match record.get_bytes(FORK_KEY) {
            Some(value) => {
                value.len() == 16
                    && value[0] == beacon.fork_id[0]
                    && value[1] == beacon.fork_id[1]
                    && value[2] == beacon.fork_id[2]
                    && value[3] == beacon.fork_id[3]
            }
            None => false,
        },
    }
}

pub fn dialable<K: KeyOps>(record: &Enr, chain_id: u64) -> Option<Dialable> {
    dialable_on::<K>(record, &Chain::OpStack(chain_id))
}

pub fn dialable_on<K: KeyOps>(record: &Enr, chain: &Chain) -> Option<Dialable> {
    if !is_on(record, chain) {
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
    let peer = match peer_id::<K>(record) {
        Some(peer) => peer,
        None => return None,
    };
    Some(Dialable { node_id: *record.node_id(), peer: peer, ip: ip, port: port })
}

fn wrapped(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut out, bytes);
    out
}

fn wrapped_number(value: u64) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_u64(&mut out, value);
    out
}

pub fn sign_local<K: KeyOps>(
    secret: &[u8; 32],
    seq: u64,
    chain: &Chain,
    address: Option<([u8; 4], u16, u16)>,
) -> Result<Enr, EnrError> {
    let mut names: Vec<&[u8]> = Vec::new();
    let mut values: Vec<Vec<u8>> = Vec::new();
    if let Chain::Beacon(beacon) = chain {
        names.push(ATTESTATION_KEY);
        values.push(wrapped(beacon.attnets.as_slice()));
        names.push(CUSTODY_KEY);
        values.push(wrapped_number(beacon.custody));
        names.push(FORK_KEY);
        values.push(wrapped(beacon.fork_id.as_slice()));
    }
    if let Some((ip, _, _)) = address {
        names.push(b"ip");
        values.push(wrapped(ip.as_slice()));
    }
    match chain {
        Chain::OpStack(chain_id) => {
            let mut plain: Vec<u8> = Vec::new();
            encode_opstack(*chain_id, &mut plain);
            names.push(OPSTACK_KEY);
            values.push(wrapped(plain.as_slice()));
        }
        Chain::Beacon(beacon) => {
            names.push(NEXT_FORK_KEY);
            values.push(wrapped(beacon.next_digest.as_slice()));
            names.push(SYNC_KEY);
            values.push(wrapped([0u8; 1].as_slice()));
        }
    }
    if let Some((_, udp, tcp)) = address {
        names.push(b"tcp");
        values.push(wrapped_number(tcp as u64));
        names.push(b"udp");
        values.push(wrapped_number(udp as u64));
    }
    let mut pairs: Vec<(&[u8], &[u8])> = Vec::with_capacity(names.len());
    let mut index: usize = 0;
    while index < names.len() {
        pairs.push((names[index], values[index].as_slice()));
        index += 1;
    }
    Enr::sign_by::<K>(secret, seq, pairs.as_slice())
}
