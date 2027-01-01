use discv5::Enr;
use keyops::KeyOps;
use crate::peer::PeerId;
use gossipsub::protobuf;

const OPSTACK_KEY: &[u8] = b"opstack";
const FORK_KEY: &[u8] = b"eth2";
const NEXT_FORK_KEY: &[u8] = b"nfd";
const CUSTODY_KEY: &[u8] = b"cgc";
const ATTESTATION_KEY: &[u8] = b"attnets";
const SYNC_KEY: &[u8] = b"syncnets";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpStack {
    pub chain_id: u64,
    pub version: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dialable {
    pub peer: PeerId,
    pub ip: [u8; 4],
    pub port: u16,
}

pub fn decode_opstack(value: &[u8]) -> Option<OpStack> {
    let (chain_id, rest) = protobuf::read_varint(value)?;
    let (version, _) = protobuf::read_varint(rest)?;
    Some(OpStack { chain_id, version })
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
}

pub fn weight(record: &Enr) -> u64 {
    record.get_bytes(CUSTODY_KEY).map_or(0, |value| value.iter().take(8).fold(0, |total, byte| total << 8 | *byte as u64))
}

impl Chain {
    fn holds(&self, record: &Enr) -> bool {
        match self {
            Chain::OpStack(chain_id) => record.get_bytes(OPSTACK_KEY).and_then(decode_opstack) == Some(OpStack { chain_id: *chain_id, version: 0 }),
            Chain::Beacon(beacon) => record.get_bytes(FORK_KEY).is_some_and(|value| value.len() == 16 && value.first_chunk::<4>() == beacon.fork_id.first_chunk::<4>()),
        }
    }
}

pub fn dialable<K: KeyOps>(record: &Enr, chain: &Chain) -> Option<Dialable> {
    if !chain.holds(record) {
        return None;
    }
    let (ip, port) = (record.ip4()?, record.tcp4().filter(|port| *port != 0)?);
    Some(Dialable { peer: PeerId(K::compress(record.public_key())?), ip, port })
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

pub fn sign_local<K: KeyOps>(secret: &[u8; 32], seq: u64, chain: &Chain, address: Option<([u8; 4], u16, u16)>) -> Option<Enr> {
    let mut pairs: Vec<(&[u8], Vec<u8>)> = Vec::new();
    match chain {
        Chain::OpStack(chain_id) => {
            let mut plain: Vec<u8> = Vec::new();
            protobuf::put_varint(&mut plain, *chain_id);
            plain.push(0);
            pairs.push((OPSTACK_KEY, wrapped(&plain)));
        }
        Chain::Beacon(beacon) => {
            pairs.push((ATTESTATION_KEY, wrapped(&[0u8; 8])));
            pairs.push((CUSTODY_KEY, wrapped_number(beacon.custody)));
            pairs.push((FORK_KEY, wrapped(&beacon.fork_id)));
            pairs.push((NEXT_FORK_KEY, wrapped(&beacon.next_digest)));
            pairs.push((SYNC_KEY, wrapped(&[0u8; 1])));
        }
    }
    if let Some((ip, udp, tcp)) = address {
        pairs.push((b"ip", wrapped(&ip)));
        pairs.push((b"tcp", wrapped_number(tcp as u64)));
        pairs.push((b"udp", wrapped_number(udp as u64)));
    }
    let pairs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(name, value)| (*name, value.as_slice())).collect();
    Enr::sign_by::<K>(secret, seq, &pairs).ok()
}
