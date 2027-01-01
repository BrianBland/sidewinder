use beacon::config::Fork;
use beacon::config::Network;
use beaconwire::wire::MAX_PAYLOAD_BYTES;

pub const COLUMN_SIDECAR_FIXED: usize = 1024;
pub const COLUMN_SIDECAR_PER_BLOB: usize = 2144;
const MAX_VOTERS: usize = 131_072;
pub const KINDS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Block,
    Aggregate,
    Column(u8),
    Payload,
    PayloadAttestation,
}

fn numbered(prefix: &[u8], number: u8) -> Vec<u8> {
    let mut name: Vec<u8> = Vec::with_capacity(prefix.len() + 3);
    name.extend_from_slice(prefix);
    if number >= 100 {
        name.push(b'0' + number / 100);
    }
    if number >= 10 {
        name.push(b'0' + number / 10 % 10);
    }
    name.push(b'0' + number % 10);
    name
}

fn plain(name: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(name.len());
    out.extend_from_slice(name);
    out
}

impl Kind {
    pub fn name(self) -> Vec<u8> {
        match self {
            Kind::Block => plain(b"beacon_block"),
            Kind::Aggregate => plain(b"beacon_aggregate_and_proof"),
            Kind::Column(subnet) => numbered(b"data_column_sidecar_", subnet),
            Kind::Payload => plain(b"execution_payload"),
            Kind::PayloadAttestation => plain(b"payload_attestation_message"),
        }
    }

    pub fn since(self) -> Fork {
        match self {
            Kind::Payload | Kind::PayloadAttestation => Fork::Gloas,
            Kind::Column(_) | Kind::Block | Kind::Aggregate => Fork::Fulu,
        }
    }

    pub fn most_bytes(self, network: &Network) -> usize {
        let blobs = network.most_blobs() as usize;
        match self {
            Kind::Block | Kind::Payload => MAX_PAYLOAD_BYTES,
            Kind::Aggregate => 512 + MAX_VOTERS / 8,
            Kind::Column(_) => COLUMN_SIDECAR_FIXED.saturating_add(COLUMN_SIDECAR_PER_BLOB.saturating_mul(blobs)),
            Kind::PayloadAttestation => 146,
        }
    }

    pub fn least_bytes(self) -> usize {
        match self {
            Kind::Block => 184,
            Kind::Aggregate => 400,
            Kind::Column(_) => 56,
            Kind::Payload => 100,
            Kind::PayloadAttestation => 146,
        }
    }

    pub fn index(self) -> usize {
        match self {
            Kind::Block => 0,
            Kind::Aggregate => 1,
            Kind::Column(_) => 2,
            Kind::Payload => 3,
            Kind::PayloadAttestation => 4,
        }
    }
}

pub fn common(fork: Fork) -> Vec<Kind> {
    let mut kinds: Vec<Kind> = Vec::with_capacity(4);
    kinds.extend_from_slice(&[Kind::Block, Kind::Aggregate]);
    if fork.is_gloas() {
        kinds.extend_from_slice(&[Kind::Payload, Kind::PayloadAttestation]);
    }
    kinds
}
