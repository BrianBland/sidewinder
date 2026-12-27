use beacon::config::Fork;
use beacon::config::Network;
use beaconwire::wire::MAX_PAYLOAD_BYTES;

pub const COLUMN_SIDECAR_FIXED: usize = 1024;
pub const COLUMN_SIDECAR_PER_BLOB: usize = 2144;
const MAX_COMMITMENTS: usize = 4096;
const MAX_VOTERS: usize = 131_072;
pub const KINDS: usize = 13;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Block,
    Aggregate,
    Attestation(u8),
    Exit,
    ProposerSlashing,
    AttesterSlashing,
    BlsChange,
    Contribution,
    Column(u8),
    Payload,
    PayloadAttestation,
    Bid,
    Preferences,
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
            Kind::Attestation(subnet) => numbered(b"beacon_attestation_", subnet),
            Kind::Exit => plain(b"voluntary_exit"),
            Kind::ProposerSlashing => plain(b"proposer_slashing"),
            Kind::AttesterSlashing => plain(b"attester_slashing"),
            Kind::BlsChange => plain(b"bls_to_execution_change"),
            Kind::Contribution => plain(b"sync_committee_contribution_and_proof"),
            Kind::Column(subnet) => numbered(b"data_column_sidecar_", subnet),
            Kind::Payload => plain(b"execution_payload"),
            Kind::PayloadAttestation => plain(b"payload_attestation_message"),
            Kind::Bid => plain(b"execution_payload_bid"),
            Kind::Preferences => plain(b"proposer_preferences"),
        }
    }

    pub fn since(self) -> Fork {
        match self {
            Kind::Payload | Kind::PayloadAttestation | Kind::Bid | Kind::Preferences => Fork::Gloas,
            Kind::Column(_) => Fork::Fulu,
            _ => Fork::Electra,
        }
    }

    pub fn most_bytes(self, network: &Network) -> usize {
        let blobs = network.most_blobs() as usize;
        match self {
            Kind::Block | Kind::Payload => MAX_PAYLOAD_BYTES,
            Kind::Aggregate => 512 + MAX_VOTERS / 8,
            Kind::Attestation(_) => 240,
            Kind::Exit => 112,
            Kind::ProposerSlashing => 416,
            Kind::AttesterSlashing => 512 + 2 * 8 * MAX_VOTERS,
            Kind::BlsChange => 172,
            Kind::Contribution => 360,
            Kind::Column(_) => COLUMN_SIDECAR_FIXED.saturating_add(COLUMN_SIDECAR_PER_BLOB.saturating_mul(blobs)),
            Kind::PayloadAttestation => 146,
            Kind::Bid => 512 + 48 * MAX_COMMITMENTS,
            Kind::Preferences => 172,
        }
    }

    pub fn least_bytes(self) -> usize {
        match self {
            Kind::Block => 184,
            Kind::Aggregate => 400,
            Kind::AttesterSlashing => 400,
            Kind::Column(_) => 56,
            Kind::Payload => 100,
            Kind::Bid => 300,
            Kind::PayloadAttestation => 146,
            Kind::Preferences => 172,
            fixed => fixed.most_bytes_fixed(),
        }
    }

    fn most_bytes_fixed(self) -> usize {
        match self {
            Kind::Attestation(_) => 240,
            Kind::Exit => 112,
            Kind::ProposerSlashing => 416,
            Kind::BlsChange => 172,
            Kind::Contribution => 360,
            _ => 0,
        }
    }

    pub fn index(self) -> usize {
        match self {
            Kind::Block => 0,
            Kind::Aggregate => 1,
            Kind::Attestation(_) => 2,
            Kind::Exit => 3,
            Kind::ProposerSlashing => 4,
            Kind::AttesterSlashing => 5,
            Kind::BlsChange => 6,
            Kind::Contribution => 7,
            Kind::Column(_) => 8,
            Kind::Payload => 9,
            Kind::PayloadAttestation => 10,
            Kind::Bid => 11,
            Kind::Preferences => 12,
        }
    }

    pub fn is_heavy(self) -> bool {
        match self {
            Kind::Block | Kind::Payload | Kind::Column(_) => true,
            _ => false,
        }
    }
}

pub fn common(fork: Fork) -> Vec<Kind> {
    let mut kinds: Vec<Kind> = Vec::with_capacity(12);
    kinds.extend_from_slice(&[
        Kind::Block,
        Kind::Aggregate,
        Kind::Exit,
        Kind::ProposerSlashing,
        Kind::AttesterSlashing,
        Kind::BlsChange,
        Kind::Contribution,
    ]);
    if fork.at_least(Fork::Gloas) {
        kinds.extend_from_slice(&[Kind::Payload, Kind::PayloadAttestation, Kind::Bid, Kind::Preferences]);
    }
    kinds
}
