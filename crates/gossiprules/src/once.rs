#[cfg(feature = "rattle")]
use std::lang::rust::native::{Eq, Hash, PartialEq};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Place {
    Block { slot: u64, proposer: u64 },
    Columns { slot: u64, proposer: u64 },
    BlockColumns { slot: u64, root: [u8; 32] },
    PayloadAttestation { slot: u64, validator: u64 },
    Envelope { slot: u64, root: [u8; 32], builder: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Vote {
    pub data: [u8; 128],
    pub committee: u64,
}

impl Place {
    pub fn repeated(&self) -> &'static str {
        match self {
            Place::Block { .. } => "block is not the first valid block for this slot and proposer",
            Place::Columns { .. } => "already seen sidecar from this proposer for this slot and index",
            Place::BlockColumns { .. } => "already seen sidecar for this block root and index",
            Place::PayloadAttestation { .. } => "already seen payload attestation from this validator",
            Place::Envelope { .. } => "already seen envelope for this block root from this builder",
        }
    }
}
