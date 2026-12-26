pub type Root = [u8; 32];
pub type Hash = [u8; 32];

pub const NO_ROOT: Root = [0u8; 32];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Checkpoint {
    pub epoch: u64,
    pub root: Root,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Empty,
    Full,
    Pending,
}

impl Status {
    pub fn number(self) -> u8 {
        match self {
            Status::Empty => 0,
            Status::Full => 1,
            Status::Pending => 2,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Node {
    pub root: Root,
    pub status: Status,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Block {
    pub root: Root,
    pub parent: Root,
    pub slot: u64,
    pub proposer: u64,
    pub justified: Checkpoint,
    pub finalized: Checkpoint,
    pub unrealized_justified: Checkpoint,
    pub unrealized_finalized: Checkpoint,
    pub payload_hash: Hash,
    pub parent_payload_hash: Hash,
    pub payload_validated: bool,
    pub attester_slashings: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Vote {
    pub slot: u64,
    pub index: u64,
    pub block: Root,
    pub target: Checkpoint,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PayloadVote {
    pub block: Root,
    pub slot: u64,
    pub present: bool,
    pub available: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Valid,
    NotValidated,
    Invalid(Option<Hash>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    UnknownParent,
    UnknownBlock,
    UnknownTarget,
    UnknownPayload,
    UnknownCheckpoint,
    FutureSlot,
    FutureEpoch,
    BeforeGenesis,
    BeforeFinalized,
    NotFinalizedDescendant,
    SlashingsDisabled,
    InvalidPayload,
    PastEpoch,
    TargetNotOfSlot,
    BlockAfterSlot,
    PayloadIndex,
    TargetMismatch,
    SlotTooLarge,
    ValidatorTooLarge,
    TooManyBlocks,
    NotInCommittee,
    NotCurrentSlot,
    BoostNotWornOff,
    PendingNode,
    NoBalances,
    NoCommittee,
    Poisoned,
    Config,
    Broken,
}

impl Refusal {
    pub fn may_come_later(self) -> bool {
        matches!(
            self,
            Refusal::UnknownParent
                | Refusal::UnknownBlock
                | Refusal::UnknownTarget
                | Refusal::UnknownPayload
                | Refusal::UnknownCheckpoint
                | Refusal::FutureSlot
                | Refusal::FutureEpoch
                | Refusal::NoBalances
                | Refusal::NoCommittee
                | Refusal::TooManyBlocks
        )
    }
}

pub trait Chain {
    fn balances(&mut self, checkpoint: &Checkpoint) -> Option<crate::stakes::Balances>;
    fn committees(&mut self, state: &Root, slot: u64, members: &mut Vec<u32>) -> bool;
    fn slashed_since_epoch_start(&mut self, state: &Root, slashed: &mut Vec<u32>) -> bool;
}
