use crate::config::Fork;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Scalar(usize),
    Blob(usize),
    Numbers(usize),
    Flags(usize),
    Roots(usize),
    Records(usize),
    Validators,
}

pub mod scalar {
    pub const GENESIS_TIME: usize = 0;
    pub const SLOT: usize = 1;
    pub const ETH1_DEPOSIT_INDEX: usize = 2;
    pub const NEXT_WITHDRAWAL_INDEX: usize = 3;
    pub const NEXT_WITHDRAWAL_VALIDATOR_INDEX: usize = 4;
    pub const DEPOSIT_REQUESTS_START_INDEX: usize = 5;
    pub const DEPOSIT_BALANCE_TO_CONSUME: usize = 6;
    pub const EXIT_BALANCE_TO_CONSUME: usize = 7;
    pub const EARLIEST_EXIT_EPOCH: usize = 8;
    pub const CONSOLIDATION_BALANCE_TO_CONSUME: usize = 9;
    pub const EARLIEST_CONSOLIDATION_EPOCH: usize = 10;
    pub const NEXT_WITHDRAWAL_BUILDER_INDEX: usize = 11;
    pub const COUNT: usize = 12;
}

pub mod side {
    pub const TARGETS_KNOWN: usize = 0;
    pub const PREVIOUS_TARGET: usize = 1;
    pub const CURRENT_TARGET: usize = 2;
    pub const COUNT: usize = 3;
}

pub mod blob {
    pub const GENESIS_VALIDATORS_ROOT: usize = 0;
    pub const FORK: usize = 1;
    pub const LATEST_BLOCK_HEADER: usize = 2;
    pub const ETH1_DATA: usize = 3;
    pub const JUSTIFICATION_BITS: usize = 4;
    pub const PREVIOUS_JUSTIFIED: usize = 5;
    pub const CURRENT_JUSTIFIED: usize = 6;
    pub const FINALIZED: usize = 7;
    pub const CURRENT_SYNC_COMMITTEE: usize = 8;
    pub const NEXT_SYNC_COMMITTEE: usize = 9;
    pub const LATEST_EXECUTION: usize = 10;
    pub const LATEST_BID: usize = 11;
    pub const EXPECTED_WITHDRAWALS: usize = 12;
    pub const COUNT: usize = 13;
}

pub mod numbers {
    pub const BALANCES: usize = 0;
    pub const INACTIVITY_SCORES: usize = 1;
    pub const SLASHINGS: usize = 2;
    pub const PROPOSER_LOOKAHEAD: usize = 3;
    pub const COUNT: usize = 4;
}

pub mod flags {
    pub const PREVIOUS_PARTICIPATION: usize = 0;
    pub const CURRENT_PARTICIPATION: usize = 1;
    pub const PAYLOAD_AVAILABILITY: usize = 2;
    pub const COUNT: usize = 3;
}

pub mod roots {
    pub const BLOCK_ROOTS: usize = 0;
    pub const STATE_ROOTS: usize = 1;
    pub const HISTORICAL_ROOTS: usize = 2;
    pub const RANDAO_MIXES: usize = 3;
    pub const COUNT: usize = 4;
}

pub mod records {
    pub const ETH1_DATA_VOTES: usize = 0;
    pub const HISTORICAL_SUMMARIES: usize = 1;
    pub const PENDING_DEPOSITS: usize = 2;
    pub const PENDING_PARTIAL_WITHDRAWALS: usize = 3;
    pub const PENDING_CONSOLIDATIONS: usize = 4;
    pub const BUILDERS: usize = 5;
    pub const BUILDER_PENDING_PAYMENTS: usize = 6;
    pub const BUILDER_PENDING_WITHDRAWALS: usize = 7;
    pub const PTC_WINDOW: usize = 8;
    pub const COUNT: usize = 9;
}

pub const FINALIZED_FIELD: usize = 20;
pub const CURRENT_SYNC_COMMITTEE_FIELD: usize = 22;
pub const NEXT_SYNC_COMMITTEE_FIELD: usize = 23;

pub fn layout(fork: Fork) -> Vec<Place> {
    let mut places: Vec<Place> = Vec::with_capacity(46);
    places.extend_from_slice(&[
        Place::Scalar(scalar::GENESIS_TIME),
        Place::Blob(blob::GENESIS_VALIDATORS_ROOT),
        Place::Scalar(scalar::SLOT),
        Place::Blob(blob::FORK),
        Place::Blob(blob::LATEST_BLOCK_HEADER),
        Place::Roots(roots::BLOCK_ROOTS),
        Place::Roots(roots::STATE_ROOTS),
        Place::Roots(roots::HISTORICAL_ROOTS),
        Place::Blob(blob::ETH1_DATA),
        Place::Records(records::ETH1_DATA_VOTES),
        Place::Scalar(scalar::ETH1_DEPOSIT_INDEX),
        Place::Validators,
        Place::Numbers(numbers::BALANCES),
        Place::Roots(roots::RANDAO_MIXES),
        Place::Numbers(numbers::SLASHINGS),
        Place::Flags(flags::PREVIOUS_PARTICIPATION),
        Place::Flags(flags::CURRENT_PARTICIPATION),
        Place::Blob(blob::JUSTIFICATION_BITS),
        Place::Blob(blob::PREVIOUS_JUSTIFIED),
        Place::Blob(blob::CURRENT_JUSTIFIED),
        Place::Blob(blob::FINALIZED),
        Place::Numbers(numbers::INACTIVITY_SCORES),
        Place::Blob(blob::CURRENT_SYNC_COMMITTEE),
        Place::Blob(blob::NEXT_SYNC_COMMITTEE),
        Place::Blob(blob::LATEST_EXECUTION),
        Place::Scalar(scalar::NEXT_WITHDRAWAL_INDEX),
        Place::Scalar(scalar::NEXT_WITHDRAWAL_VALIDATOR_INDEX),
        Place::Records(records::HISTORICAL_SUMMARIES),
        Place::Scalar(scalar::DEPOSIT_REQUESTS_START_INDEX),
        Place::Scalar(scalar::DEPOSIT_BALANCE_TO_CONSUME),
        Place::Scalar(scalar::EXIT_BALANCE_TO_CONSUME),
        Place::Scalar(scalar::EARLIEST_EXIT_EPOCH),
        Place::Scalar(scalar::CONSOLIDATION_BALANCE_TO_CONSUME),
        Place::Scalar(scalar::EARLIEST_CONSOLIDATION_EPOCH),
        Place::Records(records::PENDING_DEPOSITS),
        Place::Records(records::PENDING_PARTIAL_WITHDRAWALS),
        Place::Records(records::PENDING_CONSOLIDATIONS),
        Place::Numbers(numbers::PROPOSER_LOOKAHEAD),
    ]);
    if fork.is_gloas() {
        places.extend_from_slice(&[
            Place::Records(records::BUILDERS),
            Place::Scalar(scalar::NEXT_WITHDRAWAL_BUILDER_INDEX),
            Place::Flags(flags::PAYLOAD_AVAILABILITY),
            Place::Records(records::BUILDER_PENDING_PAYMENTS),
            Place::Records(records::BUILDER_PENDING_WITHDRAWALS),
            Place::Blob(blob::LATEST_BID),
            Place::Blob(blob::EXPECTED_WITHDRAWALS),
            Place::Records(records::PTC_WINDOW),
        ]);
    }
    places
}
