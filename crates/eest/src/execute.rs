use u256::U256;

use evm::{Address, BlockEnv, Journal, Log, Machine, NativeSet, Spec, Watch, B256};
use executor::{BlockContext, BlockExecutor, GasUse, Room, TxError, Watched, GAS_PER_BLOB};

use crate::fixture::{BlobSchedule, ForkName, PostEntry, StateTest, TxTemplate};
use crate::root::{logs_hash, state_root};
use crate::state::MemoryState;
use crate::tally::Tally;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rejection {
    MalformedField,
    TypeNotSupported,
    GasAllowanceExceeded,
    GasLimitAboveCap,
    IntrinsicGasTooLow,
    FloorGasTooLow,
    NonceMismatch,
    NonceIsMax,
    SenderNotEoa,
    FeeBelowBaseFee,
    PriorityAboveMaxFee,
    InsufficientFunds,
    InitcodeSizeExceeded,
    BlobCreate,
    BlobCountZero,
    BlobCountExceeded,
    BlobVersionInvalid,
    BlobFeeTooLow,
    AuthorizationCreate,
    AuthorizationListEmpty,
    InvalidSignature,
    InvalidChainId,
    UndecodableBytes,
}

impl Rejection {
    pub fn label(&self) -> &'static str {
        match self {
            Rejection::MalformedField => "malformed field",
            Rejection::TypeNotSupported => "tx type not supported",
            Rejection::GasAllowanceExceeded => "gas allowance exceeded",
            Rejection::GasLimitAboveCap => "gas limit above cap",
            Rejection::IntrinsicGasTooLow => "intrinsic gas too low",
            Rejection::FloorGasTooLow => "floor gas too low",
            Rejection::NonceMismatch => "nonce mismatch",
            Rejection::NonceIsMax => "nonce is max",
            Rejection::SenderNotEoa => "sender not eoa",
            Rejection::FeeBelowBaseFee => "fee below base fee",
            Rejection::PriorityAboveMaxFee => "priority above max fee",
            Rejection::InsufficientFunds => "insufficient funds",
            Rejection::InitcodeSizeExceeded => "initcode size exceeded",
            Rejection::BlobCreate => "blob tx creates",
            Rejection::BlobCountZero => "zero blobs",
            Rejection::BlobCountExceeded => "blob count exceeded",
            Rejection::BlobVersionInvalid => "blob version invalid",
            Rejection::BlobFeeTooLow => "blob fee too low",
            Rejection::AuthorizationCreate => "set code tx creates",
            Rejection::AuthorizationListEmpty => "authorization list empty",
            Rejection::InvalidSignature => "invalid signature",
            Rejection::InvalidChainId => "invalid chain id",
            Rejection::UndecodableBytes => "undecodable tx bytes",
        }
    }
}

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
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

const EXCEPTION_PREFIX: &[u8] = b"TransactionException.";

impl Rejection {
    fn explains_name(&self, name: &[u8]) -> bool {
        match self {
            Rejection::MalformedField => false,
            Rejection::TypeNotSupported => {
                same_bytes(name, b"TYPE_4_TX_PRE_FORK") || same_bytes(name, b"TYPE_3_TX_PRE_FORK")
            }
            Rejection::GasAllowanceExceeded => same_bytes(name, b"GAS_ALLOWANCE_EXCEEDED"),
            Rejection::GasLimitAboveCap => same_bytes(name, b"GAS_LIMIT_EXCEEDS_MAXIMUM"),
            Rejection::IntrinsicGasTooLow => same_bytes(name, b"INTRINSIC_GAS_TOO_LOW"),
            Rejection::FloorGasTooLow => same_bytes(name, b"INTRINSIC_GAS_BELOW_FLOOR_GAS_COST"),
            Rejection::NonceMismatch => {
                same_bytes(name, b"NONCE_MISMATCH_TOO_LOW") || same_bytes(name, b"NONCE_MISMATCH_TOO_HIGH")
            }
            Rejection::NonceIsMax => same_bytes(name, b"NONCE_IS_MAX"),
            Rejection::SenderNotEoa => same_bytes(name, b"SENDER_NOT_EOA"),
            Rejection::FeeBelowBaseFee => same_bytes(name, b"INSUFFICIENT_MAX_FEE_PER_GAS"),
            Rejection::PriorityAboveMaxFee => same_bytes(name, b"PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS"),
            Rejection::InsufficientFunds => {
                same_bytes(name, b"INSUFFICIENT_ACCOUNT_FUNDS") || same_bytes(name, b"GASLIMIT_PRICE_PRODUCT_OVERFLOW")
            }
            Rejection::InitcodeSizeExceeded => same_bytes(name, b"INITCODE_SIZE_EXCEEDED"),
            Rejection::BlobCreate => same_bytes(name, b"TYPE_3_TX_CONTRACT_CREATION"),
            Rejection::BlobCountZero => same_bytes(name, b"TYPE_3_TX_ZERO_BLOBS"),
            Rejection::BlobCountExceeded => {
                same_bytes(name, b"TYPE_3_TX_BLOB_COUNT_EXCEEDED")
                    || same_bytes(name, b"TYPE_3_TX_MAX_BLOB_GAS_ALLOWANCE_EXCEEDED")
            }
            Rejection::BlobVersionInvalid => same_bytes(name, b"TYPE_3_TX_INVALID_BLOB_VERSIONED_HASH"),
            Rejection::BlobFeeTooLow => same_bytes(name, b"INSUFFICIENT_MAX_FEE_PER_BLOB_GAS"),
            Rejection::AuthorizationCreate => same_bytes(name, b"TYPE_4_TX_CONTRACT_CREATION"),
            Rejection::AuthorizationListEmpty => same_bytes(name, b"TYPE_4_EMPTY_AUTHORIZATION_LIST"),
            Rejection::InvalidSignature => same_bytes(name, b"INVALID_SIGNATURE_VRS"),
            Rejection::InvalidChainId => same_bytes(name, b"INVALID_CHAINID"),
            Rejection::UndecodableBytes => false,
        }
    }

    pub fn explains(&self, expected: &[u8]) -> bool {
        let mut start: usize = 0;
        let mut index: usize = 0;
        while index <= expected.len() {
            if index == expected.len() || expected[index] == b'|' {
                let mut name = &expected[start..index];
                if name.len() >= EXCEPTION_PREFIX.len()
                    && same_bytes(&name[0..EXCEPTION_PREFIX.len()], EXCEPTION_PREFIX)
                {
                    name = &name[EXCEPTION_PREFIX.len()..];
                }
                if self.explains_name(name) {
                    return true;
                }
                start = index + 1;
            }
            index += 1;
        }
        false
    }
}

pub struct Receipt {
    pub success: bool,
    pub gas_used: u64,
    pub gas: GasUse,
    pub logs: Vec<Log>,
    pub output: Vec<u8>,
    pub created_address: Option<Address>,
}

pub struct PostOutcome {
    pub passed: bool,
    pub state_root: B256,
    pub logs_hash: B256,
    pub result: Result<Receipt, Rejection>,
    pub state: MemoryState,
}

pub fn spec_for(fork: ForkName) -> Spec {
    match fork {
        ForkName::Paris => Spec::merge(),
        ForkName::Shanghai => Spec::shanghai(),
        ForkName::Cancun => Spec::cancun(),
        ForkName::Prague => Spec::prague(),
        ForkName::Osaka => Spec::osaka(),
        ForkName::Amsterdam => Spec::amsterdam(),
    }
}

fn default_schedule(fork: ForkName) -> BlobSchedule {
    match fork {
        ForkName::Paris | ForkName::Shanghai | ForkName::Cancun => BlobSchedule { target: 3, max: 6, base_fee_update_fraction: 3338477 },
        ForkName::Prague => BlobSchedule { target: 6, max: 9, base_fee_update_fraction: 5007716 },
        ForkName::Osaka => BlobSchedule { target: 6, max: 9, base_fee_update_fraction: 5007716 },
        ForkName::Amsterdam => BlobSchedule { target: 14, max: 21, base_fee_update_fraction: 11684671 },
    }
}

fn checked_mul(left: U256, right: U256) -> Option<U256> {
    let wide = left.mul_full(right);
    if wide.fits_u256() {
        Some(wide.low_u256())
    } else {
        None
    }
}

fn checked_add(left: U256, right: U256) -> Option<U256> {
    let (sum, carry) = left.overflowing_add(right);
    if carry {
        None
    } else {
        Some(sum)
    }
}

pub fn blob_base_fee(excess_blob_gas: U256, base_fee_update_fraction: u64) -> U256 {
    let denominator = U256::from_u64(base_fee_update_fraction);
    if denominator.is_zero() {
        return U256::MAX;
    }
    let mut output = U256::ZERO;
    let mut accumulator = denominator;
    let mut step: u64 = 1;
    while !accumulator.is_zero() {
        output = match checked_add(output, accumulator) {
            Some(sum) => sum,
            None => return U256::MAX,
        };
        let scaled = match checked_mul(accumulator, excess_blob_gas) {
            Some(product) => product,
            None => return U256::MAX,
        };
        let divisor = match checked_mul(denominator, U256::from_u64(step)) {
            Some(product) => product,
            None => return U256::MAX,
        };
        accumulator = scaled.div(divisor);
        step += 1;
    }
    output.div(denominator)
}

fn structural(template: &TxTemplate, error: types::Error, gas_fits: bool) -> Rejection {
    match error {
        types::Error::InvalidSignatureV | types::Error::InvalidBool => return Rejection::InvalidSignature,
        types::Error::IntegerTooLarge if template.nonce.fits_u64() && gas_fits => return Rejection::InvalidChainId,
        _ => {}
    }
    if template.to.is_none() && template.authorizations.is_some() {
        Rejection::AuthorizationCreate
    } else if template.to.is_none() && template.blob_hashes.is_some() {
        Rejection::BlobCreate
    } else {
        Rejection::UndecodableBytes
    }
}

fn rejection_of(error: TxError) -> Rejection {
    match error {
        TxError::UnsupportedType => Rejection::TypeNotSupported,
        TxError::InvalidSignature => Rejection::InvalidSignature,
        TxError::ChainIdMismatch => Rejection::InvalidChainId,
        TxError::GasLimitAboveBlockRemainder | TxError::StateGasAboveBlockRemainder => Rejection::GasAllowanceExceeded,
        TxError::GasLimitAboveCap => Rejection::GasLimitAboveCap,
        TxError::FeeCapBelowBaseFee => Rejection::FeeBelowBaseFee,
        TxError::TipAboveFeeCap => Rejection::PriorityAboveMaxFee,
        TxError::IntrinsicGasAboveLimit | TxError::IntrinsicGasAboveCap => Rejection::IntrinsicGasTooLow,
        TxError::FloorGasAboveLimit => Rejection::FloorGasTooLow,
        TxError::InitcodeTooLarge => Rejection::InitcodeSizeExceeded,
        TxError::NonceMismatch => Rejection::NonceMismatch,
        TxError::NonceOverflow => Rejection::NonceIsMax,
        TxError::SenderHasCode => Rejection::SenderNotEoa,
        TxError::InsufficientFunds => Rejection::InsufficientFunds,
        TxError::EmptyAuthorizationList => Rejection::AuthorizationListEmpty,
        TxError::AuthorizationCreate => Rejection::AuthorizationCreate,
        TxError::BlobCreate => Rejection::BlobCreate,
        TxError::NoBlobs => Rejection::BlobCountZero,
        TxError::TooManyBlobs | TxError::BlobGasAboveBlockRemainder => Rejection::BlobCountExceeded,
        TxError::BlobVersion => Rejection::BlobVersionInvalid,
        TxError::BlobFeeBelowBaseFee => Rejection::BlobFeeTooLow,
        TxError::Malformed
        | TxError::UnsupportedFork
        | TxError::DaFootprintAboveBlockRemainder
        | TxError::MissingL1Info
        | TxError::ImpossibleState
        | TxError::SystemCallWithoutCode
        | TxError::SystemCallFailed => Rejection::UndecodableBytes,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Way {
    Direct,
    Absolute,
    Committed,
    Traced,
}

pub fn block_context(test: &StateTest, fork: ForkName) -> (BlockContext, Room) {
    let schedule = match test.blob_schedules[fork.ordinal()] {
        Some(schedule) => schedule,
        None => default_schedule(fork),
    };
    let block = BlockEnv {
        number: test.env.number,
        coinbase: test.env.coinbase,
        timestamp: test.env.timestamp,
        gas_limit: test.env.gas_limit,
        basefee: test.env.basefee,
        prevrandao: test.env.prevrandao,
        blob_basefee: blob_base_fee(test.env.excess_blob_gas, schedule.base_fee_update_fraction),
        slot_number: test.env.slot_number,
    };
    let context = BlockContext::ethereum(test.chain_id, spec_for(fork), block);
    let room = Room { blobs: schedule.max * GAS_PER_BLOB, ..Room::whole(&context) };
    (context, room)
}

fn unsigned(template: &TxTemplate, post: &PostEntry) -> Option<Vec<u8>> {
    let listed = template.access_lists.iter().any(|list| list.is_some());
    if listed || template.blob_hashes.is_some() || template.authorizations.is_some() {
        return None;
    }
    let mut raw: Vec<u8> = Vec::new();
    let list = rlp::begin_list(&mut raw);
    for word in [template.nonce, template.gas_price?, *template.gas_limits.get(post.gas_index)?] {
        rlp::encode_be_trimmed(&mut raw, &word.to_be_bytes());
    }
    rlp::encode_bytes(&mut raw, template.to.as_ref().map_or(&[], |to| to.as_slice()));
    rlp::encode_be_trimmed(&mut raw, &template.values.get(post.value_index)?.to_be_bytes());
    rlp::encode_bytes(&mut raw, template.data.get(post.data_index)?);
    for number in [27, 1, 1] {
        rlp::encode_u64(&mut raw, number);
    }
    rlp::end_list(&mut raw, list);
    Some(raw)
}

pub fn execute<N: NativeSet>(state: &mut MemoryState, test: &StateTest, post: &PostEntry, natives: &N, way: Way) -> Result<Receipt, Rejection> {
    if way != Way::Traced {
        return execute_watched(state, test, post, natives, way, &mut evm::Unwatched);
    }
    let mut tally = Tally::default();
    let done = execute_watched(state, test, post, natives, way, &mut tally);
    assert!(tally.balanced());
    done
}

fn execute_watched<N: NativeSet, W: Watch>(state: &mut MemoryState, test: &StateTest, post: &PostEntry, natives: &N, way: Way, watch: &mut W) -> Result<Receipt, Rejection> {
    let template = &test.transaction;
    let built = if post.tx_bytes.is_none() { unsigned(template, post) } else { None };
    let raw = match post.tx_bytes.as_ref().or(built.as_ref()) {
        Some(raw) => raw.as_slice(),
        None => return Err(Rejection::MalformedField),
    };
    let tx = match types::decode(raw) {
        Ok(tx) => tx,
        Err(error) => {
            let gas_fits = post.gas_index < template.gas_limits.len() && template.gas_limits[post.gas_index].fits_u64();
            return Err(structural(template, error, gas_fits));
        }
    };
    let (context, room) = block_context(test, post.fork);
    if tx.chain_id.is_some_and(|id| id != test.chain_id) {
        return Err(Rejection::InvalidChainId);
    }
    let signer = if built.is_some() { Some(template.sender) } else { executor::recover_sender(&tx) };
    let sender = match signer {
        Some(sender) if sender == template.sender => sender,
        _ => return Err(Rejection::InvalidSignature),
    };
    let taken = std::mem::replace(state, MemoryState::new());
    let mut machine = Machine::new(context.spec);
    let (done, settled) = match way {
        Way::Direct => {
            let mut journal = Journal::new(taken);
            let done = executor::execute_ethereum(&mut machine, &mut journal, &context, natives, &tx, &sender, &room, true);
            let diff = journal.finalize();
            let mut settled = journal.into_db();
            settled.apply(&diff);
            (done.map(|(outcome, gas, _)| (outcome, gas)), settled)
        }
        Way::Traced => {
            let mut journal = Journal::new(taken);
            let mut driver = Watched { machine: &mut machine, watch };
            let done = executor::execute_ethereum(&mut driver, &mut journal, &context, natives, &tx, &sender, &room, true);
            let diff = journal.finalize();
            let mut settled = journal.into_db();
            settled.apply(&diff);
            (done.map(|(outcome, gas, _)| (outcome, gas)), settled)
        }
        Way::Absolute => {
            let (speculation, mut settled) = executor::speculate_absolute(&mut machine, &context, natives, taken, raw, Some(&sender));
            let admitted = room.admits(&context.spec, tx.gas_limit, speculation.blob_gas);
            if admitted.is_ok() {
                settled.write(speculation.writes.as_slice(), speculation.codes.as_slice());
            }
            (admitted.and(speculation.result).map(|outcome| (outcome, speculation.gas)), settled)
        }
        Way::Committed => {
            let (speculation, back) = executor::speculate(&mut machine, &context, natives, taken, raw, Some(&sender));
            let (gas, result) = (speculation.gas, speculation.result.clone());
            let admitted = room.admits(&context.spec, tx.gas_limit, speculation.blob_gas);
            let mut block = BlockExecutor::open(context, back, natives, room.blobs);
            let committed = block.commit(speculation);
            let (output, mut settled) = block.finish();
            settled.apply(&output.state);
            assert!(committed == (admitted.is_ok() && result.is_ok()) && output.gas_used == if committed { gas.of_block() } else { 0 });
            (admitted.and(result).map(|outcome| (outcome, gas)), settled)
        }
    };
    *state = settled;
    match done {
        Ok((outcome, gas)) => Ok(Receipt {
            success: outcome.success,
            gas_used: outcome.gas_used,
            gas,
            logs: outcome.logs,
            output: outcome.output,
            created_address: outcome.created_address,
        }),
        Err(error) => Err(rejection_of(error)),
    }
}

pub fn run_post<N: NativeSet>(test: &StateTest, post: &PostEntry, haze: u64, natives: &N) -> PostOutcome {
    run_post_by(Way::Direct, test, post, haze, natives)
}

pub fn run_post_by<N: NativeSet>(way: Way, test: &StateTest, post: &PostEntry, haze: u64, natives: &N) -> PostOutcome {
    let mut state = MemoryState::from_accounts(test.pre.as_slice());
    state.haze = haze;
    let result = execute(&mut state, test, post, natives, way);
    judged(post, state, result)
}

pub fn watch_post<N: NativeSet, W: Watch>(test: &StateTest, post: &PostEntry, natives: &N, watch: &mut W) -> PostOutcome {
    let mut state = MemoryState::from_accounts(test.pre.as_slice());
    let result = execute_watched(&mut state, test, post, natives, Way::Traced, watch);
    judged(post, state, result)
}

fn judged(post: &PostEntry, state: MemoryState, result: Result<Receipt, Rejection>) -> PostOutcome {
    let root = state_root(&state);
    let logs = match &result {
        Ok(receipt) => logs_hash(receipt.logs.as_slice()),
        Err(_) => logs_hash(&[]),
    };
    let verdict_matches = match &result {
        Ok(_) => match &post.expect_exception {
            Some(_) => false,
            None => true,
        },
        Err(rejection) => match &post.expect_exception {
            Some(expected) => rejection.explains(expected.as_slice()),
            None => false,
        },
    };
    let passed = verdict_matches && root == post.hash && logs == post.logs;
    PostOutcome { passed, state_root: root, logs_hash: logs, result, state }
}
