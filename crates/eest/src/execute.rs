use chainspec::EthereumFork;
use evm::{Address, BlockEnv, Journal, Machine, NativeSet, Spec, Watch, B256};
use executor::{BlockContext, BlockExecutor, Driver, GasUse, Room, TxError, TxOutcome, Watched, GAS_PER_BLOB};
use precompiles::BasePrecompiles;

use crate::fixture::{Kinds, PostEntry, StateTest, TxTemplate};
use crate::root::{logs_hash, state_root};
use crate::state::MemoryState;
use crate::tally::Tally;

fn names_of(error: TxError) -> &'static [&'static str] {
    match error {
        TxError::UnsupportedType => &["TYPE_3_TX_PRE_FORK", "TYPE_4_TX_PRE_FORK"],
        TxError::InvalidSignature => &["INVALID_SIGNATURE_VRS"],
        TxError::ChainIdMismatch => &["INVALID_CHAINID"],
        TxError::GasLimitAboveBlockRemainder | TxError::StateGasAboveBlockRemainder => &["GAS_ALLOWANCE_EXCEEDED"],
        TxError::GasLimitAboveCap => &["GAS_LIMIT_EXCEEDS_MAXIMUM"],
        TxError::FeeCapBelowBaseFee => &["INSUFFICIENT_MAX_FEE_PER_GAS"],
        TxError::TipAboveFeeCap => &["PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS"],
        TxError::IntrinsicGasAboveLimit | TxError::IntrinsicGasAboveCap => &["INTRINSIC_GAS_TOO_LOW"],
        TxError::FloorGasAboveLimit => &["INTRINSIC_GAS_BELOW_FLOOR_GAS_COST"],
        TxError::InitcodeTooLarge => &["INITCODE_SIZE_EXCEEDED"],
        TxError::NonceMismatch => &["NONCE_MISMATCH_TOO_LOW", "NONCE_MISMATCH_TOO_HIGH"],
        TxError::NonceOverflow => &["NONCE_IS_MAX"],
        TxError::SenderHasCode => &["SENDER_NOT_EOA"],
        TxError::InsufficientFunds => &["INSUFFICIENT_ACCOUNT_FUNDS", "GASLIMIT_PRICE_PRODUCT_OVERFLOW"],
        TxError::EmptyAuthorizationList => &["TYPE_4_EMPTY_AUTHORIZATION_LIST"],
        TxError::AuthorizationCreate => &["TYPE_4_TX_CONTRACT_CREATION"],
        TxError::BlobCreate => &["TYPE_3_TX_CONTRACT_CREATION"],
        TxError::NoBlobs => &["TYPE_3_TX_ZERO_BLOBS"],
        TxError::TooManyBlobs | TxError::BlobGasAboveBlockRemainder => &["TYPE_3_TX_BLOB_COUNT_EXCEEDED", "TYPE_3_TX_MAX_BLOB_GAS_ALLOWANCE_EXCEEDED"],
        TxError::BlobVersion => &["TYPE_3_TX_INVALID_BLOB_VERSIONED_HASH"],
        TxError::BlobFeeBelowBaseFee => &["INSUFFICIENT_MAX_FEE_PER_BLOB_GAS"],
        TxError::Malformed
        | TxError::UnsupportedFork
        | TxError::DaFootprintAboveBlockRemainder
        | TxError::MissingL1Info
        | TxError::ImpossibleState
        | TxError::SystemCallWithoutCode
        | TxError::SystemCallFailed => &[],
    }
}

fn explains(error: TxError, expected: &str) -> bool {
    expected.split('|').any(|name| names_of(error).contains(&name.trim_start_matches("TransactionException.")))
}

pub type Ran = Result<(TxOutcome, GasUse), TxError>;

pub struct PostOutcome {
    pub passed: bool,
    pub state_root: B256,
    pub logs_hash: B256,
    pub result: Ran,
    pub state: MemoryState,
}

pub fn spec_for(fork: EthereumFork) -> Spec {
    match fork {
        EthereumFork::Paris => Spec::merge(),
        EthereumFork::Shanghai => Spec::shanghai(),
        EthereumFork::Cancun => Spec::cancun(),
        EthereumFork::Prague => Spec::prague(),
        EthereumFork::Osaka => Spec::osaka(),
        EthereumFork::Amsterdam => Spec::amsterdam(),
    }
}

fn undecodable(template: &TxTemplate, error: types::Error, gas_fits: bool) -> TxError {
    match (error, template.to, template.kind) {
        (types::Error::InvalidSignatureV | types::Error::InvalidBool, ..) => TxError::InvalidSignature,
        (types::Error::IntegerTooLarge, ..) if template.nonce.fits_u64() && gas_fits => TxError::ChainIdMismatch,
        (_, None, Kinds::Authorizations) => TxError::AuthorizationCreate,
        (_, None, Kinds::Blobs) => TxError::BlobCreate,
        _ => TxError::Malformed,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Way {
    Direct,
    Absolute,
    Committed,
    Traced,
}

pub fn block_context(test: &StateTest, fork: EthereumFork) -> (BlockContext, Room) {
    let listed = test.blob_schedules.iter().find(|(name, _)| *name == fork).map(|(_, params)| *params);
    let blobs = match (listed, fork) {
        (Some(params), _) => params,
        (None, EthereumFork::Paris | EthereumFork::Shanghai | EthereumFork::Cancun) => chainspec::CANCUN_BLOBS,
        (None, EthereumFork::Prague | EthereumFork::Osaka) => chainspec::PRAGUE_BLOBS,
        (None, EthereumFork::Amsterdam) => chainspec::BPO2_BLOBS,
    };
    let block = BlockEnv {
        number: test.env.number,
        coinbase: test.env.coinbase,
        timestamp: test.env.timestamp,
        gas_limit: test.env.gas_limit,
        basefee: test.env.basefee,
        prevrandao: test.env.prevrandao,
        blob_basefee: ethereum::blob_base_fee(test.env.excess_blob_gas, blobs.fraction),
        slot_number: test.env.slot_number,
    };
    let context = BlockContext::ethereum(test.chain_id, spec_for(fork), block);
    let room = Room { blobs: blobs.max * GAS_PER_BLOB, ..Room::whole(&context) };
    (context, room)
}

fn unsigned(template: &TxTemplate, post: &PostEntry) -> Option<Vec<u8>> {
    if template.kind != Kinds::Plain {
        return None;
    }
    let mut raw: Vec<u8> = Vec::new();
    let list = rlp::begin_list(&mut raw);
    for word in [template.nonce, template.gas_price?, *template.gas_limits.get(post.gas_index)?] {
        rlp::encode_be_trimmed(&mut raw, &word.to_be_bytes());
    }
    rlp::encode_bytes(&mut raw, template.to.as_slice().as_flattened());
    rlp::encode_be_trimmed(&mut raw, &template.values.get(post.value_index)?.to_be_bytes());
    rlp::encode_bytes(&mut raw, template.data.get(post.data_index)?);
    for number in [27, 1, 1] {
        rlp::encode_u64(&mut raw, number);
    }
    rlp::end_list(&mut raw, list);
    Some(raw)
}

struct Sent<'a> {
    raw: &'a [u8],
    tx: types::Transaction<'a>,
    sender: Address,
    context: BlockContext,
    room: Room,
}

impl Sent<'_> {
    fn directly<M: Driver<MemoryState, BasePrecompiles, N>, N: NativeSet>(&self, machine: &mut M, state: MemoryState, natives: &N) -> (Ran, MemoryState) {
        let mut journal = Journal::new(state);
        let done = executor::execute_ethereum(machine, &mut journal, &self.context, natives, &self.tx, &self.sender, &self.room, executor::Fees::Paid);
        let diff = journal.finalize();
        let mut settled = journal.into_db();
        settled.apply(&diff);
        (done.map(|(outcome, gas, _)| (outcome, gas)), settled)
    }

    fn absolutely<N: NativeSet>(&self, machine: &mut Machine, state: MemoryState, natives: &N) -> (Ran, MemoryState) {
        let (speculation, mut settled) = executor::speculate(machine, &self.context, natives, state, self.raw, Some(&self.sender), executor::Capture::Absolute);
        let admitted = self.room.admits(&self.context.spec, self.tx.gas_limit, speculation.blob_gas);
        if admitted.is_ok() {
            settled.write(speculation.writes.as_slice(), speculation.codes.as_slice());
        }
        (admitted.and(speculation.result).map(|outcome| (outcome, speculation.gas)), settled)
    }

    fn committed<N: NativeSet>(&self, machine: &mut Machine, state: MemoryState, natives: &N) -> (Ran, MemoryState) {
        let (speculation, back) = executor::speculate(machine, &self.context, natives, state, self.raw, Some(&self.sender), executor::Capture::Reads);
        let (gas, result) = (speculation.gas, speculation.result.clone());
        let admitted = self.room.admits(&self.context.spec, self.tx.gas_limit, speculation.blob_gas);
        let mut block = BlockExecutor::open(self.context.clone(), back, natives, self.room.blobs, executor::Progress::new());
        let committed = block.commit(speculation, executor::Base::Moved);
        let (output, mut settled) = block.finish();
        settled.apply(&output.state);
        assert!(committed == (admitted.is_ok() && result.is_ok()) && output.gas_used == if committed { gas.of_block() } else { 0 });
        (admitted.and(result).map(|outcome| (outcome, gas)), settled)
    }
}

fn judged(test: &StateTest, post: &PostEntry, run: impl FnOnce(&Sent, &mut Machine, MemoryState) -> (Ran, MemoryState)) -> PostOutcome {
    let state = MemoryState::from_accounts(&test.pre);
    let built = if post.tx_bytes.is_none() { unsigned(&test.transaction, post) } else { None };
    let (result, state) = match sent(test, post, built.as_deref()) {
        Ok(sent) => run(&sent, &mut Machine::new(sent.context.spec), state),
        Err(error) => (Err(error), state),
    };
    let logs_hash = match &result {
        Ok((outcome, _)) => logs_hash(outcome.logs.as_slice()),
        Err(_) => logs_hash(&[]),
    };
    let state_root = state_root(&state);
    let as_expected = match (&result, &post.expect_exception) {
        (Ok(_), None) => true,
        (Err(error), Some(expected)) => explains(*error, expected),
        (Ok(_), Some(_)) | (Err(_), None) => false,
    };
    PostOutcome { passed: as_expected && state_root == post.hash && logs_hash == post.logs, state_root, logs_hash, result, state }
}

fn sent<'a>(test: &'a StateTest, post: &'a PostEntry, built: Option<&'a [u8]>) -> Result<Sent<'a>, TxError> {
    let template = &test.transaction;
    let raw = post.tx_bytes.as_deref().or(built).ok_or(TxError::Malformed)?;
    let gas_fits = template.gas_limits.get(post.gas_index).is_some_and(|gas| gas.fits_u64());
    let tx = types::decode(raw).map_err(|error| undecodable(template, error, gas_fits))?;
    if tx.chain_id.is_some_and(|id| id != test.chain_id) {
        return Err(TxError::ChainIdMismatch);
    }
    let signer = if built.is_some() { Some(template.sender) } else { executor::recover_sender(&tx) };
    let sender = signer.filter(|signer| *signer == template.sender).ok_or(TxError::InvalidSignature)?;
    let (context, room) = block_context(test, post.fork);
    Ok(Sent { raw, tx, sender, context, room })
}

pub fn run_post<N: NativeSet>(way: Way, test: &StateTest, post: &PostEntry, natives: &N) -> PostOutcome {
    match way {
        Way::Direct => judged(test, post, |sent, machine, state| sent.directly(machine, state, natives)),
        Way::Absolute => judged(test, post, |sent, machine, state| sent.absolutely(machine, state, natives)),
        Way::Committed => judged(test, post, |sent, machine, state| sent.committed(machine, state, natives)),
        Way::Traced => {
            let mut tally = Tally::default();
            let outcome = watch_post(test, post, natives, &mut tally);
            assert!(tally.balanced());
            outcome
        }
    }
}

pub fn watch_post<N: NativeSet, W: Watch>(test: &StateTest, post: &PostEntry, natives: &N, watch: &mut W) -> PostOutcome {
    judged(test, post, |sent, machine, state| sent.directly(&mut Watched { machine, watch }, state, natives))
}
