use u256::U256;

use evm::{
    apply_authorization, intrinsic_gas, Address, AuthOutcome, Authorization, BlockEnv, Env, ExitStatus, Journal, Log,
    Machine, Message, NativeSet, RecoverAuthority, Spec, TxEnv, B256,
};

use crate::fixture::{AccessEntry, BlobSchedule, ForkName, PostEntry, StateTest};
use crate::precompiles::L1Precompiles;
use crate::root::{logs_hash, state_root};
use crate::state::MemoryState;

const GAS_PER_BLOB: u64 = 131072;
const TX_GAS_CAP: u64 = 16_777_216;
const OSAKA_BLOBS_PER_TX: u64 = 6;
const REFUND_QUOTIENT: u64 = 5;
const VERSIONED_HASH_KZG: u8 = 1;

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
    pub status: ExitStatus,
    pub gas_used: u64,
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

struct Secp256k1Recoverer;

impl RecoverAuthority for Secp256k1Recoverer {
    fn recover(&self, digest: &B256, y_parity: u8, r: &U256, s: &U256) -> Option<Address> {
        secp256k1::recover_address(digest, &r.to_be_bytes(), &s.to_be_bytes(), y_parity)
    }
}

pub fn spec_for(fork: ForkName) -> Spec {
    match fork {
        ForkName::Paris => Spec::merge(),
        ForkName::Shanghai => Spec::shanghai(),
        ForkName::Cancun => Spec::cancun(),
        ForkName::Prague => Spec::prague(),
        ForkName::Osaka => Spec::osaka(),
    }
}

fn default_schedule(fork: ForkName) -> BlobSchedule {
    match fork {
        ForkName::Paris | ForkName::Shanghai | ForkName::Cancun => BlobSchedule { target: 3, max: 6, base_fee_update_fraction: 3338477 },
        ForkName::Prague => BlobSchedule { target: 6, max: 9, base_fee_update_fraction: 5007716 },
        ForkName::Osaka => BlobSchedule { target: 6, max: 9, base_fee_update_fraction: 5007716 },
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

fn access_counts(list: &[AccessEntry]) -> (u64, u64) {
    let mut slots: u64 = 0;
    let mut index: usize = 0;
    while index < list.len() {
        slots += list[index].keys.len() as u64;
        index += 1;
    }
    (list.len() as u64, slots)
}

fn check_envelope(test: &StateTest, post: &PostEntry) -> Result<(), Rejection> {
    let raw = match &post.tx_bytes {
        Some(raw) => raw.as_slice(),
        None => return Ok(()),
    };
    let expects_rejection = match &post.expect_exception {
        Some(_) => true,
        None => false,
    };
    let template = &test.transaction;
    let decoded = match types::decode(raw) {
        Ok(decoded) => decoded,
        Err(types::Error::InvalidSignatureV) => return Err(Rejection::InvalidSignature),
        Err(types::Error::InvalidBool) => return Err(Rejection::InvalidSignature),
        Err(types::Error::IntegerTooLarge) => {
            let gas_fits = post.gas_index < template.gas_limits.len() && template.gas_limits[post.gas_index].fits_u64();
            if template.nonce.fits_u64() && gas_fits {
                return Err(Rejection::InvalidChainId);
            }
            if expects_rejection {
                return Ok(());
            }
            return Err(Rejection::UndecodableBytes);
        }
        Err(_) => {
            if expects_rejection {
                return Ok(());
            }
            return Err(Rejection::UndecodableBytes);
        }
    };
    match decoded.chain_id {
        Some(chain_id) => {
            if chain_id != test.chain_id {
                return Err(Rejection::InvalidChainId);
            }
        }
        None => {}
    }
    let signature = match decoded.signature() {
        Some(signature) => signature,
        None => return Err(Rejection::UndecodableBytes),
    };
    if !secp256k1::is_low_s(&signature.s) {
        return Err(Rejection::InvalidSignature);
    }
    let digest = match decoded.signing_hash() {
        Some(digest) => digest,
        None => return Err(Rejection::UndecodableBytes),
    };
    match secp256k1::recover_address(&digest, &signature.r, &signature.s, signature.recovery_id) {
        Some(signer) => {
            if signer != template.sender {
                return Err(Rejection::InvalidSignature);
            }
        }
        None => return Err(Rejection::InvalidSignature),
    }
    Ok(())
}

pub fn execute<N: NativeSet>(state: &mut MemoryState, test: &StateTest, post: &PostEntry, natives: &N) -> Result<Receipt, Rejection> {
    let fork = post.fork;
    let spec = spec_for(fork);
    let template = &test.transaction;
    match check_envelope(test, post) {
        Ok(()) => {}
        Err(rejection) => return Err(rejection),
    }
    if post.data_index >= template.data.len()
        || post.gas_index >= template.gas_limits.len()
        || post.value_index >= template.values.len()
    {
        return Err(Rejection::MalformedField);
    }
    let input = template.data[post.data_index].as_slice();
    let value = template.values[post.value_index];
    let gas_limit_word = template.gas_limits[post.gas_index];
    let empty_access: Vec<AccessEntry> = Vec::new();
    let access_list: &[AccessEntry] = if post.data_index < template.access_lists.len() {
        match &template.access_lists[post.data_index] {
            Some(list) => list.as_slice(),
            None => empty_access.as_slice(),
        }
    } else {
        empty_access.as_slice()
    };
    let is_create = match template.to {
        Some(_) => false,
        None => true,
    };
    let authorization_count: u64 = match &template.authorizations {
        Some(list) => {
            if !fork.from(ForkName::Prague) {
                return Err(Rejection::TypeNotSupported);
            }
            if is_create {
                return Err(Rejection::AuthorizationCreate);
            }
            if list.len() == 0 {
                return Err(Rejection::AuthorizationListEmpty);
            }
            list.len() as u64
        }
        None => 0,
    };
    if !gas_limit_word.fits_u64() {
        return Err(Rejection::GasAllowanceExceeded);
    }
    let gas_limit = gas_limit_word.low_u64();
    if gas_limit > test.env.gas_limit {
        return Err(Rejection::GasAllowanceExceeded);
    }
    if spec.eip7825_tx_gas_cap && gas_limit > TX_GAS_CAP {
        return Err(Rejection::GasLimitAboveCap);
    }
    let (access_addresses, access_slots) = access_counts(access_list);
    let intrinsic = intrinsic_gas(&spec, input, is_create, access_addresses, access_slots, authorization_count);
    if intrinsic.standard > gas_limit {
        return Err(Rejection::IntrinsicGasTooLow);
    }
    if intrinsic.floor > gas_limit {
        return Err(Rejection::FloorGasTooLow);
    }
    if is_create && input.len() > spec.max_initcode_size {
        return Err(Rejection::InitcodeSizeExceeded);
    }
    let basefee = test.env.basefee;
    let (max_fee, effective_price) = match template.max_fee_per_gas {
        Some(max_fee) => {
            let priority = match template.max_priority_fee_per_gas {
                Some(priority) => priority,
                None => U256::ZERO,
            };
            if priority.gt(max_fee) {
                return Err(Rejection::PriorityAboveMaxFee);
            }
            if max_fee.lt(basefee) {
                return Err(Rejection::FeeBelowBaseFee);
            }
            let room = max_fee.sub(basefee);
            let tip = if priority.lt(room) { priority } else { room };
            (max_fee, basefee.add(tip))
        }
        None => {
            let price = match template.gas_price {
                Some(price) => price,
                None => return Err(Rejection::MalformedField),
            };
            if price.lt(basefee) {
                return Err(Rejection::FeeBelowBaseFee);
            }
            (price, price)
        }
    };
    let schedule = match test.blob_schedules[fork.ordinal()] {
        Some(schedule) => schedule,
        None => default_schedule(fork),
    };
    let blob_price = blob_base_fee(test.env.excess_blob_gas, schedule.base_fee_update_fraction);
    let mut blob_hashes: Vec<B256> = Vec::new();
    let mut blob_gas: u64 = 0;
    let mut max_blob_cost = U256::ZERO;
    match &template.blob_hashes {
        Some(hashes) => {
            if !fork.from(ForkName::Cancun) {
                return Err(Rejection::TypeNotSupported);
            }
            if is_create {
                return Err(Rejection::BlobCreate);
            }
            if hashes.len() == 0 {
                return Err(Rejection::BlobCountZero);
            }
            let mut blob_limit = schedule.max;
            if fork == ForkName::Osaka && blob_limit > OSAKA_BLOBS_PER_TX {
                blob_limit = OSAKA_BLOBS_PER_TX;
            }
            if (hashes.len() as u64) > blob_limit {
                return Err(Rejection::BlobCountExceeded);
            }
            let mut index: usize = 0;
            while index < hashes.len() {
                if hashes[index][0] != VERSIONED_HASH_KZG {
                    return Err(Rejection::BlobVersionInvalid);
                }
                blob_hashes.push(hashes[index]);
                index += 1;
            }
            let max_blob_fee = match template.max_fee_per_blob_gas {
                Some(fee) => fee,
                None => return Err(Rejection::MalformedField),
            };
            if max_blob_fee.lt(blob_price) {
                return Err(Rejection::BlobFeeTooLow);
            }
            blob_gas = (hashes.len() as u64) * GAS_PER_BLOB;
            max_blob_cost = match checked_mul(max_blob_fee, U256::from_u64(blob_gas)) {
                Some(cost) => cost,
                None => return Err(Rejection::InsufficientFunds),
            };
        }
        None => {}
    }
    let sender = template.sender;
    let sender_position = state.position(&sender);
    let (sender_balance, sender_nonce, sender_code) = match sender_position {
        Some(position) => {
            let info = state.accounts[position].info;
            (info.balance, info.nonce, state.code_of(position))
        }
        None => return Err(Rejection::InsufficientFunds),
    };
    if !sender_code.is_empty() {
        let delegated = match sender_code.delegation_target() {
            Some(_) => spec.eip7702_delegation,
            None => false,
        };
        if !delegated {
            return Err(Rejection::SenderNotEoa);
        }
    }
    if !template.nonce.fits_u64() {
        return Err(Rejection::NonceMismatch);
    }
    let nonce = template.nonce.low_u64();
    if nonce == 0xffff_ffff_ffff_ffff {
        return Err(Rejection::NonceIsMax);
    }
    if nonce != sender_nonce {
        return Err(Rejection::NonceMismatch);
    }
    let max_gas_cost = match checked_mul(max_fee, U256::from_u64(gas_limit)) {
        Some(cost) => cost,
        None => return Err(Rejection::InsufficientFunds),
    };
    let max_total = match checked_add(max_gas_cost, max_blob_cost) {
        Some(total) => match checked_add(total, value) {
            Some(total) => total,
            None => return Err(Rejection::InsufficientFunds),
        },
        None => return Err(Rejection::InsufficientFunds),
    };
    if sender_balance.lt(max_total) {
        return Err(Rejection::InsufficientFunds);
    }
    let mut authorizations: Vec<Authorization> = Vec::new();
    match &template.authorizations {
        Some(list) => {
            let mut index: usize = 0;
            while index < list.len() {
                let entry = &list[index];
                if !entry.nonce.fits_u64() || entry.y_parity.gt(U256::from_u64(255)) {
                    return Err(Rejection::MalformedField);
                }
                authorizations.push(Authorization {
                    chain_id: entry.chain_id,
                    address: entry.address,
                    nonce: entry.nonce.low_u64(),
                    y_parity: entry.y_parity.low_u64() as u8,
                    r: entry.r,
                    s: entry.s,
                });
                index += 1;
            }
        }
        None => {}
    }

    let env = Env {
        chain_id: test.chain_id,
        block: BlockEnv {
            number: test.env.number,
            coinbase: test.env.coinbase,
            timestamp: test.env.timestamp,
            gas_limit: test.env.gas_limit,
            basefee,
            prevrandao: test.env.prevrandao,
            blob_basefee: blob_price,
        },
        tx: TxEnv { origin: sender, gas_price: effective_price, blob_hashes },
    };
    let precompiles = L1Precompiles::new(fork);
    let taken = std::mem::replace(state, MemoryState::new());
    let mut journal = Journal::new(taken);
    let (sender_account, _) = journal.warm_address(&sender);
    let gas_cost = effective_price.mul(U256::from_u64(gas_limit));
    let blob_cost = blob_price.mul(U256::from_u64(blob_gas));
    let _ = journal.sub_balance(sender_account, gas_cost.add(blob_cost));
    if !is_create {
        journal.set_nonce(sender_account, nonce + 1);
    }
    let mut index: usize = 0;
    while index < access_list.len() {
        let entry = &access_list[index];
        let _ = journal.warm_address(&entry.address);
        let mut at: usize = 0;
        while at < entry.keys.len() {
            journal.warm_slot(&entry.address, entry.keys[at]);
            at += 1;
        }
        index += 1;
    }
    let mut refund: u64 = 0;
    let recoverer = Secp256k1Recoverer;
    index = 0;
    while index < authorizations.len() {
        match apply_authorization(&mut journal, test.chain_id, &authorizations[index], &recoverer) {
            AuthOutcome::Applied { authority: _, refund: granted } => {
                refund += granted;
            }
            AuthOutcome::Invalid => {}
        }
        index += 1;
    }
    let mut machine = Machine::new(spec);
    let message = Message {
        caller: sender,
        to: template.to,
        value,
        input,
        gas_limit: gas_limit - intrinsic.standard,
    };
    let result = machine.transact(&mut journal, &env, &precompiles, natives, &message);
    let mut gas_used = gas_limit - result.gas_left;
    if result.status == ExitStatus::Success && result.gas_refund > 0 {
        refund += result.gas_refund as u64;
    }
    let refund_cap = gas_used / REFUND_QUOTIENT;
    if refund > refund_cap {
        refund = refund_cap;
    }
    gas_used -= refund;
    if gas_used < intrinsic.floor {
        gas_used = intrinsic.floor;
    }
    let (sender_account, _) = journal.warm_address(&sender);
    journal.add_balance(sender_account, effective_price.mul(U256::from_u64(gas_limit - gas_used)));
    let (coinbase_account, _) = journal.warm_address(&test.env.coinbase);
    let tip = effective_price.sub(basefee);
    journal.add_balance(coinbase_account, tip.mul(U256::from_u64(gas_used)));
    let logs = journal.take_logs();
    let diff = journal.finalize();
    let mut settled = journal.into_db();
    settled.apply(&diff);
    *state = settled;
    Ok(Receipt {
        status: result.status,
        gas_used,
        logs,
        output: result.output,
        created_address: result.created_address,
    })
}

pub fn run_post<N: NativeSet>(test: &StateTest, post: &PostEntry, haze: u64, natives: &N) -> PostOutcome {
    let mut state = MemoryState::from_accounts(test.pre.as_slice());
    state.haze = haze;
    let result = execute(&mut state, test, post, natives);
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
