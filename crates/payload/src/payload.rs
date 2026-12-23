use crate::error::Error;
use types::Header;
use types::U256;

pub const WITHDRAWAL_BYTES: usize = 44;

pub const EMPTY_OMMERS_HASH: [u8; 32] = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a,
    0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];

pub const EMPTY_TRIE_ROOT: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

pub const EMPTY_REQUESTS_HASH: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

const PARENT_HASH_AT: usize = 0;
const FEE_RECIPIENT_AT: usize = 32;
const STATE_ROOT_AT: usize = 52;
const RECEIPTS_ROOT_AT: usize = 84;
const LOGS_BLOOM_AT: usize = 116;
const PREV_RANDAO_AT: usize = 372;
const BLOCK_NUMBER_AT: usize = 404;
const GAS_LIMIT_AT: usize = 412;
const GAS_USED_AT: usize = 420;
const TIMESTAMP_AT: usize = 428;
const EXTRA_DATA_OFFSET_AT: usize = 436;
const BASE_FEE_AT: usize = 440;
const BLOCK_HASH_AT: usize = 472;
const TRANSACTIONS_OFFSET_AT: usize = 504;
const WITHDRAWALS_OFFSET_AT: usize = 508;
const BLOB_GAS_USED_AT: usize = 512;
const EXCESS_BLOB_GAS_AT: usize = 520;
const WITHDRAWALS_ROOT_AT: usize = 528;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Version {
    V1,
    V2,
    V3,
    V4,
}

impl Version {
    pub fn fixed_len(self) -> usize {
        match self {
            Version::V1 => 508,
            Version::V2 => 512,
            Version::V3 => 528,
            Version::V4 => 560,
        }
    }

    pub fn has_withdrawals(self) -> bool {
        match self {
            Version::V1 => false,
            _ => true,
        }
    }

    pub fn has_blob_gas(self) -> bool {
        match self {
            Version::V3 => true,
            Version::V4 => true,
            _ => false,
        }
    }

    pub fn has_withdrawals_root(self) -> bool {
        match self {
            Version::V4 => true,
            _ => false,
        }
    }

    pub fn has_parent_beacon_block_root(self) -> bool {
        self.has_blob_gas()
    }

    pub fn has_requests_hash(self) -> bool {
        match self {
            Version::V4 => true,
            _ => false,
        }
    }

    pub fn topic_index(self) -> u8 {
        match self {
            Version::V1 => 0,
            Version::V2 => 1,
            Version::V3 => 2,
            Version::V4 => 3,
        }
    }

    pub fn from_topic_index(index: u8) -> Option<Version> {
        match index {
            0 => Some(Version::V1),
            1 => Some(Version::V2),
            2 => Some(Version::V3),
            3 => Some(Version::V4),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub max_extra_data_bytes: usize,
    pub max_transactions: usize,
    pub max_withdrawals: usize,
}

pub const BASE_LIMITS: Limits = Limits {
    max_extra_data_bytes: 32,
    max_transactions: 1_048_576,
    max_withdrawals: 0,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: [u8; 20],
    pub amount: u64,
}

#[derive(Clone, Copy)]
pub struct Payload<'a> {
    version: Version,
    raw: &'a [u8],
    extra_data: &'a [u8],
    transactions: ssz::VariableList<'a>,
    withdrawals: &'a [u8],
}

fn ssz_error<T>(result: Result<T, ssz::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Ssz(error)),
    }
}

fn word_at(raw: &[u8], at: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        out[index] = raw[at + index];
        index += 1;
    }
    out
}

fn u64_at(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        raw[at],
        raw[at + 1],
        raw[at + 2],
        raw[at + 3],
        raw[at + 4],
        raw[at + 5],
        raw[at + 6],
        raw[at + 7],
    ])
}

fn u64_of_word(word: U256) -> Option<u64> {
    if word.0[1] != 0 || word.0[2] != 0 || word.0[3] != 0 {
        return None;
    }
    Some(word.0[0])
}

impl<'a> Payload<'a> {
    pub fn decode(version: Version, raw: &'a [u8]) -> Result<Payload<'a>, Error> {
        Payload::decode_with_limits(version, raw, &BASE_LIMITS)
    }

    pub fn decode_with_limits(version: Version, raw: &'a [u8], limits: &Limits) -> Result<Payload<'a>, Error> {
        let fixed_len = version.fixed_len();
        if raw.len() < fixed_len {
            return Err(Error::Ssz(ssz::Error::Truncated));
        }
        let extra_data_at = ssz_error(ssz::offset(raw, EXTRA_DATA_OFFSET_AT))?;
        let transactions_at = ssz_error(ssz::offset(raw, TRANSACTIONS_OFFSET_AT))?;
        let extra_data_span: ssz::Span;
        let transactions_span: ssz::Span;
        let withdrawals_span: ssz::Span;
        if version.has_withdrawals() {
            let withdrawals_at = ssz_error(ssz::offset(raw, WITHDRAWALS_OFFSET_AT))?;
            let offsets = [extra_data_at, transactions_at, withdrawals_at];
            let parts = ssz_error(ssz::variable_parts(raw.len(), fixed_len, &offsets))?;
            extra_data_span = parts[0];
            transactions_span = parts[1];
            withdrawals_span = parts[2];
        } else {
            let offsets = [extra_data_at, transactions_at];
            let parts = ssz_error(ssz::variable_parts(raw.len(), fixed_len, &offsets))?;
            extra_data_span = parts[0];
            transactions_span = parts[1];
            withdrawals_span = ssz::Span { offset: raw.len(), len: 0 };
        }
        if extra_data_span.len > limits.max_extra_data_bytes {
            return Err(Error::ExtraDataTooLong);
        }
        let transactions =
            ssz_error(ssz::VariableList::decode(transactions_span.of(raw), limits.max_transactions))?;
        let withdrawals = withdrawals_span.of(raw);
        ssz_error(ssz::fixed_item_count(withdrawals.len(), WITHDRAWAL_BYTES, limits.max_withdrawals))?;
        Ok(Payload {
            version,
            raw,
            extra_data: extra_data_span.of(raw),
            transactions,
            withdrawals,
        })
    }

    pub fn version(&self) -> Version {
        self.version
    }

    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub fn parent_hash(&self) -> [u8; 32] {
        word_at(self.raw, PARENT_HASH_AT)
    }

    pub fn fee_recipient(&self) -> [u8; 20] {
        let mut out = [0u8; 20];
        let mut index: usize = 0;
        while index < 20 {
            out[index] = self.raw[FEE_RECIPIENT_AT + index];
            index += 1;
        }
        out
    }

    pub fn state_root(&self) -> [u8; 32] {
        word_at(self.raw, STATE_ROOT_AT)
    }

    pub fn receipts_root(&self) -> [u8; 32] {
        word_at(self.raw, RECEIPTS_ROOT_AT)
    }

    pub fn logs_bloom(&self) -> &'a [u8] {
        &self.raw[LOGS_BLOOM_AT..LOGS_BLOOM_AT + 256]
    }

    pub fn prev_randao(&self) -> [u8; 32] {
        word_at(self.raw, PREV_RANDAO_AT)
    }

    pub fn block_number(&self) -> u64 {
        u64_at(self.raw, BLOCK_NUMBER_AT)
    }

    pub fn gas_limit(&self) -> u64 {
        u64_at(self.raw, GAS_LIMIT_AT)
    }

    pub fn gas_used(&self) -> u64 {
        u64_at(self.raw, GAS_USED_AT)
    }

    pub fn timestamp(&self) -> u64 {
        u64_at(self.raw, TIMESTAMP_AT)
    }

    pub fn extra_data(&self) -> &'a [u8] {
        self.extra_data
    }

    pub fn base_fee_per_gas(&self) -> U256 {
        let mut big_endian = [0u8; 32];
        let mut index: usize = 0;
        while index < 32 {
            big_endian[31 - index] = self.raw[BASE_FEE_AT + index];
            index += 1;
        }
        U256::from_be_bytes(&big_endian)
    }

    pub fn block_hash(&self) -> [u8; 32] {
        word_at(self.raw, BLOCK_HASH_AT)
    }

    pub fn transactions(&self) -> ssz::VariableList<'a> {
        self.transactions
    }

    pub fn transaction_count(&self) -> usize {
        self.transactions.len()
    }

    pub fn transaction(&self, index: usize) -> Option<&'a [u8]> {
        self.transactions.get(index)
    }

    pub fn transaction_ranges(&self) -> Vec<(usize, usize)> {
        let base = match ssz::offset(self.raw, TRANSACTIONS_OFFSET_AT) {
            Ok(base) => base,
            Err(_) => return Vec::new(),
        };
        let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(self.transactions.len());
        while let Some(span) = self.transactions.span(ranges.len()) {
            ranges.push((base + span.offset, base + span.end()));
        }
        ranges
    }

    pub fn has_withdrawals(&self) -> bool {
        self.version.has_withdrawals()
    }

    pub fn withdrawal_bytes(&self) -> &'a [u8] {
        self.withdrawals
    }

    pub fn withdrawal_count(&self) -> usize {
        self.withdrawals.len() / WITHDRAWAL_BYTES
    }

    pub fn withdrawal(&self, index: usize) -> Option<Withdrawal> {
        if index >= self.withdrawal_count() {
            return None;
        }
        let at = index * WITHDRAWAL_BYTES;
        let mut address = [0u8; 20];
        let mut byte: usize = 0;
        while byte < 20 {
            address[byte] = self.withdrawals[at + 16 + byte];
            byte += 1;
        }
        Some(Withdrawal {
            index: u64_at(self.withdrawals, at),
            validator_index: u64_at(self.withdrawals, at + 8),
            address,
            amount: u64_at(self.withdrawals, at + 36),
        })
    }

    pub fn blob_gas_used(&self) -> Option<u64> {
        if !self.version.has_blob_gas() {
            return None;
        }
        Some(u64_at(self.raw, BLOB_GAS_USED_AT))
    }

    pub fn excess_blob_gas(&self) -> Option<u64> {
        if !self.version.has_blob_gas() {
            return None;
        }
        Some(u64_at(self.raw, EXCESS_BLOB_GAS_AT))
    }

    pub fn withdrawals_root(&self) -> Option<[u8; 32]> {
        if !self.version.has_withdrawals_root() {
            return None;
        }
        Some(word_at(self.raw, WITHDRAWALS_ROOT_AT))
    }

    pub fn transactions_root(&self) -> [u8; 32] {
        let mut items: Vec<&[u8]> = Vec::with_capacity(self.transactions.len());
        self.transactions.collect(&mut items);
        types::ordered_trie_root(items.as_slice())
    }

    pub fn transactions_root_over(&self, leaves: &[[u8; 32]]) -> [u8; 32] {
        let mut items: Vec<&[u8]> = Vec::with_capacity(self.transactions.len());
        self.transactions.collect(&mut items);
        types::ordered_trie_root_over(items.as_slice(), leaves)
    }

    pub fn withdrawals_trie_root(&self) -> Option<[u8; 32]> {
        if !self.version.has_withdrawals() {
            return None;
        }
        let count = self.withdrawal_count();
        if count == 0 {
            return Some(EMPTY_TRIE_ROOT);
        }
        let mut encoded: Vec<Vec<u8>> = Vec::with_capacity(count);
        let mut index: usize = 0;
        while index < count {
            match self.withdrawal(index) {
                None => {}
                Some(withdrawal) => {
                    let mut body: Vec<u8> = Vec::with_capacity(48);
                    rlp::encode_u64(&mut body, withdrawal.index);
                    rlp::encode_u64(&mut body, withdrawal.validator_index);
                    rlp::encode_bytes(&mut body, withdrawal.address.as_slice());
                    rlp::encode_u64(&mut body, withdrawal.amount);
                    let mut item: Vec<u8> = Vec::with_capacity(body.len() + 3);
                    rlp::encode_list_header(&mut item, body.len());
                    item.extend_from_slice(body.as_slice());
                    encoded.push(item);
                }
            }
            index += 1;
        }
        let mut items: Vec<&[u8]> = Vec::with_capacity(count);
        index = 0;
        while index < encoded.len() {
            items.push(encoded[index].as_slice());
            index += 1;
        }
        Some(types::ordered_trie_root(items.as_slice()))
    }

    pub fn header_withdrawals_root(&self) -> Option<[u8; 32]> {
        match self.withdrawals_root() {
            Some(root) => Some(root),
            None => self.withdrawals_trie_root(),
        }
    }

    pub fn to_header(&self, parent_beacon_block_root: Option<[u8; 32]>) -> Result<Header<'a>, Error> {
        self.to_header_with_transactions_root(parent_beacon_block_root, self.transactions_root())
    }

    pub fn to_header_with_transactions_root(
        &self,
        parent_beacon_block_root: Option<[u8; 32]>,
        transactions_root: [u8; 32],
    ) -> Result<Header<'a>, Error> {
        if self.version.has_parent_beacon_block_root() {
            if parent_beacon_block_root.is_none() {
                return Err(Error::MissingParentBeaconBlockRoot);
            }
        } else if parent_beacon_block_root.is_some() {
            return Err(Error::UnexpectedParentBeaconBlockRoot);
        }
        if self.extra_data.len() > BASE_LIMITS.max_extra_data_bytes {
            return Err(Error::ExtraDataTooLong);
        }
        let base_fee = self.base_fee_per_gas();
        if u64_of_word(base_fee).is_none() {
            return Err(Error::BaseFeeOverflow);
        }
        let mut logs_bloom = [0u8; 256];
        let mut index: usize = 0;
        while index < 256 {
            logs_bloom[index] = self.raw[LOGS_BLOOM_AT + index];
            index += 1;
        }
        let requests_hash = if self.version.has_requests_hash() {
            Some(EMPTY_REQUESTS_HASH)
        } else {
            None
        };
        Ok(Header {
            parent_hash: self.parent_hash(),
            ommers_hash: EMPTY_OMMERS_HASH,
            beneficiary: self.fee_recipient(),
            state_root: self.state_root(),
            transactions_root,
            receipts_root: self.receipts_root(),
            logs_bloom,
            difficulty: U256([0u64; 4]),
            number: self.block_number(),
            gas_limit: self.gas_limit(),
            gas_used: self.gas_used(),
            timestamp: self.timestamp(),
            extra_data: self.extra_data,
            mix_hash: self.prev_randao(),
            nonce: [0u8; 8],
            base_fee: Some(base_fee),
            withdrawals_root: self.header_withdrawals_root(),
            blob_gas_used: self.blob_gas_used(),
            excess_blob_gas: self.excess_blob_gas(),
            parent_beacon_block_root,
            requests_hash,
        })
    }

    pub fn compute_block_hash(&self, parent_beacon_block_root: Option<[u8; 32]>) -> Result<[u8; 32], Error> {
        let header = self.to_header(parent_beacon_block_root)?;
        Ok(header.hash())
    }

    pub fn check_block_hash(&self, parent_beacon_block_root: Option<[u8; 32]>) -> Result<(), Error> {
        let computed = self.compute_block_hash(parent_beacon_block_root)?;
        if computed != self.block_hash() {
            return Err(Error::BlockHashMismatch);
        }
        Ok(())
    }

    pub fn has_blob_transaction(&self) -> bool {
        let mut index: usize = 0;
        while index < self.transactions.len() {
            match self.transactions.get(index) {
                Some(transaction) => {
                    if !transaction.is_empty() && transaction[0] == 0x03 {
                        return true;
                    }
                }
                None => {}
            }
            index += 1;
        }
        false
    }

    pub fn check_version_rules(&self, da_footprint_active: bool) -> Result<(), Error> {
        if !self.version.has_blob_gas() {
            return Ok(());
        }
        if self.has_blob_transaction() {
            return Err(Error::BlobTransaction);
        }
        if !da_footprint_active && self.blob_gas_used() != Some(0) {
            return Err(Error::NonZeroBlobGasUsed);
        }
        if self.excess_blob_gas() != Some(0) {
            return Err(Error::NonZeroExcessBlobGas);
        }
        Ok(())
    }
}

pub fn encode_payload(
    version: Version,
    header: &Header,
    block_hash: &[u8; 32],
    transactions: &[&[u8]],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    encode_written_payload(version, header, block_hash, transactions.len(), out, |index, out| {
        out.extend_from_slice(transactions[index]);
        Ok(())
    })
}

pub fn encode_written_payload<E: From<Error>>(
    version: Version,
    header: &Header,
    block_hash: &[u8; 32],
    count: usize,
    out: &mut Vec<u8>,
    write: impl FnMut(usize, &mut Vec<u8>) -> Result<(), E>,
) -> Result<(), E> {
    let base_fee = match header.base_fee {
        Some(base_fee) => base_fee,
        None => return Err(Error::MissingBaseFee.into()),
    };
    if header.extra_data.len() > BASE_LIMITS.max_extra_data_bytes {
        return Err(Error::ExtraDataTooLong.into());
    }
    if header.withdrawals_root.is_some() != version.has_withdrawals()
        || header.blob_gas_used.is_some() != version.has_blob_gas()
        || header.excess_blob_gas.is_some() != version.has_blob_gas()
        || header.parent_beacon_block_root.is_some() != version.has_parent_beacon_block_root()
        || header.requests_hash.is_some() != version.has_requests_hash()
    {
        return Err(Error::HeaderShapeMismatch.into());
    }
    let fixed_len = version.fixed_len();
    let extra_data_at = fixed_len;
    let transactions_at = extra_data_at + header.extra_data.len();
    let start = out.len();
    out.extend_from_slice(header.parent_hash.as_slice());
    out.extend_from_slice(header.beneficiary.as_slice());
    out.extend_from_slice(header.state_root.as_slice());
    out.extend_from_slice(header.receipts_root.as_slice());
    out.extend_from_slice(header.logs_bloom.as_slice());
    out.extend_from_slice(header.mix_hash.as_slice());
    ssz::put_uint64(out, header.number);
    ssz::put_uint64(out, header.gas_limit);
    ssz::put_uint64(out, header.gas_used);
    ssz::put_uint64(out, header.timestamp);
    ssz_error(ssz::put_offset(out, extra_data_at))?;
    ssz::put_uint256_be(out, &U256::to_be_bytes(base_fee));
    out.extend_from_slice(block_hash.as_slice());
    ssz_error(ssz::put_offset(out, transactions_at))?;
    let withdrawals_offset_at = out.len();
    if version.has_withdrawals() {
        ssz_error(ssz::put_offset(out, 0))?;
    }
    if version.has_blob_gas() {
        match (header.blob_gas_used, header.excess_blob_gas) {
            (Some(used), Some(excess)) => {
                ssz::put_uint64(out, used);
                ssz::put_uint64(out, excess);
            }
            _ => return Err(Error::MissingBlobGas.into()),
        }
    }
    if version.has_withdrawals_root() {
        match header.withdrawals_root {
            Some(root) => out.extend_from_slice(root.as_slice()),
            None => return Err(Error::MissingWithdrawalsRoot.into()),
        }
    }
    out.extend_from_slice(header.extra_data);
    ssz::put_variable_list(out, count, write)?;
    let withdrawals_at = out.len() - start;
    if withdrawals_at > 0xffff_ffff {
        return Err(Error::Ssz(ssz::Error::TooLong).into());
    }
    if version.has_withdrawals() {
        let encoded = (withdrawals_at as u32).to_le_bytes();
        let mut index: usize = 0;
        while index < 4 {
            out[withdrawals_offset_at + index] = encoded[index];
            index += 1;
        }
    }
    Ok(())
}
