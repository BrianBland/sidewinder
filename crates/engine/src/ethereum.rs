use crate::attributes::decode_forkchoice_state;
use crate::attributes::decode_withdrawal;
use crate::attributes::ForkchoiceState;
use crate::error::Error;
use crate::field;
use json::Kind;
use json::Value;
use payload::Withdrawal;
use types::Header;
use types::U256;

pub const MOST_BODIES: usize = 1024;
pub const MOST_BLOB_HASHES: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Era {
    Prague,
    Amsterdam,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flaw {
    EmptyTransaction,
    BlockHash,
}

pub struct EthereumPayload {
    pub era: Era,
    pub number: u64,
    pub timestamp: u64,
    pub parent_hash: [u8; 32],
    pub claimed: [u8; 32],
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub access_list: Option<Vec<u8>>,
    pub versioned_hashes: Vec<[u8; 32]>,
    pub flaw: Option<Flaw>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EthereumAttributes {
    pub timestamp: u64,
    pub prev_randao: [u8; 32],
    pub suggested_fee_recipient: [u8; 20],
    pub withdrawals: Vec<Withdrawal>,
    pub parent_beacon_block_root: [u8; 32],
    pub slot_number: Option<u64>,
    pub target_gas_limit: Option<u64>,
}

pub struct BlobsWanted {
    pub hashes: Option<Vec<[u8; 32]>>,
    pub columns: u128,
}

pub struct EthereumForkchoice {
    pub era: Era,
    pub state: ForkchoiceState,
    pub attributes: Option<Option<EthereumAttributes>>,
    pub custody: Option<u128>,
}

fn is_legacy(raw: &[u8]) -> bool {
    raw.len() > 0 && raw[0] >= 0xc0
}

fn put_withdrawal(out: &mut Vec<u8>, withdrawal: &Withdrawal) {
    let entry = rlp::begin_list(out);
    rlp::encode_u64(out, withdrawal.index);
    rlp::encode_u64(out, withdrawal.validator_index);
    rlp::encode_bytes(out, withdrawal.address.as_slice());
    rlp::encode_u64(out, withdrawal.amount);
    rlp::end_list(out, entry);
}

fn elements<'a>(value: Value<'a>) -> Result<Value<'a>, Error> {
    if value.kind() != Kind::Array {
        return Err(Error::ExpectedArray);
    }
    Ok(value)
}

struct Gathered {
    bytes: Vec<u8>,
    ends: Vec<usize>,
    empty: bool,
}

impl Gathered {
    fn root(&self) -> [u8; 32] {
        let mut views: Vec<&[u8]> = Vec::with_capacity(self.ends.len());
        let mut start: usize = 0;
        let mut index: usize = 0;
        while index < self.ends.len() {
            views.push(&self.bytes[start..self.ends[index]]);
            start = self.ends[index];
            index += 1;
        }
        types::ordered_trie_root(views.as_slice())
    }
}

fn gather_transactions(value: Value) -> Result<Gathered, Error> {
    let list = elements(value)?;
    let mut gathered = Gathered { bytes: Vec::with_capacity(list.raw().len() / 2), ends: Vec::with_capacity(list.len()), empty: false };
    let mut cursor = list.iter_array();
    loop {
        match cursor.next() {
            Some(item) => {
                let before = gathered.bytes.len();
                field::data_into(item, &mut gathered.bytes)?;
                if gathered.bytes.len() == before {
                    gathered.empty = true;
                }
                gathered.ends.push(gathered.bytes.len());
            }
            None => break,
        }
    }
    Ok(gathered)
}

fn gather_withdrawals(value: Value) -> Result<Gathered, Error> {
    let list = elements(value)?;
    let mut gathered = Gathered { bytes: Vec::with_capacity(list.len() * 48), ends: Vec::with_capacity(list.len()), empty: false };
    let mut cursor = list.iter_array();
    loop {
        match cursor.next() {
            Some(item) => {
                put_withdrawal(&mut gathered.bytes, &decode_withdrawal(item)?);
                gathered.ends.push(gathered.bytes.len());
            }
            None => break,
        }
    }
    Ok(gathered)
}

fn body_of(transactions: &Gathered, withdrawals: &Gathered) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(transactions.bytes.len() + transactions.ends.len() * 4 + withdrawals.bytes.len() + 32);
    let whole = rlp::begin_list(&mut out);
    let listed = rlp::begin_list(&mut out);
    let mut start: usize = 0;
    let mut index: usize = 0;
    while index < transactions.ends.len() {
        let raw = &transactions.bytes[start..transactions.ends[index]];
        if is_legacy(raw) {
            out.extend_from_slice(raw);
        } else {
            rlp::encode_bytes(&mut out, raw);
        }
        start = transactions.ends[index];
        index += 1;
    }
    rlp::end_list(&mut out, listed);
    rlp::encode_list_header(&mut out, 0);
    rlp::encode_list_header(&mut out, withdrawals.bytes.len());
    out.extend_from_slice(withdrawals.bytes.as_slice());
    rlp::end_list(&mut out, whole);
    out
}

fn requests_hash(value: Value) -> Result<[u8; 32], Error> {
    let list = elements(value)?;
    let mut digests: Vec<u8> = Vec::with_capacity(list.len() * 32);
    let mut request: Vec<u8> = Vec::new();
    let mut last: Option<u8> = None;
    let mut cursor = list.iter_array();
    loop {
        match cursor.next() {
            Some(item) => {
                request.clear();
                field::data_into(item, &mut request)?;
                if request.len() < 2 {
                    return Err(Error::ExecutionRequests);
                }
                match last {
                    Some(kind) if kind >= request[0] => return Err(Error::ExecutionRequests),
                    _ => {}
                }
                last = Some(request[0]);
                digests.extend_from_slice(sha256::sha256(request.as_slice()).as_slice());
            }
            None => break,
        }
    }
    Ok(sha256::sha256(digests.as_slice()))
}

fn decode_hashes(value: Value, most: usize) -> Result<Option<Vec<[u8; 32]>>, Error> {
    let list = elements(value)?;
    if list.len() > most {
        return Ok(None);
    }
    let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(list.len());
    let mut cursor = list.iter_array();
    loop {
        match cursor.next() {
            Some(item) => hashes.push(field::fixed::<32>(item)?),
            None => break,
        }
    }
    Ok(Some(hashes))
}

pub fn decode_ethereum_payload(params: Value, era: Era) -> Result<EthereumPayload, Error> {
    let params = field::params(params, 4, 4)?;
    let value = field::element(params, 0)?;
    field::object(value)?;
    let mut extra_data: Vec<u8> = Vec::new();
    field::data_into(field::member(value, b"extraData")?, &mut extra_data)?;
    if extra_data.len() > 32 {
        return Err(Error::BadDataLength);
    }
    let access_list = match era {
        Era::Prague => None,
        Era::Amsterdam => {
            let mut raw: Vec<u8> = Vec::new();
            field::data_into(field::member(value, b"blockAccessList")?, &mut raw)?;
            Some(raw)
        }
    };
    let slot_number = match era {
        Era::Prague => None,
        Era::Amsterdam => Some(field::quantity(field::member(value, b"slotNumber")?)?),
    };
    if era == Era::Prague && (field::optional(value, b"blockAccessList").is_some() || field::optional(value, b"slotNumber").is_some()) {
        return Err(Error::UnsupportedVersion);
    }
    let transactions = gather_transactions(field::member(value, b"transactions")?)?;
    let withdrawals = gather_withdrawals(field::member(value, b"withdrawals")?)?;
    let versioned_hashes = match decode_hashes(field::element(params, 1)?, usize::MAX)? {
        Some(hashes) => hashes,
        None => Vec::new(),
    };
    let claimed = field::fixed::<32>(field::member(value, b"blockHash")?)?;
    let base_fee = field::quantity_word(field::member(value, b"baseFeePerGas")?)?;
    let block_access_list_hash = match &access_list {
        Some(raw) => Some(keccak::keccak256(raw.as_slice())),
        None => None,
    };
    let header = Header {
        parent_hash: field::fixed::<32>(field::member(value, b"parentHash")?)?,
        ommers_hash: payload::EMPTY_OMMERS_HASH,
        beneficiary: field::fixed::<20>(field::member(value, b"feeRecipient")?)?,
        state_root: field::fixed::<32>(field::member(value, b"stateRoot")?)?,
        transactions_root: transactions.root(),
        receipts_root: field::fixed::<32>(field::member(value, b"receiptsRoot")?)?,
        logs_bloom: field::fixed::<256>(field::member(value, b"logsBloom")?)?,
        difficulty: U256([0u64; 4]),
        number: field::quantity(field::member(value, b"blockNumber")?)?,
        gas_limit: field::quantity(field::member(value, b"gasLimit")?)?,
        gas_used: field::quantity(field::member(value, b"gasUsed")?)?,
        timestamp: field::quantity(field::member(value, b"timestamp")?)?,
        extra_data: extra_data.as_slice(),
        mix_hash: field::fixed::<32>(field::member(value, b"prevRandao")?)?,
        nonce: [0u8; 8],
        base_fee: Some(U256::from_be_bytes(&base_fee)),
        withdrawals_root: Some(withdrawals.root()),
        blob_gas_used: Some(field::quantity(field::member(value, b"blobGasUsed")?)?),
        excess_blob_gas: Some(field::quantity(field::member(value, b"excessBlobGas")?)?),
        parent_beacon_block_root: Some(field::fixed::<32>(field::element(params, 2)?)?),
        requests_hash: Some(requests_hash(field::element(params, 3)?)?),
        block_access_list_hash,
        slot_number,
    };
    let mut encoded: Vec<u8> = Vec::with_capacity(768);
    header.encode(&mut encoded);
    let flaw = if transactions.empty {
        Some(Flaw::EmptyTransaction)
    } else if keccak::keccak256(encoded.as_slice()) != claimed {
        Some(Flaw::BlockHash)
    } else {
        None
    };
    Ok(EthereumPayload {
        era,
        number: header.number,
        timestamp: header.timestamp,
        parent_hash: header.parent_hash,
        claimed,
        header: encoded,
        body: body_of(&transactions, &withdrawals),
        access_list,
        versioned_hashes,
        flaw,
    })
}

fn decode_attributes(value: Value, era: Era) -> Result<EthereumAttributes, Error> {
    field::object(value)?;
    let mut withdrawals: Vec<Withdrawal> = Vec::new();
    let mut cursor = elements(field::member(value, b"withdrawals")?)?.iter_array();
    loop {
        match cursor.next() {
            Some(item) => withdrawals.push(decode_withdrawal(item)?),
            None => break,
        }
    }
    let mut extended: [Option<u64>; 2] = [None, None];
    let names = [b"slotNumber".as_slice(), b"targetGasLimit".as_slice()];
    let mut index: usize = 0;
    while index < names.len() {
        extended[index] = match (era, field::optional(value, names[index])) {
            (Era::Prague, Some(_)) => return Err(Error::UnsupportedVersion),
            (Era::Prague, None) => None,
            (Era::Amsterdam, Some(number)) => Some(field::quantity(number)?),
            (Era::Amsterdam, None) => return Err(Error::MissingField),
        };
        index += 1;
    }
    Ok(EthereumAttributes {
        timestamp: field::quantity(field::member(value, b"timestamp")?)?,
        prev_randao: field::fixed::<32>(field::member(value, b"prevRandao")?)?,
        suggested_fee_recipient: field::fixed::<20>(field::member(value, b"suggestedFeeRecipient")?)?,
        withdrawals,
        parent_beacon_block_root: field::fixed::<32>(field::member(value, b"parentBeaconBlockRoot")?)?,
        slot_number: extended[0],
        target_gas_limit: extended[1],
    })
}

pub fn ethereum_payload_id(parent: &[u8; 32], attributes: &EthereumAttributes, version: u8) -> [u8; 8] {
    let mut listed: Vec<u8> = Vec::with_capacity(attributes.withdrawals.len() * 48);
    let mut index: usize = 0;
    while index < attributes.withdrawals.len() {
        put_withdrawal(&mut listed, &attributes.withdrawals[index]);
        index += 1;
    }
    let mut hasher = sha256::Sha256::new();
    hasher.update(parent.as_slice());
    hasher.update(attributes.timestamp.to_be_bytes().as_slice());
    hasher.update(attributes.prev_randao.as_slice());
    hasher.update(attributes.suggested_fee_recipient.as_slice());
    hasher.update(attributes.parent_beacon_block_root.as_slice());
    hasher.update(attributes.slot_number.unwrap_or(0).to_be_bytes().as_slice());
    hasher.update(attributes.target_gas_limit.unwrap_or(0).to_be_bytes().as_slice());
    hasher.update(listed.as_slice());
    let digest = hasher.finalize();
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest[..8]);
    id[0] = version;
    id
}

fn columns_of(value: Value) -> Result<u128, Error> {
    Ok(u128::from_le_bytes(field::fixed::<16>(value)?))
}

pub fn decode_ethereum_forkchoice(params: Value, era: Era) -> Result<EthereumForkchoice, Error> {
    let most = match era {
        Era::Prague => 2,
        Era::Amsterdam => 3,
    };
    let params = field::params(params, 1, most)?;
    let state = decode_forkchoice_state(field::element(params, 0)?)?;
    let custody = match params.index(2) {
        Some(columns) if !columns.is_null() => Some(columns_of(columns)?),
        _ => None,
    };
    let attributes = match params.index(1) {
        Some(value) if !value.is_null() => Some(decode_attributes(value, era).ok()),
        _ => None,
    };
    Ok(EthereumForkchoice { era, state, attributes, custody })
}

pub fn decode_bodies_by_hash(params: Value) -> Result<Option<Vec<[u8; 32]>>, Error> {
    let params = field::params(params, 1, 1)?;
    decode_hashes(field::element(params, 0)?, MOST_BODIES)
}

pub fn decode_bodies_by_range(params: Value) -> Result<(u64, u64), Error> {
    let params = field::params(params, 2, 2)?;
    let start = field::quantity(field::element(params, 0)?)?;
    let count = field::quantity(field::element(params, 1)?)?;
    if start == 0 || count == 0 {
        return Err(Error::BadQuantity);
    }
    Ok((start, count))
}

pub fn decode_get_blobs(params: Value, by_column: bool) -> Result<BlobsWanted, Error> {
    let count = if by_column { 2 } else { 1 };
    let params = field::params(params, count, count)?;
    let columns = if by_column { columns_of(field::element(params, 1)?)? } else { u128::MAX };
    Ok(BlobsWanted { hashes: decode_hashes(field::element(params, 0)?, MOST_BLOB_HASHES)?, columns })
}
