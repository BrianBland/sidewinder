use json::Value;
use types::Bundle;

use super::attributes::{forkchoice_state, put_withdrawal, transactions, withdrawals, ForkchoiceState};
use super::payload::header;
use crate::params::{arguments, array, data, data_into, fixed, given, list, maybe, object, quantity, Wrong};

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

pub struct EthereumForkchoice {
    pub state: ForkchoiceState,
    pub wants_payload: bool,
}

fn root_of(items: &Bundle) -> [u8; 32] {
    let views: Vec<&[u8]> = items.iter().collect();
    types::ordered_trie_root(views.as_slice())
}

fn body_of(transactions: &Bundle, withdrawals: &Bundle) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(transactions.weight().saturating_add(transactions.len().saturating_mul(4)).saturating_add(withdrawals.weight()).saturating_add(32));
    let whole = rlp::begin_list(&mut out);
    let listed = rlp::begin_list(&mut out);
    for raw in transactions.iter() {
        crate::ethereum::put_transaction(&mut out, raw);
    }
    rlp::end_list(&mut out, listed);
    rlp::encode_list_header(&mut out, 0);
    rlp::encode_list_header(&mut out, withdrawals.weight());
    for withdrawal in withdrawals.iter() {
        out.extend_from_slice(withdrawal);
    }
    rlp::end_list(&mut out, whole);
    out
}

fn requests_hash(value: Option<Value>) -> Result<[u8; 32], Wrong> {
    let mut requests = array(value, 256)?.iter_array();
    let mut digests: Vec<u8> = Vec::new();
    let mut request: Vec<u8> = Vec::new();
    let mut last: Option<u8> = None;
    while let Some(item) = requests.next() {
        request.clear();
        data_into(Some(item), &mut request)?;
        match request.first() {
            Some(kind) if request.len() > 1 && last.is_none_or(|last| last < *kind) => last = Some(*kind),
            _ => return Err(Wrong::Params),
        }
        digests.extend_from_slice(sha256::sha256(request.as_slice()).as_slice());
    }
    Ok(sha256::sha256(digests.as_slice()))
}

fn of_era<T>(value: Option<Value>, era: Era, read: impl Fn(Option<Value>) -> Result<T, Wrong>) -> Result<Option<T>, Wrong> {
    match (era, given(value)) {
        (Era::Prague, None) => Ok(None),
        (Era::Prague, Some(_)) => Err(Wrong::Params),
        (Era::Amsterdam, given) => Ok(Some(read(given)?)),
    }
}

pub fn decode_ethereum_payload(params: Option<Value>, era: Era) -> Result<EthereumPayload, Wrong> {
    let [block, hashes, root, requests] = arguments(params, 4)?;
    let block = object(block)?;
    let extra_data = data(block.get(b"extraData"))?;
    if extra_data.len() > 32 {
        return Err(Wrong::Params);
    }
    let access_list = of_era(block.get(b"blockAccessList"), era, data)?;
    let transactions = transactions(block.get(b"transactions"))?;
    let mut listed: Vec<Vec<u8>> = Vec::new();
    for withdrawal in withdrawals(block.get(b"withdrawals"))?.iter() {
        let mut encoded: Vec<u8> = Vec::with_capacity(48);
        put_withdrawal(&mut encoded, withdrawal);
        listed.push(encoded);
    }
    let withdrawals = Bundle::gather(listed.iter().map(|encoded| encoded.as_slice()));
    let claimed: [u8; 32] = fixed(block.get(b"blockHash"))?;
    let mut header = header(&block, extra_data.as_slice())?;
    header.transactions_root = root_of(&transactions);
    header.withdrawals_root = Some(root_of(&withdrawals));
    header.parent_beacon_block_root = Some(fixed(root)?);
    header.requests_hash = Some(requests_hash(requests)?);
    header.block_access_list_hash = access_list.as_ref().map(|raw| keccak::keccak256(raw.as_slice()));
    header.slot_number = of_era(block.get(b"slotNumber"), era, quantity)?;
    let mut encoded: Vec<u8> = Vec::with_capacity(768);
    header.encode(&mut encoded);
    let flaw = if transactions.iter().any(|raw| raw.is_empty()) {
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
        versioned_hashes: list(hashes, usize::MAX, fixed)?,
        flaw,
    })
}

pub fn columns(value: Option<Value>) -> Result<u128, Wrong> {
    Ok(u128::from_le_bytes(fixed(value)?))
}

pub fn decode_ethereum_forkchoice(params: Option<Value>, era: Era) -> Result<EthereumForkchoice, Wrong> {
    let [state, asked, custody] = arguments(params, 1)?;
    if era == Era::Prague && custody.is_some() {
        return Err(Wrong::Params);
    }
    let _ = maybe(custody, columns)?;
    Ok(EthereumForkchoice { state: forkchoice_state(state)?, wants_payload: given(asked).is_some() })
}
