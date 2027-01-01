use std::sync::Arc;

use json::Value;
use payload::Payload;
use payload::Version;
use types::Header;
use types::U256;

use crate::params::{arguments, array, data, data_into, fixed, object, quantity, quantity_word, Wrong};

impl From<payload::Error> for Wrong {
    fn from(_: payload::Error) -> Wrong {
        Wrong::Params
    }
}

pub fn empty(value: Option<Value>) -> Result<(), Wrong> {
    array(value, 0)?;
    Ok(())
}

pub fn header<'a>(block: &Value, extra_data: &'a [u8]) -> Result<Header<'a>, Wrong> {
    Ok(Header {
        parent_hash: fixed(block.get(b"parentHash"))?,
        ommers_hash: payload::EMPTY_OMMERS_HASH,
        beneficiary: fixed(block.get(b"feeRecipient"))?,
        state_root: fixed(block.get(b"stateRoot"))?,
        transactions_root: payload::EMPTY_TRIE_ROOT,
        receipts_root: fixed(block.get(b"receiptsRoot"))?,
        logs_bloom: fixed(block.get(b"logsBloom"))?,
        difficulty: U256::ZERO,
        number: quantity(block.get(b"blockNumber"))?,
        gas_limit: quantity(block.get(b"gasLimit"))?,
        gas_used: quantity(block.get(b"gasUsed"))?,
        timestamp: quantity(block.get(b"timestamp"))?,
        extra_data,
        mix_hash: fixed(block.get(b"prevRandao"))?,
        nonce: [0u8; 8],
        base_fee: Some(U256::from_be_bytes(&quantity_word(block.get(b"baseFeePerGas"))?)),
        withdrawals_root: Some(payload::EMPTY_TRIE_ROOT),
        blob_gas_used: Some(quantity(block.get(b"blobGasUsed"))?),
        excess_blob_gas: Some(quantity(block.get(b"excessBlobGas"))?),
        parent_beacon_block_root: Some([0u8; 32]),
        requests_hash: None,
        block_access_list_hash: None,
        slot_number: None,
    })
}

pub fn decode_execution_payload(value: Option<Value>, version: Version) -> Result<Vec<u8>, Wrong> {
    let block = object(value)?;
    let extra_data = data(block.get(b"extraData"))?;
    let mut header = header(&block, extra_data.as_slice())?;
    if version.has_withdrawals_root() {
        header.withdrawals_root = Some(fixed(block.get(b"withdrawalsRoot"))?);
    }
    if version.has_requests_hash() {
        header.requests_hash = Some(payload::EMPTY_REQUESTS_HASH);
    }
    empty(block.get(b"withdrawals"))?;
    let block_hash: [u8; 32] = fixed(block.get(b"blockHash"))?;
    let transactions = array(block.get(b"transactions"), usize::MAX)?;
    let mut ssz: Vec<u8> = Vec::with_capacity(block.raw().len() / 2);
    let mut items = transactions.iter_array();
    payload::encode_written_payload(version, &header, &block_hash, transactions.len(), &mut ssz, |_, out| data_into(items.next(), out))?;
    Payload::decode(version, ssz.as_slice())?;
    Ok(ssz)
}

pub struct NewPayloadRequest {
    pub version: Version,
    pub ssz: Arc<Vec<u8>>,
    pub parent_beacon_block_root: [u8; 32],
}

impl NewPayloadRequest {
    pub fn payload(&self) -> Result<Payload<'_>, payload::Error> {
        Payload::decode(self.version, self.ssz.as_slice())
    }

    pub fn check_block_hash(&self) -> Result<(), payload::Error> {
        self.payload()?.check_block_hash(Some(self.parent_beacon_block_root))
    }
}

pub fn decode_new_payload(params: Option<Value>, version: Version) -> Result<NewPayloadRequest, Wrong> {
    let (block, blobs, root) = if version.has_requests_hash() {
        let [block, blobs, root, requests] = arguments(params, 4)?;
        empty(requests)?;
        (block, blobs, root)
    } else {
        let [block, blobs, root] = arguments(params, 3)?;
        (block, blobs, root)
    };
    empty(blobs)?;
    Ok(NewPayloadRequest { version, ssz: Arc::new(decode_execution_payload(block, version)?), parent_beacon_block_root: fixed(root)? })
}
