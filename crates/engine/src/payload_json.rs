use std::sync::Arc;

use crate::attributes::write_withdrawal;
use crate::error::Error;
use crate::field;
use crate::field::ByteList;
use json::Kind;
use json::Value;
use json::Writer;
use payload::Payload;
use payload::Version;
use types::Header;
use types::U256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnvelopeVersion {
    V3,
    V4,
    V5,
    V6,
}

impl EnvelopeVersion {
    pub fn payload_version(self) -> Version {
        match self {
            EnvelopeVersion::V3 => Version::V3,
            EnvelopeVersion::V4 => Version::V4,
            EnvelopeVersion::V5 | EnvelopeVersion::V6 => Version::V4,
        }
    }

    pub fn has_parent_beacon_block_root(self) -> bool {
        match self {
            EnvelopeVersion::V5 | EnvelopeVersion::V6 => false,
            _ => true,
        }
    }

    pub fn has_execution_requests(self) -> bool {
        match self {
            EnvelopeVersion::V3 => false,
            _ => true,
        }
    }
}

fn payload_error<T>(result: Result<T, payload::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Payload(error)),
    }
}

pub fn decode_execution_payload(value: Value, version: Version, ssz: &mut Vec<u8>) -> Result<(), Error> {
    if !version.has_blob_gas() {
        return Err(Error::UnsupportedVersion);
    }
    field::object(value)?;
    let mut extra_data: Vec<u8> = Vec::new();
    field::data_into(field::member(value, b"extraData")?, &mut extra_data)?;
    let mut logs_bloom: Vec<u8> = Vec::with_capacity(256);
    field::data_into(field::member(value, b"logsBloom")?, &mut logs_bloom)?;
    if logs_bloom.len() != 256 {
        return Err(Error::BadDataLength);
    }
    let mut bloom = [0u8; 256];
    let mut index: usize = 0;
    while index < 256 {
        bloom[index] = logs_bloom[index];
        index += 1;
    }
    let transactions = field::member(value, b"transactions")?;
    if transactions.kind() != Kind::Array {
        return Err(Error::ExpectedArray);
    }
    field::empty_array(field::member(value, b"withdrawals")?, Error::WithdrawalsNotEmpty)?;
    let withdrawals_root = if version.has_withdrawals_root() {
        field::fixed::<32>(field::member(value, b"withdrawalsRoot")?)?
    } else {
        payload::EMPTY_TRIE_ROOT
    };
    let requests_hash = if version.has_requests_hash() { Some(payload::EMPTY_REQUESTS_HASH) } else { None };
    let base_fee = field::quantity_word(field::member(value, b"baseFeePerGas")?)?;
    let block_hash = field::fixed::<32>(field::member(value, b"blockHash")?)?;
    let header = Header {
        parent_hash: field::fixed::<32>(field::member(value, b"parentHash")?)?,
        ommers_hash: payload::EMPTY_OMMERS_HASH,
        beneficiary: field::fixed::<20>(field::member(value, b"feeRecipient")?)?,
        state_root: field::fixed::<32>(field::member(value, b"stateRoot")?)?,
        transactions_root: payload::EMPTY_TRIE_ROOT,
        receipts_root: field::fixed::<32>(field::member(value, b"receiptsRoot")?)?,
        logs_bloom: bloom,
        difficulty: U256([0u64; 4]),
        number: field::quantity(field::member(value, b"blockNumber")?)?,
        gas_limit: field::quantity(field::member(value, b"gasLimit")?)?,
        gas_used: field::quantity(field::member(value, b"gasUsed")?)?,
        timestamp: field::quantity(field::member(value, b"timestamp")?)?,
        extra_data: extra_data.as_slice(),
        mix_hash: field::fixed::<32>(field::member(value, b"prevRandao")?)?,
        nonce: [0u8; 8],
        base_fee: Some(U256::from_be_bytes(&base_fee)),
        withdrawals_root: Some(withdrawals_root),
        blob_gas_used: Some(field::quantity(field::member(value, b"blobGasUsed")?)?),
        excess_blob_gas: Some(field::quantity(field::member(value, b"excessBlobGas")?)?),
        parent_beacon_block_root: Some([0u8; 32]),
        requests_hash,
        block_access_list_hash: None,
        slot_number: None,
    };
    let start = ssz.len();
    ssz.reserve(value.raw().len() / 2);
    let mut cursor = transactions.iter_array();
    let written = payload::encode_written_payload(version, &header, &block_hash, transactions.len(), ssz, |_, out| match cursor.next() {
        Some(transaction) => field::data_into(transaction, out),
        None => Err(Error::ExpectedArray),
    });
    if let Err(error) = written {
        ssz.truncate(start);
        return Err(error);
    }
    match Payload::decode(version, ssz.get(start..).unwrap_or(&[])) {
        Ok(_) => Ok(()),
        Err(error) => {
            ssz.truncate(start);
            Err(Error::Payload(error))
        }
    }
}

pub fn write_execution_payload(writer: &mut Writer, payload: &Payload) {
    writer.begin_object();
    writer.key(b"parentHash");
    writer.hex_bytes(payload.parent_hash().as_slice());
    writer.key(b"feeRecipient");
    writer.hex_bytes(payload.fee_recipient().as_slice());
    writer.key(b"stateRoot");
    writer.hex_bytes(payload.state_root().as_slice());
    writer.key(b"receiptsRoot");
    writer.hex_bytes(payload.receipts_root().as_slice());
    writer.key(b"logsBloom");
    writer.hex_bytes(payload.logs_bloom());
    writer.key(b"prevRandao");
    writer.hex_bytes(payload.prev_randao().as_slice());
    writer.key(b"blockNumber");
    writer.quantity_u64(payload.block_number());
    writer.key(b"gasLimit");
    writer.quantity_u64(payload.gas_limit());
    writer.key(b"gasUsed");
    writer.quantity_u64(payload.gas_used());
    writer.key(b"timestamp");
    writer.quantity_u64(payload.timestamp());
    writer.key(b"extraData");
    writer.hex_bytes(payload.extra_data());
    writer.key(b"baseFeePerGas");
    field::write_quantity_word(writer, &U256::to_be_bytes(payload.base_fee_per_gas()));
    writer.key(b"blockHash");
    writer.hex_bytes(payload.block_hash().as_slice());
    writer.key(b"transactions");
    writer.begin_array();
    let mut index: usize = 0;
    while index < payload.transaction_count() {
        match payload.transaction(index) {
            Some(transaction) => writer.hex_bytes(transaction),
            None => {}
        }
        index += 1;
    }
    writer.end_array();
    if payload.has_withdrawals() {
        writer.key(b"withdrawals");
        writer.begin_array();
        index = 0;
        while index < payload.withdrawal_count() {
            match payload.withdrawal(index) {
                Some(withdrawal) => write_withdrawal(writer, &withdrawal),
                None => {}
            }
            index += 1;
        }
        writer.end_array();
    }
    match payload.blob_gas_used() {
        Some(used) => {
            writer.key(b"blobGasUsed");
            writer.quantity_u64(used);
        }
        None => {}
    }
    match payload.excess_blob_gas() {
        Some(excess) => {
            writer.key(b"excessBlobGas");
            writer.quantity_u64(excess);
        }
        None => {}
    }
    match payload.withdrawals_root() {
        Some(root) => {
            writer.key(b"withdrawalsRoot");
            writer.hex_bytes(root.as_slice());
        }
        None => {}
    }
    writer.end_object();
}

pub struct NewPayloadRequest {
    pub version: Version,
    pub ssz: Arc<Vec<u8>>,
    pub parent_beacon_block_root: [u8; 32],
}

impl NewPayloadRequest {
    pub fn payload(&self) -> Result<Payload<'_>, Error> {
        payload_error(Payload::decode(self.version, self.ssz.as_slice()))
    }

    pub fn check_block_hash(&self) -> Result<(), Error> {
        let view = self.payload()?;
        payload_error(view.check_block_hash(Some(self.parent_beacon_block_root)))
    }
}

pub fn decode_new_payload(params: Value, version: Version) -> Result<NewPayloadRequest, Error> {
    let count = if version.has_requests_hash() { 4 } else { 3 };
    let params = field::params(params, count, count)?;
    let mut ssz: Vec<u8> = Vec::new();
    decode_execution_payload(field::element(params, 0)?, version, &mut ssz)?;
    field::empty_array(field::element(params, 1)?, Error::VersionedHashesNotEmpty)?;
    let parent_beacon_block_root = field::fixed::<32>(field::element(params, 2)?)?;
    if version.has_requests_hash() {
        field::empty_array(field::element(params, 3)?, Error::ExecutionRequestsNotEmpty)?;
    }
    Ok(NewPayloadRequest { version, ssz: Arc::new(ssz), parent_beacon_block_root })
}

pub fn write_new_payload_params(writer: &mut Writer, payload: &Payload, parent_beacon_block_root: &[u8; 32]) {
    writer.begin_array();
    write_execution_payload(writer, payload);
    writer.begin_array();
    writer.end_array();
    writer.hex_bytes(parent_beacon_block_root.as_slice());
    if payload.version().has_requests_hash() {
        writer.begin_array();
        writer.end_array();
    }
    writer.end_array();
}

pub fn decode_get_payload(params: Value) -> Result<[u8; 8], Error> {
    let params = field::params(params, 1, 1)?;
    field::fixed::<8>(field::element(params, 0)?)
}

pub fn write_get_payload_params(writer: &mut Writer, id: &[u8; 8]) {
    writer.begin_array();
    writer.hex_bytes(id.as_slice());
    writer.end_array();
}

#[derive(Clone, Copy)]
pub struct Envelope<'a> {
    pub version: EnvelopeVersion,
    pub payload: Payload<'a>,
    pub block_value: [u8; 32],
    pub should_override_builder: bool,
    pub parent_beacon_block_root: [u8; 32],
    pub execution_requests: &'a [&'a [u8]],
}

pub struct DecodedEnvelope {
    pub version: EnvelopeVersion,
    pub ssz: Vec<u8>,
    pub block_value: [u8; 32],
    pub should_override_builder: bool,
    pub parent_beacon_block_root: Option<[u8; 32]>,
    pub execution_requests: ByteList,
}

impl DecodedEnvelope {
    pub fn payload(&self) -> Result<Payload<'_>, Error> {
        payload_error(Payload::decode(self.version.payload_version(), self.ssz.as_slice()))
    }
}

pub fn write_envelope(writer: &mut Writer, envelope: &Envelope) {
    writer.begin_object();
    writer.key(b"executionPayload");
    write_execution_payload(writer, &envelope.payload);
    writer.key(b"blockValue");
    field::write_quantity_word(writer, &envelope.block_value);
    writer.key(b"blobsBundle");
    writer.begin_object();
    writer.key(b"commitments");
    writer.begin_array();
    writer.end_array();
    writer.key(b"proofs");
    writer.begin_array();
    writer.end_array();
    writer.key(b"blobs");
    writer.begin_array();
    writer.end_array();
    writer.end_object();
    writer.key(b"shouldOverrideBuilder");
    writer.boolean(envelope.should_override_builder);
    if envelope.version.has_parent_beacon_block_root() {
        writer.key(b"parentBeaconBlockRoot");
        writer.hex_bytes(envelope.parent_beacon_block_root.as_slice());
    }
    if envelope.version.has_execution_requests() {
        writer.key(b"executionRequests");
        writer.begin_array();
        let mut index: usize = 0;
        while index < envelope.execution_requests.len() {
            writer.hex_bytes(envelope.execution_requests[index]);
            index += 1;
        }
        writer.end_array();
    }
    writer.end_object();
}

pub fn decode_envelope(value: Value, version: EnvelopeVersion) -> Result<DecodedEnvelope, Error> {
    field::object(value)?;
    let mut ssz: Vec<u8> = Vec::new();
    decode_execution_payload(field::member(value, b"executionPayload")?, version.payload_version(), &mut ssz)?;
    let block_value = field::quantity_word(field::member(value, b"blockValue")?)?;
    let bundle = field::member(value, b"blobsBundle")?;
    if bundle.kind() != Kind::Object {
        return Err(Error::ExpectedObject);
    }
    field::empty_array(field::member(bundle, b"commitments")?, Error::BlobsBundleNotEmpty)?;
    field::empty_array(field::member(bundle, b"proofs")?, Error::BlobsBundleNotEmpty)?;
    field::empty_array(field::member(bundle, b"blobs")?, Error::BlobsBundleNotEmpty)?;
    let should_override_builder = field::boolean(field::member(value, b"shouldOverrideBuilder")?)?;
    let parent_beacon_block_root = if version.has_parent_beacon_block_root() {
        Some(field::fixed::<32>(field::member(value, b"parentBeaconBlockRoot")?)?)
    } else {
        None
    };
    let execution_requests = if version.has_execution_requests() {
        ByteList::decode(field::member(value, b"executionRequests")?)?
    } else {
        ByteList::new()
    };
    Ok(DecodedEnvelope { version, ssz, block_value, should_override_builder, parent_beacon_block_root, execution_requests })
}
