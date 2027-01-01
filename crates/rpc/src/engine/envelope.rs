use json::Writer;
use payload::Payload;
use payload::Version;
use types::Header;

const POINT: usize = 48;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnvelopeVersion {
    V3,
    V4,
    V5,
}

fn write_points(writer: &mut Writer, points: &[u8]) {
    writer.begin_array();
    let mut left = points;
    while let Some((point, rest)) = left.split_at_checked(POINT) {
        writer.hex_bytes(point);
        left = rest;
    }
    writer.end_array();
}

impl EnvelopeVersion {
    pub fn payload_version(self) -> Version {
        match self {
            EnvelopeVersion::V3 => Version::V3,
            EnvelopeVersion::V4 | EnvelopeVersion::V5 => Version::V4,
        }
    }
}

fn write_empty_array(writer: &mut Writer) {
    writer.begin_array();
    writer.end_array();
}

fn write_payload(writer: &mut Writer, payload: &Payload, header: &Header) {
    writer.begin_object();
    writer.hex_field(b"parentHash", header.parent_hash.as_slice());
    writer.hex_field(b"feeRecipient", header.beneficiary.as_slice());
    writer.hex_field(b"stateRoot", header.state_root.as_slice());
    writer.hex_field(b"receiptsRoot", header.receipts_root.as_slice());
    writer.hex_field(b"logsBloom", header.logs_bloom.as_slice());
    writer.hex_field(b"prevRandao", header.mix_hash.as_slice());
    writer.quantity_field(b"blockNumber", header.number);
    writer.quantity_field(b"gasLimit", header.gas_limit);
    writer.quantity_field(b"gasUsed", header.gas_used);
    writer.quantity_field(b"timestamp", header.timestamp);
    writer.hex_field(b"extraData", header.extra_data);
    writer.word_field(b"baseFeePerGas", &header.base_fee.unwrap_or(types::U256::ZERO).to_be_bytes());
    writer.hex_field(b"blockHash", payload.block_hash().as_slice());
    writer.key(b"transactions");
    writer.begin_array();
    for index in 0..payload.transaction_count() {
        writer.hex_bytes(payload.transaction(index).unwrap_or(&[]));
    }
    writer.end_array();
    writer.key(b"withdrawals");
    write_empty_array(writer);
    writer.quantity_field(b"blobGasUsed", header.blob_gas_used.unwrap_or(0));
    writer.quantity_field(b"excessBlobGas", header.excess_blob_gas.unwrap_or(0));
    writer.hash_if(b"withdrawalsRoot", payload.withdrawals_root());
    writer.end_object();
}

pub fn write_base_envelope(writer: &mut Writer, version: EnvelopeVersion, ssz: &[u8], block_value: [u8; 32], parent_beacon_block_root: [u8; 32]) -> Result<(), payload::Error> {
    let payload = Payload::decode(version.payload_version(), ssz)?;
    let header = payload.to_header_with_transactions_root(Some(parent_beacon_block_root), [0; 32])?;
    writer.begin_object();
    writer.key(b"executionPayload");
    write_payload(writer, &payload, &header);
    writer.word_field(b"blockValue", &block_value);
    writer.key(b"blobsBundle");
    writer.begin_object();
    for name in [&b"commitments"[..], b"proofs", b"blobs"] {
        writer.key(name);
        write_empty_array(writer);
    }
    writer.end_object();
    writer.key(b"shouldOverrideBuilder");
    writer.boolean(false);
    if version != EnvelopeVersion::V5 {
        writer.hex_field(b"parentBeaconBlockRoot", parent_beacon_block_root.as_slice());
    }
    if version != EnvelopeVersion::V3 {
        writer.key(b"executionRequests");
        write_empty_array(writer);
    }
    writer.end_object();
    Ok(())
}

pub fn write_blob_and_proofs(writer: &mut Writer, blob: &[u8], proofs: &[u8]) {
    writer.begin_object();
    writer.hex_field(b"blob", blob);
    writer.key(b"proofs");
    write_points(writer, proofs);
    writer.end_object();
}

fn write_present<'a>(writer: &mut Writer, items: impl Iterator<Item = Option<&'a [u8]>>) {
    writer.begin_array();
    for item in items {
        match item {
            Some(bytes) => writer.hex_bytes(bytes),
            None => writer.null(),
        }
    }
    writer.end_array();
}

pub fn write_cells_and_proofs(writer: &mut Writer, cells: &[Option<(&[u8], &[u8])>]) {
    writer.begin_object();
    writer.key(b"blob_cells");
    write_present(writer, cells.iter().map(|found| found.map(|(cell, _)| cell)));
    writer.key(b"proofs");
    write_present(writer, cells.iter().map(|found| found.map(|(_, proof)| proof)));
    writer.end_object();
}
