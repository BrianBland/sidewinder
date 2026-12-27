use crate::attributes::write_withdrawal;
use crate::field;
use crate::payload_json::EnvelopeVersion;
use json::Writer;
use payload::Withdrawal;
use types::Header;

const POINT: usize = 48;

pub struct EthereumEnvelope<'a> {
    pub version: EnvelopeVersion,
    pub header: &'a Header<'a>,
    pub block_hash: [u8; 32],
    pub transactions: &'a [&'a [u8]],
    pub withdrawals: &'a [Withdrawal],
    pub access_list: &'a [u8],
    pub block_value: [u8; 32],
    pub requests: &'a [Vec<u8>],
    pub commitments: &'a [&'a [u8]],
    pub proofs: &'a [&'a [u8]],
    pub blobs: &'a [&'a [u8]],
}

fn write_points(writer: &mut Writer, groups: &[&[u8]]) {
    writer.begin_array();
    let mut index: usize = 0;
    while index < groups.len() {
        let mut left = groups[index];
        while let Some((point, rest)) = left.split_at_checked(POINT) {
            writer.hex_bytes(point);
            left = rest;
        }
        index += 1;
    }
    writer.end_array();
}

fn write_list(writer: &mut Writer, items: &[&[u8]]) {
    writer.begin_array();
    let mut index: usize = 0;
    while index < items.len() {
        writer.hex_bytes(items[index]);
        index += 1;
    }
    writer.end_array();
}

fn write_payload(writer: &mut Writer, envelope: &EthereumEnvelope) {
    let header = envelope.header;
    writer.begin_object();
    writer.key(b"parentHash");
    writer.hex_bytes(header.parent_hash.as_slice());
    writer.key(b"feeRecipient");
    writer.hex_bytes(header.beneficiary.as_slice());
    writer.key(b"stateRoot");
    writer.hex_bytes(header.state_root.as_slice());
    writer.key(b"receiptsRoot");
    writer.hex_bytes(header.receipts_root.as_slice());
    writer.key(b"logsBloom");
    writer.hex_bytes(header.logs_bloom.as_slice());
    writer.key(b"prevRandao");
    writer.hex_bytes(header.mix_hash.as_slice());
    let numbers = [(b"blockNumber".as_slice(), header.number), (b"gasLimit", header.gas_limit), (b"gasUsed", header.gas_used), (b"timestamp", header.timestamp)];
    let mut index: usize = 0;
    while index < numbers.len() {
        writer.key(numbers[index].0);
        writer.quantity_u64(numbers[index].1);
        index += 1;
    }
    writer.key(b"extraData");
    writer.hex_bytes(header.extra_data);
    writer.key(b"baseFeePerGas");
    field::write_quantity_word(writer, &header.base_fee.unwrap_or(types::U256([0u64; 4])).to_be_bytes());
    writer.key(b"blockHash");
    writer.hex_bytes(envelope.block_hash.as_slice());
    writer.key(b"transactions");
    write_list(writer, envelope.transactions);
    writer.key(b"withdrawals");
    writer.begin_array();
    index = 0;
    while index < envelope.withdrawals.len() {
        write_withdrawal(writer, &envelope.withdrawals[index]);
        index += 1;
    }
    writer.end_array();
    writer.key(b"blobGasUsed");
    writer.quantity_u64(header.blob_gas_used.unwrap_or(0));
    writer.key(b"excessBlobGas");
    writer.quantity_u64(header.excess_blob_gas.unwrap_or(0));
    if envelope.version == EnvelopeVersion::V6 {
        writer.key(b"blockAccessList");
        writer.hex_bytes(envelope.access_list);
        writer.key(b"slotNumber");
        writer.quantity_u64(header.slot_number.unwrap_or(0));
    }
    writer.end_object();
}

pub fn write_ethereum_envelope(writer: &mut Writer, envelope: &EthereumEnvelope) {
    writer.begin_object();
    writer.key(b"executionPayload");
    write_payload(writer, envelope);
    writer.key(b"blockValue");
    field::write_quantity_word(writer, &envelope.block_value);
    writer.key(b"blobsBundle");
    writer.begin_object();
    writer.key(b"commitments");
    write_points(writer, envelope.commitments);
    writer.key(b"proofs");
    write_points(writer, envelope.proofs);
    writer.key(b"blobs");
    write_list(writer, envelope.blobs);
    writer.end_object();
    writer.key(b"shouldOverrideBuilder");
    writer.boolean(false);
    writer.key(b"executionRequests");
    writer.begin_array();
    let mut index: usize = 0;
    while index < envelope.requests.len() {
        writer.hex_bytes(envelope.requests[index].as_slice());
        index += 1;
    }
    writer.end_array();
    writer.end_object();
}

pub fn write_blob_and_proof(writer: &mut Writer, blob: &[u8], proof: &[u8]) {
    writer.begin_object();
    writer.key(b"blob");
    writer.hex_bytes(blob);
    writer.key(b"proof");
    writer.hex_bytes(proof);
    writer.end_object();
}

pub fn write_blob_and_proofs(writer: &mut Writer, blob: &[u8], proofs: &[u8]) {
    writer.begin_object();
    writer.key(b"blob");
    writer.hex_bytes(blob);
    writer.key(b"proofs");
    write_points(writer, &[proofs]);
    writer.end_object();
}

pub fn write_cells_and_proofs(writer: &mut Writer, cells: &[Option<(&[u8], &[u8])>]) {
    writer.begin_object();
    let names = [b"blob_cells".as_slice(), b"proofs"];
    let mut part: usize = 0;
    while part < 2 {
        writer.key(names[part]);
        writer.begin_array();
        let mut index: usize = 0;
        while index < cells.len() {
            match cells[index] {
                Some((cell, proof)) => writer.hex_bytes(if part == 0 { cell } else { proof }),
                None => writer.null(),
            }
            index += 1;
        }
        writer.end_array();
        part += 1;
    }
    writer.end_object();
}
