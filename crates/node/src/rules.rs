use chainspec::ChainConfig;
use chainspec::Fork;
use chainspec::HeaderFields;

use crate::header::ExecHeader;

const MAX_EXTRA_DATA_BYTES: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HeaderFault {
    Undecodable,
    Number,
    Timestamp,
    GasUsed,
    BaseFee,
    ExtraData,
    ProofOfWork,
    BlobGas,
    MissingField,
    Requests,
    Withdrawals,
}

const EMPTY_OMMERS: [u8; 32] = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a,
    0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];
const EMPTY_TRIE: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e, 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c,
    0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];
const EMPTY_REQUESTS: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b,
    0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

fn payloads<'a>(raw: &'a [u8]) -> Option<Vec<&'a [u8]>> {
    let item = match rlp::decode_exact(raw) {
        Ok(item) => item,
        Err(_) => return None,
    };
    let mut cursor = match item.items() {
        Ok(cursor) => cursor,
        Err(_) => return None,
    };
    let mut out: Vec<&'a [u8]> = Vec::with_capacity(21);
    loop {
        match cursor.next() {
            None => return Some(out),
            Some(Ok(field)) => match field.as_bytes() {
                Ok(bytes) => out.push(bytes),
                Err(_) => return None,
            },
            Some(Err(_)) => return None,
        }
    }
}

fn all_zero(bytes: &[u8]) -> bool {
    let mut index: usize = 0;
    while index < bytes.len() {
        if bytes[index] != 0 {
            return false;
        }
        index += 1;
    }
    true
}

pub fn header_fault(chain: &ChainConfig, parent: &ExecHeader, header: &ExecHeader, raw: &[u8]) -> Option<HeaderFault> {
    let fields = match payloads(raw) {
        Some(fields) => fields,
        None => return Some(HeaderFault::Undecodable),
    };
    if fields.len() < 16 {
        return Some(HeaderFault::Undecodable);
    }
    if Some(header.number) != parent.number.checked_add(1) {
        return Some(HeaderFault::Number);
    }
    let same_second = chain.is_active(Fork::Denim, header.timestamp);
    if header.timestamp < parent.timestamp || (header.timestamp == parent.timestamp && !same_second) {
        return Some(HeaderFault::Timestamp);
    }
    if header.gas_used > header.gas_limit {
        return Some(HeaderFault::GasUsed);
    }
    if fields[1] != EMPTY_OMMERS.as_slice() || !all_zero(fields[7]) || !all_zero(fields[14]) {
        return Some(HeaderFault::ProofOfWork);
    }
    if header.extra_data.len() > MAX_EXTRA_DATA_BYTES {
        return Some(HeaderFault::ExtraData);
    }
    let above = HeaderFields {
        timestamp: parent.timestamp,
        gas_limit: parent.gas_limit,
        gas_used: parent.gas_used,
        base_fee_per_gas: Some(parent.base_fee.low_u64()),
        blob_gas_used: parent.blob_gas_used,
        extra_data: parent.extra_data.as_slice(),
    };
    let expected = match chain.next_base_fee(&above, header.timestamp) {
        Some(expected) => expected,
        None => return Some(HeaderFault::BaseFee),
    };
    if header.base_fee != u256::U256::from_u64(expected) {
        return Some(HeaderFault::BaseFee);
    }
    let canyon = chain.is_active(Fork::Canyon, header.timestamp);
    let ecotone = chain.is_active(Fork::Ecotone, header.timestamp);
    let isthmus = chain.is_active(Fork::Isthmus, header.timestamp);
    if fields.len() != 16 + canyon as usize + 3 * ecotone as usize + isthmus as usize {
        return Some(HeaderFault::MissingField);
    }
    if ecotone && fields[18].len() != 0 {
        return Some(HeaderFault::BlobGas);
    }
    if isthmus && fields[20] != EMPTY_REQUESTS.as_slice() {
        return Some(HeaderFault::Requests);
    }
    if canyon && !isthmus && fields[16] != EMPTY_TRIE.as_slice() {
        return Some(HeaderFault::Withdrawals);
    }
    None
}
