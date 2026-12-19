use crate::Error;
use types::{Header, U256};

fn word(bytes: &[u8; 32]) -> U256 {
    let mut limbs = [0u64; 4];
    let mut limb = 0;
    while limb < 4 {
        let mut value = 0u64;
        let mut byte = 0;
        while byte < 8 {
            value = (value << 8) | bytes[(3 - limb) * 8 + byte] as u64;
            byte += 1;
        }
        limbs[limb] = value;
        limb += 1;
    }
    U256(limbs)
}

pub fn decode_header<'a>(compact: &'a [u8]) -> Result<Header<'a>, Error> {
    let stored = match mdbx::reth::decode_header(compact) {
        Some(stored) => stored,
        None => return Err(Error::Compact),
    };
    if stored.block_access_list_hash.is_some() || stored.slot_number.is_some() {
        return Err(Error::UnsupportedHeaderField);
    }
    if stored.logs_bloom.len() != 256 {
        return Err(Error::Compact);
    }
    let mut logs_bloom = [0u8; 256];
    logs_bloom.copy_from_slice(stored.logs_bloom);
    let header = Header {
        parent_hash: stored.parent_hash,
        ommers_hash: stored.ommers_hash,
        beneficiary: stored.beneficiary,
        state_root: stored.state_root,
        transactions_root: stored.transactions_root,
        receipts_root: stored.receipts_root,
        logs_bloom,
        difficulty: word(&stored.difficulty),
        number: stored.number,
        gas_limit: stored.gas_limit,
        gas_used: stored.gas_used,
        timestamp: stored.timestamp,
        extra_data: stored.extra_data,
        mix_hash: stored.mix_hash,
        nonce: stored.nonce.to_be_bytes(),
        base_fee: match stored.base_fee_per_gas {
            Some(fee) => Some(U256([fee, 0, 0, 0])),
            None => None,
        },
        withdrawals_root: stored.withdrawals_root,
        blob_gas_used: stored.blob_gas_used,
        excess_blob_gas: stored.excess_blob_gas,
        parent_beacon_block_root: stored.parent_beacon_block_root,
        requests_hash: stored.requests_hash,
    };
    if !header.optional_fields_form_prefix() {
        return Err(Error::UnsupportedHeaderField);
    }
    Ok(header)
}
