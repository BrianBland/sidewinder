use crate::payload::Payload;

const MAX_BYTES_PER_TRANSACTION: u64 = 1 << 30;
const MAX_TRANSACTIONS_PER_PAYLOAD: u64 = 1 << 20;
const MAX_WITHDRAWALS_PER_PAYLOAD: u64 = 16;
const MAX_EXTRA_DATA_BYTES: u64 = 32;

fn address_chunk(address: &[u8; 20]) -> [u8; 32] {
    let mut chunk = [0u8; 32];
    let mut index: usize = 0;
    while index < 20 {
        chunk[index] = address[index];
        index += 1;
    }
    chunk
}

fn transactions_root(payload: &Payload) -> Option<[u8; 32]> {
    let count = payload.transaction_count();
    let mut roots: Vec<[u8; 32]> = Vec::with_capacity(count);
    let mut index: usize = 0;
    while index < count {
        let transaction = match payload.transaction(index) {
            Some(transaction) => transaction,
            None => return None,
        };
        match ssz::root_of_byte_list(transaction, MAX_BYTES_PER_TRANSACTION) {
            Some(root) => roots.push(root),
            None => return None,
        }
        index += 1;
    }
    ssz::root_of_list(roots.as_slice(), MAX_TRANSACTIONS_PER_PAYLOAD)
}

fn withdrawals_root(payload: &Payload) -> Option<[u8; 32]> {
    let count = payload.withdrawal_count();
    let mut roots: Vec<[u8; 32]> = Vec::with_capacity(count);
    let mut index: usize = 0;
    while index < count {
        let withdrawal = match payload.withdrawal(index) {
            Some(withdrawal) => withdrawal,
            None => return None,
        };
        let fields = [
            ssz::root_of_uint64(withdrawal.index),
            ssz::root_of_uint64(withdrawal.validator_index),
            address_chunk(&withdrawal.address),
            ssz::root_of_uint64(withdrawal.amount),
        ];
        match ssz::merkleize(fields.as_slice(), 4) {
            Some(root) => roots.push(root),
            None => return None,
        }
        index += 1;
    }
    ssz::root_of_list(roots.as_slice(), MAX_WITHDRAWALS_PER_PAYLOAD)
}

pub fn hash_tree_root(payload: &Payload) -> Option<[u8; 32]> {
    let mut fields: Vec<[u8; 32]> = Vec::with_capacity(18);
    fields.push(payload.parent_hash());
    fields.push(address_chunk(&payload.fee_recipient()));
    fields.push(payload.state_root());
    fields.push(payload.receipts_root());
    fields.push(ssz::root_of_byte_vector(payload.logs_bloom()));
    fields.push(payload.prev_randao());
    fields.push(ssz::root_of_uint64(payload.block_number()));
    fields.push(ssz::root_of_uint64(payload.gas_limit()));
    fields.push(ssz::root_of_uint64(payload.gas_used()));
    fields.push(ssz::root_of_uint64(payload.timestamp()));
    match ssz::root_of_byte_list(payload.extra_data(), MAX_EXTRA_DATA_BYTES) {
        Some(root) => fields.push(root),
        None => return None,
    }
    fields.push(ssz::root_of_uint256_be(&types::U256::to_be_bytes(payload.base_fee_per_gas())));
    fields.push(payload.block_hash());
    match transactions_root(payload) {
        Some(root) => fields.push(root),
        None => return None,
    }
    if payload.has_withdrawals() {
        match withdrawals_root(payload) {
            Some(root) => fields.push(root),
            None => return None,
        }
    }
    match payload.blob_gas_used() {
        Some(used) => fields.push(ssz::root_of_uint64(used)),
        None => {}
    }
    match payload.excess_blob_gas() {
        Some(excess) => fields.push(ssz::root_of_uint64(excess)),
        None => {}
    }
    match payload.withdrawals_root() {
        Some(root) => fields.push(root),
        None => {}
    }
    let mut limit: u64 = 1;
    while limit < fields.len() as u64 {
        limit *= 2;
    }
    ssz::merkleize(fields.as_slice(), limit)
}
