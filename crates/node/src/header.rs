use evm::Address;
use evm::B256;
use rlp::Rlp;
use u256::U256;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExecHeader {
    pub parent_hash: B256,
    pub coinbase: Address,
    pub state_root: B256,
    pub receipts_root: B256,
    pub logs_bloom: [u8; 256],
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub prevrandao: B256,
    pub base_fee: U256,
    pub blob_gas_used: Option<u64>,
    pub parent_beacon_block_root: Option<B256>,
    pub extra_data: Vec<u8>,
    pub withdrawals_root: Option<B256>,
}

fn field<'a>(fields: &[Rlp<'a>], index: usize) -> Option<Rlp<'a>> {
    if index < fields.len() {
        Some(fields[index])
    } else {
        None
    }
}

fn hash_at<'a>(fields: &[Rlp<'a>], index: usize) -> Option<B256> {
    match field(fields, index) {
        Some(item) => match item.as_hash() {
            Ok(hash) => Some(hash),
            Err(_) => None,
        },
        None => None,
    }
}

fn number_at<'a>(fields: &[Rlp<'a>], index: usize) -> Option<u64> {
    match field(fields, index) {
        Some(item) => match item.as_u64() {
            Ok(value) => Some(value),
            Err(_) => None,
        },
        None => None,
    }
}

pub fn parse_header(raw: &[u8]) -> Option<ExecHeader> {
    let list = match rlp::decode_exact(raw) {
        Ok(list) => list,
        Err(_) => return None,
    };
    let mut cursor = match list.items() {
        Ok(cursor) => cursor,
        Err(_) => return None,
    };
    let mut fields: Vec<Rlp> = Vec::new();
    loop {
        match cursor.next() {
            None => break,
            Some(Err(_)) => return None,
            Some(Ok(item)) => fields.push(item),
        }
    }
    if fields.len() < 16 {
        return None;
    }
    let coinbase = match fields[2].as_address() {
        Ok(address) => address,
        Err(_) => return None,
    };
    let bloom_bytes = match fields[6].as_bytes() {
        Ok(bytes) => bytes,
        Err(_) => return None,
    };
    if bloom_bytes.len() != 256 {
        return None;
    }
    let mut logs_bloom = [0u8; 256];
    logs_bloom.copy_from_slice(bloom_bytes);
    let base_fee = match fields[15].as_u256_bytes() {
        Ok(bytes) => U256::from_be_bytes(&bytes),
        Err(_) => return None,
    };
    let extra_data = match fields[12].as_bytes() {
        Ok(bytes) => bytes.to_vec(),
        Err(_) => return None,
    };
    let withdrawals_root = if fields.len() > 16 { Some(hash_at(fields.as_slice(), 16)?) } else { None };
    let blob_gas_used = if fields.len() > 17 { Some(number_at(fields.as_slice(), 17)?) } else { None };
    let parent_beacon_block_root = if fields.len() > 19 { Some(hash_at(fields.as_slice(), 19)?) } else { None };
    Some(ExecHeader {
        parent_hash: hash_at(fields.as_slice(), 0)?,
        coinbase,
        state_root: hash_at(fields.as_slice(), 3)?,
        receipts_root: hash_at(fields.as_slice(), 5)?,
        logs_bloom,
        number: number_at(fields.as_slice(), 8)?,
        gas_limit: number_at(fields.as_slice(), 9)?,
        gas_used: number_at(fields.as_slice(), 10)?,
        timestamp: number_at(fields.as_slice(), 11)?,
        prevrandao: hash_at(fields.as_slice(), 13)?,
        base_fee,
        blob_gas_used,
        parent_beacon_block_root,
        extra_data,
        withdrawals_root,
    })
}
