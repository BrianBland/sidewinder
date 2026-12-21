use crate::deps;
use crate::deps::U256;
use crate::error::Error;
use crate::reader::Reader;

pub struct Header<'a> {
    pub parent_hash: [u8; 32],
    pub ommers_hash: [u8; 32],
    pub beneficiary: [u8; 20],
    pub state_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub logs_bloom: [u8; 256],
    pub difficulty: U256,
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: &'a [u8],
    pub mix_hash: [u8; 32],
    pub nonce: [u8; 8],
    pub base_fee: Option<U256>,
    pub withdrawals_root: Option<[u8; 32]>,
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub parent_beacon_block_root: Option<[u8; 32]>,
    pub requests_hash: Option<[u8; 32]>,
}

impl<'a> Header<'a> {
    pub fn optional_field_count(&self) -> usize {
        if self.base_fee.is_none() {
            return 0;
        }
        if self.withdrawals_root.is_none() {
            return 1;
        }
        if self.blob_gas_used.is_none() {
            return 2;
        }
        if self.excess_blob_gas.is_none() {
            return 3;
        }
        if self.parent_beacon_block_root.is_none() {
            return 4;
        }
        if self.requests_hash.is_none() {
            return 5;
        }
        6
    }

    pub fn optional_fields_form_prefix(&self) -> bool {
        let mut present: usize = 0;
        if self.base_fee.is_some() {
            present += 1;
        }
        if self.withdrawals_root.is_some() {
            present += 1;
        }
        if self.blob_gas_used.is_some() {
            present += 1;
        }
        if self.excess_blob_gas.is_some() {
            present += 1;
        }
        if self.parent_beacon_block_root.is_some() {
            present += 1;
        }
        if self.requests_hash.is_some() {
            present += 1;
        }
        present == self.optional_field_count()
    }

    fn encode_optional_fields(&self, payload: &mut Vec<u8>) {
        match self.base_fee {
            None => {
                return;
            }
            Some(base_fee) => {
                deps::put_word(payload, base_fee);
            }
        }
        match self.withdrawals_root {
            None => {
                return;
            }
            Some(root) => {
                deps::put_bytes(payload, root.as_slice());
            }
        }
        match self.blob_gas_used {
            None => {
                return;
            }
            Some(used) => {
                deps::put_u64(payload, used);
            }
        }
        match self.excess_blob_gas {
            None => {
                return;
            }
            Some(excess) => {
                deps::put_u64(payload, excess);
            }
        }
        match self.parent_beacon_block_root {
            None => {
                return;
            }
            Some(root) => {
                deps::put_bytes(payload, root.as_slice());
            }
        }
        match self.requests_hash {
            None => {
                return;
            }
            Some(hash) => {
                deps::put_bytes(payload, hash.as_slice());
            }
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut payload: Vec<u8> = Vec::with_capacity(640);
        deps::put_bytes(&mut payload, self.parent_hash.as_slice());
        deps::put_bytes(&mut payload, self.ommers_hash.as_slice());
        deps::put_bytes(&mut payload, self.beneficiary.as_slice());
        deps::put_bytes(&mut payload, self.state_root.as_slice());
        deps::put_bytes(&mut payload, self.transactions_root.as_slice());
        deps::put_bytes(&mut payload, self.receipts_root.as_slice());
        deps::put_bytes(&mut payload, self.logs_bloom.as_slice());
        deps::put_word(&mut payload, self.difficulty);
        deps::put_u64(&mut payload, self.number);
        deps::put_u64(&mut payload, self.gas_limit);
        deps::put_u64(&mut payload, self.gas_used);
        deps::put_u64(&mut payload, self.timestamp);
        deps::put_bytes(&mut payload, self.extra_data);
        deps::put_bytes(&mut payload, self.mix_hash.as_slice());
        deps::put_bytes(&mut payload, self.nonce.as_slice());
        self.encode_optional_fields(&mut payload);
        deps::put_list(out, payload.as_slice());
    }

    pub fn hash(&self) -> [u8; 32] {
        let mut encoded: Vec<u8> = Vec::with_capacity(648);
        self.encode(&mut encoded);
        deps::keccak256(encoded.as_slice())
    }
}

fn fixed_span<const N: usize>(raw: &[u8], reader: &mut Reader) -> Result<[u8; N], Error> {
    let span = reader.string()?;
    if span.len != N {
        return Err(Error::WrongLength);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(span.of(raw));
    Ok(out)
}

pub fn decode_header<'a>(raw: &'a [u8]) -> Result<Header<'a>, Error> {
    let mut outer = Reader::new(raw, 0, raw.len());
    let mut fields = outer.list()?;
    outer.finish()?;
    let parent_hash = fields.hash()?;
    let ommers_hash = fields.hash()?;
    let beneficiary = fields.address()?;
    let state_root = fields.hash()?;
    let transactions_root = fields.hash()?;
    let receipts_root = fields.hash()?;
    let logs_bloom = fixed_span::<256>(raw, &mut fields)?;
    let difficulty = fields.word()?;
    let number = fields.u64()?;
    let gas_limit = fields.u64()?;
    let gas_used = fields.u64()?;
    let timestamp = fields.u64()?;
    let extra_data = fields.string()?.of(raw);
    let mix_hash = fields.hash()?;
    let nonce = fixed_span::<8>(raw, &mut fields)?;
    let base_fee = if fields.is_done() { None } else { Some(fields.word()?) };
    let withdrawals_root = if fields.is_done() { None } else { Some(fields.hash()?) };
    let blob_gas_used = if fields.is_done() { None } else { Some(fields.u64()?) };
    let excess_blob_gas = if fields.is_done() { None } else { Some(fields.u64()?) };
    let parent_beacon_block_root = if fields.is_done() { None } else { Some(fields.hash()?) };
    let requests_hash = if fields.is_done() { None } else { Some(fields.hash()?) };
    fields.finish()?;
    Ok(Header {
        parent_hash,
        ommers_hash,
        beneficiary,
        state_root,
        transactions_root,
        receipts_root,
        logs_bloom,
        difficulty,
        number,
        gas_limit,
        gas_used,
        timestamp,
        extra_data,
        mix_hash,
        nonce,
        base_fee,
        withdrawals_root,
        blob_gas_used,
        excess_blob_gas,
        parent_beacon_block_root,
        requests_hash,
    })
}
