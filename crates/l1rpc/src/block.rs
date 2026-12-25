use derive::L1Header;
use json::Value;

use crate::field;
use crate::field::Fault;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockId {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlobClaim {
    pub index: u64,
    pub versioned_hash: [u8; 32],
}

pub struct Block {
    pub header: L1Header,
    pub receipts_root: [u8; 32],
    pub logs_bloom: [u8; 256],
    pub transactions: Vec<Vec<u8>>,
}

impl Block {
    pub fn raw_transactions(&self) -> Vec<&[u8]> {
        let mut raw: Vec<&[u8]> = Vec::with_capacity(self.transactions.len());
        let mut index: usize = 0;
        while index < self.transactions.len() {
            raw.push(self.transactions[index].as_slice());
            index += 1;
        }
        raw
    }

    pub fn blobs_sent_to(&self, inbox: &[u8; 20]) -> Vec<BlobClaim> {
        let mut claims: Vec<BlobClaim> = Vec::new();
        let mut blob: u64 = 0;
        let mut index: usize = 0;
        while index < self.transactions.len() {
            let raw = self.transactions[index].as_slice();
            index += 1;
            if raw.len() == 0 || raw[0] != types::TxType::Eip4844.type_byte() {
                continue;
            }
            let tx = match types::decode(raw) {
                Ok(tx) => tx,
                Err(_) => continue,
            };
            let wanted = match tx.to {
                Some(to) => to == *inbox,
                None => false,
            };
            let mut at: usize = 0;
            while at < tx.blob_versioned_hash_count {
                match tx.blob_versioned_hash(at) {
                    Some(versioned_hash) => {
                        if wanted {
                            claims.push(BlobClaim { index: blob, versioned_hash: versioned_hash });
                        }
                    }
                    None => {}
                }
                blob = blob.wrapping_add(1);
                at += 1;
            }
        }
        claims
    }
}

fn put_word(out: &mut Vec<u8>, word: &[u8; 32]) {
    rlp::encode_be_trimmed(out, word.as_slice());
}

fn put_to(tx: &Value, out: &mut Vec<u8>) -> Result<(), Fault> {
    match field::optional_fixed::<20>(tx, "to")? {
        Some(to) => rlp::encode_bytes(out, to.as_slice()),
        None => rlp::encode_bytes(out, &[]),
    }
    Ok(())
}

fn put_input(tx: &Value, out: &mut Vec<u8>) -> Result<(), Fault> {
    let mut input: Vec<u8> = Vec::new();
    field::bytes(tx, "input", &mut input)?;
    rlp::encode_bytes(out, input.as_slice());
    Ok(())
}

fn put_hashes(list: &Value, name: &'static str, out: &mut Vec<u8>) -> Result<(), Fault> {
    if list.kind() != json::Kind::Array {
        return Err(Fault::Invalid(name));
    }
    let marker = rlp::begin_list(out);
    let mut items = list.iter_array();
    loop {
        match items.next() {
            Some(item) => rlp::encode_bytes(out, field::fixed_of::<32>(&item, name)?.as_slice()),
            None => break,
        }
    }
    rlp::end_list(out, marker);
    Ok(())
}

fn put_access_list(tx: &Value, out: &mut Vec<u8>) -> Result<(), Fault> {
    let list = field::required(tx, "accessList")?;
    if list.kind() != json::Kind::Array {
        return Err(Fault::Invalid("accessList"));
    }
    let marker = rlp::begin_list(out);
    let mut entries = list.iter_array();
    loop {
        let entry = match entries.next() {
            Some(entry) => entry,
            None => break,
        };
        let inner = rlp::begin_list(out);
        rlp::encode_bytes(out, field::fixed::<20>(&entry, "address")?.as_slice());
        put_hashes(&field::required(&entry, "storageKeys")?, "storageKeys", out)?;
        rlp::end_list(out, inner);
    }
    rlp::end_list(out, marker);
    Ok(())
}

fn put_authorizations(tx: &Value, out: &mut Vec<u8>) -> Result<(), Fault> {
    let list = field::required(tx, "authorizationList")?;
    if list.kind() != json::Kind::Array {
        return Err(Fault::Invalid("authorizationList"));
    }
    let marker = rlp::begin_list(out);
    let mut entries = list.iter_array();
    loop {
        let entry = match entries.next() {
            Some(entry) => entry,
            None => break,
        };
        let inner = rlp::begin_list(out);
        put_word(out, &field::word(&entry, "chainId")?);
        rlp::encode_bytes(out, field::fixed::<20>(&entry, "address")?.as_slice());
        rlp::encode_u64(out, field::number(&entry, "nonce")?);
        put_parity(&entry, out)?;
        put_word(out, &field::word(&entry, "r")?);
        put_word(out, &field::word(&entry, "s")?);
        rlp::end_list(out, inner);
    }
    rlp::end_list(out, marker);
    Ok(())
}

fn put_parity(signed: &Value, out: &mut Vec<u8>) -> Result<(), Fault> {
    let parity = match field::optional_number(signed, "yParity")? {
        Some(parity) => parity,
        None => field::number(signed, "v")?,
    };
    rlp::encode_u64(out, parity);
    Ok(())
}

pub fn encode_transaction(tx: &Value) -> Result<Vec<u8>, Fault> {
    let kind = match field::optional_number(tx, "type")? {
        Some(kind) => kind,
        None => 0,
    };
    if kind > 4 {
        return Err(Fault::TransactionType(kind));
    }
    let mut out: Vec<u8> = Vec::new();
    if kind != 0 {
        out.push(kind as u8);
    }
    let marker = rlp::begin_list(&mut out);
    if kind != 0 {
        put_word(&mut out, &field::word(tx, "chainId")?);
    }
    rlp::encode_u64(&mut out, field::number(tx, "nonce")?);
    if kind < 2 {
        put_word(&mut out, &field::word(tx, "gasPrice")?);
    } else {
        put_word(&mut out, &field::word(tx, "maxPriorityFeePerGas")?);
        put_word(&mut out, &field::word(tx, "maxFeePerGas")?);
    }
    rlp::encode_u64(&mut out, field::number(tx, "gas")?);
    put_to(tx, &mut out)?;
    put_word(&mut out, &field::word(tx, "value")?);
    put_input(tx, &mut out)?;
    if kind != 0 {
        put_access_list(tx, &mut out)?;
    }
    if kind == 3 {
        put_word(&mut out, &field::word(tx, "maxFeePerBlobGas")?);
        put_hashes(&field::required(tx, "blobVersionedHashes")?, "blobVersionedHashes", &mut out)?;
    }
    if kind == 4 {
        put_authorizations(tx, &mut out)?;
    }
    if kind == 0 {
        rlp::encode_u64(&mut out, field::number(tx, "v")?);
    } else {
        put_parity(tx, &mut out)?;
    }
    put_word(&mut out, &field::word(tx, "r")?);
    put_word(&mut out, &field::word(tx, "s")?);
    rlp::end_list(&mut out, marker);
    Ok(out)
}

pub fn decode_block_id(reply: &[u8]) -> Result<BlockId, Fault> {
    let document = field::parse(reply)?;
    let block = field::result(&document)?;
    Ok(BlockId {
        number: field::number(&block, "number")?,
        hash: field::fixed::<32>(&block, "hash")?,
        parent_hash: field::fixed::<32>(&block, "parentHash")?,
        timestamp: field::number(&block, "timestamp")?,
    })
}

fn header_hash(header: &types::Header, accesses: Option<[u8; 32]>, slot: Option<u64>) -> Option<[u8; 32]> {
    let (accesses, slot) = match (accesses, slot) {
        (None, None) => return Some(header.hash()),
        (Some(accesses), Some(slot)) if header.requests_hash.is_some() => (accesses, slot),
        _ => return None,
    };
    let mut short: Vec<u8> = Vec::with_capacity(648);
    header.encode(&mut short);
    let fields = rlp::decode_exact(short.as_slice()).ok()?;
    let mut whole: Vec<u8> = Vec::with_capacity(696);
    let marker = rlp::begin_list(&mut whole);
    whole.extend_from_slice(fields.payload());
    rlp::encode_bytes(&mut whole, accesses.as_slice());
    rlp::encode_u64(&mut whole, slot);
    rlp::end_list(&mut whole, marker);
    Some(keccak::keccak256(whole.as_slice()))
}

pub fn decode_block(reply: &[u8]) -> Result<Block, Fault> {
    let document = field::parse(reply)?;
    let block = field::result(&document)?;
    let mut extra: Vec<u8> = Vec::new();
    field::bytes(&block, "extraData", &mut extra)?;
    let base_fee = field::number(&block, "baseFeePerGas")?;
    let header = types::Header {
        parent_hash: field::fixed::<32>(&block, "parentHash")?,
        ommers_hash: field::fixed::<32>(&block, "sha3Uncles")?,
        beneficiary: field::fixed::<20>(&block, "miner")?,
        state_root: field::fixed::<32>(&block, "stateRoot")?,
        transactions_root: field::fixed::<32>(&block, "transactionsRoot")?,
        receipts_root: field::fixed::<32>(&block, "receiptsRoot")?,
        logs_bloom: field::fixed::<256>(&block, "logsBloom")?,
        difficulty: field::uint(&block, "difficulty")?,
        number: field::number(&block, "number")?,
        gas_limit: field::number(&block, "gasLimit")?,
        gas_used: field::number(&block, "gasUsed")?,
        timestamp: field::number(&block, "timestamp")?,
        extra_data: extra.as_slice(),
        mix_hash: field::fixed::<32>(&block, "mixHash")?,
        nonce: field::fixed::<8>(&block, "nonce")?,
        base_fee: Some(types::U256::from_u64(base_fee)),
        withdrawals_root: field::optional_fixed::<32>(&block, "withdrawalsRoot")?,
        blob_gas_used: field::optional_number(&block, "blobGasUsed")?,
        excess_blob_gas: field::optional_number(&block, "excessBlobGas")?,
        parent_beacon_block_root: field::optional_fixed::<32>(&block, "parentBeaconBlockRoot")?,
        requests_hash: field::optional_fixed::<32>(&block, "requestsHash")?,
    };
    let accesses = field::optional_fixed::<32>(&block, "blockAccessListHash")?;
    let slot = field::optional_number(&block, "slotNumber")?;
    let hash = field::fixed::<32>(&block, "hash")?;
    if !header.optional_fields_form_prefix() || header_hash(&header, accesses, slot) != Some(hash) {
        return Err(Fault::HeaderHash);
    }
    let list = field::required(&block, "transactions")?;
    if list.kind() != json::Kind::Array {
        return Err(Fault::Invalid("transactions"));
    }
    let mut transactions: Vec<Vec<u8>> = Vec::with_capacity(list.len());
    let mut items = list.iter_array();
    loop {
        match items.next() {
            Some(item) => transactions.push(encode_transaction(&item)?),
            None => break,
        }
    }
    let decoded = Block {
        header: L1Header {
            number: header.number,
            hash: hash,
            parent_hash: header.parent_hash,
            timestamp: header.timestamp,
            base_fee: base_fee,
            excess_blob_gas: header.excess_blob_gas,
            mix_hash: header.mix_hash,
            parent_beacon_block_root: header.parent_beacon_block_root,
        },
        receipts_root: header.receipts_root,
        logs_bloom: header.logs_bloom,
        transactions: transactions,
    };
    if types::ordered_trie_root(decoded.raw_transactions().as_slice()) != header.transactions_root {
        return Err(Fault::TransactionsRoot);
    }
    Ok(decoded)
}
