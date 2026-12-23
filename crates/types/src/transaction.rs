use crate::deps;
use crate::deps::U256;
use crate::error::Error;
use crate::reader::fixed_list_header;
use crate::reader::fixed_u64;
use crate::reader::Reader;
use crate::reader::Span;

pub const EIP2930_TX_TYPE: u8 = 0x01;
pub const EIP1559_TX_TYPE: u8 = 0x02;
pub const EIP4844_TX_TYPE: u8 = 0x03;
pub const EIP7702_TX_TYPE: u8 = 0x04;
pub const BASE_TX_TYPE: u8 = 0x79;
pub const DEPOSIT_TX_TYPE: u8 = 0x7e;
const AUTHORIZATION_MAGIC: u8 = 0x05;
const PACKED_HASH_LEN: usize = 33;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TxType {
    Legacy,
    Eip2930,
    Eip1559,
    Eip4844,
    Eip7702,
    Deposit,
}

impl TxType {
    pub fn type_byte(self) -> u8 {
        match self {
            TxType::Legacy => 0,
            TxType::Eip2930 => EIP2930_TX_TYPE,
            TxType::Eip1559 => EIP1559_TX_TYPE,
            TxType::Eip4844 => EIP4844_TX_TYPE,
            TxType::Eip7702 => EIP7702_TX_TYPE,
            TxType::Deposit => DEPOSIT_TX_TYPE,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signature {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub recovery_id: u8,
}

pub struct Transaction<'a> {
    pub raw: &'a [u8],
    pub tx_type: TxType,
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: U256,
    pub input: Span,
    pub max_fee_per_gas: U256,
    pub max_priority_fee_per_gas: U256,
    pub access_list: Span,
    pub access_list_addresses: usize,
    pub access_list_storage_keys: usize,
    pub max_fee_per_blob_gas: U256,
    pub blob_versioned_hashes: Span,
    pub blob_versioned_hash_count: usize,
    pub authorization_list: Span,
    pub authorization_count: usize,
    pub signed_fields: Span,
    pub signature: Signature,
    pub source_hash: [u8; 32],
    pub from: [u8; 20],
    pub mint: u128,
    pub is_system_tx: bool,
}

pub struct AccessListEntry<'a> {
    pub address: [u8; 20],
    pub packed_storage_keys: &'a [u8],
}

impl<'a> AccessListEntry<'a> {
    pub fn storage_key_count(&self) -> usize {
        self.packed_storage_keys.len() / PACKED_HASH_LEN
    }

    pub fn storage_key(&self, index: usize) -> [u8; 32] {
        unpack_hash(self.packed_storage_keys, index)
    }
}

pub struct AccessListCursor<'a> {
    entries: Reader<'a>,
    raw: &'a [u8],
}

impl<'a> AccessListCursor<'a> {
    pub fn next(&mut self) -> Option<AccessListEntry<'a>> {
        if self.entries.is_done() {
            return None;
        }
        let mut entry = match self.entries.list() {
            Ok(entry) => entry,
            Err(_) => {
                return None;
            }
        };
        let address = match entry.address() {
            Ok(address) => address,
            Err(_) => {
                return None;
            }
        };
        let keys = match entry.list() {
            Ok(keys) => keys,
            Err(_) => {
                return None;
            }
        };
        let span = keys.remaining();
        Some(AccessListEntry { address: address, packed_storage_keys: span.of(self.raw) })
    }
}

pub struct Authorization {
    pub chain_id: U256,
    pub address: [u8; 20],
    pub nonce: u64,
    pub y_parity: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub signed_fields: Span,
}

pub struct AuthorizationCursor<'a> {
    entries: Reader<'a>,
}

fn read_authorization<'a>(entries: &mut Reader<'a>) -> Result<Authorization, Error> {
    let mut fields = entries.list()?;
    let start = fields.position();
    let chain_id = fields.word()?;
    let address = fields.address()?;
    let nonce = fields.u64()?;
    let signed_end = fields.position();
    let y_parity = fields.u8()?;
    let r = fields.word_bytes()?;
    let s = fields.word_bytes()?;
    fields.finish()?;
    Ok(Authorization {
        chain_id: chain_id,
        address: address,
        nonce: nonce,
        y_parity: y_parity,
        r: r,
        s: s,
        signed_fields: Span { offset: start, len: signed_end - start },
    })
}

impl<'a> AuthorizationCursor<'a> {
    pub fn next(&mut self) -> Option<Authorization> {
        if self.entries.is_done() {
            return None;
        }
        match read_authorization(&mut self.entries) {
            Ok(authorization) => Some(authorization),
            Err(_) => None,
        }
    }
}

fn unpack_hash(packed: &[u8], index: usize) -> [u8; 32] {
    let start = index * PACKED_HASH_LEN + 1;
    let mut hash = [0u8; 32];
    let mut i: usize = 0;
    while i < 32 {
        hash[i] = packed[start + i];
        i += 1;
    }
    hash
}

fn blank<'a>(raw: &'a [u8], tx_type: TxType) -> Transaction<'a> {
    Transaction {
        raw: raw,
        tx_type: tx_type,
        chain_id: None,
        nonce: 0,
        gas_limit: 0,
        to: None,
        value: deps::zero_word(),
        input: Span::empty(),
        max_fee_per_gas: deps::zero_word(),
        max_priority_fee_per_gas: deps::zero_word(),
        access_list: Span::empty(),
        access_list_addresses: 0,
        access_list_storage_keys: 0,
        max_fee_per_blob_gas: deps::zero_word(),
        blob_versioned_hashes: Span::empty(),
        blob_versioned_hash_count: 0,
        authorization_list: Span::empty(),
        authorization_count: 0,
        signed_fields: Span::empty(),
        signature: Signature { r: [0u8; 32], s: [0u8; 32], recovery_id: 0 },
        source_hash: [0u8; 32],
        from: [0u8; 20],
        mint: 0,
        is_system_tx: false,
    }
}

fn read_hash_list<'a>(reader: &mut Reader<'a>) -> Result<(Span, usize), Error> {
    let mut hashes = reader.list()?;
    let span = hashes.remaining();
    let mut count: usize = 0;
    while !hashes.is_done() {
        hashes.hash()?;
        count += 1;
    }
    Ok((span, count))
}

fn read_access_list<'a>(reader: &mut Reader<'a>, tx: &mut Transaction<'a>) -> Result<(), Error> {
    let mut entries = reader.list()?;
    tx.access_list = entries.remaining();
    let mut addresses: usize = 0;
    let mut storage_keys: usize = 0;
    while !entries.is_done() {
        let mut entry = entries.list()?;
        entry.address()?;
        let (_, count) = read_hash_list(&mut entry)?;
        entry.finish()?;
        addresses += 1;
        storage_keys += count;
    }
    tx.access_list_addresses = addresses;
    tx.access_list_storage_keys = storage_keys;
    Ok(())
}

fn read_authorization_list<'a>(reader: &mut Reader<'a>, tx: &mut Transaction<'a>) -> Result<(), Error> {
    let mut entries = reader.list()?;
    tx.authorization_list = entries.remaining();
    let mut count: usize = 0;
    while !entries.is_done() {
        read_authorization(&mut entries)?;
        count += 1;
    }
    tx.authorization_count = count;
    Ok(())
}

fn read_typed_signature<'a>(fields: &mut Reader<'a>, tx: &mut Transaction<'a>) -> Result<(), Error> {
    let odd = fields.flag()?;
    let r = fields.word_bytes()?;
    let s = fields.word_bytes()?;
    let recovery_id: u8 = if odd { 1 } else { 0 };
    tx.signature = Signature { r: r, s: s, recovery_id: recovery_id };
    Ok(())
}

fn open_fields<'a>(raw: &'a [u8], at: usize) -> Result<Reader<'a>, Error> {
    let mut outer = Reader::new(raw, at, raw.len());
    let fields = outer.list()?;
    if !outer.is_done() {
        return Err(Error::TrailingBytes);
    }
    Ok(fields)
}

pub fn nonce_of(raw: &[u8]) -> Option<u64> {
    let typed = *raw.first()? < 0x80;
    if typed && raw[0] == DEPOSIT_TX_TYPE {
        return None;
    }
    let mut fields = open_fields(raw, typed as usize).ok()?;
    if typed {
        fields.u64().ok()?;
    }
    fields.u64().ok()
}

pub fn gas_limit_of(raw: &[u8]) -> Option<u64> {
    let (_, gas_limit) = after_gas_limit(raw)?;
    Some(gas_limit)
}

pub fn purpose_of(raw: &[u8]) -> Option<([u8; 20], [u8; 4])> {
    let (mut fields, _) = after_gas_limit(raw)?;
    let to = fields.optional_address().ok()??;
    fields.word().ok()?;
    let input = fields.string().ok()?.of(raw);
    let mut selector = [0u8; 4];
    let known = input.len().min(4);
    selector[..known].copy_from_slice(&input[..known]);
    Some((to, selector))
}

fn after_gas_limit(raw: &[u8]) -> Option<(Reader<'_>, u64)> {
    let prices = match *raw.first()? {
        0xc0..=0xff | 1 => 1,
        2 | 4 => 2,
        _ => return None,
    };
    let typed = raw[0] < 0x80;
    let mut fields = open_fields(raw, typed as usize).ok()?;
    if typed {
        fields.u64().ok()?;
    }
    fields.u64().ok()?;
    for _ in 0..prices {
        fields.word().ok()?;
    }
    let gas_limit = fields.u64().ok()?;
    Some((fields, gas_limit))
}

fn decode_legacy<'a>(raw: &'a [u8]) -> Result<Transaction<'a>, Error> {
    let mut fields = open_fields(raw, 0)?;
    let mut tx = blank(raw, TxType::Legacy);
    let start = fields.position();
    tx.nonce = fields.u64()?;
    let gas_price = fields.word()?;
    tx.max_fee_per_gas = gas_price;
    tx.max_priority_fee_per_gas = gas_price;
    tx.gas_limit = fields.u64()?;
    tx.to = fields.optional_address()?;
    tx.value = fields.word()?;
    tx.input = fields.string()?;
    tx.signed_fields = Span { offset: start, len: fields.position() - start };
    let v = fields.u64()?;
    let r = fields.word_bytes()?;
    let s = fields.word_bytes()?;
    fields.finish()?;
    if v == 27 || v == 28 {
        tx.signature = Signature { r: r, s: s, recovery_id: (v - 27) as u8 };
        return Ok(tx);
    }
    if v < 35 {
        return Err(Error::InvalidSignatureV);
    }
    let shifted = v - 35;
    tx.chain_id = Some(shifted / 2);
    tx.signature = Signature { r: r, s: s, recovery_id: (shifted % 2) as u8 };
    Ok(tx)
}

fn decode_typed<'a>(raw: &'a [u8], tx_type: TxType) -> Result<Transaction<'a>, Error> {
    let mut fields = open_fields(raw, 1)?;
    let mut tx = blank(raw, tx_type);
    let start = fields.position();
    tx.chain_id = Some(fields.u64()?);
    tx.nonce = fields.u64()?;
    if tx_type == TxType::Eip2930 {
        let gas_price = fields.word()?;
        tx.max_fee_per_gas = gas_price;
        tx.max_priority_fee_per_gas = gas_price;
    } else {
        tx.max_priority_fee_per_gas = fields.word()?;
        tx.max_fee_per_gas = fields.word()?;
    }
    tx.gas_limit = fields.u64()?;
    tx.to = fields.optional_address()?;
    if tx_type == TxType::Eip4844 || tx_type == TxType::Eip7702 {
        if tx.to.is_none() {
            return Err(Error::MissingDestination);
        }
    }
    tx.value = fields.word()?;
    tx.input = fields.string()?;
    read_access_list(&mut fields, &mut tx)?;
    if tx_type == TxType::Eip4844 {
        tx.max_fee_per_blob_gas = fields.word()?;
        let (span, count) = read_hash_list(&mut fields)?;
        tx.blob_versioned_hashes = span;
        tx.blob_versioned_hash_count = count;
    }
    if tx_type == TxType::Eip7702 {
        read_authorization_list(&mut fields, &mut tx)?;
    }
    tx.signed_fields = Span { offset: start, len: fields.position() - start };
    read_typed_signature(&mut fields, &mut tx)?;
    fields.finish()?;
    Ok(tx)
}

fn decode_deposit<'a>(raw: &'a [u8]) -> Result<Transaction<'a>, Error> {
    let mut fields = open_fields(raw, 1)?;
    let mut tx = blank(raw, TxType::Deposit);
    tx.source_hash = fields.hash()?;
    tx.from = fields.address()?;
    tx.to = fields.optional_address()?;
    tx.mint = fields.u128()?;
    tx.value = fields.word()?;
    tx.gas_limit = fields.u64()?;
    tx.is_system_tx = fields.flag()?;
    tx.input = fields.string()?;
    fields.finish()?;
    Ok(tx)
}

pub fn decode<'a>(raw: &'a [u8]) -> Result<Transaction<'a>, Error> {
    if raw.len() == 0 {
        return Err(Error::Empty);
    }
    let first = raw[0];
    if first >= 0xc0 {
        return decode_legacy(raw);
    }
    if first == EIP2930_TX_TYPE {
        return decode_typed(raw, TxType::Eip2930);
    }
    if first == EIP1559_TX_TYPE {
        return decode_typed(raw, TxType::Eip1559);
    }
    if first == EIP4844_TX_TYPE {
        return decode_typed(raw, TxType::Eip4844);
    }
    if first == EIP7702_TX_TYPE {
        return decode_typed(raw, TxType::Eip7702);
    }
    if first == DEPOSIT_TX_TYPE {
        return decode_deposit(raw);
    }
    if first == BASE_TX_TYPE {
        return Err(Error::BaseTransactionUnsupported);
    }
    Err(Error::UnknownTransactionType)
}

pub fn validate_canonical(raw: &[u8]) -> Result<(), Error> {
    match decode(raw) {
        Ok(_) => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn tx_hash(raw: &[u8]) -> [u8; 32] {
    deps::keccak256(raw)
}

impl<'a> Transaction<'a> {
    pub fn hash(&self) -> [u8; 32] {
        deps::keccak256(self.raw)
    }

    pub fn input(&self) -> &'a [u8] {
        self.input.of(self.raw)
    }

    pub fn is_deposit(&self) -> bool {
        self.tx_type == TxType::Deposit
    }

    pub fn is_create(&self) -> bool {
        self.to.is_none()
    }

    pub fn check_permitted_in_base_block(&self) -> Result<(), Error> {
        if self.tx_type == TxType::Eip4844 {
            return Err(Error::BlobTransactionNotAllowed);
        }
        Ok(())
    }

    pub fn signature(&self) -> Option<Signature> {
        if self.tx_type == TxType::Deposit {
            return None;
        }
        Some(self.signature)
    }

    pub fn signing_hash(&self) -> Option<[u8; 32]> {
        let fields = self.signed_fields.of(self.raw);
        let mut hasher = deps::Hasher::new();
        match self.tx_type {
            TxType::Deposit => {
                return None;
            }
            TxType::Legacy => match self.chain_id {
                None => {
                    let header = fixed_list_header(fields.len());
                    hasher.update(header.as_slice());
                    hasher.update(fields);
                }
                Some(chain_id) => {
                    let chain = fixed_u64(chain_id);
                    let header = fixed_list_header(fields.len() + chain.len + 2);
                    hasher.update(header.as_slice());
                    hasher.update(fields);
                    hasher.update(chain.as_slice());
                    let zeros = [0x80u8, 0x80u8];
                    hasher.update(zeros.as_slice());
                }
            },
            _ => {
                let header = fixed_list_header(fields.len());
                let prefix = [self.tx_type.type_byte()];
                hasher.update(prefix.as_slice());
                hasher.update(header.as_slice());
                hasher.update(fields);
            }
        }
        Some(hasher.finalize())
    }

    pub fn access_list(&self) -> AccessListCursor<'a> {
        AccessListCursor {
            entries: Reader::new(self.raw, self.access_list.offset, self.access_list.end()),
            raw: self.raw,
        }
    }

    pub fn blob_versioned_hash(&self, index: usize) -> Option<[u8; 32]> {
        if index >= self.blob_versioned_hash_count {
            return None;
        }
        Some(unpack_hash(self.blob_versioned_hashes.of(self.raw), index))
    }

    pub fn authorizations(&self) -> AuthorizationCursor<'a> {
        AuthorizationCursor {
            entries: Reader::new(
                self.raw,
                self.authorization_list.offset,
                self.authorization_list.end(),
            ),
        }
    }

    pub fn authorization_signing_hash(&self, authorization: &Authorization) -> [u8; 32] {
        let fields = authorization.signed_fields.of(self.raw);
        let header = fixed_list_header(fields.len());
        let mut hasher = deps::Hasher::new();
        let magic = [AUTHORIZATION_MAGIC];
        hasher.update(magic.as_slice());
        hasher.update(header.as_slice());
        hasher.update(fields);
        hasher.finalize()
    }

    pub fn uses_fee_market(&self) -> bool {
        match self.tx_type {
            TxType::Eip1559 => true,
            TxType::Eip4844 => true,
            TxType::Eip7702 => true,
            _ => false,
        }
    }

    pub fn effective_gas_price(&self, base_fee: U256) -> Option<U256> {
        if self.tx_type == TxType::Deposit {
            return Some(deps::zero_word());
        }
        let max_fee = self.max_fee_per_gas;
        if deps::word_less_than(max_fee, base_fee) {
            return None;
        }
        if !self.uses_fee_market() {
            return Some(max_fee);
        }
        match deps::word_checked_add(base_fee, self.max_priority_fee_per_gas) {
            None => Some(max_fee),
            Some(sum) => {
                if deps::word_less_than(max_fee, sum) {
                    Some(max_fee)
                } else {
                    Some(sum)
                }
            }
        }
    }
}
