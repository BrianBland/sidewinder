use crate::Error;

pub const LEGACY_TYPE: u8 = 0x00;
pub const EIP2930_TYPE: u8 = 0x01;
pub const EIP1559_TYPE: u8 = 0x02;
pub const EIP7702_TYPE: u8 = 0x04;
pub const DEPOSIT_TYPE: u8 = 0x7e;

pub const TRANSACTION_LIMIT: usize = 1 << 26;
pub const RECEIPT_LIMIT: usize = 1 << 28;

const EXTENDED_TYPE: usize = 3;
const SIGNATURE_SIZE: usize = 64;
const RECEIPT_ZSTD_FLAG: u8 = 0x02;

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        if count > self.remaining() {
            return Err(Error::Compact);
        }
        let taken = &self.bytes[self.at..self.at + count];
        self.at += count;
        Ok(taken)
    }

    fn rest(&mut self) -> &'a [u8] {
        let taken = &self.bytes[self.at..];
        self.at = self.bytes.len();
        taken
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn varuint(&mut self) -> Result<usize, Error> {
        let mut value = 0usize;
        let mut shift = 0u32;
        while shift < 35 {
            let byte = self.byte()?;
            value |= ((byte & 0x7f) as usize) << shift;
            if byte < 0x80 {
                return Ok(value);
            }
            shift += 7;
        }
        Err(Error::Compact)
    }

    fn flags(&mut self, width: usize) -> Result<Flags, Error> {
        let raw = self.take(width)?;
        let mut bits = 0u32;
        let mut index = 0;
        while index < width {
            bits |= (raw[index] as u32) << (8 * index as u32);
            index += 1;
        }
        Ok(Flags { bits })
    }

    fn optional(&mut self, present: bool, limit: usize) -> Result<&'a [u8], Error> {
        if !present {
            return Ok(&self.bytes[self.at..self.at]);
        }
        let length = self.varuint()?;
        if length > limit {
            return Err(Error::Compact);
        }
        self.take(length)
    }
}

struct Flags {
    bits: u32,
}

impl Flags {
    fn next(&mut self, width: u32) -> usize {
        let value = self.bits & ((1u32 << width) - 1);
        self.bits >>= width;
        value as usize
    }

    fn length(&mut self, width: u32, limit: usize) -> Result<usize, Error> {
        let value = self.next(width);
        if value > limit {
            return Err(Error::Compact);
        }
        Ok(value)
    }

    fn finish(&self) -> Result<(), Error> {
        if self.bits != 0 {
            return Err(Error::Compact);
        }
        Ok(())
    }
}

fn be_uint(bytes: &[u8]) -> u128 {
    let mut value = 0u128;
    let mut index = 0;
    while index < bytes.len() {
        value = (value << 8) | bytes[index] as u128;
        index += 1;
    }
    value
}

fn put_destination(out: &mut Vec<u8>, reader: &mut Reader, present: bool) -> Result<(), Error> {
    if present {
        rlp::encode_bytes(out, reader.take(20)?);
    } else {
        out.push(0x80);
    }
    Ok(())
}

fn put_little_endian_word(out: &mut Vec<u8>, word: &[u8]) {
    let mut reversed = [0u8; 32];
    let mut index = 0;
    while index < 32 {
        reversed[index] = word[31 - index];
        index += 1;
    }
    rlp::encode_be_trimmed(out, &reversed);
}

fn put_access_list(out: &mut Vec<u8>, reader: &mut Reader) -> Result<(), Error> {
    let list = rlp::begin_list(out);
    let count = reader.varuint()?;
    let mut index = 0;
    while index < count {
        let length = reader.varuint()?;
        let mut item = Reader { bytes: reader.take(length)?, at: 0 };
        let entry = rlp::begin_list(out);
        rlp::encode_bytes(out, item.take(20)?);
        let keys = rlp::begin_list(out);
        let key_count = item.varuint()?;
        let mut key = 0;
        while key < key_count {
            rlp::encode_bytes(out, item.take(32)?);
            key += 1;
        }
        rlp::end_list(out, keys);
        rlp::end_list(out, entry);
        if item.remaining() != 0 {
            return Err(Error::Compact);
        }
        index += 1;
    }
    rlp::end_list(out, list);
    Ok(())
}

fn put_authorizations(out: &mut Vec<u8>, reader: &mut Reader) -> Result<(), Error> {
    let list = rlp::begin_list(out);
    let count = reader.varuint()?;
    let mut index = 0;
    while index < count {
        let length = reader.varuint()?;
        let mut item = Reader { bytes: reader.take(length)?, at: 0 };
        let parity = item.byte()?;
        let r = item.take(32)?;
        let s = item.take(32)?;
        let mut flags = item.flags(2)?;
        let chain_length = flags.length(6, 32)?;
        let nonce_length = flags.length(4, 8)?;
        flags.finish()?;
        let entry = rlp::begin_list(out);
        rlp::encode_be_trimmed(out, item.take(chain_length)?);
        rlp::encode_bytes(out, item.take(20)?);
        rlp::encode_be_trimmed(out, item.take(nonce_length)?);
        rlp::encode_u64(out, parity as u64);
        put_little_endian_word(out, r);
        put_little_endian_word(out, s);
        rlp::end_list(out, entry);
        if item.remaining() != 0 {
            return Err(Error::Compact);
        }
        index += 1;
    }
    rlp::end_list(out, list);
    Ok(())
}

fn put_signature(out: &mut Vec<u8>, parity: u128, signature: &[u8]) {
    let encoded = parity.to_be_bytes();
    rlp::encode_be_trimmed(out, &encoded);
    put_little_endian_word(out, &signature[..32]);
    put_little_endian_word(out, &signature[32..]);
}

fn legacy(out: &mut Vec<u8>, reader: &mut Reader, parity: u128, signature: &[u8]) -> Result<(), Error> {
    let mut flags = reader.flags(3)?;
    let has_chain = flags.next(1) != 0;
    let nonce_length = flags.length(4, 8)?;
    let price_length = flags.length(5, 16)?;
    let gas_length = flags.length(4, 8)?;
    let has_destination = flags.next(1) != 0;
    let value_length = flags.length(6, 32)?;
    flags.finish()?;
    let chain = reader.optional(has_chain, 8)?;
    let list = rlp::begin_list(out);
    rlp::encode_be_trimmed(out, reader.take(nonce_length)?);
    rlp::encode_be_trimmed(out, reader.take(price_length)?);
    rlp::encode_be_trimmed(out, reader.take(gas_length)?);
    put_destination(out, reader, has_destination)?;
    rlp::encode_be_trimmed(out, reader.take(value_length)?);
    rlp::encode_bytes(out, reader.rest());
    let recovery = if has_chain { 35 + 2 * be_uint(chain) + parity } else { 27 + parity };
    put_signature(out, recovery, signature);
    rlp::end_list(out, list);
    Ok(())
}

fn eip2930(out: &mut Vec<u8>, reader: &mut Reader, parity: u128, signature: &[u8]) -> Result<(), Error> {
    let mut flags = reader.flags(3)?;
    let chain_length = flags.length(4, 8)?;
    let nonce_length = flags.length(4, 8)?;
    let price_length = flags.length(5, 16)?;
    let gas_length = flags.length(4, 8)?;
    let has_destination = flags.next(1) != 0;
    let value_length = flags.length(6, 32)?;
    flags.finish()?;
    let list = rlp::begin_list(out);
    rlp::encode_be_trimmed(out, reader.take(chain_length)?);
    rlp::encode_be_trimmed(out, reader.take(nonce_length)?);
    rlp::encode_be_trimmed(out, reader.take(price_length)?);
    rlp::encode_be_trimmed(out, reader.take(gas_length)?);
    put_destination(out, reader, has_destination)?;
    rlp::encode_be_trimmed(out, reader.take(value_length)?);
    let mut access = Vec::new();
    put_access_list(&mut access, reader)?;
    rlp::encode_bytes(out, reader.rest());
    out.extend_from_slice(access.as_slice());
    put_signature(out, parity, signature);
    rlp::end_list(out, list);
    Ok(())
}

fn fee_market(out: &mut Vec<u8>, reader: &mut Reader, parity: u128, signature: &[u8], delegating: bool) -> Result<(), Error> {
    let mut flags = reader.flags(4)?;
    let chain_length = flags.length(4, 8)?;
    let nonce_length = flags.length(4, 8)?;
    let gas_length = flags.length(4, 8)?;
    let fee_length = flags.length(5, 16)?;
    let priority_length = flags.length(5, 16)?;
    let has_destination = if delegating { true } else { flags.next(1) != 0 };
    let value_length = flags.length(6, 32)?;
    flags.finish()?;
    let list = rlp::begin_list(out);
    rlp::encode_be_trimmed(out, reader.take(chain_length)?);
    rlp::encode_be_trimmed(out, reader.take(nonce_length)?);
    let gas = reader.take(gas_length)?;
    let fee = reader.take(fee_length)?;
    rlp::encode_be_trimmed(out, reader.take(priority_length)?);
    rlp::encode_be_trimmed(out, fee);
    rlp::encode_be_trimmed(out, gas);
    put_destination(out, reader, has_destination)?;
    rlp::encode_be_trimmed(out, reader.take(value_length)?);
    let mut lists = Vec::new();
    put_access_list(&mut lists, reader)?;
    if delegating {
        put_authorizations(&mut lists, reader)?;
    }
    rlp::encode_bytes(out, reader.rest());
    out.extend_from_slice(lists.as_slice());
    put_signature(out, parity, signature);
    rlp::end_list(out, list);
    Ok(())
}

fn deposit(out: &mut Vec<u8>, reader: &mut Reader) -> Result<(), Error> {
    let mut flags = reader.flags(2)?;
    let has_destination = flags.next(1) != 0;
    let has_mint = flags.next(1) != 0;
    let value_length = flags.length(6, 32)?;
    let gas_length = flags.length(4, 8)?;
    let is_system = flags.next(1) != 0;
    flags.finish()?;
    let list = rlp::begin_list(out);
    rlp::encode_bytes(out, reader.take(32)?);
    rlp::encode_bytes(out, reader.take(20)?);
    put_destination(out, reader, has_destination)?;
    rlp::encode_be_trimmed(out, reader.optional(has_mint, 16)?);
    rlp::encode_be_trimmed(out, reader.take(value_length)?);
    rlp::encode_be_trimmed(out, reader.take(gas_length)?);
    rlp::encode_bool(out, is_system);
    rlp::encode_bytes(out, reader.rest());
    rlp::end_list(out, list);
    Ok(())
}

fn lift<T>(result: Result<T, zstd::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Zstd(error)),
    }
}

pub fn transaction_to_raw(
    row: &[u8],
    decoder: &mut zstd::Decoder,
    dictionary: &zstd::Dictionary,
    scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    if row.len() < 1 + SIGNATURE_SIZE {
        return Err(Error::Compact);
    }
    let flags = row[0] as usize;
    if flags >> 4 != 0 {
        return Err(Error::Compact);
    }
    let parity = (flags & 1) as u128;
    let kind = (flags >> 1) & 3;
    let signature = &row[1..1 + SIGNATURE_SIZE];
    let mut body = &row[1 + SIGNATURE_SIZE..];
    if flags & 8 != 0 {
        scratch.clear();
        lift(decoder.decompress(body, Some(dictionary), TRANSACTION_LIMIT, scratch))?;
        body = scratch.as_slice();
    }
    let mut reader = Reader { bytes: body, at: 0 };
    let type_byte = if kind == EXTENDED_TYPE { reader.byte()? } else { kind as u8 };
    if type_byte == LEGACY_TYPE {
        return legacy(out, &mut reader, parity, signature);
    }
    out.push(type_byte);
    if type_byte == EIP2930_TYPE {
        return eip2930(out, &mut reader, parity, signature);
    }
    if type_byte == EIP1559_TYPE {
        return fee_market(out, &mut reader, parity, signature, false);
    }
    if type_byte == EIP7702_TYPE {
        return fee_market(out, &mut reader, parity, signature, true);
    }
    if type_byte == DEPOSIT_TYPE {
        return deposit(out, &mut reader);
    }
    Err(Error::UnsupportedTransactionType)
}

pub fn receipt_to_plain(
    row: &[u8],
    decoder: &mut zstd::Decoder,
    dictionary: &zstd::Dictionary,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    if row.len() < 2 {
        return Err(Error::Compact);
    }
    out.push(row[0]);
    out.push(row[1] & !RECEIPT_ZSTD_FLAG);
    if row[1] & RECEIPT_ZSTD_FLAG == 0 {
        out.extend_from_slice(&row[2..]);
        return Ok(());
    }
    lift(decoder.decompress(&row[2..], Some(dictionary), RECEIPT_LIMIT, out))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Log<'a> {
    pub address: [u8; 20],
    pub topics: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> Log<'a> {
    pub fn topic_count(&self) -> usize {
        self.topics.len() / 32
    }

    pub fn topic(&self, index: usize) -> [u8; 32] {
        let mut topic = [0u8; 32];
        topic.copy_from_slice(&self.topics[index * 32..index * 32 + 32]);
        topic
    }
}

fn read_log<'a>(reader: &mut Reader<'a>) -> Result<Log<'a>, Error> {
    let length = reader.varuint()?;
    let mut item = Reader { bytes: reader.take(length)?, at: 0 };
    let mut address = [0u8; 20];
    address.copy_from_slice(item.take(20)?);
    let topic_count = item.varuint()?;
    if topic_count > 4 {
        return Err(Error::Compact);
    }
    let topics = item.take(topic_count * 32)?;
    Ok(Log { address, topics, data: item.rest() })
}

pub struct LogCursor<'a> {
    reader: Reader<'a>,
    remaining: usize,
}

impl<'a> LogCursor<'a> {
    pub fn next(&mut self) -> Option<Log<'a>> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        match read_log(&mut self.reader) {
            Ok(log) => Some(log),
            Err(_) => {
                self.remaining = 0;
                None
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt<'a> {
    pub type_byte: u8,
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
    pub committed_phases: u64,
    pub log_count: usize,
    logs: &'a [u8],
}

impl<'a> Receipt<'a> {
    pub fn logs(&self) -> LogCursor<'a> {
        LogCursor { reader: Reader { bytes: self.logs, at: 0 }, remaining: self.log_count }
    }
}

pub fn decode_receipt<'a>(plain: &'a [u8]) -> Result<Receipt<'a>, Error> {
    let mut reader = Reader { bytes: plain, at: 0 };
    let mut flags = reader.flags(2)?;
    let kind = flags.next(2);
    let success = flags.next(1) != 0;
    let gas_length = flags.length(4, 8)?;
    let has_nonce = flags.next(1) != 0;
    let has_version = flags.next(1) != 0;
    flags.finish()?;
    let type_byte = if kind == EXTENDED_TYPE { reader.byte()? } else { kind as u8 };
    let cumulative_gas_used = be_uint(reader.take(gas_length)?) as u64;
    let log_count = reader.varuint()?;
    let logs_at = reader.at;
    let mut index = 0;
    while index < log_count {
        read_log(&mut reader)?;
        index += 1;
    }
    let logs = &plain[logs_at..reader.at];
    let mut deposit_nonce = None;
    if has_nonce {
        deposit_nonce = Some(be_uint(reader.optional(true, 8)?) as u64);
    }
    let mut deposit_receipt_version = None;
    if has_version {
        deposit_receipt_version = Some(be_uint(reader.optional(true, 8)?) as u64);
    }
    let phases = reader.rest();
    if phases.len() > 8 {
        return Err(Error::Compact);
    }
    Ok(Receipt {
        type_byte,
        success,
        cumulative_gas_used,
        deposit_nonce,
        deposit_receipt_version,
        committed_phases: be_uint(phases) as u64,
        log_count,
        logs,
    })
}
