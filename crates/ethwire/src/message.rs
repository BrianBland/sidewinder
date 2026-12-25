use crate::forkid::ForkId;
use rlp::ListCursor;
use rlp::Rlp;

pub const STATUS: u64 = 0x00;
pub const NEW_BLOCK_HASHES: u64 = 0x01;
pub const TRANSACTIONS: u64 = 0x02;
pub const GET_BLOCK_HEADERS: u64 = 0x03;
pub const BLOCK_HEADERS: u64 = 0x04;
pub const GET_BLOCK_BODIES: u64 = 0x05;
pub const BLOCK_BODIES: u64 = 0x06;
pub const NEW_BLOCK: u64 = 0x07;
pub const NEW_POOLED_TRANSACTION_HASHES: u64 = 0x08;
pub const GET_POOLED_TRANSACTIONS: u64 = 0x09;
pub const POOLED_TRANSACTIONS: u64 = 0x0a;
pub const GET_RECEIPTS: u64 = 0x0f;
pub const RECEIPTS: u64 = 0x10;
pub const BLOCK_RANGE_UPDATE: u64 = 0x11;

pub const GET_BLOCK_ACCESS_LISTS: u64 = 0x12;
pub const BLOCK_ACCESS_LISTS: u64 = 0x13;
pub const GET_CELLS: u64 = 0x14;
pub const CELLS: u64 = 0x15;

pub const ETH68: u64 = 68;
pub const ETH69: u64 = 69;
pub const ETH70: u64 = 70;
pub const ETH71: u64 = 71;
pub const ETH72: u64 = 72;
pub const ETH68_MESSAGE_COUNT: u64 = 17;
pub const ETH69_MESSAGE_COUNT: u64 = 18;
pub const ETH71_MESSAGE_COUNT: u64 = 20;
pub const ETH72_MESSAGE_COUNT: u64 = 22;
pub const CELL_BYTES: usize = 2048;
pub const CELLS_PER_BLOB: u32 = 128;

pub fn message_count(version: u64) -> u64 {
    if version >= ETH72 {
        ETH72_MESSAGE_COUNT
    } else if version >= ETH71 {
        ETH71_MESSAGE_COUNT
    } else if version >= ETH69 {
        ETH69_MESSAGE_COUNT
    } else {
        ETH68_MESSAGE_COUNT
    }
}
pub const CAPABILITY_NAME: &[u8] = b"eth";

pub const MAX_HEADERS_PER_REQUEST: u64 = 1024;
pub const SOFT_RESPONSE_LIMIT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Rlp(rlp::Error),
    MissingField,
    UnsupportedVersion,
    LengthMismatch,
    EmptyTypedEnvelope,
    EnvelopeType,
    BloomLength,
    CellLength,
    CellMask,
}

fn rlp_error(error: rlp::Error) -> Error {
    Error::Rlp(error)
}

fn required<'a>(cursor: &mut ListCursor<'a>) -> Result<Rlp<'a>, Error> {
    match cursor.next() {
        None => Err(Error::MissingField),
        Some(Err(error)) => Err(Error::Rlp(error)),
        Some(Ok(item)) => Ok(item),
    }
}

fn outer<'a>(data: &'a [u8]) -> Result<ListCursor<'a>, Error> {
    let item = rlp::decode_exact(data).map_err(rlp_error)?;
    item.items().map_err(rlp_error)
}

fn list_payload<'a>(item: &Rlp<'a>) -> Result<&'a [u8], Error> {
    if !item.is_list() {
        return Err(Error::Rlp(rlp::Error::ExpectedList));
    }
    Ok(item.payload())
}

fn decode_fork_id<'a>(item: &Rlp<'a>) -> Result<ForkId, Error> {
    let mut fields = item.items().map_err(rlp_error)?;
    let hash_bytes = required(&mut fields)?.as_bytes().map_err(rlp_error)?;
    if hash_bytes.len() != 4 {
        return Err(Error::Rlp(rlp::Error::WrongLength));
    }
    let next = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let mut hash = [0u8; 4];
    hash.copy_from_slice(hash_bytes);
    Ok(ForkId { hash: hash, next: next })
}

fn put_fork_id(out: &mut Vec<u8>, fork_id: &ForkId) {
    let marker = rlp::begin_list(out);
    rlp::encode_bytes(out, &fork_id.hash);
    rlp::encode_u64(out, fork_id.next);
    rlp::end_list(out, marker);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status68 {
    pub version: u64,
    pub network_id: u64,
    pub total_difficulty: [u8; 32],
    pub head_hash: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub fork_id: ForkId,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status69 {
    pub version: u64,
    pub network_id: u64,
    pub genesis_hash: [u8; 32],
    pub fork_id: ForkId,
    pub earliest_block: u64,
    pub latest_block: u64,
    pub latest_hash: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    WithTotalDifficulty(Status68),
    WithBlockRange(Status69),
}

pub fn encode_status68(status: &Status68, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, status.version);
    rlp::encode_u64(out, status.network_id);
    rlp::encode_be_trimmed(out, &status.total_difficulty);
    rlp::encode_bytes(out, &status.head_hash);
    rlp::encode_bytes(out, &status.genesis_hash);
    put_fork_id(out, &status.fork_id);
    rlp::end_list(out, marker);
}

pub fn encode_status69(status: &Status69, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, status.version);
    rlp::encode_u64(out, status.network_id);
    rlp::encode_bytes(out, &status.genesis_hash);
    put_fork_id(out, &status.fork_id);
    rlp::encode_u64(out, status.earliest_block);
    rlp::encode_u64(out, status.latest_block);
    rlp::encode_bytes(out, &status.latest_hash);
    rlp::end_list(out, marker);
}

pub fn decode_status(data: &[u8]) -> Result<Status, Error> {
    let mut fields = outer(data)?;
    let version = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let network_id = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    if version < 64 {
        return Err(Error::UnsupportedVersion);
    }
    if version < ETH69 {
        let total_difficulty = required(&mut fields)?.as_u256_bytes().map_err(rlp_error)?;
        let head_hash = required(&mut fields)?.as_hash().map_err(rlp_error)?;
        let genesis_hash = required(&mut fields)?.as_hash().map_err(rlp_error)?;
        let fork_id = decode_fork_id(&required(&mut fields)?)?;
        return Ok(Status::WithTotalDifficulty(Status68 {
            version: version,
            network_id: network_id,
            total_difficulty: total_difficulty,
            head_hash: head_hash,
            genesis_hash: genesis_hash,
            fork_id: fork_id,
        }));
    }
    let genesis_hash = required(&mut fields)?.as_hash().map_err(rlp_error)?;
    let fork_id = decode_fork_id(&required(&mut fields)?)?;
    let earliest_block = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let latest_block = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let latest_hash = required(&mut fields)?.as_hash().map_err(rlp_error)?;
    Ok(Status::WithBlockRange(Status69 {
        version: version,
        network_id: network_id,
        genesis_hash: genesis_hash,
        fork_id: fork_id,
        earliest_block: earliest_block,
        latest_block: latest_block,
        latest_hash: latest_hash,
    }))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockId {
    Hash([u8; 32]),
    Number(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GetBlockHeaders {
    pub request_id: u64,
    pub start: BlockId,
    pub limit: u64,
    pub skip: u64,
    pub reverse: bool,
}

pub fn encode_get_block_headers(request: &GetBlockHeaders, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request.request_id);
    let query = rlp::begin_list(out);
    match request.start {
        BlockId::Hash(hash) => rlp::encode_bytes(out, &hash),
        BlockId::Number(number) => rlp::encode_u64(out, number),
    }
    rlp::encode_u64(out, request.limit);
    rlp::encode_u64(out, request.skip);
    rlp::encode_bool(out, request.reverse);
    rlp::end_list(out, query);
    rlp::end_list(out, marker);
}

pub fn decode_get_block_headers(data: &[u8]) -> Result<GetBlockHeaders, Error> {
    let mut fields = outer(data)?;
    let request_id = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let mut query = required(&mut fields)?.items().map_err(rlp_error)?;
    let start_item = required(&mut query)?;
    let start_bytes = start_item.as_bytes().map_err(rlp_error)?;
    let start = if start_bytes.len() == 32 {
        BlockId::Hash(start_item.as_hash().map_err(rlp_error)?)
    } else {
        BlockId::Number(start_item.as_u64().map_err(rlp_error)?)
    };
    let limit = required(&mut query)?.as_u64().map_err(rlp_error)?;
    let skip = required(&mut query)?.as_u64().map_err(rlp_error)?;
    let reverse = required(&mut query)?.as_bool().map_err(rlp_error)?;
    Ok(GetBlockHeaders { request_id: request_id, start: start, limit: limit, skip: skip, reverse: reverse })
}

#[derive(Clone, Copy)]
pub struct ItemCursor<'a> {
    payload: &'a [u8],
    at: usize,
}

impl<'a> ItemCursor<'a> {
    pub fn over(payload: &'a [u8]) -> ItemCursor<'a> {
        ItemCursor { payload: payload, at: 0 }
    }

    pub fn is_done(&self) -> bool {
        self.at >= self.payload.len()
    }

    pub fn next(&mut self) -> Option<Result<Rlp<'a>, Error>> {
        if self.at >= self.payload.len() {
            return None;
        }
        match rlp::decode_prefix(self.payload, self.at) {
            Ok((item, end)) => {
                self.at = end;
                Some(Ok(item))
            }
            Err(error) => {
                self.at = self.payload.len();
                Some(Err(Error::Rlp(error)))
            }
        }
    }

    pub fn count(&self) -> Result<usize, Error> {
        let mut cursor = *self;
        let mut total: usize = 0;
        loop {
            match cursor.next() {
                None => return Ok(total),
                Some(Err(error)) => return Err(error),
                Some(Ok(_)) => total += 1,
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Response<'a> {
    pub request_id: u64,
    pub items: ItemCursor<'a>,
}

pub fn decode_response<'a>(data: &'a [u8]) -> Result<Response<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let list = required(&mut fields)?;
    let items = ItemCursor::over(list_payload(&list)?);
    items.count()?;
    Ok(Response { request_id: request_id, items: items })
}

pub fn encode_response(request_id: u64, encoded_items: &[&[u8]], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < encoded_items.len() {
        out.extend_from_slice(encoded_items[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::end_list(out, marker);
}

#[derive(Clone, Copy)]
pub struct HashCursor<'a> {
    items: ItemCursor<'a>,
}

impl<'a> HashCursor<'a> {
    pub fn next(&mut self) -> Option<Result<[u8; 32], Error>> {
        match self.items.next() {
            None => None,
            Some(Err(error)) => Some(Err(error)),
            Some(Ok(item)) => Some(item.as_hash().map_err(rlp_error)),
        }
    }

    pub fn count(&self) -> Result<usize, Error> {
        let mut cursor = *self;
        let mut total: usize = 0;
        loop {
            match cursor.next() {
                None => return Ok(total),
                Some(Err(error)) => return Err(error),
                Some(Ok(_)) => total += 1,
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct HashRequest<'a> {
    pub request_id: u64,
    pub hashes: HashCursor<'a>,
}

pub fn encode_hash_request(request_id: u64, hashes: &[[u8; 32]], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < hashes.len() {
        rlp::encode_bytes(out, &hashes[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::end_list(out, marker);
}

pub fn decode_hash_request<'a>(data: &'a [u8]) -> Result<HashRequest<'a>, Error> {
    let response = decode_response(data)?;
    let hashes = HashCursor { items: response.items };
    hashes.count()?;
    Ok(HashRequest { request_id: response.request_id, hashes: hashes })
}

#[derive(Clone, Copy)]
pub struct TransactionCursor<'a> {
    items: ItemCursor<'a>,
}

impl<'a> TransactionCursor<'a> {
    pub fn over(list: &Rlp<'a>) -> Result<TransactionCursor<'a>, Error> {
        let cursor = TransactionCursor { items: ItemCursor::over(list_payload(list)?) };
        cursor.count()?;
        Ok(cursor)
    }

    pub fn next(&mut self) -> Option<Result<&'a [u8], Error>> {
        match self.items.next() {
            None => None,
            Some(Err(error)) => Some(Err(error)),
            Some(Ok(item)) => {
                if item.is_list() {
                    Some(Ok(item.raw()))
                } else if item.payload().len() == 0 {
                    Some(Err(Error::EmptyTypedEnvelope))
                } else if item.payload()[0] >= 0x80 {
                    Some(Err(Error::EnvelopeType))
                } else {
                    Some(Ok(item.payload()))
                }
            }
        }
    }

    pub fn count(&self) -> Result<usize, Error> {
        let mut cursor = *self;
        let mut total: usize = 0;
        loop {
            match cursor.next() {
                None => return Ok(total),
                Some(Err(error)) => return Err(error),
                Some(Ok(_)) => total += 1,
            }
        }
    }
}

pub fn put_transaction(out: &mut Vec<u8>, envelope: &[u8]) {
    if envelope.len() > 0 && envelope[0] >= 0xc0 {
        out.extend_from_slice(envelope);
    } else {
        rlp::encode_bytes(out, envelope);
    }
}

pub fn encode_transactions(envelopes: &[&[u8]], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < envelopes.len() {
        put_transaction(out, envelopes[index]);
        index += 1;
    }
    rlp::end_list(out, marker);
}

pub fn decode_transactions<'a>(data: &'a [u8]) -> Result<TransactionCursor<'a>, Error> {
    let list = rlp::decode_exact(data).map_err(rlp_error)?;
    TransactionCursor::over(&list)
}

pub fn decode_pooled_transactions<'a>(data: &'a [u8]) -> Result<(u64, TransactionCursor<'a>), Error> {
    let mut fields = outer(data)?;
    let request_id = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let list = required(&mut fields)?;
    Ok((request_id, TransactionCursor::over(&list)?))
}

#[derive(Clone, Copy)]
pub struct BlockBody<'a> {
    pub transactions: TransactionCursor<'a>,
    pub ommers: Rlp<'a>,
    pub withdrawals: Option<Rlp<'a>>,
}

pub fn decode_block_body<'a>(item: &Rlp<'a>) -> Result<BlockBody<'a>, Error> {
    let mut fields = item.items().map_err(rlp_error)?;
    let transactions = TransactionCursor::over(&required(&mut fields)?)?;
    let ommers = required(&mut fields)?;
    list_payload(&ommers)?;
    let withdrawals = match fields.next() {
        None => None,
        Some(Err(error)) => return Err(Error::Rlp(error)),
        Some(Ok(list)) => {
            list_payload(&list)?;
            Some(list)
        }
    };
    Ok(BlockBody { transactions: transactions, ommers: ommers, withdrawals: withdrawals })
}

#[derive(Clone, Copy)]
pub struct Receipt<'a> {
    pub tx_type: u8,
    pub status_or_state: &'a [u8],
    pub cumulative_gas_used: u64,
    pub bloom: Option<&'a [u8]>,
    pub logs: Rlp<'a>,
    pub trailing: &'a [u8],
}

impl<'a> Receipt<'a> {
    pub fn succeeded(&self) -> bool {
        self.status_or_state.len() == 1 && self.status_or_state[0] == 1
    }

    pub fn trailing_u64(&self, index: usize) -> Option<u64> {
        let mut cursor = ItemCursor::over(self.trailing);
        let mut position: usize = 0;
        loop {
            match cursor.next() {
                Some(Ok(item)) => {
                    if position == index {
                        return match item.as_u64() {
                            Ok(value) => Some(value),
                            Err(_) => None,
                        };
                    }
                    position += 1;
                }
                _ => return None,
            }
        }
    }

    pub fn deposit_nonce(&self) -> Option<u64> {
        self.trailing_u64(0)
    }

    pub fn deposit_receipt_version(&self) -> Option<u64> {
        self.trailing_u64(1)
    }
}

fn rest_of<'a>(cursor: &ListCursor<'a>, payload: &'a [u8]) -> Result<&'a [u8], Error> {
    let rest = &payload[cursor.position()..];
    ItemCursor::over(rest).count()?;
    Ok(rest)
}

fn receipt_fields<'a>(tx_type: u8, payload: &'a [u8], with_bloom: bool, mut fields: ListCursor<'a>) -> Result<Receipt<'a>, Error> {
    let status_or_state = required(&mut fields)?.as_bytes().map_err(rlp_error)?;
    let cumulative_gas_used = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let bloom = if with_bloom {
        let bytes = required(&mut fields)?.as_bytes().map_err(rlp_error)?;
        if bytes.len() != 256 {
            return Err(Error::BloomLength);
        }
        Some(bytes)
    } else {
        None
    };
    let logs = required(&mut fields)?;
    list_payload(&logs)?;
    let trailing = rest_of(&fields, payload)?;
    Ok(Receipt {
        tx_type: tx_type,
        status_or_state: status_or_state,
        cumulative_gas_used: cumulative_gas_used,
        bloom: bloom,
        logs: logs,
        trailing: trailing,
    })
}

pub fn decode_receipt68<'a>(item: &Rlp<'a>) -> Result<Receipt<'a>, Error> {
    if item.is_list() {
        let fields = item.items().map_err(rlp_error)?;
        return receipt_fields(0, item.payload(), true, fields);
    }
    let envelope = item.payload();
    if envelope.len() == 0 {
        return Err(Error::EmptyTypedEnvelope);
    }
    let inner = rlp::decode_exact(&envelope[1..]).map_err(rlp_error)?;
    let fields = inner.items().map_err(rlp_error)?;
    receipt_fields(envelope[0], inner.payload(), true, fields)
}

pub fn decode_receipt69<'a>(item: &Rlp<'a>) -> Result<Receipt<'a>, Error> {
    let mut fields = item.items().map_err(rlp_error)?;
    let tx_type = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    if tx_type > 0xff {
        return Err(Error::Rlp(rlp::Error::IntegerTooLarge));
    }
    receipt_fields(tx_type as u8, item.payload(), false, fields)
}

#[derive(Clone, Copy)]
pub struct ReceiptCursor<'a> {
    items: ItemCursor<'a>,
    version: u64,
}

impl<'a> ReceiptCursor<'a> {
    pub fn over(block: &Rlp<'a>, version: u64) -> Result<ReceiptCursor<'a>, Error> {
        let cursor = ReceiptCursor { items: ItemCursor::over(list_payload(block)?), version: version };
        let mut check = cursor;
        loop {
            match check.next() {
                None => break,
                Some(Err(error)) => return Err(error),
                Some(Ok(_)) => {}
            }
        }
        Ok(cursor)
    }

    pub fn next(&mut self) -> Option<Result<Receipt<'a>, Error>> {
        match self.items.next() {
            None => None,
            Some(Err(error)) => Some(Err(error)),
            Some(Ok(item)) => {
                if self.version >= ETH69 {
                    Some(decode_receipt69(&item))
                } else {
                    Some(decode_receipt68(&item))
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct BlockHashCursor<'a> {
    items: ItemCursor<'a>,
}

impl<'a> BlockHashCursor<'a> {
    pub fn next(&mut self) -> Option<Result<([u8; 32], u64), Error>> {
        let item = match self.items.next() {
            None => return None,
            Some(Err(error)) => return Some(Err(error)),
            Some(Ok(item)) => item,
        };
        Some(decode_block_hash(&item))
    }
}

fn decode_block_hash<'a>(item: &Rlp<'a>) -> Result<([u8; 32], u64), Error> {
    let mut fields = item.items().map_err(rlp_error)?;
    let hash = required(&mut fields)?.as_hash().map_err(rlp_error)?;
    let number = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    Ok((hash, number))
}

pub fn encode_new_block_hashes(blocks: &[([u8; 32], u64)], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < blocks.len() {
        let entry = rlp::begin_list(out);
        rlp::encode_bytes(out, &blocks[index].0);
        rlp::encode_u64(out, blocks[index].1);
        rlp::end_list(out, entry);
        index += 1;
    }
    rlp::end_list(out, marker);
}

pub fn decode_new_block_hashes<'a>(data: &'a [u8]) -> Result<BlockHashCursor<'a>, Error> {
    let list = rlp::decode_exact(data).map_err(rlp_error)?;
    let cursor = BlockHashCursor { items: ItemCursor::over(list_payload(&list)?) };
    let mut check = cursor;
    loop {
        match check.next() {
            None => break,
            Some(Err(error)) => return Err(error),
            Some(Ok(_)) => {}
        }
    }
    Ok(cursor)
}

#[derive(Clone, Copy)]
pub struct SizeCursor<'a> {
    items: ItemCursor<'a>,
}

impl<'a> SizeCursor<'a> {
    pub fn next(&mut self) -> Option<Result<u64, Error>> {
        match self.items.next() {
            None => None,
            Some(Err(error)) => Some(Err(error)),
            Some(Ok(item)) => Some(item.as_u64().map_err(rlp_error)),
        }
    }
}

#[derive(Clone, Copy)]
pub struct PooledHashes<'a> {
    pub types: &'a [u8],
    pub sizes: SizeCursor<'a>,
    pub hashes: HashCursor<'a>,
}

pub fn encode_new_pooled_transaction_hashes(types: &[u8], sizes: &[u64], hashes: &[[u8; 32]], out: &mut Vec<u8>) -> Result<(), Error> {
    if types.len() != sizes.len() || types.len() != hashes.len() {
        return Err(Error::LengthMismatch);
    }
    let marker = rlp::begin_list(out);
    rlp::encode_bytes(out, types);
    let size_list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < sizes.len() {
        rlp::encode_u64(out, sizes[index]);
        index += 1;
    }
    rlp::end_list(out, size_list);
    let hash_list = rlp::begin_list(out);
    index = 0;
    while index < hashes.len() {
        rlp::encode_bytes(out, &hashes[index]);
        index += 1;
    }
    rlp::end_list(out, hash_list);
    rlp::end_list(out, marker);
    Ok(())
}

pub fn decode_new_pooled_transaction_hashes<'a>(data: &'a [u8]) -> Result<PooledHashes<'a>, Error> {
    let mut fields = outer(data)?;
    let types = required(&mut fields)?.as_bytes().map_err(rlp_error)?;
    let size_list = required(&mut fields)?;
    let sizes = SizeCursor { items: ItemCursor::over(list_payload(&size_list)?) };
    let hash_list = required(&mut fields)?;
    let hashes = HashCursor { items: ItemCursor::over(list_payload(&hash_list)?) };
    let mut check = sizes;
    let mut size_count: usize = 0;
    loop {
        match check.next() {
            None => break,
            Some(Err(error)) => return Err(error),
            Some(Ok(_)) => size_count += 1,
        }
    }
    if hashes.count()? != types.len() || size_count != types.len() {
        return Err(Error::LengthMismatch);
    }
    Ok(PooledHashes { types: types, sizes: sizes, hashes: hashes })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockRangeUpdate {
    pub earliest_block: u64,
    pub latest_block: u64,
    pub latest_hash: [u8; 32],
}

pub fn encode_block_range_update(update: &BlockRangeUpdate, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, update.earliest_block);
    rlp::encode_u64(out, update.latest_block);
    rlp::encode_bytes(out, &update.latest_hash);
    rlp::end_list(out, marker);
}

pub fn decode_block_range_update(data: &[u8]) -> Result<BlockRangeUpdate, Error> {
    let mut fields = outer(data)?;
    let earliest_block = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let latest_block = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let latest_hash = required(&mut fields)?.as_hash().map_err(rlp_error)?;
    Ok(BlockRangeUpdate { earliest_block: earliest_block, latest_block: latest_block, latest_hash: latest_hash })
}

pub fn block_hash(encoded_header: &[u8]) -> [u8; 32] {
    keccak::keccak256(encoded_header)
}

pub fn encode_get_receipts70(request_id: u64, first_receipt: u64, hashes: &[[u8; 32]], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    rlp::encode_u64(out, first_receipt);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < hashes.len() {
        rlp::encode_bytes(out, &hashes[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::end_list(out, marker);
}

#[derive(Clone, Copy)]
pub struct ReceiptRequest<'a> {
    pub request_id: u64,
    pub first_receipt: u64,
    pub hashes: HashCursor<'a>,
}

pub fn decode_get_receipts70<'a>(data: &'a [u8]) -> Result<ReceiptRequest<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let first_receipt = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let list = required(&mut fields)?;
    let hashes = HashCursor { items: ItemCursor::over(list_payload(&list)?) };
    hashes.count()?;
    Ok(ReceiptRequest { request_id: request_id, first_receipt: first_receipt, hashes: hashes })
}

#[derive(Clone, Copy)]
pub struct Receipts<'a> {
    pub request_id: u64,
    pub last_incomplete: bool,
    pub blocks: ItemCursor<'a>,
}

pub fn decode_receipts<'a>(data: &'a [u8], version: u64) -> Result<Receipts<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let mut last_incomplete = false;
    if version >= ETH70 {
        let flag = required(&mut fields)?.as_u64().map_err(rlp_error)?;
        if flag > 1 {
            return Err(Error::Rlp(rlp::Error::IntegerTooLarge));
        }
        last_incomplete = flag == 1;
    }
    let list = required(&mut fields)?;
    let blocks = ItemCursor::over(list_payload(&list)?);
    blocks.count()?;
    Ok(Receipts { request_id: request_id, last_incomplete: last_incomplete, blocks: blocks })
}

pub fn encode_receipts70(request_id: u64, last_incomplete: bool, encoded_blocks: &[&[u8]], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    rlp::encode_u64(out, if last_incomplete { 1 } else { 0 });
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < encoded_blocks.len() {
        out.extend_from_slice(encoded_blocks[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::end_list(out, marker);
}

pub fn access_list_of<'a>(item: &Rlp<'a>) -> &'a [u8] {
    if item.is_list() { item.raw() } else { item.payload() }
}

fn put_mask(out: &mut Vec<u8>, mask: u128) {
    rlp::encode_bytes(out, &mask.to_be_bytes());
}

fn mask_of<'a>(item: &Rlp<'a>) -> Result<u128, Error> {
    let bytes = item.as_bytes().map_err(rlp_error)?;
    if bytes.len() != 16 {
        return Err(Error::CellMask);
    }
    let mut word = [0u8; 16];
    word.copy_from_slice(bytes);
    Ok(u128::from_be_bytes(word))
}

pub fn encode_new_pooled_transaction_hashes72(types: &[u8], sizes: &[u64], hashes: &[[u8; 32]], cells: u128, out: &mut Vec<u8>) -> Result<(), Error> {
    let start = out.len();
    encode_new_pooled_transaction_hashes(types, sizes, hashes, out)?;
    let mut body: Vec<u8> = Vec::with_capacity(out.len() - start + 17);
    match rlp::decode_exact(&out.as_slice()[start..]) {
        Ok(list) => body.extend_from_slice(list.payload()),
        Err(error) => return Err(Error::Rlp(error)),
    }
    put_mask(&mut body, cells);
    out.truncate(start);
    let marker = rlp::begin_list(out);
    out.extend_from_slice(body.as_slice());
    rlp::end_list(out, marker);
    Ok(())
}

pub fn decode_new_pooled_transaction_hashes72<'a>(data: &'a [u8]) -> Result<(PooledHashes<'a>, u128), Error> {
    let mut fields = outer(data)?;
    required(&mut fields)?;
    required(&mut fields)?;
    required(&mut fields)?;
    let cells = mask_of(&required(&mut fields)?)?;
    Ok((decode_new_pooled_transaction_hashes(data)?, cells))
}

#[derive(Clone, Copy)]
pub struct CellRequest<'a> {
    pub request_id: u64,
    pub hashes: HashCursor<'a>,
    pub cells: u128,
}

pub fn encode_get_cells(request_id: u64, hashes: &[[u8; 32]], cells: u128, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < hashes.len() {
        rlp::encode_bytes(out, &hashes[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    put_mask(out, cells);
    rlp::end_list(out, marker);
}

pub fn decode_get_cells<'a>(data: &'a [u8]) -> Result<CellRequest<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let list = required(&mut fields)?;
    let hashes = HashCursor { items: ItemCursor::over(list_payload(&list)?) };
    hashes.count()?;
    let cells = mask_of(&required(&mut fields)?)?;
    Ok(CellRequest { request_id: request_id, hashes: hashes, cells: cells })
}

#[derive(Clone, Copy)]
pub struct CellGroups<'a> {
    items: ItemCursor<'a>,
}

impl<'a> CellGroups<'a> {
    pub fn next(&mut self) -> Option<Result<&'a [u8], Error>> {
        match self.items.next() {
            None => None,
            Some(Err(error)) => Some(Err(error)),
            Some(Ok(group)) => Some(list_payload(&group)),
        }
    }
}

pub fn cells_in(group: &[u8], out: &mut Vec<u8>) -> Result<usize, Error> {
    let mut items = ItemCursor::over(group);
    let mut count: usize = 0;
    loop {
        match items.next() {
            None => return Ok(count),
            Some(Err(error)) => return Err(error),
            Some(Ok(item)) => {
                let cell = item.as_bytes().map_err(rlp_error)?;
                if cell.len() != CELL_BYTES {
                    return Err(Error::CellLength);
                }
                out.extend_from_slice(cell);
                count += 1;
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct CellReply<'a> {
    pub request_id: u64,
    pub hashes: HashCursor<'a>,
    pub groups: CellGroups<'a>,
    pub cells: u128,
}

pub fn encode_cells(request_id: u64, hashes: &[[u8; 32]], groups: &[&[u8]], cells: u128, out: &mut Vec<u8>) -> Result<(), Error> {
    if hashes.len() != groups.len() {
        return Err(Error::LengthMismatch);
    }
    let mut index: usize = 0;
    while index < groups.len() {
        if groups[index].len() % CELL_BYTES != 0 {
            return Err(Error::CellLength);
        }
        index += 1;
    }
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    let list = rlp::begin_list(out);
    index = 0;
    while index < hashes.len() {
        rlp::encode_bytes(out, &hashes[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    let all = rlp::begin_list(out);
    index = 0;
    while index < groups.len() {
        let group = rlp::begin_list(out);
        let mut at: usize = 0;
        while at < groups[index].len() {
            rlp::encode_bytes(out, &groups[index][at..at + CELL_BYTES]);
            at += CELL_BYTES;
        }
        rlp::end_list(out, group);
        index += 1;
    }
    rlp::end_list(out, all);
    put_mask(out, cells);
    rlp::end_list(out, marker);
    Ok(())
}

pub fn decode_cells<'a>(data: &'a [u8]) -> Result<CellReply<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let list = required(&mut fields)?;
    let hashes = HashCursor { items: ItemCursor::over(list_payload(&list)?) };
    let all = required(&mut fields)?;
    let groups = CellGroups { items: ItemCursor::over(list_payload(&all)?) };
    let cells = mask_of(&required(&mut fields)?)?;
    if hashes.count()? != groups.items.count()? {
        return Err(Error::LengthMismatch);
    }
    Ok(CellReply { request_id: request_id, hashes: hashes, groups: groups, cells: cells })
}

pub struct ReceiptFacts<'a> {
    pub tx_type: u8,
    pub succeeded: bool,
    pub cumulative_gas: u64,
    pub logs: &'a [u8],
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
}

pub fn put_receipt69(out: &mut Vec<u8>, receipt: &ReceiptFacts) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, receipt.tx_type as u64);
    rlp::encode_u64(out, if receipt.succeeded { 1 } else { 0 });
    rlp::encode_u64(out, receipt.cumulative_gas);
    let logs = rlp::begin_list(out);
    out.extend_from_slice(receipt.logs);
    rlp::end_list(out, logs);
    match receipt.deposit_nonce {
        Some(nonce) => {
            rlp::encode_u64(out, nonce);
            match receipt.deposit_receipt_version {
                Some(version) => rlp::encode_u64(out, version),
                None => {}
            }
        }
        None => {}
    }
    rlp::end_list(out, marker);
}

pub fn put_log(out: &mut Vec<u8>, address: &[u8; 20], topics: &[[u8; 32]], data: &[u8]) {
    let marker = rlp::begin_list(out);
    rlp::encode_bytes(out, address);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < topics.len() {
        rlp::encode_bytes(out, &topics[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::encode_bytes(out, data);
    rlp::end_list(out, marker);
}

pub fn encode_receipts69(request_id: u64, encoded_blocks: &[&[u8]], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < encoded_blocks.len() {
        out.extend_from_slice(encoded_blocks[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::end_list(out, marker);
}

pub const BLOB_TRANSACTION: u8 = 3;

pub fn transaction_hash(envelope: &[u8]) -> Option<([u8; 32], u8)> {
    if envelope.is_empty() {
        return None;
    }
    let first = envelope[0];
    if first >= 0xc0 {
        return match rlp::decode_exact(envelope) {
            Ok(_) => Some((keccak::keccak256(envelope), 0)),
            Err(_) => None,
        };
    }
    if first == 0 || first >= 0x80 {
        return None;
    }
    let outer = match rlp::decode_exact(&envelope[1..]) {
        Ok(outer) => outer,
        Err(_) => return None,
    };
    let mut fields = match outer.items() {
        Ok(fields) => fields,
        Err(_) => return None,
    };
    if first != BLOB_TRANSACTION {
        return Some((keccak::keccak256(envelope), first));
    }
    let inner = match fields.next() {
        Some(Ok(inner)) => inner,
        _ => return None,
    };
    if !inner.is_list() {
        return Some((keccak::keccak256(envelope), first));
    }
    let mut plain: Vec<u8> = Vec::with_capacity(1 + inner.raw().len());
    plain.push(BLOB_TRANSACTION);
    plain.extend_from_slice(inner.raw());
    Some((keccak::keccak256(plain.as_slice()), first))
}
