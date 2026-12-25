use crate::Error;
use rlp::ListCursor;
use rlp::Rlp;

pub const GET_ACCOUNT_RANGE: u64 = 0x00;
pub const ACCOUNT_RANGE: u64 = 0x01;
pub const GET_STORAGE_RANGES: u64 = 0x02;
pub const STORAGE_RANGES: u64 = 0x03;
pub const GET_BYTE_CODES: u64 = 0x04;
pub const BYTE_CODES: u64 = 0x05;
pub const GET_TRIE_NODES: u64 = 0x06;
pub const TRIE_NODES: u64 = 0x07;
pub const GET_BLOCK_ACCESS_LISTS: u64 = 0x08;
pub const BLOCK_ACCESS_LISTS: u64 = 0x09;

pub const SNAP1: u64 = 1;
pub const SNAP2: u64 = 2;
pub const SNAP1_MESSAGE_COUNT: u64 = 8;
pub const SNAP2_MESSAGE_COUNT: u64 = 10;
pub const CAPABILITY_NAME: &[u8] = b"snap";

pub const SOFT_RESPONSE_LIMIT_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_CODES_PER_REQUEST: usize = 1024;
pub const MAX_LISTS_PER_REQUEST: usize = 64;

pub fn message_count(version: u64) -> u64 {
    if version >= SNAP2 { SNAP2_MESSAGE_COUNT } else { SNAP1_MESSAGE_COUNT }
}

fn lift<T>(outcome: Result<T, rlp::Error>) -> Result<T, Error> {
    match outcome {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Rlp(error)),
    }
}

fn required<'a>(cursor: &mut ListCursor<'a>) -> Result<Rlp<'a>, Error> {
    match cursor.next() {
        None => Err(Error::MissingField),
        Some(Err(error)) => Err(Error::Rlp(error)),
        Some(Ok(item)) => Ok(item),
    }
}

fn outer<'a>(data: &'a [u8]) -> Result<ListCursor<'a>, Error> {
    let item = lift(rlp::decode_exact(data))?;
    lift(item.items())
}

#[derive(Clone, Copy)]
pub struct Items<'a> {
    payload: &'a [u8],
    at: usize,
}

impl<'a> Items<'a> {
    pub fn next(&mut self) -> Option<Result<Rlp<'a>, rlp::Error>> {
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
                Some(Err(error))
            }
        }
    }
}

fn items_in<'a>(item: &Rlp<'a>) -> Result<Items<'a>, Error> {
    if !item.is_list() {
        return Err(Error::Rlp(rlp::Error::ExpectedList));
    }
    Ok(Items { payload: item.payload(), at: 0 })
}

fn list_of<'a>(item: &Rlp<'a>) -> Result<Items<'a>, Error> {
    let items = items_in(item)?;
    let mut check = items;
    loop {
        match check.next() {
            None => return Ok(items),
            Some(Err(error)) => return Err(Error::Rlp(error)),
            Some(Ok(_)) => {}
        }
    }
}

fn finished<'a>(cursor: &ListCursor<'a>) -> Result<(), Error> {
    if cursor.is_done() { Ok(()) } else { Err(Error::TrailingField) }
}

fn hash_of<'a>(item: &Rlp<'a>) -> Result<[u8; 32], Error> {
    lift(item.as_hash())
}

fn bound_of<'a>(item: &Rlp<'a>, empty: u8) -> Result<[u8; 32], Error> {
    let bytes = lift(item.as_bytes())?;
    if bytes.len() == 0 {
        return Ok([empty; 32]);
    }
    if bytes.len() != 32 {
        return Err(Error::HashLength);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GetAccountRange {
    pub request_id: u64,
    pub root: [u8; 32],
    pub origin: [u8; 32],
    pub limit: [u8; 32],
    pub bytes: u64,
}

pub fn encode_get_account_range(request: &GetAccountRange, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request.request_id);
    rlp::encode_bytes(out, &request.root);
    rlp::encode_bytes(out, &request.origin);
    rlp::encode_bytes(out, &request.limit);
    rlp::encode_u64(out, request.bytes);
    rlp::end_list(out, marker);
}

pub fn decode_get_account_range(data: &[u8]) -> Result<GetAccountRange, Error> {
    let mut fields = outer(data)?;
    let request_id = lift(required(&mut fields)?.as_u64())?;
    let root = hash_of(&required(&mut fields)?)?;
    let origin = hash_of(&required(&mut fields)?)?;
    let limit = hash_of(&required(&mut fields)?)?;
    let bytes = lift(required(&mut fields)?.as_u64())?;
    Ok(GetAccountRange { request_id: request_id, root: root, origin: origin, limit: limit, bytes: bytes })
}

#[derive(Clone, Copy)]
pub struct Entries<'a> {
    cursor: Items<'a>,
}

impl<'a> Entries<'a> {
    pub fn next(&mut self) -> Option<Result<([u8; 32], &'a [u8]), Error>> {
        let item = match self.cursor.next() {
            None => return None,
            Some(Err(error)) => return Some(Err(Error::Rlp(error))),
            Some(Ok(item)) => item,
        };
        let mut fields = match item.items() {
            Ok(fields) => fields,
            Err(error) => return Some(Err(Error::Rlp(error))),
        };
        let hash = match required(&mut fields) {
            Ok(field) => match field.as_hash() {
                Ok(hash) => hash,
                Err(error) => return Some(Err(Error::Rlp(error))),
            },
            Err(error) => return Some(Err(error)),
        };
        let body = match required(&mut fields) {
            Ok(field) => {
                if field.is_list() {
                    field.raw()
                } else {
                    match field.as_bytes() {
                        Ok(body) => body,
                        Err(error) => return Some(Err(Error::Rlp(error))),
                    }
                }
            }
            Err(error) => return Some(Err(error)),
        };
        if !fields.is_done() {
            return Some(Err(Error::TrailingField));
        }
        Some(Ok((hash, body)))
    }
}

#[derive(Clone, Copy)]
pub struct Blobs<'a> {
    cursor: Items<'a>,
}

impl<'a> Blobs<'a> {
    pub fn next(&mut self) -> Option<Result<&'a [u8], Error>> {
        match self.cursor.next() {
            None => None,
            Some(Err(error)) => Some(Err(Error::Rlp(error))),
            Some(Ok(item)) => match item.as_bytes() {
                Ok(bytes) => Some(Ok(bytes)),
                Err(error) => Some(Err(Error::Rlp(error))),
            },
        }
    }

    pub fn collect(&self, out: &mut Vec<&'a [u8]>) -> Result<(), Error> {
        let mut cursor = *self;
        loop {
            match cursor.next() {
                None => return Ok(()),
                Some(Err(error)) => return Err(error),
                Some(Ok(bytes)) => out.push(bytes),
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct AccountRange<'a> {
    pub request_id: u64,
    pub accounts: Entries<'a>,
    pub proof: Blobs<'a>,
}

pub fn decode_account_range<'a>(data: &'a [u8]) -> Result<AccountRange<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = lift(required(&mut fields)?.as_u64())?;
    let accounts = list_of(&required(&mut fields)?)?;
    let proof = list_of(&required(&mut fields)?)?;
    finished(&fields)?;
    Ok(AccountRange { request_id: request_id, accounts: Entries { cursor: accounts }, proof: Blobs { cursor: proof } })
}

pub fn begin_entries(request_id: u64, out: &mut Vec<u8>) -> (rlp::ListMarker, rlp::ListMarker) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    let list = rlp::begin_list(out);
    (marker, list)
}

pub fn put_entry(out: &mut Vec<u8>, hash: &[u8; 32], body: &[u8]) {
    let entry = rlp::begin_list(out);
    rlp::encode_bytes(out, hash);
    rlp::encode_bytes(out, body);
    rlp::end_list(out, entry);
}

pub fn put_account(out: &mut Vec<u8>, hash: &[u8; 32], slim: &[u8]) {
    let entry = rlp::begin_list(out);
    rlp::encode_bytes(out, hash);
    out.extend_from_slice(slim);
    rlp::end_list(out, entry);
}

pub fn put_blobs(out: &mut Vec<u8>, blobs: &[&[u8]]) {
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < blobs.len() {
        rlp::encode_bytes(out, blobs[index]);
        index += 1;
    }
    rlp::end_list(out, list);
}

pub struct GetStorageRanges<'a> {
    pub request_id: u64,
    pub root: [u8; 32],
    pub accounts: &'a [[u8; 32]],
    pub origin: Option<[u8; 32]>,
    pub limit: Option<[u8; 32]>,
    pub bytes: u64,
}

pub fn encode_get_storage_ranges<'a>(request: &GetStorageRanges<'a>, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request.request_id);
    rlp::encode_bytes(out, &request.root);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < request.accounts.len() {
        rlp::encode_bytes(out, &request.accounts[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    match &request.origin {
        Some(origin) => rlp::encode_bytes(out, origin),
        None => rlp::encode_bytes(out, &[]),
    }
    match &request.limit {
        Some(limit) => rlp::encode_bytes(out, limit),
        None => rlp::encode_bytes(out, &[]),
    }
    rlp::encode_u64(out, request.bytes);
    rlp::end_list(out, marker);
}

#[derive(Clone, Copy)]
pub struct Hashes<'a> {
    cursor: Items<'a>,
}

impl<'a> Hashes<'a> {
    pub fn next(&mut self) -> Option<Result<[u8; 32], Error>> {
        match self.cursor.next() {
            None => None,
            Some(Err(error)) => Some(Err(Error::Rlp(error))),
            Some(Ok(item)) => match item.as_hash() {
                Ok(hash) => Some(Ok(hash)),
                Err(error) => Some(Err(Error::Rlp(error))),
            },
        }
    }
}

#[derive(Clone, Copy)]
pub struct StorageRequest<'a> {
    pub request_id: u64,
    pub root: [u8; 32],
    pub accounts: Hashes<'a>,
    pub origin: [u8; 32],
    pub limit: [u8; 32],
    pub bytes: u64,
}

pub fn decode_get_storage_ranges<'a>(data: &'a [u8]) -> Result<StorageRequest<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = lift(required(&mut fields)?.as_u64())?;
    let root = hash_of(&required(&mut fields)?)?;
    let accounts = list_of(&required(&mut fields)?)?;
    let origin = bound_of(&required(&mut fields)?, 0x00)?;
    let limit = bound_of(&required(&mut fields)?, 0xff)?;
    let bytes = lift(required(&mut fields)?.as_u64())?;
    Ok(StorageRequest { request_id: request_id, root: root, accounts: Hashes { cursor: accounts }, origin: origin, limit: limit, bytes: bytes })
}

#[derive(Clone, Copy)]
pub struct SlotLists<'a> {
    cursor: Items<'a>,
}

impl<'a> SlotLists<'a> {
    pub fn next(&mut self) -> Option<Result<Entries<'a>, Error>> {
        match self.cursor.next() {
            None => None,
            Some(Err(error)) => Some(Err(Error::Rlp(error))),
            Some(Ok(item)) => match list_of(&item) {
                Ok(cursor) => Some(Ok(Entries { cursor: cursor })),
                Err(error) => Some(Err(error)),
            },
        }
    }
}

#[derive(Clone, Copy)]
pub struct StorageRanges<'a> {
    pub request_id: u64,
    pub slots: SlotLists<'a>,
    pub proof: Blobs<'a>,
}

pub fn decode_storage_ranges<'a>(data: &'a [u8]) -> Result<StorageRanges<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = lift(required(&mut fields)?.as_u64())?;
    let slots = list_of(&required(&mut fields)?)?;
    let proof = list_of(&required(&mut fields)?)?;
    finished(&fields)?;
    Ok(StorageRanges { request_id: request_id, slots: SlotLists { cursor: slots }, proof: Blobs { cursor: proof } })
}

pub fn encode_hash_request(request_id: u64, hashes: &[[u8; 32]], bytes: u64, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < hashes.len() {
        rlp::encode_bytes(out, &hashes[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::encode_u64(out, bytes);
    rlp::end_list(out, marker);
}

#[derive(Clone, Copy)]
pub struct HashRequest<'a> {
    pub request_id: u64,
    pub hashes: Hashes<'a>,
    pub bytes: u64,
}

pub fn decode_hash_request<'a>(data: &'a [u8]) -> Result<HashRequest<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = lift(required(&mut fields)?.as_u64())?;
    let hashes = list_of(&required(&mut fields)?)?;
    let bytes = lift(required(&mut fields)?.as_u64())?;
    Ok(HashRequest { request_id: request_id, hashes: Hashes { cursor: hashes }, bytes: bytes })
}

#[derive(Clone, Copy)]
pub struct ByteCodes<'a> {
    pub request_id: u64,
    pub codes: Blobs<'a>,
}

pub fn decode_byte_codes<'a>(data: &'a [u8]) -> Result<ByteCodes<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = lift(required(&mut fields)?.as_u64())?;
    let codes = list_of(&required(&mut fields)?)?;
    finished(&fields)?;
    Ok(ByteCodes { request_id: request_id, codes: Blobs { cursor: codes } })
}

pub fn encode_blobs(request_id: u64, blobs: &[&[u8]], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    put_blobs(out, blobs);
    rlp::end_list(out, marker);
}

#[derive(Clone, Copy)]
pub struct Lists<'a> {
    cursor: Items<'a>,
}

impl<'a> Lists<'a> {
    pub fn next(&mut self) -> Option<Result<&'a [u8], Error>> {
        match self.cursor.next() {
            None => None,
            Some(Err(error)) => Some(Err(Error::Rlp(error))),
            Some(Ok(item)) => {
                if item.is_list() {
                    Some(Ok(item.raw()))
                } else {
                    Some(Ok(item.payload()))
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct BlockAccessLists<'a> {
    pub request_id: u64,
    pub lists: Lists<'a>,
}

pub fn decode_block_access_lists<'a>(data: &'a [u8]) -> Result<BlockAccessLists<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = lift(required(&mut fields)?.as_u64())?;
    let lists = list_of(&required(&mut fields)?)?;
    finished(&fields)?;
    Ok(BlockAccessLists { request_id: request_id, lists: Lists { cursor: lists } })
}

pub fn encode_block_access_lists(request_id: u64, lists: &[&[u8]], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < lists.len() {
        if lists[index].len() == 0 {
            out.push(0x80);
        } else {
            out.extend_from_slice(lists[index]);
        }
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::end_list(out, marker);
}

pub fn encode_empty_reply(code: u64, request_id: u64, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    rlp::encode_list_header(out, 0);
    if code == ACCOUNT_RANGE || code == STORAGE_RANGES {
        rlp::encode_list_header(out, 0);
    }
    rlp::end_list(out, marker);
}

pub fn request_id_of(data: &[u8]) -> Result<u64, Error> {
    let mut fields = outer(data)?;
    lift(required(&mut fields)?.as_u64())
}

pub const ETH_GET_BLOCK_HEADERS: u64 = 0x03;
pub const ETH_BLOCK_HEADERS: u64 = 0x04;
pub const ETH_GET_BLOCK_ACCESS_LISTS: u64 = 0x12;
pub const ETH_BLOCK_ACCESS_LISTS: u64 = 0x13;
pub const MAX_HEADERS_PER_REQUEST: u64 = 1024;

pub fn encode_get_headers(request_id: u64, start: &[u8; 32], count: u64, reverse: bool, out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    let inner = rlp::begin_list(out);
    rlp::encode_bytes(out, start);
    rlp::encode_u64(out, count);
    rlp::encode_u64(out, 0);
    rlp::encode_u64(out, if reverse { 1 } else { 0 });
    rlp::end_list(out, inner);
    rlp::end_list(out, marker);
}

#[derive(Clone, Copy)]
pub struct Headers<'a> {
    pub request_id: u64,
    pub headers: Lists<'a>,
}

pub fn decode_headers<'a>(data: &'a [u8]) -> Result<Headers<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = lift(required(&mut fields)?.as_u64())?;
    let headers = list_of(&required(&mut fields)?)?;
    finished(&fields)?;
    Ok(Headers { request_id: request_id, headers: Lists { cursor: headers } })
}

pub fn encode_headers(request_id: u64, headers: &[&[u8]], out: &mut Vec<u8>) {
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, request_id);
    let list = rlp::begin_list(out);
    let mut index: usize = 0;
    while index < headers.len() {
        out.extend_from_slice(headers[index]);
        index += 1;
    }
    rlp::end_list(out, list);
    rlp::end_list(out, marker);
}

pub fn encode_get_lists(request_id: u64, hashes: &[[u8; 32]], out: &mut Vec<u8>) {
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

pub struct HeaderRequest {
    pub request_id: u64,
    pub start: [u8; 32],
    pub count: u64,
    pub reverse: bool,
}

pub fn decode_get_headers(data: &[u8]) -> Result<HeaderRequest, Error> {
    let mut fields = outer(data)?;
    let request_id = lift(required(&mut fields)?.as_u64())?;
    let inner = required(&mut fields)?;
    finished(&fields)?;
    let mut parts = lift(inner.items())?;
    let start = hash_of(&required(&mut parts)?)?;
    let count = lift(required(&mut parts)?.as_u64())?;
    let _skip = lift(required(&mut parts)?.as_u64())?;
    let reverse = lift(required(&mut parts)?.as_u64())? != 0;
    finished(&parts)?;
    Ok(HeaderRequest { request_id: request_id, start: start, count: count, reverse: reverse })
}

pub struct ListRequest<'a> {
    pub request_id: u64,
    pub hashes: Hashes<'a>,
}

pub fn decode_get_lists<'a>(data: &'a [u8]) -> Result<ListRequest<'a>, Error> {
    let mut fields = outer(data)?;
    let request_id = lift(required(&mut fields)?.as_u64())?;
    let hashes = list_of(&required(&mut fields)?)?;
    finished(&fields)?;
    Ok(ListRequest { request_id: request_id, hashes: Hashes { cursor: hashes } })
}
