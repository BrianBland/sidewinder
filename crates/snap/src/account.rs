use crate::Error;
use rlp::ListCursor;
use rlp::Rlp;

pub const EMPTY_CODE_HASH: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82,
    0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

pub const EMPTY_ROOT: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e, 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c,
    0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Account {
    pub nonce: u64,
    pub balance: [u8; 32],
    pub storage_root: [u8; 32],
    pub code_hash: [u8; 32],
}

impl Account {
    pub fn has_storage(&self) -> bool {
        self.storage_root != EMPTY_ROOT
    }

    pub fn has_code(&self) -> bool {
        self.code_hash != EMPTY_CODE_HASH
    }
}

fn required<'a>(cursor: &mut ListCursor<'a>) -> Result<Rlp<'a>, Error> {
    match cursor.next() {
        None => Err(Error::MissingField),
        Some(Err(error)) => Err(Error::Rlp(error)),
        Some(Ok(item)) => Ok(item),
    }
}

fn hash_or<'a>(item: &Rlp<'a>, empty: &[u8; 32]) -> Result<[u8; 32], Error> {
    let bytes = match item.as_bytes() {
        Ok(bytes) => bytes,
        Err(error) => return Err(Error::Rlp(error)),
    };
    if bytes.len() == 0 {
        return Ok(*empty);
    }
    if bytes.len() != 32 {
        return Err(Error::HashLength);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

pub fn decode(body: &[u8]) -> Result<Account, Error> {
    let outer = match rlp::decode_exact(body) {
        Ok(item) => item,
        Err(error) => return Err(Error::Rlp(error)),
    };
    let mut fields = match outer.items() {
        Ok(fields) => fields,
        Err(error) => return Err(Error::Rlp(error)),
    };
    let nonce = match required(&mut fields)?.as_u64() {
        Ok(nonce) => nonce,
        Err(error) => return Err(Error::Rlp(error)),
    };
    let balance = match required(&mut fields)?.as_u256_bytes() {
        Ok(balance) => balance,
        Err(error) => return Err(Error::Rlp(error)),
    };
    let storage_root = hash_or(&required(&mut fields)?, &EMPTY_ROOT)?;
    let code_hash = hash_or(&required(&mut fields)?, &EMPTY_CODE_HASH)?;
    if !fields.is_done() {
        return Err(Error::TrailingField);
    }
    Ok(Account { nonce: nonce, balance: balance, storage_root: storage_root, code_hash: code_hash })
}

fn trimmed(word: &[u8; 32]) -> &[u8] {
    let mut start: usize = 0;
    while start < 32 && word[start] == 0 {
        start += 1;
    }
    &word[start..]
}

fn number_len(value: &[u8]) -> usize {
    if value.len() == 1 && value[0] < 0x80 { 1 } else { 1 + value.len() }
}

fn put_number(out: &mut Vec<u8>, value: &[u8]) {
    if value.len() == 1 && value[0] < 0x80 {
        out.push(value[0]);
    } else {
        out.push(0x80 + value.len() as u8);
        out.extend_from_slice(value);
    }
}

fn put_hash(out: &mut Vec<u8>, hash: &[u8; 32], slim_as: Option<&[u8; 32]>) {
    match slim_as {
        Some(empty) => {
            if hash == empty {
                out.push(0x80);
                return;
            }
        }
        None => {}
    }
    out.push(0xa0);
    out.extend_from_slice(hash);
}

fn hash_len(hash: &[u8; 32], slim_as: Option<&[u8; 32]>) -> usize {
    match slim_as {
        Some(empty) => {
            if hash == empty {
                return 1;
            }
        }
        None => {}
    }
    33
}

fn encode(account: &Account, slim: bool, out: &mut Vec<u8>) {
    let nonce_bytes = account.nonce.to_be_bytes();
    let mut skip: usize = 0;
    while skip < 8 && nonce_bytes[skip] == 0 {
        skip += 1;
    }
    let nonce = &nonce_bytes[skip..];
    let balance = trimmed(&account.balance);
    let root_empty = if slim { Some(&EMPTY_ROOT) } else { None };
    let code_empty = if slim { Some(&EMPTY_CODE_HASH) } else { None };
    let payload = number_len(nonce) + number_len(balance) + hash_len(&account.storage_root, root_empty) + hash_len(&account.code_hash, code_empty);
    if payload < 56 {
        out.push(0xc0 + payload as u8);
    } else {
        out.push(0xf8);
        out.push(payload as u8);
    }
    put_number(out, nonce);
    put_number(out, balance);
    put_hash(out, &account.storage_root, root_empty);
    put_hash(out, &account.code_hash, code_empty);
}

pub fn encode_full(account: &Account, out: &mut Vec<u8>) {
    encode(account, false, out)
}

pub fn encode_slim(account: &Account, out: &mut Vec<u8>) {
    encode(account, true, out)
}
