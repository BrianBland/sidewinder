use crate::Error;
use keccak::keccak256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub number: u64,
    pub timestamp: u64,
    pub list_hash: Option<[u8; 32]>,
}

const PARENT: usize = 0;
const STATE_ROOT: usize = 3;
const NUMBER: usize = 8;
const TIMESTAMP: usize = 11;
const LIST_HASH: usize = 21;

pub fn decode(raw: &[u8]) -> Result<Header, Error> {
    let outer = match rlp::decode_exact(raw) {
        Ok(item) => item,
        Err(error) => return Err(Error::Rlp(error)),
    };
    let mut fields = match outer.items() {
        Ok(fields) => fields,
        Err(error) => return Err(Error::Rlp(error)),
    };
    let mut header = Header { hash: keccak256(raw), parent_hash: [0u8; 32], state_root: [0u8; 32], number: 0, timestamp: 0, list_hash: None };
    let mut index: usize = 0;
    loop {
        let field = match fields.next() {
            None => break,
            Some(Err(error)) => return Err(Error::Rlp(error)),
            Some(Ok(field)) => field,
        };
        if index == PARENT || index == STATE_ROOT || index == LIST_HASH {
            let hash = match field.as_hash() {
                Ok(hash) => hash,
                Err(error) => return Err(Error::Rlp(error)),
            };
            if index == PARENT {
                header.parent_hash = hash;
            } else if index == STATE_ROOT {
                header.state_root = hash;
            } else {
                header.list_hash = Some(hash);
            }
        } else if index == NUMBER || index == TIMESTAMP {
            let value = match field.as_u64() {
                Ok(value) => value,
                Err(error) => return Err(Error::Rlp(error)),
            };
            if index == NUMBER {
                header.number = value;
            } else {
                header.timestamp = value;
            }
        }
        index += 1;
    }
    if index <= TIMESTAMP {
        return Err(Error::MissingField);
    }
    Ok(header)
}
