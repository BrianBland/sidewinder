use evm::Address;
use evm::Log;
use evm::B256;
use sha256::sha256;

const DEPOSIT_TOPIC: B256 = [
    0x64, 0x9b, 0xbc, 0x62, 0xd0, 0xe3, 0x13, 0x42, 0xaf, 0xea, 0x4e, 0x5c, 0xd8, 0x2d, 0x40, 0x49, 0xe7, 0xe1, 0xee, 0x91, 0x2f, 0xc0,
    0x88, 0x9a, 0xa7, 0x90, 0x80, 0x3b, 0xe3, 0x90, 0x38, 0xc5,
];
const EVENT_LEN: usize = 576;
const FIELDS: [(usize, usize); 5] = [(160, 48), (256, 32), (320, 8), (384, 96), (512, 8)];

pub const DEPOSITS: u8 = 0;

fn word_is(data: &[u8], at: usize, value: usize) -> bool {
    let mut index: usize = 0;
    while index < 24 {
        if data[at + index] != 0 {
            return false;
        }
        index += 1;
    }
    let mut low = [0u8; 8];
    low.copy_from_slice(&data[at + 24..at + 32]);
    u64::from_be_bytes(low) == value as u64
}

fn read_deposit(data: &[u8], out: &mut Vec<u8>) -> bool {
    if data.len() != EVENT_LEN {
        return false;
    }
    for (field, (offset, size)) in FIELDS.iter().enumerate() {
        if !word_is(data, field * 32, *offset) || !word_is(data, *offset, *size) {
            return false;
        }
        out.extend_from_slice(&data[offset + 32..offset + 32 + size]);
    }
    true
}

pub fn add_deposits(contract: &Address, logs: &[Log], out: &mut Vec<u8>) -> bool {
    logs.iter()
        .filter(|log| log.address == *contract && log.topics().first() == Some(&DEPOSIT_TOPIC))
        .all(|log| read_deposit(log.data.as_slice(), out))
}

pub fn typed(kind: u8, body: &[u8]) -> Option<Vec<u8>> {
    if body.is_empty() {
        return None;
    }
    let mut request: Vec<u8> = Vec::with_capacity(body.len() + 1);
    request.push(kind);
    request.extend_from_slice(body);
    Some(request)
}

pub fn requests_hash(requests: &[Vec<u8>]) -> B256 {
    let mut hashes: Vec<u8> = Vec::with_capacity(requests.len() * 32);
    for request in requests.iter() {
        hashes.extend_from_slice(sha256(request.as_slice()).as_slice());
    }
    sha256(hashes.as_slice())
}
