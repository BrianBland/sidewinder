pub const HASHED_ACCOUNTS: &[u8] = b"HashedAccounts";
pub const HASHED_STORAGES: &[u8] = b"HashedStorages";
pub const BYTECODES: &[u8] = b"Bytecodes";
pub const STAGE_CHECKPOINTS: &[u8] = b"StageCheckpoints";

pub const BYTECODE_LEGACY_RAW: u8 = 0;
pub const BYTECODE_LEGACY_ANALYZED: u8 = 2;
pub const BYTECODE_EIP7702: u8 = 4;

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let taken = self.bytes[self.at..].get(..count)?;
        self.at += count;
        Some(taken)
    }

    fn rest(&mut self) -> &'a [u8] {
        let taken = &self.bytes[self.at..];
        self.at = self.bytes.len();
        taken
    }

    fn word(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }

    fn uint(&mut self, length: usize) -> Option<u64> {
        if length > 8 {
            return None;
        }
        Some(self.take(length)?.iter().fold(0, |value, byte| (value << 8) | *byte as u64))
    }

    fn uint256(&mut self, length: usize) -> Option<[u8; 32]> {
        if length > 32 {
            return None;
        }
        let taken = self.take(length)?;
        let mut word = [0u8; 32];
        word[32 - length..].copy_from_slice(taken);
        Some(word)
    }

    fn varuint(&mut self) -> Option<usize> {
        let mut value = 0u64;
        let mut index = 0;
        while index < 9 {
            let byte = self.take(1)?[0];
            value |= ((byte & 0x7f) as u64) << (7 * index);
            if byte < 0x80 {
                return Some(value as usize);
            }
            index += 1;
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account<'a> {
    pub nonce: u64,
    pub balance: [u8; 32],
    pub code_hash: Option<[u8; 32]>,
    pub extension: &'a [u8],
}

pub fn decode_account<'a>(value: &'a [u8]) -> Option<Account<'a>> {
    let mut reader = Reader { bytes: value, at: 0 };
    let flags = reader.take(2)?;
    let bits = flags[0] as usize | ((flags[1] as usize) << 8);
    if bits >> 11 != 0 {
        return None;
    }
    let nonce = reader.uint(bits & 0xf)?;
    let balance = reader.uint256((bits >> 4) & 0x3f)?;
    let code_hash = if bits & 0x400 != 0 { Some(reader.word()?) } else { None };
    let mut extension: &[u8] = &[];
    if reader.remaining() != 0 {
        let length = reader.take(2)?;
        extension = reader.rest();
        if extension.len() != ((length[0] as usize) << 8 | length[1] as usize) || extension.len() == 0 {
            return None;
        }
    }
    Some(Account { nonce, balance, code_hash, extension })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageEntry {
    pub slot: [u8; 32],
    pub value: [u8; 32],
}

pub fn decode_storage_entry(duplicate: &[u8]) -> Option<StorageEntry> {
    let mut reader = Reader { bytes: duplicate, at: 0 };
    let slot = reader.word()?;
    let length = reader.remaining();
    let value = reader.uint256(length)?;
    Some(StorageEntry { slot, value })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bytecode<'a> {
    pub kind: u8,
    pub code: &'a [u8],
}

pub fn decode_bytecode<'a>(value: &'a [u8]) -> Option<Bytecode<'a>> {
    let mut reader = Reader { bytes: value, at: 0 };
    let stored_length = reader.uint(4)? as usize;
    let stored = reader.take(stored_length)?;
    let kind = reader.take(1)?[0];
    if kind == BYTECODE_LEGACY_RAW || kind == BYTECODE_EIP7702 {
        if reader.remaining() != 0 {
            return None;
        }
        return Some(Bytecode { kind, code: stored });
    }
    if kind != BYTECODE_LEGACY_ANALYZED {
        return None;
    }
    let original_length = reader.uint(8)?;
    if original_length > stored_length as u64 {
        return None;
    }
    Some(Bytecode { kind, code: &stored[..original_length as usize] })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageCheckpoint<'a> {
    pub block_number: u64,
    pub unit: Option<&'a [u8]>,
}

pub fn decode_stage_checkpoint<'a>(value: &'a [u8]) -> Option<StageCheckpoint<'a>> {
    let mut reader = Reader { bytes: value, at: 0 };
    let bits = reader.take(1)?[0] as usize;
    if bits >> 5 != 0 {
        return None;
    }
    let block_number = reader.uint(bits & 0xf)?;
    let mut unit = None;
    if bits & 0x10 != 0 {
        let length = reader.varuint()?;
        unit = Some(reader.take(length)?);
    }
    if reader.remaining() != 0 {
        return None;
    }
    Some(StageCheckpoint { block_number, unit })
}
