pub const PLAIN_ACCOUNT_STATE: &[u8] = b"PlainAccountState";
pub const PLAIN_STORAGE_STATE: &[u8] = b"PlainStorageState";
pub const HASHED_ACCOUNTS: &[u8] = b"HashedAccounts";
pub const HASHED_STORAGES: &[u8] = b"HashedStorages";
pub const BYTECODES: &[u8] = b"Bytecodes";
pub const CANONICAL_HEADERS: &[u8] = b"CanonicalHeaders";
pub const HEADERS: &[u8] = b"Headers";
pub const HEADER_NUMBERS: &[u8] = b"HeaderNumbers";
pub const STAGE_CHECKPOINTS: &[u8] = b"StageCheckpoints";

pub const BYTECODE_LEGACY_RAW: u8 = 0;
pub const BYTECODE_LEGACY_ANALYZED: u8 = 2;
pub const BYTECODE_EIP7702: u8 = 4;

const BLOOM_SIZE: usize = 256;

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        if count > self.remaining() {
            return None;
        }
        let taken = &self.bytes[self.at..self.at + count];
        self.at += count;
        Some(taken)
    }

    fn rest(&mut self) -> &'a [u8] {
        let taken = &self.bytes[self.at..];
        self.at = self.bytes.len();
        taken
    }

    fn word(&mut self) -> Option<[u8; 32]> {
        let taken = self.take(32)?;
        let mut word = [0u8; 32];
        word.copy_from_slice(taken);
        Some(word)
    }

    fn address(&mut self) -> Option<[u8; 20]> {
        let taken = self.take(20)?;
        let mut address = [0u8; 20];
        address.copy_from_slice(taken);
        Some(address)
    }

    fn optional_word(&mut self, present: bool) -> Option<Option<[u8; 32]>> {
        if !present {
            return Some(None);
        }
        let word = self.word()?;
        Some(Some(word))
    }

    fn uint(&mut self, length: usize) -> Option<u64> {
        if length > 8 {
            return None;
        }
        let taken = self.take(length)?;
        let mut value = 0u64;
        let mut index = 0;
        while index < length {
            value = (value << 8) | taken[index] as u64;
            index += 1;
        }
        Some(value)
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

    fn optional_uint(&mut self, present: bool) -> Option<Option<u64>> {
        if !present {
            return Some(None);
        }
        let length = self.varuint()?;
        let value = self.uint(length)?;
        Some(Some(value))
    }
}

pub fn block_number_key(number: u64) -> [u8; 8] {
    number.to_be_bytes()
}

pub fn decode_block_number(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 8 {
        return None;
    }
    let mut reader = Reader { bytes, at: 0 };
    reader.uint(8)
}

pub fn decode_hash(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() != 32 {
        return None;
    }
    let mut reader = Reader { bytes, at: 0 };
    reader.word()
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
    let code_hash = reader.optional_word(bits & 0x400 != 0)?;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    pub parent_hash: [u8; 32],
    pub ommers_hash: [u8; 32],
    pub beneficiary: [u8; 20],
    pub state_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub withdrawals_root: Option<[u8; 32]>,
    pub logs_bloom: &'a [u8],
    pub difficulty: [u8; 32],
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub mix_hash: [u8; 32],
    pub nonce: u64,
    pub base_fee_per_gas: Option<u64>,
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub parent_beacon_block_root: Option<[u8; 32]>,
    pub requests_hash: Option<[u8; 32]>,
    pub block_access_list_hash: Option<[u8; 32]>,
    pub slot_number: Option<u64>,
    pub extra_data: &'a [u8],
}

pub fn decode_header<'a>(value: &'a [u8]) -> Option<Header<'a>> {
    let mut reader = Reader { bytes: value, at: 0 };
    let flags = reader.take(4)?;
    let bits = flags[0] as usize | ((flags[1] as usize) << 8) | ((flags[2] as usize) << 16) | ((flags[3] as usize) << 24);
    let parent_hash = reader.word()?;
    let ommers_hash = reader.word()?;
    let beneficiary = reader.address()?;
    let state_root = reader.word()?;
    let transactions_root = reader.word()?;
    let receipts_root = reader.word()?;
    let withdrawals_root = reader.optional_word(bits & 1 != 0)?;
    let logs_bloom = reader.take(BLOOM_SIZE)?;
    let difficulty = reader.uint256((bits >> 1) & 0x3f)?;
    let number = reader.uint((bits >> 7) & 0xf)?;
    let gas_limit = reader.uint((bits >> 11) & 0xf)?;
    let gas_used = reader.uint((bits >> 15) & 0xf)?;
    let timestamp = reader.uint((bits >> 19) & 0xf)?;
    let mix_hash = reader.word()?;
    let nonce = reader.uint((bits >> 23) & 0xf)?;
    let base_fee_per_gas = reader.optional_uint((bits >> 27) & 1 != 0)?;
    let blob_gas_used = reader.optional_uint((bits >> 28) & 1 != 0)?;
    let excess_blob_gas = reader.optional_uint((bits >> 29) & 1 != 0)?;
    let parent_beacon_block_root = reader.optional_word((bits >> 30) & 1 != 0)?;
    let mut requests_hash = None;
    let mut block_access_list_hash = None;
    let mut slot_number = None;
    if (bits >> 31) & 1 != 0 {
        let length = reader.varuint()?;
        let mut extra = Reader { bytes: reader.take(length)?, at: 0 };
        let extra_bits = extra.take(1)?[0];
        if extra_bits >> 3 != 0 {
            return None;
        }
        requests_hash = extra.optional_word(extra_bits & 1 != 0)?;
        block_access_list_hash = extra.optional_word(extra_bits & 2 != 0)?;
        slot_number = extra.optional_uint(extra_bits & 4 != 0)?;
        if extra.remaining() != 0 {
            return None;
        }
    }
    let extra_data = reader.rest();
    Some(Header {
        parent_hash,
        ommers_hash,
        beneficiary,
        state_root,
        transactions_root,
        receipts_root,
        withdrawals_root,
        logs_bloom,
        difficulty,
        number,
        gas_limit,
        gas_used,
        timestamp,
        mix_hash,
        nonce,
        base_fee_per_gas,
        blob_gas_used,
        excess_blob_gas,
        parent_beacon_block_root,
        requests_hash,
        block_access_list_hash,
        slot_number,
        extra_data,
    })
}

pub fn decode_number_value(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 8 {
        return None;
    }
    Some(crate::format::le64(bytes, 0))
}
