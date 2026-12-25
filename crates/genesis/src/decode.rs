use chainspec::{Chain, ChainConfig};
use json::{Document, Kind, Value};
use u256::U256;

use crate::{Account, Error, Genesis};

fn nibble(byte: u8) -> Option<u8> {
    if byte >= b'0' && byte <= b'9' {
        return Some(byte - b'0');
    }
    if byte >= b'a' && byte <= b'f' {
        return Some(byte - b'a' + 10);
    }
    if byte >= b'A' && byte <= b'F' {
        return Some(byte - b'A' + 10);
    }
    None
}

fn strip(raw: &[u8]) -> (&[u8], bool) {
    if raw.len() >= 2 && raw[0] == b'0' && (raw[1] == b'x' || raw[1] == b'X') {
        return (&raw[2..], true);
    }
    (raw, false)
}

fn word_from_hex(digits: &[u8]) -> Option<[u8; 32]> {
    let mut start: usize = 0;
    while start < digits.len() && digits[start] == b'0' {
        start += 1;
    }
    let significant = &digits[start..];
    if significant.len() > 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut index: usize = 0;
    while index < significant.len() {
        let digit = match nibble(significant[significant.len() - 1 - index]) {
            Some(digit) => digit,
            None => return None,
        };
        let byte = 31 - index / 2;
        if index % 2 == 0 {
            out[byte] |= digit;
        } else {
            out[byte] |= digit << 4;
        }
        index += 1;
    }
    Some(out)
}

fn word_from_decimal(digits: &[u8]) -> Option<[u8; 32]> {
    if digits.len() == 0 {
        return None;
    }
    let mut limbs = [0u64; 4];
    let mut index: usize = 0;
    while index < digits.len() {
        let byte = digits[index];
        if byte < b'0' || byte > b'9' {
            return None;
        }
        let mut carry = (byte - b'0') as u128;
        let mut limb: usize = 0;
        while limb < 4 {
            let product = (limbs[limb] as u128) * 10 + carry;
            limbs[limb] = product as u64;
            carry = product >> 64;
            limb += 1;
        }
        if carry != 0 {
            return None;
        }
        index += 1;
    }
    let mut out = [0u8; 32];
    let mut limb: usize = 0;
    while limb < 4 {
        let bytes = limbs[limb].to_be_bytes();
        let at = 24 - limb * 8;
        out[at..at + 8].copy_from_slice(&bytes);
        limb += 1;
    }
    Some(out)
}

pub(crate) fn word_of(value: &Value) -> Option<[u8; 32]> {
    let raw = match value.kind() {
        Kind::String => match value.as_str_raw() {
            Some(raw) => raw,
            None => return None,
        },
        Kind::Number => match value.as_number_raw() {
            Some(raw) => raw,
            None => return None,
        },
        _ => return None,
    };
    let (digits, prefixed) = strip(raw);
    if prefixed {
        if digits.len() == 0 {
            return Some([0u8; 32]);
        }
        word_from_hex(digits)
    } else {
        word_from_decimal(digits)
    }
}

fn u64_of(value: &Value) -> Option<u64> {
    let word = match word_of(value) {
        Some(word) => word,
        None => return None,
    };
    let mut index: usize = 0;
    while index < 24 {
        if word[index] != 0 {
            return None;
        }
        index += 1;
    }
    let mut low = [0u8; 8];
    low.copy_from_slice(&word[24..32]);
    Some(u64::from_be_bytes(low))
}

pub(crate) fn bytes_of(value: &Value) -> Option<Vec<u8>> {
    let raw = match value.as_str_raw() {
        Some(raw) => raw,
        None => return None,
    };
    let (digits, _) = strip(raw);
    if digits.len() % 2 != 0 {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(digits.len() / 2);
    let mut index: usize = 0;
    while index < digits.len() {
        let high = match nibble(digits[index]) {
            Some(high) => high,
            None => return None,
        };
        let low = match nibble(digits[index + 1]) {
            Some(low) => low,
            None => return None,
        };
        out.push((high << 4) | low);
        index += 2;
    }
    Some(out)
}

fn fixed_of<const N: usize>(value: &Value) -> Option<[u8; N]> {
    let bytes = match bytes_of(value) {
        Some(bytes) => bytes,
        None => return None,
    };
    if bytes.len() != N {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(bytes.as_slice());
    Some(out)
}

pub(crate) fn present<'a>(object: &Value<'a>, key: &[u8]) -> Option<Value<'a>> {
    match object.get(key) {
        Some(value) => {
            if value.is_null() {
                None
            } else {
                Some(value)
            }
        }
        None => None,
    }
}

pub(crate) fn optional_u64(object: &Value, key: &'static str) -> Result<Option<u64>, Error> {
    match present(object, key.as_bytes()) {
        Some(value) => match u64_of(&value) {
            Some(number) => Ok(Some(number)),
            None => Err(Error::BadField(key)),
        },
        None => Ok(None),
    }
}

pub(crate) fn u64_or(object: &Value, key: &'static str, default: u64) -> Result<u64, Error> {
    match optional_u64(object, key)? {
        Some(number) => Ok(number),
        None => Ok(default),
    }
}

pub(crate) fn word_or_zero(object: &Value, key: &'static str) -> Result<[u8; 32], Error> {
    match present(object, key.as_bytes()) {
        Some(value) => match word_of(&value) {
            Some(word) => Ok(word),
            None => Err(Error::BadField(key)),
        },
        None => Ok([0u8; 32]),
    }
}

pub(crate) fn hash_or_zero(object: &Value, key: &'static str) -> Result<[u8; 32], Error> {
    match present(object, key.as_bytes()) {
        Some(value) => match fixed_of::<32>(&value) {
            Some(hash) => Ok(hash),
            None => Err(Error::BadField(key)),
        },
        None => Ok([0u8; 32]),
    }
}

pub(crate) fn address_or_zero(object: &Value, key: &'static str) -> Result<[u8; 20], Error> {
    match present(object, key.as_bytes()) {
        Some(value) => match fixed_of::<20>(&value) {
            Some(address) => Ok(address),
            None => Err(Error::BadField(key)),
        },
        None => Ok([0u8; 20]),
    }
}

fn address_key(raw: &[u8]) -> Option<[u8; 20]> {
    let (digits, _) = strip(raw);
    if digits.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    let mut index: usize = 0;
    while index < 20 {
        let high = match nibble(digits[index * 2]) {
            Some(high) => high,
            None => return None,
        };
        let low = match nibble(digits[index * 2 + 1]) {
            Some(low) => low,
            None => return None,
        };
        out[index] = (high << 4) | low;
        index += 1;
    }
    Some(out)
}

fn decode_account(address: [u8; 20], value: &Value) -> Result<Account, Error> {
    if value.kind() != Kind::Object {
        return Err(Error::BadField("alloc"));
    }
    let balance = U256::from_be_bytes(&word_or_zero(value, "balance")?);
    let nonce = u64_or(value, "nonce", 0)?;
    let code = match present(value, b"code") {
        Some(code) => match bytes_of(&code) {
            Some(bytes) => bytes,
            None => return Err(Error::BadField("code")),
        },
        None => Vec::new(),
    };
    let mut storage: Vec<([u8; 32], [u8; 32])> = Vec::new();
    if let Some(slots) = present(value, b"storage") {
        if slots.kind() != Kind::Object {
            return Err(Error::BadField("storage"));
        }
        let mut cursor = slots.iter_object();
        loop {
            match cursor.next() {
                Some((key, slot_value)) => {
                    let slot = match key.as_str_raw() {
                        Some(raw) => match word_from_hex(strip(raw).0) {
                            Some(slot) => slot,
                            None => return Err(Error::BadField("storage")),
                        },
                        None => return Err(Error::BadField("storage")),
                    };
                    let word = match word_of(&slot_value) {
                        Some(word) => word,
                        None => return Err(Error::BadField("storage")),
                    };
                    storage.push((slot, word));
                }
                None => break,
            }
        }
    }
    Ok(Account { address, nonce, balance, code, storage })
}

fn fork_time(config: &Value, key: &'static str) -> Result<u64, Error> {
    u64_or(config, key, u64::MAX)
}

fn chain_config(config: &Value, timestamp: u64, gas_limit: u64) -> Result<ChainConfig, Error> {
    let chain_id = match optional_u64(config, "chainId")? {
        Some(id) => id,
        None => return Err(Error::MissingField("chainId")),
    };
    if u64_or(config, "bedrockBlock", 0)? != 0 {
        return Err(Error::BedrockNotAtGenesis);
    }
    let (elasticity, denominator, denominator_canyon) = match present(config, b"optimism") {
        Some(optimism) => (
            u64_or(&optimism, "eip1559Elasticity", 6)?,
            u64_or(&optimism, "eip1559Denominator", 50)?,
            u64_or(&optimism, "eip1559DenominatorCanyon", 250)?,
        ),
        None => (6, 50, 250),
    };
    let canyon = fork_time(config, "canyonTime")?;
    Ok(ChainConfig {
        chain: Chain::Custom,
        chain_id,
        l1_chain_id: 0,
        block_time: 0,
        seq_window_size: 0,
        max_sequencer_drift: 0,
        channel_timeout: 0,
        bedrock_block: 0,
        regolith_timestamp: fork_time(config, "regolithTime")?,
        canyon_timestamp: canyon,
        delta_timestamp: u64_or(config, "deltaTime", canyon)?,
        ecotone_timestamp: fork_time(config, "ecotoneTime")?,
        fjord_timestamp: fork_time(config, "fjordTime")?,
        granite_timestamp: fork_time(config, "graniteTime")?,
        holocene_timestamp: fork_time(config, "holoceneTime")?,
        pectra_blob_schedule_timestamp: optional_u64(config, "pectraBlobScheduleTime")?,
        isthmus_timestamp: fork_time(config, "isthmusTime")?,
        jovian_timestamp: fork_time(config, "jovianTime")?,
        azul_timestamp: None,
        beryl_timestamp: None,
        cobalt_timestamp: None,
        denim_timestamp: None,
        everest_timestamp: None,
        genesis_l1_hash: [0u8; 32],
        genesis_l1_number: 0,
        genesis_l2_hash: [0u8; 32],
        genesis_l2_number: 0,
        genesis_l2_time: timestamp,
        genesis_batcher_address: [0u8; 20],
        genesis_overhead: 0,
        genesis_scalar: 0,
        genesis_gas_limit: gas_limit,
        eip1559_elasticity: elasticity,
        eip1559_denominator: denominator,
        eip1559_denominator_canyon: denominator_canyon,
        batch_inbox_address: [0u8; 20],
        deposit_contract_address: address_or_zero(config, "depositContractAddress")?,
        system_config_address: [0u8; 20],
        protocol_versions_address: [0u8; 20],
        unsafe_block_signer: None,
        activation_registry_admin: None,
        sequencer_fee_vault: chainspec::SEQUENCER_FEE_VAULT,
        base_fee_vault: chainspec::BASE_FEE_VAULT,
        l1_fee_vault: chainspec::L1_FEE_VAULT,
        operator_fee_vault: chainspec::OPERATOR_FEE_VAULT,
        base_time: chainspec::BASE_TIME,
        base_time_implementation: chainspec::BASE_TIME_IMPLEMENTATION,
        depositor_account: chainspec::DEPOSITOR_ACCOUNT,
    })
}

pub(crate) fn accounts_of(root: &Value) -> Result<Vec<Account>, Error> {
    let mut accounts: Vec<Account> = Vec::new();
    if let Some(alloc) = present(root, b"alloc") {
        if alloc.kind() != Kind::Object {
            return Err(Error::BadField("alloc"));
        }
        let mut cursor = alloc.iter_object();
        loop {
            match cursor.next() {
                Some((key, value)) => {
                    let address = match key.as_str_raw() {
                        Some(raw) => match address_key(raw) {
                            Some(address) => address,
                            None => return Err(Error::BadAddress),
                        },
                        None => return Err(Error::BadAddress),
                    };
                    accounts.push(decode_account(address, &value)?);
                }
                None => break,
            }
        }
    }
    Ok(accounts)
}

pub fn decode(input: &[u8]) -> Result<Genesis, Error> {
    let document = match Document::parse_with_max_depth(input, 16) {
        Ok(document) => document,
        Err(_) => return Err(Error::Json),
    };
    let root = document.root();
    if root.kind() != Kind::Object {
        return Err(Error::Json);
    }
    let config = match present(&root, b"config") {
        Some(config) => config,
        None => return Err(Error::MissingConfig),
    };
    let timestamp = u64_or(&root, "timestamp", 0)?;
    let gas_limit = u64_or(&root, "gasLimit", 0)?;
    let extra_data = match present(&root, b"extraData") {
        Some(value) => match bytes_of(&value) {
            Some(bytes) => bytes,
            None => return Err(Error::BadField("extraData")),
        },
        None => Vec::new(),
    };
    let base_fee = match present(&root, b"baseFeePerGas") {
        Some(value) => match word_of(&value) {
            Some(word) => Some(U256::from_be_bytes(&word)),
            None => return Err(Error::BadField("baseFeePerGas")),
        },
        None => None,
    };
    Ok(Genesis {
        config: chain_config(&config, timestamp, gas_limit)?,
        accounts: accounts_of(&root)?,
        nonce: u64_or(&root, "nonce", 0)?,
        timestamp,
        extra_data,
        gas_limit,
        difficulty: U256::from_be_bytes(&word_or_zero(&root, "difficulty")?),
        mix_hash: hash_or_zero(&root, "mixHash")?,
        coinbase: address_or_zero(&root, "coinbase")?,
        number: u64_or(&root, "number", 0)?,
        parent_hash: hash_or_zero(&root, "parentHash")?,
        base_fee,
        excess_blob_gas: optional_u64(&root, "excessBlobGas")?,
        blob_gas_used: optional_u64(&root, "blobGasUsed")?,
    })
}
