use u256::U256;

use evm::{Address, B256};
use json::{Document, Kind, Value};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ForkName {
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
    Amsterdam,
}

pub const FORKS: usize = 6;

impl ForkName {
    pub fn from(&self, first: ForkName) -> bool {
        self.ordinal() >= first.ordinal()
    }

    pub fn ordinal(&self) -> usize {
        match self {
            ForkName::Paris => 0,
            ForkName::Shanghai => 1,
            ForkName::Cancun => 2,
            ForkName::Prague => 3,
            ForkName::Osaka => 4,
            ForkName::Amsterdam => 5,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ForkName::Paris => "Paris",
            ForkName::Shanghai => "Shanghai",
            ForkName::Cancun => "Cancun",
            ForkName::Prague => "Prague",
            ForkName::Osaka => "Osaka",
            ForkName::Amsterdam => "Amsterdam",
        }
    }

    pub fn from_label(label: &[u8]) -> Option<ForkName> {
        if same_bytes(label, b"Paris") {
            return Some(ForkName::Paris);
        }
        if same_bytes(label, b"Shanghai") {
            return Some(ForkName::Shanghai);
        }
        if same_bytes(label, b"Cancun") {
            return Some(ForkName::Cancun);
        }
        if same_bytes(label, b"Prague") {
            return Some(ForkName::Prague);
        }
        if same_bytes(label, b"Osaka") {
            return Some(ForkName::Osaka);
        }
        if same_bytes(label, b"Amsterdam") {
            return Some(ForkName::Amsterdam);
        }
        None
    }
}

pub struct AccountState {
    pub address: Address,
    pub balance: U256,
    pub nonce: u64,
    pub code: Vec<u8>,
    pub storage: Vec<(U256, U256)>,
}

pub struct FixtureEnv {
    pub coinbase: Address,
    pub gas_limit: u64,
    pub number: u64,
    pub timestamp: u64,
    pub basefee: U256,
    pub prevrandao: B256,
    pub excess_blob_gas: U256,
    pub slot_number: u64,
}

pub struct AccessEntry {
    pub address: Address,
    pub keys: Vec<U256>,
}

pub struct AuthEntry {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: U256,
    pub y_parity: U256,
    pub r: U256,
    pub s: U256,
}

pub struct TxTemplate {
    pub sender: Address,
    pub nonce: U256,
    pub to: Option<Address>,
    pub gas_price: Option<U256>,
    pub max_fee_per_gas: Option<U256>,
    pub max_priority_fee_per_gas: Option<U256>,
    pub max_fee_per_blob_gas: Option<U256>,
    pub gas_limits: Vec<U256>,
    pub values: Vec<U256>,
    pub data: Vec<Vec<u8>>,
    pub access_lists: Vec<Option<Vec<AccessEntry>>>,
    pub blob_hashes: Option<Vec<B256>>,
    pub authorizations: Option<Vec<AuthEntry>>,
}

pub struct PostEntry {
    pub fork: ForkName,
    pub hash: B256,
    pub logs: B256,
    pub data_index: usize,
    pub gas_index: usize,
    pub value_index: usize,
    pub expect_exception: Option<Vec<u8>>,
    pub tx_bytes: Option<Vec<u8>>,
    pub state: Vec<AccountState>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlobSchedule {
    pub target: u64,
    pub max: u64,
    pub base_fee_update_fraction: u64,
}

pub struct StateTest {
    pub env: FixtureEnv,
    pub pre: Vec<AccountState>,
    pub transaction: TxTemplate,
    pub posts: Vec<PostEntry>,
    pub skipped: Vec<(Vec<u8>, usize)>,
    pub chain_id: u64,
    pub blob_schedules: [Option<BlobSchedule>; FORKS],
}

pub struct DecodedTest {
    pub name: Vec<u8>,
    pub test: Result<StateTest, &'static str>,
}

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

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

fn hex_digits<'a>(value: &Value<'a>) -> Option<&'a [u8]> {
    let raw = match value.as_str_raw() {
        Some(raw) => raw,
        None => return None,
    };
    if raw.len() >= 2 && raw[0] == b'0' && (raw[1] == b'x' || raw[1] == b'X') {
        return Some(&raw[2..]);
    }
    Some(raw)
}

fn bytes_of(value: &Value) -> Option<Vec<u8>> {
    let digits = match hex_digits(value) {
        Some(digits) => digits,
        None => return None,
    };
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

fn word_of(value: &Value) -> Option<U256> {
    let digits = match hex_digits(value) {
        Some(digits) => digits,
        None => return None,
    };
    let mut start: usize = 0;
    while start < digits.len() && digits[start] == b'0' {
        start += 1;
    }
    if digits.len() - start > 64 {
        return None;
    }
    let mut limbs = [0u64; 4];
    let mut position: usize = 0;
    let mut index = digits.len();
    while index > start {
        index -= 1;
        let digit = match nibble(digits[index]) {
            Some(digit) => digit,
            None => return None,
        };
        limbs[position / 16] |= (digit as u64) << (((position % 16) * 4) as u32);
        position += 1;
    }
    Some(U256(limbs))
}

fn small_of(value: &Value) -> Option<u64> {
    match word_of(value) {
        Some(word) => {
            if word.fits_u64() {
                Some(word.low_u64())
            } else {
                None
            }
        }
        None => None,
    }
}

fn address_of(value: &Value) -> Option<Address> {
    let bytes = match bytes_of(value) {
        Some(bytes) => bytes,
        None => return None,
    };
    if bytes.len() != 20 {
        return None;
    }
    let mut address = [0u8; 20];
    let mut index: usize = 0;
    while index < 20 {
        address[index] = bytes[index];
        index += 1;
    }
    Some(address)
}

fn hash_of(value: &Value) -> Option<B256> {
    let bytes = match bytes_of(value) {
        Some(bytes) => bytes,
        None => return None,
    };
    if bytes.len() != 32 {
        return None;
    }
    let mut hash = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        hash[index] = bytes[index];
        index += 1;
    }
    Some(hash)
}

fn optional_word(parent: &Value, key: &[u8]) -> Result<Option<U256>, &'static str> {
    match parent.get(key) {
        Some(value) => match word_of(&value) {
            Some(word) => Ok(Some(word)),
            None => Err("scalar out of range"),
        },
        None => Ok(None),
    }
}

fn required_word(parent: &Value, key: &[u8]) -> Result<U256, &'static str> {
    match optional_word(parent, key) {
        Ok(Some(word)) => Ok(word),
        Ok(None) => Err("missing scalar"),
        Err(error) => Err(error),
    }
}

fn required_small(parent: &Value, key: &[u8]) -> Result<u64, &'static str> {
    match parent.get(key) {
        Some(value) => match small_of(&value) {
            Some(small) => Ok(small),
            None => Err("scalar exceeds u64"),
        },
        None => Err("missing scalar"),
    }
}

fn decode_accounts(value: &Value) -> Result<Vec<AccountState>, &'static str> {
    if value.kind() != Kind::Object {
        return Err("accounts not an object");
    }
    let mut accounts: Vec<AccountState> = Vec::with_capacity(value.len());
    let mut cursor = value.iter_object();
    loop {
        let (key, body) = match cursor.next() {
            Some(pair) => pair,
            None => break,
        };
        let address = match address_of(&key) {
            Some(address) => address,
            None => return Err("bad account address"),
        };
        let balance = match required_word(&body, b"balance") {
            Ok(balance) => balance,
            Err(error) => return Err(error),
        };
        let nonce = match required_small(&body, b"nonce") {
            Ok(nonce) => nonce,
            Err(error) => return Err(error),
        };
        let code = match body.get(b"code") {
            Some(code) => match bytes_of(&code) {
                Some(code) => code,
                None => return Err("bad account code"),
            },
            None => Vec::new(),
        };
        let mut storage: Vec<(U256, U256)> = Vec::new();
        match body.get(b"storage") {
            Some(slots) => {
                let mut slot_cursor = slots.iter_object();
                loop {
                    let (slot_key, slot_value) = match slot_cursor.next() {
                        Some(pair) => pair,
                        None => break,
                    };
                    let slot = match word_of(&slot_key) {
                        Some(slot) => slot,
                        None => return Err("bad storage key"),
                    };
                    let word = match word_of(&slot_value) {
                        Some(word) => word,
                        None => return Err("bad storage value"),
                    };
                    storage.push((slot, word));
                }
            }
            None => {}
        }
        accounts.push(AccountState { address, balance, nonce, code, storage });
    }
    Ok(accounts)
}

fn decode_env(value: &Value) -> Result<FixtureEnv, &'static str> {
    let coinbase = match value.get(b"currentCoinbase") {
        Some(coinbase) => match address_of(&coinbase) {
            Some(coinbase) => coinbase,
            None => return Err("bad coinbase"),
        },
        None => return Err("missing coinbase"),
    };
    let gas_limit = match required_small(value, b"currentGasLimit") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let number = match required_small(value, b"currentNumber") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let timestamp = match required_small(value, b"currentTimestamp") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let basefee = match optional_word(value, b"currentBaseFee") {
        Ok(Some(found)) => found,
        Ok(None) => U256::ZERO,
        Err(error) => return Err(error),
    };
    let prevrandao = match optional_word(value, b"currentRandom") {
        Ok(Some(found)) => found.to_be_bytes(),
        Ok(None) => [0u8; 32],
        Err(error) => return Err(error),
    };
    let excess_blob_gas = match optional_word(value, b"currentExcessBlobGas") {
        Ok(Some(found)) => found,
        Ok(None) => U256::ZERO,
        Err(error) => return Err(error),
    };
    let slot_number = match value.get(b"slotNumber") {
        Some(_) => required_small(value, b"slotNumber")?,
        None => 0,
    };
    Ok(FixtureEnv { coinbase, gas_limit, number, timestamp, basefee, prevrandao, excess_blob_gas, slot_number })
}

fn decode_words(parent: &Value, key: &[u8]) -> Result<Vec<U256>, &'static str> {
    let list = match parent.get(key) {
        Some(list) => list,
        None => return Err("missing list"),
    };
    let mut out: Vec<U256> = Vec::with_capacity(list.len());
    let mut cursor = list.iter_array();
    loop {
        let item = match cursor.next() {
            Some(item) => item,
            None => break,
        };
        match word_of(&item) {
            Some(word) => out.push(word),
            None => return Err("scalar out of range"),
        }
    }
    Ok(out)
}

fn decode_access_list(value: &Value) -> Result<Vec<AccessEntry>, &'static str> {
    let mut entries: Vec<AccessEntry> = Vec::with_capacity(value.len());
    let mut cursor = value.iter_array();
    loop {
        let item = match cursor.next() {
            Some(item) => item,
            None => break,
        };
        let address = match item.get(b"address") {
            Some(address) => match address_of(&address) {
                Some(address) => address,
                None => return Err("bad access list address"),
            },
            None => return Err("missing access list address"),
        };
        let mut keys: Vec<U256> = Vec::new();
        match item.get(b"storageKeys") {
            Some(list) => {
                let mut key_cursor = list.iter_array();
                loop {
                    let key = match key_cursor.next() {
                        Some(key) => key,
                        None => break,
                    };
                    match word_of(&key) {
                        Some(word) => keys.push(word),
                        None => return Err("bad access list key"),
                    }
                }
            }
            None => {}
        }
        entries.push(AccessEntry { address, keys });
    }
    Ok(entries)
}

fn decode_authorizations(value: &Value) -> Result<Vec<AuthEntry>, &'static str> {
    let mut entries: Vec<AuthEntry> = Vec::with_capacity(value.len());
    let mut cursor = value.iter_array();
    loop {
        let item = match cursor.next() {
            Some(item) => item,
            None => break,
        };
        let chain_id = match required_word(&item, b"chainId") {
            Ok(found) => found,
            Err(error) => return Err(error),
        };
        let address = match item.get(b"address") {
            Some(address) => match address_of(&address) {
                Some(address) => address,
                None => return Err("bad authorization address"),
            },
            None => return Err("missing authorization address"),
        };
        let nonce = match required_word(&item, b"nonce") {
            Ok(found) => found,
            Err(error) => return Err(error),
        };
        let y_parity = match optional_word(&item, b"yParity") {
            Ok(Some(found)) => found,
            Ok(None) => match required_word(&item, b"v") {
                Ok(found) => found,
                Err(error) => return Err(error),
            },
            Err(error) => return Err(error),
        };
        let r = match required_word(&item, b"r") {
            Ok(found) => found,
            Err(error) => return Err(error),
        };
        let s = match required_word(&item, b"s") {
            Ok(found) => found,
            Err(error) => return Err(error),
        };
        entries.push(AuthEntry { chain_id, address, nonce, y_parity, r, s });
    }
    Ok(entries)
}

fn decode_transaction(value: &Value) -> Result<TxTemplate, &'static str> {
    let sender = match value.get(b"sender") {
        Some(sender) => match address_of(&sender) {
            Some(sender) => sender,
            None => return Err("bad sender"),
        },
        None => return Err("missing sender"),
    };
    let nonce = match required_word(value, b"nonce") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let to = match value.get(b"to") {
        Some(to) => {
            let digits = match hex_digits(&to) {
                Some(digits) => digits,
                None => return Err("bad recipient"),
            };
            if digits.len() == 0 {
                None
            } else {
                match address_of(&to) {
                    Some(address) => Some(address),
                    None => return Err("bad recipient"),
                }
            }
        }
        None => None,
    };
    let gas_price = match optional_word(value, b"gasPrice") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let max_fee_per_gas = match optional_word(value, b"maxFeePerGas") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let max_priority_fee_per_gas = match optional_word(value, b"maxPriorityFeePerGas") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let max_fee_per_blob_gas = match optional_word(value, b"maxFeePerBlobGas") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let gas_limits = match decode_words(value, b"gasLimit") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let values = match decode_words(value, b"value") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let mut data: Vec<Vec<u8>> = Vec::new();
    match value.get(b"data") {
        Some(list) => {
            let mut cursor = list.iter_array();
            loop {
                let item = match cursor.next() {
                    Some(item) => item,
                    None => break,
                };
                match bytes_of(&item) {
                    Some(bytes) => data.push(bytes),
                    None => return Err("bad calldata"),
                }
            }
        }
        None => return Err("missing calldata"),
    }
    let mut access_lists: Vec<Option<Vec<AccessEntry>>> = Vec::new();
    match value.get(b"accessLists") {
        Some(lists) => {
            let mut cursor = lists.iter_array();
            loop {
                let item = match cursor.next() {
                    Some(item) => item,
                    None => break,
                };
                if item.kind() == Kind::Array {
                    match decode_access_list(&item) {
                        Ok(entries) => access_lists.push(Some(entries)),
                        Err(error) => return Err(error),
                    }
                } else {
                    access_lists.push(None);
                }
            }
        }
        None => {}
    }
    let blob_hashes = match value.get(b"blobVersionedHashes") {
        Some(list) => {
            let mut hashes: Vec<B256> = Vec::with_capacity(list.len());
            let mut cursor = list.iter_array();
            loop {
                let item = match cursor.next() {
                    Some(item) => item,
                    None => break,
                };
                match hash_of(&item) {
                    Some(hash) => hashes.push(hash),
                    None => return Err("bad blob hash"),
                }
            }
            Some(hashes)
        }
        None => None,
    };
    let authorizations = match value.get(b"authorizationList") {
        Some(list) => match decode_authorizations(&list) {
            Ok(entries) => Some(entries),
            Err(error) => return Err(error),
        },
        None => None,
    };
    Ok(TxTemplate {
        sender,
        nonce,
        to,
        gas_price,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        max_fee_per_blob_gas,
        gas_limits,
        values,
        data,
        access_lists,
        blob_hashes,
        authorizations,
    })
}

fn index_of(indexes: &Value, key: &[u8]) -> Result<usize, &'static str> {
    match indexes.get(key) {
        Some(found) => match found.as_u64() {
            Some(position) => Ok(position as usize),
            None => Err("bad post index"),
        },
        None => Err("missing post index"),
    }
}

fn decode_post(fork: ForkName, value: &Value) -> Result<PostEntry, &'static str> {
    let hash = match value.get(b"hash") {
        Some(found) => match hash_of(&found) {
            Some(hash) => hash,
            None => return Err("bad post hash"),
        },
        None => return Err("missing post hash"),
    };
    let logs = match value.get(b"logs") {
        Some(found) => match hash_of(&found) {
            Some(hash) => hash,
            None => return Err("bad logs hash"),
        },
        None => return Err("missing logs hash"),
    };
    let indexes = match value.get(b"indexes") {
        Some(found) => found,
        None => return Err("missing post indexes"),
    };
    let data_index = match index_of(&indexes, b"data") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let gas_index = match index_of(&indexes, b"gas") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let value_index = match index_of(&indexes, b"value") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let expect_exception = match value.get(b"expectException") {
        Some(found) => match found.as_str_raw() {
            Some(raw) => {
                let mut text: Vec<u8> = Vec::with_capacity(raw.len());
                text.extend_from_slice(raw);
                Some(text)
            }
            None => return Err("bad expected exception"),
        },
        None => None,
    };
    let tx_bytes = match value.get(b"txbytes") {
        Some(found) => match bytes_of(&found) {
            Some(bytes) => Some(bytes),
            None => return Err("bad tx bytes"),
        },
        None => None,
    };
    let state = match value.get(b"state") {
        Some(found) => match decode_accounts(&found) {
            Ok(accounts) => accounts,
            Err(error) => return Err(error),
        },
        None => Vec::new(),
    };
    Ok(PostEntry { fork, hash, logs, data_index, gas_index, value_index, expect_exception, tx_bytes, state })
}

fn decode_schedule(value: &Value) -> Result<BlobSchedule, &'static str> {
    let target = match required_small(value, b"target") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let max = match required_small(value, b"max") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    let base_fee_update_fraction = match required_small(value, b"baseFeeUpdateFraction") {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    Ok(BlobSchedule { target, max, base_fee_update_fraction })
}

fn decode_test(value: &Value) -> Result<StateTest, &'static str> {
    let env = match value.get(b"env") {
        Some(found) => match decode_env(&found) {
            Ok(env) => env,
            Err(error) => return Err(error),
        },
        None => return Err("missing env"),
    };
    let pre = match value.get(b"pre") {
        Some(found) => match decode_accounts(&found) {
            Ok(accounts) => accounts,
            Err(error) => return Err(error),
        },
        None => return Err("missing pre"),
    };
    let transaction = match value.get(b"transaction") {
        Some(found) => match decode_transaction(&found) {
            Ok(transaction) => transaction,
            Err(error) => return Err(error),
        },
        None => return Err("missing transaction"),
    };
    let mut posts: Vec<PostEntry> = Vec::new();
    let mut skipped: Vec<(Vec<u8>, usize)> = Vec::new();
    match value.get(b"post") {
        Some(found) => {
            let mut cursor = found.iter_object();
            loop {
                let (label, entries) = match cursor.next() {
                    Some(pair) => pair,
                    None => break,
                };
                let fork = match label.as_str_raw() {
                    Some(raw) => ForkName::from_label(raw),
                    None => None,
                };
                match fork {
                    Some(fork) => {
                        let mut entry_cursor = entries.iter_array();
                        loop {
                            let entry = match entry_cursor.next() {
                                Some(entry) => entry,
                                None => break,
                            };
                            match decode_post(fork, &entry) {
                                Ok(post) => posts.push(post),
                                Err(error) => return Err(error),
                            }
                        }
                    }
                    None => skipped.push((label.as_str_raw().unwrap_or_default().to_vec(), entries.len())),
                }
            }
        }
        None => return Err("missing post"),
    }
    let mut chain_id: u64 = 1;
    let mut blob_schedules: [Option<BlobSchedule>; FORKS] = [None; FORKS];
    match value.get(b"config") {
        Some(config) => {
            match config.get(b"chainid") {
                Some(found) => match small_of(&found) {
                    Some(id) => {
                        chain_id = id;
                    }
                    None => return Err("bad chain id"),
                },
                None => {}
            }
            match config.get(b"blobSchedule") {
                Some(schedules) => {
                    let mut cursor = schedules.iter_object();
                    loop {
                        let (label, body) = match cursor.next() {
                            Some(pair) => pair,
                            None => break,
                        };
                        let fork = match label.as_str_raw() {
                            Some(raw) => ForkName::from_label(raw),
                            None => None,
                        };
                        match fork {
                            Some(fork) => match decode_schedule(&body) {
                                Ok(schedule) => {
                                    blob_schedules[fork.ordinal()] = Some(schedule);
                                }
                                Err(error) => return Err(error),
                            },
                            None => {}
                        }
                    }
                }
                None => {}
            }
        }
        None => {}
    }
    Ok(StateTest { env, pre, transaction, posts, skipped, chain_id, blob_schedules })
}

pub fn decode_fixture_file(input: &[u8]) -> Result<Vec<DecodedTest>, &'static str> {
    let document = match Document::parse(input) {
        Ok(document) => document,
        Err(_) => return Err("invalid json"),
    };
    let root = document.root();
    if root.kind() != Kind::Object {
        return Err("fixture root not an object");
    }
    let mut tests: Vec<DecodedTest> = Vec::with_capacity(root.len());
    let mut cursor = root.iter_object();
    loop {
        let (key, body) = match cursor.next() {
            Some(pair) => pair,
            None => break,
        };
        let mut name: Vec<u8> = Vec::new();
        if !key.unescape_into(&mut name) {
            return Err("bad test name");
        }
        tests.push(DecodedTest { name, test: decode_test(&body) });
    }
    Ok(tests)
}
