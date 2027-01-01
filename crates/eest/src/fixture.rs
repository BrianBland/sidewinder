use chainspec::{BlobParams, EthereumFork};
use evm::{Address, B256};
use json::{Document, Kind, Value};
use u256::U256;

const FORKS: [EthereumFork; 6] =
    [EthereumFork::Paris, EthereumFork::Shanghai, EthereumFork::Cancun, EthereumFork::Prague, EthereumFork::Osaka, EthereumFork::Amsterdam];

const BEFORE_THE_MERGE: [&[u8]; 9] =
    [b"Frontier", b"Homestead", b"TangerineWhistle", b"SpuriousDragon", b"Byzantium", b"ConstantinopleFix", b"Istanbul", b"Berlin", b"London"];

pub fn fork_named(label: &[u8]) -> Option<EthereumFork> {
    FORKS.into_iter().find(|fork| format!("{fork:?}").as_bytes() == label)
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
    pub excess_blob_gas: u64,
    pub slot_number: u64,
}

pub struct TxTemplate {
    pub sender: Address,
    pub nonce: U256,
    pub to: Option<Address>,
    pub gas_price: Option<U256>,
    pub gas_limits: Vec<U256>,
    pub values: Vec<U256>,
    pub data: Vec<Vec<u8>>,
    pub kind: Kinds,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kinds {
    Plain,
    Listed,
    Blobs,
    Authorizations,
}

pub struct PostEntry {
    pub fork: EthereumFork,
    pub hash: B256,
    pub logs: B256,
    pub data_index: usize,
    pub gas_index: usize,
    pub value_index: usize,
    pub expect_exception: Option<String>,
    pub tx_bytes: Option<Vec<u8>>,
    pub state: Vec<AccountState>,
}

pub struct StateTest {
    pub env: FixtureEnv,
    pub pre: Vec<AccountState>,
    pub transaction: TxTemplate,
    pub posts: Vec<PostEntry>,
    pub skipped: Vec<(Vec<u8>, usize)>,
    pub chain_id: u64,
    pub blob_schedules: Vec<(EthereumFork, BlobParams)>,
}

pub struct DecodedTest {
    pub name: Vec<u8>,
    pub test: Result<StateTest, String>,
}

type Read<T> = Result<T, String>;

fn text<'a>(value: &Value<'a>) -> Read<&'a [u8]> {
    value.as_str_raw().ok_or_else(|| "not a string".to_string())
}

fn bytes(value: &Value) -> Read<Vec<u8>> {
    hex::decode(text(value)?).map_err(|error| format!("{error:?}"))
}

fn array<const N: usize>(value: &Value) -> Read<[u8; N]> {
    hex::decode_into_array(text(value)?).map_err(|error| format!("{error:?}"))
}

fn word(value: &Value) -> Read<U256> {
    let digits = hex::strip_prefix(text(value)?);
    let digits = &digits[digits.iter().take_while(|digit| **digit == b'0').count()..];
    let mut padded = [b'0'; 64];
    padded.get_mut(64usize.wrapping_sub(digits.len())..).ok_or("more than 256 bits")?.copy_from_slice(digits);
    hex::decode_into_array(&padded).map(|bytes| U256::from_be_bytes(&bytes)).map_err(|error| format!("{error:?}"))
}

fn small(value: &Value) -> Read<u64> {
    let found = word(value)?;
    if found.fits_u64() { Ok(found.low_u64()) } else { Err("more than 64 bits".to_string()) }
}

fn index(value: &Value) -> Read<usize> {
    value.as_u64().map(|at| at as usize).ok_or_else(|| "not an index".to_string())
}

fn recipient(value: &Value) -> Read<Option<Address>> {
    if hex::strip_prefix(text(value)?).is_empty() { Ok(None) } else { array(value).map(Some) }
}

fn each<T>(read: impl Fn(&Value) -> Read<T>) -> impl Fn(&Value) -> Read<Vec<T>> {
    move |list| {
        if list.kind() != Kind::Array {
            return Err("not a list".to_string());
        }
        let mut cursor = list.iter_array();
        std::iter::from_fn(|| cursor.next()).map(|item| read(&item)).collect()
    }
}

fn pairs<T>(value: &Value, mut read: impl FnMut(&Value, &Value) -> Read<T>) -> Read<Vec<T>> {
    if value.kind() != Kind::Object {
        return Err("not an object".to_string());
    }
    let mut cursor = value.iter_object();
    std::iter::from_fn(|| cursor.next()).map(|(key, body)| read(&key, &body)).collect()
}

fn maybe<T>(parent: &Value, key: &str, read: impl Fn(&Value) -> Read<T>) -> Read<Option<T>> {
    parent.get(key.as_bytes()).map(|value| read(&value).map_err(|error| format!("{key}: {error}"))).transpose()
}

fn need<T>(parent: &Value, key: &str, read: impl Fn(&Value) -> Read<T>) -> Read<T> {
    maybe(parent, key, read)?.ok_or_else(|| format!("{key} is missing"))
}

fn later<T>(parent: &Value, key: &str, read: impl Fn(&Value) -> Read<T>, absent: T) -> Read<T> {
    Ok(maybe(parent, key, read)?.unwrap_or(absent))
}

fn accounts(value: &Value) -> Read<Vec<AccountState>> {
    pairs(value, |address, body| {
        Ok(AccountState {
            address: array(address)?,
            balance: need(body, "balance", word)?,
            nonce: need(body, "nonce", small)?,
            code: need(body, "code", bytes)?,
            storage: need(body, "storage", |slots| pairs(slots, |slot, held| Ok((word(slot)?, word(held)?))))?,
        })
    })
}

fn env(value: &Value) -> Read<FixtureEnv> {
    Ok(FixtureEnv {
        coinbase: need(value, "currentCoinbase", array)?,
        gas_limit: need(value, "currentGasLimit", small)?,
        number: need(value, "currentNumber", small)?,
        timestamp: need(value, "currentTimestamp", small)?,
        basefee: later(value, "currentBaseFee", word, U256::ZERO)?,
        prevrandao: later(value, "currentRandom", word, U256::ZERO)?.to_be_bytes(),
        excess_blob_gas: later(value, "currentExcessBlobGas", small, 0)?,
        slot_number: later(value, "slotNumber", small, 0)?,
    })
}

fn kind(value: &Value) -> Kinds {
    let listed = value.get(b"accessLists").is_some_and(|lists| {
        let mut cursor = lists.iter_array();
        std::iter::from_fn(|| cursor.next()).any(|list| list.kind() == Kind::Array)
    });
    if value.get(b"authorizationList").is_some() {
        Kinds::Authorizations
    } else if value.get(b"blobVersionedHashes").is_some() {
        Kinds::Blobs
    } else if listed {
        Kinds::Listed
    } else {
        Kinds::Plain
    }
}

fn transaction(value: &Value) -> Read<TxTemplate> {
    Ok(TxTemplate {
        sender: need(value, "sender", array)?,
        nonce: need(value, "nonce", word)?,
        to: need(value, "to", recipient)?,
        gas_price: maybe(value, "gasPrice", word)?,
        gas_limits: need(value, "gasLimit", each(word))?,
        values: need(value, "value", each(word))?,
        data: need(value, "data", each(bytes))?,
        kind: kind(value),
    })
}

fn post(fork: EthereumFork, value: &Value) -> Read<PostEntry> {
    let (data_index, gas_index, value_index) = need(value, "indexes", |at| Ok((need(at, "data", index)?, need(at, "gas", index)?, need(at, "value", index)?)))?;
    Ok(PostEntry {
        fork,
        hash: need(value, "hash", array)?,
        logs: need(value, "logs", array)?,
        data_index,
        gas_index,
        value_index,
        expect_exception: maybe(value, "expectException", |value| Ok(String::from_utf8_lossy(text(value)?).into_owned()))?,
        tx_bytes: maybe(value, "txbytes", bytes)?,
        state: later(value, "state", accounts, Vec::new())?,
    })
}

fn schedules(value: &Value) -> Read<Vec<(EthereumFork, BlobParams)>> {
    let found = pairs(value, |label, body| {
        let params = BlobParams { target: need(body, "target", small)?, max: need(body, "max", small)?, fraction: need(body, "baseFeeUpdateFraction", small)? };
        Ok(fork_named(text(label)?).map(|fork| (fork, params)))
    })?;
    Ok(found.into_iter().flatten().collect())
}

fn state_test(value: &Value) -> Read<StateTest> {
    let (mut posts, mut skipped) = (Vec::new(), Vec::new());
    pairs(&value.get(b"post").ok_or("post is missing")?, |label, entries| {
        let label = text(label)?;
        match fork_named(label) {
            Some(fork) => posts.extend(each(|entry| post(fork, entry))(entries)?),
            None if BEFORE_THE_MERGE.contains(&label) => skipped.push((label.to_vec(), entries.len())),
            None => return Err(format!("no fork is named {}", String::from_utf8_lossy(label))),
        }
        Ok(())
    })?;
    if posts.is_empty() && skipped.is_empty() {
        return Err("no cases".to_string());
    }
    let (chain_id, blob_schedules) = need(value, "config", |config| Ok((need(config, "chainid", small)?, later(config, "blobSchedule", schedules, Vec::new())?)))?;
    Ok(StateTest {
        env: need(value, "env", env)?,
        pre: need(value, "pre", accounts)?,
        transaction: need(value, "transaction", transaction)?,
        posts,
        skipped,
        chain_id,
        blob_schedules,
    })
}

pub fn decode_fixture_file(input: &[u8]) -> Result<Vec<DecodedTest>, String> {
    let document = Document::parse(input).map_err(|error| format!("{error:?}"))?;
    pairs(&document.root(), |key, body| {
        let mut name = Vec::new();
        if !key.unescape_into(&mut name) {
            return Err("bad test name".to_string());
        }
        Ok(DecodedTest { name, test: state_test(body) })
    })
}
