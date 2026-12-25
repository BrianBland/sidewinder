use chainspec::BlobParams;
use chainspec::EthereumConfig;
use chainspec::EthereumFork;
use json::Document;
use json::Kind;
use json::Value;
use u256::U256;

use crate::decode::accounts_of;
use crate::decode::address_or_zero;
use crate::decode::bytes_of;
use crate::decode::hash_or_zero;
use crate::decode::optional_u64;
use crate::decode::present;
use crate::decode::u64_or;
use crate::decode::word_of;
use crate::decode::word_or_zero;
use crate::ommers_hash;
use crate::state_root;
use crate::Account;
use crate::Error;
use crate::DEFAULT_GAS_LIMIT;
use crate::INITIAL_BASE_FEE;

pub struct EthereumGenesis {
    pub config: EthereumConfig,
    pub accounts: Vec<Account>,
    pub header: Vec<u8>,
}

const BLOCK_FORKS: [&str; 14] = [
    "homesteadBlock",
    "daoForkBlock",
    "eip150Block",
    "eip155Block",
    "eip158Block",
    "byzantiumBlock",
    "constantinopleBlock",
    "petersburgBlock",
    "istanbulBlock",
    "muirGlacierBlock",
    "berlinBlock",
    "londonBlock",
    "arrowGlacierBlock",
    "grayGlacierBlock",
];

const BLOB_FORKS: [(&str, &str); 9] = [
    ("cancun", "cancunTime"),
    ("prague", "pragueTime"),
    ("osaka", "osakaTime"),
    ("bpo1", "bpo1Time"),
    ("bpo2", "bpo2Time"),
    ("bpo3", "bpo3Time"),
    ("bpo4", "bpo4Time"),
    ("bpo5", "bpo5Time"),
    ("amsterdam", "amsterdamTime"),
];

fn block_forks(config: &Value) -> Result<Vec<u64>, Error> {
    let mut forks: Vec<u64> = Vec::new();
    for name in BLOCK_FORKS.iter() {
        forks.extend(optional_u64(config, name)?);
    }
    forks.extend(optional_u64(config, "mergeNetsplitBlock")?);
    forks.retain(|block| *block != 0);
    forks.sort();
    forks.dedup();
    Ok(forks)
}

fn required(object: &Value, key: &'static str) -> Result<u64, Error> {
    match optional_u64(object, key)? {
        Some(number) => Ok(number),
        None => Err(Error::MissingField(key)),
    }
}

fn blobs(config: &Value) -> Result<Vec<(u64, BlobParams)>, Error> {
    let mut out: Vec<(u64, BlobParams)> = Vec::new();
    let schedule = match present(config, b"blobSchedule") {
        Some(schedule) => schedule,
        None => return Ok(out),
    };
    for (name, time) in BLOB_FORKS.iter() {
        if let (Some(from), Some(entry)) = (optional_u64(config, time)?, present(&schedule, name.as_bytes())) {
            let params = BlobParams {
                target: required(&entry, "target")?,
                max: required(&entry, "max")?,
                fraction: required(&entry, "baseFeeUpdateFraction")?,
            };
            if params.max == 0 || params.target > params.max || params.fraction == 0 {
                return Err(Error::BadField("blobSchedule"));
            }
            out.push((from, params));
        }
    }
    out.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(out)
}

pub fn decode_ethereum(input: &[u8]) -> Result<EthereumGenesis, Error> {
    let document = match Document::parse_with_max_depth(input, 16) {
        Ok(document) => document,
        Err(_) => return Err(Error::Json),
    };
    let root = document.root();
    if root.kind() != Kind::Object {
        return Err(Error::Json);
    }
    let fields = match present(&root, b"config") {
        Some(fields) => fields,
        None => return Err(Error::MissingConfig),
    };
    let time = u64_or(&root, "timestamp", 0)?;
    let mut config = EthereumConfig {
        chain_id: required(&fields, "chainId")?,
        genesis_hash: [0u8; 32],
        genesis_time: time,
        deposit_contract: address_or_zero(&fields, "depositContractAddress")?,
        block_forks: block_forks(&fields)?,
        shanghai: optional_u64(&fields, "shanghaiTime")?,
        cancun: optional_u64(&fields, "cancunTime")?,
        prague: optional_u64(&fields, "pragueTime")?,
        osaka: optional_u64(&fields, "osakaTime")?,
        amsterdam: optional_u64(&fields, "amsterdamTime")?,
        blobs: blobs(&fields)?,
    };
    let accounts = accounts_of(&root)?;
    let extra_data = match present(&root, b"extraData") {
        Some(value) => bytes_of(&value).ok_or(Error::BadField("extraData"))?,
        None => Vec::new(),
    };
    let base_fee = match present(&root, b"baseFeePerGas") {
        Some(value) => Some(U256::from_be_bytes(&word_of(&value).ok_or(Error::BadField("baseFeePerGas"))?)),
        None if optional_u64(&fields, "londonBlock")? == Some(0) => Some(U256::from_u64(INITIAL_BASE_FEE)),
        None => None,
    };
    let gas_limit = u64_or(&root, "gasLimit", 0)?;
    let fork = config.fork_at(time);
    let cancun = fork >= EthereumFork::Cancun;
    let amsterdam = fork == EthereumFork::Amsterdam;
    let header = types::Header {
        parent_hash: hash_or_zero(&root, "parentHash")?,
        ommers_hash: ommers_hash(),
        beneficiary: address_or_zero(&root, "coinbase")?,
        state_root: state_root(accounts.as_slice()),
        transactions_root: trie::EMPTY_ROOT,
        receipts_root: trie::EMPTY_ROOT,
        logs_bloom: [0u8; 256],
        difficulty: U256::from_be_bytes(&word_or_zero(&root, "difficulty")?),
        number: u64_or(&root, "number", 0)?,
        gas_limit: if gas_limit == 0 { DEFAULT_GAS_LIMIT } else { gas_limit },
        gas_used: 0,
        timestamp: time,
        extra_data: extra_data.as_slice(),
        mix_hash: hash_or_zero(&root, "mixHash")?,
        nonce: u64_or(&root, "nonce", 0)?.to_be_bytes(),
        base_fee,
        withdrawals_root: if fork >= EthereumFork::Shanghai { Some(trie::EMPTY_ROOT) } else { None },
        blob_gas_used: if cancun { Some(u64_or(&root, "blobGasUsed", 0)?) } else { None },
        excess_blob_gas: if cancun { Some(u64_or(&root, "excessBlobGas", 0)?) } else { None },
        parent_beacon_block_root: if cancun { Some([0u8; 32]) } else { None },
        requests_hash: if fork >= EthereumFork::Prague { Some(sha256::sha256(&[])) } else { None },
        block_access_list_hash: if amsterdam { Some(ommers_hash()) } else { None },
        slot_number: if amsterdam { Some(u64_or(&root, "slotNumber", 0)?) } else { None },
    };
    let mut encoded: Vec<u8> = Vec::new();
    header.encode(&mut encoded);
    config.genesis_hash = keccak::keccak256(encoded.as_slice());
    Ok(EthereumGenesis { config, accounts, header: encoded })
}
