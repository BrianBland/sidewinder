use std::collections::BTreeMap;
use std::io::Write;

use evm::AccountInfo;
use evm::Address;
use evm::KECCAK_EMPTY;
use node::Backing;
use node::Overlay;
use u256::U256;

const COUNTER: Address = [0xc0; 20];
const COUNTER_CODE: &str = "5f546001015f554343603f16554360205fa100";
const USERS: usize = 24;
const SIGNERS: u8 = 4;

pub struct Made {
    pub number: u64,
    pub hash: [u8; 32],
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub receipts: Vec<u8>,
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn seeded(seed: u64, number: u64) -> Rng {
    let mut rng = Rng((seed ^ number.wrapping_mul(0x9e37_79b9_7f4a_7c15)) | 1);
    rng.next();
    rng.next();
    rng
}

fn user(index: usize) -> Address {
    let mut address = [0x11u8; 20];
    address[19] = index as u8;
    address
}

fn secret(index: u8) -> [u8; 32] {
    [index + 1; 32]
}

fn address_of(secret: &[u8; 32]) -> Address {
    let key = secp256k1::public_key(secret).unwrap();
    let mut address = [0u8; 20];
    address.copy_from_slice(&keccak::keccak256(&key)[12..]);
    address
}

pub fn values<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    args.windows(2).filter(|pair| pair[0] == name).map(|pair| pair[1].as_str()).collect()
}

pub fn value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    values(args, name).last().copied()
}

pub fn text(bytes: &[u8]) -> String {
    let mut out = Vec::new();
    hex::encode_into(bytes, &mut out);
    String::from_utf8(out).unwrap()
}

fn number(args: &[String], name: &str, fallback: u64) -> u64 {
    value(args, name).map_or(fallback, |text| text.parse().unwrap())
}

pub fn genesis(args: &[String]) {
    let timestamp = number(args, "--timestamp", 1_700_000_000);
    let mut alloc = vec![format!("\"{}\":{{\"code\":\"0x{}\",\"balance\":\"0x0\"}}", text(&COUNTER), COUNTER_CODE)];
    for index in 0..SIGNERS {
        alloc.push(format!("\"{}\":{{\"balance\":\"0xffffffffffffffffffff\"}}", text(&address_of(&secret(index)))));
    }
    let file = format!(
        "{{\"config\":{{\"chainId\":424242,\"homesteadBlock\":0,\"eip150Block\":0,\"eip155Block\":0,\"eip158Block\":0,\"byzantiumBlock\":0,\"constantinopleBlock\":0,\"petersburgBlock\":0,\"istanbulBlock\":0,\"muirGlacierBlock\":0,\"berlinBlock\":0,\"londonBlock\":0,\"arrowGlacierBlock\":0,\"grayGlacierBlock\":0,\"mergeNetsplitBlock\":0,\"terminalTotalDifficulty\":1,\"bedrockBlock\":0,\"shanghaiTime\":0,\"cancunTime\":0,\"pragueTime\":0,\"regolithTime\":0,\"canyonTime\":0,\"deltaTime\":0,\"ecotoneTime\":0,\"fjordTime\":0,\"graniteTime\":0,\"holoceneTime\":0,\"isthmusTime\":0,\"jovianTime\":0,\"optimism\":{{\"eip1559Elasticity\":6,\"eip1559Denominator\":50,\"eip1559DenominatorCanyon\":250}}}},\"nonce\":\"0x0\",\"timestamp\":\"0x{:x}\",\"extraData\":\"0x01000000fa000000060000000000000000\",\"gasLimit\":\"0x1c9c380\",\"difficulty\":\"0x0\",\"mixHash\":\"0x{}\",\"coinbase\":\"0x4200000000000000000000000000000000000011\",\"alloc\":{{{}}},\"number\":\"0x0\",\"gasUsed\":\"0x0\",\"parentHash\":\"0x{}\",\"baseFeePerGas\":\"0x3b9aca00\",\"excessBlobGas\":null,\"blobGasUsed\":null}}",
        timestamp,
        "11".repeat(32),
        alloc.join(","),
        "00".repeat(32)
    );
    assert!(genesis::decode(file.as_bytes()).is_ok());
    std::fs::write(value(args, "--out").unwrap(), file).unwrap();
}

struct Nothing;

impl Backing for Nothing {
    fn account(&mut self, _: &Address) -> Option<AccountInfo> {
        None
    }

    fn storage(&mut self, _: &Address, _: &U256) -> U256 {
        U256::ZERO
    }

    fn code(&mut self, hash: &[u8; 32]) -> Vec<u8> {
        if *hash == KECCAK_EMPTY { Vec::new() } else { hex::decode(COUNTER_CODE.as_bytes()).unwrap() }
    }

    fn block_hash(&mut self, _: u64) -> [u8; 32] {
        [0u8; 32]
    }
}

type Model = BTreeMap<Address, (AccountInfo, BTreeMap<[u8; 32], [u8; 32]>)>;

fn root_of(model: &Model) -> [u8; 32] {
    let accounts: Vec<genesis::Account> = model
        .iter()
        .map(|(address, (info, storage))| genesis::Account {
            address: *address,
            nonce: info.nonce,
            balance: info.balance,
            code: if info.code_hash == KECCAK_EMPTY { Vec::new() } else { hex::decode(COUNTER_CODE.as_bytes()).unwrap() },
            storage: storage.iter().map(|(slot, value)| (*slot, *value)).collect(),
        })
        .collect();
    genesis::state_root(accounts.as_slice())
}

fn follow(model: &mut Model, diff: &evm::StateDiff) {
    for address in diff.destroyed.iter() {
        model.remove(address);
    }
    for account in diff.accounts.iter() {
        let entry = model.entry(account.address).or_insert((account.info, BTreeMap::new()));
        entry.0 = account.info;
        if account.storage_wiped {
            entry.1.clear();
        }
        for (slot, word) in account.storage.iter() {
            if word.is_zero() {
                entry.1.remove(&slot.to_be_bytes());
            } else {
                entry.1.insert(slot.to_be_bytes(), word.to_be_bytes());
            }
        }
    }
}

fn attributes_deposit(chain: &chainspec::ChainConfig, number: u64, timestamp: u64) -> Vec<u8> {
    let header = derive::L1Header { number: 1_000 + number / 6, hash: keccak::keccak256(&(number / 6).to_be_bytes()), parent_hash: [0; 32], timestamp, base_fee: 1_000, excess_blob_gas: Some(0), mix_hash: [0; 32], parent_beacon_block_root: Some([0; 32]) };
    let mut system = derive::SystemConfig::genesis(chain);
    system.scalar[0] = 1;
    system.scalar[31] = 0;
    let calldata = derive::encode_l1_info_calldata(chain, &derive::ETHEREUM_MAINNET_BLOB_SCHEDULE, &system, number % 6, &header, timestamp - 1, timestamp);
    derive::l1_info_deposit_tx(chain, calldata.as_slice(), &header.hash, number % 6, timestamp)
}

fn transfer(chain_id: u64, from: u8, nonce: u64, to: &Address, value: u64, gas: u64) -> Vec<u8> {
    let fields = |out: &mut Vec<u8>| {
        rlp::encode_u64(out, chain_id);
        rlp::encode_u64(out, nonce);
        rlp::encode_u64(out, 1_000);
        rlp::encode_u64(out, 5_000_000_000);
        rlp::encode_u64(out, gas);
        rlp::encode_bytes(out, to);
        rlp::encode_u64(out, value);
        rlp::encode_bytes(out, &[]);
        let list = rlp::begin_list(out);
        rlp::end_list(out, list);
    };
    let mut unsigned = vec![2u8];
    let list = rlp::begin_list(&mut unsigned);
    fields(&mut unsigned);
    rlp::end_list(&mut unsigned, list);
    let (signature, parity) = secp256k1::sign_recoverable(&secret(from), &keccak::keccak256(&unsigned)).unwrap();
    let mut raw = vec![2u8];
    let list = rlp::begin_list(&mut raw);
    fields(&mut raw);
    rlp::encode_u64(&mut raw, parity as u64);
    rlp::encode_be_trimmed(&mut raw, &signature[0..32]);
    rlp::encode_be_trimmed(&mut raw, &signature[32..64]);
    rlp::end_list(&mut raw, list);
    raw
}

fn transactions(chain: &chainspec::ChainConfig, rng: &mut Rng, number: u64, timestamp: u64, nonces: &mut [u64]) -> Vec<Vec<u8>> {
    let mut list = vec![attributes_deposit(chain, number, timestamp)];
    let mut index = 0u64;
    let count = 1 + rng.next() % 4;
    while index < count {
        let mut seed = [0u8; 16];
        seed[0..8].copy_from_slice(&number.to_be_bytes());
        seed[8..16].copy_from_slice(&rng.next().to_be_bytes());
        let counted = rng.next() % 2 == 0;
        let mut worth = [0u8; 32];
        worth[31] = if counted { 0 } else { 7 };
        let deposit = derive::DepositTx {
            source_hash: keccak::keccak256(&seed),
            from: user(rng.next() as usize % USERS),
            to: Some(if counted { COUNTER } else { user(rng.next() as usize % USERS) }),
            mint: (rng.next() % 1_000_000) as u128 + 7,
            value: worth,
            gas_limit: 200_000,
            is_system_transaction: false,
            input: &[],
        };
        list.push(derive::encode_deposit_tx(&deposit));
        index += 1;
    }
    let count = rng.next() % 4;
    index = 0;
    while index < count {
        let from = (rng.next() % SIGNERS as u64) as u8;
        let to = if rng.next() % 2 == 0 { COUNTER } else { user(rng.next() as usize % USERS) };
        list.push(transfer(chain.chain_id, from, nonces[from as usize], &to, if to == COUNTER { 0 } else { rng.next() % 1000 }, 200_000));
        nonces[from as usize] += 1;
        index += 1;
    }
    list
}

fn block_body(transactions: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    let outer = rlp::begin_list(&mut body);
    let list = rlp::begin_list(&mut body);
    for raw in transactions.iter() {
        rlp::encode_bytes(&mut body, raw);
    }
    rlp::end_list(&mut body, list);
    for _ in 0..2 {
        let empty = rlp::begin_list(&mut body);
        rlp::end_list(&mut body, empty);
    }
    rlp::end_list(&mut body, outer);
    body
}

fn receipts_of(receipts: &[executor::ExecutedReceipt]) -> Vec<u8> {
    let mut out = Vec::new();
    let outer = rlp::begin_list(&mut out);
    for receipt in receipts.iter() {
        let list = rlp::begin_list(&mut out);
        rlp::encode_u64(&mut out, receipt.type_byte as u64);
        rlp::encode_u64(&mut out, receipt.success as u64);
        rlp::encode_u64(&mut out, receipt.cumulative_gas_used);
        let logs = rlp::begin_list(&mut out);
        for log in receipt.logs.iter() {
            let topics: Vec<[u8; 32]> = log.topics().iter().map(|topic| *topic).collect();
            let entry = rlp::begin_list(&mut out);
            rlp::encode_bytes(&mut out, &log.address);
            let inner = rlp::begin_list(&mut out);
            for topic in topics.iter() {
                rlp::encode_bytes(&mut out, topic);
            }
            rlp::end_list(&mut out, inner);
            rlp::encode_bytes(&mut out, log.data.as_slice());
            rlp::end_list(&mut out, entry);
        }
        rlp::end_list(&mut out, logs);
        if let (Some(nonce), Some(version)) = (receipt.deposit_nonce, receipt.deposit_receipt_version) {
            rlp::encode_u64(&mut out, nonce);
            rlp::encode_u64(&mut out, version);
        }
        rlp::end_list(&mut out, list);
    }
    rlp::end_list(&mut out, outer);
    out
}

pub fn make(args: &[String]) {
    let file = std::fs::read(value(args, "--genesis").unwrap()).unwrap();
    let mut parsed = genesis::decode(file.as_slice()).unwrap();
    parsed.config.block_time = 1;
    let blocks = number(args, "--blocks", 2000);
    let seed = number(args, "--seed", 1);
    let fork_at = number(args, "--fork-at", u64::MAX);
    let step = number(args, "--step", 1);
    let spoil = value(args, "--spoil").map(|text| text.split_once('@').unwrap()).map(|(kind, at)| (kind, at.parse::<u64>().unwrap()));
    let chain = &parsed.config;
    let mut model: Model = BTreeMap::new();
    let mut state = Overlay::new(Nothing);
    let mut start = evm::StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() };
    for account in parsed.accounts.iter() {
        let code_hash = if account.code.is_empty() { KECCAK_EMPTY } else { keccak::keccak256(account.code.as_slice()) };
        let info = AccountInfo { balance: account.balance, nonce: account.nonce, code_hash };
        start.accounts.push(evm::AccountDiff { address: account.address, info, storage: Vec::new(), storage_wiped: false });
    }
    follow(&mut model, &start);
    state.apply(&start);
    let raw = parsed.encoded_header();
    let mut parent = keccak::keccak256(raw.as_slice());
    let mut above = node::parse_header(raw.as_slice()).unwrap();
    state.set_block_hash(0, &parent);
    let mut nonces = [0u64; SIGNERS as usize];
    let mut out = std::io::BufWriter::new(std::fs::File::create(value(args, "--out").unwrap()).unwrap());
    let mut at = 1u64;
    while at <= blocks {
        let timestamp = parsed.timestamp + at * step;
        let mut rng = seeded(if at >= fork_at { seed ^ 0xbad_f00d } else { seed }, at);
        let list = transactions(chain, &mut rng, at, timestamp, &mut nonces);
        let refs: Vec<&[u8]> = list.iter().map(|raw| raw.as_slice()).collect();
        let parent_header = builder::ParentHeader { hash: parent, number: above.number, timestamp: above.timestamp, gas_limit: above.gas_limit, gas_used: above.gas_used, base_fee: Some(above.base_fee.low_u64()), blob_gas_used: above.blob_gas_used, extra_data: above.extra_data.as_slice() };
        let wanted = builder::PayloadAttributes { timestamp, prev_randao: keccak::keccak256(&at.to_be_bytes()), fee_recipient: chain.sequencer_fee_vault, gas_limit: above.gas_limit, eip1559_denominator: 250, eip1559_elasticity: 6, min_base_fee: 0, parent_beacon_block_root: Some(keccak::keccak256(&(at / 6).to_be_bytes())), sequencer_transactions: refs.as_slice(), no_tx_pool: true };
        let settings = builder::BuildSettings { order: builder::PlanOrder::Insertion, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None, max_da_tx_size: None, max_da_block_size: None };
        let natives = native::BaseNatives::for_chain(chain, timestamp);
        let result = builder::build(chain, state, &natives, &builder::OpenGate, &mut builder::NoRoots, &builder::NoClock, &parent_header, &wanted, &mut builder::Pool::new(), &settings);
        let mut built = match result.outcome {
            builder::Outcome::Sealed(built) => built,
            builder::Outcome::Failed(error) => panic!("block {} {:?}", at, error),
            builder::Outcome::Vetoed { .. } => panic!("vetoed"),
        };
        state = result.db.unwrap();
        if spoil == Some(("credit", at)) {
            let credit = built.state.accounts.iter_mut().find(|account| account.address[0..19] == [0x11; 19]).unwrap();
            credit.info.balance.0[0] ^= 1;
        }
        state.apply(&built.state);
        follow(&mut model, &built.state);
        let mut sealed = built.header;
        sealed.state_root = root_of(&model);
        sealed.withdrawals_root = trie::EMPTY_ROOT;
        if let Some((kind, from)) = spoil {
            if at >= from {
                match kind {
                    "credit" => {}
                    "root" => sealed.state_root = keccak::keccak256(&sealed.state_root),
                    "withdrawals" => sealed.withdrawals_root = keccak::keccak256(&sealed.withdrawals_root),
                    "gas" => sealed.gas_used += 1,
                    "limit" => sealed.gas_limit = 21_000,
                    "time" => sealed.timestamp = 1,
                    "bloom" => sealed.logs_bloom[0] ^= 1,
                    other => panic!("unknown spoil {}", other),
                }
            }
        }
        let mut header = Vec::new();
        sealed.header().encode(&mut header);
        let hash = keccak::keccak256(header.as_slice());
        state.set_block_hash(at, &hash);
        above = node::parse_header(header.as_slice()).unwrap();
        (above.gas_limit, above.gas_used, above.timestamp) = (parsed.gas_limit, built.header.gas_used, timestamp);
        let made = Made { number: at, hash, header, body: block_body(refs.as_slice()), receipts: receipts_of(built.receipts.as_slice()) };
        out.write_all(&made.number.to_le_bytes()).unwrap();
        out.write_all(&made.hash).unwrap();
        for part in [&made.header, &made.body, &made.receipts] {
            out.write_all(&(part.len() as u32).to_le_bytes()).unwrap();
            out.write_all(part).unwrap();
        }
        parent = hash;
        at += 1;
    }
    out.flush().unwrap();
    println!("{} 0x{}", blocks, text(&parent));
}

pub fn load(path: &str) -> Vec<Made> {
    let bytes = std::fs::read(path).unwrap();
    let mut made = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let number = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let hash: [u8; 32] = bytes[at + 8..at + 40].try_into().unwrap();
        at += 40;
        let mut parts: Vec<Vec<u8>> = Vec::new();
        while parts.len() < 3 {
            let length = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            parts.push(bytes[at + 4..at + 4 + length].to_vec());
            at += 4 + length;
        }
        let receipts = parts.pop().unwrap();
        let body = parts.pop().unwrap();
        let header = parts.pop().unwrap();
        made.push(Made { number, hash, header, body, receipts });
    }
    made
}
