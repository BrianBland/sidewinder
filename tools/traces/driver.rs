mod states;

use std::path::PathBuf;

use evm::{AccountInfo, Address, BlockEnv, NoNatives, Spec, B256};
use executor::BlockContext;
use json::{Document, Kind, Value};
use keyed::HashMap;
use sched::StateReader;
use tracer::{Bench, Location, Steady, Tracer, Trouble, Unit};
use u256::U256;

const MOST_BYTES: usize = 256 << 20;
const BLOB_FRACTION: u64 = 3_338_477;
const PRAGUE_BLOB_FRACTION: u64 = 5_007_716;

const DIRECTORIES: [(&str, &[u8]); 5] = [
    ("call_tracer", b"callTracer"),
    ("call_tracer_flat", b"flatCallTracer"),
    ("call_tracer_withLog", b"callTracer"),
    ("prestate_tracer", b"prestateTracer"),
    ("prestate_tracer_with_diff_mode", b"prestateTracer"),
];

#[derive(Default)]
struct World {
    accounts: HashMap<Address, AccountInfo>,
    slots: HashMap<(Address, [u64; 4]), U256>,
    codes: HashMap<B256, Vec<u8>>,
}

impl StateReader for World {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        Some(self.accounts.get(address).copied())
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        Some(self.slots.get(&(*address, slot.0)).copied().unwrap_or(U256::ZERO))
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        Some(self.codes.get(code_hash).cloned().unwrap_or_default())
    }

    fn block_hash(&self, _number: u64) -> Option<B256> {
        Some([0; 32])
    }
}

fn number(value: Option<Value>) -> U256 {
    let Some(value) = value.filter(|value| !value.is_null()) else { return U256::ZERO };
    let raw = value.as_str_raw().or(value.as_number_raw()).expect("a number");
    if hex::has_prefix(raw) {
        return word(&raw[2..]);
    }
    let ten = U256::from_u64(10);
    raw.iter().fold(U256::ZERO, |sum, digit| sum.mul(ten).add(U256::from_u64((digit - b'0') as u64)))
}

fn small(value: Option<Value>) -> u64 {
    number(value).low_u64()
}

fn word(digits: &[u8]) -> U256 {
    let mut padded = vec![b'0'; 64 - digits.len()];
    padded.extend_from_slice(digits);
    U256::from_be_bytes(&hex::decode_into_array::<32>(&padded).expect("a word"))
}

fn bytes(value: Option<Value>) -> Vec<u8> {
    let raw = value.and_then(|value| value.as_str_raw()).unwrap_or(b"");
    hex::decode(raw.strip_prefix(b"0x").unwrap_or(raw)).expect("bytes")
}

fn address(raw: &[u8]) -> Address {
    hex::decode_into_array::<20>(raw.strip_prefix(b"0x").unwrap_or(raw)).expect("an address")
}

fn world(alloc: Value) -> World {
    let mut world = World::default();
    let mut entries = alloc.iter_object();
    while let Some((key, account)) = entries.next() {
        let address = address(key.as_str_raw().expect("an address"));
        let code = bytes(account.get(b"code"));
        let code_hash = keccak::keccak256(&code);
        world.accounts.insert(address, AccountInfo { balance: number(account.get(b"balance")), nonce: small(account.get(b"nonce")), code_hash });
        world.codes.insert(code_hash, code);
        let Some(storage) = account.get(b"storage").filter(|storage| storage.kind() == Kind::Object) else { continue };
        let mut slots = storage.iter_object();
        while let Some((slot, value)) = slots.next() {
            let slot = slot.as_str_raw().expect("a slot");
            world.slots.insert((address, word(slot.strip_prefix(b"0x").unwrap_or(slot)).0), number(Some(value)));
        }
    }
    world
}

fn spec_at(config: Value, number: u64, time: u64) -> (Spec, u64, bool) {
    let since = |name: &[u8], now: u64| config.get(name).is_some_and(|from| !from.is_null() && small(Some(from)) <= now);
    let merged = config.get(b"terminalTotalDifficulty").is_some_and(|held| !held.is_null());
    if merged && since(b"pragueTime", time) {
        return (Spec::prague(), PRAGUE_BLOB_FRACTION, true);
    }
    if merged && since(b"cancunTime", time) {
        return (Spec::cancun(), BLOB_FRACTION, true);
    }
    if merged && since(b"shanghaiTime", time) {
        return (Spec::shanghai(), BLOB_FRACTION, true);
    }
    (Spec::merge(), BLOB_FRACTION, since(b"londonBlock", number))
}

fn same(left: Value, right: Value, gas: bool) -> bool {
    if left.kind() != right.kind() {
        return false;
    }
    match left.kind() {
        Kind::Object => {
            let mut entries = left.iter_object();
            let mut alike = left.len() == right.len();
            while let Some((key, value)) = entries.next() {
                let name = key.as_str_raw().unwrap_or(b"");
                alike &= match right.get(name) {
                    _ if !gas && (name == b"gas" || name == b"gasUsed") => true,
                    Some(other) => same(value, other, gas),
                    None => false,
                };
            }
            alike
        }
        Kind::Array => left.len() == right.len() && (0..left.len()).all(|at| left.index(at).zip(right.index(at)).is_some_and(|(left, right)| same(left, right, gas))),
        Kind::String => {
            let (mut one, mut two) = (Vec::new(), Vec::new());
            left.unescape_into(&mut one) && right.unescape_into(&mut two) && one == two
        }
        _ => left.raw() == right.raw(),
    }
}

fn run(case: Value, name: &[u8]) -> (bool, Result<Vec<u8>, String>) {
    let part = |key: &[u8]| case.get(key).expect("a part of the case");
    let (genesis, around) = (part(b"genesis"), part(b"context"));
    let config = genesis.get(b"config").expect("a config");
    let (height, time) = (small(around.get(b"number")), small(around.get(b"timestamp")));
    let (spec, fraction, exact) = spec_at(config, height, time);
    let blobs = genesis.get(b"excessBlobGas").map_or(U256::ONE, |excess| ethereum_blob_fee(small(Some(excess)), fraction));
    let block = BlockEnv {
        number: height,
        coinbase: address(around.get(b"miner").and_then(|miner| miner.as_str_raw()).expect("a miner")),
        timestamp: time,
        gas_limit: small(around.get(b"gasLimit")),
        basefee: number(around.get(b"baseFeePerGas")),
        prevrandao: number(around.get(b"difficulty")).to_be_bytes(),
        blob_basefee: blobs,
        slot_number: 0,
    };
    let context = BlockContext::ethereum(small(config.get(b"chainId")), spec, block);
    let world = world(genesis.get(b"alloc").expect("accounts"));
    let raw = bytes(case.get(b"input"));
    let tx = match types::decode(&raw) {
        Ok(tx) => tx,
        Err(error) => return (exact, Err(format!("{error:?}"))),
    };
    let Some(sender) = executor::recover_sender(&tx) else { return (exact, Err("no sender".to_string())) };
    let unit = Unit { tx, sender, hash: keccak::keccak256(&raw) };
    let options = case.get(b"tracerConfig").map_or("null".to_string(), |held| String::from_utf8_lossy(held.raw()).to_string());
    let options = format!("{{\"tracer\":\"{}\",\"tracerConfig\":{}}}", String::from_utf8_lossy(name), options);
    let document = Document::parse(options.as_bytes()).expect("options");
    let tracer = match Tracer::parse(Some(&document.root())) {
        Ok(tracer) => tracer,
        Err(text) => return (exact, Err(String::from_utf8_lossy(&text).to_string())),
    };
    let mut bench = Bench::new(&context, &NoNatives, &Steady, MOST_BYTES);
    let nowhere = Location { block: None, transaction: None };
    match bench.trace(&world, &unit, &tracer, 0, &nowhere) {
        Ok((_, text)) => (exact, Ok(text)),
        Err(Trouble::Refused(error)) => (exact, Err(format!("refused: {error:?}"))),
        Err(trouble) => (exact, Err(format!("{trouble:?}"))),
    }
}

fn ethereum_blob_fee(excess: u64, fraction: u64) -> U256 {
    let (excess, fraction) = (U256::from_u64(excess), U256::from_u64(fraction));
    let (mut sum, mut term, mut step) = (U256::ZERO, fraction, 1u64);
    while !term.is_zero() {
        sum = sum.add(term);
        term = term.mul(excess).div(fraction.mul(U256::from_u64(step)));
        step += 1;
    }
    sum.div(fraction)
}

fn main() {
    let mut top = PathBuf::new();
    let mut show = false;
    let mut args = std::env::args().skip(1);
    if let Some("--states") = std::env::args().nth(1).as_deref() {
        let words: Vec<String> = args.collect();
        let posts: Vec<usize> = words[2].split(',').filter_map(|word| word.parse().ok()).collect();
        return states::run(&words[1], &words[3..], &posts);
    }
    while let Some(arg) = args.next() {
        if arg == "--show" {
            show = true;
        } else {
            top = PathBuf::from(arg);
        }
    }
    let (mut alike, mut wrong, mut old, mut old_alike) = (0, 0, 0, 0);
    for (directory, name) in DIRECTORIES {
        let mut files: Vec<PathBuf> = std::fs::read_dir(top.join(directory)).into_iter().flatten().flatten().map(|entry| entry.path()).filter(|path| path.extension().is_some_and(|end| end == "json")).collect();
        files.sort();
        for path in files {
            let text = std::fs::read(&path).expect("a case");
            let document = Document::parse(&text).expect("JSON");
            let case = document.root();
            let want = case.get(b"result").expect("a result");
            let (exact, answer) = run(case, name);
            let matches = answer.as_ref().is_ok_and(|text| Document::parse(text).is_ok_and(|held| same(held.root(), want, exact)));
            let place = format!("{directory}/{}", path.file_name().map(|name| name.to_string_lossy().to_string()).unwrap_or_default());
            if exact {
                alike += matches as usize;
                wrong += !matches as usize;
            } else {
                old += 1;
                old_alike += matches as usize;
            }
            if !matches {
                println!("{}\t{place}\t{}", if exact { "DIFFERENT" } else { "older" }, answer.as_ref().err().cloned().unwrap_or_default());
                if show {
                    println!("ours\t{}\nwant\t{}", String::from_utf8_lossy(answer.as_deref().unwrap_or(b"")), String::from_utf8_lossy(want.raw()));
                }
            }
        }
    }
    println!("same\t{alike}\ndifferent\t{wrong}\nolder forks, the same without gas\t{old_alike} of {old}");
    std::process::exit(if wrong > 0 || alike == 0 { 1 } else { 0 });
}
