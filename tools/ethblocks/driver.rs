mod lies;
mod speed;
mod world;

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use bal::Bal;
use chainspec::{BlobParams, EthereumConfig};
use ethereum::{build_list, check_body, check_header, draft_header, execute_block, read_list, Assembly, BlockError, EthBlock, EthOutput, Intent, Passed, Rules, StateDb, BLOCK_SLACK, LARGEST_BLOCK};
use evm::NoNatives;
use executor::{Senders, Speculation};
use json::{Document, Value};
use sched::SharedNatives;
use types::Header;

use lies::{Accounts, Dice, Entry};
use world::{address, number, unhex, word, World};

const TRANSITION: u64 = 15_000;

#[derive(Default)]
struct Tally {
    counts: BTreeMap<String, u64>,
    faults: Vec<String>,
}

impl Tally {
    fn count(&mut self, what: String) {
        *self.counts.entry(what).or_default() += 1;
    }

    fn merge(&mut self, other: Tally) {
        for (what, count) in other.counts {
            *self.counts.entry(what).or_default() += count;
        }
        self.faults.extend(other.faults);
    }
}

struct Args {
    files: Vec<String>,
    only: String,
    way: String,
    every: usize,
    from: usize,
    threads: usize,
    workers: usize,
    lies: usize,
    show: usize,
}

fn text(value: &Value) -> String {
    String::from_utf8_lossy(value.as_str_raw().unwrap_or(b"")).to_string()
}

fn config_of(test: &Value) -> Option<EthereumConfig> {
    let network = text(&test.get(b"network")?);
    let (first, second) = match network.split_once("AtTime15k") {
        Some((names, _)) => names.split_once("To")?,
        None => (network.as_str(), ""),
    };
    let schedule = test.get(b"config")?.get(b"blobSchedule")?;
    let mut config = EthereumConfig::mainnet();
    config.chain_id = number(&test.get(b"config")?.get(b"chainid")?);
    (config.shanghai, config.cancun, config.prague, config.osaka, config.amsterdam) = (Some(0), Some(0), Some(0), None, None);
    config.blobs = Vec::new();
    for (name, from) in [(first, 0), (second, TRANSITION)] {
        if name.is_empty() {
            continue;
        }
        if name != "Prague" {
            config.osaka = config.osaka.or(Some(from));
        }
        if name.starts_with("Amsterdam") || (name.starts_with("BPO") && first.starts_with("Amsterdam")) {
            config.amsterdam = config.amsterdam.or(Some(from));
        }
        let entry = schedule.get(name.as_bytes()).or_else(|| schedule.get(format!("Amsterdam{name}").as_bytes()))?;
        let params = BlobParams { target: number(&entry.get(b"target")?), max: number(&entry.get(b"max")?), fraction: number(&entry.get(b"baseFeeUpdateFraction")?) };
        config.blobs.push((from, params));
    }
    Some(config)
}

fn list_of(value: &Value) -> Vec<u8> {
    fn all<'a, T>(value: &Value<'a>, name: &[u8], read: impl Fn(&Value<'a>) -> T) -> Vec<T> {
        let mut cursor = value.get(name).unwrap().iter_array();
        std::iter::from_fn(|| cursor.next()).map(|item| read(&item)).collect()
    }
    fn index(change: &Value) -> u64 {
        number(&change.get(b"blockAccessIndex").unwrap())
    }
    let mut accounts: Accounts = Vec::new();
    let mut cursor = value.iter_array();
    while let Some(entry) = cursor.next() {
        accounts.push(Entry {
            address: address(&entry.get(b"address").unwrap()),
            changes: all(&entry, b"storageChanges", |slot| {
                (word(&slot.get(b"slot").unwrap()), all(slot, b"slotChanges", |change| (index(change), word(&change.get(b"postValue").unwrap()))))
            }),
            reads: all(&entry, b"storageReads", word),
            balances: all(&entry, b"balanceChanges", |change| (index(change), word(&change.get(b"postBalance").unwrap()))),
            nonces: all(&entry, b"nonceChanges", |change| (index(change), number(&change.get(b"postNonce").unwrap()))),
            codes: all(&entry, b"codeChanges", |change| (index(change), unhex(&change.get(b"newCode").unwrap()))),
        });
    }
    lies::encode(&accounts)
}

struct Ground<'g> {
    rules: Rules,
    world: &'g World,
    block: &'g EthBlock<'g>,
    workers: usize,
}

type Outcome = Result<(EthOutput, World), String>;

impl Ground<'_> {
    fn settle(&self, output: EthOutput, list: Option<&Bal>) -> Outcome {
        let mut after = self.world.clone();
        match (&output.state, list) {
            (Some(diff), _) => after.apply(diff),
            (None, Some(list)) => after.follow(list),
            (None, None) => return Err("neither a state nor a list".to_string()),
        }
        if after.root() != self.block.header.state_root {
            return Err("StateRoot".to_string());
        }
        Ok((output, after))
    }

    fn listed(&self, raw: &[u8], hashed: bool) -> Outcome {
        let list = if hashed { read_list(self.block, raw) } else { Bal::parse(raw, self.block.transactions.len(), u64::MAX / 2).map_err(BlockError::List) };
        let list = list.map_err(|error| format!("{error:?}"))?;
        let output = self.run(Some(&list)).map_err(|error| format!("{error:?}"))?;
        self.settle(output, Some(&list))
    }

    fn run(&self, list: Option<&Bal>) -> Result<EthOutput, BlockError> {
        execute_block(&self.rules, self.world, &NoNatives, &SharedNatives { natives: &NoNatives }, self.block, list, Senders::Unknown, self.workers)
    }

    fn scheduled(&self) -> Outcome {
        let output = self.run(None).map_err(|error| format!("{error:?}"))?;
        self.settle(output, None)
    }

    fn serial(&self) -> (Outcome, Option<Vec<u8>>) {
        let mut output = match build_list(&self.rules, self.world, &NoNatives, self.block, Senders::Unknown) {
            Ok(output) => output,
            Err(error) => return (Err(format!("{error:?}")), None),
        };
        let raw = output.list.take().unwrap();
        let hashed = self.rules.has_list();
        if hashed {
            output.list = Some(raw.clone());
        }
        let outcome = output.agrees_with(&self.block.header).map_err(|error| format!("{error:?}")).and_then(|()| {
            let list = Bal::parse(&raw, self.block.transactions.len(), if hashed { self.block.header.gas_limit } else { u64::MAX / 2 }).map_err(|error| format!("{error:?}"))?;
            self.settle(output, Some(&list))
        });
        (outcome, Some(raw))
    }
}

fn assembled(ground: &Ground, config: &EthereumConfig, parent: &Header, list: Option<&Vec<u8>>, ahead: bool) -> String {
    let header = &ground.block.header;
    let intent = Intent {
        timestamp: header.timestamp,
        prev_randao: header.mix_hash,
        fee_recipient: header.beneficiary,
        withdrawals: ground.block.withdrawals.clone(),
        parent_beacon_block_root: header.parent_beacon_block_root.unwrap_or([0; 32]),
        slot_number: header.slot_number,
        gas_target: header.gas_limit,
        extra_data: header.extra_data.to_vec(),
    };
    let (rules, draft) = match draft_header(config, parent, &header.parent_hash, &intent) {
        Ok(drafted) => drafted,
        Err(error) => return format!("{error:?}"),
    };
    let mut assembly = Assembly::open(rules, draft, &intent, StateDb::new(ground.world), &NoNatives);
    let raws = ground.block.transactions.as_slice();
    let first: Vec<Option<Speculation>> = raws.iter().map(|raw| ahead.then(|| assembly.speculate(raw, None))).collect();
    for (at, (raw, first)) in raws.iter().zip(first).enumerate() {
        let mut done = Err(Passed::Stale);
        if let Some(speculation) = first {
            done = assembly.commit(raw, None, &speculation);
        }
        if done.is_err() {
            let speculation = assembly.speculate(raw, None);
            done = assembly.commit(raw, None, &speculation);
        }
        if done == Err(Passed::TooLarge) && ground.block.size > LARGEST_BLOCK - BLOCK_SLACK - 64 * intent.withdrawals.len() {
            return "valid".to_string();
        }
        if let Err(passed) = done {
            return format!("transaction {at}: {passed:?}");
        }
    }
    let (built, db) = match assembly.close(|at| raws[at]) {
        Ok(closed) => closed,
        Err(error) => return format!("{error:?}"),
    };
    let mut sealed = built.header;
    let mut after = ground.world.clone();
    after.apply(&built.state);
    sealed.state_root = after.root();
    if db.missing != 0 || built.list.as_ref() != list {
        return "the list differs".to_string();
    }
    if header_bytes(&sealed) != header_bytes(header) {
        return format!("the header differs: {} gas instead of {}", sealed.gas_used, header.gas_used);
    }
    "valid".to_string()
}

fn brief(outcome: &Outcome) -> String {
    match outcome {
        Ok(_) => "valid".to_string(),
        Err(error) => error.clone(),
    }
}

fn header_bytes(header: &Header) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    header.encode(&mut out);
    out
}

fn tell_lies(tally: &mut Tally, label: &str, ground: &Ground, raw: &[u8], former: Option<&Vec<u8>>, rounds: usize) {
    let honest = lies::decode(raw);
    assert_eq!(lies::encode(&honest), raw);
    let mut dice = Dice(u64::from_be_bytes(Bal::hash(raw)[..8].try_into().unwrap()) | 1);
    let last = ground.block.last_index() as u64;
    let mut told: Vec<(&str, Vec<u8>)> = Vec::new();
    for _ in 0..rounds {
        for (kind, name) in lies::KINDS.iter().enumerate() {
            if let Some(accounts) = lies::lie(kind, &honest, last, &mut dice) {
                told.push((name, lies::encode(&accounts)));
            }
        }
    }
    told.extend(former.map(|former| ("the list of another block", former.clone())));
    let written = header_bytes(&ground.block.header);
    for (name, lie) in told {
        if lie == raw {
            continue;
        }
        let mut header = types::decode_header(&written).unwrap();
        header.block_access_list_hash = ground.rules.has_list().then(|| Bal::hash(&lie));
        let block = EthBlock { header, transactions: ground.block.transactions.clone(), withdrawals: ground.block.withdrawals.clone(), ommers: 0, size: ground.block.size };
        let ground = Ground { rules: ground.rules, world: ground.world, block: &block, workers: ground.workers };
        match ground.listed(&lie, ground.rules.has_list()) {
            Ok(_) => tally.faults.push(format!("{label}: accepted a lie: {name}")),
            Err(error) => {
                let by = error.split(['(', ' ']).next().unwrap_or("").to_string();
                tally.count(format!("lie\t{name}\t{by}"));
            }
        }
    }
}

fn run_test(args: &Args, tally: &mut Tally, label: &str, test: &Value) {
    let network = text(&test.get(b"network").unwrap());
    let Some(config) = config_of(test) else {
        tally.count(format!("skipped\t{network}"));
        return;
    };
    let mut world = World::read(&test.get(b"pre").unwrap());
    let genesis_raw = unhex(&test.get(b"genesisRLP").unwrap());
    let genesis = EthBlock::decode(&genesis_raw).expect("a genesis block");
    assert_eq!(world.root(), genesis.header.state_root, "root of the state before");
    let mut parent_hash = genesis.header.hash();
    world.hashes.insert(genesis.header.number, parent_hash);
    let mut parent_raw = header_bytes(&genesis.header);
    let mut former: Option<Vec<u8>> = None;
    tally.count(format!("test\t{network}"));
    let mut blocks = test.get(b"blocks").unwrap().iter_array();
    let mut at: usize = 0;
    while let Some(entry) = blocks.next() {
        at += 1;
        let label = format!("{label} block {at}");
        let expected = entry.get(b"expectException").map(|kind| text(&kind));
        let raw = unhex(&entry.get(b"rlp").unwrap());
        let parent: Header = types::decode_header(&parent_raw).unwrap();
        let listed = entry.get(b"blockAccessList").or_else(|| entry.get(b"rlp_decoded")?.get(b"blockAccessList")).map(|list| list_of(&list));
        let decoded = EthBlock::decode(&raw);
        let checked = decoded.as_ref().map_err(|error| *error).and_then(|block| {
            let rules = check_header(&config, &parent, &parent_hash, &block.header)?;
            check_body(&rules, block)?;
            Ok((rules, block))
        });
        let mut verdicts: Vec<(&str, String)> = Vec::new();
        let mut next: Option<World> = None;
        match checked {
            Err(error) => verdicts.push(("header and body", format!("{error:?}"))),
            Ok((rules, block)) => {
                let mut again: Vec<u8> = Vec::new();
                block.encode(&mut again);
                let written = header_bytes(&block.header);
                let twin = EthBlock::assemble(types::decode_header(&written).unwrap(), block.transactions.clone(), block.withdrawals.clone());
                if again != raw || twin.size != raw.len() {
                    tally.faults.push(format!("{label}: the block is written differently from how it was read"));
                }
                let ground = Ground { rules, world: &world, block, workers: args.workers };
                let (serial, built) = ground.serial();
                verdicts.push(("serial", brief(&serial)));
                if rules.has_list() {
                    if let Some(list) = &listed {
                        let outcome = ground.listed(list, true);
                        if let (true, Some(built)) = (expected.is_none(), built.as_ref().filter(|built| *built != list)) {
                            verdicts.push(("built", lies::difference(&lies::decode(built), &lies::decode(list))));
                        }
                        verdicts.push(("listed", brief(&outcome)));
                        if args.lies > 0 && outcome.is_ok() {
                            tell_lies(tally, &label, &ground, list, former.as_ref(), args.lies);
                        }
                        former = Some(list.clone());
                    }
                } else {
                    verdicts.push(("scheduled", brief(&ground.scheduled())));
                    if let Some(built) = &built {
                        let outcome = ground.listed(built, false);
                        verdicts.push(("listed", brief(&outcome)));
                        if args.lies > 0 && outcome.is_ok() {
                            tell_lies(tally, &label, &ground, built, former.as_ref(), args.lies);
                        }
                        former = Some(built.clone());
                    }
                }
                if expected.is_none() {
                    let list = if rules.has_list() { built.as_ref() } else { None };
                    verdicts.push(("assembled", assembled(&ground, &config, &parent, list, false)));
                    verdicts.push(("assembled ahead", assembled(&ground, &config, &parent, list, true)));
                }
                if let Ok((_, after)) = serial {
                    next = Some(after);
                }
            }
        }
        let wanted = expected.is_none();
        for (way, verdict) in &verdicts {
            if (verdict == "valid") != wanted || verdict.contains("Unavailable") || verdict.contains("UnsupportedFork") {
                tally.faults.push(format!("{label}: {way} says {verdict}, wanted {}", expected.as_deref().unwrap_or("valid")));
            }
            let kind = expected.as_deref().unwrap_or("valid").split('|').next().unwrap_or("").rsplit('.').next().unwrap_or("").to_string();
            tally.count(format!("block\t{network}\t{way}\t{kind}"));
            if !wanted {
                tally.count(format!("reason\t{kind}\t{}", verdict.split(['{', '(']).next().unwrap_or("").trim()));
            }
        }
        if !wanted {
            continue;
        }
        let (Some(after), Ok(block)) = (next, &decoded) else {
            return;
        };
        world = after;
        parent_hash = block.header.hash();
        parent_raw = header_bytes(&block.header);
        world.hashes.insert(block.header.number, parent_hash);
    }
    if unhex(&test.get(b"lastblockhash").unwrap()) != parent_hash {
        tally.faults.push(format!("{label}: the last block has another hash"));
    }
}

fn run_file(args: &Args, tally: &mut Tally, file: &str) {
    let bytes = std::fs::read(file).expect("a fixture file");
    let document = Document::parse_with_max_depth(&bytes, 64).unwrap_or_else(|_| panic!("{file}: not JSON"));
    let mut tests = document.root().iter_object();
    while let Some((name, test)) = tests.next() {
        let label = format!("{} {}", file.rsplit("blockchain_tests/").next().unwrap_or(file), text(&name));
        if !label.contains(&args.only) {
            continue;
        }
        let mut one = Tally::default();
        let done = catch_unwind(AssertUnwindSafe(|| run_test(args, &mut one, &label, &test)));
        if let Err(payload) = done {
            let message = payload.downcast_ref::<String>().cloned().or_else(|| payload.downcast_ref::<&str>().map(|text| text.to_string())).unwrap_or_default();
            one.faults.push(format!("{label}: panic: {message}"));
        }
        tally.merge(one);
    }
}

fn networks(dir: &str) {
    for (name, config) in [("mainnet", EthereumConfig::mainnet()), ("sepolia", EthereumConfig::sepolia()), ("hoodi", EthereumConfig::hoodi())] {
        let file = std::fs::read(format!("{dir}/net-{name}/metadata/genesis.json")).expect("genesis.json");
        let genesis = genesis::decode_ethereum(&file).expect("a genesis file");
        println!("network\t{name}\t{}\t{}", genesis.accounts.len(), if genesis.config == config { "same" } else { "DIFFERENT" });
    }
}

fn main() {
    let mut args = Args { files: Vec::new(), only: String::new(), way: String::new(), every: 1, from: 0, threads: 16, workers: 4, lies: 0, show: 30 };
    let mut words = std::env::args().skip(1);
    while let Some(word) = words.next() {
        let mut value = || words.next().expect("a value");
        match word.as_str() {
            "--files" => args.files = std::fs::read_to_string(value()).expect("a list of files").lines().map(str::to_string).collect(),
            "--only" => args.only = value(),
            "--way" => args.way = value(),
            "--every" => args.every = value().parse().unwrap(),
            "--from" => args.from = value().parse().unwrap(),
            "--threads" => args.threads = value().parse().unwrap(),
            "--workers" => args.workers = value().parse().unwrap(),
            "--lies" => args.lies = value().parse().unwrap(),
            "--show" => args.show = value().parse().unwrap(),
            "--speed" => return speed::run(value().parse().unwrap(), &args.only, &args.way, args.threads),
            "--networks" => return networks(&value()),
            other => panic!("unknown word {other}"),
        }
    }
    std::panic::set_hook(Box::new(|_| {}));
    let files: Vec<&String> = args.files.iter().skip(args.from).step_by(args.every).collect();
    let next = AtomicUsize::new(0);
    let whole = Mutex::new(Tally::default());
    std::thread::scope(|scope| {
        for _ in 0..args.threads {
            std::thread::Builder::new()
                .stack_size(64 << 20)
                .spawn_scoped(scope, || {
                    let mut tally = Tally::default();
                    while let Some(file) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                        run_file(&args, &mut tally, file);
                    }
                    whole.lock().unwrap().merge(tally);
                })
                .unwrap();
        }
    });
    let mut tally = whole.into_inner().unwrap();
    for (what, count) in &tally.counts {
        println!("{count}\t{what}");
    }
    tally.faults.sort();
    for fault in tally.faults.iter().take(args.show) {
        println!("FAULT\t{fault}");
    }
    println!("faults\t{}", tally.faults.len());
}
