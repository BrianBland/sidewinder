use std::cell::Cell;
use std::cell::RefCell;
use keyed::HashMap;
use std::io::Write;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use builder::BuildSettings;
use builder::BuildStats;
use builder::Clock;
use builder::NoRoots;
use builder::Outcome;
use builder::PlanOrder;
use builder::Pool;
use builder::RejectReason;
use builder::SealRoots;
use builder::REJECT_REASON_COUNT;
use evm::Address;
use evm::B256;
use poolsim::ActualBlock;
use poolsim::ArrivalModel;
use poolsim::CodeStore;
use poolsim::KnownRoots;
use poolsim::Prestate;
use poolsim::ProbeLanes;
use poolsim::SimProbe;
use poolsim::WindowDb;
use poolsim::WindowState;
use sched::Crew;
use sched::Fetch;
use sched::Lens;
use sched::Parked;
use sched::Sight;
use sched::StateReader;
use u256::U256;

struct WallClock {
    origin: Instant,
}

impl Clock for WallClock {
    fn nanos(&self) -> u64 {
        self.origin.elapsed().as_nanos() as u64
    }
}

struct Held {
    state: Arc<WindowState>,
}

impl sched::Source for Held {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<evm::AccountInfo>>> {
        Fetch::Ready(self.state.account(address))
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        Fetch::Ready(self.state.storage(address, slot))
    }

    fn code(&mut self, code_hash: &B256) -> Fetch<Option<Vec<u8>>> {
        Fetch::Ready(self.state.code(code_hash))
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.state.block_hash(number)
    }

    fn progress(&mut self, _wait: bool) -> bool {
        true
    }

    fn lend(&mut self) -> Option<Arc<dyn Lens>> {
        Some(Arc::new(Pane { state: Arc::clone(&self.state) }))
    }
}

struct Pane {
    state: Arc<WindowState>,
}

fn seen<T>(found: Option<T>) -> Sight<T> {
    match found {
        Some(value) => Sight::Held(value),
        None => Sight::Away,
    }
}

impl Lens for Pane {
    fn account(&self, _stripe: usize, address: &Address) -> Sight<Option<evm::AccountInfo>> {
        seen(self.state.account(address))
    }

    fn storage(&self, _stripe: usize, address: &Address, slot: &U256) -> Sight<U256> {
        seen(self.state.storage(address, slot))
    }
}

struct Staff<'a> {
    crew: &'a Crew<Parked, ProbeLanes>,
    source: RefCell<Held>,
    workers: usize,
    budget_percent: u64,
}

impl<D: evm::Database, N: evm::NativeSet> builder::Speculator<D, N> for Staff<'_> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        gas_remaining.saturating_mul(self.budget_percent) / 100
    }

    fn speculate(
        &self,
        executor: &mut executor::BlockExecutor<'_, D, N>,
        transactions: &[&[u8]],
        senders: &[Address],
        stats: &mut builder::SpeculationStats,
    ) -> Vec<Option<executor::Speculation>> {
        let mut codes: Vec<(B256, Vec<u8>)> = Vec::new();
        let overlay = executor.overlay(&mut codes);
        let bodies: Arc<Vec<Vec<u8>>> = Arc::new(transactions.iter().map(|body| body.to_vec()).collect());
        let mut server = sched::Server { parked: self.crew.base(), source: &self.source };
        let (speculations, report) = self.crew.speculate(
            executor.context(),
            ProbeLanes,
            overlay.as_slice(),
            codes.as_slice(),
            &bodies,
            Some(senders),
            Vec::new(),
            0,
            self.workers,
            &mut server,
            None,
        );
        stats.workers = report.workers;
        stats.executions = report.executions;
        stats.aborts = report.aborts;
        stats.suspensions = report.suspensions;
        stats.tainted = report.tainted;
        speculations
    }
}

struct Record {
    number: u64,
    hash: B256,
    parent_hash: B256,
    timestamp: u64,
    timestamp_ms: u64,
    gas_limit: u64,
    gas_used: u64,
    base_fee: u64,
    blob_gas_used: Option<u64>,
    extra_data: Vec<u8>,
    miner: Address,
    mix_hash: B256,
    beacon_root: Option<B256>,
    state_root: B256,
    withdrawals_root: B256,
    receipts_root: B256,
    transactions_root: B256,
    transactions: Vec<Vec<u8>>,
    senders: Vec<Address>,
    actual_gas: Vec<u64>,
    actual_price: Vec<u128>,
    actual_l1_fee: Vec<u128>,
    prestate: Prestate,
}

struct Codes {
    directory: String,
    store: CodeStore,
    named: HashMap<String, B256>,
}

fn unhex(text: &str) -> Vec<u8> {
    let trimmed = text.strip_prefix("0x").unwrap_or(text);
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index + 1 < bytes.len() {
        let high = (bytes[index] as char).to_digit(16).unwrap() as u8;
        let low = (bytes[index + 1] as char).to_digit(16).unwrap() as u8;
        out.push((high << 4) | low);
        index += 2;
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn address(text: &str) -> Address {
    let mut out = [0u8; 20];
    out.copy_from_slice(&unhex(text));
    out
}

fn hash(text: &str) -> B256 {
    let mut out = [0u8; 32];
    out.copy_from_slice(&unhex(text));
    out
}

fn word(text: &str) -> U256 {
    let trimmed = text.strip_prefix("0x").unwrap_or(text);
    hash_word(&format!("{:0>64}", trimmed))
}

fn hash_word(padded: &str) -> U256 {
    U256::from_be_bytes(&hash(padded))
}

fn optional_u64(text: &str) -> Option<u64> {
    if text == "-" {
        None
    } else {
        Some(text.parse().unwrap())
    }
}

fn optional_hash(text: &str) -> Option<B256> {
    if text == "-" {
        None
    } else {
        Some(hash(text))
    }
}

impl Codes {
    fn resolve(&mut self, name: &str) -> B256 {
        if name == "-" {
            return evm::KECCAK_EMPTY;
        }
        match self.named.get(name) {
            Some(found) => return *found,
            None => {}
        }
        let text = std::fs::read_to_string(format!("{}/{}", self.directory, name)).unwrap();
        let code_hash = self.store.add(&unhex(text.trim()));
        self.named.insert(name.to_string(), code_hash);
        code_hash
    }
}

fn load_record(cache: &str, number: u64, codes: &mut Codes) -> Option<Record> {
    let text = match std::fs::read_to_string(format!("{}/{}.txt", cache, number)) {
        Ok(text) => text,
        Err(_) => return None,
    };
    let mut record: Option<Record> = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        match fields[0] {
            "block" => {
                record = Some(Record {
                    number: fields[1].parse().unwrap(),
                    hash: hash(fields[2]),
                    parent_hash: hash(fields[3]),
                    timestamp: fields[4].parse().unwrap(),
                    timestamp_ms: fields[5].parse().unwrap(),
                    gas_limit: fields[6].parse().unwrap(),
                    gas_used: fields[7].parse().unwrap(),
                    base_fee: fields[8].parse().unwrap(),
                    blob_gas_used: optional_u64(fields[9]),
                    extra_data: unhex(fields[10]),
                    miner: address(fields[11]),
                    mix_hash: hash(fields[12]),
                    beacon_root: optional_hash(fields[13]),
                    state_root: hash(fields[14]),
                    withdrawals_root: hash(fields[15]),
                    receipts_root: hash(fields[16]),
                    transactions_root: hash(fields[17]),
                    transactions: Vec::new(),
                    senders: Vec::new(),
                    actual_gas: Vec::new(),
                    actual_price: Vec::new(),
                    actual_l1_fee: Vec::new(),
                    prestate: Prestate::new(number),
                });
            }
            "tx" => {
                let record = record.as_mut().unwrap();
                let raw = unhex(fields[1]);
                let expected_sender = address(fields[5]);
                let decoded = types::decode(&raw).unwrap();
                let sender = executor::recover_sender(&decoded).unwrap();
                if sender != expected_sender {
                    panic!("sender mismatch in block {} tx {}", number, record.transactions.len());
                }
                record.senders.push(sender);
                record.transactions.push(raw);
                record.actual_gas.push(fields[2].parse().unwrap());
                record.actual_price.push(fields[3].parse().unwrap());
                record.actual_l1_fee.push(fields[4].parse().unwrap());
            }
            "absent" => record.as_mut().unwrap().prestate.accounts.push((address(fields[1]), None)),
            "account" => {
                let code_hash = codes.resolve(fields[4]);
                let state = poolsim::AccountState {
                    balance: word(fields[2]),
                    nonce: fields[3].parse().unwrap(),
                    code_hash,
                };
                record.as_mut().unwrap().prestate.accounts.push((address(fields[1]), Some(state)));
            }
            "storage" => {
                record.as_mut().unwrap().prestate.storage.push((address(fields[1]), word(fields[2]), word(fields[3])))
            }
            "blockhash" => {
                record.as_mut().unwrap().prestate.block_hashes.push((fields[1].parse().unwrap(), hash(fields[2])))
            }
            other => panic!("unknown record {}", other),
        }
    }
    record
}

fn actual_of<'a>(record: &'a Record, transactions: &'a [&'a [u8]]) -> ActualBlock<'a> {
    ActualBlock {
        number: record.number,
        hash: record.hash,
        parent_hash: record.parent_hash,
        timestamp: record.timestamp,
        timestamp_ms: record.timestamp_ms,
        gas_limit: record.gas_limit,
        gas_used: record.gas_used,
        base_fee: record.base_fee,
        blob_gas_used: record.blob_gas_used,
        extra_data: record.extra_data.as_slice(),
        miner: record.miner,
        mix_hash: record.mix_hash,
        parent_beacon_block_root: record.beacon_root,
        state_root: record.state_root,
        withdrawals_root: record.withdrawals_root,
        receipts_root: record.receipts_root,
        transactions_root: record.transactions_root,
        transactions,
        senders: record.senders.as_slice(),
    }
}

fn decimal(value: U256) -> String {
    if !value.fits_u128() {
        panic!("fee total above u128");
    }
    value.low_u128().to_string()
}

fn keep_fastest(best: &mut Option<BuildStats>, stats: BuildStats) {
    match best {
        Some(current) => {
            if stats.stages.pre < current.stages.pre {
                current.stages.pre = stats.stages.pre;
            }
            if stats.stages.plan < current.stages.plan {
                current.stages.plan = stats.stages.plan;
            }
            if stats.stages.exec < current.stages.exec {
                current.stages.exec = stats.stages.exec;
            }
            if stats.stages.seal < current.stages.seal {
                current.stages.seal = stats.stages.seal;
            }
            if stats.stages.seal_finish < current.stages.seal_finish {
                current.stages.seal_finish = stats.stages.seal_finish;
            }
            if stats.stages.seal_transactions_root < current.stages.seal_transactions_root {
                current.stages.seal_transactions_root = stats.stages.seal_transactions_root;
            }
            if stats.stages.speculate < current.stages.speculate {
                current.stages.speculate = stats.stages.speculate;
            }
        }
        None => *best = Some(stats),
    }
}

fn write_stats(out: &mut String, prefix: &str, stats: &BuildStats) {
    out.push_str(&format!(
        " {p}pool_gas={} {p}included={} {p}considered={} {p}executed={} {p}unreached={} {p}hidden={} {p}prio={} {p}base={} \
         {p}l1={} {p}operator={} {p}ns_pre={} {p}ns_plan={} {p}ns_exec={} {p}ns_seal={} {p}ns_seal_finish={} {p}ns_seal_txroot={}",
        stats.pool_gas_used,
        stats.included,
        stats.considered,
        stats.executed,
        stats.unreached,
        stats.not_visible,
        decimal(stats.fees.priority),
        decimal(stats.fees.base),
        decimal(stats.fees.l1),
        decimal(stats.fees.operator),
        stats.stages.pre,
        stats.stages.plan,
        stats.stages.exec,
        stats.stages.seal,
        stats.stages.seal_finish,
        stats.stages.seal_transactions_root,
        p = prefix,
    ));
    out.push_str(&format!(
        " {p}ns_speculate={} {p}spec_planned={} {p}spec_executions={} {p}spec_aborts={} {p}spec_tainted={} \
         {p}spec_committed={} {p}spec_stale={}",
        stats.stages.speculate,
        stats.speculation.planned,
        stats.speculation.executions,
        stats.speculation.aborts,
        stats.speculation.tainted,
        stats.speculation.committed,
        stats.speculation.stale,
        p = prefix,
    ));
    let mut ordinal = 0;
    while ordinal < REJECT_REASON_COUNT {
        if stats.rejected[ordinal] != 0 {
            let reason = RejectReason::from_ordinal(ordinal).unwrap();
            out.push_str(&format!(" {}rej_{}={}", prefix, reason.name(), stats.rejected[ordinal]));
        }
        ordinal += 1;
    }
}

struct Options {
    cache: String,
    first: u64,
    last: u64,
    lookahead: u64,
    model: ArrivalModel,
    order: PlanOrder,
    repeat: u32,
    gas_limit_cap: Option<u64>,
    workers: usize,
    budget_percent: u64,
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let options = Options {
        cache: arguments[1].clone(),
        first: arguments[3].parse().unwrap(),
        last: arguments[4].parse().unwrap(),
        lookahead: arguments[5].parse().unwrap(),
        model: ArrivalModel {
            seed: arguments[8].parse().unwrap(),
            slot_ms: 200,
            jitter_ms: arguments[6].parse().unwrap(),
            seal_offset_ms: arguments[7].parse().unwrap(),
            all_visible: arguments[9] == "all",
        },
        order: if arguments[10] == "fifo" { PlanOrder::Insertion } else { PlanOrder::TipDescending },
        repeat: arguments[11].parse().unwrap(),
        gas_limit_cap: if arguments[12] == "-" { None } else { Some(arguments[12].parse().unwrap()) },
        workers: if arguments.len() > 13 { arguments[13].parse().unwrap() } else { 0 },
        budget_percent: if arguments.len() > 14 { arguments[14].parse().unwrap() } else { 200 },
    };
    let crew: Crew<Parked, ProbeLanes> = Crew::new(Arc::new(Parked::new()));
    let mut codes = Codes { directory: arguments[2].clone(), store: CodeStore::new(), named: HashMap::default() };
    let config = chainspec::chain_config_by_id(8453).unwrap();
    let clock = WallClock { origin: Instant::now() };
    let misses: Rc<Cell<u32>> = Rc::new(Cell::new(0));
    let probe = SimProbe::new(Rc::clone(&misses));
    let mut records: HashMap<u64, Record> = HashMap::default();
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let mut number = options.first;
    while number <= options.last {
        let mut wanted = number - 1;
        while wanted <= number + options.lookahead {
            if !records.contains_key(&wanted) {
                match load_record(&options.cache, wanted, &mut codes) {
                    Some(record) => {
                        records.insert(wanted, record);
                    }
                    None => {}
                }
            }
            wanted += 1;
        }
        records.remove(&(number.wrapping_sub(2)));
        if !records.contains_key(&number) || !records.contains_key(&(number - 1)) {
            writeln!(out, "block {} status=missing", number).unwrap();
            number += 1;
            continue;
        }
        let mut window: Vec<&Record> = Vec::new();
        let mut at = number;
        while at <= number + options.lookahead {
            match records.get(&at) {
                Some(record) => window.push(record),
                None => break,
            }
            at += 1;
        }
        let slices: Vec<Vec<&[u8]>> =
            window.iter().map(|record| record.transactions.iter().map(|raw| raw.as_slice()).collect()).collect();
        let actuals: Vec<ActualBlock> =
            window.iter().zip(slices.iter()).map(|(record, raws)| actual_of(record, raws.as_slice())).collect();
        let parent_record = records.get(&(number - 1)).unwrap();
        let no_transactions: Vec<&[u8]> = Vec::new();
        let parent_actual = actual_of(parent_record, no_transactions.as_slice());
        let parent = poolsim::parent_of(&parent_actual);
        let block = &actuals[0];
        let record = window[0];
        let attributes = poolsim::attributes_of(block).unwrap();
        let sequencer = poolsim::sequencer_count(block.transactions);
        let mut line = format!("block {}", number);
        let mut actual_priority: u128 = 0;
        let mut actual_base: u128 = 0;
        let mut actual_l1: u128 = 0;
        let mut actual_pool_gas: u64 = 0;
        let mut index = sequencer;
        while index < record.transactions.len() {
            let gas = record.actual_gas[index] as u128;
            actual_priority += (record.actual_price[index] - record.base_fee as u128) * gas;
            actual_base += (record.base_fee as u128) * gas;
            actual_l1 += record.actual_l1_fee[index];
            actual_pool_gas += record.actual_gas[index];
            index += 1;
        }
        line.push_str(&format!(
            " actual_gas={} actual_pool_gas={} actual_txs={} actual_prio={} actual_base={} actual_l1={} gas_limit={}",
            record.gas_used,
            actual_pool_gas,
            record.transactions.len() - sequencer,
            actual_priority,
            actual_base,
            actual_l1,
            record.gas_limit
        ));

        let mut replay_stats: Option<BuildStats> = None;
        let mut replay_status = "ok".to_string();
        let mut round = 0;
        while round < options.repeat {
            let db = WindowDb::merge(number, &[&record.prestate], &codes.store, Rc::clone(&misses));
            let mut pool = Pool::new();
            let model = ArrivalModel { seed: 0, slot_ms: 0, jitter_ms: 0, seal_offset_ms: 0, all_visible: true };
            poolsim::fill_pool(&mut pool, &[block], &model);
            let mut roots = KnownRoots {
                roots: SealRoots { state_root: record.state_root, withdrawals_root: record.withdrawals_root },
            };
            let outcome = poolsim::simulate(
                config,
                db,
                &probe,
                &mut roots,
                &clock,
                &parent,
                &attributes,
                &mut pool,
                &poolsim::replay_settings(),
            );
            let status = match &outcome.result.outcome {
                Outcome::Failed(error) => format!("failed:{:?}", error).replace(' ', ""),
                Outcome::Vetoed { candidate: _, reason } => format!("vetoed:{}", reason.name()),
                Outcome::Sealed(built) => {
                    if outcome.vetoed_native != 0 {
                        "native".to_string()
                    } else if outcome.vetoed_state != 0 || outcome.state_misses != 0 {
                        "state".to_string()
                    } else if built.hash != Some(record.hash) {
                        let mut what = "mismatch".to_string();
                        if built.header.gas_used != record.gas_used {
                            what.push_str(":gas");
                        }
                        if built.header.receipts_root != record.receipts_root {
                            what.push_str(":receipts");
                        }
                        if built.header.transactions_root != record.transactions_root {
                            what.push_str(":txroot");
                        }
                        if built.header.base_fee != record.base_fee {
                            what.push_str(":basefee");
                        }
                        if built.header.blob_gas_used != record.blob_gas_used {
                            what.push_str(":blobgas");
                        }
                        what
                    } else if outcome.reexecution.map(|check| check.identical()) != Some(true) {
                        "reexec".to_string()
                    } else if decimal(outcome.result.stats.fees.priority) != actual_priority.to_string()
                        || decimal(outcome.result.stats.fees.base) != actual_base.to_string()
                        || decimal(outcome.result.stats.fees.l1) != actual_l1.to_string()
                    {
                        "fees".to_string()
                    } else {
                        "ok".to_string()
                    }
                }
            };
            replay_status = status;
            keep_fastest(&mut replay_stats, outcome.result.stats);
            round += 1;
        }
        line.push_str(&format!(" replay={}", replay_status));
        write_stats(&mut line, "r_", replay_stats.as_ref().unwrap());

        let prestates: Vec<&Prestate> = window.iter().map(|record| &record.prestate).collect();
        let references: Vec<&ActualBlock> = actuals.iter().collect();
        let settings = BuildSettings {
            order: options.order,
            visible_until: poolsim::visible_until_ms(&options.model, record.timestamp_ms),
            gas_limit_cap: options.gas_limit_cap,
            max_uncompressed_block_size: None,
        max_da_tx_size: None,
        max_da_block_size: None,
        };
        let mut sim_stats: Option<BuildStats> = None;
        let mut sim_status = String::new();
        let mut sim_extra = String::new();
        let mut pool = Pool::new();
        let candidates = poolsim::fill_pool(&mut pool, references.as_slice(), &options.model);
        round = 0;
        while round < options.repeat {
            let db = WindowDb::merge(number, prestates.as_slice(), &codes.store, Rc::clone(&misses));
            let shared = db.shared();
            let outcome = if options.workers == 0 {
                poolsim::simulate(config, db, &probe, &mut NoRoots, &clock, &parent, &attributes, &mut pool, &settings)
            } else {
                crew.base().wake();
                crew.base().clear();
                let speculator = Staff {
                    crew: &crew,
                    source: RefCell::new(Held { state: shared }),
                    workers: options.workers,
                    budget_percent: options.budget_percent,
                };
                poolsim::simulate_with(
                    config,
                    db,
                    &probe,
                    &mut NoRoots,
                    &clock,
                    &parent,
                    &attributes,
                    &mut pool,
                    &settings,
                    &speculator,
                )
            };
            let status = match &outcome.result.outcome {
                Outcome::Failed(error) => format!("failed:{:?}", error).replace(' ', ""),
                Outcome::Vetoed { candidate: _, reason } => format!("vetoed:{}", reason.name()),
                Outcome::Sealed(_) => {
                    if outcome.state_misses != 0 {
                        "state".to_string()
                    } else if outcome.reexecution.map(|check| check.identical()) != Some(true) {
                        "reexec".to_string()
                    } else {
                        "ok".to_string()
                    }
                }
            };
            if round == 0 {
                let own_raws: keyed::HashSet<&[u8]> = record.transactions[sequencer..].iter().map(|raw| raw.as_slice()).collect();
                let (gas, transactions, digest, own) = match &outcome.result.outcome {
                    Outcome::Sealed(built) => (
                        built.header.gas_used,
                        built.transaction_count(),
                        hex(&built.header.transactions_root[0..8]),
                        built.included.iter().filter(|tx| own_raws.contains(tx.raw.as_slice())).count(),
                    ),
                    _ => (0, 0, String::new(), 0),
                };
                sim_extra = format!(
                    " candidates={} built_gas={} built_txs={} own_included={} rounds={} veto_native={} veto_state={} \
                     txroot={}",
                    candidates,
                    gas,
                    transactions,
                    own,
                    outcome.rounds,
                    outcome.vetoed_native,
                    outcome.vetoed_state,
                    digest
                );
                sim_status = status;
            } else if status != sim_status {
                sim_status = format!("unstable:{}", status);
            }
            if round == 0 && options.repeat > 1 {
                round += 1;
                continue;
            }
            keep_fastest(&mut sim_stats, outcome.result.stats);
            round += 1;
        }
        line.push_str(&format!(" sim={}", sim_status));
        line.push_str(&sim_extra);
        write_stats(&mut line, "s_", sim_stats.as_ref().unwrap());
        writeln!(out, "{}", line).unwrap();
        out.flush().unwrap();
        number += 1;
    }
}
