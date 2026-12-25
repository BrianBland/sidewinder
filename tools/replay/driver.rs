use std::cell::RefCell;
use keyed::HashMap;
use std::io::Read;
use std::io::Write;
use std::rc::Rc;

use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::Env;
use evm::Journal;
use evm::NativeCall;
use evm::NativeSet;
use evm::PrecompileResult;
use evm::PrecompileStatus;
use evm::Spec;
use evm::B256;
use evm::KECCAK_EMPTY;
use executor::BlockExecutor;
use executor::BlockInput;
use executor::Senders;
use u256::U256;

mod traced;

enum Miss {
    Account(Address),
    Storage(Address, U256),
    BlockHash(u64),
}

struct ReplayDb {
    accounts: HashMap<Address, Option<AccountInfo>>,
    codes: HashMap<B256, Rc<Bytecode>>,
    storage: HashMap<(Address, [u64; 4]), U256>,
    hashes: HashMap<u64, B256>,
    misses: Rc<RefCell<Vec<Miss>>>,
    empty: Rc<Bytecode>,
}

impl Database for ReplayDb {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        match self.accounts.get(address) {
            Some(found) => *found,
            None => {
                self.misses.borrow_mut().push(Miss::Account(*address));
                self.accounts.insert(*address, None);
                None
            }
        }
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        match self.codes.get(code_hash) {
            Some(code) => Rc::clone(code),
            None => Rc::clone(&self.empty),
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        match self.storage.get(&(*address, slot.0)) {
            Some(value) => *value,
            None => {
                self.misses.borrow_mut().push(Miss::Storage(*address, *slot));
                self.storage.insert((*address, slot.0), U256::ZERO);
                U256::ZERO
            }
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match self.hashes.get(&number) {
            Some(hash) => *hash,
            None => {
                self.misses.borrow_mut().push(Miss::BlockHash(number));
                self.hashes.insert(number, [0u8; 32]);
                [0u8; 32]
            }
        }
    }

    fn has_storage(&mut self, _address: &Address) -> bool {
        false
    }
}

struct NativeProbe {
    touched: RefCell<Vec<Address>>,
    all: RefCell<Vec<Address>>,
    inner: native::BaseNatives,
}

impl NativeSet for NativeProbe {
    fn contains(&self, address: &Address) -> bool {
        let found = native::NativeHost::has_native(&self.inner, address);
        if found {
            let mut touched = self.touched.borrow_mut();
            if !touched.contains(address) {
                touched.push(*address);
            }
        }
        found
    }

    fn prewarmed(&self, address: &Address) -> bool {
        native::NativeHost::warm_addresses(&self.inner).contains(address)
    }

    fn run<D: Database>(
        &self,
        _journal: &mut Journal<D>,
        _env: &Env,
        _spec: &Spec,
        _call: &NativeCall,
        _input: &[u8],
    ) -> PrecompileResult {
        PrecompileResult { status: PrecompileStatus::Failure, gas_used: 0, output: Vec::new() }
    }

    fn run_native<D: Database>(
        &self,
        journal: &mut Journal<D>,
        env: &Env,
        _spec: &Spec,
        call: &NativeCall,
        input: &[u8],
    ) -> evm::NativeResult {
        let request = native::NativeRequest {
            target: call.target,
            storage_address: call.address,
            caller: call.caller,
            value: call.value,
            is_static: call.is_static,
            gas_limit: call.gas_limit,
        };
        let outcome = native::NativeHost::execute(&self.inner, journal, env, &request, input);
        let status = match outcome.status {
            native::NativeStatus::Success => PrecompileStatus::Success,
            native::NativeStatus::Revert => PrecompileStatus::Revert,
            native::NativeStatus::OutOfGas => PrecompileStatus::OutOfGas,
            native::NativeStatus::Fatal => PrecompileStatus::Failure,
        };
        if std::env::var("SW_NATIVE_TRACE").is_ok() {
            eprintln!("native to={} from={} in={} -> {} gas={} refund={} out={}", hex(&call.target), hex(&call.caller), hex(input), outcome.status as u8, outcome.gas_used, outcome.gas_refund, hex(outcome.output.as_slice()));
        }
        evm::NativeResult { status, gas_used: outcome.gas_used, gas_refund: outcome.gas_refund, output: outcome.output }
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let trimmed = text.strip_prefix("0x").unwrap_or(text);
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index + 1 < bytes.len() {
        let pair = std::str::from_utf8(&bytes[index..index + 2]).unwrap();
        out.push(u8::from_str_radix(pair, 16).unwrap());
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
    let bytes = unhex(text);
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    out
}

fn hash(text: &str) -> B256 {
    let bytes = unhex(text);
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn word(text: &str) -> U256 {
    let trimmed = text.strip_prefix("0x").unwrap_or(text);
    let padded = format!("{:0>64}", trimmed);
    U256::from_be_bytes(&hash(&padded))
}

fn word_hex(value: U256) -> String {
    hex(&value.to_be_bytes())
}

fn optional(value: Option<u64>) -> String {
    match value {
        Some(number) => number.to_string(),
        None => "-".to_string(),
    }
}

fn render(output: &executor::BlockOutput) -> String {
    let mut out: Vec<u8> = Vec::new();
    writeln!(out, "gas_used {}", output.gas_used).unwrap();
    writeln!(out, "blob_gas_used {}", optional(output.blob_gas_used)).unwrap();
    writeln!(out, "receipts_root {}", hex(&output.receipts_root)).unwrap();
    writeln!(out, "logs_bloom {}", hex(&output.logs_bloom)).unwrap();
    for (index, receipt) in output.receipts.iter().enumerate() {
        writeln!(
            out,
            "receipt {} {} {} {} {} {} {} {}",
            index,
            receipt.type_byte,
            if receipt.success { 1 } else { 0 },
            receipt.cumulative_gas_used,
            optional(receipt.deposit_nonce),
            optional(receipt.deposit_receipt_version),
            hex(receipt.logs_bloom()),
            receipt.gas_used
        )
        .unwrap();
        for log in receipt.logs.iter() {
            let topics: Vec<String> = log.topics().iter().map(|topic| hex(topic)).collect();
            writeln!(out, "log {} {} {} {}", index, hex(&log.address), format!("[{}]", topics.join(",")), hex(&log.data))
                .unwrap();
        }
    }
    let mut accounts: Vec<&evm::AccountDiff> = output.state.accounts.iter().collect();
    accounts.sort_by(|left, right| left.address.cmp(&right.address));
    let mut destroyed: Vec<Address> = output.state.destroyed.clone();
    destroyed.sort();
    let mut changed_code: HashMap<B256, Rc<Bytecode>> = HashMap::default();
    for (code_hash, code) in output.state.code.iter() {
        changed_code.insert(*code_hash, Rc::clone(code));
    }
    for account in destroyed.iter() {
        writeln!(out, "post destroyed {}", hex(account)).unwrap();
    }
    for account in accounts.iter() {
        writeln!(
            out,
            "post account {} {} {} {} {}",
            hex(&account.address),
            word_hex(account.info.balance),
            account.info.nonce,
            hex(&account.info.code_hash),
            if account.storage_wiped { 1 } else { 0 }
        )
        .unwrap();
        match changed_code.get(&account.info.code_hash) {
            Some(code) => writeln!(out, "post code {} {}", hex(&account.address), hex(code.bytes())).unwrap(),
            None => {}
        }
        let mut slots: Vec<(U256, U256)> = account.storage.clone();
        slots.sort_by(|left, right| left.0.to_be_bytes().cmp(&right.0.to_be_bytes()));
        for (slot, value) in slots.iter() {
            writeln!(out, "post storage {} {} {}", hex(&account.address), word_hex(*slot), word_hex(*value)).unwrap();
        }
    }
    String::from_utf8(out).unwrap()
}

struct SharedState {
    accounts: HashMap<Address, Option<AccountInfo>>,
    codes: HashMap<B256, Vec<u8>>,
    storage: HashMap<(Address, [u64; 4]), U256>,
    hashes: HashMap<u64, B256>,
}

impl sched::StateReader for SharedState {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.accounts.get(address).copied()
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.storage.get(&(*address, slot.0)).copied()
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.codes.get(code_hash).cloned()
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.hashes.get(&number).copied()
    }
}

struct ReadySource<'a> {
    state: &'a SharedState,
}

impl<'a> sched::Source for ReadySource<'a> {
    fn account(&mut self, address: &Address) -> sched::Fetch<Option<Option<AccountInfo>>> {
        sched::Fetch::Ready(self.state.accounts.get(address).copied())
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> sched::Fetch<Option<U256>> {
        sched::Fetch::Ready(self.state.storage.get(&(*address, slot.0)).copied())
    }

    fn code(&mut self, code_hash: &B256) -> sched::Fetch<Option<Vec<u8>>> {
        sched::Fetch::Ready(self.state.codes.get(code_hash).cloned())
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.state.hashes.get(&number).copied()
    }

    fn progress(&mut self, _wait: bool) -> bool {
        true
    }
}

struct LateSource<'a> {
    inner: ReadySource<'a>,
    due: HashMap<(Address, Option<[u64; 4]>), u64>,
    clock: u64,
    seed: u64,
}

impl<'a> LateSource<'a> {
    fn roll(&mut self) -> u64 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed >> 11
    }

    fn arrived(&mut self, key: (Address, Option<[u64; 4]>)) -> bool {
        if let Some(due) = self.due.get(&key) {
            return *due <= self.clock;
        }
        let roll = self.roll();
        let due = if roll % 8 == 0 { 0 } else { self.clock + 1 + roll / 8 % 12 };
        self.due.insert(key, due);
        due <= self.clock
    }
}

impl<'a> sched::Source for LateSource<'a> {
    fn account(&mut self, address: &Address) -> sched::Fetch<Option<Option<AccountInfo>>> {
        if self.arrived((*address, None)) { self.inner.account(address) } else { sched::Fetch::Pending(0) }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> sched::Fetch<Option<U256>> {
        if self.arrived((*address, Some(slot.0))) { self.inner.storage(address, slot) } else { sched::Fetch::Pending(0) }
    }

    fn code(&mut self, code_hash: &B256) -> sched::Fetch<Option<Vec<u8>>> {
        if self.arrived(([0xc0; 20], Some(U256::from_be_bytes(code_hash).0))) { self.inner.code(code_hash) } else { sched::Fetch::Pending(0) }
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.inner.block_hash(number)
    }

    fn progress(&mut self, _wait: bool) -> bool {
        self.clock += 1;
        let nap = 5 + self.roll() % 20;
        let began = std::time::Instant::now();
        while began.elapsed().as_micros() < nap as u128 {
            std::hint::spin_loop();
        }
        true
    }
}

struct PlainNatives {
    inner: native::BaseNatives,
}

impl NativeSet for PlainNatives {
    fn contains(&self, address: &Address) -> bool {
        native::NativeHost::has_native(&self.inner, address)
    }

    fn prewarmed(&self, address: &Address) -> bool {
        native::NativeHost::warm_addresses(&self.inner).contains(address)
    }

    fn run<D: Database>(
        &self,
        _journal: &mut Journal<D>,
        _env: &Env,
        _spec: &Spec,
        _call: &NativeCall,
        _input: &[u8],
    ) -> PrecompileResult {
        PrecompileResult { status: PrecompileStatus::Failure, gas_used: 0, output: Vec::new() }
    }

    fn run_native<D: Database>(
        &self,
        journal: &mut Journal<D>,
        env: &Env,
        _spec: &Spec,
        call: &NativeCall,
        input: &[u8],
    ) -> evm::NativeResult {
        let request = native::NativeRequest {
            target: call.target,
            storage_address: call.address,
            caller: call.caller,
            value: call.value,
            is_static: call.is_static,
            gas_limit: call.gas_limit,
        };
        let outcome = native::NativeHost::execute(&self.inner, journal, env, &request, input);
        let status = match outcome.status {
            native::NativeStatus::Success => PrecompileStatus::Success,
            native::NativeStatus::Revert => PrecompileStatus::Revert,
            native::NativeStatus::OutOfGas => PrecompileStatus::OutOfGas,
            native::NativeStatus::Fatal => PrecompileStatus::Failure,
        };
        evm::NativeResult { status, gas_used: outcome.gas_used, gas_refund: outcome.gas_refund, output: outcome.output }
    }
}

fn serial_reference(
    config: &chainspec::ChainConfig,
    state: &SharedState,
    natives: &forge::Compiled<PlainNatives>,
    input: &BlockInput,
) -> Result<(executor::BlockOutput, u32), String> {
    let l1_info = if input.transactions.is_empty() {
        None
    } else {
        match types::decode(input.transactions[0]) {
            Ok(first) => l1fee::parse_l1_info(first.input()).ok(),
            Err(_) => None,
        }
    };
    let mut block_executor = BlockExecutor::new(config, sched::ReaderDb::new(state), natives, input, l1_info)
        .map_err(|error| format!("0 {:?}", error))?;
    for (index, raw) in input.transactions.iter().enumerate() {
        block_executor.execute(raw, None).map_err(|error| format!("{} {:?}", index, error))?;
    }
    let (output, db) = block_executor.finish();
    Ok((output, db.missing))
}

fn run_parallel(text: &str, workers: usize, repeat: usize, tracing: bool) {
    let mut state =
        SharedState { accounts: HashMap::default(), codes: HashMap::default(), storage: HashMap::default(), hashes: HashMap::default() };
    let mut raw_transactions: Vec<Vec<u8>> = Vec::new();
    let mut header: Vec<String> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        match fields[0] {
            "block" => {
                header = fields[1..].iter().map(|field| field.to_string()).collect();
            }
            "tx" => raw_transactions.push(unhex(fields[1])),
            "absent" => {
                state.accounts.insert(address(fields[1]), None);
            }
            "account" => {
                let code = if fields[4] == "-" { Vec::new() } else { unhex(fields[4]) };
                let code_hash = if code.is_empty() { KECCAK_EMPTY } else { keccak::keccak256(&code) };
                if !code.is_empty() {
                    state.codes.insert(code_hash, code);
                }
                let info = AccountInfo { balance: word(fields[2]), nonce: fields[3].parse().unwrap(), code_hash };
                state.accounts.insert(address(fields[1]), Some(info));
            }
            "storage" => {
                state.storage.insert((address(fields[1]), word(fields[2]).0), word(fields[3]));
            }
            "blockhash" => {
                state.hashes.insert(fields[1].parse().unwrap(), hash(fields[2]));
            }
            other => panic!("unknown record {}", other),
        }
    }
    let transactions: Vec<&[u8]> = raw_transactions.iter().map(|raw| raw.as_slice()).collect();
    let senders: Option<Vec<Address>> = executor::recover_senders(transactions.as_slice()).into_iter().collect();
    let input = BlockInput {
        number: header[0].parse().unwrap(),
        timestamp: header[1].parse().unwrap(),
        gas_limit: header[2].parse().unwrap(),
        base_fee: word(&header[3]),
        coinbase: address(&header[4]),
        prevrandao: hash(&header[5]),
        parent_hash: hash(&header[6]),
        parent_beacon_block_root: if header[7] == "-" { None } else { Some(hash(&header[7])) },
        transactions: &transactions,
        senders: Senders::of(senders.as_deref()),
    };
    let chain_id: u64 = header[8].parse().unwrap();
    let config = chainspec::chain_config_by_id(chain_id).unwrap();
    let engine: Option<forge::Lent<'static>> = match std::env::var("SW_REPLAY_JIT").ok().and_then(|text| text.parse().ok()) {
        Some(threshold) => forge::Engine::new(256 << 20, threshold).map(|engine| forge::Lent(&*Box::leak(Box::new(engine)))),
        None => None,
    };
    let natives = forge::Compiled { inner: PlainNatives { inner: native::BaseNatives::for_chain(config, input.timestamp) }, engine };
    let lanes = sched::SharedNatives { natives: &natives };
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let mut serial_ns = u128::MAX;
    let mut serial_text = String::new();
    let mut gas_used: u64 = 0;
    let mut last = None;
    for _ in 0..repeat {
        let started = std::time::Instant::now();
        let done = serial_reference(config, &state, &natives, &input);
        let elapsed = started.elapsed().as_nanos();
        match done {
            Ok((output, missing)) => {
                if missing != 0 {
                    writeln!(out, "miss unknown {}", missing).unwrap();
                    return;
                }
                serial_ns = serial_ns.min(elapsed);
                serial_text = render(&output);
                gas_used = output.gas_used;
                last = Some(output);
            }
            Err(error) => {
                writeln!(out, "error {}", error).unwrap();
                return;
            }
        }
    }
    if let (true, Ok(options)) = (tracing, std::env::var("SW_REPLAY_TRACERS")) {
        match traced::show(config, &state, &natives, &input, senders.as_deref().unwrap_or(&[]), &options) {
            Ok(lines) => lines.iter().for_each(|line| writeln!(out, "{}", line).unwrap()),
            Err(trouble) => writeln!(out, "error {}", trouble).unwrap(),
        }
        return;
    }
    if let (true, Some(output)) = (tracing, &last) {
        out.write_all(serial_text.as_bytes()).unwrap();
        match traced::check(config, &state, &natives, &input, senders.as_deref().unwrap_or(&[]), output) {
            Ok(timings) => {
                writeln!(out, "parallel_match 1").unwrap();
                writeln!(out, "traced serial {} 0", serial_ns).unwrap();
                for timing in timings.iter() {
                    writeln!(out, "traced {} {} {}", timing.name, timing.nanos, timing.bytes).unwrap();
                }
            }
            Err(difference) => writeln!(out, "parallel_match 0\nparallel_error {}", difference).unwrap(),
        }
        return;
    }
    let mut parallel_ns = u128::MAX;
    let mut matches = true;
    let mut totals = [0u64; 9];
    let mut conflicts: Vec<sched::Conflict> = Vec::new();
    let served = std::env::var("SW_REPLAY_SERVED").map(|value| value == "1").unwrap_or(false);
    let ahead = std::env::var("SW_REPLAY_AHEAD").map(|value| value == "1").unwrap_or(false);
    let mut foreseen = [0u64; 5];
    for round in 0..repeat {
        let parked = sched::Parked::new();
        parked.set_ahead(ahead);
        parked.set_scouts(ahead);
        let source = RefCell::new(ReadySource { state: &state });
        let roll = executor::Roll::new(types::Bundle::gather(transactions.iter().copied()), gas_used);
        let input = BlockInput { senders: Senders::Arriving(&roll), ..input };
        let started = std::time::Instant::now();
        let done = std::thread::scope(|scope| {
            scope.spawn(|| roll.work());
            if ahead {
                let seed = (input.number << 8 | round as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
                let late = RefCell::new(LateSource { inner: ReadySource { state: &state }, due: HashMap::default(), clock: 0, seed });
                sched::execute_block_served(config, &parked, &late, &natives, &lanes, &input, workers, 0)
            } else if served {
                sched::execute_block_served(config, &parked, &source, &natives, &lanes, &input, workers, 0)
            } else {
                sched::execute_block(config, &state, &natives, &lanes, &input, workers)
            }
        });
        let elapsed = started.elapsed().as_nanos();
        let stats = parked.ahead_stats();
        for (total, count) in foreseen.iter_mut().zip([stats.runs, stats.guesses, stats.posted, stats.used]) {
            *total += count;
        }
        match done {
            Ok((output, report)) => {
                foreseen[4] += report.scouts.run as u64;
                parallel_ns = parallel_ns.min(elapsed);
                if render(&output) != serial_text {
                    matches = false;
                }
                let counts = [
                    report.transactions,
                    report.workers,
                    report.executions,
                    report.validations,
                    report.aborts,
                    report.suspensions,
                    report.retries,
                    report.tainted,
                    report.fallbacks,
                ];
                for (total, count) in totals.iter_mut().zip(counts.iter()) {
                    *total += *count as u64;
                }
                conflicts.extend(report.conflicts.iter().cloned());
            }
            Err(error) => {
                matches = false;
                writeln!(out, "parallel_error {} {:?}", error.transaction_index, error.error).unwrap();
            }
        }
    }
    out.write_all(serial_text.as_bytes()).unwrap();
    writeln!(out, "parallel_match {}", if matches { 1 } else { 0 }).unwrap();
    writeln!(out, "time {} {} {}", serial_ns, parallel_ns, repeat).unwrap();
    writeln!(
        out,
        "sched {} {} {} {} {} {} {} {} {}",
        totals[0], totals[1], totals[2], totals[3], totals[4], totals[5], totals[6], totals[7], totals[8]
    )
    .unwrap();
    if ahead {
        writeln!(out, "ahead {} {} {} {} {}", foreseen[0], foreseen[1], foreseen[2], foreseen[3], foreseen[4]).unwrap();
    }
    for conflict in conflicts.iter() {
        match conflict.slot {
            Some(slot) => writeln!(out, "conflict {} {} 0", hex(&conflict.address), word_hex(slot)).unwrap(),
            None => writeln!(out, "conflict {} - {}", hex(&conflict.address), conflict.fields).unwrap(),
        }
    }
}

fn main() {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).unwrap();
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.len() >= 3 && arguments[1] == "--parallel" {
        let repeat = if arguments.len() >= 4 { arguments[3].parse().unwrap() } else { 1 };
        run_parallel(&text, arguments[2].parse().unwrap(), repeat, false);
        return;
    }
    if arguments.len() == 2 && arguments[1] == "--traced" {
        run_parallel(&text, 1, 1, true);
        return;
    }
    let misses: Rc<RefCell<Vec<Miss>>> = Rc::new(RefCell::new(Vec::new()));
    let mut db = ReplayDb {
        accounts: HashMap::default(),
        codes: HashMap::default(),
        storage: HashMap::default(),
        hashes: HashMap::default(),
        misses: Rc::clone(&misses),
        empty: Rc::new(Bytecode::empty()),
    };
    let mut raw_transactions: Vec<Vec<u8>> = Vec::new();
    let mut header: Vec<String> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        match fields[0] {
            "block" => {
                header = fields[1..].iter().map(|field| field.to_string()).collect();
            }
            "tx" => raw_transactions.push(unhex(fields[1])),
            "absent" => {
                db.accounts.insert(address(fields[1]), None);
            }
            "account" => {
                let code = if fields[4] == "-" { Vec::new() } else { unhex(fields[4]) };
                let code_hash = if code.is_empty() { KECCAK_EMPTY } else { keccak::keccak256(&code) };
                if !code.is_empty() {
                    db.codes.insert(code_hash, Rc::new(Bytecode::new(&code)));
                }
                let info = AccountInfo { balance: word(fields[2]), nonce: fields[3].parse().unwrap(), code_hash };
                db.accounts.insert(address(fields[1]), Some(info));
            }
            "storage" => {
                db.storage.insert((address(fields[1]), word(fields[2]).0), word(fields[3]));
            }
            "blockhash" => {
                db.hashes.insert(fields[1].parse().unwrap(), hash(fields[2]));
            }
            other => panic!("unknown record {}", other),
        }
    }
    let transactions: Vec<&[u8]> = raw_transactions.iter().map(|raw| raw.as_slice()).collect();
    let input = BlockInput {
        number: header[0].parse().unwrap(),
        timestamp: header[1].parse().unwrap(),
        gas_limit: header[2].parse().unwrap(),
        base_fee: word(&header[3]),
        coinbase: address(&header[4]),
        prevrandao: hash(&header[5]),
        parent_hash: hash(&header[6]),
        parent_beacon_block_root: if header[7] == "-" { None } else { Some(hash(&header[7])) },
        transactions: &transactions,
        senders: Senders::Unknown,
    };
    let chain_id: u64 = header[8].parse().unwrap();
    let config = chainspec::chain_config_by_id(chain_id).unwrap();
    let natives = NativeProbe { touched: RefCell::new(Vec::new()), all: RefCell::new(Vec::new()), inner: native::BaseNatives::for_chain(config, input.timestamp) };
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let mut failure: Option<String> = None;
    let mut native_transactions: Vec<usize> = Vec::new();
    let l1_info = if transactions.is_empty() {
        None
    } else {
        match types::decode(transactions[0]) {
            Ok(first) => l1fee::parse_l1_info(first.input()).ok(),
            Err(_) => None,
        }
    };
    let mut finished = None;
    match BlockExecutor::new(config, db, &natives, &input, l1_info) {
        Ok(mut block_executor) => {
            for (index, raw) in transactions.iter().enumerate() {
                natives.touched.borrow_mut().clear();
                match block_executor.execute(raw, None) {
                    Ok(()) => {}
                    Err(error) => {
                        failure = Some(format!("{} {:?}", index, error));
                        break;
                    }
                }
                if !natives.touched.borrow().is_empty() {
                    native_transactions.push(index);
                    natives.all.borrow_mut().extend(natives.touched.borrow().iter().cloned());
                }
            }
            if failure.is_none() {
                finished = Some(block_executor.finish());
            }
        }
        Err(error) => failure = Some(format!("0 {:?}", error)),
    }
    for miss in misses.borrow().iter() {
        match miss {
            Miss::Account(account) => writeln!(out, "miss account {}", hex(account)).unwrap(),
            Miss::Storage(account, slot) => {
                writeln!(out, "miss storage {} {}", hex(account), word_hex(*slot)).unwrap()
            }
            Miss::BlockHash(number) => writeln!(out, "miss blockhash {}", number).unwrap(),
        }
    }
    let mut all = natives.all.borrow().clone();
    all.sort();
    all.dedup();
    for touched in all.iter() {
        writeln!(out, "native {}", hex(touched)).unwrap();
    }
    for index in native_transactions.iter() {
        writeln!(out, "native_tx {}", index).unwrap();
    }
    let (output, _) = match finished {
        Some(done) => done,
        None => {
            writeln!(out, "error {}", failure.unwrap_or_default()).unwrap();
            return;
        }
    };
    out.write_all(render(&output).as_bytes()).unwrap();
}
