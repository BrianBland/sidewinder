use keyed::HashMap;
use std::rc::Rc;
use std::time::Instant;

use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::Env;
use evm::Journal;
use evm::NativeCall;
use evm::NativeResult;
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

struct BenchDb {
    accounts: HashMap<Address, Option<AccountInfo>>,
    codes: Rc<HashMap<B256, Rc<Bytecode>>>,
    storage: HashMap<(Address, [u64; 4]), U256>,
    hashes: HashMap<u64, B256>,
    empty: Rc<Bytecode>,
    misses: u64,
}

impl Database for BenchDb {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        match self.accounts.get(address) {
            Some(found) => *found,
            None => {
                self.misses += 1;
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
                self.misses += 1;
                U256::ZERO
            }
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        match self.hashes.get(&number) {
            Some(hash) => *hash,
            None => {
                self.misses += 1;
                [0u8; 32]
            }
        }
    }

    fn has_storage(&mut self, _address: &Address) -> bool {
        false
    }
}

struct BenchNatives {
    inner: native::BaseNatives,
    warm: Vec<Address>,
}

impl NativeSet for BenchNatives {
    fn contains(&self, address: &Address) -> bool {
        native::NativeHost::has_native(&self.inner, address)
    }

    fn prewarmed(&self, address: &Address) -> bool {
        let mut index: usize = 0;
        while index < self.warm.len() {
            if self.warm[index] == *address {
                return true;
            }
            index += 1;
        }
        false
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
    ) -> NativeResult {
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
        NativeResult { status, gas_used: outcome.gas_used, gas_refund: outcome.gas_refund, output: outcome.output }
    }
}

struct TxCase {
    sender: Address,
    to: Address,
    raw: Vec<u8>,
    best_ns: u64,
    gas: u64,
}

struct BlockCase {
    number: u64,
    timestamp: u64,
    gas_limit: u64,
    base_fee: U256,
    coinbase: Address,
    prevrandao: B256,
    parent_hash: B256,
    beacon: Option<B256>,
    chain_id: u64,
    expected_gas: u64,
    expected_receipts_root: B256,
    txs: Vec<TxCase>,
    accounts: Vec<(Address, Option<AccountInfo>)>,
    storage: Vec<(Address, U256, U256)>,
    hashes: Vec<(u64, B256)>,
    best_ns: u64,
    best_overhead_ns: u64,
}

fn nibble(byte: u8) -> u8 {
    if byte >= b'0' && byte <= b'9' {
        byte - b'0'
    } else if byte >= b'a' && byte <= b'f' {
        byte - b'a' + 10
    } else if byte >= b'A' && byte <= b'F' {
        byte - b'A' + 10
    } else {
        0
    }
}

fn strip(text: &[u8]) -> &[u8] {
    if text.len() >= 2 && text[0] == b'0' && (text[1] == b'x' || text[1] == b'X') {
        &text[2..]
    } else {
        text
    }
}

fn unhex(text: &[u8]) -> Vec<u8> {
    let digits = strip(text);
    let mut out: Vec<u8> = Vec::with_capacity(digits.len() / 2);
    let mut index: usize = 0;
    while index + 1 < digits.len() {
        out.push((nibble(digits[index]) << 4) | nibble(digits[index + 1]));
        index += 2;
    }
    out
}

fn unhex_right(text: &[u8], out: &mut [u8]) {
    let digits = strip(text);
    let width = out.len() * 2;
    let mut position: usize = 0;
    while position < digits.len() && position < width {
        let digit = nibble(digits[digits.len() - 1 - position]);
        let byte = out.len() - 1 - position / 2;
        if position % 2 == 0 {
            out[byte] |= digit;
        } else {
            out[byte] |= digit << 4;
        }
        position += 1;
    }
}

fn address(text: &[u8]) -> Address {
    let mut out = [0u8; 20];
    unhex_right(text, &mut out);
    out
}

fn hash(text: &[u8]) -> B256 {
    let mut out = [0u8; 32];
    unhex_right(text, &mut out);
    out
}

fn word(text: &[u8]) -> U256 {
    U256::from_be_bytes(&hash(text))
}

fn decimal(text: &[u8]) -> u64 {
    let mut value: u64 = 0;
    let mut index: usize = 0;
    while index < text.len() {
        value = value * 10 + ((text[index] - b'0') as u64);
        index += 1;
    }
    value
}

fn fields_of(line: &[u8]) -> Vec<&[u8]> {
    let mut fields: Vec<&[u8]> = Vec::new();
    let mut start: usize = 0;
    let mut index: usize = 0;
    while index <= line.len() {
        if index == line.len() || line[index] == b' ' {
            if index > start {
                fields.push(&line[start..index]);
            }
            start = index + 1;
        }
        index += 1;
    }
    fields
}

fn is_dash(text: &[u8]) -> bool {
    text.len() == 1 && text[0] == b'-'
}

fn hex_string(bytes: &[u8]) -> String {
    let digits = b"0123456789abcdef";
    let mut out = String::new();
    let mut index: usize = 0;
    while index < bytes.len() {
        out.push(digits[(bytes[index] >> 4) as usize] as char);
        out.push(digits[(bytes[index] & 15) as usize] as char);
        index += 1;
    }
    out
}

fn rate(gas: u64, ns: u64) -> String {
    if ns == 0 {
        return String::from("0.00");
    }
    let scaled = ((gas as u128) * 100_000 / (ns as u128)) as u64;
    let whole = scaled / 100;
    let fraction = scaled % 100;
    if fraction < 10 {
        format!("{}.0{}", whole, fraction)
    } else {
        format!("{}.{}", whole, fraction)
    }
}

fn cost(gas: u64, ns: u64) -> String {
    if gas == 0 {
        return String::from("0.000");
    }
    let scaled = ((ns as u128) * 1000 / (gas as u128)) as u64;
    let whole = scaled / 1000;
    let fraction = scaled % 1000;
    if fraction < 10 {
        format!("{}.00{}", whole, fraction)
    } else if fraction < 100 {
        format!("{}.0{}", whole, fraction)
    } else {
        format!("{}.{}", whole, fraction)
    }
}

fn load(text: &[u8], codes: &mut HashMap<B256, Rc<Bytecode>>) -> Vec<BlockCase> {
    let mut blocks: Vec<BlockCase> = Vec::new();
    let mut code_hashes: Vec<B256> = Vec::new();
    let mut start: usize = 0;
    let mut index: usize = 0;
    while index < text.len() {
        if text[index] != b'\n' {
            index += 1;
            continue;
        }
        let line = &text[start..index];
        index += 1;
        start = index;
        let fields = fields_of(line);
        if fields.len() == 0 {
            continue;
        }
        let kind = fields[0];
        if kind == b"code" {
            let code = unhex(fields[2]);
            let code_hash = keccak::keccak256(code.as_slice());
            codes.insert(code_hash, Rc::new(Bytecode::new(code.as_slice())));
            code_hashes.push(code_hash);
        } else if kind == b"block" {
            blocks.push(BlockCase {
                number: decimal(fields[1]),
                timestamp: decimal(fields[2]),
                gas_limit: decimal(fields[3]),
                base_fee: word(fields[4]),
                coinbase: address(fields[5]),
                prevrandao: hash(fields[6]),
                parent_hash: hash(fields[7]),
                beacon: if is_dash(fields[8]) { None } else { Some(hash(fields[8])) },
                chain_id: decimal(fields[9]),
                expected_gas: decimal(fields[10]),
                expected_receipts_root: hash(fields[11]),
                txs: Vec::new(),
                accounts: Vec::new(),
                storage: Vec::new(),
                hashes: Vec::new(),
                best_ns: 0xffff_ffff_ffff_ffff,
                best_overhead_ns: 0xffff_ffff_ffff_ffff,
            });
        } else {
            let last = blocks.len() - 1;
            let block = &mut blocks[last];
            if kind == b"tx" {
                block.txs.push(TxCase {
                    sender: address(fields[1]),
                    to: if is_dash(fields[2]) { [0u8; 20] } else { address(fields[2]) },
                    raw: unhex(fields[3]),
                    best_ns: 0xffff_ffff_ffff_ffff,
                    gas: 0,
                });
            } else if kind == b"absent" {
                block.accounts.push((address(fields[1]), None));
            } else if kind == b"account" {
                let code_hash =
                    if is_dash(fields[4]) { KECCAK_EMPTY } else { code_hashes[decimal(fields[4]) as usize] };
                let info = AccountInfo { balance: word(fields[2]), nonce: decimal(fields[3]), code_hash };
                block.accounts.push((address(fields[1]), Some(info)));
            } else if kind == b"storage" {
                block.storage.push((address(fields[1]), word(fields[2]), word(fields[3])));
            } else if kind == b"blockhash" {
                block.hashes.push((decimal(fields[1]), hash(fields[2])));
            }
        }
    }
    blocks
}

struct Verdict {
    gas_ok: bool,
    root_ok: bool,
    misses: u64,
    root: B256,
}

fn run_block(block: &mut BlockCase, codes: &Rc<HashMap<B256, Rc<Bytecode>>>, empty: &Rc<Bytecode>) -> Verdict {
    let mut db = BenchDb {
        accounts: HashMap::default(),
        codes: Rc::clone(codes),
        storage: HashMap::default(),
        hashes: HashMap::default(),
        empty: Rc::clone(empty),
        misses: 0,
    };
    let mut index: usize = 0;
    while index < block.accounts.len() {
        db.accounts.insert(block.accounts[index].0, block.accounts[index].1);
        index += 1;
    }
    index = 0;
    while index < block.storage.len() {
        db.storage.insert((block.storage[index].0, block.storage[index].1 .0), block.storage[index].2);
        index += 1;
    }
    index = 0;
    while index < block.hashes.len() {
        db.hashes.insert(block.hashes[index].0, block.hashes[index].1);
        index += 1;
    }
    let mut verdict = Verdict { gas_ok: false, root_ok: false, misses: 0, root: [0u8; 32] };
    let mut elapsed: Vec<u64> = Vec::with_capacity(block.txs.len());
    let mut gas: Vec<u64> = Vec::with_capacity(block.txs.len());
    let total_ns: u64;
    {
        let mut raws: Vec<&[u8]> = Vec::with_capacity(block.txs.len());
        index = 0;
        while index < block.txs.len() {
            raws.push(block.txs[index].raw.as_slice());
            index += 1;
        }
        let input = BlockInput {
            number: block.number,
            timestamp: block.timestamp,
            gas_limit: block.gas_limit,
            base_fee: block.base_fee,
            coinbase: block.coinbase,
            prevrandao: block.prevrandao,
            parent_hash: block.parent_hash,
            parent_beacon_block_root: block.beacon,
            transactions: raws.as_slice(),
            senders: Senders::Unknown,
        };
        let config = match chainspec::chain_config_by_id(block.chain_id) {
            Some(config) => config,
            None => return verdict,
        };
        let inner = native::BaseNatives::for_chain(config, block.timestamp);
        let warm = native::NativeHost::warm_addresses(&inner);
        let natives = BenchNatives { inner, warm };
        let l1_info = if raws.len() == 0 {
            None
        } else {
            match types::decode(raws[0]) {
                Ok(first) => match l1fee::parse_l1_info(first.input()) {
                    Ok(info) => Some(info),
                    Err(_) => None,
                },
                Err(_) => None,
            }
        };
        let started = Instant::now();
        let mut block_executor = match BlockExecutor::new(config, db, &natives, &input, l1_info) {
            Ok(block_executor) => block_executor,
            Err(_) => return verdict,
        };
        index = 0;
        while index < raws.len() {
            let before = block_executor.gas_used();
            let tx_started = Instant::now();
            let outcome = block_executor.execute(raws[index], Some(&block.txs[index].sender));
            elapsed.push(tx_started.elapsed().as_nanos() as u64);
            match outcome {
                Ok(()) => {}
                Err(_) => return verdict,
            }
            gas.push(block_executor.gas_used() - before);
            index += 1;
        }
        let (output, db_after) = block_executor.finish();
        total_ns = started.elapsed().as_nanos() as u64;
        verdict.gas_ok = output.gas_used == block.expected_gas;
        verdict.root_ok = output.receipts_root == block.expected_receipts_root;
        verdict.root = output.receipts_root;
        verdict.misses = db_after.misses;
    }
    let mut tx_sum: u64 = 0;
    index = 0;
    while index < block.txs.len() {
        tx_sum += elapsed[index];
        if elapsed[index] < block.txs[index].best_ns {
            block.txs[index].best_ns = elapsed[index];
        }
        block.txs[index].gas = gas[index];
        index += 1;
    }
    if total_ns < block.best_ns {
        block.best_ns = total_ns;
    }
    let overhead = if total_ns > tx_sum { total_ns - tx_sum } else { 0 };
    if overhead < block.best_overhead_ns {
        block.best_overhead_ns = overhead;
    }
    verdict
}

struct Tally {
    to: Address,
    gas: u64,
    ns: u64,
    txs: u64,
}

fn main() {
    let mut arguments: Vec<String> = Vec::new();
    let mut args = std::env::args();
    loop {
        match args.next() {
            Some(argument) => arguments.push(argument),
            None => break,
        }
    }
    if arguments.len() < 2 {
        println!("usage: evmbench CORPUS [REPS] [TOP]");
        return;
    }
    let reps = if arguments.len() > 2 { decimal(arguments[2].as_bytes()) } else { 3 };
    let top = if arguments.len() > 3 { decimal(arguments[3].as_bytes()) as usize } else { 12 };
    let text = match std::fs::read(arguments[1].as_str()) {
        Ok(text) => text,
        Err(_) => {
            println!("cannot read corpus");
            return;
        }
    };
    let mut code_map: HashMap<B256, Rc<Bytecode>> = HashMap::default();
    let mut blocks = load(text.as_slice(), &mut code_map);
    let codes = Rc::new(code_map);
    let empty = Rc::new(Bytecode::empty());
    let mut bad_gas: u64 = 0;
    let mut bad_root: u64 = 0;
    let mut misses: u64 = 0;
    let mut digest = [0u8; 32];
    let mut rep: u64 = 0;
    while rep < reps {
        let mut index: usize = 0;
        while index < blocks.len() {
            let verdict = run_block(&mut blocks[index], &codes, &empty);
            if rep == 0 {
                if !verdict.gas_ok {
                    bad_gas += 1;
                }
                if !verdict.root_ok {
                    bad_root += 1;
                    println!("mismatch block {}", blocks[index].number);
                }
                misses += verdict.misses;
                let mut chained = [0u8; 64];
                chained[0..32].copy_from_slice(digest.as_slice());
                chained[32..64].copy_from_slice(verdict.root.as_slice());
                digest = keccak::keccak256(chained.as_slice());
            }
            index += 1;
        }
        rep += 1;
    }
    let mut tallies: Vec<Tally> = Vec::new();
    let mut positions: HashMap<Address, usize> = HashMap::default();
    let mut total_gas: u64 = 0;
    let mut total_tx_ns: u64 = 0;
    let mut total_block_ns: u64 = 0;
    let mut total_txs: u64 = 0;
    let mut index: usize = 0;
    while index < blocks.len() {
        total_block_ns += blocks[index].best_ns;
        let mut at: usize = 0;
        while at < blocks[index].txs.len() {
            let tx = &blocks[index].txs[at];
            total_gas += tx.gas;
            total_tx_ns += tx.best_ns;
            total_txs += 1;
            let known: Option<usize> = match positions.get(&tx.to) {
                Some(position) => Some(*position),
                None => None,
            };
            let position = match known {
                Some(position) => position,
                None => {
                    tallies.push(Tally { to: tx.to, gas: 0, ns: 0, txs: 0 });
                    positions.insert(tx.to, tallies.len() - 1);
                    tallies.len() - 1
                }
            };
            tallies[position].gas += tx.gas;
            tallies[position].ns += tx.best_ns;
            tallies[position].txs += 1;
            at += 1;
        }
        index += 1;
    }
    println!(
        "window blocks={} txs={} gas={} bad_gas={} bad_root={} misses={} digest={}",
        blocks.len(),
        total_txs,
        total_gas,
        bad_gas,
        bad_root,
        misses,
        hex_string(digest.as_slice())
    );
    println!(
        "txsum ns={} mgas_per_s={} ns_per_gas={}",
        total_tx_ns,
        rate(total_gas, total_tx_ns),
        cost(total_gas, total_tx_ns)
    );
    println!(
        "blocks ns={} mgas_per_s={} ns_per_gas={}",
        total_block_ns,
        rate(total_gas, total_block_ns),
        cost(total_gas, total_block_ns)
    );
    let mut shown: usize = 0;
    while shown < top && shown < tallies.len() {
        let mut best = shown;
        let mut at = shown + 1;
        while at < tallies.len() {
            if tallies[at].gas > tallies[best].gas {
                best = at;
            }
            at += 1;
        }
        tallies.swap(shown, best);
        let tally = &tallies[shown];
        println!(
            "contract {} txs={} gas={} ns={} mgas_per_s={} ns_per_gas={}",
            hex_string(tally.to.as_slice()),
            tally.txs,
            tally.gas,
            tally.ns,
            rate(tally.gas, tally.ns),
            cost(tally.gas, tally.ns)
        );
        shown += 1;
    }
}
