#[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
compile_error!("sidewinder runs on x86-64 Linux only: its store uses io_uring and its JIT emits x86-64 code");

macro_rules! println {
    ($($part:tt)*) => {{
        let _ = std::io::Write::write_fmt(&mut $crate::halt::Console.lock(), format_args!("{}\n", format_args!($($part)*)));
    }};
}

macro_rules! eprintln {
    ($($part:tt)*) => {{
        let _ = std::io::Write::write_fmt(&mut std::io::stderr().lock(), format_args!("{}\n", format_args!($($part)*)));
    }};
}

mod aides;
mod berth;
mod engine;
mod guide;
mod halt;
mod archive;
mod past;
mod history;
mod keeper;
mod l1;
mod memory;
mod metrics;
mod rpc_service;
mod stride;

#[cfg(not(feature = "rattle"))]
#[global_allocator]
static HEAP: granary::Heap = granary::Heap;

use keyed::HashMap;
use std::io::Read;
use std::io::Write;
use std::net::TcpStream;

use elnet::node::parse_enode;
use elnet::{Config, Event, Node};
use ethwire::message::Status;
use evm::AccountInfo;
use evm::Address;
use evm::B256;
use evm::KECCAK_EMPTY;
use executor::Senders;
use node::Backing;
use node::Failure;
use node::Overlay;
use node::BlockReport;
use node::ExecHeader;
use u256::U256;

use guide::{Guide, Shelf, Stop, View};

fn on_turn(every: u64, head: u64) -> bool {
    every == 1 || every > 1 && (head / every) % 2 == 0
}

fn scrub_on(run: &CoilRun, number: u64) -> bool {
    run.scrub_pages > 0 && (run.scrub_alternate == 0 || (number / run.scrub_alternate) % 2 == 0)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn unhex(text: &str) -> Vec<u8> {
    let trimmed = text.trim_start_matches("0x");
    let padded = if trimmed.len() % 2 == 1 { format!("0{}", trimmed) } else { trimmed.to_string() };
    let bytes = padded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index + 1 < bytes.len() {
        out.push(u8::from_str_radix(std::str::from_utf8(&bytes[index..index + 2]).unwrap(), 16).expect("hex"));
        index += 2;
    }
    out
}

type Natives = forge::Compiled<native::BaseNatives, std::sync::Arc<forge::Engine>>;

static FORGE: std::sync::OnceLock<forge::Forge> = std::sync::OnceLock::new();

fn natives_for(config: &chainspec::ChainConfig, timestamp: u64) -> Natives {
    forge::Compiled { inner: native::BaseNatives::for_chain(config, timestamp), engine: FORGE.get().and_then(forge::Forge::engine) }
}

fn report_engine() {
    if let Some(engine) = FORGE.get().and_then(forge::Forge::engine) {
        let tally = engine.tally();
        metrics::compiled(&tally);
        eprintln!("J\tcontracts={}\tfurnished={}\ttraces={}\tbytes={}\trefused={}\tcrowded={}\tused={}\tcompile_us={}\tswaps={}\tkept={}\twakes={}", tally.contracts, tally.furnished, tally.traces, tally.bytes, tally.refused, tally.crowded, tally.used, tally.nanos / 1000, tally.swaps, tally.kept, tally.wakes);
    }
}

const WARM_PAGES: usize = 1 << 23;
const FAR_GOSSIP: u64 = 4096;
const STOP_SIGNALS: [u32; 2] = [sysraw::signal::SIGINT, sysraw::signal::SIGTERM];
const INDEPENDENT: usize = 3;
const PUBLIC_PATIENCE_MS: u64 = 30_000;
const CODE_CACHE: usize = 512 << 20;
const WARM_FIRST: usize = 1 << 18;
const STRIDE_SPARES: usize = 1 << 16;
const STRIDE_GRAIN: usize = 1024;
const MERGE_BREATH: std::time::Duration = std::time::Duration::from_millis(1);

type Book = keyed::HashMap<([u8; 4], u16), (multiaddr::PeerId, u64)>;

fn book_load(path: &str) -> Book {
    let mut book = Book::default();
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return book,
    };
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() != 4 || fields[2].len() % 2 != 0 {
            continue;
        }
        let octets: Vec<u8> = fields[0].split('.').filter_map(|part| part.parse().ok()).collect();
        let port: Option<u16> = fields[1].parse().ok();
        let score: Option<u64> = fields[3].parse().ok();
        let raw: Option<Vec<u8>> = (0..fields[2].len()).step_by(2).map(|at| u8::from_str_radix(&fields[2][at..at + 2], 16).ok()).collect();
        if let (4, Some(port), Some(score), Some(raw)) = (octets.len(), port, score, raw) {
            if let Ok(peer) = multiaddr::PeerId::from_multihash(&raw) {
                book.insert(([octets[0], octets[1], octets[2], octets[3]], port), (peer, score / 2));
            }
        }
    }
    book
}

fn book_ranked(book: &Book) -> Vec<(([u8; 4], u16), multiaddr::PeerId, u64)> {
    let mut ranked: Vec<(([u8; 4], u16), multiaddr::PeerId, u64)> = book.iter().map(|(key, value)| (*key, value.0, value.1)).collect();
    ranked.sort_by(|left, right| right.2.cmp(&left.2).then(left.0.cmp(&right.0)));
    ranked.truncate(32);
    ranked
}

fn book_save(path: &str, book: &Book) {
    let mut text = String::new();
    for ((ip, port), peer, score) in book_ranked(book) {
        if score > 0 {
            text.push_str(&format!("{}.{}.{}.{} {} {} {}\n", ip[0], ip[1], ip[2], ip[3], port, hex(peer.as_bytes()), score));
        }
    }
    let staging = format!("{}.tmp", path);
    if std::fs::write(&staging, text).is_ok() {
        let _ = std::fs::rename(&staging, path);
    }
}

fn unhex32(text: &str) -> [u8; 32] {
    let bytes = unhex(text);
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

static KEEPALIVE_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn start_keepalive(path: String, period_ms: u64, toggle_s: u64) {
    use std::os::unix::fs::{FileExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new().read(true).custom_flags(0x4000).open(&path).expect("keepalive open");
    let pages = file.metadata().expect("keepalive size").len() / 4096;
    std::thread::spawn(move || {
        let mut raw = vec![0u8; 8192];
        let offset = raw.as_ptr().align_offset(4096);
        let mut state = now_ns() | 1;
        let began = now_ns();
        let mut last = 2u64;
        loop {
            let phase = if toggle_s == 0 { 0 } else { ((now_ns() - began) / 1_000_000_000 / toggle_s) % 2 };
            if phase != last {
                KEEPALIVE_ON.store(phase == 0, std::sync::atomic::Ordering::Relaxed);
                eprintln!("I\tkeepalive\ton={}", phase == 0);
                last = phase;
            }
            if phase == 0 && pages > 0 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let _ = file.read_at(&mut raw[offset..offset + 4096], (state % pages) * 4096);
            }
            std::thread::sleep(std::time::Duration::from_millis(period_ms));
        }
    });
}

fn rake_the_heap() {
    let raking = || loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        granary::tidy();
    };
    let _ = std::thread::Builder::new().name("rake".to_string()).spawn(raking).expect("rake thread");
}

fn run_delay(path: &std::path::Path) -> u64 {
    match std::fs::read_to_string(path) {
        Ok(text) => match text.split_whitespace().nth(1) {
            Some(field) => field.parse().unwrap_or(0),
            None => 0,
        },
        Err(_) => 0,
    }
}

fn set_slices(nanos: u64) {
    if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            if let Some(tid) = entry.file_name().to_str().and_then(|name| name.parse::<i32>().ok()) {
                let _ = sysraw::thread::set_sched_slice(tid, nanos);
            }
        }
    }
}

fn run_delays() -> (u64, u64) {
    let main = run_delay(std::path::Path::new("/proc/thread-self/schedstat"));
    let mut all: u64 = 0;
    if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            all += run_delay(&entry.path().join("schedstat"));
        }
    }
    (main, all)
}

fn major_faults(path: &str) -> u64 {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let fields = text.rsplit(')').next().unwrap_or("");
    fields.split_whitespace().nth(9).and_then(|field| field.parse().ok()).unwrap_or(0)
}

fn now_ns() -> u64 {
    sys::time::monotonic_nanos()
}

struct Rpc {
    address: String,
    stream: Option<TcpStream>,
    tag: String,
    codes: HashMap<B256, Vec<u8>>,
    calls: u64,
    nanos: u64,
}

impl Rpc {
    fn exchange(&mut self, body: &str) -> Option<String> {
        if self.stream.is_none() {
            let stream = TcpStream::connect(self.address.as_str()).ok()?;
            stream.set_nodelay(true).ok()?;
            self.stream = Some(stream);
        }
        let stream = self.stream.as_mut()?;
        let request = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            self.address,
            body.len(),
            body
        );
        stream.write_all(request.as_bytes()).ok()?;
        let mut data: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 65536];
        let mut head_end: Option<usize> = None;
        let mut length = 0usize;
        loop {
            if let Some(end) = head_end {
                if data.len() >= end + length {
                    return String::from_utf8(data[end..end + length].to_vec()).ok();
                }
            }
            let got = stream.read(&mut chunk).ok()?;
            if got == 0 {
                return None;
            }
            data.extend_from_slice(&chunk[0..got]);
            if head_end.is_none() {
                if let Some(at) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&data[0..at]).to_ascii_lowercase();
                    let line = head.split("\r\n").find(|line| line.starts_with("content-length:"))?;
                    length = line["content-length:".len()..].trim().parse().ok()?;
                    head_end = Some(at + 4);
                }
            }
        }
    }

    fn call(&mut self, method: &str, params: &str) -> String {
        let started = now_ns();
        let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\",\"params\":[{}]}}", method, params);
        let mut attempt = 0;
        loop {
            match self.exchange(&body) {
                Some(text) => {
                    self.calls += 1;
                    self.nanos += now_ns() - started;
                    if text.contains("\"error\"") {
                        panic!("rpc {} {} failed: {}", method, params, text);
                    }
                    return text;
                }
                None => {
                    self.stream = None;
                    attempt += 1;
                    if attempt > 5 {
                        panic!("rpc {} unreachable", method);
                    }
                }
            }
        }
    }

    fn text_field(text: &str, name: &str) -> String {
        let marker = format!("\"{}\":\"", name);
        let at = text.find(&marker).expect("field") + marker.len();
        let end = text[at..].find('"').expect("field end") + at;
        text[at..end].to_string()
    }

    fn result(&mut self, method: &str, params: &str) -> String {
        let text = self.call(method, params);
        Rpc::text_field(&text, "result")
    }
}

impl Backing for Rpc {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        let params = format!("\"0x{}\",\"{}\"", hex(address), self.tag);
        let balance = U256::from_be_bytes(&unhex32(&self.result("eth_getBalance", &params)));
        let nonce_word = unhex32(&self.result("eth_getTransactionCount", &params));
        let mut nonce_bytes = [0u8; 8];
        nonce_bytes.copy_from_slice(&nonce_word[24..32]);
        let nonce = u64::from_be_bytes(nonce_bytes);
        let code = unhex(&self.result("eth_getCode", &params));
        if code.is_empty() && nonce == 0 && balance.is_zero() {
            return None;
        }
        let code_hash = if code.is_empty() { KECCAK_EMPTY } else { keccak::keccak256(&code) };
        if !code.is_empty() {
            self.codes.insert(code_hash, code);
        }
        Some(AccountInfo { balance, nonce, code_hash })
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        let params = format!("\"0x{}\",\"0x{}\",\"{}\"", hex(address), hex(&slot.to_be_bytes()), self.tag);
        U256::from_be_bytes(&unhex32(&self.result("eth_getStorageAt", &params)))
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        match self.codes.get(code_hash) {
            Some(code) => code.clone(),
            None => panic!("code {} was never loaded through an account", hex(code_hash)),
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        let text = self.call("eth_getBlockByNumber", &format!("\"0x{:x}\",false", number));
        unhex32(&Rpc::text_field(&text, "hash"))
    }
}

#[derive(Clone)]
struct Item {
    number: u64,
    hash: B256,
    parent_hash: B256,
    header: Vec<u8>,
    body: Vec<u8>,
    transaction_count: usize,
    received_ms: u64,
    slot_ms: u64,
    vouched: bool,
    supplier: u64,
}

fn sender_key(hash: &B256) -> u64 {
    u64::from_le_bytes([hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7]])
}

struct CoilRun {
    store: coil::Store,
    roots: rootd::RootState,
    hashes: HashMap<u64, B256>,
    stamps: HashMap<u64, u64>,
    headers: HashMap<u64, Vec<u8>>,
    engine: bool,
    persist: String,
    persist_every: u64,
    last_persist: u64,
    persisted_lsn: u64,
    persisted_at: u64,
    rewind_crash: u32,
    persist_nanos: u64,
    persists: u64,
    persisted_pages: u64,
    persist_thread: Option<std::thread::JoinHandle<Result<(u64, rootd::PersistJob), String>>>,
    persist_background_nanos: u64,
    persist_rate: u64,
    persist_alternate: bool,
    persist_hurry: std::sync::Arc<std::sync::atomic::AtomicBool>,
    persist_join_nanos: u64,
    persist_split: [u64; 3],
    persist_step_nanos: u64,
    persist_step_longest: u64,
    persist_begin_longest: u64,
    persist_most_held: u64,
    persist_wait_nanos: u64,
    persist_early: u64,
    persist_block: u64,
    saved_whole: u64,
    hashes_from: u64,
    far_behind: bool,
    changes: coil::ChangeSet,
    account_reads: u64,
    storage_reads: u64,
    code_reads: u64,
    commit_nanos: u64,
    root_nanos: u64,
    miss_kinds: [u64; 6],
    exec_settle_mark: u64,
    reads_repeated: u64,
    phase: [u64; 7],
    block_work: [u64; 7],
    block_time: [u64; 5],
    block_ck: u8,
    tick_origin: (u64, u64),
    run_delays: (u64, u64),
    warm_rest: Vec<u64>,
    warm_at: usize,
    warm_began: u64,
    miss_mix: HashMap<Address, [u64; 4]>,
    sieve_step: usize,
    sieve_nanos: u64,
    sieve_toggle_s: u64,
    root_hints: u64,
    scouts: u64,
    block_scouts: sched::ScoutStats,
    root_reads: u64,
    parallel_toggle_s: u64,
    patience: u32,
    patience_toggle_s: u64,
    patience_alternate: bool,
    patience_on: bool,
    runahead: bool,
    runahead_alternate: bool,
    commit_split: [u64; 4],
    lane_settle: u64,
    block_settled: u32,
    runahead_on: bool,
    block_ahead: sched::AheadStats,
    block_lines: bool,
    slice_nanos: u64,
    slice_alternate: bool,
    slice_on: bool,
    parallel_set: usize,
    parallel_alternate: usize,
    sieve_on: bool,
    sieve_epoch: u64,
    probe_rounds: u32,
    probe_passes: u64,
    probe_misses: u64,
    probe_nanos: u64,
    prewarm: usize,
    mirror: follow::CodeMirror,
    prewarm_stats: [u64; 9],
    prewarm_rounds: u32,
    exec_settle_nanos: u64,
    root_settle_nanos: u64,
    codes: node::CodeCache,
    parallel: usize,
    parked: std::sync::Arc<sched::Parked>,
    crew: sched::Crew<sched::Parked, sched::OwnedNatives<Natives>>,
    warm_head: std::sync::Arc<std::sync::atomic::AtomicU64>,
    outriders: usize,
    warm_jobs: Option<std::sync::mpsc::Sender<WarmJob>>,
    warm_sent: u64,
    lookahead: u64,
    capture: Option<std::fs::File>,
    par_blocks: u64,
    par_executions: u64,
    par_phases: [u64; 4],
    stride_phases: [u64; 4],
    window_slots: usize,
    overlap: bool,
    split_caches: bool,
    quarters: Option<berth::Quarters>,
    beside: Option<std::sync::Arc<follow::Beside>>,
    beside_nanos: u64,
    idle_roots: Option<rootd::RootState>,
    par_fallbacks: u64,
    par_rounds: u64,
    block_rounds: u64,
    par_aborts: u64,
    par_led: u64,
    conflicts: keyed::HashMap<(Address, Option<[u8; 32]>, u8, u8), u64>,
    par_deferred: u64,
    par_nanos: u64,
    par_worked_nanos: u64,
    par_waits: u64,
    par_wait_nanos: u64,
    par_inflight: u64,
    par_polls: u64,
    par_inflight_nanos: u64,
    par_polled_nanos: u64,
    miss_profile: bool,
    profile: MissProfile,
    divergences: u64,
    roots_dirty: bool,
    proof_files: Option<std::sync::Arc<past::Past>>,
    relaid: follow::RelaidCheck,
    relaid_nanos: u64,
    relaid_segments: u64,
    scrubber: Option<follow::Scrubber>,
    scrub_pages: u64,
    scrub_alternate: u64,
    faults: (u64, u64),
    scrub_cap: u64,
    scrub_window_ns: u64,
    committed_at: u64,
}

fn process_usage() -> (u64, u64, u64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let fields: Vec<&str> = stat.rsplit_once(')').map(|(_, rest)| rest.split_whitespace().collect()).unwrap_or_default();
    if fields.len() <= 13 {
        return (0, 0, 0, 0);
    }
    let number = |index: usize| fields[index].parse::<u64>().unwrap_or(0);
    (number(11) * 10, number(12) * 10, number(7), number(9))
}

fn failure_label(failure: Failure) -> String {
    match failure {
        Failure::Body => "body undecodable".to_string(),
        Failure::Execution(error) => format!("execution error tx {} {:?}", error.transaction_index, error.error),
    }
}

struct GenesisStart {
    chain: &'static chainspec::ChainConfig,
    header: Vec<u8>,
    hash: B256,
    timestamp: u64,
    base: String,
    overlay: String,
    roots: String,
    hashes: String,
}

fn persisted_head(persist: &str) -> Option<(u64, B256, u64)> {
    let number = rootd::RootState::persisted_block(persist.as_bytes()).unwrap_or_else(|error| halt::stop(&format!("persisted state {} cannot be read: {:?}", persist, error)))?;
    let text = std::fs::read_to_string(format!("{}.hashes", persist)).unwrap_or_else(|error| halt::stop(&format!("{}.hashes, which names the saved blocks, cannot be read: {}", persist, error)));
    let line = text.lines().find(|line| line.split(' ').next() == Some(number.to_string().as_str())).unwrap_or_else(|| halt::stop(&format!("persisted block {} is missing from {}.hashes", number, persist)));
    let mut parts = line.split(' ').skip(1);
    let hash = parts.next().unwrap_or_else(|| halt::stop(&format!("persisted block {} in {}.hashes has no hash", number, persist)));
    let stamp = parts.next().and_then(|value| value.parse().ok()).unwrap_or_else(|| halt::stop(&format!("persisted block {} in {}.hashes has no timestamp", number, persist)));
    Some((number, unhex32(hash), stamp))
}

fn persisted_header(persist: &str, number: u64, hash: &B256) -> Option<Vec<u8>> {
    let text = std::fs::read_to_string(format!("{}.head", persist)).ok()?;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(at) = parts.next().and_then(|word| word.parse::<u64>().ok()) else { continue };
        if at != number {
            continue;
        }
        let Some(encoded) = parts.next() else { continue };
        let raw = unhex(encoded);
        if keccak::keccak256(raw.as_slice()) == *hash {
            return Some(raw);
        }
    }
    None
}

fn write_atomic(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let staging = format!("{}.tmp", path);
    {
        let mut file = std::fs::File::create(&staging)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&staging, path)?;
    sync_directory(path)
}

fn clear_unfinished(datadir: &str) {
    let names: Vec<String> = std::fs::read_dir(datadir).expect("datadir").filter_map(|entry| entry.ok()).filter_map(|entry| entry.file_name().into_string().ok()).collect();
    if names.iter().any(|name| name.starts_with("head.")) {
        halt::stop(&format!("{} holds blocks but its genesis file \"hashes\" is missing", datadir));
    }
    for name in names.iter().filter(|name| ["base.", "live.", "roots."].iter().any(|kind| name.starts_with(kind)) || *name == "roots" || *name == "hashes.tmp" || *name == "chain_id" || *name == "chain_id.tmp") {
        println!("I\tgenesis\tunfinished\t{}\tremoved", name);
        std::fs::remove_file(format!("{}/{}", datadir, name)).expect("unfinished genesis file");
    }
}

fn claim(paths: &[&str]) {
    use std::os::unix::fs::MetadataExt;
    let mut held: Vec<(u64, u64)> = Vec::new();
    for path in paths {
        let name = if path.is_empty() { "." } else { path };
        let found = std::fs::metadata(name).unwrap_or_else(|error| halt::stop(&format!("the data directory {} cannot be used: {}", name, error)));
        if held.contains(&(found.dev(), found.ino())) {
            continue;
        }
        held.push((found.dev(), found.ino()));
        let text = [name.as_bytes(), b"\0"].concat();
        let taken = sysraw::file::openat(sys::numbers::AT_FDCWD, &text, sys::numbers::O_RDONLY | sys::numbers::O_DIRECTORY | sys::numbers::O_CLOEXEC, 0).and_then(sysraw::file::lock_alone);
        match taken {
            Ok(true) => {}
            Ok(false) => halt::stop(&format!("another node is using {}: stop it first, or give this one a directory of its own", name)),
            Err(errno) => halt::stop(&format!("the data directory {} cannot be locked: {}", name, std::io::Error::from_raw_os_error(errno.0))),
        }
    }
}

fn directory_of(prefix: &str) -> &str {
    prefix.rsplit_once('/').map_or("", |(directory, _)| if directory.is_empty() { "/" } else { directory })
}

fn beside(home: Option<&str>, name: &str) -> String {
    match home {
        None => String::new(),
        Some("") => String::from(name),
        Some(home) => format!("{}/{}", home, name),
    }
}

fn genesis_start(path: &str, datadir: &str, block_time: u64) -> GenesisStart {
    let text = std::fs::read(path).expect("genesis file");
    let genesis = genesis::decode(text.as_slice()).expect("genesis json");
    let header = genesis.encoded_header();
    let hash = keccak::keccak256(header.as_slice());
    let base = format!("{}/base", datadir);
    let overlay = format!("{}/live", datadir);
    let roots = format!("{}/roots", datadir);
    let hashes = format!("{}/hashes", datadir);
    let chain_file = format!("{}/chain_id", datadir);
    if !std::path::Path::new(&hashes).exists() {
        clear_unfinished(datadir);
        let mut config = coil::Config::new();
        config.pool_pages = 1 << 14;
        config.backing = sysraw::PageBacking::Transparent;
        let mut store = coil::Store::create(base.as_bytes(), config).expect("genesis store");
        let mut changes = coil::ChangeSet::new();
        for account in genesis.accounts.iter() {
            let code_hash = if account.code.is_empty() { KECCAK_EMPTY } else { keccak::keccak256(account.code.as_slice()) };
            if !account.code.is_empty() {
                changes.add_code(&code_hash, account.code.as_slice());
            }
            changes.set_account(&account.address, &coil::AccountValue { nonce: account.nonce, balance: account.balance, code_hash, storage_root: coil::EMPTY_STORAGE_ROOT });
            for (slot, value) in account.storage.iter() {
                changes.set_slot(&account.address, slot, U256::from_be_bytes(value));
            }
        }
        let mut root_config = rootd::Config::new();
        root_config.arena_bytes = 1 << 30;
        root_config.backing = sysraw::PageBacking::Transparent;
        let mut roots_state = rootd::RootState::empty(root_config).expect("genesis rootd");
        let root = roots_state.apply(&mut store, &mut changes, 0).expect("genesis root");
        assert_eq!(root, genesis::state_root(genesis.accounts.as_slice()), "rootd genesis root disagrees with the trie");
        store.commit(&coil::BlockInfo { number: 0, hash, parent_hash: [0u8; 32] }, &mut changes).expect("genesis commit");
        store.checkpoint().expect("genesis checkpoint");
        roots_state.save(roots.as_bytes()).expect("genesis rootd save");
        drop(store);
        write_atomic(&chain_file, format!("{}\n", genesis.config.chain_id).as_bytes()).expect("chain_id file");
        write_atomic(&hashes, format!("0 {} {}\n", hex(&hash), genesis.timestamp).as_bytes()).expect("hashes file");
        println!("I\tgenesis\tinitialized\t0x{}\troot=0x{}\taccounts={}", hex(&hash), hex(&root), genesis.accounts.len());
    } else {
        let saved = std::fs::read_to_string(&hashes).unwrap_or_else(|error| halt::stop(&format!("{} cannot be read: {}", hashes, error)));
        let found = saved.lines().find(|line| line.split_whitespace().next() == Some("0")).and_then(|line| line.split_whitespace().nth(1)).map(unhex32);
        match found {
            Some(existing) if existing == hash => {}
            Some(existing) => halt::stop(&format!("{} belongs to genesis 0x{}, not 0x{}", datadir, hex(&existing), hex(&hash))),
            None => halt::stop(&format!("{} has no genesis line", hashes)),
        }
        if std::path::Path::new(&chain_file).exists() {
            let saved_chain = std::fs::read_to_string(&chain_file).ok().and_then(|text| text.trim().parse::<u64>().ok());
            match saved_chain {
                Some(existing) if existing == genesis.config.chain_id => {}
                Some(existing) => halt::stop(&format!("{} belongs to chain {}, not {}", datadir, existing, genesis.config.chain_id)),
                None => halt::stop(&format!("{} cannot be parsed", chain_file)),
            }
        }
    }
    let chain = match chainspec::chain_config_by_id(genesis.config.chain_id) {
        Some(known) => {
            assert_eq!(hash, known.genesis_l2_hash, "the genesis file does not hash to this chain's genesis block");
            known
        }
        None => {
            let mut config = genesis.config;
            config.block_time = block_time;
            Box::leak(Box::new(config))
        }
    };
    GenesisStart { chain, header, hash, timestamp: genesis.timestamp, base, overlay, roots, hashes }
}

fn coil_open(snapshot: &str, overlay: &str, roots: &str, persist: &str, pool_mb: usize, arena_mb: usize, probe_rounds: u32, background: bool, sieve_mb: usize, value_mb: usize, checkpoint_pages: usize, memo_mb: usize, root_lanes: usize, pace: coil::Pace, undo_blocks: usize) -> CoilRun {
    let mut config = coil::Config::new();
    if undo_blocks > 0 {
        config.undo_blocks = undo_blocks;
    }
    config.checkpoint_pace = pace;
    config.pool_pages = pool_mb << 8;
    config.checkpoint_background = background;
    config.sieve_bytes = sieve_mb << 20;
    (config.hot_account_sets, config.hot_slot_sets) = coil::hot::HotCache::sets_within(value_mb << 20);
    if checkpoint_pages > 0 {
        config.checkpoint_dirty_pages = checkpoint_pages;
    }
    config.backing = sysraw::PageBacking::Transparent;
    config.till = true;
    let started = now_ns();
    let mut store = coil::Store::open_overlay(snapshot.as_bytes(), overlay.as_bytes(), config).unwrap_or_else(|error| match error {
        coil::Error::OldStoreSyncOrImportAgain => halt::stop(&format!("the store at {} is in a format this version does not read: sync again, or import again", snapshot)),
        other => halt::stop(&format!("coil overlay cannot be opened: {:?}", other)),
    });
    store.record_relaid(true);
    let opened = now_ns();
    let mut root_config = rootd::Config::new();
    root_config.arena_bytes = arena_mb << 20;
    root_config.memo_bytes = memo_mb << 20;
    root_config.root_lanes = root_lanes;
    root_config.grow_beside = true;
    root_config.backing = sysraw::PageBacking::Transparent;
    root_config.account_hint = 733_000_000;
    let resumed = !persist.is_empty() && rootd::RootState::has_persisted(persist.as_bytes()).expect("rootd persisted state");
    let manifest: Vec<u64> = if persist.is_empty() {
        Vec::new()
    } else {
        std::fs::read(format!("{}.warm", persist)).unwrap_or_default().chunks_exact(8).map(|word| u64::from_le_bytes(word.try_into().unwrap())).collect()
    };
    let (mut roots, warm_report, sieve_image) = std::thread::scope(|scope| {
        let sieve_reader = scope.spawn(move || {
            let began = now_ns();
            let image = if sieve_mb > 0 { coil::sieve::read_image(overlay.as_bytes()).unwrap_or(None) } else { None };
            (image, (now_ns() - began) / 1_000_000)
        });
        let loader = scope.spawn(move || {
            if resumed {
                rootd::RootState::resume(persist.as_bytes(), root_config).expect("rootd persisted state")
            } else {
                rootd::RootState::load(roots.as_bytes(), root_config).expect("rootd snapshot")
            }
        });
        let began = now_ns();
        let values = store.restore_values().expect("coil values");
        println!("I\tvalues_restored\taccounts={}\tslots={}\tms={}", values.0, values.1, (now_ns() - began) / 1_000_000);
        let began = now_ns();
        let warmed = store.prewarm(&manifest[..manifest.len().min(WARM_FIRST)]).expect("coil prewarm");
        let warm_report = (manifest.len(), warmed, (now_ns() - began) / 1_000_000);
        (loader.join().expect("rootd loader"), warm_report, sieve_reader.join().expect("sieve reader"))
    });
    println!("I\twarm\tmanifest={}\tprefetched={}\tms={}", warm_report.0, warm_report.1, warm_report.2);
    roots.merge_pages(MERGE_BREATH);
    let (sieve_image, sieve_read_ms) = sieve_image;
    let sieve_found = sieve_image.as_ref().map(|image| (image.filters.len(), image.bytes(), image.begun.as_ref().map_or(0, |build| build.reached()))).unwrap_or((0, 0, 0));
    let sieve_restored = match sieve_image {
        Some(image) => store.restore_sieve(image),
        None => 0,
    };
    println!("I\tsieve_restore\tfound={}\tbytes={}\trestored={}\tms={}\tbegun_at={}", sieve_found.0, sieve_found.1, sieve_restored, sieve_read_ms, sieve_found.2);
    let split = store.open_nanos();
    println!("I\topen_split\tcode_ms={}\tpool_ms={}\tlayer_ms={}\treplay_ms={}\tcover={}", split[0] / 1_000_000, split[1] / 1_000_000, split[2] / 1_000_000, split[3] / 1_000_000, store.cover_loaded() as u8);
    let loaded = now_ns();
    let head = store.head().number;
    if head < roots.block() {
        halt::stop(&format!("coil head {} is behind rootd {}", head, roots.block()));
    }
    while store.head().number > roots.block() {
        store.unwind().unwrap_or_else(|error| halt::stop(&format!("coil unwind to rootd block {}: {:?}", roots.block(), error)));
    }
    println!(
        "I	coil	head	{}	roots_block	{}	resumed	{}	unwound	{}	open_ms	{}	roots_ms	{}",
        store.head().number,
        roots.block(),
        resumed,
        head - roots.block(),
        (opened - started) / 1_000_000,
        (loaded - opened) / 1_000_000
    );
    let (user, system, minor, major) = process_usage();
    println!("I\topen_cpu_ms\tuser={} sys={} minflt={} majflt={}", user, system, minor, major);
    let block = roots.block();
    let persisted_lsn = store.lsn();
    let parked = std::sync::Arc::new(sched::Parked::new());
    CoilRun {
        store,
        roots,
        hashes: HashMap::default(),
        stamps: HashMap::default(),
        headers: HashMap::default(),
        engine: false,
        persist: persist.to_string(),
        rewind_crash: 0,
        persist_every: 512,
        last_persist: block,
        persisted_lsn,
        persisted_at: now_ns(),
        persist_nanos: 0,
        persists: 0,
        persisted_pages: 0,
        persist_thread: None,
        persist_rate: 0,
        persist_alternate: false,
        persist_hurry: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        persist_background_nanos: 0,
        persist_join_nanos: 0,
        persist_split: [0u64; 3],
        persist_step_nanos: 0,
        persist_step_longest: 0,
        persist_begin_longest: 0,
        persist_most_held: 0,
        persist_wait_nanos: 0,
        persist_early: 0,
        persist_block: block,
        saved_whole: block,
        hashes_from: block,
        far_behind: false,
        changes: coil::ChangeSet::new(),
        account_reads: 0,
        storage_reads: 0,
        code_reads: 0,
        commit_nanos: 0,
        root_nanos: 0,
        miss_kinds: [0u64; 6],
        exec_settle_mark: 0,
        reads_repeated: 0,
        phase: [0u64; 7],
        block_work: [0u64; 7],
        block_time: [0u64; 5],
        block_ck: 0,
        tick_origin: (coil::pool::ticks(), sys::time::monotonic_nanos()),
        run_delays: run_delays(),
        warm_rest: manifest.get(WARM_FIRST..).map(|rest| rest.to_vec()).unwrap_or_default(),
        warm_at: 0,
        warm_began: now_ns(),
        miss_mix: HashMap::default(),
        sieve_step: 16,
        sieve_nanos: 0,
        sieve_toggle_s: 0,
        root_hints: 1,
        scouts: 1,
        block_scouts: sched::ScoutStats::NONE,
        root_reads: 0,
        parallel_toggle_s: 0,
        patience: 0,
        patience_toggle_s: 0,
        patience_alternate: false,
        patience_on: false,
        runahead: false,
        runahead_alternate: false,
        commit_split: [0; 4],
        lane_settle: 0,
        block_settled: 0,
        runahead_on: false,
        block_ahead: sched::AheadStats::none(),
        block_lines: false,
        slice_nanos: 0,
        slice_alternate: false,
        slice_on: false,
        parallel_set: 0,
        parallel_alternate: 0,
        sieve_on: true,
        sieve_epoch: now_ns(),
        probe_rounds,
        probe_passes: 0,
        probe_misses: 0,
        probe_nanos: 0,
        prewarm: 0,
        mirror: follow::CodeMirror::new(4096),
        prewarm_stats: [0u64; 9],
        prewarm_rounds: 3,
        exec_settle_nanos: 0,
        root_settle_nanos: 0,
        parallel: 0,
        parked: parked.clone(),
        crew: sched::Crew::new(parked),
        warm_head: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        outriders: 0,
        warm_jobs: None,
        warm_sent: 0,
        lookahead: 0,
        capture: None,
        par_blocks: 0,
        par_executions: 0,
        par_phases: [0u64; 4],
        stride_phases: [0u64; 4],
        window_slots: 1 << 16,
        overlap: true,
        split_caches: false,
        quarters: None,
        beside: None,
        beside_nanos: 0,
        idle_roots: None,
        par_fallbacks: 0,
        par_rounds: 0,
        block_rounds: 0,
        par_aborts: 0,
        par_led: 0,
        conflicts: keyed::HashMap::default(),
        par_deferred: 0,
        par_nanos: 0,
        par_worked_nanos: 0,
        par_waits: 0,
        par_wait_nanos: 0,
        par_inflight: 0,
        par_polls: 0,
        par_inflight_nanos: 0,
        par_polled_nanos: 0,
        miss_profile: false,
        profile: MissProfile { blocks: 0, total: 0, worst: 0, heavy_blocks: 0, single_tx_share: 0, trace: None },
        codes: node::CodeCache::new(CODE_CACHE),
        divergences: 0,
        roots_dirty: false,
        proof_files: None,
        relaid: follow::RelaidCheck::new(),
        relaid_nanos: 0,
        relaid_segments: 0,
        scrubber: None,
        scrub_pages: 0,
        scrub_alternate: 0,
        faults: (0, 0),
        scrub_cap: 0,
        scrub_window_ns: 0,
        committed_at: 0,
    }
}

fn sync_directory(name: &str) -> std::io::Result<()> {
    let parent = std::path::Path::new(name).parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    std::fs::File::open(parent)?.sync_all()
}

fn persist_join(run: &mut CoilRun) {
    if let Some(handle) = run.persist_thread.take() {
        let waited = now_ns();
        run.roots.persist_hand_over();
        run.persist_hurry.store(true, std::sync::atomic::Ordering::Release);
        let (nanos, job) = handle.join().unwrap_or_else(|_| halt::stop("the thread that saves the state root died")).unwrap_or_else(|error| halt::stop(&format!("saving the state root failed: {}", error)));
        run.persisted_pages += job.pages() as u64;
        run.persist_most_held = run.persist_most_held.max(job.most_held() as u64);
        run.persist_wait_nanos += job.waited_nanos();
        run.persist_early += job.kept_early();
        run.roots.persist_settle(job).unwrap_or_else(|error| halt::stop(&format!("saving the state root failed: {:?}", error)));
        run.saved_whole = run.persist_block;
        run.persist_background_nanos += nanos;
        run.persist_join_nanos += now_ns() - waited;
    }
}

const GROW_NANOS: u64 = 2_000_000;
const GROW_AT_ONCE_SECONDS: u64 = 60;

fn coil_grow(run: &mut CoilRun, timestamp: u64) -> Result<(), String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|since| since.as_secs()).unwrap_or(0);
    run.far_behind = now > timestamp + GROW_AT_ONCE_SECONDS;
    if run.roots.growing() == 0 {
        return Ok(());
    }
    let budget = if run.far_behind { u64::MAX } else { GROW_NANOS };
    match run.roots.advance(&mut run.store, budget) {
        Ok(_) => Ok(()),
        Err(error) => {
            run.roots_dirty = true;
            Err(format!("growing a trie {:?}", error))
        }
    }
}

const PROOFS_PATIENCE: std::time::Duration = std::time::Duration::from_secs(30);
const PERSIST_NANOS: u64 = 60_000_000_000;

fn persist_due(run: &CoilRun, number: u64, single: bool) -> bool {
    let undone_by = (run.store.lsn() - run.persisted_lsn).saturating_mul(2);
    number.saturating_sub(run.last_persist) >= run.persist_every && (single || run.last_persist == 0 || now_ns() - run.persisted_at >= PERSIST_NANOS || undone_by >= run.store.undo_ring() as u64)
}

fn coil_persist(run: &mut CoilRun, background: bool) {
    if run.roots_dirty || run.roots.block() > run.store.head().number {
        persist_join(run);
        eprintln!("I\tpersist_skipped\troots_block={}\tcoil_head={}\tdirty={}", run.roots.block(), run.store.head().number, run.roots_dirty as u8);
        return;
    }
    if run.persist.is_empty() || run.last_persist == run.roots.block() {
        persist_join(run);
        return;
    }
    persist_join(run);
    let began = now_ns();
    let block = run.roots.block();
    let mut numbers: Vec<u64> = run.hashes.keys().copied().collect();
    numbers.sort();
    let mut text = String::new();
    for number in numbers {
        text.push_str(&format!("{} 0x{} {}\n", number, hex(&run.hashes[&number]), run.stamps.get(&number).copied().unwrap_or(0)));
    }
    let mut head_text = String::new();
    for number in [run.saved_whole, block] {
        if number == block && block == run.saved_whole && !head_text.is_empty() {
            continue;
        }
        if let Some(raw) = run.headers.get(&number) {
            head_text.push_str(&format!("{} {}\n", number, hex(raw.as_slice())));
        }
    }
    let name = format!("{}.hashes", run.persist);
    let head_name = format!("{}.head", run.persist);
    let text_done = now_ns();
    let wal = run.store.wal_handle();
    let synced = now_ns();
    let safe_on_disk = move || -> Result<(), String> {
        wal.sync().map_err(|error| format!("coil wal sync {:?}", error))?;
        write_atomic(&name, text.as_bytes()).map_err(|error| format!("hashes file {}", error))?;
        if !head_text.is_empty() {
            write_atomic(&head_name, head_text.as_bytes()).map_err(|error| format!("head file {}", error))?;
        }
        Ok(())
    };
    let mut job = run.roots.persist_begin(run.persist.as_bytes()).expect("rootd persist");
    run.persist_split[0] += text_done - began;
    run.persist_split[1] += synced - text_done;
    run.persist_split[2] += now_ns() - synced;
    let rate = if background && (!run.persist_alternate || run.persists % 2 == 0) { run.persist_rate } else { 0 };
    let hurry = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(run.far_behind));
    run.persist_hurry = hurry.clone();
    let lull = run.store.lull();
    run.persist_begin_longest = run.persist_begin_longest.max(now_ns() - began);
    eprintln!("I\tpersist_begin\tblock={}\tpages={}\tsync_ms={}\tbegin_us={}\trate_mb_s={}", block, job.pages(), (synced - text_done) / 1_000_000, (now_ns() - synced) / 1_000, rate >> 20);
    run.last_persist = run.roots.block();
    run.persist_block = block;
    run.persisted_lsn = run.store.lsn();
    run.persisted_at = now_ns();
    run.persists += 1;
    let proof_files = run.proof_files.clone().zip(run.hashes.get(&block).copied());
    let far = run.quarters.as_ref().map(berth::Quarters::far);
    let work = move || -> Result<(u64, rootd::PersistJob), String> {
        far.iter().for_each(berth::Far::go);
        let started = now_ns();
        safe_on_disk()?;
        let mut proofs_kept = "-";
        let settle_proofs = || {
            if let Some((files, hash)) = proof_files {
                proofs_kept = if files.settle(block, &hash, PROOFS_PATIENCE) { "1" } else { "0" };
            }
        };
        job.run_then(rate, &hurry, &lull, settle_proofs).map_err(|error| format!("{:?}", error))?;
        eprintln!("I\tpersist_done\tblock={}\tproofs_kept={}\tms={}\thurried={}\twait_ms={}\tearly_pages={}", block, proofs_kept, (now_ns() - started) / 1_000_000, hurry.load(std::sync::atomic::Ordering::Acquire) as u8, job.waited_nanos() / 1_000_000, job.kept_early());
        Ok((now_ns() - started, job))
    };
    run.persist_thread = Some(std::thread::spawn(work));
    if !background {
        persist_join(run);
    }
    run.persist_nanos += now_ns() - began;
}

const PERSIST_STEP_PAGES: usize = 512;
const PERSIST_STEP_PAGES_BEHIND: usize = 4096;

fn persist_step(run: &mut CoilRun) {
    if run.persist_thread.is_some() && run.roots.persisting() {
        let began = now_ns();
        run.roots.persist_step(if run.far_behind { PERSIST_STEP_PAGES_BEHIND } else { PERSIST_STEP_PAGES });
        let took = now_ns() - began;
        run.persist_step_nanos += took;
        run.persist_step_longest = run.persist_step_longest.max(took);
    }
    if run.persist_thread.as_ref().is_some_and(|handle| handle.is_finished()) {
        persist_join(run);
    }
}

fn coil_finish(run: &mut CoilRun) {
    print_run_stats(run);
    let stats = run.store.stats();
    println!("F\tcoil_pages\treads={} hits={} misses={} writes={} waits={} prefetches={} settle_ms={} checkpoints={} journal_pages={} start_ms={} start_copy_ms={} join_ms={}", stats.page_reads, stats.page_hits, stats.page_misses, stats.page_writes, stats.page_waits, stats.page_prefetches, stats.settle_nanos / 1_000_000, stats.checkpoints, stats.journal_pages, stats.start_nanos / 1_000_000, stats.start_copy_nanos / 1_000_000, stats.checkpoint_join_nanos / 1_000_000);
    run.store.checkpoint_settle().expect("coil checkpoint settle");
    let final_began = now_ns();
    run.store.checkpoint().expect("coil final checkpoint");
    run.store.checkpoint_settle().expect("coil checkpoint settle");
    println!("F\theap\tsmall_mb={}\tlarge_mb={}\tidle_mb={}\treturned_mb={}", granary::reserved_bytes() >> 20, granary::held_bytes() >> 20, granary::idle_bytes() >> 20, granary::returned_bytes() >> 20);
    println!("F\tfinal_checkpoint_ms\t{}", (now_ns() - final_began) / 1_000_000);
    run.store.sync().expect("coil sync");
    let cover_began = now_ns();
    let cover = run.store.save_cover().expect("coil cover");
    println!("F\tcover_saved\t{}\tms={}", cover as u8, (now_ns() - cover_began) / 1_000_000);
    let sieve_began = now_ns();
    let sieve_saved = run.store.save_sieve().expect("coil sieve save");
    println!("F\tsieve_saved\tfilters={}\tms={}", sieve_saved, (now_ns() - sieve_began) / 1_000_000);
    let values_began = now_ns();
    let values = run.store.save_values().expect("coil values save");
    println!("F\tvalues_saved\taccounts={}\tslots={}\tms={}", values.0, values.1, (now_ns() - values_began) / 1_000_000);
    if let Some(scrubber) = run.scrubber.as_mut() {
        let findings = scrubber.drain();
        scrub_confirm(run, findings);
        if let Some(scrubber) = run.scrubber.as_ref() {
            let t = scrubber.totals;
            println!("F\tscrub\tsteps={} pages={} accounts={} storage_accounts={} slots={} big={} big_done={} unstable={} orphans={} passes={}", scrubber.steps, t.pages, t.accounts, t.storage_accounts, t.slots, t.big_started, t.big_done, t.unstable, t.orphans, run.store.scrub_passes());
        }
        if !run.persist.is_empty() {
            let (next, passes) = run.store.scrub_cursor();
            let mut bytes = next.to_vec();
            bytes.extend_from_slice(&passes.to_le_bytes());
            let staging = format!("{}.scrub.tmp", run.persist);
            if std::fs::write(&staging, bytes).is_ok() {
                let _ = std::fs::rename(&staging, format!("{}.scrub", run.persist));
            }
        }
    }
    if !run.persist.is_empty() {
        let mut pages = run.store.warm_pages();
        pages.truncate(WARM_PAGES);
        let mut bytes = Vec::with_capacity(pages.len() * 8);
        for page in pages.iter() {
            bytes.extend_from_slice(&page.to_le_bytes());
        }
        let staging = format!("{}.warm.tmp", run.persist);
        if std::fs::write(&staging, bytes).is_ok() {
            let _ = std::fs::rename(&staging, format!("{}.warm", run.persist));
        }
        println!("F\twarm_saved\tpages={}", pages.len());
    }
}

fn poll_failed(told_at: &mut u64, error: sys::Errno) {
    if now_ns() - *told_at > 10_000_000_000 {
        *told_at = now_ns();
        println!("E\tnetwork_poll\t{}", halt::explain(&format!("Io({})", error.0)));
    }
}

struct WarmJob {
    number: u64,
    header: ExecHeader,
    body: Vec<u8>,
    senders: Option<Vec<Address>>,
}

fn warm_ahead(run: &mut CoilRun, pending: &Shelf, recovery: &mut node::Recovery, next_number: u64) {
    if let Some(jobs) = run.warm_jobs.as_ref() {
        let mut ahead = next_number + 1;
        while ahead <= next_number + run.lookahead {
            if ahead > run.warm_sent {
                let found = match pending.at(ahead).first() {
                    Some(item) => match node::parse_header(item.header.as_slice()) {
                        Some(parsed) => Some((parsed, item.body.clone(), sender_key(&item.hash))),
                        None => None,
                    },
                    _ => None,
                };
                match found {
                    Some((parsed, body, key)) => {
                        let _ = jobs.send(WarmJob { number: ahead, header: parsed, body, senders: recovery.peek(key) });
                        run.warm_sent = ahead;
                    }
                    None => break,
                }
            }
            ahead += 1;
        }
    }
}

fn start_warmers(run: &mut CoilRun, chain: &'static chainspec::ChainConfig, threads: usize, workers: usize) {
    let (jobs, inbox) = std::sync::mpsc::channel::<WarmJob>();
    let inbox = std::sync::Arc::new(std::sync::Mutex::new(inbox));
    let mut spawned = 0usize;
    while spawned < threads {
        let inbox = std::sync::Arc::clone(&inbox);
        let parked = std::sync::Arc::clone(&run.parked);
        let head = std::sync::Arc::clone(&run.warm_head);
        let _ = std::thread::spawn(move || loop {
            let job = match inbox.lock().unwrap().recv() {
                Ok(job) => job,
                Err(_) => return,
            };
            if head.load(std::sync::atomic::Ordering::Acquire) >= job.number {
                continue;
            }
            let transactions = match node::transactions_of(job.body.as_slice()) {
                Some(transactions) => transactions,
                None => continue,
            };
            let Some(senders) = job.senders.or_else(|| executor::recover_senders(transactions.as_slice()).into_iter().collect()) else { continue };
            let input = node::block_input(&job.header, transactions.as_slice(), Senders::Known(senders.as_slice()));
            let natives = natives_for(chain, job.header.timestamp);
            let lanes = sched::SharedNatives { natives: &natives };
            let mut warm = sched::Warm::new(&parked, &head, job.number, transactions.as_slice(), senders.as_slice());
            for hasty in [true, false] {
                warm = warm.hasty(hasty);
                let _ = sched::execute_block(chain, &warm, &natives, &lanes, &input, workers);
            }
        });
        spawned += 1;
    }
    run.warm_jobs = Some(jobs);
}

struct MissProfile {
    blocks: u64,
    total: u64,
    worst: u64,
    heavy_blocks: u64,
    single_tx_share: u64,
    trace: Option<std::io::BufWriter<std::fs::File>>,
}

fn miss_count(backing: &follow::CoilBacking) -> u64 {
    backing.misses[0] + backing.misses[1] + backing.misses[2] + backing.misses[3] + backing.misses[4]
}

fn miss_profiled<'a, N: evm::NativeSet>(profile: &mut MissProfile, chain: &chainspec::ChainConfig, state: Overlay<follow::CoilBacking<'a>>, natives: &N, header: &ExecHeader, body: node::Body, senders: Senders) -> Result<(BlockReport, evm::StateDiff, Overlay<follow::CoilBacking<'a>>), Failure> {
    let transactions = match body.transactions() {
        Some(transactions) => transactions,
        None => return Err(Failure::Body),
    };
    let input = node::block_input(header, &transactions, senders);
    let l1_info = executor::l1_info_from_first_transaction(&transactions);
    let mut block = match executor::BlockExecutor::new(chain, state, natives, &input, l1_info) {
        Ok(block) => block,
        Err(error) => return Err(Failure::Execution(executor::BlockError { transaction_index: 0, error })),
    };
    let mut per_tx: Vec<u64> = Vec::with_capacity(transactions.len());
    let tracing = profile.trace.is_some();
    if tracing {
        block.base_mut().backing_mut().trace = Some(Vec::new());
    }
    let mut index = 0usize;
    while index < transactions.len() {
        let before = miss_count(block.base().backing());
        let known = input.senders.get(index);
        if let Err(error) = block.execute(transactions[index], known.as_ref()) {
            return Err(Failure::Execution(executor::BlockError { transaction_index: index, error }));
        }
        per_tx.push(miss_count(block.base().backing()) - before);
        if let Some(out) = profile.trace.as_mut() {
            let reads = block.base_mut().backing_mut().trace.replace(Vec::new()).unwrap_or_default();
            let (from, to, data) = match types::decode(transactions[index]) {
                Ok(tx) => (known.unwrap_or(tx.from), tx.to, tx.input().to_vec()),
                Err(_) => ([0u8; 20], None, Vec::new()),
            };
            let mut line = format!("X\t{}\t{}\t{}\t{}\t{}\t", header.number, index, hex(&from), to.map(|to| hex(&to)).unwrap_or_default(), hex(data.as_slice()));
            for (missed, address, slot) in reads.iter() {
                line.push_str(if *missed { "m" } else { "h" });
                line.push_str(&hex(address));
                if let Some(slot) = slot {
                    line.push(':');
                    line.push_str(&hex(&slot.to_be_bytes()));
                }
                line.push(',');
            }
            line.push('\n');
            let _ = out.write_all(line.as_bytes());
        }
        index += 1;
    }
    let (output, state) = block.finish();
    let sum: u64 = per_tx.iter().sum();
    let max: u64 = per_tx.iter().copied().max().unwrap_or(0);
    profile.blocks += 1;
    profile.total += sum;
    profile.worst += max;
    if sum >= 20 {
        profile.heavy_blocks += 1;
        profile.single_tx_share += max * 100 / sum;
    }
    println!("M\t{}\ttxs={}\tmisses={}\tworst_tx={}", header.number, transactions.len(), sum, max);
    let report = node::report_of(header, transactions.len(), &output);
    Ok((report, output.state, state))
}

fn wrong(reason: String) -> Stop {
    metrics::WRONG_BLOCKS.add(1);
    Stop::Block(reason)
}

fn coil_serial(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, body: node::Body, senders: Senders) -> Result<(BlockReport, evm::StateDiff), Stop> {
        let unread = std::cell::Cell::new(None);
        let backing = follow::CoilBacking::watched(&mut run.store, &run.hashes, &unread);
        let cache = std::mem::replace(&mut run.codes, node::CodeCache::new(0));
        let executed = if run.miss_profile {
            miss_profiled(&mut run.profile, chain, Overlay::with_cache(backing, cache), natives, header, body, senders)
        } else {
            node::execute(chain, Overlay::with_cache(backing, cache), natives, header, body, senders)
        };
        let (report, diff, mut overlay) = match executed {
            Ok(done) => done,
            Err(failure) => {
                run.codes = node::CodeCache::new(CODE_CACHE);
                return Err(match unread.get() {
                    Some(error) => Stop::Node(format!("store read failed {:?}", error)),
                    None => wrong(failure_label(failure)),
                });
            }
        };
        run.codes = overlay.take_cache();
        let backing = overlay.backing_mut();
        if let Some(error) = backing.failure {
            return Err(Stop::Node(format!("store read failed {:?}", error)));
        }
        run.account_reads += backing.account_reads;
        run.storage_reads += backing.storage_reads;
        run.code_reads += backing.code_reads;
        let mut kind = 0usize;
        while kind < 6 {
            run.miss_kinds[kind] += backing.misses[kind];
            kind += 1;
        }
        Ok((report, diff))
}

fn diff_lines(diff: &evm::StateDiff) -> Vec<String> {
    let mut out = Vec::new();
    for account in diff.accounts.iter() {
        out.push(format!("account\t0x{}\tnonce={}\tbalance=0x{}\tcode=0x{}\twiped={}", hex(&account.address), account.info.nonce, hex(&account.info.balance.to_be_bytes()), hex(&account.info.code_hash), account.storage_wiped as u8));
        for (slot, word) in account.storage.iter() {
            out.push(format!("slot\t0x{}\t0x{}\t0x{}", hex(&account.address), hex(&slot.to_be_bytes()), hex(&word.to_be_bytes())));
        }
    }
    for address in diff.destroyed.iter() {
        out.push(format!("destroyed\t0x{}", hex(address)));
    }
    out.sort();
    out
}

fn coil_unwind(run: &mut CoilRun, hash: &B256, want: &B256) -> Result<(), String> {
    let head = run.store.head();
    if head.hash != *hash || head.number == 0 {
        run.roots_dirty = true;
        return Err(format!("coil head 0x{} expected 0x{}", hex(&head.hash), hex(hash)));
    }
    let target = head.number - 1;
    let mut changes = coil::ChangeSet::new();
    run.store.undo_changes(1, &mut changes).map_err(|error| format!("coil undo {:?}", error))?;
    match run.roots.apply(&mut run.store, &mut changes, target) {
        Ok(root) if root == *want => {}
        Ok(root) => {
            run.roots_dirty = true;
            return Err(format!("rootd unwind to {} gave 0x{} want 0x{}", target, hex(&root), hex(want)));
        }
        Err(error) => {
            run.roots_dirty = true;
            return Err(format!("rootd unwind {:?}", error));
        }
    }
    if run.last_persist > target || run.saved_whole > target || run.persist_block > target {
        coil_persist(run, false);
        run.last_persist = target;
    }
    let info = match run.store.unwind() {
        Ok(info) => info,
        Err(error) => {
            run.roots_dirty = true;
            return Err(format!("coil unwind {:?}", error));
        }
    };
    if info.hash != *hash {
        run.roots_dirty = true;
        return Err(format!("coil unwound 0x{} expected 0x{}", hex(&info.hash), hex(hash)));
    }
    run.hashes.remove(&info.number);
    run.stamps.remove(&info.number);
    run.headers.remove(&info.number);
    run.last_persist = run.last_persist.min(target);
    Ok(())
}

const REWIND_STEP: u64 = 256;

fn rewind_to(run: &mut CoilRun, target: u64, hash: &B256, root: &B256, mut undone: Option<&mut follow::tail::UndoneChanges>) -> Result<(), String> {
    let (head, kept) = (run.store.head().number, run.store.unwindable_blocks() as u64);
    if head.saturating_sub(target) > kept {
        return Err(format!("the chain leaves ours at {} and we are at {}, but only {} blocks can be undone: start again from an older snapshot", target + 1, head, kept));
    }
    relaid_settle(run)?;
    let mut changes = coil::ChangeSet::new();
    while run.store.head().number > target {
        let head = run.store.head().number;
        let next = target.max(head.saturating_sub(REWIND_STEP));
        run.store.undo_changes((head - next) as usize, &mut changes).map_err(|error| format!("coil undo {:?}", error))?;
        if let Some(undone) = undone.as_mut() {
            undone.add(&changes);
        }
        let found = run.roots.apply(&mut run.store, &mut changes, next).map_err(|error| format!("rootd undo {:?}", error));
        if found.is_err() || (next == target && found != Ok(*root)) {
            run.roots_dirty = true;
            return Err(format!("rootd went back to {} and gave {:?}, wanted 0x{}", next, found.map(|found| hex(&found)), hex(root)));
        }
        if run.last_persist > next {
            coil_persist(run, false);
            run.last_persist = next;
        }
        while run.store.head().number > next {
            if run.rewind_crash == 1 || (run.rewind_crash == 2 && run.store.head().number - next == (head - next + 1) / 2) {
                eprintln!("I\tdrill\tdying at {} on the way from {} to {}", run.store.head().number, head, next);
                std::process::abort();
            }
            run.store.unwind().map_err(|error| format!("coil unwind {:?}", error))?;
        }
        run.hashes.retain(|number, _| *number <= next);
        run.stamps.retain(|number, _| *number <= next);
    }
    let head = run.store.head();
    if head.number != target || head.hash != *hash {
        return Err(format!("went back to {} 0x{}, wanted {} 0x{}", head.number, hex(&head.hash), target, hex(hash)));
    }
    metrics::head(target, run.stamps.get(&target).copied());
    run.warm_sent = target;
    run.warm_head.store(target, std::sync::atomic::Ordering::Release);
    Ok(())
}

enum Derived {
    Block(Item),
    Refused(String),
}

fn derived_block(run: &mut CoilRun, chain: &chainspec::ChainConfig, parent: &safehead::Step, attributes: &derive::PayloadAttributes, workers: usize) -> Result<Derived, String> {
    let header = node::parse_header(parent.header.as_slice()).ok_or("parent header undecodable")?;
    let natives = natives_for(chain, attributes.timestamp);
    let parent_header = builder::ParentHeader {
        hash: parent.hash,
        number: header.number,
        timestamp: header.timestamp,
        gas_limit: header.gas_limit,
        gas_used: header.gas_used,
        base_fee: Some(header.base_fee.low_u64()),
        blob_gas_used: header.blob_gas_used,
        extra_data: header.extra_data.as_slice(),
    };
    let word = |bytes: &[u8]| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let defaults = chain.base_fee_params(attributes.timestamp);
    let (denominator, elasticity) = match attributes.eip1559_params {
        Some(params) if params != [0u8; 8] => (word(&params[0..4]), word(&params[4..8])),
        _ => (defaults.max_change_denominator as u32, defaults.elasticity_multiplier as u32),
    };
    let transactions: Vec<&[u8]> = attributes.transactions.iter().map(|raw| raw.as_slice()).collect();
    let wanted = builder::PayloadAttributes {
        timestamp: attributes.timestamp,
        prev_randao: attributes.prev_randao,
        fee_recipient: attributes.suggested_fee_recipient,
        gas_limit: attributes.gas_limit,
        eip1559_denominator: denominator,
        eip1559_elasticity: elasticity,
        min_base_fee: attributes.min_base_fee.unwrap_or(0),
        parent_beacon_block_root: attributes.parent_beacon_block_root,
        sequencer_transactions: transactions.as_slice(),
        no_tx_pool: true,
    };
    let settings = builder::BuildSettings { order: builder::PlanOrder::Insertion, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None };
    let (outcome, _) = shadow_run(run, chain, &natives, &builder::NoClock, &parent_header, &wanted, &mut builder::Pool::new(), &settings, workers, 100, ShadowMode::Speculate, &ShadowStash::new(), 0, 0)?;
    let built = match outcome {
        builder::Outcome::Sealed(built) => built,
        builder::Outcome::Failed(builder::BuildError::SequencerTransaction { index, error }) => return Ok(Derived::Refused(format!("transaction {} {:?}", index, error))),
        builder::Outcome::Failed(builder::BuildError::SequencerVetoed { index, reason }) => return Ok(Derived::Refused(format!("transaction {} {}", index, reason.name()))),
        builder::Outcome::Failed(error) => return Err(format!("derived block {:?}", error)),
        builder::Outcome::Vetoed { reason, .. } => return Err(format!("derived block vetoed {}", reason.name())),
    };
    let mut sealed = built.header;
    (sealed.state_root, sealed.withdrawals_root, _) = seal_roots(run, &built.state, sealed.number)?;
    let mut raw = Vec::new();
    sealed.header().encode(&mut raw);
    Ok(Derived::Block(Item {
        number: sealed.number,
        hash: keccak::keccak256(raw.as_slice()),
        parent_hash: parent.hash,
        header: raw,
        body: engine::block_body(transactions.as_slice()),
        transaction_count: transactions.len(),
        received_ms: 0,
        slot_ms: 0,
        vouched: true,
        supplier: 0,
    }))
}

fn roots_revert(run: &mut CoilRun, diff: &evm::StateDiff, number: u64, want: &[u8; 32]) -> Result<(), String> {
    let mut changes = coil::ChangeSet::new();
    let mut addresses: Vec<Address> = diff.accounts.iter().map(|account| account.address).collect();
    addresses.extend(diff.destroyed.iter().copied());
    for address in addresses.iter() {
        match run.store.account(address) {
            Ok(Some(value)) => changes.set_account(address, &coil::AccountValue { nonce: value.nonce, balance: value.balance, code_hash: value.code_hash, storage_root: coil::EMPTY_STORAGE_ROOT }),
            Ok(None) => changes.delete_account(address),
            Err(error) => {
                run.roots_dirty = true;
                return Err(format!("revert read {:?}", error));
            }
        }
    }
    for account in diff.accounts.iter() {
        for (slot, _) in account.storage.iter() {
            let key = slot.to_be_bytes();
            match run.store.storage(&account.address, &key) {
                Ok(value) => changes.set_slot(&account.address, &key, value),
                Err(error) => {
                    run.roots_dirty = true;
                    return Err(format!("revert read {:?}", error));
                }
            }
        }
    }
    for account in diff.accounts.iter().filter(|account| account.storage_wiped) {
        let key = keccak::keccak256(&account.address);
        let restored = run.store.scan_storage(&key, &[0; 32], None, |slot, value| {
            changes.set_slot_hashed(&key, slot, value);
            true
        });
        if let Err(error) = restored {
            run.roots_dirty = true;
            return Err(format!("revert read {:?}", error));
        }
    }
    match run.roots.apply(&mut run.store, &mut changes, number) {
        Ok(root) if root == *want => Ok(()),
        Ok(root) => {
            run.roots_dirty = true;
            Err(format!("rootd revert to {} gave 0x{} want 0x{}", number, hex(&root), hex(want)))
        }
        Err(error) => {
            run.roots_dirty = true;
            Err(format!("rootd revert {:?}", error))
        }
    }
}

struct ShadowClock {
    origin: std::time::Instant,
}

impl builder::Clock for ShadowClock {
    fn nanos(&self) -> u64 {
        self.origin.elapsed().as_nanos() as u64
    }
}

const MESSAGE_PASSER: [u8; 20] = [0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16];

fn shadow_pool(bodies: &[(&[u8], Option<Vec<Address>>)]) -> Result<(builder::Pool, usize), String> {
    let mut pool = builder::Pool::new();
    let mut candidates: usize = 0;
    for (body, senders) in bodies.iter() {
        let list = match node::transactions_of(body) {
            Some(list) => list,
            None => return Err("shadow body undecodable".to_string()),
        };
        let mut index: usize = 0;
        while index < list.len() {
            let raw = list[index];
            if !raw.is_empty() && raw[0] != types::DEPOSIT_TX_TYPE {
                let inserted = match senders {
                    Some(known) if index < known.len() => pool.insert_recovered(raw, &known[index], 0),
                    _ => pool.insert(raw, 0),
                };
                if inserted.is_ok() {
                    candidates += 1;
                }
            }
            index += 1;
        }
    }
    Ok((pool, candidates))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShadowMode {
    Speculate,
    Record,
    Replay,
    Keep,
    Reuse,
    Extend,
}

struct ShadowStash {
    entries: std::cell::RefCell<HashMap<B256, executor::Speculation>>,
    hits: std::cell::Cell<u32>,
    unstamped: std::cell::Cell<u32>,
}

impl ShadowStash {
    fn new() -> ShadowStash {
        ShadowStash { entries: std::cell::RefCell::new(HashMap::default()), hits: std::cell::Cell::new(0), unstamped: std::cell::Cell::new(0) }
    }

    fn known(&self, context: &executor::BlockContext, hashes: &[B256], take: bool) -> Vec<Option<executor::Speculation>> {
        let mut entries = self.entries.borrow_mut();
        let mut hits: u32 = 0;
        let mut unstamped: u32 = 0;
        let known: Vec<Option<executor::Speculation>> = hashes
            .iter()
            .map(|hash| {
                let found = if take { entries.remove(hash) } else { entries.get(hash).cloned() };
                match found {
                    Some(speculation) if speculation.stamp.admits(context) => {
                        hits += 1;
                        Some(speculation)
                    }
                    Some(_) => {
                        unstamped += 1;
                        None
                    }
                    None => None,
                }
            })
            .collect();
        self.hits.set(hits);
        self.unstamped.set(unstamped);
        known
    }
}

struct IdleGate {
    sequencer: std::cell::Cell<usize>,
}

impl builder::CommitGate for IdleGate {
    fn begin(&self) {}

    fn veto(&self) -> Option<builder::RejectReason> {
        match self.sequencer.get() {
            0 => Some(builder::RejectReason::BlockGasLimit),
            left => {
                self.sequencer.set(left - 1);
                None
            }
        }
    }
}

struct Keeping<'a, P> {
    inner: P,
    stash: &'a ShadowStash,
}

impl<'a, D: evm::Database, N: evm::NativeSet, P: builder::Speculator<D, N>> builder::Speculator<D, N> for Keeping<'a, P> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        self.inner.budget(gas_remaining)
    }

    fn speculate(&self, executor: &mut executor::BlockExecutor<'_, D, N>, transactions: &[&[u8]], senders: &[Address], stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        let hashes: Vec<B256> = transactions.iter().map(|raw| keccak::keccak256(raw)).collect();
        let known = self.stash.known(executor.context(), hashes.as_slice(), false);
        let speculations = self.inner.speculate_known(executor, transactions, senders, known, stats);
        let mut entries = self.stash.entries.borrow_mut();
        entries.clear();
        for (hash, speculation) in hashes.iter().zip(speculations.iter()) {
            if let Some(speculation) = speculation {
                entries.insert(*hash, speculation.clone());
            }
        }
        speculations
    }
}

struct Reusing<'a, P> {
    inner: P,
    stash: &'a ShadowStash,
}

impl<'a, D: evm::Database, N: evm::NativeSet, P: builder::Speculator<D, N>> builder::Speculator<D, N> for Reusing<'a, P> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        self.inner.budget(gas_remaining)
    }

    fn speculate(&self, executor: &mut executor::BlockExecutor<'_, D, N>, transactions: &[&[u8]], senders: &[Address], stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        let hashes: Vec<B256> = transactions.iter().map(|raw| keccak::keccak256(raw)).collect();
        let known = self.stash.known(executor.context(), hashes.as_slice(), true);
        self.stash.entries.borrow_mut().clear();
        self.inner.speculate_known(executor, transactions, senders, known, stats)
    }
}

struct Recording<'a, P> {
    inner: P,
    stash: &'a ShadowStash,
}

impl<'a, D: evm::Database, N: evm::NativeSet, P: builder::Speculator<D, N>> builder::Speculator<D, N> for Recording<'a, P> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        self.inner.budget(gas_remaining)
    }

    fn speculate(&self, executor: &mut executor::BlockExecutor<'_, D, N>, transactions: &[&[u8]], senders: &[Address], stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        let speculations = self.inner.speculate(executor, transactions, senders, stats);
        let mut entries = self.stash.entries.borrow_mut();
        entries.clear();
        for (raw, speculation) in transactions.iter().zip(speculations.into_iter()) {
            if let Some(speculation) = speculation {
                entries.insert(keccak::keccak256(raw), speculation);
            }
        }
        Vec::new()
    }
}

struct Replay<'a> {
    stash: &'a ShadowStash,
    budget_percent: u64,
    late_percent: u8,
}

impl<'a, D: evm::Database, N: evm::NativeSet> builder::Speculator<D, N> for Replay<'a> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        gas_remaining.saturating_mul(self.budget_percent) / 100
    }

    fn speculate(&self, _executor: &mut executor::BlockExecutor<'_, D, N>, transactions: &[&[u8]], _senders: &[Address], _stats: &mut builder::SpeculationStats) -> Vec<Option<executor::Speculation>> {
        let mut entries = self.stash.entries.borrow_mut();
        transactions
            .iter()
            .map(|raw| {
                let hash = keccak::keccak256(raw);
                let speculation = entries.remove(&hash);
                if hash[31] % 100 < self.late_percent { None } else { speculation }
            })
            .collect()
    }
}

fn shadow_run<C: builder::Clock>(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, clock: &C, parent: &builder::ParentHeader, attributes: &builder::PayloadAttributes, pool: &mut builder::Pool, settings: &builder::BuildSettings, workers: usize, budget_percent: u64, mode: ShadowMode, stash: &ShadowStash, late_percent: u8, budget_ns: u64) -> Result<(builder::Outcome, builder::BuildStats), String> {
    if workers > 0 {
        run.parked.wake();
        run.parked.clear();
        let source = std::cell::RefCell::new(follow::CoilSource::new(&mut run.store, &run.hashes));
        let (outcome, stats) = {
            let settled = run.crew.base().settled(&source);
            let speculator = follow::CrewSpeculator { crew: &run.crew, source: &source, natives: natives.clone(), workers, budget_percent, budget_ns };
            let db = sched::ReaderDb::new(&settled);
            let result = match mode {
                ShadowMode::Speculate => builder::build_with(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &speculator),
                ShadowMode::Record => builder::build_with(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &Recording { inner: speculator, stash }),
                ShadowMode::Replay => builder::build_with(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &Replay { stash, budget_percent, late_percent }),
                ShadowMode::Keep => builder::build_with(chain, db, natives, &IdleGate { sequencer: std::cell::Cell::new(attributes.sequencer_transactions.len()) }, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &Keeping { inner: speculator, stash }),
                ShadowMode::Reuse => builder::build_with(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &Reusing { inner: speculator, stash }),
                ShadowMode::Extend => builder::build_with(chain, db, natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings, &Keeping { inner: speculator, stash }),
            };
            (result.outcome, result.stats)
        };
        let mut source = source.into_inner();
        source.finish();
        if let Some(error) = source.failure {
            return Err(format!("shadow store read {:?}", error));
        }
        return Ok((outcome, stats));
    }
    let result = {
        let backing = follow::CoilBacking::new(&mut run.store, &run.hashes);
        let cache = std::mem::replace(&mut run.codes, node::CodeCache::new(0));
        builder::build(chain, Overlay::with_cache(backing, cache), natives, &builder::OpenGate, &mut builder::NoRoots, clock, parent, attributes, pool, settings)
    };
    match result.db {
        Some(mut overlay) => {
            run.codes = overlay.take_cache();
            if let Some(error) = overlay.backing_mut().failure {
                return Err(format!("shadow store read {:?}", error));
            }
        }
        None => run.codes = node::CodeCache::new(CODE_CACHE),
    }
    Ok((result.outcome, result.stats))
}

fn seal_roots(run: &mut CoilRun, state: &evm::StateDiff, number: u64) -> Result<(B256, B256, u64), String> {
    let (state_root, withdrawals_root, rooted, prior, _) = seal_roots_applied(run, state, number)?;
    roots_revert(run, state, number - 1, &prior)?;
    Ok((state_root, withdrawals_root, rooted))
}

fn print_run_stats(run: &CoilRun) {
    println!("F\tcoil_reads\taccounts={} storage={} code={}", run.account_reads, run.storage_reads, run.code_reads);
    println!("F\tcode_cache\tentries={} hits={} misses={}", run.codes.len(), run.codes.hits, run.codes.misses);
    println!("F\tcoil_root_commit_ms\t{}", run.commit_nanos / 1_000_000);
    let stats = run.store.stats();
    println!("F\tcoil_commit\troot_ms={} ready_ms={} record_ms={} apply_ms={} relaid_ms={} relaid_passed={}", run.root_nanos / 1_000_000, stats.ready_nanos / 1_000_000, stats.record_nanos / 1_000_000, stats.apply_nanos / 1_000_000, run.relaid_nanos / 1_000_000, run.relaid.passed);
    let rs = run.roots.stats();
    println!("F\tsettle_ms\texec={} rootd={}", run.exec_settle_nanos / 1_000_000, run.root_settle_nanos / 1_000_000);
    println!("F\texec_misses\taccount_present={} account_absent={} slot_nonzero={} slot_zero={} code={}", run.miss_kinds[0], run.miss_kinds[1], run.miss_kinds[2], run.miss_kinds[3], run.miss_kinds[4]);
    let mp = &run.profile;
    println!("F\tmiss_profile\tblocks={} misses={} sum_worst_tx={} ideal_qd={:.2} heavy_blocks={} mean_worst_share_pct={}", mp.blocks, mp.total, mp.worst, mp.total as f64 / mp.worst.max(1) as f64, mp.heavy_blocks, mp.single_tx_share / mp.heavy_blocks.max(1));
    let ps = run.parked.stats();
    println!("F\tparallel\tworkers={} blocks={} executions={} fallbacks={} aborts={} deferred={} park_reads={} parks={} naps={} probes={} thaws={} images={} ms={} polls={} waits={} wait_ms={} inflight_at_wait={} polled_ms={} mean_inflight={:.2} hastened={} rounds={} led={} gather_ms={} execute_ms={} seal_ms={} worked_ms={} parked_ms={}", run.parallel_set, run.par_blocks, run.par_executions, run.par_fallbacks, run.par_aborts, run.par_deferred, ps.reads, ps.parks, ps.naps, ps.probes, ps.thaws, run.parked.images(), run.par_nanos / 1_000_000, run.par_polls, run.par_waits, run.par_wait_nanos / 1_000_000, run.par_inflight, run.par_polled_nanos / 1_000_000, run.par_inflight_nanos as f64 / run.par_polled_nanos.max(1) as f64, run.parked.hastened(), run.par_rounds, run.par_led, run.stride_phases[0] / 1_000_000, run.stride_phases[1] / 1_000_000, run.stride_phases[2] / 1_000_000, run.par_worked_nanos / 1_000_000, ps.park_nanos / 1_000_000);
    let mut tally: Vec<(&(Address, Option<[u8; 32]>, u8, u8), &u64)> = run.conflicts.iter().collect();
    tally.sort_by(|left, right| right.1.cmp(left.1));
    let names = ["read", "rmw", "guard", "tainted"];
    let mut by_class = [[0u64; 4]; 4];
    for ((_, slot, fields, class), count) in run.conflicts.iter() {
        let kind = match slot {
            Some(_) => 0,
            None => {
                if (fields & 2) != 0 {
                    1
                } else if (fields & 1) != 0 {
                    2
                } else {
                    3
                }
            }
        };
        by_class[*class as usize][kind] += *count;
    }
    let total: u64 = run.conflicts.values().sum();
    println!("F\tconflicts\ttotal={} keys={}", total, run.conflicts.len());
    for class in 0..4 {
        println!("F\tconflict_class\t{}\tslot={}\tnonce={}\tbalance={}\tother={}", names[class], by_class[class][0], by_class[class][1], by_class[class][2], by_class[class][3]);
    }
    for ((address, slot, fields, class), count) in tally.iter().filter(|(key, _)| key.3 != 3).take(25) {
        let slot = match slot {
            Some(slot) => hex(slot),
            None => "-".to_string(),
        };
        println!("F\tconflict\t{}\t{}\t{}\t{}\t{}", count, hex(address), slot, fields, names[*class as usize]);
    }
    let ahead = run.parked.ahead_stats();
    println!("F\trunahead\truns={} work={} guesses={} ended={} posted={} used={} cold_posted={} cold_used={}", ahead.runs, ahead.work, ahead.guesses, ahead.ended, ahead.posted, ahead.used, ahead.cold_posted, ahead.cold_used);
    println!("F\tprobe\trounds={} passes={} misses={} ms={}", run.probe_rounds, run.probe_passes, run.probe_misses, run.probe_nanos / 1_000_000);
    println!("F\toutriders\tthreads={} rides={} waited_ms={}", run.outriders, run.parked.rides().0, run.parked.rides().1 / 1_000_000);
    println!("F\tprewarm\tworkers={} blocks={} rounds={} runs={} chained={} misses={} fetched={} slots={} codes={} ms={} memo_hits={} memo_stores={} hot_slot_hits={} hot_slot_misses={}", run.prewarm, run.prewarm_stats[0], run.prewarm_stats[7], run.prewarm_stats[1], run.prewarm_stats[6], run.prewarm_stats[2], run.prewarm_stats[8], run.prewarm_stats[3], run.prewarm_stats[4], run.prewarm_stats[5] / 1_000_000, precompiles::memo::hits(), precompiles::memo::stores(), run.store.stats().hot_slot_hits, run.store.stats().hot_slot_misses);
    println!("F\trootd\tapply_ms={} commit_ms={} slots_refreshed={} leaves_scanned={} leaves_hashed={} nodes_hashed={} chain_recomputes={} whole_recomputes={} storage_tries={} memo_hits={} memo_misses={} prefetch_ms={} storage_ms={} account_ms={} hinted={} hint_ms={} lane_settle_ms={} account_lanes={} storage_lanes={} fills={} collapses={} refused={} grow_ms={} grow_longest_ms={} grows={} growing={} tops_mb={} arena_mb={} merged_mb={} small_mb={}", run.root_nanos / 1_000_000, (run.commit_nanos - run.root_nanos) / 1_000_000, rs.slots_refreshed, rs.leaves_scanned, rs.leaves_hashed, rs.nodes_hashed, rs.chain_recomputes, rs.whole_recomputes, rs.storage_tries, rs.memo_hits, rs.memo_misses, rs.prefetch_nanos / 1_000_000, rs.storage_nanos / 1_000_000, rs.account_nanos / 1_000_000, rs.hinted_ranges, rs.hint_nanos / 1_000_000, rs.settle_nanos / 1_000_000, rs.account_lanes, rs.storage_lanes, rs.fills, rs.collapses, rs.refused, rs.grow_nanos / 1_000_000, rs.grow_longest_nanos / 1_000_000, rs.grows, rs.growing, run.roots.arena_used() >> 20, run.roots.arena_limit() >> 20, run.roots.merged_pages().0 * 2, run.roots.merged_pages().1 * 2);
    println!("F\tpersist_split\ttext_ms={} sync_ms={} begin_ms={}", run.persist_split[0] / 1_000_000, run.persist_split[1] / 1_000_000, run.persist_split[2] / 1_000_000);
    println!("F\tcoil_persist\tcount={} pages={} ms={} background_ms={} join_ms={} roots_block={} step_ms={} step_longest_us={} begin_longest_us={} most_held_mb={} wait_ms={} early_pages={}", run.persists, run.persisted_pages, run.persist_nanos / 1_000_000, run.persist_background_nanos / 1_000_000, run.persist_join_nanos / 1_000_000, run.roots.block(), run.persist_step_nanos / 1_000_000, run.persist_step_longest / 1_000, run.persist_begin_longest / 1_000, run.persist_most_held, run.persist_wait_nanos / 1_000_000, run.persist_early);
    println!("F\tcoil_head\t{}\tlsn\t{}", run.store.head().number, run.store.lsn());
    let mut mix = [0u64; 4];
    let mut ranked: Vec<(Address, [u64; 4])> = run.miss_mix.iter().map(|(address, counts)| (*address, *counts)).collect();
    for (_, counts) in ranked.iter() {
        let mut kind = 0usize;
        while kind < 4 {
            mix[kind] += counts[kind];
            kind += 1;
        }
    }
    let sieve = run.store.sieve_stats();
    println!("F\tsieve\tfilters={} bytes={} answered={} built={} dropped={} refused={} restarts={} pages={} worker_pages={} main_ms={}", sieve.filters, sieve.bytes, sieve.answered, sieve.built, sieve.dropped, sieve.refused, sieve.restarts, sieve.pages, sieve.worker_pages, run.sieve_nanos / 1_000_000);
    println!("F\tmiss_mix\taccounts={} absent_accounts={} slots={} zero_slots={} addresses={}", mix[0], mix[1], mix[2], mix[3], ranked.len());
    ranked.sort_by(|left, right| (right.1[2] + right.1[3]).cmp(&(left.1[2] + left.1[3])));
    for (address, counts) in ranked.iter().take(25) {
        println!("F\tmiss_top\t0x{}\tslots={}\tzero_slots={}\taccount={}", hex(address), counts[2], counts[3], counts[0] + counts[1]);
    }
}

fn seal_roots_applied(run: &mut CoilRun, state: &evm::StateDiff, number: u64) -> Result<(B256, B256, u64, B256, coil::ChangeSet), String> {
    let mut changes = coil::ChangeSet::new();
    follow::changes_from_diff(state, &mut changes);
    let prior = run.roots.root();
    let applied = run.roots.apply(&mut run.store, &mut changes, number);
    let withdrawals = match applied {
        Ok(_) => run.roots.warm_storage(&mut run.store, &keccak::keccak256(&MESSAGE_PASSER)),
        Err(_) => Ok([0u8; 32]),
    };
    let rooted = now_ns();
    let sealed = match (applied, withdrawals) {
        (Ok(state_root), Ok(withdrawals_root)) => Ok((state_root, withdrawals_root, rooted, prior, changes)),
        (Err(error), _) => Err(format!("seal rootd {:?}", error)),
        (_, Err(error)) => Err(format!("seal withdrawals root {:?}", error)),
    };
    if sealed.is_err() {
        roots_revert(run, state, number - 1, &prior)?;
    }
    sealed
}

fn shadow_build(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, parent: &ExecHeader, header: &ExecHeader, hash: &B256, bodies: &[(&[u8], Option<Vec<Address>>)], order: builder::PlanOrder, warm: bool, workers: usize, budget_percent: u64, prespeculate: bool, warm_root: u8, gas_limit: u64, late_percent: u8) -> Result<String, String> {
    let own = match node::transactions_of(bodies[0].0) {
        Some(list) => list,
        None => return Err("shadow body undecodable".to_string()),
    };
    let mut sequencer: usize = 0;
    while sequencer < own.len() && !own[sequencer].is_empty() && own[sequencer][0] == types::DEPOSIT_TX_TYPE {
        sequencer += 1;
    }
    let params = match chainspec::decode_jovian_extra_data(header.extra_data.as_slice()) {
        Ok(params) => params,
        Err(_) => return Ok(format!("B\t{}\tskip:extra_data", header.number)),
    };
    let parent_header = builder::ParentHeader {
        hash: header.parent_hash,
        number: parent.number,
        timestamp: parent.timestamp,
        gas_limit: parent.gas_limit,
        gas_used: parent.gas_used,
        base_fee: Some(parent.base_fee.low_u64()),
        blob_gas_used: parent.blob_gas_used,
        extra_data: parent.extra_data.as_slice(),
    };
    let attributes = builder::PayloadAttributes {
        timestamp: header.timestamp,
        prev_randao: header.prevrandao,
        fee_recipient: header.coinbase,
        gas_limit: if gas_limit > 0 { gas_limit } else { header.gas_limit },
        eip1559_denominator: params.denominator,
        eip1559_elasticity: params.elasticity,
        min_base_fee: match params.min_base_fee {
            Some(fee) => fee,
            None => 0,
        },
        parent_beacon_block_root: header.parent_beacon_block_root,
        sequencer_transactions: &own[0..sequencer],
        no_tx_pool: false,
    };
    let settings = builder::BuildSettings { order, visible_until: u64::MAX, gas_limit_cap: None, max_uncompressed_block_size: None };
    let mut warm_nanos: u64 = 0;
    let stash = ShadowStash::new();
    if warm {
        let warm_started = now_ns();
        let (mut pool, _) = shadow_pool(bodies)?;
        let (outcome, _) = shadow_run(run, chain, natives, &builder::NoClock, &parent_header, &attributes, &mut pool, &settings, workers, budget_percent, if prespeculate { ShadowMode::Record } else { ShadowMode::Speculate }, &stash, late_percent, 0)?;
        if warm_root == 2 {
            if let builder::Outcome::Sealed(built) = outcome {
                let mut touches: Vec<([u8; 32], Option<[u8; 32]>)> = Vec::new();
                for account in built.state.accounts.iter() {
                    let key = keccak::keccak256(&account.address);
                    touches.push((key, None));
                    for (slot, _) in account.storage.iter() {
                        touches.push((key, Some(keccak::keccak256(&slot.to_be_bytes()))));
                    }
                }
                run.roots.hint(&mut run.store, touches.as_slice());
                loop {
                    match run.store.prefetch_poll(true) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(error) => return Err(format!("shadow prefetch {:?}", error)),
                    }
                }
            }
        } else if warm_root == 1 {
            if let builder::Outcome::Sealed(built) = outcome {
                let mut changes = coil::ChangeSet::new();
                follow::changes_from_diff(&built.state, &mut changes);
                let prior = run.roots.root();
                if let Err(error) = run.roots.apply(&mut run.store, &mut changes, header.number) {
                    return Err(format!("shadow warm rootd {:?}", error));
                }
                roots_revert(run, &built.state, header.number - 1, &prior)?;
            }
        }
        warm_nanos = now_ns() - warm_started;
    }
    let ingest_started = now_ns();
    let (mut pool, candidates) = shadow_pool(bodies)?;
    let ingest = now_ns() - ingest_started;
    let clock = ShadowClock { origin: std::time::Instant::now() };
    let misses_before = run.store.stats().page_misses;
    let started = now_ns();
    let (outcome, stats) = shadow_run(run, chain, natives, &clock, &parent_header, &attributes, &mut pool, &settings, workers, budget_percent, if prespeculate { ShadowMode::Replay } else { ShadowMode::Speculate }, &stash, late_percent, 0)?;
    let built_at = now_ns();
    let built = match outcome {
        builder::Outcome::Sealed(built) => built,
        builder::Outcome::Vetoed { candidate: _, reason } => return Ok(format!("B\t{}\tvetoed:{}", header.number, reason.name())),
        builder::Outcome::Failed(error) => return Ok(format!("B\t{}\tfailed:{:?}", header.number, error).replace(' ', "")),
    };
    let misses = run.store.stats().page_misses - misses_before;
    let root_started = now_ns();
    let (state_root, withdrawals_root, rooted) = seal_roots(run, &built.state, header.number)?;
    let built_count = built.transaction_count();
    let complete = built.included.len() + sequencer == own.len() && order == builder::PlanOrder::Insertion;
    let mut sealed = built.header;
    sealed.state_root = state_root;
    sealed.withdrawals_root = withdrawals_root;
    let status = if sealed.hash() == *hash {
        "same"
    } else if complete && header.withdrawals_root.is_some() && header.withdrawals_root != Some(withdrawals_root) {
        "withdrawals"
    } else if state_root == header.state_root {
        "state"
    } else {
        "differ"
    };
    let build_nanos = built_at - started;
    let root_nanos = rooted - root_started;
    Ok(format!(
        "B\t{}\t{}\twarm\t{:.3}\tcandidates\t{}\ttxs\t{}\tactual_txs\t{}\tgas\t{}\tactual_gas\t{}\tconsidered\t{}\trejected\t{}\tmisses\t{}\tingest\t{:.3}\tpre\t{:.3}\tplan\t{:.3}\texec\t{:.3}\tseal\t{:.3}\tseal_finish\t{:.3}\tseal_txroot\t{:.3}\troot\t{:.3}\ttotal\t{:.3}\tpriority\t{}\tspeculate\t{:.3}\tplanned\t{}\texecutions\t{}\taborts\t{}\tcommitted\t{}\tstale\t{}",
        header.number,
        status,
        warm_nanos as f64 / 1e6,
        candidates,
        built_count,
        own.len(),
        sealed.gas_used,
        header.gas_used,
        stats.considered,
        stats.rejected_total(),
        misses,
        ingest as f64 / 1e6,
        stats.stages.pre as f64 / 1e6,
        stats.stages.plan as f64 / 1e6,
        stats.stages.exec as f64 / 1e6,
        stats.stages.seal as f64 / 1e6,
        stats.stages.seal_finish as f64 / 1e6,
        stats.stages.seal_transactions_root as f64 / 1e6,
        root_nanos as f64 / 1e6,
        (build_nanos + root_nanos) as f64 / 1e6,
        stats.fees.priority.low_u128(),
        stats.stages.speculate as f64 / 1e6,
        stats.speculation.planned,
        stats.speculation.executions,
        stats.speculation.aborts,
        stats.speculation.committed,
        stats.speculation.stale
    ))
}

fn scrub_confirm(run: &mut CoilRun, findings: Vec<follow::ScrubFinding>) -> Option<String> {
    let mut halt = None;
    for finding in findings {
        match follow::verify_storage_roots(&mut run.store, &[finding.account_key]) {
            Ok(Ok(_)) => println!("W\tscrub_transient\taccount=0x{}\tstored=0x{}\tcomputed=0x{}\tslots={}", hex(&finding.account_key), hex(&finding.stored), hex(&finding.computed), finding.slots),
            Ok(Err(mismatch)) => {
                run.roots_dirty = true;
                halt = Some(format!("COIL STORAGE CORRUPT (scrub) account 0x{} stored 0x{} computed 0x{} slots {}", hex(&mismatch.account_key), hex(&mismatch.stored), hex(&mismatch.computed), mismatch.slots));
                println!("E\t{}", halt.as_ref().unwrap());
            }
            Err(error) => halt = Some(format!("scrub confirm {:?}", error)),
        }
    }
    halt
}

fn relaid_step(run: &mut CoilRun, slots: u64) -> Result<(), String> {
    let began = now_ns();
    let outcome = run.relaid.step(&mut run.store, slots);
    run.relaid_nanos += now_ns() - began;
    match outcome {
        Ok(None) => Ok(()),
        Ok(Some(mismatch)) => {
            run.roots_dirty = true;
            Err(format!(
                "COIL STORAGE CORRUPT block {} account 0x{} stored 0x{} computed 0x{} slots {}",
                run.store.head().number,
                hex(&mismatch.account_key),
                hex(&mismatch.stored),
                hex(&mismatch.computed),
                mismatch.slots
            ))
        }
        Err(error) => {
            run.roots_dirty = true;
            Err(format!("relaid check {:?}", error))
        }
    }
}

fn relaid_settle(run: &mut CoilRun) -> Result<(), String> {
    while run.relaid.waiting() > 0 {
        relaid_step(run, u64::MAX)?;
    }
    Ok(())
}

const RELAID_IDLE_SLOTS: u64 = 512;
const RELAID_BEHIND_SLOTS: u64 = 4096;
const RELAID_CEILING: usize = 256;
const RELAID_ONE_IN: u64 = 8;

const PREWARM_MIN_TXS: usize = 4;

fn prewarm_block(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, body: node::Body, senders: &[Address]) -> Result<(), String> {
    let began = now_ns();
    let transactions = match body.transactions() {
        Some(transactions) => transactions,
        None => return Ok(()),
    };
    if transactions.len() != senders.len() || transactions.len() < PREWARM_MIN_TXS {
        return Ok(());
    }
    let warming = follow::prewarm_store(&mut run.store, chain, &run.mirror, &run.hashes, natives, header, &transactions, senders, run.prewarm, run.prewarm_rounds).map_err(|error| format!("prewarm {:?}", error))?;
    run.prewarm_stats[0] += 1;
    run.prewarm_stats[1] += warming.runs;
    run.prewarm_stats[2] += warming.misses;
    run.prewarm_stats[3] += warming.slots;
    run.prewarm_stats[4] += warming.codes;
    run.prewarm_stats[5] += now_ns() - began;
    run.prewarm_stats[6] += warming.chained;
    run.prewarm_stats[7] += warming.rounds;
    run.prewarm_stats[8] += warming.fetched;
    Ok(())
}

fn block_line(run: &mut CoilRun, number: u64, transactions: u64) -> String {
    let ms = |nanos: u64| nanos as f64 / 1e6;
    let ticks = coil::pool::ticks().wrapping_sub(run.tick_origin.0) as f64;
    let nanos = (sys::time::monotonic_nanos() - run.tick_origin.1).max(1) as f64;
    let (device, lag) = run.store.take_read_max_ticks();
    let io_max = device as f64 * nanos / ticks / 1e6;
    let io_lag = lag as f64 * nanos / ticks / 1e6;
    let delays = run_delays();
    let faults = (major_faults("/proc/thread-self/stat"), major_faults("/proc/self/stat"));
    let line = format!("H\t{}\texec\t{:.2}\troot\t{:.2}\tcommit\t{:.2}\tpersist\t{:.2}\tafter\t{:.2}\texec_stall\t{:.2}\troot_stall\t{:.2}\tmisses\t{}\texecs\t{}\taborts\t{}\tzero_misses\t{}\ttxs\t{}\tfetches\t{}\tck\t{}\tcpu\t{:.2}\tlongest\t{:.2}\tparked\t{:.2}\trounds\t{}\tio_max\t{:.2}\tio_lag\t{:.2}\trq_main\t{:.2}\trq_all\t{:.2}\tsl\t{}\twk\t{}\tra\t{}\tra_runs\t{}\tra_posted\t{}\tra_used\t{}\tra_cold\t{}\tra_cold_used\t{}\tra_work\t{}\tpt\t{}\tlwait\t{:.2}\tlstops\t{}\tpre\t{:.2}\tspec\t{:.2}\tkeep\t{:.2}\tseal\t{:.2}\tcwait\t{:.2}\tcstart\t{:.2}\tscr\t{}\tearly\t{}\tflt_main\t{}\tflt_all\t{}\tcrec\t{:.2}\tcapply\t{:.2}\trelaid\t{}\theeds\t{}\troot_reads\t{}\tscouts\t{}\terrands\t{}\tscouted\t{}\tscout_ms\t{:.2}", number, ms(run.phase[0]), ms(run.phase[1]), ms(run.phase[2]), ms(run.phase[3]), ms(run.phase[6]), ms(run.phase[4]), ms(run.phase[5]), run.block_work[0], run.block_work[1], run.block_work[2], run.block_work[3], transactions, run.block_work[4], run.block_ck, ms(run.block_time[0]), ms(run.block_time[1]), ms(run.block_time[2]), run.block_rounds, io_max, io_lag, ms(delays.0.saturating_sub(run.run_delays.0)), ms(delays.1.saturating_sub(run.run_delays.1)), run.slice_on as u8, run.parallel, run.runahead_on as u8, run.block_ahead.runs, run.block_ahead.posted, run.block_ahead.used, run.block_ahead.cold_posted, run.block_ahead.cold_used, run.block_ahead.work, if run.patience_on && !run.runahead_on { run.patience } else { 0 }, ms(run.block_time[3]), run.block_time[4], ms(run.par_phases[0]), ms(run.par_phases[1]), ms(run.par_phases[2]), ms(run.par_phases[3]), ms(run.commit_split[0]), ms(run.commit_split[1]), scrub_on(run, number.saturating_sub(1)) as u8, run.block_settled, faults.0.saturating_sub(run.faults.0), faults.1.saturating_sub(run.faults.1), ms(run.commit_split[2]), ms(run.commit_split[3]), run.relaid.waiting(), on_turn(run.root_hints, number.saturating_sub(1)) as u8, run.root_reads, on_turn(run.scouts, number.saturating_sub(1)) as u8, run.block_scouts.posted, run.block_scouts.run, ms(run.block_scouts.nanos));
    run.faults = faults;
    run.run_delays = delays;
    line
}

fn with_source<'a, R>(run: &'a mut CoilRun, execute: impl FnOnce(&sched::Crew<sched::Parked, sched::OwnedNatives<Natives>>, follow::CoilSource<'a>) -> (R, follow::CoilSource<'a>)) -> Result<R, Stop> {
    let heeds_writes = on_turn(run.root_hints, run.store.head().number);
    let mut source = follow::CoilSource::new(&mut run.store, &run.hashes);
    if let Some(beside) = &run.beside {
        source = source.with_beside(beside.clone());
    } else if run.root_hints > 0 {
        source = source.with_hints(&mut run.roots, heeds_writes);
    }
    let (result, mut source) = execute(&run.crew, source);
    source.finish();
    if let Some(error) = source.failure {
        return Err(Stop::Node(format!("store read failed {:?}", error)));
    }
    run.account_reads += source.account_reads;
    run.storage_reads += source.storage_reads;
    run.code_reads += source.code_reads;
    run.par_deferred += source.deferred;
    run.block_work[0] = source.deferred;
    run.block_work[4] = source.account_reads + source.storage_reads + source.code_reads;
    run.block_work[3] = source.missed.iter().filter(|(_, kind)| *kind == follow::MISS_SLOT_ZERO).count() as u64;
    for (address, kind) in source.missed.iter() {
        run.miss_mix.entry(*address).or_insert([0u64; 4])[*kind as usize] += 1;
    }
    run.par_waits += source.waits;
    run.par_wait_nanos += source.wait_nanos;
    run.par_inflight += source.inflight_at_wait;
    run.par_polls += source.polls;
    run.par_inflight_nanos += source.inflight_nanos;
    run.par_polled_nanos += source.polled_nanos;
    Ok(result)
}

fn report_parallel(run: &mut CoilRun, stats: sched::Report, first: u64, blocks: u64, began: u64, parked_before: u64, ahead_before: sched::AheadStats) {
    let repeated = run.parked.stats().repeats;
    if repeated > run.reads_repeated {
        println!("E\tread_repeated\tblock {}: {} reads had no answer after a second and were asked for again", first, repeated - run.reads_repeated);
        run.reads_repeated = repeated;
    }
    run.par_blocks += blocks;
    run.par_phases = stats.phase_nanos;
    run.block_settled = stats.settled;
    run.block_time = [stats.exec_nanos, stats.longest_nanos, run.parked.stats().park_nanos - parked_before, stats.longest_wait_nanos, stats.longest_stops as u64];
    run.block_ahead = run.parked.ahead_stats().since(&ahead_before);
    run.block_scouts = stats.scouts;
    run.block_work[1] = stats.executions as u64;
    run.block_work[2] = stats.aborts as u64;
    run.block_work[5] = stats.led as u64;
    run.block_work[6] = stats.exec_nanos;
    run.par_executions += stats.executions as u64;
    run.par_worked_nanos += stats.exec_nanos;
    run.par_fallbacks += stats.fallbacks as u64;
    run.par_rounds += stats.rounds as u64;
    run.block_rounds = stats.rounds as u64;
    run.par_aborts += stats.aborts as u64;
    run.par_led += stats.led as u64;
    for conflict in stats.conflicts.iter() {
        let class: u8 = if conflict.tainted { 3 } else if conflict.guard { 2 } else if conflict.rewritten { 1 } else { 0 };
        *run.conflicts.entry((conflict.address, conflict.slot.map(|slot| slot.to_be_bytes()), conflict.fields, class)).or_insert(0) += 1;
    }
    run.probe_passes += stats.probes as u64;
    run.par_nanos += now_ns() - began;
}

fn begin_execution(run: &mut CoilRun, header: &ExecHeader) {
    let entered = now_ns();
    run.phase = [0u64; 7];
    run.block_work = [0u64; 7];
    run.par_phases = [0u64; 4];
    run.block_ck = run.store.checkpointing() as u8;
    if run.sieve_toggle_s > 0 {
        let on = ((entered - run.sieve_epoch) / 1_000_000_000 / run.sieve_toggle_s) % 2 == 0;
        if on != run.sieve_on {
            eprintln!("I\tsieve\tanswering={}", on);
        }
        run.sieve_on = on;
        run.store.sieve_answering(on);
    }
    if run.patience_alternate {
        let on = header.number % 2 == 0;
        if on != run.patience_on {
            run.parked.set_patience(if on { run.patience } else { 0 });
        }
        run.patience_on = on;
    } else if run.patience_toggle_s > 0 {
        let on = ((entered - run.sieve_epoch) / 1_000_000_000 / run.patience_toggle_s) % 2 == 0;
        if on != run.patience_on {
            eprintln!("I\tpatience\ton={}", on);
            run.parked.set_patience(if on { run.patience } else { 0 });
        }
        run.patience_on = on;
    }
    if run.runahead {
        run.runahead_on = !run.runahead_alternate || header.number % 2 == 0;
        run.parked.set_ahead(run.runahead_on);
    }
    run.parked.set_scouts(on_turn(run.scouts, header.number.saturating_sub(1)));
    run.block_scouts = sched::ScoutStats::NONE;
    if run.slice_nanos > 0 {
        let on = !run.slice_alternate || (header.number / 2) % 2 == 0;
        if on != run.slice_on {
            set_slices(if on { run.slice_nanos } else { 0 });
        }
        run.slice_on = on;
    }
    if run.parallel_alternate > 0 && run.parallel_set > 0 {
        run.parallel = if (header.number / 2) % 2 == 0 { run.parallel_alternate } else { run.parallel_set };
    }
    if run.parallel_toggle_s > 0 {
        let on = ((entered - run.sieve_epoch) / 1_000_000_000 / run.parallel_toggle_s) % 2 == 0;
        let workers = if on { run.parallel_set } else { 0 };
        if workers != run.parallel {
            eprintln!("I\tparallel\tworkers={}", workers);
        }
        run.parallel = workers;
    }
}

fn coil_execute(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, body: node::Body, senders: Senders, layer: Option<&stride::Layer>) -> Result<(BlockReport, evm::StateDiff), Stop> {
    begin_execution(run, header);
    let (report, diff) = {
        if layer.is_none() && run.parallel == 0 && run.prewarm > 0 {
            if let Senders::Known(senders) = senders {
                prewarm_block(run, chain, natives, header, body, senders)?;
            }
        }
        if layer.is_none() && run.parallel == 0 && run.probe_rounds > 0 && !matches!(senders, Senders::Unknown) {
            let probe_began = now_ns();
            let mut round = 0u32;
            while round < run.probe_rounds {
                let cache = std::mem::replace(&mut run.codes, node::CodeCache::new(0));
                let backing = follow::ProbeBacking::new(&mut run.store, &run.hashes);
                let (_, overlay) = node::probe_block(chain, Overlay::with_cache(backing, cache), natives, header, body, senders);
                let mut misses = 0u64;
                if let Some(mut overlay) = overlay {
                    let failed = overlay.backing_mut().failed;
                    misses = overlay.backing_mut().misses;
                    if !failed {
                        run.codes = overlay.take_cache();
                    }
                }
                if run.codes.budget() == 0 {
                    run.codes = node::CodeCache::new(CODE_CACHE);
                }
                run.probe_misses += misses;
                round += 1;
                run.probe_passes += 1;
                if misses == 0 {
                    break;
                }
                loop {
                    match run.store.prefetch_poll(true) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(error) => return Err(Stop::Node(format!("prefetch {:?}", error))),
                    }
                }
            }
            run.probe_nanos += now_ns() - probe_began;
        }
        run.exec_settle_mark = run.store.stats().settle_nanos;
        if run.parallel > 0 {
            let began = now_ns();
            run.warm_head.store(header.number, std::sync::atomic::Ordering::Release);
            run.parked.wake();
            run.parked.clear();
            let parked_before = run.parked.stats().park_nanos;
            let ahead_before = run.parked.ahead_stats();
            let parallel = run.parallel;
            let probes = run.probe_rounds;
            let result = with_source(run, |crew, source| match layer {
                Some(layer) => {
                    let source = std::cell::RefCell::new(stride::Reads { base: source, layer });
                    let result = follow::execute_parallel(chain, crew, &source, natives, header, body, senders, parallel, probes);
                    (result, source.into_inner().base)
                }
                None => {
                    let source = std::cell::RefCell::new(source);
                    let result = follow::execute_parallel(chain, crew, &source, natives, header, body, senders, parallel, probes);
                    (result, source.into_inner())
                }
            })?;
            let (report, diff, stats) = match result {
                Ok(done) => done,
                Err(failure) => return Err(wrong(failure_label(failure))),
            };
            report_parallel(run, stats, header.number, 1, began, parked_before, ahead_before);
            (report, diff)
        } else if let Some(layer) = layer {
            stride::serial(run, chain, natives, header, body, senders, layer)?
        } else {
            coil_serial(run, chain, natives, header, body, senders)?
        }
    };
    Ok((report, diff))
}

fn coil_block(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, hash: &B256, body: node::Body, senders: Senders, want_changes: bool) -> Result<(BlockReport, Option<follow::tail::BlockChanges>), Stop> {
    let _reading = run.store.read_undisturbed();
    let (report, checked) = coil_check(run, chain, natives, header, hash, body, senders)?;
    let (diff, matched) = match checked {
        Some(checked) => checked,
        None => return Ok((report, None)),
    };
    let corrected = coil_store(run, header, hash, matched, &[])?;
    let changes = if want_changes { Some(follow::tail::BlockChanges::new(corrected.unwrap_or(diff))) } else { None };
    Ok((report, changes))
}

fn coil_check(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, hash: &B256, body: node::Body, senders: Senders) -> Result<(BlockReport, Option<(evm::StateDiff, Matched)>), Stop> {
    let entered = now_ns();
    let (report, diff) = coil_execute(run, chain, natives, header, body, senders, None)?;
    if !report.verified() {
        metrics::WRONG_BLOCKS.add(1);
        return Ok((report, None));
    }
    let matched = coil_match(run, chain, natives, header, hash, body, senders, &aides::Diff::Ready(&diff), run.parallel > 0, entered, None, &[])?;
    Ok((report, Some((diff, matched))))
}

const HASHES_KEPT: u64 = 1100;
const HASHES_SEEN: u64 = 256;

fn remember(run: &mut CoilRun, header: &ExecHeader, hash: B256) {
    run.hashes.insert(header.number, hash);
    run.stamps.insert(header.number, header.timestamp);
    forget_hashes(&mut run.hashes, &mut run.stamps, &mut run.hashes_from, header.number, run.saved_whole);
}

fn forget_hashes(hashes: &mut HashMap<u64, B256>, stamps: &mut HashMap<u64, u64>, from: &mut u64, head: u64, saved: u64) {
    let keep = (head + 1).saturating_sub(HASHES_KEPT).min((saved + 1).saturating_sub(HASHES_SEEN));
    while *from < keep {
        hashes.remove(from);
        stamps.remove(from);
        *from += 1;
    }
}

fn hashes_missing(hashes: &HashMap<u64, B256>, head: u64) -> Option<(u64, u64)> {
    let missing = |number: &u64| !hashes.contains_key(number);
    let mut seen = (head + 1).saturating_sub(HASHES_SEEN)..=head;
    let first = seen.find(missing)?;
    Some((first, seen.rfind(missing).unwrap_or(first)))
}

#[cfg(test)]
#[test]
fn a_node_that_falls_back_to_its_last_complete_save_knows_the_hashes_a_contract_can_ask_for() {
    let (mut hashes, mut stamps, mut from) = (HashMap::default(), HashMap::default(), 0);
    hashes.insert(0, [0; 32]);
    let (mut saved, mut saving) = (0, 0);
    for head in 1..30_000u64 {
        hashes.insert(head, [1; 32]);
        stamps.insert(head, head);
        forget_hashes(&mut hashes, &mut stamps, &mut from, head, saved);
        assert_eq!(hashes_missing(&hashes, head), None);
        assert_eq!(hashes_missing(&hashes, saved), None);
        if head % 7_000 == 0 {
            (saved, saving) = (saving, head);
        }
    }
    assert_eq!(hashes.len() as u64, 30_000 - from);
    assert_eq!(stamps.len(), hashes.len());
    assert!(from > 20_000);
    hashes.remove(&29_900);
    hashes.remove(&29_950);
    assert_eq!(hashes_missing(&hashes, 29_999), Some((29_900, 29_950)));
    assert_eq!(hashes_missing(&hashes, 29_920), Some((29_900, 29_900)));
}

enum Rooted {
    Places { prior: B256, root: B256, places: keyed::HashMap<B256, B256> },
    Changes { prior: B256, root: B256, changes: coil::ChangeSet },
}

struct Matched {
    info: coil::BlockInfo,
    changes: coil::ChangeSet,
    corrected: Option<evm::StateDiff>,
    prebuilt: bool,
}

fn coil_commit(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, hash: &B256, body: node::Body, senders: Senders, diff: &aides::Diff, parallel_used: bool, entered: u64, sealed: Option<Rooted>, earlier: &[stride::Checked]) -> Result<Option<evm::StateDiff>, Stop> {
    let matched = coil_match(run, chain, natives, header, hash, body, senders, diff, parallel_used, entered, sealed, earlier)?;
    coil_store(run, header, hash, matched, earlier)
}

fn coil_match(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, hash: &B256, body: node::Body, senders: Senders, diff: &aides::Diff, parallel_used: bool, entered: u64, sealed: Option<Rooted>, earlier: &[stride::Checked]) -> Result<Matched, Stop> {
    let prebuilt = sealed.is_some();
    if !prebuilt {
        run.roots.ready();
    }
    let sealed = match sealed {
        Some(Rooted::Changes { prior, root, changes }) => {
            run.changes = changes;
            Some((prior, root, None))
        }
        other => {
            follow::changes_from_diff(diff.get(), &mut run.changes);
            match other {
                Some(Rooted::Places { prior, root, places }) => Some((prior, root, Some(places))),
                _ => None,
            }
        }
    };
    if let Some(file) = run.capture.as_mut() {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&header.number.to_le_bytes());
        out.extend_from_slice(hash.as_slice());
        out.extend_from_slice(header.parent_hash.as_slice());
        out.extend_from_slice(header.state_root.as_slice());
        run.changes.encode(&mut out);
        let framed = (out.len() as u64).to_le_bytes();
        if file.write_all(&framed).and_then(|_| file.write_all(&out)).is_err() {
            return Err(Stop::Node("capture write".to_string()));
        }
    }
    let settled = run.store.stats().settle_nanos;
    run.exec_settle_nanos += settled - run.exec_settle_mark;
    let began = now_ns();
    run.phase[0] = began - entered;
    run.phase[4] = settled - run.exec_settle_mark;
    let first = earlier.first().map_or(header, |block| &block.header);
    let info = coil::BlockInfo { number: header.number, hash: *hash, parent_hash: first.parent_hash };
    let sealed = match sealed {
        Some((prior, root, places)) if places.as_ref().is_none_or(|places| follow::adopt_storage_roots(&mut run.changes, places)) => Some((prior, root)),
        Some((prior, _, _)) => {
            roots_revert(run, diff.get(), first.number - 1, &prior)?;
            None
        }
        None => None,
    };
    if !earlier.is_empty() && !prebuilt {
        prefetch_commit(run)?;
    }
    let (prior, mut applied) = match sealed {
        Some((prior, root)) => (prior, Ok(root)),
        None => {
            let prior = run.roots.root();
            let asked = run.store.stats().page_misses;
            let applied = run.roots.apply(&mut run.store, &mut run.changes, header.number);
            run.root_reads = run.store.stats().page_misses - asked;
            (prior, applied)
        }
    };
    let mut corrected: Option<evm::StateDiff> = None;
    if let Ok(root) = applied {
        if root != header.state_root {
            roots_revert(run, diff.get(), first.number - 1, &prior)?;
            if parallel_used {
                let (serial_report, serial_diff) = coil_serial(run, chain, natives, header, body, senders)?;
                let parallel_lines = diff_lines(diff.get());
                let serial_lines = diff_lines(&serial_diff);
                for line in serial_lines.iter().filter(|line| !parallel_lines.contains(line)) {
                    println!("D\t{}\tserial\t{}", header.number, line);
                }
                for line in parallel_lines.iter().filter(|line| !serial_lines.contains(line)) {
                    println!("D\t{}\tparallel\t{}", header.number, line);
                }
                run.divergences += 1;
                metrics::DIVERGENCES.add(1);
                if !serial_report.verified() {
                    return Err(wrong(format!("serial retry after parallel root 0x{} failed verification", hex(&root))));
                }
                follow::changes_from_diff(&serial_diff, &mut run.changes);
                applied = run.roots.apply(&mut run.store, &mut run.changes, header.number);
                if let Ok(again) = applied {
                    if again != header.state_root {
                        roots_revert(run, &serial_diff, first.number - 1, &prior)?;
                    } else {
                        corrected = Some(serial_diff);
                    }
                }
            }
        }
    }
    let mut wrong_withdrawals = false;
    if let (Ok(root), Some(claimed)) = (&applied, header.withdrawals_root) {
        if *root == header.state_root && chain.is_active(chainspec::Fork::Isthmus, header.timestamp) {
            match run.roots.warm_storage(&mut run.store, &keccak::keccak256(&MESSAGE_PASSER)) {
                Ok(found) => wrong_withdrawals = found != claimed,
                Err(error) => applied = Err(error),
            }
        }
    }
    if wrong_withdrawals {
        roots_revert(run, corrected.as_ref().unwrap_or(diff.get()), first.number - 1, &prior)?;
        return Err(wrong("the header's withdrawals root is not the message passer's storage root".to_string()));
    }
    let nanos = now_ns() - began;
    run.commit_nanos += nanos;
    match applied {
        Err(error) => {
            run.roots_dirty = true;
            Err(Stop::Node(format!("commit {:?}", follow::CommitError::Root(error))))
        }
        Ok(root) if root != header.state_root => Err(wrong(format!("STATE ROOT MISMATCH computed 0x{} header 0x{}", hex(&root), hex(&header.state_root)))),
        Ok(_) => {
            run.root_nanos += nanos;
            run.root_settle_nanos += run.store.stats().settle_nanos - settled;
            run.phase[1] = nanos;
            let lanes = run.roots.stats().settle_nanos;
            run.phase[5] = run.store.stats().settle_nanos - settled + lanes - run.lane_settle;
            run.lane_settle = lanes;
            Ok(Matched { info, changes: std::mem::replace(&mut run.changes, coil::ChangeSet::new()), corrected, prebuilt })
        }
    }
}

fn prefetch_commit(run: &mut CoilRun) -> Result<(), Stop> {
    run.store.prefetch_changes(&mut run.changes).map_err(|error| Stop::Node(format!("commit prefetch {:?}", error)))
}

fn coil_store(run: &mut CoilRun, header: &ExecHeader, hash: &B256, matched: Matched, earlier: &[stride::Checked]) -> Result<Option<evm::StateDiff>, Stop> {
    let began = now_ns();
    let stats = run.store.stats();
    let before = [stats.settle_nanos, stats.start_nanos, stats.record_nanos, stats.apply_nanos];
    run.changes = matched.changes;
    let committed = if earlier.is_empty() {
        prefetch_commit(run)?;
        run.store.commit(&matched.info, &mut run.changes)
    } else {
        run.store.commit_stride(&matched.info, &mut run.changes)
    };
    if let Err(error) = committed {
        return Err(Stop::Node(format!("commit {:?}", follow::CommitError::Store(error))));
    }
    run.committed_at = now_ns();
    let stats = run.store.stats();
    run.commit_split = [stats.settle_nanos - before[0], stats.start_nanos - before[1], stats.record_nanos - before[2], stats.apply_nanos - before[3]];
    let (keys, segments) = run.store.take_relaid();
    run.relaid_segments += segments;
    run.relaid.add(keys.as_slice(), if earlier.is_empty() { 1 } else { RELAID_ONE_IN });
    if run.relaid.waiting() > RELAID_CEILING {
        relaid_step(run, RELAID_BEHIND_SLOTS)?;
    }
    run.phase[2] = now_ns() - began;
    run.commit_nanos += run.phase[2];
    run.block_ck |= (run.store.checkpointing() as u8) << 1;
    let after = now_ns();
    for block in earlier {
        remember(run, &block.header, block.hash);
        metrics::committed(&block.header, [block.elapsed, 0, 0], false, &run.store.stats());
    }
    metrics::committed(header, [run.phase[0], run.phase[1], run.phase[2]], matched.prebuilt, &run.store.stats());
    remember(run, header, *hash);
    if earlier.is_empty() {
        if let Err(error) = run.store.checkpoint_copy(2048) {
            return Err(Stop::Node(format!("checkpoint copy {:?}", error)));
        }
    }
    let sieve_began = now_ns();
    let sieved = if !earlier.is_empty() && run.sieve_step > 0 {
        run.store.sieve_backfill()
    } else {
        run.store.sieve_step(run.sieve_step)
    };
    if let Err(error) = sieved {
        return Err(Stop::Node(format!("sieve {:?}", error)));
    }
    run.sieve_nanos += now_ns() - sieve_began;
    coil_grow(run, header.timestamp).map_err(Stop::Node)?;
    persist_step(run);
    if persist_due(run, header.number, earlier.is_empty() && (!run.far_behind || run.engine)) {
        relaid_settle(run)?;
        let persist_began = now_ns();
        coil_persist(run, true);
        run.phase[3] = now_ns() - persist_began;
    }
    run.parked.clear();
    run.roots.rest();
    run.phase[6] = (now_ns() - after).saturating_sub(run.phase[3]);
    Ok(matched.corrected)
}

fn stray_block(run: &mut CoilRun, chain: &'static chainspec::ChainConfig, keeper: &keeper::Keeper, real: &Item, workers: usize) -> Result<Option<Item>, String> {
    let (Some(step), Some(header), Some(list)) = (keeper.head(), node::parse_header(&real.header), node::transactions_of(&real.body)) else { return Ok(None) };
    let transactions: Vec<Vec<u8>> = list.iter().filter(|raw| raw.first() == Some(&types::DEPOSIT_TX_TYPE)).map(|raw| raw.to_vec()).collect();
    let params = chainspec::decode_jovian_extra_data(header.extra_data.as_slice()).map_err(|_| "extra data")?;
    let mut fees = [0u8; 8];
    fees[..4].copy_from_slice(&params.denominator.to_be_bytes());
    fees[4..].copy_from_slice(&params.elasticity.to_be_bytes());
    let attributes = derive::PayloadAttributes {
        timestamp: header.timestamp,
        timestamp_millis_part: 0,
        prev_randao: header.prevrandao,
        suggested_fee_recipient: header.coinbase,
        parent_beacon_block_root: header.parent_beacon_block_root,
        withdrawals: true,
        transactions,
        no_tx_pool: true,
        gas_limit: header.gas_limit,
        eip1559_params: Some(fees),
        min_base_fee: params.min_base_fee,
        l1_origin_number: 0,
        l1_origin_hash: [0; 32],
        sequence_number: 0,
        system_config: derive::SystemConfig::genesis(chain),
    };
    match derived_block(run, chain, step, &attributes, workers)? {
        Derived::Block(item) if item.hash != real.hash => Ok(Some(item)),
        _ => Ok(None),
    }
}

fn rewind_served(run: &mut CoilRun, keeper: &mut keeper::Keeper, number: u64, hash: &B256, header: &ExecHeader, rpc: Option<&rpc_service::RpcService>) -> Result<(), String> {
    keeper.recall(run, number);
    let first_lsn = run.store.lsn() + 1;
    let mut undone = rpc.map(|_| follow::tail::UndoneChanges::new());
    rewind_to(run, number, hash, &header.state_root, undone.as_mut())?;
    keeper.rewound(number);
    if let (Some(svc), Some(undone)) = (rpc, undone) {
        let (safe, finalized) = keeper.proven();
        let version = run.roots.take_olds().version;
        svc.rewind(rpc_service::Rewind { first_lsn, last_lsn: run.store.lsn(), number, hash: *hash, header: header.clone(), undone, version, hashes: run.hashes.clone(), safe, finalized });
    }
    Ok(())
}

const SYNCED_WITHIN: u64 = 50;

fn sync_state(starting: u64, current: u64, peers: u64) -> Option<rpc_service::SyncState> {
    if peers > current + SYNCED_WITHIN { Some(rpc_service::SyncState { starting, current, highest: peers }) } else { None }
}

fn mind(run: &mut CoilRun, chain: &'static chainspec::ChainConfig, keeper: &mut keeper::Keeper, net: &mut Node, pending: &mut Shelf, recovery: &mut node::Recovery, parent: &mut B256, previous: &mut Option<ExecHeader>, next_number: &mut u64, idle: bool, workers: usize, rpc: Option<&rpc_service::RpcService>, anchor_number: u64, far_tip: u64) -> Result<(), String> {
    let marks = keeper.proven();
    keeper.listen();
    if let Some(switch) = keeper.arrived(net, run) {
        rewind_served(run, keeper, switch.target, &switch.hash, &switch.header, rpc)?;
        (*parent, *next_number, *previous) = (switch.hash, switch.target + 1, Some(switch.header));
        for item in switch.items {
            pending.put(Item { vouched: true, ..item }, recovery);
        }
    }
    if let Some((build, step)) = keeper.due(parent) {
        let header = node::parse_header(step.header.as_slice()).ok_or("safe header undecodable")?;
        if step.hash != *parent {
            rewind_served(run, keeper, step.number, &step.hash, &header, rpc)?;
            (*parent, *next_number, *previous) = (step.hash, step.number + 1, Some(header));
        }
        if let Some(svc) = rpc {
            svc.block_running(true);
        }
        let derived = derived_block(run, chain, &step, &build.attributes, workers);
        if let Some(svc) = rpc {
            svc.block_running(false);
        }
        match derived? {
            Derived::Block(item) => {
                keeper.built(item.number);
                pending.clear(item.number, recovery);
                pending.put(item, recovery);
            }
            Derived::Refused(reason) => {
                println!("R\tl1\trefused\t{}\t{}", step.number + 1, reason);
                keeper.refused();
            }
        }
    }
    if keeper.proven() != marks {
        metrics::proven(keeper.proven());
    }
    if let Some(svc) = rpc.filter(|_| keeper.proven() != marks) {
        let (safe, finalized) = keeper.proven();
        svc.update_meta(safe, finalized, sync_state(anchor_number, next_number.saturating_sub(1), net.peer_latest().max(far_tip)));
    }
    if idle && net.is_done() {
        keeper.look_back(net, run, *next_number - 1, *parent);
    }
    Ok(())
}

fn rlp_encode_header(header: &ExecHeader, transactions_root: &B256) -> Vec<u8> {
    let mut out = Vec::with_capacity(600);
    let mark = rlp::begin_list(&mut out);
    rlp::encode_bytes(&mut out, header.parent_hash.as_slice());
    rlp::encode_bytes(&mut out, &[0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47]);
    rlp::encode_bytes(&mut out, header.coinbase.as_slice());
    rlp::encode_bytes(&mut out, header.state_root.as_slice());
    rlp::encode_bytes(&mut out, transactions_root.as_slice());
    rlp::encode_bytes(&mut out, header.receipts_root.as_slice());
    rlp::encode_bytes(&mut out, header.logs_bloom.as_slice());
    rlp::encode_u64(&mut out, 0);
    rlp::encode_u64(&mut out, header.number);
    rlp::encode_u64(&mut out, header.gas_limit);
    rlp::encode_u64(&mut out, header.gas_used);
    rlp::encode_u64(&mut out, header.timestamp);
    rlp::encode_bytes(&mut out, header.extra_data.as_slice());
    rlp::encode_bytes(&mut out, header.prevrandao.as_slice());
    rlp::encode_bytes(&mut out, &[0u8; 8]);
    rlp::encode_be_trimmed(&mut out, header.base_fee.to_be_bytes().as_slice());
    if let Some(root) = header.withdrawals_root {
        rlp::encode_bytes(&mut out, root.as_slice());
        rlp::encode_u64(&mut out, header.blob_gas_used.unwrap_or(0));
        rlp::encode_u64(&mut out, 0);
        rlp::encode_bytes(&mut out, header.parent_beacon_block_root.unwrap_or([0u8; 32]).as_slice());
    }
    rlp::end_list(&mut out, mark);
    out
}

fn rlp_encode_body(transactions: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let outer = rlp::begin_list(&mut out);
    let txs = rlp::begin_list(&mut out);
    for raw in transactions {
        if !raw.is_empty() && raw[0] >= 0xc0 {
            out.extend_from_slice(raw.as_slice());
        } else {
            rlp::encode_bytes(&mut out, raw.as_slice());
        }
    }
    rlp::end_list(&mut out, txs);
    let ommers = rlp::begin_list(&mut out);
    rlp::end_list(&mut out, ommers);
    let withdrawals = rlp::begin_list(&mut out);
    rlp::end_list(&mut out, withdrawals);
    rlp::end_list(&mut out, outer);
    out
}

#[derive(Default)]
struct ReplayDrill {
    skip: usize,
    stride: usize,
    wait_ms: u64,
    linger_ms: u64,
    pace_ms: u64,
    rewind_every: usize,
    rewind_depth: usize,
    state_file: String,
    headers_file: String,
    undo_blocks: usize,
    safe_lag: u64,
}

fn run_replay_chain(path: &str, datadir: &str, limit: usize, parallel: usize, serving: Option<rpc_service::RpcConfig>, drill: &ReplayDrill) {
    use std::io::BufRead;
    let chain = chainspec::chain_config_by_id(8453).expect("base chain");
    let file = std::fs::File::open(path).expect("replay chain file");
    let reader = std::io::BufReader::new(file);
    struct ReplayBlock {
        number: u64,
        timestamp: u64,
        gas_limit: u64,
        base_fee: U256,
        coinbase: Address,
        prevrandao: B256,
        parent_hash: B256,
        parent_beacon: Option<B256>,
        txs: Vec<Vec<u8>>,
        senders: Vec<Address>,
    }
    let mut codes: Vec<(B256, Vec<u8>)> = Vec::new();
    let mut blocks: Vec<ReplayBlock> = Vec::new();
    let mut init_accounts: HashMap<Address, Option<coil::AccountValue>> = HashMap::default();
    let mut init_slots: HashMap<(Address, [u8; 32]), U256> = HashMap::default();
    let mut init_hashes: HashMap<u64, B256> = HashMap::default();
    let mut used_codes: keyed::HashSet<usize> = keyed::HashSet::default();
    let mut loading_done = false;
    for line in reader.lines() {
        let line = line.expect("line");
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.is_empty() {
            continue;
        }
        match fields[0] {
            "code" => {
                let bytes = unhex(fields[1]);
                let hash = keccak::keccak256(bytes.as_slice());
                codes.push((hash, bytes));
            }
            "block" => {
                if limit > 0 && blocks.len() >= limit {
                    loading_done = true;
                    break;
                }
                let coinbase_bytes = unhex(fields[5]);
                let mut coinbase = [0u8; 20];
                coinbase.copy_from_slice(&coinbase_bytes);
                let parent_beacon = if fields[8] == "-" { None } else { Some(unhex32(fields[8])) };
                blocks.push(ReplayBlock {
                    number: fields[1].parse().expect("number"),
                    timestamp: fields[2].parse().expect("timestamp"),
                    gas_limit: fields[3].parse().expect("gas_limit"),
                    base_fee: U256::from_be_bytes(&unhex32(fields[4])),
                    coinbase,
                    prevrandao: unhex32(fields[6]),
                    parent_hash: unhex32(fields[7]),
                    parent_beacon,
                    txs: Vec::new(),
                    senders: Vec::new(),
                });
            }
            "tx" => {
                if let Some(block) = blocks.last_mut() {
                    block.txs.push(unhex(fields[1]));
                }
            }
            "absent" => {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(&unhex(fields[1]));
                init_accounts.entry(addr).or_insert(None);
            }
            "account" => {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(&unhex(fields[1]));
                if !init_accounts.contains_key(&addr) {
                    let code_hash = match fields[4].strip_prefix('@') {
                        Some(index) => {
                            let idx: usize = index.parse().expect("code index");
                            used_codes.insert(idx);
                            codes[idx].0
                        }
                        None => KECCAK_EMPTY,
                    };
                    init_accounts.insert(addr, Some(coil::AccountValue {
                        balance: U256::from_be_bytes(&unhex32(fields[2])),
                        nonce: fields[3].parse().expect("nonce"),
                        code_hash,
                        storage_root: coil::EMPTY_STORAGE_ROOT,
                    }));
                }
            }
            "storage" => {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(&unhex(fields[1]));
                let slot = unhex32(fields[2]);
                init_slots.entry((addr, slot)).or_insert_with(|| U256::from_be_bytes(&unhex32(fields[3])));
            }
            "blockhash" => {
                let num: u64 = fields[1].parse().expect("blockhash num");
                init_hashes.entry(num).or_insert_with(|| unhex32(fields[2]));
            }
            _ => {}
        }
    }
    let _ = loading_done;
    assert!(!blocks.is_empty(), "empty replay chain");
    for block in blocks.iter_mut() {
        let views: Vec<&[u8]> = block.txs.iter().map(|raw| raw.as_slice()).collect();
        block.senders = executor::recover_senders(views.as_slice()).into_iter().map(|s| s.unwrap_or([0u8; 20])).collect();
    }
    assert!(!datadir.is_empty(), "--replay-chain needs --datadir");
    let dir = format!("{}/replay-chain", datadir);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("replay datadir");
    let store_prefix = format!("{}/coil", dir);
    let mut cfg = coil::Config::new();
    cfg.pool_pages = 1 << 16;
    cfg.checkpoint_background = true;
    cfg.checkpoint_blocks = 64;
    cfg.backing = sysraw::PageBacking::Transparent;
    if drill.undo_blocks > 0 {
        cfg.undo_blocks = drill.undo_blocks;
    }
    let mut store = coil::Store::create(store_prefix.as_bytes(), cfg).expect("replay store");
    let mut changes = coil::ChangeSet::new();
    for idx in used_codes.iter() {
        let (hash, bytes) = &codes[*idx];
        changes.add_code(hash, bytes.as_slice());
    }
    for (addr, acct) in init_accounts.iter() {
        if let Some(value) = acct {
            changes.set_account(addr, value);
        }
    }
    for ((addr, slot), value) in init_slots.iter() {
        if !value.is_zero() && matches!(init_accounts.get(addr), Some(Some(_))) {
            changes.set_slot(addr, slot, *value);
        }
    }
    let anchor_number = blocks[0].number - 1;
    let anchor_hash = blocks[0].parent_hash;
    let mut root_cfg = rootd::Config::new();
    root_cfg.arena_bytes = 256 << 20;
    root_cfg.backing = sysraw::PageBacking::Transparent;
    let mut roots = rootd::RootState::empty(root_cfg).expect("replay roots");
    let init_root = roots.apply(&mut store, &mut changes, anchor_number).expect("init root");
    store.commit(&coil::BlockInfo { number: anchor_number, hash: anchor_hash, parent_hash: [0u8; 32] }, &mut changes).expect("init commit");
    store.checkpoint().expect("init checkpoint");
    init_hashes.insert(anchor_number, anchor_hash);
    let mut check = if drill.stride > 0 {
        assert!((2..=coil::MAX_STRIDE as usize).contains(&drill.stride) && drill.rewind_every == 0 && serving.is_none());
        let anchor = coil::BlockInfo { number: anchor_number, hash: anchor_hash, parent_hash: [0; 32] };
        Some(stride::Replay::new(&dir, cfg, anchor, &mut changes, &mut roots, &init_hashes, parallel))
    } else {
        None
    };
    let mut recorded = Vec::new();
    let lagging = |number: u64, times: u64| (drill.safe_lag > 0).then(|| number.saturating_sub(times * drill.safe_lag).max(anchor_number));

    let start_serving = |store: &mut coil::Store, roots: &mut rootd::RootState, serving: rpc_service::RpcConfig, initial: rpc_service::InitialBlock| {
        let svc = rpc_service::RpcService::start(store, roots.lookout(), chain, initial, serving).expect("replay rpc");
        if svc.proof_files().is_some() {
            roots.keep_olds();
        }
        println!("I\trpc\tport\t{}", svc.port());
        if drill.wait_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(drill.wait_ms));
        }
        svc
    };
    let mut serving = serving;
    let mut rpc_svc = if let Some(serving) = serving.take_if(|_| drill.skip == 0) {
        let init_header = ExecHeader {
            parent_hash: [0u8; 32],
            coinbase: blocks[0].coinbase,
            state_root: init_root,
            receipts_root: [0u8; 32],
            logs_bloom: [0u8; 256],
            number: anchor_number,
            gas_limit: blocks[0].gas_limit,
            gas_used: 0,
            timestamp: blocks[0].timestamp.saturating_sub(1),
            prevrandao: blocks[0].prevrandao,
            base_fee: blocks[0].base_fee,
            blob_gas_used: Some(0),
            parent_beacon_block_root: blocks[0].parent_beacon,
            extra_data: Vec::new(),
            withdrawals_root: Some(coil::EMPTY_STORAGE_ROOT),
        };
        let init_rlp = rlp_encode_header(&init_header, &coil::EMPTY_STORAGE_ROOT);
        let initial = rpc_service::InitialBlock { number: anchor_number, hash: anchor_hash, header: Some(init_header), header_rlp: Some(init_rlp), hashes: init_hashes.clone() };
        Some(start_serving(&mut store, &mut roots, serving, initial))
    } else {
        None
    };

    let parked = std::sync::Arc::new(sched::Parked::new());
    let crew = sched::Crew::new(std::sync::Arc::clone(&parked));
    let mut code_cache = node::CodeCache::new(128 << 20);
    let mut hashes = init_hashes;
    let mut total_exec_ns = 0u64;
    let mut total_root_ns = 0u64;
    let mut total_commit_ns = 0u64;
    let mut total_publish_ns = 0u64;
    let mut total_gas = 0u64;
    let mut total_txs = 0u64;
    let mut mixed_receipts = 0u64;
    let mut real_headers: HashMap<u64, Vec<u8>> = HashMap::default();
    if !drill.headers_file.is_empty() {
        for line in std::fs::read_to_string(&drill.headers_file).expect("replay headers").lines() {
            let (number, header) = line.split_once(' ').expect("number and header");
            real_headers.insert(number.parse().expect("header number"), unhex(header));
        }
    }
    let transactions_roots: Vec<B256> = blocks.iter().map(|block| types::ordered_trie_root(&block.txs.iter().map(|raw| raw.as_slice()).collect::<Vec<&[u8]>>())).collect();
    let wall_began = now_ns();
    let mut heads: Vec<(B256, ExecHeader)> = Vec::new();
    let mut at = 0usize;
    let mut until_rewind = drill.rewind_every;
    while at < blocks.len() {
        if drill.rewind_every > 0 && until_rewind == 0 && at > drill.rewind_depth {
            until_rewind = drill.rewind_every + drill.rewind_depth;
            let target = at - drill.rewind_depth - 1;
            let first_lsn = store.lsn() + 1;
            store.undo_changes(drill.rewind_depth, &mut changes).expect("replay undo");
            let mut undone = follow::tail::UndoneChanges::new();
            undone.add(&changes);
            roots.apply(&mut store, &mut changes, blocks[target].number).expect("replay undo root");
            for _ in 0..drill.rewind_depth {
                store.unwind().expect("replay unwind");
            }
            hashes.retain(|number, _| *number <= blocks[target].number);
            heads.truncate(target + 1);
            let (hash, header) = &heads[target];
            if let Some(svc) = rpc_svc.as_ref() {
                let version = roots.take_olds().version;
                svc.rewind(rpc_service::Rewind { first_lsn, last_lsn: store.lsn(), number: blocks[target].number, hash: *hash, header: header.clone(), undone, version, hashes: hashes.clone(), safe: None, finalized: None });
            }
            at = target + 1;
        }
        until_rewind = until_rewind.saturating_sub(1);
        if drill.pace_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(drill.pace_ms));
        }
        let block = &blocks[at];
        at += 1;
        let natives = natives_for(chain, block.timestamp);
        let body_rlp = rlp_encode_body(block.txs.as_slice());
        let tx_views: Vec<&[u8]> = block.txs.iter().map(|raw| raw.as_slice()).collect();
        let exec_header = ExecHeader {
            parent_hash: block.parent_hash,
            coinbase: block.coinbase,
            state_root: [0u8; 32],
            receipts_root: [0u8; 32],
            logs_bloom: [0u8; 256],
            number: block.number,
            gas_limit: block.gas_limit,
            gas_used: 0,
            timestamp: block.timestamp,
            prevrandao: block.prevrandao,
            base_fee: block.base_fee,
            blob_gas_used: Some(0),
            parent_beacon_block_root: block.parent_beacon,
            extra_data: Vec::new(),
            withdrawals_root: Some(coil::EMPTY_STORAGE_ROOT),
        };
        if let Some(svc) = rpc_svc.as_ref() {
            svc.block_running(true);
        }
        let t0 = now_ns();
        let (output_gas, output_receipts_root, output_bloom, output_blob_gas, receipts, diff) = if parallel > 0 && check.is_none() {
            parked.wake();
            parked.clear();
            let source = std::cell::RefCell::new(follow::CoilSource::new(&mut store, &hashes));
            let (report, diff, _) = follow::execute_parallel(chain, &crew, &source, &natives, &exec_header, node::Body::Encoded(body_rlp.as_slice()), Senders::Known(block.senders.as_slice()), parallel, 0).expect("parallel exec");
            source.into_inner().finish();
            let receipts: Vec<history::Receipt> = report.receipts.into_iter().map(history::receipt_from_summary).collect();
            (report.gas_used, report.computed_receipts_root, [0u8; 256], Some(0), receipts, diff)
        } else {
            let input = node::block_input(&exec_header, tx_views.as_slice(), Senders::Known(block.senders.as_slice()));
            let cache = std::mem::replace(&mut code_cache, node::CodeCache::new(0));
            let overlay = Overlay::with_cache(follow::CoilBacking::new(&mut store, &hashes), cache);
            let (output, mut overlay) = executor::execute_block(chain, overlay, &natives, &input).expect("serial exec");
            code_cache = overlay.take_cache();
            let receipts: Vec<history::Receipt> = output.receipts.iter().map(history::receipt_from_executed).collect();
            (output.gas_used, output.receipts_root, output.logs_bloom, output.blob_gas_used, receipts, output.state)
        };
        let t1 = now_ns();
        follow::changes_from_diff(&diff, &mut changes);
        let state_root = roots.apply(&mut store, &mut changes, block.number).expect("replay root");
        let t2 = now_ns();
        let mut final_header = exec_header;
        final_header.gas_used = output_gas;
        final_header.receipts_root = output_receipts_root;
        final_header.logs_bloom = output_bloom;
        final_header.blob_gas_used = output_blob_gas;
        final_header.state_root = state_root;
        let header_rlp = match real_headers.get(&block.number) {
            Some(header) => header.clone(),
            None => rlp_encode_header(&final_header, &transactions_roots[at - 1]),
        };
        let block_hash = blocks.get(at).map_or_else(|| keccak::keccak256(header_rlp.as_slice()), |next| next.parent_hash);
        store.commit(&coil::BlockInfo { number: block.number, hash: block_hash, parent_hash: block.parent_hash }, &mut changes).expect("replay commit");
        let _ = store.checkpoint_copy(2048);
        hashes.insert(block.number, block_hash);
        if let Some(check) = check.as_mut() {
            check.record(&diff);
            final_header.withdrawals_root = Some(store.account(&MESSAGE_PASSER).unwrap().map_or(coil::EMPTY_STORAGE_ROOT, |value| value.storage_root));
            recorded.push((block_hash, final_header.clone(), body_rlp.clone(), block.senders.clone()));
        }
        if drill.rewind_every > 0 {
            heads.push((block_hash, final_header.clone()));
        }
        let t3 = now_ns();
        metrics::committed(&final_header, [t1 - t0, t2 - t1, t3 - t2], false, &store.stats());
        if let Some(svc) = rpc_svc.as_ref() {
            svc.block_running(false);
            svc.commit_block(rpc_service::CommittedBlock {
                lsn: store.lsn(),
                number: block.number,
                hash: block_hash,
                header: final_header,
                header_rlp,
                body_rlp,
                receipts,
                senders: Some(block.senders.clone()),
                changes: follow::tail::BlockChanges::new(diff),
                record: if svc.keeps_state() { store.last_record().to_vec() } else { Vec::new() },
                olds: roots.take_olds(),
                safe: lagging(block.number, 1),
                finalized: lagging(block.number, 2),
                syncing: None,
            });
        }
        let t4 = now_ns();
        total_exec_ns += t1 - t0;
        total_root_ns += t2 - t1;
        total_commit_ns += t3 - t2;
        total_publish_ns += t4 - t3;
        if let Some(serving) = serving.take_if(|_| at == drill.skip) {
            let initial = rpc_service::InitialBlock { number: block.number, hash: block_hash, header: None, header_rlp: None, hashes: hashes.clone() };
            rpc_svc = Some(start_serving(&mut store, &mut roots, serving, initial));
        }
        total_gas += output_gas;
        total_txs += block.txs.len() as u64;
        mixed_receipts = mixed_receipts.rotate_left(7) ^ u64::from_le_bytes(output_receipts_root[0..8].try_into().unwrap());
    }
    let wall_ns = now_ns() - wall_began;
    println!(
        "F\treplay\tblocks={}\ttxs={}\tgas={}\twall_ms={:.1}\texec_ms={:.1}\troot_ms={:.1}\tcommit_ms={:.1}\tpub_ms={:.2}\tblocks_per_s={:.1}\tmgas_per_s={:.1}\treceipts={:016x}",
        blocks.len(),
        total_txs,
        total_gas,
        wall_ns as f64 / 1e6,
        total_exec_ns as f64 / 1e6,
        total_root_ns as f64 / 1e6,
        total_commit_ns as f64 / 1e6,
        total_publish_ns as f64 / 1e6,
        blocks.len() as f64 * 1e9 / wall_ns as f64,
        total_gas as f64 * 1e3 / wall_ns as f64,
        mixed_receipts
    );
    if let Some(mut check) = check {
        check.check(chain, &recorded, drill.stride);
        check.compare(&mut store, recorded.len());
    }
    if !drill.state_file.is_empty() {
        let mut out = String::new();
        for address in init_accounts.keys() {
            let value = store.account(address).expect("replay account");
            let (balance, nonce, code_hash) = value.map_or((U256::ZERO, 0, KECCAK_EMPTY), |value| (value.balance, value.nonce, value.code_hash));
            out.push_str(&format!("account 0x{} 0x{} {} 0x{}\n", hex(address), hex(&balance.to_be_bytes()), nonce, hex(&code_hash)));
        }
        for (address, slot) in init_slots.keys() {
            let value = store.storage(address, slot).expect("replay slot");
            out.push_str(&format!("slot 0x{} 0x{} 0x{}\n", hex(address), hex(slot), hex(&value.to_be_bytes())));
        }
        std::fs::write(&drill.state_file, out).expect("replay state file");
        println!("I\treplay\tstate_written");
    }
    if drill.linger_ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(drill.linger_ms));
    }
    if let Some(svc) = rpc_svc {
        svc.shutdown();
    }
}

fn time_holds(chain: &chainspec::ChainConfig, number: u64, body: &[u8]) -> bool {
    node::transactions_of(body).is_some_and(|transactions| derive::base_time_holds(chain, number, &transactions))
}

fn refuse(block: &Item, reason: &str, follow: bool, guide: &mut Guide, net: &mut Node, pending: &mut Shelf, recovery: &mut node::Recovery, halted: &mut Option<String>) {
    let now = now_ns();
    recovery.forget(sender_key(&block.hash));
    let range = net.range_of_supplier(block.supplier);
    let ranges = guide.refuse(block.number, block.hash, range, now);
    println!("E\t{}\t{}\t0\t0.000\tREFUSED 0x{} {}\tfrom\t{:?}\tranges\t{}\tvouched\t{}", block.number, block.transaction_count, hex(&block.hash), reason, range, ranges, block.vouched as u8);
    if block.vouched || (!follow && ranges >= INDEPENDENT) {
        *halted = Some(format!("{} {}", block.number, reason));
        return;
    }
    net.ban(block.supplier);
    pending.clear_unvouched(recovery);
    guide.rest(net, now, 0);
}

fn main() {
    halt::install();
    let wide = memory::widen_code();
    let mut secret = [0u8; 32];
    let mut seed = [0u8; 32];
    sys::file::fill_random(&mut secret).expect("random");
    sys::file::fill_random(&mut seed).expect("random");
    let mut config = Config::base_mainnet(&secret, &seed);
    config.udp_port = Some(0);
    let mut rpc_address = String::new();
    let mut tag = "latest".to_string();
    let mut count: u64 = 2000;
    let mut until: u64 = 0;
    let mut stride = 8192u64;
    let mut stride_slots = 1usize << 18;
    let mut stride_beside = true;
    let mut stride_apart = true;
    let mut bootnodes: Vec<String> = Vec::new();
    let mut peers: Vec<String> = Vec::new();
    let mut duration_ms: u64 = 600_000;
    let mut quiet = false;
    let mut coil_snapshot = String::new();
    let mut coil_overlay = String::new();
    let mut coil_roots = String::new();
    let mut coil_hashes = String::new();
    let mut pool_mb: usize = 4096;
    let mut recover_threads: usize = 2;
    let mut arena_mb: usize = 48 << 10;
    let mut memory_mb: u64 = 0;
    let mut memo_mb: usize = 768;
    let mut root_lanes: usize = 8;
    let mut root_hints: u64 = 1;
    let mut scouts: u64 = 1;
    let mut outriders: Option<usize> = None;
    let mut capture = String::new();
    let mut persist = String::new();
    let mut persist_every: u64 = 512;
    let mut persist_pace_mb_s: u64 = 0;
    let mut persist_pace_alternate = false;
    let mut follow = false;
    let mut l1_url = String::new();
    let mut l1_beacon = String::new();
    let mut l1_only = false;
    let mut l1_doubt: u64 = 0;
    let mut stray_every: u64 = 0;
    let mut rewind_crash: u32 = 0;
    let mut undo_blocks: usize = 0;
    let mut first_word_s: u64 = 20;
    let mut cl_peers: Vec<String> = Vec::new();
    let mut cl_book_path = String::new();
    let mut own_milestones: Vec<(u64, B256)> = Vec::new();
    let mut unsafe_signer = String::new();
    let mut probe_rounds: u32 = 0;
    let mut prewarm: usize = 8;
    let mut prewarm_rounds: u32 = 3;
    let mut checkpoint_pace_mb_s: u64 = 0;
    let mut checkpoint_depth: usize = 0;
    let mut lookahead: u64 = 0;
    let mut warm_workers: usize = 4;
    let mut parallel: usize = 0;
    let mut miss_profile = false;
    let mut miss_trace = String::new();
    let mut sync_checkpoints = false;
    let mut keepalive_ms: u64 = 0;
    let mut sieve_mb: usize = 0;
    let mut value_mb: usize = 256;
    let mut jit: u16 = 0;
    let mut jit_mb: usize = 512;
    let mut sieve_step: usize = 16;
    let mut scrub_pages: u64 = 0;
    let mut scrub_alternate: u64 = 0;
    let mut fetch_ahead: u64 = 16384;
    let mut shadow_pool: i64 = -1;
    let mut shadow_order = builder::PlanOrder::Insertion;
    let mut shadow_warm = false;
    let mut shadow_parallel: usize = 0;
    let mut shadow_budget: u64 = 200;
    let mut shadow_prespeculate = false;
    let mut shadow_warm_root: u8 = 0;
    let mut shadow_gas_limit: u64 = 0;
    let mut shadow_late: u8 = 0;
    let mut engine_port: u16 = 0;
    let mut http_port: u16 = 0;
    let mut rpc_listen = String::new();
    let mut metrics_listen = String::new();
    let mut rpc_workers: usize = 4;
    let mut rpc_history: usize = 65_536;
    let mut rpc_sequencer = String::new();
    let mut rpc_cors = String::new();
    let mut rpc_max_body_mb: usize = 5;
    let mut rpc_max_response_mb: usize = 16;
    let mut rpc_max_batch: usize = rpc::PUBLIC_MAX_BATCH_CALLS;
    let mut rpc_history_mb: usize = 1024;
    let mut rpc_history_gb: u64 = 64;
    let mut state_history_gb: u64 = 32;
    let mut state_flush_blocks: u64 = 512;
    let mut proof_history_gb: u64 = 0;
    let mut rpc_idle_timeout: u64 = 30;
    let mut replay_chain_path = String::new();
    let mut drill = ReplayDrill::default();
    let mut genesis_path = String::new();
    let mut datadir = String::new();
    let mut block_time: u64 = 2;
    let mut engine_jwt = String::new();
    let mut engine_parent = String::new();
    let mut engine_warm = true;
    let mut engine_inclusion = builder::Inclusion::Exact;
    let mut engine_reseal_ms: u64 = 0;
    let mut engine_reseal_txs: u64 = 1;
    let mut engine_reseal_budget_us: u64 = 3000;
    let mut scrub_cap: u64 = 64;
    let mut scrub_window_ms: u64 = 60;
    let mut sieve_toggle_s: u64 = 0;
    let mut parallel_toggle_s: u64 = 0;
    let mut patience: u32 = 0;
    let mut slice_us: u64 = 0;
    let mut parallel_alternate: usize = 0;
    let mut patience_waits: u32 = 0;
    let mut slice_alternate = false;
    let mut patience_toggle_s: u64 = 0;
    let mut patience_alternate = false;
    let mut runahead = false;
    let mut runahead_alternate = false;
    let mut block_lines = false;
    let mut checkpoint_pages: usize = 0;
    let mut keepalive_toggle_s: u64 = 0;
    let mut graceful = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().expect("missing value");
        match arg.as_str() {
            "--rpc" => rpc_address = value(),
            "--state-tag" => tag = value(),
            "--anchor-number" => config.head_number = value().parse().expect("anchor number"),
            "--anchor-hash" => config.head_hash = unhex32(&value()),
            "--anchor-timestamp" => config.head_timestamp = value().parse().expect("anchor timestamp"),
            "--count" => count = value().parse().expect("count"),
            "--stride" => stride = value().parse().expect("stride"),
            "--stride-slots" => stride_slots = value().parse().expect("stride slots"),
            "--stride-beside" => stride_beside = value() != "0",
            "--stride-apart" => stride_apart = value() != "0",
            "--until" => until = value().parse().expect("until"),
            "--bootnode" => bootnodes.push(value()),
            "--peer" => peers.push(value()),
            "--duration-ms" => duration_ms = value().parse().expect("duration"),
            "--quiet" => quiet = true,
            "--graceful" => graceful = true,
            "--coil" => coil_snapshot = value(),
            "--overlay" => coil_overlay = value(),
            "--roots" => coil_roots = value(),
            "--hashes" => coil_hashes = value(),
            "--pool-gb" => pool_mb = value().parse::<usize>().expect("pool gb") << 10,
            "--pool-mb" => pool_mb = value().parse().expect("pool mb"),
            "--memory-mb" => memory_mb = value().parse().expect("memory mb"),
            "--recover-threads" => recover_threads = value().parse().expect("recover threads"),
            "--arena-gb" => arena_mb = value().parse::<usize>().expect("arena gb") << 10,
            "--arena-mb" => arena_mb = value().parse().expect("arena mb"),
            "--root-memo-mb" => memo_mb = value().parse().expect("root memo mb"),
            "--root-lanes" => root_lanes = value().parse().expect("root lanes"),
            "--root-hints" => root_hints = value().parse().expect("root hints"),
            "--scouts" => scouts = value().parse().expect("scouts"),
            "--outriders" => outriders = Some(value().parse().expect("outriders")),
            "--capture-changes" => capture = value(),
            "--persist" => persist = value(),
            "--follow" => follow = true,
            "--l1" => l1_url = value(),
            "--l1-beacon" => l1_beacon = value(),
            "--l1-only" => l1_only = value() == "1",
            "--l1-doubt" => l1_doubt = value().parse().expect("l1 doubt"),
            "--rewind-crash" => rewind_crash = value().parse().expect("rewind crash"),
            "--stray-every" => stray_every = value().parse().expect("stray every"),
            "--undo-blocks" => undo_blocks = value().parse().expect("undo blocks"),
            "--first-word-s" => first_word_s = value().parse().expect("first word s"),
            "--cl-peer" => cl_peers.push(value()),
            "--cl-book" => cl_book_path = value(),
            "--milestone" => {
                let text = value();
                let (number, hash) = text.split_once(':').expect("--milestone takes NUMBER:HASH");
                own_milestones.push((number.parse().expect("milestone number"), unhex32(hash)));
            }
            "--unsafe-signer" => unsafe_signer = value(),
            "--probe-rounds" => probe_rounds = value().parse().expect("probe rounds"),
            "--prewarm" => prewarm = value().parse().expect("prewarm"),
            "--prewarm-rounds" => prewarm_rounds = value().parse().expect("prewarm rounds"),
            "--checkpoint-pace-mb-s" => checkpoint_pace_mb_s = value().parse().expect("checkpoint pace"),
            "--checkpoint-depth" => checkpoint_depth = value().parse().expect("checkpoint depth"),
            "--parallel" => parallel = value().parse().expect("parallel"),
            "--lookahead" => lookahead = value().parse().expect("lookahead"),
            "--patience" => patience = value().parse().expect("patience"),
            "--patience-toggle-s" => patience_toggle_s = value().parse().expect("patience toggle"),
            "--patience-alternate" => patience_alternate = value() == "1",
            "--runahead" => runahead = value() == "1",
            "--runahead-alternate" => runahead_alternate = value() == "1",
            "--block-lines" => block_lines = value() == "1",
            "--patience-waits" => patience_waits = value().parse().expect("patience waits"),
            "--parallel-alternate" => parallel_alternate = value().parse().expect("parallel alternate"),
            "--slice-us" => slice_us = value().parse().expect("slice us"),
            "--slice-alternate" => slice_alternate = value() == "1",
            "--warm-workers" => warm_workers = value().parse().expect("warm workers"),
            "--miss-profile" => miss_profile = true,
            "--miss-trace" => miss_trace = value(),
            "--sync-checkpoints" => sync_checkpoints = true,
            "--keepalive-ms" => keepalive_ms = value().parse().expect("keepalive ms"),
            "--jit" => jit = value().parse().expect("jit"),
            "--jit-mb" => jit_mb = value().parse().expect("jit mb"),
            "--value-mb" => value_mb = value().parse().expect("value mb"),
            "--sieve-mb" => sieve_mb = value().parse().expect("sieve mb"),
            "--sieve-step" => sieve_step = value().parse().expect("sieve step"),
            "--scrub-pages" => scrub_pages = value().parse().expect("scrub pages"),
            "--scrub-alternate" => scrub_alternate = value().parse().expect("scrub alternate"),
            "--fetch-ahead" => fetch_ahead = value().parse().expect("fetch ahead"),
            "--shadow-pool" => shadow_pool = value().parse().expect("shadow pool"),
            "--shadow-warm" => shadow_warm = value() == "1",
            "--shadow-parallel" => shadow_parallel = value().parse().expect("shadow parallel"),
            "--shadow-budget" => shadow_budget = value().parse().expect("shadow budget"),
            "--shadow-prespeculate" => shadow_prespeculate = value() == "1",
            "--shadow-warm-root" => shadow_warm_root = value().parse().expect("shadow warm root"),
            "--shadow-gas-limit" => shadow_gas_limit = value().parse().expect("shadow gas limit"),
            "--shadow-late" => shadow_late = value().parse().expect("shadow late"),
            "--engine-port" => engine_port = value().parse().expect("engine port"),
            "--http-port" => http_port = value().parse().expect("http port"),
            "--rpc-listen" => rpc_listen = value(),
            "--metrics-listen" => metrics_listen = value(),
            "--rpc-workers" => rpc_workers = value().parse().expect("rpc workers"),
            "--rpc-history" => rpc_history = value().parse().expect("rpc history"),
            "--rpc-history-mb" => rpc_history_mb = value().parse().expect("rpc history mb"),
            "--state-flush-blocks" => state_flush_blocks = value().parse().expect("state flush blocks"),
            "--state-history-gb" => state_history_gb = value().parse().expect("state history gb"),
            "--proof-history-gb" => proof_history_gb = value().parse().expect("proof history gb"),
            "--rpc-history-gb" => rpc_history_gb = value().parse().expect("rpc history gb"),
            "--rpc-sequencer" => rpc_sequencer = value(),
            "--rpc-cors" => rpc_cors = value(),
            "--rpc-max-body-mb" => rpc_max_body_mb = value().parse().expect("rpc max body mb"),
            "--rpc-max-response-mb" => rpc_max_response_mb = value().parse().expect("rpc max response mb"),
            "--rpc-max-batch" => rpc_max_batch = value().parse().expect("rpc max batch"),
            "--rpc-idle-timeout" => rpc_idle_timeout = value().parse().expect("rpc idle timeout"),
            "--replay-chain" => replay_chain_path = value(),
            "--replay-wait-ms" => drill.wait_ms = value().parse().expect("replay wait ms"),
            "--replay-skip" => drill.skip = value().parse().expect("replay skip"),
            "--replay-linger-ms" => drill.linger_ms = value().parse().expect("replay linger ms"),
            "--replay-pace-ms" => drill.pace_ms = value().parse().expect("replay pace ms"),
            "--replay-rewind-every" => drill.rewind_every = value().parse().expect("replay rewind every"),
            "--replay-rewind-depth" => drill.rewind_depth = value().parse().expect("replay rewind depth"),
            "--replay-headers" => drill.headers_file = value(),
            "--replay-stride" => drill.stride = value().parse().expect("replay stride"),
            "--replay-state" => drill.state_file = value(),
            "--replay-safe-lag" => drill.safe_lag = value().parse().expect("replay safe lag"),
            "--genesis" => genesis_path = value(),
            "--datadir" => datadir = value(),
            "--block-time" => block_time = value().parse().expect("block time"),
            "--engine-jwt" => engine_jwt = value(),
            "--engine-parent" => engine_parent = value(),
            "--engine-warm" => engine_warm = value() == "1",
            "--engine-inclusion" => engine_inclusion = if value() == "covered" { builder::Inclusion::Covered } else { builder::Inclusion::Exact },
            "--engine-reseal-ms" => engine_reseal_ms = value().parse().expect("engine reseal ms"),
            "--engine-reseal-txs" => engine_reseal_txs = value().parse().expect("engine reseal txs"),
            "--engine-reseal-budget-us" => engine_reseal_budget_us = value().parse().expect("engine reseal budget"),
            "--shadow-order" => {
                shadow_order = match value().as_str() {
                    "insertion" => builder::PlanOrder::Insertion,
                    "tip" => builder::PlanOrder::TipDescending,
                    other => panic!("unknown shadow order {}", other),
                }
            }
            "--scrub-extent-cap" => scrub_cap = value().parse().expect("scrub extent cap"),
            "--scrub-window-ms" => scrub_window_ms = value().parse().expect("scrub window ms"),
            "--sieve-toggle-s" => sieve_toggle_s = value().parse().expect("sieve toggle"),
            "--parallel-toggle-s" => parallel_toggle_s = value().parse().expect("parallel toggle"),
            "--checkpoint-pages" => checkpoint_pages = value().parse().expect("checkpoint pages"),
            "--keepalive-toggle-s" => keepalive_toggle_s = value().parse().expect("keepalive toggle"),
            "--persist-pace-mb-s" => persist_pace_mb_s = value().parse().expect("persist pace"),
            "--persist-pace-alternate" => persist_pace_alternate = value() == "1",
            "--persist-every" => persist_every = value().parse().expect("persist every"),
            other => panic!("unknown argument {}", other),
        }
    }
    if graceful {
        sysraw::signal::block(&STOP_SIGNALS).expect("signal mask");
    }
    let stop_signal = || if graceful { sysraw::signal::take(&STOP_SIGNALS).expect("signal wait") } else { None };
    let mut stopped: Option<u32> = None;
    assert!((1..=stride::MOST).contains(&stride), "--stride must be in 1..={}", stride::MOST);
    if follow && undo_blocks == 0 {
        undo_blocks = 1 << 14;
    }
    let serving = if rpc_listen.is_empty() {
        None
    } else {
        let (listen_ip, listen_port) = rpc_service::parse_listen(&rpc_listen);
        let home = if !datadir.is_empty() { Some(datadir.as_str()) } else if persist.is_empty() { None } else { Some(directory_of(&persist)) };
        Some(rpc_service::RpcConfig {
            listen_ip,
            listen_port,
            workers: rpc_workers,
            history_blocks: rpc_history,
            history_bytes: rpc_history_mb << 20,
            history_directory: beside(home, "rpc-history"),
            history_disk_bytes: rpc_history_gb << 30,
            state_directory: beside(home, "state-history"),
            state_disk_bytes: state_history_gb << 30,
            state_flush_blocks: state_flush_blocks.max(1),
            proof_directory: beside(home, "proof-history"),
            proof_disk_bytes: proof_history_gb << 30,
            max_connections: rpcserver::DEFAULT_MAX_CONNECTIONS,
            sequencer_url: rpc_sequencer,
            cors: rpc::Cors::from_origin(rpc_cors.as_bytes()).expect("--rpc-cors must be one origin or *"),
            max_body_bytes: rpc_max_body_mb.max(1) << 20,
            max_response_bytes: rpc_max_response_mb.max(1) << 20,
            max_batch_calls: rpc_max_batch,
            idle_timeout_secs: rpc_idle_timeout,
        })
    };
    if !metrics_listen.is_empty() {
        metrics::serve(&metrics_listen).expect("metrics");
    }
    if jit > 0 {
        match forge::Forge::new(jit_mb << 20, jit) {
            Some(forge) => {
                assert!(FORGE.set(forge).is_ok());
                let _ = std::thread::Builder::new().name("jit".to_string()).spawn(|| FORGE.wait().work()).expect("jit thread");
            }
            None => eprintln!("I\tjit\tunavailable"),
        }
    }
    if !replay_chain_path.is_empty() {
        assert!(!datadir.is_empty(), "--replay-chain needs --datadir");
        std::fs::create_dir_all(&datadir).expect("datadir");
        claim(&[&datadir]);
        drill.undo_blocks = undo_blocks;
        run_replay_chain(&replay_chain_path, &datadir, count as usize, parallel, serving, &drill);
        report_engine();
        return;
    }
    let mut claimed: Vec<&str> = Vec::new();
    if !genesis_path.is_empty() {
        assert!(!datadir.is_empty(), "--genesis needs --datadir");
        std::fs::create_dir_all(&datadir).expect("datadir");
        claimed.push(&datadir);
    }
    for prefix in [&coil_overlay, &persist] {
        if !prefix.is_empty() {
            claimed.push(directory_of(prefix));
        }
    }
    claim(&claimed);
    rake_the_heap();
    let started_from = if genesis_path.is_empty() {
        None
    } else {
        let start = genesis_start(&genesis_path, &datadir, block_time);
        coil_snapshot = start.base.clone();
        coil_overlay = start.overlay.clone();
        coil_roots = start.roots.clone();
        coil_hashes = start.hashes.clone();
        engine_parent = hex(start.header.as_slice());
        config.head_number = 0;
        config.head_hash = start.hash;
        config.head_timestamp = start.timestamp;
        config.network_id = start.chain.chain_id;
        config.genesis_hash = start.hash;
        config.genesis_timestamp = start.timestamp;
        config.time_forks = start.chain.time_forks_after(start.timestamp);
        if persist.is_empty() {
            persist = format!("{}/head", datadir);
        }
        if let Some((number, hash, timestamp)) = persisted_head(&persist) {
            config.head_number = number;
            config.head_hash = hash;
            config.head_timestamp = timestamp;
            coil_hashes = format!("{}.hashes", persist);
        }
        Some(start)
    };
    if genesis_path.is_empty() && !persist.is_empty() && !coil_snapshot.is_empty() {
        if let Some((number, hash, timestamp)) = persisted_head(&persist) {
            if number != config.head_number {
                println!("I\tanchor\tgiven\t{}\tsaved\t{}\tgoing on from the saved one", config.head_number, number);
            }
            config.head_number = number;
            config.head_hash = hash;
            config.head_timestamp = timestamp;
            coil_hashes = format!("{}.hashes", persist);
        }
    }
    let anchor_number = config.head_number;
    let anchor_hash = config.head_hash;
    if until != 0 {
        count = until.saturating_sub(anchor_number);
    }
    let chain = match &started_from {
        Some(start) => start.chain,
        None => chainspec::chain_config_by_id(8453).expect("chain"),
    };
    let sepolia = chain.chain_id == elnet::node::BASE_SEPOLIA_CHAIN_ID;
    if sepolia {
        assert!(l1_url.is_empty(), "--l1 needs the blob schedule of the L1 chain, and only Ethereum mainnet's is built in");
        let identity = Config::base_sepolia(&secret, &seed);
        config.network_id = identity.network_id;
        config.genesis_hash = identity.genesis_hash;
        config.genesis_timestamp = identity.genesis_timestamp;
        config.time_forks = identity.time_forks;
    }
    let rpc = Rpc { address: rpc_address, stream: None, tag, codes: HashMap::default(), calls: 0, nanos: 0 };
    let mut state = Some(Overlay::new(rpc));
    state.as_mut().unwrap().set_block_hash(anchor_number, &anchor_hash);
    let engine_home = if !datadir.is_empty() { Some(datadir.as_str()) } else if persist.is_empty() { None } else { Some(directory_of(&persist)) };
    let mut coil_run = if coil_snapshot.is_empty() {
        None
    } else {
        let size_of = |name: String| std::fs::metadata(name).map_or(0, |file| file.len());
        let engine_rpc = if engine_port > 0 && engine_home.is_some() {
            archive::most_memory(rpc_history_gb << 30) + past::most_memory(state_history_gb << 30)
        } else {
            0
        };
        let wants = memory::Wants {
            pool: (pool_mb as u64) << 20,
            checkpoint: coil::checkpoint_bytes(pool_mb << 20, checkpoint_pages) as u64,
            arena: (arena_mb as u64) << 20,
            roots_on_disk: size_of(format!("{}.fpages", persist)).max(size_of(format!("{}.fpages1", persist))).max(size_of(format!("{}.frontier", coil_roots))),
            values: (value_mb as u64) << 20,
            sieve: (sieve_mb as u64) << 20,
            code: CODE_CACHE as u64,
            jit: if jit > 0 { (jit_mb as u64) << 20 } else { 0 },
            memo: (memo_mb as u64) << 20,
            fetches: engine_port == 0,
            rpc: if engine_port == 0 { serving.as_ref().map_or(0, rpc_service::most_memory) } else { engine_rpc },
            blocks_ahead: if parallel > 0 { lookahead } else { 0 },
            may_use: memory_mb << 20,
        };
        let plan = memory::check(&wants).unwrap_or_else(|reason| halt::stop(&reason));
        println!("{}\tcode_pages={}", plan.line, wide);
        let arena_mb = (plan.arena >> 20) as usize;
        granary::allow_idle(plan.idle as usize);
        let mut run = coil_open(&coil_snapshot, &coil_overlay, &coil_roots, &persist, pool_mb, arena_mb, probe_rounds, !sync_checkpoints, sieve_mb, value_mb, checkpoint_pages, memo_mb, root_lanes, coil::Pace { bytes_per_second: checkpoint_pace_mb_s << 20, depth: checkpoint_depth }, undo_blocks);
        if keepalive_ms > 0 {
            start_keepalive(format!("{}.pages", coil_snapshot), keepalive_ms, keepalive_toggle_s);
        }
        run.persist_every = persist_every;
        run.persist_rate = persist_pace_mb_s << 20;
        run.persist_alternate = persist_pace_alternate;
        run.sieve_step = sieve_step;
        if scrub_pages > 0 {
            run.scrubber = Some(follow::Scrubber::new());
            run.scrub_pages = scrub_pages;
            run.scrub_alternate = scrub_alternate;
            run.scrub_cap = scrub_cap;
            run.scrub_window_ns = scrub_window_ms * 1_000_000;
            if !run.persist.is_empty() {
                let saved = std::fs::read(format!("{}.scrub", run.persist)).unwrap_or_default();
                if saved.len() == 40 {
                    let mut next = [0u8; 32];
                    next.copy_from_slice(&saved[0..32]);
                    run.store.set_scrub_cursor(next, u64::from_le_bytes(saved[32..40].try_into().unwrap()));
                    println!("I	scrub_resumed	next=0x{}	passes={}", hex(&next[0..8]), run.store.scrub_cursor().1);
                }
            }
        }
        run.root_hints = root_hints;
        run.scouts = scouts;
        run.outriders = outriders.unwrap_or(parallel.div_ceil(2));
        run.window_slots = stride_slots.max(1);
        run.prewarm = prewarm;
        run.prewarm_rounds = prewarm_rounds;
        if prewarm > 0 {
            precompiles::memo::enable();
        }
        run.sieve_toggle_s = sieve_toggle_s;
        run.parallel = parallel;
        run.overlap = stride_beside && parallel > 0;
        run.split_caches = stride_apart && parallel > 0;
        run.parallel_set = parallel;
        run.parallel_alternate = parallel_alternate;
        run.parallel_toggle_s = parallel_toggle_s;
        run.parked.set_patience(patience);
        run.parked.set_waits(patience_waits);
        run.patience = patience;
        run.patience_toggle_s = patience_toggle_s;
        run.patience_alternate = patience_alternate;
        run.runahead = runahead;
        run.runahead_alternate = runahead_alternate;
        run.block_lines = block_lines;
        run.slice_nanos = slice_us * 1000;
        run.slice_alternate = slice_alternate;
        run.patience_on = patience > 0 && patience_toggle_s == 0;
        run.lookahead = lookahead;
        if !capture.is_empty() {
            run.capture = Some(std::fs::File::create(&capture).expect("capture file"));
        }
        if parallel > 0 && lookahead > 0 {
            start_warmers(&mut run, chain, lookahead as usize, warm_workers);
        }
        run.miss_profile = miss_profile || !miss_trace.is_empty();
        if !miss_trace.is_empty() {
            run.profile.trace = Some(std::io::BufWriter::new(std::fs::File::create(&miss_trace).expect("miss trace file")));
        }
        if run.store.head().number != anchor_number {
            halt::stop(&format!("coil head {} is not the anchor {}", run.store.head().number, anchor_number));
        }
        if run.store.head().hash != anchor_hash {
            halt::stop(&format!("coil head 0x{} is not the anchor 0x{}", hex(&run.store.head().hash), hex(&anchor_hash)));
        }
        if run.roots.block() != anchor_number {
            halt::stop(&format!("rootd snapshot {} is not at the anchor {}", run.roots.block(), anchor_number));
        }
        for line in std::fs::read_to_string(&coil_hashes).expect("hashes file").lines() {
            let mut parts = line.split_whitespace();
            let number: u64 = parts.next().expect("number").parse().expect("number");
            if number > anchor_number {
                continue;
            }
            run.hashes.insert(number, unhex32(parts.next().expect("hash")));
            if let Some(stamp) = parts.next() {
                run.stamps.insert(number, stamp.parse().expect("timestamp"));
            }
        }
        run.stamps.insert(anchor_number, config.head_timestamp);
        metrics::head(anchor_number, Some(config.head_timestamp));
        run.hashes.insert(anchor_number, anchor_hash);
        if let Some((first, last)) = hashes_missing(&run.hashes, anchor_number) {
            println!("I\thashes_missing\t{}..{}\ta contract that asks for the hash of one of these blocks stops the node", first, last);
        }
        run.hashes_from = run.hashes.keys().copied().min().unwrap_or(anchor_number);
        run.rewind_crash = rewind_crash;
        Some(run)
    };
    if engine_port > 0 {
        let run = coil_run.as_mut().expect("engine mode needs --coil");
        run.engine = true;
        let history_dir = beside(engine_home, "rpc-history");
        let shelves = if history_dir.is_empty() || rpc_history_gb == 0 {
            None
        } else {
            match archive::Archive::open(&history_dir, chain.chain_id, rpc_history_gb << 30, run.store.lull(), anchor_number, &run.hashes) {
                Ok(opened) => Some(opened),
                Err(reason) => {
                    halt::say(&format!("E\trpc_history\t{} cannot be used, blocks are kept in memory only: {}", history_dir, reason));
                    None
                }
            }
        };
        let state_dir = beside(engine_home, "state-history");
        let past_opened = if state_dir.is_empty() || state_history_gb == 0 {
            None
        } else {
            let (head, lull) = (run.store.head(), run.store.lull());
            match past::Past::open(&past::STATE, &state_dir, chain.chain_id, state_history_gb << 30, state_flush_blocks.max(1), head, lull, past::from_log(&mut run.store)) {
                Ok(opened) => Some(opened),
                Err(reason) => {
                    halt::say(&format!("E\tstate_history\t{} cannot be used, state is kept for the head block only: {}", state_dir, reason));
                    None
                }
            }
        };
        let (archive, shelves) = shelves.map_or((None, None), |(archive, shelves)| (Some(archive), Some(shelves)));
        let (past, keeper) = past_opened.map_or((None, None), |(past, keeper)| (Some(past), Some(keeper)));
        let from_archive = archive.as_ref().and_then(|archive| archive.header_of(anchor_number, &anchor_hash));
        let raw = from_archive
            .clone()
            .or_else(|| if persist.is_empty() { None } else { persisted_header(&persist, anchor_number, &anchor_hash) })
            .or_else(|| if engine_parent.is_empty() { None } else { Some(unhex(&engine_parent)).filter(|bytes| keccak::keccak256(bytes.as_slice()) == anchor_hash) })
            .unwrap_or_else(|| halt::stop(&format!("engine head header for block {} 0x{} is not on disk", anchor_number, hex(&anchor_hash))));
        let head = node::parse_header(&raw).unwrap_or_else(|| halt::stop("engine head header cannot be decoded"));
        run.headers.insert(anchor_number, raw.clone());
        let mut scribes: Vec<std::thread::JoinHandle<()>> = Vec::new();
        if let (Some(archive), Some(shelves)) = (archive.clone(), shelves) {
            scribes.push(
                std::thread::Builder::new()
                    .name(String::from("rpc-history"))
                    .spawn(move || {
                        let failed = std::sync::Arc::clone(&archive);
                        halt::survive(Box::new(move |reason| {
                            halt::say(&format!("E\trpc_history\t{}: no more blocks are written until the next start", reason));
                            failed.abandon();
                        }));
                        archive.run(shelves);
                    })
                    .expect("rpc-history thread"),
            );
        }
        if let (Some(past), Some(keeper)) = (past.clone(), keeper) {
            scribes.push(
                std::thread::Builder::new()
                    .name(String::from("state-history"))
                    .spawn(move || {
                        let failed = std::sync::Arc::clone(&past);
                        halt::survive(Box::new(move |reason| {
                            halt::say(&format!("E\tstate_history\t{}: older state is given up until the next start", reason));
                            failed.abandon();
                        }));
                        past.run(keeper);
                    })
                    .expect("state-history thread"),
            );
        }
        let secret = jwt::parse_secret(std::fs::read(&engine_jwt).expect("engine jwt file").as_slice()).expect("engine jwt secret");
        let mut server = rpcserver::Server::new(16);
        server.listen([127, 0, 0, 1], engine_port, rpc::Policy::engine(Some(secret), http::DEFAULT_LIMITS)).expect("engine listen");
        println!("I\tengine\tlistening={}", engine_port);
        if http_port > 0 {
            let public = server.listen([127, 0, 0, 1], http_port, rpc::Policy::public(rpc::PUBLIC_LIMITS)).expect("http listen");
            server.set_patience(public, PUBLIC_PATIENCE_MS);
            println!("I\thttp\tlistening={}", http_port);
        }
        let settings = engine::Settings { workers: shadow_parallel, budget_percent: shadow_budget, order: shadow_order, inclusion: engine_inclusion, reseal_ms: engine_reseal_ms, reseal_txs: engine_reseal_txs, reseal_budget_us: engine_reseal_budget_us };
        let storage = engine::Storage { archive: archive.clone(), head_on_disk: from_archive.is_some(), past: past.clone(), history_blocks: rpc_history, history_bytes: rpc_history_mb << 20 };
        let parked = std::sync::Arc::clone(&run.parked);
        let (ends, mut inbox, outbox) = front::link(std::sync::Arc::new(move || parked.nudge())).expect("front link");
        let recoverers = std::thread::available_parallelism().map(|count| (count.get() / 2).clamp(1, 32)).unwrap_or(1);
        let desk = front::Front::new(ends, engine::Recoverer, recoverers);
        let attending = std::thread::Builder::new().name("front".to_string()).spawn(move || engine::attend(server, desk)).expect("front thread");
        let mut serving = engine::Engine::new(run, chain, settings, storage, head, anchor_hash, raw.clone(), outbox, inbox.asked());
        let began = now_ns();
        while now_ns() - began < duration_ms.saturating_mul(1_000_000) && !serving.unsound() && !halt::asked() {
            if let Some(signal) = stop_signal() {
                println!("I\tstopping\tsignal={}", signal);
                break;
            }
            inbox.wait(if engine_warm { serving.poll_timeout() } else { 2 });
            let mut ready = 0;
            while let Some(job) = inbox.next() {
                if let Some(job) = job.value() {
                    serving.take(job);
                    ready += 1;
                }
                if serving.unsound() {
                    break;
                }
            }
            if serving.unsound() {
                break;
            }
            serving.background();
            if !engine_warm {
                continue;
            }
            if let Err(error) = serving.idle(ready) {
                println!("E\twarm_error\t{}", error);
            }
        }
        let lost = serving.unsound();
        if lost {
            println!("E\tstate_lost");
        } else if let Err(error) = serving.unseal() {
            println!("E\tunseal_error\t{}", error);
        }
        drop(serving);
        if let Some(archive) = archive.as_ref() {
            archive.close();
        }
        if let Some(past) = past.as_ref() {
            past.close();
        }
        for scribe in scribes {
            let _ = scribe.join();
        }
        let _ = attending.join();
        if lost {
            std::process::exit(1);
        }
        if let Some(run) = coil_run.as_mut() {
            if let Err(reason) = relaid_settle(run) {
                halt::stop(&reason);
            }
            coil_persist(run, false);
            coil_finish(run);
        }
        println!("F\tengine\tdone");
        return;
    }
    let rpc_svc = serving.map(|serving| {
        let run = coil_run.as_mut().expect("--rpc-listen needs --coil or --genesis");
        let header_rlp = started_from.as_ref().filter(|_| anchor_number == 0).map(|start| start.header.clone());
        let initial = rpc_service::InitialBlock {
            number: anchor_number,
            hash: anchor_hash,
            header: header_rlp.as_deref().and_then(node::parse_header),
            header_rlp,
            hashes: run.hashes.clone(),
        };
        let ip = serving.listen_ip;
        let svc = rpc_service::RpcService::start(&mut run.store, run.roots.lookout(), chain, initial, serving).unwrap_or_else(|reason| halt::stop(&reason));
        run.proof_files = svc.proof_files();
        if run.proof_files.is_some() {
            run.roots.keep_olds();
        }
        println!("I\trpc\tlistening\t{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], svc.port());
        svc
    });
    let queue = memory::queue(memory_mb << 20) as usize;
    config.sched.buffer_bytes = queue;
    let mut net = Node::new(config).expect("node");
    for text in &bootnodes {
        if let Some(contact) = discv5::Contact::from_enode(text.as_bytes()) {
            net.add_bootnode(contact);
        }
    }
    for text in &peers {
        if let Some((key, address, port)) = parse_enode(text.as_bytes()) {
            net.add_peer(&key, address, port);
        }
    }
    let out = halt::Console;
    let started = now_ns();
    let mut tip: u64 = 0;
    let mut statuses = 0u64;
    let mut settled = false;
    let mut ready = 0u64;
    let mut first_ready_at: Option<u64> = None;
    let end = if until != 0 { until } else if follow { u64::MAX } else { anchor_number.saturating_add(count) };
    let mut last: u64 = 0;
    let mut pending = Shelf::new();
    let mut cl_book: Book = if cl_book_path.is_empty() { Book::default() } else { book_load(&cl_book_path) };
    let mut cl_conn_peer: keyed::HashMap<u64, (([u8; 4], u16), multiaddr::PeerId)> = keyed::HashMap::default();
    let mut cl_book_saved_at: u64 = 0;
    let mut keeper = keeper::Keeper::new(chain, if l1_url.is_empty() { None } else { Some(keeper::Source { execution: l1_url, beacon: l1_beacon, only: l1_only, doubt_every: l1_doubt }) });
    let mut reactor = if follow && !keeper.only_l1() {
        let mut seed = [0u8; 32];
        sys::file::fill_random(&mut seed).expect("random");
        let mut gossip = if sepolia { clnet::Config::base_sepolia() } else { clnet::Config::base_mainnet() };
        if chain.chain_id != gossip.chain_id {
            gossip.chain_id = chain.chain_id;
            gossip.bootnodes = Vec::new();
            gossip.discovery = false;
            gossip.unsafe_signer = chain.unsafe_block_signer.unwrap_or_default();
        }
        if !unsafe_signer.is_empty() {
            gossip.unsafe_signer = hex::decode_into_array(hex::strip_prefix(unsafe_signer.as_bytes())).expect("--unsafe-signer takes an address");
        }
        let mut cl = clnet::Node::new(gossip, &seed).expect("clnet node");
        for peer in cl_peers.iter() {
            let (host, port) = peer.rsplit_once(':').expect("cl peer ip:port");
            let octets: Vec<u8> = host.split('.').map(|part| part.parse().expect("cl peer ip")).collect();
            cl.add_static_peer(None, [octets[0], octets[1], octets[2], octets[3]], port.parse().expect("cl peer port"));
        }
        let ranked = book_ranked(&cl_book);
        for ((ip, port), peer, _) in ranked.iter() {
            cl.add_static_peer(Some(*peer), *ip, *port);
        }
        if !cl_book_path.is_empty() {
            println!("I\tcl_book\tloaded={}", ranked.len());
        }
        Some(clnet::reactor::Reactor::new(cl, ([0, 0, 0, 0], 0), None).expect("clnet sockets"))
    } else {
        None
    };
    let milestones: Vec<(u64, B256)> = if own_milestones.is_empty() {
        std::iter::successors(chainspec::milestone_from(chain, anchor_number + 1), |(number, _)| chainspec::milestone_from(chain, number + 1)).collect()
    } else {
        own_milestones.sort();
        own_milestones
    };
    println!("I\tmilestones\t{}\tlast\t{}", milestones.len(), milestones.last().map_or(0, |(number, _)| *number));
    let milestone_tip = milestones.last().map_or(0, |(number, _)| *number);
    if genesis_path.is_empty() || rpc_svc.is_some() || shadow_pool >= 0 || stray_every != 0 || !capture.is_empty() || block_lines || !miss_trace.is_empty() || miss_profile {
        stride = 1;
    }
    if let Some(run) = coil_run.as_mut().filter(|_| stride > 1) {
        run.store.keep_spares(STRIDE_SPARES);
        run.store.share_strides(run.parallel, STRIDE_GRAIN);
    }
    let mut retry_through = 0;
    let mut strides = 0u64;
    let mut strided = 0u64;
    let mut guide = Guide::new(milestones, reactor.is_some(), undo_blocks as u64, first_word_s, anchor_number, started);
    let mut first_stamp: Option<(u64, u64)> = None;
    let mut cl_agents: keyed::HashMap<u64, String> = keyed::HashMap::default();
    let mut head_stamp: (u64, u64) = (0, 0);
    let mut gossip_received = 0u64;
    let mut far: Option<(u64, B256)> = None;
    let mut gossip_unusable = 0u64;
    let mut gossip_executed = 0u64;
    let mut gossip_lags: Vec<u64> = Vec::new();
    let mut slot_lags: Vec<u64> = Vec::new();
    let mut fetched = 0u64;
    let mut fetch_done_at: Option<u64> = None;
    let mut backfill_started_at = 0u64;
    let mut parent = anchor_hash;
    let mut previous: Option<ExecHeader> = None;
    let mut next_number = anchor_number + 1;
    let mut executed = 0u64;
    let mut verified = 0u64;
    let mut transactions = 0u64;
    let mut gas = 0u64;
    let mut exec_nanos = 0u64;
    let mut recover_wait_nanos = 0u64;
    let mut recovery = node::Recovery::new(recover_threads);
    let mut clock_doubted_at: Option<u64> = None;
    let mut contradicted: Option<(u64, B256)> = None;
    let mut halted: Option<String> = None;
    let mut poll_failed_at = 0u64;
    let mut arrived: Vec<elnet::Block> = Vec::new();
    let mut last_report = started;
    loop {
        let mut sieved = 0usize;
        let mut trickling = false;
        if pending.is_empty() {
            if let Some(run) = coil_run.as_mut() {
                let sieve_began = now_ns();
                sieved = run.store.sieve_step(64).expect("sieve step");
                run.sieve_nanos += now_ns() - sieve_began;
                if run.relaid.waiting() > 0 {
                    if let Err(reason) = relaid_step(run, RELAID_IDLE_SLOTS) {
                        halt::stop(&reason);
                    }
                    sieved += 1;
                }
                if sieved == 0 && run.warm_at >= run.warm_rest.len() {
                    let (pages, cap) = (run.scrub_pages, run.scrub_cap);
                    let window = now_ns().saturating_sub(run.committed_at) < run.scrub_window_ns && scrub_on(run, run.store.head().number);
                    if let Some(scrubber) = run.scrubber.as_mut() {
                        if window && !scrubber.busy(4) {
                            scrubber.step(&mut run.store, pages, cap).expect("scrub step");
                            sieved = 1;
                        }
                        let findings = scrubber.findings();
                        if !findings.is_empty() {
                            if let Some(reason) = scrub_confirm(run, findings) {
                                halt::stop(&reason);
                            }
                        }
                    }
                }
                if run.warm_at < run.warm_rest.len() {
                    let used = run.store.prewarm_trickle(&run.warm_rest[run.warm_at..], 32).expect("coil prewarm trickle");
                    run.warm_at += used;
                    trickling = true;
                    if run.warm_at == run.warm_rest.len() {
                        eprintln!("I\twarm_trickle\tpages={}\tms={}", run.warm_rest.len(), (now_ns() - run.warm_began) / 1_000_000);
                        run.warm_rest = Vec::new();
                        run.warm_at = 0;
                    }
                }
            }
        }
        if let Some(run) = coil_run.as_mut() {
            persist_step(run);
        }
        net.poll(if pending.is_empty() && sieved == 0 { if trickling || keeper.building() { 1 } else if reactor.is_some() { 5 } else { 20 } } else { 0 }).unwrap_or_else(|error| {
            poll_failed(&mut poll_failed_at, error);
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        if let Some(reactor) = reactor.as_mut() {
            reactor.run_once(0);
            for event in reactor.take_events() {
                if let clnet::Event::PeerClosed { conn, reason, established: true, received_bytes } = &event {
                    let agent = cl_agents.remove(conn).unwrap_or_default();
                    writeln!(out.lock(), "I\tcl_closed\t{}\t{:?}\treceived={}\tagent={}", conn, reason, received_bytes, agent).unwrap();
                }
                if let clnet::Event::PeerConnected { conn, peer, ip, port, outbound: true } = &event {
                    cl_conn_peer.insert(*conn, ((*ip, *port), *peer));
                }
                if let clnet::Event::PeerClosed { conn, .. } = &event {
                    cl_conn_peer.remove(conn);
                }
                if let clnet::Event::PeerIdentified { conn, agent, gossip } = &event {
                    cl_agents.insert(*conn, format!("{}{}", String::from_utf8_lossy(agent), if *gossip { "" } else { " nogossip" }));
                }
                if let clnet::Event::Block(gossip) = event {
                    gossip_received += 1;
                    if !gossip.timely && clock_doubted_at.is_none_or(|at| now_ns() - at > 60_000_000_000) {
                        clock_doubted_at = Some(now_ns());
                        let apart = gossip.timestamp as i128 - gossip.received_wall_ms as i128 / 1000;
                        writeln!(out.lock(), "E\tclock\tsigned block {} is {} s {} this machine's clock: the clock is wrong, or a peer replays old blocks", gossip.number, apart.unsigned_abs(), if apart < 0 { "behind" } else { "ahead of" }).unwrap();
                    }
                    if let Some((key, peer)) = cl_conn_peer.get(&gossip.conn) {
                        let entry = cl_book.entry(*key).or_insert((*peer, 0));
                        entry.0 = *peer;
                        entry.1 += 1;
                    }
                    if gossip.number < next_number {
                        if gossip.number > guide.signed() {
                            match coil_run.as_ref().and_then(|run| keeper.ours(run, gossip.number)) {
                                Some(ours) if ours == gossip.hash => guide.executed(gossip.number, true),
                                Some(_) => contradicted = Some((gossip.number, gossip.hash)),
                                None => {}
                            }
                        }
                        continue;
                    }
                    if let Some(block) = follow::block_from_envelope(gossip.version, gossip.envelope.as_slice()) {
                        if block.number >= next_number + FAR_GOSSIP {
                            far = Some((block.number, block.parent_hash));
                            continue;
                        }
                        let slot_ms = gossip.timestamp.saturating_mul(1000) + gossip.millis_part.map(|part| part as u64).unwrap_or(0);
                        let item = Item {
                            number: block.number,
                            hash: block.hash,
                            parent_hash: block.parent_hash,
                            header: block.header,
                            body: block.body,
                            transaction_count: gossip.transaction_count,
                            received_ms: gossip.received_wall_ms,
                            slot_ms,
                            vouched: true,
                            supplier: 0,
                        };
                        pending.put(item, &mut recovery);
                    } else {
                        gossip_unusable += 1;
                        writeln!(out.lock(), "I\tgossip_unusable\t{}", gossip.number).unwrap();
                    }
                }
            }
        }
        let now = now_ns();
        let mut lock = out.lock();
        for event in net.take_events() {
            match event {
                Event::Status { status, verdict, .. } => {
                    if let (Status::WithBlockRange(range), Ok(())) = (&status, &verdict) {
                        statuses += 1;
                    }
                }
                Event::Ready { .. } => {
                    ready += 1;
                    if first_ready_at.is_none() {
                        first_ready_at = Some(now);
                    }
                }
                _ => {}
            }
        }
        tip = net.peer_latest();
        if !settled && first_ready_at.is_some_and(|at| statuses >= 3 || now - at > first_word_s.min(3) * 1_000_000_000) {
            settled = true;
        }
        net.set_emit_ceiling(next_number + if pending.fetched_bytes() > queue { 0 } else { fetch_ahead });
        pending.shed(queue, next_number.max(guide.last()), &mut recovery);
        for block in std::mem::replace(&mut arrived, Vec::new()).into_iter().chain(net.take_blocks()) {
            fetched += 1;
            let parent_hash = match node::parse_header(block.header.as_slice()) {
                Some(header) => header.parent_hash,
                None => [0u8; 32],
            };
            let item = Item {
                number: block.number,
                hash: block.hash,
                parent_hash,
                header: block.header,
                body: block.body,
                transaction_count: block.transaction_count,
                received_ms: 0,
                slot_ms: 0,
                vouched: guide.vouched(),
                supplier: block.supplier,
            };
            if keeper.takes(item.number) {
                keeper.take(item);
                continue;
            }
            pending.put(item, &mut recovery);
        }
        if follow && (settled || !pending.is_empty()) {
            if let Some(run) = coil_run.as_mut() {
                let idle = !guide.busy() && pending.is_empty() && next_number > last;
                if let Err(reason) = mind(run, chain, &mut keeper, &mut net, &mut pending, &mut recovery, &mut parent, &mut previous, &mut next_number, idle, parallel, rpc_svc.as_ref(), anchor_number, far.map_or(0, |(number, _)| number)) {
                    halt::stop(&reason);
                }
                if head_stamp.0 >= next_number {
                    first_stamp = None;
                    head_stamp = (next_number - 1, previous.as_ref().map_or(0, |header| header.timestamp));
                    guide.rewound(next_number - 1);
                }
            }
        }
        if let (Some((number, hash)), Some(run), false) = (contradicted.take(), coil_run.as_ref(), keeper.weighing()) {
            if number < next_number && keeper.weigh(&mut net, run, number, hash, true) {
                guide.reset();
            }
        }
        if !keeper.weighing() && (settled || !pending.is_empty()) {
            let estimate = match first_stamp {
                Some((number, timestamp)) if follow && head_stamp.1 >= timestamp + 60 => {
                    let wall = clnet::reactor::clock().wall_ms / 1000;
                    let past = wall.saturating_sub(head_stamp.1 + 2);
                    head_stamp.0.saturating_add(past.saturating_mul(head_stamp.0 - number) / (head_stamp.1 - timestamp))
                }
                _ => 0,
            };
            let limit = if keeper.only_l1() && last != 0 { last } else { end };
            let view = View { now, next: next_number, parent, lead: pending.lead(next_number).or(far.filter(|(number, _)| *number > next_number)), held: !pending.at(next_number).is_empty(), tip, estimate, limit };
            let rival = guide.step(&mut net, &view);
            if let Some(number) = guide.take_doubtful() {
                pending.clear(number, &mut recovery);
                far = far.filter(|(at, _)| *at != number);
            }
            if guide.busy() {
                keeper.drop_older();
                let reach = if guide.by_milestones() { guide.last().max(tip).max(last) } else { guide.last() }.min(end);
                if guide.last() != 0 && reach != last {
                    if last == 0 {
                        backfill_started_at = now;
                        writeln!(lock, "I\tbackfill\t{}..{}\tpeer_tip\t{}\tready_peers\t{}\tt_ms\t{}", next_number, reach, tip, ready, (now - started) / 1_000_000).unwrap();
                    }
                    last = reach;
                }
            }
            if let (Some((rival, signed)), Some(run)) = (rival, coil_run.as_ref()) {
                if !keeper.weigh(&mut net, run, next_number - 1, rival, signed) {
                    guide.rest(&mut net, now, 5);
                }
            }
            if keeper.out_of_reach() {
                halted = Some(format!("the signed chain left ours more blocks ago than can be undone, we are at {} 0x{}: start again from an older snapshot", next_number - 1, hex(&parent)));
            }
            if !follow && guide.hopeless(now) {
                halted = Some(format!("no peer has given an acceptable block {}", next_number));
            }
        }
        if last != 0 && fetch_done_at.is_none() && fetched >= last - anchor_number {
            fetch_done_at = Some(now);
            writeln!(lock, "I\tfetched\t{}\tms\t{}", fetched, (now - backfill_started_at) / 1_000_000).unwrap();
        }
        let slice_started = now_ns();
        while halted.is_none() && next_number <= end && !keeper.weighing() && now_ns() - slice_started < 30_000_000 {
            if shadow_pool > 0 && coil_run.is_some() && last != 0 {
                let mut need = next_number + shadow_pool as u64;
                if need > last {
                    need = last;
                }
                let mut ahead = next_number;
                while ahead <= need && !pending.at(ahead).is_empty() {
                    ahead += 1;
                }
                if ahead <= need {
                    break;
                }
            }
            if stray_every != 0 && next_number / 4 % (stray_every / 4) == 0 && keeper.strays < next_number {
                if let (Some(run), Some(real)) = (coil_run.as_mut(), pending.at(next_number).first().cloned()) {
                    match stray_block(run, chain, &keeper, &real, parallel) {
                        Ok(Some(stray)) => {
                            pending.clear(next_number, &mut recovery);
                            pending.put(stray, &mut recovery);
                        }
                        Ok(None) => {}
                        Err(reason) => {
                            halted = Some(reason);
                            break;
                        }
                    }
                    keeper.strays = next_number;
                }
            }
            if stride > 1 && next_number > retry_through {
                let trusted = milestone_tip.max(far.map_or(0, |(number, _)| number));
                let distance = FAR_GOSSIP.max(undo_blocks as u64);
                let limit = end.min(trusted.saturating_sub(distance)).min(next_number.saturating_add(stride - 1));
                if limit > next_number {
                    let run = coil_run.as_mut().unwrap();
                    let inputs = stride::candidates(&pending, chain, parent, previous.as_ref(), next_number, limit);
                    if inputs.len() > 1 {
                        let last = next_number + inputs.len() as u64 - 1;
                        let began = now_ns();
                        let mut prepare = |run: &mut CoilRun, _: usize, number: u64, hash: &B256| {
                            let key = sender_key(hash);
                            let began = now_ns();
                            let senders = if run.parallel > 0 { recovery.take_ready(key) } else { recovery.take(key) };
                            recover_wait_nanos += now_ns() - began;
                            senders
                        };
                        let mut committed = |run: &mut CoilRun| {
                            strides += 1;
                            if let Some(svc) = rpc_svc.as_ref().filter(|svc| svc.keeps_state()) {
                                let olds = run.roots.take_olds();
                                svc.commit_stride(run.store.head().number, run.store.head().hash, run.store.last_record(), olds);
                            }
                            !halt::asked()
                        };
                        let taken: usize = inputs.iter().map(|input| input.body.len()).sum();
                        let room = (queue + taken).saturating_sub(pending.fetched_bytes());
                        net.set_emit_ceiling(last + 1 + if room == 0 { 0 } else { fetch_ahead });
                        let finished = std::sync::atomic::AtomicBool::new(false);
                        let (checked, stop) = std::thread::scope(|scope| {
                            let (net, seen) = (&mut net, &finished);
                            let line = std::thread::Builder::new().name("net".to_string()).spawn_scoped(scope, move || net.attend(seen, room));
                            let result = stride::execute(run, chain, &inputs, &mut prepare, &mut committed);
                            finished.store(true, std::sync::atomic::Ordering::Release);
                            if let Ok(line) = line {
                                let (blocks, failed) = line.join().expect("network thread");
                                arrived = blocks;
                                if let Some(error) = failed {
                                    poll_failed(&mut poll_failed_at, error);
                                }
                            }
                            result
                        });
                        exec_nanos += now_ns() - began;
                        strided += checked.len() as u64;
                        for result in checked {
                            let header = result.header;
                            let number = header.number;
                            if !quiet {
                                writeln!(lock, "E\t{}\t{}\t{}\t{:.3}\tok", number, result.transactions, header.gas_used, result.elapsed as f64 / 1e6).unwrap();
                            }
                            executed += 1;
                            verified += 1;
                            transactions += result.transactions as u64;
                            gas += header.gas_used;
                            guide.executed(number, true);
                            if follow {
                                keeper.executed(&pending.at(number)[0]);
                            }
                            pending.clear(number, &mut recovery);
                            head_stamp = (number, header.timestamp);
                            first_stamp.get_or_insert(head_stamp);
                            parent = result.hash;
                            previous = Some(header);
                            next_number += 1;
                        }
                        match stop {
                            None => continue,
                            Some(Stop::Block(reason)) => {
                                writeln!(lock, "I\tstride_retry\t{}..{}\t{}", next_number, last, reason).unwrap();
                                retry_through = last;
                            }
                            Some(Stop::Node(reason)) => halt::stop(&format!("stride {}..{} {}", next_number, last, reason)),
                        }
                    }
                }
            }
            let block = match pending.take_next(next_number, &parent, &mut recovery) {
                Ok(Some(block)) => block,
                Ok(None) => break,
                Err(candidates) => {
                    let trusted = guide.agreed() || stray_every != 0;
                    let rival = candidates.iter().find(|item| item.vouched || trusted).map(|item| (item.parent_hash, item.vouched));
                    writeln!(lock, "I\tapart\t{}\tcandidates\t{}", next_number, candidates.len()).unwrap();
                    match (rival, coil_run.as_ref()) {
                        (Some((rival, signed)), Some(run)) if keeper.weigh(&mut net, run, next_number - 1, rival, signed) => {
                            guide.reset();
                            for item in candidates {
                                pending.put(item, &mut recovery);
                            }
                        }
                        (Some(_), _) if !follow => halted = Some(format!("{} does not extend {} 0x{}", next_number, next_number - 1, hex(&parent))),
                        (Some(_), _) => guide.rest(&mut net, now, 2),
                        (None, _) => {
                            for item in candidates.iter() {
                                guide.refuse(next_number, item.hash, net.range_of_supplier(item.supplier), now);
                                net.ban(item.supplier);
                            }
                            pending.clear_unvouched(&mut recovery);
                            guide.rest(&mut net, now, 0);
                        }
                    }
                    break;
                }
            };
            let header = match node::parse_header(block.header.as_slice()) {
                Some(header) if header.parent_hash == parent => header,
                _ => {
                    halted = Some(format!("{} header undecodable", block.number));
                    break;
                }
            };
            let fault = match previous.as_ref() {
                Some(above) => node::header_fault(chain, above, block.header.as_slice()),
                None if head_stamp.1 > header.timestamp => Some(node::HeaderFault::Timestamp),
                None => None,
            };
            if let Some(fault) = fault {
                refuse(&block, &format!("header fault {:?}", fault), follow, &mut guide, &mut net, &mut pending, &mut recovery, &mut halted);
                break;
            }
            if !time_holds(chain, header.number, block.body.as_slice()) {
                refuse(&block, "wrong time deposit", follow, &mut guide, &mut net, &mut pending, &mut recovery, &mut halted);
                break;
            }
            let natives = natives_for(chain, header.timestamp);
            let waited = now_ns();
            if let Some(run) = coil_run.as_mut() {
                warm_ahead(run, &pending, &mut recovery, next_number);
            }
            let parallel_now = match coil_run.as_ref() {
                Some(run) => run.parallel > 0,
                None => false,
            };
            if shadow_pool >= 0 {
                if let (Some(run), Some(prior)) = (coil_run.as_mut(), previous.as_ref()) {
                    let mut bodies: Vec<(&[u8], Option<Vec<Address>>)> = vec![(block.body.as_slice(), recovery.peek(sender_key(&block.hash)))];
                    let mut ahead = block.number + 1;
                    while ahead <= block.number + shadow_pool as u64 {
                        match pending.at(ahead).first() {
                            Some(item) => bodies.push((item.body.as_slice(), recovery.peek(sender_key(&item.hash)))),
                            _ => break,
                        }
                        ahead += 1;
                    }
                    if bodies.len() as i64 == shadow_pool + 1 {
                        match shadow_build(run, chain, &natives, prior, &header, &block.hash, bodies.as_slice(), shadow_order, shadow_warm, shadow_parallel, shadow_budget, shadow_warm && shadow_prespeculate && shadow_parallel > 0, shadow_warm_root, shadow_gas_limit, shadow_late) {
                            Ok(line) => writeln!(lock, "{}", line).unwrap(),
                            Err(reason) => {
                                halted = Some(format!("{} {}", block.number, reason));
                                break;
                            }
                        }
                    }
                }
            }
            let senders = if parallel_now { recovery.take_ready(sender_key(&block.hash)) } else { recovery.take(sender_key(&block.hash)) };
            let began = now_ns();
            recover_wait_nanos += began - waited;
            if let Some(svc) = rpc_svc.as_ref() {
                svc.block_running(true);
            }
            let committed = coil_run.as_mut().map(|run| coil_block(run, chain, &natives, &header, &block.hash, node::Body::Encoded(block.body.as_slice()), Senders::of(senders.as_deref()), rpc_svc.is_some()));
            if let Some(svc) = rpc_svc.as_ref() {
                svc.block_running(false);
            }
            let outcome = match committed {
                Some(result) => match result {
                    Ok((report, changes)) => Ok((report, state.take().unwrap(), changes)),
                    Err(Stop::Block(reason)) => {
                        refuse(&block, &reason, follow, &mut guide, &mut net, &mut pending, &mut recovery, &mut halted);
                        break;
                    }
                    Err(Stop::Node(reason)) => {
                        halt::stop(&format!("block {} {}", block.number, reason));
                    }
                },
                None => match node::process_block(chain, state.take().unwrap(), &natives, &header, &block.hash, node::Body::Encoded(block.body.as_slice()), Senders::of(senders.as_deref())) {
                    Ok((report, next_state)) => Ok((report, next_state, None)),
                    Err(failure) => Err(failure),
                },
            };
            let spent = now_ns() - began;
            match outcome {
                Ok((report, next_state, changes)) => {
                    state = Some(next_state);
                    executed += 1;
                    exec_nanos += spent;
                    transactions += report.transactions as u64;
                    gas += report.gas_used;
                    let status = if report.verified() {
                        "ok".to_string()
                    } else {
                        format!(
                            "MISMATCH gas={}/{} receipts={} bloom={} blob_gas={} computed_receipts_root=0x{}",
                            report.gas_used,
                            header.gas_used,
                            report.receipts_ok,
                            report.bloom_ok,
                            report.blob_gas_ok,
                            hex(&report.computed_receipts_root)
                        )
                    };
                    if !quiet || !report.verified() {
                        writeln!(lock, "E\t{}\t{}\t{}\t{:.3}\t{}", report.number, report.transactions, report.gas_used, spent as f64 / 1e6, status).unwrap();
                    }
                    if !report.verified() && block.vouched {
                        for (index, receipt) in report.receipts.iter().enumerate() {
                            writeln!(lock, "T\t{}\t{}\t{}\t{}\t{}", index, receipt.type_byte, receipt.success, receipt.cumulative_gas_used, receipt.log_count).unwrap();
                        }
                        writeln!(lock, "W\tbody\t{}", hex(block.body.as_slice())).unwrap();
                    }
                    if report.verified() {
                        verified += 1;
                        parent = block.hash;
                        previous = Some(header.clone());
                        next_number += 1;
                        guide.executed(block.number, block.vouched);
                        if follow {
                            keeper.executed(&block);
                        }
                        if let (Some(svc), Some(run), Some(changes)) = (rpc_svc.as_ref(), coil_run.as_mut(), changes) {
                            let receipts: Vec<history::Receipt> = report.receipts.into_iter().map(history::receipt_from_summary).collect();
                            let (safe, finalized) = keeper.proven();
                            svc.commit_block(rpc_service::CommittedBlock {
                                lsn: run.store.lsn(),
                                number: block.number,
                                hash: block.hash,
                                header: header.clone(),
                                header_rlp: block.header,
                                body_rlp: block.body,
                                receipts,
                                senders,
                                changes,
                                record: if svc.keeps_state() { run.store.last_record().to_vec() } else { Vec::new() },
                                olds: run.roots.take_olds(),
                                safe,
                                finalized,
                                syncing: sync_state(anchor_number, block.number, net.peer_latest().max(far.map_or(0, |(number, _)| number))),
                            });
                        }
                        head_stamp = (block.number, header.timestamp);
                        if first_stamp.is_none() {
                            first_stamp = Some(head_stamp);
                        }
                        if block.received_ms == 0 {
                            if let Some(run) = coil_run.as_mut().filter(|run| run.block_lines) {
                                writeln!(lock, "{}", block_line(run, block.number, block.transaction_count as u64)).unwrap();
                            }
                        }
                        if block.received_ms != 0 {
                            let wall = clnet::reactor::clock().wall_ms;
                            gossip_executed += 1;
                            gossip_lags.push(wall.saturating_sub(block.received_ms));
                            metrics::RECEIVE_TO_COMMIT.observe(wall.saturating_sub(block.received_ms).saturating_mul(1_000_000));
                            slot_lags.push(wall.saturating_sub(block.slot_ms));
                            let (sieve_tag, workers_tag, patience_tag) = match coil_run.as_ref() {
                                Some(run) => (run.sieve_on as u8, run.parallel, if run.patience_on { run.patience } else { 0 }),
                                None => (0, 0, 0),
                            };
                            writeln!(lock, "G	{}	{}	{:.3}	receive_to_commit_ms	{}	slot_to_commit_ms	{}	ka	{}	sv	{}	pw	{}	pt	{}", block.number, block.transaction_count, spent as f64 / 1e6, wall.saturating_sub(block.received_ms), wall.saturating_sub(block.slot_ms), KEEPALIVE_ON.load(std::sync::atomic::Ordering::Relaxed) as u8, sieve_tag, workers_tag, patience_tag).unwrap();
                            if let Some(run) = coil_run.as_mut() {
                                writeln!(lock, "{}", block_line(run, block.number, block.transaction_count as u64)).unwrap();
                            }
                        }
                    } else {
                        refuse(&block, "verification mismatch", follow, &mut guide, &mut net, &mut pending, &mut recovery, &mut halted);
                        break;
                    }
                }
                Err(failure) => {
                    let label = match failure {
                        Failure::Body => "body undecodable".to_string(),
                        Failure::Execution(error) => format!("execution error tx {} {:?}", error.transaction_index, error.error),
                    };
                    writeln!(lock, "E\t{}\t{}\t0\t{:.3}\tERROR {}", block.number, block.transaction_count, spent as f64 / 1e6, label).unwrap();
                    halted = Some(format!("{} {}", block.number, label));
                }
            }
        }
        let now = now_ns();
        if now - last_report >= 5_000_000_000 {
            last_report = now;
            let stats = net.stats();
            metrics::downloads(&stats, fetched, net.peer_latest());
            writeln!(
                lock,
                "P\tt_ms={}\tpeers={}\tpeer_latest={}\tfetched={}\tqueued={}\tverified={}\thead={}\thash=0x{}\texec_s={:.1}\tmgas={:.1}\tresident_mb={}",
                (now - started) / 1_000_000,
                stats.ready,
                net.peer_latest(),
                fetched,
                pending.len(),
                verified,
                next_number - 1,
                hex(&parent),
                exec_nanos as f64 / 1e9,
                gas as f64 / 1e6,
                metrics::resident_bytes().unwrap_or(0) >> 20
            )
            .unwrap();
            if let Some(run) = coil_run.as_ref() {
                let (scrub_steps, scrub) = match run.scrubber.as_ref() {
                    Some(scrubber) => (scrubber.steps, scrubber.totals),
                    None => (0, coil::scrub::ScrubStep::default()),
                };
                report_engine();
                writeln!(lock, "V\trelaid={}\tslots={}\tverify_ms={:.1}\tsegments={}\tscrub_steps={}\tscrub_pages={}\tscrub_accounts={}\tscrub_slots={}\tscrub_big={}\tscrub_unstable={}\tscrub_orphans={}\tscrub_next=0x{}\tscrub_passes={}\tpage_reads={}\tpage_rereads={}\trelaid_passed={}", run.relaid.accounts, run.relaid.slots, run.relaid_nanos as f64 / 1e6, run.relaid_segments, scrub_steps, scrub.pages, scrub.storage_accounts, scrub.slots, scrub.big_done, scrub.unstable, scrub.orphans, hex(&run.store.scrub_cursor().0[0..4]), run.store.scrub_passes(), run.store.stats().page_reads, run.store.stats().page_rereads, run.relaid.passed).unwrap();
            }
            if let Some(reactor) = reactor.as_ref() {
                let node = reactor.node();
                let cl = node.stats();
                metrics::gossip(node.established_count(), gossip_received);
                let mesh: Vec<String> = (0..node.topic_count()).map(|index| node.mesh_size(node.topic(index)).to_string()).collect();
                if !cl_book_path.is_empty() && now.saturating_sub(cl_book_saved_at) >= 60_000_000_000 {
                    cl_book_saved_at = now;
                    book_save(&cl_book_path, &cl_book);
                }
                writeln!(lock, "C	gossip={}	cl_established={}	cl_conns={}	mesh={}	messages={}	fresh={}	accepted={}	closed={}	dials={}	dial_fail={}", gossip_received, node.established_count(), node.connection_count(), mesh.join("/"), cl.messages, cl.fresh_messages, cl.accepted, cl.closed_established, cl.dials, cl.dial_failures).unwrap();
            }
        }
        drop(lock);
        if halted.is_some() {
            break;
        }
        let nothing_new = last == 0 && settled && tip != 0 && tip < next_number;
        if next_number > end || (!follow && (nothing_new || last != 0 && next_number > last)) {
            break;
        }
        if (now - started) / 1_000_000 >= duration_ms || halt::asked() {
            break;
        }
        stopped = stop_signal();
        if stopped.is_some() {
            break;
        }
    }
    if let Some(signal) = stopped {
        println!("I\tstopping\tsignal={}", signal);
    }
    if halt::asked() {
        println!("I\tasked_to_stop\thead\t{}", next_number - 1);
    }
    if let Some(run) = coil_run.as_mut() {
        if let Err(reason) = relaid_settle(run) {
            halt::stop(&reason);
        }
        coil_persist(run, false);
    }
    let finished = now_ns();
    if strides != 0 {
        println!("F\tstrides\tcount={} blocks={} beside_wait_ms={}", strides, strided, coil_run.as_ref().map_or(0, |run| run.beside_nanos / 1_000_000));
    }
    let mut overlay = state.take();
    println!("F\tanchor\t{}\t0x{}", anchor_number, hex(&anchor_hash));
    println!("F\ttarget\t{}", last);
    println!("F\thead\t{}\t0x{}", next_number - 1, hex(&parent));
    println!("F\tfetched\t{}", fetched);
    if follow {
        gossip_lags.sort();
        slot_lags.sort();
        let pick = |list: &Vec<u64>, q: usize| if list.is_empty() { 0 } else { list[(list.len() - 1) * q / 100] };
        println!("F\tgossip\treceived={} unusable={} executed={} receive_to_commit_ms p50={} p90={} p99={} slot_to_commit_ms p50={} p90={} p99={}", gossip_received, gossip_unusable, gossip_executed, pick(&gossip_lags, 50), pick(&gossip_lags, 90), pick(&gossip_lags, 99), pick(&slot_lags, 50), pick(&slot_lags, 90), pick(&slot_lags, 99));
    }
    println!("F\texecuted\t{}", executed);
    println!("F\tverified_gas_receipts_bloom\t{}", verified);
    println!("F\ttransactions\t{}", transactions);
    println!("F\tgas\t{}", gas);
    println!("F\twall_ms\t{}", (finished - started) / 1_000_000);
    let (user, system, minor, major) = process_usage();
    println!("F\tcpu_ms\tuser={} sys={} minflt={} majflt={}", user, system, minor, major);
    println!("F\texec_ms\t{}", exec_nanos / 1_000_000);
    println!("F\trecovery\tthreads={} hits={} misses={} late={} wait_ms={}", recover_threads, recovery.hits, recovery.misses, recovery.late, recover_wait_nanos / 1_000_000);
    if exec_nanos > 0 {
        println!("F\texec_blocks_per_s\t{:.1}", executed as f64 * 1e9 / exec_nanos as f64);
        println!("F\texec_mgas_per_s\t{:.1}", gas as f64 * 1e3 / exec_nanos as f64);
    }
    if backfill_started_at > 0 {
        let sync_nanos = (finished - backfill_started_at).max(1);
        println!("F\tsync_blocks_per_s\t{:.1}", verified as f64 * 1e9 / sync_nanos as f64);
        println!("F\tsync_mgas_per_s\t{:.1}", gas as f64 * 1e3 / sync_nanos as f64);
    }
    if let Some(run) = coil_run.as_mut() {
        coil_finish(run);
    }
    if let Some(overlay) = overlay.as_mut() {
        println!("F\tbacking_reads\taccounts={} storage={} code={}", overlay.backing_account_reads, overlay.backing_storage_reads, overlay.backing_code_reads);
        println!("F\ttracked_accounts\t{}", overlay.tracked_accounts());
        let rpc = overlay.backing_mut();
        println!("F\tbacking_rpc\tcalls={} ms={}", rpc.calls, rpc.nanos / 1_000_000);
    }
    report_engine();
    match &halted {
        Some(reason) => println!("F\thalted\t{}", halt::explain(reason)),
        None => println!("F\thalted\t-"),
    }
    if !cl_book_path.is_empty() {
        book_save(&cl_book_path, &cl_book);
    }
    if let Some(svc) = rpc_svc {
        svc.shutdown();
    }
    net.shutdown();
    if halted.is_some() {
        std::process::exit(1);
    }
}
