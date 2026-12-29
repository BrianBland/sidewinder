use std::io::Write;
use std::sync::Arc;

use evm::Address;
use evm::B256;
use evm::KECCAK_EMPTY;
use keyed::HashMap;
use node::ExecHeader;
use u256::U256;

use crate::archive::{self, Archive, Shelves};
use crate::berth;
use crate::guide::Stop;
use crate::halt::{self, OrStop};
use crate::metrics;
use crate::past;
use crate::stride;

pub fn on_turn(every: u64, head: u64) -> bool {
    every == 1 || every > 1 && (head / every) % 2 == 0
}

pub fn scrub_on(run: &CoilRun, number: u64) -> bool {
    run.scrub_pages > 0 && (run.scrub_alternate == 0 || (number / run.scrub_alternate) % 2 == 0)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.extend([byte >> 4, byte & 15].map(|digit| char::from(if digit < 10 { b'0' + digit } else { b'a' - 10 + digit })));
    }
    out
}

pub fn bytes_of(digits: &str) -> Option<Vec<u8>> {
    if digits.len() % 2 != 0 {
        return None;
    }
    digits.as_bytes().chunks(2).map(|pair| pair.iter().try_fold(0u8, |byte, digit| Some(byte << 4 | char::from(*digit).to_digit(16)? as u8))).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    let trimmed = text.trim_start_matches("0x");
    let padded = if trimmed.len() % 2 == 1 { format!("0{}", trimmed) } else { trimmed.to_string() };
    bytes_of(&padded).unwrap_or_else(|| halt::stop(&format!("{} is not hexadecimal", text)))
}

pub type Natives = forge::Compiled<native::BaseNatives, Arc<forge::Engine>>;

pub static FORGE: std::sync::OnceLock<forge::Forge> = std::sync::OnceLock::new();

pub fn report_engine() {
    if let Some(engine) = FORGE.get().and_then(forge::Forge::engine) {
        let tally = engine.tally();
        metrics::compiled();
        eprintln!("J\tcontracts={}\tfurnished={}\ttraces={}\tbytes={}\trefused={}\tcrowded={}\tused={}\tcompile_us={}\tswaps={}\tkept={}\twakes={}", tally.contracts, tally.furnished, tally.traces, tally.bytes, tally.refused, tally.crowded, tally.used, tally.nanos / 1000, tally.swaps, tally.kept, tally.wakes);
    }
}

pub const WARM_PAGES: usize = 1 << 23;

pub const STOP_SIGNALS: [u32; 2] = [sysraw::signal::SIGINT, sysraw::signal::SIGTERM];

const ACCOUNTS_IN_A_BUCKET: usize = 16;
const FEWEST_BITS: u8 = 4;

pub const CODE_CACHE: usize = 512 << 20;
pub const WARM_FIRST: usize = 1 << 18;

pub const MERGE_BREATH: std::time::Duration = std::time::Duration::from_millis(1);
pub const EXTENTS_ROUND: std::time::Duration = std::time::Duration::from_secs(10);

pub fn unhex32(text: &str) -> [u8; 32] {
    let bytes = unhex(text);
    if bytes.len() > 32 {
        halt::stop(&format!("{} is longer than 32 bytes", text));
    }
    let mut out = [0u8; 32];
    out.iter_mut().rev().zip(bytes.iter().rev()).for_each(|(place, byte)| *place = *byte);
    out
}

pub fn rake_the_heap() {
    let raking = || loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        granary::tidy();
    };
    let _ = std::thread::Builder::new().name("rake".to_string()).spawn(raking).or_stop("rake thread");
}

pub fn run_delay(path: &std::path::Path) -> u64 {
    match std::fs::read_to_string(path) {
        Ok(text) => match text.split_whitespace().nth(1) {
            Some(field) => field.parse().unwrap_or(0),
            None => 0,
        },
        Err(_) => 0,
    }
}

pub fn set_slices(nanos: u64) {
    if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            if let Some(tid) = entry.file_name().to_str().and_then(|name| name.parse::<i32>().ok()) {
                let _ = sysraw::thread::set_sched_slice(tid, nanos);
            }
        }
    }
}

pub fn run_delays() -> (u64, u64) {
    let main = run_delay(std::path::Path::new("/proc/thread-self/schedstat"));
    let mut all: u64 = 0;
    if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            all += run_delay(&entry.path().join("schedstat"));
        }
    }
    (main, all)
}

pub fn major_faults(path: &str) -> u64 {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let fields = text.rsplit(')').next().unwrap_or("");
    fields.split_whitespace().nth(9).and_then(|field| field.parse().ok()).unwrap_or(0)
}

pub fn random() -> B256 {
    let mut out = [0u8; 32];
    sys::file::fill_random(&mut out).unwrap_or_else(|error| halt::stop(&format!("random numbers: {:?}", error)));
    out
}

pub fn unix_seconds() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |passed| passed.as_secs())
}

pub fn now_ns() -> u64 {
    sys::time::monotonic_nanos()
}

pub struct CoilRun {
    pub store: coil::Store,
    pub roots: rootd::RootState,
    pub hashes: HashMap<u64, B256>,
    pub stamps: HashMap<u64, u64>,
    pub headers: HashMap<u64, Vec<u8>>,
    pub bodies: HashMap<u64, Arc<Vec<u8>>>,
    pub keeps_bodies: bool,
    pub engine: bool,
    pub persist: String,
    pub persist_every: u64,
    pub persist_apart: u64,
    pub last_persist: u64,
    pub persisted_lsn: u64,
    pub persisted_at: u64,
    pub rewind_crash: u32,
    pub persist_nanos: u64,
    pub persists: u64,
    pub persisted_pages: u64,
    pub persisted_page_bytes: u64,
    pub persist_thread: Option<std::thread::JoinHandle<Result<(u64, u64, rootd::PersistJob), String>>>,
    pub persist_background_nanos: u64,
    pub persist_rate: u64,
    pub persist_alternate: bool,
    pub persist_hurry: Arc<std::sync::atomic::AtomicBool>,
    pub persist_join_nanos: u64,
    pub persist_split: [u64; 3],
    pub persist_step_nanos: u64,
    pub persist_step_longest: u64,
    pub persist_begin_longest: u64,
    pub persist_most_held: u64,
    pub persist_wait_nanos: u64,
    pub persist_early: u64,
    pub persist_block: u64,
    pub saved_whole: u64,
    pub hashes_from: u64,
    pub far_behind: bool,
    pub changes: coil::ChangeSet,
    pub account_reads: u64,
    pub storage_reads: u64,
    pub code_reads: u64,
    pub commit_nanos: u64,
    pub root_nanos: u64,
    pub miss_kinds: [u64; 6],
    pub exec_settle_mark: u64,
    pub reads_repeated: u64,
    pub phase: [u64; 7],
    pub block_work: [u64; 7],
    pub block_time: [u64; 5],
    pub block_ck: u8,
    pub tick_origin: (u64, u64),
    pub run_delays: (u64, u64),
    pub warm_rest: Vec<u64>,
    pub warm_at: usize,
    pub warm_began: u64,
    pub miss_mix: HashMap<Address, [u64; 4]>,
    pub sieve_step: u64,
    pub sieve_nanos: u64,
    pub sieve_toggle_s: u64,
    pub root_hints: u64,
    pub scouts: u64,
    pub block_scouts: sched::ScoutStats,
    pub root_reads: u64,
    pub parallel_toggle_s: u64,
    pub patience: u32,
    pub patience_toggle_s: u64,
    pub patience_alternate: bool,
    pub patience_on: bool,
    pub runahead: bool,
    pub runahead_alternate: bool,
    pub commit_split: [u64; 4],
    pub lane_settle: u64,
    pub block_settled: u32,
    pub runahead_on: bool,
    pub block_ahead: sched::AheadStats,
    pub block_lines: bool,
    pub slice_nanos: u64,
    pub slice_alternate: bool,
    pub slice_on: bool,
    pub parallel_set: usize,
    pub parallel_alternate: usize,
    pub sieve_on: bool,
    pub sieve_epoch: u64,
    pub probe_rounds: u32,
    pub probe_passes: u64,
    pub probe_misses: u64,
    pub probe_nanos: u64,
    pub prewarm: usize,
    pub mirror: follow::CodeMirror,
    pub prewarm_stats: [u64; 9],
    pub prewarm_rounds: u32,
    pub exec_settle_nanos: u64,
    pub root_settle_nanos: u64,
    pub codes: node::CodeCache,
    pub parallel: usize,
    pub parked: Arc<sched::Parked>,
    pub crew: sched::Crew<sched::Parked, sched::OwnedNatives<Natives>>,
    pub warm_head: Arc<std::sync::atomic::AtomicU64>,
    pub outriders: usize,
    pub warm_jobs: Option<std::sync::mpsc::Sender<WarmJob>>,
    pub warm_sent: u64,
    pub lookahead: u64,
    pub capture: Option<std::fs::File>,
    pub par_blocks: u64,
    pub par_executions: u64,
    pub par_phases: [u64; 4],
    pub stride_phases: [u64; 4],
    pub window_slots: usize,
    pub overlap: bool,
    pub split_caches: bool,
    pub quarters: Option<berth::Quarters>,
    pub beside: Option<Arc<follow::Beside>>,
    pub beside_nanos: u64,
    pub idle_roots: Option<rootd::RootState>,
    pub par_fallbacks: u64,
    pub par_rounds: u64,
    pub block_rounds: u64,
    pub par_aborts: u64,
    pub par_led: u64,
    pub conflicts: keyed::HashMap<(Address, Option<[u8; 32]>, u8, u8), u64>,
    pub par_deferred: u64,
    pub par_nanos: u64,
    pub par_worked_nanos: u64,
    pub par_waits: u64,
    pub par_wait_nanos: u64,
    pub par_inflight: u64,
    pub par_polls: u64,
    pub par_inflight_nanos: u64,
    pub par_polled_nanos: u64,
    pub miss_profile: bool,
    pub profile: MissProfile,
    pub divergences: u64,
    pub roots_dirty: bool,
    pub proof_files: Option<Arc<past::Past>>,
    pub block_files: Option<Arc<Archive>>,
    pub relaid: follow::RelaidCheck,
    pub relaid_nanos: u64,
    pub relaid_segments: u64,
    pub scrubber: Option<follow::Scrubber>,
    pub scrub_pages: u64,
    pub scrub_alternate: u64,
    pub faults: (u64, u64),
    pub scrub_cap: u64,
    pub scrub_window_ns: u64,
    pub committed_at: u64,
}

pub fn process_usage() -> (u64, u64, u64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let fields: Vec<&str> = stat.rsplit_once(')').map(|(_, rest)| rest.split_whitespace().collect()).unwrap_or_default();
    let number = |index: usize| fields.get(index).and_then(|field| field.parse::<u64>().ok()).unwrap_or(0);
    (number(11) * 10, number(12) * 10, number(7), number(9))
}

pub fn persisted_head(persist: &str) -> Option<(u64, B256, u64)> {
    let number = rootd::RootState::persisted_block(persist.as_bytes()).unwrap_or_else(|error| halt::stop(&format!("persisted state {} cannot be read: {:?}", persist, error)))?;
    let text = std::fs::read_to_string(format!("{}.hashes", persist)).unwrap_or_else(|error| halt::stop(&format!("{}.hashes, which names the saved blocks, cannot be read: {}", persist, error)));
    let line = text.lines().find(|line| line.split(' ').next() == Some(number.to_string().as_str())).unwrap_or_else(|| halt::stop(&format!("persisted block {} is missing from {}.hashes", number, persist)));
    let mut parts = line.split(' ').skip(1);
    let hash = parts.next().unwrap_or_else(|| halt::stop(&format!("persisted block {} in {}.hashes has no hash", number, persist)));
    let stamp = parts.next().and_then(|value| value.parse().ok()).unwrap_or_else(|| halt::stop(&format!("persisted block {} in {}.hashes has no timestamp", number, persist)));
    Some((number, unhex32(hash), stamp))
}

pub struct Kept {
    pub header: Vec<u8>,
    pub body: Option<Vec<u8>>,
}

pub fn persisted_block(persist: &str, number: u64, hash: &B256) -> Option<Kept> {
    let text = std::fs::read_to_string(format!("{}.head", persist)).ok()?;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(at) = parts.next().and_then(|word| word.parse::<u64>().ok()) else { continue };
        if at != number {
            continue;
        }
        let Some(encoded) = parts.next() else { continue };
        let header = unhex(encoded);
        if keccak::keccak256(header.as_slice()) == *hash {
            return Some(Kept { header, body: parts.next().map(unhex) });
        }
    }
    None
}

pub fn write_atomic(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let staging = format!("{}.tmp", path);
    {
        let mut file = std::fs::File::create(&staging)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&staging, path)?;
    sync_directory(path)
}

pub fn clear_unfinished(datadir: &str) {
    let names: Vec<String> = std::fs::read_dir(datadir).or_stop("datadir").filter_map(|entry| entry.ok()).filter_map(|entry| entry.file_name().into_string().ok()).collect();
    if names.iter().any(|name| name.starts_with("head.")) {
        halt::stop(&format!("{} holds blocks but its genesis file \"hashes\" is missing", datadir));
    }
    for name in names.iter().filter(|name| ["base.", "live.", "roots."].iter().any(|kind| name.starts_with(kind)) || *name == "roots" || *name == "hashes.tmp" || *name == "chain_id" || *name == "chain_id.tmp") {
        println!("I\tgenesis\tunfinished\t{}\tremoved", name);
        std::fs::remove_file(format!("{}/{}", datadir, name)).or_stop("unfinished genesis file");
    }
}

pub fn claim(paths: &[&str]) {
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

pub fn directory_of(prefix: &str) -> &str {
    prefix.rsplit_once('/').map_or("", |(directory, _)| if directory.is_empty() { "/" } else { directory })
}

pub fn beside(home: Option<&str>, name: &str) -> String {
    match home {
        None => String::new(),
        Some("") => String::from(name),
        Some(home) => format!("{}/{}", home, name),
    }
}

pub struct Planted {
    pub base: String,
    pub overlay: String,
    pub roots: String,
    pub hashes: String,
}

pub fn plant(datadir: &str, accounts: &[genesis::Account], hash: &B256, timestamp: u64, chain_id: u64) -> Planted {
    let base = format!("{}/base", datadir);
    let overlay = format!("{}/live", datadir);
    let roots = format!("{}/roots", datadir);
    let hashes = format!("{}/hashes", datadir);
    let chain_file = format!("{}/chain_id", datadir);
    if !std::path::Path::new(&hashes).exists() {
        clear_unfinished(datadir);
        let mut config = coil::Config::new();
        config.pool_pages = 1 << 14;
        let buckets = (accounts.len() / ACCOUNTS_IN_A_BUCKET).next_power_of_two().ilog2() as u8;
        config.account_bits = buckets.clamp(FEWEST_BITS, config.account_bits);
        config.backing = sysraw::PageBacking::Transparent;
        let mut store = coil::Store::create(base.as_bytes(), config).or_stop("genesis store");
        let mut changes = coil::ChangeSet::new();
        for account in accounts.iter() {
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
        let mut roots_state = rootd::RootState::empty(root_config).or_stop("genesis rootd");
        let root = roots_state.apply(&mut store, &mut changes, 0).or_stop("genesis root");
        assert_eq!(root, genesis::state_root(accounts), "rootd genesis root disagrees with the trie");
        store.commit(&coil::BlockInfo { number: 0, hash: *hash, parent_hash: [0u8; 32] }, &mut changes).or_stop("genesis commit");
        store.checkpoint().or_stop("genesis checkpoint");
        roots_state.save(roots.as_bytes()).or_stop("genesis rootd save");
        drop(store);
        write_atomic(&chain_file, format!("{}\n", chain_id).as_bytes()).or_stop("chain_id file");
        write_atomic(&hashes, format!("0 {} {}\n", hex(hash), timestamp).as_bytes()).or_stop("hashes file");
        println!("I\tgenesis\tinitialized\t0x{}\troot=0x{}\taccounts={}", hex(hash), hex(&root), accounts.len());
    } else {
        let saved = std::fs::read_to_string(&hashes).unwrap_or_else(|error| halt::stop(&format!("{} cannot be read: {}", hashes, error)));
        let found = saved.lines().find(|line| line.split_whitespace().next() == Some("0")).and_then(|line| line.split_whitespace().nth(1)).map(unhex32);
        match found {
            Some(existing) if existing == *hash => {}
            Some(existing) => halt::stop(&format!("{} belongs to genesis 0x{}, not 0x{}", datadir, hex(&existing), hex(hash))),
            None => halt::stop(&format!("{} has no genesis line", hashes)),
        }
        if std::path::Path::new(&chain_file).exists() {
            let saved_chain = std::fs::read_to_string(&chain_file).ok().and_then(|text| text.trim().parse::<u64>().ok());
            match saved_chain {
                Some(existing) if existing == chain_id => {}
                Some(existing) => halt::stop(&format!("{} belongs to chain {}, not {}", datadir, existing, chain_id)),
                None => halt::stop(&format!("{} cannot be parsed", chain_file)),
            }
        }
    }
    Planted { base, overlay, roots, hashes }
}

pub fn coil_open(snapshot: &str, overlay: &str, roots: &str, persist: &str, pool_mb: usize, arena_mb: usize, probe_rounds: u32, background: bool, sieve_mb: usize, value_mb: usize, checkpoint_pages: usize, memo_mb: usize, root_lanes: usize, pace: coil::Pace, undo_blocks: usize) -> CoilRun {
    let mut config = coil::Config::new();
    if undo_blocks > 0 {
        config.undo_blocks = undo_blocks;
    }
    config.checkpoint_pace = pace;
    config.pool_pages = pool_mb << 8;
    config.checkpoint_background = background;
    config.sieve_bytes = sieve_mb << 20;
    config.sieve_economy = true;
    config.sieve_stream = true;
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
    root_config.save_journal_bytes = rootd::SAVE_JOURNAL_BYTES;
    let resumed = !persist.is_empty() && rootd::RootState::has_persisted(persist.as_bytes()).or_stop("rootd persisted state");
    let manifest: Vec<u64> = if persist.is_empty() {
        Vec::new()
    } else {
        std::fs::read(format!("{}.warm", persist)).unwrap_or_default().chunks_exact(8).filter_map(|word| word.first_chunk()).map(|word| u64::from_le_bytes(*word)).collect()
    };
    let (mut roots, warm_report, sieve_image) = std::thread::scope(|scope| {
        let sieve_lsn = store.lsn();
        let sieve_head = store.head().hash;
        let sieve_reader = scope.spawn(move || {
            let began = now_ns();
            let image = if sieve_mb > 0 { coil::sieve::read_saved_image(overlay.as_bytes(), sieve_lsn, &sieve_head).unwrap_or(None) } else { None };
            (image, (now_ns() - began) / 1_000_000)
        });
        let loader = scope.spawn(move || {
            if resumed {
                rootd::RootState::resume(persist.as_bytes(), root_config).or_stop("rootd persisted state")
            } else {
                rootd::RootState::load(roots.as_bytes(), root_config).or_stop("rootd snapshot")
            }
        });
        let began = now_ns();
        let values = store.restore_values().or_stop("coil values");
        println!("I\tvalues_restored\taccounts={}\tslots={}\tms={}", values.0, values.1, (now_ns() - began) / 1_000_000);
        let began = now_ns();
        let warmed = store.prewarm(manifest.get(..WARM_FIRST).unwrap_or(&manifest)).or_stop("coil prewarm");
        let warm_report = (manifest.len(), warmed, (now_ns() - began) / 1_000_000);
        (loader.join().or_stop("rootd loader"), warm_report, sieve_reader.join().or_stop("sieve reader"))
    });
    println!("I\twarm\tmanifest={}\tprefetched={}\tms={}", warm_report.0, warm_report.1, warm_report.2);
    roots.merge_pages(MERGE_BREATH);
    store.hold_extents(EXTENTS_ROUND);
    let (sieve_image, sieve_read_ms) = sieve_image;
    let sieve_found = sieve_image.as_ref().map(|image| (image.filters.len(), image.bytes())).unwrap_or((0, 0));
    let sieve_restored = match sieve_image {
        Some(image) => store.restore_sieve(image),
        None => 0,
    };
    println!("I\tsieve_restore\tfound={}\tbytes={}\trestored={}\tms={}", sieve_found.0, sieve_found.1, sieve_restored, sieve_read_ms);
    let split = store.open_nanos();
    println!("I\topen_split\tcode_ms={}\tpool_ms={}\tlayer_ms={}\treplay_ms={}\tfell_back={}", split[0] / 1_000_000, split[1] / 1_000_000, split[2] / 1_000_000, split[3] / 1_000_000, store.fell_back() as u8);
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
    let parked = Arc::new(sched::Parked::new());
    let kept = if persist.is_empty() { None } else { persisted_block(persist, block, &store.head().hash) };
    if let Some(held) = kept.as_ref() {
        let header = node::parse_header(&held.header).or_stop("persisted header");
        if header.state_root != roots.root() {
            halt::stop(&format!("persisted state root at block {} does not match its header", block));
        }
    }
    CoilRun {
        store,
        roots,
        hashes: HashMap::default(),
        stamps: HashMap::default(),
        bodies: kept.iter().filter_map(|kept| kept.body.clone()).map(|body| (block, Arc::new(body))).collect(),
        headers: kept.into_iter().map(|kept| (block, kept.header)).collect(),
        keeps_bodies: false,
        engine: false,
        persist: persist.to_string(),
        rewind_crash: 0,
        persist_every: 512,
        persist_apart: PERSIST_NANOS,
        last_persist: block,
        persisted_lsn,
        persisted_at: now_ns(),
        persist_nanos: 0,
        persists: 0,
        persisted_pages: 0,
        persisted_page_bytes: 0,
        persist_thread: None,
        persist_rate: 0,
        persist_alternate: false,
        persist_hurry: Arc::new(std::sync::atomic::AtomicBool::new(false)),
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
        sieve_step: 4096,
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
        warm_head: Arc::new(std::sync::atomic::AtomicU64::new(0)),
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
        block_files: None,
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

pub fn sync_directory(name: &str) -> std::io::Result<()> {
    let parent = std::path::Path::new(name).parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    std::fs::File::open(parent)?.sync_all()
}

pub fn persist_join(run: &mut CoilRun) {
    if let Some(handle) = run.persist_thread.take() {
        let waited = now_ns();
        run.roots.persist_hand_over();
        run.persist_hurry.store(true, std::sync::atomic::Ordering::Release);
        let (nanos, lsn, job) = handle.join().unwrap_or_else(|_| halt::stop("the thread that saves the state root died")).unwrap_or_else(|error| halt::stop(&format!("saving the state root failed: {}", error)));
        run.persisted_pages += job.pages() as u64;
        run.persisted_page_bytes += job.page_bytes();
        run.persist_most_held = run.persist_most_held.max(job.most_held() as u64);
        run.persist_wait_nanos += job.waited_nanos();
        run.persist_early += job.kept_early();
        run.roots.persist_settle(job).unwrap_or_else(|error| halt::stop(&format!("saving the state root failed: {:?}", error)));
        run.saved_whole = run.persist_block;
        run.persisted_lsn = lsn;
        run.persist_background_nanos += nanos;
        run.persist_join_nanos += now_ns() - waited;
    }
}

pub const GROW_NANOS: u64 = 2_000_000;
pub const GROW_AT_ONCE_SECONDS: u64 = 60;

pub fn coil_grow(run: &mut CoilRun, timestamp: u64) -> Result<(), String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|since| since.as_secs()).unwrap_or(0);
    run.far_behind = now > timestamp.saturating_add(GROW_AT_ONCE_SECONDS);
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

pub const PROOFS_PATIENCE: std::time::Duration = std::time::Duration::from_secs(30);
pub const BLOCKS_PATIENCE: std::time::Duration = std::time::Duration::from_secs(1);
pub const PERSIST_NANOS: u64 = 60_000_000_000;

pub fn persist_due(run: &CoilRun, number: u64, single: bool) -> bool {
    let undone_by = (run.store.lsn() - run.persisted_lsn).saturating_mul(2);
    let undo_due = undone_by >= run.store.undo_ring() as u64;
    let saving = run.persist_thread.as_ref().is_some_and(|job| !job.is_finished());
    number.saturating_sub(run.last_persist) >= run.persist_every && (undo_due || (!saving && (single || run.last_persist == 0 || now_ns() - run.persisted_at >= run.persist_apart)))
}

pub fn coil_persist(run: &mut CoilRun, background: bool) {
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
    let mut lines: Vec<(u64, B256, u64)> = run.hashes.iter().map(|(number, hash)| (*number, *hash, run.stamps.get(number).copied().unwrap_or(0))).collect();
    let mut whole = vec![run.saved_whole, block];
    whole.dedup();
    let blocks: Vec<_> = whole.iter().filter_map(|number| Some((*number, run.headers.get(number)?.clone(), run.bodies.get(number).cloned()))).collect();
    let name = format!("{}.hashes", run.persist);
    let head_name = format!("{}.head", run.persist);
    let listed = now_ns();
    let wal = run.store.wal_handle();
    let synced = now_ns();
    let mut safe_on_disk = move || -> Result<(), String> {
        wal.sync().map_err(|error| format!("coil wal sync {:?}", error))?;
        lines.sort_unstable();
        let text: String = lines.iter().map(|(number, hash, stamp)| format!("{} 0x{} {}\n", number, hex(hash), stamp)).collect();
        write_atomic(&name, text.as_bytes()).map_err(|error| format!("hashes file {}", error))?;
        if !blocks.is_empty() {
            let text: String = blocks.iter().map(|(number, header, body)| format!("{} {} {}\n", number, hex(header), body.as_ref().map_or(String::new(), |body| hex(body)))).collect();
            write_atomic(&head_name, text.as_bytes()).map_err(|error| format!("head file {}", error))?;
        }
        Ok(())
    };
    let mut job = run.roots.persist_begin(run.persist.as_bytes()).or_stop("rootd persist");
    run.persist_split[0] += listed - began;
    run.persist_split[1] += synced - listed;
    run.persist_split[2] += now_ns() - synced;
    let rate = if background && (!run.persist_alternate || run.persists % 2 == 0) { run.persist_rate } else { 0 };
    let hurry = Arc::new(std::sync::atomic::AtomicBool::new(run.far_behind));
    run.persist_hurry = hurry.clone();
    let lull = run.store.lull();
    run.persist_begin_longest = run.persist_begin_longest.max(now_ns() - began);
    eprintln!("I\tpersist_begin\tblock={}\tpages={}\tsync_ms={}\tbegin_us={}\trate_mb_s={}", block, job.pages(), (synced - listed) / 1_000_000, (now_ns() - synced) / 1_000, rate >> 20);
    run.last_persist = run.roots.block();
    run.persist_block = block;
    let lsn = run.store.lsn();
    run.persisted_at = now_ns();
    run.persists += 1;
    let hash = run.hashes.get(&block).copied();
    let (proof_files, block_files) = (run.proof_files.clone().zip(hash), run.block_files.clone().zip(hash));
    let far = run.quarters.as_ref().map(berth::Quarters::far);
    let work = move || -> Result<(u64, u64, rootd::PersistJob), String> {
        far.iter().for_each(berth::Far::go);
        let started = now_ns();
        safe_on_disk()?;
        let (mut proofs_kept, mut block_kept) = ("-", "-");
        let settle = || {
            if let Some((files, hash)) = block_files {
                block_kept = if files.settle(block, &hash, BLOCKS_PATIENCE) { "1" } else { "0" };
            }
            if let Some((files, hash)) = proof_files {
                proofs_kept = if files.settle(block, &hash, PROOFS_PATIENCE) { "1" } else { "0" };
            }
        };
        job.run_then(rate, &hurry, &lull, settle).map_err(|error| format!("{:?}", error))?;
        eprintln!("I\tpersist_done\tblock={}\tblock_kept={}\tproofs_kept={}\tms={}\thurried={}\twait_ms={}\tearly_pages={}", block, block_kept, proofs_kept, (now_ns() - started) / 1_000_000, hurry.load(std::sync::atomic::Ordering::Acquire) as u8, job.waited_nanos() / 1_000_000, job.kept_early());
        Ok((now_ns() - started, lsn, job))
    };
    run.persist_thread = Some(std::thread::Builder::new().spawn(work).or_stop("the thread that saves the state"));
    if !background {
        persist_join(run);
    }
    run.persist_nanos += now_ns() - began;
}

pub const PERSIST_STEP_PAGES: usize = 512;
pub const PERSIST_STEP_PAGES_BEHIND: usize = 4096;

pub fn persist_step(run: &mut CoilRun) {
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

pub fn coil_sieve_step(run: &mut CoilRun, pages: u64) -> Result<usize, coil::Error> {
    run.store.sieve_use_scrub(run.scrubber.is_some() && run.scrub_pages > 0);
    run.store.sieve_step(pages)
}

pub fn coil_finish(run: &mut CoilRun) {
    let stats = run.store.stats();
    println!("F\tcoil_pages\treads={} hits={} misses={} writes={} waits={} prefetches={} settle_ms={} checkpoints={} checkpoint_pages={} frozen_copies={} frozen_waits={} frozen_wait_ms={} start_ms={} join_ms={}", stats.page_reads, stats.page_hits, stats.page_misses, stats.page_writes, stats.page_waits, stats.page_prefetches, stats.settle_nanos / 1_000_000, stats.checkpoints, stats.checkpoint_pages, stats.frozen_copies, stats.frozen_waits, stats.frozen_wait_nanos / 1_000_000, stats.start_nanos / 1_000_000, stats.checkpoint_join_nanos / 1_000_000);
    run.store.checkpoint_settle().or_stop("coil checkpoint settle");
    let final_began = now_ns();
    run.store.checkpoint().or_stop("coil final checkpoint");
    run.store.checkpoint_settle().or_stop("coil checkpoint settle");
    println!("F\theap\tsmall_mb={}\tlarge_mb={}\tidle_mb={}\treturned_mb={}", granary::reserved_bytes() >> 20, granary::held_bytes() >> 20, granary::idle_bytes() >> 20, granary::returned_bytes() >> 20);
    println!("F\tfinal_checkpoint_ms\t{}", (now_ns() - final_began) / 1_000_000);
    run.store.sync().or_stop("coil sync");
    let sieve_began = now_ns();
    let sieve_saved = run.store.save_sieve().or_stop("coil sieve save");
    println!("F\tsieve_saved\tfilters={}\tms={}", sieve_saved, (now_ns() - sieve_began) / 1_000_000);
    print_run_stats(run);
    let values_began = now_ns();
    let values = run.store.save_values().or_stop("coil values save");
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

pub fn poll_failed(told_at: &mut u64, error: sys::Errno) {
    if now_ns() - *told_at > 10_000_000_000 {
        *told_at = now_ns();
        println!("E\tnetwork_poll\t{}", halt::explain(&format!("Io({})", error.0)));
    }
}

pub struct WarmJob {
    pub number: u64,
    pub header: ExecHeader,
    pub body: Arc<Vec<u8>>,
    pub senders: Option<Vec<Address>>,
}

pub struct MissProfile {
    pub blocks: u64,
    pub total: u64,
    pub worst: u64,
    pub heavy_blocks: u64,
    pub single_tx_share: u64,
    pub trace: Option<std::io::BufWriter<std::fs::File>>,
}

pub fn wrong(reason: String) -> Stop {
    metrics::WRONG_BLOCKS.add(1);
    Stop::Block(reason)
}

pub const REWIND_STEP: u64 = 256;

pub fn rewind_to(run: &mut CoilRun, target: u64, hash: &B256, root: &B256, mut undone: Option<&mut follow::tail::UndoneChanges>) -> Result<(), String> {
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

pub type Known = (B256, Vec<u8>, node::ExecHeader);

pub fn open_history(run: &mut CoilRun, directory: &str, chain: u64, budget: u64) -> (Option<(Arc<Archive>, Shelves)>, Option<Known>) {
    let shelves = archive::open_history(directory, chain, budget, &run.store, &run.hashes);
    let back = shelves.as_ref().and_then(|(archive, _)| return_to_history(run, archive).unwrap_or_else(|reason| halt::stop(&reason)));
    run.block_files = shelves.as_ref().map(|(archive, _)| Arc::clone(archive));
    (shelves, back)
}

fn return_to_history(run: &mut CoilRun, archive: &Archive) -> Result<Option<Known>, String> {
    let head = run.store.head().number;
    let Some((number, hash, raw)) = archive.newest() else { return Ok(None) };
    let above = head.saturating_sub(number);
    if above == 0 || above > run.store.unwindable_blocks() as u64 || run.hashes.get(&number) != Some(&hash) {
        return Ok(None);
    }
    let header = node::parse_header(&raw).ok_or_else(|| format!("the header of block {} in the history cannot be read", number))?;
    rewind_to(run, number, &hash, &header.state_root, None)?;
    println!("I\trpc_history\tback to block {}: the node stopped before the {} above it were in the history", number, above);
    Ok(Some((hash, raw, header)))
}

pub fn roots_revert(run: &mut CoilRun, diff: &evm::StateDiff, number: u64, want: &[u8; 32]) -> Result<(), String> {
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

pub fn print_run_stats(run: &CoilRun) {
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
        if let Some(found) = by_class.get_mut(*class as usize).and_then(|kinds| kinds.get_mut(kind)) {
            *found += *count;
        }
    }
    let total: u64 = run.conflicts.values().sum();
    println!("F\tconflicts\ttotal={} keys={}", total, run.conflicts.len());
    for (name, [slot, nonce, balance, other]) in names.iter().zip(by_class) {
        println!("F\tconflict_class\t{}\tslot={}\tnonce={}\tbalance={}\tother={}", name, slot, nonce, balance, other);
    }
    for ((address, slot, fields, class), count) in tally.iter().filter(|(key, _)| key.3 != 3).take(25) {
        let slot = match slot {
            Some(slot) => hex(slot),
            None => "-".to_string(),
        };
        println!("F\tconflict\t{}\t{}\t{}\t{}\t{}", count, hex(address), slot, fields, names.get(*class as usize).unwrap_or(&"other"));
    }
    let ahead = run.parked.ahead_stats();
    println!("F\trunahead\truns={} work={} guesses={} ended={} posted={} used={} cold_posted={} cold_used={}", ahead.runs, ahead.work, ahead.guesses, ahead.ended, ahead.posted, ahead.used, ahead.cold_posted, ahead.cold_used);
    println!("F\tprobe\trounds={} passes={} misses={} ms={}", run.probe_rounds, run.probe_passes, run.probe_misses, run.probe_nanos / 1_000_000);
    println!("F\toutriders\tthreads={} rides={} waited_ms={}", run.outriders, run.parked.rides().0, run.parked.rides().1 / 1_000_000);
    println!("F\tprewarm\tworkers={} blocks={} rounds={} runs={} chained={} misses={} fetched={} slots={} codes={} ms={} memo_hits={} memo_stores={} hot_slot_hits={} hot_slot_misses={}", run.prewarm, run.prewarm_stats[0], run.prewarm_stats[7], run.prewarm_stats[1], run.prewarm_stats[6], run.prewarm_stats[2], run.prewarm_stats[8], run.prewarm_stats[3], run.prewarm_stats[4], run.prewarm_stats[5] / 1_000_000, precompiles::memo::hits(), precompiles::memo::stores(), run.store.stats().hot_slot_hits, run.store.stats().hot_slot_misses);
    println!("F\trootd\tapply_ms={} commit_ms={} slots_refreshed={} leaves_scanned={} leaves_hashed={} nodes_hashed={} chain_recomputes={} whole_recomputes={} storage_tries={} memo_hits={} memo_misses={} prefetch_ms={} storage_ms={} account_ms={} hinted={} hint_ms={} lane_settle_ms={} account_lanes={} storage_lanes={} fills={} collapses={} refused={} grow_ms={} grow_longest_ms={} grows={} growing={} tops_mb={} arena_mb={} merged_mb={} small_mb={}", run.root_nanos / 1_000_000, (run.commit_nanos - run.root_nanos) / 1_000_000, rs.slots_refreshed, rs.leaves_scanned, rs.leaves_hashed, rs.nodes_hashed, rs.chain_recomputes, rs.whole_recomputes, rs.storage_tries, rs.memo_hits, rs.memo_misses, rs.prefetch_nanos / 1_000_000, rs.storage_nanos / 1_000_000, rs.account_nanos / 1_000_000, rs.hinted_ranges, rs.hint_nanos / 1_000_000, rs.settle_nanos / 1_000_000, rs.account_lanes, rs.storage_lanes, rs.fills, rs.collapses, rs.refused, rs.grow_nanos / 1_000_000, rs.grow_longest_nanos / 1_000_000, rs.grows, rs.growing, run.roots.arena_used() >> 20, run.roots.arena_limit() >> 20, run.roots.merged_pages().0 * 2, run.roots.merged_pages().1 * 2);
    println!("F\tpersist_split\ttext_ms={} sync_ms={} begin_ms={}", run.persist_split[0] / 1_000_000, run.persist_split[1] / 1_000_000, run.persist_split[2] / 1_000_000);
    println!("F\tcoil_persist\tcount={} pages={} page_bytes={} ms={} background_ms={} join_ms={} roots_block={} step_ms={} step_longest_us={} begin_longest_us={} most_held_mb={} wait_ms={} early_pages={}", run.persists, run.persisted_pages, run.persisted_page_bytes, run.persist_nanos / 1_000_000, run.persist_background_nanos / 1_000_000, run.persist_join_nanos / 1_000_000, run.roots.block(), run.persist_step_nanos / 1_000_000, run.persist_step_longest / 1_000, run.persist_begin_longest / 1_000, run.persist_most_held, run.persist_wait_nanos / 1_000_000, run.persist_early);
    println!("F\tcoil_head\t{}\tlsn\t{}\textents\t{}", run.store.head().number, run.store.lsn(), run.store.extents_held());
    let mut mix = [0u64; 4];
    let mut ranked: Vec<(Address, [u64; 4])> = run.miss_mix.iter().map(|(address, counts)| (*address, *counts)).collect();
    for (_, counts) in ranked.iter() {
        mix.iter_mut().zip(counts).for_each(|(sum, count)| *sum += *count);
    }
    let sieve = run.store.sieve_stats();
    println!("F\tsieve\tfilters={} bytes={} answered={} built={} dropped={} refused={} evicted={} pages={} read_pages={} used={} cancelled={} interrupted={} outgrown={} rejected={} scan_cost={} scrubbed={} avoided={} main_ms={}", sieve.filters, sieve.bytes, sieve.answered, sieve.built, sieve.dropped, sieve.refused, sieve.evicted, sieve.pages, sieve.read_pages, sieve.scan_used, sieve.scan_cancelled, sieve.scan_interrupted, sieve.scan_outgrown, sieve.scan_rejected, sieve.scan_cost, sieve.scan_scrubbed, sieve.avoided, run.sieve_nanos / 1_000_000);
    let scans = run.store.biggest_sieve_scans(usize::MAX);
    println!("F\tsieve_scans\t{}", scans.iter().map(|(account, stats)| format!("{}:{}:{}:{}:{}", hex(account), stats.pages, stats.used, stats.discarded, stats.spared)).collect::<Vec<String>>().join(" "));
    let largest = run.store.largest_filters(12);
    println!("F\tsieve_largest\t{}", largest.iter().map(|(account, bytes, spared)| format!("{}:{}:{}", hex(&account[..8]), bytes, spared)).collect::<Vec<String>>().join(" "));
    println!("F\tmiss_mix\taccounts={} absent_accounts={} slots={} zero_slots={} addresses={}", mix[0], mix[1], mix[2], mix[3], ranked.len());
    ranked.sort_by(|left, right| (right.1[2] + right.1[3]).cmp(&(left.1[2] + left.1[3])));
    for (address, counts) in ranked.iter().take(25) {
        println!("F\tmiss_top\t0x{}\tslots={}\tzero_slots={}\taccount={}", hex(address), counts[2], counts[3], counts[0] + counts[1]);
    }
}

pub fn scrub_confirm(run: &mut CoilRun, findings: Vec<follow::ScrubFinding>) -> Option<String> {
    let mut halt = None;
    for finding in findings {
        match follow::verify_storage_roots(&mut run.store, &[finding.account_key]) {
            Ok(Ok(_)) => println!("W\tscrub_transient\taccount=0x{}\tstored=0x{}\tcomputed=0x{}\tslots={}", hex(&finding.account_key), hex(&finding.stored), hex(&finding.computed), finding.slots),
            Ok(Err(mismatch)) => {
                run.roots_dirty = true;
                let found = format!("COIL STORAGE CORRUPT (scrub) account 0x{} stored 0x{} computed 0x{} slots {}", hex(&mismatch.account_key), hex(&mismatch.stored), hex(&mismatch.computed), mismatch.slots);
                println!("E\t{}", found);
                halt = Some(found);
            }
            Err(error) => halt = Some(format!("scrub confirm {:?}", error)),
        }
    }
    halt
}

pub fn relaid_step(run: &mut CoilRun, slots: u64) -> Result<(), String> {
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

pub fn relaid_settle(run: &mut CoilRun) -> Result<(), String> {
    while run.relaid.waiting() > 0 {
        relaid_step(run, u64::MAX)?;
    }
    Ok(())
}

pub const RELAID_IDLE_SLOTS: u64 = 512;
pub const RELAID_BEHIND_SLOTS: u64 = 4096;
pub const RELAID_CEILING: usize = 256;
pub const RELAID_ONE_IN: u64 = 8;

pub fn block_line(run: &mut CoilRun, number: u64, transactions: u64) -> String {
    let ms = |nanos: u64| nanos as f64 / 1e6;
    let ticks = coil::pool::ticks().wrapping_sub(run.tick_origin.0) as f64;
    let nanos = (sys::time::monotonic_nanos() - run.tick_origin.1).max(1) as f64;
    let (device, lag) = run.store.take_read_max_ticks();
    let io_max = device as f64 * nanos / ticks / 1e6;
    let io_lag = lag as f64 * nanos / ticks / 1e6;
    let delays = run_delays();
    let faults = (major_faults("/proc/thread-self/stat"), major_faults("/proc/self/stat"));
    let line = format!("H\t{}\texec\t{:.2}\troot\t{:.2}\tcommit\t{:.2}\tpersist\t{:.2}\tafter\t{:.2}\texec_stall\t{:.2}\troot_stall\t{:.2}\tmisses\t{}\texecs\t{}\taborts\t{}\tzero_misses\t{}\ttxs\t{}\tfetches\t{}\tck\t{}\tcpu\t{:.2}\tlongest\t{:.2}\tparked\t{:.2}\trounds\t{}\tio_max\t{:.2}\tio_lag\t{:.2}\trq_main\t{:.2}\trq_all\t{:.2}\tsl\t{}\twk\t{}\tra\t{}\tra_runs\t{}\tra_posted\t{}\tra_used\t{}\tra_cold\t{}\tra_cold_used\t{}\tra_work\t{}\tpt\t{}\tlwait\t{:.2}\tlstops\t{}\tpre\t{:.2}\tspec\t{:.2}\tkeep\t{:.2}\tseal\t{:.2}\tcwait\t{:.2}\tcstart\t{:.2}\tscr\t{}\tearly\t{}\tflt_main\t{}\tflt_all\t{}\tcrec\t{:.2}\tcapply\t{:.2}\trelaid\t{}\theeds\t{}\troot_reads\t{}\tscouts\t{}\terrands\t{}\tscouted\t{}\tscout_ms\t{:.2}\tagain\t{}\tmended\t{}", number, ms(run.phase[0]), ms(run.phase[1]), ms(run.phase[2]), ms(run.phase[3]), ms(run.phase[6]), ms(run.phase[4]), ms(run.phase[5]), run.block_work[0], run.block_work[1], run.block_work[2], run.block_work[3], transactions, run.block_work[4], run.block_ck, ms(run.block_time[0]), ms(run.block_time[1]), ms(run.block_time[2]), run.block_rounds, io_max, io_lag, ms(delays.0.saturating_sub(run.run_delays.0)), ms(delays.1.saturating_sub(run.run_delays.1)), run.slice_on as u8, run.parallel, run.runahead_on as u8, run.block_ahead.runs, run.block_ahead.posted, run.block_ahead.used, run.block_ahead.cold_posted, run.block_ahead.cold_used, run.block_ahead.work, if run.patience_on && !run.runahead_on { run.patience } else { 0 }, ms(run.block_time[3]), run.block_time[4], ms(run.par_phases[0]), ms(run.par_phases[1]), ms(run.par_phases[2]), ms(run.par_phases[3]), ms(run.commit_split[0]), ms(run.commit_split[1]), scrub_on(run, number.saturating_sub(1)) as u8, run.block_settled, faults.0.saturating_sub(run.faults.0), faults.1.saturating_sub(run.faults.1), ms(run.commit_split[2]), ms(run.commit_split[3]), run.relaid.waiting(), on_turn(run.root_hints, number.saturating_sub(1)) as u8, run.root_reads, on_turn(run.scouts, number.saturating_sub(1)) as u8, run.block_scouts.posted, run.block_scouts.run, ms(run.block_scouts.nanos), run.block_scouts.again, run.block_scouts.mended);
    run.faults = faults;
    run.run_delays = delays;
    line
}

pub fn with_source<'a, R>(run: &'a mut CoilRun, execute: impl FnOnce(&sched::Crew<sched::Parked, sched::OwnedNatives<Natives>>, follow::CoilSource<'a>) -> (R, follow::CoilSource<'a>)) -> Result<R, Stop> {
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
        if let Some(count) = run.miss_mix.entry(*address).or_insert([0u64; 4]).get_mut(*kind as usize) {
            *count += 1;
        }
    }
    run.par_waits += source.waits;
    run.par_wait_nanos += source.wait_nanos;
    run.par_inflight += source.inflight_at_wait;
    run.par_polls += source.polls;
    run.par_inflight_nanos += source.inflight_nanos;
    run.par_polled_nanos += source.polled_nanos;
    Ok(result)
}

pub fn report_parallel(run: &mut CoilRun, stats: sched::Report, first: u64, blocks: u64, began: u64, parked_before: u64, ahead_before: sched::AheadStats) {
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

pub fn begin_execution(run: &mut CoilRun, header: &ExecHeader) {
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

pub const HASHES_KEPT: u64 = 1100;
pub const HASHES_SEEN: u64 = 256;

pub fn remember(run: &mut CoilRun, header: &ExecHeader, hash: B256) {
    run.hashes.insert(header.number, hash);
    run.stamps.insert(header.number, header.timestamp);
    forget_hashes(&mut run.hashes, &mut run.stamps, &mut run.hashes_from, header.number, run.saved_whole);
}

pub const RECENT_HEADERS: u64 = 256;

pub fn keep_block(run: &mut CoilRun, number: u64, header: &[u8], body: Option<Arc<Vec<u8>>>) {
    let kept = [run.saved_whole, run.persist_block, run.store.head().number];
    if let Some(body) = body {
        run.bodies.retain(|at, _| kept.contains(at));
        run.bodies.insert(number, body);
    }
    run.headers.insert(number, header.to_vec());
    if run.headers.len() as u64 > 2 * RECENT_HEADERS {
        run.headers.retain(|at, _| *at + RECENT_HEADERS > number || kept.contains(at));
    }
}

pub fn forget_hashes(hashes: &mut HashMap<u64, B256>, stamps: &mut HashMap<u64, u64>, from: &mut u64, head: u64, saved: u64) {
    let keep = (head + 1).saturating_sub(HASHES_KEPT).min((saved + 1).saturating_sub(HASHES_SEEN));
    while *from < keep {
        hashes.remove(from);
        stamps.remove(from);
        *from += 1;
    }
}

pub fn hashes_missing(hashes: &HashMap<u64, B256>, head: u64) -> Option<(u64, u64)> {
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

pub struct Matched {
    pub info: coil::BlockInfo,
    pub changes: coil::ChangeSet,
    pub corrected: Option<evm::StateDiff>,
    pub prebuilt: bool,
}

pub fn prefetch_commit(run: &mut CoilRun) -> Result<(), Stop> {
    run.store.prefetch_changes(&mut run.changes).map_err(|error| Stop::Node(format!("commit prefetch {:?}", error)))
}

pub fn coil_store(run: &mut CoilRun, header: &ExecHeader, hash: &B256, matched: Matched, earlier: &[stride::Checked]) -> Result<Option<evm::StateDiff>, Stop> {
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
    let sieve_began = now_ns();
    let pages = if !earlier.is_empty() && run.sieve_step > 0 { coil::sieve::SCAN_PAGES } else { run.sieve_step };
    if let Err(error) = coil_sieve_step(run, pages) {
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
