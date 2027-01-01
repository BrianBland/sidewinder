use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;

use coil::Leaves as _;
use evm::B256;
use evm::KECCAK_EMPTY;
use node::ExecHeader;
use u256::U256;

use crate::archive::{self, Archive, Shelves};
pub use crate::recent::{Anchor, Body, Kept, Recent};
use crate::halt::{self, OrStop};
use crate::memory::Sizes;
use crate::metrics;
use crate::options::Shared;
use crate::saver::{Pace, Rhythm, Saver};
use crate::stride;

pub fn start_process(shared: &Shared) {
    sysraw::signal::block(&STOP_SIGNALS).or_stop("signal mask");
    if let Some((ip, port)) = shared.metrics {
        metrics::serve(ip, port).unwrap_or_else(|reason| halt::stop(&reason));
    }
    start_jit(shared.sizes.jit, shared.sizes.jit_mb);
    rake_the_heap();
}

pub fn stop_asked() -> bool {
    if halt::asked() {
        return true;
    }
    let taken = sysraw::signal::take(&STOP_SIGNALS).unwrap_or_else(|error| halt::stop(&format!("signal wait {:?}", error)));
    let Some(signal) = taken else { return false };
    news!("I\tstopping\tsignal={}", signal);
    halt::let_the_next_signal_kill();
    sysraw::signal::unblock(&STOP_SIGNALS).or_stop("signal mask");
    true
}

pub fn place(ip: [u8; 4], port: u16) -> std::net::SocketAddrV4 {
    std::net::SocketAddrV4::new(ip.into(), port)
}

pub fn start_jit(threshold: u16, megabytes: usize) {
    if threshold == 0 {
        return;
    }
    match forge::Forge::new(megabytes << 20, threshold) {
        Some(forge) => {
            assert!(FORGE.set(forge).is_ok());
            let _ = std::thread::Builder::new().name(String::from("jit")).spawn(|| FORGE.wait().work()).unwrap_or_else(|error| halt::stop(&format!("jit thread {}", error)));
        }
        None => eprintln!("I\tjit\tunavailable"),
    }
}

pub fn engine_secret(shared: &Shared) -> [u8; 32] {
    let own = beside(&shared.home, "jwt.hex");
    let path = shared.engine_jwt.as_ref().unwrap_or(&own);
    if *path == own && !std::path::Path::new(path).exists() {
        write_secret(path, hex(&random()).as_bytes()).or_stop(path);
    }
    let data = std::fs::read(path).or_stop(path);
    http::jwt::parse_secret(&data).or_stop("--engine-jwt: the file must hold 32 bytes in hex")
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

pub const STOP_SIGNALS: [u32; 2] = [sysraw::signal::SIGINT, sysraw::signal::SIGTERM];

const ACCOUNTS_IN_A_BUCKET: usize = 16;
const FEWEST_BITS: u8 = 4;

pub const CODE_CACHE: usize = 512 << 20;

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

#[derive(Clone, Copy, Default)]
pub struct BlockTime {
    pub decode: u64,
    pub execute: u64,
    pub root: u64,
    pub commit: u64,
    pub reads: u64,
}

pub struct CoilRun {
    pub store: coil::Store,
    pub roots: rootd::RootState,
    pub recent: Recent,
    pub saver: Saver,
    pub changes: coil::ChangeSet,
    pub behind: bool,

    pub phase: BlockTime,
    pub codes: node::CodeCache,
    pub parallel: usize,
    pub parked: Arc<sched::Parked>,
    pub crew: sched::Crew<Natives>,
    pub beside: Option<Arc<follow::Beside>>,
    pub idle_roots: Option<rootd::RootState>,

    pub relaid: follow::RelaidCheck,
    pub scrubber: Option<follow::Scrubber>,
    pub committed_at: u64,
    pub reads_repeated: u64,
}

pub fn write_atomic(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    write_whole(path, bytes, 0o666)
}

pub fn write_secret(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    write_whole(path, bytes, 0o600)
}

fn write_whole(path: &str, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let staging = format!("{}.tmp", path);
    {
        let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&staging)?;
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
    for name in names.iter().filter(|name| ["base.", "live.", "roots."].iter().any(|kind| name.starts_with(kind)) || *name == "roots" || *name == "hashes.tmp") {
        news!("I\tgenesis\tunfinished\t{}\tremoved", name);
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

pub fn claim_chain(datadir: &str, chain_id: u64) {
    let path = beside(datadir, "chain_id");
    match std::fs::read_to_string(&path) {
        Ok(found) if found.trim() == chain_id.to_string() => {}
        Ok(found) => halt::stop(&format!("{} belongs to chain {}, not {}: name its --network, or give this node a directory of its own", datadir, found.trim(), chain_id)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => write_atomic(&path, format!("{}\n", chain_id).as_bytes()).or_stop("chain_id file"),
        Err(error) => halt::stop(&format!("{} cannot be read: {}", path, error)),
    }
}

pub fn directory_of(prefix: &str) -> &str {
    prefix.rsplit_once('/').map_or("", |(directory, _)| if directory.is_empty() { "/" } else { directory })
}

pub fn beside(home: &str, name: &str) -> String {
    if home.is_empty() { String::from(name) } else { format!("{}/{}", home, name) }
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
    claim_chain(datadir, chain_id);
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
        roots_state.persist(roots.as_bytes()).or_stop("genesis rootd save");
        drop(store);
        write_atomic(&hashes, format!("0 {} {}\n", hex(hash), timestamp).as_bytes()).or_stop("hashes file");
        news!("I\tgenesis\tinitialized\t0x{}\troot=0x{}\taccounts={}", hex(hash), hex(&root), accounts.len());
    } else {
        let saved = std::fs::read_to_string(&hashes).unwrap_or_else(|error| halt::stop(&format!("{} cannot be read: {}", hashes, error)));
        let found = saved.lines().find(|line| line.split_whitespace().next() == Some("0")).and_then(|line| line.split_whitespace().nth(1)).map(unhex32);
        match found {
            Some(existing) if existing == *hash => {}
            Some(existing) => halt::stop(&format!("{} belongs to genesis 0x{}, not 0x{}", datadir, hex(&existing), hex(hash))),
            None => halt::stop(&format!("{} has no genesis line", hashes)),
        }
    }
    Planted { base, overlay, roots, hashes }
}

fn store_config(shared: &Shared) -> coil::Config {
    let (sizes, knobs, mut config) = (&shared.sizes, &shared.knobs, coil::Config::new());
    config.undo_blocks = knobs.undo_blocks.unwrap_or(config.undo_blocks);
    config.pool_pages = sizes.pool_mb << 8;
    (config.hot_account_sets, config.hot_slot_sets) = coil::hot::HotCache::sets_within(sizes.value_mb << 20);
    if knobs.checkpoint_pages > 0 {
        config.checkpoint_dirty_pages = knobs.checkpoint_pages;
    }
    config.backing = sysraw::PageBacking::Transparent;
    config
}

fn roots_config(sizes: &Sizes) -> rootd::Config {
    let mut config = rootd::Config::new();
    config.arena_bytes = sizes.arena_mb << 20;
    config.memo_bytes = sizes.memo_mb << 20;
    config.root_lanes = sizes.root_lanes;
    config.grow_beside = true;
    config.backing = sysraw::PageBacking::Transparent;
    config.save_journal_bytes = rootd::SAVE_JOURNAL_BYTES;
    config
}

pub fn coil_open(files: &Planted, persist: &str, anchor: Anchor, shared: &Shared) -> CoilRun {
    let started = now_ns();
    let mut store = coil::Store::open_overlay(files.base.as_bytes(), files.overlay.as_bytes(), store_config(shared)).unwrap_or_else(|error| match error {
        coil::Error::OldStoreSyncOrImportAgain => halt::stop(&format!("the store at {} is in a format this version does not read: sync again, or import again", files.base)),
        other => halt::stop(&format!("coil overlay cannot be opened: {:?}", other)),
    });
    store.record_relaid(true);
    let opened = now_ns();
    let resumed = !persist.is_empty() && rootd::RootState::persisted_block(persist.as_bytes()).or_stop("rootd persisted state").is_some();
    let roots = load_roots(&mut store, if resumed { persist } else { &files.roots }, roots_config(&shared.sizes));
    let loaded = now_ns();
    let unwound = align_roots(&mut store, &roots);
    let head = store.head();
    news!("I	coil	head	{}	roots_block	{}	resumed	{}	unwound	{}	open_ms	{}	roots_ms	{}",
        head.number, roots.block(), resumed, unwound, (opened - started) / 1_000_000, (loaded - opened) / 1_000_000);
    let recent = Recent::read(&files.hashes, anchor, head.number);
    if head.number < anchor.number || recent.hash(head.number) != Some(head.hash) {
        halt::stop(&format!("the store is at {} 0x{}, which {} does not name; the saved head is {} 0x{}", head.number, hex(&head.hash), files.hashes, anchor.number, hex(&anchor.hash)));
    }
    let saver = Saver::new(persist.to_string(), Rhythm { blocks: shared.knobs.persist_every, nanos: shared.knobs.persist_apart }, head.number, store.lsn());
    let mut run = CoilRun::new(store, roots, recent, saver, shared.sizes.jobs);
    let kept = Kept::saved(persist, &anchor.hash).filter(|_| !persist.is_empty());
    if head.number > anchor.number {
        let header = kept.as_ref().map(|kept| kept.header.as_slice()).or_stop("the header of the block the node was going back to");
        news!("I\tcoil\tback\t{}\tto\t{}\tas before the stop", head.number, anchor.number);
        rewind_to(&mut run, header, None).or_stop("the way back");
    }
    if let Some(kept) = kept {
        let header = node::parse_header(&kept.header).or_stop("persisted header");
        if header.state_root != run.roots.root() {
            halt::stop(&format!("persisted state root at block {} does not match its header", anchor.number));
        }
        run.recent.keep(anchor.number, kept, [anchor.number; 2]);
    }
    metrics::head(anchor.number, Some(anchor.time));
    run
}

fn load_roots(store: &mut coil::Store, path: &str, config: rootd::Config) -> rootd::RootState {
    let mut roots = rootd::RootState::resume(path.as_bytes(), config).or_stop("rootd persisted state");
    roots.merge_pages(MERGE_BREATH);
    store.hold_extents(EXTENTS_ROUND);
    roots
}

fn align_roots(store: &mut coil::Store, roots: &rootd::RootState) -> u64 {
    let head = store.head().number;
    if head < roots.block() {
        halt::stop(&format!("coil head {} is behind rootd {}", head, roots.block()));
    }
    while store.head().number > roots.block() {
        store.unwind().unwrap_or_else(|error| halt::stop(&format!("coil unwind to rootd block {}: {:?}", roots.block(), error)));
    }
    head - roots.block()
}

impl CoilRun {
    fn new(store: coil::Store, roots: rootd::RootState, recent: Recent, saver: Saver, parallel: usize) -> Self {
        let parked = Arc::new(sched::Parked::new());
        CoilRun {
            store,
            roots,
            recent,
            saver,
            changes: coil::ChangeSet::new(),
            behind: false,
            phase: BlockTime::default(),
            codes: node::CodeCache::new(CODE_CACHE),
            parallel,
            parked: parked.clone(),
            crew: sched::Crew::new(parked),
            beside: None,
            idle_roots: None,
            relaid: follow::RelaidCheck::new(),
            scrubber: None,
            committed_at: 0,
            reads_repeated: 0,
        }
    }

    pub fn save(&mut self, pace: Pace) {
        relaid_settle(self);
        self.saver.save(&self.store, &mut self.roots, &self.recent, pace, self.behind);
    }

    pub fn save_step(&mut self) {
        self.saver.step(&mut self.roots, self.behind);
    }

    pub fn keep(&mut self, number: u64, header: &[u8], body: Option<Body>) {
        let wanted = [self.saver.whole(), self.saver.newest()];
        self.recent.keep(number, Kept { header: header.to_vec(), body }, wanted);
    }

    pub fn scrub_from(&mut self, place: B256) {
        self.store.set_scrub_cursor(place, 0);
        self.scrubber = Some(follow::Scrubber::new().expect("the scrub needs a thread"));
    }

    pub fn idle(&mut self) -> bool {
        self.save_step();
        if self.relaid.waiting() > 0 {
            relaid_step(self, RELAID_IDLE_SLOTS);
            return true;
        }
        scrub_step(self)
    }

    pub fn close(mut self) {
        self.save(Pace::AtOnce);
        self.store.checkpoint_settle().or_stop("coil checkpoint settle");
        self.store.checkpoint().or_stop("coil final checkpoint");
        self.store.checkpoint_settle().or_stop("coil checkpoint settle");
        self.store.sync().or_stop("coil sync");
        match self.store.save_values() {
            Ok(values) => news!("I\tvalues\tsaved\t{}", values),
            Err(error) => crate::say::alarm(&format!("W\tvalues\tnot saved, the next start is cold: {:?}", error)),
        }
        let findings = self.scrubber.as_mut().map_or(Vec::new(), follow::Scrubber::drain);
        scrub_confirm(&mut self, findings);
    }
}

const SCRUB_WINDOW_NS: u64 = 120_000_000;

fn scrub_step(run: &mut CoilRun) -> bool {
    let Some(scrubber) = run.scrubber.as_mut() else { return false };
    let stepped = now_ns().saturating_sub(run.committed_at) < SCRUB_WINDOW_NS && !scrubber.busy(4);
    if stepped {
        scrubber.step(&mut run.store, 32, 64).or_stop("scrub step");
    }
    let findings = scrubber.findings();
    scrub_confirm(run, findings);
    stepped
}

pub fn sync_directory(name: &str) -> std::io::Result<()> {
    let parent = std::path::Path::new(name).parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    std::fs::File::open(parent)?.sync_all()
}

pub const GROW_NANOS: u64 = 2_000_000;
pub const GROW_AT_ONCE_SECONDS: u64 = 60;

pub fn coil_grow(run: &mut CoilRun, timestamp: u64) {
    run.behind = unix_seconds() > timestamp.saturating_add(GROW_AT_ONCE_SECONDS);
    if run.roots.growing() > 0 {
        let budget = if run.behind { u64::MAX } else { GROW_NANOS };
        let _ = run.roots.advance(&mut run.store, budget).or_stop("growing a trie");
    }
}

pub fn poll_failed(told_at: &mut u64, error: sys::Errno) {
    if now_ns() - *told_at > 10_000_000_000 {
        *told_at = now_ns();
        news!("E\tnetwork_poll\t{}", halt::explain(&format!("Io({})", error.0)));
    }
}

pub struct Refused(pub String);

pub fn wrong(reason: String) -> Refused {
    metrics::WRONG_BLOCKS.add(1);
    Refused(reason)
}

pub const REWIND_STEP: u64 = 256;

pub fn rewind_to(run: &mut CoilRun, raw: &[u8], mut undone: Option<&mut follow::tail::UndoneChanges>) -> Result<(), String> {
    let header = types::decode_header(raw).map_err(|error| format!("the header of the block to go back to cannot be read: {:?}", error))?;
    let (target, hash) = (header.number, keccak::keccak256(raw));
    let head = run.store.head().number;
    if !run.store.landing(target).is_some_and(|landing| landing.number == target) {
        return Err(format!("the chain leaves ours at {} and we are at {}, but the store cannot go back there: start again from an older snapshot", target + 1, head));
    }
    run.recent.recall(target, hash, Some(header.timestamp));
    run.keep(target, raw, None);
    relaid_settle(run);
    let (mut changes, mut record) = (coil::ChangeSet::new(), Vec::new());
    while run.store.head().number > target {
        let head = run.store.head().number;
        let coil::Landing { records, number: next } = run.store.landing(target.max(head.saturating_sub(REWIND_STEP))).or_stop("coil undo");
        run.store.undo_changes(records, &mut changes).or_stop("coil undo");
        if let Some(undone) = undone.as_mut() {
            undone.add(&changes);
        }
        let found = run.roots.apply(&mut run.store, &mut changes, next).or_stop("rootd undo");
        if next == target && found != header.state_root {
            halt::stop(&format!("rootd went back to {} and gave 0x{}, wanted 0x{}", next, hex(&found), hex(&header.state_root)));
        }
        if run.saver.newest() > next {
            let oldest = run.store.record_back(records - 1, &mut record).or_stop("coil undo").then(|| coil::record::parent(&record).first_chunk().copied());
            run.recent.recall(next, oldest.flatten().or_stop("the undo record of a block"), None);
            run.save(Pace::AtOnce);
        }
        while run.store.head().number > next {
            let _ = run.store.unwind().or_stop("coil unwind");
        }
        run.recent.cut_above(next);
    }
    let head = run.store.head();
    if head.number != target || head.hash != hash {
        halt::stop(&format!("went back to {} 0x{}, wanted {} 0x{}", head.number, hex(&head.hash), target, hex(&hash)));
    }
    metrics::head(target, Some(header.timestamp));
    Ok(())
}

pub fn open_history(run: &mut CoilRun, directory: &str, chain: u64, budget: u64) -> Option<(Arc<Archive>, Shelves)> {
    let shelves = archive::open_history(directory, chain, budget, &run.store, run.recent.hashes());
    run.saver.blocks = shelves.as_ref().map(|(archive, _)| Arc::clone(archive));
    if let Some(archive) = run.saver.blocks.clone() {
        return_to_history(run, &archive).unwrap_or_else(|reason| halt::stop(&reason));
    }
    shelves
}

fn last_in_history(run: &CoilRun, archive: &Archive) -> Option<(u64, Vec<u8>)> {
    let head = run.store.head().number;
    let (newest, _, _) = archive.newest().filter(|(number, hash, _)| run.recent.hash(*number) == Some(*hash))?;
    let number = run.store.landing(newest).filter(|_| head.saturating_sub(newest) <= run.store.undo_ring() as u64)?.number;
    Some((number, archive.header_of(number, &run.recent.hash(number)?)?))
}

fn return_to_history(run: &mut CoilRun, archive: &Archive) -> Result<(), String> {
    let head = run.store.head().number;
    let Some((number, raw)) = last_in_history(run, archive).filter(|(number, _)| *number < head) else { return Ok(()) };
    rewind_to(run, &raw, None)?;
    news!("I\trpc_history\tback to block {}: the node stopped before the {} above it were in the history", number, head - number);
    Ok(())
}

pub fn roots_revert(run: &mut CoilRun, diff: &evm::StateDiff, number: u64, want: &[u8; 32]) {
    let mut changes = coil::ChangeSet::new();
    for address in diff.accounts.iter().map(|account| &account.address).chain(&diff.destroyed) {
        follow::forget_account(&mut changes, &mut run.store, address).or_stop("revert read");
    }
    for account in &diff.accounts {
        for (slot, _) in &account.storage {
            let key = slot.to_be_bytes();
            changes.set_slot(&account.address, &key, run.store.storage(&account.address, &key).or_stop("revert read"));
        }
    }
    for account in diff.accounts.iter().filter(|account| account.storage_wiped) {
        let key = keccak::keccak256(&account.address);
        run.store.scan_storage(&key, &[0; 32], None, &mut |slot, value| {
            changes.set_slot_hashed(&key, slot, value);
            true
        }).or_stop("revert read");
    }
    let root = run.roots.apply(&mut run.store, &mut changes, number).or_stop("rootd revert");
    if root != *want {
        halt::stop(&format!("rootd revert to {} gave 0x{} want 0x{}", number, hex(&root), hex(want)));
    }
}

fn corrupt(found: &follow::StorageMismatch) -> ! {
    halt::stop(&format!("COIL STORAGE CORRUPT account 0x{} stored 0x{} computed 0x{} slots {}", hex(&found.account_key), hex(&found.stored), hex(&found.computed), found.slots))
}

pub fn scrub_confirm(run: &mut CoilRun, findings: Vec<follow::ScrubFinding>) {
    for finding in findings {
        match follow::verify_storage_roots(&mut run.store, &[finding.account_key]).or_stop("scrub confirm") {
            Ok(_) => println!("W\tscrub_transient\taccount=0x{}\tstored=0x{}\tcomputed=0x{}\tslots={}", hex(&finding.account_key), hex(&finding.stored), hex(&finding.computed), finding.slots),
            Err(mismatch) => corrupt(&mismatch),
        }
    }
}

pub fn relaid_step(run: &mut CoilRun, slots: u64) {
    if let Some(mismatch) = run.relaid.step(&mut run.store, slots).or_stop("relaid check") {
        corrupt(&mismatch);
    }
}

fn relaid_settle(run: &mut CoilRun) {
    while run.relaid.waiting() > 0 {
        relaid_step(run, u64::MAX);
    }
}

pub const RELAID_IDLE_SLOTS: u64 = 512;
pub const RELAID_BEHIND_SLOTS: u64 = 4096;
pub const RELAID_CEILING: usize = 256;
pub const RELAID_ONE_IN: u64 = 8;

pub fn finish_reads(source: follow::CoilSource) -> u64 {
    if let Some(error) = source.failure {
        halt::stop(&format!("store read failed {:?}", error));
    }
    source.wait_nanos
}

pub fn with_source<'a, R>(run: &'a mut CoilRun, execute: impl FnOnce(&sched::Crew<Natives>, follow::CoilSource<'a>) -> (R, follow::CoilSource<'a>)) -> R {
    let next = run.store.head().number + 1;
    let mut source = follow::CoilSource::new(&mut run.store, run.recent.hashes());
    if let Some(beside) = &run.beside {
        source = source.with_beside(beside.clone());
    }
    let (result, source) = execute(&run.crew, source);
    run.phase.reads = finish_reads(source);
    let repeated = run.parked.stats().repeats;
    if repeated > run.reads_repeated {
        news!("E\tread_repeated\tblock {}: {} reads had no answer after a second and were asked for again", next, repeated - run.reads_repeated);
        run.reads_repeated = repeated;
    }
    result
}

pub fn begin_execution(run: &mut CoilRun) {
    run.phase = BlockTime::default();
    run.parked.wake();
    run.parked.clear();
}

pub fn root_beside<T, R: Send>(run: &mut CoilRun, work: impl FnOnce(&follow::Beside, &mut rootd::RootState, &dyn Fn()) -> R + Send, during: impl FnOnce(&mut CoilRun) -> T) -> (T, B256, R) {
    let idle = run.idle_roots.take().unwrap_or_else(|| rootd::RootState::empty(rootd::Config { arena_bytes: 1 << 20, memo_bytes: 0, root_lanes: 0, ..rootd::Config::new() }).or_stop("idle roots"));
    let mut roots = std::mem::replace(&mut run.roots, idle);
    roots.ready();
    let prior = roots.root();
    let parked = Arc::clone(&run.parked);
    let helper = Arc::new(follow::Beside::new());
    run.beside = Some(Arc::clone(&helper));
    let (out, worked) = std::thread::scope(|scope| {
        let (lent, theirs) = (&mut roots, &*helper);
        let job = scope.spawn(move || work(theirs, lent, &|| parked.nudge()));
        let _ = helper.lend(&mut run.store);
        let out = during(run);
        run.beside = None;
        helper.attend(&mut run.store).or_stop("state root beside execution");
        (out, job.join().or_stop("state root beside execution"))
    });
    run.idle_roots = Some(std::mem::replace(&mut run.roots, roots));
    (out, prior, worked)
}

pub struct Matched {
    pub info: coil::BlockInfo,
    pub changes: coil::ChangeSet,
    pub prebuilt: bool,
}

pub fn coil_store(run: &mut CoilRun, header: &ExecHeader, hash: &B256, matched: Matched, earlier: &[stride::Checked]) {
    let began = now_ns();
    run.changes = matched.changes;
    if earlier.is_empty() {
        run.store.commit(&matched.info, &mut run.changes).or_stop("commit");
    } else {
        run.store.commit_stride(&matched.info, &mut run.changes).or_stop("commit");
    }
    run.committed_at = now_ns();
    let (keys, _) = run.store.take_relaid();
    run.relaid.add(keys.as_slice(), if earlier.is_empty() { 1 } else { RELAID_ONE_IN });
    if run.relaid.waiting() > RELAID_CEILING {
        relaid_step(run, RELAID_BEHIND_SLOTS);
    }
    run.phase.commit = now_ns() - began;
    let saved = run.saver.whole();
    for block in earlier {
        run.recent.add(Anchor { number: block.header.number, hash: block.hash, time: block.header.timestamp }, saved);
        metrics::committed(&block.header, [block.elapsed, 0, 0], false, &run.store.stats());
    }
    metrics::committed(header, [run.phase.execute, run.phase.root, run.phase.commit], matched.prebuilt, &run.store.stats());
    run.recent.add(Anchor { number: header.number, hash: *hash, time: header.timestamp }, saved);
    coil_grow(run, header.timestamp);
    run.save_step();
    if run.saver.is_due(&run.store, header.number) {
        run.save(Pace::Calm);
    }
    run.parked.clear();
    run.roots.rest();
}
