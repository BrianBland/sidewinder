use coil::codec::{encode_account, Locator, ACCOUNT_MAX, LOCATOR_EXTENT, LOCATOR_SMALL};
use coil::segment::Segment;
use coil::store::{SMALL_MAX_BYTES, SMALL_MAX_SLOTS};
use coil::{AccountValue, BlockInfo, Config, Store, EMPTY_CODE_HASH, EMPTY_STORAGE_ROOT};
use import::{finalize, open_pages, Arena, CodeSink, Importer, Plan, Totals};
use mdbx::cursor::open_table;
use mdbx::format::lexical_less;
use mdbx::reth::{decode_account, decode_bytecode, decode_stage_checkpoint, decode_storage_entry, BYTECODES, HASHED_ACCOUNTS, HASHED_STORAGES, STAGE_CHECKPOINTS};
use mdbx::{Cursor, Env, Snapshot, Tree};
use stateroot::{combine_root, encode_account_leaf, shard_start, Counts, StorageHasher, SHARD_COUNT, SHARD_DEPTH};
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, sync_channel, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sysraw::PageBacking;
use trie::{HashBuilder, NodeRef};
use u256::U256;

const ZERO: [u8; 32] = [0u8; 32];
const PROGRESS_BATCH: u64 = 1024;

struct Job {
    address: [u8; 32],
    extent: Segment,
    refs: Mutex<Vec<NodeRef>>,
    remaining: AtomicUsize,
    slots: AtomicU64,
    zero_slots: AtomicU64,
    bytes: AtomicU64,
    failed: AtomicBool,
}

struct Subtask {
    job: Arc<Job>,
    shard: u8,
}

struct Queue {
    shards: VecDeque<usize>,
    subtasks: VecDeque<Subtask>,
    running_shards: usize,
}

struct Board {
    queue: Mutex<Queue>,
    results: Mutex<Vec<Option<(NodeRef, Counts)>>>,
    accounts_done: AtomicU64,
    slots_done: AtomicU64,
    shards_done: AtomicUsize,
    large_done: AtomicU64,
    failed: AtomicBool,
    finished: AtomicBool,
    log: Mutex<std::fs::File>,
    started: Instant,
    large_threshold: u64,
    shards: usize,
}

struct Source<'a> {
    env: &'a Env<'static>,
    snapshot: Snapshot,
    accounts: Tree,
    storages: Tree,
}

struct Sink<'a> {
    plan: Plan,
    arena: &'a Arena,
    fd: i32,
    window_pages: usize,
    chunk_pages: u64,
    done: Mutex<Vec<(Totals, Vec<(u64, u64)>)>>,
}

struct Checks {
    root_mismatches: AtomicU64,
    stray_storage: AtomicU64,
}

unsafe extern "C" {
    fn fallocate(fd: i32, mode: i32, offset: i64, len: i64) -> i32;
}

fn reserve(board: &Board, fd: i32, from_page: u64, to_page: u64) -> bool {
    if to_page <= from_page {
        return true;
    }
    let status = unsafe { fallocate(fd, 0, (from_page * 4096) as i64, ((to_page - from_page) * 4096) as i64) };
    if status != 0 {
        board.say(&format!("WARNING fallocate pages {}..{} failed: {}", from_page, to_page, std::io::Error::last_os_error()));
    }
    status == 0
}

fn reserve_ahead(board: &Board, fd: i32, arena: &Arena, mut frontier: u64, lead_pages: u64, done: &AtomicBool) {
    while !done.load(Ordering::SeqCst) {
        let wanted = arena.end() + lead_pages;
        if wanted >= frontier + lead_pages / 4 {
            if !reserve(board, fd, frontier, wanted) {
                return;
            }
            frontier = wanted;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    board.say(&format!("reserved pages up to {} (arena end {})", frontier, arena.end()));
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn unhex32(text: &str) -> [u8; 32] {
    let text = text.strip_prefix("0x").unwrap_or(text);
    assert!(text.len() == 64, "expected 32-byte hex");
    let mut out = [0u8; 32];
    let mut index = 0;
    while index < 32 {
        out[index] = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("hex");
        index += 1;
    }
    out
}

fn text<E: std::fmt::Debug>(what: &str) -> impl Fn(E) -> String + '_ {
    move |error| format!("{}: {:?}", what, error)
}

impl Board {
    fn new(log: std::fs::File, pending: Vec<usize>, large_threshold: u64, shards: usize) -> Board {
        Board {
            queue: Mutex::new(Queue { shards: pending.into_iter().collect(), subtasks: VecDeque::new(), running_shards: 0 }),
            results: Mutex::new(vec![None; SHARD_COUNT]),
            accounts_done: AtomicU64::new(0),
            slots_done: AtomicU64::new(0),
            shards_done: AtomicUsize::new(0),
            large_done: AtomicU64::new(0),
            failed: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            log: Mutex::new(log),
            started: Instant::now(),
            large_threshold,
            shards,
        }
    }

    fn say(&self, line: &str) {
        let stamped = format!("[{:9.1}s] {}\n", self.started.elapsed().as_secs_f64(), line);
        print!("{}", stamped);
        let mut log = self.log.lock().unwrap();
        let _ = log.write_all(stamped.as_bytes());
        let _ = log.flush();
    }

    fn pop_subtask(&self) -> Option<Subtask> {
        self.queue.lock().unwrap().subtasks.pop_front()
    }

    fn spread(&self, address: [u8; 32], extent: Segment) -> Arc<Job> {
        let job = Arc::new(Job {
            address,
            extent,
            refs: Mutex::new(vec![NodeRef::empty(); SHARD_COUNT]),
            remaining: AtomicUsize::new(SHARD_COUNT),
            slots: AtomicU64::new(0),
            zero_slots: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            failed: AtomicBool::new(false),
        });
        let mut queue = self.queue.lock().unwrap();
        let mut shard = 0;
        while shard < SHARD_COUNT {
            queue.subtasks.push_back(Subtask { job: job.clone(), shard: shard as u8 });
            shard += 1;
        }
        job
    }

    fn settle(&self, task: &Subtask, outcome: Result<(NodeRef, u64, u64), String>) {
        match outcome {
            Ok((reference, slots, zero_slots)) => {
                task.job.refs.lock().unwrap()[task.shard as usize] = reference;
                task.job.slots.fetch_add(slots, Ordering::Relaxed);
                task.job.zero_slots.fetch_add(zero_slots, Ordering::Relaxed);
                self.slots_done.fetch_add(slots, Ordering::Relaxed);
            }
            Err(error) => {
                self.say(&format!("ERROR storage part {} {:02x}: {}", hex(&task.job.address), task.shard, error));
                task.job.failed.store(true, Ordering::SeqCst);
            }
        }
        task.job.remaining.fetch_sub(1, Ordering::SeqCst);
    }

    fn gather(&self, job: &Job, began: Instant) -> Result<([u8; 32], u64, u64), String> {
        if job.failed.load(Ordering::SeqCst) {
            return Err(String::from("storage part failed"));
        }
        let slots = job.slots.load(Ordering::SeqCst);
        let zero_slots = job.zero_slots.load(Ordering::SeqCst);
        let refs = job.refs.lock().unwrap();
        let root = combine_root(refs.as_slice()).map_err(text("combine storage"))?;
        self.large_done.fetch_add(1, Ordering::Relaxed);
        self.say(&format!("large storage {} slots {} root {} in {:.1}s", hex(&job.address), slots, hex(&root), began.elapsed().as_secs_f64()));
        Ok((root, slots, zero_slots))
    }

    fn finish_shard(&self, shard: usize, reference: NodeRef, counts: Counts) {
        self.results.lock().unwrap()[shard] = Some((reference, counts));
        self.shards_done.fetch_add(1, Ordering::SeqCst);
    }

    fn monitor(&self, label: &str, total: u64) {
        let mut last = Instant::now();
        let mut last_done = 0u64;
        let mut ticks = 0u64;
        while !self.finished.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(250));
            ticks += 1;
            if ticks % 120 != 0 {
                continue;
            }
            let accounts = self.accounts_done.load(Ordering::Relaxed);
            let slots = self.slots_done.load(Ordering::Relaxed);
            let done = accounts + slots;
            let elapsed = self.started.elapsed().as_secs_f64();
            let rate = (done - last_done) as f64 / last.elapsed().as_secs_f64();
            let eta = if rate > 0.0 && total > done { (total - done) as f64 / rate } else { 0.0 };
            self.say(&format!(
                "{} progress shards {}/{} accounts {} slots {} large {} now {:.0}/s avg {:.0}/s eta {:.0}s",
                label,
                self.shards_done.load(Ordering::SeqCst),
                SHARD_COUNT,
                accounts,
                slots,
                self.large_done.load(Ordering::Relaxed),
                rate,
                done as f64 / elapsed,
                eta
            ));
            last = Instant::now();
            last_done = done;
        }
    }

    fn totals(&self, shards: usize) -> Option<(Counts, Vec<NodeRef>)> {
        let mut total = Counts::new();
        let mut refs = Vec::new();
        let results = self.results.lock().unwrap();
        for (shard, entry) in results.iter().enumerate() {
            if shard >= shards {
                refs.push(NodeRef::empty());
                continue;
            }
            match entry {
                Some((reference, counts)) => {
                    refs.push(*reference);
                    total.accounts += counts.accounts;
                    total.slots += counts.slots;
                    total.storage_tries += counts.storage_tries;
                    total.orphan_storage_keys += counts.orphan_storage_keys;
                    total.zero_slots += counts.zero_slots;
                    total.extended_accounts += counts.extended_accounts;
                }
                None => return None,
            }
        }
        Some((total, refs))
    }
}

fn same(left: &NodeRef, right: &NodeRef) -> bool {
    match (left.as_hash(), right.as_hash()) {
        (Some(left), Some(right)) => left == right,
        (None, None) => left.inline_node() == right.inline_node(),
        _ => false,
    }
}

fn pick(board: &Board) -> (Option<Subtask>, Option<usize>, bool) {
    let mut queue = board.queue.lock().unwrap();
    match queue.subtasks.pop_front() {
        Some(task) => (Some(task), None, false),
        None => match queue.shards.pop_front() {
            Some(shard) => {
                queue.running_shards += 1;
                (None, Some(shard), false)
            }
            None => (None, None, queue.running_shards == 0),
        },
    }
}

fn import_part(source: &Source, task: &Subtask, importer: &mut Importer, parts: &mut Cursor, hasher: &mut StorageHasher) -> Result<(NodeRef, u64, u64), String> {
    let extent = task.job.extent;
    let first = coil::segment::bucket_of(extent.size, &shard_start(task.shard));
    let end = if task.shard == 255 { extent.buckets() } else { coil::segment::bucket_of(extent.size, &shard_start(task.shard + 1)) };
    importer.begin_part(&extent, first, end).map_err(text("begin part"))?;
    hasher.begin();
    let start = shard_start(task.shard);
    let mut more = parts.seek_dup(&task.job.address, &start).map_err(text("seek dup"))?;
    while more {
        let entry = {
            let (_, duplicate) = parts.entry().map_err(text("part entry"))?;
            decode_storage_entry(duplicate).ok_or(String::from("storage value"))?
        };
        if entry.slot[0] != task.shard {
            break;
        }
        hasher.add(&entry.slot, &entry.value).map_err(text("hash slot"))?;
        importer.slot(&entry.slot, &entry.value).map_err(text("write slot"))?;
        more = parts.next_dup().map_err(text("next dup"))?;
    }
    let (written, bytes) = importer.finish_part().map_err(text("finish part"))?;
    if written != hasher.slots {
        return Err(format!("part wrote {} hashed {}", written, hasher.slots));
    }
    task.job.bytes.fetch_add(bytes, Ordering::SeqCst);
    let _ = source;
    Ok((hasher.subtrie().map_err(text("subtrie"))?, hasher.slots, hasher.zero_slots))
}

fn import_large(
    board: &Board,
    source: &Source,
    address: [u8; 32],
    duplicates: u64,
    importer: &mut Importer,
    parts: &mut Cursor,
    hasher: &mut StorageHasher,
) -> Result<([u8; 32], u64, u64, Locator), String> {
    let began = Instant::now();
    let extent = importer.allocate_extent(duplicates * import::SLOT_MEAN_BYTES);
    if coil::segment::depth(extent.size) < 8 {
        return Err(String::from("large extent below 256 buckets"));
    }
    let job = board.spread(address, extent);
    while job.remaining.load(Ordering::SeqCst) != 0 {
        match board.pop_subtask() {
            Some(task) => {
                let outcome = import_part(source, &task, importer, parts, hasher);
                board.settle(&task, outcome);
            }
            None => std::thread::sleep(Duration::from_micros(500)),
        }
    }
    let (root, slots, zero_slots) = board.gather(&job, began)?;
    if slots + zero_slots != duplicates || slots == 0 {
        return Err(format!("large storage {} slots {} zero {} dup_count {}", hex(&address), slots, zero_slots, duplicates));
    }
    Ok((root, slots, zero_slots, Locator::extent(&extent, job.bytes.load(Ordering::SeqCst))))
}

fn import_shard(
    board: &Board,
    source: &Source,
    shard: usize,
    importer: &mut Importer,
    accounts: &mut Cursor,
    storages: &mut Cursor,
    parts: &mut Cursor,
    hasher: &mut StorageHasher,
    builder: &mut HashBuilder,
) -> Result<(), String> {
    importer.begin_shard(shard as u64).map_err(text("begin shard"))?;
    builder.reset();
    let start = shard_start(shard as u8);
    let mut more_accounts = accounts.seek(&start).map_err(text("seek accounts"))?;
    let mut more_storages = storages.seek(&start).map_err(text("seek storages"))?;
    let mut counts = Counts::new();
    let mut leaf: Vec<u8> = Vec::new();
    let mut unreported = 0u64;
    while more_accounts {
        let mut address = [0u8; 32];
        let nonce;
        let balance;
        let code_hash;
        {
            let (key, value) = accounts.entry().map_err(text("account entry"))?;
            if key.len() != 32 {
                return Err(String::from("account key size"));
            }
            if key[0] != shard as u8 {
                break;
            }
            address.copy_from_slice(key);
            let decoded = decode_account(value).ok_or(String::from("account value"))?;
            if decoded.extension.len() != 0 {
                counts.extended_accounts += 1;
            }
            nonce = decoded.nonce;
            balance = decoded.balance;
            code_hash = match decoded.code_hash {
                Some(code_hash) => code_hash,
                None => EMPTY_CODE_HASH,
            };
        }
        while more_storages {
            let before = lexical_less(storages.key().map_err(text("storage key"))?, &address);
            if !before {
                break;
            }
            counts.orphan_storage_keys += 1;
            more_storages = storages.next_key().map_err(text("next storage"))?;
        }
        let mut matched = false;
        if more_storages {
            matched = !lexical_less(&address, storages.key().map_err(text("storage key"))?);
        }
        let mut value = AccountValue { nonce, balance: U256::from_be_bytes(&balance), code_hash, storage_root: EMPTY_STORAGE_ROOT };
        if matched {
            let duplicates = storages.dup_count().map_err(text("dup count"))?;
            counts.storage_tries += 1;
            if duplicates >= board.large_threshold {
                more_storages = storages.next_key().map_err(text("next storage"))?;
                let (root, slots, zero_slots, locator) = import_large(board, source, address, duplicates, importer, parts, hasher)?;
                value.storage_root = root;
                counts.slots += slots;
                counts.zero_slots += zero_slots;
                importer.account_located(&address, &value, &locator).map_err(text("write large account"))?;
            } else {
                importer.begin_storage(duplicates).map_err(text("begin storage"))?;
                hasher.begin();
                loop {
                    let entry = {
                        let (_, duplicate) = storages.entry().map_err(text("storage entry"))?;
                        decode_storage_entry(duplicate).ok_or(String::from("storage value"))?
                    };
                    hasher.add(&entry.slot, &entry.value).map_err(text("hash slot"))?;
                    importer.slot(&entry.slot, &entry.value).map_err(text("write slot"))?;
                    if !storages.next_dup().map_err(text("next dup"))? {
                        break;
                    }
                }
                counts.slots += hasher.slots;
                counts.zero_slots += hasher.zero_slots;
                board.slots_done.fetch_add(hasher.slots, Ordering::Relaxed);
                value.storage_root = hasher.root();
                more_storages = storages.next_key().map_err(text("next storage"))?;
                importer.account(&address, &value).map_err(text("write account"))?;
            }
        } else {
            importer.account(&address, &value).map_err(text("write account"))?;
        }
        leaf.clear();
        encode_account_leaf(&mut leaf, nonce, &balance, &value.storage_root, &code_hash);
        builder.add_leaf(&address, leaf.as_slice()).map_err(text("account leaf"))?;
        counts.accounts += 1;
        unreported += 1;
        if unreported == PROGRESS_BATCH {
            board.accounts_done.fetch_add(unreported, Ordering::Relaxed);
            unreported = 0;
        }
        more_accounts = accounts.next_key().map_err(text("next account"))?;
    }
    board.accounts_done.fetch_add(unreported, Ordering::Relaxed);
    while more_storages {
        let inside = storages.key().map_err(text("storage key"))?[0] == shard as u8;
        if !inside {
            break;
        }
        counts.orphan_storage_keys += 1;
        more_storages = storages.next_key().map_err(text("next storage"))?;
    }
    importer.finish_shard().map_err(text("finish shard"))?;
    let reference = builder.finish_subtrie(SHARD_DEPTH).map_err(text("shard subtrie"))?;
    board.finish_shard(shard, reference, counts);
    Ok(())
}

fn import_worker(board: &Board, source: &Source, sink: &Sink) {
    let mut importer = Importer::new(&sink.plan, sink.arena, sink.fd, 1, sink.window_pages, sink.chunk_pages).expect("importer");
    let mut accounts = Cursor::new(source.env, &source.snapshot, &source.accounts);
    let mut storages = Cursor::new(source.env, &source.snapshot, &source.storages);
    let mut parts = Cursor::new(source.env, &source.snapshot, &source.storages);
    let mut hasher = StorageHasher::new();
    let mut builder = HashBuilder::new();
    loop {
        if board.failed.load(Ordering::SeqCst) {
            break;
        }
        let (subtask, shard, idle) = pick(board);
        if let Some(task) = subtask {
            let outcome = import_part(source, &task, &mut importer, &mut parts, &mut hasher);
            board.settle(&task, outcome);
            continue;
        }
        if let Some(shard) = shard {
            if let Err(error) = import_shard(board, source, shard, &mut importer, &mut accounts, &mut storages, &mut parts, &mut hasher, &mut builder) {
                board.say(&format!("ERROR shard {:02x}: {}", shard, error));
                board.failed.store(true, Ordering::SeqCst);
            }
            board.queue.lock().unwrap().running_shards -= 1;
            continue;
        }
        if idle {
            break;
        }
        std::thread::sleep(Duration::from_micros(500));
    }
    match importer.close() {
        Ok(spare) => sink.done.lock().unwrap().push((importer.totals, spare)),
        Err(error) => {
            board.say(&format!("ERROR importer close: {:?}", error));
            board.failed.store(true, Ordering::SeqCst);
        }
    }
}

fn read_codes(board: &Board, source: &Source, first: usize, end: usize, limit: u64, seen: &AtomicU64, mismatched: &AtomicU64, out: &SyncSender<Vec<([u8; 32], Vec<u8>)>>) -> Result<(), String> {
    let mut cursor = Cursor::open(source.env, &source.snapshot, BYTECODES).map_err(text("Bytecodes"))?;
    let mut start = [0u8; 32];
    start[0] = first as u8;
    let mut more = cursor.seek(&start).map_err(text("Bytecodes seek"))?;
    let mut batch: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    let mut batch_bytes = 0usize;
    while more {
        {
            let (key, value) = cursor.entry().map_err(text("Bytecodes entry"))?;
            if key.len() != 32 {
                return Err(String::from("code key size"));
            }
            if key[0] as usize >= end {
                break;
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(key);
            let decoded = decode_bytecode(value).ok_or(format!("bytecode {}", hex(key)))?;
            if keccak::keccak256(decoded.code) != hash {
                if mismatched.fetch_add(1, Ordering::Relaxed) < 8 {
                    board.say(&format!("ERROR code hash mismatch {} kind {} len {}", hex(key), decoded.kind, decoded.code.len()));
                }
            }
            batch_bytes += decoded.code.len();
            batch.push((hash, decoded.code.to_vec()));
        }
        if batch_bytes >= 1 << 20 {
            out.send(std::mem::take(&mut batch)).map_err(text("code channel"))?;
            batch_bytes = 0;
        }
        if board.failed.load(Ordering::SeqCst) {
            return Err(String::from("aborted"));
        }
        if seen.fetch_add(1, Ordering::Relaxed) >= limit {
            break;
        }
        more = cursor.next_key().map_err(text("Bytecodes next"))?;
    }
    if batch.len() > 0 {
        out.send(batch).map_err(text("code channel"))?;
    }
    Ok(())
}

fn import_codes(board: &Board, source: &Source, prefix: &[u8], readers: usize, limit: u64) -> Result<(u64, u64, u64), String> {
    let mut sink = CodeSink::create(prefix).map_err(text("code file"))?;
    let seen = AtomicU64::new(0);
    let mismatched = AtomicU64::new(0);
    let mut bytes = 0u64;
    let mut failure: Option<String> = None;
    let (sender, receiver) = sync_channel::<Vec<([u8; 32], Vec<u8>)>>(64);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut reader = 0;
        while reader < readers {
            let first = reader * 256 / readers;
            let end = (reader + 1) * 256 / readers;
            let out = sender.clone();
            let seen = &seen;
            let mismatched = &mismatched;
            handles.push(scope.spawn(move || read_codes(board, source, first, end, limit, seen, mismatched, &out)));
            reader += 1;
        }
        drop(sender);
        for batch in receiver.iter() {
            for (hash, code) in batch.iter() {
                if failure.is_none() {
                    match sink.put(hash, code.as_slice()) {
                        Ok(_) => bytes += code.len() as u64,
                        Err(error) => failure = Some(format!("code put: {:?}", error)),
                    }
                }
            }
        }
        for handle in handles {
            if let Err(error) = handle.join().expect("code reader") {
                failure = Some(error);
            }
        }
    });
    if let Some(error) = failure {
        return Err(error);
    }
    let count = sink.count() as u64;
    let len = sink.finish().map_err(text("code sync"))?;
    let bad = mismatched.load(Ordering::Relaxed);
    board.say(&format!("codes imported {} bytes {} file {} hash mismatches {} in {:.1}s", count, bytes, len, bad, board.started.elapsed().as_secs_f64()));
    Ok((count, len, bad))
}

fn view_files() -> [&'static str; 6] {
    [".pages", ".meta", ".code", ".dwb", ".journal", ".wal.0000000000000001"]
}

fn remove_view(view: &str) {
    for suffix in view_files() {
        let _ = std::fs::remove_file(format!("{}{}", view, suffix));
    }
}

fn require_meta(out: &str) -> Vec<u8> {
    let bytes = std::fs::read(format!("{}.meta", out)).expect("store meta must exist before Store::open, which formats a store without one");
    assert!(bytes.len() > 24 + 160, "store meta is too short");
    bytes
}

fn make_view(out: &str) -> String {
    let view = format!("{}-view", out);
    remove_view(&view);
    let mut bytes = require_meta(out);
    let mut index = 0;
    while index < 8 {
        bytes[24 + 144 + index] = 0;
        index += 1;
    }
    let sum = coil::codec::checksum(&bytes[24..]);
    bytes[16..24].copy_from_slice(&sum.to_le_bytes());
    std::fs::write(format!("{}.meta", view), &bytes).expect("view meta");
    std::fs::write(format!("{}.code", view), b"").expect("view code");
    assert!(require_meta(&view) == bytes, "view meta readback");
    std::os::unix::fs::symlink(format!("{}.pages", out), format!("{}.pages", view)).expect("view pages link");
    view
}

fn checkpoints(env: &Env, snapshot: &Snapshot) -> Vec<(String, u64)> {
    let mut found = Vec::new();
    let mut cursor = Cursor::open(env, snapshot, STAGE_CHECKPOINTS).expect("StageCheckpoints table");
    let mut more = cursor.first().expect("StageCheckpoints first");
    while more {
        {
            let (name, value) = cursor.entry().expect("StageCheckpoints entry");
            let checkpoint = decode_stage_checkpoint(value).expect("stage checkpoint");
            found.push((String::from_utf8_lossy(name).into_owned(), checkpoint.block_number));
        }
        more = cursor.next_key().expect("StageCheckpoints next");
    }
    found
}

fn checkpoint_of(all: &[(String, u64)], name: &str) -> Option<u64> {
    for (stage, block) in all {
        if stage == name {
            return Some(*block);
        }
    }
    None
}

struct Identity {
    accounts: Tree,
    storages: Tree,
    codes: Tree,
    stages: Vec<(String, u64)>,
    txnid: u64,
}

fn identity(env: &Env, snapshot: &Snapshot) -> Identity {
    Identity {
        accounts: open_table(env, snapshot, HASHED_ACCOUNTS).expect("HashedAccounts"),
        storages: open_table(env, snapshot, HASHED_STORAGES).expect("HashedStorages"),
        codes: open_table(env, snapshot, BYTECODES).expect("Bytecodes"),
        stages: checkpoints(env, snapshot),
        txnid: snapshot.meta.txnid,
    }
}

fn describe(identity: &Identity) -> String {
    let stages: Vec<String> = identity.stages.iter().map(|(name, at)| format!("{}={}", name, at)).collect();
    format!(
        "txnid {} HashedAccounts root {} mod_txnid {} items {} HashedStorages root {} mod_txnid {} items {} Bytecodes root {} mod_txnid {} items {} | {}",
        identity.txnid,
        identity.accounts.root,
        identity.accounts.mod_txnid,
        identity.accounts.items,
        identity.storages.root,
        identity.storages.mod_txnid,
        identity.storages.items,
        identity.codes.root,
        identity.codes.mod_txnid,
        identity.codes.items,
        stages.join(" ")
    )
}

fn stable(before: &Identity, after: &Identity, block: u64) -> (bool, bool, bool) {
    let tables = before.accounts == after.accounts && before.storages == after.storages;
    let codes = before.codes == after.codes;
    let mut hashing = true;
    for stage in ["AccountHashing", "StorageHashing"] {
        let was = checkpoint_of(&before.stages, stage);
        let now = checkpoint_of(&after.stages, stage);
        if was != now || was != Some(block) {
            hashing = false;
        }
    }
    (tables, codes, hashing)
}

fn sample_plan(board: &Board, source: &Source, sample_bits: u32) -> Result<Plan, String> {
    let mut accounts = Cursor::new(source.env, &source.snapshot, &source.accounts);
    let mut storages = Cursor::new(source.env, &source.snapshot, &source.storages);
    let limit = 1u64 << (64 - sample_bits);
    let mut more = accounts.first().map_err(text("sample first"))?;
    let mut account_bytes = 0u64;
    let mut small_bytes = 0u64;
    let mut seen = 0u64;
    let mut small = 0u64;
    let mut extents = 0u64;
    let mut encoded = [0u8; ACCOUNT_MAX];
    while more {
        let mut address = [0u8; 32];
        let mut value = AccountValue::empty();
        {
            let (key, bytes) = accounts.entry().map_err(text("sample entry"))?;
            let head = u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]]);
            if head >= limit {
                break;
            }
            address.copy_from_slice(key);
            let decoded = decode_account(bytes).ok_or(String::from("account value"))?;
            value.nonce = decoded.nonce;
            value.balance = U256::from_be_bytes(&decoded.balance);
            if let Some(code_hash) = decoded.code_hash {
                value.code_hash = code_hash;
            }
        }
        let mut locator = Locator::none();
        if storages.seek_exact(&address).map_err(text("sample storage"))? {
            value.storage_root = ZERO;
            let duplicates = storages.dup_count().map_err(text("dup count"))?;
            let mut blob = 0usize;
            let mut slots = 0usize;
            if duplicates as usize <= SMALL_MAX_SLOTS {
                loop {
                    let entry = {
                        let (_, duplicate) = storages.entry().map_err(text("sample slot"))?;
                        decode_storage_entry(duplicate).ok_or(String::from("storage value"))?
                    };
                    let mut len = 32usize;
                    while len > 0 && entry.value[32 - len] == 0 {
                        len -= 1;
                    }
                    if len > 0 {
                        blob += 33 + len;
                        slots += 1;
                    }
                    if !storages.next_dup().map_err(text("sample next"))? {
                        break;
                    }
                }
            }
            if duplicates as usize > SMALL_MAX_SLOTS || blob > SMALL_MAX_BYTES {
                locator.kind = LOCATOR_EXTENT;
                extents += 1;
            } else if slots > 0 {
                locator.kind = LOCATOR_SMALL;
                small_bytes += (32 - 3 + 4 + blob) as u64;
                small += 1;
            }
        }
        account_bytes += (32 - 3 + 4 + encode_account(&value, &locator, &mut encoded)) as u64;
        seen += 1;
        more = accounts.next_key().map_err(text("sample next account"))?;
    }
    let scale = 1u64 << sample_bits;
    let plan = Plan::sized(account_bytes * scale, small_bytes * scale, 8);
    board.say(&format!(
        "sample 1/{}: accounts {} small tries {} extents {} -> estimated account bytes {} small bytes {} plan account pages {} small pages {}",
        scale,
        seen,
        small,
        extents,
        account_bytes * scale,
        small_bytes * scale,
        plan.accounts().buckets(),
        plan.small().buckets()
    ));
    Ok(plan)
}

fn reader_config(pool_pages: usize) -> Config {
    let mut config = Config::new();
    config.pool_pages = pool_pages;
    config.ring_entries = 64;
    config.backing = PageBacking::Transparent;
    config.direct_io = true;
    config.hot_account_sets = 16;
    config.hot_slot_sets = 16;
    config.undo_blocks = 1;
    config.checkpoint_dirty_pages = 0;
    config.checkpoint_blocks = 0;
    config
}

fn verify_part(store: &mut Store, task: &Subtask, hasher: &mut StorageHasher) -> Result<(NodeRef, u64, u64), String> {
    hasher.begin();
    let start = shard_start(task.shard);
    let end = if task.shard == 255 { None } else { Some(shard_start(task.shard + 1)) };
    let mut failure: Option<stateroot::Error> = None;
    store
        .scan_storage(&task.job.address, &start, end.as_ref(), |slot, value| match hasher.add(slot, &value.to_be_bytes()) {
            Ok(()) => true,
            Err(error) => {
                failure = Some(error);
                false
            }
        })
        .map_err(text("scan storage part"))?;
    if let Some(error) = failure {
        return Err(format!("hash slot: {:?}", error));
    }
    Ok((hasher.subtrie().map_err(text("subtrie"))?, hasher.slots, 0))
}

fn verify_large(board: &Board, address: [u8; 32], store: &mut Store, hasher: &mut StorageHasher) -> Result<([u8; 32], u64), String> {
    let began = Instant::now();
    let job = board.spread(address, Segment::new(0, 0, 0));
    while job.remaining.load(Ordering::SeqCst) != 0 {
        match board.pop_subtask() {
            Some(task) => {
                let outcome = verify_part(store, &task, hasher);
                board.settle(&task, outcome);
            }
            None => std::thread::sleep(Duration::from_micros(500)),
        }
    }
    let (root, slots, _) = board.gather(&job, began)?;
    Ok((root, slots))
}

fn verify_shard(
    board: &Board,
    checks: &Checks,
    shard: usize,
    store: &mut Store,
    hasher: &mut StorageHasher,
    builder: &mut HashBuilder,
    batch: &mut Vec<([u8; 32], AccountValue)>,
    codes: &Sender<Vec<[u8; 32]>>,
) -> Result<(), String> {
    builder.reset();
    let mut counts = Counts::new();
    let mut leaf: Vec<u8> = Vec::new();
    let mut sub = 0usize;
    while sub < 256 {
        let mut start = [0u8; 32];
        start[0] = shard as u8;
        start[1] = sub as u8;
        let mut bound = [0u8; 32];
        let end = if sub < 255 {
            bound[0] = shard as u8;
            bound[1] = sub as u8 + 1;
            Some(&bound)
        } else if shard + 1 == board.shards && shard < 255 {
            bound = [0xffu8; 32];
            bound[0] = shard as u8;
            Some(&bound)
        } else if shard < 255 {
            bound[0] = shard as u8 + 1;
            Some(&bound)
        } else {
            None
        };
        batch.clear();
        store
            .scan_accounts(&start, end, |key, value| {
                batch.push((*key, *value));
                true
            })
            .map_err(text("scan accounts"))?;
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        let mut index = 0usize;
        while index < batch.len() {
            let (address, value) = batch[index];
            if value.code_hash != EMPTY_CODE_HASH {
                hashes.push(value.code_hash);
            }
            hasher.begin();
            let mut failure: Option<stateroot::Error> = None;
            let mut seen = 0u64;
            let mut large = false;
            let threshold = board.large_threshold;
            store
                .scan_storage(&address, &ZERO, None, |slot, word| {
                    seen += 1;
                    if seen > threshold {
                        large = true;
                        return false;
                    }
                    match hasher.add(slot, &word.to_be_bytes()) {
                        Ok(()) => true,
                        Err(error) => {
                            failure = Some(error);
                            false
                        }
                    }
                })
                .map_err(text("scan storage"))?;
            if let Some(error) = failure {
                return Err(format!("hash slot {}: {:?}", hex(&address), error));
            }
            let (root, slots) = if large {
                verify_large(board, address, store, hasher)?
            } else {
                board.slots_done.fetch_add(hasher.slots, Ordering::Relaxed);
                (hasher.root(), hasher.slots)
            };
            counts.slots += slots;
            if slots > 0 {
                counts.storage_tries += 1;
            }
            if root != value.storage_root {
                if value.storage_root == EMPTY_STORAGE_ROOT {
                    checks.stray_storage.fetch_add(1, Ordering::Relaxed);
                }
                if checks.root_mismatches.fetch_add(1, Ordering::Relaxed) < 8 {
                    board.say(&format!("ERROR account {} storage root stored {} computed {} slots {}", hex(&address), hex(&value.storage_root), hex(&root), slots));
                }
            }
            leaf.clear();
            encode_account_leaf(&mut leaf, value.nonce, &value.balance.to_be_bytes(), &root, &value.code_hash);
            builder.add_leaf(&address, leaf.as_slice()).map_err(text("account leaf"))?;
            counts.accounts += 1;
            index += 1;
        }
        board.accounts_done.fetch_add(batch.len() as u64, Ordering::Relaxed);
        if hashes.len() > 0 {
            codes.send(hashes).map_err(text("code check channel"))?;
        }
        sub += 1;
    }
    let reference = builder.finish_subtrie(SHARD_DEPTH).map_err(text("shard subtrie"))?;
    board.finish_shard(shard, reference, counts);
    Ok(())
}

fn verify_worker(board: &Board, checks: &Checks, prefix: &[u8], pool_pages: usize, codes: Sender<Vec<[u8; 32]>>) {
    let mut store = match Store::open(prefix, reader_config(pool_pages)) {
        Ok(store) => store,
        Err(error) => {
            board.say(&format!("ERROR worker Store::open: {:?}", error));
            board.failed.store(true, Ordering::SeqCst);
            return;
        }
    };
    let mut hasher = StorageHasher::new();
    let mut builder = HashBuilder::new();
    let mut batch = Vec::new();
    loop {
        if board.failed.load(Ordering::SeqCst) {
            return;
        }
        let (subtask, shard, idle) = pick(board);
        if let Some(task) = subtask {
            let outcome = verify_part(&mut store, &task, &mut hasher);
            board.settle(&task, outcome);
            continue;
        }
        if let Some(shard) = shard {
            if let Err(error) = verify_shard(board, checks, shard, &mut store, &mut hasher, &mut builder, &mut batch, &codes) {
                board.say(&format!("ERROR verify shard {:02x}: {}", shard, error));
                board.failed.store(true, Ordering::SeqCst);
            }
            board.queue.lock().unwrap().running_shards -= 1;
            continue;
        }
        if idle {
            return;
        }
        std::thread::sleep(Duration::from_micros(500));
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut index = 0;
        while index < 4 {
            out[index * 8..index * 8 + 8].copy_from_slice(&self.next().to_be_bytes());
            index += 1;
        }
        out
    }

    fn key(&mut self, shards: usize) -> [u8; 32] {
        let mut out = self.bytes32();
        out[0] = (out[0] as usize % shards) as u8;
        out
    }
}

fn spot_check(board: &Board, source: &Source, store: &mut Store, samples: u64, seed: u64, shards: usize) -> Result<bool, String> {
    let mut accounts = Cursor::new(source.env, &source.snapshot, &source.accounts);
    let mut storages = Cursor::new(source.env, &source.snapshot, &source.storages);
    let mut codes = Cursor::open(source.env, &source.snapshot, BYTECODES).map_err(text("Bytecodes"))?;
    let mut rng = Rng(seed);
    let mut account_ok = 0u64;
    let mut account_bad = 0u64;
    let mut absent_ok = 0u64;
    let mut absent_bad = 0u64;
    let mut account_codes = 0u64;
    let mut slot_ok = 0u64;
    let mut slot_bad = 0u64;
    let mut slot_absent_ok = 0u64;
    let mut slot_absent_bad = 0u64;
    let mut code_ok = 0u64;
    let mut code_bad = 0u64;
    let mut out = Vec::new();
    let mut round = 0u64;
    while round < samples {
        let probe = rng.key(shards);
        if !accounts.seek(&probe).map_err(text("seek account"))? {
            accounts.first().map_err(text("first account"))?;
        }
        let mut address = [0u8; 32];
        let mut wanted = AccountValue::empty();
        {
            let (key, value) = accounts.entry().map_err(text("account entry"))?;
            address.copy_from_slice(key);
            if address[0] as usize >= shards {
                round += 1;
                continue;
            }
            let decoded = decode_account(value).ok_or(String::from("account value"))?;
            wanted.nonce = decoded.nonce;
            wanted.balance = U256::from_be_bytes(&decoded.balance);
            if let Some(code_hash) = decoded.code_hash {
                wanted.code_hash = code_hash;
            }
        }
        let good = match store.account_hashed(&address).map_err(text("account_hashed"))? {
            Some(found) => found.nonce == wanted.nonce && found.balance == wanted.balance && found.code_hash == wanted.code_hash,
            None => false,
        };
        if good {
            account_ok += 1;
        } else {
            account_bad += 1;
            board.say(&format!("ERROR spot account {}", hex(&address)));
        }
        if wanted.code_hash != EMPTY_CODE_HASH {
            account_codes += 1;
            let present = store.code(&wanted.code_hash, &mut out).map_err(text("code"))?;
            if present && keccak::keccak256(out.as_slice()) == wanted.code_hash {
                code_ok += 1;
            } else {
                code_bad += 1;
                board.say(&format!("ERROR spot account code {} {}", hex(&address), hex(&wanted.code_hash)));
            }
        }
        if probe != address {
            if store.account_hashed(&probe).map_err(text("account_hashed"))?.is_none() {
                absent_ok += 1;
            } else {
                absent_bad += 1;
                board.say(&format!("ERROR spot absent account {}", hex(&probe)));
            }
        }
        let probe = rng.key(shards);
        if !storages.seek(&probe).map_err(text("seek storage"))? {
            storages.first().map_err(text("first storage"))?;
        }
        let mut owner = [0u8; 32];
        owner.copy_from_slice(storages.key().map_err(text("storage key"))?);
        if owner[0] as usize >= shards {
            round += 1;
            continue;
        }
        let wish = rng.bytes32();
        if !storages.seek_dup(&owner, &wish).map_err(text("seek dup"))? {
            storages.seek_dup(&owner, &ZERO).map_err(text("seek dup"))?;
        }
        let entry = {
            let (_, duplicate) = storages.entry().map_err(text("storage entry"))?;
            decode_storage_entry(duplicate).ok_or(String::from("storage value"))?
        };
        let found = store.storage_hashed(&owner, &entry.slot).map_err(text("storage_hashed"))?;
        if found == U256::from_be_bytes(&entry.value) {
            slot_ok += 1;
        } else {
            slot_bad += 1;
            board.say(&format!("ERROR spot slot {} {}", hex(&owner), hex(&entry.slot)));
        }
        if wish != entry.slot {
            if store.storage_hashed(&owner, &wish).map_err(text("storage_hashed"))?.is_zero() {
                slot_absent_ok += 1;
            } else {
                slot_absent_bad += 1;
                board.say(&format!("ERROR spot absent slot {} {}", hex(&owner), hex(&wish)));
            }
        }
        let probe = rng.bytes32();
        if !codes.seek(&probe).map_err(text("seek code"))? {
            codes.first().map_err(text("first code"))?;
        }
        {
            let (key, value) = codes.entry().map_err(text("code entry"))?;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(key);
            let decoded = decode_bytecode(value).ok_or(String::from("bytecode"))?;
            let present = store.code(&hash, &mut out).map_err(text("code"))?;
            if present && out.as_slice() == decoded.code && keccak::keccak256(out.as_slice()) == hash {
                code_ok += 1;
            } else {
                code_bad += 1;
                board.say(&format!("ERROR spot code {}", hex(&hash)));
            }
        }
        round += 1;
    }
    board.say(&format!(
        "spot check seed {}: accounts ok {} bad {} | absent accounts ok {} bad {} | slots ok {} bad {} | absent slots ok {} bad {} | codes ok {} bad {} (of which {} via account code hashes)",
        seed, account_ok, account_bad, absent_ok, absent_bad, slot_ok, slot_bad, slot_absent_ok, slot_absent_bad, code_ok, code_bad, account_codes
    ));
    Ok(account_bad + absent_bad + slot_bad + slot_absent_bad + code_bad == 0)
}

fn main() {
    let mut db = String::new();
    let mut out = String::new();
    let mut expected = String::new();
    let mut hash = String::new();
    let mut parent = String::new();
    let mut log_path = String::from("import.log");
    let mut mode = String::from("all");
    let mut block = 0u64;
    let mut threads = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1);
    let mut large_threshold = 1u64 << 20;
    let mut window_pages = 512usize;
    let mut chunk_pages = 1u64 << 14;
    let mut sample_bits = 10u32;
    let mut pool_pages = 1usize << 14;
    let mut samples = 10000u64;
    let mut account_bits = 0u8;
    let mut small_bits = 0u8;
    let mut presize = 4u64 << 40;
    let mut shards = SHARD_COUNT;
    let mut code_readers = 8usize;
    let mut lead_pages = 4u64 << 20;
    let mut code_limit = u64::MAX;
    let mut seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|since| since.as_nanos() as u64).unwrap_or(1);
    let args: Vec<String> = std::env::args().collect();
    let mut index = 1;
    while index + 1 < args.len() {
        let value = args[index + 1].clone();
        match args[index].as_str() {
            "--db" => db = value,
            "--out" => out = value,
            "--expected" => expected = value,
            "--hash" => hash = value,
            "--parent" => parent = value,
            "--log" => log_path = value,
            "--mode" => mode = value,
            "--block" => block = value.parse().expect("block"),
            "--threads" => threads = value.parse().expect("threads"),
            "--large" => large_threshold = value.parse().expect("large"),
            "--window-pages" => window_pages = value.parse().expect("window pages"),
            "--chunk-pages" => chunk_pages = value.parse().expect("chunk pages"),
            "--sample-bits" => sample_bits = value.parse().expect("sample bits"),
            "--pool-pages" => pool_pages = value.parse().expect("pool pages"),
            "--samples" => samples = value.parse().expect("samples"),
            "--account-bits" => account_bits = value.parse().expect("account bits"),
            "--small-bits" => small_bits = value.parse().expect("small bits"),
            "--presize" => presize = value.parse().expect("presize"),
            "--lead-pages" => lead_pages = value.parse().expect("lead pages"),
            "--code-readers" => code_readers = value.parse().expect("code readers"),
            "--code-limit" => code_limit = value.parse().expect("code limit"),
            "--shards" => shards = value.parse().expect("shards"),
            "--seed" => seed = value.parse().expect("seed"),
            other => panic!("unknown argument {}", other),
        }
        index += 2;
    }
    assert!(large_threshold >= 1 << 14, "large threshold must give extents of at least 256 buckets");
    let do_import = mode == "all" || mode == "import";
    let do_verify = mode == "all" || mode == "verify";
    let do_spot = mode == "all" || mode == "verify" || mode == "spot";
    let wanted_root = unhex32(&expected);
    let head = BlockInfo { number: block, hash: unhex32(&hash), parent_hash: unhex32(&parent) };
    let prefix = out.as_bytes();
    let env = Env::open(db.as_bytes()).expect("open mdbx.dat read-only");
    let snapshot = env.snapshot().expect("snapshot");
    let before = identity(&env, &snapshot);
    let source = Source { env: &env, snapshot, accounts: before.accounts, storages: before.storages };
    let open_log = || OpenOptions::new().create(true).append(true).open(&log_path).expect("log file");
    assert!(shards >= 1 && shards <= SHARD_COUNT, "shards");
    let partial = shards < SHARD_COUNT;
    let all_shards: Vec<usize> = (0..shards).collect();
    let total_entries = (before.accounts.items + before.storages.items) / SHARD_COUNT as u64 * shards as u64;
    let mut import_refs: Option<Vec<NodeRef>> = None;
    let mut exit = 0;
    {
        let board = Board::new(open_log(), Vec::new(), large_threshold, shards);
        board.say(&format!("start mode {} block {} threads {} out {} large_threshold {} window_pages {} chunk_pages {}", mode, block, threads, out, large_threshold, window_pages, chunk_pages));
        board.say(&format!("mdbx before: {}", describe(&before)));
        let (_, _, hashing) = stable(&before, &before, block);
        if !hashing {
            board.say("RESULT void: AccountHashing/StorageHashing checkpoints are not at the requested block");
            std::process::exit(3);
        }
    }
    if do_import {
        let board = Board::new(open_log(), all_shards.clone(), large_threshold, shards);
        let plan = if account_bits != 0 && small_bits != 0 {
            Plan::new(import::pages_size(account_bits), import::pages_size(small_bits), 8).expect("plan")
        } else {
            sample_plan(&board, &source, sample_bits).expect("sample")
        };
        let meta_path = format!("{}.meta", out);
        if std::path::Path::new(&meta_path).exists() {
            std::fs::remove_file(&meta_path).expect("remove stale meta");
        }
        let fd = open_pages(prefix, true).expect("pages file");
        sys::file::ftruncate(fd, presize).expect("presize pages file");
        let arena = Arena::new(plan.dynamic_base());
        let reserve_began = Instant::now();
        let reserved = plan.dynamic_base() + lead_pages;
        let state_done = AtomicBool::new(!reserve(&board, fd, 0, reserved));
        board.say(&format!("reserved {} pages in {:.1}s", reserved, reserve_began.elapsed().as_secs_f64()));
        let sink = Sink { plan, arena: &arena, fd, window_pages, chunk_pages, done: Mutex::new(Vec::new()) };
        let mut codes: Result<(u64, u64, u64), String> = Err(String::from("not run"));
        std::thread::scope(|scope| {
            scope.spawn(|| board.monitor("import", total_entries));
            scope.spawn(|| reserve_ahead(&board, fd, &arena, reserved, lead_pages, &state_done));
            let code_thread = scope.spawn(|| import_codes(&board, &source, prefix, code_readers, code_limit));
            let mut handles = Vec::new();
            let mut spawned = 0;
            while spawned < threads {
                handles.push(scope.spawn(|| import_worker(&board, &source, &sink)));
                spawned += 1;
            }
            for handle in handles {
                handle.join().expect("worker");
            }
            state_done.store(true, Ordering::SeqCst);
            let wall = board.started.elapsed().as_secs_f64();
            let done = board.accounts_done.load(Ordering::Relaxed) + board.slots_done.load(Ordering::Relaxed);
            board.say(&format!("import state pass: wall {:.1}s entries {} throughput {:.0} entries/s", wall, done, done as f64 / wall));
            codes = code_thread.join().expect("code thread");
            board.finished.store(true, Ordering::SeqCst);
        });
        let mut totals = Totals::new();
        let mut spare: Vec<(u64, u64)> = Vec::new();
        for (part, ranges) in sink.done.lock().unwrap().iter() {
            totals.add(part);
            spare.extend_from_slice(ranges.as_slice());
        }
        let after_snapshot = env.snapshot().expect("snapshot after import");
        let after = identity(&env, &after_snapshot);
        board.say(&format!("mdbx after import: {}", describe(&after)));
        let (tables, code_table, hashing) = stable(&before, &after, block);
        board.say(&format!("stability: hashed tables unchanged {} bytecodes unchanged {} hashing checkpoints at block {}", tables, code_table, hashing));
        let spare_pages: u64 = spare.iter().map(|range| range.1).sum();
        board.say(&format!(
            "written: accounts {} slots {} zero_slots {} small_tries {} extents {} extent_pages {} overflow_pages {} written_pages {} account_bytes {} small_bytes {} next_page {} spare_ranges {} spare_pages {}",
            totals.accounts,
            totals.slots,
            totals.zero_slots,
            totals.small_tries,
            totals.extents,
            totals.extent_pages,
            totals.overflow_pages,
            totals.written_pages,
            totals.account_bytes,
            totals.small_bytes,
            arena.end(),
            spare.len(),
            spare_pages
        ));
        let summary = board.totals(shards);
        let mut good = !board.failed.load(Ordering::SeqCst) && summary.is_some();
        let (code_count, code_len, code_mismatches) = match &codes {
            Ok(found) => *found,
            Err(error) => {
                board.say(&format!("ERROR codes: {}", error));
                good = false;
                (0, 0, 0)
            }
        };
        if code_mismatches != 0 || (code_count != before.codes.items && code_limit == u64::MAX) {
            board.say(&format!("ERROR codes: imported {} table items {} hash mismatches {}", code_count, before.codes.items, code_mismatches));
            good = false;
        }
        if let Some((total, refs)) = summary {
            board.say(&format!(
                "mdbx totals accounts {} slots {} storage_tries {} orphan_storage_keys {} zero_slots {} extended_accounts {} large_tries {}",
                total.accounts,
                total.slots,
                total.storage_tries,
                total.orphan_storage_keys,
                total.zero_slots,
                total.extended_accounts,
                board.large_done.load(Ordering::Relaxed)
            ));
            let counted = (partial || total.accounts == before.accounts.items) && total.accounts == totals.accounts && total.slots == totals.slots;
            board.say(&format!("counts consistent {} (table items accounts {} storages {})", counted, before.accounts.items, before.storages.items));
            if partial {
                board.say("partial import: root not checked");
                good = good && counted;
            } else {
                let root = combine_root(refs.as_slice()).expect("combine root");
                board.say(&format!("import-side root 0x{} expected 0x{} match {}", hex(&root), hex(&wanted_root), root == wanted_root));
                good = good && counted && root == wanted_root;
            }
            import_refs = Some(refs);
        }
        if !tables || !code_table || !hashing {
            board.say("RESULT import void (reth state moved during import); meta not written");
            std::process::exit(3);
        }
        if !good {
            board.say("RESULT import FAILED; meta not written");
            std::process::exit(2);
        }
        let sync_began = Instant::now();
        finalize(prefix, fd, &plan, &head, 1, totals.account_bytes, totals.small_bytes, code_len, arena.end(), spare.as_slice()).expect("finalize");
        sys::file::close(fd).expect("close pages");
        board.say(&format!("finalized meta: head {} hash 0x{} pages {} ({} bytes) fsync+meta {:.1}s", head.number, hex(&head.hash), arena.end(), arena.end() * 4096, sync_began.elapsed().as_secs_f64()));
        board.say(&format!("RESULT import OK wall {:.1}s", board.started.elapsed().as_secs_f64()));
    }
    if do_verify || do_spot {
        let board = Board::new(open_log(), if do_verify { all_shards.clone() } else { Vec::new() }, large_threshold, shards);
        let checks = Checks { root_mismatches: AtomicU64::new(0), stray_storage: AtomicU64::new(0) };
        require_meta(&out);
        let mut store = Store::open(prefix, reader_config(pool_pages)).expect("Store::open");
        let found = store.head();
        board.say(&format!(
            "Store::open in {:.1}s: head {} hash 0x{} parent 0x{} lsn {} account_buckets {} small_buckets {} allocated_pages {}",
            board.started.elapsed().as_secs_f64(),
            found.number,
            hex(&found.hash),
            hex(&found.parent_hash),
            store.lsn(),
            store.account_buckets(),
            store.small_buckets(),
            store.allocated_pages()
        ));
        if found != head {
            board.say("RESULT verify FAILED: head mismatch");
            std::process::exit(2);
        }
        if do_verify {
            let view = make_view(&out);
            drop(Store::open(view.as_bytes(), reader_config(64)).expect("view Store::open"));
            let began = Instant::now();
            let mut with_code = 0u64;
            let mut missing_codes = 0u64;
            let (sender, receiver) = channel::<Vec<[u8; 32]>>();
            std::thread::scope(|scope| {
                scope.spawn(|| board.monitor("verify", total_entries));
                let mut handles = Vec::new();
                let mut spawned = 0;
                while spawned < threads {
                    let codes = sender.clone();
                    let board = &board;
                    let checks = &checks;
                    let view = &view;
                    handles.push(scope.spawn(move || verify_worker(board, checks, view.as_bytes(), pool_pages, codes)));
                    spawned += 1;
                }
                drop(sender);
                for batch in receiver.iter() {
                    for hash in batch.iter() {
                        with_code += 1;
                        let found = store.code_len(hash);
                        if !matches!(found, Ok(Some(_))) {
                            missing_codes += 1;
                            if missing_codes <= 8 {
                                board.say(&format!("ERROR code {} referenced by an account is not readable: {:?}", hex(hash), found));
                            }
                        }
                    }
                }
                for handle in handles {
                    handle.join().expect("worker");
                }
                board.finished.store(true, Ordering::SeqCst);
            });
            remove_view(&view);
            let wall = began.elapsed().as_secs_f64();
            let mut good = !board.failed.load(Ordering::SeqCst);
            match board.totals(shards) {
                Some((total, refs)) => {
                    let root = if partial { ZERO } else { combine_root(refs.as_slice()).expect("combine root") };
                    if let Some(wanted) = &import_refs {
                        let mut differing = 0;
                        for shard in 0..SHARD_COUNT {
                            if !same(&wanted[shard], &refs[shard]) {
                                differing += 1;
                                board.say(&format!("ERROR shard {:02x} subtrie differs between mdbx and coil", shard));
                            }
                        }
                        board.say(&format!("shard subtries equal to import-side: {}", differing == 0));
                        good = good && differing == 0;
                    }
                    board.say(&format!(
                        "coil totals accounts {} slots {} storage_tries {} large_tries {} accounts_with_code {} missing_codes {} storage_root_mismatches {} stray_storage {}",
                        total.accounts,
                        total.slots,
                        total.storage_tries,
                        board.large_done.load(Ordering::Relaxed),
                        with_code,
                        missing_codes,
                        checks.root_mismatches.load(Ordering::Relaxed),
                        checks.stray_storage.load(Ordering::Relaxed)
                    ));
                    board.say(&format!("verify pass: wall {:.1}s throughput {:.0} entries/s", wall, (total.accounts + total.slots) as f64 / wall));
                    board.say(&format!("coil root 0x{} expected 0x{} match {}", hex(&root), hex(&wanted_root), root == wanted_root));
                    good = good
                        && (partial || root == wanted_root)
                        && (partial || total.accounts == before.accounts.items)
                        && (missing_codes == 0 || code_limit != u64::MAX)
                        && checks.root_mismatches.load(Ordering::Relaxed) == 0;
                }
                None => good = false,
            }
            board.say(&format!("RESULT verify {}", if good { "MATCH" } else { "FAILED" }));
            if !good {
                exit = 1;
            }
        }
        if do_spot {
            match spot_check(&board, &source, &mut store, samples, seed, shards) {
                Ok(true) => board.say("RESULT spot OK"),
                Ok(false) => {
                    board.say("RESULT spot FAILED");
                    exit = 1;
                }
                Err(error) => {
                    board.say(&format!("RESULT spot ERROR {}", error));
                    exit = 1;
                }
            }
            let after_snapshot = env.snapshot().expect("snapshot at end");
            let after = identity(&env, &after_snapshot);
            let (tables, code_table, hashing) = stable(&before, &after, block);
            board.say(&format!("mdbx at end: {}", describe(&after)));
            board.say(&format!("stability at end: hashed tables unchanged {} bytecodes unchanged {} hashing checkpoints at block {}", tables, code_table, hashing));
            if !tables || !code_table || !hashing {
                board.say("RESULT void (reth state moved while comparing)");
                exit = 3;
            }
        }
    }
    std::process::exit(exit);
}
