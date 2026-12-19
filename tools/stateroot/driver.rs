use mdbx::cursor::open_table;
use mdbx::reth::{decode_stage_checkpoint, HASHED_ACCOUNTS, HASHED_STORAGES, STAGE_CHECKPOINTS};
use mdbx::{Cursor, Env, Snapshot, Tree};
use stateroot::{combine_root, AccountShard, Counts, Step, StorageHasher, SHARD_COUNT};
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use trie::NodeRef;

const STEP_BUDGET: usize = 4096;

struct Job {
    address: [u8; 32],
    refs: Mutex<Vec<NodeRef>>,
    remaining: AtomicUsize,
    slots: AtomicU64,
    zero_slots: AtomicU64,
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

struct Shared<'a> {
    env: &'a Env<'static>,
    snapshot: Snapshot,
    accounts: Tree,
    storages: Tree,
    large_threshold: u64,
    queue: Mutex<Queue>,
    results: Mutex<Vec<Option<(NodeRef, Counts)>>>,
    accounts_done: AtomicU64,
    slots_done: AtomicU64,
    shards_done: AtomicUsize,
    large_done: AtomicU64,
    failed: AtomicBool,
    finished: AtomicBool,
    log: Mutex<std::fs::File>,
    state: Mutex<Option<std::fs::File>>,
    started: Instant,
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut index = 0;
    while index < text.len() {
        out.push(u8::from_str_radix(&text[index..index + 2], 16).ok()?);
        index += 2;
    }
    Some(out)
}

fn ref_text(reference: &NodeRef) -> String {
    match reference.as_hash() {
        Some(hash) => hex(&hash),
        None => format!("i{}", hex(reference.inline_node())),
    }
}

fn ref_parse(text: &str) -> Option<NodeRef> {
    if let Some(inline) = text.strip_prefix("i") {
        let bytes = unhex(inline)?;
        if bytes.len() >= 32 {
            return None;
        }
        if bytes.len() == 0 {
            return Some(NodeRef::empty());
        }
        return Some(NodeRef::of_node(&bytes));
    }
    let bytes = unhex(text)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes);
    Some(NodeRef::hash(&hash))
}

impl<'a> Shared<'a> {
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

    fn run_subtask(&self, task: Subtask, cursor: &mut Cursor, hasher: &mut StorageHasher) {
        match hasher.storage_shard(cursor, &task.job.address, task.shard) {
            Ok(reference) => {
                task.job.refs.lock().unwrap()[task.shard as usize] = reference;
                task.job.slots.fetch_add(hasher.slots, Ordering::Relaxed);
                task.job.zero_slots.fetch_add(hasher.zero_slots, Ordering::Relaxed);
                self.slots_done.fetch_add(hasher.slots, Ordering::Relaxed);
            }
            Err(error) => {
                self.say(&format!("ERROR storage shard {} {:02x}: {:?}", hex(&task.job.address), task.shard, error));
                task.job.failed.store(true, Ordering::SeqCst);
            }
        }
        task.job.remaining.fetch_sub(1, Ordering::SeqCst);
    }

    fn large_storage_root(&self, address: [u8; 32], duplicates: u64, cursor: &mut Cursor, hasher: &mut StorageHasher) -> Option<([u8; 32], u64, u64)> {
        let began = Instant::now();
        let job = Arc::new(Job {
            address,
            refs: Mutex::new(vec![NodeRef::empty(); SHARD_COUNT]),
            remaining: AtomicUsize::new(SHARD_COUNT),
            slots: AtomicU64::new(0),
            zero_slots: AtomicU64::new(0),
            failed: AtomicBool::new(false),
        });
        {
            let mut queue = self.queue.lock().unwrap();
            let mut shard = 0;
            while shard < SHARD_COUNT {
                queue.subtasks.push_back(Subtask { job: job.clone(), shard: shard as u8 });
                shard += 1;
            }
        }
        while job.remaining.load(Ordering::SeqCst) != 0 {
            match self.pop_subtask() {
                Some(task) => self.run_subtask(task, cursor, hasher),
                None => std::thread::sleep(Duration::from_micros(500)),
            }
        }
        if job.failed.load(Ordering::SeqCst) {
            return None;
        }
        let slots = job.slots.load(Ordering::SeqCst);
        let zero_slots = job.zero_slots.load(Ordering::SeqCst);
        let refs = job.refs.lock().unwrap();
        let root = match combine_root(refs.as_slice()) {
            Ok(root) => root,
            Err(error) => {
                self.say(&format!("ERROR combine storage {}: {:?}", hex(&address), error));
                return None;
            }
        };
        if slots + zero_slots != duplicates {
            self.say(&format!("ERROR storage {} slots {} zero {} but dup_count {}", hex(&address), slots, zero_slots, duplicates));
            return None;
        }
        self.large_done.fetch_add(1, Ordering::Relaxed);
        self.say(&format!("large storage {} slots {} root {} in {:.1}s", hex(&address), slots, hex(&root), began.elapsed().as_secs_f64()));
        Some((root, slots, zero_slots))
    }

    fn run_shard(&self, shard: usize, walk: &mut AccountShard, cursor: &mut Cursor, hasher: &mut StorageHasher) -> bool {
        walk.begin(shard as u8);
        let mut reported = Counts::new();
        let mut large_slots = 0u64;
        loop {
            let step = match walk.step(STEP_BUDGET) {
                Ok(step) => step,
                Err(error) => {
                    self.say(&format!("ERROR shard {:02x}: {:?}", shard, error));
                    return false;
                }
            };
            let counts = walk.counts;
            self.accounts_done.fetch_add(counts.accounts - reported.accounts, Ordering::Relaxed);
            self.slots_done.fetch_add(counts.slots - large_slots - (reported.slots - large_slots), Ordering::Relaxed);
            reported = counts;
            match step {
                Step::More => {}
                Step::Large(address, duplicates) => {
                    let (root, slots, zero_slots) = match self.large_storage_root(address, duplicates, cursor, hasher) {
                        Some(found) => found,
                        None => return false,
                    };
                    if let Err(error) = walk.supply_storage_root(&root, slots) {
                        self.say(&format!("ERROR shard {:02x}: {:?}", shard, error));
                        return false;
                    }
                    walk.counts.zero_slots += zero_slots;
                    large_slots += slots;
                    reported.slots += slots;
                    self.accounts_done.fetch_add(1, Ordering::Relaxed);
                    reported.accounts += 1;
                }
                Step::Done(reference) => {
                    self.results.lock().unwrap()[shard] = Some((reference, counts));
                    self.record(shard, &reference, &counts);
                    self.shards_done.fetch_add(1, Ordering::SeqCst);
                    return true;
                }
            }
        }
    }

    fn record(&self, shard: usize, reference: &NodeRef, counts: &Counts) {
        let mut state = self.state.lock().unwrap();
        if let Some(file) = state.as_mut() {
            let line = format!(
                "shard {} {} {} {} {} {} {} {}\n",
                shard,
                ref_text(reference),
                counts.accounts,
                counts.slots,
                counts.storage_tries,
                counts.orphan_storage_keys,
                counts.zero_slots,
                counts.extended_accounts
            );
            let _ = file.write_all(line.as_bytes());
            let _ = file.flush();
        }
    }

    fn worker(&self) {
        let mut walk = AccountShard::new(self.env, &self.snapshot, &self.accounts, &self.storages, self.large_threshold);
        let mut cursor = Cursor::new(self.env, &self.snapshot, &self.storages);
        let mut hasher = StorageHasher::new();
        loop {
            if self.failed.load(Ordering::SeqCst) {
                return;
            }
            let (subtask, shard, idle) = {
                let mut queue = self.queue.lock().unwrap();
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
            };
            if let Some(task) = subtask {
                self.run_subtask(task, &mut cursor, &mut hasher);
                continue;
            }
            if let Some(shard) = shard {
                if !self.run_shard(shard, &mut walk, &mut cursor, &mut hasher) {
                    self.failed.store(true, Ordering::SeqCst);
                }
                self.queue.lock().unwrap().running_shards -= 1;
                continue;
            }
            if idle {
                return;
            }
            std::thread::sleep(Duration::from_micros(500));
        }
    }

    fn monitor(&self, total_accounts: u64, total_slots: u64, base_accounts: u64, base_slots: u64) {
        let mut last = Instant::now();
        let mut last_accounts = 0u64;
        let mut last_slots = 0u64;
        let mut ticks = 0u64;
        while !self.finished.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(250));
            ticks += 1;
            if ticks % 60 != 0 {
                continue;
            }
            let accounts = self.accounts_done.load(Ordering::Relaxed);
            let slots = self.slots_done.load(Ordering::Relaxed);
            let span = last.elapsed().as_secs_f64();
            let elapsed = self.started.elapsed().as_secs_f64();
            let done = (accounts + slots) as f64;
            let left = (total_accounts + total_slots) as f64 - (base_accounts + base_slots) as f64 - done;
            let eta = if done > 0.0 { left * elapsed / done } else { 0.0 };
            self.say(&format!(
                "progress shards {}/{} accounts {} ({:.0}/s) slots {} ({:.0}/s) large {} avg {:.0} entries/s eta {:.0}s",
                self.shards_done.load(Ordering::SeqCst),
                SHARD_COUNT,
                accounts + base_accounts,
                (accounts - last_accounts) as f64 / span,
                slots + base_slots,
                (slots - last_slots) as f64 / span,
                self.large_done.load(Ordering::Relaxed),
                done / elapsed,
                eta
            ));
            last = Instant::now();
            last_accounts = accounts;
            last_slots = slots;
        }
    }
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

fn identity(accounts: &Tree, storages: &Tree) -> String {
    format!(
        "tree {} {} {} {} {} {}",
        accounts.root, accounts.mod_txnid, accounts.items, storages.root, storages.mod_txnid, storages.items
    )
}

fn main() {
    let mut db = String::new();
    let mut expected = String::new();
    let mut log_path = String::from("stateroot.log");
    let mut state_path = String::new();
    let mut block = 0u64;
    let mut threads = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1);
    let mut large_threshold = 1u64 << 20;
    let mut first_shard = 0usize;
    let mut last_shard = SHARD_COUNT - 1;
    let args: Vec<String> = std::env::args().collect();
    let mut index = 1;
    while index + 1 < args.len() {
        let value = args[index + 1].clone();
        match args[index].as_str() {
            "--db" => db = value,
            "--expected" => expected = value,
            "--log" => log_path = value,
            "--state" => state_path = value,
            "--block" => block = value.parse().expect("block"),
            "--threads" => threads = value.parse().expect("threads"),
            "--large" => large_threshold = value.parse().expect("large"),
            "--first-shard" => first_shard = value.parse().expect("first shard"),
            "--last-shard" => last_shard = value.parse().expect("last shard"),
            other => panic!("unknown argument {}", other),
        }
        index += 2;
    }
    let env = Env::open(db.as_bytes()).expect("open mdbx.dat read-only");
    let snapshot = env.snapshot().expect("snapshot");
    let accounts = open_table(&env, &snapshot, HASHED_ACCOUNTS).expect("HashedAccounts");
    let storages = open_table(&env, &snapshot, HASHED_STORAGES).expect("HashedStorages");
    let before = checkpoints(&env, &snapshot);
    let tree_line = identity(&accounts, &storages);
    let mut results: Vec<Option<(NodeRef, Counts)>> = vec![None; SHARD_COUNT];
    let mut resumed = 0usize;
    let mut base_accounts = 0u64;
    let mut base_slots = 0u64;
    let mut state_file = None;
    if state_path.len() != 0 {
        let previous = std::fs::read_to_string(&state_path).unwrap_or_default();
        let mut lines = previous.lines();
        let same = lines.next() == Some(tree_line.as_str());
        if same {
            for line in lines {
                let fields: Vec<&str> = line.split(' ').collect();
                if fields.len() != 9 || fields[0] != "shard" {
                    continue;
                }
                let numbers: Vec<u64> = fields[3..].iter().filter_map(|field| field.parse().ok()).collect();
                let shard: usize = match fields[1].parse() {
                    Ok(shard) => shard,
                    Err(_) => continue,
                };
                let reference = match ref_parse(fields[2]) {
                    Some(reference) => reference,
                    None => continue,
                };
                if numbers.len() != 6 || shard >= SHARD_COUNT || results[shard].is_some() {
                    continue;
                }
                let counts = Counts {
                    accounts: numbers[0],
                    slots: numbers[1],
                    storage_tries: numbers[2],
                    orphan_storage_keys: numbers[3],
                    zero_slots: numbers[4],
                    extended_accounts: numbers[5],
                };
                base_accounts += counts.accounts;
                base_slots += counts.slots;
                results[shard] = Some((reference, counts));
                resumed += 1;
            }
        }
        let mut file = OpenOptions::new().create(true).write(true).append(same).truncate(!same).open(&state_path).expect("state file");
        if !same {
            file.write_all(format!("{}\n", tree_line).as_bytes()).expect("state header");
        }
        state_file = Some(file);
    }
    let mut pending: Vec<usize> = Vec::new();
    let mut shard = first_shard;
    while shard <= last_shard && shard < SHARD_COUNT {
        if results[shard].is_none() {
            pending.push(shard);
        }
        shard += 1;
    }
    let log = OpenOptions::new().create(true).append(true).open(&log_path).expect("log file");
    let shared = Shared {
        env: &env,
        snapshot,
        accounts,
        storages,
        large_threshold,
        queue: Mutex::new(Queue { shards: pending.iter().copied().collect(), subtasks: VecDeque::new(), running_shards: 0 }),
        results: Mutex::new(results),
        accounts_done: AtomicU64::new(0),
        slots_done: AtomicU64::new(0),
        shards_done: AtomicUsize::new(resumed),
        large_done: AtomicU64::new(0),
        failed: AtomicBool::new(false),
        finished: AtomicBool::new(false),
        log: Mutex::new(log),
        state: Mutex::new(state_file),
        started: Instant::now(),
    };
    shared.say(&format!("start block {} threads {} large_threshold {} txnid {} page_size {}", block, threads, large_threshold, snapshot.meta.txnid, env.page_size()));
    shared.say(&format!("{} (accounts root/mod_txnid/items, storages root/mod_txnid/items)", tree_line));
    shared.say(&format!("resumed shards {} pending {}", resumed, pending.len()));
    let stages: Vec<String> = before.iter().map(|(name, at)| format!("{}={}", name, at)).collect();
    shared.say(&format!("checkpoints before: {}", stages.join(" ")));
    std::thread::scope(|scope| {
        scope.spawn(|| shared.monitor(accounts.items, storages.items, base_accounts, base_slots));
        let mut handles = Vec::new();
        let mut spawned = 0;
        while spawned < threads {
            handles.push(scope.spawn(|| shared.worker()));
            spawned += 1;
        }
        for handle in handles {
            handle.join().expect("worker");
        }
        shared.finished.store(true, Ordering::SeqCst);
    });
    let wall = shared.started.elapsed().as_secs_f64();
    let after_snapshot = env.snapshot().expect("snapshot after");
    let after = checkpoints(&env, &after_snapshot);
    let accounts_after = open_table(&env, &after_snapshot, HASHED_ACCOUNTS).expect("HashedAccounts after");
    let storages_after = open_table(&env, &after_snapshot, HASHED_STORAGES).expect("HashedStorages after");
    let stages: Vec<String> = after.iter().map(|(name, at)| format!("{}={}", name, at)).collect();
    shared.say(&format!("checkpoints after: {} txnid {}", stages.join(" "), after_snapshot.meta.txnid));
    shared.say(&format!("{} after", identity(&accounts_after, &storages_after)));
    let tables_stable = accounts_after == accounts && storages_after == storages;
    let mut hashing_stable = true;
    for stage in ["AccountHashing", "StorageHashing"] {
        let was = checkpoint_of(&before, stage);
        let now = checkpoint_of(&after, stage);
        if was != now || was.is_none() || (block != 0 && was != Some(block)) {
            hashing_stable = false;
        }
    }
    shared.say(&format!("stability: hashed tables unchanged {} hashing checkpoints unchanged and at block {}", tables_stable, hashing_stable));
    let mut total = Counts::new();
    let mut refs: Vec<NodeRef> = Vec::new();
    let mut complete = true;
    {
        let results = shared.results.lock().unwrap();
        for entry in results.iter() {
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
                None => {
                    refs.push(NodeRef::empty());
                    complete = false;
                }
            }
        }
    }
    let scanned_accounts = shared.accounts_done.load(Ordering::Relaxed);
    let scanned_slots = shared.slots_done.load(Ordering::Relaxed);
    shared.say(&format!(
        "totals accounts {} slots {} storage_tries {} orphan_storage_keys {} zero_slots {} extended_accounts {} large_tries {}",
        total.accounts, total.slots, total.storage_tries, total.orphan_storage_keys, total.zero_slots, total.extended_accounts,
        shared.large_done.load(Ordering::Relaxed)
    ));
    shared.say(&format!(
        "this run: wall {:.1}s accounts {} slots {} throughput {:.0} entries/s ({:.0} per thread)",
        wall,
        scanned_accounts,
        scanned_slots,
        (scanned_accounts + scanned_slots) as f64 / wall,
        (scanned_accounts + scanned_slots) as f64 / wall / threads as f64
    ));
    shared.say(&format!(
        "table items: accounts {} storages {} counted match {}",
        accounts.items,
        storages.items,
        complete && total.accounts == accounts.items && total.slots + total.zero_slots == storages.items
    ));
    if shared.failed.load(Ordering::SeqCst) || !complete {
        shared.say("RESULT incomplete");
        std::process::exit(2);
    }
    let root = match combine_root(refs.as_slice()) {
        Ok(root) => root,
        Err(error) => {
            shared.say(&format!("RESULT combine failed {:?}", error));
            std::process::exit(2);
        }
    };
    let wanted = unhex(&expected).unwrap_or_default();
    let matches = wanted.as_slice() == &root[..];
    shared.say(&format!("computed root 0x{}", hex(&root)));
    shared.say(&format!("expected root 0x{}", hex(&wanted)));
    if !tables_stable || !hashing_stable {
        shared.say(&format!("RESULT void (state moved during run) match {}", matches));
        std::process::exit(3);
    }
    shared.say(&format!("RESULT {}", if matches { "MATCH" } else { "MISMATCH" }));
    std::process::exit(if matches { 0 } else { 1 });
}
