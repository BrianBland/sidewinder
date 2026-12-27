use coil::store::{BlockInfo, Store};
use coil::{AccountValue, ChangeSet, EMPTY_STORAGE_ROOT};
use rootd::{Config, RootState};
use keyed::HashMap;
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use sysraw::PageBacking;
use trie::HashBuilder;
use u256::U256;

const ZERO: [u8; 32] = [0u8; 32];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        mix(self.0)
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for lane in 0..4 {
            out[lane * 8..lane * 8 + 8].copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn word(&mut self) -> U256 {
        let len = 1 + self.below(32) as usize;
        let mut full = [0u8; 32];
        let mut index = 32 - len;
        while index < 32 {
            full[index] = self.next() as u8;
            index += 1;
        }
        if full[32 - len] == 0 {
            full[32 - len] = 1;
        }
        U256::from_be_bytes(&full)
    }
}

fn mix(value: u64) -> u64 {
    let mut z = value;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn derived_key(domain: u64, index: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut lane = 0u64;
    while lane < 4 {
        let word = mix(mix(domain ^ (lane << 56)).wrapping_add(index.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
        out[lane as usize * 8..lane as usize * 8 + 8].copy_from_slice(&word.to_be_bytes());
        lane += 1;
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

fn unhex(text: &str, out: &mut [u8]) {
    let text = text.trim_start_matches("0x");
    let bytes = text.as_bytes();
    assert!(bytes.len() == out.len() * 2, "bad hex length: {}", text);
    for index in 0..out.len() {
        out[index] = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap();
    }
}

struct Args {
    values: HashMap<String, String>,
}

impl Args {
    fn parse() -> (String, Args) {
        let raw: Vec<String> = std::env::args().collect();
        let mode = raw.get(1).cloned().unwrap_or_default();
        let mut values = HashMap::default();
        let mut index = 2;
        while index + 1 < raw.len() {
            values.insert(raw[index].trim_start_matches("--").to_string(), raw[index + 1].clone());
            index += 2;
        }
        (mode, Args { values })
    }

    fn text(&self, name: &str, default: &str) -> String {
        self.values.get(name).cloned().unwrap_or(default.to_string())
    }

    fn number(&self, name: &str, default: u64) -> u64 {
        match self.values.get(name) {
            Some(value) => value.parse().unwrap(),
            None => default,
        }
    }
}

fn store_config(pool_pages: usize) -> coil::Config {
    let mut config = coil::Config::new();
    config.pool_pages = pool_pages;
    config.backing = PageBacking::Transparent;
    config
}

fn open_store(prefix: &str, overlay: &str, pool_pages: usize) -> Store {
    let started = Instant::now();
    let store = if overlay.is_empty() {
        Store::open(prefix.as_bytes(), store_config(pool_pages)).expect("open store")
    } else {
        Store::open_overlay(prefix.as_bytes(), overlay.as_bytes(), store_config(pool_pages)).expect("open overlay")
    };
    println!("store open {:.2}s pages {}", started.elapsed().as_secs_f64(), store.allocated_pages().expect("invalid page accounting"));
    store
}

fn root_config(args: &Args) -> Config {
    let mut config = Config::new();
    config.account_leaves = args.number("account-leaves", 1);
    config.storage_leaves = args.number("storage-leaves", 8);
    config.arena_bytes = (args.number("arena-gb", 16) as usize) << 30;
    config.backing = PageBacking::Transparent;
    config.account_hint = args.number("account-hint", 0);
    config.eager_storage = args.number("lazy-storage", 0) == 0;
    config.memo_bytes = (args.number("memo-mb", 768) as usize) << 20;
    config.root_lanes = args.number("root-lanes", 4) as usize;
    config.stream_fold = args.number("stream-fold", 1) == 1;
    config
}

fn percentile(sorted: &[u64], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let at = ((sorted.len() as f64) * fraction) as usize;
    sorted[at.min(sorted.len() - 1)] as f64 / 1e6
}

fn replay(args: &Args) {
    let config = root_config(args);
    let mut store = open_store(&args.text("store", ""), &args.text("overlay", ""), (args.number("pool-gb", 8) as usize) << 18);
    let mut state = RootState::load(args.text("roots", "").as_bytes(), config).expect("load rootd snapshot");
    while store.head().number > state.block() {
        store.unwind().expect("unwind to rootd block");
    }
    let bytes = std::fs::read(args.text("changes", "")).expect("read changes");
    let warm = args.number("warm", 100) as usize;
    let limit = args.number("blocks", u64::MAX) as usize;
    let prewarm = args.number("prewarm", 1) == 1;
    let hint = args.number("hint", 0) == 1;
    let feeds = args.number("feeds", 0) as usize;
    let last = args.number("last-percent", 100 / feeds.max(1) as u64);
    let mut overlaps: Vec<u64> = Vec::new();
    let mut tail_hashes = 0u64;
    let mut tail_reads = 0u64;
    let mut tail_slots = 0u64;
    let mut touched: Vec<([u8; 32], Option<[u8; 32]>)> = Vec::new();
    store.record_touches(hint);
    let mut changes = ChangeSet::new();
    let mut timings: Vec<u64> = Vec::new();
    let mut at = 0usize;
    let mut applied = 0usize;
    while at + 8 <= bytes.len() && applied < limit {
        let len = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
        let frame = &bytes[at + 8..at + 8 + len];
        at += 8 + len;
        let number = u64::from_le_bytes(frame[0..8].try_into().unwrap());
        let mut hash = [0u8; 32];
        let mut parent_hash = [0u8; 32];
        let mut expected = [0u8; 32];
        hash.copy_from_slice(&frame[8..40]);
        parent_hash.copy_from_slice(&frame[40..72]);
        expected.copy_from_slice(&frame[72..104]);
        if number <= state.block() {
            continue;
        }
        changes.decode(&frame[104..]).expect("decode changes");
        if prewarm {
            for change in changes.accounts.iter() {
                if change.plain {
                    let _ = store.account(&change.address);
                }
            }
            for change in changes.slots.iter() {
                if change.plain {
                    let _ = store.storage(&change.address, &change.slot);
                }
            }
        }
        if hint {
            store.take_touches(&mut touched);
            state.hint(&mut store, touched.as_slice());
            touched.clear();
            while store.prefetch_poll(true).expect("hint poll") > 0 {}
        }
        if applied == warm {
            state.reset_stats();
        }
        let mut tail: Option<ChangeSet> = None;
        if feeds >= 2 {
            changes.seal().unwrap();
            let mut parts = split_feeds(&changes, feeds, last);
            let began = Instant::now();
            let count = parts.len();
            for part in parts[0..count - 1].iter_mut() {
                state.feed(&mut store, part).expect("feed");
            }
            if applied >= warm {
                overlaps.push(began.elapsed().as_nanos() as u64);
            }
            tail = parts.pop();
        }
        let hashes_at = root_hashes(&state);
        let reads_at = store.stats().page_reads;
        let started = Instant::now();
        if let Some(mut part) = tail.take() {
            state.feed(&mut store, &mut part).expect("last feed");
        }
        let root = state.apply(&mut store, &mut changes, number).expect("apply");
        let spent = started.elapsed().as_nanos() as u64;
        if applied >= warm {
            tail_hashes += root_hashes(&state) - hashes_at;
            tail_reads += store.stats().page_reads - reads_at;
            tail_slots += changes.slots.len() as u64;
        }
        if root != expected {
            println!("MISMATCH block {} computed 0x{} header 0x{}", number, hex(&root), hex(&expected));
            std::process::exit(1);
        }
        store.commit(&BlockInfo { number, hash, parent_hash }, &mut changes).expect("commit");
        if applied >= warm {
            timings.push(spent);
        }
        applied += 1;
    }
    let total: u64 = timings.iter().sum();
    let mean = if timings.is_empty() { 0.0 } else { total as f64 / timings.len() as f64 / 1e6 };
    timings.sort_unstable();
    let stats = state.stats();
    println!(
        "replay blocks {} timed {} apply_ms p50 {:.3} p90 {:.3} p99 {:.3} max {:.3} mean {:.3} total_ms {:.1}",
        applied,
        timings.len(),
        percentile(&timings, 0.5),
        percentile(&timings, 0.9),
        percentile(&timings, 0.99),
        percentile(&timings, 1.0),
        mean,
        total as f64 / 1e6
    );
    overlaps.sort_unstable();
    println!(
        "replay residual hashes {} page_reads {} changed_slots {} hashes_per_slot {:.2} feeds {} overlap_ms p50 {:.3} p99 {:.3}",
        tail_hashes,
        tail_reads,
        tail_slots,
        tail_hashes as f64 / tail_slots.max(1) as f64,
        feeds,
        percentile(&overlaps, 0.5),
        percentile(&overlaps, 0.99)
    );
    println!(
        "replay stats slots {} scanned {} hashed {} nodes {} memo_hits {} memo_misses {} prefetch_ms {} storage_ms {} account_ms {} hinted {} hint_ms {} lane_settle_ms {} account_lanes {}",
        stats.slots_refreshed,
        stats.leaves_scanned,
        stats.leaves_hashed,
        stats.nodes_hashed,
        stats.memo_hits,
        stats.memo_misses,
        stats.prefetch_nanos / 1_000_000,
        stats.storage_nanos / 1_000_000,
        stats.account_nanos / 1_000_000,
        stats.hinted_ranges,
        stats.hint_nanos / 1_000_000,
        stats.settle_nanos / 1_000_000,
        stats.account_lanes
    );
}

fn resident_megabytes() -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in text.lines() {
        if line.starts_with("VmRSS:") {
            let digits: String = line.chars().filter(|c| c.is_ascii_digit()).collect();
            return digits.parse::<u64>().unwrap_or(0) / 1024;
        }
    }
    0
}

struct Sendable(RootState);
unsafe impl Send for Sendable {}

fn shard_bounds(shard: usize, shards: usize) -> ([u8; 32], Option<[u8; 32]>) {
    let mut start = [0u8; 32];
    start[0] = (shard >> 8) as u8;
    start[1] = shard as u8;
    if shard + 1 == shards {
        return (start, None);
    }
    let mut end = [0u8; 32];
    end[0] = ((shard + 1) >> 8) as u8;
    end[1] = (shard + 1) as u8;
    (start, Some(end))
}

fn build_state(prefix: &str, overlay: &str, store: &mut Store, config: Config, threads: usize, block: u64) -> RootState {
    let started = Instant::now();
    if threads <= 1 || !config.eager_storage {
        let state = RootState::build(store, config, block).expect("build");
        println!("build single-thread wall {:.1}s", started.elapsed().as_secs_f64());
        return state;
    }
    let shards = 65536usize;
    let next = Arc::new(AtomicUsize::new(0));
    let slots = Arc::new(AtomicU64::new(0));
    let tries = Arc::new(AtomicU64::new(0));
    let mut workers = Vec::new();
    for index in 0..threads {
        let next = next.clone();
        let overlay = if overlay.is_empty() { String::new() } else { format!("{}.w{}", overlay, index) };
        let slots = slots.clone();
        let tries = tries.clone();
        let prefix = prefix.to_string();
        let mut worker_config = config;
        worker_config.arena_bytes = config.arena_bytes;
        workers.push(std::thread::spawn(move || {
            let mut store = open_store(&prefix, &overlay, 1 << 16);
            let mut state = RootState::empty(worker_config).expect("worker arena");
            loop {
                let shard = next.fetch_add(16, Ordering::Relaxed);
                if shard >= shards {
                    break;
                }
                let (start, _) = shard_bounds(shard, shards);
                let (_, end) = shard_bounds(shard + 15, shards);
                let built = state.build_storage_range(&mut store, &start, end.as_ref()).expect("storage shard");
                slots.fetch_add(built.slots, Ordering::Relaxed);
                tries.fetch_add(built.tries, Ordering::Relaxed);
            }
            Sendable(state)
        }));
    }
    let mut state = RootState::empty(config).expect("arena");
    let account_started = Instant::now();
    state.build_accounts(store, block).expect("accounts");
    println!(
        "build accounts wall {:.1}s count {} depth {}",
        account_started.elapsed().as_secs_f64(),
        state.account_trie().count,
        state.account_trie().depth
    );
    std::io::stdout().flush().unwrap();
    let mut parts = Vec::new();
    for worker in workers {
        parts.push(worker.join().expect("worker").0);
    }
    println!(
        "build storage wall {:.1}s tries {} slots {} threads {}",
        started.elapsed().as_secs_f64(),
        tries.load(Ordering::Relaxed),
        slots.load(Ordering::Relaxed),
        threads
    );
    let mut need = state.arena_used();
    for part in parts.iter() {
        need += part.arena_used();
    }
    println!("build arena need_mb {} capacity_mb {}", need >> 20, config.arena_bytes >> 20);
    std::io::stdout().flush().unwrap();
    let absorb_started = Instant::now();
    for part in parts.iter() {
        state.absorb_storage(part).expect("absorb");
    }
    drop(parts);
    println!("build absorb wall {:.1}s total wall {:.1}s", absorb_started.elapsed().as_secs_f64(), started.elapsed().as_secs_f64());
    state
}

fn warm_pool(store: &mut Store) {
    let started = Instant::now();
    let mut contracts: Vec<[u8; 32]> = Vec::new();
    let mut leaves = 0u64;
    store
        .scan_accounts(&ZERO, None, |key, value| {
            if value.storage_root != EMPTY_STORAGE_ROOT {
                contracts.push(*key);
            }
            leaves += 1;
            true
        })
        .expect("warm accounts");
    for key in contracts.iter() {
        store
            .scan_storage(key, &ZERO, None, |_, _| {
                leaves += 1;
                true
            })
            .expect("warm storage");
    }
    println!("pool warm pass leaves {} wall {:.1}s", leaves, started.elapsed().as_secs_f64());
}

fn report_state(label: &str, state: &RootState) {
    println!(
        "{} root 0x{} block {} account_depth {} account_count {} tracked_storage_tries {} arena_used_mb {} rss_mb {}",
        label,
        hex(&state.root()),
        state.block(),
        state.account_trie().depth,
        state.account_trie().count,
        state.tracked_storage_tries(),
        state.arena_used() >> 20,
        resident_megabytes()
    );
    std::io::stdout().flush().unwrap();
}

fn trimmed(bytes: &[u8; 32]) -> &[u8] {
    let mut skip = 0usize;
    while skip < 32 && bytes[skip] == 0 {
        skip += 1;
    }
    &bytes[skip..32]
}

fn oracle_account_leaf(out: &mut Vec<u8>, value: &AccountValue) {
    out.clear();
    let balance = value.balance.to_be_bytes();
    let marker = rlp::begin_list(out);
    rlp::encode_u64(out, value.nonce);
    rlp::encode_bytes(out, trimmed(&balance));
    rlp::encode_bytes(out, value.storage_root.as_slice());
    rlp::encode_bytes(out, value.code_hash.as_slice());
    rlp::end_list(out, marker);
}

fn oracle_slot_leaf(out: &mut Vec<u8>, value: U256) {
    out.clear();
    let bytes = value.to_be_bytes();
    rlp::encode_bytes(out, trimmed(&bytes));
}

fn oracle_storage_root(store: &mut Store, account: &[u8; 32], changes: &[(([u8; 32]), U256)]) -> [u8; 32] {
    let mut builder = HashBuilder::new();
    let mut leaf = Vec::new();
    let mut at = 0usize;
    store
        .scan_storage(account, &ZERO, None, |key, value| {
            while at < changes.len() && changes[at].0 < *key {
                if !changes[at].1.is_zero() {
                    oracle_slot_leaf(&mut leaf, changes[at].1);
                    builder.add_leaf(changes[at].0.as_slice(), leaf.as_slice()).unwrap();
                }
                at += 1;
            }
            let mut current = value;
            if at < changes.len() && changes[at].0 == *key {
                current = changes[at].1;
                at += 1;
            }
            if !current.is_zero() {
                oracle_slot_leaf(&mut leaf, current);
                builder.add_leaf(key.as_slice(), leaf.as_slice()).unwrap();
            }
            true
        })
        .expect("oracle storage scan");
    while at < changes.len() {
        if !changes[at].1.is_zero() {
            oracle_slot_leaf(&mut leaf, changes[at].1);
            builder.add_leaf(changes[at].0.as_slice(), leaf.as_slice()).unwrap();
        }
        at += 1;
    }
    builder.root()
}

fn oracle_verify(store: &mut Store, changes: &ChangeSet, root: &[u8; 32]) -> bool {
    let started = Instant::now();
    let mut ok = true;
    let mut checked = 0usize;
    let mut at = 0usize;
    while at < changes.slots.len() {
        let account = changes.slots[at].account_key;
        let mut group = Vec::new();
        while at < changes.slots.len() && changes.slots[at].account_key == account {
            group.push((changes.slots[at].slot_key, changes.slots[at].value));
            at += 1;
        }
        let claimed = match changes.accounts.binary_search_by(|probe| probe.key.cmp(&account)) {
            Ok(found) => changes.accounts[found].value.map(|value| value.storage_root),
            Err(_) => store.account_hashed(&account).expect("account").map(|value| value.storage_root),
        };
        if let Some(claimed) = claimed {
            let expected = oracle_storage_root(store, &account, group.as_slice());
            if expected != claimed {
                println!("oracle storage mismatch account 0x{} expected 0x{} claimed 0x{}", hex(&account), hex(&expected), hex(&claimed));
                ok = false;
            }
            checked += 1;
        }
    }
    let mut builder = HashBuilder::new();
    let mut leaf = Vec::new();
    let accounts = &changes.accounts;
    let mut index = 0usize;
    let mut leaves = 0u64;
    store
        .scan_accounts(&ZERO, None, |key, value| {
            while index < accounts.len() && accounts[index].key < *key {
                if let Some(fresh) = &accounts[index].value {
                    oracle_account_leaf(&mut leaf, fresh);
                    builder.add_leaf(accounts[index].key.as_slice(), leaf.as_slice()).unwrap();
                    leaves += 1;
                }
                index += 1;
            }
            if index < accounts.len() && accounts[index].key == *key {
                if let Some(fresh) = &accounts[index].value {
                    oracle_account_leaf(&mut leaf, fresh);
                    builder.add_leaf(key.as_slice(), leaf.as_slice()).unwrap();
                    leaves += 1;
                }
                index += 1;
            } else {
                oracle_account_leaf(&mut leaf, value);
                builder.add_leaf(key.as_slice(), leaf.as_slice()).unwrap();
                leaves += 1;
            }
            true
        })
        .expect("oracle account scan");
    while index < accounts.len() {
        if let Some(fresh) = &accounts[index].value {
            oracle_account_leaf(&mut leaf, fresh);
            builder.add_leaf(accounts[index].key.as_slice(), leaf.as_slice()).unwrap();
            leaves += 1;
        }
        index += 1;
    }
    let expected = builder.root();
    if expected != *root {
        println!("oracle state root mismatch expected 0x{} got 0x{}", hex(&expected), hex(root));
        ok = false;
    }
    println!(
        "oracle full recompute {} storage_tries {} account_leaves {} wall {:.1}s",
        if ok { "match" } else { "MISMATCH" },
        checked,
        leaves,
        started.elapsed().as_secs_f64()
    );
    std::io::stdout().flush().unwrap();
    ok
}

struct Timings {
    apply: Vec<f64>,
    reads: Vec<f64>,
    commits: Vec<f64>,
    accounts: Vec<f64>,
    slots: Vec<f64>,
    tries: Vec<f64>,
    leaves: Vec<f64>,
    nodes: Vec<f64>,
    root_hashes: Vec<f64>,
    root_reads: Vec<f64>,
    overlap: Vec<f64>,
    last_feed: Vec<f64>,
    tail_storage: Vec<f64>,
    tail_account: Vec<f64>,
}

fn quantile(values: &Vec<f64>, q: f64) -> f64 {
    if values.len() == 0 {
        return 0.0;
    }
    let mut sorted = values.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    sorted[((sorted.len() - 1) as f64 * q).round() as usize]
}

fn line(label: &str, unit: &str, values: &Vec<f64>) {
    println!(
        "{:<26} p50 {:>10.3} p90 {:>10.3} p99 {:>10.3} max {:>10.3} {}",
        label,
        quantile(values, 0.5),
        quantile(values, 0.9),
        quantile(values, 0.99),
        quantile(values, 1.0),
        unit
    );
}

impl Timings {
    fn new() -> Timings {
        Timings {
            apply: Vec::new(),
            reads: Vec::new(),
            commits: Vec::new(),
            accounts: Vec::new(),
            slots: Vec::new(),
            tries: Vec::new(),
            leaves: Vec::new(),
            nodes: Vec::new(),
            root_hashes: Vec::new(),
            root_reads: Vec::new(),
            overlap: Vec::new(),
            last_feed: Vec::new(),
            tail_storage: Vec::new(),
            tail_account: Vec::new(),
        }
    }

    fn report(&self, label: &str) {
        println!("== {} blocks {}", label, self.apply.len());
        line("changed accounts", "", &self.accounts);
        line("changed slots", "", &self.slots);
        line("touched storage tries", "", &self.tries);
        line("leaves hashed", "", &self.leaves);
        line("branch nodes hashed", "", &self.nodes);
        line("root hashes after last tx", "", &self.root_hashes);
        line("page reads after last tx", "", &self.root_reads);
        if self.overlap.len() > 0 {
            line("feeds during exec", "ms", &self.overlap);
            line("last feed", "ms", &self.last_feed);
            line("storage tries after last tx", "ms", &self.tail_storage);
            line("account trie after last tx", "ms", &self.tail_account);
        }
        line("apply latency", "ms", &self.apply);
        if self.reads.len() > 0 {
            line("pre-read (exec stand-in)", "ms", &self.reads);
        }
        if self.commits.len() > 0 {
            line("coil commit", "ms", &self.commits);
        }
        std::io::stdout().flush().unwrap();
    }
}

fn root_hashes(state: &RootState) -> u64 {
    let stats = state.stats();
    stats.leaves_hashed + stats.nodes_hashed + stats.cell_nodes_hashed
}

fn split_feeds(changes: &ChangeSet, feeds: usize, last: u64) -> Vec<ChangeSet> {
    let mut parts: Vec<ChangeSet> = Vec::new();
    while parts.len() < feeds {
        parts.push(ChangeSet::new());
    }
    let pick = |key: &[u8; 32]| -> usize {
        let mut word = [0u8; 8];
        word.copy_from_slice(&key[0..8]);
        let roll = mix(u64::from_le_bytes(word));
        if feeds < 2 || roll % 100 < last {
            feeds - 1
        } else {
            ((roll / 100) % (feeds as u64 - 1)) as usize
        }
    };
    let mut owner: HashMap<[u8; 32], usize> = HashMap::default();
    for change in changes.accounts.iter() {
        let part = pick(&change.key);
        owner.insert(change.key, part);
        parts[part].accounts.push(*change);
    }
    for change in changes.slots.iter() {
        let mut part = pick(&change.slot_key);
        if let Some(first) = owner.get(&change.account_key) {
            part = part.max(*first);
        }
        parts[part].slots.push(*change);
    }
    parts
}

fn timed_root(state: &mut RootState, store: &mut Store, changes: &mut ChangeSet, block: u64, timings: &mut Timings, feeds: usize, last: u64) -> [u8; 32] {
    if feeds < 2 {
        return timed_apply(state, store, changes, block, timings);
    }
    changes.seal().unwrap();
    let accounts = changes.accounts.len();
    let slots = changes.slots.len();
    let mut parts = split_feeds(changes, feeds, last);
    state.reset_stats();
    let started = Instant::now();
    let mut index = 0usize;
    while index + 1 < parts.len() {
        state.feed(store, &mut parts[index]).expect("feed");
        index += 1;
    }
    timings.overlap.push(started.elapsed().as_secs_f64() * 1000.0);
    let hashes = root_hashes(state);
    let reads = store.stats().page_reads;
    let marks = state.stats();
    let tail = Instant::now();
    state.feed(store, &mut parts[index]).expect("last feed");
    timings.last_feed.push(tail.elapsed().as_secs_f64() * 1000.0);
    let root = state.apply(store, changes, block).expect("finish");
    timings.apply.push(tail.elapsed().as_secs_f64() * 1000.0);
    timings.root_hashes.push((root_hashes(state) - hashes) as f64);
    timings.root_reads.push((store.stats().page_reads - reads) as f64);
    let stats = state.stats();
    timings.tail_storage.push((stats.storage_nanos - marks.storage_nanos) as f64 / 1e6);
    timings.tail_account.push((stats.account_nanos - marks.account_nanos) as f64 / 1e6);
    timings.accounts.push(accounts as f64);
    timings.slots.push(slots as f64);
    timings.tries.push(stats.storage_tries as f64);
    timings.leaves.push(stats.leaves_hashed as f64);
    timings.nodes.push((stats.nodes_hashed + stats.cell_nodes_hashed) as f64);
    root
}

fn timed_apply(state: &mut RootState, store: &mut Store, changes: &mut ChangeSet, block: u64, timings: &mut Timings) -> [u8; 32] {
    changes.seal().unwrap();
    let accounts = changes.accounts.len();
    let slots = changes.slots.len();
    state.reset_stats();
    let reads = store.stats().page_reads;
    let started = Instant::now();
    let root = state.apply(store, changes, block).expect("apply");
    timings.apply.push(started.elapsed().as_secs_f64() * 1000.0);
    timings.root_hashes.push(root_hashes(state) as f64);
    timings.root_reads.push((store.stats().page_reads - reads) as f64);
    let stats = state.stats();
    timings.accounts.push(accounts as f64);
    timings.slots.push(slots as f64);
    timings.tries.push(stats.storage_tries as f64);
    timings.leaves.push(stats.leaves_hashed as f64);
    timings.nodes.push(stats.nodes_hashed as f64);
    root
}

fn commit(store: &mut Store, changes: &mut ChangeSet, block: u64) {
    let mut hash = [0u8; 32];
    hash[0..8].copy_from_slice(&block.to_le_bytes());
    store.commit(&BlockInfo { number: block, hash, parent_hash: ZERO }, changes).expect("commit");
}

fn synth(args: &Args) {
    let prefix = args.text("out", "");
    let accounts = args.number("accounts", 1_000_000);
    let contracts = args.number("contracts", 2_000);
    let total_slots = args.number("slots", 2_000_000);
    let blocks = args.number("blocks", 100);
    let block_accounts = args.number("block-accounts", 5_000);
    let block_slots = args.number("block-slots", 20_000);
    let verify = args.number("verify", 3);
    let threads = args.number("threads", 1) as usize;
    let reuse = args.number("reuse", 0) == 1;
    let config = root_config(args);
    let mut coil_config = store_config((args.number("pool-gb", 8) as usize) << 18);
    let mut bits = 8u8;
    while (1500u64 << bits) < accounts * 90 {
        bits += 1;
    }
    coil_config.account_bits = bits;
    coil_config.small_bits = 12;
    coil_config.checkpoint_dirty_pages = 0;
    let mut store = Store::create(prefix.as_bytes(), coil_config).expect("open");
    let mut rng = Rng(args.number("seed", 7));
    let mut sizes: Vec<u64> = Vec::new();
    let mut weight = 0.0f64;
    for contract in 0..contracts {
        weight += 1.0 / (contract as f64 + 1.0);
    }
    for contract in 0..contracts {
        sizes.push(1 + (total_slots as f64 / weight / (contract as f64 + 1.0)) as u64);
    }
    let mut block = store.head().number;
    let mut changes = ChangeSet::new();
    if !reuse {
        warm_pool(&mut store);
        let started = Instant::now();
        let mut at = 0u64;
        while at < accounts {
            changes.clear();
            let end = if at + 200_000 < accounts { at + 200_000 } else { accounts };
            while at < end {
                let mut value = AccountValue::empty();
                value.nonce = rng.below(1000);
                value.balance = rng.word();
                changes.set_account_hashed(&derived_key(1, at), &value);
                at += 1;
            }
            block += 1;
            commit(&mut store, &mut changes, block);
        }
        println!("synth accounts {} loaded wall {:.1}s", accounts, started.elapsed().as_secs_f64());
        std::io::stdout().flush().unwrap();
        let started = Instant::now();
        let mut pending = 0u64;
        changes.clear();
        for contract in 0..contracts {
            let account = derived_key(1, contract);
            let mut slot = 0u64;
            while slot < sizes[contract as usize] {
                changes.set_slot_hashed(&account, &derived_key(1000 + contract, slot), rng.word());
                slot += 1;
                pending += 1;
                if pending == 500_000 {
                    block += 1;
                    commit(&mut store, &mut changes, block);
                    changes.clear();
                    pending = 0;
                }
            }
        }
        block += 1;
        commit(&mut store, &mut changes, block);
        println!("synth slots loaded wall {:.1}s", started.elapsed().as_secs_f64());
        std::io::stdout().flush().unwrap();
        let started = Instant::now();
        let mut lazy = config;
        lazy.eager_storage = false;
        lazy.arena_bytes = 1 << 30;
        let mut scratch = RootState::empty(lazy).expect("scratch");
        changes.clear();
        for contract in 0..contracts {
            let account = derived_key(1, contract);
            let root = scratch.warm_storage(&mut store, &account).expect("warm");
            let mut value = store.account_hashed(&account).expect("read").expect("contract exists");
            value.storage_root = root;
            changes.set_account_hashed(&account, &value);
        }
        block += 1;
        commit(&mut store, &mut changes, block);
        store.checkpoint().expect("checkpoint");
        println!("synth storage roots patched wall {:.1}s", started.elapsed().as_secs_f64());
        std::io::stdout().flush().unwrap();
    }
    store.checkpoint().expect("checkpoint");
    let mut state = build_state(&prefix, "", &mut store, config, threads, block);
    report_state("built", &state);
    let started = Instant::now();
    state.save(prefix.as_bytes()).expect("save");
    let saved = started.elapsed().as_secs_f64();
    let started = Instant::now();
    let loaded = RootState::load(prefix.as_bytes(), config).expect("load");
    println!("snapshot save {:.2}s load {:.2}s roots_equal {}", saved, started.elapsed().as_secs_f64(), loaded.root() == state.root());
    drop(loaded);
    if args.number("warm", 0) == 1 {
        warm_pool(&mut store);
    }
    let mut timings = Timings::new();
    let mut created = accounts + args.number("seed", 7) * 100_000_000;
    let mut all_ok = true;
    for round in 0..blocks {
        changes.clear();
        let mut index = 0u64;
        while index < block_accounts {
            let choice = rng.below(100);
            let mut value = AccountValue::empty();
            value.nonce = rng.below(1 << 30);
            value.balance = rng.word();
            if choice < 10 {
                changes.set_account_hashed(&derived_key(1, created), &value);
                created += 1;
            } else if choice < 13 {
                changes.delete_account_hashed(&derived_key(1, contracts + rng.below(accounts - contracts)));
            } else {
                changes.set_account_hashed(&derived_key(1, contracts + rng.below(accounts - contracts)), &value);
            }
            index += 1;
        }
        index = 0;
        while index < block_slots {
            let skew = rng.below(contracts);
            let contract = rng.below(skew + 1);
            let account = derived_key(1, contract);
            let size = sizes[contract as usize];
            let choice = rng.below(100);
            if choice < 30 {
                changes.set_slot_hashed(&account, &derived_key(1000 + contract, size), rng.word());
                sizes[contract as usize] = size + 1;
            } else if choice < 40 {
                changes.set_slot_hashed(&account, &derived_key(1000 + contract, rng.below(size)), U256::ZERO);
            } else {
                changes.set_slot_hashed(&account, &derived_key(1000 + contract, rng.below(size)), rng.word());
            }
            index += 1;
        }
        block += 1;
        changes.seal().unwrap();
        let read_started = Instant::now();
        for change in changes.accounts.iter() {
            store.account_hashed(&change.key).expect("pre-read");
        }
        for change in changes.slots.iter() {
            store.storage_hashed(&change.account_key, &change.slot_key).expect("pre-read");
        }
        timings.reads.push(read_started.elapsed().as_secs_f64() * 1000.0);
        let root = timed_apply(&mut state, &mut store, &mut changes, block, &mut timings);
        if round < verify {
            all_ok = oracle_verify(&mut store, &changes, &root) && all_ok;
        }
        let started = Instant::now();
        commit(&mut store, &mut changes, block);
        timings.commits.push(started.elapsed().as_secs_f64() * 1000.0);
    }
    timings.report("synthetic blocks (apply then commit)");
    report_state("after blocks", &state);
    store.checkpoint().expect("checkpoint");
    let mut rebuilt_config = config;
    rebuilt_config.account_hint = 0;
    let rebuilt = build_state(&prefix, "", &mut store, rebuilt_config, threads, block);
    let same = rebuilt.root() == state.root();
    println!("rebuild from leaves equals incremental root: {}", same);
    println!("RESULT {}", if same && all_ok { "ok" } else { "FAILED" });
    if !(same && all_ok) {
        std::process::exit(1);
    }
}

struct KeyBlock {
    accounts: Vec<[u8; 20]>,
    slots: Vec<([u8; 20], [u8; 32])>,
}

fn load_keys(path: &str, split: u64, merge: u64) -> Vec<KeyBlock> {
    let file = std::fs::File::open(path).expect("keys file");
    let mut raw: Vec<KeyBlock> = Vec::new();
    for text in std::io::BufReader::new(file).lines() {
        let text = text.unwrap();
        let mut parts = text.split_whitespace();
        match parts.next() {
            Some("B") => raw.push(KeyBlock { accounts: Vec::new(), slots: Vec::new() }),
            Some("A") => {
                let mut address = [0u8; 20];
                unhex(parts.next().unwrap(), &mut address);
                raw.last_mut().unwrap().accounts.push(address);
            }
            Some("S") => {
                let mut address = [0u8; 20];
                let mut slot = [0u8; 32];
                unhex(parts.next().unwrap(), &mut address);
                unhex(parts.next().unwrap(), &mut slot);
                raw.last_mut().unwrap().slots.push((address, slot));
            }
            _ => {}
        }
    }
    let mut merged: Vec<KeyBlock> = Vec::new();
    for (index, block) in raw.into_iter().enumerate() {
        if index as u64 % merge == 0 {
            merged.push(KeyBlock { accounts: Vec::new(), slots: Vec::new() });
        }
        let target = merged.last_mut().unwrap();
        target.accounts.extend(block.accounts);
        target.slots.extend(block.slots);
    }
    if split <= 1 {
        return merged;
    }
    let mut out = Vec::new();
    for block in merged {
        for part in 0..split {
            let mut piece = KeyBlock { accounts: Vec::new(), slots: Vec::new() };
            for (index, address) in block.accounts.iter().enumerate() {
                if (mix(index as u64) % split) == part {
                    piece.accounts.push(*address);
                }
            }
            for (address, slot) in block.slots.iter() {
                let mut word = [0u8; 8];
                word.copy_from_slice(&address[0..8]);
                if (mix(u64::from_le_bytes(word)) % split) == part {
                    piece.slots.push((*address, *slot));
                }
            }
            out.push(piece);
        }
    }
    out
}

fn bench(args: &Args) {
    let prefix = args.text("store", "");
    let blocks = args.number("blocks", 100) as usize;
    let verify = args.number("verify", 2) as usize;
    let threads = args.number("threads", 1) as usize;
    let do_commit = args.number("commit", 0) == 1;
    let write_percent = args.number("write-percent", 100);
    let feeds = args.number("feeds", 0) as usize;
    let last = args.number("last-percent", 100 / feeds.max(1) as u64);
    let config = root_config(args);
    let overlay = args.text("overlay", "");
    let mut store = open_store(&prefix, &overlay, (args.number("pool-gb", 8) as usize) << 18);
    let head = store.head();
    println!("store head {} hash 0x{} account_buckets {}", head.number, hex(&head.hash), store.account_buckets());
    let mut state = if args.number("load", 0) == 1 {
        let started = Instant::now();
        let state = RootState::load(args.text("snapshot", &prefix).as_bytes(), config).expect("load snapshot");
        println!("snapshot load {:.2}s", started.elapsed().as_secs_f64());
        state
    } else {
        build_state(&prefix, &overlay, &mut store, config, threads, head.number)
    };
    report_state("built", &state);
    let stats = state.stats();
    println!("build stats leaves_hashed {} nodes_hashed {} fills {}", stats.leaves_hashed, stats.nodes_hashed, stats.fills);
    let expected = args.text("expected", "");
    let mut all_ok = true;
    if expected.len() > 0 {
        let mut wanted = [0u8; 32];
        unhex(&expected, &mut wanted);
        let same = wanted == state.root();
        println!("frontier root equals header state root: {}", same);
        all_ok = same;
    }
    if args.number("save", 0) == 1 {
        let started = Instant::now();
        state.save(args.text("snapshot", &prefix).as_bytes()).expect("save");
        println!("snapshot save {:.2}s", started.elapsed().as_secs_f64());
    }
    let keys = load_keys(&args.text("keys", ""), args.number("split", 1), args.number("merge", 1));
    let base_root = state.root();
    let mut rng = Rng(args.number("seed", 11));
    let mut forward = Timings::new();
    let mut backward = Timings::new();
    let mut changes = ChangeSet::new();
    let mut inverse = ChangeSet::new();
    let mut block = head.number;
    let mut warmed = 0usize;
    for (round, keys) in keys.iter().enumerate() {
        if round >= blocks {
            break;
        }
        changes.clear();
        let read_started = Instant::now();
        let mut olds: HashMap<[u8; 20], Option<AccountValue>> = HashMap::default();
        for address in keys.accounts.iter() {
            olds.insert(*address, store.account(address).expect("account"));
        }
        let mut old_slots: Vec<U256> = Vec::new();
        for (address, slot) in keys.slots.iter() {
            if !olds.contains_key(address) {
                olds.insert(*address, store.account(address).expect("account"));
            }
            old_slots.push(store.storage(address, slot).expect("slot"));
        }
        let read_ms = read_started.elapsed().as_secs_f64() * 1000.0;
        if !config.eager_storage || args.number("load", 0) == 1 {
            for (address, _) in keys.slots.iter() {
                let key = keccak::keccak256_20(address);
                if state.storage_trie(&key).is_none() {
                    state.warm_storage(&mut store, &key).expect("warm");
                    warmed += 1;
                }
            }
        }
        let mut written: HashMap<[u8; 20], bool> = HashMap::default();
        for (index, (address, slot)) in keys.slots.iter().enumerate() {
            if rng.below(100) >= write_percent {
                continue;
            }
            let fresh = if !old_slots[index].is_zero() && rng.below(10) == 0 { U256::ZERO } else { rng.word() };
            changes.set_slot(address, slot, fresh);
            written.insert(*address, true);
        }
        for (address, old) in olds.iter() {
            match old {
                Some(value) => {
                    if rng.below(100) < write_percent {
                        let mut fresh = *value;
                        fresh.nonce += 1;
                        changes.set_account(address, &fresh);
                    }
                }
                None => {
                    if written.contains_key(address) || rng.below(2) == 0 {
                        let mut fresh = AccountValue::empty();
                        fresh.nonce = 1;
                        changes.set_account(address, &fresh);
                    }
                }
            }
        }
        block += 1;
        let before_root = state.root();
        let root = timed_root(&mut state, &mut store, &mut changes, block, &mut forward, feeds, last);
        forward.reads.push(read_ms);
        if round < verify {
            all_ok = oracle_verify(&mut store, &changes, &root) && all_ok;
        }
        if do_commit {
            let started = Instant::now();
            commit(&mut store, &mut changes, block);
            forward.commits.push(started.elapsed().as_secs_f64() * 1000.0);
            continue;
        }
        inverse.clear();
        let mut wrong_roots = 0usize;
        for change in changes.accounts.iter() {
            match store.account_hashed(&change.key).expect("old account") {
                Some(old) => {
                    let mut scrambled = old;
                    scrambled.storage_root = EMPTY_STORAGE_ROOT;
                    inverse.set_account_hashed(&change.key, &scrambled);
                }
                None => inverse.delete_account_hashed(&change.key),
            }
        }
        for change in changes.slots.iter() {
            let exists = store.account_hashed(&change.account_key).expect("old account").is_some();
            let old = if exists { store.storage_hashed(&change.account_key, &change.slot_key).expect("old slot") } else { U256::ZERO };
            inverse.set_slot_hashed(&change.account_key, &change.slot_key, old);
        }
        block -= 1;
        let restored = timed_root(&mut state, &mut store, &mut inverse, block, &mut backward, feeds, last);
        for change in inverse.accounts.iter() {
            if let (Some(value), Some(old)) = (change.value, store.account_hashed(&change.key).expect("old account")) {
                if value.storage_root != old.storage_root {
                    wrong_roots += 1;
                }
            }
        }
        if restored != before_root || restored != base_root || wrong_roots != 0 {
            println!("revert mismatch at round {} wrong storage roots {}", round, wrong_roots);
            all_ok = false;
        }
    }
    forward.report(if do_commit { "blocks (apply then commit)" } else { "blocks forward (apply, no commit)" });
    if !do_commit {
        backward.report("blocks inverse (apply of pre-images, root must return to base)");
    }
    report_state("after blocks", &state);
    let stream = state.stream_stats();
    println!(
        "stream feeds {} folds {} fed_slots {} fed_accounts {} reconciled {} regrown {} fold_ms {} finish_ms {}",
        stream.feeds,
        stream.folds,
        stream.fed_slots,
        stream.fed_accounts,
        stream.reconciled,
        stream.regrown,
        stream.fold_nanos / 1_000_000,
        stream.finish_nanos / 1_000_000
    );
    println!("lazily warmed storage tries {}", warmed);
    println!("RESULT {}", if all_ok { "ok" } else { "FAILED" });
    if !all_ok {
        std::process::exit(1);
    }
}

fn micro(args: &Args) {
    let rounds = args.number("rounds", 2_000_000);
    let input = [0x5au8; 100];
    let started = Instant::now();
    let mut sink = 0u8;
    for round in 0..rounds {
        let mut data = input;
        data[0] = round as u8;
        sink ^= keccak::keccak256(data.as_slice())[0];
    }
    println!("keccak256 100B {:.0} ns each ({})", started.elapsed().as_secs_f64() * 1e9 / rounds as f64, sink);
    let big = [0x5au8; 532];
    let started = Instant::now();
    for round in 0..rounds / 4 {
        let mut data = big;
        data[0] = round as u8;
        sink ^= keccak::keccak256(data.as_slice())[0];
    }
    println!("keccak256 532B {:.0} ns each ({})", started.elapsed().as_secs_f64() * 1e9 / (rounds / 4) as f64, sink);
    let mut keys: Vec<[u8; 32]> = (0..rounds).map(|index| derived_key(9, index)).collect();
    keys.sort();
    let mut builder = HashBuilder::new();
    let started = Instant::now();
    for key in keys.iter() {
        builder.add_leaf(key.as_slice(), &input[0..70]).unwrap();
    }
    let root = builder.root();
    println!("hash builder 70B leaves {:.0} ns per leaf ({})", started.elapsed().as_secs_f64() * 1e9 / rounds as f64, root[0]);
    let prefix = args.text("store", "");
    if prefix.len() > 0 {
        let mut store = open_store(&prefix, &args.text("overlay", ""), 1 << 19);
        for pass in 0..2 {
            let started = Instant::now();
            let mut count = 0u64;
            store.scan_accounts(&ZERO, None, |_, _| { count += 1; true }).unwrap();
            println!("scan_accounts pass {} {:.0} ns per leaf count {}", pass, started.elapsed().as_secs_f64() * 1e9 / count as f64, count);
        }
        let mut rng = Rng(5);
        let started = Instant::now();
        let mut seen = 0u64;
        for _ in 0..200_000 {
            let mut start = derived_key(77, rng.next());
            start[3] = 0; 
            let mut end = start;
            end[2] = end[2].wrapping_add(1);
            if end[2] == 0 { continue; }
            for index in 3..32 { start[index] = 0; end[index] = 0; }
            store.scan_accounts(&start, Some(&end), |_, _| { seen += 1; true }).unwrap();
        }
        println!("scan_accounts ranged {:.0} ns per call, {:.1} leaves per call", started.elapsed().as_secs_f64() * 1e9 / 200_000.0, seen as f64 / 200_000.0);
        for contract in [0u64, 0, 1500, 1500] {
            let account = derived_key(1, contract);
            let mut rng = Rng(6);
            let started = Instant::now();
            seen = 0;
            for _ in 0..200_000 {
                let mut start = derived_key(78, rng.next() % 20_000);
                let mut end = start;
                end[2] = end[2].wrapping_add(1);
                if end[2] == 0 { continue; }
                for index in 3..32 { start[index] = 0; end[index] = 0; }
                store.scan_storage(&account, &start, Some(&end), |_, _| { seen += 1; true }).unwrap();
            }
            println!("scan_storage contract {} ranged {:.0} ns per call, {:.2} leaves per call", contract, started.elapsed().as_secs_f64() * 1e9 / 200_000.0, seen as f64 / 200_000.0);
            let started = Instant::now();
            let mut sum = 0u64;
            for _ in 0..200_000 {
                let key = derived_key(78, rng.next() % 20_000);
                sum += store.storage_hashed(&account, &key).unwrap().0[0];
            }
            println!("storage_hashed contract {} {:.0} ns per call ({})", contract, started.elapsed().as_secs_f64() * 1e9 / 200_000.0, sum);
        }
    }
}

fn open_probe(args: &Args) {
    let prefix = args.text("store", "");
    let mut store = open_store(&prefix, &args.text("overlay", ""), (args.number("pool-gb", 1) as usize) << 18);
    let head = store.head();
    println!("head {} hash 0x{} lsn {} checkpoint {} account_buckets {}", head.number, hex(&head.hash), store.lsn(), store.checkpoint_lsn(), store.account_buckets());
    let mut rng = Rng(args.number("seed", 3));
    let probes = args.number("probes", 10_000);
    let started = Instant::now();
    let mut found = 0u64;
    let mut code_bytes = 0u64;
    let mut code = Vec::new();
    for _ in 0..probes {
        let start = rng.bytes32();
        let mut hit: Option<AccountValue> = None;
        store.scan_accounts(&start, None, |_, value| { hit = Some(*value); false }).unwrap();
        if let Some(value) = hit {
            found += 1;
            if value.code_hash != coil::EMPTY_CODE_HASH {
                assert!(store.code(&value.code_hash, &mut code).unwrap());
                assert!(keccak::keccak256(code.as_slice()) == value.code_hash);
                code_bytes += code.len() as u64;
            }
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    println!("probes {} found {} code_bytes {} {:.1} us per probe", probes, found, code_bytes, elapsed * 1e6 / probes as f64);
    let stats = store.stats();
    println!("page_reads {} code_reads {} pages {}", stats.page_reads, stats.code_reads, store.allocated_pages().expect("invalid page accounting"));
}

fn main() {
    let (mode, args) = Args::parse();
    if mode == "synth" {
        synth(&args);
    } else if mode == "bench" {
        bench(&args);
    } else if mode == "replay" {
        replay(&args);
    } else if mode == "micro" {
        micro(&args);
    } else if mode == "open" {
        open_probe(&args);
    } else if mode == "index" {
        let started = Instant::now();
        let count = Store::index_code(args.text("store", "").as_bytes()).expect("index code");
        println!("indexed {} codes in {:.1}s", count, started.elapsed().as_secs_f64());
    } else {
        eprintln!("usage: rootd_driver synth|bench --flag value ...");
        std::process::exit(2);
    }
}
