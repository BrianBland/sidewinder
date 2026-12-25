use coil::Store;
use elnet::node::FIRST_RELAYED_ID;
use elnet::tail::Tail;
use elnet::{Config, Event, Node};
use import::{Hand, Shared};
use rootd::RootState;
use snap::sync::{Engine, Pivot, Ticket, LANE_MAIN};
use snap::work::{Done, Job, Worker};
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn unhex32(text: &str) -> [u8; 32] {
    let text = text.trim_start_matches("0x");
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).expect("hex");
    }
    out
}

fn now_ms() -> u64 {
    sys::time::monotonic_nanos() / 1_000_000
}

fn unix_seconds() -> u64 {
    sys::time::realtime_nanos() / 1_000_000_000
}

struct Options {
    network: String,
    store: String,
    hash: Option<[u8; 32]>,
    peers: Vec<String>,
    target: usize,
    workers: usize,
    stores: usize,
    arena_gb: usize,
    pool_gb: usize,
    seconds: u64,
    lag: u64,
    timeout: u64,
    inflight: usize,
    blocks: u64,
    check: Option<[u8; 32]>,
    keep: bool,
}

struct Clock {
    began: u64,
    first_peer: u64,
    planned: u64,
    ranges: u64,
    finished: u64,
    opened: u64,
    planted: u64,
    replayed: u64,
    saved: u64,
    tail: u64,
}

struct TailFile {
    file: std::fs::File,
    blocks: u64,
    bytes: u64,
}

struct Kept {
    base: u64,
    top: u64,
    hash: [u8; 32],
    blocks: u64,
    bytes: u64,
}

fn stored_blocks(path: &str) -> Option<Kept> {
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let mut numbers: Vec<u64> = Vec::new();
    let mut top = 0u64;
    let mut hash = [0u8; 32];
    let mut head = [0u8; 52];
    let mut at = 0u64;
    while at < len {
        if len - at < 52 {
            return None;
        }
        file.seek(SeekFrom::Start(at)).ok()?;
        file.read_exact(&mut head).ok()?;
        let number = u64::from_le_bytes(head[0..8].try_into().ok()?);
        let mut size = 52u64;
        let mut part = 0usize;
        while part < 3 {
            size += u32::from_le_bytes(head[40 + 4 * part..44 + 4 * part].try_into().ok()?) as u64;
            part += 1;
        }
        if len - at < size {
            return None;
        }
        if numbers.is_empty() || number > top {
            top = number;
            hash.copy_from_slice(&head[8..40]);
        }
        numbers.push(number);
        at += size;
    }
    numbers.sort();
    let mut index = 0usize;
    while index < numbers.len() {
        if numbers[index] != numbers[0] + index as u64 {
            return None;
        }
        index += 1;
    }
    if numbers.is_empty() {
        return None;
    }
    Some(Kept { base: numbers[0], top, hash, blocks: numbers.len() as u64, bytes: len })
}

fn tail_step(node: &mut Node, tail: &mut Tail, out: &mut TailFile, now: u64) {
    tail.poll(now);
    for ask in tail.take_asks() {
        if !node.request(ask.peer, false, ask.code, ask.payload.as_slice()) {
            tail.peer_gone(ask.peer);
        }
    }
    for dropped in tail.take_drops() {
        println!("D\tpeer={}\t{}\t{:?}\tblocks", dropped.peer, if dropped.lied { "lied" } else { "late" }, dropped.fault);
        node.drop_peer(dropped.peer, dropped.lied);
    }
    for block in tail.take_blocks() {
        let mut head: Vec<u8> = Vec::with_capacity(52);
        head.extend_from_slice(&block.number.to_le_bytes());
        head.extend_from_slice(&block.hash);
        head.extend_from_slice(&(block.header.len() as u32).to_le_bytes());
        head.extend_from_slice(&(block.body.len() as u32).to_le_bytes());
        head.extend_from_slice(&(block.receipts.len() as u32).to_le_bytes());
        out.file.write_all(&head).expect("blocks");
        out.file.write_all(&block.header).expect("blocks");
        out.file.write_all(&block.body).expect("blocks");
        out.file.write_all(&block.receipts).expect("blocks");
        out.blocks += 1;
        out.bytes += (head.len() + block.header.len() + block.body.len() + block.receipts.len()) as u64;
    }
}

fn tail_reply(tail: &mut Tail, reply: &elnet::Reply) -> bool {
    if reply.snap {
        return false;
    }
    match snap::message::request_id_of(reply.data.as_slice()) {
        Ok(id) => {
            if tail.owns(id) {
                tail.reply(reply.peer, reply.code, reply.data.as_slice());
                true
            } else {
                false
            }
        }
        Err(_) => false,
    }
}

fn finish_tail(node: &mut Node, tail: &mut Tail, out: &mut TailFile, last: &Pivot) {
    tail.anchor(last.number, last.hash);
    for peer in node.peers().iter() {
        if peer.ready {
            tail.peer_ready(peer.id, peer.version);
        }
    }
    let mut seen = out.blocks;
    let mut moved = now_ms();
    loop {
        node.poll(5).expect("poll");
        let now = now_ms();
        for event in node.take_events() {
            match event {
                Event::Ready { peer } => {
                    if let Some(info) = node.peers().iter().find(|info| info.id == peer) {
                        tail.peer_ready(peer, info.version);
                    }
                }
                Event::Dropped { peer, .. } => tail.peer_gone(peer),
                _ => {}
            }
        }
        for reply in node.take_replies() {
            tail_reply(tail, &reply);
        }
        tail_step(node, tail, out, now);
        if out.blocks != seen {
            seen = out.blocks;
            moved = now;
        }
        if tail.done() {
            break;
        }
        if let Some(fault) = tail.fault() {
            println!("E\tblocks\t{:?}", fault);
            break;
        }
        if now - moved > 120_000 {
            println!("E\tblocks\tno block for two minutes\thave={}", out.blocks);
            break;
        }
    }
    out.file.sync_all().expect("blocks");
}

fn family(client: &[u8]) -> String {
    let text = String::from_utf8_lossy(client);
    let name = text.split('/').next().unwrap_or("");
    let mut out = String::new();
    for letter in name.chars().take(16) {
        out.push(if letter.is_ascii_alphanumeric() { letter.to_ascii_lowercase() } else { '_' });
    }
    out
}

fn newer_pivot(node: &Node, above: u64, lag: u64) -> Option<Pivot> {
    let mut votes: BTreeMap<(u64, [u8; 32]), usize> = BTreeMap::new();
    let mut ready = 0usize;
    for peer in node.peers().iter() {
        if !peer.ready || peer.snap == 0 {
            continue;
        }
        ready += 1;
        if peer.latest > above + lag && peer.latest_hash != [0u8; 32] {
            *votes.entry((peer.latest, peer.latest_hash)).or_insert(0) += 1;
        }
    }
    let needed = if ready >= 4 { 2 } else { 1 };
    let mut best: Option<(usize, Pivot)> = None;
    for ((number, hash), count) in votes.iter() {
        if *count >= needed && best.map_or(true, |found| found.0 < *count || (found.0 == *count && found.1.number < *number)) {
            best = Some((*count, Pivot { number: *number, hash: *hash }));
        }
    }
    best.map(|found| found.1)
}

fn first_pivot(node: &mut Node, options: &Options, clock: &mut Clock) -> Pivot {
    let mut last_report = now_ms();
    loop {
        node.poll(20).expect("poll");
        for event in node.take_events() {
            if let Event::Ready { .. } = event {
                if clock.first_peer == 0 {
                    clock.first_peer = now_ms();
                }
            }
        }
        let _ = node.take_replies();
        let ready = node.peers().iter().filter(|peer| peer.ready && peer.snap != 0).count();
        if ready >= 3 {
            if let Some(hash) = options.hash {
                let known = node.peers().iter().find(|peer| peer.latest_hash == hash).map(|peer| peer.latest);
                return Pivot { number: known.unwrap_or(0), hash };
            }
            if let Some(pivot) = newer_pivot(node, 0, 0) {
                return pivot;
            }
        }
        if now_ms() - last_report >= 5000 {
            last_report = now_ms();
            let stats = node.stats();
            println!("T\tt={}s\twaiting for peers\tpeers={}\tready={}\tdials={}\ttable={}", (last_report - clock.began) / 1000, stats.peers, ready, stats.dials, stats.table);
        }
        if options.seconds != 0 && now_ms() - clock.began > options.seconds * 1000 {
            println!("E\tno peers in time");
            std::process::exit(2);
        }
    }
}

struct Sums {
    verify_nanos: AtomicU64,
    store_nanos: AtomicU64,
    jobs: AtomicU64,
    tickets: AtomicU64,
}

fn ranges(node: &mut Node, shared: &Shared, engine: &mut Engine, options: &Options, clock: &mut Clock, sums: &Sums, tail: &mut Tail, tail_file: &mut TailFile) -> BTreeMap<String, u64> {
    let mut reasons: BTreeMap<String, u64> = BTreeMap::new();
    let mut clients: BTreeMap<u64, String> = BTreeMap::new();
    let (job_tx, job_rx) = mpsc::channel::<Job>();
    let job_rx = Arc::new(Mutex::new(job_rx));
    let (done_tx, done_rx) = mpsc::channel::<Done>();
    let (ack_tx, ack_rx) = mpsc::channel::<Result<u64, import::Error>>();
    let rules = engine.rules();
    std::thread::scope(|scope| {
        for _ in 0..options.workers {
            let job_rx = job_rx.clone();
            let done_tx = done_tx.clone();
            scope.spawn(move || {
                let mut worker = Worker::new(rules);
                loop {
                    let job = match job_rx.lock().expect("jobs").recv() {
                        Ok(job) => job,
                        Err(_) => return,
                    };
                    let began = sys::time::monotonic_nanos();
                    let done = job.run(&mut worker);
                    sums.verify_nanos.fetch_add(sys::time::monotonic_nanos() - began, Ordering::Relaxed);
                    sums.jobs.fetch_add(1, Ordering::Relaxed);
                    if done_tx.send(done).is_err() {
                        return;
                    }
                }
            });
        }
        let mut ticket_txs: Vec<mpsc::Sender<Ticket>> = Vec::new();
        for _ in 0..options.stores {
            let (ticket_tx, ticket_rx) = mpsc::channel::<Ticket>();
            ticket_txs.push(ticket_tx);
            let ack_tx = ack_tx.clone();
            scope.spawn(move || {
                let mut hand = Hand::new(shared, 64, 256);
                loop {
                    let ticket = match ticket_rx.recv() {
                        Ok(ticket) => ticket,
                        Err(_) => break,
                    };
                    let began = sys::time::monotonic_nanos();
                    let id = ticket.id;
                    let result = hand.apply(ticket.lane, ticket.order);
                    sums.store_nanos.fetch_add(sys::time::monotonic_nanos() - began, Ordering::Relaxed);
                    sums.tickets.fetch_add(1, Ordering::Relaxed);
                    let failed = result.is_err();
                    if ack_tx.send(result.map(|_| id)).is_err() || failed {
                        return;
                    }
                }
                if let Err(error) = hand.close() {
                    let _ = ack_tx.send(Err(error));
                }
            });
        }
        let mut pending: VecDeque<Ticket> = VecDeque::new();
        let mut outstanding = 0usize;
        let mut jobs_out = 0u64;
        let mut jobs_in = 0u64;
        let mut last_report = now_ms();
        let mut last_pivot = now_ms();
        let mut pivot_number = 0u64;
        let mut last_leaves = 0u64;
        loop {
            let busy = outstanding > 0 || jobs_out > jobs_in;
            node.poll(if busy { 1 } else { 10 }).expect("poll");
            let now = now_ms();
            for event in node.take_events() {
                match event {
                    Event::Hello { peer, client_id, .. } => {
                        clients.insert(peer, family(&client_id));
                    }
                    Event::Ready { peer } => {
                        if let Some(info) = node.peers().iter().find(|info| info.id == peer) {
                            tail.peer_ready(peer, info.version);
                            if info.snap != 0 {
                                engine.peer_ready(peer, info.snap, info.version);
                            }
                        }
                    }
                    Event::Dropped { peer, reason, ready, .. } => {
                        engine.peer_gone(peer);
                        tail.peer_gone(peer);
                        let client = clients.remove(&peer).unwrap_or_else(|| String::from("no_hello"));
                        *reasons.entry(format!("{}\t{:?}\tready={}", client, reason, ready)).or_insert(0) += 1;
                    }
                    _ => {}
                }
            }
            for reply in node.take_replies() {
                if tail_reply(tail, &reply) {
                    continue;
                }
                if let Some(job) = engine.reply(reply.peer, reply.snap, reply.code, reply.data, now) {
                    jobs_out += 1;
                    job_tx.send(job).expect("workers");
                }
            }
            while let Ok(done) = done_rx.try_recv() {
                jobs_in += 1;
                engine.done(done, now);
            }
            while let Ok(ack) = ack_rx.try_recv() {
                match ack {
                    Ok(id) => {
                        outstanding -= 1;
                        engine.stored(id);
                    }
                    Err(error) => {
                        println!("E\tstore\t{:?}", error);
                        std::process::exit(3);
                    }
                }
            }
            if now - last_pivot >= 2000 {
                last_pivot = now;
                if let Some(plan) = engine.plan() {
                    tail.anchor(plan.first.number, plan.first.hash);
                    if pivot_number < plan.first.number {
                        pivot_number = plan.first.number;
                    }
                    if let Some(pivot) = newer_pivot(node, pivot_number, options.lag) {
                        pivot_number = pivot.number;
                        engine.pivot(pivot);
                        println!("P\tpivot\t{}\t{}", pivot.number, hex(&pivot.hash));
                    }
                }
            }
            tail_step(node, tail, tail_file, now);
            engine.poll(now);
            for send in engine.take_sends() {
                if !node.request(send.peer, send.snap, send.code, send.payload.as_slice()) {
                    engine.peer_gone(send.peer);
                }
            }
            for dropped in engine.take_drops() {
                let cause = ["lied", "late", "empty", "slow"][dropped.cause as usize & 3];
                println!("D\tpeer={}\t{}\t{:?}\t{}", dropped.peer, cause, dropped.why, clients.get(&dropped.peer).map_or("", |client| client.as_str()));
                node.drop_peer(dropped.peer, dropped.lied);
            }
            for ticket in engine.take_orders() {
                pending.push_back(ticket);
            }
            loop {
                let main = match pending.front() {
                    Some(ticket) => ticket.lane == LANE_MAIN,
                    None => break,
                };
                if main && outstanding > 0 {
                    break;
                }
                let ticket = match pending.pop_front() {
                    Some(ticket) => ticket,
                    None => break,
                };
                if main {
                    let id = ticket.id;
                    if let Err(error) = shared.main(ticket.order) {
                        println!("E\tstore\t{:?}", error);
                        std::process::exit(3);
                    }
                    engine.stored(id);
                    if clock.planned == 0 {
                        clock.planned = now_ms();
                        if let Some(plan) = engine.plan() {
                            println!("P\tplan\tfirst={}\taccounts~{}\tdepth={}\tshards={}", plan.first.number, plan.accounts, plan.depth, 1u64 << plan.shard_bits);
                        }
                    }
                } else {
                    outstanding += 1;
                    let at = (ticket.lane % ticket_txs.len() as u64) as usize;
                    ticket_txs[at].send(ticket).expect("stores");
                }
            }
            if let Some(fault) = engine.fault() {
                println!("E\tfault\t{:?}", fault);
                std::process::exit(4);
            }
            if engine.finished() && pending.is_empty() && outstanding == 0 {
                break;
            }
            if now - last_report >= 5000 {
                let stats = engine.stats;
                let leaves = stats.accounts + stats.slots;
                let net = node.stats();
                println!(
                    "T\tt={}s\tpeers={}/{}\tdials={}\tflights={}\tin={}MB\taccounts={}\tslots={}\tcodes={}\tleaves/s={}\tsealed={}\tlarges={}\tlists={}\tstale={}\tlies={}\ttimeouts={}\tqueue={}\tjobs={}\twaits={}/{}/{}/{}\tmemory={}MB\theld={}\twanted_codes={}",
                    (now - clock.began) / 1000,
                    engine.peers(),
                    net.peers,
                    net.dials,
                    engine.flights(),
                    net.bytes_in >> 20,
                    stats.accounts,
                    stats.slots,
                    stats.codes,
                    (leaves - last_leaves) * 1000 / (now - last_report),
                    stats.sealed,
                    stats.larges,
                    stats.lists,
                    stats.stale_batches,
                    stats.lies,
                    stats.timeouts,
                    pending.len() + outstanding,
                    jobs_out - jobs_in,
                    stats.wait_no_peers_ms / 1000,
                    stats.wait_peers_ms / 1000,
                    stats.wait_work_ms / 1000,
                    stats.wait_store_ms / 1000,
                    memory_mb(b"VmRSS:"),
                    engine.held_leaves(),
                    engine.codes_wanted()
                );
                last_leaves = leaves;
                last_report = now;
            }
            if options.seconds != 0 && now - clock.began > options.seconds * 1000 {
                for (reason, count) in reasons.iter() {
                    println!("X\t{}\t{}", count, reason);
                }
                println!("E\ttime limit; the manifest keeps what is sealed");
                std::process::exit(5);
            }
        }
        drop(job_tx);
        drop(ticket_txs);
    });
    while let Ok(ack) = ack_rx.try_recv() {
        if let Err(error) = ack {
            println!("E\tstore\t{:?}", error);
            std::process::exit(3);
        }
    }
    clock.ranges = now_ms();
    reasons
}

fn seconds(from: u64, to: u64) -> String {
    format!("{:.1}", (to.saturating_sub(from)) as f64 / 1000.0)
}

fn sync(node: &mut Node, options: &Options) {
    let mut clock = Clock { began: now_ms(), first_peer: 0, planned: 0, ranges: 0, finished: 0, opened: 0, planted: 0, replayed: 0, saved: 0, tail: 0 };
    let prefix = options.store.as_bytes();
    let opened = Shared::open(prefix).expect("manifest");
    let blocks_path = format!("{}.blocks", options.store);
    let mut tail = Tail::new(options.blocks, FIRST_RELAYED_ID + (1 << 60), options.timeout * 1000);
    let kept = if opened.is_some() { stored_blocks(blocks_path.as_str()) } else { None };
    let mut tail_file = match kept {
        Some(kept) if tail.adopt(kept.base, kept.top, kept.hash) => {
            println!("P\tlast blocks kept\t{}..{}", kept.base, kept.top);
            TailFile { file: std::fs::OpenOptions::new().append(true).open(blocks_path.as_str()).expect("blocks"), blocks: kept.blocks, bytes: kept.bytes }
        }
        _ => TailFile { file: std::fs::File::create(blocks_path.as_str()).expect("blocks"), blocks: 0, bytes: 0 },
    };
    let mut config = snap::sync::Config::new();
    config.first_id = FIRST_RELAYED_ID;
    config.timeout_ms = options.timeout * 1000;
    config.inflight = options.inflight;
    let sums = Sums { verify_nanos: AtomicU64::new(0), store_nanos: AtomicU64::new(0), jobs: AtomicU64::new(0), tickets: AtomicU64::new(0) };
    let mut reasons: BTreeMap<String, u64> = BTreeMap::new();
    let mut stats = snap::sync::Stats::new();
    let (shared, last) = match opened {
        Some((shared, resume)) => {
            if shared.finished().expect("manifest") {
                let last = shared.newest_header().expect("chain").expect("headers");
                println!("P\tthe ranges were finished before; replaying the lists up to {}", last.number);
                clock.ranges = now_ms();
                (shared, last)
            } else {
                println!("P\tgoing on\tfirst={}\tsealed={}\tlarges={}\tcodes={}", resume.plan.first.number, resume.sealed.len(), resume.larges.len(), resume.codes.len());
                let mut engine = Engine::resumed(config, resume);
                for peer in node.peers().iter() {
                    if peer.ready && peer.snap != 0 {
                        engine.peer_ready(peer.id, peer.snap, peer.version);
                    }
                }
                reasons = ranges(node, &shared, &mut engine, options, &mut clock, &sums, &mut tail, &mut tail_file);
                stats = engine.stats;
                let last = engine.head().expect("head").0;
                shared.finish().expect("finish");
                (shared, last)
            }
        }
        None => {
            let first = first_pivot(node, options, &mut clock);
            println!("P\tfirst pivot\t{}\t{}\ttrusted={}", first.number, hex(&first.hash), options.hash.is_some());
            let shared = Shared::create(prefix).expect("create");
            let mut engine = Engine::new(config, first);
            for peer in node.peers().iter() {
                if peer.ready && peer.snap != 0 {
                    engine.peer_ready(peer.id, peer.snap, peer.version);
                }
            }
            reasons = ranges(node, &shared, &mut engine, options, &mut clock, &sums, &mut tail, &mut tail_file);
            stats = engine.stats;
            let last = engine.head().expect("head").0;
            shared.finish().expect("finish");
            (shared, last)
        }
    };
    let before_tail = now_ms();
    finish_tail(node, &mut tail, &mut tail_file, &last);
    clock.tail = now_ms() - before_tail;
    let wire = node.stats();
    node.shutdown();
    clock.finished = now_ms();
    let counts = shared.counts().expect("counts");
    let mut store_config = coil::Config::new();
    store_config.pool_pages = options.pool_gb << 18;
    store_config.backing = sysraw::PageBacking::Transparent;
    println!("P\tmemory\tranges done\t{}MB", memory_mb(b"VmRSS:"));
    let mut store = Store::open(prefix, store_config).expect("store");
    clock.opened = now_ms();
    println!("P\tmemory\tstore open\t{}MB", memory_mb(b"VmRSS:"));
    let mut root_config = rootd::Config::new();
    root_config.arena_bytes = options.arena_gb << 30;
    let was_planted = store.head().number == shared.first().expect("first").number;
    let mut roots = if was_planted {
        let mut roots = RootState::empty(root_config).expect("roots");
        let planted = shared.plant(&mut store, &mut roots).expect("plant");
        println!("P\tplanted\tcells={}\ttries={}\tskipped={}\tscanned={}", planted.cells, planted.tries, planted.skipped, planted.scanned);
        roots
    } else {
        root_config.eager_storage = false;
        let block = store.head().number;
        RootState::build(&mut store, root_config, block).expect("roots")
    };
    clock.planted = now_ms();
    println!("P\tmemory\troot state ready\t{}MB", memory_mb(b"VmRSS:"));
    let root = match shared.replay(&mut store, &mut roots, &last) {
        Ok(root) => root,
        Err(error) => {
            println!("E\treplay\t{:?}", error);
            std::process::exit(6);
        }
    };
    clock.replayed = now_ms();
    println!("P\tproved\tblock={}\thash={}\tstate_root={}", last.number, hex(&last.hash), hex(&root));
    println!("P\tmemory\tlists replayed\t{}MB", memory_mb(b"VmRSS:"));
    store.checkpoint().expect("checkpoint");
    println!("P\tmemory\tcheckpoint\t{}MB", memory_mb(b"VmRSS:"));
    roots.save(prefix).expect("save");
    clock.saved = now_ms();
    if !options.keep {
        shared.remove_working_files();
    }
    let first = shared.first().expect("first");
    let leaves = stats.accounts + stats.slots;
    let range_ms = clock.ranges.saturating_sub(clock.planned).max(1);
    println!("S\tblocks\tfirst={}\tlast={}\tlists={}", first.number, last.number, last.number - first.number);
    println!("S\twire\tin={}\tout={}\trequests={}\tanswers={}\ttimeouts={}\tempties={}\tlies={}\tslow_drops={}", wire.bytes_in, wire.bytes_out, stats.requests, stats.answers, stats.timeouts, stats.empties, stats.lies, stats.slow_drops);
    println!("S\tmemory\tpeak_mb={}", memory_mb(b"VmHWM:"));
    println!("S\tstate\taccounts={}\tslots={}\tcodes={}\tcode_bytes={}\tlarges={}\tpages={}\tstale_batches={}\trefetches={}\taccount_bytes={}\tsmall_bytes={}\twritten_pages={}", stats.accounts, stats.slots, stats.codes, stats.code_bytes, counts.larges, counts.end_page, stats.stale_batches, stats.refetches, counts.account_bytes, counts.small_bytes, counts.pages);
    println!("S\trate\tleaves_per_second={}\tbytes_per_second={}", leaves * 1000 / range_ms, wire.bytes_in * 1000 / range_ms);
    println!("S\ttime\tto first peer\t{}", seconds(clock.began, clock.first_peer.max(clock.began)));
    println!("S\ttime\tto the plan\t{}", seconds(clock.began, clock.planned.max(clock.began)));
    println!("S\ttime\tranges, codes and lists\t{}", seconds(clock.planned.max(clock.began), clock.ranges));
    println!("S\ttime\t  waiting with no peer\t{}", seconds(0, stats.wait_no_peers_ms));
    println!("S\ttime\t  waiting for answers only\t{}", seconds(0, stats.wait_peers_ms));
    println!("S\ttime\t  waiting for proofs\t{}", seconds(0, stats.wait_work_ms));
    println!("S\ttime\t  waiting for the store\t{}", seconds(0, stats.wait_store_ms));
    println!("S\ttime\t  proving, all threads\t{}\tjobs={}", seconds(0, sums.verify_nanos.load(Ordering::Relaxed) / 1_000_000), sums.jobs.load(Ordering::Relaxed));
    println!("S\ttime\t  storing, all threads\t{}\torders={}", seconds(0, sums.store_nanos.load(Ordering::Relaxed) / 1_000_000), sums.tickets.load(Ordering::Relaxed));
    println!("S\ttime\tlocators and the store's head\t{}", seconds(clock.ranges, clock.finished.saturating_sub(clock.tail)));
    println!("S\ttime\topening the store\t{}", seconds(clock.finished, clock.opened));
    println!("S\ttime\tcells into the root state\t{}", seconds(clock.opened, clock.planted));
    println!("S\ttime\tlists through the store\t{}", seconds(clock.planted, clock.replayed));
    println!("S\ttime\tcheckpoint and root state saved\t{}", seconds(clock.replayed, clock.saved));
    println!("S\ttime\tto a proved root\t{}", seconds(clock.began, clock.replayed.saturating_sub(clock.tail)));
    println!("S\ttime\tlast blocks after the ranges\t{}", seconds(0, clock.tail));
    let tailed = tail.stats();
    println!("S\tlast blocks\trange={:?}\tstored={}\tfile_bytes={}\twire_bytes={}\theaders={}\tbodies={}\treceipts={}\trequests={}\ttimeouts={}\tlies={}\tshort={}\tpieces={}\tdone={}", tail.range(), tail_file.blocks, tail_file.bytes, tailed.bytes, tailed.headers, tailed.bodies, tailed.receipts, tailed.requests, tailed.timeouts, tailed.lies, tailed.short, tailed.pieces, tail.done());
    for (reason, count) in reasons.iter() {
        println!("X\t{}\t{}", count, reason);
    }
}

fn check(options: &Options, expected: &[u8; 32]) {
    let began = now_ms();
    let mut store_config = coil::Config::new();
    store_config.pool_pages = options.pool_gb << 18;
    store_config.backing = sysraw::PageBacking::Transparent;
    let mut store = Store::open(options.store.as_bytes(), store_config).expect("store");
    let mut root_config = rootd::Config::new();
    root_config.arena_bytes = options.arena_gb << 30;
    root_config.eager_storage = true;
    let block = store.head().number;
    match RootState::build(&mut store, root_config, block) {
        Ok(roots) => {
            let root = roots.root();
            println!("C\tscan of the whole store\tblock={}\troot={}\tequal={}\tseconds={}", block, hex(&root), root == *expected, seconds(began, now_ms()));
            if root != *expected {
                std::process::exit(7);
            }
        }
        Err(error) => {
            println!("C\tscan of the whole store\tblock={}\terror={:?}", block, error);
            std::process::exit(7);
        }
    }
}

fn memory_mb(name: &[u8]) -> u64 {
    let status = std::fs::read("/proc/self/status").unwrap_or_default();
    let mut at = 0usize;
    while at + name.len() <= status.len() {
        if &status[at..at + name.len()] == name {
            let mut value = 0u64;
            let mut index = at + name.len();
            while index < status.len() && status[index] != b'\n' {
                if status[index].is_ascii_digit() {
                    value = value * 10 + (status[index] - b'0') as u64;
                }
                index += 1;
            }
            return value / 1024;
        }
        at += 1;
    }
    0
}

fn main() {
    let mut secret = [0u8; 32];
    let mut seed = [0u8; 32];
    sys::file::fill_random(&mut secret).expect("random");
    sys::file::fill_random(&mut seed).expect("random");
    let mut options = Options { network: String::from("hoodi"), store: String::new(), hash: None, peers: Vec::new(), target: 24, workers: 8, stores: 4, arena_gb: 16, pool_gb: 4, seconds: 0, lag: 0, timeout: 20, inflight: 4, blocks: 8192, check: None, keep: false };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().expect("missing value");
        match arg.as_str() {
            "--network" => options.network = value(),
            "--store" => options.store = value(),
            "--hash" => options.hash = Some(unhex32(&value())),
            "--peer" => options.peers.push(value()),
            "--target-peers" => options.target = value().parse().expect("target"),
            "--workers" => options.workers = value().parse().expect("workers"),
            "--stores" => options.stores = value().parse().expect("stores"),
            "--arena-gb" => options.arena_gb = value().parse().expect("arena"),
            "--pool-gb" => options.pool_gb = value().parse().expect("pool"),
            "--seconds" => options.seconds = value().parse().expect("seconds"),
            "--lag" => options.lag = value().parse().expect("lag"),
            "--timeout" => options.timeout = value().parse().expect("timeout"),
            "--inflight" => options.inflight = value().parse().expect("inflight"),
            "--blocks" => options.blocks = value().parse().expect("blocks"),
            "--keep" => options.keep = true,
            "--check" => options.check = Some(unhex32(&value())),
            other => panic!("unknown argument {}", other),
        }
    }
    if options.store.is_empty() || options.workers == 0 || options.stores == 0 {
        panic!("usage: --store PREFIX [--network hoodi|sepolia|mainnet] [--hash TRUSTED_BLOCK_HASH]");
    }
    if let Some(expected) = options.check {
        check(&options, &expected);
        return;
    }
    let now = unix_seconds();
    let (mut config, bootnodes): (Config, &[&[u8]]) = match options.network.as_str() {
        "mainnet" => (Config::mainnet(&secret, &seed, now), &elnet::networks::MAINNET_BOOTNODES),
        "sepolia" => (Config::sepolia(&secret, &seed, now), &elnet::networks::SEPOLIA_BOOTNODES),
        "hoodi" => (Config::hoodi(&secret, &seed, now), &elnet::networks::HOODI_BOOTNODES),
        other => panic!("unknown network {}", other),
    };
    config.udp_port = Some(0);
    config.relay = true;
    config.require_snap = true;
    config.target_peers = options.target;
    config.max_peers = options.target * 2;
    let mut node = Node::new(config).expect("node");
    for text in bootnodes.iter() {
        if let Some(contact) = discv5::Contact::from_enode(text) {
            node.add_bootnode(contact);
        }
    }
    for text in &options.peers {
        match elnet::node::parse_enode(text.as_bytes()) {
            Some((key, address, port)) => {
                node.add_peer(&key, address, port);
            }
            None => println!("I\tbad peer\t{}", text),
        }
    }
    sync(&mut node, &options);
}
