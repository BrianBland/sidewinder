use coil::codec::{encode_account, Locator, ACCOUNT_MAX, LOCATOR_INLINE, LOCATOR_SMALL};
use coil::segment::{bucket_of, Segment};
use coil::store::{blob_home, coded_len, SMALL_MAX_BYTES, SMALL_MAX_SLOTS};
use coil::{AccountValue, BlockInfo, Store, EMPTY_CODE_HASH, EMPTY_STORAGE_ROOT};
use import::{finalize, open_pages, Arena, CodeLog, Importer, Pagefile, Pages, Plan, Totals, SLOT_MEAN_BYTES};
use keyed::HashSet;
use mdbx::cursor::open_table;
use mdbx::reth::{decode_account, decode_bytecode, decode_stage_checkpoint, decode_storage_entry, BYTECODES, HASHED_ACCOUNTS, HASHED_STORAGES, STAGE_CHECKPOINTS};
use mdbx::{Cursor, Env, Snapshot, Tree};
use roots::subtrie::encode_account_leaf;
use std::fmt::Debug;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use trie::{encode_branch, HashBuilder, NodeRef};
use u256::U256;

const SHARD_BITS: u8 = 8;
const SHARDS: usize = 256;
const WINDOW_PAGES: usize = 512;
const CHUNK_PAGES: u64 = 1 << 14;
const FIRST_LSN: u64 = 1;
const PARTS: usize = 256;
const PART_DEPTH: usize = 2;
const SAMPLE_BITS: u32 = 10;
const ENTRY_BYTES: usize = 32 - 3 + 4;
const HASHING_STAGES: [&[u8]; 2] = [b"AccountHashing", b"StorageHashing"];

#[derive(PartialEq)]
struct Tables {
    accounts: Tree,
    storages: Tree,
    codes: Tree,
}

struct Source<'a> {
    env: &'a Env<'static>,
    snapshot: Snapshot,
    tables: Tables,
}

struct Target<'a> {
    large: u64,
    plan: Plan,
    arena: &'a Arena,
    pages: &'a Pages,
}

struct Done {
    totals: Totals,
    spare: Vec<(u64, u64)>,
    codes: HashSet<[u8; 32]>,
    nodes: Vec<(usize, NodeRef)>,
}

struct Spread {
    nodes: [NodeRef; PARTS],
    bytes: u64,
    left: usize,
}

struct Large {
    address: [u8; 32],
    extent: Segment,
    spread: Mutex<Spread>,
}

struct Work {
    shards: AtomicUsize,
    unfinished: AtomicUsize,
    parts: Mutex<VecDeque<(Arc<Large>, usize)>>,
    failed: AtomicBool,
}

struct Writer<'a> {
    source: &'a Source<'a>,
    work: &'a Work,
    large: u64,
    importer: Importer<'a>,
    accounts: HashBuilder,
    builder: HashBuilder,
    codes: HashSet<[u8; 32]>,
    nodes: Vec<(usize, NodeRef)>,
}

struct Order {
    db: String,
    out: String,
    head: BlockInfo,
    root: [u8; 32],
    large: u64,
    threads: usize,
}

fn during<E: Debug>(what: &str) -> impl Fn(E) -> String + '_ {
    move |error| format!("{what}: {error:?}")
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if digits.len() != 64 || !digits.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[2 * index..2 * index + 2], 16).ok()?;
    }
    Some(out)
}

fn order() -> Option<Order> {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let [db, out, number, hash, parent, root, large, threads] = words.as_slice() else { return None };
    let head = BlockInfo { number: number.parse().ok()?, hash: unhex(hash)?, parent_hash: unhex(parent)? };
    Some(Order { db: db.clone(), out: out.clone(), head, root: unhex(root)?, large: large.parse().ok()?, threads: threads.parse().ok().filter(|threads| *threads > 0)? })
}

fn source<'a>(env: &'a Env<'static>, block: u64) -> Result<Source<'a>, String> {
    let snapshot = env.snapshot().map_err(during("snapshot"))?;
    let table = |name| open_table(env, &snapshot, name).map_err(during("table"));
    let tables = Tables { accounts: table(HASHED_ACCOUNTS)?, storages: table(HASHED_STORAGES)?, codes: table(BYTECODES)? };
    let mut stages = Cursor::open(env, &snapshot, STAGE_CHECKPOINTS).map_err(during("stages"))?;
    for stage in HASHING_STAGES {
        if !stages.seek_exact(stage).map_err(during("stages"))? {
            return Err(format!("no checkpoint {}", String::from_utf8_lossy(stage)));
        }
        let (_, value) = stages.entry().map_err(during("stages"))?;
        let at = decode_stage_checkpoint(value).ok_or("stage checkpoint")?.block_number;
        if at != block {
            return Err(format!("{} stands at block {at}, not at {block}", String::from_utf8_lossy(stage)));
        }
    }
    Ok(Source { env, snapshot, tables })
}

fn key_of(bytes: &[u8]) -> Result<[u8; 32], String> {
    bytes.try_into().map_err(during("key"))
}

fn import_codes(source: &Source, prefix: &[u8]) -> Result<(HashSet<[u8; 32]>, u64), String> {
    let mut log = CodeLog::create(prefix).map_err(during("code file"))?;
    let mut known = HashSet::default();
    let mut codes = Cursor::new(source.env, &source.snapshot, &source.tables.codes);
    let mut more = codes.first().map_err(during("codes"))?;
    while more {
        let (key, value) = codes.entry().map_err(during("code"))?;
        let hash = key_of(key)?;
        let code = decode_bytecode(value).ok_or("bytecode")?.code;
        if keccak::keccak256(code) != hash {
            return Err(format!("code {hash:02x?} has another hash"));
        }
        log.put(&hash, code).map_err(during("code file"))?;
        known.insert(hash);
        more = codes.next_key().map_err(during("codes"))?;
    }
    if known.len() as u64 != source.tables.codes.items {
        return Err(format!("{} codes of {}", known.len(), source.tables.codes.items));
    }
    Ok((known, log.finish().map_err(during("code file"))?))
}

fn first_key(head: usize) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[0] = head as u8;
    key
}

fn account_of(bytes: &[u8]) -> Result<AccountValue, String> {
    let account = decode_account(bytes).ok_or("account value")?;
    Ok(AccountValue { nonce: account.nonce, balance: U256::from_be_bytes(&account.balance), code_hash: account.code_hash.unwrap_or(EMPTY_CODE_HASH), storage_root: EMPTY_STORAGE_ROOT })
}

fn coded_size(storages: &mut Cursor) -> Result<(usize, usize), String> {
    let (mut count, mut bytes) = (0, 0);
    loop {
        let entry = decode_storage_entry(storages.entry().map_err(during("storage"))?.1).ok_or("storage value")?;
        if let Some(start) = entry.value.iter().position(|byte| *byte != 0) {
            count += 1;
            bytes += coded_len(&entry.slot, 32 - start);
        }
        if count > SMALL_MAX_SLOTS || bytes > SMALL_MAX_BYTES || !storages.next_dup().map_err(during("storage"))? {
            return Ok((count, bytes));
        }
    }
}

fn plan_by_sample(source: &Source) -> Result<Plan, String> {
    let mut accounts = Cursor::new(source.env, &source.snapshot, &source.tables.accounts);
    let mut storages = Cursor::new(source.env, &source.snapshot, &source.tables.storages);
    let (mut account_bytes, mut small_bytes) = (0, 0);
    let mut more = accounts.first().map_err(during("accounts"))?;
    while more {
        let (key, value) = accounts.entry().map_err(during("account"))?;
        let address = key_of(key)?;
        if coil::segment::head(&address) >> (64 - SAMPLE_BITS) != 0 {
            break;
        }
        let mut value = account_of(value)?;
        let mut locator = Locator::none();
        if storages.seek_exact(&address).map_err(during("storages"))? {
            let (count, bytes) = coded_size(&mut storages)?;
            value.storage_root = [0; 32];
            locator.kind = blob_home(count, bytes);
            match locator.kind {
                LOCATOR_INLINE => account_bytes += bytes,
                LOCATOR_SMALL => small_bytes += ENTRY_BYTES + bytes,
                _ => {}
            }
        }
        account_bytes += ENTRY_BYTES + encode_account(&value, &locator, &mut [0; ACCOUNT_MAX]);
        more = accounts.next_key().map_err(during("accounts"))?;
    }
    Ok(Plan::sized((account_bytes as u64) << SAMPLE_BITS, (small_bytes as u64) << SAMPLE_BITS, SHARD_BITS))
}

fn branch(children: &[NodeRef]) -> Result<Vec<u8>, String> {
    let children: &[NodeRef; 16] = children.try_into().map_err(during("branch"))?;
    if children.iter().filter(|child| !child.is_empty()).count() < 2 {
        return Err("a branch near the top of a trie has fewer than two children".into());
    }
    let mut node = Vec::new();
    encode_branch(&mut node, children, &[]);
    Ok(node)
}

fn root_of(nodes: &[NodeRef; PARTS]) -> Result<[u8; 32], String> {
    let mut top = Vec::with_capacity(16);
    for children in nodes.chunks(16) {
        top.push(NodeRef::of_node(&branch(children)?));
    }
    Ok(keccak::keccak256(&branch(&top)?))
}

impl<'a> Writer<'a> {
    fn slots(&mut self, storages: &mut Cursor, part: Option<usize>) -> Result<(), String> {
        self.builder.reset();
        let mut leaf: Vec<u8> = Vec::new();
        loop {
            let entry = decode_storage_entry(storages.entry().map_err(during("storage"))?.1).ok_or("storage value")?;
            if part.is_some_and(|part| entry.slot[0] as usize != part) {
                return Ok(());
            }
            self.importer.slot(&entry.slot, &entry.value).map_err(during("write slot"))?;
            if entry.value != [0; 32] {
                leaf.clear();
                rlp::encode_be_trimmed(&mut leaf, &entry.value);
                self.builder.add_leaf(&entry.slot, &leaf).map_err(during("hash slot"))?;
            }
            if !storages.next_dup().map_err(during("storage"))? {
                return Ok(());
            }
        }
    }

    fn part(&mut self, large: &Large, part: usize) -> Result<(), String> {
        let extent = &large.extent;
        let end = if part + 1 == PARTS { extent.buckets() } else { bucket_of(extent.size, &first_key(part + 1)) };
        self.importer.begin_part(extent, bucket_of(extent.size, &first_key(part)), end).map_err(during("begin part"))?;
        let mut storages = Cursor::new(self.source.env, &self.source.snapshot, &self.source.tables.storages);
        self.builder.reset();
        if storages.seek_dup(&large.address, &first_key(part)).map_err(during("storage"))? {
            self.slots(&mut storages, Some(part))?;
        }
        let bytes = self.importer.finish_part().map_err(during("finish part"))?;
        let node = self.builder.finish_subtrie(PART_DEPTH).map_err(during("hash part"))?;
        let mut spread = large.spread.lock().map_err(during("large storage"))?;
        spread.nodes[part] = node;
        spread.bytes += bytes;
        spread.left -= 1;
        Ok(())
    }

    fn part_or_rest(&mut self) -> Result<(), String> {
        let next = self.work.parts.lock().map_err(during("parts"))?.pop_front();
        match next {
            Some((large, part)) => self.part(&large, part),
            None if self.work.failed.load(Ordering::SeqCst) => Err("another thread failed".into()),
            None => {
                std::thread::sleep(Duration::from_micros(500));
                Ok(())
            }
        }
    }

    fn large(&mut self, address: [u8; 32], slots: u64) -> Result<([u8; 32], Locator), String> {
        let extent = self.importer.allocate_extent(slots * SLOT_MEAN_BYTES);
        let large = Arc::new(Large { address, extent, spread: Mutex::new(Spread { nodes: [NodeRef::empty(); PARTS], bytes: 0, left: PARTS }) });
        self.work.parts.lock().map_err(during("parts"))?.extend((0..PARTS).map(|part| (Arc::clone(&large), part)));
        loop {
            {
                let spread = large.spread.lock().map_err(during("large storage"))?;
                if spread.left == 0 {
                    return Ok((root_of(&spread.nodes)?, Locator::extent(&extent, spread.bytes)));
                }
            }
            self.part_or_rest()?;
        }
    }

    fn shard(&mut self, shard: usize) -> Result<(), String> {
        let mut accounts = Cursor::new(self.source.env, &self.source.snapshot, &self.source.tables.accounts);
        let mut storages = Cursor::new(self.source.env, &self.source.snapshot, &self.source.tables.storages);
        self.importer.begin_shard(shard as u64).map_err(during("begin shard"))?;
        let mut more = accounts.seek(&first_key(shard)).map_err(during("accounts"))?;
        let mut more_storages = storages.seek(&first_key(shard)).map_err(during("storages"))?;
        let mut leaf: Vec<u8> = Vec::new();
        while more {
            let (key, value) = accounts.entry().map_err(during("account"))?;
            let address = key_of(key)?;
            if address[0] as usize != shard {
                break;
            }
            let mut value = account_of(value)?;
            if value.code_hash != EMPTY_CODE_HASH {
                self.codes.insert(value.code_hash);
            }
            while more_storages && storages.key().map_err(during("storage"))? < address.as_slice() {
                more_storages = storages.next_key().map_err(during("storages"))?;
            }
            let mut located = None;
            if more_storages && storages.key().map_err(during("storage"))? == address {
                let slots = storages.dup_count().map_err(during("storage"))?;
                if slots >= self.large {
                    let (root, locator) = self.large(address, slots)?;
                    value.storage_root = root;
                    located = Some(locator);
                } else {
                    self.importer.begin_storage(slots).map_err(during("begin storage"))?;
                    self.slots(&mut storages, None)?;
                    value.storage_root = self.builder.root();
                }
                more_storages = storages.next_key().map_err(during("storages"))?;
            }
            match located {
                Some(locator) => self.importer.account_located(&address, &value, &locator),
                None => self.importer.account(&address, &value),
            }
            .map_err(during("write account"))?;
            leaf.clear();
            encode_account_leaf(&mut leaf, &value);
            self.accounts.add_leaf(&address, &leaf).map_err(during("hash account"))?;
            more = accounts.next_key().map_err(during("accounts"))?;
        }
        self.nodes.push((shard, self.accounts.finish_subtrie(PART_DEPTH).map_err(during("hash shard"))?));
        self.importer.finish_shard().map_err(during("finish shard"))
    }

    fn run(mut self) -> Result<Done, String> {
        while self.work.unfinished.load(Ordering::SeqCst) != 0 {
            let shard = self.work.shards.fetch_add(1, Ordering::SeqCst);
            if shard >= SHARDS {
                self.part_or_rest()?;
                continue;
            }
            self.shard(shard).map_err(|error| format!("shard {shard:02x}: {error}"))?;
            self.work.unfinished.fetch_sub(1, Ordering::SeqCst);
            println!("shard {shard:02x} done; this thread has written {} accounts and {} slots", self.importer.totals.accounts, self.importer.totals.slots);
        }
        let spare = self.importer.close().map_err(during("close"))?;
        Ok(Done { totals: self.importer.totals, spare, codes: self.codes, nodes: self.nodes })
    }
}

fn import_shards(source: &Source, target: &Target, work: &Work) -> Result<Done, String> {
    let importer = Importer::new(&target.plan, target.arena, target.pages, FIRST_LSN, WINDOW_PAGES, CHUNK_PAGES).map_err(during("importer"))?;
    let done = Writer { source, work, large: target.large, importer, accounts: HashBuilder::new(), builder: HashBuilder::new(), codes: HashSet::default(), nodes: Vec::new() }.run();
    if let Err(error) = &done {
        work.shards.store(SHARDS, Ordering::SeqCst);
        if !work.failed.swap(true, Ordering::SeqCst) {
            println!("stopped: {error}");
        }
    }
    done
}

fn import_all(order: &Order) -> Result<(), String> {
    let began = Instant::now();
    let prefix = order.out.as_bytes();
    let env = Env::open(order.db.as_bytes()).map_err(during("open the database"))?;
    let source = source(&env, order.head.number)?;
    let plan = plan_by_sample(&source)?;
    let pages = open_pages(prefix, Pagefile::Fresh).map_err(during("pages file"))?;
    let arena = Arena::new(plan.dynamic_base());
    let target = Target { large: order.large, plan, arena: &arena, pages: &pages };
    let work = Work { shards: AtomicUsize::new(0), unfinished: AtomicUsize::new(SHARDS), parts: Mutex::new(VecDeque::new()), failed: AtomicBool::new(false) };
    let (codes, results) = std::thread::scope(|scope| {
        let codes = scope.spawn(|| import_codes(&source, prefix));
        let workers: Vec<_> = (0..order.threads).map(|_| scope.spawn(|| import_shards(&source, &target, &work))).collect();
        let results: Vec<_> = workers.into_iter().map(|worker| worker.join().unwrap_or_else(|_| Err("a thread ended".into()))).collect();
        (codes.join().unwrap_or_else(|_| Err("the code thread ended".into())), results)
    });
    let (codes, code_len) = codes?;
    let mut totals = Totals::default();
    let mut nodes = [NodeRef::empty(); PARTS];
    let mut spare: Vec<(u64, u64)> = Vec::new();
    for result in results {
        let done = result?;
        if let Some(missing) = done.codes.iter().find(|hash| !codes.contains(*hash)) {
            return Err(format!("code {missing:02x?} is missing"));
        }
        totals.add(&done.totals);
        spare.extend(done.spare);
        for (shard, node) in done.nodes {
            nodes[shard] = node;
        }
    }
    if totals.accounts != source.tables.accounts.items {
        return Err(format!("{} accounts of {}", totals.accounts, source.tables.accounts.items));
    }
    let root = root_of(&nodes)?;
    if root != order.root {
        return Err(format!("the state root is {root:02x?}, the header has {:02x?}", order.root));
    }
    if self::source(&env, order.head.number)?.tables != source.tables {
        return Err("reth changed its tables meanwhile".into());
    }
    finalize(prefix, &pages, &plan, &order.head, FIRST_LSN, totals.account_bytes, totals.small_bytes, code_len, arena.end(), &spare).map_err(during("finalize"))?;
    Store::index_code(prefix).map_err(during("index the codes"))?;
    println!("{} accounts and {} slots in {} bytes, {:.0} s", totals.accounts, totals.slots, arena.end() * coil::PAGE_SIZE as u64, began.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    let Some(order) = order() else {
        eprintln!("usage: import_driver DATABASE OUT BLOCK HASH PARENT ROOT LARGE THREADS");
        std::process::exit(2);
    };
    match import_all(&order) {
        Ok(()) => println!("RESULT ok"),
        Err(error) => {
            println!("RESULT FAILED, no snapshot was written: {error}");
            std::process::exit(1);
        }
    }
}
