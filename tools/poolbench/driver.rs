use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use evm::{Address, B256};
use txpool::{Account, Code, Law, Limits, Pool, Vetted};
use u256::U256;

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        LIVE.fetch_add(size, Ordering::Relaxed);
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.realloc(pointer, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const GWEI: u128 = 1_000_000_000;
const BASE_FEE: u128 = GWEI;
const RAW_BYTES: usize = 110;
const PARTIAL: usize = 5_000;
const SLICES: usize = 10;
const WARMUP: usize = 2;

struct Mixer(u64);

impl Mixer {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = self.0;
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^ (word >> 31)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = self.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

fn law(base_fee: u128) -> Law {
    Law { chain_id: 8453, spec: executor::evm_spec_for(chainspec::Fork::Jovian).expect("rules"), most_blobs: 0, cell_proofs: false, gas_limit: 400_000_000, base_fee, blob_fee: 0, rollup: true }
}

fn limits(count: usize) -> Limits {
    Limits { count, bytes: usize::MAX / 2, blob_count: 0, blob_bytes: 0, least_tip: 0, lifetime: 0, keeps_ready: false, by_arrival: false }
}

fn rich(nonce: u64) -> Account {
    Account { nonce, balance: U256::MAX.div(U256::from_u64(2)), code: Code::Empty }
}

fn made(mixer: &mut Mixer, sender: Address, nonce: u64, fee: u128, tip: u128, gas: u64) -> Arc<Vetted> {
    let mut raw = vec![0u8; RAW_BYTES];
    mixer.fill(raw.as_mut_slice());
    let mut hash = [0u8; 32];
    mixer.fill(&mut hash);
    Arc::new(Vetted {
        raw,
        hash,
        sender,
        kind: types::TxType::Eip1559,
        nonce,
        gas_limit: gas,
        least_gas: 21_000,
        fee,
        tip,
        blob_fee: 0,
        blobs: 0,
        cost: U256::from_u128(fee).mul(U256::from_u64(21_000)).add(U256::from_u64(1)),
        leaf: None,
        authorities: Vec::new(),
        sidecar: None,
        size: RAW_BYTES as u32,
        transfer: None,
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Mix {
    Standard,
    Resting(u64),
    Parked,
    Spread,
    Full,
    Tight,
    Edge,
}

impl Mix {
    fn name(self) -> String {
        match self {
            Mix::Standard => "standard".to_string(),
            Mix::Resting(share) => format!("resting{}", share),
            Mix::Parked => "parked100".to_string(),
            Mix::Spread => "spread".to_string(),
            Mix::Full => "full100".to_string(),
            Mix::Tight => "tight99".to_string(),
            Mix::Edge => "edge99".to_string(),
        }
    }
}

struct Seeded {
    pool: Pool,
    runnable: usize,
    heads: usize,
    admit_nanos: u64,
    bytes_each: usize,
}

fn seed(size: usize, chain: usize, mix: Mix, mixer: &mut Mixer) -> Seeded {
    let before = LIVE.load(Ordering::Relaxed);
    let mut pool = Pool::new(law(BASE_FEE), limits(size * 2));
    pool.set_quiet(true);
    let senders = size / chain;
    let mut made_txs: Vec<Arc<Vetted>> = Vec::with_capacity(size);
    let mut runnable = 0;
    let mut heads = 0;
    for sender in 0..senders {
        let mut address = [0u8; 20];
        mixer.fill(&mut address);
        let tip = GWEI / 1000 + (mixer.next() % 10_000) as u128 * (GWEI / 1000);
        let rests = matches!(mix, Mix::Resting(share) if (sender as u64 % 100) < share);
        let fee = match mix {
            Mix::Spread => BASE_FEE * 3 / 4 + (mixer.next() % 1_000) as u128 * (BASE_FEE / 1_000) + tip / 4,
            _ if rests => BASE_FEE / 4,
            _ => BASE_FEE * 4 + tip,
        };
        if !rests {
            runnable += chain;
            heads += 1;
        }
        let gas = match mix {
            Mix::Tight if sender % 100 != 0 => 10_000_000,
            Mix::Edge if sender % 100 != 0 => 8_000_000,
            _ => 21_000,
        };
        for nonce in 0..chain {
            made_txs.push(made(mixer, address, nonce as u64, fee, tip.min(fee), gas));
        }
    }
    let started = Instant::now();
    for tx in made_txs.iter() {
        let reserve = tx.cost;
        pool.admit(tx.clone(), reserve, Some(rich(0)), false).expect("seeded");
    }
    let admit_nanos = started.elapsed().as_nanos() as u64 / size as u64;
    drop(made_txs);
    let after = LIVE.load(Ordering::Relaxed);
    assert_eq!(pool.len(), size);
    Seeded { pool, runnable, heads, admit_nanos, bytes_each: (after - before) / size }
}

#[derive(Default, Clone, Copy)]
struct Block {
    open: u64,
    first: u64,
    scan: u64,
    slowest: u64,
    books: u64,
    import: u64,
    yields: usize,
    commits: usize,
    parks: usize,
}

fn nanos(since: Instant) -> u64 {
    since.elapsed().as_nanos() as u64
}

fn block(pool: &mut Pool, mix: Mix, budget: Option<usize>, slices: usize, base_fee: u128, height: u64) -> Block {
    let mut out = Block::default();
    let started = Instant::now();
    pool.rewind();
    pool.set_order(false);
    pool.set_base_fee(base_fee);
    out.open = nanos(started);
    let mut committed: Vec<Arc<Vetted>> = Vec::new();
    let mut last_tip = i128::MAX;
    let mut room: u64 = match mix {
        Mix::Full => 20_999,
        Mix::Tight | Mix::Edge => 21_000 * 300 + 50_000,
        _ => u64::MAX,
    };
    for slice in 0..slices {
        let started = Instant::now();
        if slice > 0 {
            pool.resume();
        }
        let mut pick = pool.best_within(room, u32::MAX);
        if slice == 0 {
            out.first = nanos(started);
        }
        let allowed = budget.map(|budget| budget / slices);
        let mut taken = 0;
        while let Some(found) = pick {
            let Some(tx) = pool.tx(found.entry).cloned() else { break };
            out.yields += 1;
            if mix == Mix::Parked {
                pool.pass(found.sender);
                out.parks += 1;
            } else {
                let tip = txpool::earns(tx.fee, tx.tip, base_fee);
                assert!(tip >= 0);
                if mix != Mix::Spread {
                    assert!(tip <= last_tip || tx.nonce > 0);
                }
                last_tip = tip;
                pool.take(found.sender);
                if room != u64::MAX {
                    room -= tx.gas_limit;
                }
                committed.push(tx);
                taken += 1;
                if allowed == Some(taken) {
                    break;
                }
            }
            pick = pool.best_within(room, u32::MAX);
        }
        let spent = nanos(started);
        out.scan += spent;
        out.slowest = out.slowest.max(spent);
    }
    out.commits = committed.len();
    let started = Instant::now();
    let included: Vec<B256> = committed.iter().map(|tx| tx.hash).collect();
    let mut touched: Vec<(Address, Account)> = committed.iter().map(|tx| (tx.sender, rich(tx.nonce + 1))).collect();
    touched.sort_unstable_by(|left, right| left.0.cmp(&right.0).then(right.1.nonce.cmp(&left.1.nonce)));
    touched.dedup_by(|later, first| later.0 == first.0);
    out.books = nanos(started);
    let size = pool.len();
    let started = Instant::now();
    pool.advance(law(base_fee), height, 0, included.as_slice(), touched.as_slice(), Vec::new());
    out.import = nanos(started);
    assert_eq!(pool.len(), size - committed.len());
    let back: Vec<(Address, Account)> = touched.iter().map(|(address, _)| (*address, rich(0))).collect();
    let returned: Vec<(Arc<Vetted>, Option<Account>)> = committed.into_iter().map(|tx| (tx, Some(rich(0)))).collect();
    pool.advance(law(base_fee), height, 0, &[], back.as_slice(), returned);
    assert_eq!(pool.len(), size);
    out
}

fn median(mut values: Vec<u64>) -> u64 {
    values.sort_unstable();
    values[values.len() / 2]
}

fn cell(size: usize, chain: usize, mix: Mix, partial: bool, slices: usize, reps: usize, mixer: &mut Mixer) {
    let mut seeded = seed(size, chain, mix, mixer);
    let budget = if partial { Some(PARTIAL) } else { None };
    let mut blocks: Vec<Block> = Vec::new();
    for rep in 0..WARMUP + reps {
        let base_fee = if mix == Mix::Spread && rep % 2 == 1 { BASE_FEE * 9 / 8 } else { BASE_FEE };
        let made = block(&mut seeded.pool, mix, budget, slices, base_fee, rep as u64 + 1);
        if mix == Mix::Full || mix == Mix::Tight || mix == Mix::Edge {
            assert_eq!(made.yields, made.commits);
            assert_eq!(made.commits == 0, mix == Mix::Full);
        } else if mix != Mix::Spread {
            let most = if mix == Mix::Parked { 0 } else { seeded.runnable };
            assert_eq!(made.commits, budget.map_or(most, |budget| budget.min(most)));
            if mix == Mix::Parked {
                assert_eq!(made.parks, seeded.heads);
            }
        }
        if rep >= WARMUP {
            blocks.push(made);
        }
    }
    let of = |pick: fn(&Block) -> u64| median(blocks.iter().map(pick).collect());
    let work = blocks[0].commits.max(blocks[0].yields).max(1) as u64;
    println!(
        "CELL\t{}\t{}\t{}\t{}\t{}\topen_ns\t{}\tfirst_ns\t{}\tscan_ns\t{}\tslowest_slice_ns\t{}\tbooks_ns\t{}\timport_ns\t{}\tyields\t{}\tcommits\t{}\tparks\t{}\tns_per_candidate\t{}\tadmit_ns\t{}\tbytes_per_tx\t{}",
        size,
        mix.name(),
        if chain == 1 { "single".to_string() } else { format!("chain{}", chain) },
        if slices == 1 { "block" } else { "reseals" },
        if partial { "partial" } else { "drained" },
        of(|block| block.open),
        of(|block| block.first),
        of(|block| block.scan),
        of(|block| block.slowest),
        of(|block| block.books),
        of(|block| block.import),
        blocks[0].yields,
        blocks[0].commits,
        blocks[0].parks,
        of(|block| block.scan) / work,
        seeded.admit_nanos,
        seeded.bytes_each
    );
}

fn targets(size: usize, senders: usize, reps: usize, mixer: &mut Mixer) {
    let chain = size / senders;
    let mut seeded = seed(size, chain, Mix::Standard, mixer);
    let pool = &mut seeded.pool;
    let mut seal: Vec<u64> = Vec::new();
    let mut reseal: Vec<u64> = Vec::new();
    let mut import: Vec<u64> = Vec::new();
    let mut admit_new: Vec<u64> = Vec::new();
    let mut admit_known: Vec<u64> = Vec::new();
    for rep in 0..WARMUP + reps {
        let base_fee = if rep % 2 == 1 { BASE_FEE * 9 / 8 } else { BASE_FEE };
        let started = Instant::now();
        pool.rewind();
        pool.set_order(false);
        pool.set_base_fee(base_fee);
        let mark = pool.mark();
        let mut planned = 0;
        while planned < 300 {
            let Some(pick) = pool.best() else { break };
            planned += pool.tx(pick.entry).map_or(0, |tx| tx.gas_limit as usize) / 21_000;
            pool.take(pick.sender);
        }
        pool.rewind_to(mark);
        let mut committed: Vec<Arc<Vetted>> = Vec::with_capacity(300);
        while committed.len() < 300 {
            let Some(pick) = pool.best() else { break };
            committed.extend(pool.tx(pick.entry).cloned());
            pool.take(pick.sender);
        }
        let sealed = nanos(started);
        let fresh: Vec<Arc<Vetted>> = (0..10)
            .map(|_| {
                let mut address = [0u8; 20];
                mixer.fill(&mut address);
                made(mixer, address, 0, BASE_FEE * 400, GWEI * 200, 21_000)
            })
            .collect();
        let started = Instant::now();
        for tx in fresh.iter() {
            pool.admit(tx.clone(), tx.cost, Some(rich(0)), false).expect("fresh");
        }
        let admitted = nanos(started) / 10;
        let started = Instant::now();
        pool.resume();
        let mut appended = 0;
        while appended < 10 {
            let Some(pick) = pool.best() else { break };
            committed.extend(pool.tx(pick.entry).cloned());
            pool.take(pick.sender);
            appended += 1;
        }
        let resealed = nanos(started);
        assert!(fresh.iter().all(|tx| committed.iter().any(|taken| taken.hash == tx.hash)));
        let known: Vec<Arc<Vetted>> = committed.iter().take(300).filter(|tx| tx.nonce == 0).take(64).map(|tx| made(mixer, tx.sender, chain as u64, tx.fee, tx.tip, 21_000)).collect();
        let started = Instant::now();
        for tx in known.iter() {
            pool.admit(tx.clone(), tx.cost, None, false).expect("known");
        }
        let known_nanos = if known.is_empty() { 0 } else { nanos(started) / known.len() as u64 };
        let included: Vec<B256> = committed.iter().map(|tx| tx.hash).collect();
        let mut touched: Vec<(Address, Account)> = committed.iter().map(|tx| (tx.sender, rich(tx.nonce + 1))).collect();
        touched.sort_unstable_by(|left, right| left.0.cmp(&right.0).then(right.1.nonce.cmp(&left.1.nonce)));
        touched.dedup_by(|later, first| later.0 == first.0);
        for _ in 0..600 {
            let mut address = [0u8; 20];
            mixer.fill(&mut address);
            touched.push((address, rich(1)));
        }
        let started = Instant::now();
        pool.advance(law(base_fee), rep as u64 + 1, 0, included.as_slice(), touched.as_slice(), Vec::new());
        let imported = nanos(started);
        let back: Vec<(Address, Account)> = touched.iter().map(|(address, _)| (*address, rich(0))).collect();
        let returned: Vec<(Arc<Vetted>, Option<Account>)> = committed.into_iter().filter(|tx| !fresh.iter().any(|new| new.hash == tx.hash)).map(|tx| (tx, Some(rich(0)))).collect();
        pool.advance(law(base_fee), rep as u64 + 1, 0, &[], back.as_slice(), returned);
        for tx in known.iter() {
            pool.remove(&tx.hash, txpool::Cause::Invalid);
        }
        assert_eq!(pool.len(), size);
        if rep >= WARMUP {
            seal.push(sealed);
            reseal.push(resealed);
            import.push(imported);
            admit_new.push(admitted);
            admit_known.push(known_nanos);
        }
    }
    let mut full = seed(size, chain, Mix::Standard, mixer);
    let mut bounded = *full.pool.limits();
    bounded.count = size;
    full.pool.set_limits(bounded);
    let crowd: Vec<Arc<Vetted>> = (0..20_000)
        .map(|_| {
            let mut address = [0u8; 20];
            mixer.fill(&mut address);
            let tip = GWEI * 20 + (mixer.next() % 1_000) as u128;
            made(mixer, address, 0, BASE_FEE * 400, tip, 21_000)
        })
        .collect();
    let started = Instant::now();
    for tx in crowd.iter() {
        full.pool.admit(tx.clone(), tx.cost, Some(rich(0)), false).expect("pays more");
    }
    let evicting = nanos(started) / crowd.len() as u64;
    assert_eq!(full.pool.len(), size);
    println!(
        "TARGET\t{}\t{}\tfirst_seal_300_ns\t{}\treseal_10_ns\t{}\timport_ns\t{}\tadmit_new_ns\t{}\tadmit_known_ns\t{}\tadmit_full_ns\t{}\tseed_admit_ns\t{}\tbytes_per_tx\t{}\traw_bytes\t{}",
        size,
        senders,
        median(seal),
        median(reseal),
        median(import),
        median(admit_new),
        median(admit_known),
        evicting,
        seeded.admit_nanos,
        seeded.bytes_each,
        RAW_BYTES
    );
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let quick = words.iter().any(|word| word == "--quick");
    let filter = words.iter().position(|word| word == "--filter").and_then(|at| words.get(at + 1)).cloned().unwrap_or_default();
    let reps = if quick { 3 } else { 10 };
    let sizes: &[usize] = if quick { &[10_000] } else { &[10_000, 50_000, 100_000, 200_000] };
    let mut mixer = Mixer(0x5eed);
    for size in sizes.iter().copied() {
        for mix in [Mix::Standard, Mix::Resting(25), Mix::Resting(50), Mix::Resting(75), Mix::Resting(100), Mix::Parked, Mix::Spread, Mix::Full, Mix::Tight, Mix::Edge] {
            for chain in [1usize, 8] {
                for partial in [false, true] {
                    for slices in [1usize, SLICES] {
                        let label = format!("{}/{}/{}/{}/{}", size, mix.name(), chain, if partial { "partial" } else { "drained" }, if slices == 1 { "block" } else { "reseals" });
                        if label.contains(filter.as_str()) {
                            cell(size, chain, mix, partial, slices, reps, &mut mixer);
                        }
                    }
                }
            }
        }
    }
    if "targets".contains(filter.as_str()) || filter.is_empty() {
        let (size, senders) = if quick { (20_000, 5_000) } else { (200_000, 50_000) };
        targets(size, senders, if quick { 5 } else { 30 }, &mut mixer);
    }
}
