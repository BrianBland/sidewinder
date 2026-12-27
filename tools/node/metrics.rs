use meter::{Counter, Gauge, Histogram, Kind, Page, Service};
use node::ExecHeader;

const COMMIT: &str = match option_env!("SW_BUILD_COMMIT") {
    Some(commit) => commit,
    None => "unknown",
};
const PAGE_BYTES: u64 = 4096;
const SERVING_NICE: i32 = 10;
const POLL_MILLIS: i32 = 1000;

const WORK: [u64; meter::BOUNDS] = [100_000, 250_000, 500_000, 1_000_000, 2_500_000, 5_000_000, 10_000_000, 25_000_000, 50_000_000, 100_000_000, 250_000_000, 500_000_000, 1_000_000_000, 2_500_000_000, 5_000_000_000];
const ARRIVAL: [u64; meter::BOUNDS] = [2_000_000, 5_000_000, 10_000_000, 15_000_000, 20_000_000, 30_000_000, 50_000_000, 75_000_000, 100_000_000, 150_000_000, 200_000_000, 300_000_000, 500_000_000, 1_000_000_000, 2_000_000_000];

static HEAD_BLOCK: Gauge = Gauge::new();
static HEAD_TIMESTAMP: Gauge = Gauge::new();
static SAFE_BLOCK: Gauge = Gauge::new();
static FINALIZED_BLOCK: Gauge = Gauge::new();
static PEER_HEAD_BLOCK: Gauge = Gauge::new();
static BLOCKS: Counter = Counter::new();
static GAS: Counter = Counter::new();
pub static RECEIVE_TO_COMMIT: Histogram = Histogram::new(ARRIVAL);
static EXECUTION: Histogram = Histogram::new(WORK);
static STATE_ROOT: Histogram = Histogram::new(WORK);
static COMMITTING: Histogram = Histogram::new(WORK);
pub static DIVERGENCES: Counter = Counter::new();
pub static WRONG_BLOCKS: Counter = Counter::new();
static ETH_PEERS: Gauge = Gauge::new();
static GOSSIP_PEERS: Gauge = Gauge::new();
static ETH_BLOCKS: Counter = Counter::new();
static GOSSIP_BLOCKS: Counter = Counter::new();
static ETH_BYTES: Counter = Counter::new();
static PEER_REQUESTS: [Counter; elnet::serve::KINDS] = [Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new()];
static PEER_ANSWERS: [Counter; elnet::serve::KINDS] = [Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new()];
static PEER_EMPTY: [Counter; elnet::serve::KINDS] = [Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new()];
static PEER_REFUSED: Counter = Counter::new();
static PEER_FLOODS: Counter = Counter::new();
static PEER_STALLED: Counter = Counter::new();
static PEER_SERVED_BYTES: Counter = Counter::new();
static PEER_WAITING: Gauge = Gauge::new();
static PEER_HELD: Gauge = Gauge::new();
static TX_HEARD: [Counter; 3] = [Counter::new(), Counter::new(), Counter::new()];
static TX_SENT: [Counter; 2] = [Counter::new(), Counter::new()];
static TX_TAKEN: Counter = Counter::new();
static TX_LATE: Counter = Counter::new();
static TX_LIARS: Counter = Counter::new();
static TX_WAITING: Gauge = Gauge::new();
const LEFT: [&str; 8] = ["peer_left", "timeout", "flood", "stalled", "useless", "shutdown", "other_chain", "fault"];
static PEER_LEFT: [Counter; 8] = [Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new(), Counter::new()];
static PAGE_HITS: Counter = Counter::new();
static PAGE_MISSES: Counter = Counter::new();
static WAL_BYTES: Counter = Counter::new();
static CHECKPOINTS: Counter = Counter::new();
static CHECKPOINT_NANOS: Counter = Counter::new();
static JIT_TRACES: Counter = Counter::new();
static JIT_CODE_BYTES: Gauge = Gauge::new();
static JIT_SWAPS: Counter = Counter::new();
static POOL_TRANSACTIONS: Gauge = Gauge::new();
pub static PAYLOADS_BUILT: Counter = Counter::new();
static PAYLOAD_JOBS: Counter = Counter::new();
static PAYLOADS_FETCHED: Counter = Counter::new();
static PAYLOAD_FIRST: Gauge = Gauge::new();
static PAYLOAD_IMPROVE: Gauge = Gauge::new();
static POOL_QUEUED: Gauge = Gauge::new();
static POOL_BLOBS: Gauge = Gauge::new();
static POOL_BYTES: Gauge = Gauge::new();
static POOL_ACCEPTED: Counter = Counter::new();
static POOL_REFUSED: Counter = Counter::new();
static POOL_REPLACED: Counter = Counter::new();
static POOL_EVICTED: Counter = Counter::new();
static POOL_DROPPED: [Counter; txpool::CAUSES] = [const { Counter::new() }; txpool::CAUSES];
static POOL_UNREAD: Gauge = Gauge::new();
static POOL_UNREAD_REFUSED: Counter = Counter::new();
static RPC_WS_SUBSCRIPTIONS: Gauge = Gauge::new();
static RPC_WS_SLOW_DROPS: Counter = Counter::new();
static RPC_HISTORY_OLDEST: Gauge = Gauge::new();
static RPC_HISTORY_BYTES: Gauge = Gauge::new();
pub static RPC_HISTORY_DROPPED: Counter = Counter::new();
static STATE_HISTORY_OLDEST: Gauge = Gauge::new();
static STATE_HISTORY_BYTES: Gauge = Gauge::new();
pub static STATE_HISTORY_GAPS: Counter = Counter::new();
static PROOF_HISTORY_OLDEST: Gauge = Gauge::new();
static PROOF_HISTORY_BYTES: Gauge = Gauge::new();
pub static PROOF_HISTORY_GAPS: Counter = Counter::new();

pub fn head(number: u64, timestamp: Option<u64>) {
    HEAD_BLOCK.set(Some(number));
    HEAD_TIMESTAMP.set(timestamp);
}

pub fn proven((safe, finalized): (Option<u64>, Option<u64>)) {
    SAFE_BLOCK.set(safe);
    FINALIZED_BLOCK.set(finalized);
}

pub fn committed(header: &ExecHeader, phase: [u64; 3], prebuilt: bool, store: &coil::Stats) {
    head(header.number, Some(header.timestamp));
    BLOCKS.add(1);
    GAS.add(header.gas_used);
    if !prebuilt {
        EXECUTION.observe(phase[0]);
        STATE_ROOT.observe(phase[1]);
    }
    COMMITTING.observe(phase[2]);
    PAGE_HITS.set_total(store.page_hits);
    PAGE_MISSES.set_total(store.page_misses);
    WAL_BYTES.set_total(store.wal_bytes);
    CHECKPOINTS.set_total(store.background_checkpoints);
    CHECKPOINT_NANOS.set_total(store.background_checkpoint_nanos);
}

pub fn line(peers: &elnet::Stats) {
    ETH_PEERS.set(Some(peers.ready as u64));
    ETH_BYTES.set_total(peers.bytes_in);
}

pub fn fetched(blocks: u64) {
    ETH_BLOCKS.set_total(blocks);
}

pub fn downloads(peers: &elnet::Stats, blocks: u64, highest: u64) {
    line(peers);
    fetched(blocks);
    PEER_HEAD_BLOCK.set(Some(highest).filter(|highest| *highest > 0));
}

pub fn served(served: &elnet::Served) {
    for (counters, counts) in [(&PEER_REQUESTS, &served.asked), (&PEER_ANSWERS, &served.answered)] {
        counters.iter().zip(counts).for_each(|(counter, count)| counter.set_total(*count));
    }
    PEER_REFUSED.set_total(served.refused);
    PEER_FLOODS.set_total(served.floods);
    PEER_STALLED.set_total(served.stalled);
    PEER_SERVED_BYTES.set_total(served.bytes);
    PEER_WAITING.set(Some(served.waiting));
    PEER_HELD.set(Some(served.held));
}

pub fn peer_left(reason: &str) {
    if let Some((_, counter)) = LEFT.iter().zip(&PEER_LEFT).find(|(known, _)| **known == reason) {
        counter.add(1);
    }
}

pub fn nothing_held(kind: usize) {
    if let Some(counter) = PEER_EMPTY.get(kind) {
        counter.add(1);
    }
}

fn by_kind() -> impl Iterator<Item = (&'static str, u64, u64, u64)> {
    let counts = PEER_REQUESTS.iter().zip(&PEER_ANSWERS).zip(&PEER_EMPTY);
    elnet::serve::KIND_NAMES.iter().zip(counts).map(|(name, ((asked, answered), empty))| (*name, asked.total(), answered.total(), empty.total()))
}

pub fn peer_line() -> String {
    let mut line = String::new();
    for (name, asked, answered, empty) in by_kind() {
        if asked != 0 {
            line.push_str(&format!("{}={}/{}", name, answered, asked));
            if empty != 0 {
                line.push_str(&format!("({} empty)", empty));
            }
            line.push('\t');
        }
    }
    line.push_str(&format!("refused={}\tfloods={}\tstalled={}\tbytes={}", PEER_REFUSED.total(), PEER_FLOODS.total(), PEER_STALLED.total(), PEER_SERVED_BYTES.total()));
    line
}

pub fn gossiped(tally: &crate::tx_gossip::Tally, counts: &elnet::fetch::Counts, waiting: usize) {
    TX_HEARD[0].set_total(tally.announced_in);
    TX_HEARD[1].set_total(tally.whole_in);
    TX_HEARD[2].set_total(tally.fetched);
    TX_SENT[0].set_total(tally.announced_out);
    TX_SENT[1].set_total(tally.whole_out);
    TX_TAKEN.set_total(tally.taken);
    TX_LATE.set_total(counts.late);
    TX_LIARS.set_total(tally.liars);
    TX_WAITING.set(Some(waiting as u64));
}

pub fn gossip(peers: usize, blocks: u64) {
    GOSSIP_PEERS.set(Some(peers as u64));
    GOSSIP_BLOCKS.set_total(blocks);
}

pub fn compiled() {
    if let Some(tally) = crate::FORGE.get().and_then(forge::Forge::engine).and_then(|engine| engine.tally_if_free()) {
        JIT_TRACES.set_total(tally.traces as u64);
        JIT_CODE_BYTES.set(Some(tally.used as u64));
        JIT_SWAPS.set_total(tally.swaps as u64);
    }
}

pub fn pooled(transactions: usize) {
    POOL_TRANSACTIONS.set(Some(transactions as u64));
}

pub fn rollup_pool(pool: &crate::base_pool::Rollup) {
    let counts = pool.pool.counts();
    let (count, bytes, _, _) = pool.pool.size();
    pooled(count);
    POOL_QUEUED.set(Some(counts.queued as u64));
    POOL_BYTES.set(Some(bytes as u64));
    POOL_ACCEPTED.set_total(pool.accepted);
    POOL_REFUSED.set_total(pool.refused);
    let left = pool.pool.left();
    let of = |cause: txpool::Cause| left.get(cause.ordinal()).copied().unwrap_or(0);
    POOL_REPLACED.set_total(of(txpool::Cause::Replaced));
    POOL_EVICTED.set_total(of(txpool::Cause::Evicted));
    POOL_DROPPED.iter().zip(left).for_each(|(counter, count)| counter.set_total(*count));
    POOL_UNREAD.set(Some(pool.waiting() as u64));
    POOL_UNREAD_REFUSED.set_total(pool.timed_out);
}

pub fn pool(status: &txpool::Status, counts: &ethbuilder::Counts) {
    let load = |counter: &std::sync::atomic::AtomicU64| counter.load(std::sync::atomic::Ordering::Relaxed);
    let nanos = |counter: &std::sync::atomic::AtomicU64| Some(load(counter)).filter(|nanos| *nanos > 0);
    pooled((status.pending + status.queued) as usize);
    POOL_QUEUED.set(Some(status.queued));
    POOL_BLOBS.set(Some(status.blobs));
    POOL_BYTES.set(Some(status.bytes + status.blob_bytes));
    POOL_ACCEPTED.set_total(status.accepted);
    POOL_REFUSED.set_total(status.refused);
    POOL_REPLACED.set_total(status.replaced);
    POOL_EVICTED.set_total(status.evicted);
    PAYLOADS_BUILT.set_total(load(&counts.blocks));
    PAYLOAD_JOBS.set_total(load(&counts.jobs));
    PAYLOADS_FETCHED.set_total(load(&counts.fetched));
    PAYLOAD_FIRST.set(nanos(&counts.full_nanos));
    PAYLOAD_IMPROVE.set(nanos(&counts.improve_nanos));
}

pub fn rpc_ws_subscriptions(count: usize) {
    RPC_WS_SUBSCRIPTIONS.set(Some(count as u64));
}

pub fn rpc_ws_slow_drop() {
    RPC_WS_SLOW_DROPS.add(1);
}

pub fn rpc_history(oldest: Option<u64>, bytes: u64) {
    RPC_HISTORY_OLDEST.set(oldest);
    RPC_HISTORY_BYTES.set(Some(bytes));
}

pub fn state_history(oldest: u64, bytes: u64) {
    STATE_HISTORY_OLDEST.set(Some(oldest));
    STATE_HISTORY_BYTES.set(Some(bytes));
}

pub fn proof_history(oldest: u64, bytes: u64) {
    PROOF_HISTORY_OLDEST.set(Some(oldest));
    PROOF_HISTORY_BYTES.set(Some(bytes));
}

pub fn resident_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/statm").ok()?;
    Some(text.split_whitespace().nth(1)?.parse::<u64>().ok()? * PAGE_BYTES)
}

fn swapped_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    Some(crate::memory::number_after(&text, "VmSwap:")? << 10)
}

fn open_files() -> Option<u64> {
    Some((std::fs::read_dir("/proc/self/fd").ok()?.count() as u64).saturating_sub(1))
}

fn render() -> Vec<u8> {
    let mut page = Page::new();
    page.family(b"sidewinder_build_info", Kind::Gauge, b"Always 1. The commit the binary was built from.");
    page.sample(b"sidewinder_build_info", &[(b"commit", COMMIT.as_bytes())], 1);
    page.gauge(b"sidewinder_head_block", b"Number of the newest committed block.", HEAD_BLOCK.value());
    page.gauge(b"sidewinder_head_timestamp_seconds", b"Timestamp in the header of the newest committed block, in Unix time.", HEAD_TIMESTAMP.value());
    page.gauge(b"sidewinder_safe_block", b"Number of the newest block confirmed by L1 data.", SAFE_BLOCK.value());
    page.gauge(b"sidewinder_finalized_block", b"Number of the newest block confirmed by finalized L1 data.", FINALIZED_BLOCK.value());
    page.gauge(b"sidewinder_peer_head_block", b"Highest block number an execution-layer peer has announced.", PEER_HEAD_BLOCK.value());
    page.counter(b"sidewinder_blocks_executed_total", b"Blocks committed, counting one again after a reorg.", BLOCKS.total());
    page.counter(b"sidewinder_gas_executed_total", b"Gas used by the blocks committed.", GAS.total());
    page.histogram(b"sidewinder_block_receive_to_commit_seconds", b"From the arrival of a block at the tip to its commit.", &RECEIVE_TO_COMMIT);
    page.histogram(b"sidewinder_block_execution_seconds", b"Executing a block.", &EXECUTION);
    page.histogram(b"sidewinder_block_state_root_seconds", b"Computing the state root of a block.", &STATE_ROOT);
    page.histogram(b"sidewinder_block_commit_seconds", b"Writing a block to the log and the store.", &COMMITTING);
    page.counter(b"sidewinder_parallel_divergences_total", b"Blocks whose parallel execution gave a wrong state root and which were executed again serially.", DIVERGENCES.total());
    page.counter(b"sidewinder_wrong_blocks_total", b"Blocks that could not be executed or whose results differ from their header.", WRONG_BLOCKS.total());
    let peers = [(b"eth".as_slice(), ETH_PEERS.value()), (b"gossip".as_slice(), GOSSIP_PEERS.value())];
    if peers.iter().any(|(_, count)| count.is_some()) {
        page.family(b"sidewinder_peers", Kind::Gauge, b"Connected peers by protocol.");
    }
    for (protocol, count) in peers {
        if let Some(count) = count {
            page.sample(b"sidewinder_peers", &[(b"protocol", protocol)], count);
        }
    }
    page.family(b"sidewinder_blocks_received_total", Kind::Counter, b"Blocks received from peers by protocol.");
    page.sample(b"sidewinder_blocks_received_total", &[(b"protocol", b"eth")], ETH_BLOCKS.total());
    page.sample(b"sidewinder_blocks_received_total", &[(b"protocol", b"gossip")], GOSSIP_BLOCKS.total());
    page.counter(b"sidewinder_eth_received_bytes_total", b"Bytes received from execution-layer peers.", ETH_BYTES.total());
    if PEER_WAITING.value().is_some() {
        page.family(b"sidewinder_peer_requests_total", Kind::Counter, b"Requests of execution-layer peers by kind.");
        for (name, asked, _, _) in by_kind() {
            page.sample(b"sidewinder_peer_requests_total", &[(b"kind", name.as_bytes())], asked);
        }
        page.family(b"sidewinder_peer_answers_total", Kind::Counter, b"Requests of execution-layer peers that were answered from the store, by kind.");
        for (name, _, answered, empty) in by_kind() {
            page.sample(b"sidewinder_peer_answers_total", &[(b"kind", name.as_bytes())], answered.saturating_sub(empty));
        }
        page.family(b"sidewinder_peer_empty_answers_total", Kind::Counter, b"Requests of execution-layer peers answered empty because the block or state is not kept, by kind.");
        for (name, _, _, empty) in by_kind() {
            page.sample(b"sidewinder_peer_empty_answers_total", &[(b"kind", name.as_bytes())], empty);
        }
        page.counter(b"sidewinder_peer_refused_total", b"Requests answered empty because too many of the peer already wait, or the request is too large.", PEER_REFUSED.total());
        page.counter(b"sidewinder_peer_floods_total", b"Peers dropped for asking far beyond their budget.", PEER_FLOODS.total());
        page.counter(b"sidewinder_peer_stalled_total", b"Peers dropped because they did not read their answers.", PEER_STALLED.total());
        page.counter(b"sidewinder_peer_served_bytes_total", b"Bytes of answers sent to execution-layer peers, as compressed.", PEER_SERVED_BYTES.total());
        page.gauge(b"sidewinder_peer_requests_waiting", b"Requests of peers that are being answered.", PEER_WAITING.value());
        page.gauge(b"sidewinder_peer_requests_held", b"Requests of peers that wait for a budget.", PEER_HELD.value());
    }
    page.family(b"sidewinder_peer_sessions_ended_total", Kind::Counter, b"Sessions with execution-layer peers that ended after the handshake, by reason.");
    for (reason, counter) in LEFT.iter().zip(&PEER_LEFT) {
        page.sample(b"sidewinder_peer_sessions_ended_total", &[(b"reason", reason.as_bytes())], counter.total());
    }
    if TX_WAITING.value().is_some() {
        page.family(b"sidewinder_peer_transactions_received_total", Kind::Counter, b"Transactions heard from peers: announced by hash, broadcast whole, fetched after an announcement.");
        for (how, counter) in [b"announced".as_slice(), b"whole", b"fetched"].iter().zip(&TX_HEARD) {
            page.sample(b"sidewinder_peer_transactions_received_total", &[(b"how", how)], counter.total());
        }
        page.family(b"sidewinder_peer_transactions_sent_total", Kind::Counter, b"Transactions told to peers: announced by hash or broadcast whole.");
        for (how, counter) in [b"announced".as_slice(), b"whole"].iter().zip(&TX_SENT) {
            page.sample(b"sidewinder_peer_transactions_sent_total", &[(b"how", how)], counter.total());
        }
        page.counter(b"sidewinder_peer_transactions_taken_total", b"Transactions from peers that the pool took.", TX_TAKEN.total());
        page.counter(b"sidewinder_peer_transaction_requests_late_total", b"Requests for announced transactions that a peer did not answer in time.", TX_LATE.total());
        page.counter(b"sidewinder_peer_transaction_liars_total", b"Peers dropped for transactions or announcements that broke the rules.", TX_LIARS.total());
        page.gauge(b"sidewinder_peer_transactions_wanted", b"Announced transactions not yet fetched.", TX_WAITING.value());
    }
    page.counter(b"sidewinder_store_page_hits_total", b"Page lookups the pool of the state store answered.", PAGE_HITS.total());
    page.counter(b"sidewinder_store_page_misses_total", b"Page lookups that had to read the disk.", PAGE_MISSES.total());
    page.counter(b"sidewinder_store_wal_bytes_total", b"Bytes appended to the write-ahead log.", WAL_BYTES.total());
    page.counter(b"sidewinder_store_checkpoints_total", b"Background checkpoints finished.", CHECKPOINTS.total());
    page.family(b"sidewinder_store_checkpoint_seconds_total", Kind::Counter, b"Time spent writing background checkpoints.");
    page.seconds(b"sidewinder_store_checkpoint_seconds_total", &[], CHECKPOINT_NANOS.total());
    page.counter(b"sidewinder_jit_traces_total", b"Traces compiled to machine code.", JIT_TRACES.total());
    page.gauge(b"sidewinder_jit_code_bytes", b"Bytes of the code arena in use.", JIT_CODE_BYTES.value());
    page.counter(b"sidewinder_jit_engine_swaps_total", b"Times a full code arena was replaced by a new one.", JIT_SWAPS.total());
    page.gauge(b"sidewinder_pool_transactions", b"Transactions waiting in the pool, in Engine API mode.", POOL_TRANSACTIONS.value());
    page.gauge(b"sidewinder_pool_queued_transactions", b"Transactions of the pool that wait for an earlier nonce or for funds.", POOL_QUEUED.value());
    page.gauge(b"sidewinder_pool_blobs", b"Blobs the pool can answer engine_getBlobs with. Ethereum only.", POOL_BLOBS.value());
    page.gauge(b"sidewinder_pool_bytes", b"Size of the transactions and blobs in the pool.", POOL_BYTES.value());
    page.counter(b"sidewinder_pool_accepted_total", b"Transactions the pool has taken.", POOL_ACCEPTED.total());
    page.counter(b"sidewinder_pool_refused_total", b"Transactions the pool has refused.", POOL_REFUSED.total());
    page.counter(b"sidewinder_pool_replaced_total", b"Transactions replaced by one that pays more.", POOL_REPLACED.total());
    page.counter(b"sidewinder_pool_evicted_total", b"Transactions dropped because the pool was full.", POOL_EVICTED.total());
    if POOL_UNREAD.value().is_some() {
        page.family(b"sidewinder_pool_dropped_total", Kind::Counter, b"Transactions that have left the pool, by cause. Base only.");
        for cause in [txpool::Cause::Included, txpool::Cause::Replaced, txpool::Cause::Evicted, txpool::Cause::Stale, txpool::Cause::Unlawful, txpool::Cause::Gapped, txpool::Cause::Old, txpool::Cause::Invalid] {
            page.sample(b"sidewinder_pool_dropped_total", &[(b"cause", cause.name().as_bytes())], POOL_DROPPED.get(cause.ordinal()).map_or(0, Counter::total));
        }
        page.gauge(b"sidewinder_pool_unread_transactions", b"Transactions that wait for the account of their sender to be read from disk before the pool decides. Base only.", POOL_UNREAD.value());
        page.counter(b"sidewinder_pool_unread_refused_total", b"Transactions refused because the account of their sender could not be read in time. Base only.", POOL_UNREAD_REFUSED.total());
    }
    page.counter(b"sidewinder_payloads_built_total", b"Payloads built, in Engine API mode.", PAYLOADS_BUILT.total());
    page.counter(b"sidewinder_payload_jobs_total", b"Times the consensus client has asked for a payload. Ethereum only.", PAYLOAD_JOBS.total());
    page.counter(b"sidewinder_payloads_fetched_total", b"Payloads the consensus client has fetched. Ethereum only.", PAYLOADS_FETCHED.total());
    page.family(b"sidewinder_payload_first_seconds", Kind::Gauge, b"From the last forkchoiceUpdated with attributes to the first full payload. Ethereum only.");
    page.seconds(b"sidewinder_payload_first_seconds", &[], PAYLOAD_FIRST.value().unwrap_or(0));
    page.family(b"sidewinder_payload_improve_seconds", Kind::Gauge, b"Time of the last build that made a payload better. Ethereum only.");
    page.seconds(b"sidewinder_payload_improve_seconds", &[], PAYLOAD_IMPROVE.value().unwrap_or(0));
    page.gauge(b"sidewinder_rpc_ws_subscriptions", b"Active WebSocket subscriptions on the JSON-RPC server.", RPC_WS_SUBSCRIPTIONS.value());
    page.counter(b"sidewinder_rpc_ws_slow_drops_total", b"WebSocket connections closed because their outbound queue overflowed.", RPC_WS_SLOW_DROPS.total());
    page.gauge(b"sidewinder_rpc_history_oldest_block", b"Oldest block the JSON-RPC history has on disk.", RPC_HISTORY_OLDEST.value());
    page.gauge(b"sidewinder_rpc_history_disk_bytes", b"Size of the JSON-RPC history on disk.", RPC_HISTORY_BYTES.value());
    page.counter(b"sidewinder_rpc_history_dropped_blocks_total", b"Blocks left out of the JSON-RPC history on disk because writing fell behind or failed.", RPC_HISTORY_DROPPED.total());
    page.gauge(b"sidewinder_state_history_oldest_block", b"Oldest block whose state the JSON-RPC server can read.", STATE_HISTORY_OLDEST.value());
    page.gauge(b"sidewinder_state_history_disk_bytes", b"Size of the state history on disk.", STATE_HISTORY_BYTES.value());
    page.counter(b"sidewinder_state_history_gaps_total", b"Times older state was given up for another reason than the disk budget.", STATE_HISTORY_GAPS.total());
    page.gauge(b"sidewinder_proof_history_oldest_block", b"Oldest block for which the node can answer eth_getProof, if its state is kept too.", PROOF_HISTORY_OLDEST.value());
    page.gauge(b"sidewinder_proof_history_disk_bytes", b"Size of the proof history on disk.", PROOF_HISTORY_BYTES.value());
    page.counter(b"sidewinder_proof_history_gaps_total", b"Times proofs at older blocks were given up for another reason than the disk budget.", PROOF_HISTORY_GAPS.total());
    crate::beacon_metrics::write(&mut page);
    page.gauge(b"sidewinder_process_resident_memory_bytes", b"Resident memory of the process.", resident_bytes());
    page.gauge(b"sidewinder_process_swapped_memory_bytes", b"Memory of the process that the system has moved to swap.", swapped_bytes());
    page.gauge(b"sidewinder_heap_small_bytes", b"Memory the heap has set aside for blocks up to 32 KiB. It is not given back.", Some(granary::reserved_bytes() as u64));
    page.gauge(b"sidewinder_heap_large_bytes", b"Memory in larger blocks, in use or kept for the next request.", Some(granary::held_bytes() as u64));
    page.gauge(b"sidewinder_heap_idle_bytes", b"The part of sidewinder_heap_large_bytes that is kept for the next request.", Some(granary::idle_bytes() as u64));
    page.counter(b"sidewinder_heap_returned_bytes_total", b"Memory of large blocks given back to the system.", granary::returned_bytes() as u64);
    page.gauge(b"sidewinder_process_open_fds", b"Open file descriptors of the process.", open_files());
    page.into_bytes()
}

struct Reader;

impl meter::Source for Reader {
    fn page(&mut self) -> Vec<u8> {
        render()
    }
}

fn address(spec: &str) -> Option<([u8; 4], u16)> {
    let (host, port) = spec.rsplit_once(':').unwrap_or(("", spec));
    let ip = match host {
        "" | "localhost" => std::net::Ipv4Addr::LOCALHOST,
        written => written.parse().ok()?,
    };
    Some((ip.octets(), port.parse().ok()?))
}

pub fn serve(spec: &str) -> Result<(), String> {
    let (ip, port) = address(spec).ok_or_else(|| format!("--metrics-listen {}: must be [IPV4:]PORT", spec))?;
    let mut service = Service::open(ip, port).map_err(|errno| format!("--metrics-listen {}: errno {}", spec, errno.0))?;
    println!("I\tmetrics\tlistening\t{}:{}", std::net::Ipv4Addr::from(ip), service.port());
    let body = move || {
        let _ = sysraw::thread::set_nice(0, SERVING_NICE);
        while service.poll(&mut Reader, POLL_MILLIS).is_ok() {}
        eprintln!("E\tmetrics\tstopped");
    };
    std::thread::Builder::new().name(String::from("metrics")).spawn(body).map(|_| ()).map_err(|error| format!("metrics thread {}", error))
}
