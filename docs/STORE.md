# State store design ("coil")

## Requirements
- Scale: order 10^9 accounts and 10^10 storage slots, growing. One server; RAM is a small fraction of state size; NVMe.
- Execution reads are point lookups by plain address and slot. A cold read must cost at most one NVMe I/O per table, with no index walk.
- A state root every 200 ms, incremental over the block's write set, with hashing batched per level for SIMD keccak.
- Writes are async. A block is durable through a WAL append, and pages are applied in the background.
- Import from reth's `HashedAccounts`/`HashedStorages` tables, which are already hashed and sorted, by streaming.

## Key insight
Trie keys are keccak outputs, so they are uniformly distributed. Bucketing leaves by key **prefix** gives balanced buckets, like hashing, and keeps range locality, like sorting. With a bucket count of 2^b, a key's bucket is `prefix_b(key)`, so locating a leaf needs no index. Pages kept sorted inside give ordered iteration. The MPT above the bucket layer is then a dense, implicit 16-ary tree.

## Layout

### Leaf pages
- A fixed-size page (4 KiB, tunable to 8–16 KiB) holds the leaves of one bucket, sorted by key suffix, with a checksum and the LSN of the last applied WAL record.
- An overflow chain is allowed but rare. Buckets split by doubling: a segment rewrites itself in the background once the mean fill passes a threshold.
- **Account segment:** buckets on `keccak(address)`. A record holds the key suffix, nonce, balance (trimmed), code hash id and storage root, plus a storage locator: segment id, bucket bits and base page.
- **Storage segments**, one per account with storage:
  - Small tries (fewer than ~64 slots) share packed pages through a slab locator.
  - Large tries get a contiguous extent of 2^b pages bucketed on `keccak(slot)`.
  - A cold slot read is the account record (usually hot) followed by one page read, at `extent_base + prefix_b(keccak(slot))`.

### Code store
An append-only file holds code. The code-hash-to-offset map lives in RAM: `Directory`, 8 bytes per slot (24 hash bits, 40 bits of offset/8), 128 MB for 10^7 codes, loaded from `.cidx` at open. `Store::poke_code` never blocks: it reads 32 KB at the entry's offset through the pool's ring, which covers header and body, and checks the full hash in the header; anything unexpected (a stranger sharing the bits, a body over 32 KB, a failed read) goes to the blocking lookup, which tries every candidate and reports a failed or damaged read as an error, never as a missing code. Analysis and JIT caches are keyed by code hash.

### Frontier arena (hugepages)
- For a trie with n leaves the depth of the top is `D = floor(log16(n / L))`, at most 8, so that a cell (all leaves under one prefix of D nibbles) holds L to 16·L leaves. L is 1 for the account trie and 8 for storage tries (`rootd::Config`), in every store: synced from genesis or started from a snapshot. A trie of fewer than 16·L leaves has no top and is hashed whole. The cell sizes a store was saved with do not bind it: the configuration decides, and each trie moves to the depth it asks for when a block next touches it.
- A top is created only where it leaves at least its own size free in the arena (`Frontier::room`), or in the place of a freed top of the same depth, which always fits. A trie that finds no room takes the deepest top that fits, or keeps the one it has, and its cells grow instead. It asks again each time it is touched, so a start with a larger arena lets it grow. The largest tops are thus the first to go without, small ones fit until the arena is all but full, and the arena cannot fill up. `F rootd` reports `refused=` (times a trie did not get the depth it asked for), `grow_ms=` and `grow_longest_ms=` (time the block thread spent on deeper tops, in all and in its longest single stay), `grows=` (tries that switched to a deeper top), `growing=` (growths under way), `tops_mb=` and `arena_mb=`.
- A trie that asks for a deeper top goes on using the one it has while the node fills the new one beside it, one level deeper (`rootd::Config::grow_beside`, set by the node; `RootState::advance`). The work is done cell by cell of the old top: the leaves of a cell are read once and hashed as the 16 cells below it, and these must hash to what the old top holds for that cell, or the node stops. Every write to the old top is noted (`Frontier::put`): a cell that changed is split again, a node above the cells that changed is copied again. When all cells are split and all nodes above them copied, the trie switches to the new top and the old one is freed. Until then roots and proofs read the old top only, and the new one is not published.
  - The node calls `advance` after each block it has committed. For a block older than a minute there is no limit: all root lanes split cells, and the pages of the next batch are read while this one is hashed. For a block at the tip it works for 2 ms and waits for no read: cells whose pages are not in memory are asked for and taken up at a later block. A trie deeper by more than one level takes one growth per level.
  - Growths are not saved. A save lists the unfinished top as free, so after a restart, or a crash, the trie begins again when a block next touches it, in the same place. A rewind changes the old top like any block. A trie that shrinks or is deleted gives both tops back.
  - A new top costs a save nothing until it is written: `Frontier::create` gives its pages the sums of empty pages, and the page file may end before them (`Frontier::from_pages` reads what is missing as zeros and checks the sums).
  - Without `grow_beside` (tools, tests, the first build of a trie) a deeper top is filled at once on the calling thread.
- The arena stores, for every nibble prefix at depth D, the exact child reference of the subtrie rooted there (hash, inline RLP or empty), plus node hashes at depths 0..D-1 in implicit dense arrays (`level[d][prefix]`).
- A top of depth D takes about 35 bytes × 16^D. Base mainnet at block 72 million: 19.6 GB for all tops, of which the account trie at depth 7 takes 9.2 GB; at depth 6 it takes 0.6 GB.
- The entire arena lives in 1 GiB or 2 MiB hugepages, `MAP_POPULATE`d, laid out level-major so that a parent's 16 children are contiguous: one 512-byte span, 8 cache lines. Persist it as a snapshot file at checkpoints. It can also be rebuilt from leaves.
- **Correctness:** above D every node must be a branch with at least 2 non-empty children for the dense arithmetic to hold. That holds with overwhelming probability at mainnet scale but is checked exactly. A node with fewer than 2 children takes a general sparse-trie path for that subtree, and the frontier is lowered when a trie shrinks.

### Root update per block
1. Group the write set by trie and by frontier prefix.
2. For each dirty frontier prefix, read its bucket page (it is in the page cache, since execution touched it), apply the changes in an overlay, and recompute the subtrie reference from the leaves under the prefix. That is a small HashBuilder pass over about L leaves, with leaf hashes batched.
3. Recompute dirty arena levels bottom-up from D-1 to 0. Each level is a batch of independent `keccak(rlp(branch))` jobs, fed to 8-way AVX-512 keccak.
4. Storage roots feed the account leaves, so storage tries finish before the account trie.
5. Pipelining: per-tx write sets stream to the hash workers during execution. Frontier recomputation starts as soon as a prefix's final value for the block is known, either speculatively at every tx boundary or at block end. Only the top levels remain after the last tx.

## Durability
- WAL: one record per commit (one block or a stride, state diff plus header hash), group-committed, with fsync batched (`IORING_OP_FSYNC` with DATASYNC). The builder never waits on it.
- Page apply: a background io_uring writer copies dirty pages out with their LSN. A double-write area guards against torn pages. A checkpoint writes the arena snapshot plus the superblock.
- Recovery: load the checkpoint, then replay WAL records newer than each page's LSN. Replay is idempotent because records are "set" operations.
- A reorg keeps reverse diffs for the last N blocks (N ≈ 2048) to unwind unsafe-head reorgs.

## Caches
- Hot plain-key cache in RAM, keyed by plain address and (address, slot) with keccak precomputed, holding about 32 GB of hottest state with CLOCK eviction. Prefetch fills it ahead of execution.
- Page cache: our own buffer pool over `O_DIRECT` reads through io_uring, with registered buffers in hugepages. The kernel page cache is avoided for leaf pages.

## Sizes (estimates)
- Accounts: about 10^9 × (key suffix 26 + value about 40 + locator 8) ≈ 80 GB.
- Storage: about 10^10 × (key suffix about 30 + value about 12) ≈ 420 GB, plus fill slack, for about 600 GB total.
- Arena: about 10–20 GB RAM.

## Import
1. Stream reth `HashedAccounts` and `HashedStorages` with a read-only MDBX reader (our own implementation, crate `mdbx`) or from a frozen copy.
2. Run a streaming HashBuilder to verify the root against the header, and write pages and arena levels in one sequential pass.
3. Verify against the snapshot block's `stateRoot`.

## Crates
- `trie`: node encoding, HashBuilder over sorted leaves, sparse general trie, the frontier arena algorithms and batched level hashing.
- `coil`: pages, segments, buffer pool, WAL, checkpoints, the io_uring reactor, import sink.
- `mdbx`: read-only reader of the reth DB format plus reth's Compact codecs for the hashed tables.

## Implemented (coil v0, crates/coil)
Deviations from the design above:
- checkpoint is atomic + no-steal: dirty pages reach home only inside a checkpoint via the double-write journal; page file always equals a checkpoint; replay exactly-once by store LSN. All pages dirtied between checkpoints must fit the pool (else `PoolFull`, store poisoned until reopen).
- small tries: per-account blobs in a second prefix-bucketed segment keyed by keccak(address), no slab locator.
- segment doubling happens inside commit (shadow rewrite). An extent of at most 4,096 pages (and at most 1/64 of the pool) is laid out in pool frames (`segment::ExtentBuilder`) and reaches the disk with the next checkpoint; a larger one is written directly.
- A read that the value cache cannot answer looks at each page once (`Store::seek_account`, `seek_slot`): the look that finds a page in memory also returns the value, and one that does not names the page to read. Inside a page the search starts where the key should be. Keys are hashes, so the bits after the bucket prefix give the expected index (`Segment::fraction`), and the heads of the eight entries around it are compared together (`page::search_near`). If the key lies outside those eight, the window moves on. Halving the page needs five or six steps, each of which waits for memory.
- `Store::prefetch_changes` looks up every account and slot of the change set and starts a read for each page that is not resident, so the commit waits for its pages together instead of one by one. For a single block it runs with the commit, after the block's status has been answered; in a stride of blocks it runs before the state root, while the reads can still overlap with it. Lookups run 16 at a time (`approach.rs`): each step prefetches the next cache line of the whole group.
- A storage trie that moved is checked against rootd's storage root in idle time (`follow::RelaidCheck`, 512 slots per step) and at the latest before the next persist, not inside the commit.
- account records hold full 32-byte code hash.
- reverse diffs = WAL records with pre-images, segments retained for last N blocks; unwind appends an inverse record.
- account delete expands to explicit slot deletes. An account destroyed and created again within one commit (possible before Cancun, by CREATE2 at the same address) comes as a renewed account: `Store::spell_out_renewed`, called at the start of `RootState::apply`, adds a deletion for each stored slot the new account did not write. A renewed account with stored slots that skipped this step is refused (`InvalidChange`).
- store opened by path prefix (sys has no mkdir/fstat/rename).
- hot value cache: 8-way sets, one-byte tag filter per set, second-chance eviction with a hand per set (a fresh entry is unreferenced, so one-time reads leave first). Slot entries are 88 bytes. A cached account carries its storage locator, so a slot read does not need the account page; commit refreshes locators of touched accounts, unwind clears the cache. `--value-mb` sizes it, a quarter for accounts. Clean shutdown saves it to `<overlay>.values`; open restores it only at the same lsn and head hash, then empties the file. `warm_account`/`warm_slot` insert only where no entry exists (prewarm). Building a block record takes a written slot's old value from the cache when the change is plain (it is coherent: plain commits write through, non-plain commits and unwinds clear it).
- `Store::reader()` -> `StoreRead`: a shared read-only view (accounts, slots by locator) that returns `Miss` for a page not resident in the pool instead of doing IO; used by parallel prewarm threads.
- `Store::lend()` -> `Arc<Lens>`: the same view for threads that run while the store keeps loading pages. It answers from the value cache, the sieve and resident pages, or says `Away`. The page table is shared as atomics; the value cache and the filters move into the lens and back, so nothing can write them during a loan. While lent, the pool only adds pages: loads go into spare frames that were evicted beforehand (2,048, or an eighth of a small pool; topped up at the end of each commit), a page a reader can see is neither changed nor evicted, and `commit`, `unwind` and `checkpoint` return `Error::Lent`. `starving()` reports that the spare frames run low. `recall()` succeeds only when no other clone is left. What readers found is logged per stripe; it feeds `take_touches` and enters the value cache at the next commit, before that commit's own writes.
- Pool memory is made resident before it is used (`Config::till`, on in the driver). The first write to a fresh 2 MB range makes the kernel find, compact and clear a huge page, which takes tens of milliseconds when memory is fragmented, and a read into such a range pays that inside the submission, on the serving thread. A helper thread touches the whole arena once, in order, from the moment the store opens, and then ends; frames are first handed out in that order and never before they are touched. Refilling the pool after a restart waits while fewer than 4,096 touched frames are left, so the reads of a block always find some.
- open/create split: `open` needs non-empty .meta (else `Missing`), `create` refuses one (`Exists`); `open` refuses a prefix with .base.
- persistent code index `.cidx`: header 64B magic|first|covered|slots|count|chk(0..40); then slots x (tag u64 = hash[0..8] LE, 0->1; offset u64), linear probing, load <= 1/2, read once at open into the RAM directory, pwrite insert. A hit counts only after the 48B code header at offset matches the full hash and checksum, so an entry pointing at another record or past the code length is a miss; a matching hash with a bad length or checksum is Corrupt. Complete for code offsets [first, covered). Written at each checkpoint after the code fsync (insert in place, or rewrite with header-last when growing/first changes); open scans only [covered, code_len) into the in-memory delta. Overlays: own index first = base code_len, base `<base>.cidx` (first 0) used read-only when present, else the base region is scanned; `Store::index_code(prefix)` builds a store's index from its code file read-only.
- copy-on-write overlay `open_overlay(base, top)`: base .pages/.code opened O_RDONLY (writes impossible by construction); all page writes land in sparse top.pages at the same offsets; per-page bitmap (bit = page lives in top) rebuilt at open by SEEK_DATA/SEEK_HOLE over top.pages, marked at runtime by write_frames/ExtentWriter spans/fault write; pages >= base page count always top. Code reads below base code_len go to base.code, appends to sparse top.code. top.base pins the exact base .meta bytes (mismatch -> Corrupt(8)); first open copies base WAL segments from wal_first and base .meta; refuses a base with a pending newer journal. Never fallocate top.pages (unwritten extents read as holes).
```
LE ints. checksum = 64-bit multiply-rotate mix.
.pages (O_DIRECT, id=off/4096, id0 reserved)
 leaf: hdr 40B kind u8(1 acct,2 small,3 slot)|skip u8|count u16|heap_start u16|garbage u16|next_overflow u64|lsn u64|page_id u64|checksum u64
   slot dir u16 at 40+2i sorted by key suffix; heap down: [suffix 32-skip][vlen u16][value]
 segment=(base,bits,kind): bucket=top bits of key, primary=base+bucket, skip=bits/8. overflow chain ascending disjoint ranges; full page repacked into 2-3 pages.
 account value: b0 bit0 has_code,bit1 has_root,bits2-3 locator(0 none,1 small,2 extent),bits4-7 nonce_len; b1 balance_len; nonce BE; balance BE; [code_hash 32]; [storage_root 32]; extent locator base u40,bits u8,slot_count u40
 small value: sorted [slot_key 32][len u8][value BE trimmed], <=64 slots, <=2048B
 extent (2^bits pages): key keccak(slot) -> U256 BE trimmed (zero never stored)
 thresholds: small->extent >64 slots|>2048B; extent->small <=16; resize when count>64*2^b or <12*2^b to smallest b with count<=40*2^b; global grow when bytes>2600*2^b to smallest b with bytes<=1500*2^b
 allocator: per-order(0..40) free lists + bump; persisted in meta
.wal.<seq>: hdr magic u64|seq u64; record 8-aligned: hdr 32B "CWAL" u32|kind u8(1 apply,2 unwind)|skipped u8|pad|body_len u32|pad|lsn u64|checksum u64
 body: block u64|hash 32|parent 32|code_count u32|section_count u32; codes [hash][len u32][bytes]; sections asc account key: key 32|flags u8(1 acct op,2 old,4 new)|[old len u8+rec]|[new]|slot_count u32|slots: key 32|old len+bytes|new len+bytes
checkpoint (writer thread; the committing thread only copies dirty frames and snapshots meta): fsync wal/code/direct pages -> .dwb images (1 MiB sequential runs) -> fsync -> .journal (magic|seq|count|meta_len|chk|chk hdr|table (page_id,page_chk)*|meta) fsync [commit] -> in-place writes fsync -> .meta fsync
 meta: magic|seq|lsn|head num|head hash|parent|accounts base,bits,bytes|small base,bits,bytes|code_len|wal_first_seq|allocator
recovery: valid journal with seq>meta seq and matching images -> redo; else meta. truncate .code, scan code tail past .cidx covered, scan WAL from wal_first_seq (stop at invalid/lsn gap), rebuild undo ring, apply lsn>checkpoint, truncate tail.
.code append-only: [hash 32][len u32][pad 4][checksum u64][bytes][pad8]
frontier snapshot: magic|stamp|used|trie_count|payload chk|hdr chk|per trie (depth,base)|arena; per level d: 64-aligned 16^d refs(32B), 16^d tags(0 empty,1..31 inline len,32 hash), dirty bitmap
```
A stride records its final block number and hash and the hash of the head it extended. The checksummed header byte `skipped` counts the intermediate blocks. Inversion preserves that byte, so even after replay an unwind returns to the exact parent height. A crash may undo whole strides to the persisted frontier. `unwindable_blocks` counts the single-block suffix available for a reorg, stopping at the last stride.

A checkpoint starts when `checkpoint_dirty_pages` (65,536) pages are dirty. Commits go on beside it until four times as many are dirty again, or half the pool; then the committing thread waits for the writer, which drops its pacing. A stride copies the full set of frozen frames before returning from the commit so the checkpoint writer can start immediately. Single-block commits still copy in small steps. Checkpoint writes can be paced (`Config.checkpoint_pace`: bytes/s and queue depth; driver `--checkpoint-pace-mb-s`, `--checkpoint-depth`) so they do not queue in front of foreground cold reads. A checkpoint that a stride starts ignores the pace.

`Store::read_undisturbed` returns a guard (`lull::Reading`). While one is held, the checkpoint writer and the writer of the root state start no write and no sync; what is in flight finishes. Transactions execute under it, and the writers go at full depth in between: a drive serves reads several times slower beside even a slow, steady stream of writes, and at nearly full speed between bursts of the same volume. A thread that joins a writer releases it first. With three quarters of the most dirty pages allowed reached, no guard is given and the writer runs beside the reads.

During distant backfill a single sieve worker scans a bounded range of primary buckets. It owns copies of resident pages and reads the other pages from the base or overlay selected at dispatch. Dirty pages stay resident until checkpointed. The worker checks disk pages against their page id, checksum, kind, key prefix length and dispatch LSN. The store rereads any suspect bucket and every overflow chain from its current primary page before accepting the batch. It records insertions while the worker owns the filter, adds them on return, checks the extent again and restarts a moved scan. Dropping or replacing an extent's filter cancels outstanding results. Only completed filters can answer reads or enter a saved image. The store joins any remaining worker before closing its files.

Planned, staged: (1) pacing (done); (2) copy-on-write checkpoints over a logical->physical page table (base snapshot and overlay become physical ranges; per-checkpoint (logical, physical) delta log with periodic compaction; one sequential data write plus meta, no .dwb; freed slots quarantined until the next meta is durable; durable, in-flight and live table views); (3) steal (a stolen page goes to a slot no table view references and stays in the checkpoint set); (4) growth by splitting buckets b -> 2b, 2b+1 into a virtual extent, on write and by an idle sweeper, logged as content-neutral WAL records, instead of synchronous doubling.

Left: overlay squash (fold top into a new full store), background doubling + steal path, multi-thread sharing, group commit, allocator split/coalesce, import sink (base on ExtentWriter), plain-key prefetch into hot cache, coil_bench.

## Frontier persistence (rootd)
- Frontier tracks touched 4 KiB pages (set, mark_dirty, clear_nodes, create) and keeps per-page hashes h(index, bytes); integrity sum = XOR of page hashes, updated per persisted page.
- Files at a persist prefix: two page files `.fpages` and `.fpages1`, both addressed by arena offset, and two state files `.fstate` and `.fstate1`. A state file (v3) holds the fixed fields, storage table, free lists, frontier meta = used|count|(depth,base)*, one bit per page naming the page file that holds its saved image, the save's number, the length of the bitmap, the frontier sum and a checksum. A start takes the state file with a valid checksum and the highest save number (`tools/node/run.py` reads the same).
- persist: each changed page is written once, to the page file its last saved image is not in. The state file with the flipped bits then replaces the older of the two state files, its first 4 KiB last, so a present head means a whole file. Until that head is on disk the state file of the save before and every page image it names are untouched, so a crash at any point leaves the save before (`persist_interrupted` faults: 1 pages written and synced but no state file, 2 half the pages, 3 state file without its head).
- A save does not stop the blocks and copies nothing at its start: the block thread notes the changed pages, flips their bits, fills the state file's bytes and goes on. From then the frontier keeps each of those pages as it was at the save's block: before the first later write to one (`Frontier::write_word`), and in steps after every block (`persist_step`), the block thread copies it into a chunk of 256 pages for the writer. At most `save_buffer_pages` (16,384, 64 MiB) wait in that queue (`Basket`); with the queue full the block thread waits for the writer. A writer that ends early drops the queue so the block thread never waits for it, and a state that goes away before all pages are handed over ends its writer with an error; a writer that got fewer pages than the save names writes no state file. The writer thread hashes the pages and writes them with O_DIRECT (runs of adjacent pages coalesced up to 1 MiB), at an optional byte rate and between foreground cold reads (`Lull`) unless a quarter of the queue is full or it is hurried, then fsyncs both page files and writes the state file. The new page sums reach the frontier when the save is joined (`persist_settle`); the next save cannot begin before that.
- A store saved by the scheme before (`.fstate` v2, `.fjournal`) is taken over where it stands: a complete journal is applied once and emptied, and the v2 file counts as save 0 with every page in `.fpages`. A state built anew that saves to a prefix holding an older save writes every page to the file the older save does not use, and the older save stays valid until the new one is whole.
- Pages a new top gets after a save are not written until first touched (they read as zeros from a short or sparse file). That holds only at or past the end of the longer page file as it was at the start: a save cut short may have left bytes beyond the saved end.
- Hierarchical dirty enumeration: a dirty node always has a dirty parent, so propagate expands dirty sets from level 0 down (O(dirty x depth)) and clears only visited bits instead of scanning and zeroing whole level bitmaps.
- Node resume: rootd persists every N blocks after `Store::sync`; `<prefix>.hashes` (number|hash|timestamp of the last 1100 blocks and of every block since the last whole save) is written before each persist. On start the persisted frontier loads and coil unwinds to the rootd block (head - rootd block <= N < undo_blocks). A rewind below that block moves rootd first: `Store::undo_changes(n)` reads the pre-images of the last n blocks as one change set without unwinding, rootd applies and persists it, then the store unwinds. The store is therefore never behind the persisted frontier.

